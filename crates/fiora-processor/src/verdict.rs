//! Verdict contract (DESIGN.md §5): AI output is untrusted input.
//!
//! The judge must answer the three-elements rule and the six rebuttal
//! questions in strict JSON. `true-positive` is only accepted with a traced
//! evidence chain; anything less is demoted to `uncertain` instead of being
//! silently accepted.

use fiora_core::id::finding_id;
use fiora_core::{
    AgentProvenance, CallHop, Confidence, EntryAnchor, Finding, HopQuality, ReproPack, ReproStatus,
    Severity, Verdict, VerdictConclusion,
};
use serde::Deserialize;

/// PoC 形态分类（B1）：按 sink/类别分派正确的复现形态——
/// 网络 sink→HTTP 模板；代码执行 sink→触发 harness；路径 sink→文件操作；其余→逻辑推演。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PocKind {
    /// HTTP/网络请求类（SSRF/XSS/未鉴权端点）
    Network,
    /// 代码执行类（eval/pickle/反序列化/命令注入）——curl 打不动，需触发 harness
    CodeExec,
    /// 文件操作类（路径穿越/任意覆写）
    FileOp,
    /// 逻辑类（越权/配置错误）——请求模板或推演
    Logic,
}

pub fn poc_kind(f: &fiora_core::Finding) -> PocKind {
    let text = format!("{} {} {}", f.category, f.title, f.description).to_ascii_lowercase();
    if [
        "eval",
        "pickle",
        "unpickle",
        "反序列",
        "code-injection",
        "cmdi",
        "命令执行",
        "代码执行",
    ]
    .iter()
    .any(|k| text.contains(k))
    {
        PocKind::CodeExec
    } else if ["path-traversal", "覆写", "文件", "file"]
        .iter()
        .any(|k| text.contains(k))
    {
        PocKind::FileOp
    } else if [
        "ssrf",
        "xss",
        "http",
        "端点",
        "endpoint",
        "未鉴权",
        "无鉴权",
        "cors",
    ]
    .iter()
    .any(|k| text.contains(k))
    {
        PocKind::Network
    } else {
        PocKind::Logic
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeFinding {
    pub slug: String,
    pub category: String,
    pub title: String,
    pub severity: String,
    pub file: String,
    pub line: u32,
    /// Identity anchor inputs (stable across re-runs and models).
    pub sink_symbol: String,
    pub enclosing_fn: String,
    #[serde(default)]
    pub probe_shape: Option<String>,
    pub description: String,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub preconditions: Vec<String>,
    /// 可达性档位（模型输出的枚举，见 judge.md）：unconditional | network |
    /// deploy-mode | supply-chain | workflow。非法值回落到关键词推断。
    #[serde(default)]
    pub reach_tier: Option<String>,
    #[serde(default)]
    pub data_flow: Option<String>,
    #[serde(default)]
    pub evidence: Option<JudgeEvidence>,
    pub verdict: JudgeVerdict,
    #[serde(default)]
    pub repro_pack: Option<JudgeRepro>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeEvidence {
    #[serde(default)]
    pub entries: Vec<JudgeEntry>,
    #[serde(default)]
    pub call_chain: Vec<JudgeHop>,
    #[serde(default)]
    pub sources: Vec<JudgeAnchor>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeEntry {
    pub symbol: String,
    pub file: String,
    pub line: u32,
    #[serde(default)]
    pub route: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeAnchor {
    pub symbol: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeHop {
    pub from: String,
    pub to: String,
    /// 缺省 = `llm`：模型没显式标注的跳不能冒充 traced（证据等级的诚实性）。
    #[serde(default = "default_quality")]
    pub quality: String,
}

fn default_quality() -> String {
    "llm".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeVerdict {
    pub conclusion: String,
    pub confidence: String,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    /// 观测到的截断变体 `reb`（mimo 冷跑实测：key 被截成 3 个字母，内容完整）。
    /// 只认这一个已观测到的形状，不发明别名体系。
    #[serde(alias = "reb")]
    pub rebuttals: JudgeRebuttals,
    pub reasoning: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeRebuttals {
    pub parameterized: Option<bool>,
    pub reachable: Option<bool>,
    pub business_method: Option<bool>,
    pub allowed: Option<bool>,
    pub user_input_controlled: Option<bool>,
    pub protected_by_guard: Option<bool>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeRepro {
    #[serde(default)]
    pub preconditions: Vec<String>,
    pub request: String,
    pub expected: String,
    /// 观测到的翻译变体 `实际`（冷跑实测 1/58：模型把 key 也中文化了，内容完整）。
    /// 与 `reb` 同一纪律：只认这一个已观测到的形状。
    #[serde(alias = "实际")]
    pub actual: String,
    #[serde(default = "default_repro_status")]
    pub status: String,
}

fn default_repro_status() -> String {
    "todo".to_string()
}

/// 判定输出的 JSON Schema（structured output 用）。与 `JudgeOutput` 的反序列化形状同源：
/// 字段名、嵌套、枚举值都从这里来，prompt 里的示例只是它的一个实例。
///
/// 以 `include_str!` 内联的 JSON 文本存放（`json!` 宏在这么深的嵌套上会撞递归上限），
/// 解析失败在编译期测试里兜住。
pub fn judge_output_schema() -> serde_json::Value {
    serde_json::from_str(JUDGE_OUTPUT_SCHEMA_JSON).expect("embedded judge schema is valid JSON")
}

const JUDGE_OUTPUT_SCHEMA_JSON: &str = include_str!("../assets/judge-output.schema.json");

/// The full judge output: findings plus refusal log (no silent skips).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct JudgeOutput {
    #[serde(default)]
    pub findings: Vec<JudgeFinding>,
    #[serde(default)]
    pub refusals: Vec<String>,
}

/// Shared JSON extraction for agent output: strips accidental ``` fences and
/// locates the outermost JSON value. Used by every parser (judge, semantic,
/// revalidation) — one implementation, one place to fix.
pub fn extract_json(text: &str) -> &str {
    let trimmed = text.trim();
    let cleaned = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(|s| s.strip_suffix("```").unwrap_or(s))
        .unwrap_or(trimmed);
    // 部分网关把聊天模板的结束符（`<|im_end|>` 等）原样留在 content 里。它出现在
    // JSON 之后，`rfind('}')` 本来就能跳过它；但若模型在 JSON **之前**也漏了模板
    // 标记，`find('{')` 会把它包进来。先剥掉再定位。
    let cleaned = cleaned
        .split_once("<|im_end|>")
        .map(|(a, _)| a)
        .unwrap_or(cleaned)
        .trim();
    // 模型在 JSON **前面**写了一段分析摘要（真实仓库实测：「Analysis summary before
    // emitting the JSON: … `Object.assign(new Error, {code: literal})` …」然后才是
    // `{"findings":…}`）。`find('{')` 命中的是摘要里的 `{code: literal}`，整段就废了，
    // 一个 30 条候选的批次全部落进拒答。从后往前找最后一个顶层 `{"findings"` /
    // `{"compositions"` / `{"conclusion"` 开头，它才是正文。
    for anchor in ["{\"findings\"", "{\"compositions\"", "{\"conclusion\""] {
        if let Some(i) = cleaned.rfind(anchor) {
            let end = cleaned[i..]
                .rfind('}')
                .map(|e| i + e)
                .unwrap_or(cleaned.len().saturating_sub(1));
            if end > i {
                return &cleaned[i..=end];
            }
        }
    }
    let start = cleaned.find(['{', '[']);
    let end = cleaned.rfind(['}', ']']);
    match (start, end) {
        (Some(s), Some(e)) if e > s => &cleaned[s..=e],
        _ => cleaned,
    }
}

/// 批量 JSON 会话的容错回路（全 CLI 改写类命令共用）：
/// 直解 → 一次修复重试 → 仍失败则逐条抢救（合法条目保留，坏条目跳过计数）。
/// 既不整批死亡也不静默丢弃（DESIGN.md §5 容错纪律）。
pub fn run_json_with_repair<T: serde::de::DeserializeOwned>(
    runner: &crate::pi::PiRunner,
    root: &std::path::Path,
    req: &crate::pi::PiRequest,
) -> Result<Vec<T>, String> {
    let outcome = runner.run(root, req).map_err(|e| e.to_string())?;
    if let Ok(v) = serde_json::from_str::<Vec<T>>(extract_json(&outcome.text)) {
        return Ok(v);
    }
    let repair = crate::pi::PiRequest {
        prompt: crate::prompts::json_repair_prompt(&req.prompt, &outcome.text),
        ..req.clone()
    };
    let fixed = runner.run(root, &repair).map_err(|e| e.to_string())?;
    let slice = extract_json(&fixed.text);
    if let Ok(v) = serde_json::from_str::<Vec<T>>(slice) {
        return Ok(v);
    }
    // 逐条抢救：数组中合法的条目保留
    let vals: Vec<serde_json::Value> = serde_json::from_str(slice).unwrap_or_default();
    let mut out = Vec::new();
    let mut bad = 0usize;
    for v in vals {
        match serde_json::from_value::<T>(v) {
            Ok(t) => out.push(t),
            Err(_) => bad += 1,
        }
    }
    if bad > 0 {
        eprintln!("repair: {bad} unusable item(s) skipped after salvage");
    }
    Ok(out)
}

pub fn parse_judge_output(text: &str) -> Result<JudgeOutput, String> {
    let slice = extract_json(text);

    // 合法 JSON 但 `repro_pack` 嵌在 `verdict` 里（冷跑实测的确定性错位）：这是**位置**
    // 错误不是内容错误。先把它提回顶层再解析——比让模型重发一轮（它常常原样重发）可靠。
    // 只认这一个已观测到的形状；没有嵌套时原样走下面的路径。
    let lifted: Option<serde_json::Value> = serde_json::from_str::<serde_json::Value>(slice)
        .ok()
        .map(|mut v| {
            let mut n = 0;
            if let Some(findings) = v.get_mut("findings").and_then(|f| f.as_array_mut()) {
                for f in findings.iter_mut().filter(|f| f.is_object()) {
                    let nested = f
                        .get_mut("verdict")
                        .and_then(|v| v.as_object_mut())
                        .and_then(|v| v.remove("repro_pack"));
                    if let Some(rp) = nested {
                        if f.get("repro_pack").is_none() {
                            f["repro_pack"] = rp;
                            n += 1;
                        }
                    }
                }
            }
            (v, n)
        })
        .filter(|(_, n)| *n > 0)
        .map(|(v, _)| v);

    if let Some(v) = lifted {
        if let Ok(out) = serde_json::from_value::<JudgeOutput>(v) {
            return validate(out);
        }
    }

    // Accept both the object form {"findings":[...],"refusals":[...]} and a
    // bare array of findings.
    if let Ok(out) = serde_json::from_str::<JudgeOutput>(slice) {
        return validate(out);
    }
    if let Ok(findings) = serde_json::from_str::<Vec<JudgeFinding>>(slice) {
        return validate(JudgeOutput {
            findings,
            refusals: Vec::new(),
        });
    }
    Err("judge output is not valid JSON matching the verdict schema".to_string())
}

fn validate(mut out: JudgeOutput) -> Result<JudgeOutput, String> {
    for f in &out.findings {
        // 解析结果必须参与判定：此前只做校验、再拿原始字符串比 "true-positive"，
        // 模型写 "tp" 就能绕过身份锚点 / impact / PoC 三道反泄漏检查。
        let conclusion = parse_conclusion(&f.verdict.conclusion)
            .map_err(|e| format!("finding '{}': {e}", f.title))?;
        parse_severity(&f.severity).map_err(|e| format!("finding '{}': {e}", f.title))?;
        // 文风是报告契约的一部分（REPORT-TEMPLATE.md：中文短句分点）。判定层一次
        // 写对，比跑完再花一轮模型调用 `refine`/`localize` 便宜；英文长句在这里
        // 就触发修复轮，而不是流到报告里。
        if let Some(field) = first_english_prose(f) {
            return Err(format!(
                "finding '{}': `{field}` must be written in Chinese (中文短句分点，每句 ≤25 字)",
                f.title
            ));
        }
        // Anti-leak discipline (P2): a true-positive must carry a traced chain
        // and a reachable entry — otherwise demote, never accept blind.
        if conclusion == VerdictConclusion::TruePositive {
            // 身份锚点必须非空：sink_symbol+enclosing_fn 是稳定 id 的输入，
            // 缺失的发现无法锚定（换模型重跑会重复）也无法被评测/报告挂证据。
            if f.sink_symbol.trim().is_empty() || f.enclosing_fn.trim().is_empty() {
                return Err(format!(
                    "finding '{}' claims true-positive without a sink_symbol/enclosing_fn identity anchor",
                    f.title
                ));
            }
            let has_entry = f
                .evidence
                .as_ref()
                .map(|e| !e.entries.is_empty())
                .unwrap_or(false);
            let has_chain = f
                .evidence
                .as_ref()
                .map(|e| !e.call_chain.is_empty())
                .unwrap_or(false);
            // 「三者齐备」是对**注入类**缺陷的要求：污点要从入口流到 sink。
            // 硬编码凭据 / 弱加密 / TLS 校验禁用这类**状态型**缺陷没有数据流可言——
            // 密钥写在仓库里就是泄露，不存在 entry→sink 链。冷跑实测：模型正确地判了
            // 硬编码生产密钥为 TP，却因为「没有调用链」被拒，整案例 recall 归零。
            // 状态型类别只要求 sink 锚点非空（上面已校验），不要求 entry/chain。
            let state_like = is_state_like_category(&f.category);
            if !state_like && (!has_entry || !has_chain) {
                return Err(format!(
                    "finding '{}' claims true-positive without entry+call_chain evidence",
                    f.title
                ));
            }
            // 每一跳都必须显式标 `traced`：缺省的 `llm` 是模型没写 quality，
            // 不能让真阳性挂在一条「未验证」的链上。
            let untraced = f
                .evidence
                .as_ref()
                .map(|e| {
                    e.call_chain
                        .iter()
                        .filter(|h| h.quality != "traced" && h.quality != "compiler")
                        .count()
                })
                .unwrap_or(0);
            if untraced > 0 && !state_like {
                return Err(format!(
                    "finding '{}' has {untraced} call_chain hop(s) without quality \"traced\" \
                     (every hop you confirmed with read/grep must say \"traced\")",
                    f.title
                ));
            }
            if f.verdict.rebuttals.reachable != Some(true) {
                return Err(format!(
                    "finding '{}' claims true-positive but rebuttal 'reachable' is not confirmed",
                    f.title
                ));
            }
            // 无法评定/复现的发现不算交付：TP 必须带影响分析与 PoC
            if f.impact.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!(
                    "finding '{}' claims true-positive without impact analysis",
                    f.title
                ));
            }
            if f.repro_pack.is_none() {
                return Err(format!(
                    "finding '{}' claims true-positive without a repro pack (PoC)",
                    f.title
                ));
            }
        }
    }
    // 身份锚点为空（sink_symbol / enclosing_fn / file）的条目无法入账：稳定 id 由它们
    // 推导，空锚点既不能合并也不能被评测/报告挂证据。此前只按空标题静默 retain 掉——
    // 一条 CRITICAL 的 uncertain 就这样无声消失（冷跑实测：xxe-py-lxml 两条全丢）。
    // 现在显式落进拒答日志：不静默丢，也不让空壳进账本。
    let mut dropped = Vec::new();
    out.findings.retain(|f| {
        let anchored = !f.sink_symbol.trim().is_empty()
            && !f.enclosing_fn.trim().is_empty()
            && !f.file.trim().is_empty()
            && !f.title.trim().is_empty();
        if !anchored {
            dropped.push(format!(
                "finding dropped: empty identity anchor (sink_symbol/enclosing_fn/file/title) — title={:?} category={} severity={} conclusion={}",
                f.title, f.category, f.severity, f.verdict.conclusion
            ));
        }
        anchored
    });
    out.refusals.extend(dropped);
    Ok(out)
}

/// 状态型缺陷类别：没有数据流，泄露/误配本身即成立。三者齐备（entry × source × sink）
/// 对它们不适用——这是判定契约里唯一一类豁免，词表保守，只收 CWE 明确的「状态」类。
pub fn is_state_like_category(category: &str) -> bool {
    let c = normalize_category(category);
    matches!(
        c.as_str(),
        "hardcoded"
            | "hardcoded-secret"
            | "hardcoded-secrets"
            | "hardcoded-credential"
            | "secrets-exposure"
            | "env-exposure"
            | "secret-in-log"
            | "weak-crypto"
            | "tls"
            | "insecure-tls"
            | "tls-insecure"
            | "missing-rate-limiting"
            | "cors"
            | "prototype-pollution"
    ) || c.starts_with("hardcoded")
        || c.starts_with("tls")
        || c.starts_with("secret")
}

/// 文风门：可读字段里英文词占比过高 = 没按契约写中文。代码标识符、路径、
/// 命令原样保留是允许的，所以只在「英文词数远多于中文字数」时判违约。
fn first_english_prose(f: &JudgeFinding) -> Option<&'static str> {
    let check = |text: &str| -> bool {
        let han = text
            .chars()
            .filter(|c| ('\u{4e00}'..='\u{9fff}').contains(c))
            .count();
        let words = text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| w.chars().count() >= 4)
            .count();
        han == 0 && words >= 4
    };
    if check(&f.title) {
        return Some("title");
    }
    if check(&f.description) {
        return Some("description");
    }
    if f.impact.as_deref().is_some_and(check) {
        return Some("impact");
    }
    if check(&f.verdict.reasoning) {
        return Some("verdict.reasoning");
    }
    None
}

pub fn parse_conclusion(s: &str) -> Result<VerdictConclusion, String> {
    match s {
        "true-positive" | "tp" => Ok(VerdictConclusion::TruePositive),
        "false-positive" | "fp" => Ok(VerdictConclusion::FalsePositive),
        // Real models legitimately express doubt with varied vocabulary —
        // anything uncertain-shaped lands in `uncertain`, never hard-fails.
        "uncertain" | "needs-more-info" | "needs_more_info" | "inconclusive" | "maybe"
        | "unclear" => Ok(VerdictConclusion::Uncertain),
        other => Err(format!("unknown conclusion: {other}")),
    }
}

/// Per-item salvage: when the batch output has some invalid entries, keep the
/// valid findings and log the broken ones as refusals (anti-leak: no silent
/// loss, no whole-batch death).
pub fn salvage_findings(text: &str) -> JudgeOutput {
    let slice = extract_json(text);
    let mut out = JudgeOutput {
        findings: vec![],
        refusals: vec![],
    };
    let parsed_value = serde_json::from_str::<serde_json::Value>(slice);
    let parse_error = parsed_value
        .as_ref()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let parsed = parsed_value.ok();
    let items = parsed.map(|v| match &v {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::Object(m) => m
            .get("findings")
            .and_then(|f| f.as_array())
            .cloned()
            .unwrap_or_default(),
        _ => vec![],
    });
    match items {
        Some(items) => salvage_items(items, &mut out),
        None => {
            // 截断容错：整批 JSON 解不开时，扫描文本里「完整的」顶层 finding 对象逐个抢救
            // （大批次输出超限截断是真实场景——已写完的发现不许随尾巴丢失）。
            let rescued = salvage_truncated(slice);
            if !rescued.is_empty() {
                out.refusals.push(format!(
                    "truncated output: {}/.. findings salvaged",
                    rescued.len()
                ));
                salvage_items(rescued, &mut out);
                return out;
            }
            // 括号错位（模型写出多一个 `{` / 少一个 `]`）收不到任何完整对象。
            // 这里**不**做字符级手术：删一个括号能让 JSON 解析通过，但被吞掉的
            // 往往正是那条真阳性——用「救回来一条别的发现」掩盖丢了一条，比
            // 明确拒绝更糟。把解析器原话写进 refusal，配上带解析错误的修复提示
            // （`json_repair_prompt` 的第三个实参），由模型自己重发。
            out.refusals
                .push(format!("output is not JSON at all: {parse_error}"));
        }
    }
    out
}

fn salvage_items(items: Vec<serde_json::Value>, out: &mut JudgeOutput) {
    for item in items {
        match serde_json::from_value::<JudgeFinding>(item.clone()) {
            Ok(f) => match validate(JudgeOutput {
                findings: vec![f],
                refusals: vec![],
            }) {
                Ok(ok) => out.findings.extend(ok.findings),
                Err(e) => out.refusals.push(format!("salvaged-out: {e}")),
            },
            Err(e) => out
                .refusals
                .push(format!("unparseable finding dropped to refusal log: {e}")),
        }
    }
}

/// 诊断（不修改输出）：回复里是否存在「`verdict` 未闭合就写 `repro_pack`」的错位。
/// 返回该位置的字符偏移，供修复提示精确指位。只认 `},"repro_pack":{` 这个确定形状，
/// 且要求它出现在字符串之外。
pub fn missing_brace_before_repro(slice: &str) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            // 是 key（后面紧跟冒号）才算字符串边界；否则可能是值字符串
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'}' && slice[i..].starts_with("},\"repro_pack\":{") {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 诊断（不修改输出）：`repro_pack` 是否被嵌进了 `verdict` 对象里（与 rebuttals 同级）。
/// 冷跑实测的确定性错位：模型把 repro_pack 写在 verdict 内部，JSON 合法但顶层缺字段。
pub fn repro_pack_nested_in_verdict(text: &str) -> bool {
    let bytes = text.as_bytes();
    // 对象栈：每个元素记录「这个对象是不是 verdict」
    let mut stack: Vec<bool> = Vec::new();
    // 刚读到 `"verdict":` ，下一个 `{` 属于 verdict
    let mut pending_verdict = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            // 读一个完整字符串（处理转义）
            let start = i + 1;
            let mut j = start;
            let mut esc = false;
            while j < bytes.len() {
                if esc {
                    esc = false;
                } else if bytes[j] == b'\\' {
                    esc = true;
                } else if bytes[j] == b'"' {
                    break;
                }
                j += 1;
            }
            let s = String::from_utf8_lossy(&bytes[start..j]).to_string();
            let mut k = j + 1;
            while k < bytes.len() && (bytes[k] as char).is_whitespace() {
                k += 1;
            }
            let is_key = k < bytes.len() && bytes[k] == b':';
            if is_key {
                if s == "repro_pack" && stack.last() == Some(&true) {
                    return true;
                }
                pending_verdict = s == "verdict";
            }
            i = j + 1;
            continue;
        }
        match b {
            b'{' => {
                stack.push(pending_verdict);
                pending_verdict = false;
            }
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// 从（可能被截断的）文本中扫描出「完整的」finding 形状 JSON 对象——字符串感知
/// （跳过引号内的括号/转义），每个 `{` 独立尝试記对；未闭合的（含截断的外层包裹）
/// 跳过继续，只收尾部闭合且带 slug/category 的对象。
fn salvage_truncated(slice: &str) -> Vec<serde_json::Value> {
    let bytes = slice.as_bytes();
    let mut objects = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth = 0i32;
            let mut j = i;
            let mut in_str = false;
            let mut closed = false;
            while j < bytes.len() {
                match bytes[j] {
                    b'"' if j == 0 || bytes[j - 1] != b'\\' => in_str = !in_str,
                    b'{' if !in_str => depth += 1,
                    b'}' if !in_str => {
                        depth -= 1;
                        if depth == 0 {
                            closed = true;
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            if closed {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&slice[i..=j]) {
                    // 只收 finding 形状的对象（有 slug/category 字段），
                    // 避免把包裹层/证据子对象当发现
                    if v.get("slug").is_some() || v.get("category").is_some() {
                        objects.push(v);
                    }
                }
                i = j + 1;
            } else {
                i += 1; // 未闭合（截断的外层或尾巴）：跳过它，内部的完整对象继续尝试
            }
        } else {
            i += 1;
        }
    }
    objects
}

pub fn parse_severity(s: &str) -> Result<Severity, String> {
    match s.to_ascii_uppercase().as_str() {
        "CRITICAL" => Ok(Severity::Critical),
        "HIGH" => Ok(Severity::High),
        "MEDIUM" => Ok(Severity::Medium),
        "LOW" => Ok(Severity::Low),
        "INFO" => Ok(Severity::Info),
        "HIGH_BUG" | "HIGHBUG" => Ok(Severity::HighBug),
        "BUG" => Ok(Severity::Bug),
        // judge 用 NONE 标注「非问题」——入账为 Info，结构化保留否决证据
        "NONE" => Ok(Severity::Info),
        other => Err(format!("unknown severity: {other}")),
    }
}

pub fn parse_confidence(s: &str) -> Confidence {
    match s.to_ascii_lowercase().as_str() {
        "high" => Confidence::High,
        "low" => Confidence::Low,
        _ => Confidence::Medium,
    }
}

/// 类别词表归一（入库单点）：判定层自由措辞会产生
/// `pathtraversal` / `path_traversal` / `path-traversal` 这类漂移，报告分组、
/// 能力族座次与身份锚点都被打散。保守归一：只统一分隔符 + 已观测到的同义
/// 变体，不发明新分类学。
///
/// 注意：类别参与 finding_id 推导，归一会让旧版本账本的同发现 id 变化
/// （0.x 阶段接受；已在 CHANGELOG 注明）。
pub fn normalize_category(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase().replace(['_', ' '], "-");
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    // 规则 id 当类别（模型把候选 slug 原样抄进 category）：去掉规则前缀。
    // `unauth-go-handler-no-auth` / `floor-ssrf-go` / `taint-py-sqli` 这类是**规则名**，
    // 不是漏洞类别；不归一的话报告分组、能力族、finding 身份全被规则名打散
    // （真实仓库实测：65 条鉴权类 TP 用了 8 种类别串，其中 3 种是规则名）。
    for prefix in [
        "floor-",
        "taint-",
        "unauth-go-handler-",
        "unauth-python-",
        "unauth-java-",
    ] {
        if let Some(stripped) = s.strip_prefix(prefix) {
            s = stripped.to_string();
        }
    }
    // 语言后缀：`ssrf-go` / `sqli-python` / `cmdi-java` / `xss-node` → 去语言
    fn strip_lang_suffix(s: &str) -> Option<&str> {
        [
            "-go",
            "-python",
            "-py",
            "-java",
            "-kotlin",
            "-node",
            "-js",
            "-ts",
            "-typescript",
            "-ruby",
        ]
        .iter()
        .find(|suf| s.ends_with(*suf) && s.len() > suf.len() + 2)
        .map(|suf| &s[..s.len() - suf.len()])
    }
    if let Some(stripped) = strip_lang_suffix(&s) {
        s = stripped.to_string();
    }
    // 中置语言标签：`py-sqli` / `go-cmdi`（规则名 taint-py-sqli 去前缀后剩下 py-sqli）
    for lang in [
        "py-", "go-", "java-", "python-", "js-", "ts-", "node-", "ts-", "ruby-", "kt-",
    ] {
        if let Some(stripped) = s.strip_prefix(lang) {
            s = stripped.to_string();
            break;
        }
    }
    let s = match s.as_str() {
        "pathtraversal" => "path-traversal".to_string(),
        "missing-authz" => "missing-authorization".to_string(),
        "insecure-deserialization" => "deserialization".to_string(),
        // 鉴权/授权面：判定层自由措辞产生的同义变体归一到两个词
        // （缺鉴权 = 没有守卫；越权 = 有守卫但没校验归属）。只收已观测到的变体。
        "auth-bypass"
        | "authz-bypass"
        | "authentication-bypass"
        | "no-auth"
        | "missing-auth"
        | "missing-authentication" => "missing-authorization".to_string(),
        "authz-missing" | "authz" | "authorization-missing" => "missing-authorization".to_string(),
        "idor-identity-from-request"
        | "insecure-direct-object-reference"
        | "broken-access-control"
        | "broken-access"
        | "object-level-authorization" => "idor".to_string(),
        "headerinjection" | "header-injection" | "crlf-injection" => "header-injection".to_string(),
        "ssrf" | "server-side-request-forgery" => "ssrf".to_string(),
        "cmdi" | "command-injection" | "rce-cmdi" => "cmdi".to_string(),
        "sqli" | "sql-injection" | "sqlinjection" => "sqli".to_string(),
        "xxe" | "xml-external-entity" => "xxe".to_string(),
        "ssti" | "template-injection" => "ssti".to_string(),
        "lfi" | "local-file-inclusion" => "path-traversal".to_string(),
        "deser" | "unsafe-deserialization" => "deserialization".to_string(),
        "hardcoded" | "hardcoded-credential" | "hardcoded-secret" | "hardcoded-secrets" => {
            "hardcoded-secret".to_string()
        }
        "weak-crypto" | "weak-cryptography" | "insecure-crypto" => "weak-crypto".to_string(),
        "tls-insecure" | "insecure-tls" | "tls" => "insecure-tls".to_string(),
        "openredirect" | "open-redirect" => "open-redirect".to_string(),
        "false-pattern" | "false-positive" | "none" => "not-a-vulnerability".to_string(),
        other => other.to_string(),
    };
    s
}

/// Convert a validated judge finding into the ledger entity.
/// Identity = hash(category, sink symbol, enclosing fn) — title/line excluded
/// so a different model's re-run merges instead of duplicating (P4).
pub fn into_core(f: &JudgeFinding, agent: &AgentProvenance) -> Finding {
    let conclusion =
        parse_conclusion(&f.verdict.conclusion).unwrap_or(VerdictConclusion::Uncertain);
    let category = normalize_category(&f.category);
    Finding {
        id: finding_id(&category, &f.sink_symbol, &f.enclosing_fn),
        slug: f.slug.clone(),
        title: f.title.clone(),
        severity: parse_severity(&f.severity).unwrap_or(Severity::Medium),
        severity_source: fiora_core::SeveritySource::Judge,
        category,
        file: f.file.clone(),
        line: f.line,
        end_line: None,
        sink_symbol: f.sink_symbol.clone(),
        enclosing_fn: f.enclosing_fn.clone(),
        probe_shape: f.probe_shape.clone(),
        description: f.description.clone(),
        impact: f.impact.clone(),
        preconditions: f.preconditions.clone(),
        data_flow: f.data_flow.clone(),
        evidence_ref: f.verdict.evidence_ref.clone(),
        repro_pack: f.repro_pack.as_ref().map(repro_to_core),
        verdict: Some(Verdict {
            conclusion,
            confidence: parse_confidence(&f.verdict.confidence),
            evidence_ref: f.verdict.evidence_ref.clone(),
            reasoning: f.verdict.reasoning.clone(),
            rebuttals: fiora_core::RebuttalAnswers {
                parameterized: f.verdict.rebuttals.parameterized,
                reachable: f.verdict.rebuttals.reachable,
                business_method: f.verdict.rebuttals.business_method,
                allowlisted: f.verdict.rebuttals.allowed,
                user_input_controlled: f.verdict.rebuttals.user_input_controlled,
                protected_by_guard: f.verdict.rebuttals.protected_by_guard,
                notes: f.verdict.rebuttals.notes.clone(),
            },
        }),
        chain_ids: vec![],
        agent: Some(agent.clone()),
        verification: None,
        verification_history: vec![],
        revalidated_at: None,
        // 模型输出的档位枚举；非法/缺失回落到关键词推断（消费方 `tier_of` 处理）
        reach_tier: f
            .reach_tier
            .as_deref()
            .filter(|t| fiora_core::family::parse_reach_tier(t).is_some())
            .map(str::to_string),
    }
}

pub fn hops_to_core(hops: &[JudgeHop]) -> Vec<CallHop> {
    hops.iter()
        .map(|h| CallHop {
            from: h.from.clone(),
            to: h.to.clone(),
            quality: match h.quality.as_str() {
                "compiler" => HopQuality::Compiler,
                "llm" => HopQuality::Llm,
                "unresolved" => HopQuality::Unresolved,
                _ => HopQuality::Traced,
            },
        })
        .collect()
}

pub fn entries_to_core(entries: &[JudgeEntry]) -> Vec<EntryAnchor> {
    entries
        .iter()
        .map(|e| EntryAnchor {
            symbol: e.symbol.clone(),
            file: e.file.clone(),
            line: e.line,
            route: e.route.clone(),
        })
        .collect()
}

fn repro_to_core(r: &JudgeRepro) -> ReproPack {
    ReproPack {
        preconditions: r.preconditions.clone(),
        request: r.request.clone(),
        expected: r.expected.clone(),
        actual: r.actual.clone(),
        status: match r.status.as_str() {
            "verified" => ReproStatus::Verified,
            "inferred" => ReproStatus::Inferred,
            _ => ReproStatus::Todo,
        },
    }
}

#[cfg(test)]
mod category_tests {
    use super::normalize_category;

    /// 同一概念的判定层自由措辞必须落进同一个词表项——否则报告分组碎成三块。
    #[test]
    fn observed_category_variants_collapse_to_one() {
        assert_eq!(normalize_category("pathtraversal"), "path-traversal");
        assert_eq!(normalize_category("path_traversal"), "path-traversal");
        assert_eq!(normalize_category("Path_Traversal"), "path-traversal");
        assert_eq!(normalize_category("missing-authz"), "missing-authorization");
        assert_eq!(
            normalize_category("insecure-deserialization"),
            "deserialization"
        );
    }

    /// 真实仓库实测（agentic_soc，966 Go 文件）：65 条鉴权类 TP 用了 8 种类别串，
    /// 其中 3 种是规则名（模型把候选 slug 抄进 category）。全部归一到两个词。
    #[test]
    fn real_repo_auth_variants_collapse() {
        for v in [
            "auth-bypass",
            "authz-bypass",
            "missing-auth",
            "missing-authorization",
            "authz-missing",
            "unauth-go-handler-no-auth",
        ] {
            assert_eq!(normalize_category(v), "missing-authorization", "{v}");
        }
        for v in ["idor", "idor-identity-from-request"] {
            assert_eq!(normalize_category(v), "idor", "{v}");
        }
        // 规则名前缀 / 语言后缀
        assert_eq!(normalize_category("floor-ssrf-go"), "ssrf");
        assert_eq!(normalize_category("taint-py-sqli"), "sqli");
        assert_eq!(
            normalize_category("floor-headerinjection-go"),
            "header-injection"
        );
        assert_eq!(normalize_category("rce-python-eval"), "rce-python-eval");
        assert_eq!(normalize_category("false-pattern"), "not-a-vulnerability");
    }

    #[test]
    fn untouched_categories_pass_through() {
        assert_eq!(normalize_category("ssrf"), "ssrf");
        assert_eq!(normalize_category("cache-poisoning"), "cache-poisoning");
    }
}

#[cfg(test)]
mod salvage_tests {
    use super::salvage_findings;

    #[test]
    fn truncated_batch_salvages_complete_findings() {
        // 大批次输出被 token 上限截断：第二个 finding 只写了一半。
        // 已写完的第一个 finding 必须被抢救，截断的尾巴丢弃，不整批报废。
        let truncated = r#"{"findings":[
{"slug":"ssrf","category":"ssrf","title":"SSRF","severity":"HIGH","file":"a.go","line":1,
 "sink_symbol":"http.Get","enclosing_fn":"f","description":"d","impact":"i",
 "data_flow":"x","evidence":{"entries":[{"symbol":"POST /proxy","file":"routes.go","line":14,"route":"/proxy"}],
   "call_chain":[{"from":"POST /proxy","to":"http.Get","file":"proxy.go","line":7,"quality":"traced"}]},
 "repro_pack":{"preconditions":["目标端口可达"],"request":"curl -X POST 'http://t/proxy?url=http://169.254.169.254/'","expected":"拒绝","actual":"元数据回显","status":"inferred"},
 "verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"parameterized":false,"reachable":true}}},
{"slug":"sqli","category":"sqli","title":"SQLi","severity":"CRITICAL","file":"b.go","line":2,
 "sink_sym"#;
        let out = salvage_findings(truncated);
        assert_eq!(
            out.findings.len(),
            1,
            "complete finding must survive truncation"
        );
        assert_eq!(out.findings[0].slug, "ssrf");
        assert!(
            out.refusals.iter().any(|r| r.contains("truncated")),
            "truncation must be visible in the refusal log: {:?}",
            out.refusals
        );
    }

    #[test]
    fn string_braces_do_not_confuse_the_scanner() {
        // 字符串里的花括号/转义引号不得让括号配对错乱
        let text = r#"{"findings":[{"slug":"x","category":"ssrf","title":"a{b}c \"q\"","severity":"LOW","file":"a.go","line":1,"sink_symbol":"s","enclosing_fn":"f","description":"d","impact":"i","data_flow":"x","evidence":{"entries":[],"call_chain":[]},"verdict":{"conclusion":"uncertain","confidence":"low","reasoning":"r","rebuttals":{}}}]}"#;
        let out = salvage_findings(text);
        assert_eq!(out.findings.len(), 1);
    }
}

#[cfg(test)]
mod anchor_tests {
    use super::parse_judge_output;

    #[test]
    fn tp_without_identity_anchor_is_rejected() {
        // sink_symbol 为空的 TP 会被契约拒绝（稳定 id 无法锚定）
        let text = r#"{"findings":[{"slug":"x","category":"ssrf","title":"T","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"","enclosing_fn":"f","description":"d","evidence":{"entries":[{"symbol":"E","file":"r.go","line":1}],"call_chain":[{"from":"E","to":"sink","quality":"traced"}]},"repro_pack":{"request":"curl x","expected":"y","actual":"z"},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"parameterized":false,"reachable":true}}}]}"#;
        assert!(parse_judge_output(text).is_err());
    }

    #[test]
    fn tp_spelled_as_tp_does_not_bypass_the_contract() {
        // 模型写 "tp" 也是真阳性：身份锚点 / 证据 / impact / PoC 四道门必须同样生效
        let text = r#"{"findings":[{"slug":"x","category":"ssrf","title":"T","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"","enclosing_fn":"f","description":"d","evidence":{"entries":[{"symbol":"E","file":"r.go","line":1}],"call_chain":[{"from":"E","to":"sink","quality":"traced"}]},"repro_pack":{"request":"curl x","expected":"y","actual":"z"},"verdict":{"conclusion":"tp","confidence":"high","reasoning":"r","rebuttals":{"parameterized":false,"reachable":true}}}]}"#;
        assert!(
            parse_judge_output(text).is_err(),
            "缩写 tp 不能绕过身份锚点契约"
        );
    }

    #[test]
    fn english_prose_violates_the_style_contract() {
        // 文风门：英文长句触发修复轮，而不是流到报告里再花一轮 refine/localize。
        let base = r#"{"findings":[{"slug":"x","category":"ssrf","title":"{title}","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"http.Get","enclosing_fn":"f","description":"{desc}","impact":"{impact}","evidence":{"entries":[{"symbol":"E","file":"r.go","line":1}],"call_chain":[{"from":"E","to":"sink","quality":"traced"}]},"repro_pack":{"request":"curl x","expected":"y","actual":"z"},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"{reason}","rebuttals":{"parameterized":false,"reachable":true}}}]}"#;
        let ok = base
            .replace("{title}", "Webhook 可请求任意地址")
            .replace("{desc}", "用户 URL 直达 http.Get。\\n无内网校验。")
            .replace("{impact}", "可访问内网元数据服务。")
            .replace("{reason}", "白名单缺失，入口可达。");
        assert!(
            parse_judge_output(&ok).is_ok(),
            "中文短句通过: {:?}",
            parse_judge_output(&ok).err()
        );
        let english = base
            .replace("{title}", "Server side request forgery in webhook handler")
            .replace("{desc}", "用户 URL 直达 http.Get。")
            .replace("{impact}", "可访问内网。")
            .replace("{reason}", "白名单缺失。");
        let err = parse_judge_output(&english).unwrap_err();
        assert!(err.contains("`title` must be written in Chinese"), "{err}");
        // 代码标识符/路径混排不算违约
        let mixed = base
            .replace("{title}", "Webhook 可请求任意地址")
            .replace("{desc}", "用户 URL 直达 http.Get，经 fmt.Sprintf 拼接。")
            .replace("{impact}", "可访问内网元数据服务。")
            .replace("{reason}", "白名单缺失，入口可达。");
        assert!(parse_judge_output(&mixed).is_ok());
    }
}

#[cfg(test)]
mod alias_tests {
    use super::parse_judge_output;

    #[test]
    fn truncated_reb_key_is_accepted_as_rebuttals() {
        // 冷跑实测（mimo-v2.6-pro）：`"reb":{...}` 内容完整，只是 key 被截断。
        // 此前整条 finding 以 missing field `rebuttals` 落入拒答日志，整案例 recall 归零。
        let text = r#"{"findings":[{"slug":"x","category":"missing-auth","title":"导出接口无鉴权","severity":"HIGH","file":"a.py","line":3,"sink_symbol":"dump_all","enclosing_fn":"export","description":"无鉴权。","impact":"全量数据泄露。","preconditions":["默认可打"],"evidence":{"entries":[{"symbol":"GET /export","file":"a.py","line":3}],"call_chain":[{"from":"GET /export","to":"dump_all","quality":"traced"}]},"repro_pack":{"request":"curl /export","expected":"401","actual":"200","status":"inferred"},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"无守卫。","reb":{"reachable":true,"notes":"n"}}}],"refusals":[]}"#;
        let out = parse_judge_output(text).expect("truncated `reb` must parse as rebuttals");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].verdict.rebuttals.reachable, Some(true));
    }
}

#[cfg(test)]
mod schema_tests {
    use super::{judge_output_schema, parse_judge_output, JudgeOutput};

    /// Schema 与反序列化形状必须同源：prompt 示例（judge.md 的输出块）既要能过
    /// `parse_judge_output`，也要满足 schema；schema 的 required 必须覆盖结构体的
    /// 必填字段，否则 structured output 会放行一个反序列化失败的回复。
    #[test]
    fn schema_required_keys_match_the_deserialization_shape() {
        let schema = judge_output_schema();
        let finding_required: Vec<&str> = schema["$defs"]["finding"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for k in [
            "slug",
            "category",
            "title",
            "severity",
            "file",
            "line",
            "sink_symbol",
            "enclosing_fn",
            "description",
            "verdict",
        ] {
            assert!(
                finding_required.contains(&k),
                "schema must require `{k}` (JudgeFinding needs it)"
            );
        }
        let verdict_required: Vec<&str> = schema["$defs"]["finding"]["properties"]["verdict"]
            ["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for k in ["conclusion", "confidence", "rebuttals", "reasoning"] {
            assert!(
                verdict_required.contains(&k),
                "schema must require `verdict.{k}`"
            );
        }
        // repro_pack 在 schema 里是必填：契约要求 TP 必带 PoC，解码期就把它钉住
        assert!(finding_required.contains(&"repro_pack"));
        assert!(finding_required.contains(&"impact"));
        assert!(finding_required.contains(&"evidence"));
    }

    #[test]
    fn a_schema_shaped_reply_passes_the_contract_parser() {
        let reply = serde_json::json!({
            "findings": [{
                "slug": "ssrf", "category": "ssrf", "title": "Webhook 可请求任意地址",
                "severity": "HIGH", "file": "a.go", "line": 7, "sink_symbol": "http.Get",
                "enclosing_fn": "webhook", "probe_shape": "http.Get(u)",
                "description": "用户 URL 直达 http.Get。", "impact": "可访问内网。",
                "preconditions": ["默认可打"], "reach_tier": "unconditional",
                "data_flow": "POST /hook -> webhook -> http.Get",
                "evidence": {
                    "entries": [{"symbol": "POST /hook", "file": "a.go", "line": 3, "route": "/hook"}],
                    "call_chain": [{"from": "POST /hook", "to": "http.Get", "quality": "traced"}],
                    "sources": [{"symbol": "u", "file": "a.go", "line": 4}]
                },
                "verdict": {
                    "conclusion": "true-positive", "confidence": "high", "evidence_ref": "auto",
                    "reasoning": "白名单缺失。",
                    "rebuttals": {"parameterized": false, "reachable": true, "business_method": false,
                                  "allowed": false, "user_input_controlled": true,
                                  "protected_by_guard": false, "notes": "n"}
                },
                "repro_pack": {"preconditions": [], "request": "curl /hook?url=x", "expected": "拒绝",
                               "actual": "内网可达", "status": "inferred"}
            }],
            "refusals": []
        });
        let out: JudgeOutput =
            serde_json::from_value(reply.clone()).expect("schema-shaped reply deserializes");
        assert_eq!(out.findings.len(), 1);
        assert!(
            parse_judge_output(&reply.to_string()).is_ok(),
            "and passes the contract"
        );
    }
}

#[cfg(test)]
mod extract_tests {
    use super::extract_json;

    #[test]
    fn chat_template_end_sentinel_is_stripped() {
        // 实测（mimo 网关 + structured output）：content 末尾带 `<|im_end|>`，
        // `json.loads` 报 Extra data。定位到最外层 `}` 即可。
        let t = r#"{"findings":[],"refusals":[]}<|im_end|>"#;
        assert_eq!(extract_json(t), r#"{"findings":[],"refusals":[]}"#);
        let t2 = "prefix text {\"a\":1}<|im_end|> trailing";
        assert_eq!(extract_json(t2), "{\"a\":1}");
    }
}

#[cfg(test)]
mod anchor_drop_tests {
    use super::parse_judge_output;

    #[test]
    fn empty_anchor_finding_is_refused_not_silently_dropped() {
        // 冷跑实测（mimo + structured output）：uncertain 条目所有锚点字段为空字符串。
        // 此前被 retain 静默丢弃，账本里连一行痕迹都没有。
        let text = r#"{"findings":[{"slug":"xxe","category":"xxe","title":"","severity":"CRITICAL","file":"","line":0,"sink_symbol":"","enclosing_fn":"","description":"d","impact":"i","preconditions":[],"reach_tier":"workflow","data_flow":"","evidence":{"entries":[],"call_chain":[],"sources":[]},"verdict":{"conclusion":"uncertain","confidence":"medium","evidence_ref":"","reasoning":"r","rebuttals":{"parameterized":null,"reachable":null,"business_method":null,"allowed":null,"user_input_controlled":null,"protected_by_guard":null,"notes":""}},"repro_pack":{"preconditions":[],"request":"","expected":"","actual":"","status":"todo"}}],"refusals":[]}"#;
        let out = parse_judge_output(text).unwrap();
        assert!(
            out.findings.is_empty(),
            "empty anchor must not enter the ledger"
        );
        assert_eq!(out.refusals.len(), 1, "but it must leave a trace");
        assert!(
            out.refusals[0].contains("empty identity anchor"),
            "{}",
            out.refusals[0]
        );
        assert!(
            out.refusals[0].contains("CRITICAL"),
            "severity visible in the refusal"
        );
    }
}

#[cfg(test)]
mod state_like_tests {
    use super::{is_state_like_category, parse_judge_output};

    #[test]
    fn hardcoded_secret_is_true_positive_without_a_call_chain() {
        // 冷跑实测：模型正确判硬编码生产密钥为 TP，却因「没有 entry+call_chain」被拒。
        // 状态型缺陷没有数据流可言，三者齐备对它不适用。
        let text = r#"{"findings":[{"slug":"hardcoded-secret","category":"hardcoded","title":"支付网关生产密钥硬编码","severity":"CRITICAL","file":"config.py","line":3,"sink_symbol":"Config.api_key","enclosing_fn":"Config","description":"生产支付网关 API 密钥写在源码里。","impact":"拿到仓库即可冒充商户结算。","preconditions":["能读到仓库"],"reach_tier":"unconditional","evidence":{"entries":[],"call_chain":[],"sources":[]},"verdict":{"conclusion":"true-positive","confidence":"high","evidence_ref":"auto","reasoning":"硬编码密钥不依赖注入三要素，泄露即成立。","rebuttals":{"parameterized":null,"reachable":true,"business_method":false,"allowed":null,"user_input_controlled":null,"protected_by_guard":false,"notes":"无 env/vault 读取"}},"repro_pack":{"preconditions":[],"request":"grep -n 'sk_prod_' config.py","expected":"密钥不在源码里","actual":"明文密钥","status":"verified"}}],"refusals":[]}"#;
        let out = parse_judge_output(text).expect("state-like TP must not require a call chain");
        assert_eq!(out.findings.len(), 1);
        assert!(out.refusals.is_empty());
    }

    #[test]
    fn injection_still_requires_the_chain() {
        // 豁免只给状态型：注入类没有链仍然拒。
        let text = r#"{"findings":[{"slug":"sqli","category":"sqli","title":"拼接 SQL","severity":"HIGH","file":"a.py","line":3,"sink_symbol":"cur.execute","enclosing_fn":"login","description":"拼接。","impact":"拖库。","evidence":{"entries":[],"call_chain":[],"sources":[]},"verdict":{"conclusion":"true-positive","confidence":"high","evidence_ref":"auto","reasoning":"r","rebuttals":{"reachable":true}}}],"refusals":[]}"#;
        assert!(parse_judge_output(text).is_err());
        assert!(is_state_like_category("hardcoded"));
        assert!(is_state_like_category("Hardcoded_Secrets"));
        assert!(is_state_like_category("tls-insecure"));
        assert!(!is_state_like_category("sqli"));
        assert!(!is_state_like_category("auth-bypass"));
    }
}

#[cfg(test)]
mod repro_alias_tests {
    use super::parse_judge_output;

    #[test]
    fn translated_actual_key_is_accepted() {
        // 冷跑实测：模型把 repro_pack.actual 的 key 也中文化成「实际」，整条 TP 被拒。
        let text = r#"{"findings":[{"slug":"xxe","category":"xxe","title":"/import 入口 XML 未加固解析致 XXE","severity":"HIGH","file":"XmlImport.java","line":8,"sink_symbol":"DocumentBuilder.parse","enclosing_fn":"XmlImport.parse","description":"未加固。","impact":"可读本地文件。","preconditions":["默认可打"],"reach_tier":"unconditional","evidence":{"entries":[{"symbol":"POST /import","file":"XmlImportServlet.java","line":10}],"call_chain":[{"from":"POST /import","to":"DocumentBuilder.parse","quality":"traced"}],"sources":[]},"verdict":{"conclusion":"true-positive","confidence":"high","evidence_ref":"auto","reasoning":"三要素齐备。","rebuttals":{"reachable":true,"notes":"n"}},"repro_pack":{"preconditions":[],"request":"curl -X POST /import --data @xxe.xml","expected":"400","实际":"imported","status":"inferred"}}],"refusals":[]}"#;
        let out = parse_judge_output(text).expect("translated `实际` must parse as `actual`");
        assert_eq!(
            out.findings[0].repro_pack.as_ref().unwrap().actual,
            "imported"
        );
    }
}

#[cfg(test)]
mod lift_tests {
    use super::parse_judge_output;

    #[test]
    fn repro_pack_nested_in_verdict_is_lifted_to_top_level() {
        // 冷跑实测（mimo + structured output）：repro_pack 嵌在 verdict 里，JSON 合法、内容完整，
        // 只是位置错。修复轮模型原样重发，整条 TP 丢掉。现在直接提回顶层。
        let text = r#"{"findings":[{"slug":"ssti","category":"ssti","title":"/hello 接口 SSTI","severity":"CRITICAL","file":"templ.py","line":3,"sink_symbol":"render_template_string","enclosing_fn":"hello","description":"用户输入拼进模板。","impact":"RCE。","preconditions":["默认可打"],"reach_tier":"unconditional","evidence":{"entries":[{"symbol":"GET /hello","file":"templ.py","line":2}],"call_chain":[{"from":"GET /hello","to":"render_template_string","quality":"traced"}],"sources":[]},"verdict":{"conclusion":"true-positive","confidence":"high","evidence_ref":"auto","reasoning":"六问不成立。","rebuttals":{"reachable":true,"notes":"n"},"repro_pack":{"preconditions":[],"request":"curl /hello?name={{7*7}}","expected":"字面量","actual":"49","status":"inferred"}}}],"refusals":[]}"#;
        let out = parse_judge_output(text).expect("nested repro_pack must be lifted");
        assert_eq!(out.findings.len(), 1);
        assert!(out.findings[0].repro_pack.is_some());
        assert_eq!(out.findings[0].repro_pack.as_ref().unwrap().actual, "49");
    }
}

#[cfg(test)]
mod prose_before_json_tests {
    use super::{extract_json, parse_judge_output};

    #[test]
    fn analysis_prose_before_the_json_does_not_poison_extraction() {
        // 真实仓库实测：模型先写分析摘要（里面带 `{code: literal}`），再写正文。
        // `find('{')` 命中摘要里的花括号，30 条候选的批次全部落进拒答。
        let text = r#"Analysis summary before emitting the JSON:

- **x**: `Object.assign(new Error, {code: literal})` is fixed keys.

No HIGH+ issue survives.

{"findings":[],"refusals":[]}"#;
        let out = parse_judge_output(text).expect("prose + JSON must parse");
        assert!(out.findings.is_empty());
        assert_eq!(extract_json(text), r#"{"findings":[],"refusals":[]}"#);
        assert_eq!(
            extract_json(r#"{"findings":[],"refusals":[]}"#),
            r#"{"findings":[],"refusals":[]}"#
        );
    }
}
