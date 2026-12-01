//! Prompt assembly (DESIGN.md §5) — all prompts are runtime data (P8):
//! built-in defaults can be overridden or extended from `<fiora_home>/prompts/`.

use std::fs;
use std::path::Path;

/// Load a prompt override from the prompts dir; fall back to the built-in text.
pub fn load_or_default(prompts_dir: Option<&Path>, name: &str, builtin: &str) -> String {
    if let Some(dir) = prompts_dir {
        for ext in ["md", "txt"] {
            let p = dir.join(format!("{name}.{ext}"));
            if let Ok(text) = fs::read_to_string(&p) {
                return text;
            }
        }
    }
    builtin.to_string()
}

/// Channel B semantic self-mining prompt (DESIGN.md §3).
///
/// The agent explores code OUTSIDE covered paths — the rule channel already
/// swept the covered surface. Its mission: the things rules can never see
/// (semantic anomalies, suppressed alerts, auth-shaped skips, backdoors).
pub const SEMANTIC_EXPLORE_BUILTIN: &str = include_str!("../assets/prompts/semantic-explore.md");

/// Ask the agent to complete an incomplete JSON output (single repair attempt).
///
/// **必须携带原始任务**：修复请求是一个新会话，只给「投诉+旧回复」会让 agent
/// 无上下文返回 `[]`，静默吞掉整批判定（kubeadmiral 压力测试实证）。
pub fn json_repair_prompt(original_task: &str, bad: &str) -> String {
    // 只说「不是合法 JSON」时模型会原样重发同一份错位输出，一次修复机会白扔。
    // 解析器原话（出错行列 + 原因）能指出到底哪个字符坏了，这里就地取。
    let slice = crate::verdict::extract_json(bad);
    let parser_says = serde_json::from_str::<serde_json::Value>(slice)
        .err()
        .map(|e| {
            let mut msg = format!(
                "The parser rejected it with:\n{e}\n\nThat message names the exact place \
             it stopped — an unbalanced brace, a stray comma, or an unescaped quote \
             inside a string. Fix that spot.\n"
            );
            // 最常见的错位是确定的：`verdict` 没闭合就写了 `repro_pack`（`},"repro_pack":{`
            // 处少一个 `}`）。解析器原话只说「expected ',' or '}'」，模型据此重发还是错的
            // （冷跑实测：修复轮 6/10 仍坏）。把**具体位置**指出来，修复才有靶子。
            if let Some(at) = crate::verdict::missing_brace_before_repro(slice) {
                msg.push_str(&format!(
                "Specifically: at character {at}, right before `\"repro_pack\"`, the `verdict` \
                 object is not closed. You wrote `}}`,\"repro_pack\"` but it must be \
                 `}},\"repro_pack\"` — one more `}}`. Check every finding for the same mistake.\n"
            ));
            }
            msg
        });
    let parser_says = parser_says.unwrap_or_else(|| {
        "It parsed as JSON but matched none of the accepted shapes — check the object \
         keys against the schema above.\n"
            .to_string()
    });
    format!(
        "{original_task}\n\n---\nYour previous reply was not usable. {parser_says}\n\
         This is a FORMAT repair, not a re-investigation: do NOT call tools, do NOT re-read \
         files, do NOT drop or downgrade findings — the code was already read and the analysis \
         stands. Your only job is to re-emit the SAME findings with the SAME conclusions as \
         valid JSON. Returning an empty `findings` array or a refusal here is a failure, not a \
         fix. Brace discipline: `verdict` and \
         `repro_pack` are siblings inside each finding — after `\"notes\":\"...\"}}` (closes \
         rebuttals + verdict) write `,\"repro_pack\":{{`; before the next finding close both \
         `repro_pack` and the finding (`\"status\":\"inferred\"}}`). Count braces before replying.\n\
         Reply with ONLY the JSON value matching the schema requested in the task above — one \
         value, no fences, no commentary.\n\nPrevious reply:\n{}",
        bad.chars().take(4000).collect::<String>()
    )
}

/// 契约修复提示：上一次回复是**合法 JSON**，但违反判定契约（真阳性缺 impact /
/// 缺 PoC / 身份锚点为空 / rebuttal 未确认…）。与「不是 JSON」的修复不同，这里必须
/// 把具体违规点喂回去，否则模型会原样重发同一份输出。
pub fn contract_repair_prompt(original_task: &str, violation: &str, bad: &str) -> String {
    // 冷跑实测（mimo-v2.6-pro）：缺 `repro_pack` 的修复轮里，模型把 repro_pack 塞进了
    // `verdict` 对象内部（与 rebuttals 同级），JSON 合法但顶层仍缺字段，再次被拒。
    // 修复提示必须把**层级**说死：repro_pack 是 finding 的顶层 key，与 verdict 平级。
    let misplaced = bad.contains("\"repro_pack\"") && {
        // 顶层没有 repro_pack：每个 `"repro_pack"` 之前最近的未闭合对象不是 finding
        crate::verdict::repro_pack_nested_in_verdict(bad)
    };
    let placement = if misplaced {
        "PLACEMENT: in your previous reply `repro_pack` was nested INSIDE the `verdict` object. \
         That is wrong. `repro_pack` is a TOP-LEVEL key of each finding, a SIBLING of `verdict` \
         (same level as `slug`, `impact`, `evidence`). Move it out: close `verdict` first, then \
         write `\"repro_pack\":{...}`.\n"
    } else {
        ""
    };
    format!(
        "{original_task}\n\n---\nYour previous reply WAS valid JSON but violated the audit \
         contract:\n{violation}\n\n{placement}\
         Re-emit the SAME findings with the same conclusions, fixing only what the violation \
         names. Do NOT re-investigate, do NOT call tools, do NOT drop findings: the code has \
         already been read in the previous turn and the previous reply is reproduced below — \
         your only job is to fix the named defect in its JSON. Returning an empty \
         `findings` array here is a refusal, not a fix. Every `true-positive` must carry: a non-empty `impact` (concrete consequence + \
         why the severity holds), a `repro_pack` whose `request`/`expected`/`actual` are filled, \
         a non-empty `sink_symbol` and `enclosing_fn`, `evidence.entries` plus \
         `evidence.call_chain` with every hop `\"quality\":\"traced\"`, and \
         `verdict.rebuttals.reachable: true`. If a finding cannot honestly satisfy that, lower \
         its conclusion to `uncertain` instead of leaving fields empty. Reply with ONLY the \
         JSON value, no fences, no commentary.\n\nPrevious reply:\n{}",
        bad.chars().take(6000).collect::<String>()
    )
}

/// 狩猎规划（plan/execute 分离）：一次会话产出全仓假设清单——
/// 执行会话按假设分工，广度可控、深度可并行、假设可复用。
pub fn hunt_plan_prompt(
    tech: &[String],
    surface_summary: &str,
    uncovered: &[String],
    hunt_memo: Option<&str>,
) -> String {
    hunt_plan_prompt_with(tech, surface_summary, uncovered, hunt_memo, None)
}

/// 同 [`hunt_plan_prompt`]，`prompts_dir` 有值时技术栈 playbook 读用户覆盖。
pub fn hunt_plan_prompt_with(
    tech: &[String],
    surface_summary: &str,
    uncovered: &[String],
    hunt_memo: Option<&str>,
    prompts_dir: Option<&Path>,
) -> String {
    format!(
        include_str!("../assets/prompts/hunt-plan.md"),
        highlights = with_memo(&tech_highlights_from(tech, prompts_dir), hunt_memo),
        surface = if surface_summary.trim().is_empty() {
            "(none provided — hypothesize from the file list)"
        } else {
            surface_summary
        },
        files = uncovered
            .iter()
            .take(300)
            .map(|m| format!("- {m}\n"))
            .collect::<String>(),
    )
}

/// Per-tech threat highlights (DESIGN.md §5): injected when the tech stack is
/// detected. This is the distilled framework trap knowledge.
/// 把模型画像块接到 highlights 尾部（无画像 = 原样）。
pub fn with_memo(base: &str, hunt_memo: Option<&str>) -> String {
    match hunt_memo {
        Some(m) if !m.trim().is_empty() => format!("{base}\n{m}\n"),
        _ => base.to_string(),
    }
}

/// Per-tech threat highlights (DESIGN.md §5): injected when the tech stack is
/// detected. 这是蒸馏过的框架陷阱知识，**运行时数据**（P8）：每个 tag 一个
/// `assets/tech/<tag>.md`，同 tag 的别名共用一份；用户可用 `~/.fiora/prompts/tech/<tag>.md`
/// 覆盖或新增（改数据不重编译）。
pub fn tech_highlights(tags: &[String]) -> String {
    tech_highlights_from(tags, None)
}

/// `prompts_dir` 有值时优先读 `<prompts_dir>/tech/<tag>.md`（用户覆盖/新增），
/// 否则用内置文本。未知 tag 且无用户文件 = 不注入。
pub fn tech_highlights_from(tags: &[String], prompts_dir: Option<&Path>) -> String {
    let mut out = String::new();
    let mut seen = std::collections::BTreeSet::new();
    for t in tags {
        if !seen.insert(t.clone()) {
            continue;
        }
        let builtin = TECH_PLAYBOOKS
            .iter()
            .find(|(k, _)| *k == t.as_str())
            .map(|(_, s)| *s);
        let text = match prompts_dir {
            Some(dir) => load_or_default(Some(&dir.join("tech")), t, builtin.unwrap_or("")),
            None => builtin.unwrap_or("").to_string(),
        };
        if text.trim().is_empty() {
            continue;
        }
        out.push_str(&format!("\n### {}\n", tech_title(t)));
        out.push_str(text.trim());
        out.push('\n');
    }
    out
}

fn tech_title(tag: &str) -> &str {
    TECH_TITLES
        .iter()
        .find(|(k, _)| *k == tag)
        .map(|(_, t)| *t)
        .unwrap_or(tag)
}

/// 内置 playbook：tag → 文本（`include_str!` 内联，与用户覆盖同一格式）。
const TECH_PLAYBOOKS: &[(&str, &str)] = &[
    ("nextjs", include_str!("../assets/tech/nextjs.md")),
    ("express", include_str!("../assets/tech/express.md")),
    ("gin", include_str!("../assets/tech/gin.md")),
    ("django", include_str!("../assets/tech/django.md")),
    ("kubernetes", include_str!("../assets/tech/kubernetes.md")),
    (
        "serialization",
        include_str!("../assets/tech/serialization.md"),
    ),
    ("jwt", include_str!("../assets/tech/jwt.md")),
    ("kafka", include_str!("../assets/tech/kafka.md")),
    ("cloudsdk", include_str!("../assets/tech/cloudsdk.md")),
    ("grpc", include_str!("../assets/tech/grpc.md")),
    ("xml", include_str!("../assets/tech/xml.md")),
    ("spring", include_str!("../assets/tech/spring.md")),
];

/// tag → 小节标题（别名共用同一标题）。
const TECH_TITLES: &[(&str, &str)] = &[
    ("nextjs", "Next.js"),
    ("express", "Node frameworks"),
    ("koa", "Node frameworks"),
    ("hono", "Node frameworks"),
    ("fastify", "Node frameworks"),
    ("gin", "Go HTTP frameworks"),
    ("echo", "Go HTTP frameworks"),
    ("fiber", "Go HTTP frameworks"),
    ("chi", "Go HTTP frameworks"),
    ("gorilla", "Go HTTP frameworks"),
    ("django", "Python frameworks"),
    ("flask", "Python frameworks"),
    ("fastapi", "Python frameworks"),
    ("tornado", "Python frameworks"),
    ("starlette", "Python frameworks"),
    ("kubernetes", "Kubernetes 控制面/多集群"),
    ("serialization", "序列化/编解码"),
    ("protobuf", "序列化/编解码"),
    ("jwt", "认证/令牌框架"),
    ("kafka", "消息队列/缓存/NoSQL"),
    ("taskqueue", "消息队列/缓存/NoSQL"),
    ("redis", "消息队列/缓存/NoSQL"),
    ("mongodb", "消息队列/缓存/NoSQL"),
    ("cloudsdk", "云 SDK/对象存储"),
    ("grpc", "RPC/服务间调用"),
    ("xml", "XML 处理"),
    ("spring", "JVM frameworks"),
    ("micronaut", "JVM frameworks"),
];

/// Judge prompt — the core protocol (DESIGN.md §5). Everything the agent is
/// given here is either deterministic evidence or runtime data.
pub fn judge_prompt(
    info_md: &str,
    tech_tags: &[String],
    batch_context: &str,
    severity_scope: &str,
    hunt_memo: Option<&str>,
) -> String {
    judge_prompt_with(
        info_md,
        tech_tags,
        batch_context,
        severity_scope,
        hunt_memo,
        None,
    )
}

/// 同 [`judge_prompt`]，`prompts_dir` 有值时技术栈 playbook 读用户覆盖。
#[allow(clippy::too_many_arguments)]
pub fn judge_prompt_with(
    info_md: &str,
    tech_tags: &[String],
    batch_context: &str,
    severity_scope: &str,
    hunt_memo: Option<&str>,
    prompts_dir: Option<&Path>,
) -> String {
    // 严重度范围是唯一的资源调节阀（深度永远全量）：
    //   high —— 高危及以上全契约（impact/preconditions/repro/证据链），其余精简一行
    //   all  —— 全部全契约
    let scope_note = if severity_scope == "high" {
        "\n## Severity scope: HIGH+ ONLY\n         This audit only invests full-contract effort in HIGH and CRITICAL findings.\n         For anything you would rate MEDIUM or below (incl. non-security bugs): emit it with\n         minimal fields only — slug, category, title, severity, file, line, sink_symbol,\n         enclosing_fn, description (one line), verdict — and leave impact/preconditions/\n         repro_pack/data_flow empty. Do NOT drop them silently (every candidate reaches a\n         verdict), but do not spend tokens writing them up either.\n"
    } else {
        ""
    };
    format!(
        include_str!("../assets/prompts/judge.md"),
        highlights = with_memo(&tech_highlights_from(tech_tags, prompts_dir), hunt_memo),
        info_md = if info_md.trim().is_empty() {
            "(none)"
        } else {
            info_md
        },
        batch_context = batch_context,
        scope_note = scope_note,
    )
}

/// Revalidation prompt — adversarial second pass (DESIGN.md §5).
pub fn revalidate_prompt(finding_json: &str) -> String {
    format!(
        include_str!("../assets/prompts/revalidate.md"),
        finding_json = finding_json
    )
}

/// Triage prompt — cheap first pass over candidate text only (DESIGN.md §5).
pub fn triage_prompt(candidates_blob: &str) -> String {
    format!(
        include_str!("../assets/prompts/triage.md"),
        candidates_blob = candidates_blob
    )
}

/// Rule-drafting prompt (`fiora rules draft`): the model writes ordinary Fiora
/// Rules YAML for the uncovered entry points. Drafts go through the SAME
/// three-level registry validation as hand-written rules — there is no second
/// matcher language, and nothing is compiled from model output.
pub fn rule_draft_prompt(gaps: &str, tech: &str) -> String {
    format!(
        include_str!("../assets/prompts/rule-draft.md"),
        gaps = gaps,
        tech = tech
    )
}

/// Localization prompt: rewrite finding texts into Chinese without touching
/// identity, code or paths. Used by `fiora localize` on existing ledgers.
pub fn localize_prompt(items_json: &str) -> String {
    format!(
        include_str!("../assets/prompts/localize.md"),
        items_json = items_json
    )
}

/// Enrich prompt: backfill impact analysis + PoC (repro pack) for existing
/// findings so every finding is assessable and reproducible.
pub fn enrich_prompt(items_json: &str) -> String {
    format!(
        include_str!("../assets/prompts/enrich.md"),
        items_json = items_json
    )
}

/// Refine prompt: rewrite dense prose into short-sentence, point-form Chinese
/// so findings are scannable. Facts and conclusions unchanged.
pub fn refine_prompt(items_json: &str) -> String {
    format!(
        include_str!("../assets/prompts/refine.md"),
        items_json = items_json
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framework_tags_still_pull_their_playbooks() {
        // 画像改由模型提取后，框架级（依赖识别）playbook 仍是确定性下限。
        let tags = vec!["express".to_string()];
        let h = tech_highlights(&tags);
        assert!(h.contains("Node frameworks"), "{h}");
        let tags = vec!["spring".to_string()];
        assert!(tech_highlights(&tags).contains("JVM frameworks"));
    }

    #[test]
    fn hunt_memo_is_appended_to_highlights() {
        let memo = "### 项目画像与狩猎重点（模型提取 · 仅注意力引导，不作证据）\n- 狩猎优先级：\n  1. 权重热更接口 —— 管理面未鉴权";
        let s = with_memo(&tech_highlights(&[]), Some(memo));
        assert!(s.contains("项目画像与狩猎重点"));
        assert!(s.contains("权重热更接口"));
        // 无画像 = 原样
        assert_eq!(with_memo("x", None), "x");
    }
}
