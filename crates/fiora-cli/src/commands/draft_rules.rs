//! `fiora draft-rules` —— 按覆盖盲区起草 Semgrep 规则（人工复核后 `rules add`）。

use std::fs;
use std::path::Path;

use fiora_processor::ThinkingLevel;
use fiora_scanner::SurfaceEntry;

use super::agent::{covered_files, resolve_runner};

/// 生成层：把「从未产生候选的入口」交给模型起草 Semgrep 规则。
///
/// 与手写规则走**同一条**校验与执行路径（三级注册表 + 内嵌 OpenGrep）：
/// 模型只写 YAML 数据，逐条结构校验，坏规则拒收并给出原因；草稿落在
/// `.fiora/rules-draft/`，人工复核后用 `fiora rules add --project` 入账。
pub(crate) fn cmd_draft_rules(root: &Path, model: Option<String>) -> Result<(), String> {
    use fiora_scanner::RuleRegistry;

    let root = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let base = root.join(".fiora");
    let runner = resolve_runner(&root.join(".fiora"), model.as_deref())?;

    let surface: Vec<SurfaceEntry> = crate::support::surface(&base);
    let covered = covered_files(&root)?;
    let mut gaps = String::new();
    for e in surface.iter().filter(|e| !covered.contains(&e.file)) {
        gaps.push_str(&format!(
            "- {}:{} {:?} {}\n",
            e.file, e.line, e.kind, e.symbol
        ));
    }
    if gaps.is_empty() {
        println!("draft-rules: 无未覆盖入口（surface 全部已产生候选）");
        return Ok(());
    }
    let tech = fs::read_to_string(base.join("tech.json"))
        .ok()
        .map(|t| t.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let req = fiora_processor::PiRequest {
        prompt: fiora_processor::prompts::rule_draft_prompt(&gaps, &tech),
        model,
        thinking: Some(ThinkingLevel::High),
        name: Some("draft-rules".to_string()),
        session_dir: Some(base.join("sessions")),
        system_prompt: None,
        timeout: None,
        tools: None,
        json_schema: None,
        force_schema_from_start: false,
    };
    let outcome = runner.run(&root, &req).map_err(|e| e.to_string())?;
    let yaml = strip_code_fence(&outcome.text);
    if !yaml.contains("rules:") {
        return Err("模型输出不是规则 YAML（缺少 rules: 根键）".to_string());
    }

    // 与 `rules add` 同构：结构校验通过才落盘。
    let draft_dir = base.join("rules-draft");
    fs::create_dir_all(&draft_dir).map_err(|e| e.to_string())?;
    let draft = draft_dir.join("draft.yaml");
    fs::write(&draft, &yaml).map_err(|e| e.to_string())?;
    let registry = RuleRegistry::load(None, Some(&draft_dir)).map_err(|e| {
        let _ = fs::remove_file(&draft);
        format!("规则校验失败（草稿已丢弃）：{e}")
    })?;
    for r in registry.iter() {
        println!("  {} [{:?}] {}", r.spec.id, r.spec.severity, r.spec.message);
    }
    println!(
        "draft-rules: {} 条规则草稿 -> {}（复核后 `fiora rules add {} --project`）",
        registry.len(),
        draft.display(),
        draft.display()
    );
    Ok(())
}

fn strip_code_fence(text: &str) -> String {
    let t = text.trim();
    let body = match t.strip_prefix("```") {
        Some(rest) => {
            let rest = rest.split_once('\n').map(|(_, b)| b).unwrap_or(rest);
            rest.strip_suffix("```").unwrap_or(rest)
        }
        None => t,
    };
    body.trim().to_string()
}
