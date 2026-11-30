//! 报告精修三命令：`refine`（短句分点）/ `enrich`（补影响 + PoC）/ `localize`（中文化）。
//! 三者共用一条批次回路：collect → chunk → 会话（容错回路）→ 逐条回写。

use std::path::Path;

use fiora_core::Ledger;
use fiora_processor::ThinkingLevel;

use super::agent::{all_findings, batch_rewrite, resolve_runner, str_field, RewritePass};

pub(crate) fn cmd_refine(root: &Path, model: Option<String>) -> Result<(), String> {
    let root = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let runner = resolve_runner(&root.join(".fiora"), model.as_deref())?;

    let items: Vec<serde_json::Value> = all_findings(&root)?
        .into_iter()
        .map(|f| {
            serde_json::json!({
                "id": f.id,
                "description": f.description,
                "impact": f.impact,
                "reasoning": f.verdict.as_ref().map(|v| v.reasoning.clone()).unwrap_or_default(),
            })
        })
        .collect();

    let updated = batch_rewrite(
        &root,
        &runner,
        &model,
        items,
        RewritePass {
            name: "refine",
            thinking: ThinkingLevel::Low,
            chunk_size: 8,
            prompt_of: fiora_processor::prompts::refine_prompt,
            apply: |ledger: &Ledger, item: &serde_json::Value| {
                let Some(id) = str_field(item, "id") else {
                    return Ok(false);
                };
                ledger
                    .rewrite_text_full(
                        id,
                        None,
                        str_field(item, "description"),
                        str_field(item, "reasoning"),
                        None,
                        str_field(item, "impact"),
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                Ok(true)
            },
        },
    )?;
    println!("refine: {updated} finding(s) refined to short-sentence points");
    Ok(())
}

pub(crate) fn cmd_enrich(root: &Path, model: Option<String>) -> Result<(), String> {
    let root = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let runner = resolve_runner(&root.join(".fiora"), model.as_deref())?;

    let items: Vec<serde_json::Value> = all_findings(&root)?
        .into_iter()
        .filter(|f| f.impact.is_none() || f.repro_pack.is_none())
        .map(|f| {
            let poc_hint = match fiora_processor::verdict::poc_kind(&f) {
                fiora_processor::verdict::PocKind::CodeExec => {
                    "触发 harness（喂恶意载荷给危险函数的最小脚本）"
                }
                fiora_processor::verdict::PocKind::Network => "curl/HTTP 请求模板",
                fiora_processor::verdict::PocKind::FileOp => "文件路径操作序列",
                fiora_processor::verdict::PocKind::Logic => "请求模板或推演步骤",
            };
            serde_json::json!({
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "poc_form_hint": poc_hint,
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "description": f.description,
                "data_flow": f.data_flow,
                "verdict": f.verdict.as_ref().map(|v| v.conclusion),
                "existing_impact": f.impact,
                "existing_repro": f.repro_pack.is_some(),
            })
        })
        .collect();

    let updated = batch_rewrite(
        &root,
        &runner,
        &model,
        items,
        RewritePass {
            name: "enrich",
            thinking: ThinkingLevel::Medium,
            chunk_size: 5,
            prompt_of: fiora_processor::prompts::enrich_prompt,
            apply: |ledger: &Ledger, item: &serde_json::Value| {
                let Some(id) = str_field(item, "id") else {
                    return Ok(false);
                };
                // tolerant repro parsing: one missing field must not kill the PoC
                let repro = item.get("repro_pack").and_then(|r| {
                    let str_or = |k: &str| -> String {
                        r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
                    };
                    let request = str_or("request");
                    if request.trim().is_empty() {
                        None // no request, no PoC — surface as missing instead of garbage
                    } else {
                        let preconditions = r
                            .get("preconditions")
                            .map(|p| match p {
                                serde_json::Value::Array(a) => a
                                    .iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect(),
                                serde_json::Value::String(s) => vec![s.clone()],
                                _ => vec![],
                            })
                            .unwrap_or_default();
                        Some(fiora_core::ReproPack {
                            preconditions,
                            request,
                            expected: str_or("expected"),
                            actual: str_or("actual"),
                            status: match str_or("status").as_str() {
                                "verified" => fiora_core::ReproStatus::Verified,
                                "todo" => fiora_core::ReproStatus::Todo,
                                _ => fiora_core::ReproStatus::Inferred,
                            },
                        })
                    }
                });
                if item.get("repro_pack").is_some() && repro.is_none() {
                    eprintln!(
                        "enrich: warning — repro for {id} unusable (no request), left as missing"
                    );
                }
                ledger
                    .rewrite_text_full(id, None, None, None, None, str_field(item, "impact"), repro)
                    .map_err(|e| e.to_string())?;
                Ok(true)
            },
        },
    )?;
    println!("enrich: {updated} finding(s) enriched with impact + PoC");
    Ok(())
}

pub(crate) fn cmd_localize(root: &Path, model: Option<String>) -> Result<(), String> {
    let root = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let runner = resolve_runner(&root.join(".fiora"), model.as_deref())?;

    let items: Vec<serde_json::Value> = all_findings(&root)?
        .into_iter()
        .map(|f| {
            serde_json::json!({
                "id": f.id,
                "title": f.title,
                "description": f.description,
                "reasoning": f.verdict.as_ref().map(|v| v.reasoning.clone()).unwrap_or_default(),
                "notes": f.verdict.as_ref().map(|v| v.rebuttals.notes.clone()).unwrap_or_default(),
            })
        })
        .collect();

    let updated = batch_rewrite(
        &root,
        &runner,
        &model,
        items,
        RewritePass {
            name: "localize",
            thinking: ThinkingLevel::Low,
            chunk_size: 12,
            prompt_of: fiora_processor::prompts::localize_prompt,
            apply: |ledger: &Ledger, item: &serde_json::Value| {
                let Some(id) = str_field(item, "id") else {
                    return Ok(false);
                };
                ledger
                    .rewrite_text(
                        id,
                        str_field(item, "title"),
                        str_field(item, "description"),
                        str_field(item, "reasoning"),
                        str_field(item, "notes"),
                    )
                    .map_err(|e| e.to_string())?;
                Ok(true)
            },
        },
    )?;
    println!("localize: {updated} finding(s) updated to Chinese");
    Ok(())
}
