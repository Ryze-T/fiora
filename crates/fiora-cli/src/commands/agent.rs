//! `fiora agent` 命令组的共享支撑：模型运行时装配、账本收集、已覆盖文件集，
//! 以及 refine / enrich / localize 共用的批次改写回路。
//! 命令实现按职责拆在：`explore.rs` / `draft_rules.rs` / `rewrite.rs` / `profile.rs`。

use std::path::Path;

use fiora_core::Ledger;
use fiora_processor::{PiRunner, ThinkingLevel};

// ---------- helpers ----------

/// 改写类命令的共享批次回路：collect（调用方）→ chunk → 会话（容错回路）→
/// 逐条 apply 回写。refine / enrich / localize 三命令共用的单一实现。
pub(crate) struct RewritePass<'a, P, A> {
    pub(crate) name: &'a str,
    pub(crate) thinking: ThinkingLevel,
    pub(crate) chunk_size: usize,
    pub(crate) prompt_of: P,
    pub(crate) apply: A,
}

pub(crate) fn batch_rewrite(
    root: &Path,
    runner: &PiRunner,
    model: &Option<String>,
    items: Vec<serde_json::Value>,
    pass: RewritePass<
        impl Fn(&str) -> String,
        impl Fn(&Ledger, &serde_json::Value) -> Result<bool, String>,
    >,
) -> Result<usize, String> {
    println!("{}: {} finding(s) to process", pass.name, items.len());
    let ledger = Ledger::open(root.join(".fiora")).map_err(|e| format!("ledger: {e}"))?;
    let mut updated = 0usize;
    for chunk in items.chunks(pass.chunk_size) {
        let req = fiora_processor::PiRequest::simple(
            pass.name,
            (pass.prompt_of)(&serde_json::to_string(chunk).unwrap()),
            model.clone(),
            pass.thinking,
            Some(root.join(".fiora").join("sessions")),
        );
        let out: Vec<serde_json::Value> =
            fiora_processor::run_json_with_repair(runner, root, &req)?;
        for item in &out {
            if (pass.apply)(&ledger, item)? {
                updated += 1;
            }
        }
    }
    Ok(updated)
}

/// 账本收集起点：全部 finding 的（id, Finding）对，按 id 升序。
pub(crate) fn all_findings(root: &Path) -> Result<Vec<fiora_core::Finding>, String> {
    let ledger = Ledger::open(root.join(".fiora")).map_err(|e| format!("ledger: {e}"))?;
    crate::support::findings(&ledger)
}

pub(crate) fn resolve_runner(base: &Path, model: Option<&str>) -> Result<PiRunner, String> {
    crate::support::model_runner(base, model)
}

pub(crate) fn str_field<'a>(item: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    item.get(key).and_then(|v| v.as_str())
}

/// 已覆盖文件集 = 账本里已有候选的文件（HashSet：explore/gen_rules 都按源文件
/// 逐个探测，Vec.contains 是 O(n²)，大仓下这里是热点）。
pub(crate) fn covered_files(root: &Path) -> Result<std::collections::HashSet<String>, String> {
    let ledger = Ledger::open(root.join(".fiora")).map_err(|e| format!("ledger: {e}"))?;
    let mut covered = std::collections::HashSet::new();
    for rel in ledger.list_files().map_err(|e| e.to_string())? {
        if let Some(rec) = ledger.load_file(&rel).map_err(|e| e.to_string())? {
            if !rec.candidates.is_empty() {
                covered.insert(rel);
            }
        }
    }
    Ok(covered)
}
