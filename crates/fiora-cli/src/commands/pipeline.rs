//! `fiora pipeline` 命令组（DESIGN.md §2）。

use crate::support::Repo;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use fiora_core::id;
use fiora_processor::ThinkingLevel;
use fiora_scanner::{
    detect_tech, enumerate_surface, normalize, opengrep, RuleRegistry, SurfaceEntry,
};

use crate::support::{dirs_fiora, parse_thinking};

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_run(
    root: &Path,
    profile: Option<&str>,
    model: Option<String>,
    thinking: Option<&str>,
    workers: usize,
    no_ai: bool,
    severity: &str,
    explore_override: Option<usize>,
    dry_run: bool,
) -> Result<(), String> {
    crate::support::validate_severity(severity)?;
    // 判定永远全量（每条候选都会拿到结论）；资源调节阀是 --severity（严重度范围）。
    let explore_budget = explore_override;
    // 探索固定跑 2 轮：轮 1 广扫，轮 2 沿线索深挖。
    const EXPLORE_ROUNDS: usize = 2;
    println!("== fiora run ==");
    cmd_scan(root)?;
    if dry_run {
        // 只做免费阶段 + 预算估算，不调任何模型：大仓库在第一笔消耗前知道规模。
        return dry_run_estimate(root, explore_budget, severity);
    }
    if no_ai {
        // 零模型也能出交付物：候选 → 证据骨架 → 报告。没跑判定就在报告的
        // provenance 里写清楚（账本阶段记录会自动体现）。
        println!("(ai stages skipped: scan + evidence + report)");
        cmd_evidence(root)?;
        // zero_model = true：这份报告不带模型作者，判定结论若有也来自账本旧记录
        super::report::cmd_report_with(root, None, severity, None, None, true, false)?;
        return Ok(());
    }
    // L2 项目画像（Agent Native）：模型读仓库提取画像 + 历史 CVE 模式 + 狩猎优先级，
    // 落账后供判定/探索/组合三个会话复用；已存在则沿用（--refresh 重提）。
    let base = root.join(".fiora");
    if !base.join("profile.json").exists() {
        match super::profile::cmd_profile(root, model.clone(), false) {
            Ok(()) => {}
            Err(e) => println!("profile: 画像提取失败（{e}），继续无画像跑"),
        }
    } else {
        println!("profile: 沿用既有 .fiora/profile.json（fiora profile --refresh 重提）");
    }
    // L1 通道 B 语义探索：规则面之外的 AI 自挖（预算自动，轮数固定 2 轮）
    match explore_budget {
        Some(0) => {}
        b => {
            let label = match b {
                Some(n) => format!("{n}"),
                None => "auto".to_string(),
            };
            println!("== explore (budget {label}, rounds {EXPLORE_ROUNDS}) ==");
            super::explore::cmd_explore(
                root,
                b,
                EXPLORE_ROUNDS,
                model.clone(),
                thinking.unwrap_or("high"),
                workers,
            )?;
        }
    }
    cmd_evidence(root)?;
    let model_for_compose = model.clone();
    cmd_process(
        root, profile, model, thinking, None, workers, true, None, severity,
    )?;
    // 组合狩猎（super-0day 面）：发现之间找链——观察 ≥3 条时自动触发
    {
        let ledger = fiora_core::Ledger::open(root.join(".fiora")).map_err(|e| e.to_string())?;
        let n = ledger.list_finding_ids().map_err(|e| e.to_string())?.len();
        if n >= 3 {
            println!("== compose（组合假设搜索）== ");
            if let Err(e) =
                super::compose::cmd_compose(root, model_for_compose, thinking.unwrap_or("xhigh"))
            {
                // 组合狩猎是增量阶段：失败不推翻已落账的判定，但必须留痕。
                eprintln!("compose: 组合狩猎失败（{e}），继续出报告");
            }
        }
    }
    // 验证由工作台 Agent 完成（`fiora verify record` 回填），管线不再自动 prove。
    // 报告展示范围跟随 run 的 --severity（默认 high = 只看高危及以上）。
    // run 默认带 diff：增量复跑时报告直接展示「自上一份以来的变化」。
    super::report::cmd_report(root, None, severity, None, None, true)?;
    println!("== done ==");
    Ok(())
}

/// `--dry-run`：scan 之后估算判定批次数、探索会话数与待复核发现数，不调模型。
fn dry_run_estimate(
    root: &Path,
    explore_budget: Option<usize>,
    severity: &str,
) -> Result<(), String> {
    let Repo { root, base, ledger } = Repo::open(root)?;
    let source_files = fiora_core::fsutil::list_files(
        &root,
        &["go", "py", "ts", "tsx", "js", "jsx", "java", "kt"],
    )
    .map_err(|e| e.to_string())?
    .len();
    let mut covered = 0usize;
    let mut candidates = 0usize;
    for rel in ledger.list_files().map_err(|e| e.to_string())? {
        if let Some(rec) = ledger.load_file(&rel).map_err(|e| e.to_string())? {
            if !rec.candidates.is_empty() {
                covered += 1;
            }
            candidates += rec.candidates.len();
        }
    }
    // 与 process_pending 同口径：测试文件在判定前跳过，不算进批次数
    let pending = ledger
        .pending()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|rel| !fiora_processor::is_test_file(rel))
        .count();
    let judge_batches = pending.div_ceil(5);
    let uncovered = source_files.saturating_sub(covered);
    let sweep = super::explore::sweep_sessions(uncovered);
    let explore_sessions = match explore_budget {
        Some(0) => 0,
        Some(n) => n,
        None => {
            sweep.min(super::explore::AUTO_SWEEP_CAP)
                + sweep.min(super::explore::AUTO_SWEEP_CAP).div_ceil(2).max(1)
        }
    };
    // 余量只在 auto 预算下才有意义：显式 --explore N 时用户已经自己定了规模
    let leftover = match explore_budget {
        None => uncovered.saturating_sub(
            sweep.min(super::explore::AUTO_SWEEP_CAP) * super::explore::MODULES_PER_SESSION,
        ),
        Some(n) => uncovered.saturating_sub(n * super::explore::MODULES_PER_SESSION),
    };
    let findings = crate::support::findings(&ledger)?;
    // 复核范围与 process_pending 同口径：HIGH+ 不论结论（TP 和 FP 都复核，
    // FP+HIGH 是自相矛盾的结论），uncertain 不论严重度；同 (file, sink) 只算一次
    let need_revalidate = {
        let mut sinks: std::collections::HashSet<(String, String)> = Default::default();
        findings
            .iter()
            .filter(|f| f.revalidated_at.is_none())
            .filter(|f| {
                matches!(
                    f.verdict.as_ref().map(|v| v.conclusion),
                    Some(fiora_core::VerdictConclusion::Uncertain)
                ) || f.severity.rank() >= 4
            })
            .filter(|f| sinks.insert((f.file.clone(), f.sink_symbol.clone())))
            .count()
    };
    let compose = if findings.len() >= 3 { 1 } else { 0 };

    println!("== dry run（零模型，不调任何会话）==");
    println!("source:   {source_files} 个源文件 · 规则候选 {candidates} 条（覆盖 {covered} 文件）");
    println!("judge:    {pending} 个待判文件 → {judge_batches} 个判定会话（每批 5 文件）");
    println!(
        "explore:  {explore_sessions} 个探索会话（未覆盖 {uncovered} 文件{}）",
        if leftover > 0 {
            format!("，其中 {leftover} 个超出自动预算本轮不扫")
        } else {
            String::new()
        }
    );
    println!("revalidate: {need_revalidate} 条高危/存疑发现待复核（每条 1 会话）");
    println!(
        "compose:  {compose} 个组合会话（观察 {} 条）",
        findings.len()
    );
    println!(
        "profile:  {}",
        if base.join("profile.json").exists() {
            "沿用既有画像（0 会话）"
        } else {
            "1 个画像会话"
        }
    );
    println!("severity: 展示范围 `{severity}`（判定覆盖不受影响）");
    println!("hint:     去掉 --dry-run 即按上述规模执行；收敛用 --explore <N> / --workers <N>。");
    Ok(())
}

pub(crate) fn cmd_scan(root: &Path) -> Result<(), String> {
    let Repo { root, base, ledger } = Repo::open(root)?;

    let tech = detect_tech(&root);
    crate::support::write_json(&base, "tech.json", &tech.tags)?;
    println!("tech: {}", tech.tags.join(", "));

    let surface = enumerate_surface(&root);
    crate::support::write_json(&base, "surface.json", &surface)?;
    println!("surface: {} entries", surface.len());
    ledger
        .record_audit_stage("scan", None, "all")
        .map_err(|e| e.to_string())?;

    let user_dir = dirs_fiora().join("rules");
    let project_dir = base.join("rules");
    // 内置规则的「可编辑副本」高级优先于编译进二进制的语料：不同步就会把新版本
    // 的规则修复静默否决掉（旧副本永远赢）。同步失败不阻断扫描。
    match fiora_scanner::sync_builtin_copies(&user_dir) {
        Ok(sync) => {
            if !sync.refreshed.is_empty() {
                println!(
                    "rules: {} builtin rule file(s) refreshed from this binary",
                    sync.refreshed.len()
                );
            }
            for name in &sync.kept_customized {
                println!("rules: {name} kept AS EDITED (overrides the bundled rule)");
            }
        }
        Err(e) => println!("rules: could not refresh builtin copies ({e})"),
    }
    let registry = RuleRegistry::load(Some(&user_dir), Some(&project_dir))
        .map_err(|e| format!("rules: {e}"))?;
    println!(
        "rules: {} loaded (builtin < user < project)",
        registry.len()
    );

    let runtime = dirs_fiora().join("runtime");
    match opengrep::find_binary(Some(&runtime)) {
        None => {
            println!("opengrep: binary not found — rule channel skipped this run");
        }
        Some(bin) => {
            let cache = base.join("cache").join("rules");
            let (pattern_dirs, taint_dirs) = registry
                .config_dirs_split(&cache)
                .map_err(|e| e.to_string())?;
            // 非生产代码（测试 / 生成 / vendor）不进扫描：规则通道的 recall 门禁是针对
            // 语料的，语料里没有这些；判定层本来也会跳过它们。
            let excludes: Vec<String> = fiora_scanner::NON_PRODUCTION_EXCLUDES
                .iter()
                .map(|s| s.to_string())
                .collect();
            // 信标：taint 规则的 source/sink 当 pattern 跑一遍（秒级），命中的文件进第二遍。
            // 没有它，`idor-request-id-no-check` 这类 sink 不被 floor-* 覆盖的 taint 规则
            // 会在两遍扫下丢掉唯一命中（语料 idor-go-object 实测）。
            let beacon_dir = cache.join("beacon");
            let _ = std::fs::remove_dir_all(&beacon_dir);
            if let Some(rule) = registry.taint_beacon_rule() {
                std::fs::create_dir_all(&beacon_dir).map_err(|e| e.to_string())?;
                std::fs::write(beacon_dir.join("beacon.yaml"), rule).map_err(|e| e.to_string())?;
            }
            // 第一遍：pattern 规则全仓（秒级）
            let mut report = fiora_scanner::scan_with(
                &bin,
                &pattern_dirs,
                &root,
                &fiora_scanner::ScanOptions {
                    excludes: excludes.clone(),
                    includes: vec![],
                    serial: false,
                },
            )
            .map_err(|e| format!("opengrep: {e}"))?;
            // 信标命中只用来圈定第二遍的范围，不是候选
            if beacon_dir.exists() {
                let beacon = fiora_scanner::scan_with(
                    &bin,
                    std::slice::from_ref(&beacon_dir),
                    &root,
                    &fiora_scanner::ScanOptions {
                        excludes: excludes.clone(),
                        includes: vec![],
                        serial: false,
                    },
                )
                .map_err(|e| format!("opengrep (beacon): {e}"))?;
                report.results.extend(beacon.results);
                report.errors.extend(beacon.errors);
            }
            // 第二遍：taint 规则只跑「第一遍命中过的文件」。taint 的 source/sink 都是
            // pattern 规则的子集（floor-* 覆盖了同一批 sink），第一遍没命中的文件
            // 不可能有 taint 流。真实仓库实测这一步把 taint 的扫描面从 8.5k 降到几百。
            if !taint_dirs.is_empty() {
                // `--include` 的 glob 相对 root；results[].path 是绝对路径，先转相对
                let root_str = root.to_string_lossy().to_string();
                // 先用全部命中（含信标）圈定范围，再把信标命中从候选里剔掉
                let touched: std::collections::BTreeSet<String> = report
                    .results
                    .iter()
                    .map(|r| {
                        let rel = r.path.strip_prefix(&root_str).unwrap_or(&r.path);
                        rel.trim_start_matches('/').to_string()
                    })
                    .collect();
                report
                    .results
                    .retain(|r| !r.check_id.contains("taint-beacon"));
                if !touched.is_empty() {
                    let taint_report = fiora_scanner::scan_with(
                        &bin,
                        &taint_dirs,
                        &root,
                        &fiora_scanner::ScanOptions {
                            excludes,
                            includes: touched.into_iter().collect(),
                            serial: false,
                        },
                    )
                    .map_err(|e| format!("opengrep (taint pass): {e}"))?;
                    report.results.extend(taint_report.results);
                    report.errors.extend(taint_report.errors);
                }
            }
            let warned = report.warn_errors();
            if warned > 0 {
                println!(
                    "opengrep: {warned} analysis warning(s) — some files/rules were not analysed"
                );
                for line in report.warn_summaries(3) {
                    println!("  {line}");
                }
                if warned > 3 {
                    println!("  … {} more", warned - 3);
                }
            }
            let cands = normalize(&report, &root.to_string_lossy());

            let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
            for c in &cands {
                *by_rule.entry(c.matcher_id.clone()).or_default() += 1;
            }
            let mut by_file: BTreeMap<String, Vec<fiora_core::Candidate>> = BTreeMap::new();
            for c in cands {
                by_file.entry(c.file.clone()).or_default().push(c);
            }
            for (file, list) in &by_file {
                ledger.init_file(file).map_err(|e| e.to_string())?;
                ledger
                    .replace_rule_candidates(file, list.clone())
                    .map_err(|e| e.to_string())?;
            }
            // 超时文件 = 规则没跑完 = 覆盖缺口。此前被静默吞掉（真实仓库实测 116 个文件），
            // 报告里它们和扫过的文件看起来一样。现在显式落账：每个超时文件一条
            // 「scan incomplete」记录，并写进 surface.json 旁的 scan-gaps.json 供报告覆盖率引用。
            let mut timed_out = report.timed_out_files();
            // 超时是并行负载下的墙钟问题：单独跑这些文件没有一个超时（真实仓库实测）。
            // 主扫描结束后对超时文件**串行**重试一遍（-j 1），救回来的从缺口里去掉。
            if !timed_out.is_empty() {
                let root_str = root.to_string_lossy().to_string();
                let rels: Vec<String> = timed_out
                    .iter()
                    .map(|p| {
                        let rel = p.strip_prefix(&root_str).unwrap_or(p);
                        rel.trim_start_matches('/').to_string()
                    })
                    .collect();
                let retry = fiora_scanner::scan_with(
                    &bin,
                    &pattern_dirs,
                    &root,
                    &fiora_scanner::ScanOptions {
                        excludes: vec![],
                        includes: rels.clone(),
                        serial: true,
                    },
                );
                let mut rescued: Vec<String> = Vec::new();
                if let Ok(r) = retry {
                    let still: Vec<String> = r.timed_out_files();
                    report.results.extend(r.results);
                    report.errors.extend(r.errors);
                    rescued = rels
                        .iter()
                        .filter(|rel| !still.iter().any(|p| p.ends_with(rel.as_str())))
                        .cloned()
                        .collect();
                }
                if !rescued.is_empty() {
                    eprintln!(
                        "opengrep: {} file(s) rescued by serial retry",
                        rescued.len()
                    );
                    timed_out.retain(|p| {
                        let rel = p.strip_prefix(&root_str).unwrap_or(p);
                        let rel = rel.trim_start_matches('/');
                        !rescued.iter().any(|r| r == rel)
                    });
                }
            }
            if !timed_out.is_empty() {
                let root_str = root.to_string_lossy().to_string();
                let gaps: Vec<String> = timed_out
                    .iter()
                    .map(|p| {
                        let rel = p.strip_prefix(&root_str).unwrap_or(p);
                        rel.trim_start_matches('/').to_string()
                    })
                    .collect();
                for rel in &gaps {
                    ledger.init_file(rel).map_err(|e| e.to_string())?;
                    ledger
                        .append_analysis(
                            rel,
                            fiora_core::AnalysisEntry {
                                run_id: "scan".to_string(),
                                agent: fiora_core::AgentProvenance {
                                    backend: "opengrep".into(),
                                    model: "timeout".into(),
                                    thinking_level: "none".into(),
                                    run_id: "scan".into(),
                                    session_id: None,
                                    cost: None,
                                },
                                at: fiora_core::util::now_iso(),
                                summary: "scan incomplete: opengrep timed out on this file; rules did not finish".to_string(),
                                finding_ids: vec![],
                                refused: Some(true),
                                refusal_note: Some("opengrep per-file timeout — coverage gap".into()),
                            },
                        )
                        .map_err(|e| e.to_string())?;
                }
                std::fs::write(
                    base.join("scan-gaps.json"),
                    serde_json::to_string_pretty(&gaps).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                eprintln!(
                    "opengrep: {} file(s) timed out — rules did NOT finish on them (coverage gap, see .fiora/scan-gaps.json)",
                    gaps.len()
                );
            }
            println!(
                "opengrep: {} candidates across {} files",
                by_rule.values().sum::<usize>(),
                by_file.len()
            );
            for (rule, n) in by_rule.iter().take(20) {
                println!("  {n:>5}  {rule}");
            }
        }
    }
    println!(
        "ledger: {} files tracked",
        ledger.list_files().map_err(|e| e.to_string())?.len()
    );
    Ok(())
}

pub(crate) fn cmd_evidence(root: &Path) -> Result<(), String> {
    let Repo { root, base, ledger } = Repo::open(root)?;
    let surface: Vec<SurfaceEntry> = crate::support::surface(&base);

    let mut total = 0;
    // 一次收集全部候选、一次装配：pre_assemble 内部会把全仓解析成调用图
    // （tree-sitter 全量），逐文件调用 = 每文件重建一次全仓索引——6k 文件级
    // 大型仓库上实测 O(n²)（12 个/分钟），且断点续跑每次都重算。
    // 已装配（evidence_id 已在）的候选直接跳过。
    let mut per_file: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
    let mut pending: Vec<fiora_core::Candidate> = Vec::new();
    for rel in ledger.list_files().map_err(|e| e.to_string())? {
        let Some(rec) = ledger.load_file(&rel).map_err(|e| e.to_string())? else {
            continue;
        };
        if rec.candidates.is_empty() {
            continue;
        }
        for c in &rec.candidates {
            if c.evidence_id.is_none() {
                pending.push(c.clone());
            }
        }
        per_file.push((rel, rec.candidates));
    }
    let mut index_note = String::new();
    let map = if pending.is_empty() {
        Default::default()
    } else {
        let (m, idx) = fiora_evidence::pre_assemble_with_stats(&pending, &surface, &root);
        index_note = format!(
            " · callchain cache {}/{} hit{}",
            idx.cache_hits,
            idx.cache_hits + idx.cache_misses,
            if idx.unparsed.is_empty() {
                String::new()
            } else {
                format!(", {} unparsed", idx.unparsed.len())
            }
        );
        m
    };
    for (rel, cands) in per_file {
        let mut updated = Vec::new();
        for mut c in cands {
            if c.evidence_id.is_none() {
                if let Some(ev) = map.get(&c.id) {
                    ledger.save_evidence(ev).map_err(|e| e.to_string())?;
                    c.evidence_id = Some(ev.id.clone());
                    total += 1;
                }
            }
            updated.push(c);
        }
        ledger
            .merge_candidates(&rel, updated)
            .map_err(|e| e.to_string())?;
    }
    println!("evidence: {total} skeletons pre-assembled{index_note}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_process(
    root: &Path,
    profile: Option<&str>,
    model: Option<String>,
    thinking: Option<&str>,
    budget_model: Option<String>,
    workers: usize,
    revalidate: bool,
    max_cost_usd: Option<f64>,
    severity: &str,
) -> Result<(), String> {
    crate::support::validate_severity(severity)?;
    let Repo { root, base, ledger } = Repo::open(root)?;
    let proj = crate::support::config(&base);
    // 模型解析：CLI --model/--budget-model > --profile/active_profile 档位 > 默认槽
    let resolved = proj.resolve_models(model, budget_model, profile);
    let model = resolved.judge;
    let budget_model = resolved.budget;
    println!(
        "models:   judge={:?} budget={:?} profile={:?}",
        model, budget_model, resolved.profile
    );
    let thinking = parse_thinking(
        thinking.unwrap_or(&resolved.thinking.unwrap_or(proj.thinking_level.clone())),
    )?;
    // 单点装配：pi 二进制 + 凭据注入（此前只有判定通道注入，其余通道裸奔）
    let runner = crate::support::model_runner(&base, model.as_deref())?;

    let tech: Vec<String> = fs::read_to_string(base.join("tech.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let info_md = fiora_processor::load_info_md(&root);
    let hunt_memo = crate::support::hunt_memo(&base);
    let prompts_dir = dirs_fiora().join("prompts");

    let cfg = fiora_processor::ProcessConfig {
        severity_scope: severity.to_string(),
        batch_files: 5,
        workers,
        model,
        thinking,
        budget_model,
        budget_thinking: ThinkingLevel::Medium,
        revalidate,
        max_cost_usd,
        lease_ttl: std::time::Duration::from_secs(600),
    };
    let run_id = format!(
        "run-{}",
        id::stable_id("r", &[&fiora_core::util::now_iso()])
    );
    ledger
        .record_audit_stage("process", cfg.model.as_deref(), severity)
        .map_err(|e| e.to_string())?;
    let summary = fiora_processor::process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: &run_id,
            prompts_dir: Some(&prompts_dir),
            tech_tags: &tech,
            info_md: &info_md,
            hunt_memo: hunt_memo.as_deref(),
        },
        &cfg,
    )
    .map_err(|e| format!("process: {e}"))?;

    if summary.revalidated > 0 {
        ledger
            .record_audit_stage("revalidate", cfg.model.as_deref(), severity)
            .map_err(|e| e.to_string())?;
    }
    println!(
        "process: {} batch(es), {} file(s), {} finding(s), {} revalidated, {} refusal(s), cost ${:.4} · {} in/{} out tokens",
        summary.batches,
        summary.files_analyzed,
        summary.findings,
        summary.revalidated,
        summary.refusals,
        summary.cost.usd,
        summary.cost.tokens_in,
        summary.cost.tokens_out
    );
    Ok(())
}
