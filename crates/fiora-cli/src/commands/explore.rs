//! `fiora explore` —— L1 语义通道：规则面之外的自我挖掘（plan/execute 分离 + 多轮深挖）。

use crate::support::Repo;
use std::collections::BTreeMap;
use std::path::Path;

use fiora_processor::{ExploreBudget, SemanticChannel};

use super::agent::{covered_files, resolve_runner};
use crate::support::{dirs_fiora, parse_thinking};

/// 每会话模块数（盲扫分区大小）。
pub(crate) const MODULES_PER_SESSION: usize = 8;

/// 盲扫会话数：每 8 个未覆盖文件一个会话。
pub(crate) fn sweep_sessions(uncovered: usize) -> usize {
    uncovered.div_ceil(MODULES_PER_SESSION).max(1)
}

/// 自动预算的盲扫上限。覆盖率仍是承诺，但「不封顶」在万文件级仓库上是
/// 1250+ 个模型会话，默认值不该替用户做这个决定。超出部分如实报告为
/// 「未覆盖余量」，要全量就显式 `--budget <N>`。
pub(crate) const AUTO_SWEEP_CAP: usize = 64;

/// 自动探索预算 = 盲扫会话（封顶）+ 假设驱动会话（有 plan 时留 50% 增量）。
/// 关键：假设会话由**额外**预算承担，不再从盲扫里切——否则「全量覆盖」是假的。
fn auto_explore_budget(uncovered: usize, with_plan: bool) -> usize {
    let sweep = sweep_sessions(uncovered).min(AUTO_SWEEP_CAP);
    if with_plan {
        sweep + sweep.div_ceil(2).max(1)
    } else {
        sweep
    }
}

pub(crate) fn cmd_explore(
    root: &Path,
    budget: Option<usize>,
    rounds: usize,
    model: Option<String>,
    thinking: &str,
    jobs: usize,
) -> Result<(), String> {
    let Repo { root, ledger, .. } = Repo::open(root)?;
    let thinking = parse_thinking(thinking)?;
    // 模型回落：--model 缺省时用项目配置的默认模型（与 run/process 一致）
    let model = model.or_else(|| crate::support::config(&root.join(".fiora")).default_model);

    let source_files = fiora_core::fsutil::list_files(
        &root,
        &["go", "py", "ts", "tsx", "js", "jsx", "java", "kt"],
    )
    .map_err(|e| e.to_string())?;
    let covered = covered_files(&root)?;
    let covered_list: Vec<String> = covered.iter().cloned().collect();
    // 探索只看「规则零候选」的文件：规则已经出过候选的文件走判定通道，探索再去读一遍
    // 是重复花钱。测试文件、生成代码（`gen/`、`*.pb.go`、hertz_gen）也不是探索对象——
    // 真实仓库实测 689 个未覆盖文件里一大半是 gen/ 与 *_test.go，96 个会话大半花在
    // 不可能有业务逻辑的文件上。
    let uncovered: Vec<String> = source_files
        .iter()
        .map(|(rel, _)| rel.clone())
        .filter(|rel| !covered.contains(rel))
        .filter(|rel| is_exploration_target(rel))
        .collect();
    let hunt_memo = crate::support::hunt_memo(&root.join(".fiora"));
    let user_budget = budget;
    let want_plan = user_budget
        .map(|b| b >= 3)
        .unwrap_or(sweep_sessions(uncovered.len()) >= 2);
    println!(
        "explore: {} source files, {} covered, {} uncovered -> {} sweep session(s){}{}",
        source_files.len(),
        covered.len(),
        uncovered.len(),
        sweep_sessions(uncovered.len()),
        match user_budget {
            Some(b) => format!(", budget {b}"),
            None => ", auto".to_string(),
        },
        if want_plan { ", +plan" } else { "" }
    );
    // 自动预算封顶后，超出上限的文件不会被扫：必须如实报出余量，
    // 而不是让「auto」看起来像全量。要全量就显式给预算。
    let est = auto_explore_budget(uncovered.len(), want_plan);
    let sweep_cap = sweep_sessions(uncovered.len()).min(AUTO_SWEEP_CAP);
    let leftover = uncovered
        .len()
        .saturating_sub(sweep_cap * MODULES_PER_SESSION);
    if user_budget.is_none() {
        if leftover > 0 {
            println!(
                "explore: auto 预算 = {est} 个模型会话（盲扫封顶 {AUTO_SWEEP_CAP}）——{} 个未覆盖文件本轮不扫；全量覆盖请 --budget {}",
                leftover,
                sweep_sessions(uncovered.len()) + sweep_sessions(uncovered.len()).div_ceil(2).max(1)
            );
        } else if est > 20 {
            println!(
                "explore: auto 预算 = {est} 个模型会话（未覆盖 {} 文件）",
                uncovered.len()
            );
        }
    }

    let runner = resolve_runner(&root.join(".fiora"), model.as_deref())?;
    let prompts_dir = dirs_fiora().join("prompts");
    let channel = SemanticChannel {
        runner: &runner,
        prompts_dir: Some(&prompts_dir),
        model: model.clone(),
        thinking,
        jobs,
    };
    // 狩猎回路：轮 1 广扫（hunting protocol），轮 2+ 沿线索深挖（多跳/组合变体）。
    // hunt journal（.fiora/hunt.md）是跨轮记忆：线索与覆盖核算逐轮追加。
    let rounds = rounds.max(1);
    let tech_tags = fiora_scanner::detect_tech(&root).tags;

    // ---- plan/execute 分离：先出狩猎计划（假设清单），执行会话按假设分工 ----
    let mut hunt_plan: Vec<fiora_processor::HuntHypothesis> = Vec::new();
    if want_plan && !uncovered.is_empty() {
        let surface_summary = {
            let p = root.join(".fiora").join("surface.json");
            std::fs::read_to_string(&p)
                .unwrap_or_default()
                .chars()
                .take(4000)
                .collect::<String>()
        };
        let req = fiora_processor::PiRequest {
            prompt: fiora_processor::prompts::hunt_plan_prompt_with(
                &tech_tags,
                &surface_summary,
                &uncovered,
                hunt_memo.as_deref(),
                Some(&prompts_dir),
            ),
            model: model.clone(),
            thinking: Some(thinking),
            name: Some("fiora-hunt-plan".to_string()),
            session_dir: Some(root.join(".fiora").join("sessions")),
            system_prompt: None,
            timeout: None,
            tools: None,
            json_schema: None,
            force_schema_from_start: false,
        };
        match runner.run(&root, &req) {
            Ok(outcome) => {
                let parsed = fiora_processor::parse_plan(&outcome.text).unwrap_or_default();
                if parsed.is_empty() {
                    // 单次修复回路（带任务上下文），失败则退化为盲扫。
                    // 静默零假设 = 违反落账契约：失败原因必须可见。
                    let repair = fiora_processor::PiRequest {
                        prompt: fiora_processor::json_repair_prompt(&req.prompt, &outcome.text),
                        ..req.clone()
                    };
                    if let Ok(fixed) = runner.run(&root, &repair) {
                        hunt_plan = fiora_processor::parse_plan(&fixed.text).unwrap_or_default();
                    }
                    if hunt_plan.is_empty() {
                        let snippet: String = outcome.text.chars().take(400).collect();
                        println!("plan: 假设解析为空——原始输出片段：{snippet:?}");
                    }
                } else {
                    hunt_plan = parsed;
                }
                println!("plan: {} hypotheses（plan/execute 分离）", hunt_plan.len());
            }
            Err(e) => println!("plan: 规划会话失败（{e}）——退化为盲扫"),
        }
    }
    // 预算口径：轮 1 拿满额（盲扫 + 假设会话），轮 2+ 深挖按线索数另计，
    // 这样「全量覆盖」与「多轮深挖」互不挪用。
    let budget =
        user_budget.unwrap_or_else(|| auto_explore_budget(uncovered.len(), !hunt_plan.is_empty()));
    let mut journal = String::new();
    let mut all_cands: Vec<fiora_core::Candidate> = Vec::new();
    let mut leads: Vec<fiora_processor::SemanticFinding> = Vec::new();
    // 结构化线索（`.fiora/hunt.json`）：compose 的观察清单从这里读，不再解析 markdown。
    let mut leads_json: Vec<serde_json::Value> = Vec::new();

    for round in 0..rounds {
        if round == 0 {
            let report = channel
                .explore(
                    &root,
                    &uncovered,
                    &covered_list,
                    &ExploreBudget {
                        max_sessions: budget,
                        modules_per_session: MODULES_PER_SESSION,
                    },
                    if hunt_plan.is_empty() {
                        None
                    } else {
                        Some(&hunt_plan)
                    },
                )
                .map_err(|e| format!("semantic channel: {e}"))?;
            println!(
                "explore: swept {} module(s) in {} session(s){}",
                report.swept_modules,
                report.session_ids.len(),
                if report.hypotheses_dropped > 0 {
                    format!(
                        "（预算不足，{} 条假设未分配会话：加大 --budget）",
                        report.hypotheses_dropped
                    )
                } else {
                    String::new()
                }
            );
            // 失败/无账的会话绝不冒领覆盖——沉默不是证据。
            if report.sessions_failed > 0 || report.sessions_unverified > 0 {
                println!(
                    "explore: {} 会话失败、{} 会话未交回覆盖账——这些模块**未**被扫过",
                    report.sessions_failed, report.sessions_unverified
                );
                for note in report.failure_notes.iter().take(3) {
                    println!("  {note}");
                }
                if report.failure_notes.len() > 3 {
                    println!("  … {} more", report.failure_notes.len() - 3);
                }
            }
            if !report.coverage.is_empty() {
                let clean = report
                    .coverage
                    .iter()
                    .filter(|c| c.status == "clean")
                    .count();
                println!(
                    "explore: coverage ledger {} module(s), {} clean",
                    report.coverage.len(),
                    clean
                );
            }
            journal.push_str(&format!(
                "## round 1（广扫）· {} 候选 · 扫过 {} 模块 · {} 会话失败 · {} 会话未交账\n",
                report.candidates.len(),
                report.swept_modules,
                report.sessions_failed,
                report.sessions_unverified
            ));
            for note in &report.failure_notes {
                journal.push_str(&format!("- 失败 {note}\n"));
            }
            if !report.coverage.is_empty() {
                journal.push_str("\n### 覆盖核算（Phase 4）\n");
                for note in &report.coverage {
                    journal.push_str(&format!(
                        "- [{}] {}：{}\n",
                        note.status, note.module, note.reason
                    ));
                }
            }
            if !report.session_ids.is_empty() {
                journal.push_str(&format!(
                    "\n### 会话轨迹（`fiora trace <id>`）\n{}\n",
                    report.session_ids.join(", ")
                ));
            }
            let cands = report.candidates;
            for c in &cands {
                journal.push_str(&format!(
                    "- 线索 {}:{} {}\n",
                    c.file,
                    c.line,
                    c.note.as_deref().unwrap_or("")
                ));
                leads.push(fiora_processor::SemanticFinding {
                    file: c.file.clone(),
                    line: c.line,
                    slug: c.slug.clone(),
                    note: c.note.clone().unwrap_or_default(),
                    snippet: c.snippet.clone(),
                });
            }
            all_cands.extend(cands);
        } else {
            // 深挖轮：每条线索一个会话（并发），沿数据流 2-3 跳、查组合变体
            let mut round_found = 0usize;
            let deep_queue = std::sync::Mutex::new(
                leads
                    .iter()
                    .take(budget)
                    .enumerate()
                    .collect::<Vec<_>>()
                    .into_iter(),
            );
            let deep_out: std::sync::Mutex<Vec<(usize, Vec<fiora_processor::SemanticFinding>)>> =
                std::sync::Mutex::new(Vec::new());
            let jobs_n = jobs.clamp(1, 16);
            std::thread::scope(|s| {
                for _ in 0..jobs_n {
                    s.spawn(|| loop {
                        let next = { deep_queue.lock().unwrap().next() };
                        let Some((i, lead)) = next else { break };
                        let prompt = deepdive_prompt(lead, &journal);
                        let req = fiora_processor::PiRequest {
                            prompt,
                            model: model.clone(),
                            thinking: Some(thinking),
                            name: Some(format!("fiora-deepdive-{round}-{i}")),
                            session_dir: Some(root.join(".fiora").join("sessions")),
                            system_prompt: None,
                            timeout: None,
                            tools: None,
                            json_schema: None,
                            force_schema_from_start: false,
                        };
                        match runner.run(&root, &req) {
                            Ok(outcome) => {
                                let found = fiora_processor::parse_findings(&outcome.text)
                                    .unwrap_or_default();
                                deep_out.lock().unwrap().push((i, found));
                            }
                            Err(e) => eprintln!("deepdive session {i} failed: {e}"),
                        }
                    });
                }
            });
            let mut merged_deep = deep_out.into_inner().unwrap();
            merged_deep.sort_by_key(|(i, _)| *i);
            for (_, found) in merged_deep {
                round_found += found.len();
                for f in found {
                    journal.push_str(&format!(
                        "- 深挖[{}] {}:{} {}\n",
                        round + 1,
                        f.file,
                        f.line,
                        f.note
                    ));
                    leads_json.push(serde_json::json!({
                        "round": round + 1,
                        "file": f.file,
                        "line": f.line,
                        "slug": f.slug,
                        "note": f.note,
                    }));
                    all_cands.push(semantic_to_candidate(f));
                }
            }
            journal.push_str(&format!(
                "## round {}（深挖）· {} 新候选\n",
                round + 1,
                round_found
            ));
        }
    }

    if !hunt_plan.is_empty() {
        journal.push_str("\n## hunt plan（plan/execute 分离：执行会话按此分工）\n");
        for h in &hunt_plan {
            journal.push_str(&format!(
                "- [{}] {} @ {}：{}\n",
                h.id,
                h.area,
                h.targets.join(","),
                h.claim
            ));
        }
    }
    // hunt journal 落盘（跨轮记忆 + 覆盖核算，审计资产）。markdown 给人读，
    // 同一份线索另存结构化 `hunt.json` 给 compose 消费。
    if !journal.is_empty() {
        std::fs::write(root.join(".fiora").join("hunt.md"), &journal)
            .map_err(|e| format!("hunt.md: {e}"))?;
    }
    if !leads_json.is_empty() {
        let path = root.join(".fiora").join("hunt.json");
        let mut existing: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        existing.extend(leads_json);
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&existing).unwrap_or_default(),
        )
        .map_err(|e| format!("hunt.json: {e}"))?;
    }

    let mut by_file: BTreeMap<String, Vec<fiora_core::Candidate>> = BTreeMap::new();
    for c in all_cands {
        by_file.entry(c.file.clone()).or_default().push(c);
    }
    for (file, list) in &by_file {
        ledger.init_file(file).map_err(|e| e.to_string())?;
        ledger
            .merge_candidates(file, list.clone())
            .map_err(|e| e.to_string())?;
    }
    ledger
        .record_audit_stage("explore", model.as_deref(), "all")
        .map_err(|e| e.to_string())?;
    println!(
        "explore: {} semantic candidates across {} files ({} rounds, journal: .fiora/hunt.md)",
        by_file.values().map(|v| v.len()).sum::<usize>(),
        by_file.len(),
        rounds
    );
    Ok(())
}

/// 深挖提示词：沿线索追数据流 2-3 跳、查组合变体（0day 常在单点安全的组合里）。
/// 探索通道的排除规则：测试、生成代码、vendor。规则通道仍扫它们（规则便宜），
/// 但语义探索的预算不该花在这里。
fn is_exploration_target(rel: &str) -> bool {
    let r = rel;
    let name = r.rsplit('/').next().unwrap_or(r);
    let excluded = name.ends_with("_test.go")
        || name.ends_with(".pb.go")
        || name.ends_with("_gen.go")
        || name.ends_with(".generated.go")
        || r.starts_with("gen/")
        || r.starts_with("vendor/")
        || r.starts_with("node_modules/")
        || r.starts_with("dist/")
        || r.contains("/hertz_gen/")
        || r.contains("/kitex_gen/");
    !excluded
}

fn deepdive_prompt(lead: &fiora_processor::SemanticFinding, journal: &str) -> String {
    format!(
        "You are an elite vulnerability hunter doing a DEEP PROBE of one lead.\n\n         Lead: {{\"file\": \"{}\", \"line\": {}, \"slug\": \"{}\"}}\n         Note: {}\nSnippet: {}\n\n         Hunt journal so far:\n{}\n---\n         Protocol: follow the data 2-3 hops (callers and callees) before concluding.\n         - When the lead looks safe, ask 'who calls it, and with what?'\n         - Check the COMPOSED variant: A safe + B safe can chain into impact.\n         - Report ONLY what survives deep scrutiny (entry -> flow -> impact).\n         - READ-ONLY; cite file:line; reasoning is the product.\n\n         Output STRICT JSON only: {{\"findings\":[...],\"coverage\":[...]}}          (same schema as the hunting protocol; empty findings is a valid outcome).",
        lead.file, lead.line, lead.slug, lead.note, lead.snippet,
        journal.chars().take(4000).collect::<String>()
    )
}

/// 语义发现 → 账本候选（semantic 通道，id 稳定）。
fn semantic_to_candidate(f: fiora_processor::SemanticFinding) -> fiora_core::Candidate {
    use fiora_core::id::stable_id;
    let id = stable_id("s", &[&f.file, &f.line.to_string(), &f.slug, &f.note]);
    fiora_core::Candidate {
        id,
        slug: f.slug.clone(),
        matcher_id: format!("semantic-{}", f.slug),
        channel: fiora_core::CandidateChannel::Semantic,
        file: f.file.clone(),
        line: f.line,
        end_line: None,
        snippet: f.snippet.clone(),
        note: Some(f.note.clone()),
        evidence_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{auto_explore_budget, sweep_sessions, AUTO_SWEEP_CAP, MODULES_PER_SESSION};

    #[test]
    fn explore_budget_is_capped_and_reports_leftover() {
        // 每会话 8 个模块：16 文件 → 2 会话；空仓也给 1 会话（最少）。
        assert_eq!(sweep_sessions(0), 1);
        assert_eq!(sweep_sessions(16), 2);
        // 自动预算封顶：万文件仓库不再默认烧 1250 个会话。
        assert_eq!(
            sweep_sessions(10000),
            1250,
            "会话数本身不封顶——显式预算仍可全量"
        );
        assert_eq!(auto_explore_budget(10000, false), AUTO_SWEEP_CAP);
        // 假设会话是额外预算：盲扫份额不被 plan 挪用
        assert_eq!(auto_explore_budget(16, false), 2);
        assert_eq!(auto_explore_budget(16, true), 3);
        assert_eq!(
            auto_explore_budget(10000, true),
            AUTO_SWEEP_CAP + AUTO_SWEEP_CAP.div_ceil(2)
        );
        // 余量口径：封顶后本轮不扫的文件数
        let cap = AUTO_SWEEP_CAP * MODULES_PER_SESSION;
        assert_eq!(10000usize.saturating_sub(cap), 10000 - cap);
    }
}

#[cfg(test)]
mod exploration_target_tests {
    use super::is_exploration_target;

    #[test]
    fn generated_and_test_files_are_not_explored() {
        assert!(!is_exploration_target("internal/x/svc_test.go"));
        assert!(!is_exploration_target("gen/hertz_gen/server/server.go"));
        assert!(!is_exploration_target("idl/x.pb.go"));
        assert!(!is_exploration_target(
            "cmd/server/biz/router/security/agentic_soc/server/server.go"
                .replace("router", "hertz_gen")
                .as_str()
        ));
        assert!(is_exploration_target("internal/server/chat/messages.go"));
        assert!(is_exploration_target("cmd/server/biz/mw/user_auth.go"));
    }
}
