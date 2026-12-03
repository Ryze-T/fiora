//! Judgment pipeline (DESIGN.md §5): triage -> judge -> revalidate.
//!
//! Anti-leak discipline lives here: every candidate reaches a verdict, refusals
//! are recorded, true-positives must carry traced evidence, and revalidation
//! may flip verdicts. Batch-granularity pi sessions (same-module files judged
//! together); cost accounted per finding.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use fiora_core::{AgentProvenance, Cost, Evidence, EvidenceGrade, FileStatus, Ledger, Verdict};
use fiora_evidence::upgrade_with_chain;

use crate::pi::{PiError, PiRequest, PiRunner, ThinkingLevel};
use crate::prompts::{
    contract_repair_prompt, json_repair_prompt, judge_prompt_with, load_or_default,
    revalidate_prompt, triage_prompt,
};
use crate::verdict::{entries_to_core, hops_to_core, into_core, parse_judge_output, JudgeOutput};

#[derive(Debug, Clone)]
pub struct ProcessConfig {
    pub batch_files: usize,
    /// Parallel judge workers (each claims batches via the TTL lease).
    pub workers: usize,
    /// Deep-judge model (P0/P1 batches).
    pub model: Option<String>,
    pub thinking: ThinkingLevel,
    /// Cheap model for triage and P2 batches; falls back to `model`.
    pub budget_model: Option<String>,
    pub budget_thinking: ThinkingLevel,
    pub revalidate: bool,
    pub max_cost_usd: Option<f64>,
    /// 严重度范围（唯一资源调节阀）："high"=高危及以上全契约、其余精简；"all"=全量全契约。
    pub severity_scope: String,
    /// 批次租约 TTL：判定期间后台续约，进程崩溃后到期自动回待判池。
    pub lease_ttl: Duration,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        ProcessConfig {
            batch_files: 5,
            workers: 1,
            model: None,
            thinking: ThinkingLevel::Xhigh,
            budget_model: None,
            budget_thinking: ThinkingLevel::Medium,
            revalidate: true,
            max_cost_usd: None,
            severity_scope: "high".to_string(),
            lease_ttl: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ProcessSummary {
    pub batches: usize,
    pub files_analyzed: usize,
    pub findings: usize,
    pub refusals: usize,
    pub revalidated: usize,
    pub cost: Cost,
}

#[derive(Debug)]
pub enum PipelineError {
    Pi(PiError),
    Io(std::io::Error),
    BudgetExhausted,
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipelineError::Pi(e) => write!(f, "pi: {e}"),
            PipelineError::Io(e) => write!(f, "io: {e}"),
            PipelineError::BudgetExhausted => write!(f, "cost budget exhausted (resumable)"),
        }
    }
}

impl std::error::Error for PipelineError {}

impl From<PiError> for PipelineError {
    fn from(e: PiError) -> Self {
        PipelineError::Pi(e)
    }
}
impl From<std::io::Error> for PipelineError {
    fn from(e: std::io::Error) -> Self {
        PipelineError::Io(e)
    }
}

/// Everything a pipeline run needs about where and how to work.
#[derive(Clone, Copy)]
pub struct RunContext<'a> {
    pub runner: &'a PiRunner,
    pub root: &'a Path,
    pub ledger: &'a Ledger,
    pub run_id: &'a str,
    pub prompts_dir: Option<&'a Path>,
    pub tech_tags: &'a [String],
    pub info_md: &'a str,
    /// 模型画像注入块（`.fiora/profile.json` 渲染）：狩猎注意力引导，不作证据。
    pub hunt_memo: Option<&'a str>,
}

pub fn process_pending(
    ctx: &RunContext,
    cfg: &ProcessConfig,
) -> Result<ProcessSummary, PipelineError> {
    let RunContext {
        runner,
        root,
        ledger,
        run_id,
        ..
    } = *ctx;
    let mut summary = ProcessSummary::default();

    // Files without candidates need no AI — anti-leak accounting: an explicit
    // row ("skipped: no candidates"), not silence. They stay open for the
    // semantic channel.
    let mut work: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
    for rel in ledger.pending().map_err(PipelineError::Io)? {
        let Some(rec) = ledger.load_file(&rel).map_err(PipelineError::Io)? else {
            continue;
        };
        // 测试文件不进判定：规则照扫（便宜），但测试夹具里的 `exec("rm -rf")` 不是漏洞，
        // 让模型判它是纯浪费。真实仓库实测 1935/3303 个跟踪文件是测试，占 661 个判定批次
        // 的 ~390 个。显式落账为 skipped（不静默），`--severity all` 下也不展示。
        if is_test_file(&rel) {
            ledger
                .append_analysis(
                    &rel,
                    fiora_core::AnalysisEntry {
                        run_id: run_id.to_string(),
                        agent: agent_prov(run_id, "none", "none", "none", None),
                        at: fiora_core::util::now_iso(),
                        summary: format!(
                            "test file: {} candidate(s) not judged (fixtures are not production code)",
                            rec.candidates.len()
                        ),
                        finding_ids: vec![],
                        refused: None,
                        refusal_note: None,
                    },
                )
                .map_err(PipelineError::Io)?;
            ledger
                .complete(&rel, FileStatus::Skipped)
                .map_err(PipelineError::Io)?;
            continue;
        }
        if rec.candidates.is_empty() {
            ledger
                .append_analysis(
                    &rel,
                    fiora_core::AnalysisEntry {
                        run_id: run_id.to_string(),
                        agent: agent_prov(run_id, "none", "none", "none", None),
                        at: fiora_core::util::now_iso(),
                        summary: "no candidates from rule channel (eligible for semantic explore)"
                            .to_string(),
                        finding_ids: vec![],
                        refused: None,
                        refusal_note: None,
                    },
                )
                .map_err(PipelineError::Io)?;
            ledger
                .complete(&rel, FileStatus::Skipped)
                .map_err(PipelineError::Io)?;
            continue;
        }
        work.push((rel, rec.candidates));
    }

    // Triage orders the queue (cheap; nothing is discarded).
    let priorities = run_triage(runner, root, ledger, &work, cfg)?;
    work.sort_by_key(|(rel, cands)| {
        let best = cands
            .iter()
            .map(|c| match priorities.get(&c.id).map(String::as_str) {
                Some("P0") => 0,
                Some("P1") => 1,
                Some("P2") => 2,
                Some("skip") => 3,
                _ => 1,
            })
            .min()
            .unwrap_or(1);
        (best, rel.clone())
    });

    // Judge stage: worker pool over batch queue. workers=1 is the sequential
    // path (same code, no forks). Each batch is one pi session; each worker
    // claims its files through the lease so crashes cannot double-process.
    //
    // 按调用关系分批：handler 薄封装与它调用的实现文件放同一批。按文件名顺序切会让
    // `cmd/.../get_messages.go` 和 `internal/server/chat/messages.go` 落在不同批，
    // 判定层只读到 handler 的一行转发，看不到实现里的归属校验缺失
    // （真实仓库实测：H2 IDOR 因此被漏判，模型自己在拒答里写「建议补读实现」）。
    let batches: Vec<Vec<(String, Vec<fiora_core::Candidate>)>> =
        batch_by_call_graph(work, cfg.batch_files, root);
    let total_batches = batches.len();
    let queue = std::sync::Arc::new(std::sync::Mutex::new(batches.into_iter()));
    let cost = std::sync::Arc::new(std::sync::Mutex::new(Cost::zero()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let parts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<BatchPart>::new()));
    let batch_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let first_err = std::sync::Arc::new(std::sync::Mutex::new(None::<PipelineError>));
    let priorities = std::sync::Arc::new(priorities);
    // 租约续约：判定会话可达数分钟，固定 TTL 会让长批次在跑的过程中被判「过期」
    // 而被另一个进程偷走。后台线程定期续约本 run 持有的租约。
    // 持有集在内存里维护（claim 时加入、complete 时移出），心跳不再全仓扫描账本。
    let lease_ttl = cfg.lease_ttl;
    let held: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>> =
        Default::default();
    let hb_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let active_workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let wake = std::sync::Arc::new(std::sync::Condvar::new());
    let wake_flag = std::sync::Arc::new(std::sync::Mutex::new(()));
    let done_batches = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let hb_stop = &hb_stop;
        let wake = &wake;
        let wake_flag = &wake_flag;
        let held = &held;
        scope.spawn(move || {
            let every = (lease_ttl / 4).min(Duration::from_secs(5));
            loop {
                let guard = wake_flag.lock().unwrap();
                let (guard, _) = wake
                    .wait_timeout_while(guard, every, |_| {
                        !hb_stop.load(std::sync::atomic::Ordering::Relaxed)
                    })
                    .unwrap_or_else(|e| e.into_inner());
                let stopped = hb_stop.load(std::sync::atomic::Ordering::Relaxed);
                drop(guard);
                if stopped {
                    break;
                }
                let now_held: Vec<String> = held.lock().unwrap().iter().cloned().collect();
                if !now_held.is_empty() {
                    let _ = ledger.heartbeat(&now_held, run_id, lease_ttl);
                }
            }
        });
        for _ in 0..cfg.workers.max(1) {
            active_workers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let priorities = &priorities;
            let queue = &queue;
            let cost = &cost;
            let stop = &stop;
            let parts = &parts;
            let batch_counter = &batch_counter;
            let first_err = &first_err;
            let active_workers = &active_workers;
            let hb_stop = hb_stop.clone();
            let wake = wake.clone();
            let wake_flag = wake_flag.clone();
            let held = held.clone();
            let done_batches = &done_batches;
            scope.spawn(move || {
                loop {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    if let Some(cap) = cfg.max_cost_usd {
                        if cost.lock().unwrap().usd >= cap {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                    }
                    let batch = queue.lock().unwrap().next();
                    let Some(batch) = batch else { break };
                    // 租约认领：被别的进程持走的文件不进本批（跨进程不重复判定）。
                    let paths: Vec<String> = batch.iter().map(|(rel, _)| rel.clone()).collect();
                    let (claimed, _) = match ledger.claim(&paths, run_id, lease_ttl) {
                        Ok(x) => x,
                        Err(e) => {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PipelineError::Io(e));
                            }
                            break;
                        }
                    };
                    if claimed.is_empty() {
                        continue;
                    }
                    held.lock().unwrap().extend(claimed.iter().cloned());
                    let batch: Vec<_> = batch
                        .into_iter()
                        .filter(|(rel, _)| claimed.contains(rel))
                        .collect();
                    let idx = batch_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let result = judge_batch(ctx, cfg, run_id, idx, &batch, priorities);
                    held.lock().unwrap().retain(|r| !claimed.contains(r));
                    let n = done_batches.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    match result {
                        Ok(part) => {
                            eprintln!(
                                "process: batch {n}/{total_batches} · {} file(s) · {} finding(s) · ${:.4}",
                                part.files, part.findings, part.cost.usd
                            );
                            cost.lock().unwrap().merge(&part.cost);
                            parts.lock().unwrap().push(part);
                        }
                        Err(e) => {
                            // 本批没判完：立刻释放租约，文件回待判池（可续跑）。
                            let _ = ledger.release_batch(&claimed, run_id);
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(e);
                            }
                        }
                    }
                }
                // 最后一个离开的 worker 负责停心跳：此时没有批次在判，续约已无意义。
                if active_workers.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
                    hb_stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _guard = wake_flag.lock().unwrap();
                    wake.notify_all();
                }
            });
        }
    });
    // 进程内每批都已释放（complete / release_batch）；进程被杀时由 TTL 过期兜底，
    // 不在这里再全仓扫描一遍账本。

    if let Some(e) = first_err.lock().unwrap().take() {
        return Err(e);
    }
    let mut budget_hit = false;
    for part in parts.lock().unwrap().iter() {
        summary.batches += 1;
        summary.findings += part.findings;
        summary.refusals += part.refusals;
        summary.files_analyzed += part.files;
    }
    {
        let c = cost.lock().unwrap();
        if let Some(cap) = cfg.max_cost_usd {
            budget_hit = c.usd >= cap && summary.batches < total_batches;
        }
        summary.cost = c.clone();
    }
    if budget_hit {
        return Err(PipelineError::BudgetExhausted);
    }

    if cfg.revalidate {
        let mut reval_cost = Cost::zero();
        summary.revalidated = revalidate_all(
            runner,
            root,
            ledger,
            run_id,
            cfg.budget_model.clone().or_else(|| cfg.model.clone()),
            &mut reval_cost,
        )?;
        summary.cost.merge(&reval_cost);
    }

    Ok(summary)
}

/// Absorb judge findings into the ledger: evidence upgrade + finding upsert.
fn absorb(
    root: &Path,
    ledger: &Ledger,
    output: &JudgeOutput,
    agent: &AgentProvenance,
    session_id: Option<&str>,
) -> Result<Vec<String>, PipelineError> {
    let mut ids = Vec::new();
    for f in &output.findings {
        let ev_id = sync_evidence(ledger, f)?;
        let mut finding = into_core(f, agent);
        // 机械核查（五族语义降级 + 已知洞标注）入库前应用——判定层的错误不进账本。
        let file_context = std::fs::read_to_string(root.join(&f.file)).unwrap_or_default();
        crate::guard_check::apply_mechanical_review(&mut finding, &file_context);
        finding.evidence_ref = Some(ev_id);
        if let Some(v) = finding.verdict.as_mut() {
            v.evidence_ref = Some(finding.evidence_ref.clone().unwrap_or_default());
        }
        let _ = session_id; // full trace lives in the pi session referenced by run id
        let saved = ledger.upsert_finding(finding).map_err(PipelineError::Io)?;
        ids.push(saved.id);
    }
    Ok(ids)
}

/// Merge the agent's traced chain into the pre-assembled evidence (or create
/// fresh evidence for sites the agent found beyond the candidates) and persist.
fn sync_evidence(
    ledger: &Ledger,
    f: &crate::verdict::JudgeFinding,
) -> Result<String, PipelineError> {
    let id = fiora_core::id::evidence_id(&f.sink_symbol, &f.file, f.line);
    let mut ev = ledger
        .load_evidence(&id)
        .map_err(PipelineError::Io)?
        .unwrap_or_else(|| Evidence {
            id: id.clone(),
            sink: fiora_core::CodeAnchor {
                symbol: f.sink_symbol.clone(),
                file: f.file.clone(),
                line: f.line,
            },
            sources: vec![],
            entries: vec![],
            call_chain: vec![],
            grade: EvidenceGrade::Inferred,
            unresolved_hops: vec![],
            tool: "agent-traced".to_string(),
        });

    if let Some(je) = &f.evidence {
        upgrade_with_chain(
            &mut ev,
            hops_to_core(&je.call_chain),
            entries_to_core(&je.entries),
        );
        if ev.sources.is_empty() {
            ev.sources = je
                .sources
                .iter()
                .map(|s| fiora_core::CodeAnchor {
                    symbol: s.symbol.clone(),
                    file: s.file.clone(),
                    line: s.line,
                })
                .collect();
        }
    }
    ledger.save_evidence(&ev).map_err(PipelineError::Io)?;
    Ok(id)
}

/// Adversarial second pass over HIGH+ true-positives and uncertains.
fn revalidate_all(
    runner: &PiRunner,
    root: &Path,
    ledger: &Ledger,
    run_id: &str,
    model: Option<String>,
    cost: &mut Cost,
) -> Result<usize, PipelineError> {
    let mut count = 0;
    // 同 (file, sink) 只复核一次：真实仓库实测 shared-computer-access.mjs 的两条 HIGH
    // 是同根因（同一函数的两个落点），各开一个复核会话是重复花钱。
    let mut seen_sinks: std::collections::HashSet<(String, String)> = Default::default();
    for fid in ledger.list_finding_ids().map_err(PipelineError::Io)? {
        let Some(f) = ledger.load_finding(&fid).map_err(PipelineError::Io)? else {
            continue;
        };
        if !seen_sinks.insert((f.file.clone(), f.sink_symbol.clone())) {
            continue;
        }
        // TP 只复核 HIGH+（成本闸）；uncertain **不论严重度**都复核——
        // uncertain 的含义是「证据不够」，复核正是补证据的那一步。真实仓库实测：
        // H2 IDOR 被判成 MEDIUM uncertain 后没人复核，就这样漏掉。
        // FP 但 severity 是 HIGH/CRITICAL 的也复核：模型自己标了高危却说不是漏洞，
        // 这是自相矛盾的结论。真实仓库实测 `escapeNotes` 填充绕过（已 trigger-proven）
        // 第二次跑被判成「FP + HIGH：是防御函数非 sink」——守卫函数被当成守卫本身，
        // 没人问「守卫能不能绕」。这种矛盾结论本来就少，复核成本可忽略。
        let high = matches!(
            f.severity,
            fiora_core::Severity::Critical | fiora_core::Severity::High
        );
        let needs = match f.verdict.as_ref().map(|v| v.conclusion) {
            Some(fiora_core::VerdictConclusion::Uncertain) => true,
            Some(fiora_core::VerdictConclusion::TruePositive) => high,
            Some(fiora_core::VerdictConclusion::FalsePositive) => high,
            _ => false,
        };
        if !needs {
            continue;
        }
        // 已复核过的不再复核：此前每次 `process` 重跑都把全部 HIGH+ 发现重新
        // 复核一遍（成本翻倍，且两次复核结论可能互相漂移）。
        if f.revalidated_at.is_some() {
            continue;
        }
        let finding_json = serde_json::to_string(&f).unwrap_or_default();
        let req = PiRequest {
            prompt: revalidate_prompt(&finding_json),
            model: model.clone(),
            thinking: Some(ThinkingLevel::High),
            name: Some(format!("{run_id}-revalidate-{fid}")),
            session_dir: Some(root.join(".fiora").join("sessions")),
            system_prompt: None,
            timeout: None,
            tools: None,
            json_schema: None,
            force_schema_from_start: false,
        };
        let outcome = runner.run(root, &req)?;
        cost.merge(&outcome.cost);
        // Anti-leak accounting: revalidation spend lands in the ledger too.
        ledger
            .record_cost(run_id, &outcome.cost, &fiora_core::util::now_iso())
            .map_err(PipelineError::Io)?;
        if let Some(v) = parse_revalidation(&outcome.text) {
            let flipped_to_fp = v.conclusion == fiora_core::VerdictConclusion::FalsePositive;
            ledger
                .set_verdict(&fid, v, None)
                .map_err(PipelineError::Io)?;
            ledger
                .set_revalidated(&fid, &fiora_core::util::now_iso())
                .map_err(PipelineError::Io)?;
            // 复核推翻的发现不能再撑着一条链：引用它的链标失效（不删，留审计轨迹）。
            if flipped_to_fp {
                let n = ledger
                    .revalidate_chains_for(&fid, "复核推翻（false-positive）")
                    .map_err(PipelineError::Io)?;
                if n > 0 {
                    eprintln!("process: {n} 条链因 {fid} 被复核推翻而失效");
                }
            }
            count += 1;
        }
    }
    Ok(count)
}

fn parse_revalidation(text: &str) -> Option<Verdict> {
    let v: serde_json::Value = serde_json::from_str(crate::verdict::extract_json(text)).ok()?;
    let conclusion = crate::verdict::parse_conclusion(v.get("conclusion")?.as_str()?).ok()?;
    let confidence = crate::verdict::parse_confidence(
        v.get("confidence")
            .and_then(|c| c.as_str())
            .unwrap_or("medium"),
    );
    let rebut = v.get("rebuttals");
    let b = |k: &str| rebut.and_then(|r| r.get(k)).and_then(|x| x.as_bool());
    Some(Verdict {
        conclusion,
        confidence,
        evidence_ref: None,
        reasoning: v
            .get("reasoning")
            .and_then(|r| r.as_str())
            .unwrap_or("revalidated")
            .to_string(),
        rebuttals: fiora_core::RebuttalAnswers {
            parameterized: b("parameterized"),
            reachable: b("reachable"),
            business_method: b("business_method"),
            allowlisted: b("allowed"),
            user_input_controlled: b("user_input_controlled"),
            protected_by_guard: b("protected_by_guard"),
            notes: rebut
                .and_then(|r| r.get("notes"))
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string(),
        },
    })
}

/// Cheap triage over candidate text only. Falls back to heuristic ordering
/// when the budget model is unavailable. Scheduling only — nothing discarded.
fn run_triage(
    runner: &PiRunner,
    root: &Path,
    ledger: &Ledger,
    work: &[(String, Vec<fiora_core::Candidate>)],
    cfg: &ProcessConfig,
) -> Result<HashMap<String, String>, PipelineError> {
    let mut map = HashMap::new();
    let mut blob = String::new();
    for (_rel, cands) in work {
        for c in cands {
            map.insert(c.id.clone(), heuristic_priority(c));
            blob.push_str(&format!(
                "- id={} slug={} file={}:{} snippet={}\n",
                c.id,
                c.slug,
                c.file,
                c.line,
                c.snippet.chars().take(120).collect::<String>()
            ));
        }
    }
    if blob.is_empty() {
        return Ok(map);
    }
    let req = PiRequest {
        prompt: triage_prompt(&blob),
        model: cfg.budget_model.clone().or_else(|| cfg.model.clone()),
        thinking: Some(ThinkingLevel::Low),
        name: Some("triage".to_string()),
        session_dir: Some(root.join(".fiora").join("sessions")),
        system_prompt: None,
        timeout: None,
        tools: None,
        json_schema: None,
        force_schema_from_start: false,
    };
    if let Ok(out) = runner.run(root, &req) {
        if let Ok(items) =
            serde_json::from_str::<Vec<serde_json::Value>>(extract_json_array(&out.text))
        {
            for it in items {
                if let (Some(id), Some(p)) = (
                    it.get("id").and_then(|x| x.as_str()),
                    it.get("priority").and_then(|x| x.as_str()),
                ) {
                    map.insert(id.to_string(), p.to_string());
                }
            }
        }
    }
    // 噪音规则降级，两个来源合并：
    //   ① 历史 FP 率 > 80%（跨 run 累积，第一次跑没有历史）
    //   ② **本次**单规则命中 > 候选总数 20%：一条规则吃掉五分之一预算，几乎一定是写宽了
    //      （真实仓库实测 sqli-js-template 占 42%）。第一次跑就能拦住。
    let mut noisy = noisy_rules(ledger, 5);
    noisy.extend(noisy_rules_this_run(work));
    if !noisy.is_empty() {
        for (rel, cands) in work {
            let _ = rel;
            for c in cands {
                if noisy.contains_key(&c.slug) {
                    map.insert(c.id.clone(), "P2".to_string());
                }
            }
        }
        eprintln!(
            "triage: {} 条噪音规则（历史 FP 率 >80% 或本次命中 >20%）的候选降为 P2",
            noisy.len()
        );
    }
    Ok(map)
}

/// 测试文件判定：`*.test.ts` / `*.spec.ts` / `*_test.go` / `*Test.java` / `test_*` / `tests/` 目录。
/// 只认这些确定形状；`latest.ts` / `contest.ts` 这类不含分隔符的不算。
pub fn is_test_file(rel: &str) -> bool {
    let lower_rel = rel.to_ascii_lowercase();
    let name = lower_rel
        .rsplit('/')
        .next()
        .unwrap_or(&lower_rel)
        .to_string();
    let name = name.as_str();
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    // 只认「分隔出来的」test 段：`index.test.ts` / `foo_spec.go` / `bar-e2e.ts`。
    // `test-helpers.ts` / `testing/` 是**测试基础设施**，会随产品发布、能藏真 sink，不算。
    let segs: Vec<&str> = stem.split(['.', '_', '-']).collect();
    let last_is_test = segs.len() >= 2 && matches!(*segs.last().unwrap(), "test" | "spec" | "e2e");
    last_is_test
        || name.ends_with("_test.go")
        || name.ends_with("test.java")
        || name.ends_with("test.kt")
        || name.ends_with("tests.cs")
        || name.starts_with("test_")
        || name == "conftest.py"
        || lower_rel.contains("/tests/")
        || lower_rel.contains("/__tests__/")
        || lower_rel.contains("/e2e/")
        || lower_rel.contains("/fixtures/")
        // 仓库根下的 `tests/…`（没有前导斜杠）
        || lower_rel.starts_with("tests/")
        || lower_rel.starts_with("e2e/")
        || lower_rel.starts_with("fixtures/")
}

/// 按调用关系分批：先按优先级顺序（调用方已排好），把每个文件和它的被调文件
/// （若也在待判队列里）尽量塞进同一批，直到达到 `batch_files`。调用图来自 L2 索引
/// （内容哈希缓存，增量复跑不重算）。索引不可用时退化为顺序切分。
pub fn batch_by_call_graph(
    work: Vec<(String, Vec<fiora_core::Candidate>)>,
    batch_files: usize,
    root: &Path,
) -> Vec<Vec<(String, Vec<fiora_core::Candidate>)>> {
    // `work` 已按 triage 优先级排好：种子顺序沿用，高优先级文件先出批
    let order: Vec<String> = work.iter().map(|(rel, _)| rel.clone()).collect();
    let mut by_file: HashMap<String, Vec<fiora_core::Candidate>> = work.into_iter().collect();
    let index = fiora_evidence::callchain::CallIndex::index_repo(root);
    let mut batches: Vec<Vec<(String, Vec<fiora_core::Candidate>)>> = Vec::new();
    let mut taken: std::collections::HashSet<String> = Default::default();
    let cap = batch_files.max(1);
    // 种子顺序沿用 triage 优先级；每个批次 = 种子 + 它的被调文件（若也在队列里），
    // **再用后续未取的种子填满到 cap**。此前只放种子 + 被调文件：TS 单体仓库里
    // 大多数文件没有同仓被调文件（都在 node_modules），于是 296/336 个批次只有 1 个文件，
    // 判定会话数从 137 膨胀到 576（真实仓库实测）。
    while let Some(seed) = order.iter().find(|f| !taken.contains(*f)).cloned() {
        let mut batch: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
        let mut queue: Vec<String> = vec![seed.clone()];
        while let Some(f) = queue.pop() {
            if taken.contains(&f) || batch.len() >= cap {
                continue;
            }
            taken.insert(f.clone());
            if let Some(c) = by_file.remove(&f) {
                batch.push((f.clone(), c));
            }
            // 被调文件优先入队（同批）
            for callee in index.callee_files(&f) {
                if by_file.contains_key(&callee) && !taken.contains(&callee) {
                    queue.push(callee);
                }
            }
        }
        // 填满：按原顺序取下一个未取的文件。**跳过是别的文件被调方的文件**——
        // 它们该和自己的调用方同批，而不是被当作填充料抢走（否则 handler 永远等不到
        // 它的实现文件：实现文件先被前面的批次当填充拿走了）。
        // 先算出「还有谁在等它的被调方」的集合，再填充（避免借用冲突）
        // 受保护的不只是「被调方」，还有「自己有被调方在队列里的调用方」——
        // 否则 handler 会先被前面的批次当填充拿走，永远轮不到它当种子去拉实现文件。
        let mut protected: std::collections::HashSet<String> = Default::default();
        for o in order.iter().filter(|o| !taken.contains(*o)) {
            let callees: Vec<String> = index
                .callee_files(o)
                .into_iter()
                .filter(|c| by_file.contains_key(c))
                .collect();
            if !callees.is_empty() {
                protected.insert(o.clone());
                for c in callees {
                    protected.insert(c);
                }
            }
        }
        for f in order.iter() {
            if batch.len() >= cap {
                break;
            }
            if taken.contains(f) || protected.contains(f) {
                continue;
            }
            taken.insert(f.clone());
            if let Some(c) = by_file.remove(f) {
                batch.push((f.clone(), c));
            }
        }
        if !batch.is_empty() {
            batches.push(batch);
        }
    }
    batches
}

fn heuristic_priority(c: &fiora_core::Candidate) -> String {
    let s = format!("{} {}", c.slug, c.snippet).to_ascii_lowercase();
    if s.contains("exec") || s.contains("eval") || s.contains("rce") || s.contains("sqli") {
        "P0".to_string()
    } else if s.contains("auth") || s.contains("ssrf") || s.contains("traversal") {
        "P1".to_string()
    } else {
        "P2".to_string()
    }
}

/// 规则噪音统计：按规则 id（候选 slug）统计历史判定的 FP 率。
/// 真实仓库实测：`floor-headerinjection-go` / `floor-pathtraversal-*` 在 Go 上
/// 几乎全是误报（常量 Accept 头、本地日志），372 FP 对 48 TP。FP 率 > 80% 且样本 ≥ 5
/// 的规则标为噪音：triage 时它的候选直接排到 P2（便宜模型批次），不再抢 P0/P1。
/// 本次单规则命中 > 候选总数 20%：一条规则吃掉五分之一预算，几乎一定是写宽了
/// （真实仓库实测 sqli-js-template 占 42%）。不需要历史，第一次跑就能拦住。
pub fn noisy_rules_this_run(
    work: &[(String, Vec<fiora_core::Candidate>)],
) -> std::collections::HashMap<String, f64> {
    let total: usize = work.iter().map(|(_, c)| c.len()).sum();
    let mut out = std::collections::HashMap::new();
    if total == 0 {
        return out;
    }
    let mut per_rule: HashMap<&str, usize> = HashMap::new();
    for (_, cands) in work {
        for c in cands {
            *per_rule.entry(c.slug.as_str()).or_default() += 1;
        }
    }
    for (slug, n) in per_rule {
        if n * 5 > total {
            out.insert(slug.to_string(), n as f64 / total as f64);
        }
    }
    out
}

pub fn noisy_rules(ledger: &Ledger, min_samples: usize) -> std::collections::HashMap<String, f64> {
    let mut stats: HashMap<String, (usize, usize)> = HashMap::new(); // (fp, total)
    if let Ok(ids) = ledger.list_finding_ids() {
        for id in ids {
            let Ok(Some(f)) = ledger.load_finding(&id) else {
                continue;
            };
            let Some(v) = &f.verdict else { continue };
            let e = stats.entry(f.slug.clone()).or_insert((0, 0));
            e.1 += 1;
            if v.conclusion == fiora_core::VerdictConclusion::FalsePositive {
                e.0 += 1;
            }
        }
    }
    stats
        .into_iter()
        .filter(|(_, (fp, total))| *total >= min_samples && (*fp as f64 / *total as f64) > 0.8)
        .map(|(k, (fp, total))| (k, fp as f64 / total as f64))
        .collect()
}

fn extract_json_array(text: &str) -> &str {
    let s = crate::verdict::extract_json(text);
    if s.starts_with('[') {
        s
    } else {
        "[]"
    }
}

/// Render the batch context: candidates + pre-assembled evidence per file.
/// snippet 的「形状」：去掉标识符和字面量，只留结构。同一规则在同一文件里
/// 命中多处时 snippet 只差变量名，形状相同。
pub fn snippet_shape(snippet: &str) -> String {
    // 被调函数名（第一个标识符）保留：`fetch(req.query.url)` 和 `exec(req.query.cmd)`
    // 形状不能一样，方法名本身就是信号。只抽象参数里的标识符。
    let trimmed = snippet.trim_start();
    let head_end = trimmed
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
        .unwrap_or(trimmed.len());
    let (head, rest) = trimmed.split_at(head_end);
    let mut out = String::from(head);
    let mut prev_ident = false;
    for ch in rest.chars() {
        let is_ident = ch.is_alphanumeric() || ch == '_';
        if is_ident {
            if !prev_ident {
                out.push('X');
            }
        } else if !ch.is_whitespace() {
            out.push(ch);
        }
        prev_ident = is_ident;
    }
    out
}

fn render_batch(
    ledger: &Ledger,
    batch: &[(String, Vec<fiora_core::Candidate>)],
) -> Result<String, PipelineError> {
    let mut out = String::new();
    for (rel, cands) in batch {
        out.push_str(&format!("\n### File: {rel}\n"));
        // 同文件内「同规则 + 同形状」的候选合并成一行：真实仓库实测一个文件里
        // 同一条 floor-* 规则命中 5-10 处，snippet 只差一个变量名，逐条列出来
        // 既费 token 又让模型重复判同一件事。合并后一行列出全部 id，模型判一次。
        let mut groups: Vec<(String, String, Vec<&fiora_core::Candidate>)> = Vec::new();
        for c in cands {
            let shape = snippet_shape(&c.snippet);
            match groups
                .iter_mut()
                .find(|(s, sh, _)| *s == c.slug && *sh == shape)
            {
                Some((_, _, list)) => list.push(c),
                None => groups.push((c.slug.clone(), shape, vec![c])),
            }
        }
        for (slug, _, list) in groups {
            let first = list[0];
            let ids: Vec<&str> = list.iter().map(|c| c.id.as_str()).collect();
            let lines: Vec<u32> = list.iter().map(|c| c.line).collect();
            if list.len() == 1 {
                out.push_str(&format!(
                    "- candidate id={} slug={} line={} snippet: {}\n",
                    first.id,
                    first.slug,
                    first.line,
                    first.snippet.chars().take(200).collect::<String>()
                ));
            } else {
                out.push_str(&format!(
                    "- candidate ids=[{}] slug={} lines={:?} ({} same-shape hits, judge once) snippet: {}\n",
                    ids.join(","),
                    slug,
                    lines,
                    list.len(),
                    first.snippet.chars().take(200).collect::<String>()
                ));
            }
            if let Some(note) = &first.note {
                out.push_str(&format!(
                    "  note: {}\n",
                    note.chars().take(300).collect::<String>()
                ));
            }
            if let Some(eid) = &first.evidence_id {
                if let Some(ev) = ledger.load_evidence(eid).map_err(PipelineError::Io)? {
                    out.push_str(&format!(
                        "  evidence[{}]: grade={:?} entries={} sources={} chain={}\n",
                        ev.id,
                        ev.grade,
                        ev.entries.len(),
                        ev.sources.len(),
                        ev.call_chain
                            .iter()
                            .map(|h| format!("{}->{}({:?})", h.from, h.to, h.quality))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn agent_prov(
    run_id: &str,
    backend: &str,
    model: &str,
    thinking: &str,
    session_id: Option<&str>,
) -> AgentProvenance {
    AgentProvenance {
        backend: backend.to_string(),
        model: model.to_string(),
        thinking_level: thinking.to_string(),
        run_id: run_id.to_string(),
        session_id: session_id.map(str::to_string),
        cost: None,
    }
}

fn thinking_label(t: ThinkingLevel) -> &'static str {
    match t {
        ThinkingLevel::Off => "off",
        ThinkingLevel::Minimal => "minimal",
        ThinkingLevel::Low => "low",
        ThinkingLevel::Medium => "medium",
        ThinkingLevel::High => "high",
        ThinkingLevel::Xhigh => "xhigh",
        ThinkingLevel::Max => "max",
    }
}

pub fn load_info_md(root: &Path) -> String {
    std::fs::read_to_string(root.join("INFO.md")).unwrap_or_default()
}

// ---------- one judge batch (shared by every worker — single code path) ----------

#[derive(Debug, Default)]
struct BatchPart {
    findings: usize,
    refusals: usize,
    files: usize,
    cost: Cost,
}

#[allow(clippy::too_many_arguments)]
fn judge_batch(
    ctx: &RunContext,
    cfg: &ProcessConfig,
    run_id: &str,
    batch_idx: usize,
    batch: &[(String, Vec<fiora_core::Candidate>)],
    priorities: &HashMap<String, String>,
) -> Result<BatchPart, PipelineError> {
    let RunContext {
        runner,
        root,
        ledger,
        prompts_dir,
        tech_tags,
        info_md,
        ..
    } = *ctx;
    let mut part = BatchPart::default();

    // 分级深审：整批都是 P2 弱信号时换便宜模型（triage 的调度结论，不是字段猜测）。
    let p2_only = !priorities.is_empty()
        && batch.iter().all(|(_, cands)| {
            cands
                .iter()
                .all(|c| priorities.get(&c.id).is_some_and(|p| p == "P2"))
        });
    let (model, thinking) = if p2_only {
        (
            cfg.budget_model.clone().or_else(|| cfg.model.clone()),
            cfg.budget_thinking,
        )
    } else {
        (cfg.model.clone(), cfg.thinking)
    };

    let batch_context = render_batch(ledger, batch)?;
    let prompt = load_or_default(
        prompts_dir,
        "judge",
        &judge_prompt_with(
            info_md,
            tech_tags,
            &batch_context,
            &cfg.severity_scope,
            ctx.hunt_memo,
            prompts_dir,
        ),
    );
    let mut agent = agent_prov(
        run_id,
        "pi",
        model.as_deref().unwrap_or("default"),
        thinking_label(thinking),
        None,
    );

    let req = PiRequest {
        prompt,
        model,
        thinking: Some(thinking),
        name: Some(format!("{run_id}-judge-{batch_idx}")),
        // 会话随项目走：.fiora/sessions —— provenance 里的 session id 在任何
        // 机器上 `pi --resume` 都能回放（durable 证据链可移植）
        session_dir: Some(root.join(".fiora").join("sessions")),
        system_prompt: None,
        timeout: None,
        tools: None,
        // 解码期保证合法 JSON：括号/层级错位从根上消失（见 assets/pi/json-schema.mjs）
        json_schema: Some(crate::verdict::judge_output_schema()),
        force_schema_from_start: false,
    };
    let outcome = runner.run(root, &req)?;
    part.cost.merge(&outcome.cost);
    agent.session_id = outcome.session_id.clone();
    // provider 错误（400/429/5xx）pi 仍 exit 0，只在 stopReason=error 里带。
    // 此前直接走到 parse → 空 text → 修复轮 → 再失败 → 整个 run 退出
    // （真实仓库实测：mimo 发了一个空名 tool_call，API 回 400，138 批跑了 4 批就死）。
    // 一个批次的 provider 错误不该杀掉整场：记为该批全部拒答（留痕），继续下一批。
    if !outcome.errors.is_empty() {
        let err = outcome.errors.join("; ");
        for (rel, _cands) in batch {
            ledger
                .append_analysis(
                    rel,
                    fiora_core::AnalysisEntry {
                        run_id: run_id.to_string(),
                        agent: agent.clone(),
                        at: fiora_core::util::now_iso(),
                        summary: format!(
                            "provider error, batch not judged: {}",
                            err.chars().take(200).collect::<String>()
                        ),
                        finding_ids: vec![],
                        refused: Some(true),
                        refusal_note: Some(format!("provider error: {err}")),
                    },
                )
                .map_err(PipelineError::Io)?;
            ledger
                .complete(rel, FileStatus::Analyzed)
                .map_err(PipelineError::Io)?;
            part.files += 1;
        }
        ledger
            .record_cost(run_id, &outcome.cost, &fiora_core::util::now_iso())
            .map_err(PipelineError::Io)?;
        part.refusals += 1;
        eprintln!("process: batch {batch_idx} skipped (provider error): {err}");
        return Ok(part);
    }

    let first = match parse_judge_output(&outcome.text) {
        Ok(o) => o,
        Err(violation) => {
            // one repair attempt, then per-item salvage: invalid entries fall
            // into the refusal log, valid findings are kept (no silent loss).
            // 违约与「不是 JSON」要用不同的修复提示：前者必须把违规点喂回去，
            // 否则模型原样重发，一份真阳性就被降级成 refusal。
            let prompt = if violation.starts_with("judge output is not valid JSON") {
                json_repair_prompt(&req.prompt, &outcome.text)
            } else {
                contract_repair_prompt(&req.prompt, &violation, &outcome.text)
            };
            let repair = PiRequest {
                prompt,
                force_schema_from_start: true,
                ..req.clone()
            };
            let fixed = runner.run(root, &repair)?;
            part.cost.merge(&fixed.cost);
            let repaired = parse_judge_output(&fixed.text)
                .unwrap_or_else(|_| crate::verdict::salvage_findings(&fixed.text));
            // 修复轮可能「修过头」：冷跑实测模型把 violation 没点名的 enclosing_fn 也清空了，
            // 修出来的比原来更差。只在修复结果确实更好（拒答更少）时采用，否则保留原输出
            // 走逐条抢救——原输出里合法的条目还能救回来。
            let original = crate::verdict::salvage_findings(&outcome.text);
            if repaired.refusals.len() < original.refusals.len() {
                repaired
            } else {
                original
            }
        }
    };

    // 「合法 JSON，但缺必填字段」是最常见的丢真阳性方式（实测：模型漏写
    // `severity`，其余字段全对）。和结构性违约一样，这是一次可修的机会——
    // 把 serde 的原话喂回去。只在修复结果确实少了 refusal 时才采用；修不回来
    // 就保留原输出，refusal 照实记，不静默放过。
    let output = if first
        .refusals
        .iter()
        .any(|r| r.starts_with("unparseable finding"))
    {
        let errors = first
            .refusals
            .iter()
            .map(|r| {
                r.replace(
                    "unparseable finding dropped to refusal log: ",
                    "schema error: ",
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        let repair = PiRequest {
            prompt: contract_repair_prompt(&req.prompt, &errors, &outcome.text),
            force_schema_from_start: true,
            ..req.clone()
        };
        let fixed = runner.run(root, &repair)?;
        part.cost.merge(&fixed.cost);
        match parse_judge_output(&fixed.text) {
            Ok(ok) if ok.refusals.len() < first.refusals.len() => ok,
            _ => first,
        }
    } else {
        first
    };

    let ids = absorb(root, ledger, &output, &agent, outcome.session_id.as_deref())?;
    part.findings = ids.len();
    part.refusals = output.refusals.len();

    for (rel, _cands) in batch {
        // 租约可能在本批判定期间被别的进程偷走（TTL 过期 + 对方 claim）：
        // 那时本批的结论已过期，不落账、不覆盖对方的状态。
        if ledger.is_leased_by(rel, run_id)? {
            ledger
                .append_analysis(
                    rel,
                    fiora_core::AnalysisEntry {
                        run_id: run_id.to_string(),
                        agent: agent.clone(),
                        at: fiora_core::util::now_iso(),
                        // 候选非空但本批既无发现也无拒答 = 模型判「无问题」。
                        // 此前这种情况账本里 refused=False、findingIds=[]，什么都没留——
                        // 违反「不静默丢失」（真实仓库实测：rag_siem.go 的候选无声消失）。
                        summary: if ids.is_empty() && output.refusals.is_empty() {
                            format!(
                                "{} candidate(s) judged clean (no finding, no refusal)",
                                _cands.len()
                            )
                        } else {
                            format!("{} finding(s) this pass", ids.len())
                        },
                        finding_ids: ids.clone(),
                        refused: Some(!output.refusals.is_empty()),
                        refusal_note: if output.refusals.is_empty() {
                            None
                        } else {
                            Some(output.refusals.join("; "))
                        },
                    },
                )
                .map_err(PipelineError::Io)?;
            ledger
                .complete(rel, FileStatus::Analyzed)
                .map_err(PipelineError::Io)?;
            part.files += 1;
        }
    }

    ledger
        .record_cost(run_id, &outcome.cost, &fiora_core::util::now_iso())
        .map_err(PipelineError::Io)?;
    Ok(part)
}
