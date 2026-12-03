//! M3 tests: verdict contract, full pipeline (triage→judge→revalidate) over a
//! smart fake pi that answers differently per prompt, and the chain engine.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use fiora_core::id::candidate_id;
use fiora_core::{Candidate, CandidateChannel, FileStatus, Ledger, Severity, VerdictConclusion};
use fiora_processor::{
    chain_from_composition, parse_judge_output, persist_chains, process_pending, CompositionKind,
    PiRunner, ProcessConfig, ThinkingLevel,
};
use tempfile::TempDir;

const JUDGE_PAYLOAD: &str = r#"{"findings":[{"slug":"sqli-sprintf-into-where","category":"sqli","title":"QueryUser 存在 SQL 注入","severity":"HIGH","file":"api/vuln.go","line":12,"sink_symbol":"db.Exec","enclosing_fn":"QueryUser","description":"用户输入 q 经 fmt.Sprintf 拼进原始 SQL。\n未参数化。","impact":"攻击者可拖库、篡改任意用户数据","data_flow":"POST /login -> QueryUser -> db.Exec","evidence":{"entries":[{"symbol":"POST /login","file":"api/routes.go","line":5,"route":"/login"}],"call_chain":[{"from":"POST /login","to":"QueryUser","quality":"traced"},{"from":"QueryUser","to":"db.Exec","quality":"traced"}],"sources":[{"symbol":"q","file":"api/vuln.go","line":11}]},"verdict":{"conclusion":"true-positive","confidence":"high","evidence_ref":"auto","reasoning":"六问全部不成立：字符串拼接、POST /login 可达、q 用户可控","rebuttals":{"parameterized":false,"reachable":true,"business_method":false,"allowed":false,"user_input_controlled":true,"protected_by_guard":false,"notes":"db.Exec receives fmt.Sprintf output"}},"repro_pack":{"preconditions":["valid session"],"request":"curl -X POST /login --data \"name=x' OR 1=1--\"","expected":"empty result","actual":"full table dump","status":"inferred"}}],"refusals":[]}"#;

const REVALIDATE_PAYLOAD: &str = r#"{"conclusion":"false-positive","confidence":"high","reasoning":"the value comes from a validated internal config, not user input; original claim of user control was wrong","rebuttals":{"parameterized":null,"reachable":true,"business_method":null,"allowed":null,"user_input_controlled":false,"protected_by_guard":null,"notes":"re-traced the source: it is config.Get, not request input"}}"#;

const TRIAGE_PAYLOAD: &str = r#"[]"#;

/// Smart fake pi: answers the judge prompt with a TP finding, the revalidation
/// prompt with a verdict flip, everything else with an empty array.
fn smart_fake_pi(dir: &TempDir) -> PathBuf {
    let bin = dir.path().join("fake-pi");
    // serde_json string literals are valid Python literals, so the payloads
    // embed cleanly via json.loads(...).
    let script = format!(
        r#"#!/usr/bin/env python3
import sys, json
prompt = sys.argv[-1] if len(sys.argv) > 1 else ""
if "EITHER direction" in prompt:
    payload = json.loads({reval})
elif "evidence-backed code audit" in prompt:
    payload = json.loads({judge})
else:
    payload = json.loads({triage})
events = [
  {{"type":"session","version":3,"id":"sess-9","timestamp":"t","cwd":"r"}},
  {{"type":"message_end","message":{{"role":"assistant","content":[{{"type":"text","text":json.dumps(payload)}}]}}}},
  {{"type":"message_update","usage":{{"input":1000,"output":400,"cacheRead":0,"cacheWrite":0,"totalTokens":1400,"cost":{{"input":0,"output":0,"cacheRead":0,"cacheWrite":0,"total":0.05}}}}}},
  {{"type":"agent_settled","aborted":False}},
]
print("\n".join(json.dumps(e) for e in events))
"#,
        judge = serde_json::to_string(JUDGE_PAYLOAD).unwrap(),
        reval = serde_json::to_string(REVALIDATE_PAYLOAD).unwrap(),
        triage = serde_json::to_string(TRIAGE_PAYLOAD).unwrap(),
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn candidate(slug: &str, file: &str, line: u32) -> Candidate {
    Candidate {
        id: candidate_id(slug, file, line),
        slug: slug.to_string(),
        matcher_id: slug.to_string(),
        channel: CandidateChannel::Rule,
        file: file.to_string(),
        line,
        end_line: None,
        snippet: "db.Exec(fmt.Sprintf(...))".to_string(),
        note: None,
        evidence_id: None,
    }
}

#[test]
fn judge_validation_rejects_tp_without_traced_evidence() {
    let bad = r#"{"findings":[{"slug":"x","category":"sqli","title":"t","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"s","enclosing_fn":"f","description":"d","verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"reachable":true,"notes":""}}}],"refusals":[]}"#;
    assert!(
        parse_judge_output(bad).is_err(),
        "TP without entry+chain must be rejected"
    );

    let unreachable = r#"{"findings":[{"slug":"x","category":"sqli","title":"t","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"s","enclosing_fn":"f","description":"d","evidence":{"entries":[{"symbol":"GET /","file":"a.go","line":1}],"call_chain":[{"from":"GET /","to":"s","quality":"traced"}]},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"reachable":false,"notes":""}}}],"refusals":[]}"#;
    assert!(
        parse_judge_output(unreachable).is_err(),
        "TP with reachable=false must be rejected"
    );
}

#[test]
fn pipeline_end_to_end_judge_and_revalidate_flip() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();
    ledger.init_file("api/vuln.go").unwrap();
    ledger
        .merge_candidates(
            "api/vuln.go",
            vec![candidate("sqli-sprintf-into-where", "api/vuln.go", 12)],
        )
        .unwrap();
    ledger.init_file("api/clean.go").unwrap(); // no candidates -> explicit skip

    let bin = smart_fake_pi(&dir);
    let runner = PiRunner::from_binary(bin);
    let cfg = ProcessConfig {
        batch_files: 5,
        workers: 1,
        revalidate: true,
        thinking: ThinkingLevel::High,
        ..Default::default()
    };

    let summary = process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "run-1",
            prompts_dir: None,
            tech_tags: &["gin".to_string()],
            info_md: "demo service",
            hunt_memo: None,
        },
        &cfg,
    )
    .unwrap();

    assert_eq!(summary.findings, 1);
    assert_eq!(summary.files_analyzed, 1);
    assert_eq!(summary.revalidated, 1);
    assert!(summary.cost.usd > 0.0, "cost accounted");

    // finding landed with stable identity and traced evidence
    let ids = ledger.list_finding_ids().unwrap();
    assert_eq!(ids.len(), 1);
    let f = ledger.load_finding(&ids[0]).unwrap().unwrap();
    assert_eq!(f.severity, Severity::High);
    // revalidation flipped the verdict TP -> FP (adversarial pass did its job)
    assert_eq!(
        f.verdict.as_ref().unwrap().conclusion,
        VerdictConclusion::FalsePositive
    );
    assert_eq!(
        f.verdict.as_ref().unwrap().reasoning,
        "the value comes from a validated internal config, not user input; original claim of user control was wrong"
    );

    // evidence got upgraded from the agent's traced chain
    let ev = ledger
        .load_evidence(&f.evidence_ref.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(ev.call_chain.len(), 2);

    // anti-leak accounting: the clean file has an explicit row, not silence
    let clean = ledger.load_file("api/clean.go").unwrap().unwrap();
    assert_eq!(clean.status, FileStatus::Skipped);
    assert_eq!(clean.analysis_history.len(), 1);
    assert!(clean.analysis_history[0].summary.contains("no candidates"));

    // the judged file is analyzed with history + refusal tracking fields
    let judged = ledger.load_file("api/vuln.go").unwrap().unwrap();
    assert_eq!(judged.status, FileStatus::Analyzed);
    assert_eq!(judged.analysis_history.len(), 1);
    assert_eq!(judged.analysis_history[0].refused, Some(false));
}

#[test]
fn chain_from_composition_only_references_real_findings() {
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path().join(".fiora")).unwrap();

    let tp = |category: &str, title: &str, file: &str, sev: Severity| fiora_core::Finding {
        id: fiora_core::id::finding_id(category, "sink", title),
        slug: category.to_string(),
        title: title.to_string(),
        severity: sev,
        severity_source: fiora_core::SeveritySource::Judge,
        category: category.to_string(),
        file: file.to_string(),
        line: 1,
        end_line: None,
        sink_symbol: "sink".to_string(),
        enclosing_fn: title.to_string(),
        probe_shape: None,
        description: String::new(),
        impact: None,
        preconditions: vec![],
        data_flow: None,
        evidence_ref: None,
        repro_pack: None,
        verdict: Some(fiora_core::Verdict {
            conclusion: VerdictConclusion::TruePositive,
            confidence: fiora_core::Confidence::High,
            evidence_ref: None,
            reasoning: "r".to_string(),
            rebuttals: fiora_core::RebuttalAnswers {
                parameterized: Some(false),
                reachable: Some(true),
                business_method: Some(false),
                allowlisted: Some(false),
                user_input_controlled: Some(true),
                protected_by_guard: Some(false),
                notes: String::new(),
            },
        }),
        chain_ids: vec![],
        agent: None,
        verification: None,
        verification_history: vec![],
        revalidated_at: None,
        reach_tier: None,
    };
    let a = tp("ssrf", "webhook SSRF", "api/proxy.go", Severity::High);
    let b = tp(
        "path-traversal",
        "任意文件写",
        "api/files.go",
        Severity::High,
    );
    for f in [&a, &b] {
        ledger.upsert_finding(f.clone()).unwrap();
    }
    let known: std::collections::HashSet<String> =
        ledger.list_finding_ids().unwrap().into_iter().collect();

    // A composition that references two real findings becomes a chain.
    let comp = tp(
        "composition",
        "SSRF → 写文件 → RCE",
        "api/proxy.go",
        Severity::Critical,
    );
    let chain = chain_from_composition(
        &comp,
        CompositionKind::Stacking,
        &[a.id.clone(), b.id.clone(), "ghost".to_string()],
        &known,
    )
    .expect("two real steps = a chain");
    assert_eq!(chain.steps.len(), 2, "unknown observation ids are dropped");
    assert_eq!(chain.pattern, fiora_core::ChainPattern::Stacking);
    assert_eq!(chain.severity, Severity::Critical);
    assert_eq!(persist_chains(&ledger, &[chain]).unwrap(), 1);
    let linked = ledger.load_finding(&a.id).unwrap().unwrap();
    assert!(
        !linked.chain_ids.is_empty(),
        "steps are linked back into the chain"
    );

    // Fewer than two real steps = no chain (a single finding is not a composition).
    assert!(chain_from_composition(
        &comp,
        CompositionKind::Dataflow,
        std::slice::from_ref(&a.id),
        &known
    )
    .is_none());
}

#[test]
fn parallel_workers_process_every_file_exactly_once() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();

    // 6 files each with a candidate -> 6 batches at batch_files=1
    let mut files = Vec::new();
    for i in 0..6 {
        let rel = format!("api/mod{i}.go");
        ledger.init_file(&rel).unwrap();
        ledger
            .merge_candidates(&rel, vec![candidate("sqli-sprintf-into-where", &rel, 12)])
            .unwrap();
        files.push(rel);
    }

    let bin = smart_fake_pi(&dir);
    let runner = PiRunner::from_binary(bin);
    let cfg = ProcessConfig {
        batch_files: 1,
        workers: 4,
        revalidate: false,
        thinking: ThinkingLevel::High,
        ..Default::default()
    };

    let summary = process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "run-par",
            prompts_dir: None,
            tech_tags: &[],
            info_md: "",
            hunt_memo: None,
        },
        &cfg,
    )
    .unwrap();

    assert_eq!(summary.batches, 6, "all batches processed");
    assert_eq!(summary.files_analyzed, 6);
    for rel in &files {
        let rec = ledger.load_file(rel).unwrap().unwrap();
        assert_eq!(
            rec.status,
            fiora_core::FileStatus::Analyzed,
            "{rel} not analyzed"
        );
        assert_eq!(
            rec.analysis_history.len(),
            1,
            "{rel} processed {} times",
            rec.analysis_history.len()
        );
        assert!(rec.locked_by_run_id.is_none(), "{rel} left locked");
    }
    // stable-identity merge: the same judge output across 6 batches collapses
    // into one deduplicated finding set (append-only, never duplicated)
    assert_eq!(ledger.list_finding_ids().unwrap().len(), 1);
}

#[test]
fn verdict_vocabulary_is_real_model_tolerant() {
    use fiora_core::VerdictConclusion as VC;
    use fiora_processor::verdict::parse_conclusion;

    // legitimate doubt vocabulary maps to Uncertain instead of hard-failing
    assert_eq!(parse_conclusion("needs-more-info").unwrap(), VC::Uncertain);
    assert_eq!(parse_conclusion("inconclusive").unwrap(), VC::Uncertain);
    assert_eq!(parse_conclusion("uncertain").unwrap(), VC::Uncertain);
    assert!(parse_conclusion("banana").is_err());
}

#[test]
fn salvage_keeps_valid_findings_and_logs_the_broken_ones() {
    use fiora_processor::verdict::salvage_findings;

    let mixed = r#"{"findings":[
      {"slug":"sqli","category":"sqli","title":"good finding","severity":"HIGH",
       "file":"a.go","line":1,"sink_symbol":"db.Exec","enclosing_fn":"F","description":"d","impact":"可拖库",
       "evidence":{"entries":[{"symbol":"GET /","file":"a.go","line":1}],
                   "call_chain":[{"from":"GET /","to":"F","quality":"traced"}]},
       "repro_pack":{"preconditions":[],"request":"curl http://x/","expected":"e","actual":"a","status":"inferred"},
       "verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r",
                  "rebuttals":{"reachable":true,"notes":""}}},
      {"slug":"x","title":"broken entry","severity":"NONSENSE","file":"b.go","line":2,
       "sink_symbol":"s","enclosing_fn":"g","description":"d",
       "verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r",
                  "rebuttals":{"reachable":true,"notes":""}}}
    ],"refusals":[]}"#;

    let out = salvage_findings(mixed);
    assert_eq!(out.findings.len(), 1, "valid finding kept");
    assert_eq!(out.findings[0].title, "good finding");
    assert_eq!(
        out.refusals.len(),
        1,
        "broken entry lands in the refusal log, not silence"
    );
    assert!(out.refusals[0].contains("salvaged-out") || out.refusals[0].contains("unparseable"));
}

#[test]
fn poc_kind_dispatches_by_sink_family() {
    use fiora_processor::verdict::{poc_kind, PocKind};

    let mk = |category: &str, title: &str| fiora_core::Finding {
        id: format!("t-{category}-{title}"),
        slug: category.into(),
        title: title.into(),
        severity: fiora_core::Severity::High,
        severity_source: fiora_core::SeveritySource::Judge,
        category: category.into(),
        file: "a.go".into(),
        line: 1,
        end_line: None,
        sink_symbol: "s".into(),
        enclosing_fn: "f".into(),
        probe_shape: None,
        description: title.into(),
        impact: None,
        preconditions: vec![],
        data_flow: None,
        evidence_ref: None,
        repro_pack: None,
        verdict: None,
        chain_ids: vec![],
        agent: None,
        verification: None,
        verification_history: vec![],
        revalidated_at: None,
        reach_tier: None,
    };
    let zmq = mk("insecure-deserialization", "ZMQ unpickle");
    let eval = mk("code-injection", "eval 数据集");
    let ssrf = mk("ssrf", "图片 URL 抓取");
    let file = mk("path-traversal", "任意文件覆写");

    // B1 PoC 形态分派
    assert_eq!(poc_kind(&zmq), PocKind::CodeExec);
    assert_eq!(poc_kind(&eval), PocKind::CodeExec);
    assert_eq!(poc_kind(&ssrf), PocKind::Network);
    assert_eq!(poc_kind(&file), PocKind::FileOp);
}

#[test]
fn audit_trace_parses_pi_session_into_fiora_events() {
    use fiora_processor::{find_session_file, parse_session, render_trace, TraceEvent};
    let dir = TempDir::new().unwrap();
    let sessions = dir.path().join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    // 模拟持久会话 JSONL（pi 格式：message entries）
    // 真实 pi 会话格式：session 头 / thinking 块 / toolCall(name,arguments) / 时间戳文件名
    let lines = [
        r#"{"type":"session","version":3,"id":"sess-abc","timestamp":"t","cwd":"/r"}"#,
        r#"{"type":"message","id":"1","message":{"role":"system","content":"","sections":{"preamble":"judge"},"toolsAdded":[{"name":"read"},{"name":"grep"}]}}"#,
        r#"{"type":"message","id":"2","message":{"role":"user","content":[{"type":"text","text":"审计这个文件"}]}}"#,
        r#"{"type":"message","id":"3","message":{"role":"assistant","model":"mimo/mimo-v2.6-flash","content":[{"type":"thinking","thinking":"先想想入口"},{"type":"text","text":"先看入口点"},{"type":"toolCall","id":"c1","name":"grep","arguments":{"pattern":"pickle"}}]}}"#,
        r#"{"type":"message","id":"4","message":{"role":"toolResult","toolName":"grep","content":[{"type":"text","text":"io_struct.py:2737 pickle.loads"}],"isError":false}}"#,
        r#"{"type":"message","id":"5","message":{"role":"assistant","content":[{"type":"text","text":"结论：反序列化 RCE"}]}}"#,
        r#"{"type":"bogus-entry","id":"6"}"#,
    ];
    // 真实文件名形态：时间戳_uuid
    std::fs::write(
        sessions.join("2026-01-01T00-00-00-000Z_sess-abc.jsonl"),
        lines.join("\n"),
    )
    .unwrap();

    // 定位（按 id 子串命中时间戳文件名）+ 解析 + 渲染
    let file = find_session_file(&sessions, "sess-abc").expect("session file located");
    let trace = parse_session("sess-abc", &file);
    assert_eq!(trace.model.as_deref(), Some("mimo/mimo-v2.6-flash"));
    assert_eq!(
        trace.events.len(),
        7,
        "unknown entries skipped, no chain break"
    );
    assert!(
        matches!(&trace.events[0], TraceEvent::PromptLoaded { tools } if tools.contains(&"grep".to_string()))
    );
    assert!(matches!(&trace.events[1], TraceEvent::Task { .. }));
    assert!(
        matches!(&trace.events[2], TraceEvent::Reasoning { text } if text.contains("先想想入口")),
        "thinking 块必须渲染"
    );
    assert!(matches!(&trace.events[3], TraceEvent::Reasoning { .. }));
    assert!(
        matches!(&trace.events[4], TraceEvent::ToolCall { tool, .. } if tool == "grep"),
        "真实 toolCall 格式必须解析"
    );
    assert!(matches!(
        &trace.events[5],
        TraceEvent::ToolResult { ok: true, .. }
    ));

    let rendered = render_trace(&trace);
    assert!(rendered.contains("[任务]"), "task rendered");
    assert!(rendered.contains("[工具] grep"), "tool call rendered");
    assert!(rendered.contains("先想想入口"), "thinking rendered");
    assert!(
        rendered.contains("pickle.loads"),
        "tool result excerpt rendered"
    );
    assert!(
        rendered.contains("结论：反序列化 RCE"),
        "final reasoning rendered"
    );
}

#[test]
fn json_repair_prompt_must_carry_original_task() {
    // 回归锁定：修复请求丢任务上下文会让 agent 返回 []，静默吞掉整批判定
    use fiora_processor::prompts::json_repair_prompt;
    let repair = json_repair_prompt(
        "审计 client.go 的 APIEndpoint 流",
        "{\"findings\":[{\"slug\":\"a\",\"evidence\":{{\"entries\":[]}}],\"refusals\":[]}",
    );
    assert!(
        repair.contains("审计 client.go"),
        "原始任务必须在修复请求里"
    );
    assert!(
        repair.contains("line 1 column"),
        "解析器原话要喂回去，否则模型原样重发"
    );
    assert!(repair.contains("Previous reply"), "旧回复保留");
    assert!(repair.contains("ONLY the JSON value"), "收口指令保留");
}

#[test]
fn explore_output_accepts_hunting_protocol_shape() {
    // 狩猎协议输出 {"findings":[...],"coverage":[...]}，兼容裸数组
    use fiora_processor::semantic::{parse_explore, parse_findings};
    let v1 = r#"{"findings":[{"file":"a.go","line":1,"slug":"race","note":"n","snippet":"s"}],
                 "coverage":[{"module":"pkg/x","status":"clean","reason":"no entry"}]}"#;
    assert_eq!(parse_findings(v1).unwrap().len(), 1);
    let (_, cov) = parse_explore(v1).unwrap();
    assert_eq!(cov.len(), 1);
    assert_eq!(cov[0].module, "pkg/x");
    assert_eq!(cov[0].status, "clean");
    let v2 = r#"[{"file":"b.go","line":2,"slug":"x","note":"n","snippet":"s"}]"#;
    assert_eq!(parse_findings(v2).unwrap().len(), 1, "裸数组兼容");
}

#[test]
fn hunt_plan_parses_hypotheses_and_priorities() {
    // plan/execute 分离：规划会话输出 → 假设清单（执行会话按此分工）
    use fiora_processor::parse_plan;
    let plan = parse_plan(
        r#"{"hypotheses":[
            {"id":"H1","area":"pkg/proxy","claim":"url 参数直达 http.Get","targets":["proxy.go"],"priority":1},
            {"id":"H2","area":"pkg/auth","claim":"中间件顺序导致路由裸奔","targets":["app.go"],"priority":2}
          ],"coverage":[{"module":"pkg/x","angle":"check creds"}]}"#,
    )
    .unwrap();
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[0].priority, 1);
    assert_eq!(plan[0].targets, vec!["proxy.go"]);
    // 空/无 hypotheses 均安全
    assert!(parse_plan(r#"{"coverage":[]}"#).unwrap().is_empty());
}

#[test]
fn tech_highlights_cover_security_critical_families() {
    // 威胁画像是可积累资产：序列化/认证/队列/云SDK/RPC/XML 六族必须在列
    use fiora_processor::prompts::tech_highlights;
    let h = tech_highlights(&[
        "serialization".into(),
        "jwt".into(),
        "kafka".into(),
        "cloudsdk".into(),
        "grpc".into(),
        "xml".into(),
    ]);
    for kw in [
        "序列化/编解码",
        "认证/令牌框架",
        "消息队列/缓存/NoSQL",
        "云 SDK/对象存储",
        "RPC/服务间调用",
        "XML 处理",
    ] {
        assert!(h.contains(kw), "威胁画像缺族: {kw}");
    }
}

#[test]
fn composition_inventory_carries_safety_assumptions() {
    // super-0day 狩猎面：FP 的"因为 XX 所以安全"是待击破的保证——必须进清单
    use fiora_core::{Confidence, Finding, RebuttalAnswers, Severity, Verdict, VerdictConclusion};
    use fiora_processor::{build_inventory, compose_prompt, parse_compositions};
    let f = Finding {
        id: "aaa".into(),
        slug: "x".into(),
        title: "placements 字段可写".into(),
        severity: Severity::Bug,
        severity_source: fiora_core::SeveritySource::Judge,
        category: "logic".into(),
        file: "a.go".into(),
        line: 1,
        end_line: None,
        sink_symbol: "write".into(),
        enclosing_fn: "f".into(),
        probe_shape: None,
        description: "d".into(),
        impact: None,
        preconditions: vec![],
        data_flow: Some("x -> y".into()),
        evidence_ref: None,
        repro_pack: None,
        verification: None,
        verification_history: vec![],
        revalidated_at: None,
        reach_tier: None,
        verdict: Some(Verdict {
            conclusion: VerdictConclusion::FalsePositive,
            confidence: Confidence::High,
            evidence_ref: None,
            reasoning: "由调度器写入，用户不可伪造".into(),
            rebuttals: RebuttalAnswers {
                parameterized: None,
                reachable: Some(false),
                business_method: Some(true),
                allowlisted: Some(true),
                user_input_controlled: None,
                protected_by_guard: Some(true),
                notes: String::new(),
            },
        }),
        chain_ids: vec![],
        agent: None,
    };
    let leads = vec!["线索：controller 键无属主校验".to_string()];
    let inv = build_inventory(&[f], &leads);
    assert_eq!(inv.len(), 2);
    assert!(
        inv[0].safety.contains("调度器写入"),
        "FP 否决理由=安全假设必入清单"
    );
    assert!(inv[0].safety.contains("[有守卫]"), "rebuttal 标记聚合");
    let p = compose_prompt(&inv, &[], None);
    assert!(p.contains("ASSUMPTION BREAK"), "组合模式词表在场");
    assert!(p.contains("controller 键无属主校验"), "线索入清单");
    // 解析兼容
    let comps = parse_compositions(r#"{"compositions":[{"id":"C1","chain":["aaa","lead-0"],"claim":"调度器签名可伪造","impact":"接管","preconditions":["可写该字段"],"missing_link":""}]}"#).unwrap();
    assert_eq!(comps.len(), 1);
    assert_eq!(comps[0]["chain"][1], "lead-0");
}
#[test]
fn contract_repair_prompt_quotes_the_violation_and_offers_a_demotion_path() {
    // 违约修复不能复用「不是 JSON」的提示：必须把违规点喂回去，并允许诚实降级
    let p = fiora_processor::prompts::contract_repair_prompt(
        "TASK",
        "finding 'X' claims true-positive without impact analysis",
        "{\"findings\":[]}",
    );
    assert!(p.contains("TASK"));
    assert!(p.contains("without impact analysis"), "违规点必须回传: {p}");
    assert!(p.contains("uncertain"), "必须给出诚实降级出口: {p}");
    assert!(p.contains("repro_pack"));
    assert!(p.contains("Previous reply"));
}

#[test]
fn a_finding_missing_a_required_field_gets_one_repair_round() {
    // 实测缺陷：模型把 severity 漏了，其余字段全对 —— 旧行为是直接丢进
    // refusal 日志，一条真阳性就这样消失。合法 JSON + 缺字段也属于可修违约，
    // 必须把 serde 的原话喂回去（和结构性违约同等对待）。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();
    ledger.init_file("api/vuln.go").unwrap();
    ledger
        .merge_candidates(
            "api/vuln.go",
            vec![candidate("sqli-sprintf-into-where", "api/vuln.go", 12)],
        )
        .unwrap();

    let dropped = JUDGE_PAYLOAD.replace("\"severity\":\"HIGH\",", "");
    assert!(dropped.len() < JUDGE_PAYLOAD.len(), "payload 真的少了字段");
    let bin = dir.path().join("fake-pi");
    let script = format!(
        r#"#!/usr/bin/env python3
import sys, json
prompt = sys.argv[-1] if len(sys.argv) > 1 else ""
if "violated the audit contract" in prompt:
    payload = json.loads({fixed})
elif "evidence-backed code audit" in prompt:
    payload = json.loads({dropped})
else:
    payload = json.loads({triage})
events = [
  {{"type":"session","version":3,"id":"sess-7","timestamp":"t","cwd":"r"}},
  {{"type":"message_end","message":{{"role":"assistant","content":[{{"type":"text","text":json.dumps(payload)}}]}}}},
  {{"type":"message_update","usage":{{"input":1000,"output":400,"cacheRead":0,"cacheWrite":0,"totalTokens":1400,"cost":{{"input":0,"output":0,"cacheRead":0,"cacheWrite":0,"total":0.01}}}}}},
  {{"type":"agent_settled","aborted":False}},
]
print("\n".join(json.dumps(e) for e in events))
"#,
        fixed = serde_json::to_string(JUDGE_PAYLOAD).unwrap(),
        dropped = serde_json::to_string(&dropped).unwrap(),
        triage = serde_json::to_string(TRIAGE_PAYLOAD).unwrap(),
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = PiRunner::from_binary(bin);

    let summary = process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "run-1",
            prompts_dir: None,
            tech_tags: &["gin".to_string()],
            info_md: "demo service",
            hunt_memo: None,
        },
        &ProcessConfig {
            batch_files: 5,
            workers: 1,
            revalidate: false,
            thinking: ThinkingLevel::High,
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(summary.findings, 1, "修复轮把漏字段的发现救了回来");
    assert_eq!(summary.refusals, 0, "修好之后不该留 refusal");
    let file = ledger.load_file("api/vuln.go").unwrap().unwrap();
    let note = file.analysis_history[0]
        .refusal_note
        .clone()
        .unwrap_or_default();
    assert!(note.is_empty(), "refusal 日志应清空，实际: {note}");
}

#[test]
fn into_core_keeps_a_valid_reach_tier_and_drops_garbage() {
    use fiora_processor::verdict::{into_core, parse_judge_output};
    let agent = fiora_core::AgentProvenance {
        backend: "pi".into(),
        model: "m".into(),
        thinking_level: "high".into(),
        run_id: "r".into(),
        session_id: None,
        cost: None,
    };
    let mk = |tier: &str| {
        let text = format!(
            r#"{{"findings":[{{"slug":"x","category":"ssrf","title":"Webhook 可请求任意地址","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"http.Get","enclosing_fn":"f","description":"用户 URL 直达 http.Get。","impact":"可访问内网。","preconditions":["默认可打"],"reach_tier":"{tier}","evidence":{{"entries":[{{"symbol":"E","file":"r.go","line":1}}],"call_chain":[{{"from":"E","to":"sink","quality":"traced"}}]}},"repro_pack":{{"request":"curl x","expected":"y","actual":"z"}},"verdict":{{"conclusion":"true-positive","confidence":"high","reasoning":"白名单缺失。","rebuttals":{{"parameterized":false,"reachable":true}}}}}}]}}"#
        );
        let out = parse_judge_output(&text).unwrap();
        into_core(&out.findings[0], &agent).reach_tier
    };
    assert_eq!(mk("unconditional").as_deref(), Some("unconditional"));
    assert_eq!(mk("supply-chain").as_deref(), Some("supply-chain"));
    assert_eq!(mk("nonsense"), None, "非法枚举不落账，消费方回落关键词推断");
}

#[test]
fn repair_prompt_names_the_missing_brace_before_repro_pack() {
    // 冷跑实测（mimo-v2.6-pro）：最常见的错位是 verdict 没闭合就写 repro_pack。
    // 只给解析器原话（expected ',' or '}'）模型重发还是错的；必须指出具体位置。
    use fiora_processor::prompts::json_repair_prompt;
    use fiora_processor::verdict::missing_brace_before_repro;
    let bad = r#"{"findings":[{"slug":"x","category":"ssrf","title":"t","severity":"HIGH","file":"a.go","line":1,"sink_symbol":"s","enclosing_fn":"f","description":"d","impact":"i","evidence":{"entries":[{"symbol":"E","file":"r.go","line":1}],"call_chain":[{"from":"E","to":"s","quality":"traced"}]},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"reachable":true,"notes":"n"},"repro_pack":{"request":"curl x","expected":"y","actual":"z","status":"inferred"}}],"refusals":[]}"#;
    assert!(
        serde_json::from_str::<serde_json::Value>(bad).is_err(),
        "fixture must be malformed"
    );
    let at = missing_brace_before_repro(bad).expect("diagnosis must locate the missing brace");
    assert!(bad[at..].starts_with("},\"repro_pack\":{"));
    let prompt = json_repair_prompt("TASK", bad);
    assert!(prompt.contains("right before `\"repro_pack\"`"), "{prompt}");
    assert!(prompt.contains(&format!("at character {at}")));
    // 合法输出不误报
    assert_eq!(
        missing_brace_before_repro(r#"{"findings":[],"refusals":[]}"#),
        None
    );
    // 字符串里出现同样文本不算
    assert_eq!(
        missing_brace_before_repro(r#"{"notes":"he wrote },\"repro_pack\":{ in a doc"}"#),
        None
    );
}

#[test]
fn nested_repro_pack_is_diagnosed_and_named_in_the_repair_prompt() {
    // 冷跑实测：修复轮把 repro_pack 塞进 verdict 内部，JSON 合法但顶层缺字段，再次被拒。
    use fiora_processor::prompts::contract_repair_prompt;
    use fiora_processor::verdict::repro_pack_nested_in_verdict;
    let nested = r#"{"findings":[{"slug":"x","category":"auth-bypass","title":"t","severity":"HIGH","file":"a.js","line":3,"sink_symbol":"s","enclosing_fn":"f","description":"d","impact":"i","evidence":{"entries":[{"symbol":"E","file":"a.js","line":3}],"call_chain":[{"from":"E","to":"s","quality":"traced"}]},"verdict":{"conclusion":"true-positive","confidence":"high","reasoning":"r","rebuttals":{"reachable":true,"notes":"n"},"repro_pack":{"request":"curl x","expected":"y","actual":"z"}}}],"refusals":[]}"#;
    assert!(
        serde_json::from_str::<serde_json::Value>(nested).is_ok(),
        "fixture is valid JSON"
    );
    assert!(
        repro_pack_nested_in_verdict(nested),
        "must detect the nesting"
    );
    let flat = r#"{"findings":[{"slug":"x","repro_pack":{"request":"curl x"},"verdict":{"conclusion":"uncertain","rebuttals":{}}}],"refusals":[]}"#;
    assert!(
        !repro_pack_nested_in_verdict(flat),
        "correct placement is not flagged"
    );
    let prompt = contract_repair_prompt(
        "TASK",
        "finding 't' claims true-positive without a repro pack (PoC)",
        nested,
    );
    assert!(
        prompt.contains("nested INSIDE the `verdict` object"),
        "{prompt}"
    );
    let ok_prompt = contract_repair_prompt(
        "TASK",
        "finding 't' claims true-positive without impact",
        flat,
    );
    assert!(
        !ok_prompt.contains("nested INSIDE"),
        "no placement note when placement is fine"
    );
}

#[test]
fn contract_repair_prompt_forbids_dropping_findings() {
    // 冷跑实测：修复轮里模型「为了保险再读一次文件」，被 schema 锁住不能发工具调用，
    // 于是返回空 findings——一条 TP 就这样在修复轮里无声消失。修复轮的职责只有修 JSON。
    use fiora_processor::prompts::contract_repair_prompt;
    let p = contract_repair_prompt(
        "TASK",
        "finding 'x' claims true-positive without a repro pack",
        "{}",
    );
    assert!(p.contains("Do NOT re-investigate"), "{p}");
    assert!(
        p.contains("Returning an empty `findings` array here is a refusal"),
        "{p}"
    );
}

#[test]
fn composition_schema_matches_the_prompt_output_shape() {
    // compose 规划会话的 structured output：schema 必须能接住 prompt 里示例的形状。
    let schema = fiora_processor::composition_schema();
    let reply = serde_json::json!({"compositions":[{"id":"C1","chain":["a","lead-0"],"pattern":"stacking",
        "claim":"c","impact":"i","preconditions":["p"],"missing_link":""}]});
    let ok = jsonschema_matches(&schema, &reply);
    assert!(ok.is_empty(), "{ok:?}");
    // 缺字段 / 未知 pattern 被拒
    let bad = serde_json::json!({"compositions":[{"id":"C1","chain":[],"pattern":"weird","claim":"c","impact":"i","preconditions":[],"missing_link":""}]});
    assert!(!jsonschema_matches(&schema, &bad).is_empty());
}

/// 极简 JSON Schema 子集校验（type/required/additionalProperties/enum/items），测试用。
fn jsonschema_matches(schema: &serde_json::Value, v: &serde_json::Value) -> Vec<String> {
    let mut errs = Vec::new();
    match schema.get("type").and_then(|t| t.as_str()) {
        Some("object") => {
            let obj = match v.as_object() {
                Some(o) => o,
                None => return vec!["expected object".into()],
            };
            if let Some(req) = schema.get("required").and_then(|r| r.as_array()) {
                for k in req {
                    let k = k.as_str().unwrap();
                    if !obj.contains_key(k) {
                        errs.push(format!("missing {k}"));
                    }
                }
            }
            if schema.get("additionalProperties") == Some(&serde_json::Value::Bool(false)) {
                if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                    for k in obj.keys() {
                        if !props.contains_key(k) {
                            errs.push(format!("unexpected {k}"));
                        }
                    }
                }
            }
            if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
                for (k, sub) in props {
                    if let Some(val) = obj.get(k) {
                        errs.extend(jsonschema_matches(sub, val));
                    }
                }
            }
        }
        Some("array") => {
            let arr = match v.as_array() {
                Some(a) => a,
                None => return vec!["expected array".into()],
            };
            if let Some(item) = schema.get("items") {
                for x in arr {
                    errs.extend(jsonschema_matches(item, x));
                }
            }
        }
        Some("string") => {
            if !v.is_string() {
                errs.push("expected string".into())
            }
        }
        Some("integer") if !v.is_u64() && !v.is_i64() => errs.push("expected integer".into()),
        _ => {}
    }
    if let Some(en) = schema.get("enum").and_then(|e| e.as_array()) {
        if !en.contains(v) {
            errs.push(format!("not in enum: {v}"));
        }
    }
    errs
}

#[test]
fn clean_verdict_leaves_a_trace() {
    // 候选非空、模型返回空 findings + 空 refusals：账本必须写明「判为无问题」，不能一片空白。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();
    ledger.init_file("api/clean.go").unwrap();
    ledger
        .merge_candidates(
            "api/clean.go",
            vec![candidate("floor-ssrf-go", "api/clean.go", 3)],
        )
        .unwrap();
    let script = r#"#!/usr/bin/env python3
import sys, json
prompt = sys.argv[-1]
payload = {"findings": [], "refusals": []} if "evidence-backed code audit" in prompt else []
ev = [{"type":"session","id":"s"},{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":json.dumps(payload)}]}},{"type":"message_update","usage":{"input":1,"output":1,"cost":{"total":0}}},{"type":"agent_settled","aborted":False}]
print("\n".join(json.dumps(e) for e in ev))
"#;
    let bin = dir.path().join("fake-pi");
    std::fs::write(&bin, script).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let runner = PiRunner::from_binary(bin);
    let cfg = ProcessConfig {
        revalidate: false,
        ..Default::default()
    };
    process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "r",
            prompts_dir: None,
            tech_tags: &[],
            info_md: "",
            hunt_memo: None,
        },
        &cfg,
    )
    .unwrap();
    let rec = ledger.load_file("api/clean.go").unwrap().unwrap();
    let last = rec.analysis_history.last().unwrap();
    assert!(last.summary.contains("judged clean"), "{}", last.summary);
    assert_eq!(last.refused, Some(false));
}

#[test]
fn batching_keeps_handler_and_implementation_together() {
    // 真实仓库实测：handler 薄封装与实现文件按文件名顺序落在不同批，判定层只读到一行转发。
    // 现在按调用图分批：handler 的被调文件优先塞进同一批。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("cmd/handler")).unwrap();
    std::fs::create_dir_all(root.join("internal/svc")).unwrap();
    std::fs::write(
        root.join("cmd/handler/get.go"),
        "package handler\n\nfunc Get(id string) string { return svc.Load(id) }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("internal/svc/svc.go"),
        "package svc\n\nfunc Load(id string) string { return id }\n",
    )
    .unwrap();
    for i in 0..7 {
        std::fs::write(
            root.join(format!("cmd/handler/fill{i}.go")),
            format!("package handler\n\nfunc F{i}() {{}}\n"),
        )
        .unwrap();
    }
    let mut work: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
    // alphabetical order puts cmd/handler/* before internal/svc/*
    for rel in [
        "cmd/handler/fill0.go",
        "cmd/handler/fill1.go",
        "cmd/handler/fill2.go",
        "cmd/handler/fill3.go",
        "cmd/handler/get.go",
        "internal/svc/svc.go",
    ] {
        work.push((rel.to_string(), vec![candidate("x", rel, 1)]));
    }
    let batches = fiora_processor::batch_by_call_graph(work, 5, &root);
    let together = batches.iter().any(|b| {
        let files: Vec<&str> = b.iter().map(|(r, _)| r.as_str()).collect();
        files.contains(&"cmd/handler/get.go") && files.contains(&"internal/svc/svc.go")
    });
    assert!(
        together,
        "handler + implementation must share a batch: {:?}",
        batches
            .iter()
            .map(|b| b.iter().map(|(r, _)| r.as_str()).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    // no file lost, no file twice
    let mut all: Vec<String> = batches.iter().flatten().map(|(r, _)| r.clone()).collect();
    all.sort();
    assert_eq!(all.len(), 6);
}

#[test]
fn noisy_rules_are_flagged_from_verdict_history() {
    use fiora_processor::noisy_rules;
    let dir = TempDir::new().unwrap();
    let ledger = Ledger::open(dir.path().join(".fiora")).unwrap();
    let mk = |slug: &str, fp: bool, n: usize| {
        for i in 0..n {
            let f = fiora_core::Finding {
                id: format!("{slug}-{i}"),
                slug: slug.into(),
                title: "t".into(),
                severity: fiora_core::Severity::High,
                severity_source: fiora_core::SeveritySource::Judge,
                category: slug.into(),
                file: "a.go".into(),
                line: 1,
                end_line: None,
                sink_symbol: format!("s{i}"),
                enclosing_fn: "f".into(),
                probe_shape: None,
                description: String::new(),
                impact: None,
                preconditions: vec![],
                data_flow: None,
                evidence_ref: None,
                repro_pack: None,
                verdict: Some(fiora_core::Verdict {
                    conclusion: if fp {
                        fiora_core::VerdictConclusion::FalsePositive
                    } else {
                        fiora_core::VerdictConclusion::TruePositive
                    },
                    confidence: fiora_core::Confidence::High,
                    evidence_ref: None,
                    reasoning: "r".into(),
                    rebuttals: fiora_core::RebuttalAnswers {
                        parameterized: None,
                        reachable: None,
                        business_method: None,
                        allowlisted: None,
                        user_input_controlled: None,
                        protected_by_guard: None,
                        notes: String::new(),
                    },
                }),
                chain_ids: vec![],
                agent: None,
                verification: None,
                verification_history: vec![],
                revalidated_at: None,
                reach_tier: None,
            };
            ledger.upsert_finding(f).unwrap();
        }
    };
    mk("floor-headerinjection-go", true, 9);
    mk("floor-headerinjection-go", false, 1);
    mk("taint-go-sqli", false, 5);
    mk("floor-xss-node", true, 3); // too few samples
    let noisy = noisy_rules(&ledger, 5);
    assert!(noisy.contains_key("floor-headerinjection-go"), "{noisy:?}");
    assert!(!noisy.contains_key("taint-go-sqli"));
    assert!(!noisy.contains_key("floor-xss-node"), "min_samples gate");
}

#[test]
fn json_repair_prompt_forbids_reinvestigation() {
    // 冷跑实测：JSON 修复轮里模型把它当成「重新调查」，返回一条 refusal 说「需先读文件」，
    // 一条 TP 就这样丢了。格式修复的职责只有重发 JSON。
    use fiora_processor::prompts::json_repair_prompt;
    let p = json_repair_prompt("TASK", "{\"findings\":[{\"slug\":\"x\"}");
    assert!(p.contains("FORMAT repair, not a re-investigation"), "{p}");
    assert!(p.contains("do NOT call tools"), "{p}");
}

#[test]
fn test_files_are_skipped_with_a_trace() {
    use fiora_processor::is_test_file;
    for f in [
        "server/index.test.ts",
        "src/a.spec.tsx",
        "internal/x/svc_test.go",
        "pkg/FooTest.java",
        "tests/util.py",
        "src/__tests__/a.ts",
        "e2e/login.spec.ts",
        "python/test_auth.py",
        "conftest.py",
        "src/fixtures/seed.ts",
    ] {
        assert!(is_test_file(f), "{f}");
    }
    for f in [
        "server/latest.ts",
        "src/contest.ts",
        "internal/testify.go",
        "src/testing/fake-login-page.ts",
        "server/test-helpers.ts",
        "app.py",
    ] {
        // test-helpers / testing dirs are NOT test files: they ship and can hold real sinks
        assert!(!is_test_file(f), "{f}");
    }
}

#[test]
fn batching_fills_to_capacity_when_files_have_no_callees() {
    // 真实仓库实测（TS 单体，8k 文件）：大多数文件没有同仓被调文件，按调用图分批后
    // 296/336 个批次只有 1 个文件，判定会话从 137 膨胀到 576。种子 + 被调文件之后要填满。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("a")).unwrap();
    for i in 0..12 {
        std::fs::write(
            root.join(format!("a/f{i}.go")),
            format!("package a\n\nfunc F{i}() {{}}\n"),
        )
        .unwrap();
    }
    let work: Vec<(String, Vec<fiora_core::Candidate>)> = (0..12)
        .map(|i| {
            (
                format!("a/f{i}.go"),
                vec![candidate("x", &format!("a/f{i}.go"), 1)],
            )
        })
        .collect();
    let batches = fiora_processor::batch_by_call_graph(work, 5, &root);
    assert_eq!(
        batches.len(),
        3,
        "12 leaf files → 3 full batches: {:?}",
        batches.iter().map(|b| b.len()).collect::<Vec<_>>()
    );
    assert!(batches.iter().all(|b| b.len() == 5 || b.len() == 2));
}

#[test]
fn a_rule_that_dominates_this_run_is_noisy_even_without_history() {
    // 真实仓库实测：sqli-js-template 占候选 42%，第一次跑没有历史 FP 率可查。
    // 单规则命中 > 20% 直接标噪音，这次 run 就降 P2。
    use fiora_processor::noisy_rules_this_run;
    let mut work: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
    for i in 0..5 {
        work.push((
            format!("a{i}.ts"),
            vec![candidate("floor-ssrf-node", &format!("a{i}.ts"), 1)],
        ));
    }
    for i in 0..45 {
        work.push((
            format!("b{i}.ts"),
            vec![candidate("sqli-js-template", &format!("b{i}.ts"), 1)],
        ));
    }
    let noisy = noisy_rules_this_run(&work);
    assert!(noisy.contains_key("sqli-js-template"), "{noisy:?}");
    assert!(
        !noisy.contains_key("floor-ssrf-node"),
        "10% is under the 20% line"
    );
    // 恰好 20% 不算（严格大于）
    let mut edge: Vec<(String, Vec<fiora_core::Candidate>)> = Vec::new();
    for i in 0..20 {
        edge.push((
            format!("e{i}"),
            vec![
                candidate("r-a", &format!("e{i}"), 1),
                candidate("r-b", &format!("e{i}"), 2),
                candidate("r-c", &format!("e{i}"), 3),
                candidate("r-d", &format!("e{i}"), 4),
                candidate("r-e", &format!("e{i}"), 5),
            ],
        ));
    }
    assert!(noisy_rules_this_run(&edge).is_empty());
}

#[test]
fn same_shape_candidates_collapse_into_one_line() {
    use fiora_processor::snippet_shape;
    assert_eq!(
        snippet_shape("fetch(req.query.url)"),
        snippet_shape("fetch(req.query.target)")
    );
    assert_ne!(
        snippet_shape("fetch(req.query.url)"),
        snippet_shape("exec(req.query.cmd)")
    );
    assert_eq!(
        snippet_shape("db.query(`SELECT ${x}`)"),
        snippet_shape("db.query(`SELECT ${y}`)")
    );
}

#[test]
fn a_provider_error_on_one_batch_does_not_kill_the_run() {
    // 真实仓库实测：mimo 发了一个空名 tool_call，API 回 400（pi exit 0，stopReason=error）。
    // 此前 judge_batch 用 `?` 往上抛，138 批跑了 4 批就死。现在该批记为拒答、继续下一批。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();
    for (i, rel) in ["api/a.go", "api/b.go"].iter().enumerate() {
        ledger.init_file(rel).unwrap();
        ledger
            .merge_candidates(rel, vec![candidate(&format!("floor-ssrf-go-{i}"), rel, 3)])
            .unwrap();
    }
    // batch 0 (api/a.go) → provider error; batch 1 (api/b.go) → clean verdict
    let script = r#"#!/usr/bin/env python3
import sys, json
prompt = sys.argv[-1]
if "api/a.go" in prompt and "evidence-backed code audit" in prompt:
    ev = [{"type":"session","id":"s0"},
          {"type":"message_end","message":{"role":"assistant","stopReason":"error","errorMessage":"400: tool_calls[1] is missing a function name","content":[]}},
          {"type":"agent_settled","aborted":False}]
else:
    payload = {"findings": [], "refusals": []} if "evidence-backed code audit" in prompt else []
    ev = [{"type":"session","id":"s1"},{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":json.dumps(payload)}]}},{"type":"message_update","usage":{"input":1,"output":1,"cost":{"total":0}}},{"type":"agent_settled","aborted":False}]
print("\n".join(json.dumps(e) for e in ev))
"#;
    let bin = dir.path().join("fake-pi");
    std::fs::write(&bin, script).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let runner = PiRunner::from_binary(bin);
    let cfg = ProcessConfig {
        batch_files: 1,
        revalidate: false,
        ..Default::default()
    };
    let summary = process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "r",
            prompts_dir: None,
            tech_tags: &[],
            info_md: "",
            hunt_memo: None,
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(
        summary.refusals, 1,
        "the failed batch is recorded as a refusal"
    );
    let a = ledger.load_file("api/a.go").unwrap().unwrap();
    assert!(
        a.analysis_history.iter().any(|h| h
            .refusal_note
            .as_deref()
            .unwrap_or("")
            .contains("provider error")),
        "{:?}",
        a.analysis_history
    );
    let b = ledger.load_file("api/b.go").unwrap().unwrap();
    assert_eq!(b.status, FileStatus::Analyzed, "the next batch still ran");
}

#[test]
fn revalidate_prompt_is_adversarial_in_both_directions() {
    // 真实仓库实测：escapeNotes 填充绕过（已 trigger-proven）第二次跑被判成
    // 「FP + HIGH：是防御函数非 sink」。复核提示必须专门针对「守卫能不能绕」发问，
    // 而不是让模型再确认一遍「是不是 sink」。
    use fiora_processor::prompts::revalidate_prompt;
    let p = revalidate_prompt(r#"{"conclusion":"false-positive"}"#);
    assert!(p.contains("REVIVE"), "must have an FP→recheck framing");
    assert!(
        p.contains("BYPASSED"),
        "must ask whether the guard can be bypassed"
    );
    assert!(
        p.contains("Win32"),
        "must name platform-specific normalization"
    );
    assert!(p.contains("KILL"), "must keep the TP→disprove framing");
    assert!(p.contains("file:line"), "every rebuttal must cite a line");
}

#[test]
fn a_high_severity_false_positive_is_revalidated() {
    // 真实仓库实测：escapeNotes 填充绕过（已 trigger-proven）第二次跑被判成
    // 「FP + HIGH」。模型自己标了高危却说不是漏洞，这是自相矛盾的结论，必须复核。
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("api")).unwrap();
    let ledger = Ledger::open(root.join(".fiora")).unwrap();
    ledger.init_file("api/guard.go").unwrap();
    ledger
        .merge_candidates(
            "api/guard.go",
            vec![candidate("floor-ssrf-node", "api/guard.go", 171)],
        )
        .unwrap();
    // judge says FP+HIGH; revalidation (adversarial, FP→recheck framing) revives it as TP
    let judge = r#"{"findings":[{"slug":"floor-ssrf-node","category":"ssrf","title":"guard bypass","severity":"HIGH","file":"api/guard.go","line":171,"sink_symbol":"escapeNotes","enclosing_fn":"escapeNotes","description":"d","verdict":{"conclusion":"false-positive","confidence":"medium","reasoning":"防御函数非 sink","rebuttals":{"reachable":true,"notes":""}}}],"refusals":[]}"#;
    let revived = r#"{"conclusion":"true-positive","confidence":"high","reasoning":"守卫可被 15 个空格绕过","rebuttals":{"protected_by_guard":false,"notes":"api/guard.go:171"}}"#;
    let bin = dir.path().join("fake-pi");
    let script = format!(
        r#"#!/usr/bin/env python3
import sys, json
prompt = sys.argv[-1] if len(sys.argv) > 1 else ""
if "EITHER direction" in prompt:
    payload = json.loads({revived})
elif "evidence-backed code audit" in prompt:
    payload = json.loads({judge})
else:
    payload = []
events = [
  {{"type":"session","version":3,"id":"sess-9","timestamp":"t","cwd":"r"}},
  {{"type":"message_end","message":{{"role":"assistant","content":[{{"type":"text","text":json.dumps(payload)}}]}}}},
  {{"type":"message_update","usage":{{"input":1000,"output":400,"cacheRead":0,"cacheWrite":0,"totalTokens":1400,"cost":{{"input":0,"output":0,"cacheRead":0,"cacheWrite":0,"total":0.05}}}}}},
  {{"type":"agent_settled","aborted":False}},
]
print("\n".join(json.dumps(e) for e in events))
"#,
        judge = serde_json::to_string(judge).unwrap(),
        revived = serde_json::to_string(revived).unwrap(),
    );
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = PiRunner::from_binary(bin);
    let cfg = ProcessConfig {
        batch_files: 5,
        workers: 1,
        revalidate: true,
        ..Default::default()
    };
    let summary = process_pending(
        &fiora_processor::RunContext {
            runner: &runner,
            root: &root,
            ledger: &ledger,
            run_id: "run-1",
            prompts_dir: None,
            tech_tags: &[],
            info_md: "",
            hunt_memo: None,
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(summary.revalidated, 1, "FP+HIGH must be revalidated");
    let ids = ledger.list_finding_ids().unwrap();
    let f = ledger.load_finding(&ids[0]).unwrap().unwrap();
    assert_eq!(
        f.verdict.as_ref().unwrap().conclusion,
        fiora_core::VerdictConclusion::TruePositive,
        "adversarial recheck revived it"
    );
    assert!(f.revalidated_at.is_some());
}
