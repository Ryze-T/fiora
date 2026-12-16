//! `Ledger` — L0 state core (DESIGN.md §2).
//!
//! Layout under the base dir (`.fiora/`):
//!   files/<path>.json     file account book (candidates + analysis history)
//!   findings/<id>.json    first-class findings
//!   chains/<id>.json      first-class exploit chains
//!   evidence/<id>.json    deterministic evidence attachments
//!   runs/<runId>.json     run metadata + cost accounting
//!
//! Merge semantics (P4, append-only):
//!   - collections dedupe by stable id and never delete;
//!   - same id again = additive fill of missing fields only, never overwrite;
//!   - analysis history is pure append.
//!
//! Concurrency: atomic tmp+rename writes; claim via TTL lease (crash-safe:
//! an expired lease returns the file to the pending pool automatically).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::types::*;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&data).map_err(io::Error::other)?))
}

static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let uniq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp-{}-{}", std::process::id(), uniq));
    fs::write(
        &tmp,
        serde_json::to_string_pretty(value).map_err(io::Error::other)?,
    )?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ---------- additive-fill merge helpers ----------

fn merge_candidates(base: &mut Vec<Candidate>, incoming: Vec<Candidate>) {
    for c in incoming {
        let mut matched = false;
        for e in base.iter_mut() {
            if e.id == c.id {
                matched = true;
                if e.note.is_none() {
                    e.note = c.note.clone();
                }
                if e.evidence_id.is_none() {
                    e.evidence_id = c.evidence_id.clone();
                }
            }
        }
        if !matched {
            base.push(c);
        }
    }
    dedupe_by_id(base);
}

/// 同 id 只留一条：重复条目会永远缺字段（合并只填第一条），每次 run 重试。
fn dedupe_by_id(list: &mut Vec<Candidate>) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    list.retain(|c| seen.insert(c.id.clone()));
}

pub struct Ledger {
    base: PathBuf,
    /// Serializes read-modify-write records (run cost) across in-process workers.
    rmw_lock: std::sync::Mutex<()>,
    /// 进程内缓存：`pending()` / `list_finding_ids()` / 报告覆盖率统计每次都全仓
    /// 遍历目录逐个读 JSON，6k 文件仓库一轮 run 要读十几遍。缓存只在单进程内有效
    /// （跨进程一致性仍由磁盘 + 租约保证），写路径同时更新缓存与磁盘。
    file_cache: std::sync::Mutex<std::collections::HashMap<String, Option<FileRecord>>>,
    finding_cache: std::sync::Mutex<std::collections::HashMap<String, Option<Finding>>>,
    /// 每个集合完整加载过的 id 集（`files` / `findings` / `chains`）。
    ids_cache:
        std::sync::Mutex<std::collections::HashMap<String, std::collections::BTreeSet<String>>>,
}

impl Ledger {
    pub fn open(base: impl AsRef<Path>) -> io::Result<Self> {
        let base = base.as_ref().to_path_buf();
        for sub in ["files", "findings", "chains", "evidence", "runs"] {
            fs::create_dir_all(base.join(sub))?;
        }
        Ok(Ledger {
            base,
            rmw_lock: std::sync::Mutex::new(()),
            file_cache: Default::default(),
            finding_cache: Default::default(),
            ids_cache: Default::default(),
        })
    }

    /// 丢弃进程内缓存（下一次读重新走磁盘）。跨进程场景下另一个 `fiora` 改了账本、
    /// 本进程需要看到最新状态时调用。
    pub fn invalidate_cache(&self) {
        self.file_cache.lock().unwrap().clear();
        self.finding_cache.lock().unwrap().clear();
        self.ids_cache.lock().unwrap().clear();
    }

    /// Base dir of the ledger (`.../.fiora`).
    pub fn base_dir(&self) -> &Path {
        &self.base
    }

    // ---------- file account book ----------

    fn file_path(&self, rel: &str) -> PathBuf {
        self.base.join("files").join(format!("{rel}.json"))
    }

    pub fn load_file(&self, rel: &str) -> io::Result<Option<FileRecord>> {
        if let Some(hit) = self.file_cache.lock().unwrap().get(rel) {
            return Ok(hit.clone());
        }
        let rec = read_json(&self.file_path(rel))?;
        self.file_cache
            .lock()
            .unwrap()
            .insert(rel.to_string(), rec.clone());
        Ok(rec)
    }

    pub fn save_file(&self, rec: &FileRecord) -> io::Result<()> {
        write_json(&self.file_path(&rec.path), rec)?;
        self.file_cache
            .lock()
            .unwrap()
            .insert(rec.path.clone(), Some(rec.clone()));
        self.note_id("files", &rec.path);
        Ok(())
    }

    /// Create the file record if missing; existing collections are never clobbered.
    pub fn init_file(&self, rel: &str) -> io::Result<FileRecord> {
        let rec = match self.load_file(rel)? {
            Some(existing) => existing,
            None => FileRecord::new(rel),
        };
        self.save_file(&rec)?;
        Ok(rec)
    }

    pub fn merge_candidates(
        &self,
        rel: &str,
        candidates: Vec<Candidate>,
    ) -> io::Result<FileRecord> {
        let mut rec = self.load_file(rel)?.unwrap_or_else(|| FileRecord::new(rel));
        // 增量语义：合并引入新候选 id 时，已分析文件必须重新入审，
        // 否则新规则/新探索的候选永远得不到判定。
        let before: std::collections::BTreeSet<String> =
            rec.candidates.iter().map(|c| c.id.clone()).collect();
        merge_candidates(&mut rec.candidates, candidates);
        let has_new = rec.candidates.iter().any(|c| !before.contains(&c.id));
        if has_new && rec.status == FileStatus::Analyzed {
            rec.status = FileStatus::Pending;
        }
        self.save_file(&rec)?;
        Ok(rec)
    }

    /// Rule-channel refresh: the hits produced by *this* run are authoritative
    /// for the files it scanned. Candidates from other channels stay additive.
    ///
    /// Why additive is wrong here: a candidate id is (slug, file, line), so a
    /// rule that was removed or narrowed leaves orphans behind forever — dead
    /// rows in the report and, worse, paid triage of a hit no rule stands behind
    /// any more. `note` / `evidence_id` are carried over for ids that still hit,
    /// so L2 work is never thrown away by a rescan.
    pub fn replace_rule_candidates(
        &self,
        rel: &str,
        incoming: Vec<Candidate>,
    ) -> io::Result<FileRecord> {
        let mut rec = self.load_file(rel)?.unwrap_or_else(|| FileRecord::new(rel));
        let previous: BTreeMap<String, Candidate> = rec
            .candidates
            .iter()
            .filter(|c| c.channel == CandidateChannel::Rule)
            .map(|c| (c.id.clone(), c.clone()))
            .collect();
        let mut kept: Vec<Candidate> = rec
            .candidates
            .iter()
            .filter(|c| c.channel != CandidateChannel::Rule)
            .cloned()
            .collect();

        let before: BTreeSet<String> = previous.keys().cloned().collect();
        let mut fresh = incoming;
        for c in &mut fresh {
            if let Some(old) = previous.get(&c.id) {
                if c.note.is_none() {
                    c.note = old.note.clone();
                }
                if c.evidence_id.is_none() {
                    c.evidence_id = old.evidence_id.clone();
                }
            }
        }
        let after: BTreeSet<String> = fresh.iter().map(|c| c.id.clone()).collect();
        kept.extend(fresh);
        dedupe_by_id(&mut kept);
        rec.candidates = kept;
        // A changed rule set means the file's verdict may not hold any more.
        if before != after && rec.status == FileStatus::Analyzed {
            rec.status = FileStatus::Pending;
        }
        self.save_file(&rec)?;
        Ok(rec)
    }

    /// Pure append: analysis history is never overwritten.
    pub fn append_analysis(&self, rel: &str, entry: AnalysisEntry) -> io::Result<FileRecord> {
        let mut rec = self.load_file(rel)?.unwrap_or_else(|| FileRecord::new(rel));
        rec.analysis_history.push(entry);
        self.save_file(&rec)?;
        Ok(rec)
    }

    // ---------- audit provenance (report metadata) ----------

    fn audit_meta_path(&self) -> PathBuf {
        self.base.join("audit-meta.json")
    }

    pub fn load_audit_meta(&self) -> io::Result<Option<AuditMeta>> {
        read_json(&self.audit_meta_path())
    }

    /// Record a stage (+ its model) into the run provenance. Append-only merge:
    /// re-running a stage never erases earlier models or scopes.
    pub fn record_audit_stage(
        &self,
        stage: &str,
        model: Option<&str>,
        severity_scope: &str,
    ) -> io::Result<AuditMeta> {
        let _guard = self.rmw_lock.lock().unwrap();
        let mut meta = self
            .load_audit_meta()?
            .unwrap_or_else(|| AuditMeta::new(severity_scope));
        meta.record(stage, model);
        meta.severity_scope = severity_scope.to_string();
        write_json(&self.audit_meta_path(), &meta)?;
        Ok(meta)
    }

    // ---------- findings (first-class) ----------

    fn finding_path(&self, id: &str) -> PathBuf {
        self.base.join("findings").join(format!("{id}.json"))
    }

    pub fn load_finding(&self, id: &str) -> io::Result<Option<Finding>> {
        if let Some(hit) = self.finding_cache.lock().unwrap().get(id) {
            return Ok(hit.clone());
        }
        let f = read_json(&self.finding_path(id))?;
        self.finding_cache
            .lock()
            .unwrap()
            .insert(id.to_string(), f.clone());
        Ok(f)
    }

    fn write_finding(&self, f: &Finding) -> io::Result<()> {
        write_json(&self.finding_path(&f.id), f)?;
        self.finding_cache
            .lock()
            .unwrap()
            .insert(f.id.clone(), Some(f.clone()));
        self.note_id("findings", &f.id);
        Ok(())
    }

    /// Additive upsert: same id merges — missing Option fields are filled from
    /// the incoming finding, existing values are never overwritten; chain ids
    /// union. Re-running with a different model = strict improvement (P4).
    pub fn upsert_finding(&self, f: Finding) -> io::Result<Finding> {
        match self.load_finding(&f.id)? {
            Some(mut existing) => {
                if existing.data_flow.is_none() {
                    existing.data_flow = f.data_flow;
                }
                if existing.evidence_ref.is_none() {
                    existing.evidence_ref = f.evidence_ref;
                }
                if existing.repro_pack.is_none() {
                    existing.repro_pack = f.repro_pack;
                }
                if existing.verdict.is_none() {
                    existing.verdict = f.verdict;
                }
                if existing.agent.is_none() {
                    existing.agent = f.agent;
                }
                // 影响分析与前置条件是报告的一等区块（两轴定级的可达性轴）：
                // 首轮按 high 范围精简落账、后续 enrich/重跑补全时必须能填进来，
                // 否则新写的影响分析被静默丢弃。前置条件按条并集（同一条不重复）。
                if existing.impact.as_deref().is_none_or(str::is_empty) {
                    existing.impact = f.impact;
                }
                for p in &f.preconditions {
                    if !existing.preconditions.contains(p) {
                        existing.preconditions.push(p.clone());
                    }
                }
                for cid in f.chain_ids {
                    if !existing.chain_ids.contains(&cid) {
                        existing.chain_ids.push(cid);
                    }
                }
                self.write_finding(&existing)?;
                Ok(existing)
            }
            None => {
                self.write_finding(&f)?;
                Ok(f)
            }
        }
    }

    pub fn list_finding_ids(&self) -> io::Result<Vec<String>> {
        self.list_ids("findings")
    }

    /// Explicit human-text rewrite (localization) — overwrites display fields
    /// only (title/description/reasoning/notes). Identity fields are untouched.
    pub fn rewrite_text(
        &self,
        id: &str,
        title: Option<&str>,
        description: Option<&str>,
        reasoning: Option<&str>,
        notes: Option<&str>,
    ) -> io::Result<Option<Finding>> {
        self.rewrite_text_full(id, title, description, reasoning, notes, None, None)
    }

    /// Like `rewrite_text`, and can also fill `impact` and `repro_pack`
    /// (used by `fiora enrich`).
    #[allow(clippy::too_many_arguments)]
    pub fn rewrite_text_full(
        &self,
        id: &str,
        title: Option<&str>,
        description: Option<&str>,
        reasoning: Option<&str>,
        notes: Option<&str>,
        impact: Option<&str>,
        repro_pack: Option<ReproPack>,
    ) -> io::Result<Option<Finding>> {
        let path = self.finding_path(id);
        match read_json::<Finding>(&path)? {
            Some(mut f) => {
                if let Some(t) = title {
                    f.title = t.to_string();
                }
                if let Some(d) = description {
                    f.description = d.to_string();
                }
                if let Some(i) = impact {
                    f.impact = Some(i.to_string());
                }
                if let Some(r) = repro_pack {
                    f.repro_pack = Some(r);
                }
                if let Some(r) = reasoning {
                    if let Some(v) = f.verdict.as_mut() {
                        v.reasoning = r.to_string();
                    }
                }
                if let Some(n) = notes {
                    if let Some(v) = f.verdict.as_mut() {
                        v.rebuttals.notes = n.to_string();
                    }
                }
                self.write_finding(&f)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    /// Explicit verdict update — revalidation is an UPDATE operation and may
    /// flip a verdict (unlike ordinary merge, which is additive-only).
    /// 复核同时可以校正严重度（`severity` 有值时），来源记为 `revalidate`。
    pub fn set_verdict(
        &self,
        id: &str,
        verdict: Verdict,
        severity: Option<crate::types::Severity>,
    ) -> io::Result<Option<Finding>> {
        match self.load_finding(id)? {
            Some(mut f) => {
                f.verdict = Some(verdict);
                if let Some(sev) = severity {
                    if crate::types::SeveritySource::Revalidate >= f.severity_source {
                        f.severity = sev;
                        f.severity_source = crate::types::SeveritySource::Revalidate;
                    }
                }
                self.write_finding(&f)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    /// Explicit verification update (L4) — verification is an UPDATE operation.
    /// 写入验证结论：最新一条进 `verification`，旧值**追加**进
    /// `verification_history`（不覆盖）。同一时间戳 + 同一结论的重复回填幂等。
    pub fn set_verification(
        &self,
        id: &str,
        verification: Verification,
    ) -> io::Result<Option<Finding>> {
        match self.load_finding(id)? {
            Some(mut f) => {
                if f.verification.as_ref() == Some(&verification) {
                    return Ok(Some(f));
                }
                if let Some(prev) = f.verification.take() {
                    f.verification_history.push(prev);
                }
                f.verification = Some(verification);
                self.write_finding(&f)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    /// 标记对抗性复核完成（`process` 重跑据此跳过已复核的发现）。
    pub fn set_revalidated(&self, id: &str, at: &str) -> io::Result<Option<Finding>> {
        let path = self.finding_path(id);
        match read_json::<Finding>(&path)? {
            Some(mut f) => {
                f.revalidated_at = Some(at.to_string());
                self.write_finding(&f)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    /// 按更高优先级来源校正严重度。`source` 不高于当前来源时**不覆盖**
    /// （返回原记录）：实测 > 复核 > 判定，同级保持首次结论。
    pub fn set_finding_severity(
        &self,
        id: &str,
        severity: crate::types::Severity,
        source: crate::types::SeveritySource,
    ) -> io::Result<Option<Finding>> {
        match self.load_finding(id)? {
            Some(mut f) => {
                if source >= f.severity_source {
                    f.severity = severity;
                    f.severity_source = source;
                    self.write_finding(&f)?;
                }
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    /// Link a finding into a chain (union, additive).
    pub fn link_chain(&self, finding_id: &str, chain_id: &str) -> io::Result<Option<Finding>> {
        let path = self.finding_path(finding_id);
        match read_json::<Finding>(&path)? {
            Some(mut f) => {
                if !f.chain_ids.iter().any(|c| c == chain_id) {
                    f.chain_ids.push(chain_id.to_string());
                }
                self.write_finding(&f)?;
                Ok(Some(f))
            }
            None => Ok(None),
        }
    }

    // ---------- chains (first-class, cross-file) ----------

    fn chain_path(&self, id: &str) -> PathBuf {
        self.base.join("chains").join(format!("{id}.json"))
    }

    pub fn load_chain(&self, id: &str) -> io::Result<Option<Chain>> {
        read_json(&self.chain_path(id))
    }

    pub fn upsert_chain(&self, c: Chain) -> io::Result<Chain> {
        write_json(&self.chain_path(&c.id), &c)?;
        self.note_id("chains", &c.id);
        Ok(c)
    }

    /// 复核/实测推翻某条发现后校验链：步骤里含 FP / disproved 的链标 `broken_by`。
    /// 返回被标失效的链数。已失效的链不重复标。
    pub fn revalidate_chains_for(&self, finding_id: &str, reason: &str) -> io::Result<usize> {
        let mut broken = 0;
        for cid in self.list_chain_ids()? {
            let Some(mut c) = self.load_chain(&cid)? else {
                continue;
            };
            if c.broken_by.is_some() || !c.steps.iter().any(|s| s.finding_id == finding_id) {
                continue;
            }
            c.broken_by = Some(format!("{finding_id}: {reason}"));
            self.upsert_chain(c)?;
            broken += 1;
        }
        Ok(broken)
    }

    pub fn list_chain_ids(&self) -> io::Result<Vec<String>> {
        self.list_ids("chains")
    }

    // ---------- evidence (deterministic artifacts) ----------

    fn evidence_path(&self, id: &str) -> PathBuf {
        self.base.join("evidence").join(format!("{id}.json"))
    }

    pub fn save_evidence(&self, e: &Evidence) -> io::Result<()> {
        write_json(&self.evidence_path(&e.id), e)
    }

    pub fn load_evidence(&self, id: &str) -> io::Result<Option<Evidence>> {
        read_json(&self.evidence_path(id))
    }

    // ---------- run metadata / cost accounting ----------

    fn run_path(&self, run_id: &str) -> PathBuf {
        self.base.join("runs").join(format!("{run_id}.json"))
    }

    pub fn record_cost(&self, run_id: &str, cost: &Cost, at: &str) -> io::Result<RunMeta> {
        let _guard = self.rmw_lock.lock().unwrap();
        let path = self.run_path(run_id);
        let mut meta = read_json::<RunMeta>(&path)?.unwrap_or_else(|| RunMeta {
            run_id: run_id.to_string(),
            started_at: at.to_string(),
            cost: Cost::zero(),
            notes: Vec::new(),
        });
        meta.cost.merge(cost);
        write_json(&path, &meta)?;
        Ok(meta)
    }

    // ---------- scheduling: TTL lease, resumable ----------

    /// All known file paths (relative, sorted).
    pub fn list_files(&self) -> io::Result<Vec<String>> {
        Ok(
            crate::fsutil::list_files(&self.base.join("files"), &["json"])?
                .into_iter()
                .map(|(rel, _)| rel.trim_end_matches(".json").to_string())
                .collect(),
        )
    }

    /// 集合的 id 清单。首次扫目录并把**完整** id 集记入 `ids_cache`；之后由它
    /// 回答，新 id 写入时同步加入。缓存非空但未完整加载时不能用它回答（会把
    /// 磁盘上其余条目藏掉），所以只有 `complete` 标记为真才信任。
    fn list_ids(&self, sub: &str) -> io::Result<Vec<String>> {
        {
            let ids = self.ids_cache.lock().unwrap();
            if let Some(set) = ids.get(sub) {
                return Ok(set.iter().cloned().collect());
            }
        }
        let mut list: Vec<String> = crate::fsutil::list_files(&self.base.join(sub), &["json"])?
            .into_iter()
            .map(|(rel, _)| rel.trim_end_matches(".json").to_string())
            .collect();
        list.sort();
        self.ids_cache
            .lock()
            .unwrap()
            .insert(sub.to_string(), list.iter().cloned().collect());
        Ok(list)
    }

    /// 新 id 入账时同步进 id 集（`list_ids` 之后不必再扫目录）。
    fn note_id(&self, sub: &str, id: &str) {
        let mut ids = self.ids_cache.lock().unwrap();
        if let Some(set) = ids.get_mut(sub) {
            set.insert(id.to_string());
        }
    }

    /// Pending = status pending AND not leased. This is the resume point.
    /// 待判定队列 = Pending + 复跑池。
    ///
    /// 复跑池：判定会话产出非 JSON（拒答）且无任何 finding 的文件——
    /// 它们的候选**从未被裁决**，必须自动重新入审（静默损失防线）。
    pub fn pending(&self) -> io::Result<Vec<String>> {
        let now = now_ms();
        let mut out = Vec::new();
        for rel in self.list_files()? {
            if let Some(rec) = self.load_file(&rel)? {
                if self.is_claimable(&rec, now) {
                    out.push(rel);
                }
            }
        }
        Ok(out)
    }

    /// 与 `pending()` 同一判定：Pending 且未被租走，或复跑池（最新一条分析
    /// 是拒答且无发现）且未被租走。
    fn is_claimable(&self, rec: &FileRecord, now: u64) -> bool {
        if rec.is_locked(now) {
            return false;
        }
        if rec.status == FileStatus::Pending {
            return true;
        }
        // 只看最新条目：旧拒答已被后续成功裁决覆盖时不得重复入审
        rec.status == FileStatus::Analyzed
            && !rec.candidates.is_empty()
            && rec
                .analysis_history
                .last()
                .map(|h| h.refused == Some(true) && h.finding_ids.is_empty())
                .unwrap_or(false)
    }

    /// Claim pending files for `run_id` under a TTL lease. Already leased or
    /// non-pending files are skipped (multi-worker safe on one host).
    ///
    /// 与 [`Ledger::pending`] 同口径：复跑池里的文件（`analyzed` 但从未被裁决）
    /// 也要能被认领，否则流水线取到了却认领不到，永远空转。
    pub fn claim(
        &self,
        rel_paths: &[String],
        run_id: &str,
        ttl: Duration,
    ) -> io::Result<(Vec<String>, Vec<String>)> {
        let _guard = self.rmw_lock.lock().unwrap();
        let expires = now_ms() + ttl.as_millis() as u64;
        let mut claimed = Vec::new();
        let mut skipped = Vec::new();
        for rel in rel_paths {
            match self.load_file(rel)? {
                Some(mut rec) if self.is_claimable(&rec, now_ms()) => {
                    rec.locked_by_run_id = Some(run_id.to_string());
                    rec.lease_expires_at = Some(expires);
                    self.save_file(&rec)?;
                    claimed.push(rel.clone());
                }
                _ => skipped.push(rel.clone()),
            }
        }
        Ok((claimed, skipped))
    }

    /// Renew the lease of claimed work (heartbeat).
    pub fn heartbeat(&self, rel_paths: &[String], run_id: &str, ttl: Duration) -> io::Result<()> {
        let expires = now_ms() + ttl.as_millis() as u64;
        for rel in rel_paths {
            if let Some(mut rec) = self.load_file(rel)? {
                if rec.locked_by_run_id.as_deref() == Some(run_id) {
                    rec.lease_expires_at = Some(expires);
                    self.save_file(&rec)?;
                }
            }
        }
        Ok(())
    }

    /// Release a batch whose judging did not finish (error / budget stop):
    /// the files go straight back to the pending pool instead of waiting out
    /// the lease. Only touches files still held by `run_id`.
    pub fn release_batch(&self, rel_paths: &[String], run_id: &str) -> io::Result<()> {
        for rel in rel_paths {
            if let Some(mut rec) = self.load_file(rel)? {
                if rec.locked_by_run_id.as_deref() == Some(run_id) {
                    rec.locked_by_run_id = None;
                    rec.lease_expires_at = None;
                    self.save_file(&rec)?;
                }
            }
        }
        Ok(())
    }

    /// Finish analysis: write terminal status and release the lease.
    pub fn complete(&self, rel: &str, status: FileStatus) -> io::Result<FileRecord> {
        let mut rec = self
            .load_file(rel)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, rel.to_string()))?;
        rec.status = status;
        rec.locked_by_run_id = None;
        rec.lease_expires_at = None;
        self.save_file(&rec)?;
        Ok(rec)
    }

    /// Crash recovery: release every stale lock held by `run_id`.
    pub fn release_run(&self, run_id: &str) -> io::Result<Vec<String>> {
        let mut released = Vec::new();
        for rel in self.list_files()? {
            if let Some(mut rec) = self.load_file(&rel)? {
                if rec.locked_by_run_id.as_deref() == Some(run_id) {
                    rec.locked_by_run_id = None;
                    rec.lease_expires_at = None;
                    self.save_file(&rec)?;
                    released.push(rel);
                }
            }
        }
        Ok(released)
    }

    /// 本 run 是否仍持有 `rel` 的有效租约（判定落账前的归属校验）。
    pub fn is_leased_by(&self, rel: &str, run_id: &str) -> io::Result<bool> {
        Ok(self.load_file(rel)?.is_some_and(|rec| {
            rec.locked_by_run_id.as_deref() == Some(run_id) && rec.is_locked(now_ms())
        }))
    }
}
