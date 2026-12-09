/* fiora audit panel — Client module.
 *
 * Architecture: the panel starts no process. "Start scan" sends ONE prompt to a
 * Session (the Agent runs `fiora run` and reports in the conversation), and the
 * panel reads the audit ledger under `<repo>/.fiora/` through the Host's
 * workspaceFiles Remote to show progress and findings.
 *
 * Everything here is plain React.createElement: the browser module table owns
 * React, and no Harness Client package is imported as a module (DSH rule). */
window.__ModuleLoader__.load({
  id: 'fiora-dsh-plugin',
  factory(require) {
    const React = require('react');
    const { createElement: h, useState, useEffect, useMemo, useCallback } = React;
    const NS = 'fioraPanel';
    const PANEL_ID = 'fiora';
    const POLL_MS = 2500;
    const CLONE_DIR = '/tmp/fiora-target';

    const zh = {
      panel: 'fiora 审计', title: 'fiora 审计',
      intro: '对本地路径或远端仓库发起代码审计，查看进度和漏洞',
      prereq: '前提：fiora 已在 PATH 上，且已为 fiora 配置模型。',
      target: '代码路径或仓库地址', targetHint: '/Users/me/code/proj 或 https://github.com/org/repo',
      session: '运行扫描的会话', model: '模型', modelHint: '留空使用 fiora 默认模型',
      workers: '并发', start: '开始扫描', sending: '正在发送…',
      needTarget: '请填写代码路径或仓库地址', needSession: '请选择一个会话',
      badPath: '请填写绝对路径（不支持 ~ 或相对路径）', badWorkers: '并发数应为 1–32 的整数',
      sent: '已发送。扫描在所选会话中运行，请到会话里查看进度并批准工具调用。',
      viewSession: '查看会话',
      loading: '正在读取账本…', noLedger: '尚未发现审计账本。开始扫描后，面板会自动读取 <repo>/.fiora/。',
      outside: '目标不在所选会话的工作区内，无法读取账本。请选择工作区包含该路径的会话。',
      stage: '阶段', tokens: 'token', findings: '高危发现',
      noFindings: '还没有高危发现', noFindingsDone: '扫描完成，没有高危发现',
      reportPath: '报告位置', refresh: '刷新',
      loadError: '读取账本失败', verified: '已验证', revalidated: '已复核', st_scan: '规则扫描', st_evidence: '证据装配', st_process: '判定', st_revalidate: '复核', st_compose: '组合', st_report: '报告',
      sev_CRITICAL: '严重', sev_HIGH: '高危',
    };
    const en = {
      panel: 'fiora audit', title: 'fiora audit',
      intro: 'Start a code audit on a local path or a remote repository; follow progress and browse findings.',
      prereq: 'Requires fiora on PATH and a model configured for fiora.',
      target: 'Code path or repository URL', targetHint: '/Users/me/code/proj or https://github.com/org/repo',
      session: 'Session to run the scan', model: 'Model', modelHint: 'Leave empty for fiora\'s default model',
      workers: 'Workers', start: 'Start scan', sending: 'Sending…',
      needTarget: 'Enter a code path or a repository URL', needSession: 'Choose a Session',
      badPath: 'Enter an absolute path (~ and relative paths are not supported)', badWorkers: 'Workers must be an integer from 1 to 32',
      sent: 'Sent. The scan runs in the selected Session; open it to follow progress and approve tool calls.',
      viewSession: 'View Session',
      loading: 'Reading ledger…', noLedger: 'No audit ledger yet. After a scan starts, the panel reads <repo>/.fiora/ automatically.',
      outside: 'The target is outside the selected Session\'s workspace, so the ledger cannot be read. Choose a Session whose workspace contains it.',
      stage: 'Stage', tokens: 'Tokens', findings: 'Findings (HIGH+)',
      noFindings: 'No HIGH+ findings yet', noFindingsDone: 'Scan finished with no HIGH+ findings',
      reportPath: 'Report', refresh: 'Refresh',
      loadError: 'Failed to read the ledger', verified: 'verified', revalidated: 'revalidated', st_scan: 'scan', st_evidence: 'evidence', st_process: 'judge', st_revalidate: 'revalidate', st_compose: 'compose', st_report: 'report',
      sev_CRITICAL: 'CRITICAL', sev_HIGH: 'HIGH',
    };

    /* ---------- ledger reading (through the Host's workspaceFiles Remote) ---------- */

    const isUrl = s => /^(https?:|git@|ssh:)/.test(s);

    /** One RemoteResult → {ok, value} | {ok, error: code}. Never throws. */
    async function call(p) {
      try { const r = await p; return r && r.ok ? { ok: true, value: r.value } : { ok: false, code: (r && r.error && r.error.code) || 'failed' }; }
      catch (e) { return { ok: false, code: (e && e.code) || 'failed' }; }
    }
    async function readJson(remote, sid, p) {
      const r = await call(remote.workspaceFiles.read(sid, p, { limit: 5000 }));
      if (!r.ok) return { err: r.code };
      try { return { value: JSON.parse(r.value.text) }; } catch { return { err: 'parse' }; }
    }
    async function listDir(remote, sid, p) {
      const r = await call(remote.workspaceFiles.list(sid, p));
      if (!r.ok) return { err: r.code };
      return { value: r.value.entries.map(e => (typeof e === 'string' ? e : e.name)) };
    }

    /** Summarize the ledger: stage, file progress, tokens, HIGH+ findings. */
    async function loadLedger(remote, sid, repo) {
      const base = repo.replace(/\/+$/, '') + '/.fiora';
      const meta = await readJson(remote, sid, base + '/audit-meta.json');
      const runs = await listDir(remote, sid, base + '/runs');
      // `list` is workspace-scoped: any failure other than not-found means the path is out of reach.
      if (runs.err && runs.err !== 'workspace-file/not-found') return { outside: true };
      const fids = await listDir(remote, sid, base + '/findings');
      if (meta.err && runs.err && fids.err) return { none: true };
      let tokensIn = 0, tokensOut = 0;
      for (const n of (runs.value || [])) {
        if (!n.endsWith('.json')) continue;
        const r = await readJson(remote, sid, base + '/runs/' + n);
        if (r.value && r.value.cost) { tokensIn += r.value.cost.tokensIn || 0; tokensOut += r.value.cost.tokensOut || 0; }
      }
      const findings = [];
      for (const n of (fids.value || [])) {
        if (!n.endsWith('.json')) continue;
        const r = await readJson(remote, sid, base + '/findings/' + n);
        const f = r.value;
        if (f && f.verdict && f.verdict.conclusion !== 'false-positive' && (f.severity === 'HIGH' || f.severity === 'CRITICAL')) findings.push(f);
      }
      findings.sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'CRITICAL' ? -1 : 1));
      const stages = (meta.value && meta.value.stages) || [];
      return { stages, tokensIn, tokensOut, findings, hasReport: false };
    }

    /* ---------- UI ---------- */

    const css = `
.fiora-p{display:flex;flex-direction:column;gap:16px;padding:20px 24px;height:100%;overflow:auto;color:var(--dsw-alias-label-primary);font-size:13px}
.fiora-p h1{font-size:18px;margin:0}
.fiora-p .sub{color:var(--dsw-alias-label-secondary);margin:0}
.fiora-card{background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l2);border-radius:10px;padding:14px 16px;display:flex;flex-direction:column;gap:10px}
.fiora-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.fiora-row label{color:var(--dsw-alias-label-secondary);min-width:96px}
.fiora-p input,.fiora-p select{background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);border:1px solid var(--dsw-alias-border-l3);border-radius:6px;padding:6px 8px;font:inherit;flex:1;min-width:180px}
.fiora-p button{background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-label-primary-foreground);border:0;border-radius:6px;padding:7px 14px;font:inherit;cursor:pointer}
.fiora-p button.ghost{background:var(--dsw-alias-interactive-bg-hover);color:var(--dsw-alias-label-primary)}
.fiora-p button:disabled{opacity:.55;cursor:default}
.fiora-kv{display:flex;gap:18px;flex-wrap:wrap}
.fiora-kv b{font-weight:600}
.fiora-kv span{color:var(--dsw-alias-label-secondary)}
.fiora-f{display:flex;flex-direction:column;gap:6px;border-top:1px solid var(--dsw-alias-border-l1);padding-top:8px}
.fiora-f:first-of-type{border-top:0;padding-top:0}
.fiora-f .t{font-weight:600}
.fiora-f .m{color:var(--dsw-alias-label-secondary);font-size:12px}
.fiora-sev{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:600;margin-right:6px}
.fiora-sev.CRITICAL{background:var(--dsw-alias-state-error-primary);color:var(--dsw-alias-label-primary-foreground)}
.fiora-sev.HIGH{background:var(--dsw-alias-state-warn-primary);color:var(--dsw-alias-label-primary-foreground)}
.fiora-note{color:var(--dsw-alias-label-secondary);font-size:12px}
.fiora-err{color:var(--dsw-alias-state-error-primary)}
.fiora-code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;user-select:all}
`;

    function Field({ label, children }) { return h('div', { className: 'fiora-row' }, h('label', null, label), children); }

    function Finding({ f, t }) {
      const v = f.verdict || {};
      const marks = [t(v.conclusion === 'true-positive' ? 'tp' : 'uncertain')];
      if (f.revalidatedAt) marks.push(t('revalidated'));
      if (f.verification) marks.push(t('verified'));
      return h('div', { className: 'fiora-f' },
        h('div', null, h('span', { className: 'fiora-sev ' + f.severity }, t('sev_' + f.severity)), h('span', { className: 't' }, f.title)),
        h('div', { className: 'm' }, `${f.file}:${f.line} · ${f.category} · ${marks.join(' · ')}`),
        f.impact ? h('div', { className: 'm' }, String(f.impact).split('\n')[0].slice(0, 200)) : null,
      );
    }

    function FioraPanel(props) {
      // Root standard hooks arrive as flat props: `useSessions`, not `hooks.useSessions`.
      const { useSessions, remote, openSession } = props;
      const t = typeof props.t === 'function' ? props.t : k => k;
      const sessions = useSessions ? useSessions(s => s) : undefined;
      const [target, setTarget] = useState('');
      const [sessionId, setSessionId] = useState('');
      const [model, setModel] = useState('');
      const [workers, setWorkers] = useState('4');
      const [busy, setBusy] = useState(false);
      const [note, setNote] = useState('');
      const [ledger, setLedger] = useState(undefined); // undefined = loading
      const [err, setErr] = useState('');

      const rows = useMemo(() => (sessions ? sessions.ids.map(id => sessions.byId[id]).filter(r => r && !r.blank) : []), [sessions]);
      useEffect(() => { if (!sessionId && rows.length) setSessionId(rows[0].id); }, [rows, sessionId]);

      const typed = target.trim();
      const isLocal = typed && !isUrl(typed);
      const validPath = isLocal && typed.startsWith('/');
      const repo = isUrl(typed) ? CLONE_DIR : typed;
      const session = rows.find(r => r.id === sessionId);
      // A local target must sit inside the selected Session's workspace: `list` is workspace-scoped.
      const outside = Boolean(validPath && session && session.cwd && !(repo === session.cwd || repo.startsWith(session.cwd.replace(/\/+$/, '') + '/')));

      const refresh = useCallback(async () => {
        if (!remote || !sessionId || !repo || !validPath && !isUrl(typed)) { setLedger(null); return; }
        setErr('');
        try { setLedger(await loadLedger(remote, sessionId, repo)); }
        catch (e) { setErr(String(e && e.message || e)); }
      }, [remote, sessionId, repo, validPath, typed]);
      useEffect(() => {
        if (outside) return;
        void refresh();
        const id = setInterval(() => { if (!document.hidden) void refresh(); }, POLL_MS);
        return () => clearInterval(id);
      }, [refresh, outside]);

      const start = async () => {
        if (!typed) { setNote(t('needTarget')); return; }
        if (isLocal && !validPath) { setNote(t('badPath')); return; }
        if (!sessionId) { setNote(t('needSession')); return; }
        if (!/^\d{1,2}$/.test(workers) || Number(workers) < 1) { setNote(t('badWorkers')); return; }
        setBusy(true); setNote('');
        try {
          const w = Number(workers);
          // The target is quoted with JSON.stringify so a path can never break out into the shell.
          const modelArg = model.trim() ? ` --model ${JSON.stringify(model.trim())}` : '';
          const cmd = isUrl(typed)
            ? `rm -rf ${CLONE_DIR} && git clone --depth 1 ${JSON.stringify(typed)} ${CLONE_DIR} && cd ${CLONE_DIR} && fiora init${modelArg} && fiora run --workers ${w} --explore 0`
            : `cd ${JSON.stringify(typed)} && fiora init${modelArg} && fiora run --workers ${w} --explore 0`;
          const text = `请用 fiora 审计这个项目，严格按照 fiora skill 的流程执行，最后输出报告。\n\n目标：${typed}\n模型：${model.trim() || 'fiora 默认模型'}\n并发：${w}\n\n参考命令（按实际情况调整，不要跳过真实测试）：\n${cmd}`;
          const r = await call(remote.session.prompt({ requestId: crypto.randomUUID(), sessionId, mode: 'queue', content: [{ type: 'text', text }] }));
          if (r.ok) setNote(t('sent')); else setNote(r.code);
        } catch (e) { setNote(String(e && e.message || e)); }
        finally { setBusy(false); }
      };

      const f = ledger && ledger.findings;
      const stageKey = ledger && ledger.stages && ledger.stages.length ? 'st_' + ledger.stages[ledger.stages.length - 1] : null;
      return h('div', { className: 'fiora-p' },
        h('style', null, css),
        h('div', null, h('h1', null, t('title')), h('p', { className: 'sub' }, t('intro')), h('p', { className: 'fiora-note' }, t('prereq'))),
        h('div', { className: 'fiora-card' },
          h(Field, { label: t('target') }, h('input', { value: target, placeholder: t('targetHint'), onChange: e => setTarget(e.target.value) })),
          h(Field, { label: t('session') }, h('select', { value: sessionId, onChange: e => setSessionId(e.target.value) },
            rows.map(r => h('option', { key: r.id, value: r.id }, (r.cwd || r.id).split('/').pop() + ' — ' + r.id.slice(0, 8))))),
          h(Field, { label: t('model') }, h('input', { value: model, placeholder: t('modelHint'), onChange: e => setModel(e.target.value) })),
          h(Field, { label: t('workers') }, h('input', { value: workers, onChange: e => setWorkers(e.target.value) })),
          h('div', { className: 'fiora-row' }, h('button', { disabled: busy, onClick: start }, busy ? t('sending') : t('start')), note ? h('span', { className: 'fiora-note' }, note) : null),
        ),
        h('div', { className: 'fiora-card' },
          h('div', { className: 'fiora-row' }, h('b', null, t('stage')), stageKey ? h('span', null, t(stageKey)) : null, h('button', { className: 'ghost', onClick: refresh }, t('refresh'))),
          outside ? h('div', { className: 'fiora-err' }, t('outside'))
            : ledger === undefined ? h('span', { className: 'fiora-note' }, t('loading'))
            : ledger && ledger.none ? h('span', { className: 'fiora-note' }, t('noLedger'))
            : ledger ? h('div', { className: 'fiora-kv' }, h('span', null, t('tokens'), ' ', h('b', null, (ledger.tokensIn + ledger.tokensOut).toLocaleString())))
            : null,
          err ? h('div', { className: 'fiora-err' }, t('loadError'), ': ', err) : null,
          note && sessionId && openSession ? h('div', { className: 'fiora-row' }, h('button', { className: 'ghost', onClick: () => openSession(sessionId) }, t('viewSession'))) : null,
        ),
        h('div', { className: 'fiora-card' },
          h('b', null, t('findings')),
          f && f.length ? f.map(x => h(Finding, { key: x.id, f: x, t }))
            : ledger && ledger.stages && ledger.stages.includes('report') ? h('span', { className: 'fiora-note' }, t('noFindingsDone'))
            : h('span', { className: 'fiora-note' }, t('noFindings')),
          ledger && !ledger.none && !ledger.outside ? h('div', { className: 'fiora-row' }, h('span', { className: 'fiora-note' }, t('reportPath'), ' '), h('code', { className: 'fiora-code' }, repo + '/fiora-report/report.html')) : null,
        ),
      );
    }

    return {
      inject: ['slots', 'locale', 'remote', 'remote.workspaceFiles', 'remote.session', 'layout', 'uiWorkspace'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'fiora-panel: dictionaries');
        const t = ctx.locale.bind(NS);
        ctx.effect(() => ctx.slots.inject('main', function* () {
          yield ctx.slots.register({
            name: 'main', key: PANEL_ID, locale: NS,
            inject: () => ({ remote: ctx.remote, openSession: id => ctx.uiWorkspace.openSession(id) }),
          }, FioraPanel);
        }), 'fiora-panel: main');
        ctx.effect(() => ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist', id: PANEL_ID, order: 0, label: () => t('panel'), locale: NS,
        }, ({ size }) => h('svg', { width: size, height: size, viewBox: '0 0 36 36', fill: 'none', 'aria-hidden': true },
          h('path', { d: 'M18 4 29 9v8c0 7-4.6 12.4-11 15C11.6 29.4 7 24 7 17V9l11-5Z', stroke: 'currentColor', strokeWidth: 2.2, strokeLinejoin: 'round' }),
          h('path', { d: 'm13 18 3.5 3.5L23.5 14', stroke: 'currentColor', strokeWidth: 2.4, strokeLinecap: 'round', strokeLinejoin: 'round' })))), 'fiora-panel: sidebar entry');
      },
    };
  },
});
