// Smoke-test the panel's pure logic against the REAL Host shapes, without a browser.
import fs from 'node:fs';
const src = fs.readFileSync('/Users/bytedance/Desktop/fiora/packages/dsh-plugin-fiora/client.js', 'utf8');
const a = src.indexOf('const isUrl'), b = src.indexOf('/* ---------- UI ----------');
const body = src.slice(a, b);
const factory = new Function(body + '\nreturn { isUrl, call, readJson, listDir, loadLedger };');
const { isUrl, loadLedger } = factory();

const files = {
  '/repo/.fiora/audit-meta.json': { stages: ['scan', 'process'] },
  '/repo/.fiora/runs/r1.json': { run_id: 'r1', cost: { tokensIn: 100, tokensOut: 50 } },
  '/repo/.fiora/findings/f1.json': { id: 'f1', severity: 'HIGH', title: 't', file: 'a.ts', line: 3, category: 'x', verdict: { conclusion: 'true-positive' } },
};
const remote = { workspaceFiles: {
  read: async (sid, p) => (p in files) ? { ok: true, value: { text: JSON.stringify(files[p]) } } : { ok: false, error: { code: 'workspace-file/not-found', message: 'x' } },
  list: async (sid, p) => p.startsWith('/repo/.fiora') && p.endsWith('/runs') ? { ok: true, value: { path: '', entries: [{ name: 'r1.json' }] } }
    : p.endsWith('/findings') ? { ok: true, value: { path: '', entries: [{ name: 'f1.json' }] } }
    : { ok: false, error: { code: 'workspace-file/outside-workspace', message: 'x' } },
} };
console.log('ledger:', JSON.stringify(await loadLedger(remote, 's', '/repo')));
console.log('outside:', JSON.stringify(await loadLedger(remote, 's', '/elsewhere'))); const L = await (async()=>{const r=await remote.workspaceFiles.list('s','/elsewhere/.fiora/runs'); return r;})(); console.log('raw list:', JSON.stringify(L));
console.log('isUrl:', isUrl('https://x/y'), isUrl('/local/path'));
const rows = [{ id: 'abc123456789', cwd: '/repo', blank: false }];
console.log('row label:', (rows[0].cwd || rows[0].id).split('/').pop() + ' — ' + rows[0].id.slice(0, 8));
