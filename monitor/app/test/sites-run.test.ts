// The POST logic of /api/sites and /api/system (lib/sites-run.ts), the agent answer mapping (lib/sites-client.ts) and
// the translation of rule messages (lib/site-messages.ts). Agent, password check and audit are injected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkSites, validateSite, validateStack } from '../lib/sites.ts';
import { knownSiteMessage, siteMessage } from '../lib/site-messages.ts';
import { mapAnswer, type AgentFn } from '../lib/sites-client.ts';
import { runSitesAction, runSystemAction, type RunDeps, type SitesDeps, type SystemDeps } from '../lib/sites-run.ts';
import { makeT } from '../lib/i18n/index.ts';

const en = makeT('en').t;
const de = makeT('de').t;
const U = { id: 7, email: 'ops@example.com' };
const F = JSON.parse(readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const SITE = clone(F.base) as Record<string, unknown>;

function mk(opts: { sites?: unknown[]; answer?: (path: string, body: any) => any; password?: boolean; stillHas?: (id: number) => boolean } = {}) {
  const calls: { m: string; p: string; body: any }[] = [];
  const audits: unknown[][] = [];
  const agent: AgentFn = async (m, p, body) => {
    calls.push({ m, p, body });
    if (m === 'GET' && p === '/sites') return { ok: true, status: 200, data: { managed: true, sites: opts.sites ?? [], state: {}, error: null, sync: null } };
    if (m === 'GET' && p === '/stack') return { ok: true, status: 200, data: { current: { LAN_SUBNET: '192.0.2.0/24', CORDON_IP: '192.0.2.11', DESEC_TOKEN: { set: false } }, pending: {} } };
    const a = opts.answer?.(p, body);
    return a ?? { ok: true, status: 200, data: { ok: true, changed: true, state: { rendered: true }, site: body?.site } };
  };
  const deps: SystemDeps & SitesDeps = {
    agent, t: en, passwordOk: (_id, pw) => (opts.password ?? true) && pw === 'right',
    stillHas: opts.stillHas ?? (() => true),
    audit: (...a) => { audits.push(a); },
    requireActiveAdmin: () => {},
    saveMonitor: () => true,
  };
  return { deps, calls, audits, posts: () => calls.filter((c) => c.m === 'POST') };
}

// ── messages ──

test('every rule message the validators can produce has a translation', () => {
  const seen = new Set<string>();
  const others = (c: any) => checkSites((c.others ?? []).map((o: any) => ({ ...clone(F.base), ...clone(o) }))).sites;
  for (const c of F.sites) {
    if (c.ok) continue;
    const site = c.whole !== undefined ? c.whole : { ...clone(F.base), ...clone(c.patch ?? {}) };
    for (const k of c.unset ?? []) delete site[k];
    const r = validateSite(site, others(c), c.ctx ?? {});
    if (!r.ok) seen.add(r.message);
  }
  for (const c of F.stack) {
    if (c.ok || c.values === undefined) continue;
    const r = validateStack(c.values, c.current ?? {}, { sites: [] });
    if (!r.ok) seen.add(r.message);
  }
  // literal messages in both validators (monitor and agent), so a new rule cannot slip through untranslated
  for (const file of ['../lib/sites.ts', '../../control/sites.mjs', '../../control/dns-providers.mjs', '../../control/server.mjs', '../../control/local-nets.mjs']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    for (const m of src.matchAll(/(?:err|siteErr|pubErr)\(\s*(?:'[^']*'|\d{3}|[a-zA-Z.[\]0-9]+)\s*,\s*'((?:[^'\\]|\\.)+)'/g)) seen.add(m[1].replace(/\\'/g, "'"));
  }
  assert.ok(seen.size > 60, `only ${seen.size} messages found`);
  // "Invalid decoy path": the agent checks a path it made up itself, no input of a person leads there
  const internal = /^(Saving failed|Invalid decoy path|Sites could not be applied|nginx could not be prepared|nginx reload failed|sites\.json|stack\.env|Certificate installed)/;
  const missing = [...seen].filter((m) => !knownSiteMessage(m) && !internal.test(m));
  assert.deepEqual(missing, []);
});

test('siteMessage translates and keeps the numbers; unknown text passes unchanged', () => {
  assert.equal(siteMessage('1–10 domains', en), '1–10 domains.');
  assert.equal(siteMessage('At most 20 paths', de), 'Höchstens 20 Pfade.');
  assert.equal(siteMessage('Legacy ingest files missing: server.crt, agent-ca.crl', de), 'Dateien der bisherigen Einrichtung fehlen: server.crt, agent-ca.crl');
  assert.equal(siteMessage('Something new', de), 'Something new');
  assert.equal(siteMessage(undefined, en), 'Invalid setting.');
});

// ── agent answers ──

test('mapAnswer: token refused → 502, timeout → 504, unreachable → 502, rule → 400 with field, 500 → 502', () => {
  const r = (status: number, data: Record<string, unknown>) => mapAnswer({ ok: false, status, data }, en);
  for (const s of [401, 403]) { const x = r(s, { error: 'unauthorized' }); assert.ok(!x.ok && x.status === 502 && /CONTROL_TOKEN/.test(x.json.error)); }
  const to = r(503, { error: 'control agent not reachable (The operation was aborted due to timeout)' });
  assert.ok(!to.ok && to.status === 504);
  const un = r(503, { error: 'control agent not reachable (fetch failed)' });
  assert.ok(!un.ok && un.status === 502);
  const f = r(400, { error: 'Invalid domain', field: 'domains', site: 'main' });
  assert.ok(!f.ok && f.status === 400 && f.json.field === 'domains' && f.json.site === 'main' && /Not a valid domain/.test(f.json.error));
  const c = r(409, { error: 'A certificate job is already running' });
  assert.ok(!c.ok && c.status === 409 && c.json.error === 'A certificate request is already running.');
  const e = r(500, { error: 'Not applied – check the agent log' });
  assert.ok(!e.ok && e.status === 502);
  const ok = mapAnswer({ ok: true, status: 200, data: { ok: true, x: 1 } }, en);
  assert.ok(ok.ok && (ok.data as any).x === 1);
});

// ── sites ──

test('unknown action → 400 without any agent call', async () => {
  const m = mk();
  const r = await runSitesAction({ action: 'drop' }, U, m.deps);
  assert.equal(r.status, 400);
  assert.equal(m.calls.length, 0);
});

test('save: invalid site → 400 with the field, before the password and without a write', async () => {
  const m = mk();
  const r = await runSitesAction({ action: 'save', isNew: true, site: { ...SITE, domains: ['bad domain'] }, password: 'wrong' }, U, m.deps);
  assert.equal(r.status, 400);
  assert.equal(r.json.field, 'domains');
  assert.equal(m.posts().length, 0);
  assert.equal(m.audits.length, 0);
});

test('save: domain of another site → 400 domains; upstream = dashboard address → 400 upstream', async () => {
  const other = { ...SITE, id: 'other' };
  const m = mk({ sites: [other] });
  const r = await runSitesAction({ action: 'save', isNew: true, site: { ...SITE, id: 'second' }, password: 'right' }, U, m.deps);
  assert.equal(r.json.field, 'domains');
  const m2 = mk();
  m2.deps.ctx = { monitorIp: '192.0.2.60' };
  const r2 = await runSitesAction({ action: 'save', isNew: true, site: { ...SITE, upstream: '192.0.2.60:3000' }, password: 'right' }, U, m2.deps);
  assert.equal(r2.json.field, 'upstream');
});

test('save: wrong password → 403, audited, nothing sent', async () => {
  const m = mk();
  const r = await runSitesAction({ action: 'save', isNew: true, site: SITE, password: 'wrong' }, U, m.deps);
  assert.equal(r.status, 403);
  assert.equal(m.posts().length, 0);
  assert.equal(m.audits[0][1], 'Site added');
  assert.equal(m.audits[0][5], 'password');
  const none = await runSitesAction({ action: 'delete', id: 'main' }, U, mk().deps);
  assert.equal(none.status, 403);
});

test('save: valid → agent gets the clean site (no date/author/token marker) with isNew and by', async () => {
  const m = mk();
  const site = { ...SITE, updated: '2020-01-01T00:00:00Z', updatedBy: 'x@example.com', extra: 'dropped',
    ingest: { ...clone(F.baseIngest), tokenSet: true } };
  const r = await runSitesAction({ action: 'save', isNew: true, site, password: 'right' }, U, m.deps);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const p = m.posts()[0];
  assert.equal(p.p, '/sites/save');
  assert.equal(p.body.isNew, true);
  assert.equal(p.body.by, U.email);
  assert.equal(p.body.site.updated, null);
  assert.equal(p.body.site.updatedBy, null);
  assert.equal(p.body.site.ingest.tokenSet, false);
  assert.equal('extra' in p.body.site, false);
  assert.equal(m.audits[0][1], 'Site added');
});

test('save: isNew on an existing id → 400 id; edit of an unknown id → 404', async () => {
  const m = mk({ sites: [SITE] });
  assert.equal((await runSitesAction({ action: 'save', isNew: true, site: SITE, password: 'right' }, U, m.deps)).json.field, 'id');
  const r = await runSitesAction({ action: 'save', isNew: false, site: { ...SITE, id: 'nope' }, password: 'right' }, U, mk().deps);
  assert.equal(r.status, 404);
  assert.equal((await runSitesAction({ action: 'save', site: SITE, password: 'right' }, U, mk().deps)).json.field, 'isNew');
});

test('check: same rules as save, nothing written, no password, no audit', async () => {
  const m = mk({ sites: [{ ...SITE, id: 'other', domains: ['other.example.com'] }] });
  const bad1 = await runSitesAction({ action: 'check', isNew: true, site: { ...SITE, domains: ['bad domain'] } }, U, m.deps);
  assert.equal(bad1.status, 400);
  assert.equal(bad1.json.field, 'domains');
  const ok = await runSitesAction({ action: 'check', isNew: true, site: SITE }, U, m.deps);
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.deepEqual(ok.json, { ok: true });
  const taken = await runSitesAction({ action: 'check', isNew: true, site: { ...SITE, id: 'other' } }, U, m.deps);
  assert.equal(taken.json.field, 'id');
  assert.equal(m.posts().length, 0);
  assert.equal(m.audits.length, 0);
  assert.equal((await runSitesAction({ action: 'check', site: SITE }, U, mk().deps)).json.field, 'isNew');
});

test('check: refused once the permission is gone, still nothing written', async () => {
  const m = mk({ stillHas: () => false });
  const r = await runSitesAction({ action: 'check', isNew: true, site: SITE }, U, m.deps);
  assert.equal(r.status, 403);
  assert.equal(m.posts().length, 0);
});

test('agent rule violation passes through as 400 with field (translated)', async () => {
  const m = mk({ answer: (p) => (p === '/sites/save' ? { ok: false, status: 400, data: { error: 'This target is not allowed', field: 'upstream' } } : null) });
  m.deps.t = de;
  const r = await runSitesAction({ action: 'save', isNew: true, site: SITE, password: 'right' }, U, m.deps);
  assert.equal(r.status, 400);
  assert.equal(r.json.field, 'upstream');
  assert.match(String(r.json.error), /nicht erlaubt/);
});

test('ids are checked before anything reaches the agent', async () => {
  for (const id of ['../x', 'Main', '', 'a'.repeat(40), 'x;rm']) {
    const m = mk();
    const r = await runSitesAction({ action: 'delete', id, password: 'right' }, U, m.deps);
    assert.equal(r.status, 400, id);
    assert.equal(m.posts().length, 0);
  }
});

test('ingest token: generate → 64 hex characters, sent to the agent and returned once; paste is checked', async () => {
  const m = mk();
  const r = await runSitesAction({ action: 'ingestToken', id: 'main', mode: 'generate', password: 'right' }, U, m.deps);
  assert.equal(r.status, 200);
  assert.match(String(r.json.token), /^[0-9a-f]{64}$/);
  assert.equal(m.posts()[0].body.token, r.json.token);
  assert.equal(JSON.stringify(m.audits).includes(String(r.json.token)), false, 'token never in the audit log');
  const r2 = await runSitesAction({ action: 'ingestToken', id: 'main', mode: 'generate', password: 'right' }, U, mk().deps);
  assert.notEqual(r2.json.token, r.json.token);
  const p = mk();
  const own = 'A'.repeat(40);
  const r3 = await runSitesAction({ action: 'ingestToken', id: 'main', mode: 'paste', token: own, password: 'right' }, U, p.deps);
  assert.equal(r3.status, 200);
  assert.equal('token' in r3.json, false, 'a pasted token is not echoed');
  assert.equal(p.posts()[0].body.token, own);
  for (const bad of ['short', 'x'.repeat(129), 'a b'.repeat(20), undefined]) {
    const q = mk();
    assert.equal((await runSitesAction({ action: 'ingestToken', id: 'main', mode: 'paste', token: bad, password: 'right' }, U, q.deps)).json.field, 'token');
    assert.equal(q.posts().length, 0);
  }
});

test('cert: staging must be boolean; the job request goes to /sites/cert', async () => {
  assert.equal((await runSitesAction({ action: 'cert', id: 'main', staging: 'yes', password: 'right' }, U, mk().deps)).json.field, 'staging');
  const m = mk({ answer: () => ({ ok: true, status: 200, data: { ok: true, job: { id: 'j1' } } }) });
  const r = await runSitesAction({ action: 'cert', id: 'main', staging: true, password: 'right' }, U, m.deps);
  assert.equal(r.status, 200);
  assert.deepEqual(m.posts()[0], { m: 'POST', p: '/sites/cert', body: { id: 'main', staging: true, by: U.email } });
});

test('sites: an action queued behind a slow one runs after the person lost "sites" → 403, no agent write', async () => {
  // one shared queue (serial): a system action is held at the agent, a site action of person 9 waits behind it
  let release!: () => void;
  const gateOpen = new Promise<void>((r) => { release = r; });
  const perms = new Map<number, boolean>([[9, true]]);
  const m = mk({
    stillHas: (id) => perms.get(id) === true,
    answer: (p) => (p === '/stack/discard' ? gateOpen.then(() => ({ ok: true, status: 200, data: { ok: true, changed: true } })) : undefined),
  });
  const P9 = { id: 9, email: 'p9@example.com' };
  const sys = runSystemAction({ action: 'stackDiscard', password: 'right' }, U, m.deps);
  const site = runSitesAction({ action: 'ingestToken', id: 'main', mode: 'generate', password: 'right' }, P9, m.deps);
  const del = runSitesAction({ action: 'delete', id: 'main', password: 'right' }, P9, m.deps);
  await new Promise((r) => setTimeout(r, 20));
  perms.set(9, false);   // an admin removes "sites" from the role while both wait
  release();
  assert.equal((await sys).status, 200);
  const r = await site;
  assert.equal(r.status, 403);
  assert.equal(r.json.token, undefined);
  assert.equal((await del).status, 403);
  assert.deepEqual(m.posts().map((c) => c.p), ['/stack/discard']);
  assert.ok(m.audits.some((a) => a[0] === 'p9@example.com' && a[4] === false && a[5] === 'not_allowed'));
});

test('sites: every write action asks stillHas after the password and before the agent', async () => {
  const cases: Record<string, unknown>[] = [
    { action: 'save', isNew: true, site: SITE },
    { action: 'delete', id: 'main' },
    { action: 'cert', id: 'main' },
    { action: 'ingestToken', id: 'main', mode: 'generate' },
    { action: 'ingestAdopt', id: 'main' },
    { action: 'wafException', id: 'main', rule: '942100', path: '/a', target: 'ARGS:q' },
  ];
  for (const c of cases) {
    const m = mk({ stillHas: () => false, sites: c.action === 'wafException' ? [validSite()] : undefined });
    const r = await runSitesAction({ ...c, password: 'right' }, U, m.deps);
    assert.equal(r.status, 403, String(c.action));
    assert.equal(m.posts().length, 0, String(c.action));
  }
});

// ── one false positive taken out (firewall page) ──

function validSite(patch: Record<string, unknown> = {}) {
  const r = validateSite({ ...clone(SITE), ...patch });
  assert.ok(r.ok);
  return { ...r.site, updated: '2026-11-01T00:00:00.000Z', updatedBy: 'first@example.com' };
}
const EXC = { action: 'wafException', id: 'main', rule: '942100', path: '/api/c/*/notes', target: 'ARGS:q', msg: 'SQL Injection Attack Detected via libinjection', password: 'right' };

test('wafException: the saved site plus one exception goes to /sites/save, with who and when; audited with rule, path and target', async () => {
  const before = validSite({ wafExceptions: [{ rule: '920420', path: '/' }] });
  const m = mk({ sites: [before] });
  m.deps.now = () => new Date('2026-11-11T09:00:00.000Z');
  const r = await runSitesAction({ ...EXC }, U, m.deps);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const p = m.posts();
  assert.deepEqual(p.map((c) => c.p), ['/sites/save']);
  assert.equal(p[0].body.isNew, false);
  assert.equal(p[0].body.by, U.email);
  assert.deepEqual(p[0].body.site.wafExceptions, [
    { rule: '920420', path: '/', target: null, msg: null, by: null, at: null },
    { rule: '942100', path: '/api/c/*/notes', target: 'ARGS:q', msg: 'SQL Injection Attack Detected via libinjection', by: U.email, at: '2026-11-11T09:00:00.000Z' },
  ]);
  // nothing else of the site changes
  const rest = (x: Record<string, unknown>) => ({ ...x, wafExceptions: null, updated: null, updatedBy: null });
  assert.deepEqual(rest(p[0].body.site), rest(before));
  assert.deepEqual(m.audits.at(-1), [U.email, 'WAF exception added', 'main', null, true, '942100 /api/c/*/notes ARGS:q']);
});

test('wafException: without a target the rule is taken out for the whole path; the message is tidied, never refused', async () => {
  const m = mk({ sites: [validSite()] });
  const r = await runSitesAction({ ...EXC, target: null, msg: `line one\nline two ${'x'.repeat(300)}` }, U, m.deps);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const x = m.posts()[0].body.site.wafExceptions[0];
  assert.equal(x.target, null);
  assert.ok(x.msg.startsWith('line one line two') && x.msg.length === 200);
  assert.equal(m.audits.at(-1)![5], '942100 /api/c/*/notes');
});

test('wafException: rule, path and target are checked before the password and nothing is written', async () => {
  const bads: Record<string, unknown>[] = [
    { rule: '949110' }, { rule: '11000' }, { rule: '942100,ctl:ruleEngine=Off' }, { rule: 942100 }, { rule: undefined },
    { path: '/a|.*' }, { path: 'api' }, { path: '/a"' }, { path: undefined }, { path: `/${'a'.repeat(201)}` },
    { target: 'ARGS' }, { target: 'ARGS:q,ctl:ruleEngine=Off' }, { target: 'REQUEST_BODY:x' }, { target: 7 }, { target: `ARGS:${'a'.repeat(200)}` },
  ];
  for (const patch of bads) {
    const m = mk({ sites: [validSite()] });
    const r = await runSitesAction({ ...EXC, ...patch, password: 'wrong' }, U, m.deps);
    assert.equal(r.status, 400, JSON.stringify(patch));
    assert.equal(r.json.field, 'wafExceptions', JSON.stringify(patch));
    assert.equal(m.posts().length, 0);
    assert.equal(m.audits.length, 0, 'the password was not asked');
  }
});

test('wafException: unknown site → 404; WAF off, a duplicate and the 31st exception → 400; wrong password → 403', async () => {
  assert.equal((await runSitesAction({ ...EXC, id: 'other' }, U, mk({ sites: [validSite()] }).deps)).status, 404);
  assert.equal((await runSitesAction({ ...EXC, id: 'Bad Id' }, U, mk({ sites: [validSite()] }).deps)).json.field, 'id');
  const off = await runSitesAction({ ...EXC }, U, mk({ sites: [validSite({ waf: 'off' })] }).deps);
  assert.ok(off.status === 400 && off.json.field === 'wafExceptions');
  const dup = mk({ sites: [validSite({ wafExceptions: [{ rule: EXC.rule, path: EXC.path, target: EXC.target }] })] });
  const d = await runSitesAction({ ...EXC }, U, dup.deps);
  assert.ok(d.status === 400 && d.json.error === en('siteErr.wafExceptionDuplicate') && dup.posts().length === 0);
  const full = mk({ sites: [validSite({ wafExceptions: Array.from({ length: 30 }, (_, i) => ({ rule: '942100', path: `/p${i}` })) })] });
  const f = await runSitesAction({ ...EXC }, U, full.deps);
  assert.ok(f.status === 400 && f.json.error === en('siteErr.wafExceptionCount', { n: 30 }) && full.posts().length === 0);
  const pw = mk({ sites: [validSite()] });
  const w = await runSitesAction({ ...EXC, password: 'wrong' }, U, pw.deps);
  assert.equal(w.status, 403);
  assert.equal(pw.posts().length, 0);
  assert.deepEqual(pw.audits[0], [U.email, 'WAF exception added', 'main', null, false, 'password']);
});

test('wafException: a site read from an agent that does not know the fields yet still gets the exception', async () => {
  const old = validSite() as Record<string, unknown>;
  delete old.wafExceptions; delete old.headers;
  const m = mk({ sites: [old] });
  const r = await runSitesAction({ ...EXC }, U, m.deps);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(m.posts()[0].body.site.wafExceptions.length, 1);
  assert.deepEqual(m.posts()[0].body.site.headers, { frame: 'app', noindex: true, permissions: false });
});

// ── system ──

test('system: stack values checked here (cross-field against current) before the password', async () => {
  const m = mk();
  const r = await runSystemAction({ action: 'stack', values: { LAN_GATEWAY: '198.51.100.1' }, password: 'wrong' }, U, m.deps);
  assert.equal(r.status, 400);
  assert.equal(r.json.field, 'LAN_GATEWAY');
  assert.equal(m.posts().length, 0);
  const bad = await runSystemAction({ action: 'stack', values: { NOT_A_KEY: 'x' }, password: 'right' }, U, mk().deps);
  assert.equal(bad.status, 400);
  const inj = await runSystemAction({ action: 'stack', values: { TZ: 'Europe/Berlin\nCONTROL_TOKEN=x' }, password: 'right' }, U, mk().deps);
  assert.equal(inj.json.field, 'TZ');
});

test('system: valid stack change → agent with values and by; null drops a pending value; the audit has keys only', async () => {
  const m = mk({ answer: () => ({ ok: true, status: 200, data: { ok: true, changed: true, pending: {} } }) });
  const r = await runSystemAction({ action: 'stack', values: { TZ: 'Europe/Vienna', DESEC_TOKEN: 'secret-desec-token-1234567890', LAN_DNS_2: null }, password: 'right' }, U, m.deps);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.deepEqual(m.posts()[0].body, { values: { TZ: 'Europe/Vienna', DESEC_TOKEN: 'secret-desec-token-1234567890', LAN_DNS_2: null }, by: U.email });
  assert.equal(JSON.stringify(m.audits).includes('secret-desec'), false);
  assert.equal(JSON.stringify(m.audits).includes('Europe/Vienna'), false);
});

test('system: a person no longer admin is refused right before the agent call', async () => {
  const m = mk();
  m.deps.requireActiveAdmin = () => { throw new Error('not_admin'); };
  const r = await runSystemAction({ action: 'stackDiscard', password: 'right' }, U, m.deps);
  assert.equal(r.status, 403);
  assert.equal(m.posts().length, 0);
});

test('system: acme e-mail and alias checked; monitor settings checked and saved through saveMonitor', async () => {
  assert.equal((await runSystemAction({ action: 'acme', email: 'not-mail', password: 'right' }, U, mk().deps)).json.field, 'email');
  assert.equal((await runSystemAction({ action: 'acme', alias: 'Acme.Example.net', password: 'right' }, U, mk().deps)).json.field, 'alias');
  const a = mk();
  assert.equal((await runSystemAction({ action: 'acme', email: 'ops@example.com', alias: '', password: 'right' }, U, a.deps)).status, 200);
  assert.deepEqual(a.posts()[0].body, { email: 'ops@example.com', alias: null, by: U.email });
  const m = mk();
  let saved: unknown = null;
  m.deps.saveMonitor = (_id, u) => { saved = u; return true; };
  assert.equal((await runSystemAction({ action: 'monitor', values: { keepRequestsDays: 0 }, password: 'right' }, U, m.deps)).json.field, 'keepRequestsDays');
  assert.equal((await runSystemAction({ action: 'monitor', values: { vpnPrefixes: '10.8.0., evil' }, password: 'right' }, U, m.deps)).json.field, 'vpnPrefixes');
  assert.equal((await runSystemAction({ action: 'monitor', values: { keepEventsDays: '120' }, password: 'wrong' }, U, m.deps)).status, 403);
  assert.equal(saved, null);
  const ok = await runSystemAction({ action: 'monitor', values: { keepEventsDays: '120', vpnPrefixes: ' 10.8.0. , fd00:8:: ' }, password: 'right' }, U, m.deps);
  assert.equal(ok.status, 200);
  assert.deepEqual(saved, { vpnPrefixes: '10.8.0.,fd00:8::', keepEventsDays: '120' });
});

test('system: DNS provider – rules first, then password and admin; the action log and errors hold names, never a value', async () => {
  const token = 'cf-secret-token-0123456789-0123456789';
  const bad = mk();
  const field = async (b: Record<string, unknown>) => (await runSystemAction({ action: 'dns', password: 'right', ...b }, U, bad.deps)).json.field;
  assert.equal(await field({ provider: 'nope' }), 'provider');
  assert.equal(await field({ provider: 'cloudflare', alias: 'Acme.Example.net' }), 'alias');
  assert.equal(await field({ provider: 'cloudflare', access: { CF_Token: "x';id;'" } }), 'CF_Token');
  assert.equal(await field({ provider: 'ovh', access: { OVH_AK: 'abcdefgh12345678' } }), 'OVH_END_POINT');
  assert.equal((await runSystemAction({ action: 'dnsRemove', provider: 'desec', password: 'right' }, U, bad.deps)).json.field, 'provider');
  assert.equal((await runSystemAction({ action: 'dns', provider: 'cloudflare', access: { CF_Token: token }, password: 'wrong' }, U, bad.deps)).status, 403);
  assert.equal((await runSystemAction({ action: 'dnsRemove', provider: 'cloudflare', password: 'wrong' }, U, bad.deps)).status, 403);
  bad.deps.requireActiveAdmin = () => { throw new Error('not_admin'); };
  assert.equal((await runSystemAction({ action: 'dns', provider: 'desec', password: 'right' }, U, bad.deps)).status, 403);
  assert.equal(bad.posts().length, 0, 'nothing reaches the agent');
  const m = mk();
  const r = await runSystemAction({ action: 'dns', provider: 'cloudflare', alias: null, access: { CF_Token: token }, password: 'right' }, U, m.deps);
  assert.equal(r.status, 200);
  assert.equal((await runSystemAction({ action: 'dnsRemove', provider: 'cloudflare', password: 'right' }, U, m.deps)).status, 200);
  assert.deepEqual(m.posts().map((c) => [c.p, c.body]), [['/acme/dns', { provider: 'cloudflare', alias: null, access: { CF_Token: token }, by: U.email }], ['/acme/dns/remove', { provider: 'cloudflare', by: U.email }]]);
  assert.ok(m.audits.some((x) => x.includes('alias CF_Token')));
  assert.equal(JSON.stringify([m.audits, bad.audits, r.json]).includes(token), false);
});

test('system: a failing saveMonitor (actor demoted inside the transaction) → 403', async () => {
  const m = mk();
  m.deps.saveMonitor = () => { throw new Error('not_admin'); };
  const r = await runSystemAction({ action: 'monitor', values: { keepEventsDays: 30 }, password: 'right' }, U, m.deps);
  assert.equal(r.status, 403);
});

test('system: log rotation – rules first, then password and admin, then the agent with fixed paths', async () => {
  const bad = mk();
  assert.equal((await runSystemAction({ action: 'logs', policy: { maxMB: 2, keep: 1 }, password: 'right' }, U, bad.deps)).json.field, 'maxMB');
  assert.equal((await runSystemAction({ action: 'logs', policy: { maxMB: 50, keep: 10 }, password: 'right' }, U, bad.deps)).json.field, 'keep');
  assert.equal((await runSystemAction({ action: 'logs', policy: { maxMB: 50, keep: 1 }, password: 'wrong' }, U, bad.deps)).status, 403);
  assert.equal((await runSystemAction({ action: 'logsPurge', password: 'wrong' }, U, bad.deps)).status, 403);
  assert.equal(bad.posts().length, 0, 'nothing reaches the agent');
  const demoted = mk();
  demoted.deps.requireActiveAdmin = () => { throw new Error('not_admin'); };
  assert.equal((await runSystemAction({ action: 'logsRotate', password: 'right' }, U, demoted.deps)).status, 403);
  assert.equal(demoted.posts().length, 0);
  const ok = mk({ answer: (p) => (p === '/logs/rotate' ? { ok: true, status: 200, data: { ok: true, files: ['rotated cordon.access.log', 42] } } : undefined) });
  assert.equal((await runSystemAction({ action: 'logs', policy: { maxMB: '200', keep: '3' }, password: 'right' }, U, ok.deps)).status, 200);
  const r = await runSystemAction({ action: 'logsRotate', password: 'right' }, U, ok.deps);
  assert.deepEqual(r.json, { ok: true, files: ['rotated cordon.access.log'] });
  assert.deepEqual(ok.posts().map((c) => [c.p, c.body]), [['/logs/policy', { policy: { maxMB: 200, keep: 3 }, by: U.email }], ['/logs/rotate', { by: U.email }]]);
});

export type { RunDeps };

test('the agent messages for Docker down and a failed restart are translated (fx1)', () => {
  const down = mapAnswer({ ok: false, status: 502, data: { error: 'Docker not reachable' } }, de);
  assert.ok(!down.ok && down.json.error === 'Docker ist nicht erreichbar – nichts geändert.');
  const nr = mapAnswer({ ok: false, status: 500, data: { error: 'Saved, but nginx did not restart – restart nginx under Services' } }, en);
  assert.ok(!nr.ok && nr.status === 502 && nr.json.error === 'Saved, but nginx did not restart – restart nginx under Control › Services.');
});

test('system: local networks – checked, password, admin right now, change in the action log', async () => {
  const run = (x: Record<string, unknown>, d: SystemDeps) => runSystemAction({ action: 'localNets', password: 'right', ...x }, U, d);
  const m = mk({ answer: (p, body) => (p === '/local-nets' && !body ? { ok: true, status: 200, data: { ok: true, saved: true, damaged: false, nets: [{ net: '10.0.0.0/8', name: '', kind: 'lan' }], leftOut: [] } } : null) });
  const bad = await run({ nets: [{ net: '10.0.0.0/8', kind: 'lan' }, { net: '10.0.0.0/4', kind: 'lan' }] }, m.deps);
  assert.deepEqual([bad.status, bad.json.field], [400, 'nets.1']);
  assert.equal((await run({}, m.deps)).status, 400);
  assert.equal((await run({ nets: [], password: 'wrong' }, m.deps)).status, 403);
  assert.equal(m.posts().length, 0);
  const demoted = mk(); demoted.deps.requireActiveAdmin = () => { throw new Error('not_admin'); };
  assert.equal((await run({ nets: [] }, demoted.deps)).status, 403);
  assert.equal(demoted.calls.length, 0);
  m.audits.length = 0;
  assert.equal((await run({ nets: [{ net: '10.8.0.7/24', name: ' WireGuard ', kind: 'vpn', extra: 1 }] }, m.deps)).status, 200);
  assert.deepEqual(m.posts()[0].body, { nets: [{ net: '10.8.0.0/24', name: 'WireGuard', kind: 'vpn' }], by: U.email });
  assert.deepEqual(m.audits, [[U.email, 'Local networks saved', null, null, true, '+ 10.8.0.0/24 (VPN), − 10.0.0.0/8 (LAN)']]);
  assert.equal((await run({ reset: true, nets: 'x' }, m.deps)).status, 200);
  assert.deepEqual(m.posts()[1].body, { reset: true, by: U.email });
  // VPN prefixes saved by an earlier version go with the reset, never with a save
  const kept: unknown[] = []; const w = mk(); w.deps.saveMonitor = (_, x) => { kept.push(x); return true; };
  await run({ nets: [] }, w.deps); assert.deepEqual(kept, []);
  await run({ reset: true }, w.deps); assert.deepEqual(kept, [{ vpnPrefixes: null }]);
  const refused = mk({ answer: (p, body) => (p === '/local-nets' && body ? { ok: false, status: 409, data: { error: 'The proxy runs an older version – finish the update first' } } : null) });
  assert.deepEqual((await run({ nets: [] }, refused.deps)).json, { ok: false, error: en('nets.err.old') });
  assert.equal(refused.audits.at(-1)![4], false);
});

test('wafException: the dashboard\'s own site only for someone who may change it', async () => {
  const m = mk({ sites: [{ ...validSite(), kind: 'dashboard' }] });
  const r = await runSitesAction({ ...EXC }, U, m.deps);
  assert.deepEqual([r.status, r.json.error, m.posts().length], [403, en('siteErr.dashElsewhere'), 0]);
});
