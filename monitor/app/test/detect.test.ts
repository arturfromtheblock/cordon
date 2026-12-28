// Bans › Detection: the setting (lib/detect.ts), its change logic (lib/detect-run.ts), the messages in both languages
// and the figures of the page (lib/detect-stats.ts). Invented data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { applyDetectOp, checkDetect, cleanDetect, DetectError, DetectOpError, matchName, newTripwireName } from '../lib/detect.ts';
import { DETECT_DEFAULT, MAX_DECOY_NAMES, MAX_TRIPWIRES, NAME_SUGGESTIONS, type DetectSet } from '../lib/detect-limits.ts';
import { detectMessage, knownDetectMessage } from '../lib/detect-messages.ts';
import { runDetectOp, type DtAgentAnswer } from '../lib/detect-run.ts';
import { detectStats } from '../lib/detect-stats.ts';
import { makeT } from '../lib/i18n/index.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';

const NOW = new Date('2026-12-20T10:00:00.123Z');
const AT = '2026-12-20T10:00:00Z';
const set = (o: Partial<DetectSet> = {}): DetectSet => ({ ...structuredClone(DETECT_DEFAULT), ...o });
const wire = (name: string, note = '') => ({ name, note, by: 'a@example.com', at: AT });
const fails = (raw: unknown, re: RegExp) => assert.throws(() => checkDetect(raw), (e) => {
  assert.ok(e instanceof DetectError);
  assert.match((e as Error).message, re);
  assert.ok(knownDetectMessage((e as Error).message), `no translation: ${(e as Error).message}`);
  return true;
});

test('defaults: only the attack list, the decoy path and the watch level are on', () => {
  assert.deepEqual(DETECT_DEFAULT, { bots: { attack: true, scraper: false, seo: false, ai: false }, decoyPath: true, decoyNames: [], tripwires: [], watch: true });
  assert.deepEqual(checkDetect(DETECT_DEFAULT), DETECT_DEFAULT);
});

test('checkDetect: names are trimmed; length, characters, number, duplicates and overlap are checked', () => {
  assert.deepEqual(checkDetect(set({ decoyNames: ['  Admin ', 'root@example.com'] })).decoyNames, ['Admin', 'root@example.com']);
  fails(null, /missing/);
  fails({ ...set(), bots: { attack: 'yes' } }, /Invalid setting/);
  fails({ ...set(), watch: 1 }, /Invalid setting/);
  // a value the sign-in form sends by itself would keep everyone out
  fails(set({ decoyNames: ['Remember'] }), /themselves/);
  assert.deepEqual(checkDetect(set({ decoyNames: ['CORP\\admin'] })).decoyNames, ['CORP\\admin']);
  fails(set({ decoyNames: ['a'] }), /2–64/);
  fails(set({ decoyNames: ['a'.repeat(65)] }), /2–64/);
  fails(set({ decoyNames: ['jürgen'] }), /letters, digits/);
  fails(set({ decoyNames: ['ad\nmin'] }), /letters, digits/);
  fails(set({ decoyNames: ['admin', ' ADMIN'] }), /Duplicate/);
  fails(set({ decoyNames: ['svc-1'], tripwires: [wire('SVC-1')] }), /Duplicate/);
  fails(set({ tripwires: [wire('svc-1'), wire('svc-1')] }), /Duplicate/);
  fails(set({ tripwires: [wire('svc-1', 'x'.repeat(201))] }), /Note/);
  fails(set({ decoyNames: Array.from({ length: MAX_DECOY_NAMES + 1 }, (_, i) => `name${i}`) }), /At most 50 names/);
  fails(set({ tripwires: Array.from({ length: MAX_TRIPWIRES + 1 }, (_, i) => wire(`svc-${i}`)) }), /At most 20 tripwires/);
  assert.equal(checkDetect(set({ decoyNames: Array.from({ length: MAX_DECOY_NAMES }, (_, i) => `name${i}`) })).decoyNames.length, 50);
  // the messages come out in German as well; an unknown one is shown as it is
  assert.notEqual(detectMessage('Duplicate name', makeT('de').t), detectMessage('Duplicate name', makeT('en').t));
  assert.equal(detectMessage('Something new', makeT('de').t), 'Something new');
});

test('cleanDetect: the agent\'s answer with paths and counts; missing parts get their defaults, no setting at all is null', () => {
  const v = cleanDetect({ ...set({ decoyNames: ['admin'], tripwires: [wire('svc-1', 'wiki')] }), decoyPaths: { app: '/backup-7f3a91c2/', bad: 'no-slash', evil: '/a b/' }, botCounts: { attack: 113, scraper: -1, seo: 148, ai: 'x' }, updated: AT, updatedBy: 'a@example.com' });
  assert.deepEqual(v?.paths, { app: '/backup-7f3a91c2/' });
  assert.deepEqual(v?.counts, { attack: 113, seo: 148 });
  assert.equal(v?.set.tripwires[0].note, 'wiki');
  assert.equal(v?.updatedBy, 'a@example.com');
  assert.deepEqual(cleanDetect({ bots: {} })?.set, DETECT_DEFAULT);
  assert.equal(cleanDetect({ error: 'x' }), null);
  assert.equal(cleanDetect([]), null);
  assert.deepEqual(cleanDetect({ ...set(), decoyNames: ['ok', 5, 'jürgen'] })?.set.decoyNames, ['ok']);
});

test('newTripwireName: plausible word and eight random hex digits, never one that is taken', () => {
  const seen = new Set(Array.from({ length: 200 }, () => newTripwireName()));
  assert.ok(seen.size > 195);
  for (const n of seen) assert.match(n, /^[a-z]+-[0-9a-f]{8}$/);
  for (const n of NAME_SUGGESTIONS) assert.doesNotThrow(() => checkDetect(set({ decoyNames: [n] })));
});

test('applyDetectOp: one change at a time, everything else stays', () => {
  const cur = set({ decoyNames: ['admin'], tripwires: [wire('svc-1', 'wiki')] });
  const a = applyDetectOp(cur, { op: 'set', bots: { scraper: true, attack: true }, watch: false }, NOW, 'me@example.com');
  assert.deepEqual(a.set, { ...cur, bots: { ...cur.bots, scraper: true }, watch: false });
  assert.deepEqual(a.what, ['scraper on', 'watch level off']);
  const b = applyDetectOp(cur, { op: 'addNames', names: ['Admin', 'root'] }, NOW, 'me@example.com');
  assert.deepEqual(b.set.decoyNames, ['admin', 'root'], 'a name that is there is left out');
  assert.deepEqual(b.what, ['root']);
  assert.deepEqual(applyDetectOp(cur, { op: 'removeName', name: 'ADMIN' }, NOW, 'me@example.com').set.decoyNames, []);
  const c = applyDetectOp(cur, { op: 'addTripwire', note: ' password manager ', name: 'chosen-by-browser' }, NOW, 'me@example.com');
  assert.equal(c.set.tripwires.length, 2);
  assert.match(c.name!, /^[a-z]+-[0-9a-f]{8}$/, 'the name is made here, never taken from the body');
  assert.deepEqual(c.set.tripwires[1], { name: c.name, note: 'password manager', by: 'me@example.com', at: AT });
  assert.deepEqual(applyDetectOp(cur, { op: 'removeTripwire', name: 'svc-1' }, NOW, 'me@example.com').set.tripwires, []);
  const refused = (body: Record<string, unknown>, code: string) => assert.throws(() => applyDetectOp(cur, body, NOW, 'x'), (e) => e instanceof DetectOpError && e.code === code);
  refused({ op: 'set', bots: { attack: true } }, 'nothing');
  refused({ op: 'set', bots: { other: true } }, 'op');
  refused({ op: 'set', watch: 'off' }, 'op');
  refused({ op: 'addNames', names: ['ADMIN'] }, 'nothing');
  refused({ op: 'addNames', names: 'root' }, 'op');
  refused({ op: 'removeName', name: 'nobody' }, 'notFound');
  refused({ op: 'removeTripwire', name: 'nobody' }, 'notFound');
  refused({ op: 'other' }, 'op');
});

test('matchName: the configured name a hit is about – whole word, longest first, never the field name', () => {
  const names = ['admin', 'wp-admin', 'root', 'svc-4f9a2c7e'];
  assert.equal(matchName('Matched Data: wp-admin found within ARGS:email: wp-admin', null, names), 'wp-admin');
  assert.equal(matchName('found within ARGS:admin: root', null, names), 'root');
  assert.equal(matchName('found within ARGS:admin_name: ROOT', null, names), 'root');
  assert.equal(matchName('SVC-4F9A2C7E', null, names), 'svc-4f9a2c7e');
  assert.equal(matchName(null, 'value "svc-4f9a2c7e"', names), 'svc-4f9a2c7e');
  assert.equal(matchName('administrator', null, names), null);
  assert.equal(matchName(null, null, names), null);
});

function deps(over: { answer?: DtAgentAnswer; pw?: string; still?: boolean; get?: DtAgentAnswer } = {}) {
  const posts: Record<string, unknown>[] = [], audits: unknown[][] = [];
  return { posts, audits, d: {
    agent: async (method: 'GET' | 'POST', path: string, body?: unknown): Promise<DtAgentAnswer> => {
      assert.equal(path, '/detect');
      if (method === 'GET') return over.get ?? { ok: true, status: 200, data: { ...set() } };
      posts.push(body as Record<string, unknown>);
      return over.answer ?? { ok: true, status: 200, data: { ok: true } };
    },
    passwordOk: (_: number, pw: string) => pw === 'pw',
    audit: (...a: unknown[]) => { audits.push(a); },
    now: () => NOW, stillHas: () => over.still ?? true,
  } };
}
const ME = { id: 4, email: 'me@example.com' };

test('run: the password comes first, then the whole set goes to the agent with who and when', async () => {
  const no = deps();
  const r0 = await runDetectOp({ op: 'set', watch: false, password: 'wrong' }, ME, no.d);
  assert.equal(r0.status, 403); assert.equal(no.posts.length, 0);
  assert.equal(no.audits[0][4], false);
  const ok = deps();
  const r1 = await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, ok.d);
  assert.equal(r1.status, 200);
  assert.deepEqual(ok.posts, [{ ...set({ watch: false }), updated: AT, updatedBy: ME.email }]);
  assert.deepEqual(ok.audits[0].slice(0, 5), [ME.email, 'Detection changed', 'watch level off', null, true]);
  const t = await runDetectOp({ op: 'addTripwire', note: 'wiki', password: 'pw' }, ME, deps().d);
  assert.match(String(t.json.name), /^[a-z]+-[0-9a-f]{8}$/);
});

test('run: refusals – unknown operation, bad name, right taken away, agent refuses, agent too old', async () => {
  assert.equal((await runDetectOp({ op: 'x', password: 'pw' }, ME, deps().d)).status, 400);
  const bad = deps();
  const r = await runDetectOp({ op: 'addNames', names: ['a'], password: 'pw' }, ME, { ...bad.d, t: makeT('de').t });
  assert.equal(r.status, 400); assert.match(String(r.json.error), /Zeichen/); assert.equal(bad.posts.length, 0);
  const gone = deps({ still: false });
  assert.equal((await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, gone.d)).status, 403);
  assert.equal(gone.posts.length, 0); assert.equal(gone.audits.at(-1)![5], 'not_allowed');
  const rule = await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, deps({ answer: { ok: false, status: 422, data: { error: 'Duplicate name' } } }).d);
  assert.equal(rule.status, 422); assert.equal(rule.json.error, detectMessage('Duplicate name', makeT('en').t));
  const old = deps({ get: { ok: false, status: 404, data: { error: 'not found' } } });
  assert.equal((await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, old.d)).status, 502);
  assert.equal(old.posts.length, 0);
  const demo = await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, deps({ answer: { ok: false, status: 403, data: { demo: true } } }).d);
  assert.equal(demo.json.error, makeT('en').t('demo.blocked'));
});

test('run: a file the agent cannot read is replaced by the defaults, and only then', async () => {
  const x = deps({ get: { ok: false, status: 500, data: { error: 'Detection settings could not be read' } } });
  assert.equal((await runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, x.d)).status, 502);
  assert.equal(x.posts.length, 0);
  assert.equal((await runDetectOp({ op: 'reset', password: 'pw' }, ME, x.d)).status, 200);
  assert.deepEqual(x.posts, [{ ...set(), updated: AT, updatedBy: ME.email }]);
  const fine = deps();
  assert.equal((await runDetectOp({ op: 'reset', password: 'pw' }, ME, fine.d)).status, 400);
  assert.equal(fine.posts.length, 0);
});

test('run: two quick changes do not overwrite each other', async () => {
  let cur = set();
  const x = deps();
  const d = { ...x.d, agent: async (method: 'GET' | 'POST', _p: string, body?: unknown): Promise<DtAgentAnswer> => {
    await new Promise((r) => setTimeout(r, 5));
    if (method === 'POST') cur = checkDetect(body);
    return { ok: true, status: 200, data: { ...cur } };
  } };
  await Promise.all([runDetectOp({ op: 'set', watch: false, password: 'pw' }, ME, d), runDetectOp({ op: 'addNames', names: ['root'], password: 'pw' }, ME, d)]);
  assert.equal(cur.watch, false); assert.deepEqual(cur.decoyNames, ['root']);
});

test('detectStats: hits of the last 24 hours per part', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d, NOW.getTime());
  const now = NOW.getTime(), H = 3600000;
  const rq = d.prepare("INSERT INTO requests(ts, ip, method, uri, status, ban, host, uar) VALUES (?, '203.0.113.9', 'GET', ?, 444, ?, 'app.example.com', ?)");
  rq.run(now - H, '/', 0, 3); rq.run(now - 2 * H, '/x', 0, 3); rq.run(now - 30 * H, '/x', 0, 3); rq.run(now - H, '/x', 0, 1);
  rq.run(now - H, '/backup-7f3a91c2/', 0, 0); rq.run(now - H, '/backup-7f3a91c2/db.sql', 0, 0); rq.run(now - H, '/backup-7f3a91c2/', 1, 0); rq.run(now - H, '/backup-7f3a91c', 0, 0);
  // a browser gets a 404 there; the own network, allowlisted addresses, search engines and link previews are no hits
  const nf = d.prepare("INSERT INTO requests(ts, ip, cc, method, uri, status, ban, allow, ua) VALUES (?, '203.0.113.9', ?, 'GET', '/old-11112222/', 404, 0, ?, ?)");
  nf.run(now - H, 'DE', '', 'Mozilla/5.0 Firefox/145.0'); nf.run(now - H, null, null, null);
  nf.run(now - H, 'LAN', '', 'x'); nf.run(now - H, 'DE', 'f', 'x'); nf.run(now - H, 'US', '', 'Mozilla/5.0 (compatible; Googlebot/2.1)'); nf.run(now - H, 'US', '', 'WhatsApp/2.24');
  const wf = d.prepare("INSERT INTO waf(ts, unique_id, ip, method, uri, http_code, rule_id, data) VALUES (?, ?, '203.0.113.9', 'POST', '/login', 403, ?, ?)");
  wf.run(now - H, 'a', '12100', 'admin'); wf.run(now - H, 'b', '12100', 'ADMIN'); wf.run(now - H, 'c', '12100', 'root'); wf.run(now - 30 * H, 'd', '12100', 'admin');
  wf.run(now - 40 * H, 'e', '12101', 'svc-1');
  d.prepare("INSERT INTO waf_watch(ts, unique_id, ip, rule_id) VALUES (?, 'w', '203.0.113.9', '942130'), (?, 'w', '203.0.113.9', '942131')").run(now - H, now - H);
  const s = detectStats(d, { paths: { app: '/backup-7f3a91c2/', shop: '/old-11112222/' }, names: ['admin', 'root', 'guest'], wires: ['svc-1', 'svc-2'] }, now);
  assert.equal(s.attack, 2);
  assert.deepEqual(s.paths, { app: 2, shop: 2 });
  assert.deepEqual([...s.names], [['admin', 2], ['root', 1]]);
  assert.deepEqual([...s.wires], [['svc-1', { n: 1, last: now - 40 * H }]]);
  assert.equal(s.watch, 1, 'one request, however many rules it matched');
});

test('shared cases with the control agent (monitor/control/test/detect.test.mjs): same results and messages', () => {
  const F = JSON.parse(readFileSync(new URL('./fixtures/detect-cases.json', import.meta.url), 'utf8')) as {
    base: Record<string, unknown>; cases: { name: string; ok: boolean; patch?: Record<string, unknown>; names?: number; tripwires?: number; error?: string; want?: Record<string, unknown> }[] };
  assert.ok(F.cases.length > 10);
  for (const c of F.cases) {
    const raw: Record<string, unknown> = { ...structuredClone(F.base), ...(c.patch ?? {}) };
    for (const k of Object.keys(raw)) if (raw[k] === null) delete raw[k];
    if (c.names) raw.decoyNames = Array.from({ length: c.names }, (_, i) => `name-${i}`);
    if (c.tripwires) raw.tripwires = Array.from({ length: c.tripwires }, (_, i) => ({ name: `svc-${i}` }));
    if (!c.ok) {
      assert.throws(() => checkDetect(raw), (e) => e instanceof DetectError && e.message === c.error, c.name);
      assert.ok(knownDetectMessage(c.error!), `no translation: ${c.error}`);
      continue;
    }
    const r = checkDetect(raw) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(c.want ?? {})) assert.deepEqual(r[k], v, c.name);
  }
});
