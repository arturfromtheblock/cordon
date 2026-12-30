// Monitor side of the ban paths. The shared cases (test/fixtures/ban-path-cases.json) run here and in the agent's suite
// (monitor/control/test/ban-paths.test.mjs); every case is also run through the agent's module and both must agree.
// On top: the templates, the messages, the operations, the conflict with site paths, the preview and the POST logic.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import {
  applyBanPathOp, BanPathConflictError, BanPathError, BanPathOpError, banPathHits, banPathProblem, banPathRegex, checkBanPath, checkBanPaths,
  cleanBanPaths, MAX_BAN_PATHS, ORDINARY_PATHS, siteConflict, type BanPathSet,
} from '../lib/ban-paths.ts';
import { BP_PRESETS, bpPresetById, bpPresetMissing } from '../lib/ban-path-presets.ts';
import { banPathStop, parseAppRoutes, routeGaps, routeSamples, usedPathsReader } from '../lib/ban-path-check.ts';
import { bpMessage, knownBpMessage } from '../lib/ban-path-messages.ts';
import { BP_BUDGET_MS, bpPreview, bpRuleHits, likeFilter, uriPath } from '../lib/ban-path-preview.ts';
import { runBanPathsOp, sitePaths, type BpAgentAnswer } from '../lib/ban-paths-run.ts';
import { makeT } from '../lib/i18n/index.ts';
// @ts-expect-error – plain JS module of the control agent (no types); used only for the parity check
import * as agent from '../../control/ban-paths.mjs';

type RuleCase = { name: string; rule: unknown; ok: boolean; error?: string };
type SetCase = { name: string; set?: unknown; generate?: number; ok: boolean; error?: string };
type MatchCase = { path: string; hits: string[]; misses: string[] };
const F = JSON.parse(readFileSync(new URL('./fixtures/ban-path-cases.json', import.meta.url), 'utf8')) as
  { rules: RuleCase[]; sets: SetCase[]; match: MatchCase[]; render: { rules: unknown[]; lines: string[] } };
const setOf = (c: SetCase) => (c.generate !== undefined ? { rules: Array.from({ length: c.generate }, (_, i) => ({ path: `/trap-${String(i).padStart(4, '0')}.php` })) } : c.set);
const messageOf = (fn: () => unknown): string | null => { try { fn(); return null; } catch (e) { return (e as Error).message; } };
const en = makeT('en').t, de = makeT('de').t;

test('fixture: every rule case (and the agent agrees)', () => {
  assert.ok(F.rules.length >= 25);
  for (const c of F.rules) {
    const mine = messageOf(() => checkBanPath(c.rule));
    assert.equal(mine, c.ok ? null : c.error, c.name);
    assert.equal(messageOf(() => agent.checkBanPath(c.rule)), mine, `agent: ${c.name}`);
    if (c.ok) assert.deepEqual(agent.checkBanPath(c.rule), checkBanPath(c.rule), `agent output: ${c.name}`);
    else assert.throws(() => checkBanPath(c.rule), BanPathError, c.name);
  }
});

test('fixture: every set case (and the agent agrees)', () => {
  for (const c of F.sets) {
    const mine = messageOf(() => checkBanPaths(setOf(c)));
    assert.equal(mine, c.ok ? null : c.error, c.name);
    assert.equal(messageOf(() => agent.checkBanPaths(setOf(c))), mine, `agent: ${c.name}`);
  }
});

test('fixture: matching the way nginx compares $uri (same expression as the agent renders)', () => {
  for (const c of F.match) {
    assert.equal(banPathRegex(c.path), agent.banPathRegex(c.path), c.path);
    for (const p of c.hits) assert.ok(banPathHits(c.path, p), `${c.path} → ${p}`);
    for (const p of c.misses) assert.ok(!banPathHits(c.path, p), `${c.path} ↛ ${p}`);
  }
  assert.deepEqual(agent.renderBanPaths({ rules: F.render.rules }).trimEnd().split('\n'), F.render.lines);
});

test('ordinary paths: the same list as the agent, none hit by any template', () => {
  assert.deepEqual([...ORDINARY_PATHS], agent.ORDINARY_PATHS);
  for (const p of BP_PRESETS) for (const x of p.paths) for (const o of ORDINARY_PATHS) assert.ok(!banPathHits(x, o), `${x} hits ${o}`);
});

test('templates: valid, no path twice, labels in both languages, first two = the agent\'s default set', () => {
  const all = BP_PRESETS.flatMap((p) => p.paths);
  assert.equal(new Set(all.map((x) => x.toLowerCase())).size, all.length);
  checkBanPaths({ rules: all.map((path) => ({ path })) });
  for (const p of BP_PRESETS) { assert.ok(en(p.labelKey) !== p.labelKey); assert.ok(de(p.labelKey) !== en(p.labelKey) || p.id === 'wordpress'); }
  assert.deepEqual([...BP_PRESETS[0].paths, ...BP_PRESETS[1].paths], agent.DEFAULT_BAN_PATHS);
  assert.equal(bpPresetById('vcs'), BP_PRESETS[0]);
  assert.equal(bpPresetById('x'), null);
  assert.deepEqual(bpPresetMissing(BP_PRESETS[0], [{ path: '**/.GIT/' }]), ['**/.svn/', '**/.hg/', '**/.bzr/']);
  // the attack paths the request names are all covered
  for (const p of ['/.git/HEAD', '/.git/config', '/.env']) assert.ok(all.some((x) => banPathHits(x, p)), p);
});

test('templates: all groups together leave room for own rules and spare what applications and ordinary crawlers use', () => {
  const all = BP_PRESETS.flatMap((p) => p.paths);
  assert.ok(all.length <= MAX_BAN_PATHS - 10, String(all.length));
  const used = ['/account', '/admin/settings', '/admin/backups', '/api/auth/callback', '/api/admin/backups/download', '/api/c/acme/export/day',
    '/api/c/acme/documents/1/file', '/api/hooks/shop', '/api/get', '/api/version', '/api/config', '/app/_astro/page.C4T8vAtu.js', '/company/acme/settings', '/fonts/inter.woff2',
    '/icons/icon-192.png', '/files/export.zip', '/files/report.pdf', '/help', '/login/verify', '/logout', '/start', '/.well-known/openid-configuration',
    '/ads.txt', '/security.txt', '/autodiscover/autodiscover.xml'];
  for (const p of used) assert.deepEqual(all.filter((x) => banPathHits(x, p)), [], p);
  const probed = ['/index.php', '/api/test.php', '/config.php.save', '/sendgrid.env', '/.config/gcloud/credentials.db', '/gcp-sa.json', '/config/credentials.json',
    '/appsettings.production.json', '/www.zip', '/backups/database.sql', '/sdk', '/geoserver/web/', '/_profiler/phpinfo', '/dana-na/nc/nc_gina_ver.txt',
    '/.claude/settings.json', '/.cursor/mcp.json', '/api/v1/swagger.json', '/v1/models', '/@fs/root/.env'];
  for (const p of probed) assert.ok(all.some((x) => banPathHits(x, p)), p);
});

test('messages: every validator message has a text in both languages', () => {
  for (const c of [...F.rules, ...F.sets]) if (!c.ok) {
    assert.ok(knownBpMessage(c.error!), c.error);
    assert.notEqual(bpMessage(c.error, de), c.error);
  }
  assert.equal(bpMessage('Path: 2–100 characters', de), 'Der Pfad braucht 2–100 Zeichen.');
  assert.equal(bpMessage(undefined, en), en('bp.err.setting'));
});

test('site conflict: a pattern that hits a sign-in, special, health or skip path of a site is named', () => {
  const sites = [{ id: 'main', paths: ['/login', '/api/hooks/*', '/status/health', '/feeds/'] }];
  assert.equal(siteConflict('**/.git/', sites), null);
  assert.equal(siteConflict('/logi*', sites), 'main: /login');
  assert.equal(siteConflict('/api/hooks/', sites), 'main: /api/hooks/*');
  assert.equal(siteConflict('/feeds/', sites), 'main: /feeds/');
  const site = { id: 'shop', authPaths: ['/admin/login'], hiddenPaths: ['/api/health'], special: [{ path: '/upload', kind: 'upload', timeoutS: 60 }], healthPath: '/', botCheck: { skipPaths: ['/rss'] }, wafRawBodyPaths: [] };
  assert.deepEqual(sitePaths([site as never]), [{ id: 'shop', paths: ['/admin/login', '/api/health', '/upload', '/rss'] }]);
  assert.deepEqual(sitePaths(null), []);
});

const base: BanPathSet = { rules: [{ path: '/.env', note: '', by: 'a@example.com', at: '2026-12-01T10:00:00Z' }] };
const NOW = new Date('2026-12-02T10:00:00.123Z');

test('operations: add sets who and when, preset skips existing paths, remove ignores case, conflicts and nonsense refused', () => {
  const a = applyBanPathOp(base, { op: 'add', rule: { path: ' /.git/ ', note: ' x ', by: 'forged', at: '2000-01-01T00:00:00Z' } }, NOW, 'me@example.com');
  assert.deepEqual(a.set.rules[1], { path: '/.git/', note: 'x', by: 'me@example.com', at: '2026-12-02T10:00:00Z' });
  assert.deepEqual(a.set.rules[0], base.rules[0]);
  const p = applyBanPathOp(base, { op: 'preset', rules: [{ path: '/.ENV' }, { path: '/.git/' }, { path: '/.git/' }] }, NOW, 'me@example.com');
  assert.deepEqual(p.paths, ['/.git/']);
  assert.throws(() => applyBanPathOp(base, { op: 'preset', rules: [{ path: '/.env' }] }, NOW, 'me'), (e) => e instanceof BanPathOpError && e.code === 'nothing');
  assert.deepEqual(applyBanPathOp(base, { op: 'remove', path: '/.ENV' }, NOW, 'me').set.rules, []);
  assert.throws(() => applyBanPathOp(base, { op: 'remove', path: '/x' }, NOW, 'me'), (e) => e instanceof BanPathOpError && e.code === 'notFound');
  assert.throws(() => applyBanPathOp(base, { op: 'drop' }, NOW, 'me'), (e) => e instanceof BanPathOpError && e.code === 'op');
  assert.throws(() => applyBanPathOp(base, { op: 'add', rule: { path: '/.env' } }, NOW, 'me'), (e) => e instanceof BanPathError && e.message === 'Duplicate rule');
  assert.throws(() => applyBanPathOp(base, { op: 'add', rule: { path: '/admin/' } }, NOW, 'me', [{ id: 'main', paths: ['/admin/login'] }]), BanPathConflictError);
  assert.equal(banPathProblem({ path: '/' }), 'Path: 2–100 characters');
  assert.equal(banPathProblem({ path: '/.env' }), null);
});

test('clean: lenient copy of what the agent returned', () => {
  assert.equal(cleanBanPaths(null), null);
  assert.deepEqual(cleanBanPaths({ rules: [{ path: '/.env', note: 3, by: '', at: 'x' }, { path: 'a b' }, 'x'] }), { rules: [{ path: '/.env', note: '', by: null, at: null }] });
});

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d);
  return d;
}
const add = (d: DatabaseSync, ts: number, uri: string, status: number, ip: string, cc: string | null = 'US') =>
  d.prepare('INSERT INTO requests (ts, ip, cc, method, uri, status) VALUES (?, ?, ?, ?, ?, ?)').run(ts, ip, cc, 'GET', uri, status);

test('preview and hits: decoded path without query, own-network requests counted, outside 24 h ignored', () => {
  assert.equal(uriPath('/%2egit//config?x=1'), '/.git/config');
  assert.equal(uriPath('/%zz/a'), '/%zz/a');
  assert.equal(likeFilter('**/.git/'), '%git%');
  assert.equal(likeFilter('/*.sql'), '%sql%');
  assert.equal(likeFilter('/a_b%/'), '%a\\_b%');
  const d = freshDb();
  const now = Date.parse('2026-12-02T10:00:00Z');
  add(d, now - 1000, '/.git/config', 444, '203.0.113.1');
  add(d, now - 2000, '/%2Egit/HEAD', 444, '203.0.113.2');
  add(d, now - 3000, '/app/.git/HEAD?x', 444, '203.0.113.2');
  add(d, now - 4000, '/.github/workflows/ci.yml', 200, '203.0.113.3');
  add(d, now - 5000, '/.git/HEAD', 200, '192.168.1.10', 'LAN');
  add(d, now - 25 * 3600000, '/.git/config', 444, '203.0.113.9');
  add(d, now - 6000, '/.env', 444, '198.51.100.7');
  const p = bpPreview(d, '**/.git/', now);
  assert.deepEqual({ n: p.n, ips: p.ips, own: p.own }, { n: 4, ips: 3, own: 1 });
  assert.deepEqual(p.top[0], { path: '/.git/HEAD', n: 2 });
  assert.equal(bpPreview(d, '/.git/', now).n, 3);
  const h = bpRuleHits(d, [{ path: '/.env' }, { path: '**/.git/' }, { path: '/.git/' }], now);
  // the first rule in list order that hits a path counts it; the LAN request and the one 25 hours ago are not hits
  assert.deepEqual([...h.byRule].sort(), [['**/.git/', 3], ['/.env', 1]]);
  assert.equal(h.partial, false);
  assert.equal(p.partial, false);
});

test('preview and hits: planted worst-case paths (runs of ";", many segments) are matched in linear time', () => {
  const d = freshDb();
  const now = Date.parse('2026-12-02T10:00:00Z');
  const st = d.prepare('INSERT INTO requests (ts, ip, cc, method, uri, status) VALUES (?, ?, ?, ?, ?, ?)');
  d.exec('BEGIN');
  for (let i = 0; i < 2000; i++) {
    // what any client can put into the log: 444 for a probe path, up to 2000 characters
    st.run(now - 1000 - i, '203.0.113.1', 'US', 'GET', `/.env.${';'.repeat(1980)}/x${i}`, 444);
    st.run(now - 1000 - i, '203.0.113.1', 'US', 'GET', `/ab${';'.repeat(1980)}/x${i}`, 444);
    st.run(now - 1000 - i, '203.0.113.1', 'US', 'GET', `/zz${'/a'.repeat(990)}/${i}`, 444);
  }
  d.exec('COMMIT');
  const t = performance.now();
  // the default rule **/.env.* and a one-star rule against the ";" runs: with the earlier expressions ~n² steps per path
  const h = bpRuleHits(d, [{ path: '**/.env.*' }, { path: '/ab*' }, { path: `**/${'a/'.repeat(40)}zz/` }], now);
  assert.equal(h.partial, false);
  assert.equal(h.byRule.size, 0);
  for (const path of ['**/.env.*', '/ab*', `**/${'a/'.repeat(46)}zz/a/`]) {
    const p = bpPreview(d, path, now);
    assert.equal(p.partial, false, path);
    assert.equal(p.n, 0, path);
  }
  assert.ok(performance.now() - t < 1500, `${Math.round(performance.now() - t)} ms`);
});

test('hits: 400 ordinary rules over 5000 paths 12 segments deep are counted exactly, well inside the time budget', () => {
  const d = freshDb();
  const now = Date.parse('2026-12-02T10:00:00Z');
  const st = d.prepare('INSERT INTO requests (ts, ip, cc, method, uri, status) VALUES (?, ?, ?, ?, ?, ?)');
  d.exec('BEGIN');
  for (let i = 0; i < 5000; i++) st.run(now - 1000 - i, '203.0.113.1', 'US', 'GET', `${'/seg'.repeat(11)}/r${i % 250}.php`, 444);
  d.exec('COMMIT');
  // 399 rules that hit nothing first, then one per file name; the last rule takes every path no earlier rule took
  const rules = [...Array.from({ length: 350 }, (_, i) => ({ path: i % 2 ? `**/x${i}/` : `/a${i}/*.bak` })),
    ...Array.from({ length: 49 }, (_, i) => ({ path: `**/r${i}.php` })), { path: '**/*.php' }];
  const t = performance.now();
  const h = bpRuleHits(d, rules, now);
  const ms = performance.now() - t;
  assert.equal(h.partial, false);
  for (let i = 0; i < 49; i++) assert.equal(h.byRule.get(`**/r${i}.php`), 20, `r${i}`);
  assert.equal(h.byRule.get('**/*.php'), 5000 - 49 * 20);
  assert.ok(ms < BP_BUDGET_MS / 2, `${Math.round(ms)} ms`);
});

test('preview and hits: when the time runs out, counting stops and the answer says so', () => {
  const d = freshDb();
  const now = Date.parse('2026-12-02T10:00:00Z');
  for (let i = 0; i < 50; i++) add(d, now - 1000 - i, `/x${i}/.git/HEAD`, 444, '203.0.113.4');
  // a clock that moves one unit per look: a budget of 10 units lets about 10 paths through
  let tick = 0;
  const clock = () => tick++;
  const p = bpPreview(d, '**/.git/', now, 5, 10, clock);
  assert.equal(p.partial, true);
  assert.ok(p.n > 0 && p.n < 50, String(p.n));
  tick = 0;
  const h = bpRuleHits(d, [{ path: '**/.git/' }], now, 10, clock);
  assert.equal(h.partial, true);
  const got = h.byRule.get('**/.git/') ?? 0;
  assert.ok(got > 0 && got < 50, String(got));
  // with the normal budget: every path, nothing partial
  assert.deepEqual([bpPreview(d, '**/.git/', now).n, bpPreview(d, '**/.git/', now).partial], [50, false]);
  assert.deepEqual([bpRuleHits(d, [{ path: '**/.git/' }], now).byRule.get('**/.git/'), bpRuleHits(d, [{ path: '**/.git/' }], now).partial], [50, false]);
});

test('run: password first, group paths from the server list, conflicts refused, the whole set goes to the agent', async () => {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const audits: unknown[][] = [];
  let set: BanPathSet = { rules: [] };
  let answer: BpAgentAnswer | null = null;
  const deps = {
    agent: async (method: 'GET' | 'POST', path: string, body?: unknown): Promise<BpAgentAnswer> => {
      calls.push({ method, path, body });
      if (method === 'GET') return { ok: true, status: 200, data: { ...set } as Record<string, unknown> };
      if (answer) return answer;
      set = body as BanPathSet;
      return { ok: true, status: 200, data: { ok: true } };
    },
    passwordOk: (_id: number, pw: string) => pw === 'pw',
    audit: (...a: unknown[]) => { audits.push(a); },
    now: () => NOW,
    sites: () => [{ id: 'main', paths: ['/login', '/wp-admin/x'] }],
    check: async (paths: readonly string[]) => new Map(paths.flatMap((p) => {
      const s = banPathStop(p, { sites: [{ id: 'main', paths: ['/login', '/wp-admin/x'] }], routes: [{ site: 'main', routes: ['/shop/[id]'] }], used: { paths: new Map([['/old/page', { n: 3, host: 'app.example.com' }]]), partial: false } });
      return s ? [[p, s] as const] : [];
    })),
    stillHas: () => true,
  };
  const me = { id: 1, email: 'me@example.com' };
  assert.equal((await runBanPathsOp({ op: 'add', rule: { path: '/.env' } }, me, deps)).status, 403);
  assert.equal(calls.length, 0);
  assert.equal((await runBanPathsOp({ op: 'nope', password: 'pw' }, me, deps)).status, 400);
  const r = await runBanPathsOp({ op: 'preset', group: 'vcs', paths: ['/'], password: 'pw' }, me, deps);
  assert.equal(r.status, 200);
  assert.deepEqual(set.rules.map((x) => x.path), BP_PRESETS[0].paths);
  assert.ok(set.rules.every((x) => x.by === 'me@example.com' && x.note === 'preset'));
  // the WordPress group hits a path the site uses → that one is left out, the others are added
  const w = await runBanPathsOp({ op: 'preset', group: 'wordpress', password: 'pw' }, me, deps);
  const wp = BP_PRESETS.find((p) => p.id === 'wordpress')!.paths;
  assert.deepEqual(w, { status: 200, json: { ok: true, added: wp.length - 1, skipped: 1 } });
  assert.ok(!set.rules.some((x) => x.path === '/wp-admin/'));
  const again = await runBanPathsOp({ op: 'preset', group: 'wordpress', password: 'pw' }, me, deps);
  assert.equal(again.status, 409);
  assert.match(String(again.json.error), /main: \/wp-admin\/x/);
  set = { rules: set.rules.slice(0, 4) };
  // one path: a page of the app is refused for good, a path the app answered only without the person's word
  const posts = () => calls.filter((c) => c.method === 'POST').length;
  const before = posts();
  const page = await runBanPathsOp({ op: 'add', rule: { path: '/shop/' }, force: true, password: 'pw' }, me, deps);
  assert.equal(page.status, 409);
  assert.match(String(page.json.error), /\/shop\/\[id\]/);
  assert.equal((await runBanPathsOp({ op: 'add', rule: { path: '/old/' }, force: 'yes', password: 'pw' }, me, deps)).status, 409);
  assert.equal(posts(), before);
  assert.equal((await runBanPathsOp({ op: 'add', rule: { path: '/old/' }, force: true, password: 'pw' }, me, deps)).status, 200);
  set = { rules: set.rules.slice(0, 4) };
  assert.equal((await runBanPathsOp({ op: 'remove', path: '**/.GIT/', password: 'pw' }, me, deps)).status, 200);
  assert.equal(set.rules.length, 3);
  answer = { ok: false, status: 422, data: { error: 'Duplicate rule' } };
  const f = await runBanPathsOp({ op: 'add', rule: { path: '/.env' }, password: 'pw' }, me, { ...deps, t: de });
  assert.deepEqual(f, { status: 422, json: { ok: false, error: 'Diesen Sperrpfad gibt es schon.' } });
  assert.ok(audits.some((a) => a[1] === 'Ban paths added' && a[4] === true));
  assert.ok(audits.some((a) => a[1] === 'Action refused (ban_rules)' && a[4] === false));
});

test('check: route samples – parameters, catch-all parts, groups and slots', () => {
  assert.deepEqual(routeSamples('/'), ['/']);
  assert.deepEqual(routeSamples('/c/[slug]/export.zip'), ['/c/x/export.zip']);
  assert.deepEqual(routeSamples('/api/auth/[...all]'), ['/api/auth/x/x', '/api/auth/x']);
  assert.deepEqual(routeSamples('/docs/[[...p]]'), ['/docs', '/docs/x/x', '/docs/x']);
  assert.deepEqual(routeSamples('/(shop)/cart/@modal'), ['/cart']);
  assert.deepEqual(routeSamples('/go/:path*'), ['/go', '/go/x/x', '/go/x']);
  assert.deepEqual(routeSamples('/u/:id'), ['/u/x']);
});

test('check: OK or STOP – site paths, routes, content in the log; a catch-all page does not stop file names', () => {
  const facts = {
    sites: [{ id: 'main', paths: ['/hooks/*'] }], used: { paths: new Map([['/backup/list', { n: 2, host: 'a' }], ['/backup/x', { n: 9, host: 'b' }]]), partial: false },
    routes: parseAppRoutes({ apps: [{ sites: ['main'], status: 'ok', routes: ['/company/[slug]/[...rest]', '/graphql', '/vpn/status'], partial: false },
      { sites: ['cut'], status: 'ok', routes: ['/a'], partial: true }, { sites: ['two'], status: 'unknown', routes: [] }] }, ['main', 'two', 'cut']),
  };
  assert.deepEqual(routeGaps(facts.routes), ['two', 'cut']);
  assert.deepEqual(banPathStop('/hooks/', facts), { why: 'site', site: 'main', path: '/hooks/*', n: 0 });
  assert.deepEqual(banPathStop('/graphql', facts), { why: 'route', site: 'main', path: '/graphql', n: 0 });
  assert.deepEqual(banPathStop('/VPN/', facts), { why: 'route', site: 'main', path: '/vpn/status', n: 0 });
  assert.deepEqual(banPathStop('/company/', facts)?.why, 'route');
  assert.deepEqual(banPathStop('/backup/', facts), { why: 'log', site: 'b', path: '/backup/x', n: 9 });
  for (const p of ['**/*.php', '**/.env', '/geoserver/']) assert.equal(banPathStop(p, facts), null, p);
  for (const raw of [null, {}, { apps: 'x' }, { apps: [null, { sites: 'main', status: 'ok', routes: [] }] }]) assert.deepEqual(parseAppRoutes(raw, ['main']), [{ site: 'main', routes: null }]);
});

test('check: paths in use come from content only (2xx, 304), new lines are added, deleted ones go after the rebuild', async () => {
  const d = freshDb();
  const st = d.prepare('INSERT INTO requests (ts, ip, method, uri, status, host) VALUES (1, ?, ?, ?, ?, ?)');
  const req = (uri: string, status: number) => st.run('192.0.2.1', 'GET', uri, status, 'app.example.com');
  for (const [u, s] of [['/a?x=1', 200], ['/a', 304], ['/%62', 206], ['/r', 307], ['/m', 301], ['/n', 404], ['/z', 444]] as const) req(u, s);
  let now = 0;
  const read = usedPathsReader(() => d, () => now, 2);
  assert.deepEqual([...(await read()).paths], [['/a', { n: 2, host: 'app.example.com' }], ['/b', { n: 1, host: 'app.example.com' }]]);
  req('/c', 200);
  const [x, y] = await Promise.all([read(), read()]);
  assert.equal(x, y);
  assert.deepEqual([x.paths.get('/a')?.n, x.paths.get('/c')?.n], [2, 1]);
  d.exec("DELETE FROM requests WHERE uri = '/c'");
  now = 13 * 3600_000;
  assert.ok(!(await read()).paths.has('/c'));
  assert.equal((await usedPathsReader(() => d, () => 0, 2, 1)()).partial, true);
});
