// Ban paths in the agent: the shared cases (monitor/app/test/fixtures/ban-path-cases.json – the dashboard runs the same
// ones), the rendering and the way every site includes the rule file.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { banPathHits, banPathRegex, checkBanPath, checkBanPaths, defaultBanPaths, DEFAULT_BAN_PATHS, renderBanPaths, storedBanPaths } from '../ban-paths.mjs';
import { renderSite, trapMaps } from '../sites.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/ban-path-cases.json', import.meta.url), 'utf8'));
const gen = (n) => ({ rules: Array.from({ length: n }, (_, i) => ({ path: `/trap-${String(i).padStart(4, '0')}.php` })) });

for (const c of F.rules) {
  test(`rule: ${c.name}`, () => {
    if (c.ok) {
      const r = checkBanPath(c.rule);
      assert.equal(r.path, c.rule.path);
      assert.equal(r.note, c.rule.note ?? '');
    } else assert.throws(() => checkBanPath(c.rule), (e) => e.status === 422 && e.banPaths === true && e.message === c.error);
  });
}
for (const c of F.sets) {
  test(`set: ${c.name}`, () => {
    const raw = c.generate ? gen(c.generate) : c.set;
    if (c.ok) assert.equal(checkBanPaths(raw).rules.length, raw.rules.length);
    else assert.throws(() => checkBanPaths(raw), (e) => e.status === 422 && e.message === c.error);
  });
}
for (const c of F.match) {
  test(`match: ${c.path}`, () => {
    for (const p of c.hits) assert.ok(banPathHits(c.path, p), `${c.path} should hit ${p}`);
    for (const p of c.misses) assert.ok(!banPathHits(c.path, p), `${c.path} should not hit ${p}`);
  });
}

test('render: one entry per rule, anchored at "1:", every special character as \\xHH', () => {
  assert.deepEqual(renderBanPaths({ rules: F.render.rules }).trimEnd().split('\n'), F.render.lines);
  // nothing in an entry can end the quoted string or start a variable
  for (const line of F.render.lines.slice(1)) assert.match(line, /^"~\*\^1:[A-Za-z0-9/\\?:()[\]^*.;$|=]+" 1;$/);
  // the rendered expression (without the "1:" key part) is what banPathHits uses
  const re = new RegExp(F.render.lines[2].slice(6, -4), 'i');
  assert.ok(re.test('/app/.git/config') && !re.test('/.github/'));
});

test('expressions need time linear in the path: worst cases of a backtracking engine finish at once', () => {
  // a run of ";" that a "*" and the path parameter could share, a line break behind a folder pattern, many segments
  const cases = [
    ['**/.env.*', `/.env.${';'.repeat(30000)}/x`],
    ['/ab*', `/ab${';'.repeat(30000)}/x`],
    ['/*ab', `/${'ab;'.repeat(10000)}x/q`],
    ['/x*/y*/z*', `/x/y/z${';'.repeat(30000)}/q/r`],
    ['/backup*/', `/backup${';'.repeat(30000)}/a\nb`],
    ['**/q*/w', `/${'q/'.repeat(15000)}x`],
  ];
  for (const [p, u] of cases) {
    const re = new RegExp(`^${banPathRegex(p)}`, 'i');
    const t = performance.now();
    re.test(u);
    assert.ok(performance.now() - t < 200, `${p}: ${Math.round(performance.now() - t)} ms`);
  }
});

test('stored rules: a rule the checks no longer accept is left out (named), the others stay in force', () => {
  const at = '2026-12-02T10:00:00Z';
  const r = storedBanPaths({ version: 1, rules: [{ path: '/.env', note: '', by: null, at }, { path: '/*backup*.zip', note: 'old', by: 'a@example.com', at },
    { path: '**/.git/', note: '', by: null, at }, { path: '/.ENV', note: '', by: null, at }] });
  assert.deepEqual(r.set.rules.map((x) => x.path), ['/.env', '**/.git/']);
  assert.deepEqual(r.dropped, ['/*backup*.zip: Path: at most one * per segment', '/.ENV: Duplicate rule']);
  assert.deepEqual(storedBanPaths({ rules: [{ path: '/.env' }] }), { set: checkBanPaths({ rules: [{ path: '/.env' }] }), dropped: [] });
  assert.throws(() => storedBanPaths({ rules: 'x' }), (e) => e.status === 422);
});

test('render refuses an unchecked rule', () => {
  assert.throws(() => renderBanPaths({ rules: [{ path: '/x" 0; include /etc/passwd; "' }] }), (e) => e.status === 422);
});

test('default set: version control and secret files, every entry valid, nothing ordinary hit', () => {
  const d = defaultBanPaths(new Date('2026-12-02T10:00:00.000Z'));
  assert.deepEqual(d.rules.map((r) => r.path), DEFAULT_BAN_PATHS);
  assert.ok(d.rules.every((r) => r.note === 'preset' && r.by === null && r.at === '2026-12-02T10:00:00Z'));
  for (const p of ['/.git/config', '/.git/HEAD', '/.env', '/api/.env', '/.aws/credentials', '/.ssh/id_rsa'])
    assert.ok(d.rules.some((r) => banPathHits(r.path, p)), p);
});

test('site: maps over "<ok>:$uri" with the rule glob, 444 right after the block lists, hits logged to cordon.trap.log', () => {
  const site = { id: 'my-app', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'nextjs', waf: 'on', maxBodyMB: 25,
    cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null };
  const out = renderSite(site);
  for (const l of trapMaps('my_app')) assert.ok(out.includes(l), l);
  assert.ok(out.includes('map "$cordon_internal:$cordon_allow:$cordon_block" $cordon_trap_ok_my_app {\n    default 0;\n    "0::0" 1;\n}'));
  assert.ok(out.includes('    include /etc/nginx/control/ban-paths*.conf;'));
  assert.ok(out.includes('    access_log /var/log/nginx/cordon.trap.log cordon_site_my_app if=$cordon_trap_my_app;'));
  const lines = out.split('\n');
  const block = lines.indexOf('    if ($cordon_block)      { return 444; }');
  assert.ok(block > 0);
  assert.equal(lines[block + 1], '    if ($cordon_trap_my_app) { return 444; }');
  // server level (rewrite phase before any location is chosen): a hit never reaches a location with its own access_log
  assert.equal(lines.filter((l) => l.includes('$cordon_trap_my_app) {')).length, 1);
});
