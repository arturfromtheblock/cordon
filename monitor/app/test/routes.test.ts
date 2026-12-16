// Every API route declares what it needs: either the file is explicitly public, or every exported
// handler goes through apiUser({ need: ... }). A new route without either fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const API = path.join(import.meta.dirname, '..', 'app', 'api');
const METHOD = /export\s+(?:(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|const\s+(GET|POST|PUT|PATCH|DELETE)\s*=)/g;
const PUBLIC = /export\s+const\s+access\s*=\s*['"]public['"]/;

/** source without comments, so a commented-out apiUser(...) or access marker does not count */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');
}

function routeFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return routeFiles(p);
    return e.name === 'route.ts' ? [p] : [];
  });
}

/** source of each exported handler (comments already stripped): from its export to the next export (or the end) */
function handlers(code: string): { method: string; body: string }[] {
  return [...code.matchAll(METHOD)].map((m) => {
    const from = m.index! + m[0].length;
    const next = code.slice(from).search(/\nexport\s/);
    return { method: m[1] ?? m[2], body: code.slice(m.index!, next < 0 ? code.length : from + next) };
  });
}

const files = routeFiles(API);

test('finds the API routes', () => {
  assert.ok(files.length >= 5, `only ${files.length} route files found`);
});

for (const f of files) {
  const rel = path.relative(API, f);
  test(`${rel} declares its access`, () => {
    const code = stripComments(fs.readFileSync(f, 'utf8'));
    if (PUBLIC.test(code)) return;
    const hs = handlers(code);
    assert.ok(hs.length > 0, `${rel}: no exported handler found`);
    for (const h of hs) assert.match(h.body, /apiUser\(\s*\{\s*need\s*:/, `${rel} ${h.method}: no apiUser({ need: ... }) and not public`);
  });
}

// A handler that reads the request body after apiUser must check again afterwards (stillAllowed): the body can arrive
// up to two minutes after the headers, and a person locked or demoted meanwhile must not finish the request.
const READS_BODY = /await\s+(?:body\(\s*req\s*\)|req\.json\()/;
for (const f of files) {
  const rel = path.relative(API, f);
  test(`${rel} re-checks the person after reading the body`, () => {
    const code = stripComments(fs.readFileSync(f, 'utf8'));
    if (PUBLIC.test(code)) return;
    for (const h of handlers(code)) {
      const at = h.body.search(READS_BODY);
      if (at < 0) continue;
      assert.match(h.body.slice(at), /stillAllowed\(\s*u\s*,/, `${rel} ${h.method}: reads the body but never calls stillAllowed(u, ...) after it`);
    }
  });
}

test('the checker ignores comments and sees const handlers', () => {
  const commented = stripComments("export async function POST() {\n  // apiUser({ need: null })\n  /* apiUser({ need: 'admin' }) */\n}\n");
  assert.doesNotMatch(handlers(commented)[0].body, /apiUser\(/);
  assert.equal(PUBLIC.test(stripComments("// export const access = 'public';\n")), false);
  const url = stripComments("const u = 'https://example.com'; // note\n");
  assert.match(url, /https:\/\/example\.com/);
  assert.doesNotMatch(url, /note/);
  const hs = handlers("export const GET = async () => {\n  return 1;\n};\nexport const DELETE = async () => apiUser({ need: null });\n");
  assert.deepEqual(hs.map((h) => h.method), ['GET', 'DELETE']);
  assert.doesNotMatch(hs[0].body, /apiUser/);
  assert.match(hs[1].body, /apiUser\(\{ need: null \}\)/);
});

test('control route checks the permission per action', () => {
  const src = fs.readFileSync(path.join(API, 'control', 'route.ts'), 'utf8');
  assert.ok(src.includes('CONTROL_NEED[action]'), 'control/route.ts must check CONTROL_NEED[action]');
});

test('control route: allowlist action goes through runAllowlistOp', () => {
  const src = stripComments(fs.readFileSync(path.join(API, 'control', 'route.ts'), 'utf8'));
  assert.match(src, /case 'allowlist'[\s\S]*runAllowlistOp\(/);
});

test('queued changes ask the person again inside the queue (allowlist, ban paths, user-agent rules, bot check reset)', () => {
  for (const [dir, fn, need] of [['control', 'runAllowlistOp', 'CONTROL_NEED.allowlist'], ['ban-paths', 'runBanPathsOp', "'ban_rules'"],
    ['ua-rules', 'runUaRulesOp', "'ban_rules'"], ['botcheck', 'runBotReset', "'ban_rules'"]] as const) {
    const src = stripComments(fs.readFileSync(path.join(API, dir, 'route.ts'), 'utf8'));
    assert.match(src, new RegExp(`${fn}\\([^;]*stillHas`), `${dir}/route.ts must pass stillHas to ${fn}`);
    assert.ok(src.includes('userById(') && src.includes(`can(p.perms, ${need})`) && src.includes('must_change'), `${dir}/route.ts: stillHas must read the person fresh`);
  }
});

test('sites route: reading needs only a session, changing needs "sites"; the logic goes through runSitesAction', () => {
  const hs = handlers(stripComments(fs.readFileSync(path.join(API, 'sites', 'route.ts'), 'utf8')));
  const get = hs.find((h) => h.method === 'GET')!, post = hs.find((h) => h.method === 'POST')!;
  assert.match(get.body, /apiUser\(\{ need: null, read: true \}\)/);
  assert.match(post.body, /apiUser\(\{ need: 'sites' \}\)/);
  // the demo lets only "check" through (it writes nothing); every other action stays refused there
  assert.match(post.body, /stillAllowed\(u, \{ need: 'sites', demoOk: b\.action === 'check' \}\)[\s\S]*runSitesAction\(b, now,/);
});

test('system route: admin for reading and changing; admin re-checked (requireActiveAdmin) for every write', () => {
  const src = stripComments(fs.readFileSync(path.join(API, 'system', 'route.ts'), 'utf8'));
  for (const h of handlers(src)) assert.match(h.body, h.method === 'GET' ? /apiUser\(\{ need: 'admin', read: true \}\)/ : /apiUser\(\{ need: 'admin' \}\)/, h.method);
  const post = handlers(src).find((h) => h.method === 'POST')!;
  assert.match(post.body, /stillAllowed\(u, \{ need: 'admin' \}\)[\s\S]*runSystemAction\(b, now,/);
  assert.match(post.body, /requireActiveAdmin: \(id\) => requireActiveAdmin\(db\(\), id\)/);
  assert.match(post.body, /saveMonitor: saveMonitorSettingsNow/);
});
