// Health probe of the targets: argument list, answer parsing, state machine, atomic file. Pure – no Docker involved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkSite, checkSites } from '../sites.mjs';
import { probeArgs, parseProbe, probeFromError, PROBE_EXEC_MS, nextHealth, unknownHealth, writeHealth, HEALTH_FAILS } from '../health.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const clone = (v) => JSON.parse(JSON.stringify(v));
const build = (patch = {}, unset = []) => { const s = { ...clone(F.base), ...clone(patch) }; for (const k of unset) delete s[k]; return s; };

test('probeArgs: target is exactly http://<target><healthPath>, no shell metacharacters, for every valid fixture site', () => {
  let n = 0;
  for (const c of F.sites) {
    if (!c.ok || c.whole !== undefined) continue;
    const others = checkSites((c.others ?? []).map((o) => build(o))).sites;
    const site = checkSite(build(c.patch, c.unset), others, c.ctx ?? {});
    const args = probeArgs(site);
    assert.ok(Array.isArray(args) && args.every((a) => typeof a === 'string'), c.name);
    assert.deepEqual(args.slice(0, 4), ['timeout', '-k', '2', '10'], c.name);
    // no -L: a redirect is an answer and is not followed
    assert.deepEqual(args.slice(4, -1), ['curl', '-s', '-g', '--noproxy', '*', '-A', 'Wget', '-m', '5', '-D', '-', '-o', '/dev/null'], c.name);
    assert.equal(args.at(-1), `http://${site.upstream}${site.healthPath}`, c.name);
    assert.ok(!/[\s;&|`$<>()\\'"*?{}!#]/.test(args.at(-1)), `${c.name}: ${args.at(-1)}`);
    n++;
  }
  assert.ok(n > 40, `only ${n} valid fixture sites`);
});

test('probeArgs: custom health path and default', () => {
  assert.equal(probeArgs(checkSite(build({ healthPath: '/api/health' }))).at(-1), 'http://app:3000/api/health');
  assert.equal(probeArgs(checkSite(build())).at(-1), 'http://app:3000/');
});

const OUT = (...lines) => lines.map((l) => `  ${l}`).join('\n');
test('parseProbe: the deadline killing the probe (TERM 143, KILL 137) without a status is a failed probe', () => {
  assert.deepEqual(parseProbe(143, '', 10000), { up: false, status: null, ms: 10000 });
  assert.deepEqual(parseProbe(137, OUT('Server: x'), 12000), { up: false, status: null, ms: 12000 });
});

test('probeFromError: the agent waiting too long is a failed probe, other errors are not', () => {
  const t = new Error('Docker does not respond (timeout)');
  assert.deepEqual(probeFromError(t, PROBE_EXEC_MS), { up: false, status: null, ms: PROBE_EXEC_MS });
  assert.equal(probeFromError(t, 50), null, 'Docker down early (create call) is no answer about the target');
  assert.equal(probeFromError(Object.assign(new Error('connect ENOENT /var/run/docker.sock'), { code: 'ENOENT' }), PROBE_EXEC_MS), null);
  assert.equal(probeFromError(Object.assign(new Error('No such container'), { status: 404 }), 20), null);
  assert.equal(probeFromError(undefined, PROBE_EXEC_MS), null);
});

test('parseProbe: 2xx, 3xx, 4xx answer means the target is up', () => {
  for (const code of [200, 204, 302, 401, 403, 404]) {
    const r = parseProbe(code === 200 || code === 204 || code === 302 ? 0 : 1, OUT(`HTTP/1.0 ${code} X`, 'Server: x'), 12);
    assert.deepEqual(r, { up: true, status: code, ms: 12 }, String(code));
  }
});

test('parseProbe: 5xx answer means down', () => {
  assert.deepEqual(parseProbe(1, OUT('HTTP/1.1 500 Internal Server Error') + '\nwget: server returned error: HTTP/1.1 500 Internal Server Error', 7), { up: false, status: 500, ms: 7 });
  assert.deepEqual(parseProbe(1, OUT('HTTP/1.1 502 Bad Gateway'), 7), { up: false, status: 502, ms: 7 });
});

test('parseProbe: the first status line counts (a redirect is an answer, whatever it leads to)', () => {
  const out = OUT('HTTP/1.1 302 Found', 'Location: https://elsewhere.invalid/', 'HTTP/1.1 404 Not Found');
  assert.deepEqual(parseProbe(1, out, 3), { up: true, status: 302, ms: 3 });
});

test('parseProbe: timeout, refused, bad address, empty output, exit code null -> down without status', () => {
  for (const [code, out] of [[1, 'wget: download timed out'], [1, "wget: can't connect to remote host (172.18.0.2): Connection refused"],
    [1, "wget: bad address 'x:80'"], [1, ''], [null, ''], [0, ''], [137, 'killed']]) {
    assert.deepEqual(parseProbe(code, out, 5000), { up: false, status: null, ms: 5000 }, `${code} ${out}`);
  }
});

test('parseProbe: only a real status line counts, not text inside a header value or body', () => {
  assert.equal(parseProbe(1, OUT('X-Note: HTTP/1.1 200 OK'), 1).status, null);
  assert.equal(parseProbe(1, 'wget: server returned error: HTTP/1.0 404 Not Found', 1).status, null);
  assert.equal(parseProbe(1, OUT('HTTP/1.1 99 Odd'), 1).status, null);
});

const T = (n) => new Date(Date.UTC(2026, 0, 1, 0, n, 0)).toISOString();
const UP = { up: true, status: 200, ms: 20 };
const DOWN = { up: false, status: null, ms: 5000 };

test('nextHealth: first success -> up', () => {
  const h = nextHealth(undefined, UP, new Date(T(0)));
  assert.deepEqual(h, { state: 'up', fails: 0, since: T(0), status: 200, ms: 20, checked: T(0) });
});

test('nextHealth: down only on the third failure in a row', () => {
  assert.equal(HEALTH_FAILS, 3);
  let h = nextHealth(undefined, UP, new Date(T(0)));
  h = nextHealth(h, DOWN, new Date(T(1)));
  assert.deepEqual([h.state, h.fails, h.since], ['up', 1, T(0)]);
  h = nextHealth(h, DOWN, new Date(T(2)));
  assert.deepEqual([h.state, h.fails, h.since], ['up', 2, T(0)]);
  h = nextHealth(h, DOWN, new Date(T(3)));
  assert.deepEqual([h.state, h.fails, h.since, h.checked, h.status], ['down', 3, T(3), T(3), null]);
  h = nextHealth(h, DOWN, new Date(T(4)));
  assert.deepEqual([h.state, h.fails, h.since], ['down', 4, T(3)], 'since kept while down');
});

test('nextHealth: a success in between resets the count; first success after down -> up at once', () => {
  let h = nextHealth(undefined, UP, new Date(T(0)));
  h = nextHealth(h, DOWN, new Date(T(1)));
  h = nextHealth(h, DOWN, new Date(T(2)));
  h = nextHealth(h, UP, new Date(T(3)));
  assert.deepEqual([h.state, h.fails, h.since], ['up', 0, T(0)], 'since kept while up');
  for (let i = 4; i < 7; i++) h = nextHealth(h, DOWN, new Date(T(i)));
  assert.equal(h.state, 'down');
  h = nextHealth(h, { up: true, status: 404, ms: 9 }, new Date(T(7)));
  assert.deepEqual(h, { state: 'up', fails: 0, since: T(7), status: 404, ms: 9, checked: T(7) });
});

test('nextHealth: a target never seen up stays unknown until the third failure', () => {
  let h = nextHealth(undefined, DOWN, new Date(T(0)));
  assert.deepEqual([h.state, h.fails], ['unknown', 1]);
  h = nextHealth(h, DOWN, new Date(T(1)));
  assert.deepEqual([h.state, h.fails, h.since], ['unknown', 2, T(0)]);
  h = nextHealth(h, DOWN, new Date(T(2)));
  assert.deepEqual([h.state, h.fails, h.since], ['down', 3, T(2)]);
});

test('nextHealth: now as ISO string or milliseconds; the previous entry is not changed', () => {
  const prev = nextHealth(undefined, UP, T(0));
  const frozen = clone(prev);
  assert.equal(nextHealth(prev, UP, Date.parse(T(5))).checked, T(5));
  assert.deepEqual(prev, frozen);
});

test('unknownHealth: mode off – unknown, no count, since kept while already unknown', () => {
  const a = unknownHealth(nextHealth(undefined, UP, T(0)), T(1));
  assert.deepEqual(a, { state: 'unknown', fails: 0, since: T(1), status: null, ms: null, checked: T(1) });
  assert.deepEqual(unknownHealth(a, T(2)), { ...a, checked: T(2) });
  assert.equal(unknownHealth(undefined, T(3)).since, T(3));
});

const tmp = () => mkdtempSync(path.join(tmpdir(), 'health-'));

test('writeHealth: version 1 file with written date and the sites', async () => {
  const dir = tmp();
  try {
    const map = { main: nextHealth(undefined, UP, T(0)) };
    await writeHealth(dir, map);
    const j = JSON.parse(readFileSync(path.join(dir, 'health.json'), 'utf8'));
    assert.equal(j.version, 1);
    assert.match(j.written, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.deepEqual(j.sites, map);
    assert.deepEqual(readdirSync(dir), ['health.json']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('writeHealth: a failing write leaves neither a partial file nor a temp file', async () => {
  const dir = tmp();
  try {
    mkdirSync(path.join(dir, 'health.json')); // rename onto a folder fails after the temp file was written
    writeFileSync(path.join(dir, 'health.json', 'x'), 'x');
    await assert.rejects(writeHealth(dir, { main: nextHealth(undefined, UP, T(0)) }));
    assert.deepEqual(readdirSync(dir), ['health.json']);
    assert.deepEqual(readdirSync(path.join(dir, 'health.json')), ['x']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('writeHealth: a planted link is replaced, never written through', async () => {
  const dir = tmp(), other = path.join(dir, 'elsewhere.txt');
  try {
    writeFileSync(other, 'keep');
    symlinkSync(other, path.join(dir, 'health.json'));
    await writeHealth(dir, {});
    assert.equal(readFileSync(other, 'utf8'), 'keep');
    assert.equal(JSON.parse(readFileSync(path.join(dir, 'health.json'), 'utf8')).version, 1);
    assert.deepEqual(readdirSync(dir).sort(), ['elsewhere.txt', 'health.json']);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
