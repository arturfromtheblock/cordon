// Log forwarding: settings, syslog lines (RFC 5424), position per source, retries, the transport against real receivers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { checkForward, clean, DEFAULT_FORWARD, frame, pathOnly, syslogLine, type ForwardConfig, type ForwardSource } from '../lib/forward.ts';
import { backlog, clampCursors, hearsLess, readForward, readForwardState, rowLine, saveForward, writeForwardState } from '../lib/forward-store.ts';
import { sendLines, type SendResult } from '../lib/forward-send.ts';
import { runForward } from '../lib/forward-run.ts';
import { forwardFinding } from '../lib/notify/forward-rule.ts';
import { forwardView } from '../lib/forward-view.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { makeT } from '../lib/i18n/index.ts';
import { testForward } from '../lib/forward-tick.ts';
import { runDetectOp } from '../lib/detect-run.ts';
import { DETECT_DEFAULT } from '../lib/detect-limits.ts';

const NOW = Date.UTC(2026, 11, 20, 12), MIN = 60000;
const fresh = () => {
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  d.prepare("INSERT INTO users(id, email, pw_hash, created_at, updated_at, role_id) VALUES (1, 'a@example.com', 'x', 1, 1, 1)").run();
  return d;
};
const cfg = (over: Partial<ForwardConfig> = {}): ForwardConfig => ({ ...DEFAULT_FORWARD, enabled: true, host: 'logs.example.com', port: 6514, ...over });
const ban = (d: DatabaseSync, n = 1, action = 'ban') => { const s = d.prepare('INSERT INTO f2b_events(ts, jail, action, ip, cc) VALUES (?, ?, ?, ?, ?)'); for (let i = 0; i < n; i++) s.run(NOW + i, 'cordon-probe', action, '203.0.113.9', 'BR'); };

/** strict RFC 5424 reader with the octet counting of RFC 6587; throws on anything malformed */
function parseStream(b: Buffer): string[] {
  const out: string[] = [];
  for (let i = 0; i < b.length;) {
    const sp = b.indexOf(0x20, i), n = Number(b.subarray(i, sp).toString());
    assert.ok(sp > i && Number.isInteger(n) && n > 0 && sp + 1 + n <= b.length, `framing at ${i}`);
    out.push(b.subarray(sp + 1, sp + 1 + n).toString('utf8'));
    i = sp + 1 + n;
  }
  return out;
}
function parse5424(l: string) {
  const m = /^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) \[([!-~]+)((?: [!-<>-~]+="(?:[^"\\\]]|\\["\\\]])*")*)\](?: (.*))?$/su.exec(l);
  assert.ok(m, `not RFC 5424: ${l}`);
  const p: Record<string, string> = {};
  for (const x of m[8].matchAll(/ ([^=]+)="((?:[^"\\\]]|\\["\\\]])*)"/gsu)) p[x[1]] = x[2].replace(/\\(["\\\]])/g, '$1');
  return { pri: +m[1], time: m[2], host: m[3], app: m[4], proc: m[5], msgid: m[6], id: m[7], p, msg: m[9] ?? '' };
}

test('settings: checked, normalised, unknown values refused', () => {
  const ok = { enabled: true, host: ' Logs.Example.com ', port: 6514, transport: 'tls', kinds: { bans: true, waf: true, signins: false, actions: true }, ca: '' };
  assert.deepEqual(checkForward(ok), { config: { ...ok, host: 'logs.example.com', ca: null } });
  assert.deepEqual(checkForward({ ...ok, host: '192.0.2.50' }), { config: { ...ok, host: '192.0.2.50', ca: null } });
  const bad = (o: object) => { const r = checkForward({ ...ok, ...o }); assert.ok('problem' in r, JSON.stringify(o)); return r.problem; };
  for (const host of ['', 'a b', 'http://x', 'x/y', 'localhost', '127.0.0.1', '169.254.169.254', '0.0.0.0', '::1', 'a..b', '-a.example', 'x\ny', '999.1.1.1', 'user@host', '2130706433', '0x7f.1']) assert.equal(bad({ host }), 'host', host);
  for (const port of [0, 65536, 1.5, '514', null]) assert.equal(bad({ port }), 'port');
  assert.equal(bad({ transport: 'http' }), 'transport');
  assert.equal(bad({ kinds: { bans: false, waf: false, signins: false, actions: false } }), 'kinds');
  assert.equal(bad({ kinds: { bans: 1, waf: false, signins: false, actions: false } }), 'invalid');
  assert.equal(bad({ enabled: 'yes' }), 'invalid');
  for (const ca of ['nonsense', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----', '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----', 'x'.repeat(70000)]) assert.equal(bad({ ca }), 'ca', ca.slice(0, 30));
  // switched off, everything may still be empty
  assert.ok('config' in checkForward({ ...ok, enabled: false, host: '' }));
});

test('a line is valid RFC 5424 whatever the fields hold, and stays one message', () => {
  const evil = '"] x\\"]\n<34>1 2026-12-20T12:00:00Z evil su - - - forged\r\n\0\u2028\u202e\ud800 [a b="c"] ü €';
  const l = syslogLine({ ts: NOW, sev: 4, msgid: 'WAF', p: { id: 'waf-1', path: evil, empty: '', none: null }, msg: `blocked ${evil}` }, 'edge host\n');
  assert.doesNotMatch(l, /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202e]/u);
  const m = parse5424(l);
  assert.deepEqual([m.pri, m.time, m.host, m.app, m.proc, m.msgid, m.id], [16 * 8 + 4, '2026-12-20T12:00:00.000Z', 'edgehost', 'cordon', '-', 'WAF', 'cordon@32473']);
  assert.deepEqual(Object.keys(m.p), ['id', 'path']);
  assert.ok(m.p.path.startsWith('"] x\\"] <34>1') && m.p.path.endsWith('ü €'));
  assert.equal(Buffer.from(l).toString('utf8'), l);
  assert.deepEqual(parseStream(Buffer.concat([frame(l), frame(l)])), [l, l]);
  assert.equal(parse5424(syslogLine({ ts: NaN, sev: 6, msgid: 'TEST', p: {}, msg: '' }, '')).time, '-');
});

test('clean cuts by bytes without breaking a character', () => {
  assert.equal(clean('€'.repeat(10), 10), '€€€');
  assert.equal(clean('a\tb\u0085c', 50), 'a b c');
  assert.equal(clean(null, 5), '');
});

test('pathOnly: no query string, no fragment, no path parameters', () => {
  assert.equal(pathOnly('/a/b?token=x'), '/a/b');
  assert.equal(pathOnly('/a;jsessionid=123/b;x=1?y#z'), '/a/b');
  assert.equal(pathOnly('/a#t=1'), '/a');
  assert.equal(pathOnly('https://u:p@h/x?y'), '/x');
  assert.equal(pathOnly('/a%3Ftoken=geheim'), '/a');
  assert.equal(pathOnly(null), '');
});

test('rows become lines without request contents, query strings or typed passwords', () => {
  const waf = { id: 7, ts: NOW, ip: '203.0.113.9', cc: 'BR', method: 'POST', uri: '/login?password=geheim', http_code: 403, rule_id: '942100', msg: 'SQL Injection', severity: '2', data: 'geheim', matched: 'geheim', unique_id: 'u1' };
  const w = rowLine('waf', waf)!;
  const p = parse5424(syslogLine(w, 'h'));
  assert.doesNotMatch(JSON.stringify(p), /geheim|password/);
  assert.deepEqual([p.p.rule, p.p.path, p.p.status, p.p.result, p.p.ip, p.pri], ['942100', '/login', '403', 'blocked', '203.0.113.9', 132]);
  assert.equal(rowLine('waf', { ...waf, http_code: 200 })!.p.result, 'logged');
  assert.equal(rowLine('bans', { id: 1, ts: NOW, jail: 'cordon-probe', action: 'found', ip: '203.0.113.9', cc: null }), null);
  assert.equal(rowLine('bans', { id: 1, ts: NOW, jail: 'cordon-probe', action: 'ban', ip: 'x" y', cc: null })!.p.ip, null, 'only real addresses');
  const a = (action: string, o: object = {}) => rowLine('audit', { id: 3, ts: NOW, actor: 'a@example.com', action, target: null, reason: null, ok: 1, detail: null, ...o }, { signins: true, actions: true });
  assert.equal(a('Signed in', { target: '203.0.113.9' })!.msgid, 'SIGNIN');
  assert.equal(a('Signed in', { target: '203.0.113.9' })!.p.ip, '203.0.113.9');
  assert.equal(a('Signed in with passkey', { target: 'Phone', detail: '203.0.113.9' })!.p.ip, '203.0.113.9');
  assert.equal(a('Sign-in failed', { actor: 'my secret pass', ok: 0 })!.p.actor, null, 'a password typed into the e-mail field stays here');
  assert.doesNotMatch(syslogLine(a('Sign-in failed', { actor: 'my secret pass', ok: 0 })!, 'h'), /secret/);
  assert.equal(a('Site changed', { target: 'app', detail: 'https://x.example/?key=geheim now' })!.p.detail, 'https://x.example/?… now');
  const row = { id: 3, ts: NOW, actor: 'a@example.com', action: 'Signed in', target: null, reason: null, ok: 1, detail: null };
  assert.equal(rowLine('audit', row, { signins: false, actions: false }), null);
  assert.ok(rowLine('audit', row, { signins: true, actions: false })); assert.ok(rowLine('audit', row, { signins: false, actions: true }));
  assert.equal(rowLine('audit', { ...row, action: 'Site changed' }, { signins: true, actions: false }), null);
  const s = rowLine('signins', { id: 1, ts: NOW, site: 'app', host: 'app.example.com', ip: '203.0.113.9', cc: 'BR', status: 401, ok: 0 })!;
  assert.deepEqual([s.msgid, s.p.site, s.p.result, s.sev], ['SIGNIN', 'app', 'failed', 4]);
});

test('the longest possible line stays below 8 KB (what common receivers take)', () => {
  const x = '"'.repeat(5000);
  for (const [k, r] of [['waf', { id: 1, ts: NOW, ip: '203.0.113.9', cc: x, method: x, uri: `/${x}`, http_code: 403, rule_id: x, msg: x, severity: x, unique_id: x }],
    ['audit', { id: 1, ts: NOW, actor: x, action: x, target: x, reason: x, detail: x, ok: 1 }]] as [ForwardSource, Record<string, unknown>][]) {
    assert.ok(Buffer.byteLength(syslogLine(rowLine(k, r, { signins: true, actions: true })!, 'h'.repeat(400))) < 8192, k);
  }
});

// ── position, catching up, back-off ──
const on = (d: DatabaseSync, over: Partial<ForwardConfig> = {}) => saveForward(d, 1, cfg(over));
function sink(result: () => SendResult = () => ({ ok: true })) {
  const got: string[][] = [];
  return { got, all: () => got.flat(), send: async (_c: ForwardConfig, lines: string[]) => { const r = result(); if (r.ok) got.push(lines); return r; } };
}
const run = (d: DatabaseSync, send: (c: ForwardConfig, l: string[]) => Promise<SendResult>, now = NOW, batch = 100) => runForward(d, { send, now: () => now, batch, host: 'edge' });

test('switching on starts now: older entries are not sent; every new one exactly once, in the order of time', async () => {
  const d = fresh(), s = sink();
  ban(d, 5); on(d);
  await run(d, s.send); assert.equal(s.all().length, 0);
  ban(d, 250); ban(d, 3, 'found');
  d.prepare("INSERT INTO audit(ts, actor, action, ok) VALUES (?, 'a@example.com', 'Site changed', 1)").run(NOW - 1000);
  assert.equal(backlog(d), 251);
  await run(d, s.send);
  assert.equal(s.all().length, 251); assert.ok(s.got.every((b) => b.length <= 100));
  assert.equal(parse5424(s.all()[0]).msgid, 'ACTION');
  assert.equal(new Set(s.all().map((l) => parse5424(l).p.id)).size, 251);
  assert.equal(backlog(d), 0);
  await run(d, s.send); assert.equal(s.all().length, 251);
  assert.equal(readForwardState(d).lastOk, NOW);
});

test('an outage: nothing is lost, the waiting time grows, everything follows once the receiver is back', async () => {
  const d = fresh(); on(d); ban(d, 30);
  let ok = false, tries = 0;
  const s = sink(() => { tries++; return ok ? { ok: true } : { ok: false, category: 'connection' }; });
  const waits: number[] = [];
  let t = NOW;
  for (let i = 0; i < 12; i++) { await run(d, s.send, t); const st = readForwardState(d); assert.equal(st.error, 'connection'); waits.push(st.retryAt! - t); await run(d, s.send, t + 1); t = st.retryAt!; }
  assert.equal(tries, 12, 'no try before its time');
  assert.ok(waits.every((w, i) => i === 0 || w >= waits[i - 1])); assert.equal(waits.at(-1), 5 * MIN);
  assert.equal(readForwardState(d).failSince, NOW);
  ban(d, 5); ok = true;
  await run(d, s.send, t);
  assert.equal(s.all().length, 35);
  const st = readForwardState(d);
  assert.deepEqual([st.error, st.failSince, st.retryAt, st.failures], [null, null, null, 0]);
});

test('deleted rows whose ids are used again are not skipped', async () => {
  const d = fresh(), s = sink(); on(d); ban(d, 10); await run(d, s.send);
  d.exec('DELETE FROM f2b_events'); clampCursors(d);
  ban(d, 3); await run(d, s.send);
  assert.equal(s.all().length, 13);
  d.exec('DELETE FROM f2b_events WHERE id = 3'); clampCursors(d);
  ban(d, 1); await run(d, s.send);
  assert.equal(s.all().length, 14);
});

test('a kind switched on later starts now, one switched off stops; a new target takes over the backlog', async () => {
  const d = fresh(), s = sink(); on(d, { kinds: { bans: false, waf: true, signins: false, actions: false } });
  ban(d, 4); await run(d, s.send); assert.equal(s.all().length, 0); assert.equal(backlog(d), 0);
  on(d, { kinds: { bans: true, waf: true, signins: false, actions: false } });
  ban(d, 2); on(d, { host: 'other.example.com', kinds: { bans: true, waf: true, signins: false, actions: false } });
  await run(d, s.send); assert.equal(s.all().length, 2);
  saveForward(d, 1, cfg({ enabled: false })); ban(d, 3); await run(d, s.send); assert.equal(s.all().length, 2);
  on(d); await run(d, s.send); assert.equal(s.all().length, 2, 'what happened while it was off is not sent');
});

test('settings saved while a batch is on its way: the old result changes nothing', async () => {
  const d = fresh(); on(d); ban(d, 3);
  let first = true;
  await run(d, async () => { if (!first) return { ok: false, category: 'connection' }; first = false; on(d, { host: 'new.example.com' }); return { ok: true }; });
  assert.equal(readForward(d).host, 'new.example.com');
  assert.equal(readForwardState(d).lastOk, null); assert.equal(backlog(d), 3, 'the new target gets them');
});

test('only an active admin saves; switching off clears a raised alert without a message', () => {
  const d = fresh();
  assert.throws(() => saveForward(d, 2, cfg()));
  on(d);
  assert.equal(applyFindings(d, forwardFinding({ enabled: true, failSince: NOW - 61 * MIN, lastOk: null }, NOW), NOW).length, 1);
  saveForward(d, 1, cfg({ enabled: false }));
  assert.equal(d.prepare("SELECT COUNT(*) AS n FROM alert_state WHERE event = 'forward_failed'").get()!.n, 0);
});

test('forward_failed after one hour without connection, and back', () => {
  const f = (failSince: number | null, enabled = true) => forwardFinding({ enabled, failSince, lastOk: 1 }, NOW).map((x) => x.active);
  assert.deepEqual(f(null), [false]); assert.deepEqual(f(NOW - 59 * MIN), []); assert.deepEqual(f(NOW - 60 * MIN), [true]); assert.deepEqual(f(NOW - 60 * MIN, false), []);
});

test('view: state, last success, backlog and error in words', () => {
  const T = makeT('de');
  const v = forwardView(cfg(), { cursors: {}, lastOk: null, error: 'certificate', errorAt: NOW, failSince: NOW, failures: 1, retryAt: null }, 1200, T);
  assert.equal(v.tone, 'bad'); assert.match(v.error!, /Zertifikat/); assert.equal(v.backlog, '1.200');
  assert.equal(forwardView(DEFAULT_FORWARD, { cursors: {}, lastOk: null, error: null, errorAt: null, failSince: null, failures: 0, retryAt: null }, 0, T).tone, 'neutral');
});

test('a receiver too slow for a batch gets smaller ones until they fit, larger ones again only when they went quickly', async () => {
  const d = fresh(); on(d); ban(d, 400);
  let t = NOW; const sizes: number[] = [], got: string[] = [];
  // takes 100 ms per entry and is given up after 5 s
  const send = async (_c: ForwardConfig, l: string[]): Promise<SendResult> => { sizes.push(l.length); if (l.length > 50) { t += 5000; return { ok: false, category: 'unconfirmed' }; } t += l.length * 100; got.push(...l); return { ok: true }; };
  for (let i = 0; i < 40 && backlog(d); i++) { await runForward(d, { send, now: () => t, batch: 100, host: 'edge', quickMs: 1500 }); t = Math.max(t, readForwardState(d).retryAt ?? 0); }
  assert.equal(backlog(d), 0);
  assert.equal(new Set(got).size, 400); assert.equal(got.length, 400);
  assert.equal(sizes[0], 100); assert.equal(sizes[1], 50);
  assert.equal(sizes.filter((n) => n > 50).length, 1, `one entry too many is enough: ${sizes}`);
  // down to one, never to none; a quick receiver is back at the full size soon
  for (let i = 0; i < 12; i++) { ban(d, 1); await run(d, async () => ({ ok: false, category: 'timeout' }), t); t = readForwardState(d).retryAt!; }
  assert.equal(readForwardState(d).size, 1);
  ban(d, 500); const s = sink(); await run(d, s.send, t);
  assert.equal(s.got[0].length, 1); assert.equal(Math.max(...s.got.map((b) => b.length)), 100); assert.equal(backlog(d), 0);
  // a receiver that is simply not there does not shrink anything
  ban(d, 1); await run(d, async () => ({ ok: false, category: 'connection' }), t); assert.equal(readForwardState(d).size, 100);
});

test('only a success with the current receiver is a recovery', async () => {
  const d = fresh(); on(d); ban(d, 1);
  const find = (now: number) => { const s = readForwardState(d); return applyFindings(d, forwardFinding({ enabled: true, failSince: s.failSince, lastOk: s.lastOk }, now), now).map((x) => x.kind); };
  await run(d, async () => ({ ok: false, category: 'connection' }));
  assert.deepEqual(find(NOW + 61 * MIN), ['raised']);
  on(d, { host: 'other.example.com' });
  assert.deepEqual(find(NOW + 62 * MIN), [], 'only another receiver was entered, nothing has arrived yet');
  await run(d, sink().send, NOW + 63 * MIN);
  assert.deepEqual(find(NOW + 63 * MIN), ['recovered']);
});

test('names of tripwires and decoy names never leave the dashboard', async () => {
  const seen: Record<string, unknown>[] = [];
  let set = structuredClone(DETECT_DEFAULT), refuse = false, id = 0;
  const op = (b: Record<string, unknown>) => runDetectOp({ ...b, password: 'x' }, { id: 1, email: 'a@example.com' }, {
    passwordOk: () => true, now: () => new Date(NOW), stillHas: () => true,
    audit: (actor, action, target, reason, ok, detail) => { seen.push({ id: ++id, ts: NOW, actor, action, target, reason, ok: ok ? 1 : 0, detail }); },
    agent: async (m, _p, body) => { if (m === 'GET') return { ok: true, status: 200, data: { ...set, decoyPaths: {} } }; if (refuse) return { ok: false, status: 422, data: { error: `Name secretname2 is there twice` } }; set = body as typeof set; return { ok: true, status: 200, data: { ok: true } }; },
  });
  await op({ op: 'addNames', names: ['secretname1', 'secretname2'] });
  const wire = String((await op({ op: 'addTripwire', note: 'secretnote' })).json.name);
  await op({ op: 'removeName', name: 'secretname1' }); refuse = true;
  await op({ op: 'removeName', name: 'secretname2' }); refuse = false;
  await op({ op: 'removeTripwire', name: wire });
  assert.equal(seen.length, 5, JSON.stringify(seen)); assert.ok(seen.some((r) => r.target === wire));
  const lines = seen.map((r) => syslogLine(rowLine('audit', r)!, 'h'));
  for (const l of lines) { assert.ok(!l.includes(wire)); assert.doesNotMatch(l, /secret/); }
  assert.deepEqual(lines.map((l) => parse5424(l).p.action), ['Decoy names added', 'Tripwire added', 'Decoy name removed', 'Decoy name removed', 'Tripwire removed']);
  for (const [rule, msg] of [['12100', 'Decoy name on a sign-in path'], ['12101', 'Tripwire name on a sign-in path']]) {
    const l = syslogLine(rowLine('waf', { id: 1, ts: NOW, ip: '203.0.113.9', cc: 'BR', method: 'GET', uri: `/login/${wire}?user=${wire}`, http_code: 403, rule_id: rule, msg, severity: '2', data: wire, matched: wire, unique_id: 'u1' })!, 'h');
    assert.ok(!l.includes(wire), l); assert.match(l, new RegExp(`rule="${rule}"`));
  }
});

test('a state written while the clock was wrong does not stop the forwarding', async () => {
  const d = fresh(), s = sink(); on(d); ban(d, 1);
  writeForwardState(d, { ...readForwardState(d), error: 'connection', failSince: NOW + 400 * MIN, failures: 9, retryAt: NOW + 400 * MIN });
  await run(d, async () => ({ ok: false, category: 'connection' }));
  assert.equal(readForwardState(d).failSince, NOW); assert.equal(readForwardState(d).retryAt, NOW + 5 * MIN);
  await run(d, s.send); assert.equal(s.all().length, 0, 'five minutes are a normal pause');
  await run(d, s.send, NOW + 5 * MIN); assert.equal(s.all().length, 1);
});

test('rounds with nothing to send let the rest of the dashboard run', async () => {
  const d = fresh(), s = sink(); on(d); ban(d, 1000, 'found');
  let turns = 0, going = true;
  const spin = () => { turns++; if (going) setImmediate(spin); }; setImmediate(spin);
  await run(d, s.send, NOW, 100); going = false;
  assert.equal(s.all().length, 0); assert.ok(turns >= 9, `${turns}`);
});

test('nothing after a question mark and no long random path segment is forwarded', () => {
  assert.equal(pathOnly('/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/ok'), '/reset/…/ok');
  assert.equal(pathOnly('/invite/9f8b7c6d5e4f3a2b1c0d9e8f'), '/invite/…');
  assert.equal(pathOnly('/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301/edit'), '/u/…/edit');
  assert.equal(pathOnly('/r/abcdefgh12345678%2Babcdefgh%3D%3D'), '/r/…');
  for (const p of ['/wp-content/plugins/how-to-configure-2024-router', '/api/v1/sign-in/email', "/a'%20union%20select%201,2,3,4", '/.git/config', '/administrator-control-panel/']) assert.equal(pathOnly(p), p);
  const a = (o: object) => rowLine('audit', { id: 3, ts: NOW, actor: 'a@example.com', action: 'Site changed', target: null, reason: null, ok: 1, detail: null, ...o })!.p;
  assert.equal(a({ detail: 'https://x.example/a?geheim now' }).detail, 'https://x.example/a?… now');
  assert.equal(a({ target: '/hook/9f8b7c6d5e4f3a2b1c0d9e8f, /b%3Fgeheim' }).target, '/hook/…, /b?…');
  assert.equal(a({ target: '10.0.0.0/8', reason: 'really? yes' }).reason, 'really? yes');
});

test('the result of a test message does not touch settings saved meanwhile', async () => {
  const d = fresh(); on(d); const old = readForward(d);
  await testForward(old, 'a@example.com', { d, send: async () => { on(d, { host: 'new.example.com' }); return { ok: true }; } });
  assert.equal(readForwardState(d).lastOk, null);
});

// ── the transport against real receivers ──
const local = { lookup: async () => [{ address: '127.0.0.1', family: 4 }], blocked: () => [] as string[], allowAll: true, settleMs: 30, timeoutMs: 1500 };
const LINES = Array.from({ length: 50 }, (_, i) => syslogLine({ ts: NOW, sev: 5, msgid: 'BAN', p: { id: `t-${i}`, path: 'ü"]\\' }, msg: 'x' }, 'h'));
const listen = (s: net.Server) => new Promise<number>((r) => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)));
function tcpSink(make: (h: (c: net.Socket) => void) => net.Server = (h) => net.createServer(h)) {
  const chunks: Buffer[] = [];
  const s = make((c) => { c.on('data', (b) => chunks.push(b)); c.on('error', () => {}); });
  return { s, data: () => Buffer.concat(chunks) };
}

test('tcp: octet counting arrives intact; closed port, early close and a receiver that never answers are failures', async () => {
  const a = tcpSink(); const port = await listen(a.s);
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port }), LINES, local), { ok: true });
  assert.deepEqual(parseStream(a.data()), LINES);
  await new Promise((r) => a.s.close(r));
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port }), LINES, local), { ok: false, category: 'connection' });
  const early = net.createServer((c) => { c.on('error', () => {}); c.end(); }); const p2 = await listen(early);
  assert.equal((await sendLines(cfg({ transport: 'tcp', port: p2 }), LINES, local)).ok, false);
  early.close();
  const held: net.Socket[] = [];
  const mute = net.createServer({ allowHalfOpen: true, pauseOnConnect: true }, (c) => { held.push(c); }); const p3 = await listen(mute);
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port: p3 }), LINES, { ...local, timeoutMs: 300, closeMs: 300 }), { ok: false, category: 'unconfirmed' });
  held.forEach((c) => c.destroy()); mute.close();
});

test('tcp: a receiver that reads slowly is waited for after the last byte', async () => {
  const chunks: Buffer[] = [];
  // everything lies in the buffers of the system long before the receiver has read it
  const slow = net.createServer((c) => { c.on('error', () => {}); c.on('data', (b) => { chunks.push(b); c.pause(); setTimeout(() => c.resume(), 700); }); });
  const port = await listen(slow);
  const many = Array.from({ length: 20 }, () => LINES).flat();
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port }), many, { ...local, timeoutMs: 300, closeMs: 10_000 }), { ok: true });
  assert.deepEqual(parseStream(Buffer.concat(chunks)), many); slow.close();
});

test('loopback and internal addresses are refused at send time, also behind a name', async () => {
  const real = { ...local, allowAll: false };
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port: 9 }), LINES, real), { ok: false, category: 'blocked' });
  assert.deepEqual(await sendLines(cfg({ transport: 'tcp', port: 9 }), LINES, { ...real, lookup: async () => { throw new Error('x'); } }), { ok: false, category: 'unresolved' });
});

test('tls: own CA accepted; unknown CA, wrong name and expired certificate refused before anything is sent', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-tls-'));
  try {
    const ssl = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
    const ca = (n: string) => ssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${n}.key`, '-out', `${n}.pem`, '-days', '30', '-subj', `/CN=${n}`);
    ca('ca'); ca('other');
    const leaf = (n: string, name: string, dates?: [string, string]) => {
      ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${n}.key`, '-out', `${n}.csr`, '-subj', `/CN=${name}`);
      fs.writeFileSync(path.join(dir, `${n}.ext`), `subjectAltName=DNS:${name}`);
      if (!dates) { ssl('x509', '-req', '-in', `${n}.csr`, '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', `${n}.pem`, '-extfile', `${n}.ext`, '-days', '30'); return; }
      fs.writeFileSync(path.join(dir, 'ca.cnf'), '[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\nserial=serial.txt\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n');
      fs.writeFileSync(path.join(dir, 'index.txt'), ''); fs.writeFileSync(path.join(dir, 'serial.txt'), '01\n');
      ssl('ca', '-batch', '-config', 'ca.cnf', '-in', `${n}.csr`, '-cert', 'ca.pem', '-keyfile', 'ca.key', '-out', `${n}.pem`, '-extfile', `${n}.ext`, '-startdate', dates[0], '-enddate', dates[1], '-notext');
    };
    leaf('good', 'logs.example.com'); leaf('wrong', 'evil.example.com'); leaf('old', 'logs.example.com', ['20200101000000Z', '20200201000000Z']);
    const read = (f: string) => fs.readFileSync(path.join(dir, f), 'utf8');
    const go = async (cert: string, trust: string | null) => {
      const a = tcpSink((h) => { const s = tls.createServer({ cert: read(`${cert}.pem`), key: read(`${cert}.key`) }, h); s.on('tlsClientError', () => {}); return s; });
      const port = await listen(a.s);
      const r = await sendLines(cfg({ transport: 'tls', port, ca: trust }), LINES, local);
      a.s.close();
      return { r, data: a.data() };
    };
    const good = await go('good', read('ca.pem'));
    assert.deepEqual(good.r, { ok: true }); assert.deepEqual(parseStream(good.data), LINES);
    for (const [c, trust] of [['good', null], ['good', read('other.pem')], ['wrong', read('ca.pem')], ['old', read('ca.pem')]] as const) {
      const x = await go(c, trust);
      assert.deepEqual(x.r, { ok: false, category: 'certificate' }, `${c} ${trust?.length}`); assert.equal(x.data.length, 0);
    }
    const plain = tcpSink((h) => net.createServer((c) => { h(c); c.on('data', () => c.end('no tls\n')); })); const port = await listen(plain.s);
    assert.deepEqual(await sendLines(cfg({ transport: 'tls', port, ca: read('ca.pem') }), LINES, local), { ok: false, category: 'tls' });
    plain.s.close();
    assert.ok('config' in checkForward({ ...cfg(), ca: `junk\n${read('ca.pem')}${read('other.pem')}` }));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('udp: one datagram per message, without a length in front; a closed port is noticed', async () => {
  const s = dgram.createSocket('udp4'); const got: string[] = [];
  s.on('message', (m) => got.push(m.toString()));
  await new Promise<void>((r) => s.bind(0, '127.0.0.1', r));
  const port = s.address().port;
  assert.deepEqual(await sendLines(cfg({ transport: 'udp', port }), LINES, local), { ok: true });
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(got, LINES);
  await new Promise<void>((r) => s.close(() => r()));
  assert.deepEqual(await sendLines(cfg({ transport: 'udp', port }), LINES, local), { ok: false, category: 'connection' });
});

test('last word: also when kinds are switched off and the receiver would not read about it', () => {
  const all = { bans: true, waf: true, signins: true, actions: true };
  const less = (a: Partial<typeof all>, b: Partial<typeof all>) => hearsLess(cfg({ kinds: { ...all, ...a } }), cfg({ kinds: { ...all, ...b } }));
  assert.deepEqual([less({}, { actions: false }), less({ actions: false }, { actions: false, bans: false }), less({}, { bans: false }), less({ actions: false }, { actions: false }), less({ bans: false }, {})], [true, true, false, false, false]);
});
