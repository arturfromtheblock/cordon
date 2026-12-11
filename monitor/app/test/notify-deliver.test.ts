// Delivery of one notification (lib/notify/deliver.ts) with injected transport, lookup and mail; plus the real pinned transport.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { deliver, pinnedRequest, type SendRequest, type DeliverDeps } from '../lib/notify/deliver.ts';
import type { Channel } from '../lib/notify/config.ts';
import { urlProblem } from '../lib/notify/dest.ts';

const base = { id: 'c1', name: 'n', enabled: true, lang: 'en' as const, events: [], quiet: null };
const hook = (over: Partial<NonNullable<Channel['webhook']>> = {}): Channel => ({ ...base, kind: 'webhook',
  webhook: { url: 'https://hooks.example.com/path/x?k=1', headerName: 'X-Token', hasSecret: true, ...over } });
const ntfy = (url = 'https://ntfy.example.com/', hasToken = true): Channel => ({ ...base, kind: 'ntfy', ntfy: { url, topic: 'cordon_1', hasToken } });
const mail = (to = ['a@example.com', 'b@example.com']): Channel => ({ ...base, kind: 'email', email: { to } });
const MSG = { subject: 'Target down', text: 'Site shop is down', json: { event: 'target_down', site: 'shop' }, priority: 'default' as const };

interface Seen { req: Parameters<SendRequest>[0] }
function rig(over: Partial<DeliverDeps> = {}, status = 200) {
  const seen: Seen[] = [];
  const deps: DeliverDeps = {
    lookup: async () => [{ address: '203.0.113.9', family: 4 }],
    internalCidrs: ['172.30.0.0/24'],
    send: async (req) => { seen.push({ req }); return { status, bytes: 0 }; },
    ...over,
  };
  return { seen, deps };
}

test('webhook: pinned to the checked address, original host kept, redirects not followed, JSON body only', async () => {
  const { seen, deps } = rig();
  assert.deepEqual(await deliver(hook(), 'sekret', MSG, deps), { ok: true });
  assert.equal(seen.length, 1);
  const r = seen[0].req;
  assert.equal(r.address, '203.0.113.9');
  assert.equal(r.url.hostname, 'hooks.example.com');
  assert.equal(r.url.pathname + r.url.search, '/path/x?k=1');
  assert.equal(r.redirect, 'manual');
  assert.equal(r.method, 'POST');
  assert.equal(r.headers['content-type'], 'application/json');
  assert.equal(r.headers['X-Token'], 'sekret');
  assert.equal(r.body, JSON.stringify(MSG.json));
  assert.deepEqual(Object.keys(r.headers).sort(), ['X-Token', 'content-type']);
});

test('webhook: no header without a stored secret or a header name', async () => {
  for (const [ch, secret] of [[hook(), null], [hook({ headerName: null, hasSecret: false }), 'x']] as const) {
    const { seen, deps } = rig();
    assert.deepEqual(await deliver(ch, secret, MSG, deps), { ok: true });
    assert.deepEqual(Object.keys(seen[0].req.headers), ['content-type']);
  }
});

test('webhook: a secret that cannot be sent as a header value is "not_configured", nothing is sent', async () => {
  const { seen, deps } = rig();
  assert.deepEqual(await deliver(hook(), 'a\r\nInjected: 1', MSG, deps), { ok: false, category: 'not_configured' });
  assert.deepEqual(await deliver(hook(), 'caf€', MSG, deps), { ok: false, category: 'not_configured' });
  assert.equal(seen.length, 0);
});

test('status: 2xx ok; 3xx (redirect), 4xx and 5xx are "rejected"', async () => {
  for (const [status, ok] of [[200, true], [204, true], [302, false], [301, false], [401, false], [404, false], [500, false], [199, false]] as const) {
    const { deps } = rig({}, status);
    assert.deepEqual(await deliver(hook(), null, MSG, deps), ok ? { ok: true } : { ok: false, category: 'rejected' }, String(status));
  }
});

test('send time: a host that resolves to a blocked address is "blocked" although it was saved', async () => {
  for (const address of ['127.0.0.1', '169.254.169.254', '::1', '::ffff:127.0.0.1', '172.30.0.4']) {
    const { seen, deps } = rig({ lookup: async () => [{ address, family: address.includes(':') ? 6 : 4 }] });
    assert.deepEqual(await deliver(hook(), null, MSG, deps), { ok: false, category: 'blocked' }, address);
    assert.equal(seen.length, 0);
  }
  const mixed = rig({ lookup: async () => [{ address: '203.0.113.9', family: 4 }, { address: '127.0.0.1', family: 4 }] });
  assert.deepEqual(await deliver(hook(), null, MSG, mixed.deps), { ok: false, category: 'blocked' });
  assert.equal(mixed.seen.length, 0);
});

test('send time: a literal address in a stored URL is checked too, and a failing lookup is "connection"', async () => {
  const lit = rig();
  assert.deepEqual(await deliver(hook({ url: 'https://2130706433/x' }), null, MSG, lit.deps), { ok: false, category: 'blocked' });
  assert.deepEqual(await deliver(hook({ url: 'http://hooks.example.com/' }), null, MSG, lit.deps), { ok: false, category: 'blocked' });
  assert.equal(lit.seen.length, 0);
  const lan = rig();
  assert.deepEqual(await deliver(hook({ url: 'https://192.168.1.20:8443/x' }), null, MSG, lan.deps), { ok: true });
  assert.equal(lan.seen[0].req.address, '192.168.1.20');
  const bad = rig({ lookup: async () => { throw new Error('ENOTFOUND'); } });
  assert.deepEqual(await deliver(hook(), null, MSG, bad.deps), { ok: false, category: 'connection' });
});

test('IPv4 answers are tried before IPv6 ones', async () => {
  const { seen, deps } = rig({ lookup: async () => [{ address: '2001:db8::1', family: 6 }, { address: '203.0.113.9', family: 4 }] });
  await deliver(hook(), null, MSG, deps);
  assert.equal(seen[0].req.address, '203.0.113.9');
});

test('deadline: a send that never settles ends as "timeout" and the request is aborted', async () => {
  let signal: AbortSignal | undefined;
  const { deps } = rig({ deadlineMs: 50, send: (req) => { signal = req.signal; return new Promise(() => {}); } });
  const t0 = Date.now();
  assert.deepEqual(await deliver(hook(), null, MSG, deps), { ok: false, category: 'timeout' });
  assert.ok(Date.now() - t0 < 1000);
  assert.equal(signal?.aborted, true);
  const slow = rig({ deadlineMs: 50, lookup: () => new Promise(() => {}) });
  assert.deepEqual(await deliver(hook(), null, MSG, slow.deps), { ok: false, category: 'timeout' }, 'name resolution counts against the deadline');
});

test('transport errors map to categories; the result never carries error text', async () => {
  const cases: [string, string, string][] = [['ERR_TLS_CERT_ALTNAME_INVALID', 'Hostname/IP does not match', 'tls'],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', 'self signed', 'tls'], ['ECONNREFUSED', 'connect ECONNREFUSED', 'connection'],
    ['ECONNRESET', 'socket hang up', 'connection'], ['ETIMEDOUT', 'timed out', 'timeout']];
  for (const [code, message, category] of cases) {
    const { deps } = rig({ send: async () => { throw Object.assign(new Error(`${message} https://hooks.example.com/path/x?k=1 sekret`), { code }); } });
    const r = await deliver(hook(), 'sekret', MSG, deps);
    assert.deepEqual(r, { ok: false, category }, code);
    assert.ok(!/sekret|hooks\.example/.test(JSON.stringify(r)));
  }
});

test('ntfy: POST to url/topic with Title, Priority, bearer token only when one is stored', async () => {
  const a = rig();
  assert.deepEqual(await deliver(ntfy(), 'tk_abc', MSG, a.deps), { ok: true });
  const r = a.seen[0].req;
  assert.equal(r.url.href, 'https://ntfy.example.com/cordon_1');
  assert.equal(r.method, 'POST');
  assert.equal(r.body, 'Site shop is down');
  assert.equal(r.headers.Title, 'Target down');
  assert.equal(r.headers.Priority, '3');
  assert.equal(r.headers.Authorization, 'Bearer tk_abc');
  assert.equal(r.redirect, 'manual');
  const b = rig();
  await deliver(ntfy('https://ntfy.example.com/base', false), null, { ...MSG, priority: 'high' }, b.deps);
  assert.equal(b.seen[0].req.url.pathname, '/base/cordon_1');
  assert.equal(b.seen[0].req.headers.Priority, '5');
  assert.ok(!('Authorization' in b.seen[0].req.headers));
});

test('ntfy: the subject is made safe for a header', async () => {
  const send = async (subject: string) => {
    const { seen, deps } = rig();
    await deliver(ntfy(), null, { ...MSG, subject }, deps);
    return seen[0].req.headers.Title;
  };
  assert.equal(await send('Line one\r\nX-Evil: 1\u0000 end'), 'Line one X-Evil: 1 end');
  const enc = await send('Ziel nicht erreichbar – Shop ä');
  assert.match(enc, /^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/);
  assert.equal(Buffer.from(enc.slice(10, -2), 'base64').toString('utf8'), 'Ziel nicht erreichbar – Shop ä');
  assert.ok((await send('x'.repeat(300))).length <= 100);
  assert.match(await send('ä'.repeat(300)), /^=\?UTF-8\?B\?/);
});

test('ntfy: a stored URL that fails the rules is "blocked"; nothing is resolved or sent', async () => {
  for (const url of ['http://ntfy.example.com/', 'https://u:p@ntfy.example.com/', 'https://127.0.0.1/', 'https://2130706433/', 'https://[::1]/', 'https://localhost/', 'https://ntfy.example.com:0/']) {
    let looked = 0;
    const { seen, deps } = rig({ lookup: async () => { looked++; return [{ address: '203.0.113.9', family: 4 }]; } });
    assert.deepEqual(await deliver(ntfy(url), 'tk', MSG, deps), { ok: false, category: 'blocked' }, url);
    assert.equal(looked, 0, url);
    assert.equal(seen.length, 0, url);
  }
});

test('the length rule applies to the stored URL, not the composed one', async () => {
  const long = `https://ntfy.example.com/${'a'.repeat(495 - 'https://ntfy.example.com/'.length)}`;
  assert.equal(long.length, 495);
  const a = rig();
  assert.deepEqual(await deliver(ntfy(long), null, MSG, a.deps), { ok: true });
  assert.ok(a.seen[0].req.url.pathname.endsWith('/cordon_1') && a.seen[0].req.url.href.length > 500 - 5);
  const path = '\u00e4'.repeat(200);
  const hookUrl = `https://hooks.example.com/${path}`;
  assert.equal(urlProblem(hookUrl), null);
  assert.ok(new URL(hookUrl).href.length > 500);
  const b = rig();
  assert.deepEqual(await deliver(hook({ url: hookUrl }), null, MSG, b.deps), { ok: true });
  assert.equal(b.seen.length, 1);
});

test('e-mail: one sendMail call for the whole recipient list; categories are mapped', async () => {
  const calls: unknown[][] = [];
  const settings = { smtp: { host: 'smtp.example.com', port: 465, security: 'tls' as const, user: 'u', from: 'f@example.com', hasPassword: true, pass: 'p' } };
  const mk = (res: unknown) => ({ ...rig().deps, smtp: () => settings, sendMail: async (...a: unknown[]) => { calls.push(a); return res as never; } });
  assert.deepEqual(await deliver(mail(), null, MSG, mk({ ok: true })), { ok: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], settings);
  assert.equal(calls[0][1], 'a@example.com, b@example.com');
  assert.deepEqual(calls[0][2], { subject: MSG.subject, text: MSG.text });
  for (const [from, to] of [['auth', 'rejected'], ['rejected', 'rejected'], ['tls', 'tls'], ['connection', 'connection'], ['not_configured', 'not_configured']]) {
    assert.deepEqual(await deliver(mail(), null, MSG, mk({ ok: false, category: from })), { ok: false, category: to }, from);
  }
  calls.length = 0;
  const none = { ...rig().deps, smtp: () => null, sendMail: async () => { calls.push([]); return { ok: true } as const; } };
  assert.deepEqual(await deliver(mail(), null, MSG, none), { ok: false, category: 'not_configured' });
  assert.equal(calls.length, 0);
  const hang = { ...rig().deps, deadlineMs: 50, smtp: () => settings, sendMail: () => new Promise<never>(() => {}) };
  assert.deepEqual(await deliver(mail(), null, MSG, hang), { ok: false, category: 'timeout' });
});

test('a channel without its section is "not_configured"', async () => {
  const { seen, deps } = rig();
  assert.deepEqual(await deliver({ ...base, kind: 'webhook' }, null, MSG, deps), { ok: false, category: 'not_configured' });
  assert.deepEqual(await deliver({ ...base, kind: 'email' }, null, MSG, deps), { ok: false, category: 'not_configured' });
  assert.equal(seen.length, 0);
});

// ---- the real transport against a local TLS server ----
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notify-deliver-'));
const sh = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
let server: https.Server, port: number, ca: Buffer;
let stallClosed = 0;
const hits: { host?: string; url?: string; method?: string; headers: Record<string, unknown>; body: string }[] = [];
before(async () => {
  sh('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Test CA');
  sh('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=hook.test');
  fs.writeFileSync(path.join(dir, 'srv.ext'), 'subjectAltName=DNS:hook.test\n');
  sh('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '2', '-extfile', 'srv.ext');
  ca = fs.readFileSync(path.join(dir, 'ca.pem'));
  server = https.createServer({ key: fs.readFileSync(path.join(dir, 'srv.key')), cert: fs.readFileSync(path.join(dir, 'srv.pem')) }, (req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      hits.push({ host: req.headers.host, url: req.url, method: req.method, headers: req.headers, body });
      if (req.url === '/redirect') { res.writeHead(302, { location: 'https://hook.test/elsewhere' }); res.end(); return; }
      if (req.url === '/stall') { res.writeHead(200, { 'content-length': '100' }); res.write('x'); res.socket?.on('close', () => { stallClosed = Date.now(); }); return; }
      if (req.url === '/big') { res.writeHead(200); res.end(Buffer.alloc(1024 * 1024, 97)); return; }
      res.writeHead(204); res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});
after(() => { server.close(); server.closeAllConnections(); fs.rmSync(dir, { recursive: true, force: true }); });

const real = (p: string, over: Partial<Parameters<SendRequest>[0]> = {}) => ({
  url: new URL(`https://hook.test:${port}${p}`), address: '127.0.0.1', method: 'POST', headers: { 'content-type': 'application/json' },
  body: '{"a":1}', redirect: 'manual' as const, signal: new AbortController().signal, ...over,
});

test('pinned transport: connects to the given address, keeps host name for TLS and Host header', async () => {
  hits.length = 0;
  const r = await pinnedRequest(real('/hook'), ca);   // "hook.test" does not resolve anywhere: only the pinned address can work
  assert.equal(r.status, 204);
  assert.equal(hits[0].host, `hook.test:${port}`);
  assert.equal(hits[0].method, 'POST');
  assert.equal(hits[0].body, '{"a":1}');
});

test('pinned transport: certificate is checked against the original host name', async () => {
  await assert.rejects(pinnedRequest(real('/hook', { url: new URL(`https://other.test:${port}/hook`) }), ca), (e: { code?: string }) => /ALTNAME|CERT|TLS/.test(String(e.code)));
  await assert.rejects(pinnedRequest(real('/hook')), (e: { code?: string }) => /CERT|SELF|UNABLE/.test(String(e.code)), 'unknown CA');
});

test('pinned transport: a redirect is reported, not followed; a 1 MB answer is cut after 4 KB', async () => {
  hits.length = 0;
  assert.equal((await pinnedRequest(real('/redirect'), ca)).status, 302);
  assert.equal(hits.length, 1);
  const big = await pinnedRequest(real('/big'), ca);
  assert.equal(big.status, 200);
  await new Promise((r) => setTimeout(r, 300));   // the body is read in the background; bytes is final once the socket is closed
  assert.equal(big.bytes, 4096, 'exactly the first 4 KB are read, never more');
});

test('pinned transport: the status is reported when the headers arrive; a stalled body is dropped and the socket closed', async () => {
  stallClosed = 0;
  const t0 = Date.now();
  const r = await pinnedRequest(real('/stall'), ca);
  assert.equal(r.status, 200);
  assert.ok(Date.now() - t0 < 500, 'does not wait for the body');
  for (let i = 0; i < 40 && !stallClosed; i++) await new Promise((x) => setTimeout(x, 100));
  assert.ok(stallClosed > 0, 'socket closed after the drain time');
  assert.ok(stallClosed - t0 < 3000);
});

test('pinned transport: abort ends the request', async () => {
  const ac = new AbortController();
  const p = pinnedRequest(real('/hook', { signal: ac.signal }), ca);
  ac.abort();
  await assert.rejects(p);
});
