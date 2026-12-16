// Threat list download (lib/threat-download.ts): one checked lookup per hop, the connection pinned to that address.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { downloadList, pinnedGet, MAX_BYTES, type GetRequest, type ListResponse } from '../lib/threat-download.ts';

const LIST = { url: 'https://lists.example.com/drop.txt', etag: null, last_modified: null };
const signal = () => new AbortController().signal;

/** a resolver that answers public first and private afterwards (DNS rebinding with TTL 0) */
function rebinding(...answers: string[]) {
  const calls: string[] = [];
  let i = 0;
  const lookup = async (host: string) => { calls.push(host); const a = answers[Math.min(i++, answers.length - 1)]; return [{ address: a, family: a.includes(':') ? 6 : 4 }]; };
  return { calls, lookup };
}
function answer(status: number, body = '', headers: Record<string, string> = {}): ListResponse {
  return { status, header: (n) => headers[n.toLowerCase()] ?? null, text: async () => body, discard: () => {} };
}

test('rebinding: the name is resolved once per hop and the request goes to the checked public address', async () => {
  const r = rebinding('203.0.113.5', '192.168.1.20', '127.0.0.1');
  const seen: Parameters<GetRequest>[0][] = [];
  const get: GetRequest = async (req) => { seen.push(req); return answer(200, '198.51.100.0/24\n'); };
  const out = await downloadList(LIST, signal(), { lookup: r.lookup, internalCidrs: [], get });
  assert.equal(out.notModified, false);
  assert.deepEqual(r.calls, ['lists.example.com']);          // no second resolution that a rebind could answer
  assert.equal(seen.length, 1);
  assert.equal(seen[0].address, '203.0.113.5');               // pinned to what was checked
  assert.equal(seen[0].url.hostname, 'lists.example.com');    // host name kept for SNI, certificate and Host
});

test('rebinding on a redirect hop: the new answer is checked again and refused', async () => {
  const r = rebinding('203.0.113.5', '10.0.0.7');
  const seen: Parameters<GetRequest>[0][] = [];
  const get: GetRequest = async (req) => { seen.push(req); return answer(302, '', { location: 'https://mirror.example.net/drop.txt' }); };
  await assert.rejects(downloadList(LIST, signal(), { lookup: r.lookup, internalCidrs: [], get }), /mirror\.example\.net points to a private address/);
  assert.deepEqual(r.calls, ['lists.example.com', 'mirror.example.net']);
  assert.deepEqual(seen.map((s) => s.address), ['203.0.113.5']);   // nothing was sent to 10.0.0.7
});

test('every redirect hop is pinned to its own checked address', async () => {
  const r = rebinding('203.0.113.5', '198.51.100.9', '127.0.0.1');
  const seen: Parameters<GetRequest>[0][] = [];
  const get: GetRequest = async (req) => {
    seen.push(req);
    return seen.length === 1 ? answer(301, '', { location: '/moved.txt' }) : answer(200, '192.0.2.0/24\n', { etag: '"e1"' });
  };
  const out = await downloadList({ ...LIST, etag: '"old"' }, signal(), { lookup: r.lookup, internalCidrs: [], get });
  assert.deepEqual(out, { notModified: false, text: '192.0.2.0/24\n', etag: '"e1"', lastModified: null });
  assert.deepEqual(seen.map((s) => [s.address, s.url.pathname]), [['203.0.113.5', '/drop.txt'], ['198.51.100.9', '/moved.txt']]);
  assert.equal(seen[0].headers['If-None-Match'], '"old"');
  assert.equal(seen[1].headers['If-None-Match'], undefined);
});

test('one private answer among several refuses the host; own networks and mapped forms are refused', async () => {
  const get: GetRequest = async () => { throw new Error('must not connect'); };
  const multi = async () => [{ address: '203.0.113.5', family: 4 }, { address: '172.20.0.3', family: 4 }];
  await assert.rejects(downloadList(LIST, signal(), { lookup: multi, internalCidrs: [], get }), /private address/);
  const own = async () => [{ address: '198.51.100.20', family: 4 }];
  await assert.rejects(downloadList(LIST, signal(), { lookup: own, internalCidrs: ['198.51.100.0/24'], get }), /private address/);
  const mapped = async () => [{ address: '::ffff:127.0.0.1', family: 6 }];
  await assert.rejects(downloadList(LIST, signal(), { lookup: mapped, internalCidrs: [], get }), /private address/);
  const none = async () => { throw new Error('ENOTFOUND lists.example.com'); };
  await assert.rejects(downloadList(LIST, signal(), { lookup: none, internalCidrs: [], get }), /Host lists\.example\.com not found/);
});

test('status handling: 304, errors, web pages, too many redirects', async () => {
  const lookup = async () => [{ address: '203.0.113.5', family: 4 }];
  const run = (res: () => ListResponse) => downloadList(LIST, signal(), { lookup, internalCidrs: [], get: async () => res() });
  assert.deepEqual(await run(() => answer(304)), { notModified: true });
  await assert.rejects(run(() => answer(404)), /Server answered 404/);
  await assert.rejects(run(() => answer(302)), /Redirect without target \(302\)/);
  await assert.rejects(run(() => answer(302, '', { location: 'http://lists.example.com/x' })), /https/i);
  await assert.rejects(run(() => answer(200, '<html>')), /web page/);
  await assert.rejects(run(() => answer(302, '', { location: '/again' })), /Too many redirects/);
});

// ── real pinned transport against a local TLS server ───────────────────────────
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threat-dl-'));
let server: https.Server, port = 0, ca: Buffer;
const hits: { host?: string; url?: string; ua?: string }[] = [];
const sh = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });

before(async () => {
  sh('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Test CA');
  sh('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=lists.test');
  fs.writeFileSync(path.join(dir, 'srv.ext'), 'subjectAltName=DNS:lists.test\n');
  sh('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '2', '-extfile', 'srv.ext');
  ca = fs.readFileSync(path.join(dir, 'ca.pem'));
  server = https.createServer({ key: fs.readFileSync(path.join(dir, 'srv.key')), cert: fs.readFileSync(path.join(dir, 'srv.pem')) }, (req, res) => {
    hits.push({ host: req.headers.host, url: req.url, ua: req.headers['user-agent'] });
    if (req.url === '/big') { res.writeHead(200); res.end(Buffer.alloc(MAX_BYTES + 1, 97)); return; }
    if (req.url === '/biglen') { res.writeHead(200, { 'content-length': String(MAX_BYTES + 1) }); res.write('1'); return; }
    if (req.url === '/stall') { res.writeHead(200, { 'content-length': '100' }); res.write('1'); return; }
    res.writeHead(200, { etag: '"x"', 'content-type': 'text/plain' }); res.end('203.0.113.0/24\n');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});
after(() => { server.close(); server.closeAllConnections(); fs.rmSync(dir, { recursive: true, force: true }); });

const req = (p: string, s = signal()) => ({ url: new URL(`https://lists.test:${port}${p}`), address: '127.0.0.1', headers: { 'User-Agent': 'ua-test' }, signal: s });

test('pinned transport: connects to the given address, keeps host name for TLS and Host header', async () => {
  hits.length = 0;
  const r = await pinnedGet(req('/list.txt'), ca);   // "lists.test" does not resolve anywhere: only the pinned address can work
  assert.equal(r.status, 200);
  assert.equal(r.header('ETag'), '"x"');
  assert.equal(await r.text(), '203.0.113.0/24\n');
  assert.deepEqual(hits, [{ host: `lists.test:${port}`, url: '/list.txt', ua: 'ua-test' }]);
});

test('pinned transport: certificate checked against the host name, error text without the address', async () => {
  const bad = { ...req('/list.txt'), url: new URL(`https://other.test:${port}/list.txt`) };
  await assert.rejects(pinnedGet(bad, ca), (e: Error) => /^Connection failed/.test(e.message) && !e.message.includes('127.0.0.1'));
  const refused = { ...req('/list.txt'), address: '127.0.0.1', url: new URL('https://lists.test:1/list.txt') };
  await assert.rejects(pinnedGet(refused, ca), (e: Error) => e.message === 'Connection failed (ECONNREFUSED)');
});

test('pinned transport: body capped by size and by Content-Length; timeout keeps its name', async () => {
  await assert.rejects((await pinnedGet(req('/big'), ca)).text(), /List larger than 25 MB/);
  await assert.rejects((await pinnedGet(req('/biglen'), ca)).text(), /List larger than 25 MB/);
  const s = AbortSignal.timeout(300);
  await assert.rejects((async () => (await pinnedGet(req('/stall', s), ca)).text())(), (e: Error) => e.name === 'TimeoutError');
});

// ── next checked address on a connection error ─────────────────────────────────
/** two public answers mapped onto the local test server: `refuse` → a closed port, `serve` → the TLS server */
function mapped(map: Record<string, 'refuse' | 'serve'>) {
  const tried: string[] = [];
  const get: GetRequest = (r) => {
    tried.push(r.address);
    const url = new URL(r.url.href);
    url.port = String(map[r.address] === 'serve' ? port : 1);
    return pinnedGet({ ...r, url, address: '127.0.0.1' }, ca);
  };
  return { tried, get };
}
const two = async () => [{ address: '203.0.113.1', family: 4 }, { address: '203.0.113.2', family: 4 }];

test('connection refused at the first checked address: the second checked address is used', async () => {
  const m = mapped({ '203.0.113.1': 'refuse', '203.0.113.2': 'serve' });
  const out = await downloadList({ url: 'https://lists.test/drop.txt', etag: null, last_modified: null }, signal(), { lookup: two, internalCidrs: [], get: m.get });
  assert.equal(out.notModified, false);
  assert.equal(out.notModified === false && out.text, '203.0.113.0/24\n');
  assert.deepEqual(m.tried, ['203.0.113.1', '203.0.113.2']);
});

test('a certificate error does not move on to the next address', async () => {
  const m = mapped({ '203.0.113.1': 'serve', '203.0.113.2': 'serve' });
  await assert.rejects(downloadList({ url: 'https://other.test/drop.txt', etag: null, last_modified: null }, signal(), { lookup: two, internalCidrs: [], get: m.get }),
    /Connection failed \(ERR_TLS_CERT_ALTNAME_INVALID\)/);
  assert.deepEqual(m.tried, ['203.0.113.1']);
});

test('at most 4 checked addresses are tried; an unchecked address is never used', async () => {
  const six = async () => [1, 2, 3, 4, 5, 6].map((i) => ({ address: `203.0.113.${i}`, family: 4 }));
  const m = mapped({});
  await assert.rejects(downloadList({ url: 'https://lists.test/drop.txt', etag: null, last_modified: null }, signal(), { lookup: six, internalCidrs: [], get: m.get }),
    /Connection failed \(ECONNREFUSED\)/);
  assert.deepEqual(m.tried, ['203.0.113.1', '203.0.113.2', '203.0.113.3', '203.0.113.4']);
  // one private answer among them still refuses the whole host before any connection
  const mixed = async () => [{ address: '203.0.113.1', family: 4 }, { address: '10.1.2.3', family: 4 }];
  const m2 = mapped({});
  await assert.rejects(downloadList({ url: 'https://lists.test/drop.txt', etag: null, last_modified: null }, signal(), { lookup: mixed, internalCidrs: [], get: m2.get }), /private address/);
  assert.deepEqual(m2.tried, []);
});
