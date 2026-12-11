import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import net, { type AddressInfo } from 'node:net';
import { SMTPServer } from 'smtp-server';
import { buildTransportOptions, categoriseError, inviteMail, sendInvite, sendMail, testMail, type MailSettings } from '../lib/mail.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mail-test-'));
const sh = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
const PASS = 'Sup3r-secret-pw';
const LINK = 'https://edge.example.com/invite#abc123_token';
const META = { by: 'admin@example.com', role: 'Operator', expiresAt: Date.UTC(2026, 9, 28, 12, 0) };
let goodKey: Buffer, goodCert: Buffer, badKey: Buffer, badCert: Buffer, ca: Buffer;

function issue(name: string) {
  sh('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', '/CN=127.0.0.1');
  fs.writeFileSync(path.join(dir, `${name}.ext`), 'subjectAltName=IP:127.0.0.1\n');
  sh('x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`);
}

before(() => {
  sh('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=Test CA');
  issue('good');
  sh('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'bad.key', '-out', 'bad.pem', '-days', '2', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1');
  const r = (f: string) => fs.readFileSync(path.join(dir, f));
  goodKey = r('good.key'); goodCert = r('good.pem'); badKey = r('bad.key'); badCert = r('bad.pem'); ca = r('ca.pem');
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

async function withServer(opts: { key: Buffer; cert: Buffer; secure?: boolean }, fn: (port: number, got: string[]) => Promise<void>) {
  const got: string[] = [];
  const srv = new SMTPServer({
    key: opts.key, cert: opts.cert, secure: !!opts.secure, authOptional: false, logger: false,
    onAuth(a, _s, cb) { a.username === 'mailer' && a.password === PASS ? cb(null, { user: 1 }) : cb(new Error('Invalid login')); },
    onData(stream, _s, cb) { const c: Buffer[] = []; stream.on('data', (d) => c.push(d)); stream.on('end', () => { got.push(Buffer.concat(c).toString()); cb(); }); },
  });
  await new Promise<void>((res) => srv.listen(0, '127.0.0.1', res));
  try { await fn((srv.server.address() as AddressInfo).port, got); }
  finally { await new Promise<void>((res) => srv.close(() => res())); }
}
const settings = (port: number, security: 'tls' | 'starttls', pass = PASS): MailSettings =>
  ({ smtp: { host: '127.0.0.1', port, security, user: 'mailer', from: 'edge@example.com', hasPassword: true, pass } });

test('STARTTLS with trusted CA delivers the link, not the password', async () => {
  await withServer({ key: goodKey, cert: goodCert }, async (port, got) => {
    assert.deepEqual(await sendInvite(settings(port, 'starttls'), 'new@example.org', LINK, 'invite', META, ca), { ok: true });
    assert.equal(got.length, 1);
    assert.ok(got[0].includes(LINK));
    assert.ok(!got[0].includes(PASS));
    assert.ok(got[0].includes('Operator'));
  });
});
test('implicit TLS with trusted CA works', async () => {
  await withServer({ key: goodKey, cert: goodCert, secure: true }, async (port, got) => {
    assert.deepEqual(await sendInvite(settings(port, 'tls'), 'new@example.org', LINK, 'reset', META, ca), { ok: true });
    assert.ok(got[0].includes(LINK));
  });
});
test('untrusted certificate -> tls', async () => {
  const errs = console.error; console.error = () => {};
  try {
    await withServer({ key: badKey, cert: badCert }, async (port, got) => {
      assert.deepEqual(await sendInvite(settings(port, 'starttls'), 'new@example.org', LINK, 'invite', META, ca), { ok: false, category: 'tls' });
      assert.equal(got.length, 0);
    });
  } finally { console.error = errs; }
});
test('wrong credentials -> auth, password not logged', async () => {
  const logged: string[] = []; const errs = console.error; console.error = (...a) => { logged.push(JSON.stringify(a)); };
  try {
    await withServer({ key: goodKey, cert: goodCert }, async (port) => {
      assert.deepEqual(await sendInvite(settings(port, 'starttls', 'wrong-pw-123'), 'new@example.org', LINK, 'invite', META, ca), { ok: false, category: 'auth' });
    });
  } finally { console.error = errs; }
  assert.ok(logged.length > 0);
  assert.ok(!logged.join('').includes('wrong-pw-123'));
});
test('closed port -> connection; no settings -> not_configured', async () => {
  const errs = console.error; console.error = () => {};
  try {
    assert.deepEqual(await sendInvite(settings(1, 'starttls'), 'a@example.org', LINK, 'invite', META), { ok: false, category: 'connection' });
  } finally { console.error = errs; }
  assert.deepEqual(await sendInvite(null, 'a@example.org', LINK, 'invite', META), { ok: false, category: 'not_configured' });
});

test('transport options: security, verification, timeouts', () => {
  const s = settings(587, 'starttls')!.smtp;
  const o = buildTransportOptions(s);
  assert.equal(o.secure, false); assert.equal(o.requireTLS, true);
  assert.equal(o.tls?.rejectUnauthorized, true); assert.equal(o.tls?.ca, undefined);
  assert.equal(o.connectionTimeout, 15000);
  const t = buildTransportOptions({ ...s, security: 'tls' });
  assert.equal(t.secure, true); assert.equal(t.requireTLS, false);
  assert.equal(buildTransportOptions({ ...s, user: '' }).auth, undefined);
});
test('categoriseError', () => {
  assert.equal(categoriseError({ code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }), 'tls');
  assert.equal(categoriseError({ code: 'ESOCKET', message: 'self-signed certificate' }), 'tls');
  assert.equal(categoriseError({ code: 'EAUTH' }), 'auth');
  assert.equal(categoriseError({ code: 'EENVELOPE' }), 'rejected');
  assert.equal(categoriseError({ code: 'ETLS', message: 'Error initiating TLS' }), 'tls');
  assert.equal(categoriseError({ code: 'ETLS' }), 'tls');
  assert.equal(categoriseError({ code: 'ETIMEDOUT' }), 'connection');
  assert.equal(categoriseError(undefined), 'connection');
});
test('mail text: neutral, link, expiry', () => {
  const m = inviteMail('invite', LINK, META);
  assert.ok(m.text.includes(LINK) && m.text.includes('admin@example.com') && m.text.includes('2026-10-28 12:00 UTC'));
  assert.ok(inviteMail('reset', LINK, { ...META, role: null }).subject.toLowerCase().includes('reset'));
});

test('test mail text names the sender and nothing else', () => {
  const m = testMail('admin@example.com');
  assert.equal(m.text, 'This is a test e-mail from Cordon, sent by admin@example.com.');
  assert.ok(m.subject.toLowerCase().includes('test'));
});

test('sendMail delivers a given message; no settings -> not_configured', async () => {
  assert.deepEqual(await sendMail(null, 'x@example.com', testMail('a@example.com')), { ok: false, category: 'not_configured' });
  await withServer({ key: goodKey, cert: goodCert, secure: true }, async (port, got) => {
    const r = await sendMail(settings(port, 'tls'), 'x@example.com', testMail('admin@example.com'), ca);
    assert.deepEqual(r, { ok: true });
    assert.ok(got[0].includes('sent by admin@example.com'));
  });
});

test('sendMail gives up after the overall deadline when the server never answers', async () => {
  // accepts the connection and then stays silent (no greeting): only the overall deadline can end the send
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((sock) => { sockets.add(sock); sock.on('error', () => {}); });
  await new Promise<void>((res) => srv.listen(0, '127.0.0.1', res));
  const errs = console.error; const logged: string[] = []; console.error = (...a) => { logged.push(JSON.stringify(a)); };
  try {
    const port = (srv.address() as AddressInfo).port;
    const started = Date.now();
    const r = await sendMail(settings(port, 'starttls'), 'x@example.com', testMail('admin@example.com'), ca, 300);
    const took = Date.now() - started;
    assert.deepEqual(r, { ok: false, category: 'connection' });
    assert.ok(took >= 250 && took < 5000, `took ${took} ms`);
    assert.equal(sockets.size, 1);
    assert.ok(logged.join('').includes('ETIMEDOUT'));
  } finally {
    console.error = errs;
    for (const s of sockets) s.destroy();
    await new Promise<void>((res) => srv.close(() => res()));
  }
});

test('the default overall deadline is 15 s', async () => {
  const { SEND_DEADLINE_MS } = await import('../lib/mail.ts');
  assert.equal(SEND_DEADLINE_MS, 15_000);
});
