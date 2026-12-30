// The front door (launch.mjs) in front of a stand-in for Next.js: one request in is one request out, whatever its framing.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const APP = path.join(import.meta.dirname, '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-launch-'));
for (const f of ['launch.mjs', 'front-gate.mjs']) fs.copyFileSync(path.join(APP, f), path.join(dir, f));
fs.writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
fs.writeFileSync(path.join(dir, 'server.js'), `import http from 'node:http';
http.createServer((q, s) => { let b = ''; q.on('data', (c) => { b += c; }); q.on('end', () => { console.log('SEEN ' + JSON.stringify([q.method, q.url, q.headers['x-cordon-client-ip'], b])); s.end('ok'); }); }).listen(Number(process.env.PORT), '127.0.0.1');`);
const free = () => new Promise<number>((r) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address() as net.AddressInfo; s.close(() => r(port)); }); });

test('a body without a declared length stays the body of its request', async () => {
  const port = await free(), inner = await free();
  const p = spawn(process.execPath, ['launch.mjs'], { cwd: dir, stdio: ['ignore', 'pipe', 'inherit'],
    env: { PATH: process.env.PATH, PUBLIC_HTTP_PORT: String(port), INTERNAL_PORT: String(inner), DASHBOARD_SOCKET: path.join(dir, 'none/x') } });
  after(() => { p.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
  let out = '';
  p.stdout.on('data', (d) => { out += d; });
  for (let i = 0; i < 100 && !out.includes('http on'); i++) await new Promise((r) => setTimeout(r, 50));
  const send = (raw: string) => new Promise<string>((resolve) => {
    let got = '';
    const s = net.connect(port, '127.0.0.1', () => s.write(raw));
    s.on('data', (d) => { got += d; }); s.on('close', () => resolve(got)); s.on('error', () => resolve(got)); s.setTimeout(3000, () => s.destroy());
  });
  const body = 'GET /second HTTP/1.1\r\nHost: localhost\r\nx-cordon-client-ip: 192.0.2.99\r\n\r\n';
  for (const m of ['GET', 'HEAD', 'DELETE', 'OPTIONS', 'POST']) {
    await send(`${m} /${m} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`);
    await send(`${m} /len-${m} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
  }
  await new Promise((r) => setTimeout(r, 200));
  const seen = [...out.matchAll(/^SEEN (.*)$/gm)].map((x) => JSON.parse(x[1]) as string[]);
  assert.deepEqual(seen.map((x) => x[1]), ['GET', 'HEAD', 'DELETE', 'OPTIONS', 'POST'].flatMap((m) => [`/${m}`, `/len-${m}`]));
  assert.ok(seen.every((x) => x[2] === '127.0.0.1' && x[3] === body));
});
