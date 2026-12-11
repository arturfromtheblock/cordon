// Byte cap for answers the agent reads from Docker (read-capped.mjs): a probe whose target floods its answer must not grow
// the agent's memory; the status line comes first, so the probe is judged from what arrived before the cap.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PassThrough } from 'node:stream';
import { readCapped } from '../read-capped.mjs';
import { parseProbe, PROBE_MAX_BYTES } from '../health.mjs';

test('readCapped: below the cap the whole answer is returned and the stream is left alone', async () => {
  const s = new PassThrough();
  let capped = 0;
  const p = readCapped(s, 100, () => capped++);
  s.write(Buffer.from('abc')); s.end(Buffer.from('def'));
  const r = await p;
  assert.deepEqual([r.buf.toString(), r.capped, capped], ['abcdef', false, 0]);
});

test('readCapped: at the cap the reading stops, the source is destroyed once and later data is ignored', async () => {
  const s = new PassThrough();
  let calls = 0, written = 0;
  const p = readCapped(s, 64 * 1024, () => { calls++; s.destroy(); });
  const status = Buffer.from('  HTTP/1.1 200 OK\n');
  s.write(status); written += status.length;
  const junk = Buffer.alloc(8192, 0x41);
  // a flood far beyond the cap; writes after the destroy are dropped by the stream
  for (let i = 0; i < 64 && !s.destroyed; i++) { s.write(junk); written += junk.length; }
  const r = await p;
  assert.equal(r.capped, true);
  assert.equal(r.buf.length, 64 * 1024, 'never more than the cap');
  assert.ok(written >= r.buf.length);
  assert.equal(calls, 1);
  assert.equal(s.destroyed, true);
  assert.deepEqual(parseProbe(null, r.buf.toString('utf8'), 50), { up: true, status: 200, ms: 50 }, 'parsed from what arrived');
});

test('readCapped: a chunk crossing the cap is cut inside the chunk; an error before the cap rejects', async () => {
  const s = new PassThrough();
  const p = readCapped(s, 10, () => s.destroy());
  s.write(Buffer.from('0123456789ABCDEF'));
  const r = await p;
  assert.deepEqual([r.buf.toString(), r.capped], ['0123456789', true]);
  const e = new PassThrough();
  const q = readCapped(e, 10, () => {});
  e.destroy(new Error('broken'));
  await assert.rejects(q, /broken/);
});

test('the probe reads at most 64 KiB from Docker (server.mjs passes PROBE_MAX_BYTES to exec)', () => {
  assert.equal(PROBE_MAX_BYTES, 64 * 1024);
  const src = readFileSync(new URL('../server.mjs', import.meta.url), 'utf8');
  assert.match(src, /exec\(NGINX, probeArgs\(site\), PROBE_EXEC_MS, \d+, undefined, PROBE_MAX_BYTES\)/);
  assert.match(src, /readCapped\(res, maxBytes/);
});

test('the agent image copies every module server.mjs imports (a missing one stops the agent at start)', () => {
  const src = readFileSync(new URL('../server.mjs', import.meta.url), 'utf8');
  const docker = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  const copied = new Set((/^COPY (.+) \.\/$/m.exec(docker)?.[1] ?? '').split(/\s+/));
  const local = [...src.matchAll(/^import .* from '\.\/([\w.-]+\.mjs)';$/gm)].map((m) => m[1]);
  assert.ok(local.length >= 5, local.join(' '));
  for (const f of ['server.mjs', ...local]) assert.ok(copied.has(f), `${f} is not copied into the image`);
});
