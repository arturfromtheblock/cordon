import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { isRegularFileSync, openRegularFile, readRegularFileSync } from '../lib/safe-file.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-safe-'));
const reg = path.join(dir, 'reg.conf'); fs.writeFileSync(reg, '203.0.113.9 1;\n');
const secret = path.join(dir, 'secret'); fs.writeFileSync(secret, 'TOKEN=dummy');
const link = path.join(dir, 'link.conf'); fs.symlinkSync(secret, link);
const fifo = path.join(dir, 'fifo.pem'); execFileSync('mkfifo', [fifo]);

test('regular file is read', () => {
  assert.equal(readRegularFileSync(reg), '203.0.113.9 1;\n');
  assert.equal(isRegularFileSync(reg), true);
});

test('a symlink is refused, not followed', () => {
  assert.throws(() => readRegularFileSync(link));
  assert.equal(isRegularFileSync(link), false);
});

test('a FIFO is refused at once instead of blocking', async () => {
  const t = Date.now();
  assert.throws(() => readRegularFileSync(fifo), /not a regular file/);
  assert.equal(isRegularFileSync(fifo), false);
  await assert.rejects(openRegularFile(fifo), /not a regular file/);
  assert.ok(Date.now() - t < 2000, 'returned without blocking');
});

test('size limit', () => {
  assert.throws(() => readRegularFileSync(reg, 4), /too large/);
});

test('missing file throws (callers treat it as empty)', () => {
  assert.throws(() => readRegularFileSync(path.join(dir, 'missing')));
});

test('reads at most maxBytes even when the size check passed', () => {
  const big = path.join(dir, 'big.conf'); fs.writeFileSync(big, 'x'.repeat(10));
  assert.equal(readRegularFileSync(big, 10), 'x'.repeat(10));
  assert.equal(readRegularFileSync(path.join(dir, 'reg.conf'), 1024), '203.0.113.9 1;\n');
  const empty = path.join(dir, 'empty.conf'); fs.writeFileSync(empty, '');
  assert.equal(readRegularFileSync(empty), '');
});
