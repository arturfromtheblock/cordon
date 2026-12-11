// Outcome file of the automatic certificate renewals: pure merge, categories, atomic write.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readdirSync, readFileSync, rmSync, lstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { recordRenewal, renewError, pruneRenewals, serializeRenewals, writeRenewals } from '../renewals.mjs';

const NOW = Date.UTC(2026, 10, 12, 12);
test('recordRenewal: ok clears the error, failure gets a fixed category, other certificates stay', () => {
  let m = recordRenewal({}, 'app', 1, NOW);
  assert.deepEqual(m, { app: { ok: false, at: new Date(NOW).toISOString(), error: 'failed' } });
  m = recordRenewal(m, 'shop', 0, NOW + 1000);
  m = recordRenewal(m, 'app', 0, NOW + 2000);
  assert.deepEqual(m.app, { ok: true, at: new Date(NOW + 2000).toISOString(), error: null });
  assert.equal(m.shop.ok, true);
});
test('renewError: categories never carry output', () => {
  assert.equal(renewError(1, 'secret text'), 'failed');
  assert.equal(renewError(124), 'timeout');
  assert.equal(renewError(null, new Error('timeout after 600 s')), 'timeout');
  assert.equal(renewError(null, 'connect ECONNREFUSED'), 'unreachable');
});
test('pruneRenewals keeps only the named certificates', () => {
  assert.deepEqual(Object.keys(pruneRenewals({ a: {}, b: {} }, ['b'])), ['b']);
});
test('writeRenewals: versioned file, no temp file left, planted link not followed', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'renewals-'));
  try {
    const other = path.join(dir, 'elsewhere.txt');
    writeFileSync(other, 'keep');
    symlinkSync(other, path.join(dir, 'renewals.json'));
    await writeRenewals(dir, recordRenewal({}, 'app', 0, NOW));
    assert.equal(readFileSync(other, 'utf8'), 'keep', 'the link target is not written through');
    assert.equal(lstatSync(path.join(dir, 'renewals.json')).isSymbolicLink(), false, 'the link is replaced by a regular file');
    const j = JSON.parse(readFileSync(path.join(dir, 'renewals.json'), 'utf8'));
    assert.equal(j.version, 1);
    assert.equal(j.certs.app.ok, true);
    assert.deepEqual(readdirSync(dir).sort(), ['elsewhere.txt', 'renewals.json']);
    assert.equal(JSON.parse(serializeRenewals({}, NOW)).written, new Date(NOW).toISOString());
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
