import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkLogPolicy, groupLogFiles, parseLogsConf } from '../lib/logs.ts';

test('log policy: whole numbers in range, digit strings accepted, the wrong field named', () => {
  assert.deepEqual(checkLogPolicy({ maxMB: '100', keep: 3 }), { ok: true, policy: { maxMB: 100, keep: 3 } });
  assert.deepEqual(checkLogPolicy({ maxMB: 5, keep: 0 }), { ok: true, policy: { maxMB: 5, keep: 0 } });
  for (const [raw, field] of [[{ maxMB: 4, keep: 1 }, 'maxMB'], [{ maxMB: 1001, keep: 1 }, 'maxMB'], [{ maxMB: '50;rm', keep: 1 }, 'maxMB'],
    [{ maxMB: 50, keep: 10 }, 'keep'], [{ maxMB: 50, keep: 1.5 }, 'keep'], [{ maxMB: 50 }, 'keep'], [null, 'logs'], [[1], 'logs']] as const) {
    assert.deepEqual(checkLogPolicy(raw), { ok: false, field }, JSON.stringify(raw));
  }
});

test('logs.conf: values as logs.sh reads them, defaults for anything else', () => {
  assert.deepEqual(parseLogsConf('# x\nmax_mb=200\nkeep=4\n'), { maxMB: 200, keep: 4, stored: true });
  assert.deepEqual(parseLogsConf(null), { maxMB: 50, keep: 1, stored: false });
  assert.deepEqual(parseLogsConf('max_mb=4\nkeep=12\n'), { maxMB: 50, keep: 1, stored: true });
  assert.deepEqual(parseLogsConf('max_mb=0100\nkeep=x'), { maxMB: 50, keep: 1, stored: true });
});

test('log files: copies grouped under their file, other names ignored, largest first', () => {
  const rows = groupLogFiles([
    { name: 'cordon.access.log', size: 1000 }, { name: 'cordon.access.log.1', size: 5000 }, { name: 'cordon.access.log.2', size: 4000 },
    { name: 'cordon.error.log', size: 20 }, { name: 'modsec_audit.log.1', size: 7 }, { name: 'notes.txt', size: 9 }, { name: 'x.log.123', size: 1 },
  ]);
  assert.deepEqual(rows, [
    { name: 'cordon.access.log', size: 1000, copies: 2, copiesSize: 9000 },
    { name: 'cordon.error.log', size: 20, copies: 0, copiesSize: 0 },
    { name: 'modsec_audit.log', size: 0, copies: 1, copiesSize: 7 },
  ]);
});
