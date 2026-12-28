// The nightly update of the nginx/WAF image: when it starts, what a result file may say, the setting.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkWafConf, parseWafNote, wafConf, wafDue } from '../waf-auto.mjs';

const at = (h, m = 0, day = 10) => new Date(2026, 5, day, h, m).getTime();
const conf = { enabled: true, hour: 4 };
const note = (code, t) => ({ at: new Date(t).toISOString(), code });

test('the setting: on at 4 without a file, off when the file is damaged', () => {
  assert.deepEqual(wafConf(null), { enabled: true, hour: 4 });
  assert.deepEqual(wafConf({ enabled: false, hour: 2 }), { enabled: false, hour: 2 });
  for (const bad of [{}, [], 'x', { enabled: 'yes', hour: 4 }, { enabled: true, hour: 24 }, { enabled: true, hour: '4' }]) assert.equal(wafConf(bad).enabled, false, JSON.stringify(bad));
  assert.equal(wafConf(null, true).enabled, false, 'there is a file, but it cannot be read');
  assert.deepEqual(checkWafConf({ enabled: true, hour: 0, by: 'a' }), { enabled: true, hour: 0 });
  for (const bad of [null, {}, { enabled: 1, hour: 4 }, { enabled: true, hour: -1 }, { enabled: true, hour: 4.5 }, { enabled: true }]) assert.equal(checkWafConf(bad), null);
});

test('due once per night, only with a newer image and never during the day', () => {
  assert.equal(wafDue({ conf, image: 'new' }, at(4)), true);
  assert.equal(wafDue({ conf, image: 'new' }, at(6, 59)), true);
  assert.equal(wafDue({ conf, image: 'new' }, at(7)), false);
  assert.equal(wafDue({ conf, image: 'new' }, at(3, 59)), false);
  assert.equal(wafDue({ conf, image: 'current' }, at(4)), false);
  assert.equal(wafDue({ conf, image: undefined }, at(4)), false);
  assert.equal(wafDue({ conf: { ...conf, enabled: false }, image: 'new' }, at(4)), false);
  assert.equal(wafDue({ conf, image: 'new', tried: at(4, 5) }, at(5)), false, 'already started tonight');
  assert.equal(wafDue({ conf, image: 'new', tried: at(4, 5, 9) }, at(4)), true, 'last night does not count');
  assert.equal(wafDue({ conf, image: 'new', note: note('trial', at(4, 5)) }, at(6)), false);
  assert.equal(wafDue({ conf, image: 'new', note: note('ok', at(4, 5, 11)) }, at(4, 10)), true, 'a time in the future is ignored');
});

test('due across midnight belongs to one night', () => {
  const late = { enabled: true, hour: 23 };
  assert.equal(wafDue({ conf: late, image: 'new' }, at(0, 30, 11)), true);
  assert.equal(wafDue({ conf: late, image: 'new', tried: at(23, 5, 10) }, at(0, 30, 11)), false);
});

test('no internet at the chosen hour: again an hour later, not every few minutes', () => {
  for (const c of ['trial', 'switch', 'down', 'older', 'settings', 'changes', 'other']) assert.equal(wafDue({ conf, image: 'new', note: note(c, at(4, 2)) }, at(5, 30)), false, c);
  for (const c of ['signature', 'build', 'notrial']) assert.equal(wafDue({ conf, image: 'new', note: note(c, at(4, 2)) }, at(5, 30)), true, c);
  const n = note('unchecked', at(4, 2));
  assert.equal(wafDue({ conf, image: 'new', note: n, tried: at(4, 1) }, at(4, 30)), false);
  assert.equal(wafDue({ conf, image: 'new', note: n, tried: at(4, 1) }, at(5, 3)), true);
  assert.equal(wafDue({ conf, image: 'new', note: n, tried: at(5, 3) }, at(5, 10)), false);
});

test('result file: only known codes and plain versions', () => {
  assert.deepEqual(parseWafNote({ at: '2026-12-28T04:00:10Z', code: 'ok', digest: 'sha256:x', from: '1.30.9+crs4.31.0', to: '1.30.9+crs4.32.0' }),
    { at: '2026-12-28T04:00:10.000Z', code: 'ok', from: '1.30.9+crs4.31.0', to: '1.30.9+crs4.32.0' });
  assert.deepEqual(parseWafNote({ at: '2026-12-28T04:00:10Z', code: 'trial', from: '-', to: '<b>' }), { at: '2026-12-28T04:00:10.000Z', code: 'trial', from: null, to: null });
  for (const bad of [null, [], {}, { at: 'x', code: 'ok' }, { at: '2026-12-28T04:00:10Z', code: 'fine' }]) assert.equal(parseWafNote(bad), null);
});
