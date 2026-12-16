// node --test --experimental-strip-types test/parse-xs.test.ts
// Lines of a site end with the cross-site mark after bot= (xs=0|1); lines without it (older site files) stay valid.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAccess } from '../lib/parse.ts';

const SITE_LINE = '203.0.113.42 - [16/Nov/2026:14:51:57 +0100] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="Mozilla/5.0" up="200"';

test('parseAccess: xs= after uar= and bot= – read like before, the line is not dropped', () => {
  for (const [tail, uar, bot] of [
    [' uar=0 bot=- xs=0', 0, null], [' uar=0 bot=- xs=1', 0, null], [' uar=2 bot=f xs=1', 2, 'f'], [' login=1 uar=0 bot=- xs=1', 0, null], [' uar=1 bot=- xs=0', 1, null],
  ] as const) {
    const e = parseAccess(SITE_LINE + tail);
    assert.ok(e, tail);
    assert.equal(e.uar, uar, tail);
    assert.equal(e.bot, bot, tail);
    assert.equal(e.ua, 'Mozilla/5.0');
  }
  for (const tail of [' xs=1', ' uar=0 bot=- xs=2', ' uar=0 bot=- xs=', ' uar=0 bot=- xs=1 x', ' uar=0 xs=1 bot=-', ' uar=0 bot=-  xs=1'])
    assert.equal(parseAccess(SITE_LINE + tail), null, tail);
});

test('parseAccess: without xs= (older site files, default server) unchanged', () => {
  const e = parseAccess(SITE_LINE + ' uar=0 bot=-');
  assert.ok(e);
  assert.equal(e.uar, 0);
});
