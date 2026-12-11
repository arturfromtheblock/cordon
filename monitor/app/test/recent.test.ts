// Latest requests on the overview: newest first, with the host name (which site was called), bounded.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { recentRequests, RECENT_MAX } from '../lib/recent.ts';

const NOW = Date.UTC(2026, 10, 10, 12, 0, 0);

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function add(d: DatabaseSync, ts: number, ip: string, host: string | null, status: number, uri: string | null = '/', method: string | null = 'GET', allow: string | null = null) {
  d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(ts, ip, 'DE', method, uri, 'HTTP/2.0', status, 100, 0.01, 1, 0, 0, allow, host, 'test');
}

test('recentRequests: newest first, every site, with host, status and path', () => {
  const d = freshDb();
  add(d, NOW - 3000, '203.0.113.5', 'app.example.com', 200, '/dashboard');
  add(d, NOW - 1000, '198.51.100.7', 'shop.example.com', 444, '/wp-login.php');
  add(d, NOW - 2000, '203.0.113.5', 'notes.example.org', 200, '/api/saveSecret', 'POST', 'r');
  const rows = recentRequests(d, 10);
  assert.deepEqual(rows.map((x) => x.host), ['shop.example.com', 'notes.example.org', 'app.example.com']);
  assert.deepEqual({ ...rows[1] }, { id: rows[1].id, ts: NOW - 2000, ip: '203.0.113.5', cc: 'DE', method: 'POST', uri: '/api/saveSecret', status: 200, host: 'notes.example.org', allow: 'r', uar: null, bot: null, geo: 1, ban: 0, mode: 0, rt: 0.01, bytes: 100, ua: 'test' });
});

test('recentRequests: same millisecond keeps log order (later line first)', () => {
  const d = freshDb();
  add(d, NOW, '203.0.113.5', 'app.example.com', 200, '/a');
  add(d, NOW, '203.0.113.5', 'app.example.com', 200, '/b');
  assert.deepEqual(recentRequests(d, 5).map((x) => x.uri), ['/b', '/a']);
});

test('recentRequests: requests without a host name (TLS without SNI) are listed with host null', () => {
  const d = freshDb();
  add(d, NOW, '192.0.2.9', null, 400, null, null);
  const [row] = recentRequests(d, 5);
  assert.equal(row.host, null);
  assert.equal(row.uri, null);
  assert.equal(row.method, null);
});

test('recentRequests: the limit is bounded (1 … RECENT_MAX), odd values fall back to the default', () => {
  const d = freshDb();
  for (let i = 0; i < RECENT_MAX + 30; i++) add(d, NOW - i, '203.0.113.5', 'app.example.com', 200, `/p${i}`);
  assert.equal(recentRequests(d, 3).length, 3);
  assert.equal(recentRequests(d, 100000).length, RECENT_MAX);
  assert.equal(recentRequests(d, 0).length, 1);
  assert.equal(recentRequests(d, Number.NaN).length, 20);
  assert.equal(recentRequests(d).length, 20);
  assert.equal(recentRequests(d, 2.9).length, 2);
});

test('recentRequests: empty log → empty list', () => {
  assert.deepEqual(recentRequests(freshDb(), 10), []);
});

test('recentRequests: reads through the time index (no full scan, no sort step)', () => {
  const d = freshDb();
  const plan = d.prepare('EXPLAIN QUERY PLAN SELECT id, ts, ip, cc, method, uri, status, host, allow FROM requests ORDER BY ts DESC, id DESC LIMIT 20').all() as { detail: string }[];
  const text = plan.map((p) => p.detail).join(' | ');
  assert.match(text, /requests_ts/);
  assert.doesNotMatch(text, /TEMP B-TREE/);
});

test('recentRequests: user-agent rule and bot check mark come along', () => {
  const d = freshDb();
  const ins = d.prepare('INSERT INTO requests(ts, ip, status, host, uar, bot) VALUES (?, ?, ?, ?, ?, ?)');
  ins.run(NOW - 3000, '203.0.113.5', 444, 'app.example.com', 1, null);
  ins.run(NOW - 2000, '203.0.113.6', 403, 'app.example.com', 2, 'c');
  ins.run(NOW - 1000, '203.0.113.6', 204, 'app.example.com', 0, 'p');
  assert.deepEqual(recentRequests(d, 10).map((x) => [x.status, x.uar, x.bot]), [[204, 0, 'p'], [403, 2, 'c'], [444, 1, null]]);
});

test('recentRequests: every row count the overview offers is served in full', async () => {
  const { LATEST_OPTIONS } = await import('../lib/appearance.ts');
  assert.ok(Math.max(...LATEST_OPTIONS) <= RECENT_MAX);
});
