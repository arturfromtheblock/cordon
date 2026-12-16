// WAF key figures (lib/waf-kpis.ts): same figures as the former single query, but the "dropped" look-up must not grow
// with the accepted requests a client sends next to its payloads. Invented data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { wafKpis, REJECTED_STATUS_SQL } from '../lib/waf-kpis.ts';
import { SUMMARY_RULES } from '../lib/parse.ts';

const NOW = Date.UTC(2026, 10, 10, 12, 0, 0);
const HOUR = 3600000;

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
const reqSt = (d: DatabaseSync) => d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
const wafSt = (d: DatabaseSync) => d.prepare('INSERT INTO waf(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data, matched) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');

/** the query as it was before (one correlated look-up per WAF row over all requests of the address) */
function former(d: DatabaseSync, from: number, to: number) {
  const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');
  const REJ = `EXISTS (SELECT 1 FROM requests q WHERE q.ip = waf.ip AND q.ts BETWEEN waf.ts - 2000 AND waf.ts + 2000 AND q.status IN (444, 429, 400))`;
  const w = d.prepare(`SELECT COUNT(DISTINCT CASE WHEN http_code = 403 THEN unique_id END) AS blocked,
      COUNT(DISTINCT unique_id) AS detected,
      COUNT(DISTINCT CASE WHEN COALESCE(http_code, 0) <> 403 AND ${REJ} THEN unique_id END) AS dropped,
      COUNT(DISTINCT CASE WHEN rule_id NOT IN (${SUMMARY}) THEN rule_id END) AS rules, COUNT(DISTINCT ip) AS ips
    FROM waf WHERE ts >= ? AND ts < ?`).get(from, to) as Record<string, number>;
  return { blocked: w.blocked, detected: w.detected, dropped: w.dropped, rules: w.rules, ips: w.ips };
}

test('the partial index repeats the reject statuses of the query word for word', () => {
  const d = freshDb();
  const row = d.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'requests_rejected_ip_ts'").get() as { sql: string } | undefined;
  assert.ok(row, 'index exists');
  assert.ok(row.sql.endsWith(`WHERE ${REJECTED_STATUS_SQL}`), row.sql);
});

test('same figures as the former query on mixed data (edges of the window, null ids, 403, summary rules, other addresses)', () => {
  const d = freshDb();
  const rq = reqSt(d), wf = wafSt(d);
  let seed = 7;
  const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const ips = ['203.0.113.1', '203.0.113.2', '198.51.100.3', '2001:db8::4'];
  const statuses = [200, 200, 404, 444, 429, 400, 403, 301, 502];
  const rules = ['942100', '941100', '949110', '920350', '980130'];
  d.exec('BEGIN');
  for (let i = 0; i < 3000; i++) rq.run(NOW - 3 * HOUR + rnd(3 * HOUR), ips[rnd(4)], 'DE', 'GET', '/x', 'HTTP/2.0', statuses[rnd(9)], 0, 0, 1, 0, 0, 'a.example.com', 'ua', 0, null);
  for (let t = 0; t < 900; t++) {
    const ts = NOW - 3 * HOUR + rnd(3 * HOUR), ip = ips[rnd(4)], code = [200, 403, null, 404][rnd(4)];
    const uid = rnd(10) === 0 ? null : `u${t}`;
    for (let m = 0, k = 1 + rnd(6); m < k; m++) wf.run(ts, uid, ip, 'DE', 'GET', '/x', code, rules[rnd(5)], 'm', 'CRITICAL', null, null);
  }
  // exactly on the window edges
  rq.run(NOW - HOUR, '192.0.2.9', 'DE', 'GET', '/', 'HTTP/1.1', 444, 0, 0, 1, 0, 0, null, null, 0, null);
  wf.run(NOW - HOUR + 2000, 'edge-in', '192.0.2.9', 'DE', 'GET', '/', 200, '942100', 'm', 'CRITICAL', null, null);
  wf.run(NOW - HOUR - 2001, 'edge-out', '192.0.2.9', 'DE', 'GET', '/', 200, '942100', 'm', 'CRITICAL', null, null);
  d.exec('COMMIT');
  for (const [from, to] of [[NOW - 3 * HOUR, NOW], [NOW - 2 * HOUR, NOW - HOUR + 1], [NOW - HOUR - 5000, NOW - HOUR + 5000], [NOW, NOW + HOUR]]) {
    const a = wafKpis(d, from, to), b = former(d, from, to);
    assert.deepEqual(a, b, `range ${from}..${to}`);
  }
  assert.ok(wafKpis(d, NOW - 3 * HOUR, NOW).dropped > 0, 'the data has dropped hits');
});

test('work does not grow with the accepted requests of the address (flood of payloads under the rate limit)', () => {
  // one address, 20 accepted requests a second for 10 minutes, each with 10 WAF messages in detection mode, plus one 444
  const d = freshDb();
  const rq = reqSt(d), wf = wafSt(d);
  const ip = '203.0.113.50', start = NOW - HOUR;
  d.exec('BEGIN');
  for (let i = 0; i < 20 * 600; i++) {
    const ts = start + i * 50;
    rq.run(ts, ip, 'DE', 'GET', `/p?q=${i}`, 'HTTP/2.0', 200, 10, 0, 1, 0, 0, 'a.example.com', 'ua', 0, null);
    for (let m = 0; m < 10; m++) wf.run(ts, `u${i}`, ip, 'DE', 'GET', `/p?q=${i}`, 200, String(942100 + m), 'm', 'CRITICAL', null, null);
  }
  rq.run(start + 300000, ip, 'DE', 'GET', '/', 'HTTP/2.0', 444, 0, 0, 1, 0, 0, null, null, 0, null);
  d.exec('COMMIT');
  const t0 = performance.now(); const a = wafKpis(d, start, NOW); const newMs = performance.now() - t0;
  // the former query on the former schema (without the partial index it walks every accepted request in the window)
  d.exec('DROP INDEX requests_rejected_ip_ts');
  const t1 = performance.now(); const b = former(d, start, NOW); const oldMs = performance.now() - t1;
  assert.deepEqual(a, b);
  assert.equal(a.dropped, 81);   // the transactions within ±2 s of the one 444 (50 ms apart)
  assert.ok(newMs * 3 < oldMs, `expected far less work: new ${newMs.toFixed(1)} ms, former ${oldMs.toFixed(1)} ms`);
});

test('the look-up reads the partial index, not the index over all requests of the address', () => {
  const d = freshDb();
  const plan = d.prepare(`EXPLAIN QUERY PLAN SELECT 1 FROM requests q INDEXED BY requests_rejected_ip_ts
    WHERE q.ip = ? AND q.ts BETWEEN ? AND ? AND q.${REJECTED_STATUS_SQL}`).all('203.0.113.1', 0, 1) as { detail: string }[];
  assert.ok(plan.some((p) => /requests_rejected_ip_ts/.test(p.detail)), JSON.stringify(plan));
  wafKpis(d, 0, NOW);   // the INDEXED BY in the real query would throw if the index could not be used
});
