// WAF figures of the key figures row (overview, /firewall, /errors). Takes the database handle first and imports with
// .ts, so the tests can load it without the app.
//
// "dropped" (a WAF hit whose request the edge turned away itself: 444, 429, 400) has to look into the access log, which
// has no request id: same address within ±2 s. Both logs are filled by whoever sends requests. Through the index over
// all requests of an address, each look-up walked every request of that address in the window and read its row for
// the status, so a client sending many accepted requests next to its payloads made the cost "WAF rows × requests".
// The look-up now reads the partial index requests_rejected_ip_ts (only turned-away requests): every entry in the
// window is a match, so it is one index seek per WAF row whatever the client sends. INDEXED BY keeps the planner on
// it (lib/db.ts creates the index at every start).
import type { DatabaseSync } from 'node:sqlite';
import { SUMMARY_RULES } from './parse.ts';
import { CORDON_REJECT_STATUSES } from './waf.ts';

export const CORDON_WINDOW_MS = 2000;
const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');
/** the condition of the partial index requests_rejected_ip_ts (lib/db.ts) – the query must repeat it word for word */
export const REJECTED_STATUS_SQL = `status IN (${CORDON_REJECT_STATUSES.join(', ')})`;

export interface WafKpis { blocked: number; detected: number; dropped: number; rules: number; ips: number }

export function wafKpis(d: DatabaseSync, from: number, to: number): WafKpis {
  const rejected = `EXISTS (SELECT 1 FROM requests q INDEXED BY requests_rejected_ip_ts
    WHERE q.ip = waf.ip AND q.ts BETWEEN waf.ts - ${CORDON_WINDOW_MS} AND waf.ts + ${CORDON_WINDOW_MS} AND q.${REJECTED_STATUS_SQL})`;
  const w = d.prepare(`SELECT COUNT(DISTINCT CASE WHEN http_code = 403 THEN unique_id END) AS blocked,
      COUNT(DISTINCT unique_id) AS detected,
      COUNT(DISTINCT CASE WHEN COALESCE(http_code, 0) <> 403 AND ${rejected} THEN unique_id END) AS dropped,
      COUNT(DISTINCT CASE WHEN rule_id NOT IN (${SUMMARY}) THEN rule_id END) AS rules, COUNT(DISTINCT ip) AS ips
    FROM waf WHERE ts >= ? AND ts < ?`).get(from, to) as Record<string, number | null>;
  const z = (v: number | null | undefined) => Number(v ?? 0);
  return { blocked: z(w.blocked), detected: z(w.detected), dropped: z(w.dropped), rules: z(w.rules), ips: z(w.ips) };
}
