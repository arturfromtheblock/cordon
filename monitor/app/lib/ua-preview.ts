// What a user-agent rule matches in the request log: the preview of the "Add rule" dialog ("would have matched N
// requests in the last 24 hours") and the hits per rule in the table. Read-only, bounded by the time index
// (requests_ts). No imports besides types, so the tests can load it with an in-memory database.
import type { DatabaseSync } from 'node:sqlite';

export const UA_WINDOW_MS = 24 * 3600000;
export const UA_PREVIEW_TOP = 5;
/** distinct User-Agents read for the hits per rule (rule hits only; far more than a day produces) */
const HITS_GROUPS_MAX = 5000;

/** the text as a LIKE pattern for "contains": % _ and the escape character itself stand for themselves */
export function likeContains(text: string): string {
  return `%${text.replace(/[\\%_]/g, (m) => `\\${m}`)}%`;
}

export interface UaPreview { n: number; top: { ua: string; n: number }[] }

/** requests of the last 24 hours whose User-Agent contains `text` (any case, like nginx compares the rule), and the
 *  most frequent of those User-Agents */
export function uaPreview(d: DatabaseSync, text: string, now: number, top: number = UA_PREVIEW_TOP): UaPreview {
  const from = now - UA_WINDOW_MS;
  const like = likeContains(text);
  const lim = Number.isFinite(top) ? Math.min(20, Math.max(1, Math.floor(top))) : UA_PREVIEW_TOP;
  const n = (d.prepare("SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts <= ? AND ua LIKE ? ESCAPE '\\'").get(from, now, like) as { n: number }).n;
  const rows = n ? d.prepare("SELECT ua, COUNT(*) AS n FROM requests WHERE ts >= ? AND ts <= ? AND ua LIKE ? ESCAPE '\\' GROUP BY ua ORDER BY n DESC, ua LIMIT ?")
    .all(from, now, like, lim) as unknown as { ua: string; n: number }[] : [];
  return { n, top: rows.map((r) => ({ ua: r.ua, n: r.n })) };
}

export interface UaHits {
  /** hits per rule, keyed by the rule text in lower case */
  byRule: Map<string, number>;
  /** requests without a User-Agent that were blocked (the switch "block requests without a user agent") */
  empty: number;
}

/**
 * Requests of the last 24 hours a rule applied to (access log uar= 1 blocked, 2 sent to the bot check), per rule. ONE
 * query – grouped by User-Agent – and the rules are matched here, the way nginx picks them: the first rule of the
 * request's action that the header contains, in list order. Requests no current rule explains (rule removed since) are
 * not counted.
 */
export function uaRuleHits(d: DatabaseSync, rules: readonly { text: string; action: string }[], now: number): UaHits {
  const rows = d.prepare('SELECT ua, uar, COUNT(*) AS n FROM requests WHERE ts >= ? AND ts <= ? AND uar IN (1, 2) GROUP BY ua, uar ORDER BY n DESC LIMIT ?')
    .all(now - UA_WINDOW_MS, now, HITS_GROUPS_MAX) as unknown as { ua: string | null; uar: number; n: number }[];
  const byAction: Record<number, string[]> = {
    1: rules.filter((r) => r.action === 'block').map((r) => r.text.toLowerCase()),
    2: rules.filter((r) => r.action === 'check').map((r) => r.text.toLowerCase()),
  };
  const out: UaHits = { byRule: new Map(), empty: 0 };
  for (const r of rows) {
    if (r.ua === null || r.ua === '') { if (r.uar === 1) out.empty += r.n; continue; }
    const ua = r.ua.toLowerCase();
    const hit = (byAction[r.uar] ?? []).find((t) => ua.includes(t));
    if (hit !== undefined) out.byRule.set(hit, (out.byRule.get(hit) ?? 0) + r.n);
  }
  return out;
}
