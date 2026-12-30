// Why a Fail2Ban ban ended. Fail2Ban writes the same line "Unban" when a ban expires, when somebody lifts it and when
// it stops itself. So the reason is worked out: the action log knows what was lifted by hand in Cordon, and a ban that
// lasted as long as one of the stages expired. Anything else stays "other" – never a guess.
import type { DatabaseSync } from 'node:sqlite';

export type BanEnd = { why: 'expired'; minutes: number } | { why: 'hand' } | { why: 'other' };

/** until v1.2.6 the first ban lasted one minute whatever the first stage said; 10, 60, 1440 are the default stages */
const KNOWN = [1, 10, 60, 1440];
// Fail2Ban counts from the last request, the ban's log line comes a little later (it reads the log in steps) – so a ban
// looks shorter than it was; the end is noticed within seconds.
const EARLY = 45000, LATE = 30000;
// the action log is written after the agent has answered, so a little after Fail2Ban's line
const HAND_BEFORE = 2000, HAND_AFTER = 30000;

/** the reason of every unban of this address since `from`, by the key of its live event ("f<id>") */
export function banEnds(d: DatabaseSync, ip: string, from: number, stages: readonly number[]): Map<string, BanEnd> {
  const out = new Map<string, BanEnd>();
  const hand = (d.prepare("SELECT ts FROM audit WHERE action = 'IP unbanned' AND target = ? AND ok = 1 AND ts >= ?").all(ip, from) as { ts: number }[]).map((r) => r.ts);
  // the start is the ban itself, not "Restore Ban" after a restart: the length counts from the ban
  const rows = d.prepare(`SELECT id, ts, (SELECT MAX(b.ts) FROM f2b_events b WHERE b.ip = e.ip AND b.jail = e.jail AND b.action = 'ban' AND b.ts <= e.ts) AS start
    FROM f2b_events e WHERE ip = ? AND ts > ? AND action = 'unban' ORDER BY ts DESC LIMIT 200`).all(ip, from) as { id: number; ts: number; start: number | null }[];
  const known = [...new Set([...stages, ...KNOWN])];
  for (const r of rows) {
    if (hand.some((h) => h >= r.ts - HAND_BEFORE && h <= r.ts + HAND_AFTER)) { out.set(`f${r.id}`, { why: 'hand' }); continue; }
    const lasted = r.start === null ? null : r.ts - r.start;
    const off = (m: number) => Math.abs(lasted! - m * 60000);
    const fits = lasted === null ? [] : known.filter((m) => lasted >= m * 60000 - EARLY && lasted <= m * 60000 + LATE).sort((a, b) => off(a) - off(b));
    out.set(`f${r.id}`, fits.length ? { why: 'expired', minutes: fits[0] } : { why: 'other' });
  }
  return out;
}
