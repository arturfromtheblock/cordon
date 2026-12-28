// The rule level the WAF blocks at (MODSEC_PARANOIA of the nginx container, 1–4), for sorting hits of the watch level
// (lib/waf-watch.ts). Asked from the control agent at most once a minute; the last answer is kept in the settings, so a
// restart with the agent away still knows it. null = never known: then nothing is sorted by level.
// Dependencies are passed in – tested in test/waf-watch.test.ts.
import type { DatabaseSync } from 'node:sqlite';

const KEY = 'waf_block_level';
const EVERY_MS = 60000;
type Ask = (method: 'GET', path: string, body?: undefined, timeoutMs?: number) => Promise<{ ok: boolean; data: unknown }>;

export const levelOf = (v: unknown): number | null => (typeof v === 'string' && /^[1-4]$/.test(v) ? Number(v) : null);

export function wafLevel(d: DatabaseSync, agent: Ask) {
  let level = levelOf((d.prepare('SELECT value FROM settings WHERE key = ?').get(KEY) as { value: string } | undefined)?.value);
  let asked = -Infinity;
  let running: Promise<void> | null = null;
  async function ask() {
    try {
      const r = await agent('GET', '/stack', undefined, 5000);
      const v = r.ok ? levelOf((r.data as { current?: Record<string, unknown> } | null)?.current?.MODSEC_PARANOIA) : null;
      if (v === null || v === level) return;
      level = v;
      d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(KEY, String(v));
    } catch { /* keep the last answer */ } finally { running = null; }
  }
  /** the level; waits for the agent (at most 5 seconds) only while none is known */
  return async (now: number): Promise<number | null> => {
    if (!running && now - asked >= EVERY_MS) { asked = now; running = ask(); }
    if (level === null && running) await running;
    return level;
  };
}
