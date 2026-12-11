// Log files of the nginx container (Settings › System › Logs): rotation limits and the files with their old copies.
// The limits live in control/logs.conf (written by the control agent, read by nginx/scripts/logs.sh); the agent checks
// the same rules (monitor/control/server.mjs checkLogPolicy). The rules and parsers are pure – tested in
// test/logs.test.ts; readLogsView reads the mounted folders without following links.
import fs from 'node:fs';
import path from 'node:path';
import { CORDON_CONTROL, CORDON_LOGS } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';

export interface LogPolicy { maxMB: number; keep: number }
export const LOG_LIMITS = { maxMB: [5, 1000], keep: [0, 9] } as const;
export const LOG_DEFAULT: LogPolicy = { maxMB: 50, keep: 1 };

/** browser input (numbers or digit strings) → policy; null names the wrong field */
export function checkLogPolicy(raw: unknown): { ok: true; policy: LogPolicy } | { ok: false; field: keyof LogPolicy | 'logs' } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, field: 'logs' };
  const r = raw as Record<string, unknown>;
  const out = { ...LOG_DEFAULT };
  for (const k of ['maxMB', 'keep'] as const) {
    const v = r[k];
    const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,4}$/.test(v.trim()) ? Number(v.trim()) : NaN;
    const [lo, hi] = LOG_LIMITS[k];
    if (!Number.isInteger(n) || n < lo || n > hi) return { ok: false, field: k };
    out[k] = n;
  }
  return { ok: true, policy: out };
}

/** control/logs.conf → policy (invalid or missing values: the defaults, as logs.sh does) */
export function parseLogsConf(text: string | null): LogPolicy & { stored: boolean } {
  const mb = text ? /^max_mb=([1-9]\d{0,3})$/m.exec(text)?.[1] : undefined;
  const keep = text ? /^keep=(\d)$/m.exec(text)?.[1] : undefined;
  const maxMB = mb && Number(mb) >= LOG_LIMITS.maxMB[0] && Number(mb) <= LOG_LIMITS.maxMB[1] ? Number(mb) : LOG_DEFAULT.maxMB;
  return { maxMB, keep: keep ? Number(keep) : LOG_DEFAULT.keep, stored: text !== null };
}

export interface LogFile { name: string; size: number; copies: number; copiesSize: number }

/** names and sizes in the log folder → one row per *.log with its old copies (*.log.N); other files are ignored */
export function groupLogFiles(entries: { name: string; size: number }[]): LogFile[] {
  const by = new Map<string, LogFile>();
  const row = (name: string) => by.get(name) ?? by.set(name, { name, size: 0, copies: 0, copiesSize: 0 }).get(name)!;
  for (const e of entries) {
    const m = /^([A-Za-z0-9._-]{1,100}\.log)(?:\.(\d{1,2}))?$/.exec(e.name);
    if (!m) continue;
    const r = row(m[1]);
    if (m[2] === undefined) r.size = e.size;
    else { r.copies += 1; r.copiesSize += e.size; }
  }
  return [...by.values()].sort((a, b) => b.size + b.copiesSize - (a.size + a.copiesSize) || a.name.localeCompare(b.name));
}

/** for the settings page: limits in effect and the files (null = folder not readable) */
export function readLogsView(): { policy: LogPolicy; stored: boolean; files: LogFile[] | null } {
  let conf: string | null = null;
  try { conf = readRegularFileSync(path.join(CORDON_CONTROL, 'logs.conf'), 4096); } catch { /* missing = defaults */ }
  const p = parseLogsConf(conf);
  let files: LogFile[] | null = null;
  try {
    const entries: { name: string; size: number }[] = [];
    for (const d of fs.readdirSync(CORDON_LOGS, { withFileTypes: true }).slice(0, 500)) {
      if (!d.isFile()) continue; // links, folders, FIFOs are skipped (no stat through them)
      try { entries.push({ name: d.name, size: fs.lstatSync(path.join(CORDON_LOGS, d.name)).size }); } catch { /* gone meanwhile */ }
    }
    files = groupLogFiles(entries);
  } catch { files = null; }
  return { policy: { maxMB: p.maxMB, keep: p.keep }, stored: p.stored, files };
}
