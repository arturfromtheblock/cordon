// Live monitor settings (Settings › System › Monitor): VPN prefixes and how long requests and events are kept.
// Stored in the settings table (keys monitor:*); the environment (VPN_PREFIXES, KEEP_REQUESTS_DAYS, KEEP_EVENTS_DAYS)
// gives the defaults. Read at use time through a short cache (≤ 60 s), so a change applies without a restart.
import type { DatabaseSync } from 'node:sqlite';
import { db, setting } from './db.ts';
import { requireActiveAdmin } from './admin-rules.ts';
import { immediate } from './tx.ts';
import { envDefaults, MONITOR_KEYS, readMonitorSettingsFrom, type MonitorField, type MonitorSettings } from './monitor-settings.ts';

export * from './monitor-settings.ts';
const CACHE_MS = 60000;

type G = { __cordonMonitorSettings?: { at: number; value: MonitorSettings } };
const g = globalThis as G;

/** current values (cached up to 60 s; a save here clears the cache at once) */
export function monitorSettings(): MonitorSettings {
  const c = g.__cordonMonitorSettings;
  if (c && Date.now() - c.at < CACHE_MS) return c.value;
  let value: MonitorSettings;
  try {
    const r = readMonitorSettingsFrom(setting);
    value = { vpnPrefixes: r.vpnPrefixes, keepRequestsDays: r.keepRequestsDays, keepEventsDays: r.keepEventsDays, homeCountry: r.homeCountry, ownAddresses: r.ownAddresses };
  } catch {
    value = envDefaults();
  }
  g.__cordonMonitorSettings = { at: Date.now(), value };
  return value;
}

/** writes a checked update; the actor must still be an active admin inside the same transaction */
export function saveMonitorSettings(d: DatabaseSync, actorId: number, update: Partial<Record<MonitorField, string | null>>): boolean {
  let changed = false;
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    for (const [field, value] of Object.entries(update) as [MonitorField, string | null][]) {
      const key = MONITOR_KEYS[field];
      const before = (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
      if (before === value) continue;
      changed = true;
      if (value === null) d.prepare('DELETE FROM settings WHERE key = ?').run(key);
      else d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
    }
  });
  g.__cordonMonitorSettings = undefined;
  return changed;
}

/** for the page: values in effect, which of them are stored, and the defaults */
export function monitorSettingsView() {
  const r = readMonitorSettingsFrom((k) => setting(k));
  return { ...r, defaults: envDefaults() };
}



/** saveMonitorSettings on the shared handle */
export function saveMonitorSettingsNow(actorId: number, update: Partial<Record<MonitorField, string | null>>): boolean {
  return saveMonitorSettings(db(), actorId, update);
}
