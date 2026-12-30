// Webhook paths: who delivers there, and what the proxy refused. Two notifications (Settings › Notifications), both off until a
// channel asks for them:
//   hook_new_sender  a delivery the application accepted (POST answered with 2xx; it has checked the sender's key) came from an
//                    address not seen on this path for 90 days. Mostly the provider has changed its address, so an allowlist
//                    entry no longer fits; otherwise somebody else has the key. The first 7 days of a path only learn.
//   hook_refused     the proxy itself turned a delivery away: ban, country, limit, size, mode. Senders often give up quietly.
// Senders are read from the stored request log (table requests), in pieces so that the dashboard keeps answering, and only while
// a channel wants the event. The first reading, and one after a day without, only learns: old news is no message.
// Functions take a DatabaseSync. Tested in test/hook-senders.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { isPrivate } from './ip-private.ts';
import { pathOf } from './login-country.ts';
import type { Finding } from './notify/config.ts';
import { pathRegex } from './sites.ts';
import { immediate } from './tx.ts';

const MIN = 60000, DAY = 86400000;
export const UNSEEN_MS = 90 * DAY;
export const LEARN_MS = 7 * DAY;
const GAP_MS = DAY, FORGET_MS = 365 * DAY, LIST_MAX = 100, KNOWN_MAX = 5;
/** a line can reach the database a little after the time it carries (the engine's pause keeps it from being announced twice) */
const SLACK_MS = 5 * MIN;
const CURSOR_KEY = 'hook_senders:cursor';

/** a site as the rules need it; `hooks` = its webhook paths as entered */
export interface HookSite { id: string; domains: string[]; hooks?: string[] }

type Match = (host: string | null, uri: string | null) => { site: string; path: string } | null;
function matcher(sites: readonly HookSite[]): Match {
  const byHost = new Map<string, { id: string; hooks: { path: string; re: RegExp }[] }>();
  for (const s of sites) {
    if (!s.hooks?.length) continue;
    const v = { id: s.id, hooks: s.hooks.map((path) => ({ path, re: new RegExp(pathRegex(path, true)) })) };
    for (const h of s.domains) byHost.set(h, v);
  }
  return (host, uri) => {
    const s = byHost.get((host ?? '').toLowerCase()), p = s && uri ? pathOf(uri) : null;
    const hit = s && p !== null ? s.hooks.find((h) => h.re.test(p)) : undefined;
    return s && hit ? { site: s.id, path: hit.path } : null;
  };
}
/** host names of the sites that have a webhook path, as a JSON list for the queries */
const hostList = (sites: readonly HookSite[]): string => JSON.stringify(sites.filter((s) => s.hooks?.length).flatMap((s) => s.domains));

function readCursor(d: DatabaseSync): { id: number; at: number } | null {
  const row = d.prepare('SELECT value FROM settings WHERE key = ?').get(CURSOR_KEY) as { value: string } | undefined;
  try {
    const c = JSON.parse(row?.value ?? '') as { id?: unknown; at?: unknown };
    return Number.isSafeInteger(c.id) && Number.isSafeInteger(c.at) ? { id: c.id as number, at: c.at as number } : null;
  } catch { return null; }
}

interface Seen { site: string; path: string; ip: string; cc: string | null; first: number; last: number }

/** records one sender; new = not seen for 90 days on a path that is past its learning time */
function note(d: DatabaseSync, s: Seen, now: number, quiet: boolean): void {
  const start = (d.prepare('SELECT MIN(first) AS t FROM hook_senders WHERE site = ? AND path = ?').get(s.site, s.path) as { t: number | null }).t;
  const row = d.prepare('SELECT last FROM hook_senders WHERE site = ? AND path = ? AND ip = ?').get(s.site, s.path, s.ip) as { last: number } | undefined;
  const isNew = !quiet && start !== null && s.first - start >= LEARN_MS && (!row || s.first - row.last > UNSEEN_MS);
  d.prepare(`INSERT INTO hook_senders(site, path, ip, cc, first, last, alerted) VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(site, path, ip) DO UPDATE SET cc = COALESCE(excluded.cc, cc), first = MIN(first, excluded.first), last = MAX(last, excluded.last),
      alerted = COALESCE(excluded.alerted, alerted)`).run(s.site, s.path, s.ip, s.cc, s.first, s.last, isNew ? now : null);
}

/** reads the requests stored since the last call; senders of sites and paths that are gone are forgotten */
export async function readHookSenders(d: DatabaseSync, sites: readonly HookSite[], own: readonly string[], now: number, chunk = 20000): Promise<void> {
  const keep = new Set(sites.flatMap((s) => (s.hooks ?? []).map((p) => `${s.id} ${p}`)));
  const gone = (d.prepare('SELECT DISTINCT site, path FROM hook_senders').all() as { site: string; path: string }[]).filter((r) => !keep.has(`${r.site} ${r.path}`));
  for (const r of gone) d.prepare('DELETE FROM hook_senders WHERE site = ? AND path = ?').run(r.site, r.path);

  const cur = readCursor(d);
  const quiet = !cur || now - cur.at > GAP_MS;
  const { lo, hi } = d.prepare('SELECT MIN(id) AS lo, MAX(id) AS hi FROM requests').get() as { lo: number | null; hi: number | null };
  const save = d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const match = matcher(sites), hosts = hostList(sites);
  const st = d.prepare(`SELECT ts, ip, cc, host, uri FROM requests WHERE id > ? AND id <= ? AND method = 'POST' AND status BETWEEN 200 AND 299
    AND host IN (SELECT value FROM json_each(?)) ORDER BY ts, id`);
  // a log that was emptied starts counting again
  let from = cur && cur.id <= (hi ?? 0) ? cur.id : 0;
  if (lo !== null) from = Math.max(from, lo - 1);
  while (keep.size && hi !== null && from < hi) {
    const to = Math.min(from + chunk, hi);
    const seen = new Map<string, Seen>();
    for (const r of st.all(from, to, hosts) as { ts: number; ip: string; cc: string | null; host: string; uri: string | null }[]) {
      const m = match(r.host, r.uri);
      if (!m || isPrivate(r.ip) || own.includes(r.ip)) continue;
      const ts = Math.min(r.ts, now), key = `${m.site} ${m.path} ${r.ip}`, s = seen.get(key);
      if (s) s.last = Math.max(s.last, ts);
      else seen.set(key, { ...m, ip: r.ip, cc: r.cc, first: ts, last: ts });
    }
    immediate(d, () => {
      for (const s of seen.values()) note(d, s, now, quiet);
      save.run(CURSOR_KEY, JSON.stringify({ id: to, at: to === hi ? now : cur?.at ?? 0 }));
    });
    from = to;
    if (from < hi) await new Promise((r) => setImmediate(r));
  }
  save.run(CURSOR_KEY, JSON.stringify({ id: Math.max(from, 0), at: now }));
}

/** one finding per site with every new sender since the last message (the engine sends at most one an hour; what comes
 *  meanwhile stays in the table and is in the next one), and the addresses that delivered before */
export function hookSenderFindings(d: DatabaseSync, sites: readonly HookSite[], now: number): Finding[] {
  const sent = d.prepare("SELECT last_sent AS t FROM alert_state WHERE key = 'hook_new_sender|' || ?");
  const open = d.prepare('SELECT ip, cc, path, last AS at FROM hook_senders WHERE site = ? AND alerted > ? ORDER BY alerted, path, ip');
  const known = d.prepare('SELECT ip FROM hook_senders WHERE site = ? AND (alerted IS NULL OR alerted <= ?) AND last > ? GROUP BY ip ORDER BY MAX(last) DESC LIMIT ?');
  const out: Finding[] = [];
  for (const s of sites) {
    if (!s.hooks?.length) continue;
    const since = (sent.get(s.id) as { t: number | null } | undefined)?.t ?? 0;
    const list = open.all(s.id, since) as { ip: string; cc: string | null; path: string; at: number }[];
    if (!list.length) continue;
    const fresh = new Set(list.map((r) => r.ip));
    const before = (known.all(s.id, since, now - UNSEEN_MS, KNOWN_MAX) as { ip: string }[]).map((r) => r.ip).filter((ip) => !fresh.has(ip));
    out.push({ event: 'hook_new_sender', subject: s.id, active: true,
      data: { site: s.domains[0] ?? s.id, count: list.length, list: JSON.stringify(list.slice(0, LIST_MAX)), known: before.join(',') } });
  }
  return out;
}

export const REFUSED_WHY = ['ban', 'threat', 'country', 'lockdown', 'agent', 'size', 'maintenance', 'limit', 'other'] as const;
export type RefusedWhy = (typeof REFUSED_WHY)[number];
interface Refused { ts: number; ip: string; method: string | null; uri: string | null; status: number; host: string; ban: number | null; geo: number | null; mode: number | null; uar: number | null; allow: string | null }
/** why the proxy refused it, in the order nginx checks; the maintenance page is logged with mode=0, so the current mode decides */
function why(r: Refused, mode: string): RefusedWhy {
  if (r.status === 413) return 'size';
  if (r.status === 503) return mode === 'maintenance' ? 'maintenance' : 'limit';
  const allow = r.allow ?? '';
  if (r.ban && !allow.includes('b')) return r.ban === 2 ? 'threat' : 'ban';
  if (r.geo === 0 && !allow.includes('g')) return 'country';
  if (r.mode === 444) return 'lockdown';
  return r.uar === 1 || r.uar === 3 ? 'agent' : 'other';
}

/** deliveries the proxy itself refused since `sinceTs` (requests.edge = 1), one finding per site with the most frequent case.
 *  nginx logs a request it answers with an error page as GET, so 413 and 503 count with that method as well; a real GET never
 *  gets that far (403). An application that does not answer is target_down, a wrong key its own 401. */
export function hookRefusedFindings(d: DatabaseSync, sites: readonly HookSite[], sinceTs: number, mode: string): Finding[] {
  if (!sites.some((s) => s.hooks?.length)) return [];
  const match = matcher(sites);
  const rows = d.prepare(`SELECT ts, ip, method, uri, status, host, ban, geo, mode, uar, allow FROM requests
    WHERE status IN (444, 413, 503) AND ts >= ? AND edge = 1 AND (method = 'POST' OR (method = 'GET' AND status <> 444))
      AND host IN (SELECT value FROM json_each(?))`).iterate(sinceTs - SLACK_MS, hostList(sites)) as unknown as Iterable<Refused>;
  const bySite = new Map<string, { count: number; groups: Map<string, { path: string; why: RefusedWhy; n: number; ip: string; at: number }> }>();
  for (const r of rows) {
    const m = match(r.host, r.uri);
    if (!m) continue;
    let s = bySite.get(m.site);
    if (!s) bySite.set(m.site, s = { count: 0, groups: new Map() });
    s.count++;
    const w = why(r, mode), key = `${w} ${m.path}`, g = s.groups.get(key);
    if (!g) s.groups.set(key, { path: m.path, why: w, n: 1, ip: r.ip, at: r.ts });
    else { g.n++; if (r.ts >= g.at) { g.at = r.ts; g.ip = r.ip; } }
  }
  return [...bySite].map(([id, s]) => {
    const top = [...s.groups.values()].sort((a, b) => b.n - a.n)[0];
    return { event: 'hook_refused', subject: id, active: true,
      data: { site: sites.find((x) => x.id === id)?.domains[0] ?? id, count: s.count, why: top.why, path: top.path, ip: top.ip, at: top.at } };
  });
}

export function pruneHookSenders(d: DatabaseSync, now: number): void {
  d.prepare('DELETE FROM hook_senders WHERE last < ?').run(now - FORGET_MS);
}
