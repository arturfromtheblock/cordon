// Ingest: reads new lines from the edge logs into the database every 2 seconds and cleans up daily.
import { db, get, run } from './db';
import { tailOnce } from './tail';
import { BENIGN_ERROR_PREFIX, isBenignError, parseAccess, parseError, parseF2b, parseModsec } from './parse';
import { country, updateGeoDb } from './geo';
import { FILES } from './paths';
import { seedAdmin } from './auth';
import { monitorSettings } from './settings-store';
import { pruneRollup, rollStep } from './rollup';
import { splitWatch } from './waf-watch';
import { wafLevel } from './waf-level';
import { agent } from './control';
import { signInSink, learnSignIns } from './signins';
import { pruneHookSenders } from './hook-senders';
import { clampCursors } from './forward-store';
import { capBytes, dbLimitBytes, DEFAULT_BUDGET_MS } from './db-cap';


type G = { __cordonIngest?: boolean; __cordonIngestStatus?: IngestStatus };
const g = globalThis as G;

export interface IngestStatus { lastRun: number | null; lastError: string | null; counts: Record<string, number> }
export function ingestStatus(): IngestStatus {
  return g.__cordonIngestStatus ?? { lastRun: null, lastError: null, counts: {} };
}

function ingestAccess(lines: string[]) {
  const st = db().prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua, uar, bot, edge) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const signIn = signInSink();
  for (const l of lines) {
    const e = parseAccess(l);
    if (!e) continue;
    const cc = country(e.ip);
    signIn(l, e, cc);
    st.run(e.ts, e.ip, cc, e.method, e.uri, e.proto, e.status, e.bytes, e.rt, e.geo, e.ban, e.mode, e.allow || null, e.host, e.ua, e.uar, e.bot, e.edge === null ? null : e.edge ? 1 : 0);
  }
}
function ingestError(lines: string[]) {
  const st = db().prepare('INSERT INTO nginx_errors(ts, level, msg, client, modsec) VALUES (?,?,?,?,?)');
  for (const l of lines) {
    const e = parseError(l);
    if (e && !isBenignError(e)) st.run(e.ts, e.level, e.msg, e.client, e.modsec ? 1 : 0);
  }
}
// the level the WAF blocks at, asked before every read (lib/waf-level.ts)
let askLevel: ReturnType<typeof wafLevel> | null = null;
let blockLevel: number | null = null;
function ingestModsec(lines: string[]) {
  const into = (table: 'waf' | 'waf_watch') => db().prepare(`INSERT INTO ${table}(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data, matched${table === 'waf' ? ', host' : ''}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?${table === 'waf' ? ',?' : ''})`);
  const waf = into('waf'), watch = into('waf_watch');
  for (const l of lines) {
    // what only the watch level noticed goes into its own table (lib/waf-watch.ts)
    const s = splitWatch(parseModsec(l), blockLevel);
    for (const [st, hits] of [[waf, s.waf], [watch, s.watch]] as const) for (const h of hits) st.run(h.ts, h.uniqueId, h.ip, country(h.ip), h.method, h.uri, h.httpCode, h.ruleId, h.msg, h.severity, h.data, h.matched, ...(st === waf ? [h.host] : []));
  }
}
function ingestF2b(lines: string[]) {
  const st = db().prepare('INSERT INTO f2b_events(ts, jail, action, ip, cc) VALUES (?,?,?,?,?)');
  for (const l of lines) {
    const e = parseF2b(l);
    if (e) st.run(e.ts, e.jail, e.action, e.ip, country(e.ip));
  }
}

const SOURCES: [string, string, (l: string[]) => void][] = [
  ['access', FILES.access, ingestAccess],
  ['error', FILES.error, ingestError],
  ['modsec', FILES.modsec, ingestModsec],
  ['f2b', FILES.f2b, ingestF2b],
];

// the row limits further down count rows, but a row carries text of any length: MAX_DB_MB (megabytes, default 4096,
// at least 256) bounds the bytes, checked after every read
const MAX_DB_BYTES = dbLimitBytes(process.env.MAX_DB_MB);

let busy = false;
async function tick() {
  if (busy) return;
  busy = true;
  const s = (g.__cordonIngestStatus ??= { lastRun: null, lastError: null, counts: {} });
  try {
    blockLevel = await (askLevel ??= wafLevel(db(), agent))(Date.now());
    const errors: string[] = [];
    const readStart = Date.now();
    for (const [name, file, fn] of SOURCES) {
      try {
        const n = await tailOnce(file, fn);
        s.counts[name] = (s.counts[name] ?? 0) + n;
      } catch (e) {
        errors.push(`${name}: ${(e as Error).message}`);
        console.error('[ingest]', errors[errors.length - 1]);
      }
    }
    // byte limit after every read (lib/db-cap.ts): a flood of long lines must not fill the host disk before the hourly cleanup
    // (deleting gets at least as long as reading took, so it keeps up; a large database is trimmed over several runs)
    try { if (capBytes(db(), MAX_DB_BYTES, { budgetMs: Math.max(DEFAULT_BUDGET_MS, Date.now() - readStart) })) clampCursors(db()); } catch (e) { errors.push(`size limit: ${(e as Error).message}`); console.error('[ingest]', errors[errors.length - 1]); }
    // only errors of the latest run – a source that recovered no longer shows an old error
    // hourly sums for the long ranges: a bounded piece per run, after the new lines are stored
    // (a failure only means long ranges read the request log again; it shows with the ingest errors)
    try { rollStep(db()); } catch (e) { errors.push(`hourly sums: ${(e as Error).message}`); console.error('[ingest]', errors[errors.length - 1]); }
    s.lastError = errors.length ? errors.join(' · ') : null;
    s.lastRun = Date.now();
  } finally {
    busy = false;
  }
}

// Besides the age limit there is a row limit: requests that nginx turns away before any rate limit (444) would
// otherwise let anyone on the internet grow the database for 30 days. Oldest rows go first.
const MAX_REQUEST_ROWS = Math.max(100000, Number(process.env.MAX_REQUEST_ROWS || 3000000));
const MAX_EVENT_ROWS = Math.max(50000, Number(process.env.MAX_EVENT_ROWS || 1000000));
function capRows(table: string, max: number) {
  const n = get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table}`)!.n;
  if (n <= max) return;
  const cut = get<{ ts: number }>(`SELECT ts FROM ${table} ORDER BY ts DESC LIMIT 1 OFFSET ?`, max);
  if (cut) run(`DELETE FROM ${table} WHERE ts <= ?`, cut.ts);
}
const EVENT_TABLES = ['waf', 'waf_watch', 'f2b_events', 'nginx_errors'];
function cleanup() {
  const now = Date.now();
  // retention: Settings › System › Monitor (defaults KEEP_REQUESTS_DAYS / KEEP_EVENTS_DAYS), read at each run
  const keep = monitorSettings();
  run('DELETE FROM requests WHERE ts < ?', now - keep.keepRequestsDays * 86400000);
  capRows('requests', MAX_REQUEST_ROWS);
  pruneRollup(db());
  for (const t of EVENT_TABLES) capRows(t, MAX_EVENT_ROWS);
  for (const t of EVENT_TABLES) run(`DELETE FROM ${t} WHERE ts < ?`, now - keep.keepEventsDays * 86400000);
  run('DELETE FROM audit WHERE ts < ?', now - 365 * 86400000);
  capRows('site_signins', MAX_EVENT_ROWS);
  run('DELETE FROM site_signins WHERE ts < ?', now - keep.keepEventsDays * 86400000);
  pruneHookSenders(db(), now);
  clampCursors(db()); // right after the deletes: log forwarding must not take new rows with old ids for sent ones
  run('DELETE FROM sessions WHERE expires_at < ?', now);
  run('DELETE FROM login_failures WHERE ts < ?', now - 86400000);
  run('DELETE FROM user_tokens WHERE COALESCE(used_at, expires_at) < ?', now - 7 * 86400000);
  db().exec('PRAGMA optimize;');
}

export function startIngest() {
  if (g.__cordonIngest) return;
  g.__cordonIngest = true;
  db();
  seedAdmin();
  // notices stored by older versions (now skipped while reading, see isBenignError)
  run("DELETE FROM nginx_errors WHERE level = 'warn' AND substr(msg, 1, ?) = ?", BENIGN_ERROR_PREFIX.length, BENIGN_ERROR_PREFIX);
  void updateGeoDb().finally(() => {
    learnSignIns();
    void tick();
    setInterval(() => void tick(), 2000).unref();
  });
  setInterval(() => void updateGeoDb(), 24 * 3600000).unref();
  setTimeout(cleanup, 60000).unref();
  setInterval(cleanup, 3600000).unref();
  console.log('[ingest] started');
}
