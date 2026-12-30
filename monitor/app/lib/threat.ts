// Threat lists: public block lists (plain text, one IP/network per line) downloaded on a schedule.
// The monitor downloads and cleans them (private ranges, overly broad networks and exceptions removed),
// writes DATA_DIR/threat/threat.conf and asks the control agent to install it as the nginx block list threat.conf.
// nginx answers every listed address with 444, logged as ban=2.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { all, get, run, setting, setSetting, DATA_DIR } from './db';
import { coverageProblem, parseList, parseNet, overlaps, type Net } from './cidr';
import { downloadList } from './threat-download.ts';
import { agent } from './control';
import { KeyedError } from './messages';

export const THREAT_DIR = path.join(DATA_DIR, 'threat');
const LIST_DIR = path.join(THREAT_DIR, 'lists');
export const THREAT_FILE = path.join(THREAT_DIR, 'threat.conf');
export const MAX_ENTRIES = 300000;    // all lists together
const TIMEOUT_MS = 45000;
export const INTERVALS = [1, 2, 4, 6, 12, 24, 48, 168];

export interface ThreatList {
  id: number; name: string; url: string; interval_h: number; enabled: number; created_at: number;
  last_run: number | null; last_ok: number | null; last_error: string | null; entries: number; skipped: number;
}
export { PRESETS, type PresetId } from './threat-presets.ts';

export function listThreatLists(): ThreatList[] {
  return all<ThreatList>('SELECT id, name, url, interval_h, enabled, created_at, last_run, last_ok, last_error, entries, skipped FROM threat_lists ORDER BY name')
    .map((r) => ({ ...r }));
}

// ── Validation ────────────────────────────────────────────────
export { checkUrl } from './threat-download.ts';

export function readExceptions(): { text: string; nets: Net[] } {
  const text = setting('threat_exceptions') ?? '';
  const nets = text.split(/\r?\n/).map((l) => l.replace(/#.*$/, '').trim()).filter(Boolean).map(parseNet).filter((n): n is Net => !!n);
  return { text, nets };
}
export function checkExceptions(text: string): string {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  if (lines.length > 500) throw new KeyedError('err.threat.maxExceptions', { max: 500 });
  for (const l of lines) if (!parseNet(l.replace(/#.*$/, '').trim())) throw new KeyedError('err.threat.notNet', { line: l.slice(0, 60) });
  return text.trim().slice(0, 30000);
}

// ── Download (lib/threat-download.ts: every hop resolved once, checked and pinned to the checked address) ──
const download = (l: { url: string; etag: string | null; last_modified: string | null }) => downloadList(l, AbortSignal.timeout(TIMEOUT_MS));

const cacheFile = (id: number) => path.join(LIST_DIR, `${id}.txt`);

/** Downloads one list and stores its cleaned entries; does not install anything */
export async function refreshList(id: number): Promise<{ ok: boolean; error?: string; entries?: number }> {
  const l = get<ThreatList & { etag: string | null; last_modified: string | null }>('SELECT * FROM threat_lists WHERE id = ?', id);
  if (!l) return { ok: false, error: 'List not found' };
  const now = Date.now();
  try {
    const hasCache = fs.existsSync(cacheFile(id));
    const r = await download(hasCache ? l : { ...l, etag: null, last_modified: null });
    if (r.notModified) {
      run('UPDATE threat_lists SET last_run = ?, last_ok = ?, last_error = NULL WHERE id = ?', now, now, id);
      return { ok: true, entries: l.entries };
    }
    const p = parseList(r.text, [], MAX_ENTRIES);
    if (!p.nets.length) throw new Error(`No usable entries (${p.invalid} unreadable, ${p.reserved} private, ${p.tooBroad} too broad)`);
    if (p.nets.length > MAX_ENTRIES) throw new Error(`More than ${MAX_ENTRIES} entries`);
    const broad = coverageProblem(p.nets);
    if (broad) throw new Error(`Rejected: the list ${broad}`);
    fs.mkdirSync(LIST_DIR, { recursive: true });
    const tmp = `${cacheFile(id)}.tmp`;
    fs.writeFileSync(tmp, p.nets.map((n) => n.text).join('\n') + '\n');
    fs.renameSync(tmp, cacheFile(id));
    run('UPDATE threat_lists SET last_run = ?, last_ok = ?, last_error = NULL, entries = ?, skipped = ?, etag = ?, last_modified = ? WHERE id = ?',
      now, now, p.nets.length, p.invalid + p.reserved + p.tooBroad, r.etag, r.lastModified, id);
    return { ok: true, entries: p.nets.length };
  } catch (e) {
    const msg = (e as Error).name === 'TimeoutError' ? 'Download timed out' : (e as Error).message;
    run('UPDATE threat_lists SET last_run = ?, last_error = ? WHERE id = ?', now, msg.slice(0, 300), id);
    return { ok: false, error: msg };
  }
}

/** names of the lists that contain an address – every downloaded list, also a paused one, before exceptions */
export function threatListsWith(ip: string): string[] {
  const a = parseNet(ip);
  if (!a) return [];
  return listThreatLists().filter((l) => {
    let text = '';
    try { text = fs.readFileSync(cacheFile(l.id), 'utf8'); } catch { return false; }
    return text.split('\n').some((x) => { const n = x ? parseNet(x) : null; return !!n && overlaps(n, a); });
  }).map((l) => l.name);
}

export function removeListCache(id: number) {
  try { fs.rmSync(cacheFile(id), { force: true }); } catch {}
}

// ── Compile + install ─────────────────────────────────────────
export interface ApplyState { count: number; at: number | null; error: string | null; excepted: number; truncated: number }
export function applyState(): ApplyState {
  const j = setting('threat_state');
  try { return j ? JSON.parse(j) : { count: 0, at: null, error: null, excepted: 0, truncated: 0 }; } catch { return { count: 0, at: null, error: null, excepted: 0, truncated: 0 }; }
}

/** Builds threat.conf from all enabled lists and installs it through the control agent when it changed.
 *  Runs one at a time: the scheduler and the dashboard ("update now") would otherwise overwrite each other's file
 *  and the agent would reject one of them with "checksum does not match". */
// kept on globalThis: the scheduler (instrumentation.ts) and the API routes load separate copies of this module
export function compileAndApply(force = false): Promise<ApplyState> {
  const ga = globalThis as { __cordonThreatApply?: Promise<unknown> };
  const prev = ga.__cordonThreatApply ?? Promise.resolve();
  const next = prev.then(() => doCompileAndApply(force), () => doCompileAndApply(force));
  ga.__cordonThreatApply = next.catch(() => undefined);
  return next;
}
async function doCompileAndApply(force: boolean): Promise<ApplyState> {
  const ex = readExceptions().nets;
  const seen = new Set<string>();
  let excepted = 0, truncated = 0;
  const lines: string[] = [];
  const nets: Net[] = [];
  for (const l of all<{ id: number }>('SELECT id FROM threat_lists WHERE enabled = 1 ORDER BY id')) {
    let text = '';
    try { text = fs.readFileSync(cacheFile(l.id), 'utf8'); } catch { continue; }
    for (const t of text.split('\n')) {
      if (!t || seen.has(t)) continue;
      const n = parseNet(t);
      if (!n) continue;
      if (ex.length && ex.some((x) => overlaps(x, n))) { excepted++; continue; }
      if (lines.length >= MAX_ENTRIES) { truncated++; continue; }
      seen.add(t);
      nets.push(n);
      lines.push(`${n.text} 2;`);
    }
  }
  const broad = coverageProblem(nets);
  if (broad) {
    const st = { ...applyState(), error: `Not installed: all lists together ${broad}. Pause or remove a list.` };
    setSetting('threat_state', JSON.stringify(st));
    return st;
  }
  const body = `# Threat lists - generated by Cordon, do not edit (${lines.length} entries)\n${lines.join('\n')}${lines.length ? '\n' : ''}`;
  const sha = crypto.createHash('sha256').update(body).digest('hex');
  const prev = applyState();
  if (!force && sha === setting('threat_sha') && !prev.error) return prev;
  fs.mkdirSync(THREAT_DIR, { recursive: true });
  fs.writeFileSync(`${THREAT_FILE}.tmp`, body);
  fs.renameSync(`${THREAT_FILE}.tmp`, THREAT_FILE);
  const r = await agent<{ ok?: boolean; count?: number }>('POST', '/threat/apply', { sha256: sha, by: 'threat lists' }, 120000);
  const state: ApplyState = r.ok
    ? { count: lines.length, at: Date.now(), error: null, excepted, truncated }
    : { ...prev, error: r.data.error ?? `control agent error ${r.status}`, excepted, truncated };
  if (r.ok) setSetting('threat_sha', sha);
  setSetting('threat_state', JSON.stringify(state));
  return state;
}

// ── Scheduler ─────────────────────────────────────────────────
type G = { __cordonThreat?: { timer: NodeJS.Timeout; busy: boolean } };
const g = globalThis as G;

export async function tick(): Promise<void> {
  if (!g.__cordonThreat || g.__cordonThreat.busy) return;
  g.__cordonThreat.busy = true;
  try {
    const now = Date.now();
    const due = all<{ id: number; interval_h: number; last_run: number | null; last_error: string | null }>(
      'SELECT id, interval_h, last_run, last_error FROM threat_lists WHERE enabled = 1')
      // failed downloads are retried after 30 minutes at the latest
      .filter((l) => !l.last_run || now - l.last_run >= (l.last_error ? Math.min(l.interval_h * 3600000, 1800000) : l.interval_h * 3600000));
    for (const l of due) await refreshList(l.id);
    const st = applyState();
    if (due.length || st.error) await compileAndApply();
  } catch (e) {
    console.error('[threat]', (e as Error).message);
  } finally {
    g.__cordonThreat.busy = false;
  }
}

export function startThreatLists() {
  if (g.__cordonThreat) return;
  g.__cordonThreat = { busy: false, timer: setInterval(() => void tick(), 60000) };
  g.__cordonThreat.timer.unref?.();
  setTimeout(() => void tick(), 20000).unref?.();
}

/** Runs a manual update now (one list or all), then installs */
export async function refreshNow(id?: number) {
  const ids = id ? [id] : all<{ id: number }>('SELECT id FROM threat_lists WHERE enabled = 1').map((x) => x.id);
  const results = [];
  for (const i of ids) results.push(await refreshList(i));
  const state = await compileAndApply();
  return { results, state };
}
