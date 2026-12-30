// Line parsers for the edge logs. Pure, no side effects – tested in test/parse.test.ts.
import { hideSecretValues } from './waf-redact.ts';

const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

/** "16/Oct/2026:14:52:08 +0200" → ms */
export function parseTimeLocal(s: string): number | null {
  const m = /^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(s);
  if (!m || MONTHS[m[2]] === undefined) return null;
  const utc = Date.UTC(+m[3], MONTHS[m[2]], +m[1], +m[4], +m[5], +m[6]);
  const off = (+m[8] * 60 + +m[9]) * 60000 * (m[7] === '+' ? 1 : -1);
  return utc - off;
}

/** local time (container TZ) "2026/10/16 14:47:19" or "2026-10-16 14:47:19,123" → ms */
export function parseLocalDateTime(date: string, time: string): number | null {
  const d = /^(\d{4})[/-](\d{2})[/-](\d{2})$/.exec(date);
  const t = /^(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?$/.exec(time);
  if (!d || !t) return null;
  const ms = t[4] ? +t[4].padEnd(3, '0') : 0;
  return new Date(+d[1], +d[2] - 1, +d[3], +t[1], +t[2], +t[3], ms).getTime();
}

export interface AccessEntry {
  ts: number; ip: string; method: string | null; uri: string | null; proto: string | null;
  status: number; bytes: number; rt: number | null; geo: number | null; ban: number | null; mode: number | null; allow: string;
  host: string | null; ua: string | null;
  /** user-agent rule of the site that applied: 0 none, 1 blocked (the request got 444), 2 sent to the bot check,
   *  3 on Cordon's own list of attack tools (444, banned at once);
   *  null for lines without the field (default servers, lines written before v0.14.0) */
  uar: number | null;
  /** bot check: c check page shown, d refused without page, p passed, f forged solution; null for none or no field */
  bot: string | null;
  /** the proxy answered itself, the application never saw the request (up="-"); null for lines without the field */
  edge: boolean | null;
}

// $remote_addr - [$time_local] "$request_method $request_uri $server_protocol" $status $body_bytes_sent
//   rt=$request_time geo=$geo_ok ban=$cordon_banned [mode=$cordon_lock] [allow=$cordon_allow] host="$host" ua="$http_user_agent" [up="$upstream_status"] [login=0|1] [uar=0|1|2|3 bot=-|c|d|p|f] [xs=0|1]
//   (login= only on a site's login paths: 1 = the application refused a sign-in, see fail2ban/filter.d/cordon-auth.conf;
//   uar= and bot= only together, on lines of a site, always last – they are read at the line end after the quoted
//   fields, so the same text inside a path or a User-Agent is never taken for them; xs= – the cross-site mark that
//   only Fail2Ban uses (jails *-xs) – follows them on lines of newer site files)
/** allow= of an access line: only the known flags, each at most once and in the fixed order nginx writes them
 *  (f r b g); anything else counts as "no exemption". The ingest stores exactly this value in requests.allow. */
export function allowFlags(v: string | undefined): string {
  return v && /^f?r?b?g?$/.test(v) ? v : '';
}
const ACCESS_RE = /^(\S+) - \S* ?\[([^\]]+)\] "(.*?)" (\d{3}) (\d+) rt=(\S+) geo=(\S*) ban=(\S*)(?: mode=(\S*))?(?: allow=(\S*))? host="((?:[^"\\]|\\.)*)" ua="((?:[^"\\]|\\.)*)"(?: up="([^"]*)")?(?: login=[01])?(?: uar=([0-3]) bot=([-cdpf])(?: xs=[01])?)?\s*$/;

const num = (s: string | undefined) => (s === undefined || s === '' || s === '-' ? null : Number.isFinite(+s) ? +s : null);
const unesc = (s: string) => s.replace(/\\x([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\"/g, '"').replace(/\\\\/g, '\\');

export function parseAccess(line: string): AccessEntry | null {
  const m = ACCESS_RE.exec(line);
  if (!m) return null;
  const ts = parseTimeLocal(m[2]);
  if (ts === null) return null;
  const req = m[3];
  let method: string | null = null, uri: string | null = null, proto: string | null = null;
  if (req !== '- - -') {
    const parts = req.split(' ');
    if (parts.length >= 3) { method = parts[0]; proto = parts[parts.length - 1]; uri = parts.slice(1, -1).join(' '); }
    else uri = req;
  }
  return {
    ts, ip: m[1], method, uri: uri ? unesc(uri).slice(0, 2000) : null, proto,
    status: +m[4], bytes: +m[5], rt: num(m[6]), geo: num(m[7]), ban: num(m[8]), mode: num(m[9]),
    allow: allowFlags(m[10]),
    host: m[11] && m[11] !== '-' ? unesc(m[11]).slice(0, 255) : null,
    ua: m[12] && m[12] !== '-' ? unesc(m[12]).slice(0, 500) : null,
    uar: m[14] === undefined ? null : +m[14],
    bot: m[15] === undefined || m[15] === '-' ? null : m[15],
    edge: m[13] === undefined ? null : m[13] === '-',
  };
}

/** login= of an access line (only on a site's login paths; 1 = the application refused the sign-in), else null. Read at the line
 *  end behind the quoted fields, where nothing a client sends can stand (nginx writes a quote inside a field as \\x22). */
export function loginMark(line: string): 0 | 1 | null {
  const m = /" up="[^"]*" login=([01])(?: uar=\d bot=\S(?: xs=[01])?)?\s*$/.exec(line);
  return m ? (m[1] === '1' ? 1 : 0) : null;
}

export interface ErrorEntry { ts: number; level: string; msg: string; client: string | null; modsec: boolean }
// 2026/10/16 14:47:19 [error] 32#32: *1234 connect() failed (111: Connection refused) …, client: 1.2.3.4, server: …
const ERROR_RE = /^(\d{4}\/\d{2}\/\d{2}) (\d{2}:\d{2}:\d{2}) \[(\w+)\] \d+#\d+: (?:\*\d+ )?(.*)$/;
// ModSecurity's nginx connector writes "[client 1.2.3.4] ModSecurity: …" (older builds: "ModSecurity: …" directly)
const MODSEC_RE = /^(?:\[client [^\]]{1,64}\] )?ModSecurity: /;
export const isModsecMsg = (msg: string) => MODSEC_RE.test(msg);
export function parseError(line: string): ErrorEntry | null {
  const m = ERROR_RE.exec(line);
  if (!m) return null;
  const ts = parseLocalDateTime(m[1], m[2]);
  if (ts === null) return null;
  const msg = m[4];
  const client = /client: ([0-9a-fA-F.:]+)/.exec(msg)?.[1] ?? null;
  return { ts, level: m[3], msg: msg.slice(0, 2000), client, modsec: isModsecMsg(msg) };
}

/** Notices that are expected and say nothing about a problem – not stored, so they do not hide real errors.
 *  "client request body is buffered to a temporary file": a request body larger than the memory buffer (uploads,
 *  POS batches) – nginx handles it normally. */
export const BENIGN_ERROR_PREFIX = 'a client request body is buffered to a temporary file';
export function isBenignError(e: { level: string; msg: string }): boolean {
  return e.level === 'warn' && e.msg.startsWith(BENIGN_ERROR_PREFIX);
}

export interface F2bEntry { ts: number; jail: string; action: 'ban' | 'unban' | 'found' | 'restore'; ip: string }
// 2026-10-15 14:52:08,123 fail2ban.actions        [1]: NOTICE  [cordon-probe] Ban 203.0.113.42
const F2B_RE = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2},\d{3}) fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+\[([^\]]+)\] (Restore Ban|Ban|Unban|Found) (\S+)/;
export function parseF2b(line: string): F2bEntry | null {
  const m = F2B_RE.exec(line);
  if (!m) return null;
  const ts = parseLocalDateTime(m[1], m[2]);
  if (ts === null) return null;
  const a = m[4] === 'Restore Ban' ? 'restore' : (m[4].toLowerCase() as F2bEntry['action']);
  return { ts, jail: m[3], action: a, ip: m[5] };
}

export interface WafHit {
  ts: number; uniqueId: string | null; ip: string; method: string | null; uri: string | null; httpCode: number | null;
  ruleId: string; msg: string | null; severity: string | null; data: string | null; matched: string | null;
  /** rule level (tag "paranoia-level/N" of the Core Rule Set), null for other rules */
  level: number | null;
  /** host name of the request as nginx chose the site by it; null in lines of a ModSecurity that does not write it */
  host: string | null;
}

const STAMP_RE = /^\w{3} (\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/;
function parseStamp(s: unknown): number | null {
  if (typeof s !== 'string') return null;
  const m = STAMP_RE.exec(s.trim());
  if (m && MONTHS[m[1]] !== undefined) return new Date(+m[6], MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]).getTime();
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : t;
}

type Json = Record<string, unknown>;
const str = (v: unknown, max = 1000) => (typeof v === 'string' && v !== '' ? v.slice(0, max) : null);

function levelTag(tags: unknown): number | null {
  for (const x of Array.isArray(tags) ? tags : []) { const m = /^paranoia-level\/([1-4])$/.exec(String(x)); if (m) return Number(m[1]); }
  return null;
}

/** One line of the ModSecurity audit log (JSON) → one hit per rule */
export function parseModsec(line: string): WafHit[] {
  let j: Json;
  try { j = JSON.parse(line) as Json; } catch { return []; }
  const t = (j.transaction ?? {}) as Json;
  const req = (t.request ?? {}) as Json;
  const resp = (t.response ?? {}) as Json;
  const ip = str(t.client_ip, 64);
  const ts = parseStamp(t.time_stamp);
  if (!ip || ts === null) return [];
  const msgs = Array.isArray(t.messages) ? (t.messages as Json[]) : [];
  const out: WafHit[] = [];
  for (const m of msgs) {
    const d = (m.details ?? {}) as Json;
    const ruleId = str(d.ruleId, 20);
    if (!ruleId) continue;
    // before cutting: a value cut in half could lose the variable name that says it is a secret
    const { data, matched } = hideSecretValues(str(d.data, 100_000), str(d.match, 100_000));
    out.push({
      ts, uniqueId: str(t.unique_id, 64), ip, method: str(req.method, 16), uri: str(req.uri, 2000),
      // 460: what a decoy name ends with inside nginx (monitor/control/sites.mjs), the client gets a 403
      httpCode: typeof resp.http_code === 'number' ? (resp.http_code === 460 ? 403 : resp.http_code) : null,
      ruleId, msg: str(m.message, 500), severity: str(d.severity, 16), data: str(data, 1000), matched: str(matched, 1000), level: levelTag(d.tags),
      host: str(req.hostname, 255)?.toLowerCase() ?? null,
    });
  }
  return out;
}

/** Summary rules (anomaly scores) – not counted as an attack type of their own */
export const SUMMARY_RULES = new Set(['949110', '959100', '980130', '980140', '980170', '980145']);
