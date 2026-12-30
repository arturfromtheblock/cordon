// Abuse report: plain text for an e-mail to the network owner's abuse contact (abuse@…).
// Pure functions without database access – data comes from lib/abuse.ts, tested in test/abuse.test.ts.
// All times in UTC, as abuse desks expect. The text is deliberately NOT translated (no t(), English number format): it goes to
// the abuse desk of a foreign network, whatever language the dashboard is shown in. Only the dialog around it is translated.
import { secretField } from './waf-redact.ts';

export interface AbuseRequest { ts: number; method: string | null; uri: string | null; status: number; ua: string | null; host?: string | null }
export interface AbuseWafHit {
  ts: number; unique_id: string | null; method: string | null; uri: string | null; http_code: number | null;
  rule_id: string; msg: string | null; data: string | null; matched: string | null; host?: string | null;
}
export interface AbuseBan { ts: number; jail: string }
export interface AbuseContact { emails: string[]; network: string | null; org: string | null; source: string | null }

export interface AbuseData {
  ip: string;
  country: string | null;
  /** our own names and addresses the requests were sent to, not the foreign names a scanner puts into the Host header */
  hosts: string[];
  first: number | null;
  last: number | null;
  total: number;
  rejected: number;
  statuses: { status: number; n: number }[];
  paths: { uri: string; n: number }[];
  uas: string[];
  waf: AbuseWafHit[];
  wafTotal: number;
  bans: AbuseBan[];
  manualBan: boolean;
  requests: AbuseRequest[];
  contact: AbuseContact | null;
  /** when the report was made */
  created?: number;
  /** host name the address resolves to (PTR record) */
  rdns?: string | null;
  methods?: { method: string; n: number }[];
  /** requests per day (UTC), newest first */
  days?: { day: string; n: number; stopped: number }[];
  /** requests per hour, oldest first: for the charts of the report */
  hours?: { ts: number; n: number; stopped: number }[];
  /** requests rejected or blocked in the period, counted like `days` */
  stopped?: number;
  /** requests refused by the rate limit (429) */
  limited?: number;
  /** WAF hits per rule, over the whole period */
  rules?: { rule_id: string; n: number }[];
  /** names of public block lists that contain the address */
  lists?: string[];
}

export const utc = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19);

/** single line, no control characters, limited length – the text goes into an e-mail */
export const clean = (s: string | null | undefined, max = 200) =>
  (s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

const decode = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
/** single words that carry a secret in an address, besides the field names of lib/waf-redact.ts */
const EXTRA = /(?:^|[^a-z])(?:key|code|sig|signature|state|ticket|samlresponse|samlrequest|assertion|session)(?:$|[^a-z])/i;
/** a part of the path that looks like a random token: /reset/3f9c… */
const PATH_TOKEN = /(?<=\/)[\w.-]{24,}(?=[/?#;]|$)/g;
/** Values that look like a password, key or token (sign-in links, API keys of the own application) are not sent to strangers.
 *  In doubt masked. Works piece by piece, so the time grows with the length of the text only (addresses are hostile input). */
export function maskSecrets(s: string): string {
  return s.split(/([?&;#\s])/).map((part) => {
    const eq = part.indexOf('=');
    if (eq <= 0 || eq === part.length - 1) return part;
    const name = decode(part.slice(0, eq)), value = part.slice(eq + 1);
    if (name.length > 300 || secretField(name) || EXTRA.test(name)) return `${part.slice(0, eq)}=***`;
    // an address inside the value: next=/x%3Ftoken%3Dabc
    if (/%3d/i.test(value)) { const inner = decode(value); if (inner !== value && maskSecrets(inner) !== inner) return `${part.slice(0, eq)}=***`; }
    return part;
  }).join('').replace(PATH_TOKEN, (x) => (/\d/.test(x) && (/[a-z0-9]{20,}/i.test(x) || /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(x)) ? '***' : x));
}
/** a logged path or match for the text: one line, secrets masked before it is cut */
export const line = (s: string | null | undefined, max: number) => clean(maskSecrets(s ?? ''), max);

/** the request of a log line: method, host (if given) and path. Without method and path nginx got no request it could read,
 *  usually a TLS connection that names no domain, as address scanners open it. */
export function requestText(r: Pick<AbuseRequest, 'method' | 'uri' | 'host'>, max: number, withHost: boolean): string {
  if (!r.method && !r.uri) return 'no valid HTTP request';
  const host = withHost && r.host && r.host !== '_' ? clean(r.host, 253) : '';
  return `${clean(r.method, 10) || '-'} ${host}${line(r.uri, max) || '-'}`;
}

/** kinds of attack by the rule families of the OWASP Core Rule Set */
export const KINDS = {
  913: 'scanner detection', 920: 'malformed HTTP requests', 921: 'HTTP protocol attack', 922: 'multipart attack', 930: 'access to protected files / path traversal', 931: 'remote file inclusion',
  932: 'remote command execution', 933: 'PHP code injection', 934: 'code injection', 941: 'cross-site scripting (XSS)', 942: 'SQL injection', 943: 'session fixation', 944: 'Java / Log4j attack',
} as const;
export type AttackFamily = keyof typeof KINDS;
export function attackFamilies(rules: { rule_id: string; n: number }[]): { family: AttackFamily; n: number }[] {
  const by = new Map<AttackFamily, number>();
  for (const r of rules) {
    const k = Number(r.rule_id.slice(0, 3)) as AttackFamily;
    if (r.rule_id.length === 6 && Object.hasOwn(KINDS, k)) by.set(k, (by.get(k) ?? 0) + r.n);
  }
  return [...by].map(([family, n]) => ({ family, n })).sort((a, b) => b.n - a.n || KINDS[a.family].localeCompare(KINDS[b.family]));
}
export const attackKinds = (rules: { rule_id: string; n: number }[]) => attackFamilies(rules).map((x) => ({ kind: KINDS[x.family] as string, n: x.n }));

const plural = (n: number, one: string, many: string) => `${n.toLocaleString('en-GB')} ${n === 1 ? one : many}`;

/** WAF hits per request (one request can match several rules), newest request first */
export function groupWaf(hits: AbuseWafHit[]): { ts: number; method: string | null; uri: string | null; code: number | null; hits: AbuseWafHit[] }[] {
  const by = new Map<string, { ts: number; method: string | null; uri: string | null; code: number | null; hits: AbuseWafHit[] }>();
  for (const h of hits) {
    const k = h.unique_id || `${h.ts}|${h.method}|${h.uri}`;
    const e = by.get(k) ?? { ts: h.ts, method: h.method, uri: h.uri, code: h.http_code, hits: [] };
    e.ts = Math.min(e.ts, h.ts);
    if (!e.code && h.http_code) e.code = h.http_code;
    if (!e.hits.some((x) => x.rule_id === h.rule_id)) e.hits.push(h);
    by.set(k, e);
  }
  return [...by.values()].sort((a, b) => b.ts - a.ts);
}

export function abuseSubject(d: Pick<AbuseData, 'ip' | 'hosts'>): string {
  return `Abuse report: malicious requests from ${d.ip}${d.hosts[0] ? ` to ${d.hosts[0]}` : ''}`;
}

export function abuseText(d: AbuseData, opts: { maxRequests?: number; maxWafRequests?: number } = {}): string {
  const maxReq = opts.maxRequests ?? 100;
  const maxWafReq = opts.maxWafRequests ?? 500;
  const L: string[] = [];
  L.push('Hello,', '');
  L.push(`we are reporting malicious traffic from an IP address in your network to our server.`);
  L.push(`Please investigate the source (for example a compromised host or a customer running automated scans)`);
  L.push(`and take appropriate action.`, '');

  L.push('Details');
  L.push(`  Source IP:     ${d.ip}`);
  if (d.rdns) L.push(`  Reverse DNS:   ${clean(d.rdns, 253)}`);
  if (d.country) L.push(`  Country:       ${d.country}`);
  if (d.contact?.network || d.contact?.org) L.push(`  Network:       ${[d.contact.network, d.contact.org].filter(Boolean).join(' – ')}`);
  if (d.hosts.length) L.push(`  Target:        ${d.hosts.slice(0, 10).map((h) => clean(h, 253)).join(', ')}`);
  L.push('  Service:       web server (HTTP/HTTPS over TCP)');
  if (d.first && d.last) L.push(`  Period (UTC):  ${utc(d.first)} – ${utc(d.last)}`);
  L.push(`  Time zone:     all times below are UTC`);
  if (d.created) L.push(`  Report made:   ${utc(d.created)}`);
  L.push('');

  L.push('Summary');
  const wafReqs = groupWaf(d.waf);
  // rejected by the proxy (444/429) plus requests the WAF blocked (403)
  const stopped = d.stopped ?? Math.min(d.total || Infinity, d.rejected + wafReqs.filter((r) => r.code === 403).length);
  L.push(`  - ${plural(d.total, 'request', 'requests')} in total, ${d.total && stopped >= d.total ? 'all rejected or blocked' : `${stopped.toLocaleString('en-GB')} rejected or blocked`}`);
  const probes = d.paths.filter((p) => p.uri && p.uri !== '/');
  if (probes.length) L.push(`  - requests for files and paths that do not exist on our server, e.g. ${probes.slice(0, 5).map((p) => line(p.uri, 60)).join(', ')}`);
  if (d.wafTotal) {
    const kinds = [...new Set(d.waf.map((w) => clean(w.msg, 80)).filter(Boolean))].slice(0, 4);
    const blocked = wafReqs.filter((r) => r.code === 403).length;
    L.push(`  - ${plural(d.wafTotal, 'detection', 'detections')} by our web application firewall in ${plural(wafReqs.length, 'request', 'requests')}${blocked ? ` (${blocked.toLocaleString('en-GB')} blocked)` : ''}${kinds.length ? `: ${kinds.join('; ')}` : ''}`);
  }
  const kinds = attackKinds(d.rules ?? []);
  if (kinds.length) L.push(`  - types of attack: ${kinds.slice(0, 8).map((k) => `${k.kind} (${k.n.toLocaleString('en-GB')})`).join(', ')}`);
  if (d.limited) L.push(`  - ${plural(d.limited, 'request', 'requests')} above our rate limit (429)`);
  if (d.bans.length) {
    const jails = [...new Set(d.bans.map((b) => b.jail))].join(', ');
    L.push(`  - automatically blocked ${d.bans.length === 1 ? 'once' : `${d.bans.length.toLocaleString('en-GB')} times`} by our intrusion prevention (${jails})`);
  }
  if (d.manualBan) L.push(`  - the address is now blocked permanently on our side`);
  if (d.lists?.length) L.push(`  - the address is on ${d.lists.length === 1 ? 'a public block list' : 'public block lists'}: ${d.lists.map((x) => clean(x, 80)).join(', ')}`);
  if (d.methods?.length) L.push(`  - HTTP methods: ${d.methods.slice(0, 10).map((m) => `${clean(m.method, 20)} × ${m.n.toLocaleString('en-GB')}`).join(', ')}`);
  if (d.statuses.length) L.push(`  - HTTP responses: ${d.statuses.map((s) => `${s.status} × ${s.n.toLocaleString('en-GB')}`).join(', ')}`);
  if (d.uas.length) L.push(`  - user agent${d.uas.length > 1 ? 's' : ''}: ${d.uas.slice(0, 5).map((u) => `"${clean(u, 120)}"`).join(', ')}`);
  L.push('');

  if (d.days && d.days.length > 1) {
    const shown = d.days.slice(0, 31);
    L.push(`Activity per day (UTC${shown.length < d.days.length ? `, newest ${shown.length} of ${d.days.length} days` : ''})`);
    for (const x of shown) L.push(`  ${x.day}  ${plural(x.n, 'request', 'requests')}, ${x.stopped.toLocaleString('en-GB')} rejected or blocked`);
    L.push('');
  }

  if (d.paths.length > 1) {
    const shown = d.paths.slice(0, 25);
    L.push('Most requested paths');
    for (const p of shown) L.push(`  ${String(p.n).padStart(6)} ×  ${line(p.uri, 160)}`);
    L.push('');
  }

  if (wafReqs.length) {
    const shown = wafReqs.slice(0, maxWafReq);
    L.push(`Web application firewall reports (UTC, ${shown.length < wafReqs.length ? `newest ${shown.length} of ${wafReqs.length} requests` : `all ${plural(wafReqs.length, 'request', 'requests')}`}, OWASP Core Rule Set)`);
    for (const r of shown) {
      L.push(`  ${utc(r.ts)}  ${clean(r.method, 10) || '-'} ${line(r.uri, 160) || '-'}${r.code ? `  → ${r.code}${r.code === 403 ? ' blocked' : ''}` : ''}`);
      for (const h of r.hits) {
        L.push(`      rule ${clean(h.rule_id, 12)}: ${clean(h.msg, 140) || '-'}`);
        const m = line(h.data, 220) || line(h.matched, 220);
        if (m) L.push(`        ${m}`);
      }
    }
    L.push('');
  }

  if (d.requests.length) {
    L.push(`Log excerpt (UTC${d.total > maxReq ? `, newest ${Math.min(maxReq, d.requests.length)} of ${d.total} requests` : ''})`);
    // user agent per line only if the address used several (otherwise it is in the summary)
    const perLineUa = d.uas.length > 1;
    const perLineHost = d.hosts.length > 1 || d.requests.some((r) => r.host && r.host !== '_' && !d.hosts.includes(r.host));
    for (const r of d.requests.slice(0, maxReq))
      L.push(`  ${utc(r.ts)}  ${requestText(r, 140, perLineHost)}  ${r.status}${perLineUa && r.ua ? `  "${clean(r.ua, 160)}"` : ''}`);
    L.push('');
  }

  L.push('Thank you for your help.', '', 'Kind regards');
  return L.join('\n');
}

/** the evidence file: one row per request and per WAF hit, newest first, for a tool or a spreadsheet at the abuse desk */
export function evidenceRows(ip: string, requests: AbuseRequest[], waf: AbuseWafHit[]): (string | number | null)[][] {
  const rows = [
    ...requests.map((r) => ({ ts: r.ts, row: ['request', r.method, r.host ?? null, line(r.uri, 2000), r.status, clean(r.ua, 500), null, null] })),
    ...waf.map((w) => ({ ts: w.ts, row: ['firewall', w.method, w.host ?? null, line(w.uri, 2000), w.http_code, null, w.rule_id, [clean(w.msg, 300), line(w.data, 500)].filter(Boolean).join(': ')] })),
  ].sort((a, b) => b.ts - a.ts);
  return [EVIDENCE_HEAD, ...rows.map((x) => [utc(x.ts), ip, ...x.row] as (string | number | null)[])];
}
export const EVIDENCE_HEAD = ['time_utc', 'source_ip', 'type', 'method', 'host', 'path', 'status', 'user_agent', 'waf_rule', 'waf_match'];
