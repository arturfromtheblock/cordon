// Abuse report: plain text for an e-mail to the network owner's abuse contact (abuse@…).
// Pure functions without database access – data comes from lib/abuse.ts, tested in test/abuse.test.ts.
// All times in UTC, as abuse desks expect. The text is deliberately NOT translated (no t(), English number format): it goes to
// the abuse desk of a foreign network, whatever language the dashboard is shown in. Only the dialog around it is translated.

export interface AbuseRequest { ts: number; method: string | null; uri: string | null; status: number; ua: string | null }
export interface AbuseWafHit {
  ts: number; unique_id: string | null; method: string | null; uri: string | null; http_code: number | null;
  rule_id: string; msg: string | null; data: string | null; matched: string | null;
}
export interface AbuseBan { ts: number; jail: string }
export interface AbuseContact { emails: string[]; network: string | null; org: string | null; source: string | null }

export interface AbuseData {
  ip: string;
  country: string | null;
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
}

export const utc = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19);

/** single line, no control characters, limited length – the text goes into an e-mail */
export const clean = (s: string | null | undefined, max = 200) =>
  (s ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);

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
  const maxReq = opts.maxRequests ?? 30;
  const maxWafReq = opts.maxWafRequests ?? 500;
  const L: string[] = [];
  L.push('Hello,', '');
  L.push(`we are reporting malicious traffic from an IP address in your network to our server.`);
  L.push(`Please investigate the source (for example a compromised host or a customer running automated scans)`);
  L.push(`and take appropriate action.`, '');

  L.push('Details');
  L.push(`  Source IP:     ${d.ip}`);
  if (d.country) L.push(`  Country:       ${d.country}`);
  if (d.contact?.network || d.contact?.org) L.push(`  Network:       ${[d.contact.network, d.contact.org].filter(Boolean).join(' – ')}`);
  if (d.hosts.length) L.push(`  Target:        ${d.hosts.slice(0, 3).join(', ')}`);
  if (d.first && d.last) L.push(`  Period (UTC):  ${utc(d.first)} – ${utc(d.last)}`);
  L.push(`  Time zone:     all times below are UTC`, '');

  L.push('Summary');
  const wafReqs = groupWaf(d.waf);
  // rejected by the proxy (444/429) plus requests the WAF blocked (403)
  const stopped = Math.min(d.total || Infinity, d.rejected + wafReqs.filter((r) => r.code === 403).length);
  L.push(`  - ${plural(d.total, 'request', 'requests')} in total, ${d.total && stopped >= d.total ? 'all rejected or blocked' : `${stopped.toLocaleString('en-GB')} rejected or blocked`}`);
  const probes = d.paths.filter((p) => p.uri && p.uri !== '/');
  if (probes.length) L.push(`  - requests for files and paths that do not exist on our server, e.g. ${probes.slice(0, 5).map((p) => clean(p.uri, 60)).join(', ')}`);
  if (d.wafTotal) {
    const kinds = [...new Set(d.waf.map((w) => clean(w.msg, 80)).filter(Boolean))].slice(0, 4);
    const blocked = wafReqs.filter((r) => r.code === 403).length;
    L.push(`  - ${plural(d.wafTotal, 'detection', 'detections')} by our web application firewall in ${plural(wafReqs.length, 'request', 'requests')}${blocked ? ` (${blocked.toLocaleString('en-GB')} blocked)` : ''}${kinds.length ? `: ${kinds.join('; ')}` : ''}`);
  }
  if (d.bans.length) {
    const jails = [...new Set(d.bans.map((b) => b.jail))].join(', ');
    L.push(`  - automatically blocked ${d.bans.length === 1 ? 'once' : `${d.bans.length.toLocaleString('en-GB')} times`} by our intrusion prevention (${jails})`);
  }
  if (d.manualBan) L.push(`  - the address is now blocked permanently on our side`);
  if (d.statuses.length) L.push(`  - HTTP responses: ${d.statuses.map((s) => `${s.status} × ${s.n.toLocaleString('en-GB')}`).join(', ')}`);
  if (d.uas.length) L.push(`  - user agent${d.uas.length > 1 ? 's' : ''}: ${d.uas.slice(0, 3).map((u) => `"${clean(u, 120)}"`).join(', ')}`);
  L.push('');

  if (wafReqs.length) {
    const shown = wafReqs.slice(0, maxWafReq);
    L.push(`Web application firewall reports (UTC, ${shown.length < wafReqs.length ? `newest ${shown.length} of ${wafReqs.length} requests` : `all ${plural(wafReqs.length, 'request', 'requests')}`}, OWASP Core Rule Set)`);
    for (const r of shown) {
      L.push(`  ${utc(r.ts)}  ${clean(r.method, 10) || '-'} ${clean(r.uri, 160) || '-'}${r.code ? `  → ${r.code}${r.code === 403 ? ' blocked' : ''}` : ''}`);
      for (const h of r.hits) {
        L.push(`      rule ${clean(h.rule_id, 12)}: ${clean(h.msg, 140) || '-'}`);
        const m = clean(h.data, 220) || clean(h.matched, 220);
        if (m) L.push(`        ${m}`);
      }
    }
    L.push('');
  }

  if (d.requests.length) {
    L.push(`Log excerpt (UTC${d.total > maxReq ? `, newest ${Math.min(maxReq, d.requests.length)} of ${d.total} requests` : ''})`);
    // user agent per line only if the address used several (otherwise it is in the summary)
    const perLineUa = d.uas.length > 1;
    for (const r of d.requests.slice(0, maxReq))
      L.push(`  ${utc(r.ts)}  ${clean(r.method, 10) || '-'} ${clean(r.uri, 140) || '-'}  ${r.status}${perLineUa && r.ua ? `  "${clean(r.ua, 160)}"` : ''}`);
    L.push('');
  }

  L.push('Thank you for your help.', '', 'Kind regards');
  return L.join('\n');
}
