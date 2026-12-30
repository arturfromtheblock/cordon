import net from 'node:net';
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { abuseEvidence, abuseReport } from '@/lib/abuse';
import { ABUSE_LINES, type AbuseLines } from '@/lib/report-periods';
import { BOM, csvFileName, csvLine } from '@/lib/csv';
import { parsePeriod } from '@/lib/ip-report';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

/** Abuse report for an IP address: text for the e-mail + abuse contact (read-only, permission `abuse`) */
export async function POST(req: Request) {
  const u = await apiUser({ need: 'abuse' });
  if (u instanceof Response) return u;
  const b = ((await req.json().catch(() => null)) ?? {}) as { ip?: unknown; period?: unknown; lines?: unknown };
  const again = await stillAllowed(u, { need: 'abuse', demoOk: true }); // writes nothing
  if (again instanceof Response) return again;
  const ip = typeof b.ip === 'string' ? b.ip.trim() : '';
  if (!net.isIP(ip)) return Response.json({ error: (await getT()).t('abuse.notIp') }, { status: 400 });
  const lines: AbuseLines = ABUSE_LINES.find((x) => x === b.lines) ?? 100;
  return Response.json(await abuseReport(ip, { period: parsePeriod(b.period), lines }));
}

/** The evidence file for the same report (?ip=…&p=…): requests and WAF hits as CSV, English and in UTC like the text */
export async function GET(req: Request) {
  const u = await apiUser({ need: 'abuse', read: true });
  if (u instanceof Response) return u;
  const q = new URL(req.url).searchParams;
  const ip = q.get('ip') ?? '';
  if (!net.isIP(ip)) return Response.json({ error: (await getT()).t('abuse.notIp') }, { status: 400 });
  const rows = abuseEvidence(ip, parsePeriod(q.get('p')));
  audit(u.email, 'Abuse evidence exported', ip, null, true, `${rows.length - 1} rows`);
  return new Response(BOM + rows.map((r) => csvLine(r, ',')).join(''), {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${csvFileName(`abuse-evidence-${ip}`, Date.now(), 'UTC')}"`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
