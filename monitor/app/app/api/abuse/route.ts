import net from 'node:net';
import { apiUser, stillAllowed } from '@/lib/auth';
import { abuseReport } from '@/lib/abuse';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

/** Abuse report for an IP address: text for the e-mail + abuse contact (read-only, permission `abuse`) */
export async function POST(req: Request) {
  const u = await apiUser({ need: 'abuse' });
  if (u instanceof Response) return u;
  const b = (await req.json().catch(() => ({}))) as { ip?: unknown };
  const again = await stillAllowed(u, { need: 'abuse' });
  if (again instanceof Response) return again;
  const ip = typeof b.ip === 'string' ? b.ip.trim() : '';
  if (!net.isIP(ip)) return Response.json({ error: (await getT()).t('abuse.notIp') }, { status: 400 });
  return Response.json(await abuseReport(ip));
}
