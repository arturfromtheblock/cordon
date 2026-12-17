// DNS failover (Settings › System). Admin only; saving and the mode set by hand ask for the password (area "system",
// switchable in Settings › System › Password prompt). The deSEC token is write-only: it is sealed on save and never sent
// back. "Check now" runs one check at once (at most every 10 s). Logic: lib/failover*.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { secretKeyOk } from '@/lib/secret-box';
import { checkConfig, type FailoverConfig } from '@/lib/failover';
import { hasFailoverToken, readFailoverConfig, saveFailover } from '@/lib/failover-store';
import { failoverNow } from '@/lib/failover-tick';
import type { TKey } from '@/lib/i18n';

const SAVE = 'DNS failover changed';
const MODE = 'DNS failover mode';
const CHECK_GAP_MS = 10_000;
const g = globalThis as { __cordonFailoverCheck?: number };

/** what changed, for the action log: field names and on/off only – no addresses, no token */
function changeDetail(a: FailoverConfig, b: FailoverConfig, token: boolean): string {
  const parts: string[] = [];
  if (a.enabled !== b.enabled) parts.push(b.enabled ? 'switched on' : 'switched off');
  for (const k of ['mode', 'mainIp', 'failoverIp', 'domain', 'subname'] as const) if (a[k] !== b[k]) parts.push(k === 'mode' ? `mode ${b.mode}` : `${k} changed`);
  if (token) parts.push('token replaced');
  return parts.join('; ') || 'no change';
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const d = db();

  if (b.action === 'check') {
    const now = Date.now();
    if (g.__cordonFailoverCheck !== undefined && now - g.__cordonFailoverCheck < CHECK_GAP_MS) return fail(t('err.failover.rate'), 429);
    g.__cordonFailoverCheck = now;
    if (!readFailoverConfig(d).enabled) return fail(t('err.failover.off'), 409);
    await failoverNow(true);
    return Response.json({ ok: true });
  }

  const label = b.action === 'mode' ? MODE : SAVE;
  if (b.action !== 'save' && b.action !== 'mode') return fail(t('err.failover.invalid'));
  if (typeof b.password !== 'string' && b.password !== undefined) return fail(t('err.failover.invalid'));
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, label, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  const before = readFailoverConfig(d);
  // mode only: the other values stay as stored
  const input = b.action === 'mode' ? { ...before, mode: b.mode } : b;
  const r = checkConfig(input, hasFailoverToken(d));
  if ('problem' in r) {
    audit(again.email, label, null, null, false, r.problem);
    return fail(t(`err.failover.${r.problem}` as TKey));
  }
  if (r.token !== undefined && !secretKeyOk()) {
    audit(again.email, label, null, null, false, 'no_secret');
    return fail(t('err.failover.noSecret'), 409);
  }
  if (b.action === 'mode' && !before.enabled) return fail(t('err.failover.off'), 409);
  try {
    saveFailover(d, again.id, r.config, r.token);
  } catch {
    audit(again.email, label, null, null, false, 'not_allowed');
    return fail(t('err.api.notAllowed'), 403);
  }
  audit(again.email, label, b.action === 'mode' ? r.config.mode : null, null, true, changeDetail(before, r.config, r.token !== undefined));
  // a new setting or mode takes effect at once, not at the next 30-second run
  if (r.config.enabled) void failoverNow(true);
  return Response.json({ ok: true });
}
