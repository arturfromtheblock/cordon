// Log forwarding (Settings › System): save and test. Admin only, both with the password (area "system"). The test goes to the
// saved receiver only, at most every 5 seconds. Logic: lib/forward*.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, errorResponse, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { FORWARD_KINDS, checkForward, type ForwardConfig } from '@/lib/forward';
import { movedTarget, readForward, saveForward } from '@/lib/forward-store';
import { forwardNow, sendOne, testForward } from '@/lib/forward-tick';
import { FORWARD_ERROR_KEY } from '@/lib/forward-view';

const SAVE = 'Log forwarding changed', TEST = 'Log forwarding tested';
const TEST_GAP_MS = 5_000;
const g = globalThis as { __cordonForwardTest?: number };

const target = (c: ForwardConfig) => (c.host ? `${c.host}:${c.port} ${c.transport}` : null);
function changes(a: ForwardConfig, b: ForwardConfig): string {
  const kinds = FORWARD_KINDS.filter((k) => a.kinds[k] !== b.kinds[k]).map((k) => `${k} ${b.kinds[k] ? 'on' : 'off'}`);
  return [a.enabled !== b.enabled && (b.enabled ? 'switched on' : 'switched off'), target(a) !== target(b) && 'receiver changed', a.ca !== b.ca && 'certificate authority changed', ...kinds]
    .filter(Boolean).join('; ') || 'no change';
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (b.action !== 'save' && b.action !== 'test') return fail(t('err.forward.invalid'));
  const label = b.action === 'save' ? SAVE : TEST;
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, label, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  const before = readForward(db());

  if (b.action === 'test') {
    if (!before.host) return fail(t('err.forward.noTarget'), 409);
    const now = Date.now();
    if (g.__cordonForwardTest !== undefined && now - g.__cordonForwardTest < TEST_GAP_MS) return fail(t('err.forward.rate'), 429);
    g.__cordonForwardTest = now;
    const r = await testForward(before, again.email);
    audit(again.email, TEST, target(before), null, r.ok, r.ok ? null : r.category);
    return r.ok ? Response.json({ ok: true }) : fail(t(FORWARD_ERROR_KEY[r.category]), 502);
  }

  const r = checkForward(b);
  if ('problem' in r) {
    audit(again.email, SAVE, null, null, false, r.problem);
    return fail(t(`err.forward.${r.problem}`));
  }
  try { saveForward(db(), again.id, r.config); } catch (e) {
    audit(again.email, SAVE, null, null, false, 'not_allowed');
    return errorResponse(e, 'forward', t);
  }
  const detail = changes(before, r.config);
  audit(again.email, SAVE, target(r.config), null, true, detail);
  // the last word to a receiver that hears nothing more: whoever switches this off cannot do it unnoticed
  if (before.enabled && (!r.config.enabled || movedTarget(before, r.config))) {
    void sendOne(before, { sev: 4, msgid: 'ACTION', p: { actor: again.email, action: SAVE, result: 'ok', detail }, msg: `${SAVE} by ${again.email}: ${detail}` }).catch(() => { /* best effort */ });
  }
  if (r.config.enabled) void forwardNow();
  return Response.json({ ok: true });
}
