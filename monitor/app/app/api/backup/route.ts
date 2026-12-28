// Encrypted backup (Settings › Backup). Admin only. Setting it up, a new key and another folder always ask for the
// password (it cannot be switched off for these); "Back up now" does not – it writes into the folder that is set anyway.
// The private key is in the answer to `setup` and `new-key` and nowhere else: not stored, not logged, never cached. Key
// and folder only wait here: root puts them to use on the server (sudo ./backup.sh --approve).
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { setupAnswer, targetProblem } from '@/lib/backup';
import { agent, backupStatus } from '@/lib/control';
import { body, fail } from '@/lib/route-input';
import { stepUp } from '@/lib/user-routes';
import { getT } from '@/lib/i18n/server';

const LABEL = { setup: 'Backup key created', 'new-key': 'Backup key created', discard: 'Waiting backup change discarded', target: 'Backup folder chosen', run: 'Backup started' } as const;
type Action = keyof typeof LABEL;

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (typeof b.action !== 'string' || !Object.hasOwn(LABEL, b.action)) return fail(t('err.api.unknownAction'));
  const action = b.action as Action;
  const label = LABEL[action];
  const by = { by: again.email };

  if (action === 'run') {
    const r = await agent('POST', '/backup/run', by);
    audit(again.email, label, null, null, r.ok, r.ok ? null : `status ${r.status}`);
    return r.ok ? Response.json({ ok: true }) : fail(t(r.status === 409 ? 'err.backup.busy' : 'err.backup.agent'), r.status === 409 ? 409 : 502);
  }

  // no password: only what nobody has approved yet goes
  if (action === 'discard') {
    const r = await agent('POST', '/backup/discard', by);
    audit(again.email, label, null, null, r.ok, r.ok ? null : `status ${r.status}`);
    return r.ok ? Response.json({ ok: true }) : fail(t('err.backup.agent'), 502);
  }

  const refused = stepUp(again, b.password, label, null, t);
  if (refused) return refused;
  // a new key keeps the folder that is set
  const target = action === 'new-key' ? (await backupStatus())?.target : b.target;
  if (target === undefined && action === 'new-key') return fail(t('err.backup.agent'), 502);
  if (targetProblem(target)) return fail(t('err.backup.folder'));
  const folder = target === '' ? 'default folder' : String(target).trim();

  const r = await agent<Record<string, unknown>>('POST', action === 'target' ? '/backup/target' : '/backup/setup', { ...by, target, ...(action === 'new-key' ? { replace: true } : {}) });
  const keys = r.ok && action !== 'target' ? setupAnswer(r.data) : null;
  const ok = r.ok && (action === 'target' || keys !== null);
  audit(again.email, label, folder, null, ok, ok ? null : `status ${r.status}`);
  if (!ok) {
    if (r.status === 400) return fail(t('err.backup.folder'));
    if (r.status === 409) return fail(t(action === 'target' ? 'err.backup.notSetUp' : 'err.backup.exists'), 409);
    return fail(t('err.backup.agent'), 502);
  }
  return Response.json({ ok: true, ...(keys ?? {}) }, { headers: { 'cache-control': 'no-store' } });
}
