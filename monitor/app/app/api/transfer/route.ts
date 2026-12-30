// Export and import of the settings (Settings › Backup). Admin only. Export and import always ask for the password: the file
// describes the whole server, and an import changes all of it. "check" compares a file with the settings and changes nothing.
// The complete export (with passwords, tokens and keys) needs more: a release by root on the server, given for the admins'
// passkeys as they were then, and a confirmation with the passkey of whoever has one ("confirm" gives the challenge). It
// raises a notification and leaves here only encrypted with a password of its own. What an encrypted file holds is never sent to the browser: it sends file and password along
// with every area.
import { apiUser, clientIp, requestVia, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import type { TKey } from '@/lib/i18n';
import { tm } from '@/lib/messages';
import { body, fail } from '@/lib/route-input';
import { confirmOptions, confirmProblem, passkeyNeed, samePasskeys } from '@/lib/passkey-confirm';
import { passwordProblem } from '@/lib/password-rules';
import { openFile, sealFile } from '@/lib/transfer-crypt';
import type { Secret } from '@/lib/transfer';
import { checkImport, EXPORTED, exportSettings, EXPORTED_FULL, IMPORTED, importSection, readRelease } from '@/lib/transfer-run';
import { transferDeps } from '@/lib/transfer-server';
import { stepUp } from '@/lib/user-routes';
import { passkeyConfig, saveChallenge, takeChallenge } from '@/lib/webauthn';

const answer = (json: object) => Response.json({ ok: true, ...json }, { headers: { 'Cache-Control': 'no-store' } });

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'admin', demoOk: b.action === 'check' || (b.action === 'export' && b.complete !== true) || b.action === 'release' });
  if (now instanceof Response) return now;

  if (b.action === 'check') {
    const f = await openFile(b.file, b.filePassword);
    if (!f.ok) return fail(t(`tr.err.${f.problem}`));
    return answer({ ...await checkImport(transferDeps(now, t), f.file), version: f.file.version, exported: f.file.exported });
  }
  if (b.action === 'release') return answer({ until: (await readRelease(transferDeps(now, t)))?.until ?? null });
  if (b.action === 'confirm' || (b.action === 'export' && b.complete === true)) {
    const refused = stepUp(now, b.password, EXPORTED_FULL, null, t);
    if (refused) return refused;
    const via = await requestVia(), cfg = passkeyConfig(via);
    const no = (key: TKey, why: string) => { audit(now.email, EXPORTED_FULL, null, null, false, why); return fail(t(key), 403); };
    const release = await readRelease(transferDeps(now, t));
    if (!release) return no('tr.err.notReleased', 'not released on the server');
    if (!samePasskeys(db(), now.id, release.passkeys)) return no('tr.err.passkeysChanged', 'account or passkeys differ from the release');
    const need = passkeyNeed(db(), now.id, via, cfg.enabled);
    if (need.kind === 'elsewhere') return no('tr.err.passkeyElsewhere', 'passkey of another address');
    if (b.action === 'confirm') {
      if (need.kind === 'none') return answer({ options: null });
      const options = await confirmOptions(cfg.rpID, need.list);
      await saveChallenge('auth', options.challenge, now.id, await clientIp());
      return answer({ options });
    }
    const weak = passwordProblem(b.filePassword as string, now.email);
    if (weak) return fail(tm(t, weak));
    if (need.kind === 'passkey') {
      const p = await confirmProblem(db(), now.id, need.list, cfg, await takeChallenge('auth'), b.passkey);
      if (p) return no(p, 'passkey');
    }
    // the person can have been blocked or lost the role while the passkey was asked for
    const last = await stillAllowed(now, { need: 'admin', demoOk: false });
    if (last instanceof Response) return last;
    const r = await exportSettings(transferDeps(last, t), process.env.APP_VERSION || 'dev', undefined, true);
    return r ? answer({ ...r, file: await sealFile(r.file, b.filePassword as string) }) : fail(t('tr.err.notReleased'), 403);
  }
  if (b.action === 'export') {
    const refused = stepUp(now, b.password, EXPORTED, null, t);
    if (refused) return refused;
    const { file, failed } = await exportSettings(transferDeps(now, t), process.env.APP_VERSION || 'dev');
    return answer({ file, failed });
  }
  if (b.action !== 'import') return fail(t('err.api.unknownAction'));
  const refused = stepUp(now, b.password, IMPORTED, null, t);
  if (refused) return refused;
  let data = b.data, left = b.left, secrets: readonly Secret[] = [];
  if (b.file !== undefined) {
    const f = await openFile(b.file, b.filePassword);
    if (!f.ok) return fail(t(`tr.err.${f.problem}`));
    const id = String(b.section), own = <T,>(o: Record<string, T> | undefined) => (o && Object.hasOwn(o, id) ? o[id] : undefined);
    secrets = own(f.file.secrets) ?? [];
    data = own(f.file.sections);
    // what the file holds but could not be stored is named like the rest
    left = [...own(f.file.left) ?? [], ...secrets];
  }
  const r = await importSection(transferDeps(now, t), b.section, data, left, secrets);
  return r ? answer({ result: r }) : fail(t('tr.err.notSettings'));
}
