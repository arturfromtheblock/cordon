// Export and import of the settings with the real database, agent and session (lib/transfer-sections.ts, lib/transfer-run.ts)
import { applyForward } from './forward-apply';
import { requireActiveAdmin } from './admin-rules';
import { appLoginDeps, passMailSettings } from './app-login-server';
import { runAppLogin } from './app-login-run';
import { audit } from './audit';
import { userById, type SessionUser } from './auth';
import { bpVerdicts } from './ban-path-facts';
import { stopText } from './ban-paths-run';
import { agent, forgetUpdateStatus } from './control';
import { db } from './db';
import { failoverNow } from './failover-tick';
import { effectiveGeoPolicy } from './geo-policy';
import { readGeoApplied, readGeoPolicy } from './geo-policy-store';
import type { Translate } from './messages';
import { can } from './permissions';
import { readPolicy } from './policy';
import { saveMonitorSettingsNow } from './settings-store';
import { learnSignIns } from './signins';
import { siteCtx } from './sites-view';
import { saveStepUpSkip } from './stepup-store';
import { compileAndApply } from './threat';
import type { Vault, X } from './transfer-sections';
import { passkeyConfig } from './webauthn';

export function transferDeps(u: SessionUser, t: Translate): X {
  return {
    vault: async () => {
      const r = await agent('POST', '/secrets/read', { by: u.email }, 30000);
      return r.ok ? r.data as unknown as Vault : null;
    },
    agent, d: db(), u, t, audit, now: () => new Date(), siteCtx: siteCtx(),
    stillAdmin: (id) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, 'admin'); },
    requireActiveAdmin: (id) => requireActiveAdmin(db(), id),
    saveMonitor: saveMonitorSettingsNow,
    saveStepUp: (skip) => saveStepUpSkip(db(), u.id, skip),
    banPolicy: () => readPolicy().policy,
    geo: () => { const applied = readGeoApplied(); return effectiveGeoPolicy(readGeoPolicy(), applied === 'unavailable' ? null : applied); },
    neededPaths: async (paths) => new Map([...(await bpVerdicts(paths)).stops].map(([p, s]) => [p, stopText(p, s, t)])),
    passkeys: { available: passkeyConfig().enabled, viaPasskey: u.viaPasskey },
    // the password was asked for the import as a whole
    appLogin: async (b) => runAppLogin({ ...b, password: '' }, u, { ...await appLoginDeps(), passwordOk: () => true, systemPasswordOk: () => true }),
    saveForward: (c) => applyForward(u, c),
    after: {
      threat: async () => (await compileAndApply()).error ?? null,
      mail: () => passMailSettings(u.email),
      failover: () => void failoverNow(true), signIns: () => void learnSignIns(), updates: forgetUpdateStatus,
    },
  };
}
