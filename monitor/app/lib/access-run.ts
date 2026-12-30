// The logic of /api/access (admins, always with the password): the dashboard's own domain and the device certificates.
// Injected dependencies as in lib/sites-run.ts. The agent checks everything again. A new certificate and its password pass
// through once and are never stored or logged here.
import type { TKey, Vars } from './i18n/index.ts';
import { siteMessage } from './site-messages.ts';
import { AGENT, call, serial } from './sites-client.ts';
import { runSitesAction, type Actor, type Result, type SitesDeps } from './sites-run.ts';

export const DEVICE_AGENT = { list: { path: '/devices', ms: 20000 }, add: { path: '/devices/add', ms: 120000 }, remove: { path: '/devices/remove', ms: 120000 } } as const;
export const ACCESS_ACTIONS = ['save', 'delete', 'deviceAdd', 'deviceRemove'] as const;
export const DEVICE_NAME_MAX = 60;
export interface Device { serial: string; name: string; created: string; notAfter: string; by: string | null }

/** the agent's list, entries that are not what they should be left out */
export function parseDevices(raw: unknown): Device[] {
  const l = raw && typeof raw === 'object' ? (raw as { devices?: unknown }).devices : null;
  return (Array.isArray(l) ? l : []).filter((d): d is Device => !!d && typeof d === 'object' && /^[0-9A-F]{16,40}$/.test(String((d as Device).serial)) && typeof (d as Device).name === 'string'
    && Number.isFinite(Date.parse((d as Device).created)) && Number.isFinite(Date.parse((d as Device).notAfter)))
    .map((d) => ({ serial: d.serial, name: d.name.slice(0, DEVICE_NAME_MAX), created: d.created, notAfter: d.notAfter, by: typeof d.by === 'string' ? d.by : null }));
}

export function runAccess(b: Record<string, unknown>, u: Actor, d: SitesDeps): Promise<Result> {
  const t = d.t as (key: TKey, vars?: Vars) => string;
  const bad = (error: string, status = 400, field?: string): Result => ({ status, json: { ok: false, error, ...(field ? { field } : {}) } });
  const action = b.action;
  if (action === 'save' || action === 'delete') {
    // nothing but the dashboard's own domain passes here: applications belong to /api/sites and its permission
    const site = b.site as { kind?: unknown } | null | undefined;
    if (action === 'save' && (!site || typeof site !== 'object' || site.kind !== 'dashboard')) return Promise.resolve(bad(t('siteErr.setting'), 400, 'kind'));
    if (action === 'save') return runSitesAction({ action, site, isNew: b.isNew, password: b.password }, u, { ...d, dashboard: true });
    return serial(async () => {
      const list = await call<{ sites: { id: string; kind?: string }[] }>(d.agent, 'GET', AGENT.sites, undefined, t);
      if (!list.ok) return { status: list.status, json: list.json } as Result;
      return list.data.sites.find((s) => s.kind === 'dashboard')?.id ?? null;
    }).then((r) => (typeof r === 'string' ? runSitesAction({ action, id: r, password: b.password }, u, { ...d, dashboard: true }) : r ?? bad(t('siteErr.unknownSite'), 404)));
  }
  if (action !== 'deviceAdd' && action !== 'deviceRemove') return Promise.resolve(bad(t('err.api.unknownAction')));
  const add = action === 'deviceAdd', label = add ? 'Device certificate created' : 'Device certificate removed';
  const name = typeof b.name === 'string' ? b.name.trim() : '', serialNo = typeof b.serial === 'string' ? b.serial : '';
  if (add && (!name || name.length > DEVICE_NAME_MAX || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name))) return Promise.resolve(bad(t('access.err.name'), 400, 'name'));
  if (!add && !/^[0-9A-F]{16,40}$/.test(serialNo)) return Promise.resolve(bad(t('access.err.unknown'), 404));
  return serial(async () => {
    const target = add ? name : null;
    if (!d.passwordOk(u.id, typeof b.password === 'string' && b.password.length <= 200 ? b.password : '')) { d.audit(u.email, label, target, null, false, 'password'); return bad(t('err.api.wrongPassword'), 403); }
    if (!d.stillHas(u.id)) { d.audit(u.email, label, target, null, false, 'not_allowed'); return bad(t('err.api.notAllowed'), 403); }
    const r = await call<Record<string, unknown>>(d.agent, 'POST', add ? DEVICE_AGENT.add : DEVICE_AGENT.remove, add ? { name, by: u.email } : { serial: serialNo, by: u.email }, t);
    d.audit(u.email, label, add ? name : r.ok && typeof r.data.removed === 'string' ? r.data.removed : null, null, r.ok, r.ok ? null : r.json.error);
    if (!r.ok) return { status: r.status, json: { ...r.json, error: siteMessage(r.json.error, t) } };
    if (!add) return { status: 200, json: { ok: true } };
    const { p12, password } = r.data;
    if (typeof p12 !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(p12) || typeof password !== 'string') return bad(t('access.err.create'), 502);
    return { status: 200, json: { ok: true, p12, password, name } };
  });
}
