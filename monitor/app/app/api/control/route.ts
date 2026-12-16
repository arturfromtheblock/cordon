import net from 'node:net';
import { apiUser, passwordOk, stillAllowed, userById } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { agent, forgetUpdateStatus, MODE_LABEL, type Mode } from '@/lib/control';
import { can, CONTROL_NEED } from '@/lib/permissions';
import { controlArea } from '@/lib/stepup';
import { stepUpSkip } from '@/lib/stepup-store';
import { getT } from '@/lib/i18n/server';
import { PolicyError } from '@/lib/policy';

import { ACME, CONTAINERS, F2B, NGINX, SELF_CONTAINERS } from '@/lib/containers';
import { validatePolicy } from '@/lib/policy';
import { effectiveGeoPolicy, geoBlocks, GeoPolicyError, validateGeoPolicy, withCountry } from '@/lib/geo-policy';
import { readGeoApplied, readGeoPolicy } from '@/lib/geo-policy-store';
import { parseNet, RESERVED, overlaps } from '@/lib/cidr';
import { runAllowlistOp } from '@/lib/allowlist-run';
import { readAllowlist } from '@/lib/allowlist-store';
import { TAG_RE } from '@/lib/updates';
const MODES: Mode[] = ['normal', 'lockdown', 'maintenance', 'off'];
const VERB: Record<string, string> = { start: 'started', stop: 'stopped', restart: 'restarted' };

export async function POST(req: Request) {
  // the permission depends on the action in the body: signed in first, then the role check per action
  const u = await apiUser({ need: null });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const action = typeof b.action === 'string' ? b.action : '';
  if (!Object.hasOwn(CONTROL_NEED, action)) return Response.json({ error: t('err.api.unknownAction') }, { status: 400 });
  // the role check runs after the body was read, on the person as they are now (locked/demoted meanwhile → refused)
  const again = await stillAllowed(u, { need: CONTROL_NEED[action] });
  if (again instanceof Response) return again;
  const reason = typeof b.reason === 'string' ? b.reason.trim().slice(0, 300) || null : null;
  const password = typeof b.password === 'string' ? b.password : '';
  const meta = { by: u.email, reason };

  // without password: the configuration test and the version check (change nothing) and banning/unbanning single IPs
  // (everyday work, still logged)
  const NO_PASSWORD = ['nginx-test', 'ban', 'unban', 'update-check'];
  // an admin can switch the prompt off per area (Settings › System › Password prompt)
  const area = controlArea(action);
  const asks = !NO_PASSWORD.includes(action) && !(area && stepUpSkip().includes(area));
  if (asks && !passwordOk(u.id, password)) {
    audit(u.email, `Action refused (${CONTROL_NEED[action]})`, action, reason, false, 'password');
    return Response.json({ error: t('err.api.wrongPassword') }, { status: 403 });
  }

  let call: { method: 'POST'; path: string; body: Record<string, unknown>; label: string; target: string | null; timeout?: number };
  switch (action) {
    case 'start': case 'stop': case 'restart': {
      const name = typeof b.target === 'string' ? b.target : '';
      // the dashboard and the agent: restart only; the agent answers first and restarts half a second later
      if (action === 'restart' && SELF_CONTAINERS.includes(name)) {
        call = { method: 'POST', path: `/self/${name}/restart`, body: meta, label: 'Container restarted', target: name };
        break;
      }
      if (!CONTAINERS.includes(name)) return Response.json({ error: t('err.control.container') }, { status: 400 });
      call = { method: 'POST', path: `/containers/${name}/${action}`, body: meta, label: `Container ${VERB[action]}`, target: name, timeout: 60000 };
      break;
    }
    case 'mode': {
      const m = b.mode as Mode;
      if (!MODES.includes(m)) return Response.json({ error: t('err.control.mode') }, { status: 400 });
      call = { method: 'POST', path: '/mode', body: { ...meta, mode: m }, label: `Mode: ${MODE_LABEL[m]}`, target: m, timeout: 60000 };
      break;
    }
    // updates: the agent starts deploy.sh on the host and answers at once; progress via GET /api/updates
    case 'update-check': call = { method: 'POST', path: '/update/check', body: meta, label: 'Checked for updates', target: null }; break;
    case 'update-pull': call = { method: 'POST', path: '/update/pull', body: meta, label: 'Image update started', target: null }; break;
    case 'update-install': {
      const tag = typeof b.tag === 'string' ? b.tag : '';
      if (!TAG_RE.test(tag)) return Response.json({ error: t('err.control.version') }, { status: 400 });
      call = { method: 'POST', path: '/update/install', body: { ...meta, tag }, label: 'Update started', target: tag };
      break;
    }
    case 'nginx-test': call = { method: 'POST', path: '/nginx/test', body: meta, label: 'nginx tested', target: NGINX }; break;
    case 'nginx-reload': call = { method: 'POST', path: '/nginx/reload', body: meta, label: 'nginx reloaded', target: NGINX }; break;
    case 'cert': call = { method: 'POST', path: '/cert/renew', body: meta, label: 'Certificate checked/renewed', target: ACME, timeout: 310000 }; break;
    case 'ban': case 'unban': {
      const ip = typeof b.ip === 'string' ? b.ip.trim() : '';
      // plain addresses only (no IPv6 zone id like fe80::1%eth0 – nginx would reject the block list)
      if (!/^[0-9A-Fa-f:.]{2,45}$/.test(ip) || !net.isIP(ip)) return Response.json({ error: t('err.control.ip') }, { status: 400 });
      const n = parseNet(ip);
      if (action === 'ban' && (!n || RESERVED.some((r) => overlaps(r, n)))) return Response.json({ error: t('err.control.reserved') }, { status: 400 });
      call = { method: 'POST', path: `/${action}`, body: { ...meta, ip }, label: action === 'ban' ? 'IP banned permanently' : 'IP unbanned', target: ip };
      break;
    }
    case 'f2b-policy': {
      let policy;
      try { policy = validatePolicy(b.policy, t); } catch (e) { return Response.json({ error: e instanceof PolicyError ? e.message : t('err.control.policy') }, { status: 400 }); }
      call = { method: 'POST', path: '/f2b/policy', body: { ...meta, policy }, label: 'Ban rules changed', target: F2B, timeout: 90000 };
      break;
    }
    case 'geo-policy': {
      let policy;
      try { policy = validateGeoPolicy(b.policy); } catch (e) { return Response.json({ error: e instanceof GeoPolicyError ? t(e.key, e.vars) : t('err.control.geo') }, { status: 400 }); }
      const what = `${policy.mode === 'allow' ? 'allow only' : 'block'} ${policy.countries.join(' ') || 'no country'}`;
      call = { method: 'POST', path: '/geo/policy', body: { ...meta, policy }, label: 'Country filter changed', target: what };
      break;
    }
    case 'geo-country': {
      // one country from the map: the change is applied to the filter as it is now (read here, not sent by the
      // browser), so a list changed meanwhile in Settings › Countries is kept
      const applied = readGeoApplied();
      const now = effectiveGeoPolicy(readGeoPolicy(), applied === 'unavailable' ? null : applied);
      if (!now) return Response.json({ error: t('err.geo.notSet') }, { status: 409 });
      if (typeof b.block !== 'boolean') return Response.json({ error: t('err.control.geo') }, { status: 400 });
      let policy;
      try { policy = withCountry(now, b.country, b.block); } catch (e) { return Response.json({ error: e instanceof GeoPolicyError ? t(e.key, e.vars) : t('err.control.geo') }, { status: 400 }); }
      const cc = String(b.country).toUpperCase();
      const what = `${geoBlocks(policy, cc) ? 'blocked' : 'allowed'} ${cc} (${policy.mode === 'allow' ? 'allow only' : 'block'} ${policy.countries.join(' ') || 'no country'})`;
      call = { method: 'POST', path: '/geo/policy', body: { ...meta, policy }, label: 'Country filter changed', target: what };
      break;
    }
    case 'allowlist': {
      // asked inside the queue, right before the agent write: role and lock state read fresh from the database
      const stillHas = (id: number) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, CONTROL_NEED.allowlist); };
      const res = await runAllowlistOp(b, u, reason, { readAllowlist, agent: (m, p, body, ms) => agent(m, p, body, ms), audit, now: () => new Date(), stillHas, t });
      return Response.json(res.json, { status: res.status });
    }
    default:
      return Response.json({ error: t('err.api.unknownAction') }, { status: 400 });
  }

  const r = await agent<{ ok?: boolean; output?: string }>(call.method, call.path, call.body, call.timeout);
  const ok = r.ok && r.data.ok !== false;
  if (action.startsWith('update-')) forgetUpdateStatus();
  if (action !== 'nginx-test' || !ok) audit(u.email, call.label, call.target, reason, ok, ok ? null : r.data.error ?? r.data.output ?? null);
  if (!r.ok) return Response.json({ ok: false, error: r.data.error ?? `error ${r.status}`, output: r.data.output }, { status: r.status >= 400 ? r.status : 502 });
  return Response.json({ ...r.data, ok });
}
