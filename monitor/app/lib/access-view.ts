// What Settings › Access shows (components/AccessSettings.tsx). Admins only – the caller checks. Everything is formatted here.
import { agent } from './control';
import { DEVICE_AGENT, parseDevices } from './access-run';
import { dashboardSite } from './access';
import { certReady, tokenInEffect } from './dns-providers';
import { isHosted, portSuffix, viaTunnel } from './hosted';
import { baseUrl } from './links';
import type { T } from './i18n';
import type { Site } from './sites';
import { AGENT, call, type AcmeReport, type SitesReport, type StackReport } from './sites-client';

export interface AccessView {
  hosted: boolean; tunnel: boolean;
  /** the usual address, and on a rented server the command that opens a tunnel to it */
  address: string; command: string | null; tunnelUrl: string | null;
  /** the domain this page was opened under, null = the usual way */
  via: string | null;
  dash: Site | null;
  /** nginx serves the address; the certificate it needs is there */
  live: boolean; certMissing: boolean;
  devices: { serial: string; name: string; line: string; expired: boolean }[];
  acmeReady: boolean | null; ids: string[];
  error: string | null;
}

export async function loadAccess({ t, f }: T, via: string | null): Promise<AccessView> {
  const [sites, devices, acme, stack] = await Promise.all([
    call<SitesReport>(agent, 'GET', AGENT.sites, undefined, t), call<unknown>(agent, 'GET', DEVICE_AGENT.list, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t), call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
  ]);
  const hosted = isHosted(), tls = process.env.CORDON_TLS === '1';
  const bind = (process.env.MONITOR_BIND || '127.0.0.1').trim(), port = portSuffix(tls).slice(1) || (tls ? '443' : '80');
  const dash = sites.ok ? dashboardSite(sites.data.sites) : null, st = dash && sites.ok ? sites.data.state[dash.id] : null;
  return {
    hosted, tunnel: viaTunnel(), address: hosted && !process.env.MONITOR_HOSTNAME ? `${tls ? 'https' : 'http'}://${bind}:${port}` : baseUrl(process.env.MONITOR_IP || null),
    command: hosted ? `ssh -N -L ${port}:${bind}:${port} ${t('access.sshUser')}@${t('access.sshServer')}` : null, tunnelUrl: hosted ? `${tls ? 'https' : 'http'}://localhost:${port}` : null,
    via, dash, live: !!dash?.enabled && st?.rendered === true, certMissing: dash?.cert === 'own' && st?.ownCert === false,
    devices: (devices.ok ? parseDevices(devices.data) : []).map((d) => ({
      serial: d.serial, name: d.name, expired: Date.parse(d.notAfter) < Date.now(),
      line: t(Date.parse(d.notAfter) < Date.now() ? 'access.device.lineExpired' : 'access.device.line', { created: f.date(Date.parse(d.created)), until: f.date(Date.parse(d.notAfter)) }),
    })),
    acmeReady: acme.ok ? certReady(acme.data, tokenInEffect(stack.ok ? stack.data : null)) : null, ids: sites.ok ? sites.data.sites.map((s) => s.id) : [],
    error: !sites.ok ? sites.json.error : !devices.ok ? (devices.status === 404 ? t('access.unavailable') : devices.json.error) : null,
  };
}
