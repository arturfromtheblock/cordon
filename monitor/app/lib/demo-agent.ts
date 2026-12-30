// Answers of the control agent in demo mode – the real agent is never contacted. Reads are simulated (all containers
// running, the invented sites, allowlist and stack values); every change is refused with status 403 and `demo: true`,
// which lib/sites-client.ts and the routes turn into "Not available in the demo". Pure apart from the clock.
import { demoAllowlist, demoBanPaths, demoSites, demoUaRules, DEMO_CORDON_IP, DEMO_MONITOR_IP } from './demo-data.ts';
import { demoDetect } from './demo-detect.ts';
import { PROTECT_DEFAULT } from './protect-limits.ts';
import { FRONT_DEFAULT } from './front.ts';
import { demoLogin } from './demo-login.ts';
import type { Site } from './sites.ts';
import type { LocalNetsReport } from './local-nets.ts';
import { isDemoSetup } from './demo-flag.ts';
import { ACME, CONTROL, F2B, MONITOR, NGINX } from './containers.ts';

export const DEMO_REFUSED = 'Not available in the demo';
type Answer = { ok: boolean; status: number; data: Record<string, unknown> & { error?: string } };

const started = (now: number) => new Date(now - (3 * 86400000 + 4 * 3600000 + 17 * 60000)).toISOString();
const wobble = (now: number, base: number, spread: number, k: number) => Math.round((base + spread * Math.sin(now / 7000 + k)) * 10) / 10;

function status(now: number) {
  const c = (name: string, cpu: number, mem: number, health: string | null, k: number) => ({
    name, exists: true, status: 'running', running: true, health, startedAt: started(now), restartCount: 0, image: null,
    cpu: wobble(now, cpu, cpu / 3, k), memory: Math.round(mem * (1 + 0.04 * Math.sin(now / 11000 + k))),
  });
  return { containers: [c(NGINX, 1.6, 97 * 1048576, 'healthy', 1), c(F2B, 0.4, 54 * 1048576, null, 2), c(ACME, 0.1, 11 * 1048576, null, 3)],
    self: [c(MONITOR, 0.8, 142 * 1048576, 'healthy', 1), c(CONTROL, 0.1, 38 * 1048576, null, 1)], state: { mode: 'normal' } };
}

function sites(now: number) {
  const list = demoSites(now);
  const files = { serverCrt: true, serverKey: true, caCrt: true, caCrl: true };
  const state = Object.fromEntries(list.map((s) => [s.id, { rendered: true, ownCert: s.cert === 'own', certRenewal: s.cert === 'own', ingest: s.ingest ? { files, token: true, active: true } : null }]));
  return { managed: true, sites: list, state, error: null, sync: null };
}

function certJobs(now: number) {
  const at = now - 9 * 86400000 - 120000;
  return {
    running: false,
    jobs: [{
      id: 'job-app-1', site: 'app', domains: ['app.example.com'], staging: false, state: 'ok', started: new Date(at).toISOString(),
      finished: new Date(at + 94000).toISOString(), by: 'demo@example.com', error: null,
      log: '[demo] Registering account\n[demo] Creating domain key\n[demo] Single domain=\'app.example.com\'\n[demo] Getting domain auth token\n[demo] Sleeping 60 seconds for the DNS records to take effect\n[demo] Success\n[demo] Cert success.\n[demo] Installing cert and key\n',
    }],
  };
}

const ACME_ANSWER = { email: 'ops@example.com', alias: 'acme.example.net', defaults: { email: 'ops@example.com', alias: 'acme.example.net' },
  // changed from Cloudflare to deSEC; one certificate still renews the earlier way
  dns: { provider: 'desec', alias: null, access: { cloudflare: { set: ['CF_Token'], certs: 1 } } } };

/** a saved list of local networks: the LAN, a VPN and an office with a fixed address */
function demoLocalNets(): LocalNetsReport {
  return {
    saved: true, damaged: false, leftOut: [],
    nets: [
      { net: '192.0.2.0/24', name: 'Home', kind: 'lan' }, { net: '192.168.0.0/16', name: '', kind: 'lan' },
      { net: '10.8.0.0/24', name: 'WireGuard', kind: 'vpn' }, { net: 'fd00:8::/64', name: 'WireGuard', kind: 'vpn' },
    ],
  };
}

function stack() {
  return {
    current: {
      CORDON_IP: DEMO_CORDON_IP, LAN_PARENT: 'eth0', LAN_SUBNET: '192.0.2.0/24', LAN_GATEWAY: '192.0.2.1', LAN_DNS_1: '192.0.2.1', LAN_DNS_2: '198.51.100.53',
      TZ: 'Europe/Berlin', MODSEC_RULE_ENGINE: 'On', MODSEC_PARANOIA: '1', MODSEC_ANOMALY_INBOUND: '5', MODSEC_ANOMALY_OUTBOUND: '4',
      F2B_IGNORE_IP: '127.0.0.1/8 ::1 192.0.2.0/24', GEO_FAIL_OPEN: '1', LOCAL_NETS: '', DESEC_TOKEN: { set: true },
      MONITOR_IP: DEMO_MONITOR_IP, MONITOR_PARENT: 'eth0', MONITOR_SUBNET: '192.0.2.0/24', MONITOR_GATEWAY: '192.0.2.1', MONITOR_HOSTNAME: 'edge.example.org',
    },
    pending: {},
    sharedNetwork: true,
  };
}

/** a finished update and a newer version on GitHub, so the Updates card and the header hint show up */
function updates(now: number) {
  const at = now - 6 * 86400000;
  return {
    running: false, job: null, autoCheck: true,
    last: { kind: 'install', target: 'v0.8.0', by: 'demo@example.com', startedAt: new Date(at).toISOString(), finishedAt: new Date(at + 214000).toISOString(), exitCode: 0, ok: true },
    waf: { enabled: true, hour: 4, log: '', result: { at: new Date(now - 20 * 86400000).toISOString(), code: 'ok', from: '1.30.9+crs4.30.0', to: '1.30.9+crs4.31.0' } },
    versions: { current: 'v0.8.0', tags: ['v0.9.0', 'v0.8.0', 'v0.7.1', 'v0.7.0'], images: { nginx: 'new', fail2ban: 'current', acme: 'current', node: 'current' },
      imageVersions: { nginx: { running: '1.30.9+crs4.31.0', latest: '1.30.9+crs4.32.0' }, fail2ban: { running: '1.1.1', latest: '1.1.1' }, acme: { running: '2026-12-14', latest: '2026-12-14' }, node: { running: '22.24.0', latest: '22.24.0' } }, checkedAt: new Date(now - 2 * 3600000).toISOString(), failedAt: null },
    log: '== Fetching from GitHub\nSwitching from 32719ff to 51ad015 (v0.8.0):\nProxy stack: unchanged\nMonitor:     will be updated\n\n== Building monitor images v0.8.0 (takes a few minutes the first time)\n\n== Backing up the monitor database\nSaved: monitor/data/backups/monitor-demo.db (2.1M)\n\n== Switching code to v0.8.0\n\n== Updating monitor\nMonitor is running (v0.8.0).\n\n== Done: v0.8.0\n',
  };
}

/** a backup that was set up a while ago and ran last night */
function backup(now: number) {
  const at = now - 9 * 3600000;
  const stamp = new Date(at).toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
  return {
    configured: true, recipient: `age1dem0${'q'.repeat(54)}`, target: '/srv/backup/cordon', since: new Date(now - 40 * 86400000).toISOString(), defaultTarget: '/srv/cordon/data/backups',
    pending: null, ok: { at: new Date(at).toISOString(), file: `cordon-${stamp}.age`, size: 2_480_000 }, failed: null, running: false, log: '',
  };
}

/** the invented sites without the bot check (--setup) */
export const firstSites = (list: Site[]): Site[] => list.map((s) => ({ ...s, botCheck: { mode: 'off', ttlH: 24, skipPaths: [] } }));

/** the same answers on a new installation (--setup): optional features off, firewall in its trial */
function atFirstStart(p: string, a: Answer): Answer {
  const d = a.data;
  if (p === '/stack') return { ...a, data: { ...d, current: { ...(d.current as object), MODSEC_RULE_ENGINE: 'DetectionOnly' } } };
  if (p === '/update/status') return { ...a, data: { ...d, autoCheck: false, waf: { ...(d.waf as object), enabled: false, result: null } } };
  if (p === '/sites') return { ...a, data: { ...d, sites: firstSites(d.sites as Site[]) } };
  if (p === '/ban-paths') return { ...a, data: { rules: [] } };
  if (p === '/detect') return { ...a, data: { ...d, bots: { attack: false, scraper: false, seo: false, ai: false }, decoyPath: false, decoyNames: [], tripwires: [], watch: false } };
  if (p === '/protect') return { ...a, data: { ...PROTECT_DEFAULT, attack: null, pausedUntil: null, dropping: {}, updated: null, updatedBy: null } };
  if (p === '/backup') return { ...a, data: { ...d, configured: false, recipient: null, target: null, ok: null } };
  return a;
}

/** the agent's answer to `method path` in the demo */
export function demoAgent(method: 'GET' | 'POST', p: string, now: number = Date.now()): Answer {
  const a = answer(method, p, now);
  return a.ok && isDemoSetup() ? atFirstStart(p, a) : a;
}
function answer(method: 'GET' | 'POST', p: string, now: number): Answer {
  if (method !== 'GET') return { ok: false, status: 403, data: { ok: false, error: DEMO_REFUSED, demo: true } };
  const ok = (data: Record<string, unknown>): Answer => ({ ok: true, status: 200, data });
  switch (p) {
    case '/status': return ok(status(now));
    case '/allowlist': return ok({ entries: demoAllowlist(now) });
    case '/sites': return ok(sites(now));
    case '/sites/cert-jobs': return ok(certJobs(now));
    case '/acme': return ok(ACME_ANSWER);
    case '/stack': return ok(stack());
    case '/secrets': return ok({ until: null });
    case '/logs': return ok({ policy: { maxMB: 50, keep: 1 } });
    case '/local-nets': return ok({ ...demoLocalNets() });
    case '/update/status': return ok(updates(now));
    case '/ua-rules': return ok({ ...demoUaRules(now) });
    case '/ban-paths': return ok({ ...demoBanPaths(now) });
    case '/detect': return ok({ ...demoDetect(now) });
    case '/devices': return ok({ devices: [] });
    case '/protect': return ok({ auto: true, perMinute: 6000, skipSites: ['api'], drop: 'attack', attack: null, pausedUntil: null,
      dropping: { on: false, running: true, failed: false, held: false, figures: { networks: 0, busy: 0, refused: 0 } }, updated: new Date(now - 3 * 86400000).toISOString(), updatedBy: 'demo@example.com' });
    case '/front': return ok({ ...FRONT_DEFAULT, nets: [], only: [], inForce: Array.from({ length: 22 }, (_, i) => `203.0.113.${i + 1}`), rangesAt: null, updated: null, updatedBy: null });
    case '/login': return ok({ ...demoLogin(now) });
    case '/routes': return ok({ apps: [{ sites: ['app'], status: 'ok', routes: ['/', '/login', '/orders/[id]', '/api/orders', '/reports'], partial: false }] });
    case '/backup': return ok(backup(now));
    case '/botcheck': return ok({ available: true, key: true });
    default: return { ok: false, status: 404, data: { error: DEMO_REFUSED, demo: true } };
  }
}
