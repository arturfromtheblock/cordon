// DNS providers for certificates (Settings › System › Certificates): the fields of each access and their rules. The agent
// has the same table and checks again (monitor/control/dns-providers.mjs, compared in test/dns-providers.test.ts). No
// imports with a value, so the browser can use it too.
import type { TKey } from './i18n/index.ts';

export interface DnsField { re: RegExp; label: TKey; optional?: true; plain?: true; choices?: readonly string[] }
export interface DnsProvider { name: string; help: TKey; fields: Record<string, DnsField> }

const KEY = (min: number, max: number) => new RegExp(`^[A-Za-z0-9_-]{${min},${max}}$`);
const PASSWORD = /^[!#-&(-[\]-_a-~]{6,128}$/;

export const DNS_PROVIDERS = {
  desec: { name: 'deSEC', help: 'dns.help.desec', fields: {} },
  cloudflare: { name: 'Cloudflare', help: 'dns.help.cloudflare', fields: { CF_Token: { re: KEY(30, 200), label: 'dns.f.apiToken' } } },
  hetzner: { name: 'Hetzner', help: 'dns.help.hetzner', fields: { HETZNER_TOKEN: { re: KEY(32, 128), label: 'dns.f.apiToken' } } },
  ionos: { name: 'IONOS', help: 'dns.help.ionos', fields: { IONOS_PREFIX: { re: KEY(8, 128), label: 'dns.f.prefix' }, IONOS_SECRET: { re: KEY(16, 200), label: 'dns.f.secret' } } },
  inwx: { name: 'INWX', help: 'dns.help.inwx', fields: {
    INWX_User: { re: /^[A-Za-z0-9._@+-]{1,64}$/, label: 'dns.f.user', plain: true }, INWX_Password: { re: PASSWORD, label: 'dns.f.password' },
    INWX_Shared_Secret: { re: /^[A-Za-z2-7]{16,128}={0,6}$/, label: 'dns.f.twoFactor', optional: true },
  } },
  netcup: { name: 'netcup', help: 'dns.help.netcup', fields: {
    NC_Apikey: { re: KEY(20, 128), label: 'dns.f.apiKey' }, NC_Apipw: { re: PASSWORD, label: 'dns.f.apiPassword', optional: true },
    NC_CID: { re: /^\d{3,12}$/, label: 'dns.f.customer', optional: true, plain: true },
  } },
  ovh: { name: 'OVH', help: 'dns.help.ovh', fields: {
    OVH_END_POINT: { re: /^ovh-(?:eu|ca|us)$/, label: 'dns.f.region', plain: true, choices: ['ovh-eu', 'ovh-ca', 'ovh-us'] }, OVH_AK: { re: KEY(8, 64), label: 'dns.f.appKey' },
    OVH_AS: { re: KEY(16, 128), label: 'dns.f.appSecret' }, OVH_CK: { re: KEY(16, 128), label: 'dns.f.consumerKey' },
  } },
  route53: { name: 'Amazon Route 53', help: 'dns.help.aws', fields: {
    AWS_ACCESS_KEY_ID: { re: /^AKIA[A-Z0-9]{12,28}$/, label: 'dns.f.accessKey' }, AWS_SECRET_ACCESS_KEY: { re: /^[A-Za-z0-9/+=]{30,128}$/, label: 'dns.f.secretKey' },
  } },
} as const satisfies Record<string, DnsProvider>;
export type DnsId = keyof typeof DNS_PROVIDERS;
export const DNS_IDS = Object.keys(DNS_PROVIDERS) as DnsId[];
export const isDnsId = (v: unknown): v is DnsId => typeof v === 'string' && Object.hasOwn(DNS_PROVIDERS, v);
export const dnsFields = (id: DnsId): Record<string, DnsField> => DNS_PROVIDERS[id].fields;

/** what the agent tells about the choice: names of the fields that are set, never a value; certs = certificates that
 *  renew with this access (null = not known) */
export interface DnsReport { provider: DnsId; alias: string | null; access: Partial<Record<DnsId, { set: string[]; certs: number | null }>> }

/** required now: a netcup key of 64 characters works alone, the older one needs password and customer number */
export const dnsNeeded = (id: DnsId, vals: Record<string, unknown>): string[] => Object.entries(dnsFields(id))
  .filter(([k, f]) => !f.optional || (id === 'netcup' && k !== 'NC_Apikey' && String(vals.NC_Apikey ?? '').length !== 64)).map(([k]) => k);

export type DnsAccess = { ok: true; access: Record<string, string> } | { ok: false; field: string; error: 'value' | 'required' | 'access' };
export function checkDnsAccess(id: DnsId, raw: unknown): DnsAccess {
  if (id === 'desec' || !raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, field: 'access', error: 'access' };
  const fields = dnsFields(id);
  const access: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!Object.hasOwn(fields, k)) return { ok: false, field: 'access', error: 'value' };
    if (v === null || v === '') continue;
    if (typeof v !== 'string' || !fields[k].re.test(v)) return { ok: false, field: k, error: 'value' };
    access[k] = v;
  }
  for (const k of dnsNeeded(id, access)) if (!Object.hasOwn(access, k)) return { ok: false, field: k, error: 'required' };
  return { ok: true, access };
}

interface CertSettings { email: string | null; alias: string | null; defaults: { email: string | null; alias: string | null }; dns?: DnsReport }
/** the deSEC token the acme container runs with; null = not known. A token that is only saved (pending) waits for
 *  `sudo ./setup.sh --apply` and is not in effect */
export function tokenInEffect(stack: { current: { DESEC_TOKEN?: unknown } } | null): boolean | null {
  const v = stack?.current.DESEC_TOKEN;
  return v && typeof v === 'object' && 'set' in v ? v.set === true : null;
}
/** everything for a certificate request is there: e-mail, and the ACME alias with a token in effect (deSEC) or the access
 *  to another provider. An agent from before v1.2.3 sends no `dns` and knows only deSEC */
export function certReady(a: CertSettings, token: boolean | null): boolean {
  if (!(a.email ?? a.defaults.email)) return false;
  return usesDesec(a) ? !!(a.alias ?? a.defaults.alias) && token !== false : !!a.dns!.access[a.dns!.provider]?.set.length;
}
export const usesDesec = (a: CertSettings) => !a.dns || a.dns.provider === 'desec';

/** the CNAME records that forward the check of each domain to the ACME alias; null = no forwarding zone in use */
export function cnameRecords(a: CertSettings, domains: string[]): { target: string; names: string[] } | null {
  const zone = usesDesec(a) ? a.alias ?? a.defaults.alias : a.dns!.alias;
  return zone ? { target: `_acme-challenge.${zone}`, names: [...new Set(domains)].map((d) => `_acme-challenge.${d}`) } : null;
}
