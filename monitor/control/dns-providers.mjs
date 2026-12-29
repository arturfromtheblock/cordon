// DNS providers for certificates (DNS-01 with acme.sh): which one new certificates use, and its access. The dashboard has
// the same table (monitor/app/lib/dns-providers.ts), cert.sh the hooks and waiting times – tests compare all three.
//  - The choice and the access live in data/agent/dns.json (root, 0600). No answer, log or error ever holds a value, only
//    the names of the fields that are set.
//  - acme.sh gets an access as environment of one `docker exec` (never in the command line of the agent or of docker) and renews with the copy it keeps
//    in /acme.sh/account.conf (SAVED_<name>), which SYNC_SCRIPT keeps in step.
//  - deSEC is the default. Its token stays the stack setting DESEC_TOKEN (environment of the acme container), its zone the
//    ACME alias: without dns.json everything is as it was before v1.2.3.
import { emailOk, normHost, siteErr } from './sites.mjs';

/** seconds acme.sh waits between adding the record and the check of Let's Encrypt; the job as a whole has 10 minutes */
const WAIT = { fast: 60, normal: 120, slow: 180, desec: 300, netcup: 420 };
const KEY = (min, max) => new RegExp(`^[A-Za-z0-9_-]{${min},${max}}$`);
// passwords people choose themselves: printable ASCII without quotes, backslash, backtick and spaces – acme.sh keeps the
// value between single quotes in a file it reads as shell code
const PASSWORD = /^[!#-&(-[\]-_a-~]{6,128}$/;
const opt = { optional: true };

/** hook = script of acme.sh; fields = what a person enters (plain: no secret); saved = every further name the hook saves */
export const DNS_PROVIDERS = {
  desec: { hook: 'dns_desec', wait: WAIT.desec, fields: {} },
  cloudflare: { hook: 'dns_cf', wait: WAIT.fast, fields: { CF_Token: { re: KEY(30, 200) } }, saved: ['CF_Account_ID', 'CF_Zone_ID', 'CF_Key', 'CF_Email'] },
  hetzner: { hook: 'dns_hetznercloud', wait: WAIT.normal, fields: { HETZNER_TOKEN: { re: KEY(32, 128) } }, saved: ['HETZNER_API', 'HETZNER_TTL', 'HETZNER_MAX_ATTEMPTS'] },
  ionos: { hook: 'dns_ionos', wait: WAIT.slow, fields: { IONOS_PREFIX: { re: KEY(8, 128) }, IONOS_SECRET: { re: KEY(16, 200) } } },
  inwx: { hook: 'dns_inwx', wait: WAIT.slow, fields: {
    INWX_User: { re: /^[A-Za-z0-9._@+-]{1,64}$/, plain: true }, INWX_Password: { re: PASSWORD }, INWX_Shared_Secret: { re: /^[A-Za-z2-7]{16,128}={0,6}$/, ...opt },
  }, saved: ['INWX_Cookie'] },
  netcup: { hook: 'dns_netcup', wait: WAIT.netcup, fields: {
    NC_Apikey: { re: KEY(20, 128) }, NC_Apipw: { re: PASSWORD, ...opt }, NC_CID: { re: /^\d{3,12}$/, plain: true, ...opt },
  }, saved: ['NC_Apikey_Legacy'] },
  ovh: { hook: 'dns_ovh', wait: WAIT.normal, fields: {
    OVH_END_POINT: { re: /^ovh-(?:eu|ca|us)$/, plain: true }, OVH_AK: { re: KEY(8, 64) }, OVH_AS: { re: KEY(16, 128) }, OVH_CK: { re: KEY(16, 128) },
  } },
  route53: { hook: 'dns_aws', wait: WAIT.fast, fields: { AWS_ACCESS_KEY_ID: { re: /^AKIA[A-Z0-9]{12,28}$/ }, AWS_SECRET_ACCESS_KEY: { re: /^[A-Za-z0-9/+=]{30,128}$/ } }, saved: ['AWS_DNS_SLOWRATE'] },
};
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
export const isProvider = (v) => typeof v === 'string' && Object.hasOwn(DNS_PROVIDERS, v);
/** every name the provider may have left in account.conf */
export const savedNames = (id) => [...Object.keys(DNS_PROVIDERS[id].fields), ...(DNS_PROVIDERS[id].saved ?? [])];

/** a netcup key of 64 characters is one of the REST API and works alone; the older one needs password and customer number */
const needed = (id, vals) => Object.entries(DNS_PROVIDERS[id].fields)
  .filter(([k, f]) => !f.optional || (id === 'netcup' && k !== 'NC_Apikey' && String(vals.NC_Apikey ?? '').length !== 64)).map(([k]) => k);

/** the access as entered → only known fields, each checked; throws with the field's name, never with a value */
export function checkAccess(id, raw) {
  if (!isProvider(id) || id === 'desec') throw siteErr('provider', 'Unknown DNS provider');
  if (!isObj(raw)) throw siteErr('access', 'Enter the access for the DNS provider first');
  const { fields } = DNS_PROVIDERS[id];
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!Object.hasOwn(fields, k)) throw siteErr('access', 'Unknown setting');
    if (v === null || v === '') continue;
    if (typeof v !== 'string' || !fields[k].re.test(v)) throw siteErr(k, 'Not a valid value for this access');
    out[k] = v;
  }
  for (const k of needed(id, out)) if (!Object.hasOwn(out, k)) throw siteErr(k, 'This field is required');
  return out;
}

export const DNS_DEFAULT = Object.freeze({ provider: 'desec', alias: null, access: Object.freeze({}) });
/** dns.json → { provider, alias, access: { <provider>: { <name>: value } } }; anything not valid counts as not set */
export function parseDns(raw) {
  let j = null;
  try { j = raw ? JSON.parse(raw) : null; } catch {}
  if (!isObj(j) || !isProvider(j.provider)) return { ...DNS_DEFAULT, access: {} };
  const access = {};
  for (const [id, a] of Object.entries(isObj(j.access) ? j.access : {})) { try { access[id] = checkAccess(id, a); } catch {} }
  return { provider: j.provider, alias: j.provider !== 'desec' && typeof j.alias === 'string' && normHost(j.alias) === j.alias ? j.alias : null, access };
}
export const formatDns = (d) => JSON.stringify({ provider: d.provider, alias: d.alias, access: d.access }, null, 2) + '\n';

/** the state after a change from the dashboard; an access that is not sent stays as it is */
export function nextDns(cur, body) {
  if (!isProvider(body?.provider)) throw siteErr('provider', 'Unknown DNS provider');
  const id = body.provider;
  if (id === 'desec') return { provider: id, alias: null, access: cur.access };
  const alias = body.alias === undefined ? (cur.provider === id ? cur.alias : null) : body.alias || null;
  if (alias !== null && normHost(alias) !== alias) throw siteErr('alias', 'Invalid ACME alias (lowercase host name)');
  if (body.access === undefined && !cur.access[id]) throw siteErr('access', 'Enter the access for the DNS provider first');
  return { provider: id, alias, access: body.access === undefined ? cur.access : { ...cur.access, [id]: checkAccess(id, body.access) } };
}
export const withoutAccess = (d, id) => ({ ...d, access: Object.fromEntries(Object.entries(d.access).filter(([k]) => k !== id)) });

/** what the dashboard may know: names of the fields that are set, never a value. `certs` = certificates per provider that
 *  renew with it (null = not known) */
export const publicDns = (d, certs) => ({
  provider: d.provider, alias: d.alias,
  access: Object.fromEntries(Object.entries(d.access).map(([id, a]) => [id, { set: Object.keys(a), certs: certs ? certs[id] ?? 0 : null }])),
});

/** how a new certificate is requested now: { hook, wait, env, aliases } – or what is missing. `legacy` = e-mail and alias
 *  from acme.json/.env; that alias is the zone at deSEC and never used with another provider */
export function planOf(d, legacy) {
  const p = DNS_PROVIDERS[d.provider];
  if (d.provider === 'desec') {
    if (!emailOk(legacy.email) || !legacy.alias) return { missing: 'Set the Let\'s Encrypt e-mail and the ACME alias first' };
    return { hook: p.hook, wait: p.wait, env: {}, alias: legacy.alias };
  }
  if (!emailOk(legacy.email)) return { missing: 'Set the Let\'s Encrypt e-mail first' };
  if (!d.access[d.provider]) return { missing: 'Enter the access for the DNS provider first' };
  return { hook: p.hook, wait: p.wait, env: d.access[d.provider], alias: d.alias };
}
/** domains as arguments: with an alias one per domain (acme.sh pairs them by position), without one the domain's own zone */
export const domainArgs = (domains, alias) => domains.flatMap((d) => (alias ? ['-d', d, '--challenge-alias', alias] : ['-d', d]));

/** every secret of the store, for maskSecrets */
export const secretsOf = (d) => Object.entries(d.access).flatMap(([id, a]) => Object.entries(a).filter(([k]) => !DNS_PROVIDERS[id].fields[k].plain).map(([, v]) => v));
const HIDDEN = '[hidden]';
/** takes secrets out of command output (some hooks print them in their errors), also XML-escaped and URL-encoded ones */
export function maskSecrets(text, secrets) {
  const forms = new Set();
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length < 6) continue;
    for (const f of [s, encodeURIComponent(s), s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')]) forms.add(f);
  }
  let out = String(text ?? '');
  for (const f of [...forms].sort((a, b) => b.length - a.length)) out = out.split(f).join(HIDDEN);
  // sessions and headers the hooks derive from an access
  return out.replace(/(\bdomrobot=)[^;\s'"]+/gi, `$1${HIDDEN}`).replace(/(\bAuthorization: *(?:Bearer|Token) +)[^\s'"]+/gi, `$1${HIDDEN}`);
}

// ── account.conf inside the acme container ──
/**
 * Runs in the acme container with fixed text; values come only through the environment of the exec. Takes every line of the
 * names in CORDON_DROP out of account.conf, adds SAVED_<name>='<value>' for those in CORDON_SET (no value holds a quote,
 * see the patterns), and leaves the choice in cordon-dns for cert.sh (provider and alias, no secret; empty = removed).
 */
export const SYNC_SCRIPT = `set -eu
umask 077
cd /acme.sh
[ ! -L account.conf ]
[ -e account.conf ] || : > account.conf
t=$(mktemp ./.cordon.XXXXXX)
trap 'rm -f "$t"' EXIT
cp -p account.conf "$t"
chmod 600 "$t"
awk 'BEGIN { n = split(ENVIRON["CORDON_DROP"], d, " "); for (i = 1; i <= n; i++) drop[d[i]] = 1 }
  { k = $0; sub(/ *=.*/, "", k); sub(/^SAVED_/, "", k); if (!(k in drop)) print }
  END { n = split(ENVIRON["CORDON_SET"], s, " "); for (i = 1; i <= n; i++) printf "SAVED_%s=%c%s%c\\n", s[i], 39, ENVIRON[s[i]], 39 }' account.conf > "$t"
mv -f "$t" account.conf
if [ -n "\${CORDON_CHOICE:-}" ]; then printf '%s\\n' "$CORDON_CHOICE" > "$t"; mv -f "$t" cordon-dns; else rm -f cordon-dns; fi`;
/** environment for SYNC_SCRIPT: account.conf gets the access of `ids` as the store has it (none = the lines go) */
export function syncEnv(d, ids) {
  const set = ids.flatMap((id) => Object.entries(d.access[id] ?? {}));
  return {
    CORDON_DROP: ids.flatMap(savedNames).join(' '), CORDON_SET: set.map(([k]) => k).join(' '),
    CORDON_CHOICE: d.provider === 'desec' ? '' : `provider=${d.provider}\n${d.alias ? `alias=${d.alias}` : ''}`.trim(), ...Object.fromEntries(set),
  };
}
/** puts dns_netcup.sh (its text in CORDON_HOOK) where acme.sh finds it before its own script – see there. Not in the volume:
 *  gone with the container, so it is written again before every use while a netcup access is stored */
export const HOOK_SCRIPT = `set -eu
t=/acmebin/dnsapi/.cordon.$$
trap 'rm -f "$t"' EXIT
printf '%s\\n' "$CORDON_HOOK" > "$t"
chmod 644 "$t"
mv -f "$t" /acmebin/dnsapi/dns_netcup`;
/** only root reads what acme.sh keeps (its image ships account.conf readable for everybody) */
export const SECURE_CMD = ['find', '/acme.sh', '-maxdepth', '1', '-type', 'f', '(', '-name', 'account.conf*', '-o', '-name', 'http.header', ')', '-exec', 'chmod', '600', '{}', '+'];
/** which hook each certificate renews with: written by acme.sh into the certificate's own .conf */
export const USE_CMD = ['find', '/acme.sh', '-maxdepth', '4', '-type', 'f', '-name', '*.conf', '-path', '*_ecc/*', '-exec', 'grep', '-HE', '^Le_(Webroot|NextRenewTime)=', '{}', '+'];
/** output of USE_CMD → { <provider>: number of certificates }; one that was never issued has no renewal time. null when
 *  something could not be read: then nobody knows whether an access is still needed */
export function parseUse(out) {
  const hooks = new Map(), due = new Set();
  for (const l of String(out ?? '').split('\n')) {
    if (/^(find|grep): /.test(l)) return null;
    const m = /^(\/acme\.sh\/[^:]+\.conf):Le_(Webroot|NextRenewTime)='?([A-Za-z0-9_,]*)'?\s*$/.exec(l);
    if (m) { if (m[2] === 'Webroot') hooks.set(m[1], m[3].split(',')[0]); else if (m[3]) due.add(m[1]); }
  }
  const byHook = new Map(Object.entries(DNS_PROVIDERS).map(([id, p]) => [p.hook, id]));
  const n = {};
  for (const [file, hook] of hooks) { const id = byHook.get(hook); if (id && due.has(file)) n[id] = (n[id] ?? 0) + 1; }
  return n;
}
/** a failed request whose cause is the provider: acme.sh could not add the record (wrong access, domain not in the account) */
export const dnsRefused = (out) => /Error adding TXT record to domain|Error add txt for domain/i.test(String(out ?? ''));
