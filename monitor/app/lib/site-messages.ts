// The English rule messages of lib/sites.ts and of the control agent (same rules, same text) → dictionary keys, so the
// browser shows them in the person's language next to the field. Pure – tested in test/sites-run.test.ts (every
// message the validator can produce has an entry). A message without an entry is shown as it is (neutral English).
import type { TKey, Vars } from './i18n/index.ts';

type Rule = [RegExp, TKey, ((m: RegExpExecArray) => Vars)?];
const R = (re: RegExp, key: TKey, vars?: (m: RegExpExecArray) => Vars): Rule => [re, key, vars];
const n = (i: number) => (m: RegExpExecArray) => ({ n: m[i] });

const RULES: Rule[] = [
  R(/^Unknown certificate setting$/, 'siteErr.cert'),
  R(/^Shared network: the dashboard follows the edge value$/, 'sysErr.sharedNet'),
  R(/^Timed out after 10 minutes/, 'siteErr.jobTimeout'),
  R(/^Domain already used elsewhere$/, 'siteErr.domainTaken'),
  R(/^Duplicate domain$/, 'siteErr.domainDuplicate'),
  R(/^Invalid domain$/, 'siteErr.domainInvalid'),
  R(/^1–(\d+) domains$/, 'siteErr.domainCount', n(1)),
  R(/^Invalid setting$/, 'siteErr.setting'),
  R(/^Invalid log settings$/, 'siteErr.setting'),
  R(/^Unknown log action$/, 'siteErr.setting'),
  R(/^Log rotation failed/, 'logs.err.failed'),
  R(/^maxMB: (\d+)–(\d+)$/, 'logs.err.maxMB', (m) => ({ min: m[1], max: m[2] })),
  R(/^keep: (\d+)–(\d+)$/, 'logs.err.keep', (m) => ({ min: m[1], max: m[2] })),
  R(/^Id already in use$/, 'siteErr.idTaken'),
  R(/^Id: lowercase letters/, 'siteErr.id'),
  R(/^Invalid site id$/, 'siteErr.id'),
  R(/^Invalid ingest settings$/, 'siteErr.ingest'),
  R(/^Duplicate address$/, 'siteErr.allowDuplicate'),
  R(/^Invalid address or network$/, 'siteErr.allowInvalid'),
  R(/^1–(\d+) source addresses$/, 'siteErr.allowCount', n(1)),
  R(/^Body size: 1–(\d+) MB$/, 'siteErr.body', n(1)),
  R(/^Host name already used elsewhere$/, 'siteErr.hostTaken'),
  R(/^Invalid host name$/, 'siteErr.hostInvalid'),
  R(/^At least one path$/, 'siteErr.onePath'),
  R(/^Rate: 1–100 requests per second$/, 'siteErr.rate'),
  R(/^Unknown profile$/, 'siteErr.profile'),
  R(/^Site missing$/, 'siteErr.site'),
  R(/^Sites are not a list$/, 'siteErr.site'),
  R(/^Unknown sites\.json version$/, 'siteErr.site'),
  R(/^At most (\d+) sites$/, 'siteErr.siteCount', n(1)),
  R(/^Downloads have no upload size$/, 'siteErr.downloadSize'),
  R(/^Invalid path$/, 'siteErr.path'),
  R(/^Unknown WAF exception set$/, 'siteErr.wafSets'),
  R(/^Duplicate WAF exception set$/, 'siteErr.wafSets'),
  R(/^Parameter name: /, 'siteErr.wafArg'),
  R(/^Duplicate parameter$/, 'siteErr.wafArgDuplicate'),
  R(/^At most (\d+) parameters$/, 'siteErr.wafArgCount', n(1)),
  R(/^At most (\d+) exceptions$/, 'siteErr.wafExceptionCount', n(1)),
  R(/^Invalid exception$/, 'siteErr.wafException'),
  R(/^This rule cannot be excluded$/, 'siteErr.wafExceptionRule'),
  R(/^The WAF rules of this site are too long$/, 'siteErr.wafRulesTooLong'),
  R(/^Invalid exception target$/, 'siteErr.wafExceptionTarget'),
  R(/^Duplicate exception$/, 'siteErr.wafExceptionDuplicate'),
  R(/^Invalid bot check settings$/, 'siteErr.botCheck'),
  R(/^Unknown bot check mode$/, 'siteErr.botMode'),
  R(/^Paths without check: the first part cannot be "\*"$/, 'siteErr.botSkipWildcard'),
  R(/^Validity: (\d+)–(\d+) hours$/, 'siteErr.botTtl', (m) => ({ min: m[1], max: m[2] })),
  R(/^Invalid header settings$/, 'siteErr.headers'),
  R(/^Unknown frame setting$/, 'siteErr.headers'),
  R(/^Invalid status codes$/, 'siteErr.authFail'),
  R(/^Status codes: /, 'siteErr.authFail'),
  R(/^Duplicate status code$/, 'siteErr.authFail'),
  R(/^Invalid special path$/, 'siteErr.path'),
  R(/^Duplicate path$/, 'siteErr.pathDuplicate'),
  R(/^At most (\d+) paths$/, 'siteErr.pathCount', n(1)),
  R(/^At most (\d+) special paths$/, 'siteErr.pathCount', n(1)),
  R(/^Special path lies under a login or hidden path$/, 'siteErr.specialUnder'),
  R(/^This path is handled by the edge itself$/, 'siteErr.pathReserved'),
  R(/^Timeout: 60–3600 seconds$/, 'siteErr.timeout'),
  R(/^Two special paths match the same path$/, 'siteErr.specialSame'),
  R(/^Unknown kind$/, 'siteErr.kind'),
  R(/^Upload size: 1–16384 MB$/, 'siteErr.uploadSize'),
  R(/^Webhook size: 1–16 MB$/, 'siteErr.webhookSize'),
  R(/^Webhook timeout: 5–120 seconds$/, 'siteErr.webhookTimeout'),
  R(/^Invalid date$/, 'siteErr.setting'),
  R(/^Invalid user$/, 'siteErr.setting'),
  R(/^Target must be host:port/, 'siteErr.upstream'),
  R(/^The target cannot be one of the site's own domains$/, 'siteErr.upstreamOwn'),
  R(/^This target (address )?is not allowed$/, 'siteErr.upstreamForbidden'),
  R(/^Unknown WAF mode$/, 'siteErr.waf'),
  R(/^Disabled sites are not rendered$/, 'siteErr.disabled'),
  R(/^Disabled ingest hosts are not rendered$/, 'siteErr.disabled'),
  R(/^Site has no ingest host$/, 'siteErr.noIngest'),
  R(/^The site has no ingest host$/, 'siteErr.noIngest'),
  R(/^No file given$/, 'siteErr.noFile'),
  R(/^Token: 32–128 characters/, 'siteErr.token'),
  R(/^Invalid ACME alias/, 'siteErr.alias'),
  R(/^Invalid e-mail address$/, 'siteErr.email'),
  R(/^Unknown site$/, 'siteErr.unknownSite'),
  R(/^A certificate job is already running$/, 'siteErr.certRunning'),
  R(/^Set the Let's Encrypt e-mail and the ACME alias first$/, 'siteErr.acmeMissing'),
  R(/^The site uses the shared certificate$/, 'siteErr.certShared'),
  R(/^nginx rejected the configuration – nothing changed$/, 'siteErr.nginxRejected'),
  R(/^Docker not reachable$/, 'siteErr.dockerDown'),
  R(/^Saved, but nginx did not restart/, 'siteErr.notRestarted'),
  R(/^The ingest folder (has the wrong group or mode|is missing on the host) – run sudo \.\/setup\.sh$/, 'siteErr.ingestFolder'),
  R(/^A (file|folder) of the site is not a (regular file|plain folder)/, 'siteErr.notRegular'),
  R(/^Legacy ingest files missing: (.{1,200})$/, 'siteErr.legacyMissing', (m) => ({ files: m[1] })),
  R(/^Legacy file /, 'siteErr.legacyInvalid'),
  R(/^PEM file missing or larger than 64 KB$/, 'siteErr.pemSize'),
  R(/^Empty PEM block$/, 'siteErr.pem'),
  R(/^Not a PEM /, 'siteErr.pem'),
  R(/^Exactly one PEM block expected$/, 'siteErr.pemOne'),
  R(/^1–(\d+) certificates expected$/, 'siteErr.pemChain', n(1)),
  // stack settings
  R(/^Values missing$/, 'siteErr.nothing'),
  R(/^Nothing to change$/, 'siteErr.nothing'),
  R(/^Unknown setting$/, 'siteErr.setting'),
  R(/^Invalid value for [A-Z0-9_]+$/, 'sysErr.value'),
  R(/^Host name already used by a site$/, 'sysErr.hostUsed'),
  R(/^[A-Z0-9_]+ equals the gateway$/, 'sysErr.gateway'),
  R(/^[A-Z0-9_]+ is not inside ([A-Z0-9_]+)$/, 'sysErr.outside'),
  R(/^[A-Z0-9_]+ is the network or broadcast address$/, 'sysErr.netAddr'),
  R(/^Edge and dashboard need different addresses$/, 'sysErr.sameIp'),
];

/** the message in the person's language; unknown text is returned unchanged */
export function siteMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message !== 'string' || !message) return t('siteErr.setting');
  for (const [re, key, vars] of RULES) {
    const m = re.exec(message);
    if (m) return t(key, vars ? vars(m) : undefined);
  }
  return message.slice(0, 300);
}

/** true when a message has an entry (for the coverage test) */
export const knownSiteMessage = (message: string) => RULES.some(([re]) => re.test(message));
