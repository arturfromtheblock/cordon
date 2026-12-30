// The setup assistant (admins only): one topic per step, each step loads only what it shows. The forms are those of the
// settings pages; what is saved here is saved there. The state is kept in lib/setup-state.ts.
import Link from 'next/link';
import { redirect } from 'next/navigation';
import { clientIp, pageUser } from '@/lib/auth';
import { agent, backupStatus, updateStatus } from '@/lib/control';
import { db, setting } from '@/lib/db';
import { isDemo } from '@/lib/demo-flag';
import { getT } from '@/lib/i18n/server';
import { firstParams } from '@/lib/range';
import { readSetup } from '@/lib/setup-state';
import { isSetupStep, setupHref, type FeatureKey } from '@/lib/setup-steps';
import { SetupFrame } from '@/components/SetupFrame';
import { OwnAddress, SetupFeatures, SetupSites, type SetupSite } from '@/components/SetupParts';
import { LanguageSetting } from '@/components/LanguageSetting';
import { LocalNetsSettings } from '@/components/LocalNetsSettings';
import { CnameList } from '@/components/CnameList';
import { CopyField } from '@/components/IngestForm';
import { InviteSettings } from '@/components/InviteSettings';
import { Banner, CertSection } from '@/components/SystemSettings';
import { AGENT, call, fallbackSite, jobViews, type AcmeReport, type CertJob, type SitesReport, type StackReport } from '@/lib/sites-client';
import type { StackKey } from '@/lib/sites';
import { isHosted, viaTunnel } from '@/lib/hosted';
import { localNetsView, type LocalNetsReport } from '@/lib/local-nets';
import { monitorSettings, monitorSettingsView } from '@/lib/settings-store';
import { readInviteSettings } from '@/lib/invite-settings';
import { certReady, cnameRecords, tokenInEffect } from '@/lib/dns-providers';
import { mainCert, openSetupSteps, primaryDomain, readHealth, readSitesFile, siteCert, siteHealth, type StartStep } from '@/lib/sites-view';
import { wafEngine } from '@/lib/waf-engine';
import { readBotState } from '@/lib/ua-rules-run';
import { readDetect } from '@/lib/detect-run';
import { readBanPaths } from '@/lib/ban-paths-run';
import { bpPresetById, bpPresetMissing } from '@/lib/ban-path-presets';
import { parseWafAuto } from '@/lib/waf-auto';
import { loginCountryOn } from '@/lib/login-country';
import { vulnCheckOn } from '@/lib/vulns-store';
import { readConfig } from '@/lib/notify/config';
import { readGeoPolicy } from '@/lib/geo-policy-store';
import { readFailoverConfig } from '@/lib/failover-store';
import { PRESETS } from '@/lib/threat-presets';
import { readForward } from '@/lib/forward-store';
import { LOGIN_AGENT, loginState, parseLogin } from '@/lib/app-login';
import { loginAddresses } from '@/lib/site-login';

export const dynamic = 'force-dynamic';

type T = Awaited<ReturnType<typeof getT>>;
/** the list of the Tor network, added to every new database by the schema */
const TOR_URL = PRESETS.find((p) => p.id === 'tor')!.url;
/** what already protects, by the mode the firewall runs in: a new installation only logs */
const FEATURES_LEAD = { On: 'setup.lead.features', DetectionOnly: 'setup.lead.features.log', Off: 'setup.lead.features.off', unknown: 'setup.lead.features.unknown' } as const;
const text = (x: unknown) => (typeof x === 'string' ? x : '');

export default async function SetupPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  if (!me.perms.has('admin')) redirect('/');
  const T = await getT();
  const { t } = T;
  const saved = readSetup(db());
  const want = firstParams(await searchParams).step;
  const running = saved.state === 'open' || saved.state === 'later';
  const step = isSetupStep(want) ? want : running ? saved.step : 'language';
  return (
    <>
      <div className="page-head"><div><h1>{t('setup.title')}</h1>{step === 'language' ? <p className="lead">{t('setup.lead')}</p> : null}</div></div>
      <SetupFrame step={step} lead={t(step === 'features' ? FEATURES_LEAD[await wafEngine(agent) ?? 'unknown'] : step === 'basics' && isHosted() ? 'setup.lead.basics.hosted' : `setup.lead.${step}`)} running={running} demo={isDemo()}>
        {step === 'language' ? <Language t={t} />
          : step === 'basics' ? await Basics(T)
          : step === 'mail' ? <Mail email={me.email} />
          : step === 'certs' ? await Certs(T)
          : step === 'sites' ? await Sites(T)
          : step === 'features' ? await Features(running)
          : await Finish(T)}
      </SetupFrame>
    </>
  );
}

function Language({ t }: { t: T['t'] }) {
  return (
    <section className="card" aria-label={t('language.title')}>
      <LanguageSetting />
      <p className="muted small">{t('setup.language.other')}</p>
    </section>
  );
}

const pendingKeys = (s: StackReport | null) => (s ? Object.keys(s.pending) as StackKey[] : []);

/** the sites and, while none is saved, the one from .env */
async function siteList(t: T['t']) {
  const rep = await call<SitesReport>(agent, 'GET', AGENT.sites, undefined, t);
  return { ok: rep.ok, sites: rep.ok ? rep.data.sites : readSitesFile() ?? [], fallback: rep.ok ? fallbackSite(rep.data, primaryDomain([])) : null };
}
/** domains whose certificate is requested here (or with cert.sh for the site from .env) */
const certDomains = ({ sites, fallback }: Awaited<ReturnType<typeof siteList>>) => [...sites.filter((s) => s.enabled && s.cert === 'own').flatMap((s) => s.domains), ...(fallback?.domains ?? [])];

async function Basics({ t }: T) {
  const [stack, nets, myIp] = await Promise.all([
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<LocalNetsReport>(agent, 'GET', AGENT.localNets, undefined, t),
    clientIp(),
  ]);
  const cur = stack.ok ? stack.data.current : null;
  const m = monitorSettingsView();
  const hosted = isHosted();
  const at = `${text(cur?.MONITOR_BIND) || '127.0.0.1'}:${text(cur?.MONITOR_PORT) || '8080'}`;
  const facts: [label: string, value: string, help?: string][] = cur ? [
    ...(hosted ? [
      [t('setup.net.edge'), [m.ownAddresses[0], t('setup.net.edgePort')].filter(Boolean).join(' · '), t('setup.net.edgeHelp.hosted')],
      [t('setup.net.dashboard'), [at, text(cur.MONITOR_HOSTNAME)].filter(Boolean).join(' · '), t(viaTunnel() ? 'setup.net.dashboardHelp.tunnel' : 'setup.net.dashboardHelp.vpn')],
    ] : [
      [t('setup.net.edge'), text(cur.CORDON_IP), t('setup.net.edgeHelp')],
      [t('setup.net.dashboard'), [text(cur.MONITOR_IP), text(cur.MONITOR_HOSTNAME)].filter(Boolean).join(' · '), t('setup.net.dashboardHelp')],
      [t('setup.net.router'), text(cur.LAN_GATEWAY)],
    ]) as [string, string, string?][],
    [t('setup.net.dns'), [text(cur.LAN_DNS_1), text(cur.LAN_DNS_2)].filter(Boolean).join(', ')],
    [t('setup.net.tz'), text(cur.TZ)],
  ] : [];
  const pending = pendingKeys(stack.ok ? stack.data : null);
  return (
    <>
      {pending.length ? <Banner pending={pending} /> : null}
      <div className="row setup-pair">
        <section className="card" aria-labelledby="setup-net-h">
          <h3 id="setup-net-h">{t('setup.net.title')}</h3>
          {stack.ok ? (
            <dl className="setup-facts">
              {facts.map(([label, value, help]) => <div key={label}><dt>{label}{help ? <span className="small faint">{help}</span> : null}</dt><dd className="mono">{value || '–'}</dd></div>)}
            </dl>
          ) : <p className="note bad" role="status">{t('sys.stackUnavailable', { error: stack.json.error })}</p>}
          <p className="card-foot"><Link href="/settings?tab=system">{t('setup.net.change')}</Link></p>
        </section>
        <OwnAddress value={m.ownAddresses} hosted={hosted} />
      </div>
      <details className="wiz-more setup-more">
        <summary>{t(hosted ? 'setup.nets.more.hosted' : 'setup.nets.more')}</summary>
        <LocalNetsSettings error={nets.ok ? null : nets.json.error}
          v={nets.ok ? localNetsView(nets.data, { localNets: text(cur?.LOCAL_NETS), vpnPrefixes: m.vpnPrefixes, me: viaTunnel() ? null : myIp || null, lan: text(cur?.LAN_SUBNET) || null, hosted }) : null} />
      </details>
    </>
  );
}

function Mail({ email }: { email: string }) {
  const inv = readInviteSettings();
  return <section className="card"><InviteSettings delivery={inv.delivery} smtp={inv.smtp ? { ...inv.smtp } : null} secretOk={inv.secretOk} myEmail={email} /></section>;
}

async function Certs({ t }: T) {
  const [stackRep, acmeRep, list] = await Promise.all([
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t),
    siteList(t),
  ]);
  const stack = stackRep.ok ? stackRep.data : null, acme = acmeRep.ok ? acmeRep.data : null;
  const pending = pendingKeys(stack);
  const cname = acme ? cnameRecords(acme, certDomains(list)) : null;
  return (
    <>
      <p className="note">{t('setup.certs.first')}</p>
      {pending.length ? <Banner pending={pending} /> : null}
      <CertSection key={`c-${acme?.email}-${acme?.alias}-${JSON.stringify(acme?.dns)}`} stack={stack} acme={acme} acmeError={acmeRep.ok ? null : acmeRep.json.error} />
      {cname ? (
        <section className="card" aria-labelledby="setup-cname-h">
          <h3 id="setup-cname-h">{t('setup.cname.title')}</h3>
          <p className="muted small">{t('setup.cname.text')} {t(cname.names.length ? 'setup.cname.short' : 'setup.cname.none')}</p>
          <CnameList {...cname} />
        </section>
      ) : null}
    </>
  );
}

async function Sites({ t, f }: T) {
  const [rep, stackRep, jobsRep, acmeRep, engine, botState, loginRep] = await Promise.all([
    siteList(t),
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<{ running: boolean; jobs: CertJob[] }>(agent, 'GET', AGENT.certJobs, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t),
    wafEngine(agent),
    readBotState(agent),
    call<unknown>(agent, 'GET', LOGIN_AGENT.state, undefined, t),
  ]);
  const signIn = loginRep.ok ? parseLogin(loginRep.data) : null;
  const now = Date.now(), main = mainCert();
  const stack = stackRep.ok ? stackRep.data : null, pending = pendingKeys(stack);
  const certState = (c: ReturnType<typeof mainCert>): Pick<SetupSite, 'tone' | 'state'> => !c ? { tone: 'warn', state: t('setup.cert.none') }
    : c.selfSigned ? { tone: 'warn', state: t('setup.cert.self') }
    : c.notAfter < now ? { tone: 'bad', state: t('setup.cert.expired') }
    : { tone: 'ok', state: t('setup.cert.ok', { day: f.day(c.notAfter) }) };
  const sites: SetupSite[] = rep.sites.map((s) => {
    const state = s.enabled ? certState(s.cert === 'own' ? siteCert(s.id) : main) : { tone: 'neutral' as const, state: t('setup.cert.off') };
    return { id: s.id, domain: s.domains[0] ?? s.id, more: Math.max(0, s.domains.length - 1), target: s.kind === 'login' ? t('sites.loginAddressBadge') : s.kind === 'dashboard' ? t('sites.dashboardBadge') : s.upstream, ...state, request: s.enabled && s.cert === 'own' && state.tone !== 'ok' };
  });
  return (
    <>
    {pending.length ? <Banner pending={pending} /> : null}
    <SetupSites sites={sites} fallback={rep.fallback ? { ...rep.fallback, ...certState(main) } : null} tokenWaits={pending.includes('DESEC_TOKEN') && tokenInEffect(stack) === false} jobs={jobViews(jobsRep.ok ? jobsRep.data.jobs : [], t, f.ago)} jobsRunning={jobsRep.ok && jobsRep.data.running} agentOk={rep.ok}
      acmeReady={acmeRep.ok ? certReady(acmeRep.data, tokenInEffect(stack)) : null} wafTrial={engine === 'DetectionOnly'} botState={botState} ownCert={!main || main.selfSigned}
      login={signIn ? { switchedOn: signIn.on && signIn.wanted, running: loginState(signIn) === 'running', addresses: loginAddresses(rep.ok ? rep.sites : []) } : null} />
    </>
  );
}

async function Features(running: boolean) {
  const d = db();
  const { t } = await getT();
  const [detect, paths, up, backup, loginRep] = await Promise.all([readDetect(agent), readBanPaths(agent), updateStatus(true), backupStatus(), call<unknown>(agent, 'GET', LOGIN_AGENT.state, undefined, t)]);
  const signIn = loginRep.ok ? parseLogin(loginRep.data) : null;
  const waf = parseWafAuto(up?.waf);
  const tor = d.prepare('SELECT id, enabled FROM threat_lists WHERE url = ?').get(TOR_URL) as { id: number; enabled: number } | undefined;
  const lists = (d.prepare('SELECT COUNT(*) AS n FROM threat_lists WHERE enabled = 1 AND url <> ?').get(TOR_URL) as { n: number }).n;
  const set = typeof detect === 'object' ? detect.set : null;
  // a group counts as switched on as soon as one of its paths is there: single ones may have been removed on purpose
  const groups = paths === 'unavailable' ? null : ['vcs', 'secrets'].filter((id) => { const p = bpPresetById(id); return p && bpPresetMissing(p, paths.rules).length === p.paths.length; });
  const st = (v: boolean | null | undefined) => (v === undefined || v === null ? 'unknown' as const : v ? 'on' as const : 'off' as const);
  const state: Record<FeatureKey, 'on' | 'off' | 'unknown'> = {
    attack: st(set?.bots.attack), decoy: st(set?.decoyPath), watch: st(set?.watch), secrets: st(groups && !groups.length), country: st(loginCountryOn(d)),
    tor: st(tor ? tor.enabled === 1 : null), waf: st(waf?.enabled), updates: st(up?.autoCheck), vulns: st(vulnCheckOn(d)),
  };
  const geo = readGeoPolicy();
  const linked = {
    notify: readConfig(setting).channels.some((c) => c.enabled), filter: geo ? geo.countries.length > 0 : null, lists: lists > 0,
    applogin: signIn ? signIn.on : null, bot: (readSitesFile() ?? []).some((s) => s.botCheck && s.botCheck.mode !== 'off'), backup: backup ? backup.configured : null,
    failover: readFailoverConfig(d).enabled, forward: readForward(d).enabled,
  };
  return <SetupFeatures state={state} linked={linked} now={{ groups: groups ?? [], wafHour: waf?.hour ?? 4, torId: tor?.id ?? null }} running={running} />;
}

/** where the assistant itself settles an open step */
const OPEN_HREF: Partial<Record<StartStep, string>> = { site: setupHref('sites'), siteCert: setupHref('sites') };

async function Finish({ t }: T) {
  const [stack, acme, list, engine] = await Promise.all([
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t),
    siteList(t),
    wafEngine(agent),
  ]);
  const pending = pendingKeys(stack.ok ? stack.data : null);
  const cname = acme.ok ? cnameRecords(acme.data, certDomains(list)) : null;
  const sites = list.sites.filter((s) => s.enabled);
  const own = monitorSettings().ownAddresses;
  const edge = stack.ok ? text(stack.data.current.CORDON_IP) : '';
  const health = readHealth(), now = Date.now();
  const down = sites.filter((s) => siteHealth(health, s.id, now)?.state === 'down').map((s) => s.domains[0] ?? s.id);
  // the firewall's mode stands in its own card
  const open = openSetupSteps(engine, undefined, true).filter((s) => s !== 'waf');
  const hosted = isHosted();
  const address = own.length ? own.join(', ') : t(hosted ? 'setup.todo.dns.address.hosted' : 'setup.todo.dns.address');
  const domains = [...new Set(sites.filter((s) => !s.lanOnly).flatMap((s) => s.domains).concat(list.fallback?.domains ?? []))];
  return (
    <>
      {pending.length ? <Banner pending={pending} /> : null}
      {open.length ? (
        <section className="card" aria-labelledby="setup-open-h">
          <h3 id="setup-open-h">{t('setup.open.title')}</h3>
          <ul className="start-steps">
            {open.map((x) => <li key={x}><Link href={OPEN_HREF[x] ?? (x === 'countries' ? '/settings?tab=countries' : '/settings?tab=system')}><b>{t(`start.${x}.title`)}</b><span>{t(`start.${x}.text`)}</span></Link></li>)}
          </ul>
          <p className="card-foot">{t('setup.open.foot')}</p>
        </section>
      ) : null}
      <section className="card" aria-labelledby="setup-todo-h">
        <h3 id="setup-todo-h">{t('setup.todo.title')}</h3>
        <ol className="setup-todo">
          {pending.length ? (
            <li>
              <h4>{t('setup.todo.apply.title')}</h4>
              <p>{t('setup.todo.apply.text')}</p>
              <div className="setup-cmd"><CopyField value="sudo ./setup.sh --apply" label={t('sys.applyCommand')} /></div>
            </li>
          ) : null}
          <li>
            <h4>{t('setup.todo.dns.title')}</h4>
            {domains.length ? (
              <>
                <p>{t(hosted ? 'setup.todo.dns.text.hosted' : 'setup.todo.dns.text')}</p>
                <ul className="setup-dns">{domains.map((d) => <li key={d}><span className="mono">{d}</span><span className="faint">A</span><span className={own.length ? 'mono' : 'muted'}>{address}</span></li>)}</ul>
              </>
            ) : <p>{t(hosted ? 'setup.todo.dns.noSite.hosted' : 'setup.todo.dns.noSite')}</p>}
          </li>
          {cname?.names.length ? <li><h4>{t('setup.cname.title')}</h4><p>{t('setup.cname.text')} {t('setup.cname.short')}</p><CnameList {...cname} /></li> : null}
          {hosted ? <li><h4>{t('setup.todo.firewall.title')}</h4><p>{t('setup.todo.firewall.text')}</p></li>
            : <li><h4>{t('setup.todo.port.title')}</h4><p>{t('setup.todo.port.text', { ip: edge || t('setup.todo.port.edge') })}</p></li>}
          <li>
            <h4>{t('setup.todo.app.title')}</h4>
            <p>{t('setup.todo.app.text')}</p>
            {down.length ? <p className="note bad small">{t('setup.todo.app.unreachable', { sites: down.join(', ') })}</p> : null}
          </li>
          <li>
            <h4>{t('setup.todo.waf.title')}</h4>
            <p>{engine === 'On' ? t('setup.todo.waf.on') : <>{t('setup.todo.waf.text')} <Link href="/settings?tab=system">{t('setup.todo.waf.link')}</Link></>}</p>
          </li>
        </ol>
      </section>
    </>
  );
}
