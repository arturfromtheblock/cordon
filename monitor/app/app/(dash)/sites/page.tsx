import { pageUser } from '@/lib/auth';
import { agent } from '@/lib/control';
import { getT } from '@/lib/i18n/server';
import { certReady, tokenInEffect } from '@/lib/dns-providers';
import { AGENT, call, jobViews, publicSitesReport, type AcmeReport, type CertJob, type SitesReport, type StackReport } from '@/lib/sites-client';
import { cardHealth, readHealth, readSitesFile, siteCert, mainCert } from '@/lib/sites-view';
import { setting } from '@/lib/db';
import { readConfig } from '@/lib/notify/config';
import { siteMessage } from '@/lib/site-messages';
import { SitesAdmin, type SiteCardView } from '@/components/SitesAdmin';
import { renewalOf } from '@/lib/sites-view';
import { wafEngine } from '@/lib/waf-engine';
import { WARN_DAYS } from '@/lib/ingest-pem';
import { db } from '@/lib/db';
import { botStatsBySite } from '@/lib/site-stats';
import { METHOD_DAYS, methodHint, methodRefusals } from '@/lib/method-refusals';
import { monitorSettings } from '@/lib/settings-store';
import { readBotState } from '@/lib/ua-rules-run';
import { readApps, readKev, readState, vulnCheckOn } from '@/lib/vulns-store';
import { softwareView } from '@/lib/vulns-view';
import { readUploads } from '@/lib/vulns-upload';
import { LOGIN_AGENT, loginState, parseLogin } from '@/lib/app-login';
import { loginAddresses } from '@/lib/site-login';

export const dynamic = 'force-dynamic';

export default async function SitesPage() {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const T = await getT();
  const { t, f } = T;
  const canEdit = me.perms.has('sites');
  const [rep, jobsRep, acmeRep, stackRep, engine, botState, loginRep] = await Promise.all([
    call<SitesReport>(agent, 'GET', AGENT.sites, undefined, t),
    call<{ running: boolean; jobs: CertJob[] }>(agent, 'GET', AGENT.certJobs, undefined, t),
    canEdit ? call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t) : Promise.resolve(null),
    canEdit ? call<StackReport>(agent, 'GET', AGENT.stack, undefined, t) : Promise.resolve(null), // is the deSEC token in effect?
    wafEngine(agent), // a site's "on" follows the global engine: in trial mode (DetectionOnly) it only logs
    readBotState(agent), // the form warns when the bot check is switched on but nginx cannot run it
    canEdit ? call<unknown>(agent, 'GET', LOGIN_AGENT.state, undefined, t) : Promise.resolve(null), // an agent before v1.2.3 has none
  ]);
  const signIn = loginRep?.ok ? parseLogin(loginRep.data) : null;
  // agent not reachable: show what sites.json says, read-only
  const sites = rep.ok ? rep.data.sites : readSitesFile() ?? [];
  const managed = rep.ok ? rep.data.managed : readSitesFile() !== null;
  const main = mainCert();
  const now = Date.now();
  const days = (ms: number) => Math.floor((ms - now) / 86400000);
  const jobs = jobsRep.ok ? jobsRep.data.jobs : [];
  // target health from the agent's health.json; the certificate turns amber at the notification threshold
  const health = readHealth();
  const certWarnDays = readConfig(setting).thresholds.certDays;
  // the legacy ingest host (INGEST_DOMAIN from .env) forwards to the env upstream: shown on the site with that target,
  // or on the only site
  const lh = rep.ok ? rep.data.legacyHost ?? null : null;
  const legacyFor = lh ? (sites.find((s) => lh.upstream !== null && s.upstream === lh.upstream) ?? (sites.length === 1 ? sites[0] : null))?.id ?? null : null;
  // bot check per site over the last 24 hours (one query for all sites)
  const checked = sites.filter((s) => s.botCheck && s.botCheck.mode !== 'off');
  const botBy = checked.length ? botStatsBySite(db(), now - 86400000, now, checked) : new Map();
  // PUT, PATCH, DELETE the firewall refused (hint in the site form, so only for people who can edit); fewer days when the
  // logs are kept for a shorter time
  const keep = monitorSettings();
  const methodDays = Math.min(METHOD_DAYS, keep.keepRequestsDays, keep.keepEventsDays);
  const refusedBy = canEdit ? methodRefusals(db(), now - methodDays * 86400000, now, sites.filter((s) => s.waf === 'on' && s.kind !== 'login')) : new Map();
  // known vulnerabilities per target, from the last check (lib/vulns-run.ts)
  const vulnApps = new Map(readApps(db()).map((a) => [a.app, a]));
  const uploads = readUploads(db());
  const vulnState = readState(db()), kevAt = readKev(db())?.at ?? null;
  const cards: SiteCardView[] = sites.map((s) => {
    const bs = botBy.get(s.id) ?? null;
    const hint = methodHint(s, refusedBy.get(s.id));
    const own = s.cert === 'own' ? siteCert(s.id) : null;
    const used = own ?? main;
    const state = rep.ok ? rep.data.state[s.id] ?? null : null;
    const r = renewalOf(s, state, own, jobs, now);
    // the ingest server certificate is checked at upload only: warn on the card when it runs out
    const ingEnd = state?.ingest?.notAfter ? Date.parse(state.ingest.notAfter) : NaN;
    const ingDays = Number.isFinite(ingEnd) ? days(ingEnd) : null;
    const ch = cardHealth(s, health, used ? used.notAfter : null, now);
    return {
      site: s,
      state,
      health: ch.health === null ? null : { state: ch.health.state, ms: ch.health.ms, since: ch.health.since === null ? null : f.day(ch.health.since) === f.day(now) ? f.hm(ch.health.since) : f.when(ch.health.since) },
      certDaysLeft: ch.certDaysLeft,
      bot: s.botCheck && s.botCheck.mode !== 'off' ? { checked: f.n(bs?.checked ?? 0), passed: f.n(bs?.passed ?? 0), notSolved: f.n(bs?.notSolved ?? 0) } : null,
      cert: {
        mode: s.cert, ownPresent: !!own,
        expires: used ? f.day(used.notAfter) : null, days: used ? days(used.notAfter) : null, selfSigned: used ? used.selfSigned : null,
      },
      renewal: r === null ? null : {
        tone: r.kind === 'auto' ? 'ok' : r.kind === 'running' ? 'info' : r.kind === 'failed' || r.kind === 'overdue' ? 'bad' : 'warn',
        text: r.kind === 'auto' ? (r.issued !== null && r.next !== null ? t('sites.renew.auto', { issued: f.day(r.issued), next: f.day(r.next) }) : t('sites.renew.autoShort'))
          : r.kind === 'overdue' ? t('sites.renew.overdue', { day: f.day(r.notAfter), n: r.days })
          : r.kind === 'failed' ? t('sites.renew.failed', { when: f.ago(r.at) }) : t(`sites.renew.${r.kind}`),
      },
      ingestCert: ingDays === null || ingDays >= WARN_DAYS ? null : ingDays < 0
        ? { tone: 'bad', text: t('sites.ingestCertExpired', { date: f.day(ingEnd) }) }
        : { tone: 'warn', text: t('sites.ingestCertExpiring', { date: f.day(ingEnd), n: ingDays }) },
      legacyIngest: lh && legacyFor === s.id ? lh.hostname : null,
      methodsRefused: hint.length ? t('sites.methodsRefused', { n: methodDays, list: hint.map(([m, n]) => `${m} ${f.n(n)}`).join(', ') }) : null,
      software: softwareView(vulnApps.get(s.upstream), vulnState, kevAt, T, now, vulnCheckOn(db()), uploads.get(s.upstream)),
      updated: s.updated ? t('sites.updated', { when: f.ago(Date.parse(s.updated)), by: s.updatedBy ?? '–' }) : null,
    };
  });
  const acme = acmeRep && acmeRep.ok ? acmeRep.data : null;
  const acmeReady = acme ? certReady(acme, tokenInEffect(stackRep?.ok ? stackRep.data : null)) : null;
  const listError = rep.ok && rep.data.error ? t('sites.listError', { site: rep.data.error.site ?? '–', message: siteMessage(rep.data.error.message, t) }) : null;

  return (
    <>
      <div className="page-head">
        <div><h1>{t('nav.sites')}</h1><p className="lead">{t('sites.lead')}</p></div>
      </div>
      {!rep.ok ? <p className="note bad" role="status">{t('sites.agentDown', { error: rep.json.error })}</p> : null}
      {listError ? <p className="note bad" role="status">{listError}</p> : null}
      {rep.ok && publicSitesReport(rep.data, t).sync ? <p className="note bad" role="status">{t('sites.syncError')}</p> : null}
      <SitesAdmin sites={cards} jobs={jobViews(jobs, t, f.ago)} legacyIngest={rep.ok && rep.data.legacyIngest === true} jobsRunning={jobsRep.ok && jobsRep.data.running} canEdit={canEdit} agentOk={rep.ok}
        managed={managed} acmeReady={acmeReady} wafTrial={engine === 'DetectionOnly'} certWarnDays={certWarnDays} botState={botState}
        login={signIn ? { switchedOn: signIn.on && signIn.wanted, running: loginState(signIn) === 'running', addresses: loginAddresses(sites) } : null} />
    </>
  );
}
