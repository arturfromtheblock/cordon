import fs from 'node:fs';
import { SettingsNav } from '@/components/SettingsNav';
import path from 'node:path';
import { clientIp, currentSessionId, pageUser, requestVia, MIN_PASSWORD } from '@/lib/auth';
import { ingestStatus } from '@/lib/ingest';
import { db, get, setting, DATA_DIR } from '@/lib/db';
import { PasswordForm } from '@/components/PasswordForm';
import { PeopleAdmin, type PersonView } from '@/components/PeopleAdmin';
import { RolesAdmin } from '@/components/RolesAdmin';
import { InviteSettings } from '@/components/InviteSettings';
import { MySessions } from '@/components/MySessions';
import { activity, listInvites, listPeople, ownSessions } from '@/lib/users-admin';
import { listRoles } from '@/lib/roles';
import { readInviteSettings } from '@/lib/invite-settings';
import { PasskeyAdmin } from '@/components/PasskeyAdmin';
import { passkeyConfig, userPasskeys } from '@/lib/webauthn';
import { readAppearance } from '@/lib/appearance-store';
import { AppearanceSettings } from '@/components/Appearance';
import { GeoPolicyForm } from '@/components/GeoPolicyForm';
import { readGeoApplied, readGeoPolicy } from '@/lib/geo-policy-store';
import { effectiveGeoPolicy } from '@/lib/geo-policy';
import { ISO_COUNTRIES } from '@/lib/iso-countries';
import { countryName, flagEmoji } from '@/lib/country';
import { mapTraffic } from '@/lib/queries';
import { getRange } from '@/lib/range';
import { edgeCountry, homeCountry } from '@/lib/worldmap';
import { readLogsView } from '@/lib/logs';
import { getT } from '@/lib/i18n/server';
import type { T } from '@/lib/i18n';
import type { TKey } from '@/lib/i18n';
import { LanguageSetting } from '@/components/LanguageSetting';
import { ownSessionView } from '@/lib/session-view';
import { monitorSettings, monitorSettingsView } from '@/lib/settings-store';
import { agent, backupStatus, updateStatus } from '@/lib/control';
import { backupView } from '@/lib/backup';
import { BackupSettings } from '@/components/BackupSettings';
import { SettingsTransfer } from '@/components/SettingsTransfer';
import { AGENT, call, type AcmeReport, type StackReport } from '@/lib/sites-client';
import { SystemSettings } from '@/components/SystemSettings';
import { LocalNetsSettings } from '@/components/LocalNetsSettings';
import { isHosted, viaTunnel } from '@/lib/hosted';
import { baseUrl } from '@/lib/links';
import { localNetsView, type LocalNetsReport } from '@/lib/local-nets';
import { PasswordPromptSettings } from '@/components/PasswordPromptSettings';
import { stepUpSkip } from '@/lib/stepup-store';
import { WafAutoSettings } from '@/components/WafAutoSettings';
import { parseWafAuto, wafAutoView } from '@/lib/waf-auto';
import { FailoverSettings } from '@/components/FailoverSettings';
import { FrontCard } from '@/components/FrontCard';
import { failoverView } from '@/lib/failover-view';
import { hasFailoverToken, readFailoverConfig, readFailoverState } from '@/lib/failover-store';
import { ForwardSettings } from '@/components/ForwardSettings';
import { forwardView } from '@/lib/forward-view';
import { backlog, readForward, readForwardState } from '@/lib/forward-store';
import { LoginCountrySettings } from '@/components/LoginCountrySettings';
import { DASHBOARD_SITE, knownCountries, loginCountryOn } from '@/lib/login-country';
import { NotificationSettings, type NotifyAdmin } from '@/components/NotificationSettings';
import { secretKeyOk } from '@/lib/secret-box';
import { EVENTS, MAX_CHANNELS, MAX_RECIPIENTS, THRESHOLD_LIMITS, URGENT, readConfig } from '@/lib/notify/config';
import { lastDeliveries, modeChanges, recentNotifications } from '@/lib/notify/recent';
import { lastView, recentView } from '@/lib/notify/view';
import { LOGIN_WINDOW_MIN } from '@/lib/notify/rules';
import { readSitesFile } from '@/lib/sites-view';
import { AccessSettings } from '@/components/AccessSettings';
import { DomainPasskey } from '@/components/DomainPasskey';
import { loadAccess } from '@/lib/access-view';
import { dashboardDomain } from '@/lib/access';
import { AppLoginSettings } from '@/components/AppLogin';
import { loadAppLogin } from '@/lib/app-login-server';
import Link from 'next/link';
import { ChecksSettings } from '@/components/ChecksSettings';
import { vulnCheckOn } from '@/lib/vulns-store';
import { readSetup } from '@/lib/setup-state';
import { setupHref } from '@/lib/setup-steps';

export const dynamic = 'force-dynamic';

function dbSize(): number | null {
  try {
    return fs.readdirSync(DATA_DIR).filter((f) => /\.(db|sqlite|sqlite3)(-wal)?$/.test(f))
      .reduce((s, f) => s + fs.statSync(path.join(DATA_DIR, f)).size, 0);
  } catch { return null; }
}

/** the sections of the page, each with its own address (?tab=…); people, roles and invitations only for admins */
const TABS = [
  { key: 'account', admin: false },
  { key: 'people', admin: true },
  { key: 'roles', admin: true },
  { key: 'invitations', admin: true },
  { key: 'access', admin: true },
  { key: 'apps', admin: true },
  { key: 'countries', admin: false },
  { key: 'system', admin: true },
  { key: 'backup', admin: true },
  { key: 'notifications', admin: false },
  { key: 'data', admin: false },
] as const;
type Tab = (typeof TABS)[number]['key'];
const tabLabel = (k: Tab): TKey => `settings.tab.${k}`;

export default async function Settings({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null;
  const T = await getT();
  const { t } = T;
  const perms = me.perms;
  const isAdmin = perms.has('admin');
  const tabs = TABS.filter((x) => !x.admin || isAdmin);
  const want = (await searchParams).tab;
  const tab: Tab = tabs.find((x) => x.key === want)?.key ?? 'account';
  const lead = (k: Tab) => k === 'account'
    ? t('settings.lead.account', { email: me.email, role: me.role ?? t('settings.lead.noRole') })
    : t(`settings.lead.${k}`);
  return (
    <>
      <div className="page-head">
        <div><h1>{t('settings.title')}</h1><p className="lead">{isAdmin ? t('settings.leadAdmin') : t('settings.lead')}</p></div>
      </div>
      <div className="settings">
        <SettingsNav tabs={tabs.map((x) => ({ key: x.key, label: t(tabLabel(x.key)) }))} current={tab} />
        <div className="settings-body">
          <div className="settings-sec"><h2 style={{ fontSize: 24 }}>{t(tabLabel(tab))}</h2><p className="lead">{lead(tab)}</p></div>
          {tab === 'account' ? await AccountTab(me) : null}
          {tab === 'people' || tab === 'roles' || tab === 'invitations' ? AdminTab(tab, me, T) : null}
          {tab === 'access' && isAdmin ? await AccessTab(me, T) : null}
          {tab === 'apps' && isAdmin ? <AppLoginSettings v={await loadAppLogin(T)} /> : null}
          {tab === 'countries' ? CountriesTab(perms, T) : null}
          {tab === 'system' ? await SystemTab(me, T) : null}
          {tab === 'backup' ? await BackupTab(me, T) : null}
          {tab === 'notifications' ? NotificationsTab(me, T) : null}
          {tab === 'data' ? DataTab(T) : null}
        </div>
      </div>
    </>
  );
}

type Me = NonNullable<Awaited<ReturnType<typeof pageUser>>>;

async function AccessTab(me: Me, T: T) {
  const v = await loadAccess(T, await requestVia()), host = v.dash?.domains[0];
  return <AccessSettings v={v} passkeys={userPasskeys(me.id).filter((p) => host && p.rp === host).length} />;
}

async function AccountTab(me: Me) {
  const T = await getT();
  const { t, f } = T;
  const via = await requestVia(), domain = dashboardDomain(readSitesFile());
  const pk = passkeyConfig(via), keys = userPasskeys(me.id);
  const tls = via !== null || process.env.CORDON_TLS === '1';
  const host = (process.env.MONITOR_HOSTNAME || '').trim();
  return (
    <>
      <section className="card" aria-labelledby="appearance-h">
        <div className="card-head"><h3 id="appearance-h">{t('pg.settings.appearance')}</h3><span className="faint small">{t('language.saved')}</span></div>
        <AppearanceSettings initial={readAppearance(me.id)} />
        <p className="card-foot">{t('pg.settings.appearanceFoot')}</p>
      </section>
      <section className="card" aria-labelledby="language-h">
        <div className="card-head"><h3 id="language-h">{t('language.title')}</h3><span className="faint small">{t('language.saved')}</span></div>
        <LanguageSetting />
        <p className="card-foot">{t('language.foot')}</p>
      </section>
      <div className="row">
        <section className="card" style={{ flex: '1 1 360px', maxWidth: 560 }}>
          <h3>{t('pg.settings.changePassword')}</h3>
          <PasswordForm mode="change" minLength={MIN_PASSWORD} />
          <p className="card-foot">{t('pg.settings.changePasswordFoot')}</p>
        </section>
        <section className="card" style={{ flex: '2 1 480px' }}>
          <h3>{t('pg.settings.sessions')}</h3>
          <MySessions initial={ownSessionView(ownSessions(db(), me.id, await currentSessionId()), T)} />
          <p className="card-foot">{t('pg.settings.sessionsFoot')}</p>
        </section>
      </div>
      <div className="row">
        <section className="card" style={{ flex: '2 1 480px' }}>
          <h3>{t('pg.settings.passkeysTitle')}</h3>
          <PasskeyAdmin rule={me.passkeyOnly} enabled={pk.enabled} reason={pk.reasonKey ? t(pk.reasonKey) : null}
            passkeys={keys.map((p) => ({ id: p.id, name: p.name, host: p.rp, created: f.when(p.created_at), used: p.last_used ? f.ago(p.last_used) : t('pg.settings.never') }))} />
          {domain ? <div className="access-own"><h4>{t('access.key.title')}</h4><DomainPasskey host={domain} count={keys.filter((p) => p.rp === domain).length} /></div> : null}
        </section>
        <section className="card" style={{ flex: '1 1 320px' }}>
          <h3>{t('pg.settings.connection')}</h3>
          <div className="list">
            <div className="li" style={{ justifyContent: 'space-between' }}><span className="muted">HTTPS</span>{tls ? <span className="badge ok">{t('pg.settings.on')}</span> : <span className="badge warn">{t('pg.settings.off')}</span>}</div>
            <div className="li" style={{ justifyContent: 'space-between' }}><span className="muted">{t('pg.settings.address')}</span><span className="ellipsis">{via ? `https://${via}` : host ? baseUrl(null) : t('pg.settings.ipOnly')}</span></div>
            <div className="li" style={{ justifyContent: 'space-between' }}><span className="muted">{t('pg.settings.passkeys')}</span>{pk.enabled ? <span className="badge ok">{t('pg.settings.available')}</span> : <span className="badge neutral">{t('pg.settings.needHttps')}</span>}</div>
          </div>
          <p className="card-foot">{tls ? t('pg.settings.httpsOn') : t('pg.settings.httpsOff')}</p>
        </section>
      </div>
    </>
  );
}

/** People, Roles and Invitations: loaded only for admins (the APIs check again) */
function AdminTab(tab: 'people' | 'roles' | 'invitations', me: Me, { t, f }: T) {
  if (!me.perms.has('admin')) return null;
  const d = db();
  const roles = listRoles(d).map((r) => ({ id: r.id, name: r.name, permissions: [...r.permissions], builtin: r.builtin, people: r.people, passkeyOnly: r.passkeyOnly, withoutPasskey: r.withoutPasskey }));
  const pk = passkeyConfig();
  const inv = readInviteSettings();
  if (tab === 'roles') return <RolesAdmin roles={roles} passkeys={{ enabled: pk.enabled, reason: pk.reasonKey ? t(pk.reasonKey) : null, ownRole: me.role_id, viaPasskey: me.viaPasskey }} />;
  if (tab === 'invitations') {
    return (
      <section className="card" aria-label={t('settings.tab.invitations')}>
        <InviteSettings delivery={inv.delivery} smtp={inv.smtp ? { ...inv.smtp } : null} secretOk={inv.secretOk} myEmail={me.email} />
      </section>
    );
  }
  const people: PersonView[] = listPeople(d).map((p) => ({
    id: p.id, email: p.email, roleId: p.role_id, role: p.role, status: p.status,
    lastLogin: p.last_login_at ? f.ago(p.last_login_at) : null, lastIp: p.last_login_ip, passkeys: p.passkeys, passkeyRule: roles.some((r) => r.id === p.role_id && r.passkeyOnly),
    sessions: p.sessions.map((x) => ({ id: x.id, agent: x.agent, ip: x.ip, signedIn: f.ago(x.created_at), active: x.last_seen ? f.ago(x.last_seen) : t('sessions.unknown') })),
    activity: activity(d, p.email, 10).map((a) => ({ when: f.when(a.ts), action: a.action, target: a.target, ok: a.ok })),
  }));
  const invites = listInvites(d).map((i) => ({ email: i.email, role: i.role, expires: f.until(i.expires_at) }));
  return <PeopleAdmin people={people} invites={invites} roles={roles.map((r) => ({ id: r.id, name: r.name }))} me={me.id} delivery={inv.delivery} />;
}

function CountriesTab(perms: Me['perms'], { t, locale }: T) {
  const geoChosen = readGeoPolicy();
  const geoRead = readGeoApplied();
  const geoApplied = geoRead === 'unavailable' ? null : geoRead;
  // no country preselected while the state at the edge is unknown – saving then needs a deliberate choice
  const geoInitial = effectiveGeoPolicy(geoChosen, geoApplied) ?? { mode: 'allow' as const, countries: [] };
  const week = mapTraffic(getRange('7d'));
  const seen = new Map(week.map((x) => [x.cc, x]));
  const geoOptions = ISO_COUNTRIES.map((cc) => ({ cc, name: countryName(cc, locale), flag: flagEmoji(cc), total: seen.get(cc)?.total ?? 0, rejected: seen.get(cc)?.rejected ?? 0 }))
    .sort((a, b) => a.name.localeCompare(b.name, locale));
  return (
    <section className="card" id="countries" aria-labelledby="countries-h">
      <div className="card-head"><h3 id="countries-h">{t('pg.settings.countryFilter')}</h3><span className="faint small">{perms.has('countries') ? (stepUpSkip().includes('countries') ? '' : t('pg.settings.savingPassword')) : t('pg.settings.readOnly')}</span></div>
      {perms.has('countries') ? (
        <GeoPolicyForm initial={geoInitial} fromEnv={!geoChosen} applied={geoApplied} unavailable={geoRead === 'unavailable'} countries={geoOptions} main={edgeCountry(week)} />
      ) : (
        <>
          <p className="muted">{!geoApplied ? t('pg.settings.geoUnknown')
            : geoApplied.mode === 'open' || (geoApplied.mode === 'allow' && geoApplied.countries.length === 0) ? t('pg.settings.geoOpen')
              : t(geoApplied.mode === 'allow' ? 'pg.settings.geoAllow' : 'pg.settings.geoBlock', { countries: geoApplied.countries.map((cc) => countryName(cc, locale)).join(', ') })}</p>
          <p className="note">{t('pg.noRole')}</p>
        </>
      )}
    </section>
  );
}

/** System: stack values applied on the host, certificate settings, live monitor settings (admins only; the API checks again) */
async function SystemTab(me: Me, T: T) {
  const { t } = T;
  if (!me.perms.has('admin')) return null;
  const [stack, acme, nets, myIp] = await Promise.all([
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t),
    call<LocalNetsReport>(agent, 'GET', AGENT.localNets, undefined, t),
    clientIp(),
  ]);
  const m = monitorSettingsView();
  const cur = stack.ok ? stack.data.current : null;
  const text = (x: unknown) => (typeof x === 'string' ? x : '');
  const netsView = nets.ok ? localNetsView(nets.data, { localNets: text(cur?.LOCAL_NETS), vpnPrefixes: m.vpnPrefixes, me: viaTunnel() ? null : myIp || null, lan: text(cur?.LAN_SUBNET) || null, hosted: isHosted() }) : null;
  const d = db();
  const fo = readFailoverConfig(d);
  const fw = readForward(d);
  const up = await updateStatus(true);
  const waf = parseWafAuto(up?.waf);
  const setup = readSetup(d);
  const foView = failoverView(fo, readFailoverState(d), hasFailoverToken(d), secretKeyOk(), T);
  return (
    <>
    <section className="card" aria-labelledby="setup-h">
      <div className="card-head"><h3 id="setup-h">{t('setup.card.title')}</h3>{setup.state ? <span className="faint small">{t(`setup.card.state.${setup.state}`)}</span> : null}</div>
      <p className="muted small" style={{ margin: 0 }}>{t('setup.card.text')}</p>
      <div><Link href={setup.state === 'open' || setup.state === 'later' ? '/setup' : setupHref('language')} className="btn">{t('setup.card.open')}</Link></div>
    </section>
    <SystemSettings stack={stack.ok ? stack.data : null} stackError={stack.ok ? null : stack.json.error}
      acme={acme.ok ? acme.data : null} acmeError={acme.ok ? null : acme.json.error}
      monitor={{ keepRequestsDays: m.keepRequestsDays, keepEventsDays: m.keepEventsDays, homeCountry: m.homeCountry, ownAddresses: m.ownAddresses, defaults: m.defaults, stored: m.stored,
        homeAuto: homeCountry(mapTraffic(getRange('7d')), m.defaults.homeCountry, readGeoPolicy()) }}
      localNets={<LocalNetsSettings v={netsView} error={nets.ok ? null : nets.json.error} />}
      logs={readLogsView()} firewall={<><WafAutoSettings key={waf ? 'on' : 'off'} v={waf ? wafAutoView(waf, T) : null} /><ChecksSettings key={`${up?.autoCheck}-${vulnCheckOn(d)}`} updates={up?.autoCheck ?? null} vulns={vulnCheckOn(d)} wafAuto={waf?.enabled === true} /></>} forward={<ForwardSettings key={`f-${JSON.stringify(fw)}`} v={forwardView(fw, readForwardState(d), backlog(d), T)} />} failover={<FailoverSettings key={JSON.stringify(fo)} v={foView} />} front={<FrontCard />} prompt={<PasswordPromptSettings key={stepUpSkip().join(' ')} skip={stepUpSkip()} />} />
    </>
  );
}

/** Encrypted backup, export and import of the settings (admins only; the API checks again). The private key never comes through here. */
async function BackupTab(me: Me, T: T) {
  if (!me.perms.has('admin')) return null;
  const s = await backupStatus();
  const channels = readConfig(setting).channels.filter((c) => c.enabled && c.events.includes('backup_overdue')).length;
  return (
    <>
      {s ? <BackupSettings v={backupView(s, T, Date.now())} channels={channels} /> : <section className="card"><h3>{T.t('bak.title')}</h3><p className="note">{T.t('bak.unavailable')}</p></section>}
      <SettingsTransfer />
    </>
  );
}

/** Notifications: the list for everyone; channels and thresholds only for admins (the API checks again). Times and
 *  results are formatted here (lib/notify/view.ts); secrets never leave the server (readConfig gives only "stored"). */
function NotificationsTab(me: Me, T: T) {
  const d = db();
  const isAdmin = me.perms.has('admin');
  const rows = recentNotifications(d);
  const sites = new Map((readSitesFile() ?? []).map((s) => [s.id, s.domains[0] ?? s.id]));
  const modes = modeChanges(d, rows.filter((r) => r.event === 'mode_changed' && r.subject).map((r) => r.subject as string));
  const recent = recentView(rows, T, {
    site: (id) => sites.get(id) ?? null,
    // the person who switched is shown to admins only here (the action log on Control needs the action_log permission)
    mode: (id) => { const m = modes.get(id); return m ? { mode: m.mode, actor: isAdmin ? m.actor : null } : null; },
  });
  let admin: NotifyAdmin | null = null;
  if (isAdmin) {
    const cfg = readConfig(setting);
    const last = lastDeliveries(d);
    admin = {
      channels: cfg.channels.map((c) => ({ channel: c, last: lastView(last.get(c.id), T) })), thresholds: cfg.thresholds,
      limits: { channels: MAX_CHANNELS, recipients: MAX_RECIPIENTS, thresholds: THRESHOLD_LIMITS },
      events: [...EVENTS], urgent: EVENTS.filter((e) => URGENT.has(e)), loginWindow: LOGIN_WINDOW_MIN, secretOk: secretKeyOk(),
    };
  }
  if (!admin) return <NotificationSettings admin={null} recent={recent} />;
  const on = loginCountryOn(d);
  return (
    <NotificationSettings admin={admin} recent={recent}>
      <LoginCountrySettings key={on ? 'on' : 'off'} v={{ enabled: on, channel: admin.channels.some((c) => c.channel.enabled && c.channel.events.includes('login_new_country')),
        // sites that no longer exist are left out
        sites: knownCountries(d, Date.now()).filter((s) => s.site === DASHBOARD_SITE || !sites.size || sites.has(s.site)).map((s) => ({
          site: s.site === DASHBOARD_SITE ? T.t('login.dashboard') : sites.get(s.site) ?? s.site,
          countries: s.countries.map((cc) => countryName(cc, T.locale)).join(', ') || T.t('login.ownOnly'),
          learning: s.learningUntil ? T.t('login.learning', { when: T.f.day(s.learningUntil) }) : null,
        })) }} />
    </NotificationSettings>
  );
}

function DataTab({ t, f }: T) {
  const st = ingestStatus();
  const c = (table: string) => get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table}`)!.n;
  const n = f.n;
  const keep = monitorSettings();
  const keepReq = keep.keepRequestsDays;
  const keepEv = keep.keepEventsDays;
  return (
    <section className="card">
      <h3>{t('settings.tab.data')}</h3>
      <div className="figs">
        <div className="fig"><span className="v">{n(c('requests'))}</span><span className="l">{t('pg.settings.dataRequests', { days: keepReq })}</span></div>
        <div className="fig"><span className="v">{n(c('waf'))}</span><span className="l">{t('pg.settings.dataWaf', { days: keepEv })}</span></div>
        <div className="fig"><span className="v">{n(c('f2b_events'))}</span><span className="l">{t('pg.settings.dataBans', { days: keepEv })}</span></div>
        <div className="fig"><span className="v">{n(c('nginx_errors'))}</span><span className="l">{t('pg.settings.dataErrors', { days: keepEv })}</span></div>
        <div className="fig"><span className="v">{f.bytes(dbSize())}</span><span className="l">{t('pg.settings.dataDb')}</span></div>
      </div>
      <p className="muted">{t('pg.settings.logsRead', { when: st.lastRun ? f.ago(st.lastRun) : t('pg.settings.notYet') })} {st.lastError ? t('pg.settings.lastError', { error: st.lastError }) : t('pg.settings.noErrors')} {t('pg.settings.version', { version: process.env.APP_VERSION || 'dev' })}</p>
    </section>
  );
}
