import { StepUpPolicy } from '@/components/StepUp';
import { stepUpSkip } from '@/lib/stepup-store';
import Link from 'next/link';
import { requireUser, MIN_PASSWORD } from '@/lib/auth';
import { readMode, serviceStatus, updateStatus } from '@/lib/control';
import { newImages, newerVersion } from '@/lib/updates';
import { activeBans } from '@/lib/bans';
import { db, setting } from '@/lib/db';
import { readConfig } from '@/lib/notify/config';
import { deliveryFailing } from '@/lib/notify/recent';
import { getRange, RANGE_KEYS, type RangeKey } from '@/lib/range';
import { rangeFigures, type RangeFigures } from '@/lib/range-figures';
import { AutoRefresh } from '@/components/AutoRefresh';
import { NavLinks } from '@/components/NavLinks';
import { MobileNav, HubSwitch, type NavStats } from '@/components/MobileNav';
import { UserMenu } from '@/components/UserMenu';
import { PasswordForm } from '@/components/PasswordForm';
import { PasskeyEnrol } from '@/components/PasskeyEnrol';
import { passkeyConfig } from '@/lib/webauthn';
import { Logo } from '@/components/Logo';
import { NGINX, CONTAINERS } from '@/lib/containers';
import { applyState } from '@/lib/threat';
import { allowlistCount } from '@/lib/allowlist-store';
import { readAppearance } from '@/lib/appearance-store';
import { AppearanceMenu } from '@/components/Appearance';
import { Footer } from '@/components/Footer';
import { getT } from '@/lib/i18n/server';
import { sectionOf } from '@/lib/nav';
import { primaryDomain, readSitesFile } from '@/lib/sites-view';
import { topSites } from '@/lib/top-sites';
import { isDemo } from '@/lib/demo-flag';
import { readSetup } from '@/lib/setup-state';
import { SetupHint } from '@/components/SetupHint';
import { readProtectFile } from '@/lib/protect-file';
import { PROTECT_TAB } from '@/lib/protect-limits';

export const dynamic = 'force-dynamic';

export default async function DashLayout({ children }: { children: React.ReactNode }) {
  const user = await requireUser();
  const { t, f } = await getT();
  const n = f.n;

  // first sign-in: show nothing until an own password is set
  if (user.must_change) {
    return (
      <div className="overlay">
        <div role="dialog" aria-modal="true" aria-labelledby="pw-title" className="dialog">
          <span className="brand" style={{ fontSize: 16, color: 'var(--muted)' }}><Logo size={30} /> Cordon</span>
          <h1 id="pw-title">{t('layout.initialTitle')}</h1>
          <p className="note">{t('layout.initialNote')}</p>
          <PasswordForm mode="initial" minLength={MIN_PASSWORD} />
        </div>
      </div>
    );
  }

  // the role allows sign-in only with a passkey and this person has none yet: create it first (lib/passkey-rule.ts)
  if (user.enrol) {
    const pk = passkeyConfig();
    return (
      <div className="overlay">
        <div role="dialog" aria-modal="true" aria-labelledby="pk-title" className="dialog">
          <span className="brand" style={{ fontSize: 16, color: 'var(--muted)' }}><Logo size={30} /> Cordon</span>
          <h1 id="pk-title">{t('enrol.title')}</h1>
          <p className="note">{t('enrol.note', { role: user.role ?? '–' })}</p>
          <PasskeyEnrol enabled={pk.enabled} reason={pk.reasonKey ? t(pk.reasonKey) : null} />
        </div>
      </div>
    );
  }

  const status = await serviceStatus();
  const mode = readMode();
  // show the real state: "off" only while nginx is actually stopped; an unexpectedly stopped nginx also shows "off"
  const nginx = status.containers.find((c) => c.name === NGINX);
  if (nginx && mode.mode === 'off' && nginx.running) mode.mode = 'normal';
  if (nginx && !nginx.running) mode.mode = 'off';
  const bans = activeBans();
  const threat = applyState();
  // the figures next to Requests, Firewall and Errors for every range – the menu shows the one in the address
  // (lib/range-figures.ts; long ranges read the hourly sums)
  const byRange = Object.fromEntries(RANGE_KEYS.map((k) => { const r = getRange(k); return [k, rangeFigures(db(), r.from, r.to)]; })) as Record<RangeKey, RangeFigures>;
  /** per range: the figure, or nothing when it is 0 and `zero` is false (no "0" next to Firewall or Errors) */
  const counts = (pick: (x: RangeFigures) => number, zero: boolean) =>
    Object.fromEntries(RANGE_KEYS.map((k) => { const v = pick(byRange[k]); return [k, zero || v ? n(v) : undefined]; })) as Partial<Record<RangeKey, string>>;
  const day = byRange['24h'];
  const allow = allowlistCount();
  const sites = readSitesFile();
  const domain = primaryDomain(sites);
  const top = topSites(sites); // several sites: the header names how many, not one of them

  const nav = [
    { href: '/', label: t(sectionOf('/').labelKey), tab: true },
    { href: '/requests', label: t(sectionOf('/requests').labelKey), counts: counts((x) => x.requests, true), tab: true },
    { href: '/firewall', label: t(sectionOf('/firewall').labelKey), counts: counts((x) => x.waf, false) },
    { href: '/bans', label: t(sectionOf('/bans').labelKey), count: n(bans.length), tab: true },
    { href: '/threat-lists', label: t(sectionOf('/threat-lists').labelKey), count: threat.count ? n(threat.count) : undefined },
    { href: '/allowlist', label: t(sectionOf('/allowlist').labelKey), count: allow ? n(allow) : undefined },
    { href: '/countries', label: t(sectionOf('/countries').labelKey) },
    { href: '/errors', label: t(sectionOf('/errors').labelKey), counts: counts((x) => x.errors, false) },
    { href: '/control', label: t(sectionOf('/control').labelKey), tab: true },
    { href: '/sites', label: t(sectionOf('/sites').labelKey) },
    { href: '/settings', label: t(sectionOf('/settings').labelKey) },
  ];
  const svc = (name: string) => {
    const c = status.containers.find((x) => x.name === name);
    if (!c) return { ok: false, text: t('layout.svcUnknown'), dot: 'var(--faint)' };
    if (!c.running) return { ok: false, text: c.status === 'exited' ? t('layout.svcStopped') : c.status, dot: 'var(--bad)' };
    if (c.health === 'unhealthy') return { ok: false, text: t('layout.svcUnhealthy'), dot: 'var(--warn)' };
    return { ok: true, text: t('layout.svcRunning'), dot: 'var(--ok)' };
  };

  const down = CONTAINERS.map((name) => ({ name, ...svc(name) })).filter((x) => !x.ok);
  const modeLabel = t(`mode.${mode.mode}`);
  const appearance = readAppearance(user.id);
  // hint in the header for admins: a newer version on GitHub (daily check by the agent) or an update running now
  const up = user.perms.has('admin') ? await updateStatus() : null;
  const newer = up ? newerVersion(process.env.APP_VERSION || 'dev', up.versions?.tags ?? []) : null;
  const imagesNew = newImages(up).length > 0;
  // hint in the header for admins: the newest delivery of an enabled notification channel failed or waits for a retry (decided
  // here on the server; no channel names in the header, people without admin get nothing)
  const notifyFailing = user.perms.has('admin') && notifyHint();
  // permissions for the client components (Set is not serialisable); the server checks stay authoritative
  const perms = [...user.perms].sort();
  const stats: NavStats = { ...day, byRange, bans: bans.length, threat: threat.count ?? 0, allow, sites: sites === null ? null : sites.length };
  const servicesText = status.error ? t('layout.sumAgentDown') : down.length ? t('layout.sumDown', { count: down.length }) : t('layout.sumAllRunning');
  const svcTitle = status.error ? t('layout.agentDownTitle') : CONTAINERS.map((name) => `${name}: ${svc(name).text}`).join('\n');

  return (
    <StepUpPolicy skip={stepUpSkip()}>
      <div className="top-wrap">
        <header className="top">
          <Link href="/" className="brand"><Logo size={24} /> <span className="brand-t">Cordon</span></Link>
          {isDemo() ? <span className="badge info demo-badge" title={t('demo.badgeTitle')}>{t('demo.badge')}</span> : null}
          {top?.kind === 'many'
            ? <Link href="/sites" className="top-domain ellipsis" title={`${t('layout.sitesTitle')}\n${top.domains.join('\n')}${top.more ? `\n${t('layout.sitesMore', { n: top.more })}` : ''}`}>{t('layout.sitesCount', { n: top.count })}</Link>
            : domain ? <span className="top-domain ellipsis" title={t(top ? 'layout.siteTitle' : 'layout.domainTitle')}>{domain}</span> : null}
          <AutoRefresh seconds={appearance.refresh} />
          <span className="spacer" />
          {user.perms.has('admin') && readSetup(db()).state === 'open' ? <SetupHint /> : null}
          {notifyFailing ? <Link href="/settings?tab=notifications" className="update-hint" title={t('nset.headerHintTitle')}>{t('nset.headerHint')}</Link> : null}
          {up?.running ? <Link href="/control#updates" className="update-hint">{t('updates.hintRunning')}</Link>
            : newer ? <Link href="/control#updates" className="update-hint" title={t('updates.hintTitle')}>{t('updates.hint', { v: newer })}</Link>
            : imagesNew ? <Link href="/control#updates" className="update-hint" title={t('updates.hintImagesTitle')}>{t('updates.hintImages')}</Link> : null}
          <Link href="/control" className="svc-link" title={svcTitle}>
            {status.error || down.length ? <i className="dot" style={{ background: 'var(--text)' }} /> : null}
            <span className="txt">{status.error ? t('layout.agentDown') : down.length === 1 ? t('layout.oneDown', { names: down[0].name, state: down[0].text }) : down.length ? t('layout.manyDown', { names: down.map((d) => d.name).join(', ') }) : t('layout.allRunning')}</span>
          </Link>
          {!isDemo() && readProtectFile()?.attack ? <Link href={`/bans?tab=${PROTECT_TAB}`} className="pill lockdown pr-pill" title={t('prot.pillTitle')}>{t('prot.pill')}</Link> : null}
          <span className={`pill ${mode.mode}`} title={mode.reason && user.perms.has('action_log') ? t('layout.modeReason', { reason: mode.reason }) : undefined}>{modeLabel}</span>
          <AppearanceMenu initial={appearance} />
          {mode.mode !== 'normal'
            ? <Link href="/control" className="btn sm lock-link">{t('nav.control')}</Link>
            : user.perms.has('modes') ? <Link href="/control" className="btn sm danger lock-link">{t('layout.lockdown')}</Link> : null}
          <UserMenu email={user.email} />
        </header>
        <nav className="navtabs" aria-label={t('nav.sections')}>
          <NavLinks items={nav} />
        </nav>
      </div>
      <main className="main"><HubSwitch initialNav={appearance.nav} stats={stats} />{children}<Footer /></main>
      <MobileNav items={nav} stats={stats} initialNav={appearance.nav} mode={mode.mode} modeLabel={modeLabel} servicesText={servicesText} nginx={NGINX} perms={perms} />
    </StepUpPolicy>
  );
}

/** true when an enabled notification channel's newest delivery failed or waits for a retry; false when it cannot be read */
function notifyHint(): boolean {
  try {
    return deliveryFailing(db(), readConfig(setting).channels.filter((c) => c.enabled).map((c) => c.id));
  } catch { return false; }
}
