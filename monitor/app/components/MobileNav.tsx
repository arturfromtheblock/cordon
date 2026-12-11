'use client';
// Navigation on phones and narrow windows (≤ 900 px, see globals.css). Four styles, chosen per user in
// Settings › Appearance: "Four hubs", "Quick action", "Dock" and "Classic". The desktop tabs (NavLinks) stay the same.
import { useEffect, useId, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import type { Appearance, Nav } from '@/lib/appearance';
import { HUBS, SECTIONS, compact as compactFig, hubOf, ipHref, isActive, quickActions, sectionOf, type QuickActionKey, type Section } from '@/lib/nav';
import { modeConfirm } from '@/lib/mode-text';
import { useT } from '@/lib/i18n/client';
import { NavIcon } from './NavIcon';
import { ConfirmAction } from './ConfirmAction';
import { navCount, type NavItem } from './NavLinks';
import type { RangeKey } from '@/lib/range';
import type { RangeFigures } from '@/lib/range-figures';
import { useRangeKey, useRangeStats } from './RangeStats';

/** requests, rejected, countries, waf and errors are the 24-hour figures; byRange holds them for every range (the one
 *  in the address is shown, components/RangeStats.tsx) */
export interface NavStats extends RangeFigures { bans: number; threat: number; byRange: Record<RangeKey, RangeFigures>;
  allow: number | null;   // allowlist entries; null = not readable
  sites: number | null }   // own sites; null = none configured (env fallback)
export interface MobileNavProps {
  items: NavItem[]; stats: NavStats; initialNav: Nav;
  mode: string; modeLabel: string; servicesText: string; nginx: string;
  perms?: string[];   // permission keys of the signed-in person
}

/** the chosen style; follows a change in Settings at once (same event as light/dark) */
export function useNavStyle(initial: Nav): Nav {
  const [nav, setNav] = useState(initial);
  useEffect(() => {
    const on = (e: Event) => setNav((e as CustomEvent<Appearance>).detail.nav);
    window.addEventListener('cordon-appearance', on);
    return () => window.removeEventListener('cordon-appearance', on);
  }, []);
  return nav;
}

/** closes on Escape and when the page changes */
function useSheet() {
  const path = usePathname();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);
  useEffect(() => {
    if (!open) return;
    // a confirmation dialog on top handles Escape itself
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !document.querySelector('[data-dialog-open]')) setOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);
  return [open, setOpen] as const;
}

function Badge({ n, tone }: { n: number; tone?: 'alert' | 'plain' }) {
  const { t } = useT();
  return n > 0 ? <em className={`nb${tone === 'plain' ? ' plain' : ''}`} aria-label={t('mobile.new', { n })}>{n > 99 ? '99+' : n}</em> : null;
}

function Tab({ href, label, icon, current, badge }: { href: string; label: string; icon: Section['icon']; current: boolean; badge?: React.ReactNode }) {
  return (
    <Link href={href} className="mt" aria-current={current ? 'page' : undefined}>
      <span className="mt-i"><NavIcon name={icon} />{badge}</span>
      <span>{label}</span>
    </Link>
  );
}

/** IP field: look up (Enter) and, in the quick actions, ban */
function IpField({ withBan, compactField }: { withBan?: boolean; compactField?: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const id = useId();
  const [ip, setIp] = useState('');
  const [err, setErr] = useState('');
  const href = ipHref(ip);
  function go(e: React.FormEvent) {
    e.preventDefault();
    if (!href) { setErr(t('mobile.notIp')); return; }
    router.push(href);
  }
  return (
    <form className={`ipf${compactField ? ' compact' : ''}`} onSubmit={go} role="search">
      <label htmlFor={id} className="sr-only">{t('bview.ipAddress')}</label>
      <span className="ipf-in">
        <NavIcon name="search" size={18} />
        <input id={id} value={ip} onChange={(e) => { setIp(e.target.value); setErr(''); }} placeholder={compactField ? t('mobile.lookupShort') : t('mobile.ipPlaceholder')}
          inputMode="text" autoComplete="off" autoCapitalize="off" spellCheck={false} enterKeyHint="search" aria-invalid={!!err} aria-describedby={err ? `${id}-e` : undefined} />
      </span>
      {withBan ? (
        <span className="ipf-btns">
          <button type="submit" className="btn lg">{t('mobile.lookup')}</button>
          <ConfirmAction label={t('mobile.ban')} buttonClass="btn danger lg" disabled={!href} title={t('banForm.title', { ip: ip.trim() })}
            description={t('mobile.banDesc')}
            payload={{ action: 'ban', ip: ip.trim() }} confirmLabel={t('banForm.confirm')} variant="danger" noPassword askReason />
        </span>
      ) : null}
      {err ? <span id={`${id}-e`} className="error small" role="alert">{err}</span> : null}
    </form>
  );
}

// ── Classic: four tabs and "More" ─────────────────────────────
function ClassicNav({ items }: { items: NavItem[] }) {
  const { t } = useT();
  const path = usePathname();
  const range = useRangeKey();
  const [open, setOpen] = useSheet();
  const tabs = items.filter((i) => i.tab);
  const rest = items.filter((i) => !i.tab);
  const restActive = rest.some((i) => isActive(path, i.href));
  return (
    <>
      <div id="more-sheet" className={`more-sheet${open ? ' open' : ''}`} role="menu">
        {rest.map((i) => (
          <Link key={i.href} href={i.href} role="menuitem" aria-current={isActive(path, i.href) ? 'page' : undefined}>
            {i.label}{navCount(i, range) ? <span className="count">{navCount(i, range)}</span> : null}
          </Link>
        ))}
      </div>
      <nav className="tabs" aria-label={t('nav.sections')}>
        {tabs.map((i) => (
          <Link key={i.href} href={i.href} aria-current={isActive(path, i.href) ? 'page' : undefined}>
            <span className="bar-i" />{i.short ?? i.label}
          </Link>
        ))}
        <button type="button" aria-expanded={open} aria-controls="more-sheet" aria-current={restActive ? 'page' : undefined} onClick={() => setOpen((o) => !o)}>
          <span className="bar-i" />{t('mobile.more')}
        </button>
      </nav>
    </>
  );
}

// ── A: four hubs ──────────────────────────────────────────────
function HubsNav({ stats }: { stats: RangeNavStats }) {
  const { t } = useT();
  const path = usePathname();
  const cur = hubOf(path)?.key;
  const badge: Record<string, React.ReactNode> = { traffic: <Badge n={stats.errors} />, defense: <Badge n={stats.waf} /> };
  return (
    <nav className="mbar" aria-label={t('nav.sections')}>
      {HUBS.map((h) => <Tab key={h.key} href={h.pages[0]} label={t(h.labelKey)} icon={h.icon} current={cur === h.key} badge={badge[h.key]} />)}
    </nav>
  );
}

/** "Four hubs": the pages of the current hub as a switch at the top of the page */
export function HubSwitch({ initialNav, stats: all }: { initialNav: Nav; stats: NavStats }) {
  const { t } = useT();
  const stats = useRangeStats(all);
  const nav = useNavStyle(initialNav);
  const path = usePathname();
  const hub = hubOf(path);
  if (nav !== 'hubs' || !hub || hub.pages.length < 2) return null;
  const count: Record<string, number> = { '/errors': stats.errors, '/firewall': stats.waf, '/bans': stats.bans };
  return (
    <nav className="hubseg" aria-label={t(hub.labelKey)}>
      {hub.pages.map((p) => (
        <Link key={p} href={p} aria-current={isActive(path, p) ? 'page' : undefined}>
          {t(sectionOf(p).labelKey)}{count[p] ? <em>{count[p]}</em> : null}
        </Link>
      ))}
    </nav>
  );
}

// ── B: quick action ───────────────────────────────────────────
// Only the entries the role allows (lib/nav.ts quickActions); with none, there is no quick-action button at all.
function ActionNav({ stats, mode, nginx, quick }: { stats: RangeNavStats; mode: string; nginx: string; quick: QuickActionKey[] }) {
  const { t, locale } = useT();
  const cp = (v: number) => compactFig(v, locale);
  const path = usePathname();
  const may = (k: QuickActionKey) => quick.includes(k);
  const [act, setAct] = useSheet();
  const [more, setMore] = useSheet();
  const restHrefs = ['/firewall', '/threat-lists', '/allowlist', '/countries', '/errors', '/control', '/sites', '/settings'];
  const restActive = restHrefs.some((h) => isActive(path, h));
  return (
    <>
      {act ? (
        <>
          <div className="scrim" onClick={() => setAct(false)} aria-hidden="true" />
          <div className="msheet" role="dialog" aria-modal="true" aria-labelledby="act-h">
            <span className="grab" aria-hidden="true" />
            <div className="msheet-h"><h2 id="act-h">{t('mobile.actNow')}</h2><button type="button" className="btn icon ghost" onClick={() => setAct(false)} aria-label={t('ui.close')}><NavIcon name="x" size={20} /></button></div>
            <IpField withBan={may('ban')} />
            <div className="acts">
              <Link href="/firewall" className="act"><NavIcon name="fw" /><b>{t('nav.firewall')}</b><span>{stats.waf ? t('mobile.wafHits', { n: cp(stats.waf), range: stats.range }) : t('mobile.noWafHits', { range: stats.range })}</span></Link>
              {may('threat_lists') ? <Link href="/threat-lists" className="act"><NavIcon name="list" /><b>{t('nav.threatLists')}</b><span>{stats.threat ? t('mobile.entries', { n: cp(stats.threat) }) : t('mobile.noneActive')}</span></Link> : null}
              {mode === 'normal' && may('maintenance') ? (
                <ConfirmAction buttonClass="act" title={t('mobile.maintTitle')} description={modeConfirm(t, 'maintenance')}
                  payload={{ action: 'mode', mode: 'maintenance' }} confirmLabel={t('mobile.maintConfirm')} variant="danger"
                  label={<><NavIcon name="wrench" /><b>{t('mode.maintenance')}</b><span>{t('mobile.password')}</span></>} />
              ) : (
                <Link href="/control" className="act"><NavIcon name="control" /><b>{t('nav.control')}</b><span>{t('mobile.controlSub')}</span></Link>
              )}
              {may('restart') ? (
                <ConfirmAction buttonClass="act" title={t('pg.control.restartTitle', { name: nginx })} description={t('pg.control.restartText')}
                  payload={{ action: 'restart', target: nginx }} confirmLabel={t('pg.control.restart')} label={<><NavIcon name="restart" /><b>{t('mobile.restartLabel')}</b><span>{t('mobile.password')}</span></>} />
              ) : null}
            </div>
            {!may('lockdown') ? null : mode === 'normal' ? (
              <ConfirmAction buttonClass="hold-cta" hold variant="danger" title={t('mobile.lockTitle')} description={modeConfirm(t, 'lockdown')}
                payload={{ action: 'mode', mode: 'lockdown' }} confirmLabel={t('mobile.lockConfirm')}
                label={<><NavIcon name="lock" size={20} /><span>{t('mobile.lockLabel')}</span></>} />
            ) : (
              <ConfirmAction buttonClass="hold-cta calm" title={t('pg.control.backTitle')} description={modeConfirm(t, 'normal')}
                payload={{ action: 'mode', mode: 'normal' }} confirmLabel={t('mobile.backConfirm')}
                label={<><NavIcon name="unlock" size={20} /><span>{t('pg.control.backToNormal')}</span></>} />
            )}
          </div>
        </>
      ) : null}
      {more ? (
        <>
          <div className="scrim" onClick={() => setMore(false)} aria-hidden="true" />
          <div className="msheet" role="dialog" aria-modal="true" aria-label={t('mobile.moreSections')}>
            <span className="grab" aria-hidden="true" />
            <div className="mlist">
              {restHrefs.map((h) => { const s = sectionOf(h); return (
                <Link key={h} href={h} aria-current={isActive(path, h) ? 'page' : undefined}><NavIcon name={s.icon} size={22} /><span>{t(s.labelKey)}</span>
                  {h === '/firewall' && stats.waf ? <span className="count">{cp(stats.waf)}</span> : h === '/errors' && stats.errors ? <span className="count">{cp(stats.errors)}</span> : null}</Link>
              ); })}
            </div>
          </div>
        </>
      ) : null}
      <nav className="mbar act-bar" aria-label={t('nav.sections')}>
        <Tab href="/" label={t('nav.overview')} icon="radar" current={isActive(path, '/')} />
        <Tab href="/requests" label={t('nav.requests')} icon="traffic" current={isActive(path, '/requests')} />
        {quick.length ? (
          <button type="button" className="fab" aria-label={t('mobile.actNow')} aria-expanded={act} onClick={() => { setMore(false); setAct((o) => !o); }}>
            <NavIcon name="shield" size={28} />
          </button>
        ) : null}
        <Tab href="/bans" label={t('nav.bans')} icon="bans" current={isActive(path, '/bans')} badge={<Badge n={stats.bans} tone="plain" />} />
        <button type="button" className="mt" aria-expanded={more} aria-current={restActive ? 'page' : undefined} onClick={() => { setAct(false); setMore((o) => !o); }}>
          <span className="mt-i"><NavIcon name="more" /></span><span>{t('mobile.more')}</span>
        </button>
      </nav>
    </>
  );
}

// ── C: dock and section map ───────────────────────────────────
function DockNav({ stats, mode, modeLabel, servicesText }: { stats: RangeNavStats; mode: string; modeLabel: string; servicesText: string }) {
  const { t, locale } = useT();
  const compact = (v: number) => compactFig(v, locale);
  const path = usePathname();
  const [open, setOpen] = useSheet();
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => { if (open) panel.current?.focus(); }, [open]);
  const tile: Record<string, { v: string; s: string; tone?: string }> = {
    '/': { v: compact(stats.requests), s: t('mobile.tile.requests', { range: stats.range }) },
    '/requests': { v: compact(stats.rejected), s: t('mobile.tile.rejected', { range: stats.range }), tone: stats.rejected ? 'rej' : undefined },
    '/countries': { v: compact(stats.countries), s: t('mobile.tile.countries', { range: stats.range }) },
    '/errors': { v: compact(stats.errors), s: stats.errors ? t('mobile.tile.errors', { range: stats.range }) : t('mobile.tile.quiet'), tone: stats.errors ? 'waf' : 'ok' },
    '/firewall': { v: compact(stats.waf), s: t('mobile.tile.waf', { range: stats.range }), tone: stats.waf ? 'waf' : undefined },
    '/bans': { v: compact(stats.bans), s: t('mobile.tile.bans'), tone: stats.bans ? 'ban' : undefined },
    '/threat-lists': { v: compact(stats.threat), s: t('mobile.tile.entries') },
    '/allowlist': stats.allow === null ? { v: '–', s: t('mobile.tile.unknown') } : { v: compact(stats.allow), s: stats.allow === 1 ? t('mobile.tile.entry') : t('mobile.tile.entries') },
    '/control': { v: modeLabel, s: servicesText, tone: mode === 'normal' ? 'ok' : 'rej' },
    '/sites': stats.sites === null ? { v: '–', s: t('mobile.tile.noSites') } : { v: compact(stats.sites), s: stats.sites === 1 ? t('mobile.tile.site') : t('mobile.tile.sites') },
  };
  const group = (g: Section['group']) => SECTIONS.filter((s) => s.group === g);
  return (
    <>
      {open ? (
        <div className="smenu" role="dialog" aria-modal="true" aria-labelledby="smenu-h" ref={panel} tabIndex={-1}>
          <div className="smenu-h"><h2 id="smenu-h">{t('nav.sections')}</h2><button type="button" className="btn icon ghost" onClick={() => setOpen(false)} aria-label={t('ui.close')}><NavIcon name="x" size={20} /></button></div>
          {(['watch', 'defend'] as const).map((g) => (
            <section key={g} aria-label={g === 'watch' ? t('mobile.watch') : t('mobile.defend')}>
              <p className="eyebrow">{g === 'watch' ? t('mobile.watch') : t('mobile.defend')}</p>
              <div className="tiles">
                {group(g).map((s) => (
                  <Link key={s.href} href={s.href} className={`tile ${tile[s.href]?.tone ?? ''}`} aria-current={isActive(path, s.href) ? 'page' : undefined}>
                    <NavIcon name={s.icon} size={22} /><b>{t(s.labelKey)}</b><strong>{tile[s.href]?.v}</strong><span>{tile[s.href]?.s}</span>
                  </Link>
                ))}
              </div>
            </section>
          ))}
          <Link href="/settings" className="setrow" aria-current={isActive(path, '/settings') ? 'page' : undefined}><NavIcon name="gear" size={20} /><span>{t('nav.settings')}</span></Link>
        </div>
      ) : null}
      <nav className="dock" aria-label={t('nav.sections')}>
        <button type="button" className="dk" aria-expanded={open} aria-label={open ? t('mobile.menuClose') : t('mobile.menuOpen')} onClick={() => setOpen((o) => !o)}>
          <NavIcon name={open ? 'x' : 'more'} size={22} />
        </button>
        <IpField compactField />
        <Link href="/control" className={`dk mode-dot ${mode}`} aria-label={t('mobile.modeOpen', { mode: modeLabel })} title={t('mobile.mode', { mode: modeLabel })}><i /></Link>
      </nav>
    </>
  );
}

type RangeNavStats = NavStats & { range: string };

export function MobileNav(p: MobileNavProps) {
  const nav = useNavStyle(p.initialNav);
  const stats = useRangeStats(p.stats);
  return (
    <div className="mnav" data-style={nav}>
      {nav === 'hubs' ? <HubsNav stats={stats} />
        : nav === 'action' ? <ActionNav stats={stats} mode={p.mode} nginx={p.nginx} quick={quickActions(p.perms ?? [])} />
        : nav === 'dock' ? <DockNav stats={stats} mode={p.mode} modeLabel={p.modeLabel} servicesText={p.servicesText} />
        : <ClassicNav items={p.items} />}
    </div>
  );
}
