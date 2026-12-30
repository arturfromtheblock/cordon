'use client';
// The sites on the Sites page, as a list (one line per site) or as cards – everybody chooses for themselves (saved with the
// appearance). Closed, a site shows what is looked for most: name, target, reachable, firewall, certificate, and whatever
// needs attention. Everything else, and the actions that are rarely needed, open with "Details".
import { useId, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import type { Site } from '@/lib/sites';
import type { SiteState } from '@/lib/sites-client';
import type { SiteView } from '@/lib/appearance';
import { coversOf } from '@/lib/site-login';
import type { SectionKey } from '@/lib/site-sections';
import { siteHref } from '@/lib/site-href';
import { useT } from '@/lib/i18n/client';
import { CertRequest } from './CertRequest';
import { NavIcon } from './NavIcon';
import { Seg } from './Seg';
import { SoftwareHead, SoftwareInfo } from './SoftwareInfo';
import { StepUpButton, send } from './StepUp';
import type { SiteCardView } from './SitesAdmin';

const WAF_TONE = { on: 'ok', detect: 'warn', off: 'bad' } as const;
const RENEW_TONE = { ok: '', info: 'muted', warn: 'c-warn', bad: 'c-bad' } as const;

/** state of the API ingest host for the badge */
function ingestStatus(s: Site, st: SiteState | null): 'off' | 'active' | 'incomplete' | 'disabled' {
  if (!s.ingest) return 'off';
  if (st?.ingest?.active) return 'active';
  if (!s.ingest.enabled || !s.enabled) return 'disabled';
  return 'incomplete';
}

interface ItemProps { v: SiteCardView; canEdit: boolean; agentOk: boolean; acmeReady: boolean | null; wafTrial: boolean; certWarnDays: number; onEdit: (id: string, section?: SectionKey) => void }

export function SiteList({ sites, view: saved, ...p }: Omit<ItemProps, 'v'> & { sites: SiteCardView[]; view: SiteView }) {
  const { t } = useT();
  const [view, setView] = useState(saved);
  // the view changes at once; saving it is a side matter (it only applies to this person)
  const pick = (v: SiteView) => {
    setView(v);
    void fetch('/api/me/appearance', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sites: v }) }).catch(() => {});
  };
  return (
    <div className="sl-wrap">
      <div className="sl-view"><Seg size="sm" label={t('sites.view')} items={(['list', 'cards'] as const).map((k) => ({ key: k, label: t(`sites.view.${k}`), current: k === view, onClick: () => pick(k) }))} /></div>
      <div className={view === 'list' ? 'card sl sl-list' : 'sl sl-cards'}>
        {view === 'list' ? (
          <div className="sl-head" aria-hidden="true">
            <span>{t('sites.col.site')}</span><span>{t('sites.upstream')}</span><span>{t('sites.col.health')}</span><span>{t('sites.col.firewall')}</span><span>{t('sites.cert')}</span><span />
          </div>
        ) : null}
        <ul>{sites.map((v) => <Item key={v.site.id} v={v} card={view === 'cards'} {...p} />)}</ul>
      </div>
    </div>
  );
}

function Health({ v }: { v: SiteCardView }) {
  const { t } = useT();
  const h = v.health;
  if (!v.site.enabled) return <span className="faint">–</span>;
  if (h?.state === 'up') return <span className="stat ok"><i className="dot" /><span>{t('sites.health.up')}{h.ms !== null ? <span className="ms"> · {t('sites.health.ms', { ms: h.ms })}</span> : null}</span></span>;
  if (h?.state === 'down') return <span className="stat bad"><i className="dot" /><span>{h.since ? t('sites.health.downSince', { time: h.since }) : t('sites.health.down')}</span></span>;
  return <span className="stat unknown"><i className="dot" /><span title={h?.since ? undefined : t(h ? 'sites.health.stale' : 'sites.health.notChecked')}>{t('sites.health.unknown')}</span></span>;
}

function Item({ v, card, canEdit, agentOk, acmeReady, wafTrial, certWarnDays, onEdit }: ItemProps & { card: boolean }) {
  const { t } = useT();
  const id = useId();
  const [open, setOpen] = useState(false);
  const s = v.site;
  const isDash = s.kind === 'dashboard', plain = !s.kind;
  const may = canEdit && agentOk;
  const applied = v.state ? (s.enabled ? v.state.rendered : !v.state.rendered) : null;
  const d = v.certDaysLeft;
  const certTone = d === null ? '' : d < 0 ? ' bad' : d <= certWarnDays ? ' warn' : '';
  const more = s.domains.length - 1;
  // what would be missed while the details are closed
  const alerts = [
    ...(s.waf === 'on' && wafTrial ? [t('sites.wafTrial')] : []),
    ...(v.renewal && (v.renewal.tone === 'warn' || v.renewal.tone === 'bad') ? [v.renewal.text] : []),
    ...(v.ingestCert ? [v.ingestCert.text] : []),
    ...(plain && ingestStatus(s, v.state) === 'incomplete' ? [`${t('sites.ingest')}: ${t('sites.ingest.incomplete')}`] : []),
  ];
  const badges = [
    ...(v.software.badge && plain ? [<span key="v" className={`badge ${v.software.badge.tone}`} title={v.software.badge.title}>{v.software.badge.text}</span>] : []),
    ...(!s.enabled ? [<span key="off" className="badge neutral">{t('sites.disabled')}</span>] : []),
    ...(applied === false ? [<span key="p" className="badge warn">{t('sites.pending')}</span>] : []),
    ...(s.kind === 'login' ? [<span key="la" className="badge info">{t('sites.loginAddressBadge')}</span>] : []),
    ...(isDash ? [<span key="d" className="badge info">{t('sites.dashboardBadge')}</span>] : []),
    ...(s.login ? [<span key="l" className="badge info">{t('sites.loginBadge')}</span>] : []),
    ...(s.enabled && s.lanOnly ? [<span key="lan" className="badge info">{t('sites.lanOnlyBadge')}</span>] : []),
  ];
  return (
    <li className={`sl-item${card ? ' card' : ''}${open ? ' open' : ''}`}>
      <div className="sl-row">
        <div className="sl-name">
          <h2 id={`site-${s.id}`}>{may && !isDash
            ? <a href={siteHref(s.id)} onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; e.preventDefault(); onEdit(s.id); }}>{s.domains[0]}</a> : s.domains[0]}</h2>
          {more > 0 ? <span className="small faint" title={s.domains.slice(1).join(', ')}>{t('sites.moreDomains', { n: more })}</span> : null}
          {badges.length ? <span className="site-badges">{badges}</span> : null}
        </div>
        <div className="sl-c"><span className="sl-k">{t('sites.upstream')}</span>{plain ? <span className="mono sl-up">{s.upstream}</span> : <span className="faint">–</span>}</div>
        <div className="sl-c"><span className="sl-k">{t('sites.col.health')}</span><Health v={v} /></div>
        <div className="sl-c"><span className="sl-k">{t('sites.col.firewall')}</span><span className={`badge ${s.waf === 'on' && wafTrial ? 'warn' : WAF_TONE[s.waf]}`}>{t(`sites.waf.${s.waf}`)}</span></div>
        <div className="sl-c"><span className="sl-k">{t('sites.cert')}</span><span className={`cert-days${certTone}`}><b>{d === null ? t('sites.certDays.unknown') : d < 0 ? t('sites.certDays.expired') : t('sites.certDays.n', { n: d })}</b></span></div>
        <div className="sl-acts">
          {!may ? null : isDash ? <Link href="/settings?tab=access" className="btn sm" aria-describedby={`site-${s.id}`}>{t('sites.edit')}</Link>
            : <button type="button" className="btn sm" aria-describedby={`site-${s.id}`} onClick={() => onEdit(s.id)}>{t('sites.edit')}</button>}
          <button type="button" className="btn sm ghost sl-more" aria-expanded={open} aria-controls={`${id}-d`} aria-describedby={`site-${s.id}`} onClick={() => setOpen((o) => !o)}>
            {t('sites.details')} <NavIcon name="chevron" size={14} />
          </button>
        </div>
      </div>
      {alerts.length ? <ul className="sl-alerts">{alerts.map((a) => <li key={a}><NavIcon name="alert" size={16} /><span>{a}</span></li>)}</ul> : null}
      <div id={`${id}-d`} hidden={!open} className="sl-more-box">{open ? <Details v={v} may={may} acmeReady={acmeReady} onEdit={(x) => onEdit(s.id, x)} /> : null}</div>
    </li>
  );
}

function Details({ v, may, acmeReady, onEdit }: { v: SiteCardView; may: boolean; acmeReady: boolean | null; onEdit: (section?: SectionKey) => void }) {
  const router = useRouter();
  const { t } = useT();
  const s = v.site;
  const isLogin = s.kind === 'login', isDash = s.kind === 'dashboard', plain = !s.kind;
  const ing = ingestStatus(s, v.state);
  const del = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'delete', id: s.id, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const certText = v.cert.mode === 'shared' ? t('sites.certShared') : v.cert.ownPresent ? t('sites.certOwn') : t('sites.certOwnMissing');
  const expiry = v.cert.expires === null ? t('sites.certUnknown')
    : v.cert.days !== null && v.cert.days < 0 ? t('sites.certExpired', { date: v.cert.expires })
      : t('sites.certExpires', { date: v.cert.expires, days: v.cert.days ?? 0 });
  const row = (k: string, value: React.ReactNode) => <div><dt>{k}</dt><dd>{value}</dd></div>;
  return (
    <>
      <dl className="sl-facts">
        {row(t('sites.domains'), s.domains.join(', '))}
        {row(t('sites.id'), <span className="mono">{s.id}</span>)}
        {isLogin ? row(t('appLogin.forDomain'), coversOf(s.domains[0])) : null}
        {isDash ? row(t('access.device'), t(s.deviceCert ? 'access.on' : 'access.off')) : null}
        {plain ? row(t('sites.profile'), `${t(`sites.profile.${s.profile}`)} · ${t('sites.maxBodyShort', { n: s.maxBodyMB })}`) : null}
        {row(t('sites.cert'), <>{certText}<span className="faint small sl-sub">{expiry}</span></>)}
        {v.renewal ? row(t('sites.renew'), <span className={RENEW_TONE[v.renewal.tone]}>{v.renewal.text}</span>) : null}
        {s.login ? row(t('sites.login'), t(`sites.login.${s.login.mode}`)) : null}
        {plain ? row(t('sites.paths'), t('sites.pathsSummary', { auth: s.authPaths.length, hidden: s.hiddenPaths.length, special: s.special.length })) : null}
        {plain && v.bot ? row(t('sites.botLine'), t('sites.botStats', v.bot)) : null}
        {plain ? row(t('sites.ingest'), ing === 'off' && v.legacyIngest ? <>
          <span className="badge ok">{t('sites.ingest.active')}</span> <span className="mono small">{v.legacyIngest}</span>
          <span className="small faint sl-sub">{t('sites.ingestLegacy')}</span>
        </> : ing === 'off' ? <span className="faint">{t('sites.ingestOff')}</span> : <>
          <span className={`badge ${ing === 'active' ? 'ok' : ing === 'incomplete' ? 'warn' : 'neutral'}`}>{t(`sites.ingest.${ing}`)}</span> <span className="mono small">{s.ingest?.hostname}</span>
          {v.legacyIngest ? <span className="small faint sl-sub">{t('sites.ingestLegacyStill', { host: v.legacyIngest })}</span> : null}
        </>) : null}
      </dl>
      {plain ? (
        <details className="vl-card">
          <summary><span className="muted">{t('vuln.title')}</span><SoftwareHead v={v.software} short /></summary>
          <SoftwareInfo v={v.software} inCard onEdit={may ? () => onEdit('software') : undefined} />
        </details>
      ) : null}
      <div className="sl-foot">
        <span className="small faint">{v.updated ?? t('sites.notSaved')}</span>
        {may ? (
          <span className="site-acts">
            {s.cert === 'own' ? <CertRequest id={s.id} disabled={acmeReady === false} /> : null}
            {isDash ? null : <StepUpButton area="sites" label={t('sites.delete')} buttonClass="btn sm danger" title={t('sites.deleteTitle', { domain: s.domains[0] })}
              description={t(isLogin ? 'appLogin.deleteAddressDesc' : 'sites.deleteDesc')} confirmLabel={t('sites.delete')} variant="danger" onConfirm={del} />}
          </span>
        ) : null}
      </div>
    </>
  );
}
