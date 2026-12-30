'use client';
// The settings of one site, one component each: the edit form (components/SiteForm.tsx) and the new-site wizard
// (components/SiteWizard.tsx) lay them out differently but share every input, rule hint and info button.
import type { ReactNode } from 'react';
import Link from 'next/link';
import { AUTH_FAIL_CODES } from '@/lib/auth-fail';
import { EXTRA_METHODS } from '@/lib/site-methods';
import { FRAME_MODES, MAX_WAF_ARGS, MAX_WAF_PATHS, WAF_SETS } from '@/lib/waf-sets';
import { isoDay, targetParts } from '@/lib/waf-exception';
import { BOT_MODES, BOT_TTL_H, MAX_BOT_SKIP } from '@/lib/bot-check';
import type { BotState } from '@/lib/ua-rules-run';
import { KIND_DEFAULTS, clean, type Draft, type SpecialDraft } from '@/lib/site-draft';
import { MAX_LOGIN_PATHS, uncoveredDomain, type LoginAddress } from '@/lib/site-login';
import { useT } from '@/lib/i18n/client';
import { Seg } from '../Seg';
import { NavIcon } from '../NavIcon';
import { InfoTip } from '../InfoTip';
import { FieldErr, ListField, type FieldError } from '../FormBits';

/** what every field gets: the working copy, a setter, the server's error, and a prefix for unique ids */
export interface FP { d: Draft; set: (p: Partial<Draft>) => void; err: FieldError; f: (k: string) => string }

const bad = (err: FieldError, field: string) => err?.field === field || undefined;

/** a switch with title, info button and help line */
function Toggle({ id, on, onChange, title, help, info, invalid }: { id: string; on: boolean; onChange: () => void; title: string; help: string; info?: ReactNode; invalid?: boolean }) {
  return (
    <label className="toggle-row" htmlFor={id}>
      {/* named by the title alone: the info button inside the label would otherwise become part of the switch's name */}
      <input id={id} type="checkbox" role="switch" className="switch" checked={on} aria-invalid={invalid} onChange={onChange}
        aria-labelledby={`${id}-t`} aria-describedby={`${id}-d`} />
      <span className="perm-t"><span><span id={`${id}-t`}>{title}</span>{info}</span><span id={`${id}-d`} className="small faint">{help}</span></span>
    </label>
  );
}

export function IdField({ d, set, err, f, isNew }: FP & { isNew: boolean }) {
  const { t } = useT();
  return (
    <div className="field">
      <span><label htmlFor={f('id')}>{t('sites.id')}</label><InfoTip k="id" name={t('sites.id')} /></span>
      <input id={f('id')} className="input mono" value={d.id} disabled={!isNew} maxLength={31} autoComplete="off" spellCheck={false} placeholder="main"
        aria-invalid={bad(err, 'id')} aria-describedby={f('id-h')} onChange={(e) => set({ id: e.target.value.toLowerCase() })} />
      <span id={f('id-h')} className="small faint">{t('sites.idHelp')}</span>
      <FieldErr err={err} field="id" />
    </div>
  );
}

export function UpstreamField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span><label htmlFor={f('up')}>{t('sites.upstream')}</label><InfoTip k="upstream" name={t('sites.upstream')} /></span>
      <input id={f('up')} className="input mono" value={d.upstream} maxLength={260} autoComplete="off" spellCheck={false} placeholder="app:3000"
        aria-invalid={bad(err, 'upstream')} onChange={(e) => set({ upstream: e.target.value })} />
      <span className="small faint">{t('sites.upstreamHelp')}</span>
      <FieldErr err={err} field="upstream" />
    </div>
  );
}

export function DomainsField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('dom')} label={t('sites.domains')} help={t('sites.domainsHelp')} items={d.domains} onChange={(v) => set({ domains: v })}
      placeholder="app.example.com" max={10} err={err} field="domains" mono info={<InfoTip k="domains" name={t('sites.domains')} />} />
  );
}

export function LanOnlyField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field hdr-toggles">
      <Toggle id={f('lan')} on={d.lanOnly} onChange={() => set({ lanOnly: !d.lanOnly })} title={t('sites.lanOnly')} help={t('sites.lanOnlyHelp')}
        info={<InfoTip k="lanOnly" name={t('sites.lanOnly')} />} invalid={bad(err, 'lanOnly')} />
      <FieldErr err={err} field="lanOnly" />
    </div>
  );
}

export function EnabledSwitch({ d, set, f }: FP) {
  const { t } = useT();
  return (
    <label className="toggle-row site-enable" htmlFor={f('en')}>
      <input id={f('en')} type="checkbox" role="switch" className="switch" checked={d.enabled} onChange={() => set({ enabled: !d.enabled })} aria-labelledby={f('en-t')} />
      <span className="perm-t"><span><span id={f('en-t')}>{t('sites.enabled')}</span><InfoTip k="enabled" name={t('sites.enabled')} /></span></span>
    </label>
  );
}

/** isNew: choosing Next.js for a new site ticks the Next.js WAF bundle too */
export function ProfileField({ d, set, err, isNew }: FP & { isNew: boolean }) {
  const { t } = useT();
  return (
    <div className="field">
      <span>{t('sites.profile')}<InfoTip k="profile" name={t('sites.profile')} /></span>
      <Seg label={t('sites.profile')} items={(['generic', 'nextjs'] as const).map((k) => ({ key: k, label: t(`sites.profile.${k}`), current: d.profile === k,
        onClick: () => set({ profile: k, ...(isNew && k === 'nextjs' && !d.wafSets.includes('nextjs') ? { wafSets: [...d.wafSets, 'nextjs' as const] } : {}) }) }))} />
      <span className="small faint">{t(`sites.profileHelp.${d.profile}`)}</span>
      <FieldErr err={err} field="profile" />
    </div>
  );
}

export function WafField({ d, set, err, wafTrial }: FP & { wafTrial: boolean }) {
  const { t } = useT();
  return (
    <div className="field">
      <span>{t('sites.wafMode')}<InfoTip k="waf" name={t('sites.wafMode')} /></span>
      <Seg label={t('sites.wafMode')} items={(['on', 'detect', 'off'] as const).map((k) => ({ key: k, label: t(`sites.waf.${k}`), current: d.waf === k, onClick: () => set({ waf: k }) }))} />
      <span className="small faint">{d.waf === 'on' && wafTrial ? t('sites.wafTrial') : t(`sites.wafHelp.${d.waf}`)}</span>
      <FieldErr err={err} field="waf" />
    </div>
  );
}

export function MaxBodyField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span><label htmlFor={f('mb')}>{t('sites.maxBody')}</label><InfoTip k="maxBody" name={t('sites.maxBody')} /></span>
      <input id={f('mb')} className="input" inputMode="numeric" value={d.maxBodyMB} maxLength={5} aria-invalid={bad(err, 'maxBodyMB')}
        onChange={(e) => set({ maxBodyMB: e.target.value })} />
      <span className="small faint">{t('sites.maxBodyHelp')}</span>
      <FieldErr err={err} field="maxBodyMB" />
    </div>
  );
}

/** domainsChanged: an own certificate was issued for the saved domains and is no longer renewed after a change */
export function CertField({ d, set, err, domainsChanged = false }: FP & { domainsChanged?: boolean }) {
  const { t } = useT();
  return (
    <div className="field">
      <span>{t('sites.cert')}<InfoTip k="cert" name={t('sites.cert')} /></span>
      <Seg label={t('sites.cert')} items={(['shared', 'own'] as const).map((k) => ({ key: k, label: t(`sites.certMode.${k}`), current: d.cert === k, onClick: () => set({ cert: k }) }))} />
      <span className="small faint">{t(`sites.certHelp.${d.cert}`)}</span>
      {domainsChanged && d.cert === 'own' ? <span className="note small" role="status">{t('sites.domainsChangedCert')}</span> : null}
      <FieldErr err={err} field="cert" />
    </div>
  );
}

export function AuthPathsField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('auth')} label={t('sites.authPaths')} help={t('sites.authHelp')} items={d.authPaths} onChange={(v) => set({ authPaths: v })}
      placeholder="/login" max={10} err={err} field="authPaths" mono info={<InfoTip k="authPaths" name={t('sites.authPaths')} />} />
  );
}

export function HiddenPathsField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('hid')} label={t('sites.hiddenPaths')} help={t('sites.hiddenHelp')} items={d.hiddenPaths} onChange={(v) => set({ hiddenPaths: v })}
      placeholder="/api/health" max={20} err={err} field="hiddenPaths" mono info={<InfoTip k="hiddenPaths" name={t('sites.hiddenPaths')} />} />
  );
}

/** the path the agent's reachability check asks on the target (notifications: "target not reachable") */
export function HealthPathField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span><label htmlFor={f('hp')}>{t('sites.healthPath')}</label><InfoTip k="healthPath" name={t('sites.healthPath')} /></span>
      <input id={f('hp')} className="input mono" value={d.healthPath} maxLength={200} autoComplete="off" spellCheck={false} placeholder="/"
        aria-invalid={bad(err, 'healthPath')} aria-describedby={f('hp-h')} onChange={(e) => set({ healthPath: e.target.value })} />
      <span id={f('hp-h')} className="small faint">{t('sites.healthPathHelp')}</span>
      <FieldErr err={err} field="healthPath" />
    </div>
  );
}

/** what counts as a failed sign-in on the login paths – Fail2Ban (jail "cordon-auth") bans on it */
export function AuthFailField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('af-l')}>
      <span><span id={f('af-l')}>{t('sites.authFail')}</span><InfoTip k="authFail" name={t('sites.authFail')} /></span>
      <span className="small faint">{t('sites.authFailHelp')}</span>
      <div className="code-picks">
        {AUTH_FAIL_CODES.map((c) => (
          <label key={c} className="code-pick" htmlFor={f(`af-${c}`)}>
            <input id={f(`af-${c}`)} type="checkbox" checked={d.authFail.includes(c)} disabled={!clean(d.authPaths).length}
              aria-invalid={bad(err, 'authFail')}
              onChange={() => set({ authFail: d.authFail.includes(c) ? d.authFail.filter((x) => x !== c) : [...d.authFail, c] })} />
            <span className="mono">{c}</span>
          </label>
        ))}
      </div>
      {!clean(d.authPaths).length ? <span className="small faint">{t('sites.authFailNoPaths')}</span>
        : !d.authFail.length ? <span className="note small" role="status">{t('sites.authFailNone')}</span> : null}
      <FieldErr err={err} field="authFail" />
    </div>
  );
}

/** what the site form knows about the app sign-in. switchedOn: the service exists on the server and stays; running: it answers (null: not known) */
export interface LoginHint { switchedOn: boolean; running: boolean | null; addresses: LoginAddress[] }

/** sign-in in front of the site (Settings › App sign-in): off until that is set up */
export function LoginField({ d, set, err, f, login }: FP & { login: LoginHint | null }) {
  const { t } = useT();
  const off = d.loginMode === 'off';
  const ready = !!login?.switchedOn && login.addresses.some((a) => a.enabled);
  const open = !off && login ? uncoveredDomain(clean(d.domains).map((x) => x.toLowerCase()), login.addresses) : null;
  const items = (['off', 'all', 'paths'] as const).map((k) => ({ key: k, label: t(`sites.login.${k}`), current: d.loginMode === k, disabled: !ready && off && k !== 'off', onClick: () => set({ loginMode: k }) }));
  return (
    <div className="field" role="group" aria-labelledby={f('lg-l')}>
      <span><span id={f('lg-l')}>{t('sites.login')}</span><InfoTip k="login" name={t('sites.login')} /></span>
      {ready || !off ? <Seg label={t('sites.login')} items={items} /> : null}
      <span className="small faint">{ready || !off ? t(`sites.loginHelp.${d.loginMode}`) : <>{t('sites.loginNotReady')} <Link href="/settings?tab=apps">{t('sites.loginSetup')}</Link></>}</span>
      {open ? <span className="note small" role="status">{t('siteErr.loginUncovered', { host: open })}</span> : null}
      {!off && login?.running === false ? <span className="note small" role="status">{t('sites.loginNotRunning')}</span> : null}
      {d.loginMode === 'all' ? (
        <ListField id={f('lgf')} label={t('sites.loginFree')} help={t('sites.loginFreeHelp')} items={d.loginFree} onChange={(v) => set({ loginFree: v })}
          placeholder="/api/status" max={MAX_LOGIN_PATHS} err={err} field="login" mono />
      ) : d.loginMode === 'paths' ? (
        <ListField id={f('lgp')} label={t('sites.loginPaths')} help={t('sites.loginPathsHelp')} items={d.loginPaths} onChange={(v) => set({ loginPaths: v })}
          placeholder="/admin" max={MAX_LOGIN_PATHS} err={err} field="login" mono />
      ) : <FieldErr err={err} field="login" />}
      {off ? null : <span className="small faint">{t('sites.loginPeople')}</span>}
    </div>
  );
}

/** response headers the edge adds for this site: heading + help */
export function HeadersIntro({ f }: Pick<FP, 'f'>) {
  const { t } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('hd-l')}>
      <span id={f('hd-l')}>{t('sites.headers')}</span>
      <span className="small faint">{t('sites.headersHelp')}</span>
    </div>
  );
}

export function FrameField({ d, set }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span>{t('sites.frame')}<InfoTip k="frame" name={t('sites.frame')} /></span>
      <Seg label={t('sites.frame')} items={FRAME_MODES.map((k) => ({ key: k, label: t(`sites.frame.${k}`), current: d.headers.frame === k, onClick: () => set({ headers: { ...d.headers, frame: k } }) }))} />
      <span className="small faint">{t(`sites.frameHelp.${d.headers.frame}`)}</span>
    </div>
  );
}

/** field="headers" carries any header error – shown here once */
export function HeaderToggles({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field hdr-toggles">
      <Toggle id={f('hd-ni')} on={d.headers.noindex} onChange={() => set({ headers: { ...d.headers, noindex: !d.headers.noindex } })} title={t('sites.noindex')}
        help={t('sites.noindexHelp')} info={<InfoTip k="noindex" name={t('sites.noindex')} />} />
      <Toggle id={f('hd-pp')} on={d.headers.permissions} onChange={() => set({ headers: { ...d.headers, permissions: !d.headers.permissions } })} title={t('sites.permissions')}
        help={t('sites.permissionsHelp')} info={<InfoTip k="permissions" name={t('sites.permissions')} />} />
      <FieldErr err={err} field="headers" />
      <Toggle id={f('hd-nc')} on={d.htmlNoCache} onChange={() => set({ htmlNoCache: !d.htmlNoCache })} title={t('sites.htmlNoCache')}
        help={t('sites.htmlNoCacheHelp')} info={<InfoTip k="htmlNoCache" name={t('sites.htmlNoCache')} />} invalid={bad(err, 'htmlNoCache')} />
      <FieldErr err={err} field="htmlNoCache" />
    </div>
  );
}

/** request methods on top of GET, HEAD, POST and OPTIONS. refused: what the firewall turned away lately (text from the server) */
export function MethodsField({ d, set, err, f, refused = null }: FP & { refused?: string | null }) {
  const { t } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('mt-l')}>
      <span><span id={f('mt-l')}>{t('sites.methods')}</span><InfoTip k="methods" name={t('sites.methods')} /></span>
      <span className="small faint">{t(d.waf === 'on' ? 'sites.methodsHelp' : d.waf === 'detect' ? 'sites.methodsDetect' : 'sites.methodsOff')}</span>
      <div className="code-picks">
        {EXTRA_METHODS.map((m) => (
          <label key={m} className="code-pick" htmlFor={f(`mt-${m}`)}>
            <input id={f(`mt-${m}`)} type="checkbox" checked={d.methods.includes(m)} aria-invalid={bad(err, 'methods')}
              onChange={() => set({ methods: d.methods.includes(m) ? d.methods.filter((x) => x !== m) : [...d.methods, m] })} />
            <span className="mono">{m}</span>
          </label>
        ))}
      </div>
      {refused && d.waf === 'on' ? <span className="small muted">{refused}</span> : null}
      <FieldErr err={err} field="methods" />
    </div>
  );
}

/** WAF exception bundles of this site only – the agent renders them into the site's server block */
export function WafSetsField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('wx-l')}>
      <span><span id={f('wx-l')}>{t('sites.wafX')}</span><InfoTip k="wafSets" name={t('sites.wafX')} /></span>
      <span className="small faint">{t(d.waf === 'off' ? 'sites.wafXOff' : 'sites.wafXHelp')}</span>
      <div className="code-picks">
        {WAF_SETS.map((k) => (
          <label key={k} className="code-pick" htmlFor={f(`wx-${k}`)}>
            <input id={f(`wx-${k}`)} type="checkbox" checked={d.wafSets.includes(k)} aria-invalid={bad(err, 'wafSets')}
              onChange={() => set({ wafSets: d.wafSets.includes(k) ? d.wafSets.filter((x) => x !== k) : [...d.wafSets, k] })} />
            <span>{t(k === 'nextjs' ? 'sites.wafSet.nextjs' : 'sites.wafSet.betterAuth')}</span>
          </label>
        ))}
      </div>
      <FieldErr err={err} field="wafSets" />
    </div>
  );
}

export function WafTextArgsField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('wxa')} label={t('sites.wafTextArgs')} help={t('sites.wafTextArgsHelp')} items={d.wafTextArgs} onChange={(v) => set({ wafTextArgs: v })}
      placeholder="q" max={MAX_WAF_ARGS} err={err} field="wafTextArgs" mono info={<InfoTip k="wafTextArgs" name={t('sites.wafTextArgs')} />} />
  );
}

export function WafRawBodyField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('wxp')} label={t('sites.wafRawBody')} help={t('sites.wafRawBodyHelp')} items={d.wafRawBodyPaths} onChange={(v) => set({ wafRawBodyPaths: v })}
      placeholder="/api/upload/*/file" max={MAX_WAF_PATHS} err={err} field="wafRawBodyPaths" mono info={<InfoTip k="wafRawBody" name={t('sites.wafRawBody')} />} />
  );
}

/** false positives taken out on the firewall page: listed here, removable (takes effect with "Save") */
export function WafExceptionsField({ d, set, err, f }: FP) {
  const { t, locale } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('we-l')}>
      <span><span id={f('we-l')}>{t('sites.wafExc')}</span><InfoTip k="wafExc" name={t('sites.wafExc')} /></span>
      <span className="small faint">{t(d.wafExceptions.length ? 'sites.wafExcHelp' : 'sites.wafExcNone')}</span>
      {d.wafExceptions.length ? (
        <ul className="exc-list">
          {d.wafExceptions.map((x, i) => {
            const tp = x.target ? targetParts(x.target) : null;
            return (
              <li key={`${x.rule} ${x.path} ${x.target ?? ''}`} className="exc-row">
                <span className="exc-main">
                  <span className="exc-line"><span className="c-accent">{t('sites.wafExcRule', { rule: x.rule })}</span><span className="mono exc-path">{x.path}</span><span>{tp ? t(`wafTarget.${tp.kind}`, { name: tp.name }) : t('sites.wafExcWhole')}</span></span>
                  {x.msg || x.by ? <span className="small faint">{[x.msg, x.by ? (x.at ? t('sites.wafExcBy', { by: x.by, day: isoDay(x.at, locale) }) : x.by) : null].filter(Boolean).join(' · ')}</span> : null}
                </span>
                <button type="button" className="btn icon ghost sm" aria-label={t('sites.wafExcRemove', { n: i + 1 })} onClick={() => set({ wafExceptions: d.wafExceptions.filter((_, j) => j !== i) })}><NavIcon name="x" size={16} /></button>
              </li>
            );
          })}
        </ul>
      ) : null}
      <FieldErr err={err} field="wafExceptions" />
    </div>
  );
}

/** the bot check is on, but nginx cannot run it */
export function BotWarn({ d, botState }: { d: Draft; botState: BotState }) {
  const { t } = useT();
  return d.botMode !== 'off' && (botState === 'noModule' || botState === 'noKey') ? <span className="note small" role="status">{t(`sites.botWarn.${botState}`)}</span> : null;
}

/** user-agent rules (Bans › User agents) and the bot check of this site: heading, help, warnings */
export function BotIntro({ d, f, botState }: FP & { botState: BotState }) {
  const { t } = useT();
  return (
    <div className="field" role="group" aria-labelledby={f('bc-l')}>
      <span id={f('bc-l')}>{t('sites.bot')}</span>
      <span className="small faint">{t('sites.botHelp')}</span>
      <BotWarn d={d} botState={botState} />
    </div>
  );
}

export function BotModeField({ d, set }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span>{t('sites.botMode')}<InfoTip k="botMode" name={t('sites.botMode')} /></span>
      <Seg label={t('sites.botMode')} items={BOT_MODES.map((k) => ({ key: k, label: t(`sites.botMode.${k}`), current: d.botMode === k, onClick: () => set({ botMode: k }) }))} />
      <span className="small faint">{t(`sites.botModeHelp.${d.botMode}`)}</span>
      {d.botMode === 'suspicious' && !d.uaRules ? <span className="note small" role="status">{t('sites.botNeedsRules')}</span> : null}
    </div>
  );
}

export function BotTtlField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field">
      <span><label htmlFor={f('bc-ttl')}>{t('sites.botTtl')}</label><InfoTip k="botTtl" name={t('sites.botTtl')} /></span>
      <input id={f('bc-ttl')} className="input" inputMode="numeric" value={d.botTtlH} maxLength={3} disabled={d.botMode === 'off'}
        aria-invalid={bad(err, 'botCheck')} aria-describedby={f('bc-ttl-h')} onChange={(e) => set({ botTtlH: e.target.value })} />
      <span id={f('bc-ttl-h')} className="small faint">{t('sites.botTtlHelp', { min: BOT_TTL_H.min, max: BOT_TTL_H.max })}</span>
    </div>
  );
}

/** field="botCheck" carries the bot-check error (ttl or paths) – shown here once */
export function BotSkipField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <ListField id={f('bc-skip')} label={t('sites.botSkip')} help={t('sites.botSkipHelp')} items={d.botSkip} onChange={(v) => set({ botSkip: v })}
      placeholder="/api/webhook/*" max={MAX_BOT_SKIP} err={err} field="botCheck" mono info={<InfoTip k="botSkip" name={t('sites.botSkip')} />} />
  );
}

export function UaRulesField({ d, set, err, f }: FP) {
  const { t } = useT();
  return (
    <div className="field hdr-toggles">
      <Toggle id={f('bc-ua')} on={d.uaRules} onChange={() => set({ uaRules: !d.uaRules })} title={t('sites.uaRules')} help={t('sites.uaRulesHelp')}
        info={<InfoTip k="uaRules" name={t('sites.uaRules')} />} invalid={bad(err, 'uaRules')} />
      <FieldErr err={err} field="uaRules" />
    </div>
  );
}

export function SpecialTable({ d, set, err, f }: FP) {
  const { t } = useT();
  const rows = d.special;
  const onChange = (r: SpecialDraft[]) => set({ special: r });
  const put = (i: number, p: Partial<SpecialDraft>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...p } : r)));
  return (
    <div className="field" role="group" aria-labelledby={f('sp-l')}>
      <span><span id={f('sp-l')}>{t('sites.special')}</span><InfoTip k="special" name={t('sites.special')} /></span>
      <span className="small faint">{t('sites.specialHelp')}</span>
      {rows.length ? (
        <div className="sp-head" aria-hidden="true">
          <span>{t('sites.specialPath')}</span><span>{t('sites.specialKind')}</span><span>{t('sites.specialBody')}</span><span>{t('sites.specialTimeout')}</span><span />
        </div>
      ) : null}
      {/* every cell has its own label: hidden on wide screens (the head row names the columns), shown when the row
          stacks at ≤ 600 px */}
      {rows.map((r, i) => (
        <div key={i} className="sp-row" role="group" aria-label={t('sites.specialPathN', { n: i + 1 })}>
          <label className="sp-cell sp-path">
            <span className="sp-lab">{t('sites.specialPath')}</span>
            <input className="input sm mono" value={r.path} placeholder="/api/*/upload" maxLength={200}
              autoComplete="off" spellCheck={false} onChange={(e) => put(i, { path: e.target.value })} />
          </label>
          <label className="sp-cell sp-kind">
            <span className="sp-lab">{t('sites.specialKind')}</span>
            <select className="input sm" value={r.kind} onChange={(e) => { const kind = e.target.value as SpecialDraft['kind']; put(i, { kind, ...KIND_DEFAULTS[kind] }); }}>
              <option value="upload">{t('sites.kind.upload')}</option>
              <option value="download">{t('sites.kind.download')}</option>
              <option value="webhook">{t('sites.kind.webhook')}</option>
            </select>
          </label>
          <label className="sp-cell sp-body">
            <span className="sp-lab">{t('sites.specialBody')}</span>
            <input className="input sm" inputMode="numeric" value={r.kind !== 'download' ? r.maxBodyMB : ''} disabled={r.kind === 'download'} placeholder={r.kind !== 'download' ? 'MB' : '–'}
              onChange={(e) => put(i, { maxBodyMB: e.target.value })} />
          </label>
          <label className="sp-cell sp-time">
            <span className="sp-lab">{t('sites.specialTimeout')}</span>
            <input className="input sm" inputMode="numeric" value={r.timeoutS} placeholder="s" onChange={(e) => put(i, { timeoutS: e.target.value })} />
          </label>
          <button type="button" className="btn icon ghost sm sp-rm" aria-label={t('sites.removeEntry', { n: i + 1 })} onClick={() => onChange(rows.filter((_, j) => j !== i))}><NavIcon name="x" size={16} /></button>
          {r.kind === 'webhook' ? (
            <div className="sp-open">
              <Toggle id={f(`sp-open-${i}`)} on={r.open} onChange={() => put(i, { open: !r.open })} title={t('sites.hookOpen')} help={t('sites.hookOpenHelp')} />
            </div>
          ) : null}
        </div>
      ))}
      {rows.length < 20 ? <div><button type="button" className="btn xs" onClick={() => onChange([...rows, { path: '', kind: 'upload', ...KIND_DEFAULTS.upload }])}>{t('sites.addSpecial')}</button></div> : null}
      <FieldErr err={err} field="special" />
    </div>
  );
}
