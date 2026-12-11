'use client';
// Allowlist › add an address or network: "Complete" (skip everything) or single switches plus the ModSecurity setting,
// and how long it holds. Saving asks for the password; an existing entry for the same network is replaced.
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Seg } from './Seg';
import { StepUpButton, send } from './StepUp';
import { AllowFlags } from './AllowFlags';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';
import type { ExpiresIn, WafMode } from '@/lib/allowlist';

type Flag = 'f2b' | 'rate' | 'bans' | 'geo';
const FLAGS: { key: Flag; label: TKey; help: TKey }[] = [
  { key: 'f2b', label: 'alf.failban', help: 'alf.failbanHelp' },
  { key: 'rate', label: 'alf.rate', help: 'alf.rateHelp' },
  { key: 'bans', label: 'alf.bans', help: 'alf.bansHelp' },
  { key: 'geo', label: 'alf.geo', help: 'alf.geoHelp' },
];
const WAF: { key: WafMode; label: TKey; help: TKey }[] = [
  { key: 'on', label: 'alf.wafOn', help: 'alf.wafOnHelp' },
  { key: 'detect', label: 'alf.wafDetect', help: 'alf.wafDetectHelp' },
  { key: 'off', label: 'alf.wafOff', help: 'alf.wafOffHelp' },
];
const EXPIRY: { key: ExpiresIn; label: TKey }[] = [
  { key: '1h', label: 'alf.exp.hour' }, { key: '1d', label: 'alf.exp.day' }, { key: '7d', label: 'alf.exp.week' }, { key: 'never', label: 'pg.settings.never' },
];

export function AllowlistForm({ initialIp }: { initialIp: string }) {
  const router = useRouter();
  const { t } = useT();
  const box = useRef<HTMLElement>(null);
  const [cidr, setCidr] = useState(initialIp);
  const [note, setNote] = useState('');
  const [complete, setComplete] = useState(true);
  const [flags, setFlags] = useState<Record<Flag, boolean>>({ f2b: true, rate: false, bans: false, geo: false });
  const [waf, setWaf] = useState<WafMode>('on');
  const [expiresIn, setExpiresIn] = useState<ExpiresIn>('1d');
  const [msg, setMsg] = useState<string | null>(null);
  // coming from an IP page: show the form with the address filled in
  useEffect(() => { if (initialIp) box.current?.scrollIntoView({ block: 'center' }); }, [initialIp]);

  const eff = complete ? { f2b: true, rate: true, bans: true, geo: true, waf: 'off' as WafMode } : { ...flags, waf };
  const nothing = !eff.f2b && !eff.rate && !eff.bans && !eff.geo && eff.waf === 'on';
  const addr = cidr.trim();
  const plausible = /^[0-9A-Fa-f:.]{2,45}(\/\d{1,3})?$/.test(addr) && (addr.includes('.') || addr.includes(':'));
  const expiryText = t(EXPIRY.find((x) => x.key === expiresIn)!.label);

  const save = async (password: string) => {
    const r = await send('/api/control', 'POST', {
      action: 'allowlist', op: 'add', password,
      entry: { cidr: addr, note: note.trim(), expiresIn, f2b: eff.f2b, rate: eff.rate, bans: eff.bans, geo: eff.geo, waf: eff.waf },
    });
    if (!r.ok) return r.error;
    setMsg(t('alf.added', { addr })); setCidr(''); setNote('');
    router.refresh();
    return null;
  };

  return (
    <section ref={box} className="card" style={{ flex: '3 1 520px' }} aria-labelledby="al-h">
      <h2 id="al-h">{t('alf.title')}</h2>
      <div className="toolbar">
        <div className="field" style={{ flex: '1 1 220px' }}>
          <label htmlFor="al-cidr">{t('alf.cidr')}</label>
          <input id="al-cidr" className="input" value={cidr} onChange={(e) => { setCidr(e.target.value); setMsg(null); }}
            placeholder={t('alf.cidrPlaceholder')} autoComplete="off" spellCheck={false} maxLength={50} />
        </div>
        <div className="field" style={{ flex: '2 1 260px' }}>
          <label htmlFor="al-note">{t('alf.note')}</label>
          <input id="al-note" className="input" value={note} onChange={(e) => setNote(e.target.value)} maxLength={100}
            placeholder={t('alf.notePlaceholder')} autoComplete="off" />
        </div>
      </div>

      <div className="perms">
        <label className="toggle-row" htmlFor="al-complete">
          <input id="al-complete" type="checkbox" role="switch" className="switch" checked={complete} onChange={() => setComplete((c) => !c)} />
          <span className="perm-t">
            <span>{t('alf.complete')}</span>
            <span className="small faint">{t('alf.completeHelp')}</span>
          </span>
        </label>
        {FLAGS.map((f) => (
          <label key={f.key} className="toggle-row" htmlFor={`al-${f.key}`}>
            <input id={`al-${f.key}`} type="checkbox" role="switch" className="switch" disabled={complete}
              checked={eff[f.key]} onChange={() => setFlags((x) => ({ ...x, [f.key]: !x[f.key] }))} />
            <span className="perm-t"><span>{t(f.label)}</span><span className="small faint">{t(f.help)}</span></span>
          </label>
        ))}
        <div className="toggle-row" style={{ cursor: 'default', flexWrap: 'wrap', alignItems: 'center' }}>
          <span className="perm-t" style={{ flex: '1 1 200px' }}>
            <span id="al-waf">{t('alf.waf')}</span>
            <span className="small faint">{t(WAF.find((w) => w.key === eff.waf)!.help)}</span>
          </span>
          <Seg size="sm" label={t('alf.waf')} items={WAF.map((w) => ({
            key: w.key, label: t(w.label), current: eff.waf === w.key, disabled: complete, onClick: () => setWaf(w.key),
          }))} />
        </div>
      </div>

      <div className="field">
        <span id="al-exp">{t('alf.expires')}</span>
        <Seg label={t('alf.expires')} items={EXPIRY.map((x) => ({ key: x.key, label: t(x.label), current: expiresIn === x.key, onClick: () => setExpiresIn(x.key) }))} />
      </div>

      {complete && expiresIn === 'never' ? <p className="note bad" role="alert">{t('alf.warnForever')}</p> : null}
      {nothing ? <p className="hint">{t('alf.hintNothing')}</p> : null}

      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px 14px' }}>
        <StepUpButton area="allowlist" label={t('alf.button')} buttonClass="btn primary lg" disabled={!plausible || nothing}
          title={t('alf.dialogTitle', { addr })}
          description={<>
            <span style={{ display: 'block', marginBottom: 8 }}>{t('alf.skips')} <AllowFlags e={eff} t={t} /></span>
            {expiresIn === 'never' ? t('alf.descNever') : t('alf.descExpires', { after: expiryText })}
            {' '}{t('alf.descReplaced')}
          </>}
          confirmLabel={t('ui.add')} onConfirm={save} />
        {msg ? <span className="success" role="status">{msg}</span> : null}
      </div>
    </section>
  );
}
