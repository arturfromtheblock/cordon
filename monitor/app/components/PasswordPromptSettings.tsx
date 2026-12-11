'use client';
// Settings › System › Password prompt: per area, whether a change asks for the person's own password again.
// Saving this card always asks. People, roles, passkeys and the own password are not listed – they always ask.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { STEPUP_AREAS, STEPUP_TEXT, type StepUpArea } from '@/lib/stepup';
import { StepUpButton, send } from './StepUp';

export function PasswordPromptSettings({ skip }: { skip: StepUpArea[] }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [off, setOff] = useState<StepUpArea[]>(skip);
  const [saved, setSaved] = useState(false);
  const changed = STEPUP_AREAS.some((a) => off.includes(a) !== skip.includes(a));
  const toggle = (a: StepUpArea) => { setSaved(false); setOff((cur) => (cur.includes(a) ? cur.filter((x) => x !== a) : [...cur, a])); };
  async function save(password: string) {
    const r = await send('/api/settings/stepup', 'POST', { ask: Object.fromEntries(STEPUP_AREAS.map((a) => [a, !off.includes(a)])), password });
    if (!r.ok) return r.error;
    setSaved(true);
    router.refresh();
    return null;
  }
  return (
    <section className="card" id="password-prompt" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('stepup.title')}</h3><span className="faint small">{t('sys.certsLive')}</span></div>
      <p className="small muted" style={{ margin: 0 }}>{t('stepup.intro')}</p>
      <div className="perms">
        {STEPUP_AREAS.map((a) => (
          <label key={a} className="toggle-row" htmlFor={`${uid}-${a}`}>
            <input id={`${uid}-${a}`} type="checkbox" role="switch" className="switch" checked={!off.includes(a)} onChange={() => toggle(a)} />
            <span className="perm-t">
              <span>{t(STEPUP_TEXT[a].labelKey)}</span>
              <span className="small faint">{t(STEPUP_TEXT[a].helpKey)}</span>
            </span>
          </label>
        ))}
      </div>
      {off.length ? <p className="note" role="status">{t('stepup.warn')}</p> : null}
      <p className="small faint" style={{ margin: 0 }}>{t('stepup.always')}</p>
      <div className="site-acts">
        <StepUpButton label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('stepup.saveTitle')} description={t('stepup.saveDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        {saved && !changed ? <span className="success" role="status">{t('stepup.saved')}</span> : null}
      </div>
    </section>
  );
}
