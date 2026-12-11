'use client';
// "Exclude" on a WAF hit (firewall page): takes one false positive out for its site – the rule on the hit's path, and
// only the parameter, cookie or header the hit names when there is one. The server checks everything again
// (lib/sites-run.ts "wafException") and asks for the password; the exception is then listed on the site.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { targetParts } from '@/lib/waf-exception';
import { StepUpDialog, send } from './StepUp';

export interface ExcludeSite { id: string; label: string }

export function ExcludeHit({ rule, msg, request, path, target, sites, site }: {
  rule: string; msg: string | null; request: string; path: string | null; target: string | null; sites: ExcludeSite[]; site: string | null;
}) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [open, setOpen] = useState(false);
  const [done, setDone] = useState(false);
  const [siteId, setSiteId] = useState(site ?? sites[0]?.id ?? '');
  const [pattern, setPattern] = useState(path ?? '');
  const [whole, setWhole] = useState(target === null);
  const what = target ? t(`wafTarget.${targetParts(target).kind}`, { name: targetParts(target).name }) : '';

  if (done) return <span className="badge neutral" title={t('fw.excludedHint')}>{t('fw.excluded')}</span>;

  const confirm = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'wafException', id: siteId, rule, path: pattern.trim(), target: whole ? null : target, msg, password });
    if (!r.ok) return r.error;
    setDone(true);
    router.refresh();
    return null;
  };

  return (
    <>
      <button type="button" className="btn xs" onClick={() => setOpen(true)}>{t('fw.exclude')}</button>
      <StepUpDialog area="sites" open={open} onClose={() => setOpen(false)} title={t('fw.excludeTitle', { rule })} confirmLabel={t('fw.excludeConfirm')} onConfirm={confirm}
        description={(
          <div className="exclude-form">
            <p>{t('fw.excludeWhat', { rule, what: whole || !target ? t('fw.excludeWhole') : what })}</p>
            <p className="small faint exclude-req">{msg ? `${msg} · ` : ''}<span className="mono">{request}</span></p>
            {sites.length > 1 ? (
              <div className="field">
                <label htmlFor={`${uid}-s`}>{t('fw.excludeSite')}</label>
                <select id={`${uid}-s`} className="input" value={siteId} onChange={(e) => setSiteId(e.target.value)}>
                  {sites.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
                </select>
              </div>
            ) : null}
            <div className="field">
              <label htmlFor={`${uid}-p`}>{t('fw.excludePath')}</label>
              <input id={`${uid}-p`} className="input mono" value={pattern} maxLength={200} required autoComplete="off" autoCapitalize="off" spellCheck={false}
                placeholder="/api/items/*" aria-describedby={`${uid}-ph`} onChange={(e) => setPattern(e.target.value)} />
              <span id={`${uid}-ph`} className="small faint">{path === null ? t('fw.excludePathNone') : t('fw.excludePathHelp')}</span>
            </div>
            {target ? (
              <div className="field" role="radiogroup" aria-labelledby={`${uid}-sc`}>
                <span id={`${uid}-sc`}>{t('fw.excludeScope')}</span>
                <label className="code-pick"><input type="radio" name={`${uid}-scope`} checked={!whole} onChange={() => setWhole(false)} /><span>{t('fw.excludeScopeTarget', { what })}</span></label>
                <label className="code-pick"><input type="radio" name={`${uid}-scope`} checked={whole} onChange={() => setWhole(true)} /><span>{t('fw.excludeScopeAll')}</span></label>
              </div>
            ) : null}
            <p className="note small">{t('fw.excludeWarn')}</p>
          </div>
        )} />
    </>
  );
}
