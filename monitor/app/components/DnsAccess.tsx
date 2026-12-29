'use client';
// Settings › System › Certificates: access to a DNS provider other than deSEC. Write-only: the fields start empty and the
// agent only tells whether an access is stored (lib/dns-providers.ts has the fields and rules, the server checks again).
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { DNS_IDS, DNS_PROVIDERS, checkDnsAccess, dnsFields, type DnsId, type DnsReport } from '@/lib/dns-providers';
import { useT } from '@/lib/i18n/client';
import { FieldErr, type FieldError } from './FormBits';
import { TokenInput } from './IngestForm';
import { StepUpButton, send } from './StepUp';

/** what is typed for the provider selected now; the fields of another one are kept until the page is left */
export function useDnsDraft(dns: DnsReport | null, provider: DnsId) {
  const [all, setAll] = useState<Partial<Record<DnsId, Record<string, string>>>>({});
  const [aliases, setAliases] = useState<Partial<Record<DnsId, string>>>({});
  const own = dns?.provider === provider ? dns.alias ?? '' : '';
  const alias = aliases[provider] ?? own;
  const vals = all[provider] ?? {};
  const fields = dnsFields(provider);
  // a choice (OVH region) always has a value and does not count as typed
  const typed = Object.entries(vals).some(([k, v]) => !!v && !fields[k]?.choices);
  const full = { ...Object.fromEntries(Object.entries(fields).filter(([, f]) => f.choices).map(([k, f]) => [k, f.choices![0]])), ...vals };
  const stored = !!dns?.access[provider];
  return {
    alias, vals: full, fields: Object.keys(fields),
    set: (k: string, v: string) => setAll((x) => ({ ...x, [provider]: { ...x[provider], [k]: v.trim() } })),
    setAlias: (v: string) => setAliases((x) => ({ ...x, [provider]: v })),
    /** something to save: a new access or another forwarding zone */
    changed: provider !== 'desec' && (typed || alias !== own),
    /** the access is complete, or the stored one stays */
    ready: typed || !stored ? checkDnsAccess(provider, full).ok : true,
    body: provider === 'desec' ? {} : { alias: alias.trim().toLowerCase() || null, ...(typed ? { access: Object.fromEntries(Object.entries(full).filter(([, v]) => v)) } : {}) },
  };
}

export function DnsAccess({ dns, provider, draft, err, onChange }: { dns: DnsReport; provider: DnsId; draft: ReturnType<typeof useDnsDraft>; err: FieldError; onChange: () => void }) {
  const { t } = useT();
  const uid = useId();
  const stored = !!dns.access[provider];
  return (
    <>
      <div className="form-grid">
        {Object.entries(dnsFields(provider)).map(([k, f]) => {
          const v = draft.vals[k] ?? '';
          const wrong = !!v && !f.re.test(v);
          const set = (x: string) => { draft.set(k, x); onChange(); };
          return (
            <div key={`${provider}-${k}`} className="field">
              <label htmlFor={`${uid}-${k}`}>{t(f.label)}</label>
              {f.choices ? (
                <select id={`${uid}-${k}`} className="input sm" value={v} onChange={(e) => set(e.target.value)}>
                  {f.choices.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              ) : f.plain ? (
                <input id={`${uid}-${k}`} className="input sm mono" value={v} maxLength={200} autoComplete="off" autoCapitalize="off" spellCheck={false} aria-invalid={wrong || err?.field === k || undefined}
                  onChange={(e) => set(e.target.value)} />
              ) : (
                <TokenInput id={`${uid}-${k}`} value={v} maxLength={200} placeholder={stored ? t('dns.new') : undefined} invalid={wrong || err?.field === k} onChange={set} />
              )}
              {wrong ? <span className="small error">{t('dns.err.value')}</span> : <FieldErr err={err} field={k} />}
            </div>
          );
        })}
        <div className="field">
          <label htmlFor={`${uid}-alias`}>{t('dns.alias')}</label>
          <input id={`${uid}-alias`} className="input sm mono" value={draft.alias} maxLength={253} autoComplete="off" autoCapitalize="off" spellCheck={false} aria-invalid={err?.field === 'alias' || undefined}
            onChange={(e) => { draft.setAlias(e.target.value); onChange(); }} />
          <span className="small faint">{t('dns.aliasHelp')}</span>
          <FieldErr err={err} field="alias" />
        </div>
      </div>
      <p className="muted small dns-way">{draft.alias.trim() ? t('dns.way.alias', { alias: draft.alias.trim().toLowerCase() }) : t('dns.way.own')}</p>
      <p className="small faint">{t(stored ? 'dns.isSet' : 'dns.notSet')}</p>
    </>
  );
}

/** every stored access with the number of certificates that renew with it, and the way to remove it */
export function DnsStored({ dns }: { dns: DnsReport }) {
  const { t, f } = useT();
  const router = useRouter();
  const rows = DNS_IDS.flatMap((id) => { const a = dns.access[id]; return a ? [{ id, certs: a.certs }] : []; });
  const remove = (provider: DnsId) => async (password: string) => {
    const r = await send('/api/system', 'POST', { action: 'dnsRemove', provider, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  if (!rows.length) return null;
  return (
    <div className="dns-stored">
      {rows.map(({ id, certs }) => {
        const name = DNS_PROVIDERS[id].name;
        return (
          <div key={id} className="dns-row">
            <span className="small">
              {t(id === dns.provider ? 'dns.stored' : 'dns.former', { name })}
              {certs ? <> {t('dns.certs', { n: f.n(certs) })}</> : null}
            </span>
            <StepUpButton area="system" label={t('dns.remove')} buttonClass="btn sm" title={t('dns.removeTitle', { name })} confirmLabel={t('dns.remove')} variant="danger"
              description={<>{t('dns.removeDesc')}{certs ? <> <strong>{t('dns.certs', { n: f.n(certs) })}</strong></> : null}</>} onConfirm={remove(id)} />
          </div>
        );
      })}
    </div>
  );
}
