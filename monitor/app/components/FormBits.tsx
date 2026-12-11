'use client';
// Small form parts of the sites and system settings: an error next to its field, and a list of short text values.
import type { ReactNode } from 'react';
import { useT } from '@/lib/i18n/client';
import { NavIcon } from './NavIcon';
import { duplicateIndexes } from '@/lib/list-dupes';

export type FieldError = { field: string; message: string } | null;

/** the error text when it belongs to exactly this field (no prefix match: "ingest.hostname" is not shown under "ingest") */
export function FieldErr({ err, field, id }: { err: FieldError; field: string; id?: string }) {
  if (!err || err.field !== field) return null;
  return <span id={id} className="error small" role="alert">{err.message}</span>;
}

/** a list of short text values: one input per entry, remove buttons, "Add"; repeated entries are marked while typing */
/** info: an info button shown after the label (components/InfoTip.tsx) */
export function ListField({ id, label, help, items, onChange, placeholder, max, err, field, mono, info }: {
  id: string; label: string; help?: string; info?: ReactNode; items: string[]; onChange: (v: string[]) => void; placeholder?: string; max: number;
  err: FieldError; field: string; mono?: boolean;
}) {
  const { t } = useT();
  const bad = err?.field === field;
  const dup = duplicateIndexes(items);
  return (
    <div className="field" role="group" aria-labelledby={`${id}-l`}>
      <span><span id={`${id}-l`}>{label}</span>{info}</span>
      {help ? <span className="small faint">{help}</span> : null}
      <div className="list-in">
        {items.map((v, i) => (
          <div key={i} className="list-in-row">
            <input className={`input sm${mono ? ' mono' : ''}`} value={v} placeholder={placeholder} aria-label={`${label} ${i + 1}`} aria-invalid={bad || dup.has(i) || undefined}
              autoComplete="off" autoCapitalize="off" spellCheck={false} maxLength={253}
              onChange={(e) => onChange(items.map((x, j) => (j === i ? e.target.value : x)))} />
            <button type="button" className="btn icon ghost sm" aria-label={t('sites.removeEntry', { n: i + 1 })} onClick={() => onChange(items.filter((_, j) => j !== i))}>
              <NavIcon name="x" size={16} />
            </button>
          </div>
        ))}
        {items.length < max ? <div><button type="button" className="btn xs" onClick={() => onChange([...items, ''])}>{t('sites.addEntry')}</button></div> : null}
      </div>
      {dup.size ? <span className="error small" role="status">{t('sites.listDuplicate')}</span> : null}
      <FieldErr err={err} field={field} />
    </div>
  );
}

