'use client';
// A gear that opens a small menu of switches for what a part of the overview shows: the overview itself (live events,
// key figures) and the nginx error card (which levels). Saved per person with the other appearance settings
// (POST /api/me/appearance, no password: it only changes the own view); the page is then rendered again. Closes on
// Escape and on a click outside. Server components cannot pass functions, so `kind` says how the switches are sent.
import { Fragment, useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';

/** widget: a part of the overview (lib/appearance.ts WIDGETS) – sent as the list of switched-off ones (hide) */
export interface GearRow { id: string; label: string; note?: string; on: boolean; widget?: boolean }
type Kind = 'overview' | 'errors';

/** the body for /api/me/appearance: overview → { feed, kpis, hide: [switched-off widgets] }; errors → { errs: [switched-on groups] } */
function body(kind: Kind, rows: GearRow[]) {
  if (kind === 'errors') return { errs: rows.filter((r) => r.on).map((r) => r.id) };
  return { ...Object.fromEntries(rows.filter((r) => !r.widget).map((r) => [r.id, r.on])), hide: rows.filter((r) => r.widget && !r.on).map((r) => r.id) };
}

export function ViewGear({ kind, title, rows, small = false }: { kind: Kind; title: string; rows: GearRow[]; small?: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [state, setState] = useState(rows);
  const [error, setError] = useState('');
  const box = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const sig = rows.map((r) => `${r.id}:${r.on}`).join(',');
  // the server's values win after every refresh (another tab or device may have changed them)
  useEffect(() => { setState(rows); }, [sig]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent) { if (e.key === 'Escape') { setOpen(false); btn.current?.focus(); } return; }
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [open]);

  const toggle = async (id: string) => {
    const before = state;
    const next = state.map((r) => (r.id === id ? { ...r, on: !r.on } : r));
    setState(next);
    setError('');
    try {
      const r = await fetch('/api/me/appearance', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body(kind, next)) });
      if (!r.ok) throw new Error('refused');
      router.refresh();
    } catch {
      setState(before);
      setError(t('gear.saveFailed'));
    }
  };

  return (
    <div className={`user-menu view-gear gear-${kind}`} ref={box}>
      <button ref={btn} type="button" className={`btn icon ghost gear-btn${small ? ' sm' : ''}`} aria-haspopup="true" aria-expanded={open}
        aria-label={title} title={title} onClick={() => setOpen((o) => !o)}>
        <svg width={small ? 16 : 18} height={small ? 16 : 18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </svg>
      </button>
      {open ? (
        <div className="menu gear-menu" role="group" aria-label={title}>
          <span className="eyebrow">{title}</span>
          <div>
            {state.map((r, i) => (
              <Fragment key={r.id}>{r.widget && !state[i - 1]?.widget ? <span className="eyebrow gear-sub">{t('overview.layout.widgets')}</span> : null}
              <label className="toggle-row" htmlFor={`gear-${kind}-${r.id}`}>
                <input id={`gear-${kind}-${r.id}`} type="checkbox" role="switch" className="switch" checked={r.on} onChange={() => void toggle(r.id)} />
                <span className="perm-t"><span>{r.label}</span>{r.note ? <span className="small faint">{r.note}</span> : null}</span>
              </label></Fragment>
            ))}
          </div>
          {error ? <p className="small" role="alert" style={{ color: 'var(--waf-text)', margin: 0 }}>{error}</p>
            : <span className="small faint">{t('gear.saved')}</span>}
        </div>
      ) : null}
    </div>
  );
}
