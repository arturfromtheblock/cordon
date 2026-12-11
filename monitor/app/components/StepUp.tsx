'use client';
// Confirmation dialog that asks for your own password (same look as ConfirmAction, but for any API, not /api/control).
// onConfirm gets the password and returns an error text to show, or null when done (the dialog then closes).
import { Portal } from './Portal';
import { createContext, useContext, useEffect, useId, useRef, useState } from 'react';
import type { StepUpArea } from '@/lib/stepup';
import { useT } from '@/lib/i18n/client';
import { isLocale, makeT } from '@/lib/i18n';

/** the language of the page (<html lang> is set by the root layout) – send() runs in event handlers, outside React */
const pageLocale = () => (isLocale(document.documentElement.lang) ? document.documentElement.lang : 'en');

/** JSON request to the monitor's own API; error = the server's message (never a stack) */
export async function send(url: string, method: string, body: unknown): Promise<{ ok: boolean; data: Record<string, unknown>; error: string | null }> {
  try {
    const res = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    const ok = res.ok && data.ok !== false;
    return { ok, data, error: ok ? null : String(data.error || data.mailError || makeT(pageLocale()).t('ui.errorStatus', { status: res.status })) };
  } catch {
    return { ok: false, data: {}, error: makeT(pageLocale()).t('ui.unreachable') };
  }
}

/** the areas whose changes need no password (Settings › System › Password prompt), set by the dashboard layout */
const Skip = createContext<readonly StepUpArea[]>([]);
export function StepUpPolicy({ skip, children }: { skip: StepUpArea[]; children: React.ReactNode }) {
  return <Skip.Provider value={skip}>{children}</Skip.Provider>;
}
export const useStepUpSkip = () => useContext(Skip);
/** true when a change in this area asks for the password; without an area (people, roles, passkeys) always */
export function useAsksPassword(area?: StepUpArea | null): boolean {
  const skip = useContext(Skip);
  return !area || !skip.includes(area);
}

interface DialogProps {
  open: boolean;
  /** the area the change belongs to: where its prompt is switched off, the dialog only confirms (no password field)
   *  and onConfirm gets an empty password – the server decides the same way (lib/stepup-store.ts) */
  area?: StepUpArea;
  title: string;
  description?: React.ReactNode;
  confirmLabel: string;
  variant?: 'danger' | 'normal';
  onClose: () => void;
  onConfirm: (password: string) => Promise<string | null>;
}

export function StepUpDialog(p: DialogProps) {
  const id = useId();
  const { t } = useT();
  const pwRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { open, onClose } = p;
  const asks = useAsksPassword(p.area);
  const okRef = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (open) { setError(null); (pwRef.current ?? okRef.current)?.focus(); } }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !busy) onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, busy, onClose]);
  if (!open) return null;
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    e.stopPropagation(); // React events bubble through the portal: a dialog opened inside a form must not submit it
    setBusy(true); setError(null);
    const err = await p.onConfirm(pwRef.current?.value ?? '');
    setBusy(false);
    if (err) setError(err); else onClose();
  }
  return (
    <Portal><div className="overlay" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <form role="dialog" aria-modal="true" aria-labelledby={`${id}-t`} className={`dialog${p.variant === 'danger' ? ' danger' : ''}`} onSubmit={submit}>
        <h2 id={`${id}-t`}>{p.title}</h2>
        {p.description ? <div style={{ fontSize: 15, color: 'var(--muted)', lineHeight: 1.5 }}>{p.description}</div> : null}
        {asks ? (
          <div className="field">
            <label htmlFor={`${id}-p`}>{t('ui.password')}</label>
            <input ref={pwRef} id={`${id}-p`} className="input" type="password" autoComplete="current-password" required />
          </div>
        ) : null}
        {error ? <p className="error" role="alert">{error}</p> : null}
        <div className="actions">
          <button type="button" className="btn lg" onClick={onClose} disabled={busy}>{t('ui.cancel')}</button>
          <button ref={okRef} type="submit" className={`btn lg ${p.variant === 'danger' ? 'solid-danger' : 'primary'}`} disabled={busy}>{busy ? t('ui.pleaseWait') : p.confirmLabel}</button>
        </div>
      </form>
    </div></Portal>
  );
}

/** A button that opens StepUpDialog */
export function StepUpButton({ label, buttonClass = 'btn', disabled, hint, ...dialog }: Omit<DialogProps, 'open' | 'onClose'> & { label: React.ReactNode; buttonClass?: string; disabled?: boolean; hint?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className={buttonClass} disabled={disabled} title={hint} onClick={() => setOpen(true)}>{label}</button>
      <StepUpDialog {...dialog} open={open} onClose={() => setOpen(false)} />
    </>
  );
}
