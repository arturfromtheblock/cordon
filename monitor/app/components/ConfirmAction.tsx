'use client';
import { Portal } from './Portal';
import { useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { controlArea } from '@/lib/stepup';
import { useAsksPassword } from './StepUp';

export interface ControlPayload { action: string; target?: string; mode?: string; ip?: string; op?: 'add' | 'remove'; cidr?: string; tag?: string }

interface Props {
  label: React.ReactNode;
  title: string;
  description: React.ReactNode;
  payload: ControlPayload;
  confirmLabel: string;
  variant?: 'danger' | 'normal';
  buttonClass?: string;
  disabled?: boolean;
  /** without password (read-only checks) */
  noPassword?: boolean;
  /** show the optional reason field even without password */
  askReason?: boolean;
  /** show the agent's output (e.g. nginx -t) */
  showOutput?: boolean;
  as?: 'button' | 'mode';
  /** confirm by pressing and holding (1.6 s) – for switches that cut off visitors; Enter/Space still confirm at once */
  hold?: boolean;
  ariaChecked?: boolean;
  /** the action restarts the dashboard itself: wait until it answers again (new server process), then reload */
  reloadWhenBack?: boolean;
  children?: React.ReactNode;
}

/** id of the running dashboard process (from /api/health); null while it does not answer */
async function bootId(): Promise<string | null> {
  try {
    const r = await fetch('/api/health', { cache: 'no-store', signal: AbortSignal.timeout(3000) });
    const d = (await r.json()) as { boot?: string };
    return r.ok && typeof d.boot === 'string' ? d.boot : null;
  } catch {
    return null;
  }
}

/** Button → confirmation dialog (reason + password) → /api/control → action log */
export function ConfirmAction(props: Props) {
  // where an admin switched the prompt off for the action's area, the dialog only confirms (reason stays)
  const asks = useAsksPassword(controlArea(props.payload.action));
  const p: Props = asks || props.noPassword ? props : { ...props, noPassword: true, askReason: true };
  const router = useRouter();
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [output, setOutput] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const pwRef = useRef<HTMLInputElement>(null);
  const reasonRef = useRef<HTMLInputElement>(null);
  const firstRef = useRef<HTMLInputElement>(null);
  const id = useId();
  const formRef = useRef<HTMLFormElement>(null);
  const holdT = useRef<number | null>(null);
  const [holding, setHolding] = useState(false);
  const stopHold = () => { if (holdT.current) window.clearTimeout(holdT.current); holdT.current = null; setHolding(false); };
  const startHold = (e: React.PointerEvent) => {
    if (e.button !== 0 || busy) return;
    if (!formRef.current?.reportValidity()) return;
    setHolding(true);
    holdT.current = window.setTimeout(() => { holdT.current = null; setHolding(false); formRef.current?.requestSubmit(); }, 1600);
  };
  useEffect(() => () => { if (holdT.current) window.clearTimeout(holdT.current); }, []);

  useEffect(() => { if (open) firstRef.current?.focus(); }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape' && !busy) close(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, busy]);

  function close() { setOpen(false); setError(null); setOutput(null); setDone(false); }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setOutput(null);
    const before = p.reloadWhenBack ? await bootId() : null;
    try {
      const res = await fetch('/api/control', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...p.payload, password: pwRef.current?.value ?? '', reason: reasonRef.current?.value ?? '' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.ok === false) {
        setError(data.error || (res.ok ? t('ui.failedSeeOutput') : t('ui.errorStatus', { status: res.status })));
        if (data.output) setOutput(String(data.output));
      } else {
        if (p.reloadWhenBack) {
          // the dashboard goes away for a few seconds: poll until a new process answers (at most 2 minutes)
          setWaiting(true);
          const end = Date.now() + 120000;
          while (Date.now() < end) {
            await new Promise((r) => setTimeout(r, 1500));
            const now = await bootId();
            if (now && now !== before) { window.location.reload(); return; }
          }
          setWaiting(false);
          setError(t('ui.notBack'));
          return;
        }
        if (p.showOutput && data.output) { setOutput(String(data.output)); setDone(true); }
        else close();
        router.refresh();
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const trigger = p.as === 'mode'
    ? <button type="button" role="radio" aria-checked={p.ariaChecked} className="mode" onClick={() => !p.ariaChecked && setOpen(true)} disabled={p.disabled}>{p.children}</button>
    : <button type="button" className={p.buttonClass ?? 'btn'} onClick={() => setOpen(true)} disabled={p.disabled}>{p.label}</button>;

  return (
    <>
      {trigger}
      {open ? (
        <Portal><div className="overlay" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) close(); }}>
          <form ref={formRef} role="dialog" aria-modal="true" aria-labelledby={`${id}-t`} className={`dialog${p.variant === 'danger' ? ' danger' : ''}`} onSubmit={submit}>
            <h2 id={`${id}-t`}>{p.title}</h2>
            <div style={{ fontSize: 15, color: 'var(--muted)', lineHeight: 1.5 }}>{p.description}</div>
            {!done && (!p.noPassword || p.askReason) ? (
              <div className="field">
                <label htmlFor={`${id}-r`}>{t('ui.reason')}</label>
                <input ref={(el) => { reasonRef.current = el; firstRef.current = el; }} id={`${id}-r`} className="input" maxLength={300} autoComplete="off" />
              </div>
            ) : null}
            {!done && !p.noPassword ? (
              <div className="field">
                <label htmlFor={`${id}-p`}>{t('ui.password')}</label>
                <input ref={pwRef} id={`${id}-p`} className="input" type="password" autoComplete="current-password" required />
              </div>
            ) : null}
            {p.hold && !done ? <p id={`${id}-h`} className="hint">{t('ui.holdHint')}</p> : null}
            {waiting ? <p className="note" role="status">{t('ui.restarting')}</p> : null}
            {error ? <p className="error" role="alert">{error}</p> : null}
            {output ? <pre className="pre">{output}</pre> : null}
            <div className="actions">
              <button type="button" className="btn lg" onClick={close} disabled={busy}>{done ? t('ui.close') : t('ui.cancel')}</button>
              {!done && p.hold ? (
                <button type="button" className={`btn lg hold ${p.variant === 'danger' ? 'solid-danger' : 'primary'}${holding ? ' holding' : ''}`} disabled={busy}
                  onPointerDown={startHold} onPointerUp={stopHold} onPointerLeave={stopHold} onPointerCancel={stopHold}
                  onClick={(e) => { if (e.detail === 0) formRef.current?.requestSubmit(); }} aria-describedby={`${id}-h`}>
                  <span className="fill" aria-hidden="true" /><span>{busy ? t('ui.pleaseWait') : holding ? t('ui.keepHolding') : p.confirmLabel}</span>
                </button>
              ) : null}
              {!done && !p.hold ? <button type="submit" className={`btn lg ${p.variant === 'danger' ? 'solid-danger' : 'primary'}`} disabled={busy}>{busy ? t('ui.pleaseWait') : p.confirmLabel}</button> : null}
            </div>
          </form>
        </div></Portal>
      ) : null}
    </>
  );
}
