'use client';
// The frame of the setup assistant (/setup): steps, heading, Back/Next/Later. The step stands in the address and is saved, so
// a reload and another device continue there. Every step can be opened at any time and nothing is required; leaving a step
// with something typed in but not saved asks once.
import { useEffect, useRef, useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';
import { SETUP_STEPS, setupHref, type SetupStep } from '@/lib/setup-steps';
import { savedMarks, savedSince } from '@/lib/setup-unsaved';
import { send } from './StepUp';
import { NavIcon } from './NavIcon';

type Field = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
const isField = (x: EventTarget | null): x is Field => x instanceof HTMLInputElement || x instanceof HTMLSelectElement || x instanceof HTMLTextAreaElement;
const valueOf = (x: Field) => (x instanceof HTMLInputElement && (x.type === 'checkbox' || x.type === 'radio') ? String(x.checked) : x.value);

/** running = the assistant is not finished: steps are remembered and it can be put aside; else it is only looked at again */
export function SetupFrame({ step, lead, running, demo, children }: { step: SetupStep; lead: string; running: boolean; demo: boolean; children: React.ReactNode }) {
  const { t } = useT();
  const router = useRouter();
  const [busy, start] = useTransition();
  const [wait, setWait] = useState(false);
  const [ask, setAsk] = useState<(() => void) | null>(null);
  const [error, setError] = useState<string | null>(null);
  const headRef = useRef<HTMLHeadingElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const stayRef = useRef<HTMLButtonElement>(null);
  const shown = useRef(step);
  const before = useRef(new Map<Field, string>());
  const old = useRef(new WeakSet<Element>()); // "saved" messages from before the last input in their form
  const wizard = useRef<Element | null>(null);
  const at = SETUP_STEPS.indexOf(step);
  const last = at === SETUP_STEPS.length - 1;

  useEffect(() => { if (running && !demo) void send('/api/setup', 'POST', { step }); }, [step, running, demo]);
  // a new step: its heading gets the focus, so screen readers announce it
  useEffect(() => {
    if (shown.current === step) return;
    shown.current = step;
    before.current.clear(); setAsk(null); setError(null);
    headRef.current?.focus({ preventScroll: true });
  }, [step]);
  useEffect(() => { if (ask) stayRef.current?.focus(); }, [ask]);

  /** something typed in or chosen here that no save has taken yet; fields whose own form says "saved" count as saved */
  const unsaved = () => {
    const body = bodyRef.current;
    if (!body) return false;
    if (wizard.current?.isConnected || body.querySelector('[data-unsaved]')) return true;
    return [...before.current].some(([x, v]) => body.contains(x) && valueOf(x) !== v && !savedSince<Element>(x, old.current));
  };
  const leave = (go: () => void) => { if (unsaved()) setAsk(() => go); else go(); };
  const open = (s: SetupStep) => leave(() => { setAsk(null); start(() => router.push(setupHref(s))); });
  const end = (state: 'later' | 'done') => leave(async () => {
    setAsk(null); setError(null);
    if (running && !demo) {
      setWait(true);
      const r = await send('/api/setup', 'POST', { state, ...(state === 'done' ? {} : { step }) });
      setWait(false);
      if (!r.ok) { setError(r.error); return; }
    }
    router.push('/');
    router.refresh();
  });
  const off = busy || wait;

  return (
    <div className="setup">
      <section className="card setup-top" aria-label={t('setup.steps')}>
        <nav aria-label={t('setup.steps')}>
          <ol className="wiz-steps">
            {SETUP_STEPS.map((k, i) => (
              <li key={k} className={i === at ? 'cur' : i < at ? 'done' : undefined}>
                <button type="button" disabled={off} aria-current={i === at ? 'step' : undefined} onClick={() => { if (i !== at) open(k); }}>
                  <span className="wiz-n" aria-hidden="true">{i < at ? <NavIcon name="check" size={14} /> : i + 1}</span>
                  <span className="wiz-l">{t(k === 'finish' ? 'setup.short.finish' : `setup.step.${k}` as TKey)}</span>
                </button>
              </li>
            ))}
          </ol>
          <div className="wiz-mobile" aria-hidden="true">
            <span className="small">{t('wizard.stepOf', { n: at + 1, total: SETUP_STEPS.length })} · {t(`setup.step.${step}`)}</span>
            <span className="wiz-bar"><span style={{ width: `${((at + 1) / SETUP_STEPS.length) * 100}%` }} /></span>
          </div>
        </nav>
        <div className="wiz-head">
          <h2 ref={headRef} tabIndex={-1}>{t(`setup.step.${step}`)}</h2>
          <p className="muted">{lead}</p>
        </div>
      </section>

      <div ref={bodyRef} key={step} className="setup-body"
        onFocusCapture={(e) => { if (isField(e.target) && !before.current.has(e.target)) before.current.set(e.target, valueOf(e.target)); }}
        onInputCapture={(e) => {
          if (!isField(e.target)) return;
          wizard.current = e.target.closest('.site-wiz') ?? wizard.current;
          for (const m of savedMarks<Element>(e.target)) old.current.add(m);
        }}>
        {children}
      </div>

      {ask ? (
        <div className="note setup-ask" role="alert">
          <span>{t('setup.unsaved')}</span>
          <span className="site-acts">
            <button ref={stayRef} type="button" className="btn sm" onClick={() => setAsk(null)}>{t('setup.unsavedStay')}</button>
            <button type="button" className="btn sm" onClick={ask}>{t('setup.unsavedGo')}</button>
          </span>
        </div>
      ) : null}
      {error ? <p className="error" role="alert">{error}</p> : null}
      <div className="setup-nav">
        {last
          ? <button type="button" className="btn primary lg" disabled={off} onClick={() => end('done')}>{t(running ? 'setup.finish' : 'setup.close')}</button>
          : <button type="button" className="btn primary lg" disabled={off} aria-busy={busy || undefined} onClick={() => open(SETUP_STEPS[at + 1])}>{t('setup.next')}</button>}
        {at > 0 ? <button type="button" className="btn lg" disabled={off} onClick={() => open(SETUP_STEPS[at - 1])}>{t('setup.back')}</button> : null}
        {last && !running ? null : <button type="button" className="btn lg ghost setup-later" disabled={off} title={running ? t('setup.laterHelp') : undefined} onClick={() => end('later')}>{t(running ? 'setup.later' : 'setup.close')}</button>}
      </div>
    </div>
  );
}
