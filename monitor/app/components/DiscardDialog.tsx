'use client';
// "Discard the entries?" – asked before a form with unsaved input closes. Esc, a click outside and "Keep editing" stay.
import { useEffect, useId, useRef } from 'react';
import { useT } from '@/lib/i18n/client';
import { Portal } from './Portal';

export function DiscardDialog({ title, text, onKeep, onDiscard }: { title: string; text: string; onKeep: () => void; onDiscard: () => void }) {
  const { t } = useT();
  const id = useId();
  const keep = useRef<HTMLButtonElement>(null);
  // the portal node appears a render later
  useEffect(() => { const raf = requestAnimationFrame(() => keep.current?.focus()); return () => cancelAnimationFrame(raf); }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onKeep(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onKeep]);
  return (
    <Portal>
      <div className="overlay" data-dialog-open onClick={(e) => { if (e.target === e.currentTarget) onKeep(); }}>
        <div className="dialog" role="alertdialog" aria-modal="true" aria-labelledby={`${id}-h`} aria-describedby={`${id}-d`}>
          <h2 id={`${id}-h`}>{title}</h2>
          <p id={`${id}-d`} className="muted">{text}</p>
          <div className="actions">
            <button ref={keep} type="button" className="btn" onClick={onKeep}>{t('wizard.keep')}</button>
            <button type="button" className="btn primary" onClick={onDiscard}>{t('wizard.discard')}</button>
          </div>
        </div>
      </div>
    </Portal>
  );
}
