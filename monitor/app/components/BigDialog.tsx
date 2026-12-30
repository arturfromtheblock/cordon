'use client';
// Frame of a dialog with several steps (same look as the site assistant): head and buttons stay, the middle scrolls. The
// focus goes to the title whenever a step changes it. `locked` while something runs that must not be left alone.
import { useEffect, useId, useRef } from 'react';
import { useT } from '@/lib/i18n/client';
import { Portal } from './Portal';
import { useDialogKeys } from './useDialogKeys';

function Title({ id, text }: { id: string; text: string }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => ref.current?.focus({ preventScroll: true }), [text]);
  return <h2 id={id} ref={ref} tabIndex={-1} style={{ outline: 'none' }}>{text}</h2>;
}

export function BigDialog({ title, done, locked, onClose, footer, children }: { title: string; done?: boolean; locked?: boolean; onClose: () => void; footer?: React.ReactNode; children: React.ReactNode }) {
  const { t } = useT();
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const close = () => { if (!locked) onClose(); };
  useDialogKeys(box, close);
  return (
    <Portal>
      <div ref={box} className="overlay wiz-over" data-dialog-open>
        <section role="dialog" aria-modal="true" aria-labelledby={id} className="dialog wiz-dialog tr-dialog">
          <div className="card-head">
            <Title id={id} text={title} />
            <button type="button" className="btn sm ghost" disabled={locked} onClick={close}>{t(done ? 'ui.close' : 'ui.cancel')}</button>
          </div>
          <div className="wiz-scroll">{children}</div>
          {footer ? <div className="site-save wiz-nav">{footer}</div> : null}
        </section>
      </div>
    </Portal>
  );
}
