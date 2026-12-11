'use client';
// The "i" next to a setting of the site form and the new-site wizard: opens a short explanation in three parts (what it
// does, what to enter, the default) – next to the button on wide screens, as a sheet from the bottom on phones (≤ 600 px).
// Esc, a click outside and "Close" shut it; focus goes back to the button.
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';
import { Portal } from './Portal';
import { NavIcon } from './NavIcon';

import type { InfoKey } from '@/lib/site-info';
export type { InfoKey };

const GAP = 8;
const EDGE = 16;

export function InfoTip({ k, name }: { k: InfoKey; name: string }) {
  const { t } = useT();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [sheet, setSheet] = useState(false);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const pop = useRef<HTMLDivElement>(null);

  const close = useCallback((focus: boolean) => {
    setOpen(false); setPos(null);
    if (focus) btn.current?.focus({ preventScroll: true });
  }, []);

  // next to the button: below when it fits, else above; never past the screen edges
  const place = useCallback(() => {
    const b = btn.current?.getBoundingClientRect();
    const p = pop.current;
    if (!b || !p) return;
    const w = p.offsetWidth, h = p.offsetHeight;
    const left = Math.max(EDGE, Math.min(b.left - 12, window.innerWidth - w - EDGE));
    const below = b.bottom + GAP;
    const top = below + h <= window.innerHeight - EDGE || b.top - GAP - h < EDGE ? below : b.top - GAP - h;
    setPos({ left, top });
  }, []);

  // the portal mounts a render after the button: place the popover once its node exists
  const popRef = useCallback((n: HTMLDivElement | null) => {
    pop.current = n;
    if (n && !sheet) place();
  }, [sheet, place]);

  useEffect(() => {
    if (!open) return;
    // the portal node appears a frame later
    const raf = requestAnimationFrame(() => pop.current?.focus({ preventScroll: true }));
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.stopPropagation(); close(true); return; }
      // the sheet covers the page (aria-modal): Tab stays on its close button
      if (e.key === 'Tab' && sheet) { e.preventDefault(); pop.current?.querySelector<HTMLElement>('button')?.focus(); }
    };
    const onDown = (e: PointerEvent) => {
      const n = e.target as Node;
      if (pop.current?.contains(n) || btn.current?.contains(n)) return;
      // the sheet's backdrop: back to the button; a click elsewhere on the page keeps the focus where it lands
      close(sheet);
    };
    const onMove = () => { if (!sheet) place(); };
    document.addEventListener('keydown', onKey, true);
    document.addEventListener('pointerdown', onDown, true);
    window.addEventListener('resize', onMove);
    window.addEventListener('scroll', onMove, true);
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener('keydown', onKey, true);
      document.removeEventListener('pointerdown', onDown, true);
      window.removeEventListener('resize', onMove);
      window.removeEventListener('scroll', onMove, true);
    };
  }, [open, sheet, place, close]);

  const toggle = (e: React.MouseEvent) => {
    // inside a <label>: the click must not reach the input the label belongs to
    e.preventDefault();
    e.stopPropagation();
    if (open) { close(false); return; }
    setSheet(window.matchMedia('(max-width: 600px)').matches);
    setOpen(true);
  };

  const part = (key: 'what' | 'enter' | 'default') => (
    <div className="info-part">
      <h4>{t(`info.${key}`)}</h4>
      <p>{t(`siteInfo.${k}.${key}` as TKey)}</p>
    </div>
  );

  return (
    <>
      <button ref={btn} type="button" className="info-btn" aria-label={t('info.open', { name })} aria-expanded={open} aria-controls={open ? id : undefined}
        aria-haspopup="dialog" onClick={toggle}>
        <NavIcon name="info" size={18} />
      </button>
      {open ? (
        <Portal>
          {sheet ? <div className="info-back" aria-hidden="true" /> : null}
          <div ref={popRef} id={id} role="dialog" aria-modal={sheet || undefined} aria-labelledby={`${id}-h`} tabIndex={-1}
            className={`info-pop${sheet ? ' sheet' : ''}`}
            style={sheet ? undefined : pos ? { left: pos.left, top: pos.top } : { left: -9999, top: 0, visibility: 'hidden' }}>
            <div className="info-head">
              <h3 id={`${id}-h`}>{name}</h3>
              <button type="button" className="btn icon ghost sm" aria-label={t('info.close')} onClick={() => close(true)}><NavIcon name="x" size={16} /></button>
            </div>
            {part('what')}
            {part('enter')}
            {part('default')}
          </div>
        </Portal>
      ) : null}
    </>
  );
}
