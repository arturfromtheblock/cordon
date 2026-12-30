// Keys of a large dialog: Esc closes, Tab stays inside – unless another dialog (password, question) lies on top.
import { useEffect, useRef, type RefObject } from 'react';

export function useDialogKeys(box: RefObject<HTMLElement | null>, onEsc: () => void, on = true): void {
  const esc = useRef(onEsc);
  esc.current = onEsc;
  useEffect(() => {
    if (!on) return;
    const onKey = (e: KeyboardEvent) => {
      const all = document.querySelectorAll('[data-dialog-open]'), el = box.current;
      if (!el || all[all.length - 1] !== el) return;
      if (e.key === 'Escape') { esc.current(); return; }
      if (e.key !== 'Tab' || !el.contains(document.activeElement)) return;
      const can = [...el.querySelectorAll<HTMLElement>('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary')].filter((x) => x.getClientRects().length > 0);
      const end = e.shiftKey ? can[0] : can[can.length - 1];
      if (document.activeElement !== end) return;
      e.preventDefault();
      (e.shiftKey ? can[can.length - 1] : can[0])?.focus();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [box, on]);
}
