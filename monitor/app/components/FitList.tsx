'use client';
// Fills the free height of a card with as many rows as fit. A card next to a taller one is stretched to the row's
// height (Widgets einer Reihe gleich hoch); without this the extra space stays empty. The server renders more rows than
// usually fit, each marked data-fit="<rank>" (0 = always shown, higher ranks are dropped first). After layout, rows are
// shown one by one in rank order as long as the card does not grow – a row that would make the card taller is hidden
// again. A card that is not stretched (phone, wrapped row) therefore keeps exactly `min` rows. Runs again on resize
// and whenever the rows change (live refresh).
import { useCallback, useLayoutEffect, useRef, type ReactNode } from 'react';

export function FitList({ children, min, sig, className }: { children: ReactNode; min: number; sig: string; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const busy = useRef(false);

  const fit = useCallback(() => {
    const box = ref.current;
    const card = box?.closest<HTMLElement>('.card');
    if (!box || !card || busy.current) return;
    busy.current = true;
    try {
      const rows = [...box.querySelectorAll<HTMLElement>('[data-fit]')]
        .map((el, i) => ({ el, rank: Number(el.dataset.fit) || 0, i }))
        .sort((a, b) => a.rank - b.rank || a.i - b.i);
      rows.forEach((r, k) => { r.el.hidden = k >= min; });
      const base = card.getBoundingClientRect().height;
      for (let k = min; k < rows.length; k++) {
        rows[k].el.hidden = false;
        if (card.getBoundingClientRect().height > base + 0.5) { rows[k].el.hidden = true; break; }
      }
    } finally {
      busy.current = false;
    }
  }, [min]);

  useLayoutEffect(() => { fit(); }, [fit, sig]);
  useLayoutEffect(() => {
    let raf = 0;
    const later = () => { cancelAnimationFrame(raf); raf = requestAnimationFrame(fit); };
    window.addEventListener('resize', later);
    // the row (siblings) can change height after fonts load or a neighbour refreshes
    const row = ref.current?.closest<HTMLElement>('.card')?.parentElement;
    const ro = row ? new ResizeObserver(later) : null;
    if (row) for (const el of row.children) if (!el.contains(ref.current)) ro!.observe(el);
    return () => { cancelAnimationFrame(raf); window.removeEventListener('resize', later); ro?.disconnect(); };
  }, [fit]);

  return <div ref={ref} className={className}>{children}</div>;
}
