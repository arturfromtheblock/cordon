'use client';
// A navigation column that turns into one row scrolling sideways on phones (.settings-nav): the current entry is scrolled
// into view, and the side with entries off-screen fades (data-more, see globals.css).
import { useEffect, useRef, useState } from 'react';

export function useScrollRow(current: string) {
  const ref = useRef<HTMLElement>(null);
  const [more, setMore] = useState<'left' | 'right' | 'both' | undefined>(undefined);
  useEffect(() => {
    const nav = ref.current;
    const a = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (nav && a && nav.scrollWidth > nav.clientWidth) nav.scrollLeft = a.offsetLeft - (nav.clientWidth - a.offsetWidth) / 2;
  }, [current]);
  useEffect(() => {
    const nav = ref.current;
    if (!nav) return;
    const check = () => {
      const l = nav.scrollLeft > 2, r = nav.scrollLeft + nav.clientWidth < nav.scrollWidth - 2;
      setMore(l && r ? 'both' : l ? 'left' : r ? 'right' : undefined);
    };
    check();
    nav.addEventListener('scroll', check, { passive: true });
    const ro = new ResizeObserver(check);
    ro.observe(nav);
    return () => { nav.removeEventListener('scroll', check); ro.disconnect(); };
  }, [current]);
  return { ref, more };
}
