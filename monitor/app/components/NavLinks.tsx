'use client';
import { useLayoutEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';

/** counts: the figure per time range (shown for the range in the address, components/RangeStats.tsx); count otherwise */
export interface NavItem { href: string; label: string; short?: string; count?: string; counts?: Partial<Record<RangeKey, string>>; tab?: boolean }
import { isActive } from '@/lib/nav';
import type { RangeKey } from '@/lib/range';
import { useRangeKey } from './RangeStats';

export const navCount = (i: NavItem, range: RangeKey) => (i.counts ? i.counts[range] : i.count);

/** Section tabs under the header (desktop); the underline glides to the current section */
export function NavLinks({ items }: { items: NavItem[] }) {
  const path = usePathname();
  const range = useRangeKey();
  const box = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ x: number; w: number } | null>(null);
  useLayoutEffect(() => {
    const measure = () => {
      const el = box.current?.querySelector<HTMLElement>('a[aria-current="page"]');
      setPos(el ? { x: el.offsetLeft + 12, w: el.offsetWidth - 24 } : null);
    };
    measure();
    const ro = new ResizeObserver(measure);
    if (box.current) ro.observe(box.current);
    return () => ro.disconnect();
  }, [path]);
  return (
    <div className="in" ref={box}>
      {items.map((i) => (
        <Link key={i.href} href={i.href} aria-current={isActive(path, i.href) ? 'page' : undefined}>
          {i.label}
          {navCount(i, range) ? <span className="count">{navCount(i, range)}</span> : null}
        </Link>
      ))}
      {pos ? <span className="ind" style={{ width: pos.w, transform: `translateX(${pos.x}px)` }} aria-hidden="true" /> : null}
    </div>
  );
}
