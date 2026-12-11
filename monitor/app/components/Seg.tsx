'use client';
// Segmented switch with a marker that glides to the current item (links or buttons).
import Link from 'next/link';
import { useLayoutEffect, useRef, useState } from 'react';

export interface SegItem { key: string; label: string; current: boolean; href?: string; onClick?: () => void; disabled?: boolean }

export function Seg({ items, label, size }: { items: SegItem[]; label: string; size?: 'sm' }) {
  const box = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number; w: number; h: number } | null>(null);
  const cur = items.findIndex((i) => i.current);
  useLayoutEffect(() => {
    const measure = () => {
      const el = box.current?.querySelector<HTMLElement>('[data-current="true"]');
      setPos(el ? { x: el.offsetLeft, y: el.offsetTop, w: el.offsetWidth, h: el.offsetHeight } : null);
    };
    measure();
    const ro = new ResizeObserver(measure);
    if (box.current) ro.observe(box.current);
    return () => ro.disconnect();
  }, [cur, items.length]);
  return (
    <div ref={box} className={`seg js${size ? ` ${size}` : ''}`} role="group" aria-label={label}>
      {pos ? <span className="ind" style={{ width: pos.w, height: pos.h, transform: `translate(${pos.x}px, ${pos.y}px)` }} aria-hidden="true" /> : null}
      {items.map((i) => i.href !== undefined ? (
        <Link key={i.key} href={i.href} scroll={false} aria-current={i.current ? 'true' : undefined} data-current={i.current}>{i.label}</Link>
      ) : (
        <button key={i.key} type="button" aria-pressed={i.current} data-current={i.current} disabled={i.disabled} onClick={i.onClick}>{i.label}</button>
      ))}
    </div>
  );
}
