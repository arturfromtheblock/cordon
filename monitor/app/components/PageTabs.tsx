// Main tabs of a page as plain links (works without JavaScript): text + 2 px line in primary text, like the section tabs.
import Link from 'next/link';

export interface PageTab { key: string; label: string; count?: string; href: string; current: boolean }

export function PageTabs({ label, items }: { label: string; items: PageTab[] }) {
  return (
    <nav className="page-tabs" aria-label={label}>
      {items.map((i) => (
        <Link key={i.key} href={i.href} scroll={false} aria-current={i.current ? 'page' : undefined}>
          {i.label}{i.count !== undefined ? <span className="count">{i.count}</span> : null}
        </Link>
      ))}
    </nav>
  );
}
