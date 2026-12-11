'use client';
// Header: the avatar opens a small menu – own profile (Settings › Account) and sign out. Closes on Escape, a click
// outside and after choosing an entry.
import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';

export function UserMenu({ email }: { email: string }) {
  const router = useRouter();
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const initials = email.split('@')[0].split(/[._-]/).map((s) => s[0]).join('').slice(0, 2).toUpperCase() || 'EM';
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent) { if (e.key === 'Escape') { setOpen(false); btn.current?.focus(); } return; }
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [open]);
  const signOut = async () => {
    setBusy(true);
    try { await fetch('/api/auth/logout', { method: 'POST' }); } finally { router.replace('/login'); router.refresh(); }
  };
  return (
    <div className="user-menu" ref={box}>
      <button ref={btn} type="button" className="avatar" aria-haspopup="menu" aria-expanded={open} title={email}
        aria-label={t('layout.userMenu', { email })} onClick={() => setOpen((o) => !o)}>
        {initials}
      </button>
      {open ? (
        <div className="menu user-pop" role="menu" aria-label={t('layout.userMenu', { email })}>
          <span className="user-pop-h"><span className="faint small">{t('layout.signedInAs')}</span><span className="ellipsis">{email}</span></span>
          <Link href="/settings?tab=account" role="menuitem" className="user-pop-i" onClick={() => setOpen(false)}>{t('layout.profile')}</Link>
          <button type="button" role="menuitem" className="user-pop-i danger" disabled={busy} onClick={signOut}>{t('layout.signOutShort')}</button>
        </div>
      ) : null}
    </div>
  );
}
