'use client';
// "Print / save as PDF" of a report. Paper is white: while printing (also with ⌘P) the page is switched to light.
import { useEffect } from 'react';

export function PrintButton({ label }: { label: string }) {
  useEffect(() => {
    const root = document.documentElement;
    let mode: string | null = null;
    const before = () => { mode ??= root.getAttribute('data-mode'); root.setAttribute('data-mode', 'light'); };
    const after = () => { if (mode !== null) root.setAttribute('data-mode', mode); mode = null; };
    window.addEventListener('beforeprint', before);
    window.addEventListener('afterprint', after);
    return () => { after(); window.removeEventListener('beforeprint', before); window.removeEventListener('afterprint', after); };
  }, []);
  return <button type="button" className="btn primary" onClick={() => window.print()}>{label}</button>;
}
