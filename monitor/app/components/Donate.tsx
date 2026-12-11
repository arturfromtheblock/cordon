'use client';
import { useEffect, useId, useRef, useState } from 'react';
import { Portal } from './Portal';
import { DONATE_BTC, donateUri } from '@/lib/donate';
import qr from '@/lib/donate-qr.json';
import { useT } from '@/lib/i18n/client';

/** Bitcoin sign (U+20BF) inside the button – system fonts carry it, the bundled Inter subset may not */
export function BtcMark() {
  return <span className="btc-mark" aria-hidden="true">₿</span>;
}

export function DonateButton() {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const id = useId();
  const closeRef = useRef<HTMLButtonElement>(null);
  const addrRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);
  useEffect(() => { if (!copied) return; const h = window.setTimeout(() => setCopied(false), 2000); return () => window.clearTimeout(h); }, [copied]);

  /** select the whole address (fallback copy, or by hand with ⌘C) */
  function selectAddress() {
    const el = addrRef.current; const sel = window.getSelection();
    if (!el || !sel) return;
    const r = document.createRange(); r.selectNodeContents(el); sel.removeAllRanges(); sel.addRange(r);
  }

  async function copy() {
    // the clipboard API only exists in secure contexts (the dashboard may run on plain HTTP in the LAN) and can be
    // refused – then copy the selected field the old way; if that fails too, the address stays selected for ⌘C
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('no clipboard API');
      await navigator.clipboard.writeText(DONATE_BTC);
      setCopied(true);
    } catch {
      selectAddress();
      try { if (document.execCommand('copy')) setCopied(true); } catch { /* selected for manual copy */ }
    }
  }

  return (
    <>
      <button type="button" className="foot-link" onClick={() => setOpen(true)}><BtcMark /> {t('donate.button')}</button>
      {open ? (
        <Portal><div className="overlay" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
          <div role="dialog" aria-modal="true" aria-labelledby={`${id}-t`} aria-describedby={`${id}-d`} className="dialog donate">
            <h2 id={`${id}-t`}>{t('donate.title')}</h2>
            <p id={`${id}-d`} className="donate-text">{t('donate.text')}</p>
            <a className="qr" href={donateUri()} title={t('donate.openWallet')}>
              <svg viewBox={`-3 -3 ${qr.size + 6} ${qr.size + 6}`} role="img" aria-label={t('donate.qr')} shapeRendering="crispEdges">
                <rect x={-3} y={-3} width={qr.size + 6} height={qr.size + 6} fill="#fff" />
                <path d={qr.path} fill="#000" />
              </svg>
            </a>
            <div className="field">
              <span className="label" id={`${id}-l`}>{t('donate.address')}</span>
              <div ref={addrRef} className="addr" aria-labelledby={`${id}-l`}>{DONATE_BTC}</div>
            </div>
            <div className="actions">
              <button type="button" className="btn lg" onClick={copy} aria-live="polite">{copied ? t('ui.copied') : t('donate.copy')}</button>
              <a className="btn lg" href={donateUri()}>{t('donate.wallet')}</a>
              <button ref={closeRef} type="button" className="btn lg primary" onClick={() => setOpen(false)}>{t('ui.close')}</button>
            </div>
          </div>
        </div></Portal>
      ) : null}
    </>
  );
}
