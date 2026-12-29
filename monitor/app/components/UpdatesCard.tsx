'use client';
// Control › Updates (admins): running version, newest version on GitHub, install a newer one, update the base images.
// A rollback to an older version is done on the server (sudo ./deploy.sh <tag>) – the agent installs only newer ones.
// deploy.sh runs on the host (agent → helper container); while a job runs this card polls /api/updates – also while the
// dashboard itself is being replaced – and reloads the page when the job has ended. Times come formatted from the server.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ConfirmAction } from './ConfirmAction';
import { useT } from '@/lib/i18n/client';
import { currentStep } from '@/lib/updates';
import type { WafAutoView } from '@/lib/waf-auto';

export interface UpdatesView {
  version: string;
  available: string | null;
  tags: string[];
  checkedText: string;
  checkFailed: boolean;
  /** newest version on GitHub that has no valid signature (never offered) */
  unsigned: string | null;
  lastText: string | null;
  lastOk: boolean | null;
  running: boolean;
  runningText: string | null;
  log: string;
  agentDown: boolean;
  /** nightly update of the nginx/WAF image (Settings › System); null with an agent before 1.1.3 */
  waf: WafAutoView | null;
  /** the regular check is switched off (Settings › System) */
  autoOff: boolean;
  /** per base image: label + state (new | current | error), empty before the first check */
  images: { key: string; label: string; state: 'new' | 'current' | 'error'; version: string | null; rebuild: boolean }[];
}

export function UpdatesCard({ v, children }: { v: UpdatesView; /** shown above the last result: known vulnerabilities in Cordon itself */ children?: ReactNode }) {
  const { t } = useT();
  const router = useRouter();
  const [running, setRunning] = useState(v.running);
  const [log, setLog] = useState(v.log);
  const [away, setAway] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const logRef = useRef<HTMLPreElement>(null);

  // a new server render (after an action) brings a new state
  useEffect(() => { setRunning(v.running); setLog(v.log); }, [v.running, v.log]);

  useEffect(() => {
    if (!running) return;
    let stop = false;
    const end = Date.now() + 30 * 60000; // a deploy takes minutes; after half an hour the page is reloaded once anyway
    const tick = async () => {
      while (!stop) {
        if (Date.now() > end) { window.location.reload(); return; }
        await new Promise((r) => setTimeout(r, 2000));
        if (stop) return;
        try {
          const r = await fetch('/api/updates', { cache: 'no-store', signal: AbortSignal.timeout(8000) });
          // signed out or no longer admin: reload (shows the sign-in page or the page without this card)
          if (r.status === 401 || r.status === 403) { window.location.reload(); return; }
          if (!r.ok) { setAway(true); continue; }
          const d = (await r.json()) as { running: boolean; log: string };
          setAway(false);
          setLog(d.log);
          if (!d.running) { window.location.reload(); return; }
        } catch {
          setAway(true); // the dashboard is being replaced – keep asking
        }
      }
    };
    void tick();
    return () => { stop = true; };
  }, [running]);

  useEffect(() => { const el = logRef.current; if (el) el.scrollTop = el.scrollHeight; }, [log]);
  const step = running ? currentStep(log) : null;

  async function check() {
    setError(null);
    try {
      const r = await fetch('/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'update-check' }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || d.ok === false) { setError(d.error || t('ui.errorStatus', { status: r.status })); return; }
      setRunning(true);
      router.refresh();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <section className="card" id="updates">
      <div className="card-head">
        <h2>{t('updates.title')}</h2>
        <button type="button" className="btn sm" onClick={() => void check()} disabled={running || v.agentDown}>{running ? t('updates.checking') : t('updates.check')}</button>
      </div>
      <p className="muted">{t('updates.lead')}</p>
      {v.agentDown ? <p className="note bad">{t('updates.noAgent')}</p> : (
        <>
          <div className="figs">
            <div className="fig"><span className="v mono">{v.version}</span><span className="l">{t('updates.running')}</span></div>
            <div className="fig"><span className="v mono">{v.tags[0] ?? '–'}</span><span className="l">{t('updates.newest')} · {v.checkedText}</span></div>
          </div>
          {v.autoOff ? <p className="note"><span>{t('updates.autoOff')} <Link href="/settings?tab=system#checks">{t('checks.title')}</Link></span></p> : null}
          {v.checkFailed ? <p className="note">{t('updates.checkFailed')}</p> : null}
          {v.unsigned ? <p className="note bad">{t('updates.unsigned', { v: v.unsigned })}</p> : null}
          {v.images.length ? (
            <div className="upd-images" aria-label={t('updates.images')}>
              <span className="small muted">{t('updates.images')}</span>
              {v.images.map((i) => {
                const state = t(i.rebuild ? 'updates.imageState.rebuild' : `updates.imageState.${i.state}`);
                return (
                  <span key={i.key} className={`badge ${i.state === 'new' ? 'rej' : i.state === 'error' ? 'ban' : 'pass'}`} title={state}>
                    {i.label}{i.version ? <> <span className="mono">{i.version}</span></> : null} · {state}
                  </span>
                );
              })}
            </div>
          ) : null}
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-end', gap: 8 }}>
            {v.available ? (
              <ConfirmAction label={t('updates.install', { v: v.available })} buttonClass="btn primary" title={t('updates.installTitle', { v: v.available })}
                description={t('updates.installText', { v: v.available })} payload={{ action: 'update-install', tag: v.available }}
                confirmLabel={t('updates.installNow')} disabled={running} />
            ) : <span className="badge ok">{t('updates.upToDate')}</span>}
            <ConfirmAction label={t('updates.pull')} buttonClass={v.images.some((i) => i.state === 'new') ? 'btn primary' : 'btn'} title={t('updates.pullTitle')} description={t('updates.pullText')}
              payload={{ action: 'update-pull' }} confirmLabel={t('updates.pullNow')} disabled={running} />
          </div>
          {running ? (
            <p className="note" role="status">
              {/* one child: .note lays its children out in a row */}
              <span>
                {away ? t('updates.away') : v.runningText}
                {step ? <span className="small" style={{ display: 'block', marginTop: 4 }}>{t('updates.step', { step })}</span> : null}
              </span>
            </p>
          ) : null}
          {children}
          {!running && v.lastText ? <p className={`card-foot${v.lastOk === false ? ' c-bad' : ''}`}>{v.lastText}</p> : null}
          {!running && v.waf ? (
            <p className={v.waf.failed ? 'note bad' : 'card-foot'}>
              <span>{v.waf.last ? <>{v.waf.last} </> : null}<Link href="/settings?tab=system#firewall-update">{t('waf.title')}: {v.waf.state}</Link></span>
            </p>
          ) : null}
          {!running && v.waf?.log ? <details><summary className="small muted">{t('updates.wafLog')}</summary><pre className="upd-log">{v.waf.log}</pre></details> : null}
          {error ? <p className="error" role="alert">{error}</p> : null}
          {log ? (
            <details open={running}>
              <summary className="small muted">{t('updates.log')}</summary>
              <pre ref={logRef} className="upd-log">{log}</pre>
            </details>
          ) : null}
        </>
      )}
    </section>
  );
}
