'use client';
// Settings › Your account: your own sessions (device, address, signed in, last active). Sign out one, or all others.
// No password: it only ever ends sessions.
import { useCallback, useState } from 'react';
import { useRouter } from 'next/navigation';
import { shortAgent } from '@/lib/user-agent';
import { usePaged } from './ListPager';
import { send } from './StepUp';
import { useT } from '@/lib/i18n/client';

import type { OwnSession } from '@/lib/session-view';
export type { OwnSession };

/** initial: the list rendered on the server (first paint needs no request); the API refreshes it after sign-outs.
 *  The address/time line comes formatted from the server (lib/session-view.ts) – no relative times computed here. */
export function MySessions({ initial }: { initial: OwnSession[] }) {
  const router = useRouter();
  const { t } = useT();
  const [list, setList] = useState<OwnSession[]>(initial);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    const res = await fetch('/api/sessions').catch(() => null);
    const data = res && res.ok ? await res.json().catch(() => null) : null;
    if (!data) { setMsg({ ok: false, text: t('mysess.reloadFailed') }); return; }
    setList((data as { sessions: OwnSession[] }).sessions);
  }, [t]);

  async function end(s: OwnSession | null) {
    setBusy(true); setMsg(null);
    const r = await send('/api/sessions', 'DELETE', s ? { sessionId: s.id } : {});
    setBusy(false);
    if (!r.ok) { setMsg({ ok: false, text: r.error ?? t('ui.failed') }); return; }
    if (s?.current) { router.replace('/login'); return; }
    const ended = Number(r.data.ended ?? 0);
    setMsg({ ok: true, text: s ? t('mysess.endedOne') : ended === 1 ? t('mysess.endedOthersOne') : t('mysess.endedOthers', { n: ended }) });
    void load();
  }

  const { rows, bar } = usePaged(list, t('pg.settings.sessions'));
  const others = list.filter((s) => !s.current).length;
  return (
    <>
      <div className="list">
        {rows.map((s) => (
          <div key={s.id} className="li sess">
            <span className="sess-main">
              <span title={s.agent ?? undefined}>{shortAgent(s.agent, t)}{s.current ? <span className="badge info" style={{ marginLeft: 8 }}>{t('mysess.thisDevice')}</span> : null}</span>
              <span className="small faint">{s.line}</span>
            </span>
            <button type="button" className="btn xs" disabled={busy} onClick={() => end(s)}>{t('ui.signOut')}</button>
          </div>
        ))}
      </div>
      {bar}
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <button type="button" className="btn" disabled={busy || others === 0} onClick={() => end(null)}>{t('mysess.signOutOthers')}</button>
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : null}
      </div>
    </>
  );
}
