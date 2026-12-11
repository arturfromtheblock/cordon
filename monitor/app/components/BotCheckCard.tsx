'use client';
// Bans › User agents › Bot check: whether nginx can run the check at all (script module and signing key, from the
// agent) and "Reset all checks" – a new signing key, so every visitor is checked again. The reset asks for the
// password; the server checks the permission "ban_rules" again.
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { BotState } from '@/lib/ua-rules-run';
import { StepUpButton, send } from './StepUp';

const TONE: Record<BotState, string> = { on: 'ok', noModule: 'warn', noKey: 'warn', unknown: 'neutral' };

export function BotCheckCard({ state, canEdit }: { state: BotState; canEdit: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [done, setDone] = useState(false);
  const reset = async (password: string) => {
    const r = await send('/api/botcheck', 'POST', { action: 'reset', password });
    if (!r.ok) return r.error;
    setDone(true);
    router.refresh();
    return null;
  };
  return (
    <section className="card" aria-labelledby="botc-h">
      <div className="card-head">
        <h2 id="botc-h">{t('botc.title')}</h2>
        <span className={`badge ${TONE[state]}`}>{t(`botc.state.${state}`)}</span>
      </div>
      <p className="muted" style={{ lineHeight: 1.5 }}>{t(`botc.text.${state}`)}</p>
      {canEdit ? (
        <div className="bot-state">
          <StepUpButton area="ban_rules" label={t('botc.reset')} buttonClass="btn sm danger" variant="danger" disabled={state === 'noModule'}
            title={t('botc.resetTitle')} description={t('botc.resetDesc')} confirmLabel={t('botc.reset')} onConfirm={reset} />
          {done ? <span className="success" role="status">{t('botc.resetDone')}</span> : null}
        </div>
      ) : null}
      <p className="card-foot">{t('botc.foot')}</p>
    </section>
  );
}
