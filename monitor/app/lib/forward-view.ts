// What Settings › System › Log forwarding shows, formatted on the server (times never in a client render).
import type { T, TKey } from './i18n/index.ts';
import type { ForwardConfig, ForwardError } from './forward.ts';
import type { ForwardState } from './forward-store.ts';

export interface ForwardView { config: ForwardConfig; tone: 'ok' | 'warn' | 'bad' | 'neutral'; state: string; lastOk: string; backlog: string; error: string | null }

export const FORWARD_ERROR_KEY = {
  blocked: 'fwd.error.blocked', unresolved: 'fwd.error.unresolved', connection: 'fwd.error.connection', certificate: 'fwd.error.certificate',
  tls: 'fwd.error.tls', timeout: 'fwd.error.timeout', unconfirmed: 'fwd.error.unconfirmed',
} as const satisfies Record<ForwardError, TKey>;

export function forwardView(config: ForwardConfig, s: ForwardState, waiting: number, { t, f }: T): ForwardView {
  const bad = config.enabled && s.error !== null;
  return {
    config,
    tone: !config.enabled ? 'neutral' : bad ? 'bad' : s.lastOk ? 'ok' : 'neutral',
    state: t(!config.enabled ? 'fwd.state.off' : bad ? 'fwd.state.failing' : s.lastOk ? 'fwd.state.on' : 'fwd.state.waiting'),
    lastOk: s.lastOk ? f.ago(s.lastOk) : t('fwd.never'),
    backlog: f.n(waiting),
    error: bad ? `${t(FORWARD_ERROR_KEY[s.error!])}${s.retryAt && s.retryAt > Date.now() ? ` ${t('fwd.nextTry', { when: f.until(s.retryAt) })}` : ''}` : null,
  };
}
