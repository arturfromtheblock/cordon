// What Settings › System › DNS failover shows, formatted on the server (times never in a client render). The token
// never leaves the server: only whether one is stored. Pure apart from the formatters of `T`.
import type { T, TKey } from './i18n/index.ts';
import { SWITCH_AFTER, type FailoverConfig, type FailoverState } from './failover.ts';

export type FailoverTone = 'ok' | 'warn' | 'bad' | 'neutral';
export interface FailoverView {
  config: FailoverConfig;
  hasToken: boolean;
  /** MONITOR_SECRET is set (needed to store a token) */
  secretOk: boolean;
  status: {
    tone: FailoverTone;
    line: string;
    dnsIp: string | null;
    lastCheck: string;
    lastSwitch: string | null;
    streak: string | null;
    error: string | null;
  };
}

const ERROR_KEY = {
  ip_sources: 'fo.errText.ipSources', dns_auth: 'fo.errText.dnsAuth', dns_not_found: 'fo.errText.dnsNotFound',
  dns_rate: 'fo.errText.dnsRate', dns_rejected: 'fo.errText.dnsRejected', dns_connection: 'fo.errText.dnsConnection',
  no_token: 'fo.errText.noToken', no_secret: 'fo.errText.noSecret',
} as const satisfies Record<NonNullable<FailoverState['error']>, TKey>;

export function failoverView(config: FailoverConfig, state: FailoverState, hasToken: boolean, secretOk: boolean, { t, f }: T): FailoverView {
  const lineWord = (l: 'main' | 'failover') => t(l === 'main' ? 'fo.line.main' : 'fo.line.failover');
  const line = !config.enabled ? t('fo.status.off')
    : state.line ? lineWord(state.line)
    : state.dnsIp ? t('fo.status.foreign') : t('fo.status.unknown');
  const tone: FailoverTone = !config.enabled ? 'neutral' : state.error ? 'bad' : state.line === 'failover' ? 'warn' : state.line === 'main' ? 'ok' : 'neutral';
  const streak = config.enabled && state.streak && state.streak.line !== state.line
    ? t('fo.status.streak', { line: lineWord(state.streak.line), n: Math.min(state.streak.count, SWITCH_AFTER), of: SWITCH_AFTER })
    : null;
  return {
    config, hasToken, secretOk,
    status: {
      tone, line,
      dnsIp: state.dnsIp,
      lastCheck: state.lastCheck ? f.ago(state.lastCheck) : t('fo.status.never'),
      lastSwitch: state.lastSwitch
        ? t(state.lastSwitch.by === 'auto' ? 'fo.status.switchAuto' : 'fo.status.switchManual', { line: lineWord(state.lastSwitch.to), when: f.when(state.lastSwitch.at) })
        : null,
      streak,
      error: state.error
        ? t('fo.status.error', { text: t(ERROR_KEY[state.error]), when: state.retryAt && state.retryAt > Date.now() ? f.until(state.retryAt) : t('fo.status.nextRun') })
        : null,
    },
  };
}
