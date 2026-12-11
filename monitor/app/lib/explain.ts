// Plain-language readings of log lines and small display helpers. Texts come from the dictionaries (explain.<key>.title / .hint).
import { makeT, type T } from './i18n/index.ts';

export type ExplainKey = 'down' | 'refused' | 'dns' | 'timeout' | 'closed' | 'rate' | 'tls' | 'body' | 'forbidden' | 'missing' | 'invalid' | 'reset' | 'other';
export interface Explained { key: ExplainKey; title: string; hint: string; app: boolean }
type Rule = { key: ExplainKey; app: boolean };

const RULES: [RegExp, Rule][] = [
  [/no live upstreams/i, { key: 'down', app: true }],
  [/connect\(\) failed .*(refused|111)/i, { key: 'refused', app: true }],
  [/host not found in upstream|could not be resolved/i, { key: 'dns', app: true }],
  [/upstream timed out|timed out .*upstream/i, { key: 'timeout', app: true }],
  [/upstream prematurely closed|upstream sent invalid|reset by peer.*upstream/i, { key: 'closed', app: true }],
  [/limiting requests|limiting connections/i, { key: 'rate', app: false }],
  [/SSL_do_handshake|SSL_read|SSL routines|ssl_client_hello|no "ssl_certificate"/i, { key: 'tls', app: false }],
  [/client intended to send too large body/i, { key: 'body', app: false }],
  [/access forbidden by rule/i, { key: 'forbidden', app: false }],
  [/open\(\) .* failed \(2|No such file/i, { key: 'missing', app: false }],
  [/client sent invalid|invalid host|client sent plain HTTP/i, { key: 'invalid', app: false }],
  [/reset by peer|broken pipe/i, { key: 'reset', app: false }],
];
const OTHER: Rule = { key: 'other', app: false };

export function explainError(msg: string, t: T['t'] = makeT('en').t): Explained {
  const r = RULES.find(([re]) => re.test(msg))?.[1] ?? OTHER;
  return { ...r, title: t(`explain.${r.key}.title`), hint: t(`explain.${r.key}.hint`) };
}

/** Most frequent explanation in a set of messages, preferring causes on the application side */
export function likelyCause(msgs: string[], t: T['t'] = makeT('en').t): { e: Explained; n: number } | null {
  if (!msgs.length) return null;
  const m = new Map<string, { e: Explained; n: number }>();
  for (const s of msgs) { const e = explainError(s, t); const x = m.get(e.key) ?? { e, n: 0 }; x.n++; m.set(e.key, x); }
  return [...m.values()].sort((a, b) => Number(b.e.app) - Number(a.e.app) || b.n - a.n)[0];
}

export const stageTone = (stage: number | null) => (stage === 3 ? 'perm' : stage === 0 ? 'info' : 'warn');

export function statusTone(s: number) {
  if (s === 444 || (s === 400)) return s === 444 ? 'rej' : 'neutral';
  if (s === 429) return 'rate';
  if (s === 403) return 'waf';
  if (s >= 500) return 'bad';
  if (s >= 400) return 'neutral';
  if (s >= 300) return 'info';
  return 'ok';
}
