// The English rule messages of lib/ua-rules.ts and of the control agent (monitor/control/ua-rules.mjs – same rules,
// same text) → dictionary keys, so the browser shows them in the person's language. Pure – tested in
// test/ua-rules.test.ts (every message the validators can produce has an entry). A message without an entry is shown
// as it is (neutral English).
import type { TKey, Vars } from './i18n/index.ts';

type Rule = [RegExp, TKey, ((m: RegExpExecArray) => Vars)?];

const RULES: Rule[] = [
  [/^Text: (\d+)–(\d+) characters$/, 'uar.err.length', (m) => ({ min: m[1], max: m[2] })],
  [/^Text: letters, digits and common punctuation only$/, 'uar.err.chars'],
  [/^Text: no space at the start or end$/, 'uar.err.space'],
  [/^This text is part of what common browsers send/, 'uar.err.browser'],
  [/^Unknown action$/, 'uar.err.action'],
  [/^Note: at most (\d+) characters$/, 'uar.err.note', (m) => ({ max: m[1] })],
  [/^At most (\d+) rules$/, 'uar.err.count', (m) => ({ max: m[1] })],
  [/^Duplicate rule$/, 'uar.err.duplicate'],
  [/^Rule missing$/, 'uar.err.setting'],
  [/^Rules missing$/, 'uar.err.setting'],
  [/^Rules are not a list$/, 'uar.err.setting'],
  [/^Invalid setting$/, 'uar.err.setting'],
  [/^Invalid user$/, 'uar.err.setting'],
  [/^Invalid date$/, 'uar.err.setting'],
];

/** the message in the person's language; unknown text is returned unchanged (cut to 300 characters) */
export function uaMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message !== 'string' || !message) return t('uar.err.setting');
  for (const [re, key, vars] of RULES) {
    const m = re.exec(message);
    if (m) return t(key, vars ? vars(m) : undefined);
  }
  return message.slice(0, 300);
}

/** true when a message has an entry (for the coverage test) */
export const knownUaMessage = (message: string) => RULES.some(([re]) => re.test(message));
