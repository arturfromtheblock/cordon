// The English rule messages of lib/ban-paths.ts and of the control agent (monitor/control/ban-paths.mjs – same rules,
// same text) → dictionary keys, so the browser shows them in the person's language. Pure – tested in
// test/ban-paths.test.ts (every message the validators can produce has an entry). Unknown text is shown as it is.
import type { TKey, Vars } from './i18n/index.ts';

type Rule = [RegExp, TKey, ((m: RegExpExecArray) => Vars)?];

const RULES: Rule[] = [
  [/^Path: (\d+)–(\d+) characters$/, 'bp.err.length', (m) => ({ min: m[1], max: m[2] })],
  [/^Path: letters, digits and /, 'bp.err.chars'],
  [/^Path: must start with \/ or \*\*\/$/, 'bp.err.start'],
  [/^Path: \*\* only at the start/, 'bp.err.stars'],
  [/^Path: no empty segment/, 'bp.err.empty'],
  [/^Path: no \. or \.\. segments$/, 'bp.err.dots'],
  [/^Path: at most one \* per segment$/, 'bp.err.wildcards'],
  [/^Path: at least (\d+) letters or digits$/, 'bp.err.literal', (m) => ({ n: m[1] })],
  [/^This pattern hits paths ordinary visitors request$/, 'bp.err.ordinary'],
  [/^Note: at most (\d+) characters$/, 'bp.err.note', (m) => ({ max: m[1] })],
  [/^At most (\d+) rules$/, 'bp.err.count', (m) => ({ max: m[1] })],
  [/^Duplicate rule$/, 'bp.err.duplicate'],
  [/^Rule missing$/, 'bp.err.setting'],
  [/^Rules missing$/, 'bp.err.setting'],
  [/^Rules are not a list$/, 'bp.err.setting'],
  [/^Invalid user$/, 'bp.err.setting'],
  [/^Invalid date$/, 'bp.err.setting'],
];

export function bpMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message !== 'string' || !message) return t('bp.err.setting');
  for (const [re, key, vars] of RULES) {
    const m = re.exec(message);
    if (m) return t(key, vars ? vars(m) : undefined);
  }
  return message.slice(0, 300);
}

export const knownBpMessage = (message: string) => RULES.some(([re]) => re.test(message));
