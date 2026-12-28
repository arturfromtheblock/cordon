// The English messages of lib/detect.ts (and of the control agent where it says the same) → dictionary keys, so the
// browser shows them in the person's language. Pure – tested in test/detect.test.ts. Unknown text is shown as it is.
import type { TKey, Vars } from './i18n/index.ts';

type Rule = [RegExp, TKey, ((m: RegExpExecArray) => Vars)?];
const RULES: Rule[] = [
  [/^Name: (\d+)–(\d+) characters$/, 'dt.err.nameLength', (m) => ({ min: m[1], max: m[2] })],
  [/^Name: letters, digits/, 'dt.err.nameChars'],
  [/^Sign-in forms send this text/, 'dt.err.formValue'],
  [/^Note: at most (\d+) characters$/, 'dt.err.note', (m) => ({ max: m[1] })],
  [/^At most (\d+) names$/, 'dt.err.names', (m) => ({ max: m[1] })],
  [/^At most (\d+) tripwires$/, 'dt.err.tripwires', (m) => ({ max: m[1] })],
  [/^Duplicate name$/, 'dt.err.duplicate'],
  [/^(?:Settings missing|Invalid setting|Tripwire missing|Names are not a list|Tripwires are not a list|Invalid user|Invalid date)$/, 'dt.err.setting'],
];

export function detectMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message !== 'string' || !message) return t('dt.err.setting');
  for (const [re, key, vars] of RULES) {
    const m = re.exec(message);
    if (m) return t(key, vars ? vars(m) : undefined);
  }
  return message.slice(0, 300);
}
export const knownDetectMessage = (message: string) => RULES.some(([re]) => re.test(message));
