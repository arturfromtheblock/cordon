// Messages that cross a module boundary as a dictionary key instead of English text, so the caller can translate them
// for the person who is looking (API routes: const { t } = await getT()). Pure – usable in node tests.
// A KeyedError carries the key and values; its own `message` is the English text, so logs and tests stay readable.
import { makeT, type TKey, type Vars } from './i18n/index.ts';

export interface Msg { key: TKey; vars?: Vars }
export const msg = (key: TKey, vars?: Vars): Msg => ({ key, vars });

/** English text of a message (logs, audit rows, thrown errors) */
export function enText(m: Msg): string {
  return makeT('en').t(m.key, m.vars);
}

export class KeyedError extends Error {
  key: TKey;
  vars?: Vars;
  constructor(key: TKey, vars?: Vars) {
    super(enText({ key, vars }));
    this.name = 'KeyedError';
    this.key = key;
    this.vars = vars;
  }
}

export type Translate = (key: TKey, vars?: Vars) => string;
/** the text of a message in the language of `t` */
export const tm = (t: Translate, m: Msg): string => t(m.key, m.vars);
