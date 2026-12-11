// User-agent rules: requests are refused (or sent to the bot check) by a part of their User-Agent header. Validation in
// the monitor – the control agent checks everything again with the same rules (monitor/control/ua-rules.mjs, it cannot
// import this file) and renders the nginx map. Both test suites run test/fixtures/ua-rule-cases.json and expect the same
// outcome and the same message, so keep the two in step. Pure (no I/O) – tested in test/ua-rules.test.ts.
import { MAX_UA_RULES, UA_ACTIONS, UA_NOTE_MAX, UA_PARAM_MAX, UA_TEXT_MAX, UA_TEXT_MIN, type UaAction, type UaRule, type UaRuleSet } from './ua-limits.ts';

export { MAX_UA_RULES, UA_ACTIONS, UA_NOTE_MAX, UA_TEXT_MAX, UA_TEXT_MIN };
export type { UaAction, UaRule, UaRuleSet };

/** What common browsers send today. A rule whose text is part of one of these would hit ordinary visitors and is refused. */
export const BROWSER_UAS: readonly string[] = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Gecko/20100101 Firefox/145.0',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/142.0.0.0 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (iPad; CPU OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/136.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Android 16; Mobile; rv:145.0) Gecko/145.0 Firefox/145.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 OPR/126.0.0.0',
];

const PRINTABLE = /^[\x20-\x7e]+$/;
const NOTE_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** a rule violation; `message` is the neutral English text the agent uses too (lib/ua-messages.ts translates it) */
export class UaRuleError extends Error {}
const err = (message: string) => new UaRuleError(message);

/** true when the text is part of a common browser's User-Agent (any case) */
export function hitsBrowser(text: string): boolean {
  const t = text.toLowerCase();
  return BROWSER_UAS.some((ua) => ua.toLowerCase().includes(t));
}

/** one rule → clean copy; throws UaRuleError (same checks, order and messages as the agent's checkUaRule) */
export function checkUaRule(raw: unknown): UaRule {
  if (!isObj(raw)) throw err('Rule missing');
  const text = raw.text;
  if (typeof text !== 'string' || text.length < UA_TEXT_MIN || text.length > UA_TEXT_MAX)
    throw err(`Text: ${UA_TEXT_MIN}–${UA_TEXT_MAX} characters`);
  if (!PRINTABLE.test(text)) throw err('Text: letters, digits and common punctuation only');
  if (text !== text.trim()) throw err('Text: no space at the start or end');
  if (hitsBrowser(text)) throw err('This text is part of what common browsers send – it would block ordinary visitors');
  if (!(UA_ACTIONS as readonly unknown[]).includes(raw.action)) throw err('Unknown action');
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > UA_NOTE_MAX || NOTE_BAD.test(note)) throw err(`Note: at most ${UA_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw err('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw err('Invalid date');
  return { text, action: raw.action as UaAction, note, by: by as string | null, at: at as string | null };
}

/** the whole setting ({ blockEmpty, rules }) → clean copy; throws UaRuleError (same as the agent's checkUaRules) */
export function checkUaRules(raw: unknown): UaRuleSet {
  if (!isObj(raw)) throw err('Rules missing');
  const blockEmpty = raw.blockEmpty ?? false;
  if (typeof blockEmpty !== 'boolean') throw err('Invalid setting');
  if (!Array.isArray(raw.rules)) throw err('Rules are not a list');
  if (raw.rules.length > MAX_UA_RULES) throw err(`At most ${MAX_UA_RULES} rules`);
  const seen = new Set<string>();
  const rules: UaRule[] = [];
  for (const r of raw.rules) {
    const c = checkUaRule(r);
    const key = c.text.toLowerCase();
    if (seen.has(key)) throw err('Duplicate rule');
    seen.add(key);
    rules.push(c);
  }
  return { blockEmpty, rules };
}

/** the problem of one rule as its message, or null when it is fine (for the live check in the "Add rule" dialog) */
export function uaRuleProblem(raw: unknown): string | null {
  try { checkUaRule(raw); return null; } catch (e) {
    if (e instanceof UaRuleError) return e.message;
    throw e;
  }
}

/** what the agent returned → the rules that are well-formed (others skipped), or null when it is no rule set at all.
 *  Lenient on purpose: the page shows what is in force even if an entry would no longer pass today's checks (the
 *  browser list above changes with the versions); a change is always checked as a whole with checkUaRules. */
export function cleanUaRules(raw: unknown): UaRuleSet | null {
  if (!isObj(raw) || !Array.isArray(raw.rules)) return null;
  const rules: UaRule[] = [];
  for (const r of raw.rules.slice(0, MAX_UA_RULES)) {
    if (!isObj(r) || typeof r.text !== 'string' || !PRINTABLE.test(r.text) || r.text.length > UA_TEXT_MAX) continue;
    if (!(UA_ACTIONS as readonly unknown[]).includes(r.action)) continue;
    rules.push({
      text: r.text, action: r.action as UaAction, note: typeof r.note === 'string' ? r.note.slice(0, UA_NOTE_MAX) : '',
      by: typeof r.by === 'string' && r.by ? r.by.slice(0, 200) : null, at: typeof r.at === 'string' && ISO_RE.test(r.at) ? r.at : null,
    });
  }
  return { blockEmpty: raw.blockEmpty === true, rules };
}

// --- changes (the route posts the complete new set to the agent) ---

export type UaChange =
  | { kind: 'add'; texts: string[]; set: UaRuleSet }
  | { kind: 'remove'; texts: string[]; set: UaRuleSet }
  | { kind: 'empty'; value: boolean; set: UaRuleSet };

/** thrown for a change that names nothing to do (unknown operation, rule not in the list, nothing new in a group) */
export class UaOpError extends Error {
  code: 'op' | 'notFound' | 'nothing';
  constructor(code: 'op' | 'notFound' | 'nothing') { super(code); this.code = code; }
}

/**
 * One change from the browser applied to the current set:
 *   { op: 'add', rule: { text, action, note } }      – one rule; `by` and `at` are set here, never taken from the body
 *   { op: 'preset', rules: [{ text, action, note }] } – several at once (a suggestion group); texts already there are kept
 *   { op: 'remove', text }                            – by text, without regard to case
 *   { op: 'blockEmpty', value }                       – the switch "block requests without a user agent"
 * Existing rules keep who added them and when. The result has passed checkUaRules as a whole (UaRuleError otherwise).
 */
export function applyUaOp(cur: UaRuleSet, body: Record<string, unknown>, now: Date, by: string): UaChange {
  const at = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const has = (text: string) => cur.rules.some((r) => r.text.toLowerCase() === text.toLowerCase());
  const fresh = (raw: unknown): UaRule => {
    const r = isObj(raw) ? raw : {};
    return checkUaRule({ text: r.text, action: r.action, note: typeof r.note === 'string' ? r.note.trim() : r.note, by, at });
  };
  switch (body.op) {
    case 'add': {
      const rule = fresh(body.rule);
      return { kind: 'add', texts: [rule.text], set: checkUaRules({ blockEmpty: cur.blockEmpty, rules: [...cur.rules, rule] }) };
    }
    case 'preset': {
      if (!Array.isArray(body.rules) || body.rules.length > MAX_UA_RULES) throw new UaOpError('op');
      const added: UaRule[] = [];
      for (const raw of body.rules) {
        const rule = fresh(raw);
        if (!has(rule.text) && !added.some((a) => a.text.toLowerCase() === rule.text.toLowerCase())) added.push(rule);
      }
      if (!added.length) throw new UaOpError('nothing');
      return { kind: 'add', texts: added.map((r) => r.text), set: checkUaRules({ blockEmpty: cur.blockEmpty, rules: [...cur.rules, ...added] }) };
    }
    case 'remove': {
      const text = typeof body.text === 'string' ? body.text : '';
      if (!text || !has(text)) throw new UaOpError('notFound');
      const rules = cur.rules.filter((r) => r.text.toLowerCase() !== text.toLowerCase());
      // what stays was accepted before: it is not checked against today's browser list again, so a rule that would be
      // refused now can still be removed
      return { kind: 'remove', texts: cur.rules.filter((r) => r.text.toLowerCase() === text.toLowerCase()).map((r) => r.text), set: { blockEmpty: cur.blockEmpty, rules } };
    }
    case 'blockEmpty': {
      if (typeof body.value !== 'boolean') throw new UaOpError('op');
      if (body.value === cur.blockEmpty) throw new UaOpError('nothing');
      return { kind: 'empty', value: body.value, set: { blockEmpty: body.value, rules: cur.rules } };
    }
    default:
      throw new UaOpError('op');
  }
}

// --- prefill of "Add rule" from a request (Requests › Block this user agent) ---

/** a User-Agent from the address bar → printable text of bounded length, or '' */
export function cleanUaParam(v: unknown): string {
  if (typeof v !== 'string' || v.length > UA_PARAM_MAX) return '';
  return v.replace(/[^\x20-\x7e]+/g, ' ').trim();
}

/** The text suggested for a rule: the product token in front ("sqlmap" from "sqlmap/1.8#stable"), unless browsers send
 *  it too ("Mozilla") or it is too short – then the whole header, cut to the longest rule text. The person edits it. */
export function uaPrefill(ua: unknown): string {
  const s = cleanUaParam(ua);
  if (!s) return '';
  const token = /^[A-Za-z0-9][A-Za-z0-9._+-]*/.exec(s)?.[0] ?? '';
  if (token.length >= UA_TEXT_MIN && token.length <= UA_TEXT_MAX && !hitsBrowser(token)) return token;
  return s.slice(0, UA_TEXT_MAX).trim();
}
