// User-agent rules: requests are refused (or sent to the bot check) by a part of their User-Agent header. Pure (no
// Docker, no files) – server.mjs stores and applies the rules; the checks and the rendering live here so tests can load
// them. The dashboard checks the same rules in monitor/app/lib/ua-rules.ts; both run the shared cases in
// monitor/app/test/fixtures/ua-rule-cases.json.
//
// A rule is a plain part of the header (no regular expression), compared without regard to case. It is rendered as an
// nginx map entry in which every character that is not a letter or digit is written as \xHH – nothing a rule contains
// can end the quoted string, start a variable or act as a regular expression operator.

export const MAX_UA_RULES = 200;
export const UA_TEXT_MIN = 2;
export const UA_TEXT_MAX = 100;
export const UA_NOTE_MAX = 200;
export const UA_ACTIONS = ['block', 'check'];
/** value of the nginx map per action (0 = no rule) */
export const UA_VALUE = { block: 1, check: 2 };

/** What common browsers send today. A rule whose text is part of one of these would hit ordinary visitors and is refused. */
export const BROWSER_UAS = [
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
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export function uaErr(message) {
  return Object.assign(new Error(message), { status: 422, uaRules: true });
}

/** true when the text is part of a common browser's User-Agent (any case) */
export function hitsBrowser(text) {
  const t = text.toLowerCase();
  return BROWSER_UAS.some((ua) => ua.toLowerCase().includes(t));
}

/** one rule → clean copy; throws uaErr (status 422) */
export function checkUaRule(raw) {
  if (!isObj(raw)) throw uaErr('Rule missing');
  const text = raw.text;
  if (typeof text !== 'string' || text.length < UA_TEXT_MIN || text.length > UA_TEXT_MAX)
    throw uaErr(`Text: ${UA_TEXT_MIN}–${UA_TEXT_MAX} characters`);
  if (!PRINTABLE.test(text)) throw uaErr('Text: letters, digits and common punctuation only');
  if (text !== text.trim()) throw uaErr('Text: no space at the start or end');
  if (hitsBrowser(text)) throw uaErr('This text is part of what common browsers send – it would block ordinary visitors');
  if (!UA_ACTIONS.includes(raw.action)) throw uaErr('Unknown action');
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > UA_NOTE_MAX || NOTE_BAD.test(note)) throw uaErr(`Note: at most ${UA_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw uaErr('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw uaErr('Invalid date');
  return { text, action: raw.action, note, by, at };
}

/** the whole setting ({ blockEmpty, rules }) → clean copy; throws uaErr (status 422) */
export function checkUaRules(raw) {
  if (!isObj(raw)) throw uaErr('Rules missing');
  const blockEmpty = raw.blockEmpty ?? false;
  if (typeof blockEmpty !== 'boolean') throw uaErr('Invalid setting');
  if (!Array.isArray(raw.rules)) throw uaErr('Rules are not a list');
  if (raw.rules.length > MAX_UA_RULES) throw uaErr(`At most ${MAX_UA_RULES} rules`);
  const seen = new Set();
  const rules = [];
  for (const r of raw.rules) {
    const c = checkUaRule(r);
    const key = c.text.toLowerCase();
    if (seen.has(key)) throw uaErr('Duplicate rule');
    seen.add(key);
    rules.push(c);
  }
  return { blockEmpty, rules };
}

/** the text as a regular expression that matches exactly these characters: letters and digits as they are, everything
 *  else as \xHH */
export function uaPattern(text) {
  let out = '';
  for (const ch of text) out += /[A-Za-z0-9]/.test(ch) ? ch : `\\x${ch.charCodeAt(0).toString(16).padStart(2, '0')}`;
  return out;
}

/** entries of the nginx map (control/ua-rules.conf, included by every site inside a map over "<ok>:<User-Agent>", where
 *  <ok> is 1 only for requests the rules apply to – see uaMaps() in sites.mjs). Every entry is anchored at that "1:":
 *  for any other request (banned address, own network …) no expression runs over the header. Rules that block stand
 *  before rules that check: nginx takes the first regular expression that matches, so a header named by both is
 *  blocked. */
export function renderUaRules(raw) {
  const { blockEmpty, rules } = checkUaRules(raw);
  const L = ['# user-agent rules – written by cordon-control from ua-rules.json, do not edit (changes are overwritten)'];
  if (blockEmpty) L.push(`"1:" ${UA_VALUE.block};`);
  for (const action of UA_ACTIONS) {
    for (const r of rules) if (r.action === action) L.push(`"~*^1:.*${uaPattern(r.text)}" ${UA_VALUE[action]};`);
  }
  return L.join('\n') + '\n';
}
