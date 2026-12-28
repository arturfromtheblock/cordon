// Detection (Bans → Detection): user agents of attack tools and bots, a decoy path per site, decoy names and tripwires on
// the sign-in paths, and the watch level of the WAF. Pure (no Docker, no files but the shipped list) – server.mjs stores
// and applies the setting, sites.mjs renders the part that stands in a site's server block. The dashboard checks the same
// rules in monitor/app/lib/detect.ts; the shared cases are in monitor/app/test/fixtures/detect-cases.json.
import { readFileSync } from 'node:fs';
import { randomBytes, randomInt } from 'node:crypto';
import { uaPattern } from './ua-rules.mjs';

/** the shipped list: { attack: [texts], scraper, seo, ai } */
const LIST = JSON.parse(readFileSync(new URL('./bot-list.json', import.meta.url), 'utf8'));
export const BOT_GROUPS = ['attack', 'scraper', 'seo', 'ai'];
export const BOT_LIST = Object.fromEntries(BOT_GROUPS.map((g) => [g, LIST[g]]));
export const BOT_COUNTS = Object.fromEntries(BOT_GROUPS.map((g) => [g, LIST[g].length]));
/** value of the map entry per group. Not the 1 of an own rule: a site file of an older version maps only the values it
 *  knows (1, 2) and reads these as "no rule", so a file left behind after a rollback closes nothing. Sites of this version
 *  turn 4 into uar=1 (closed, no ban) and keep 3 (closed, banned at the first request) – see uaMaps() in sites.mjs. */
export const BOT_VALUE = { attack: 3, scraper: 4, seo: 4, ai: 4 };

export const MAX_DECOY_NAMES = 50;
export const MAX_TRIPWIRES = 20;
export const NAME_MIN = 2;
export const NAME_MAX = 64;
export const DETECT_NOTE_MAX = 200;

/** Values sign-in forms send by themselves (a remember-me box, the button, the language …): as a decoy name one of them
 *  would refuse and ban everyone who signs in. */
export const FORM_VALUES = ['on', 'off', 'true', 'false', 'yes', 'no', 'null', 'none', 'undefined', 'login', 'log in', 'signin', 'sign in', 'sign-in',
  'submit', 'continue', 'next', 'email', 'password', 'username', 'credentials', 'remember', 'post', 'de', 'en', 'fr', 'es', 'it', 'nl', 'en-us', 'en-gb', 'de-de'];

/** Search engines, link previews and the fetchers of mail and chat programs: they open what somebody else links or writes
 *  into a robots.txt of his own, so the decoy path never counts against them – they get a 404. The dashboard knows the same
 *  list (monitor/app/lib/detect-limits.ts, FETCHERS). Matched like the shipped list: any case, no letter or digit in front. */
export const FETCHERS = ['Googlebot', 'GoogleOther', 'Google-InspectionTool', 'Google-Safety', 'GoogleImageProxy', 'Google-Read-Aloud', 'Google-PageRenderer',
  'AdsBot-Google', 'Mediapartners-Google', 'Storebot-Google', 'APIs-Google', 'FeedFetcher-Google', 'Google Web Preview', 'bingbot', 'BingPreview', 'adidxbot', 'msnbot', 'MicrosoftPreview',
  'Applebot', 'DuckDuckBot', 'DuckAssistBot', 'YandexBot', 'YandexMobileBot', 'YandexImages', 'Baiduspider', 'Qwantbot', 'SeznamBot', 'PetalBot', 'Sogou', 'Yeti', 'Slurp',
  'facebookexternalhit', 'facebookcatalog', 'meta-externalfetcher', 'WhatsApp', 'Slackbot', 'Slack-ImgProxy', 'Twitterbot', 'LinkedInBot', 'TelegramBot', 'Discordbot', 'SkypeUriPreview',
  'Pinterestbot', 'redditbot', 'Mastodon', 'Viber', 'Iframely', 'Embedly', 'Microsoft Office', 'ms-office', 'MSOffice', 'Microsoft Outlook', 'Outlook-iOS', 'Outlook-Android', 'YahooMailProxy'];

/** first part of a decoy path; the filter fail2ban/filter.d/cordon-probe.conf knows the same words (test/detect.test.mjs) */
export const DECOY_WORDS = ['backup', 'archive', 'export', 'private', 'internal', 'staging', 'old', 'data'];
export const DECOY_PATH_RE = new RegExp(`^/(?:${DECOY_WORDS.join('|')})-[0-9a-f]{8}/$`);
/** a new decoy path: a plausible word and 32 random bits, so it is never a path the site uses */
export const newDecoyPath = () => `/${DECOY_WORDS[randomInt(DECOY_WORDS.length)]}-${randomBytes(4).toString('hex')}/`;

const PRINTABLE = /^[\x20-\x7e]+$/;
const NOTE_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export function detectErr(message) {
  return Object.assign(new Error(message), { status: 422, detect: true });
}

function checkName(raw) {
  const name = typeof raw === 'string' ? raw.trim() : '';
  if (name.length < NAME_MIN || name.length > NAME_MAX) throw detectErr(`Name: ${NAME_MIN}–${NAME_MAX} characters`);
  if (!PRINTABLE.test(name)) throw detectErr('Name: letters, digits and common punctuation only');
  if (FORM_VALUES.includes(name.toLowerCase())) throw detectErr('Sign-in forms send this text themselves – it would keep everyone out');
  return name;
}

function checkTripwire(raw) {
  if (!isObj(raw)) throw detectErr('Tripwire missing');
  const name = checkName(raw.name);
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > DETECT_NOTE_MAX || NOTE_BAD.test(note)) throw detectErr(`Note: at most ${DETECT_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw detectErr('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw detectErr('Invalid date');
  return { name, note, by, at };
}

/** the whole setting → clean copy; throws detectErr (status 422). Every key is needed: the dashboard sends the whole set. */
export function checkDetect(raw) {
  if (!isObj(raw)) throw detectErr('Settings missing');
  if (!isObj(raw.bots)) throw detectErr('Invalid setting');
  const bots = {};
  for (const g of BOT_GROUPS) {
    if (typeof raw.bots[g] !== 'boolean') throw detectErr('Invalid setting');
    bots[g] = raw.bots[g];
  }
  if (typeof raw.decoyPath !== 'boolean' || typeof raw.watch !== 'boolean') throw detectErr('Invalid setting');
  if (!Array.isArray(raw.decoyNames)) throw detectErr('Names are not a list');
  if (raw.decoyNames.length > MAX_DECOY_NAMES) throw detectErr(`At most ${MAX_DECOY_NAMES} names`);
  if (!Array.isArray(raw.tripwires)) throw detectErr('Tripwires are not a list');
  if (raw.tripwires.length > MAX_TRIPWIRES) throw detectErr(`At most ${MAX_TRIPWIRES} tripwires`);
  const seen = new Set();
  const once = (name) => {
    if (seen.has(name.toLowerCase())) throw detectErr('Duplicate name');
    seen.add(name.toLowerCase());
  };
  const decoyNames = raw.decoyNames.map(checkName);
  decoyNames.forEach(once);
  const tripwires = raw.tripwires.map(checkTripwire);
  tripwires.forEach((t) => once(t.name));
  return { bots, decoyPath: raw.decoyPath, decoyNames, tripwires, watch: raw.watch };
}

/** what an installation starts with */
export const defaultDetect = () => ({
  bots: { attack: true, scraper: false, seo: false, ai: false },
  decoyPath: true, decoyNames: [], tripwires: [], watch: true,
  updated: null, updatedBy: null, paths: {},
});

/** detect.json → the setting with `paths`, `updated` and `updatedBy`; a path that is not one of ours is dropped (a new one
 *  is made), anything else invalid throws */
export function storedDetect(raw) {
  const set = checkDetect(raw);
  const paths = {};
  if (isObj(raw.paths)) for (const [id, p] of Object.entries(raw.paths)) if (SITE_ID.test(id) && typeof p === 'string' && DECOY_PATH_RE.test(p)) paths[id] = p;
  return {
    ...set,
    updated: typeof raw.updated === 'string' && ISO_RE.test(raw.updated) ? raw.updated : null,
    updatedBy: typeof raw.updatedBy === 'string' && raw.updatedBy && raw.updatedBy.length <= 200 && !NOTE_BAD.test(raw.updatedBy) ? raw.updatedBy : null,
    paths,
  };
}

/** the same paths plus a new one for every site that has none; the same object when none was missing */
export function withPaths(paths, ids) {
  const missing = ids.filter((id) => !Object.hasOwn(paths, id));
  if (!missing.length) return paths;
  const out = { ...paths };
  for (const id of missing) out[id] = newDecoyPath();
  return out;
}

/** the part renderSite() puts into one site's file */
export const siteDetect = (d, id) => ({
  path: d.decoyPath ? d.paths[id] ?? null : null,
  names: d.decoyNames, tripwires: d.tripwires.map((t) => t.name), watch: d.watch,
});

// nginx reads a parameter into 4096 bytes: the texts of one group go into several expressions well below that. One entry
// per text would compile 500 expressions for every site.
const EXPR_MAX = 2400;
// a text of the list counts within the first 500 characters: a header may have 32 KB, and comparing 500 texts at every
// position of it took 150 ms per request
const UA_LOOK = 500;
const WORD_START = '(?<![a-z0-9])', WORD_END = '(?![a-z])';
/** Texts → expressions that find one of them as a word: a text that starts with a letter or digit has none in front of it
 *  ("fimap" is not in "WiFiMap", nor a tool in the hash of "git-commit/41bfac5"), one that ends with a letter or digit has
 *  no letter behind it ("sqlmap/1.9" and "sqlmap2" count). Without case – nginx compares with ~*. */
export function wordPatterns(texts, { end = true } = {}) {
  const kinds = new Map();
  for (const t of texts) {
    const k = (/^[a-z0-9]/i.test(t) ? 1 : 0) + (end && /[a-z0-9]$/i.test(t) ? 2 : 0);
    if (!kinds.has(k)) kinds.set(k, []);
    const parts = kinds.get(k), p = uaPattern(t);
    if (parts.length && parts.at(-1).length + p.length < EXPR_MAX) parts.push(`${parts.pop()}|${p}`); else parts.push(p);
  }
  return [...kinds].flatMap(([k, parts]) => parts.map((p) => `${k & 1 ? WORD_START : ''}(?:${p})${k & 2 ? WORD_END : ''}`));
}
/** entries of the nginx map (control/ua-rules.list.conf). The name matches the glob "ua-rules*.conf" of every site and
 *  sorts after ua-rules.conf: nginx takes the first expression that matches, so an own rule wins. */
export function renderBotList(bots) {
  const L = ['# user agents of the shipped list – written by cordon-control from detect.json, do not edit (changes are overwritten)'];
  for (const g of BOT_GROUPS) if (bots[g]) for (const p of wordPatterns(BOT_LIST[g])) L.push(`"~*^1:.{0,${UA_LOOK}}${p}" ${BOT_VALUE[g]};`);
  return L.join('\n') + '\n';
}
