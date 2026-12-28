// Detection (v1.2.0, Bans › Detection): the limits, types and defaults the validation (lib/detect.ts), the page and its
// client parts share. No imports, so client components can load it. The setting itself is data/control/detect.json,
// owned by the control agent (GET/POST /detect); a missing file means these defaults.

export const BOT_GROUPS = ['attack', 'scraper', 'seo', 'ai'] as const;
export type BotGroup = (typeof BOT_GROUPS)[number];

export const MAX_DECOY_NAMES = 50;
export const MAX_TRIPWIRES = 20;
export const NAME_MIN = 2;
export const NAME_MAX = 64;
export const DT_NOTE_MAX = 200;

/** a user name that exists nowhere: a sign-in with it proves that the place it was stored in was read */
export interface Tripwire { name: string; note: string; by: string | null; at: string | null }
export interface DetectSet {
  bots: Record<BotGroup, boolean>;
  decoyPath: boolean;
  decoyNames: string[];
  tripwires: Tripwire[];
  watch: boolean;
}
export const DETECT_DEFAULT: Readonly<DetectSet> = {
  bots: { attack: true, scraper: false, seo: false, ai: false }, decoyPath: true, decoyNames: [], tripwires: [], watch: true,
};

/** Cordon's own ModSecurity rules */
export const RULE_DECOY_NAME = '12100';
export const RULE_TRIPWIRE = '12101';
export const RULE_WATCH = '12110';

/** Values sign-in forms send by themselves (a remember-me box, the button, the language …): as a decoy name one of them
 *  would refuse and ban everyone who signs in. Same list as the agent's monitor/control/detect.mjs. */
export const FORM_VALUES: readonly string[] = ['on', 'off', 'true', 'false', 'yes', 'no', 'null', 'none', 'undefined', 'login', 'log in', 'signin', 'sign in', 'sign-in',
  'submit', 'continue', 'next', 'email', 'password', 'username', 'credentials', 'remember', 'post', 'de', 'en', 'fr', 'es', 'it', 'nl', 'en-us', 'en-gb', 'de-de'];

/** Search engines, link previews and the fetchers of mail and chat programs: on the decoy path they get a 404 and never a
 *  ban, so they are no hits of it. Same list as the agent's monitor/control/detect.mjs. */
export const FETCHERS: readonly string[] = ['Googlebot', 'GoogleOther', 'Google-InspectionTool', 'Google-Safety', 'GoogleImageProxy', 'Google-Read-Aloud', 'Google-PageRenderer',
  'AdsBot-Google', 'Mediapartners-Google', 'Storebot-Google', 'APIs-Google', 'FeedFetcher-Google', 'Google Web Preview', 'bingbot', 'BingPreview', 'adidxbot', 'msnbot', 'MicrosoftPreview',
  'Applebot', 'DuckDuckBot', 'DuckAssistBot', 'YandexBot', 'YandexMobileBot', 'YandexImages', 'Baiduspider', 'Qwantbot', 'SeznamBot', 'PetalBot', 'Sogou', 'Yeti', 'Slurp',
  'facebookexternalhit', 'facebookcatalog', 'meta-externalfetcher', 'WhatsApp', 'Slackbot', 'Slack-ImgProxy', 'Twitterbot', 'LinkedInBot', 'TelegramBot', 'Discordbot', 'SkypeUriPreview',
  'Pinterestbot', 'redditbot', 'Mastodon', 'Viber', 'Iframely', 'Embedly', 'Microsoft Office', 'ms-office', 'MSOffice', 'Microsoft Outlook', 'Outlook-iOS', 'Outlook-Android', 'YahooMailProxy'];

/** names attackers try first and hardly any application gives to a person. Not in here: words that are also ordinary
 *  form values ("user", "test") */
export const NAME_SUGGESTIONS: readonly string[] = ['admin', 'administrator', 'root', 'sysadmin', 'webmaster', 'wp-admin', 'postgres', 'oracle'];

/** address parameter of Bans › Detection (?tab=detection) */
export const DETECT_TAB = 'detection';
