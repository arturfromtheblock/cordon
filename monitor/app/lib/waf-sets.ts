// WAF exceptions a site can carry (see lib/sites.ts checkWaf and the agent's monitor/control/sites.mjs, which renders
// them into the site's server block). Own file without imports, so the browser (site form) can use it too.
export type WafSet = 'nextjs' | 'better-auth';
export const WAF_SETS: readonly WafSet[] = ['nextjs', 'better-auth'];
export const MAX_WAF_ARGS = 20;
export const MAX_WAF_PATHS = 20;
/** Before v0.11.0 these exclusions were global: a site with profile "nextjs" that was saved before the settings
 *  existed keeps them, so an update changes nothing for it. New sites start without. */
export const LEGACY_WAF: Readonly<Record<'nextjs' | 'generic', { wafSets: readonly WafSet[]; wafTextArgs: readonly string[]; wafRawBodyPaths: readonly string[] }>> = {
  nextjs: {
    wafSets: ['nextjs', 'better-auth'],
    wafTextArgs: ['q', 'sel', 'vkn'],
    wafRawBodyPaths: ['/api/c/*/imports', '/api/c/*/dsfinvk', '/api/c/*/documents', '/api/c/*/packages', '/api/c/*/exports/inspect',
      '/api/feedback/*/screens', '/api/admin/company-import'],
  },
  generic: { wafSets: [], wafTextArgs: [], wafRawBodyPaths: [] },
};

// --- response headers of a site (v0.12.0) ---
/** who may show the site in a frame: "app" = the edge adds nothing (the application decides), "deny" = nobody,
 *  "sameorigin" = only pages of the site itself */
export type FrameMode = 'app' | 'deny' | 'sameorigin';
export const FRAME_MODES: readonly FrameMode[] = ['app', 'deny', 'sameorigin'];
/** noindex: X-Robots-Tag "noindex, nofollow" and a robots.txt that disallows everything (the edge answers it);
 *  permissions: a Permissions-Policy that switches off the browser features listed in PERMISSIONS_OFF */
export interface SiteHeaders { frame: FrameMode; noindex: boolean; permissions: boolean }
/** a site saved before the setting existed: exactly what the edge sent until then */
export const HEADERS_DEFAULT: Readonly<SiteHeaders> = { frame: 'app', noindex: true, permissions: false };
export const PERMISSIONS_OFF: readonly string[] = ['camera', 'microphone', 'geolocation', 'payment', 'usb'];

// --- single exceptions for false positives (v0.12.0) ---
/** One rule of the Core Rule Set that no longer checks one path of the site – or only one parameter, cookie or header
 *  there (`target`, null = the whole request on that path). msg/by/at are for display only and never rendered. */
export interface WafException { rule: string; path: string; target: string | null; msg: string | null; by: string | null; at: string | null }
export const MAX_WAF_EXCEPTIONS = 30;
/** detection rules of the Core Rule Set (request 911xxx–944xxx, response 950xxx–956xxx). Not the blocking and
 *  reporting rules (949110, 959100, 980xxx), the set-up rules (90xxxx) or the edge's own rules (10xxx, 11xxx). */
export const WAF_RULE_RE = /^9(?:1[1-9]|[23]\d|4[0-4]|5[0-6])\d{3}$/;
/** what a rule can stop looking at: one named parameter, cookie or request header */
export const WAF_TARGET_RE = /^(?:ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.-]{1,80}$/;
export const isWafRule = (v: unknown): v is string => typeof v === 'string' && WAF_RULE_RE.test(v);
