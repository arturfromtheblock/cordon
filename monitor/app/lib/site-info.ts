// The settings that have an info button (components/InfoTip.tsx); each has the texts siteInfo.<key>.what, .enter and
// .default in both languages (test/site-info.test.ts). No imports, so the browser can load it.
export const INFO_KEYS = ['id', 'upstream', 'domains', 'lanOnly', 'enabled', 'profile', 'waf', 'methods', 'wafSets', 'wafTextArgs', 'wafRawBody', 'authPaths', 'authFail',
  'login', 'botMode', 'botTtl', 'botSkip', 'uaRules', 'maxBody', 'healthPath', 'hiddenPaths', 'special', 'cert', 'frame', 'noindex', 'permissions', 'htmlNoCache', 'wafExc',
  'ingest', 'ingestEnabled', 'ingestHost', 'ingestLimits', 'ingestPaths', 'ingestAllow', 'ingestFiles', 'ingestToken'] as const;
export type InfoKey = (typeof INFO_KEYS)[number];
