// Suggestions for user-agent rules (Bans › User agents): groups of well-known texts that are added with one click.
// Nothing is on at first. Every entry passes checkUaRule and no text appears twice (test/ua-rules.test.ts); the texts
// are parts of the User-Agent these clients send themselves. Pure.
import type { TKey } from './i18n/index.ts';
import type { UaAction } from './ua-limits.ts';

export interface UaPreset {
  id: 'scanners' | 'ai' | 'seo' | 'scripts';
  labelKey: TKey;
  /** own tools may send these too (monitoring, deploy scripts, integrations): shown with a warning */
  warn: boolean;
  action: UaAction;
  texts: readonly string[];
}

export const UA_PRESETS: readonly UaPreset[] = [
  {
    id: 'scanners', labelKey: 'uar.preset.scanners', warn: false, action: 'block',
    texts: ['sqlmap', 'nikto', 'nuclei', 'zgrab', 'masscan', 'wpscan', 'Nmap Scripting Engine', 'dirbuster', 'gobuster', 'feroxbuster', 'wfuzz',
      'acunetix', 'nessus', 'openvas', 'whatweb'],
  },
  {
    id: 'ai', labelKey: 'uar.preset.ai', warn: false, action: 'block',
    texts: ['GPTBot', 'ChatGPT-User', 'OAI-SearchBot', 'ClaudeBot', 'anthropic-ai', 'CCBot', 'Bytespider', 'PerplexityBot', 'Amazonbot',
      'meta-externalagent', 'cohere-ai', 'Diffbot'],
  },
  {
    id: 'seo', labelKey: 'uar.preset.seo', warn: false, action: 'block',
    texts: ['AhrefsBot', 'SemrushBot', 'MJ12bot', 'DotBot', 'BLEXBot', 'DataForSeoBot', 'serpstatbot', 'SEOkicks', 'rogerbot', 'MegaIndex',
      'SiteAuditBot', 'Barkrowler'],
  },
  {
    id: 'scripts', labelKey: 'uar.preset.scripts', warn: true, action: 'block',
    texts: ['python-requests', 'python-urllib', 'python-httpx', 'aiohttp', 'Go-http-client', 'curl/', 'Wget/', 'libwww-perl', 'okhttp',
      'Apache-HttpClient', 'node-fetch', 'axios/', 'Scrapy'],
  },
];

/** note stored with a rule that came from a suggestion group */
export const PRESET_NOTE = 'preset';

export const presetById = (id: unknown): UaPreset | null => UA_PRESETS.find((p) => p.id === id) ?? null;

/** the texts of a group that are not rules yet (without regard to case) */
export function presetMissing(p: UaPreset, have: readonly { text: string }[]): string[] {
  const seen = new Set(have.map((r) => r.text.toLowerCase()));
  return p.texts.filter((t) => !seen.has(t.toLowerCase()));
}
