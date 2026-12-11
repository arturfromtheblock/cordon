// Session lists show the device in a few words ("Safari · iPhone"); the raw user agent goes into a title attribute.
// Pure – tested in test/user-agent.test.ts.
import { makeT, type T } from './i18n/index.ts';

const BROWSERS: [RegExp, string][] = [
  [/\bEdg(e|A|iOS)?\//, 'Edge'],
  [/\b(OPR|Opera)\//, 'Opera'],
  [/\b(Firefox|FxiOS)\//, 'Firefox'],
  [/\b(Chrome|CriOS|Chromium)\//, 'Chrome'],
  [/\bVersion\/[\d.]+.*Safari\//, 'Safari'],
];
const SYSTEMS: [RegExp, string][] = [
  [/\biPhone\b/, 'iPhone'],
  [/\biPad\b/, 'iPad'],
  [/\bAndroid\b/, 'Android'],
  [/\bWindows\b/, 'Windows'],
  [/\bCrOS\b/, 'ChromeOS'],
  [/\bMacintosh\b|\bMac OS X\b/, 'macOS'],
  [/\bLinux\b/, 'Linux'],
];

export function shortAgent(ua: string | null | undefined, t: T['t'] = makeT('en').t): string {
  const s = (ua ?? '').trim();
  if (!s) return t('ua.unknown');
  const browser = BROWSERS.find(([re]) => re.test(s))?.[1];
  const system = SYSTEMS.find(([re]) => re.test(s))?.[1];
  if (browser || system) return [browser, system].filter(Boolean).join(' · ');
  // a tool such as curl/8.5.0: its name only
  return s.split(/[\s/]/)[0].slice(0, 30) || t('ua.unknown');
}
