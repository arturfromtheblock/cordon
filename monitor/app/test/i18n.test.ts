import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { en } from '../lib/i18n/en.ts';
import { de } from '../lib/i18n/de.ts';
import { interpolate, isLocale, localeFromAcceptLanguage, localeKey, makeT, placeholders } from '../lib/i18n/index.ts';
import { countryName } from '../lib/country.ts';
import { COUNTRY_NAMES, ISO_COUNTRIES } from '../lib/iso-countries.ts';
import { ownSessionView } from '../lib/session-view.ts';
import world from '../lib/world-map.json' with { type: 'json' };

test('both dictionaries have the same keys', () => {
  const e = Object.keys(en).sort(), d = Object.keys(de).sort();
  assert.deepEqual(d.filter((k) => !(k in en)), [], 'keys only in de.ts');
  assert.deepEqual(e.filter((k) => !(k in de)), [], 'keys missing in de.ts');
});

test('no key is defined twice: the later part would silently replace the text of the earlier one', () => {
  const dir = new URL('../lib/i18n/', import.meta.url);
  for (const l of ['en', 'de']) {
    const seen = new Map<string, string>();
    for (const f of [`${l}.ts`, ...fs.readdirSync(new URL('parts/', dir)).filter((n) => n.endsWith(`.${l}.ts`)).map((n) => `parts/${n}`)]) {
      for (const [, k] of fs.readFileSync(new URL(f, dir), 'utf8').matchAll(/^\s*'([\w.-]+)':/gm)) { assert.equal(seen.get(k), undefined, `${k} in ${f}`); seen.set(k, f); }
    }
  }
});

test('every key has the same placeholders in both languages', () => {
  for (const k of Object.keys(en) as (keyof typeof en)[]) {
    if (k.endsWith('.one')) continue; // checked below
    assert.deepEqual(placeholders(de[k]), placeholders(en[k]), k);
  }
});

test('.one variants: base key exists, same placeholders in both languages, only ones of the base key (n may go)', () => {
  const ones = Object.keys(en).filter((k) => k.endsWith('.one')) as (keyof typeof en)[];
  assert.ok(ones.length >= 10);
  for (const k of ones) {
    const base = k.slice(0, -4) as keyof typeof en;
    assert.ok(base in en, `${k} has no base key`);
    assert.deepEqual(placeholders(de[k]), placeholders(en[k]), k);
    for (const p of placeholders(en[k])) assert.ok(placeholders(en[base]).includes(p), `${k}: {${p}} not in ${base}`);
    assert.notEqual(en[k], en[base], `${k} equals its base in en`);
  }
});

test('makeT picks the .one variant for n = 1 (number or text), not for other counts', () => {
  const en2 = makeT('en').t, de2 = makeT('de').t;
  assert.equal(en2('overview.ipsFoot', { n: 1, range: '24 h' }), '1 address banned in the last 24 h.');
  assert.equal(en2('overview.ipsFoot', { n: '1', range: '24 h' }), '1 address banned in the last 24 h.');
  assert.equal(en2('overview.ipsFoot', { n: 2, range: '24 h' }), '2 addresses banned in the last 24 h.');
  assert.equal(en2('overview.ipsFoot', { n: '1.000', range: '24 h' }), '1.000 addresses banned in the last 24 h.');
  assert.equal(de2('overview.ipsFoot', { n: 1, range: '24 Std.' }), 'Zeitraum 24 Std.: 1 Adresse gesperrt.');
  assert.equal(de2('overview.ipsFoot', { range: '24 Std.' }), 'Zeitraum 24 Std.: {n} Adressen gesperrt.');
});

test('no text is empty, keys follow <area>.<thing>, no German text says "Ampel"', () => {
  for (const [k, v] of Object.entries(en)) { assert.match(k, /^[a-z][a-zA-Z]*(\.[a-z][a-zA-Z]*)+$/, k); assert.ok(v.trim(), k); }
  for (const [k, v] of Object.entries(de)) { assert.ok(v.trim(), k); assert.doesNotMatch(v, /ampel/i, k); }
});

test('makeT fills placeholders and leaves a missing one visible', () => {
  const { t } = makeT('en');
  assert.equal(t('layout.modeReason', { reason: 'test' }), 'Reason: test');
  assert.equal(t('layout.modeReason'), 'Reason: {reason}');
  assert.equal(t('layout.oneDown', { names: 'cordon-nginx' }), 'cordon-nginx {state}');
  assert.equal(makeT('de').t('layout.sumDown', { count: 2 }), '2 laufen nicht');
  assert.equal(makeT('de').t('nav.settings'), 'Einstellungen');
  // a value that looks like a placeholder is not expanded again
  assert.equal(interpolate('{a} {b}', { a: '{b}', b: 'x' }), '{b} x');
  // only own properties count – no prototype lookups
  assert.equal(interpolate('{toString}', {}), '{toString}');
});

test('makeT returns the same object per locale', () => {
  assert.equal(makeT('de'), makeT('de'));
  assert.equal(makeT('en').locale, 'en');
});

test('German formatters: de-DE numbers, 24 h, German words', () => {
  const { f } = makeT('de');
  assert.equal(f.n(1234567), '1.234.567');
  assert.equal(f.n(null), '–');
  assert.equal(f.bytes(3.5 * 1024 ** 3), '3,5 GB');
  const now = Date.now();
  assert.equal(f.ago(now - 5 * 60000), 'vor 5 Min.');
  assert.equal(f.ago(now - 3 * 86400000), 'vor 3 Tagen');
  assert.equal(f.remaining(null), 'läuft nie ab');
  assert.equal(f.remaining(now + 6.5 * 86400000, now), 'noch 6 Tage');
  assert.match(f.hm(Date.UTC(2026, 9, 27, 21, 5)), /^\d\d:\d\d$/);
  assert.doesNotMatch(f.time(Date.UTC(2026, 9, 27, 21, 5)), /AM|PM/i);
});

test('English formatters stay as before', () => {
  const { f } = makeT('en');
  assert.equal(f.n(1234567), '1,234,567');
  assert.equal(f.bytes(3.5 * 1024 ** 3), '3.5 GB');
  assert.equal(f.bytes(2048), '2 KB');
  assert.equal(f.remaining(null), 'never expires');
  assert.equal(f.ago(Date.now() - 2 * 3600000), '2 h ago');
});

test('Accept-Language: German only when preferred over English', () => {
  const cases: [string | null, string][] = [
    [null, 'en'],
    ['', 'en'],
    ['de-DE,de;q=0.9,en;q=0.8', 'de'],
    ['de', 'de'],
    ['en-US,en;q=0.9,de;q=0.8', 'en'],
    ['en;q=0.5,de;q=0.7', 'de'],
    ['de;q=0.5,en;q=0.5', 'de'],
    ['en;q=0.5,de;q=0.5', 'en'],
    ['fr-FR,fr;q=0.9', 'en'],
    ['fr,de;q=0.4', 'de'],
    ['DE-at', 'de'],
    ['de;q=0', 'en'],
    ['de;q=abc,en', 'en'],
    ['*', 'en'],
    [`${'x,'.repeat(600)}de`, 'en'],
  ];
  for (const [h, want] of cases) assert.equal(localeFromAcceptLanguage(h), want, String(h).slice(0, 40));
});

test('isLocale accepts only known values; localeKey is per user', () => {
  assert.equal(isLocale('de'), true);
  assert.equal(isLocale('en'), true);
  for (const v of ['DE', 'fr', '', null, 1, {}, 'de ']) assert.equal(isLocale(v), false, String(v));
  assert.equal(localeKey(7), 'locale:7');
});

test('country names in both languages come from the generated table', () => {
  assert.equal(countryName('DE'), 'Germany');
  assert.equal(countryName('DE', 'de'), 'Deutschland');
  assert.equal(countryName('US', 'de'), 'Vereinigte Staaten');
  assert.equal(countryName('LAN', 'de'), 'eigenes Netz');
  assert.equal(countryName(null, 'de'), 'unbekannt');
  assert.equal(countryName('VPN'), 'VPN');
  assert.equal(countryName('ZZ'), 'ZZ');
  for (const cc of ISO_COUNTRIES) {
    const n = COUNTRY_NAMES[cc];
    assert.ok(n && n[0] && n[1], cc);
  }
  for (const c of world.countries as { cc: string; name: string; de: string }[]) assert.ok(c.name && c.de, c.cc);
});

test('own sessions: the time line is formatted on the server in the person\'s language', () => {
  const now = Date.now();
  const list = [{ id: 'abc', agent: null, ip: '192.0.2.7', created_at: now - 5 * 60000, last_seen: null, current: true }];
  assert.deepEqual(ownSessionView(list, makeT('en')), [{ id: 'abc', agent: null, current: true, line: '192.0.2.7 · signed in 5 min ago · active unknown' }]);
  const de = ownSessionView([{ ...list[0], ip: null, last_seen: now - 30000 }], makeT('de'));
  assert.equal(de[0].line, 'unbekannte Adresse · angemeldet vor 5 Min. · aktiv gerade eben');
  assert.equal('ip' in de[0] || 'created_at' in de[0], false);
});

test('permission catalogue: every permission has a label and a help text in both languages', async () => {
  const { PERMISSIONS } = await import('../lib/permissions.ts');
  for (const p of PERMISSIONS) {
    for (const k of [p.labelKey, p.helpKey]) { assert.ok(en[k], k); assert.ok(de[k], k); }
  }
});

test('KeyedError carries the key and its English text; Msg translates', async () => {
  const { KeyedError, enText, msg, tm } = await import('../lib/messages.ts');
  const e = new KeyedError('err.geo.max', { max: 250 });
  assert.equal(e.message, 'At most 250 countries');
  assert.equal(e.key, 'err.geo.max');
  assert.equal(enText(msg('err.pw.short', { min: 12 })), 'At least 12 characters.');
  assert.equal(tm(makeT('de').t, msg('err.pw.short', { min: 12 })), 'Mindestens 12 Zeichen.');
});
