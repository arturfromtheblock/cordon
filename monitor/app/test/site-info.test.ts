// Info buttons (lib/site-info.ts): every key has its three texts in English and German.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { INFO_KEYS } from '../lib/site-info.ts';
import { en } from '../lib/i18n/en.ts';
import { de } from '../lib/i18n/de.ts';

test('every info key has what, enter and default in both languages', () => {
  for (const k of INFO_KEYS) {
    for (const part of ['what', 'enter', 'default']) {
      const key = `siteInfo.${k}.${part}`;
      assert.ok((en as Record<string, string>)[key]?.length, `en ${key}`);
      assert.ok((de as Record<string, string>)[key]?.length, `de ${key}`);
    }
  }
});

test('no info text without a key in the list', () => {
  const keys = new Set(INFO_KEYS as readonly string[]);
  for (const key of Object.keys(en).filter((x) => x.startsWith('siteInfo.'))) assert.ok(keys.has(key.split('.')[1]), key);
});
