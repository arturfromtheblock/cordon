// Origin check of the API (lib/origin.ts). Changes need proof of the own origin. Reads (GET) over plain HTTP on a LAN
// address carry neither Origin nor Sec-Fetch-Site – browsers send Fetch Metadata only on HTTPS and localhost – so a
// read without both headers passes; a read that names another site (Origin or Sec-Fetch-Site) is still refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { originOk } from '../lib/origin.ts';

const HOST = '10.0.0.60';

test('changes: own Origin passes, foreign or missing proof is refused', () => {
  assert.equal(originOk(`http://${HOST}`, HOST), true);
  assert.equal(originOk('http://evil.example', HOST), false);
  assert.equal(originOk('null', HOST), false);
  assert.equal(originOk(null, HOST), false);                 // plain HTTP, no headers at all
  assert.equal(originOk(null, HOST, 'same-origin'), true);
  assert.equal(originOk(null, HOST, 'cross-site'), false);
});

test('reads over plain HTTP (no Origin, no Sec-Fetch-Site) pass', () => {
  assert.equal(originOk(null, HOST, null, true), true);
  assert.equal(originOk(null, HOST, 'same-origin', true), true);
  assert.equal(originOk(null, HOST, 'none', true), true);    // typed into the address bar
});

test('reads naming another site are still refused', () => {
  assert.equal(originOk(null, HOST, 'cross-site', true), false);
  assert.equal(originOk(null, HOST, 'same-site', true), false);
  assert.equal(originOk('http://evil.example', HOST, null, true), false);
});

test('read: true only in GET handlers (a change must never skip the Origin proof)', () => {
  const API = path.join(import.meta.dirname, '..', 'app', 'api');
  const files = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true })
    .flatMap((e) => e.isDirectory() ? files(path.join(d, e.name)) : e.name === 'route.ts' ? [path.join(d, e.name)] : []);
  for (const f of files(API)) {
    const src = fs.readFileSync(f, 'utf8');
    const parts = src.split(/\nexport\s+(?=(?:async\s+)?function\s+[A-Z]+|const\s+[A-Z]+\s*=)/);
    for (const p of parts) {
      if (!/read\s*:\s*true/.test(p)) continue;
      assert.match(p, /^(?:async\s+)?function\s+GET\b|^const\s+GET\b/, `${path.relative(API, f)}: read: true outside a GET handler`);
    }
  }
});
