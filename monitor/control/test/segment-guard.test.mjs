// Path segments that start with ";" (renderSite, server level): servlet containers drop them with their parameters and
// land on the path behind it, which the hidden and sign-in locations would not see.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathRegex, renderSite } from '../sites.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const MAIN = () => ({ ...structuredClone(F.base), ingest: null });

test('segment guard: a path segment that starts with ";" is refused before any location, other ";" stay', () => {
  const src = renderSite(MAIN());
  const lines = src.split('\n');
  const dot = lines.findIndex((l) => l.startsWith('    if ($request_uri ~* "^[^?]*((/|%2f)'));
  assert.ok(dot > 0);
  assert.equal(lines[dot + 1], '    if ($uri ~ "/;") { return 400; }');
  // server level (rewrite phase): it runs before nginx picks any location
  const re = /\/;/;
  /** what a servlet container makes of the path: ";…" up to the next "/" dropped, empty segments merged */
  const servlet = (p) => p.replace(/;[^/]*/g, '').replace(/\/{2,}/g, '/');
  // nginx $uri is decoded: "%3B" arrives as ";"
  for (const bad of ['/;/api/health', '/api/;/health', '/;x/api/health', '/api/;jsessionid=1/health', '/;/login', '/api/;/auth/sign-in', decodeURIComponent('/%3B/api/health')]) {
    assert.ok(re.test(bad), `${bad} refused`);
    // without the guard these reach the hidden or sign-in path in a servlet container, past the location regexes
    const hidden = new RegExp(pathRegex('/api/health', false), 'i'), auth = /^\/(login|api(;[^/]*)?\/auth)(\/|;|$)/i;
    assert.ok(!hidden.test(bad) && !auth.test(bad), `${bad} misses the locations`);
    assert.ok(hidden.test(servlet(bad)) || auth.test(servlet(bad)), `${bad} → ${servlet(bad)}`);
  }
  for (const ok of ['/', '/api/health', '/x;a=1/y', '/page;jsessionid=AB12', '/a..;b', '/search', '/api/items;v=2'])
    assert.ok(!re.test(ok), ok);
});
