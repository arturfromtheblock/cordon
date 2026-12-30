// Protection service in front: the setting, the list of its networks, the nginx files, and that the early drop spares it.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as F from '../front.mjs';
import { keepList } from '../protect.mjs';
import { renderSite } from '../sites.mjs';

const CASES = JSON.parse(readFileSync(new URL('../../app/test/fixtures/front-cases.json', import.meta.url), 'utf8'));
const site = (over = {}) => ({ id: 'app', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'nextjs', waf: 'on', maxBodyMB: 5, cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null, ...over });

test('setting: shared cases, off by default', () => {
  for (const c of CASES.ok) assert.deepEqual(F.checkFront(c.in), c.out);
  for (const c of CASES.bad) assert.throws(() => F.checkFront(c.in), (e) => e.status === 422 && e.message === c.error, JSON.stringify(c.in));
  assert.deepEqual(F.storedFront(F.defaultFront()), F.defaultFront());
  assert.equal(F.defaultFront().enabled, false);
  assert.deepEqual(F.checkNets(F.CLOUDFLARE_NETS), F.CLOUDFLARE_NETS, 'the shipped list passes its own check');
});

test('a fetched list replaces the shipped one only when it looks like it', () => {
  const now = F.CLOUDFLARE_NETS;
  assert.equal(F.checkRanges([...now, '198.51.100.0/24'], now).length, now.length + 1);
  assert.equal(F.checkRanges(now.slice(2), now).length, now.length - 2);
  for (const bad of [[], now.filter((n) => !n.includes(':')), ['203.0.113.0/24', ...now.slice(-3)], [...now, '0.0.0.0/0'], [...now, '10.0.0.0/12'], 'x'])
    assert.throws(() => F.checkRanges(bad, now), { status: 422 });
  const other = [1, 2, 3, 4, 5, 6].map((i) => `203.0.${i}.0/24`).concat('2001:db8::/32', '2001:db9::/32');
  assert.throws(() => F.checkRanges(other, now), /differs too much/);
  const f = { ...F.defaultFront(), enabled: true };
  assert.deepEqual(F.frontNets(f), now);
  assert.deepEqual(F.frontNets({ ...f, ranges: now.slice(1) }), now.slice(1));
  assert.deepEqual(F.frontNets({ ...f, provider: 'other', nets: ['203.0.113.0/24'], ranges: now }), ['203.0.113.0/24']);
});

test('site file: nothing changes while it is off; on = forged requests refused, only = direct ones too', () => {
  const s = site(), off = renderSite(s);
  assert.equal(renderSite(s, { front: null }), off);
  assert.ok(!off.includes('cordon_front'));
  const lines = (a) => a.split('\n').filter((l) => !off.split('\n').includes(l));
  assert.deepEqual(lines(renderSite(s, { front: 'on' })), ['    if ($cordon_front_bad) { return 421; }']);
  const only = renderSite(s, { front: 'only' });
  assert.deepEqual(lines(only), ['    if ($cordon_front_bad) { return 421; }', '    if ($cordon_front_direct) { return 421; }']);
  // before a block list or an attack path can count a forged address; direct requests after both
  assert.ok(only.indexOf('$cordon_front_bad') < only.indexOf('($cordon_block') && only.indexOf('($cordon_geo_ok') < only.indexOf('$cordon_front_direct'));
  assert.ok(!renderSite(site({ lanOnly: true }), { front: 'only' }).includes('cordon_front_direct'));
});

test('http part: header and networks per service, scripts of other customers only for Cloudflare', () => {
  const sites = [site({ domains: ['app.example.com', 'www.example.net'] }), site({ id: 'old', enabled: false, domains: ['old.example.org'] })];
  const cf = F.renderFront({ ...F.defaultFront(), enabled: true }, sites);
  assert.ok(cf.includes('real_ip_header CF-Connecting-IP;') && cf.includes('set_real_ip_from 2a06:98c0::/29;'));
  assert.ok(cf.includes('"1:000:example.com" 0;') && cf.includes('"1:001:www.example.net" 0;') && !cf.includes('example.org') && !cf.includes('"1:000:com"'));
  // an address nobody has on the internet is refused also where no local networks are listed (rented server)
  for (const c of [cf, F.renderFront({ ...F.defaultFront(), enabled: true, provider: 'other', nets: ['192.0.2.0/24'] }, [])]) assert.ok(/geo \$cordon_front_local \{\n {4}default 0;\n[^}]* 10\.0\.0\.0\/8 1;/.test(c) && c.includes('"~^1:(?:1..|01.|001):" 1;'));
  const other = F.renderFront({ ...F.defaultFront(), enabled: true, provider: 'other', header: 'X-Forwarded-For', nets: ['203.0.113.0/24'] }, sites);
  assert.ok(other.includes('real_ip_header X-Forwarded-For;') && other.includes('real_ip_recursive on;') && !other.includes("1:000:example.com") && !other.includes('173.245'));
});

test('early drop: the networks of the service are never dropped', () => {
  assert.deepEqual(keepList([{ upstream: '192.0.2.5:80' }], ['198.51.100.53'], ['203.0.113.0/24']), ['192.0.2.5', '198.51.100.53', '203.0.113.0/24']);
  assert.deepEqual(keepList([], []), []);
});
