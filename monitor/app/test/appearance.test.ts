import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeAppearance, parseAppearance, serializeAppearance, DEFAULT_APPEARANCE, NAVS, errLevels } from '../lib/appearance.ts';

test('parseAppearance falls back to the default for missing, broken or unknown values', () => {
  assert.deepEqual(parseAppearance(null), DEFAULT_APPEARANCE);
  assert.deepEqual(parseAppearance('{oops'), DEFAULT_APPEARANCE);
  assert.deepEqual(parseAppearance('{"theme":"<script>","mode":"light"}'), { mode: 'light', glass: 45, anim: 'shield', map: 'flat', nav: 'hubs', refresh: 5, feed: true, kpis: true, errs: ['critical', 'error', 'warn'], latest: 10, hide: [], sites: 'list' });
  assert.deepEqual(parseAppearance('{"theme":"aurora","mode":"system","glass":70,"anim":"comet","nav":"dock"}'), { mode: 'system', glass: 70, anim: 'comet', map: 'flat', nav: 'dock', refresh: 5, feed: true, kpis: true, errs: ['critical', 'error', 'warn'], latest: 10, hide: [], sites: 'list' });
  assert.deepEqual(parseAppearance('{"theme":"aurora","mode":"system","glass":"100%","anim":"<b>","nav":"tabs"}'), { mode: 'system', glass: 45, anim: 'shield', map: 'flat', nav: 'hubs', refresh: 5, feed: true, kpis: true, errs: ['critical', 'error', 'warn'], latest: 10, hide: [], sites: 'list' });
});

test('mergeAppearance accepts only known values and only the two fields', () => {
  const cur = { mode: 'dark', glass: 45, anim: 'pulse', map: 'flat', nav: 'hubs', refresh: 5, feed: true, kpis: true, errs: ['critical', 'error', 'warn'] as ('critical' | 'error' | 'warn')[], latest: 10 as const, hide: [] as ('map' | 'latest' | 'chart' | 'why' | 'sources' | 'errors')[], sites: 'list' as const };
  assert.deepEqual(mergeAppearance(cur, { refresh: 2 }), { ...cur, refresh: 2 });
  assert.deepEqual(mergeAppearance(cur, { refresh: 60 }), { ...cur, refresh: 60 });
  for (const refresh of [0, 1, 3, 10, 120, '5', null, [5]]) assert.equal(mergeAppearance(cur, { refresh }), null, String(refresh));
  assert.deepEqual(mergeAppearance(cur, { mode: 'light' }), { ...cur, mode: 'light' });
  assert.deepEqual(mergeAppearance(cur, { mode: 'system', theme: 'tiefsee', role: 'admin' }), { ...cur, mode: 'system' });
  assert.deepEqual(mergeAppearance(cur, { glass: 15 }), { ...cur, glass: 15 });
  assert.deepEqual(mergeAppearance(cur, { anim: 'beam' }), { ...cur, anim: 'beam' });
  assert.deepEqual(mergeAppearance(cur, { nav: 'action' }), { ...cur, nav: 'action' });
  assert.deepEqual(mergeAppearance(cur, { nav: 'classic' }), { ...cur, nav: 'classic' });
  for (const nav of ['menu', '', 0, ['dock'], null]) assert.equal(mergeAppearance(cur, { nav }), null, String(nav));
  for (const anim of ['explode', '', 1, ['comet']]) assert.equal(mergeAppearance(cur, { anim }), null, String(anim));
  for (const glass of [10, 100, 47, 50.5, '50', null]) assert.equal(mergeAppearance(cur, { glass }), null, String(glass));
  // the colour worlds were dropped: a theme alone is no change
  assert.equal(mergeAppearance(cur, { theme: 'aurora' }), null);
  assert.equal(mergeAppearance(cur, { mode: ['dark'] }), null);
  assert.equal(mergeAppearance(cur, {}), null);
  assert.equal(mergeAppearance(cur, null), null);
  assert.equal(mergeAppearance(cur, 'dark'), null);
});

test('every field survives storing and reading', () => {
  for (const nav of NAVS) {
    const a = { mode: 'light', glass: 70, anim: 'beam', map: 'radar', nav, refresh: 30, feed: false, kpis: true, errs: ['error'] as ('critical' | 'error' | 'warn')[], latest: 50, hide: ['map', 'why'] as ('map' | 'why')[], sites: 'cards' } as const;
    assert.deepEqual(parseAppearance(serializeAppearance(a)), a);
  }
  assert.deepEqual(JSON.parse(serializeAppearance({ ...DEFAULT_APPEARANCE, extra: 1 } as never)), DEFAULT_APPEARANCE);
});

test('refresh: stored values outside the list fall back to 5 s', () => {
  assert.equal(parseAppearance('{"refresh":2}').refresh, 2);
  for (const v of ['1', '0', '"live"', '7', '3600', 'null']) assert.equal(parseAppearance(`{"refresh":${v}}`).refresh, 5, v);
});

test('overview layout: live events and key figures are shown unless switched off, only true/false is accepted', () => {
  assert.equal(parseAppearance(null).feed, true);
  assert.equal(parseAppearance(null).kpis, true);
  assert.deepEqual(parseAppearance('{"feed":false,"kpis":false}'), { ...DEFAULT_APPEARANCE, feed: false, kpis: false });
  for (const v of ['0', '"false"', 'null', '[]', '{}']) {
    assert.equal(parseAppearance(`{"feed":${v},"kpis":${v}}`).feed, true, v);
    assert.equal(parseAppearance(`{"feed":${v},"kpis":${v}}`).kpis, true, v);
  }
  const cur = { ...DEFAULT_APPEARANCE };
  assert.deepEqual(mergeAppearance(cur, { feed: false }), { ...cur, feed: false });
  assert.deepEqual(mergeAppearance(cur, { kpis: false }), { ...cur, kpis: false });
  assert.deepEqual(mergeAppearance({ ...cur, feed: false }, { feed: true }), cur);
  for (const v of [0, 1, 'false', null, [true], {}]) {
    assert.equal(mergeAppearance(cur, { feed: v }), null, `feed ${JSON.stringify(v)}`);
    assert.equal(mergeAppearance(cur, { kpis: v }), null, `kpis ${JSON.stringify(v)}`);
  }
  assert.deepEqual(parseAppearance(serializeAppearance({ ...cur, feed: false, kpis: false })), { ...cur, feed: false, kpis: false });
});

test('error card levels: all shown by default, only known groups, stored in a fixed order', () => {
  assert.deepEqual(parseAppearance(null).errs, ['critical', 'error', 'warn']);
  assert.deepEqual(parseAppearance('{"errs":["warn","critical"]}').errs, ['critical', 'warn']);
  assert.deepEqual(parseAppearance('{"errs":[]}').errs, []);
  for (const v of ['"warn"', '["info"]', '["warn","warn"]', '[1]', 'null', '{}', '["critical","error","warn","notice"]']) {
    assert.deepEqual(parseAppearance(`{"errs":${v}}`).errs, ['critical', 'error', 'warn'], v);
  }
  const cur = { ...DEFAULT_APPEARANCE };
  assert.deepEqual(mergeAppearance(cur, { errs: ['error', 'critical'] })?.errs, ['critical', 'error']);
  assert.deepEqual(mergeAppearance(cur, { errs: [] })?.errs, []);
  for (const errs of ['warn', ['debug'], ['warn', 'warn'], [null], {}, null, ["error' OR 1=1 --"]]) {
    assert.equal(mergeAppearance(cur, { errs }), null, JSON.stringify(errs));
  }
  assert.deepEqual(parseAppearance(serializeAppearance({ ...cur, errs: ['warn'] })).errs, ['warn']);
  assert.deepEqual(errLevels(['critical', 'warn']), ['emerg', 'alert', 'crit', 'warn']);
  assert.deepEqual(errLevels([]), []);
});

test('map view: flat, globe or radar – anything else is refused or falls back to flat', () => {
  const cur = parseAppearance(null);
  assert.equal(cur.map, 'flat');
  assert.equal(parseAppearance('{"map":"globe"}').map, 'globe');
  assert.equal(parseAppearance('{"map":"cube"}').map, 'flat');
  assert.equal(parseAppearance('{"map":["radar"]}').map, 'flat');
  assert.deepEqual(mergeAppearance(cur, { map: 'radar' }), { ...cur, map: 'radar' });
  for (const map of ['3d', '', 1, null, ['globe']]) assert.equal(mergeAppearance(cur, { map }), null, String(map));
  assert.equal(parseAppearance(serializeAppearance({ ...cur, map: 'globe' })).map, 'globe');
});

test('latest: rows of the overview\'s latest requests – 10, 25, 50 or 100, default 10', () => {
  assert.equal(parseAppearance(null).latest, 10);
  for (const v of [25, 50, 100]) assert.equal(parseAppearance(`{"latest":${v}}`).latest, v);
  for (const v of ['0', '11', '"25"', '1000', '-10', '25.5', 'null', '[]']) assert.equal(parseAppearance(`{"latest":${v}}`).latest, 10, v);
  const cur = parseAppearance(null);
  assert.deepEqual(mergeAppearance(cur, { latest: 100 }), { ...cur, latest: 100 });
  for (const v of [0, 11, '25', 1e9, null, [], {}]) assert.equal(mergeAppearance(cur, { latest: v }), null, JSON.stringify(v));
  assert.equal(parseAppearance(serializeAppearance({ ...cur, latest: 25 })).latest, 25);
});

test('hide: overview parts switched off – known names only, no repeats, stored in a fixed order', () => {
  assert.deepEqual(parseAppearance(null).hide, []);
  assert.deepEqual(parseAppearance('{"hide":["errors","map"]}').hide, ['map', 'errors']);
  // names of parts that left the overview (v0.21.3) are dropped, the rest stays
  assert.deepEqual(parseAppearance('{"hide":["waf","chart","sites","banRules"]}').hide, ['chart']);
  for (const v of ['"map"', '["stage"]', '["map","map"]', '[null]', '{}', '[1]']) assert.deepEqual(parseAppearance(`{"hide":${v}}`).hide, [], v);
  const cur = parseAppearance(null);
  assert.deepEqual(mergeAppearance(cur, { hide: ['errors', 'chart'] })?.hide, ['chart', 'errors']);
  assert.deepEqual(mergeAppearance({ ...cur, hide: ['map'] }, { hide: [] })?.hide, []);
  for (const v of ['map', ['x'], ['map', 'map'], [null], {}, null, ["map' OR 1=1"]]) assert.equal(mergeAppearance(cur, { hide: v }), null, JSON.stringify(v));
  assert.deepEqual(parseAppearance(serializeAppearance({ ...cur, hide: ['why', 'latest'] })).hide, ['latest', 'why']);
});

test('sites: list or cards on the Sites page – list unless chosen, anything else refused', () => {
  assert.equal(parseAppearance(null).sites, 'list');
  assert.equal(parseAppearance('{"sites":"cards"}').sites, 'cards');
  assert.equal(parseAppearance('{"sites":"grid"}').sites, 'list');
  const cur = parseAppearance(null);
  assert.equal(mergeAppearance(cur, { sites: 'cards' })?.sites, 'cards');
  assert.equal(mergeAppearance({ ...cur, sites: 'cards' }, { mode: 'dark' })?.sites, 'cards');
  for (const v of ['grid', null, 1, ['list'], '']) assert.equal(mergeAppearance(cur, { sites: v }), null, JSON.stringify(v));
});
