import { test } from 'node:test';
import assert from 'node:assert/strict';
import { edgeCountry, homeCountry, isCountryCode, layerValue, parseMapLayer, pulseTone, rampStep, shade, takeNewPulses, topSources, type CountryTraffic } from '../lib/worldmap.ts';

test('map layer from the URL: only known values', () => {
  assert.equal(parseMapLayer('waf'), 'waf');
  assert.equal(parseMapLayer('rate'), 'rate');
  assert.equal(parseMapLayer('bans'), 'bans');
  assert.equal(parseMapLayer('all'), 'all');
  assert.equal(parseMapLayer(undefined), 'rejected');
  assert.equal(parseMapLayer('<script>'), 'rejected');
  assert.equal(parseMapLayer('constructor'), 'rejected');
});

test('shade: log scale between 0.22 and 1, nothing for empty values', () => {
  assert.equal(shade(0, 100), 0);
  assert.equal(shade(5, 0), 0);
  assert.equal(shade(Number.NaN, 10), 0);
  assert.equal(shade(100, 100), 1);
  assert.equal(shade(500, 100), 1);
  const low = shade(1, 1000), mid = shade(30, 1000);
  assert.ok(low >= 0.22 && low < mid && mid < 1);
  assert.ok(mid > 0.5, 'log scale keeps mid-sized sources visible');
});

test('country codes: two capital letters only', () => {
  assert.ok(isCountryCode('DE'));
  for (const v of ['LAN', 'VPN', 'de', '', null, undefined, 'D1']) assert.ok(!isCountryCode(v));
});

const row = (cc: string, total: number, rejected: number, waf: number, allowed: boolean, rate = 0, bans = 0): CountryTraffic => ({ cc, total, rejected, rate, waf, bans, allowed });

test('top sources: every country with a value on the layer, allowed ones included', () => {
  const rows: CountryTraffic[] = [
    row('DE', 900, 10, 3, true, 4, 1),
    row('US', 300, 300, 1, false, 20, 2),
    row('FR', 50, 50, 4, false, 30, 0),
    row('NL', 0, 0, 0, false),
  ];
  assert.deepEqual(topSources(rows, 'rejected').map((x) => x.cc), ['US', 'FR', 'DE']);
  assert.deepEqual(topSources(rows, 'rate').map((x) => x.cc), ['FR', 'US', 'DE']);
  // block mode / no filter: every country passes the filter – the list must not come out empty (regression)
  const open = rows.map((x) => ({ ...x, allowed: true }));
  assert.deepEqual(topSources(open, 'rejected').map((x) => x.cc), ['US', 'FR', 'DE']);
  // WAF hits and bans count wherever they come from – also from an allowed country
  assert.deepEqual(topSources(rows, 'waf').map((x) => x.cc), ['FR', 'DE', 'US']);
  assert.deepEqual(topSources(rows, 'bans').map((x) => x.cc), ['US', 'DE']);
  assert.deepEqual(topSources(rows, 'all').map((x) => x.cc), ['DE', 'US', 'FR']);
  assert.equal(topSources(rows, 'all', 1).length, 1);
});

test('layer values and the edge country', () => {
  const r = row('US', 300, 200, 5, false, 40, 3);
  assert.deepEqual(['rejected', 'rate', 'waf', 'bans', 'all'].map((l) => layerValue(r, l as never)), [200, 40, 5, 3, 300]);
  assert.equal(edgeCountry([row('AT', 100, 0, 0, true), row('DE', 900, 0, 0, true), row('US', 5000, 0, 0, false)]), 'DE');
  assert.equal(edgeCountry([row('US', 5000, 0, 0, false)]), null);
});

test('pulse tones: one per kind, nothing for the rest', () => {
  assert.deepEqual(['rej', 'rate', 'waf', 'ban', 'ok', 'neutral', 'warn'].map(pulseTone), ['rej', 'rate', 'waf', 'ban', null, null, null]);
});

test('live pulse: nothing on page load, then only new unusual events from known countries', () => {
  const seen = new Set<string>();
  const has = (cc: string) => cc !== 'XX';
  const first = [{ key: 'a', cc: 'US', tone: 'rej' }, { key: 'b', cc: 'FR', tone: 'waf' }];
  assert.deepEqual(takeNewPulses(seen, first, has, true), []);
  const next = [
    { key: 'c', cc: 'NL', tone: 'waf' },   // new → WAF colour
    { key: 'a', cc: 'US', tone: 'rej' },   // seen
    { key: 'd', cc: 'CN', tone: 'rate' },  // new → rate-limit colour
    { key: 'e', cc: 'DE', tone: 'ok' },    // not unusual
    { key: 'f', cc: 'LAN', tone: 'rej' },  // no country
    { key: 'g', cc: 'XX', tone: 'ban' },   // not on the map
    { key: 'h', cc: 'RU', tone: 'ban' },   // new → ban colour
  ];
  assert.deepEqual(takeNewPulses(seen, next, has, false), [{ key: 'c', cc: 'NL', tone: 'waf' }, { key: 'd', cc: 'CN', tone: 'rate' }, { key: 'h', cc: 'RU', tone: 'ban' }]);
  assert.deepEqual(takeNewPulses(seen, next, has, false), []);
});

test('live pulse: the seen set stays bounded', () => {
  const seen = new Set<string>();
  const evs = Array.from({ length: 50 }, (_, i) => ({ key: `k${i}`, cc: 'US', tone: 'rej' }));
  takeNewPulses(seen, evs, () => true, false, 20);
  assert.equal(seen.size, 20);
  assert.ok(seen.has('k49') && !seen.has('k0'));
});

test('origin tags: same country counts up, latest kind wins, old ones go, at most four', async () => {
  const { mergeTags, TAG_MS, MAX_TAGS } = await import('../lib/worldmap.ts');
  let t = mergeTags([], [{ cc: 'US', tone: 'rej', kind: '444' }], 1000);
  t = mergeTags(t, [{ cc: 'US', tone: 'waf', kind: 'WAF' }, { cc: 'CN', tone: 'ban', kind: 'Ban' }], 2000);
  assert.deepEqual(t.map((x) => [x.cc, x.count, x.kind]), [['US', 2, 'WAF'], ['CN', 1, 'Ban']]);
  assert.equal(mergeTags(t, [], 2000 + TAG_MS).length, 0);
  const many = mergeTags([], ['A', 'B', 'C', 'D', 'E', 'F'].map((c) => ({ cc: `X${c}`, tone: 'rej' as const, kind: '444' })), 0);
  assert.equal(many.length, MAX_TAGS);
  assert.equal(many.at(-1)!.cc, 'XF');
});

test('hotspots: top countries of the layer, codes only, no zeros', async () => {
  const { hotspots } = await import('../lib/worldmap.ts');
  const rows = [
    { cc: 'US', total: 10, rejected: 5, rate: 0, waf: 1, bans: 0, allowed: false },
    { cc: 'LAN', total: 50, rejected: 9, rate: 0, waf: 0, bans: 0, allowed: true },
    { cc: 'DE', total: 99, rejected: 0, rate: 0, waf: 0, bans: 0, allowed: true },
    { cc: 'CN', total: 8, rejected: 7, rate: 0, waf: 0, bans: 0, allowed: false },
  ];
  assert.deepEqual(hotspots(rows, 'rejected'), [{ cc: 'CN', value: 7 }, { cc: 'US', value: 5 }]);
});

test('tags: above the point, below at the top edge, off the panels, not on each other', async () => {
  const { placeTags } = await import('../lib/worldmap.ts');
  const box = { w: 1000, h: 500 };
  const [a] = placeTags([{ cc: 'US', x: 300, y: 200, w: 160, h: 30 }], box, []);
  assert.deepEqual({ cc: a.cc, x: a.x, y: a.y, below: a.below }, { cc: 'US', x: 300, y: 186, below: false });
  assert.deepEqual(a.rect, { left: 220, top: 156, right: 380, bottom: 186 });           // bottom edge of the tag 14 px above
  const [b] = placeTags([{ cc: 'RU', x: 600, y: 20, w: 160, h: 30 }], box, []);
  assert.equal(b.below, true); assert.equal(b.y, 34);                         // no room above → below
  const panel = { left: 700, top: 0, right: 1000, bottom: 250 };
  const [c] = placeTags([{ cc: 'CN', x: 760, y: 150, w: 160, h: 30 }], box, [panel]);
  assert.ok(c.x + 80 <= 700, `tag left of the panel, got ${c.x}`);
  const two = placeTags([{ cc: 'DE', x: 500, y: 200, w: 120, h: 30 }, { cc: 'NL', x: 495, y: 195, w: 120, h: 30 }], box, []);
  const r = (t: { x: number; y: number; below: boolean }) => ({ l: t.x - 60, top: t.below ? t.y : t.y - 30 });
  const [p, q] = two.map(r);
  assert.ok(Math.abs(p.l - q.l) >= 120 || Math.abs(p.top - q.top) >= 30, 'second tag does not cover the first');
  const [e] = placeTags([{ cc: 'AU', x: 990, y: 300, w: 160, h: 30 }], box, []);
  assert.equal(e.x, 1000 - 80 - 4);                                           // kept inside the map
});

test('placeTags: a tag stays near its country – far panel edges are not candidates; one more row; hotspots as obstacles', async () => {
  const { placeTags, hotspotRect } = await import('../lib/worldmap.ts');
  const box = { w: 1200, h: 560 };
  // the case from the README screenshot: a stats panel on the left (right edge ~420) and a live list on the right;
  // Iran (x 760) has the rows above and below taken by a hotspot label and an earlier tag – it must not jump to x≈420+
  const panelL = { left: 0, top: 0, right: 420, bottom: 560 };
  const panelR = { left: 1000, top: 0, right: 1200, bottom: 560 };
  const hotRu = hotspotRect(760, 150, '183');
  const [first, ir] = placeTags([
    { cc: 'TR', x: 740, y: 260, w: 150, h: 30 },
    { cc: 'IR', x: 760, y: 230, w: 160, h: 30 },
  ], box, [panelL, panelR, hotRu]);
  assert.ok(Math.abs(ir.x - 760) <= 160, `IR stays within reach of its country, got x ${ir.x}`);
  const ov = (p: { left: number; right: number; top: number; bottom: number }, q: typeof p) => p.left < q.right && p.right > q.left && p.top < q.bottom && p.bottom > q.top;
  assert.ok(!ov(ir.rect, first.rect) && !ov(ir.rect, hotRu) && !ov(ir.rect, panelL) && !ov(first.rect, hotRu), 'no overlaps');
  // with everything near taken, a far free spot (the panel edge) is NOT used: the tag stays at its country
  const wall = [panelL, { left: 430, top: 0, right: 1000, bottom: 560 }];
  const [stuck] = placeTags([{ cc: 'IR', x: 760, y: 230, w: 160, h: 30 }], box, wall);
  assert.equal(stuck.x, 760);
  // the second row above is used when the first rows are blocked
  const blockNear = [{ left: 500, top: 176, right: 1000, bottom: 286 }];
  const [up2] = placeTags([{ cc: 'DE', x: 760, y: 230, w: 160, h: 30 }], box, blockNear);
  assert.equal(up2.x, 760); assert.equal(up2.below, false); assert.equal(up2.y, 230 - 14 - 44);
  // hotspot label box: centred on the point, 22 px label plus a small margin
  const h = hotspotRect(100, 100, '714');
  assert.ok(h.top === 87 && h.bottom === 113 && h.left < 100 - 30 && h.right > 100 + 30);
});

test('playOrder: oldest first, a ban is never dropped from a burst, at most max', async () => {
  const { playOrder } = await import('../lib/worldmap.ts');
  // the live list is newest first: ban (newest) then 15 rejected requests of the same address
  const fresh = [{ key: 'ban', cc: 'NL', tone: 'ban' as const }, ...Array.from({ length: 15 }, (_, i) => ({ key: `r${i}`, cc: 'NL', tone: 'rej' as const }))];
  const ts = new Map<string, number>([['ban', 100], ...fresh.slice(1).map((p, i) => [p.key, 90 - i] as [string, number])]);
  const out = playOrder(fresh, (k) => ts.get(k), 12);
  assert.equal(out.length, 12);
  assert.equal(out[out.length - 1].key, 'ban', 'the ban plays last, so the origin tag ends on "Ban"');
  assert.deepEqual(out.slice(0, 3).map((p) => p.key), ['r10', 'r9', 'r8'], 'the oldest of the burst are dropped');
  // the old slice(-12) on the newest-first list dropped exactly the ban
  assert.ok(!fresh.slice(-12).some((p) => p.key === 'ban'));
  // small batches keep everything, oldest first; same time → list order reversed (list is newest first)
  assert.deepEqual(playOrder([{ key: 'b', cc: 'DE', tone: 'waf' as const }, { key: 'a', cc: 'DE', tone: 'rej' as const }], () => 5).map((p) => p.key), ['a', 'b']);
  // more bans than room: the newest bans win
  const bans = Array.from({ length: 14 }, (_, i) => ({ key: `b${i}`, cc: 'CN', tone: 'ban' as const }));
  const bt = new Map(bans.map((p, i) => [p.key, 200 - i] as [string, number]));
  assert.deepEqual(playOrder(bans, (k) => bt.get(k), 12).map((p) => p.key), ['b11', 'b10', 'b9', 'b8', 'b7', 'b6', 'b5', 'b4', 'b3', 'b2', 'b1', 'b0']);
});

test('home country: setting, then a single allowed country, then the allowed country with the most requests', () => {
  const rows: CountryTraffic[] = [row('US', 900, 10, 0, true), row('DE', 300, 0, 0, true), row('CN', 50, 50, 0, false)];
  assert.equal(homeCountry(rows, 'DE', { mode: 'block', countries: ['CN'] }), 'DE');
  assert.equal(homeCountry(rows, null, { mode: 'allow', countries: ['DE'] }), 'DE');
  assert.equal(homeCountry(rows, null, { mode: 'block', countries: ['CN'] }), 'US');
  assert.equal(homeCountry(rows, 'xx', null), 'US');
  assert.equal(homeCountry([], null, null), null);
});

test('rampStep: six grey steps of the flat map on a log scale (design v7 template)', () => {
  assert.equal(rampStep(0, 100), 0);
  assert.equal(rampStep(5, 0), 0);
  assert.equal(rampStep(1, 1000), 1);
  assert.equal(rampStep(1000, 1000), 5);
  assert.equal(rampStep(5000, 1000), 5);
  assert.ok(rampStep(30, 1000) > 1 && rampStep(30, 1000) < 5);
});
