import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseNet, parseList, overlaps, coverageProblem, coverage } from '../lib/cidr.ts';

test('normalises networks and clears host bits', () => {
  assert.equal(parseNet('1.2.3.4')!.text, '1.2.3.4');
  assert.equal(parseNet('1.2.3.77/24')!.text, '1.2.3.0/24');
  assert.equal(parseNet('2001:db8:0:0::1/32')!.text, '2001:db8::/32');
  assert.equal(parseNet('2001:db8::1')!.text, '2001:db8::1');
  assert.equal(parseNet('::ffff:1.2.3.4')!.text, '::ffff:102:304');
  for (const bad of ['', '1.2.3', '1.2.3.4/33', '1.2.3.4/x', 'abc', '1.2.3.4/24/1', '999.1.1.1', '1.2.3.4 2;']) assert.equal(parseNet(bad), null, bad);
});

test('overlap', () => {
  assert.ok(overlaps(parseNet('10.0.0.0/8')!, parseNet('10.1.2.3')!));
  assert.ok(!overlaps(parseNet('10.0.0.0/8')!, parseNet('11.0.0.1')!));
  assert.ok(!overlaps(parseNet('10.0.0.0/8')!, parseNet('::1')!));
});

test('list parsing: formats, private ranges, broad ranges, exceptions, duplicates', () => {
  const text = [
    '# FireHOL style', '1.10.16.0/20', '1.10.16.5/20', '10.0.0.0/8', '192.168.0.0/16', '0.0.0.0/8',
    '5.0.0.0/7', '45.9.20.0/24 ; SBL123', '203.0.113.9\t7', '198.51.100.1,comment', 'garbage', '<html>',
    '2001:db8:1::/48', 'fe80::/10', '2a00::/12', '100.64.1.1',
  ].join('\n');
  const r = parseList(text, [parseNet('198.51.100.0/24')!]);
  assert.deepEqual(r.nets.map((n) => n.text).sort(), ['1.10.16.0/20', '2001:db8:1::/48', '203.0.113.9', '45.9.20.0/24']);
  assert.equal(r.reserved, 4);
  assert.equal(r.tooBroad, 3); // 5.0.0.0/7, 2a00::/12, fe80::/10
  assert.equal(r.excepted, 1);
  assert.equal(r.invalid, 2);
});

test('aggregate coverage cap: a list of public /8s is rejected, real-sized lists pass', () => {
  const all8 = Array.from({ length: 223 }, (_, i) => `${i + 1}.0.0.0/8`).join('\n');
  const r = parseList(all8);
  assert.ok(r.nets.length > 200);
  assert.match(coverageProblem(r.nets) ?? '', /at most 4/);
  assert.equal(coverageProblem(parseList('1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n5.0.0.0/8').nets), null);
  assert.match(coverageProblem(parseList('1.0.0.0/8\n2.0.0.0/8\n3.0.0.0/8\n5.0.0.0/8\n6.0.0.0/24').nets) ?? '', /IPv4/);
  assert.match(coverageProblem(parseList('2001:db8::/19').nets) ?? '', /IPv6/);
});

test('parseList stops collecting at the limit', () => {
  const many = Array.from({ length: 50 }, (_, i) => `203.0.${i}.1`).join('\n');
  assert.equal(parseList(many, [], 10).nets.length, 11);
});

test('coverage counts overlapping networks once', () => {
  const nets = ['10.0.0.0/8', '10.1.0.0/16', '10.0.0.0/8', '11.0.0.0/8', '2001:db8::/32', '2001:db8:1::/48']
    .map((x) => parseNet(x)!);
  const c = coverage(nets);
  assert.equal(c[4], 2n * 2n ** 24n);
  assert.equal(c[6], 2n ** 96n);
});
