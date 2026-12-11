import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { seal, open, secretKeyOk } from '../lib/secret-box.ts';

const k1 = randomBytes(32).toString('base64');
const k2 = randomBytes(32).toString('base64');

test('seal/open roundtrip, fresh IV each time', () => {
  const a = seal('p@ss wörd', k1), b = seal('p@ss wörd', k1);
  assert.notEqual(a, b);
  assert.equal(a.split(':').length, 3);
  assert.equal(open(a, k1), 'p@ss wörd');
});
test('open with another key throws', () => assert.throws(() => open(seal('x', k1), k2)));
test('tampered ciphertext or tag throws', () => {
  const [iv, tag, ct] = seal('secret', k1).split(':');
  const flip = (b64: string) => { const b = Buffer.from(b64, 'base64'); b[0] ^= 1; return b.toString('base64'); };
  assert.throws(() => open([iv, tag, flip(ct)].join(':'), k1));
  assert.throws(() => open([iv, flip(tag), ct].join(':'), k1));
  assert.throws(() => open('garbage', k1));
});
test('secretKeyOk needs 32 bytes', () => {
  assert.equal(secretKeyOk(k1), true);
  assert.equal(secretKeyOk(randomBytes(16).toString('base64')), false);
  assert.equal(secretKeyOk(''), false);
  assert.throws(() => seal('x', 'short'));
});
