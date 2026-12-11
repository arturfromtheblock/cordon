import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isBitcoinSegwitAddress } from '../lib/bech32.ts';
import { DONATE_BTC, donateUri, REPO_URL } from '../lib/donate.ts';
// @ts-expect-error – plain .mjs build script without types
import { qrPath } from '../scripts/build-donate-qr.mjs';

test('bech32: known valid and invalid addresses', () => {
  // BIP-173 / BIP-350 test vectors
  assert.equal(isBitcoinSegwitAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'), true);
  assert.equal(isBitcoinSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0'), true);
  assert.equal(isBitcoinSegwitAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5'), false, 'wrong checksum');
  assert.equal(isBitcoinSegwitAddress('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4'), false, 'upper case not accepted here');
  assert.equal(isBitcoinSegwitAddress('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'), false, 'testnet');
  assert.equal(isBitcoinSegwitAddress('1BoatSLRHtKNngkdXEeobR76b53LETtpyT'), false, 'legacy');
});

test('donation address is a valid mainnet address', () => {
  assert.equal(isBitcoinSegwitAddress(DONATE_BTC), true);
  // every single-character change must be caught
  const chars = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  for (let i = 4; i < DONATE_BTC.length; i++) {
    const c = chars[(chars.indexOf(DONATE_BTC[i]) + 1) % chars.length];
    assert.equal(isBitcoinSegwitAddress(DONATE_BTC.slice(0, i) + c + DONATE_BTC.slice(i + 1)), false, `typo at ${i}`);
  }
});

test('committed QR code encodes exactly the donation URI', () => {
  const committed = JSON.parse(readFileSync(new URL('../lib/donate-qr.json', import.meta.url), 'utf8'));
  assert.equal(committed.text, donateUri());
  assert.deepEqual(committed, qrPath(donateUri()), 'run: node scripts/build-donate-qr.mjs');
});

test('repo link is https on github', () => {
  assert.match(REPO_URL, /^https:\/\/github\.com\/[\w-]+\/[\w-]+$/);
});
