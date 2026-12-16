// Failed password sign-ins per account across all client addresses. Before, only per (account, address) and per
// address were counted, so a LAN host that rotated addresses could guess one account's password without bound. Now an
// account with MAX_FAILS_ACCOUNT failures in 15 minutes is paused for password sign-in – except from the address of
// its last successful sign-in, and passkey sign-in (counted per address only) is not affected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, ROLE_ADMIN } from '../lib/schema.ts';
import { ACCOUNT_WINDOW_MS, accountFailures, accountPaused, MAX_FAILS_ACCOUNT } from '../lib/login-limit.ts';

const NOW = 10_000_000_000;
function setup() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, last_login_ip) VALUES (?,?,0,?,?,?,?)')
    .run('admin@example.com', 'scrypt$x', NOW, NOW, ROLE_ADMIN, '198.51.100.7');
  // what lib/auth.ts recordFailure stores
  const fail = (email: string, ip: string, ts = NOW - 1000) =>
    d.prepare('INSERT INTO login_failures(ts, ip, email) VALUES (?,?,?)').run(ts, ip, email.trim().toLowerCase().slice(0, 200));
  return { d, fail };
}

test('failures from many addresses pause password sign-in for the account', () => {
  const { d, fail } = setup();
  // 4 per address stays under the per-(account, address) limit of 5 – the old rules never refused
  for (let a = 1; a * 4 <= MAX_FAILS_ACCOUNT - 4; a++) for (let i = 0; i < 4; i++) fail('admin@example.com', `192.0.2.${a}`);
  assert.equal(accountPaused(d, 'admin@example.com', '203.0.113.5', NOW), false);
  for (let i = 0; i < 4; i++) fail('Admin@Example.com ', '192.0.2.200');
  assert.equal(accountFailures(d, 'admin@example.com', NOW), MAX_FAILS_ACCOUNT);
  assert.equal(accountPaused(d, 'admin@example.com', '203.0.113.5', NOW), true);
  assert.equal(accountPaused(d, ' ADMIN@example.com', '192.0.2.1', NOW), true, 'email text is compared as stored');
  // unknown accounts are paused the same way (no hint whether an account exists)
  for (let i = 0; i < MAX_FAILS_ACCOUNT; i++) fail('nobody@example.com', `192.0.2.${i + 1}`);
  assert.equal(accountPaused(d, 'nobody@example.com', '203.0.113.5', NOW), true);
  // other accounts are not affected
  assert.equal(accountPaused(d, 'other@example.com', '203.0.113.5', NOW), false);
});

test('the address of the last successful sign-in is not paused; failures age out of the window', () => {
  const { d, fail } = setup();
  for (let i = 0; i < MAX_FAILS_ACCOUNT; i++) fail('admin@example.com', `192.0.2.${i + 1}`);
  assert.equal(accountPaused(d, 'admin@example.com', '198.51.100.7', NOW), false);
  assert.equal(accountPaused(d, 'admin@example.com', '-', NOW), true, 'unknown address is never the known one');
  assert.equal(accountPaused(d, 'admin@example.com', '203.0.113.5', NOW + ACCOUNT_WINDOW_MS), false);
});

test('sign-in links, passkeys and step-up do not count for an account', () => {
  const { d, fail } = setup();
  for (let i = 0; i < 50; i++) { fail('-passkey-', `192.0.2.${i + 1}`); fail('link', `192.0.2.${i + 1}`); fail('step-up:1', '-'); }
  assert.equal(accountPaused(d, 'admin@example.com', '203.0.113.5', NOW), false);
});
