import { makeT } from '../lib/i18n/index.ts';
import { msg } from '../lib/messages.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  body, errorAnswer, errorResponse, idParam, posInt, refusalCode, sessionPrefix, str,
} from '../lib/route-input.ts';
import { TokenError } from '../lib/tokens.ts';
import { AdminRuleError } from '../lib/users-admin.ts';
import { RoleError } from '../lib/roles.ts';
import { SettingsError } from '../lib/invite-settings.ts';

test('posInt takes positive safe integers from JSON numbers only', () => {
  assert.equal(posInt(1), 1);
  assert.equal(posInt(42), 42);
  for (const bad of [1.5, '1', 0, -1, NaN, Infinity, 2 ** 53, null, undefined, true, [1]]) {
    assert.equal(posInt(bad), null, String(bad));
  }
});

test('idParam takes plain decimal route parameters', () => {
  assert.equal(idParam('1'), 1);
  assert.equal(idParam('007'), 7);
  for (const bad of ['1.5', '0x1', '1e3', '0', '-1', '', ' 1', '1 ', 'abc', '9'.repeat(16)]) {
    assert.equal(idParam(bad), null, bad);
  }
});

test('sessionPrefix accepts exactly 12 lowercase hex characters', () => {
  assert.equal(sessionPrefix('0123456789ab'), '0123456789ab');
  for (const bad of ['0123456789a', '0123456789abc', '0123456789AB', '0123456789ag', '', 12, null]) {
    assert.equal(sessionPrefix(bad), null, String(bad));
  }
});

test('str caps the length and checks the type', () => {
  assert.equal(str('abc', 3), 'abc');
  assert.equal(str('abcd', 3), null);
  assert.equal(str('', 3), '');
  for (const bad of [1, null, undefined, ['a'], { a: 1 }]) assert.equal(str(bad, 10), null);
});

test('body returns a plain object or {}', async () => {
  const req = (b: string) => new Request('http://localhost/', { method: 'POST', body: b });
  assert.deepEqual(await body(req('{"a":1}')), { a: 1 });
  for (const b of ['[1,2]', 'null', '"x"', '42', 'not json', '']) assert.deepEqual(await body(req(b)), {}, b);
});

test('error mapping for every module error code (spec section 7)', () => {
  const rows: [unknown, number, string][] = [
    [new TokenError('invalid'), 400, 'This link is not valid any more – ask an admin for a new one'],
    [new TokenError('exists'), 409, 'A person with this e-mail address already exists'],
    [new TokenError('email'), 400, 'Invalid email address'],
    [new TokenError('role'), 400, 'Unknown role'],
    [new TokenError('disabled'), 409, 'Enable the account first'],
    [new AdminRuleError('self'), 409, "You can't do this to your own account"],
    [new AdminRuleError('last_admin'), 409, 'At least one active admin must remain'],
    [new AdminRuleError('not_admin'), 403, 'Not allowed for your role'],
    [new AdminRuleError('not_found'), 404, 'Not found'],
    [new AdminRuleError('role'), 400, 'Unknown role'],
    [new RoleError('builtin', msg('err.role.builtinChange')), 409, 'The Admin role cannot be changed'],
    [new RoleError('builtin', msg('err.role.builtinDelete')), 409, 'The Admin role cannot be deleted'],
    [new RoleError('in_use', msg('err.role.inUseOne', { count: 1 }), 1), 409, 'Role is still in use by 1 person'],
    [new RoleError('in_use', msg('err.role.inUse', { count: 3 }), 3), 409, 'Role is still in use by 3 people'],
    [new RoleError('name', msg('err.role.nameLength', { max: 40 })), 400, 'Role name must be 1-40 characters'],
    [new RoleError('permissions', msg('err.role.permission')), 400, 'Unknown permission'],
    [new RoleError('not_found', msg('err.role.notFound')), 404, 'Role not found'],
    [new SettingsError('err.smtp.host'), 400, 'Invalid SMTP host'],
  ];
  for (const [e, status, error] of rows) {
    assert.deepEqual(errorAnswer(e, en), { status, error }, `${(e as Error).name} ${(e as { code?: string }).code ?? ''}`);
  }
  assert.equal(errorAnswer(new Error('boom'), en), null);
  assert.equal(errorAnswer('text', en), null);
});

test('errorResponse: known errors as JSON, anything else 500 without details', async () => {
  const known = errorResponse(new AdminRuleError('last_admin'), 't', en);
  assert.equal(known.status, 409);
  assert.deepEqual(await known.json(), { error: 'At least one active admin must remain' });
  const logged: unknown[][] = [];
  const orig = console.error;
  console.error = (...a: unknown[]) => { logged.push(a); };
  try {
    const r = errorResponse(new Error('SQLITE_BUSY: database is locked'), 'where', en);
    assert.equal(r.status, 500);
    assert.deepEqual(await r.json(), { error: 'Something went wrong' });
  } finally { console.error = orig; }
  assert.equal(logged.length, 1);
  assert.match(String(logged[0].join(' ')), /\[where\].*SQLITE_BUSY/);
});

test('refusalCode is the module code, never a message', () => {
  assert.equal(refusalCode(new TokenError('exists')), 'exists');
  assert.equal(refusalCode(new RoleError('in_use', msg('err.role.inUse', { count: 2 }), 2)), 'in_use');
  assert.equal(refusalCode(new SettingsError('err.smtp.host')), 'settings');
  assert.equal(refusalCode(new Error('secret value')), 'error');
});

const en = makeT('en').t;
