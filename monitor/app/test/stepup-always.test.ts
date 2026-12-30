// Changes that decide who gets into the dashboard always ask for the password – the prompt cannot be switched off
// for them (lib/stepup.ts): people, invitations, roles, sessions, passkeys, the own password, the prompt setting, and
// the invitation delivery with its SMTP server. The SMTP server receives every mailed invitation and reset link: with
// the "system" prompt switched off, a stolen session could point it at its own relay and catch the next link.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const APP = path.join(import.meta.dirname, '..');
const read = (p: string) => fs.readFileSync(path.join(APP, p), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');

const ALWAYS = [
  'app/api/settings/invites/route.ts', 'app/api/settings/invites/test/route.ts', 'app/api/settings/stepup/route.ts',
  'app/api/users/invites/route.ts', 'app/api/users/[id]/route.ts', 'app/api/users/[id]/sessions/route.ts', 'app/api/roles/route.ts',
  'app/api/backup/route.ts', 'app/api/transfer/route.ts',
];

test('routes that always ask: stepUp without an area, no passwordFor', () => {
  for (const f of ALWAYS) {
    const src = read(f);
    const calls = [...src.matchAll(/stepUp\(([^)]*)\)/g)];
    assert.ok(calls.length > 0, `${f}: no stepUp call`);
    for (const c of calls) assert.equal(c[1].split(',').length, 5, `${f}: stepUp(${c[1]}) passes an area`);
    assert.doesNotMatch(src, /passwordFor\(/, f);
  }
});

test('invitation settings card: both password dialogs always show the password field', () => {
  const src = read('components/InviteSettings.tsx');
  assert.match(src, /<StepUpDialog\b/);
  assert.match(src, /<StepUpButton\b/);
  assert.doesNotMatch(src, /<StepUp(Dialog|Button)\b[^>]*\barea=/);
});
