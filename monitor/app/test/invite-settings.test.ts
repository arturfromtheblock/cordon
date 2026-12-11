import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'invite-settings-'));
process.env.DATA_DIR = dir;
process.env.MONITOR_SECRET = randomBytes(32).toString('base64');

let m: typeof import('../lib/invite-settings.ts');
let dbm: typeof import('../lib/db.ts');
before(async () => { dbm = await import('../lib/db.ts'); m = await import('../lib/invite-settings.ts'); dbm.db(); });
after(() => { try { dbm.db().close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });

const smtp = { host: 'smtp.example.com', port: 587, security: 'starttls' as const, user: 'mailer', from: 'edge@example.com', password: 'pw-12345' };

test('defaults to link, no smtp', () => {
  const r = m.readInviteSettings();
  assert.equal(r.delivery, 'link'); assert.equal(r.smtp, null);
});
test('link_mail without SMTP is refused', () => {
  assert.throws(() => m.saveInviteSettings({ delivery: 'link_mail' }), m.SettingsError);
});
test('validation', () => {
  const bad = (s: object) => assert.throws(() => m.saveInviteSettings({ delivery: 'link', smtp: { ...smtp, ...s } }), m.SettingsError);
  bad({ host: 'bad host' }); bad({ host: '' }); bad({ port: 0 }); bad({ port: 70000 }); bad({ port: 1.5 });
  bad({ from: 'nobody' }); bad({ from: 'a@example.com\r\nBcc: x@example.net' }); bad({ security: 'none' as never });
  // the shared address check (lib/email.ts): no display names, quotes, brackets or separators
  bad({ from: 'Edge <edge@example.com>' }); bad({ from: '"edge"@example.com' }); bad({ from: 'a(b)@example.com' }); bad({ from: 'a,b@example.com' });
});
test('save, password sealed and never returned, empty password keeps it', () => {
  m.saveInviteSettings({ delivery: 'link_mail', smtp });
  const r = m.readInviteSettings();
  assert.equal(r.delivery, 'link_mail');
  assert.equal(r.smtp?.hasPassword, true);
  assert.ok(!JSON.stringify(r).includes(smtp.password));
  assert.ok(!dbm.setting('smtp')!.includes(smtp.password));
  // same server and account: an empty password keeps the stored one (here only the sender changes)
  m.saveInviteSettings({ delivery: 'link_mail', smtp: { from: 'other@example.com', password: '' } });
  const s = m.smtpForSending();
  assert.equal(s?.smtp.pass, smtp.password); assert.equal(s?.smtp.from, 'other@example.com');
});
test('a new host, port, security or user drops the stored password unless it is entered again', () => {
  for (const change of [{ host: 'mail.attacker.example' }, { port: 465 }, { security: 'tls' as const }, { user: 'someone-else' }]) {
    m.saveInviteSettings({ delivery: 'link', smtp: { ...smtp } });
    assert.equal(m.smtpForSending()?.smtp.pass, smtp.password);
    // with e-mail delivery the save is refused (the account now has a user but no password) …
    assert.throws(() => m.saveInviteSettings({ delivery: 'link_mail', smtp: change }), m.SettingsError, JSON.stringify(change));
    // … and with link delivery it is saved without the old password, so nothing can send it to the new target
    m.saveInviteSettings({ delivery: 'link', smtp: change });
    assert.equal(m.readInviteSettings().smtp?.hasPassword, false, JSON.stringify(change));
    assert.equal(m.smtpForSending()?.smtp.pass, null, JSON.stringify(change));
  }
  // entering it again together with the change stores it for the new target
  m.saveInviteSettings({ delivery: 'link_mail', smtp: { ...smtp, host: 'smtp2.example.com', password: 'pw-new-678' } });
  assert.equal(m.smtpForSending()?.smtp.pass, 'pw-new-678'); assert.equal(m.smtpForSending()?.smtp.host, 'smtp2.example.com');
});
test('without MONITOR_SECRET: link_mail refused, sending unavailable', () => {
  const k = process.env.MONITOR_SECRET; delete process.env.MONITOR_SECRET;
  try {
    assert.throws(() => m.saveInviteSettings({ delivery: 'link_mail' }), m.SettingsError);
    assert.equal(m.smtpForSending(), null);
    assert.equal(m.readInviteSettings().secretOk, false);
    m.saveInviteSettings({ delivery: 'link' });
    assert.equal(m.readInviteSettings().delivery, 'link');
  } finally { process.env.MONITOR_SECRET = k; }
});
