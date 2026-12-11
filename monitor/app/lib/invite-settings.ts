// Invitation delivery + SMTP settings (database-backed). The password is stored sealed and never returned.
import { isIP } from 'node:net';
import { setting, setSetting } from './db.ts';
import { emailOk } from './email.ts';
import { open, seal, secretKeyOk } from './secret-box.ts';
import { KeyedError } from './messages.ts';
import type { Delivery, MailSettings, SmtpSettings } from './mail.ts';

export class SettingsError extends KeyedError {
  constructor(key: ConstructorParameters<typeof KeyedError>[0]) { super(key); this.name = 'SettingsError'; }
}

interface Stored { host: string; port: number; security: 'tls' | 'starttls'; user: string; from: string; pass_enc: string | null }

function readStored(): Stored | null {
  const raw = setting('smtp');
  if (!raw) return null;
  try {
    const s = JSON.parse(raw) as Stored;
    return s && typeof s.host === 'string' ? s : null;
  } catch { return null; }
}

function toPublic(s: Stored): SmtpSettings {
  return { host: s.host, port: s.port, security: s.security, user: s.user, from: s.from, hasPassword: !!s.pass_enc };
}

export function readInviteSettings(): { delivery: Delivery; smtp: SmtpSettings | null; secretOk: boolean } {
  const s = readStored();
  return { delivery: setting('invite_delivery') === 'link_mail' ? 'link_mail' : 'link', smtp: s ? toPublic(s) : null, secretOk: secretKeyOk() };
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const hostOk = (h: string) => isIP(h) !== 0 || HOST_RE.test(h);
const fromOk = (f: string) => emailOk(f);

export function saveInviteSettings(input: { delivery: Delivery; smtp?: Partial<SmtpSettings> & { password?: string } }): void {
  if (input.delivery !== 'link' && input.delivery !== 'link_mail') throw new SettingsError('err.smtp.delivery');
  const old = readStored();
  let next: Stored | null = old;
  if (input.smtp) {
    const i = input.smtp;
    const host = (i.host ?? old?.host ?? '').trim();
    const port = i.port ?? old?.port;
    const security = i.security ?? old?.security;
    const user = (i.user ?? old?.user ?? '').trim();
    const from = (i.from ?? old?.from ?? '').trim();
    if (!hostOk(host)) throw new SettingsError('err.smtp.host');
    if (!Number.isInteger(port) || (port as number) < 1 || (port as number) > 65535) throw new SettingsError('err.smtp.port');
    if (security !== 'tls' && security !== 'starttls') throw new SettingsError('err.smtp.security');
    if (!fromOk(from)) throw new SettingsError('err.smtp.from');
    if (/[\r\n]/.test(user) || user.length > 254) throw new SettingsError('err.smtp.user');
    // The stored password belongs to the server and account it was entered for: a new host, port, security or user
    // drops it unless it is entered again – otherwise an admin who does not know it could point SMTP at their own
    // server and receive it in the login.
    const sameTarget = !!old && old.host === host && old.port === port && old.security === security && old.user === user;
    let pass_enc = sameTarget ? (old?.pass_enc ?? null) : null;
    if (i.password) {
      if (!secretKeyOk()) throw new SettingsError('err.smtp.secretStore');
      pass_enc = seal(i.password);
    }
    next = { host, port: port as number, security, user, from, pass_enc };
  }
  if (input.delivery === 'link_mail') {
    if (!next) throw new SettingsError('err.smtp.incomplete');
    if (!secretKeyOk()) throw new SettingsError('err.smtp.secretMail');
    if (next.user && !next.pass_enc) throw new SettingsError('err.smtp.passwordMissing');
  }
  if (input.smtp && next) setSetting('smtp', JSON.stringify(next));
  setSetting('invite_delivery', input.delivery);
}

/** SMTP settings with the decrypted password for sending, or null when not usable. */
export function smtpForSending(): MailSettings {
  const s = readStored();
  if (!s || !secretKeyOk()) return null;
  let pass: string | null = null;
  if (s.pass_enc) {
    try { pass = open(s.pass_enc); } catch { return null; }
  }
  return { smtp: { ...toPublic(s), pass } };
}
