// Invitation / reset e-mail. Pure module (no database): settings are passed in.
import nodemailer from 'nodemailer';
import type SMTPTransport from 'nodemailer/lib/smtp-transport';
import { makeT } from './i18n/index.ts';
import type { Translate } from './messages.ts';

export type Delivery = 'link' | 'link_mail';
export interface SmtpSettings { host: string; port: number; security: 'tls' | 'starttls'; user: string; from: string; hasPassword: boolean }
export type MailSettings = { smtp: SmtpSettings & { pass: string | null } } | null;
export type MailCategory = 'connection' | 'tls' | 'auth' | 'rejected' | 'not_configured';
export type MailResult = { ok: true } | { ok: false; category: MailCategory };
export interface InviteMeta { by: string; role: string | null; expiresAt: number }

const TIMEOUT_MS = 15_000;
/** Upper bound for one whole send (connect, TLS, auth, data): the per-step timeouts above could otherwise add up */
export const SEND_DEADLINE_MS = 15_000;

export function buildTransportOptions(s: SmtpSettings & { pass: string | null }, extraCa?: string | Buffer): SMTPTransport.Options {
  return {
    host: s.host,
    port: s.port,
    secure: s.security === 'tls',
    requireTLS: s.security === 'starttls',
    tls: { rejectUnauthorized: true, ...(extraCa ? { ca: extraCa } : {}) },
    auth: s.user ? { user: s.user, pass: s.pass ?? '' } : undefined,
    connectionTimeout: TIMEOUT_MS,
    greetingTimeout: TIMEOUT_MS,
    socketTimeout: TIMEOUT_MS,
  };
}

const TLS_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'ERR_TLS_CERT_ALTNAME_INVALID',
  'HOSTNAME_MISMATCH', 'CERT_UNTRUSTED',
]);

export function categoriseError(err: unknown): Exclude<MailCategory, 'not_configured'> {
  const e = (err ?? {}) as { code?: unknown; responseCode?: unknown; message?: unknown };
  const code = typeof e.code === 'string' ? e.code : '';
  const msg = typeof e.message === 'string' ? e.message : '';
  if (code === 'ETLS' || TLS_CODES.has(code) || code.startsWith('ERR_SSL') || code.startsWith('ERR_TLS')
    || /certificate|self[- ]signed|altname|\bssl\b|\btls\b|wrong version number/i.test(msg)) return 'tls';
  if (code === 'EAUTH' || e.responseCode === 535 || e.responseCode === 534) return 'auth';
  if (code === 'EENVELOPE' || code === 'EMESSAGE' || (typeof e.responseCode === 'number' && e.responseCode >= 500)) return 'rejected';
  return 'connection';
}

/** The mail in the language of `t` (default English). The caller picks the language: the sender's for invitations, the
 *  target person's saved language (else the sender's) for resets. The expiry stays ISO-like UTC in every language. */
export function inviteMail(kind: 'invite' | 'reset', link: string, meta: InviteMeta, t: Translate = makeT('en').t): { subject: string; text: string } {
  const until = new Date(meta.expiresAt).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  if (kind === 'invite') {
    return {
      subject: t('mail.inviteSubject'),
      text: [
        meta.role ? t('mail.inviteLineRole', { by: meta.by, role: meta.role }) : t('mail.inviteLine', { by: meta.by }),
        '', t('mail.invitePrompt'), link, '',
        t('mail.expires', { until }),
      ].join('\n'),
    };
  }
  return {
    subject: t('mail.resetSubject'),
    text: [
      t('mail.resetLine', { by: meta.by }),
      '', t('mail.resetPrompt'), link, '',
      t('mail.expires', { until }),
    ].join('\n'),
  };
}

/** App sign-in (Settings › App sign-in): how a person sets the password and adds a passkey. The sign-in service itself
 *  mails the link for the password, so this mail holds no secret. hosts: the login addresses the person needs. */
export function appLoginMail(kind: 'invite' | 'reset', meta: { by: string; user: string; link: string; hosts: string[]; apps: string[] }, t: Translate = makeT('en').t): { subject: string; text: string } {
  return {
    subject: t(kind === 'invite' ? 'mail.appLoginSubject' : 'mail.appLoginResetSubject'),
    text: [
      t(kind === 'invite' ? 'mail.appLoginLine' : 'mail.appLoginResetLine', { by: meta.by }),
      ...(meta.apps.length ? ['', t('mail.appLoginApps'), ...meta.apps.map((h) => `https://${h}`)] : []),
      '', t('mail.appLoginUser', { user: meta.user }),
      '', t('mail.appLoginPassword'), meta.link,
      '', t('mail.appLoginPasskey'), ...meta.hosts.map((h) => `https://${h}`),
      ...(meta.hosts.length > 1 ? ['', t('mail.appLoginHosts')] : []),
    ].join('\n'),
  };
}

export function testMail(by: string, t: Translate = makeT('en').t): { subject: string; text: string } {
  return { subject: t('mail.testSubject'), text: t('mail.testBody', { by }) };
}

/** Sends one message with the stored SMTP settings; failures come back as a category, details go to the server log.
 *  The whole send ends after deadlineMs at the latest ('connection'); the transport is closed either way. */
export async function sendMail(
  settings: MailSettings, to: string, message: { subject: string; text: string }, extraCa?: string | Buffer,
  deadlineMs: number = SEND_DEADLINE_MS,
): Promise<MailResult> {
  if (!settings) return { ok: false, category: 'not_configured' };
  const s = settings.smtp;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let t: ReturnType<typeof nodemailer.createTransport> | undefined;
  try {
    t = nodemailer.createTransport(buildTransportOptions(s, extraCa));
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error('Sending took too long'), { code: 'ETIMEDOUT' })), deadlineMs);
    });
    await Promise.race([t.sendMail({ from: s.from, to, subject: message.subject, text: message.text }), deadline]);
    return { ok: true };
  } catch (err) {
    const category = categoriseError(err);
    const e = err as { code?: unknown; message?: unknown };
    // never log the password; nodemailer messages do not contain it
    console.error('mail: sending failed', { category, code: e.code, message: String(e.message ?? '').replaceAll(s.pass ?? '\u0000', '***') });
    return { ok: false, category };
  } finally {
    clearTimeout(timer);
    t?.close();
  }
}

export async function sendInvite(
  settings: MailSettings, to: string, link: string, kind: 'invite' | 'reset', meta: InviteMeta, extraCa?: string | Buffer,
  t?: Translate,
): Promise<MailResult> {
  return sendMail(settings, to, inviteMail(kind, link, meta, t), extraCa);
}
