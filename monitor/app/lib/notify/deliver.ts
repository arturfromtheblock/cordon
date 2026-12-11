// Sends one notification to one channel. The only code that contacts admin-configured destinations (SSRF surface):
//  - the URL is re-checked at every send, the name is resolved here and every answer must be allowed (dest.ts);
//  - the request is pinned to that checked address (node:https with a fixed `lookup`) while the URL keeps the
//    original host name, so SNI, certificate check and Host header stay correct and a DNS rebind between check and
//    connect cannot redirect it;
//  - redirects are never followed, at most 4 KB of an answer is read, the whole send ends after the deadline.
// The result carries only a category, never an error text or part of the URL. E-mail goes through lib/mail.ts.
import https from 'node:https';
import net from 'node:net';
import { categoriseError, sendMail as realSendMail, type MailCategory, type MailResult, type MailSettings } from '../mail.ts';
import { smtpForSending } from '../invite-settings.ts';
import type { Channel } from './config.ts';
import { blockedNetworks, dnsLookup, hostOf, resolveAllowed, urlProblem, DestError, type Lookup } from './dest.ts';

export type Category = 'blocked' | 'connection' | 'tls' | 'timeout' | 'rejected' | 'not_configured';
export type DeliverResult = { ok: true } | { ok: false; category: Category };
export interface NotifyMessage { subject: string; text: string; json: object; priority: 'default' | 'high' }

export const DEADLINE_MS = 10_000;
export const MAX_ANSWER_BYTES = 4096;
const DRAIN_MS = 1000;   // an answer body that stalls is dropped after this long; the status was already reported

export interface SendRequest { (req: { url: URL; address: string; method: string; headers: Record<string, string>; body: string;
  redirect: 'manual'; signal: AbortSignal }): Promise<{ status: number; bytes: number }> }

export interface DeliverDeps {
  lookup?: Lookup;
  internalCidrs?: string[];
  send?: SendRequest;
  smtp?: () => MailSettings;
  sendMail?: (settings: MailSettings, to: string, message: { subject: string; text: string }, extraCa?: string | Buffer, deadlineMs?: number) => Promise<MailResult>;
  deadlineMs?: number;                                  // default 10 000
}

/** `lookup` option for https.request that only ever answers with the already checked address */
function pinned(address: string) {
  const family = net.isIPv6(address) ? 6 : 4;
  return (_host: string, options: unknown, cb: (...a: unknown[]) => void) => {
    if ((options as { all?: boolean } | null)?.all) cb(null, [{ address, family }]);
    else cb(null, address, family);
  };
}

/** The real transport: HTTPS to `address` with the URL's own host name for SNI, certificate check and Host header. `ca` is for tests. */
export const pinnedRequest: SendRequest & ((req: Parameters<SendRequest>[0], ca?: string | Buffer) => ReturnType<SendRequest>) = (req, ca?: string | Buffer) =>
  new Promise((resolve, reject) => {
    const { url } = req;
    const r = https.request({
      hostname: hostOf(url), port: url.port || 443, path: url.pathname + url.search, method: req.method, agent: false,
      headers: { ...req.headers, 'content-length': String(Buffer.byteLength(req.body)) },
      lookup: pinned(req.address) as never, signal: req.signal, ...(ca ? { ca } : {}),
    }, (res) => {
      // the status is known now: report it at once, then read at most 4 KB of the answer (cut inside the chunk) and close
      let bytes = 0;
      const stop = setTimeout(() => res.destroy(), DRAIN_MS);
      res.on('data', (c: Buffer) => {
        bytes += Math.min(c.length, MAX_ANSWER_BYTES - bytes);
        if (bytes >= MAX_ANSWER_BYTES) res.destroy();
      });
      res.on('error', () => {});
      res.on('close', () => clearTimeout(stop));
      resolve({ status: res.statusCode ?? 0, get bytes() { return bytes; } });
    });
    r.on('error', reject);
    r.end(req.body);
  });

const HEADER_VALUE_OK = /^[\t\x20-\x7e\x80-\xff]*$/;
const HEADER_NAME_OK = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;

/** one header line for ntfy's Title: no control characters, at most 80 characters; non-ASCII as an RFC 2047 encoded word */
export function headerSafe(subject: string): string {
  const clean = Array.from(subject.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim()).slice(0, 80).join('') || 'Notification';
  return /^[\x20-\x7e]*$/.test(clean) ? clean : `=?UTF-8?B?${Buffer.from(clean, 'utf8').toString('base64')}?=`;
}

interface Plan { stored: string; url: URL; headers: Record<string, string>; body: string }

function planFor(channel: Channel, secret: string | null, msg: NotifyMessage): Plan | 'blocked' | null {
  if (channel.kind === 'webhook' && channel.webhook) {
    const w = channel.webhook;
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (w.headerName && secret !== null) {
      if (!HEADER_NAME_OK.test(w.headerName) || !HEADER_VALUE_OK.test(secret)) return null;
      headers[w.headerName] = secret;
    }
    return { stored: w.url, url: new URL(w.url), headers, body: JSON.stringify(msg.json) };
  }
  if (channel.kind === 'ntfy' && channel.ntfy) {
    const n = channel.ntfy;
    if (urlProblem(n.url)) return 'blocked';
    const u = new URL(n.url);
    u.pathname = `${u.pathname.replace(/\/+$/, '')}/${n.topic}`;
    u.search = ''; u.hash = '';
    const headers: Record<string, string> = { 'content-type': 'text/plain; charset=utf-8', Title: headerSafe(msg.subject), Priority: msg.priority === 'high' ? '5' : '3' };
    if (secret !== null) {
      if (!HEADER_VALUE_OK.test(secret) || /[\r\n]/.test(secret)) return null;
      headers.Authorization = `Bearer ${secret}`;
    }
    return { stored: n.url, url: u, headers, body: msg.text };
  }
  return null;
}

function categoryOf(err: unknown): Category {
  const code = (err as { code?: unknown } | null)?.code;
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') return 'timeout';
  return categoriseError(err) === 'tls' ? 'tls' : 'connection';
}

async function attempt(channel: Channel, secret: string | null, msg: NotifyMessage, deps: DeliverDeps, ms: number, signal: AbortSignal): Promise<DeliverResult> {
  try {
    if (channel.kind === 'email') {
      if (!channel.email) return { ok: false, category: 'not_configured' };
      const settings = (deps.smtp ?? smtpForSending)();
      if (!settings) return { ok: false, category: 'not_configured' };
      const r = await (deps.sendMail ?? realSendMail)(settings, channel.email.to.join(', '), { subject: msg.subject, text: msg.text }, undefined, ms);
      if (r.ok) return { ok: true };
      const c: MailCategory = r.category;
      return { ok: false, category: c === 'auth' ? 'rejected' : c };   // wrong SMTP credentials: the destination answered and refused
    }
    const plan = planFor(channel, secret, msg);
    if (!plan) return { ok: false, category: 'not_configured' };
    // syntax rules on the stored URL; the composed one (topic, normalisation) may be longer and only gets the address checks
    if (plan === 'blocked' || urlProblem(plan.stored)) return { ok: false, category: 'blocked' };
    let addresses: string[];
    try {
      addresses = await resolveAllowed(hostOf(plan.url), deps.lookup ?? dnsLookup, deps.internalCidrs ?? blockedNetworks());
    } catch (e) {
      if (e instanceof DestError) return { ok: false, category: e.reason === 'blocked' ? 'blocked' : 'connection' };
      throw e;
    }
    if (signal.aborted) return { ok: false, category: 'timeout' };
    const res = await (deps.send ?? pinnedRequest)({ url: plan.url, address: addresses[0], method: 'POST', headers: plan.headers, body: plan.body, redirect: 'manual', signal });
    return res.status >= 200 && res.status < 300 ? { ok: true } : { ok: false, category: 'rejected' };
  } catch (err) {
    return { ok: false, category: signal.aborted ? 'timeout' : categoryOf(err) };
  }
}

/**
 * Delivers `msg` to `channel` (`secret` = the decrypted webhook header value or ntfy token, null when none).
 * Never throws; the whole delivery, name resolution included, ends after `deps.deadlineMs` (default 10 s).
 */
export async function deliver(channel: Channel, secret: string | null, msg: NotifyMessage, deps: DeliverDeps = {}): Promise<DeliverResult> {
  const ms = deps.deadlineMs ?? DEADLINE_MS;
  const ac = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<DeliverResult>((resolve) => {
    timer = setTimeout(() => { ac.abort(); resolve({ ok: false, category: 'timeout' }); }, ms);
  });
  try { return await Promise.race([attempt(channel, secret, msg, deps, ms, ac.signal), timeout]); }
  finally { clearTimeout(timer); }
}
