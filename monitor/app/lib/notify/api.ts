// Logic of the notification settings routes (app/api/settings/notifications): pure apart from the injected database,
// password check, audit and delivery, so node --test can load it. The routes do the session, permission, origin and demo
// checks (apiUser, stillAllowed) and call these. Secrets never leave here: only the public config is returned, and neither
// URLs, hosts nor secrets reach an answer or the audit log.
import type { DatabaseSync } from 'node:sqlite';
import { makeT } from '../i18n/index.ts';
import { errorResponse, fail, refusalCode } from '../route-input.ts';
import type { TKey } from '../i18n/en.ts';
import {
  DEFAULT_THRESHOLDS, MAX_CHANNELS, MAX_RECIPIENTS, THRESHOLD_LIMITS, channelSecret as storedSecret, readConfig, saveConfig,
  type Channel,
} from './config.ts';
import { deliver as realDeliver, type DeliverResult, type NotifyMessage } from './deliver.ts';
import { testMessage, type Translate } from './message.ts';
import { recentNotifications } from './recent.ts';

export const SAVE_LABEL = 'Notifications changed';
export const TEST_LABEL = 'Test notification sent';
export const TEST_GAP_MS = 10_000;

export interface Actor { id: number; email: string }
export interface ApiDeps {
  d: DatabaseSync; t: Translate; now: number; secretOk: boolean;
  passwordOk: (pw: unknown) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  deliver?: (channel: Channel, secret: string | null, msg: NotifyMessage) => Promise<DeliverResult>;
  secret?: (id: string) => string | null;
}

const key = (k: string) => k as TKey;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const getSetting = (d: DatabaseSync) => (k: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(k) as { value: string } | undefined)?.value ?? null;

/** the answer of GET: the list for everyone with a session; the settings only for admins */
export function getNotifications(d: DatabaseSync, admin: boolean, secretOk: boolean): Record<string, unknown> {
  const recent = recentNotifications(d);
  if (!admin) return { recent };
  return { ...readConfig(getSetting(d)), limits: { channels: MAX_CHANNELS, recipients: MAX_RECIPIENTS, thresholds: THRESHOLD_LIMITS, defaults: DEFAULT_THRESHOLDS }, recent, secretOk };
}

/** true when the body stores a secret (a non-empty string; absent, empty and null keep or remove one) */
function storesSecret(channels: unknown): boolean {
  if (!Array.isArray(channels)) return false;
  return channels.some((c) => isObj(c) && [isObj(c.webhook) ? c.webhook.secret : undefined, isObj(c.ntfy) ? c.ntfy.token : undefined].some((s) => typeof s === 'string' && s !== ''));
}

/** names and numbers only: which channels were added, removed or changed, whose stored secret was removed, which thresholds changed */
function changeDetail(before: ReturnType<typeof readConfig>, after: ReturnType<typeof readConfig>, input: unknown): string {
  const sentSecret = new Set<string>();
  if (isObj(input) && Array.isArray(input.channels)) {
    for (const c of input.channels) {
      if (!isObj(c) || typeof c.id !== 'string') continue;
      const s = isObj(c.webhook) ? c.webhook.secret : isObj(c.ntfy) ? c.ntfy.token : undefined;
      if (typeof s === 'string' ? s !== '' : s === null) sentSecret.add(c.id);
    }
  }
  const old = new Map(before.channels.map((c) => [c.id, c]));
  const added = after.channels.filter((c) => !old.has(c.id)).map((c) => c.name);
  const removed = before.channels.filter((c) => !after.channels.some((n) => n.id === c.id)).map((c) => c.name);
  const changed = after.channels.filter((c) => old.has(c.id) && (JSON.stringify(old.get(c.id)) !== JSON.stringify(c) || sentSecret.has(c.id))).map((c) => c.name);
  // a stored secret that is gone now (removed, or dropped because the destination changed): the channel name only
  const had = (c: Channel) => !!(c.webhook?.hasSecret || c.ntfy?.hasToken);
  const secretGone = after.channels.filter((c) => old.has(c.id) && had(old.get(c.id) as Channel) && !had(c)).map((c) => c.name);
  const th = (Object.keys(after.thresholds) as (keyof typeof after.thresholds)[]).filter((k) => before.thresholds[k] !== after.thresholds[k])
    .map((k) => `${k} ${before.thresholds[k]}->${after.thresholds[k]}`);
  const parts = [added.length && `added: ${added.join(', ')}`, removed.length && `removed: ${removed.join(', ')}`,
    changed.length && `changed: ${changed.join(', ')}`, secretGone.length && `secret removed: ${secretGone.join(', ')}`, th.length && `thresholds: ${th.join(', ')}`].filter(Boolean);
  return parts.length ? parts.join('; ') : 'no change';
}

/** POST: password step-up, then validate and write. The caller already ran apiUser and stillAllowed (admin, demo guard). */
export async function saveNotifications(b: Record<string, unknown>, u: Actor, deps: ApiDeps): Promise<Response> {
  const { d, t, audit } = deps;
  if (!deps.passwordOk(b.password)) {
    audit(u.email, SAVE_LABEL, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  if (!deps.secretOk && storesSecret(b.channels)) {
    audit(u.email, SAVE_LABEL, null, null, false, 'no_secret');
    return fail(t('err.api.noSecret'), 409);
  }
  const before = readConfig(getSetting(d));
  try {
    const after = saveConfig(d, u.id, { channels: b.channels, thresholds: b.thresholds });
    audit(u.email, SAVE_LABEL, null, null, true, changeDetail(before, after, b));
    return Response.json({ ok: true, ...after });
  } catch (e) {
    audit(u.email, SAVE_LABEL, null, null, false, refusalCode(e));
    return errorResponse(e, 'settings/notifications', t);
  }
}

/** one test per channel per 10 seconds, in memory (the dashboard has no shared limiter for mail tests either) */
const lastTest = new Map<string, number>();

/** POST test: sends a fixed message in the channel's language and records a `test` row with the outcome. */
export async function testNotification(b: Record<string, unknown>, u: Actor, deps: ApiDeps): Promise<Response> {
  const { d, t, audit, now } = deps;
  if (!deps.passwordOk(b.password)) {
    audit(u.email, TEST_LABEL, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  const channel = typeof b.channelId === 'string' ? readConfig(getSetting(d)).channels.find((c) => c.id === b.channelId) : undefined;
  if (!channel) {
    audit(u.email, TEST_LABEL, null, null, false, 'not_found');
    return fail(t('err.api.notFound'), 404);
  }
  const needsSecret = !!(channel.webhook?.hasSecret || channel.ntfy?.hasToken);
  if (needsSecret && !deps.secretOk) {
    audit(u.email, TEST_LABEL, channel.name, null, false, 'no_secret');
    return fail(t('err.api.noSecret'), 409);
  }
  const last = lastTest.get(channel.id);
  if (last !== undefined && now - last < TEST_GAP_MS) {
    audit(u.email, TEST_LABEL, channel.name, null, false, 'rate');
    return fail(t(key('err.notify.rate')), 429);
  }
  lastTest.set(channel.id, now);
  const msg = testMessage(makeT(channel.lang).t, now);
  const secret = needsSecret ? (deps.secret ?? storedSecret)(channel.id) : null;
  const r = await (deps.deliver ?? realDeliver)(channel, secret, msg);
  d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
    VALUES (?, 'test', NULL, ?, ?, ?, 0, 1, NULL, ?, ?, ?)`).run(now, channel.id, channel.name, channel.kind, r.ok ? 'sent' : 'failed', r.ok ? null : r.category, JSON.stringify(msg));
  if (!r.ok) {
    audit(u.email, TEST_LABEL, channel.name, null, false, r.category);
    return Response.json({ ok: false, error: t(key(`err.notify.test.${r.category === 'not_configured' ? 'notConfigured' : r.category}`)) });
  }
  audit(u.email, TEST_LABEL, channel.name, null, true);
  return Response.json({ ok: true });
}
