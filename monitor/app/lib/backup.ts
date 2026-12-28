// Encrypted backup (Settings › Backup), dashboard side. The host does the work (backup.sh, started by the agent,
// control/backup.mjs); here is what the page shows. Pure: `now` is a parameter, times are formatted on the server, never
// in a client render. The private key is in the answer to "set up" and "new key" only: it is handed on to the browser
// once and is not part of anything here.
import type { T, TKey } from './i18n/index.ts';

const DAY = 86400000;
/** a missing backup is reported after this many days (Settings › Notifications) */
export const BACKUP_OVERDUE_DAYS = 2;
/** days whose last backup stays in the folder (KEEP in backup.sh) */
export const BACKUP_KEEP = 30;

const RECIPIENT_RE = /^age1[02-9ac-hj-np-z]{58}$/;
const IDENTITY_RE = /^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}$/;
const FILE_RE = /^cordon-\d{8}-\d{6}\.age$/;
/** system folders; the agent and backup.sh check again */
const SYSTEM = /^\/(?:etc|proc|sys|dev|run|boot|bin|sbin|lib|lib64|usr)(?:\/|$)/;

/** failure codes of backup.sh (FAIL_CODES in control/backup.mjs) */
const FAIL_KEY = {
  key: 'bak.fail.key', folder: 'bak.fail.folder', missing: 'bak.fail.missing', image: 'bak.fail.image', monitor: 'bak.fail.monitor',
  work: 'bak.fail.work', database: 'bak.fail.database', read: 'bak.fail.read', write: 'bak.fail.write', space: 'bak.fail.space',
  encrypt: 'bak.fail.encrypt', store: 'bak.fail.store', other: 'bak.fail.other',
} as const satisfies Record<string, TKey>;
export type BackupFailCode = keyof typeof FAIL_KEY;

export interface BackupStatus {
  configured: boolean;
  recipient: string | null;
  /** folder on the host; '' = the default folder */
  target: string;
  defaultTarget: string | null;
  /** key and folder chosen here that root has not approved on the server yet */
  pending: { recipient: string; target: string } | null;
  since: number | null;
  ok: { at: number; file: string; size: number } | null;
  failed: { at: number; code: BackupFailCode } | null;
  running: boolean;
  log: string;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown): string => (typeof v === 'string' ? v : '');
const time = (v: unknown): number | null => { const n = typeof v === 'string' ? Date.parse(v) : NaN; return Number.isFinite(n) ? n : null; };

/** the agent's answer to GET /backup, checked; null = no usable answer (not reachable, or an agent without backups) */
export function parseBackup(j: unknown): BackupStatus | null {
  if (!isObj(j) || typeof j.configured !== 'boolean') return null;
  const ok = isObj(j.ok) ? j.ok : null, failed = isObj(j.failed) ? j.failed : null;
  const okAt = time(ok?.at), failedAt = time(failed?.at);
  const next = isObj(j.pending) && RECIPIENT_RE.test(text(j.pending.recipient)) ? { recipient: text(j.pending.recipient), target: text(j.pending.target) } : null;
  const recipient = RECIPIENT_RE.test(text(j.recipient)) ? text(j.recipient) : null;
  return {
    configured: j.configured && recipient !== null, recipient,
    target: text(j.target), defaultTarget: text(j.defaultTarget) || null, pending: next, since: time(j.since),
    ok: okAt !== null && FILE_RE.test(text(ok?.file)) && Number.isSafeInteger(ok?.size) && (ok?.size as number) >= 0 ? { at: okAt, file: text(ok?.file), size: ok?.size as number } : null,
    failed: failedAt !== null ? { at: failedAt, code: Object.hasOwn(FAIL_KEY, text(failed?.code)) ? text(failed?.code) as BackupFailCode : 'other' } : null,
    running: j.running === true, log: text(j.log).slice(-20000),
  };
}

/** the key pair in the agent's answer to "set up", or null when it is anything else */
export function setupAnswer(j: unknown): { recipient: string; identity: string } | null {
  if (!isObj(j) || !RECIPIENT_RE.test(text(j.recipient)) || !IDENTITY_RE.test(text(j.identity))) return null;
  return { recipient: text(j.recipient), identity: text(j.identity) };
}

/** true = not usable as a folder for backups. '' is fine (the default folder). Same rules as checkTarget of the agent. */
export function targetProblem(v: unknown): boolean {
  if (v === '') return false;
  if (typeof v !== 'string' || v.length > 300) return true;
  const p = v.trim().replace(/\/+$/, '');
  if (!p.startsWith('/') || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}"',\\]/u.test(p) || SYSTEM.test(p)) return true;
  return p.slice(1).split('/').some((s) => s === '' || s === '.' || s === '..');
}

/** days since the last good backup matter only from here on: true = overdue, false = fine, null = cannot be judged (not
 *  set up, set up less than two days ago and no backup yet, a time that lies in the future) */
export function backupOverdue(s: BackupStatus | null, now: number): boolean | null {
  if (!s?.configured) return null;
  const from = s.ok?.at ?? s.since;
  if (from === null || from - now > DAY) return null;
  if (now - from > BACKUP_OVERDUE_DAYS * DAY) return true;
  return s.ok ? false : null;
}

export interface BackupView {
  configured: boolean;
  /** waits for `sudo ./backup.sh --approve`; newKey = not only another folder */
  waiting: { key: string; folder: string; newKey: boolean } | null;
  running: boolean;
  tone: 'ok' | 'warn' | 'bad' | 'neutral';
  line: string;
  last: { when: string; file: string; size: string } | null;
  overdue: boolean;
  error: string | null;
  /** end of the log, only next to an error */
  log: string | null;
  folder: string;
  ownFolder: boolean;
  target: string;
  defaultFolder: string;
  /** public key, shortened */
  key: string | null;
  since: string | null;
  keep: number;
}

export function backupView(s: BackupStatus | null, { t, f }: T, now: number): BackupView {
  const on = !!s?.configured;
  const failed = on && s.failed && s.failed.at > (s.ok?.at ?? 0) ? s.failed : null;
  const overdue = backupOverdue(s, now) === true;
  const tone: BackupView['tone'] = !on ? 'neutral' : failed || overdue ? 'bad' : s.ok ? 'ok' : 'warn';
  const line = !on ? t(s?.pending ? 'bak.state.waiting' : 'bak.state.off') : s.running ? t('bak.state.running') : failed ? t('bak.state.failed') : overdue ? t('bak.state.overdue')
    : s.ok ? t('bak.state.ok') : t('bak.state.none');
  const defaultFolder = s?.defaultTarget ?? 'data/backups';
  return {
    configured: on, waiting: s?.pending ? { key: s.pending.recipient, folder: s.pending.target || defaultFolder, newKey: !on || s.pending.recipient !== s.recipient } : null,
    running: !!s?.running, tone, line, overdue,
    last: on && s.ok ? { when: f.when(s.ok.at), file: s.ok.file, size: f.bytes(s.ok.size) } : null,
    error: failed ? t('bak.failedAt', { when: f.when(failed.at), text: t(FAIL_KEY[failed.code]) }) : null,
    log: failed && s!.log.trim() ? s!.log.trim().split('\n').slice(-12).join('\n') : null,
    folder: s?.target || defaultFolder, ownFolder: !!s?.target, target: s?.target ?? '', defaultFolder,
    key: on && s.recipient ? `${s.recipient.slice(0, 10)}…${s.recipient.slice(-6)}` : null,
    since: on && s.since !== null ? f.when(s.since) : null,
    keep: BACKUP_KEEP,
  };
}
