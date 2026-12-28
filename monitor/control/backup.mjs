// Encrypted backup (Settings › Backup): what the agent stores and when a backup is due. backup.sh on the host does the
// work; the agent starts it through the same helper container as an update (updates.mjs), so the two never overlap.
//
// data/agent/backup.env    RECIPIENT= the public key · TARGET= the folder on the host (empty = data/backups) · SINCE= when
//                          it was put to use
// data/agent/backup-new.env    the same for a key or folder chosen in the dashboard: used only after root has approved it on
//                          the server (sudo ./backup.sh --approve, which writes backup.env)
// data/agent/backup-ok.json, backup-failed.json    written by backup.sh: the last good backup, the last failure
//
// The key pair is made here with age-keygen. The private key goes into the one answer to the dashboard and is kept nowhere:
// not in a file, not in a log. A backup holds every secret of this server, so nothing the dashboard sends decides alone for
// whom it is encrypted or where it goes – a taken-over dashboard could otherwise read all of it.
// Pure helpers are exported for tests (control/test/backup-agent.test.mjs).

export const RECIPIENT_RE = /^age1[02-9ac-hj-np-z]{58}$/;
export const IDENTITY_RE = /^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}$/;
/** nightly run: the first check after this hour (time zone of the container) */
export const BACKUP_HOUR = 2;
/** after a failure: next try not before this */
export const RETRY_MS = 3 * 3600000;
const FILE_RE = /^cordon-\d{8}-\d{6}\.age$/;
export const FAIL_CODES = ['key', 'folder', 'missing', 'image', 'monitor', 'work', 'database', 'read', 'write', 'space', 'encrypt', 'store', 'other'];
/** folders of the system: backup.sh checks again, with links resolved */
const SYSTEM = /^\/(?:etc|proc|sys|dev|run|boot|bin|sbin|lib|lib64|usr)(?:\/|$)/;

/** the target folder from the dashboard: '' = the default folder, else an absolute path (spaces and umlauts are fine) */
export function checkTarget(v) {
  if (v === undefined || v === null || v === '') return '';
  const bad = () => { throw Object.assign(new Error('not a folder for backups'), { status: 400, code: 'folder' }); };
  if (typeof v !== 'string' || v.length > 300) bad();
  const p = v.trim().replace(/\/+$/, '');
  if (!p) return bad(); // "/"
  if (!p.startsWith('/') || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}"',\\]/u.test(p) || SYSTEM.test(p)) bad();
  if (p.slice(1).split('/').some((s) => s === '' || s === '.' || s === '..')) bad();
  return p;
}

/** backup.env → { recipient, target, since } or null when it is not set up (or damaged) */
export function parseConf(text) {
  const get = (k) => String(text ?? '').split('\n').filter((l) => l.startsWith(`${k}=`)).at(-1)?.slice(k.length + 1) ?? '';
  const recipient = get('RECIPIENT');
  return RECIPIENT_RE.test(recipient) ? { recipient, target: get('TARGET'), since: iso(get('SINCE')) } : null;
}
export const formatConf = ({ recipient, target, since }) => `# written by Cordon (Settings › Backup) – read by backup.sh\nRECIPIENT=${recipient}\nTARGET=${target}\nSINCE=${since}\n`;

/** output of age-keygen → the pair; throws when either part is missing (the output itself is never part of the error) */
export function parseKeygen(out) {
  const identity = String(out ?? '').split('\n').map((l) => l.trim()).find((l) => IDENTITY_RE.test(l));
  const recipient = String(out ?? '').match(/public key: (age1[02-9ac-hj-np-z]{58})\s/)?.[1];
  if (!identity || !recipient) throw new Error('the key could not be created');
  return { identity, recipient };
}

const iso = (v) => (time(v) === null ? null : new Date(time(v)).toISOString());
const time = (v) => { const t = typeof v === 'string' ? Date.parse(v) : NaN; return Number.isFinite(t) ? t : null; };
/** what backup.sh wrote, checked: only well-formed values reach the dashboard */
export function parseOk(j) {
  return j && time(j.at) !== null && typeof j.file === 'string' && FILE_RE.test(j.file) && Number.isSafeInteger(j.size) && j.size >= 0
    ? { at: iso(j.at), file: j.file, size: j.size } : null;
}
export function parseFailed(j) {
  return j && time(j.at) !== null ? { at: iso(j.at), code: FAIL_CODES.includes(j.code) ? j.code : 'other' } : null;
}

const day = (ms) => { const d = new Date(ms); return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`; };
/** one good backup per calendar day, from BACKUP_HOUR on (a server that was off then catches up); at once when there is none
 *  yet; after a failed try only RETRY_MS later. `tried`: last start by this agent (a run that died writes no result). */
export function backupDue({ ok, failed, tried = 0 }, now) {
  const lastOk = ok ? time(ok.at) : null;
  const lastTry = Math.max(failed ? time(failed.at) ?? 0 : 0, tried);
  if (lastTry > (lastOk ?? 0) && lastTry <= now && now - lastTry < RETRY_MS) return false;
  if (lastOk === null || lastOk > now) return true;
  return day(lastOk) !== day(now) && (new Date(now).getHours() >= BACKUP_HOUR || now - lastOk > 86400000);
}
