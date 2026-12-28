// The nightly update of the nginx/WAF image (Settings › System): when it is due and what deploy.sh reported. The work is done
// by deploy.sh --waf-auto on the host, started like every other update job (updates.mjs). Pure – control/test/waf-auto.test.mjs.
const HOUR_MS = 3600000;
/** hours after the chosen one in which it may still start: a proxy restart never moves into the day */
export const WAF_WINDOW = 3;
/** without a saved setting the update is on */
export const WAF_DEFAULT = { enabled: true, hour: 4 };
/** results of deploy.sh (waf_note); other = the run was cut off or stopped before it could note one */
export const WAF_CODES = ['ok', 'signature', 'unchecked', 'older', 'settings', 'changes', 'build', 'notrial', 'trial', 'switch', 'down', 'other'];
/** may be gone an hour later: no internet, an image whose signature is still being published, a full disk, a busy server */
const PASSING = new Set(['unchecked', 'signature', 'build', 'notrial']);
/** exit code of deploy.sh --waf-auto when another deploy.sh runs: nothing was tried */
export const EXIT_BUSY = 75;
const VERSION = /^[A-Za-z0-9._+-]{1,40}$/;

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const validHour = (h) => Number.isInteger(h) && h >= 0 && h <= 23;

/** saved setting → { enabled, hour }; missing = the default, damaged = off (never a restart nobody asked for) */
export function wafConf(j, exists = j !== null) {
  if (!exists) return { ...WAF_DEFAULT };
  return isObj(j) && typeof j.enabled === 'boolean' && validHour(j.hour) ? { enabled: j.enabled, hour: j.hour } : { enabled: false, hour: WAF_DEFAULT.hour };
}

/** setting from the dashboard, or null when it is not one */
export function checkWafConf(b) {
  return isObj(b) && typeof b.enabled === 'boolean' && validHour(b.hour) ? { enabled: b.enabled, hour: b.hour } : null;
}

/** data/agent/waf-update.json → { at, code, from, to } or null */
export function parseWafNote(j) {
  if (!isObj(j) || typeof j.at !== 'string' || !Number.isFinite(Date.parse(j.at)) || !WAF_CODES.includes(j.code)) return null;
  const ver = (v) => (typeof v === 'string' && v !== '-' && VERSION.test(v) ? v : null);
  return { at: new Date(Date.parse(j.at)).toISOString(), code: j.code, from: ver(j.from), to: ver(j.to) };
}

/** Start it now? Once per night, from the chosen hour on, only while the last check knows a newer image. After a failure
 *  that may pass (PASSING) it tries again an hour later. `tried`: last start by this agent. */
export function wafDue({ conf, image, note = null, tried = 0 }, now) {
  if (!conf.enabled || image !== 'new') return false;
  const d = new Date(now);
  const since = (d.getHours() - conf.hour + 24) % 24;
  if (since >= WAF_WINDOW) return false;
  const start = d.setMinutes(0, 0, 0) - since * HOUR_MS;
  const noted = note ? Date.parse(note.at) : 0;
  const last = Math.max(noted <= now ? noted : 0, tried <= now ? tried : 0);
  if (last < start) return true;
  return PASSING.has(note?.code) && noted >= start && now - last >= HOUR_MS;
}
