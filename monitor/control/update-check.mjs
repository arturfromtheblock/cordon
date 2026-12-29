// Regular check for new versions and images (Settings › System): the setting in data/agent/update-check.json. A new
// installation starts with it off (setup.sh writes the file), without the file it is on as in earlier versions. "Check now"
// works either way. Pure – monitor/control/test/update-check.test.mjs.

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

/** saved setting → { enabled }; missing = on, damaged = off (no connection to the outside nobody asked for) */
export function autoCheckConf(j, exists = j !== null) {
  if (!exists) return { enabled: true };
  return { enabled: isObj(j) && j.enabled === true };
}

/** request body → { enabled } or null */
export const checkAutoCheck = (b) => (isObj(b) && typeof b.enabled === 'boolean' ? { enabled: b.enabled } : null);

/** the nightly firewall update only knows from this check that there is something new, so it needs it as well */
export const autoCheckRuns = (check, waf) => check.enabled || waf.enabled;
