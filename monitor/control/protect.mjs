// Attack protection (Bans → Attack protection): the attack mode (browser check for everybody, tighter limits and timeouts on
// every site) and the early drop of banned addresses (container "cordon-drop", nginx/scripts/drop.py). Pure – server.mjs
// stores and applies the setting, sites.mjs renders the attack mode into the site files. The dashboard checks the same rules
// in monitor/app/lib/protect.ts; the shared cases are in monitor/app/test/fixtures/protect-cases.json. Everything is off
// until somebody switches it on.
export const DROP_MODES = ['off', 'attack', 'always'];
/** requests per minute (all sites) that count as an attack */
export const RATE_MIN = 300, RATE_MAX = 600000, RATE_DEFAULT = 3000;
export const MAX_SKIP = 50;
/** attack mode for a time: minutes; the automatic one runs AUTO_MIN and is renewed while the attack lasts */
export const MINUTES_MIN = 5, MINUTES_MAX = 1440, AUTO_MIN = 15;
/** switched off by hand: the automatic does not come back before this */
export const PAUSE_MIN = 30;

const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
export const protectErr = (message) => Object.assign(new Error(message), { status: 422, protect: true });

/** the whole setting → clean copy; throws protectErr (status 422). Every key is needed. */
export function checkProtect(raw) {
  if (!isObj(raw)) throw protectErr('Settings missing');
  if (typeof raw.auto !== 'boolean' || !DROP_MODES.includes(raw.drop)) throw protectErr('Invalid setting');
  if (!Number.isInteger(raw.perMinute) || raw.perMinute < RATE_MIN || raw.perMinute > RATE_MAX) throw protectErr(`Requests per minute: ${RATE_MIN}–${RATE_MAX}`);
  if (!Array.isArray(raw.skipSites) || raw.skipSites.length > MAX_SKIP || raw.skipSites.some((s) => typeof s !== 'string' || !SITE_ID.test(s))) throw protectErr('Invalid list of sites');
  return { auto: raw.auto, perMinute: raw.perMinute, skipSites: [...new Set(raw.skipSites)].sort(), drop: raw.drop };
}
/** minutes of an attack mode switched on: null = until it is switched off */
export function checkMinutes(v) {
  if (v === null) return null;
  if (!Number.isInteger(v) || v < MINUTES_MIN || v > MINUTES_MAX) throw protectErr(`Duration: ${MINUTES_MIN}–${MINUTES_MAX} minutes`);
  return v;
}

export const defaultProtect = () => ({ auto: false, perMinute: RATE_DEFAULT, skipSites: [], drop: 'off', attack: null, pausedUntil: null, updated: null, updatedBy: null });

const iso = (v) => (typeof v === 'string' && ISO_RE.test(v) && !Number.isNaN(Date.parse(v)) ? v : null);
/** protect.json → the setting with its state; an invalid setting throws, an invalid state counts as "no attack mode" */
export function storedProtect(raw) {
  const set = checkProtect(raw);
  const a = isObj(raw.attack) && iso(raw.attack.since) && (raw.attack.until === null || iso(raw.attack.until))
    ? { since: raw.attack.since, until: raw.attack.until, auto: raw.attack.auto === true, by: typeof raw.attack.by === 'string' ? raw.attack.by.slice(0, 200) : null } : null;
  return { ...set, attack: a, pausedUntil: iso(raw.pausedUntil), updated: iso(raw.updated), updatedBy: typeof raw.updatedBy === 'string' ? raw.updatedBy.slice(0, 200) : null };
}

export const attackOn = (p, now) => !!p?.attack && (p.attack.until === null || now < Date.parse(p.attack.until));

const at = (ms) => new Date(ms).toISOString();
/** attack mode on. An automatic call never shortens or takes over one switched on by hand, and does nothing while paused;
 *  the same object comes back when nothing changes. */
export function startAttack(p, { minutes, auto = false, by = null }, now) {
  const on = attackOn(p, now);
  if (auto && (!p.auto || (on && !p.attack.auto) || (!on && p.pausedUntil && now < Date.parse(p.pausedUntil)))) return p;
  const until = minutes === null ? null : at(now + minutes * 60000);
  return { ...p, pausedUntil: null, attack: { since: on ? p.attack.since : at(now), until, auto, by } };
}
/** attack mode off, by hand: the automatic waits, so it does not switch it on again at once */
export const stopAttack = (p, now) => ({ ...p, attack: null, pausedUntil: p.auto ? at(now + PAUSE_MIN * 60000) : null });

/** Are banned addresses to be dropped early now? A site with a webhook path that is open to every address (also banned ones)
 *  would lose those deliveries: there "always" acts like "during an attack". */
export const openHooks = (sites) => (sites ?? []).some((s) => s.enabled && (s.special ?? []).some((x) => x.kind === 'webhook' && x.open));
export function dropNow(p, sites, now) {
  if (p.drop === 'off') return false;
  return attackOn(p, now) || (p.drop === 'always' && !openHooks(sites));
}
/** addresses never dropped: those nginx has to reach itself (targets given as an address, its name servers) and the networks of
 *  a protection service in front – every visitor comes from there, also the ones with many connections */
export function keepList(sites, dns, front = []) {
  const ip4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
  const ups = (sites ?? []).map((s) => String(s.upstream ?? '').replace(/:\d+$/, '')).filter((h) => ip4.test(h));
  return [...new Set([...front, ...ups, ...(Array.isArray(dns) ? dns : []).filter((d) => typeof d === 'string' && /^[0-9A-Fa-f:.]{3,45}$/.test(d))])].sort();
}

// ── the container that drops ───────────────────────────────────────────────────────────────────────────────────────
export const DROP_CONTAINER = 'cordon-drop';
const DROP_BINDS = ['/opt/cordon', '/etc/nginx/blocklist', '/etc/nginx/control'];
const IMAGE_RE = /^[a-z0-9][a-z0-9._/:@-]{0,300}$/;
/** what Docker is asked to create, from the containers of nginx and Fail2Ban as they are; null when something is missing.
 *  Lives in the network of nginx (its routes are the ones that count), reads the same folders, may change routes and nothing
 *  else. The label names what it was made for: another nginx container, a restart of it or a new version needs a new one. */
export function dropSpec(nginx, f2b, version) {
  const mounts = Array.isArray(nginx?.Mounts) ? nginx.Mounts : [];
  const src = DROP_BINDS.map((d) => mounts.find((m) => m?.Destination === d)?.Source);
  const image = f2b?.Config?.Image;
  if (!nginx?.State?.Running || !/^[0-9a-f]{12,64}$/.test(nginx.Id ?? '') || typeof image !== 'string' || !IMAGE_RE.test(image)) return null;
  if (src.some((s) => typeof s !== 'string' || !/^\/[^:\0\n]+$/.test(s))) return null;
  return {
    Image: image, Entrypoint: ['python3', '-I', '/opt/cordon/drop.py'], Cmd: [], User: '0', Healthcheck: { Test: ['NONE'] },
    Labels: { 'cordon.role': 'drop', 'cordon.for': `${nginx.Id}@${nginx.State.StartedAt ?? ''}@${version}@${image}` },
    HostConfig: {
      NetworkMode: `container:${nginx.Id}`, Binds: DROP_BINDS.map((d, i) => `${src[i]}:${d}:ro`),
      CapDrop: ['ALL'], CapAdd: ['NET_ADMIN'], SecurityOpt: ['no-new-privileges:true'], ReadonlyRootfs: true,
      Memory: 512 * 1024 * 1024, PidsLimit: 20, RestartPolicy: { Name: 'no' },
      LogConfig: { Type: 'json-file', Config: { 'max-size': '1m', 'max-file': '2' } },
    },
  };
}
/** the last state the container logged: "state: 120 networks, 3 busy addresses, 0 refused" */
export function dropFigures(text) {
  const all = [...String(text ?? '').matchAll(/state: (\d{1,7}) networks, (\d{1,7}) busy addresses, (\d{1,7}) refused/g)];
  const m = all.at(-1);
  return m ? { networks: +m[1], busy: +m[2], refused: +m[3] } : null;
}
