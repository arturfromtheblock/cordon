// Rules for names, versions and sources of npm packages, shared by software.mjs (what a container holds) and lockfile.mjs.
// Pure – tested in test/software.test.mjs.

const NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$/;
const VERSION = /^(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

/** a package name as npm allows it (also old names with capitals); as a path it can never leave node_modules */
export const nameOk = (v) => typeof v === 'string' && v.length <= 214 && NAME.test(v) && !/^(?:node_modules|favicon\.ico)$/i.test(v);
export const versionOk = (v) => typeof v === 'string' && v.length <= 80 && VERSION.test(v);
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export const PUBLIC_REGISTRY = /^https?:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)(?:\/|$)/;

/** package.json text → { name, version, private, deps: [[name, spec]] }; null when it is not a JSON object */
export function parsePackage(buf) {
  let j;
  try { j = JSON.parse(buf.toString('utf8')); } catch { return null; }
  if (!isObj(j)) return null;
  const own = (k) => (Object.hasOwn(j, k) ? j[k] : undefined);
  const deps = new Map();
  for (const k of ['dependencies', 'optionalDependencies']) {
    const v = own(k);
    if (isObj(v)) for (const [n, spec] of Object.entries(v)) deps.set(n, typeof spec === 'string' ? spec : '');
  }
  // "private", or published to another registry or to a closed circle: its name is nobody else's business
  const pub = isObj(own('publishConfig')) ? own('publishConfig') : {};
  const registry = Object.entries(pub).find(([k]) => k === 'registry' || k.endsWith(':registry'))?.[1];
  const hidden = own('private') === true || pub.access === 'restricted' || (registry !== undefined && !PUBLIC_REGISTRY.test(String(registry)));
  return { name: nameOk(own('name')) ? own('name') : null, version: versionOk(own('version')) ? own('version') : null, private: hidden, deps: [...deps] };
}

/** an exact version as written in package.json ("1.2.3", "=1.2.3", "v1.2.3"), else null */
export function exactVersion(spec) {
  const v = String(spec).trim().replace(/^[=v]+\s*/, '');
  return versionOk(v) ? v : null;
}
/** Does a spec name something in the npm registry? Only then the package may be named to the outside: a version, a range, a
 *  tag, "npm:…" or pnpm's "catalog:…". Paths, addresses, Git and workspaces all have a slash, a backslash, "@" or ":". */
export const fromNpm = (spec) => /^\s*(?:npm:|catalog:|[^/\\@:]*$)/.test(spec);
