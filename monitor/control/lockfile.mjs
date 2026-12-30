// Lockfiles of Node.js apps: package-lock.json (npm, all versions), pnpm-lock.yaml (5, 6, 9) and yarn.lock (1 and later).
// They name the exact version of every package, also of those a build has bundled so that their folder is gone. Used for
// the file in an app's container (software.mjs) and for one uploaded for a site (POST /software/lock).
//
// The files are untrusted. They are only read as data: no YAML library, no recursion, sizes and counts capped; only names
// and versions that pass the same checks as in software.mjs leave this module. Packages that visibly do not come from the
// public npm registry are counted, never named. Pure – test/lockfile.test.mjs.
import { exactVersion, fromNpm, nameOk, parsePackage, PUBLIC_REGISTRY, versionOk } from './package-rules.mjs';

/** in this order: the first one found counts */
export const LOCK_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock'];
export const MAX_LOCK = 8 * 1024 * 1024;
/** a very large app has some two thousand; more is refused rather than cut off without a word */
export const MAX_INDIRECT = 5000;
const MAX_DIRECT = 1000;
/** length of a path in the npm tree (real ones stay far below) and steps up through it in one file: a file made to be slow ends here */
const MAX_PATH = 4000;
const MAX_STEPS = 400_000;

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const own = (o, k) => (isObj(o) && Object.hasOwn(o, k) ? o[k] : undefined);
const fail = (code) => Object.assign(new Error(`lockfile: ${code}`), { code });
const entriesOf = (o) => (isObj(o) ? Object.entries(o) : []);
const text = (v) => (typeof v === 'string' ? v : '');

// Every format becomes the same graph:
//   direct(pkg) → [[folder name, spec]]; start(dep, spec) and next(node) → nodes
//   node: { key, name, version, hidden, foreign } – hidden: not from the public registry; foreign: not for Linux

// ── npm ──
/** version 1 has a tree instead of the flat list; written as the flat list here */
function flatten(tree) {
  const out = Object.create(null);
  const todo = [['', tree]];
  while (todo.length) {
    const [at, deps] = todo.pop();
    for (const [name, e] of entriesOf(deps)) {
      if (!isObj(e)) continue;
      const key = `${at}node_modules/${name}`;
      if (key.length > MAX_PATH) throw fail('malformed');
      const alias = /^npm:(.+)@([^@]+)$/.exec(text(e.version));
      out[key] = { version: alias ? alias[2] : e.version, resolved: versionOk(e.version) || alias ? e.resolved : text(e.version) || 'unknown', dependencies: e.requires, ...(alias ? { name: alias[1] } : {}) };
      if (isObj(e.dependencies)) todo.push([`${key}/`, e.dependencies]);
    }
  }
  return out;
}
const forLinux = (os) => !Array.isArray(os) || !os.length || (os.some((x) => text(x)[0] !== '!') ? os.includes('linux') : !os.includes('!linux'));

function npmGraph(j, pkg) {
  if (!isObj(j)) throw fail('malformed');
  const v1 = !isObj(j.packages);
  if (v1 && !isObj(j.dependencies)) throw fail(own(j, 'lockfileVersion') === undefined ? 'malformed' : 'empty');
  const list = v1 ? flatten(j.dependencies) : j.packages;
  const root = own(list, '');
  // in a monorepo the app is one of the workspaces: found by its name
  let base = '';
  if (pkg?.name && own(root, 'name') !== pkg.name) {
    const at = Object.keys(list).find((k) => k && !/(?:^|\/)node_modules\//.test(k) && own(list[k], 'name') === pkg.name);
    if (at) base = `${at}/`;
  }
  const node = (key) => {
    const e = own(list, key);
    if (!isObj(e)) return null;
    const folder = key.slice(key.lastIndexOf('node_modules/') + 13);
    return { key, name: typeof e.name === 'string' ? e.name : folder, version: e.version, foreign: !forLinux(e.os),
      hidden: e.link === true || (typeof e.resolved === 'string' && !PUBLIC_REGISTRY.test(e.resolved)) };
  };
  /** as Node.js looks for it: in the folder itself, then in every one above */
  let steps = 0;
  const find = (from, dep) => {
    if (from.length > MAX_PATH) throw fail('malformed');
    for (let at = from; ; ) {
      if (++steps > MAX_STEPS) throw fail('tooLarge');
      const n = node(`${at}node_modules/${dep}`);
      if (n) return n;
      if (!at) return null;
      const up = at.lastIndexOf('node_modules/', at.length - 2);
      at = up < 0 ? '' : at.slice(0, up);
    }
  };
  const deps = (e) => [...entriesOf(own(e, 'dependencies')), ...entriesOf(own(e, 'optionalDependencies'))];
  return {
    direct: () => { if (pkg) return pkg.deps; if (!isObj(root)) throw fail('needsPackage'); return deps(root).map(([n, s]) => [n, text(s)]); },
    start: (dep) => find(base, dep),
    next: (n) => { const e = list[n.key]; return [...deps(e), ...entriesOf(own(e, 'peerDependencies'))].map(([d]) => find(`${n.key}/`, d)); },
  };
}

// ── the part of YAML that pnpm and Yarn write ──
/** nested Maps of the lines "key: value"; lists and texts over several lines are left out */
export function parseYaml(src) {
  const root = new Map();
  const stack = [{ indent: -1, map: root }];
  let skip = -1; // everything deeper than this belongs to a value that was already read
  for (const raw of src.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    let indent = 0;
    while (line[indent] === ' ') indent++;
    if (indent === line.length || line[indent] === '#') continue;
    if (skip >= 0) { if (indent > skip) continue; skip = -1; }
    let key, at;
    const q = line[indent];
    if (q === '?' && line[indent + 1] === ' ') throw fail('unsupported'); // a key over 1024 characters gets its own form
    if (q === "'" || q === '"') {
      at = line.indexOf(q, indent + 1);
      if (at < 0) continue;
      key = line.slice(indent + 1, at++);
      if (line[at] !== ':') continue;
    } else {
      at = line.indexOf(': ', indent);
      if (at < 0) { if (!line.trimEnd().endsWith(':')) continue; at = line.trimEnd().length - 1; }
      key = line.slice(indent, at);
      if (q === '-') continue;
    }
    while (stack.at(-1).indent >= indent) stack.pop();
    if (stack.length > 12) throw fail('malformed');
    const value = line.slice(at + 1).trim();
    if (value) {
      stack.at(-1).map.set(key, value.replace(/^(['"])(.*)\1$/, '$2'));
      skip = indent;
    } else {
      const map = new Map();
      stack.at(-1).map.set(key, map);
      stack.push({ indent, map });
    }
  }
  return root;
}
const mapOf = (m, k) => { const v = m instanceof Map ? m.get(k) : null; return v instanceof Map ? v : new Map(); };
const both = (m) => [...mapOf(m, 'dependencies'), ...mapOf(m, 'optionalDependencies')];

// ── pnpm ──
/** "/@a/b@1.0.0(react@19.0.0)", "/@a/b/1.0.0_react@19.0.0", "@a/b@1.0.0" → name and version */
function pnpmKey(s) {
  const m = /^\/?((?:@[^/@()]+\/)?[^/@()]+)[@/]([^/@()_]+)(?:[_(].*)?$/.exec(s);
  return m && nameOk(m[1]) && versionOk(m[2]) ? { name: m[1], version: m[2] } : null;
}
function pnpmGraph(src, pkg) {
  const y = parseYaml(src);
  if (typeof y.get('lockfileVersion') !== 'string') throw fail('malformed');
  if (!/^[5-9](?:\.\d+)?$/.test(y.get('lockfileVersion'))) throw fail('unsupported');
  const packages = mapOf(y, 'packages');
  const snapshots = y.get('snapshots') instanceof Map ? y.get('snapshots') : packages;
  const importers = y.get('importers') instanceof Map ? y.get('importers') : new Map([['.', y]]);
  let at = importers.get('.');
  if (pkg) {
    const all = (m) => { const has = new Set(both(m).map(([k]) => k)); return pkg.deps.every(([d]) => has.has(d)); };
    if (!all(at)) at = [...importers.values()].find(all) ?? at;
  } else if (!both(at).length && importers.size > 1) throw fail('needsPackage');
  const refs = new Map(both(at).map(([d, v]) => [d, v instanceof Map ? text(v.get('version')) : text(v)]));
  const node = (dep, ref) => {
    const plain = ref.replace(/[_(].*$/, '');
    const id = versionOk(plain) ? { name: dep, version: plain } : pnpmKey(ref);
    if (!id) return { key: `${dep}@${ref}`, name: dep, version: null, hidden: true, foreign: false };
    const key = (versionOk(plain) ? [`${dep}@${ref}`, `/${dep}@${ref}`, `/${dep}/${ref}`] : [ref]).find((k) => snapshots.has(k)) ?? `${id.name}@${id.version}`;
    const info = packages.get(key) ?? packages.get(`${id.name}@${id.version}`);
    const field = (k) => (info instanceof Map ? info.get(k) : undefined);
    const res = field('resolution');
    const tarball = res instanceof Map ? text(res.get('tarball')) : /(?:^|[{,\s])tarball:\s*['"]?([^,}\s'"]+)/.exec(text(res))?.[1] ?? '';
    const registry = field('registry');
    const os = /^\[(.*)\]$/.exec(text(field('os')))?.[1].split(',').map((x) => x.trim().replace(/^['"]|['"]$/g, ''));
    return { key, ...id, foreign: !forLinux(os), hidden: (tarball !== '' && !PUBLIC_REGISTRY.test(tarball)) || (typeof registry === 'string' && !PUBLIC_REGISTRY.test(registry)) };
  };
  return {
    direct: () => pkg?.deps ?? [...refs.keys()].map((d) => [d, '']),
    start: (dep) => (refs.has(dep) ? node(dep, refs.get(dep)) : null),
    next: (n) => both(snapshots.get(n.key)).map(([d, v]) => node(d, text(v))),
  };
}

// ── Yarn ──
/** yarn.lock version 1: like YAML, but without ":" between key and value and with lists of keys */
function yarn1(src) {
  const out = new Map();
  let entry = null, inDeps = false;
  for (const raw of src.split('\n')) {
    const line = raw.trimEnd();
    if (!line || line.startsWith('#')) continue;
    const indent = line.length - line.trimStart().length, body = line.slice(indent);
    if (!indent) {
      entry = null; inDeps = false;
      if (!body.endsWith(':')) continue;
      entry = { version: '', resolved: '', deps: [] };
      for (const k of body.slice(0, -1).split(', ')) out.set(k.replace(/^"|"$/g, ''), entry);
      continue;
    }
    if (!entry) continue;
    if (body.endsWith(':')) { inDeps = body === 'dependencies:' || body === 'optionalDependencies:'; continue; }
    const gap = body.indexOf(' ', body[0] === '"' ? body.indexOf('"', 1) : 0);
    if (gap < 0) continue;
    const key = body.slice(0, gap).replace(/^"|"$/g, ''), value = body.slice(gap + 1).replace(/^"|"$/g, '');
    if (indent > 2) { if (inDeps) entry.deps.push([key, value]); } else if (key === 'version' || key === 'resolved') entry[key] = value;
  }
  return out;
}
/** yarn.lock of Yarn 2 and later, in the same form */
function yarn2(src) {
  const out = new Map();
  for (const [keys, e] of parseYaml(src)) {
    if (!(e instanceof Map) || keys === '__metadata') continue;
    const resolution = text(e.get('resolution'));
    const m = /^(.+?)@npm:([^:]+)$/.exec(resolution);
    const entry = { version: text(e.get('version')), real: m?.[1], resolved: m ? '' : 'elsewhere', deps: both(e).map(([d, v]) => [d, text(v)]) };
    for (const k of keys.split(', ')) out.set(k, entry);
  }
  return out;
}
function yarnGraph(src, pkg) {
  if (!pkg) throw fail('needsPackage');
  const berry = /^__metadata:/m.test(src);
  if (!berry && !/^# yarn lockfile v1/m.test(src)) throw fail('malformed');
  const list = berry ? yarn2(src) : yarn1(src);
  const node = (dep, spec) => {
    const key = [`${dep}@${spec}`, `${dep}@npm:${spec}`].find((k) => list.has(k));
    if (!key) return null;
    const e = list.get(key);
    const alias = /^npm:((?:@[^/@]+\/)?[^/@]+)@/.exec(spec)?.[1];
    return { key, name: e.real ?? alias ?? dep, version: e.version, foreign: false, hidden: !!e.resolved && !PUBLIC_REGISTRY.test(e.resolved) };
  };
  return { direct: () => pkg.deps, start: node, next: (n) => list.get(n.key).deps.map(([d, s]) => node(d, s)) };
}

/**
 * What the lockfile says about the app `pkg` (parsePackage; null: only what the file itself says about it):
 *   direct    [{ dep, name, version }] – dep: the name in package.json, name: the package behind it
 *   indirect  [{ name, version, via }] – what these bring along, via: the direct one it was first reached through
 *   open      names of direct ones the file has no version for
 *   secret    names of all that are not from the public npm registry: for comparing only, never sent out
 * Development packages are not reached and so left out. Throws with `code`: tooLarge, malformed, unsupported, empty,
 * needsPackage.
 */
export function parseLock(file, content, pkg = null) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  if (buf.length > MAX_LOCK) throw fail('tooLarge');
  const src = buf.toString('utf8').replace(/^\ufeff/, '');
  let g;
  if (file.endsWith('.json')) {
    let j;
    try { j = JSON.parse(src); } catch { throw fail('malformed'); }
    g = npmGraph(j, pkg);
  } else if (file === 'pnpm-lock.yaml') g = pnpmGraph(src, pkg);
  else if (file === 'yarn.lock') g = yarnGraph(src, pkg);
  else throw fail('unsupported');

  const direct = [], open = [], starts = [];
  const secret = new Set(); // hidden here means hidden everywhere in the file
  const deps = g.direct().filter(([d]) => nameOk(d));
  if (deps.length > MAX_DIRECT) throw fail('tooLarge');
  for (const [dep, spec] of deps) {
    const n = fromNpm(spec) ? g.start(dep, spec) : { hidden: true, name: dep };
    if (n?.hidden) { secret.add(n.name).add(dep); if (n.key) starts.push([dep, n]); continue; }
    if (!n || !nameOk(n.name) || !versionOk(n.version)) { open.push(dep); continue; }
    direct.push({ dep, name: n.name, version: n.version });
    starts.push([dep, n]);
  }
  const has = new Set(direct.map((p) => `${p.name}@${p.version}`));
  const indirect = new Map(), seen = new Set(starts.map(([, n]) => n.key));
  for (const [dep, first] of starts) {
    const todo = [first];
    while (todo.length) {
      for (const n of g.next(todo.pop())) {
        if (!n || n.foreign || seen.has(n.key)) continue;
        seen.add(n.key);
        todo.push(n);
        if (n.hidden) { secret.add(n.name); continue; }
        const id = `${n.name}@${n.version}`;
        if (!nameOk(n.name) || !versionOk(n.version) || has.has(id) || indirect.has(id)) continue;
        // a package that must not be named must not appear as the way to another one either
        indirect.set(id, { name: n.name, version: n.version, via: secret.has(dep) ? '' : dep });
        if (indirect.size > MAX_INDIRECT) throw fail('tooLarge');
      }
    }
  }
  return { direct: direct.filter((p) => !secret.has(p.name)), indirect: [...indirect.values()].filter((p) => !secret.has(p.name)), open, secret: [...secret].filter(nameOk) };
}

/** Do the versions `installed` [{ name, version }] agree with the file? One that differs or is missing: another state of the app. */
export const lockFits = (lock, installed) => installed.every((p) => lock.secret.includes(p.name) || lock.direct.some((l) => l.name === p.name && l.version === p.version));

/** what was uploaded for a site: one lockfile, one package.json or both. Same answer as parseLock, plus the file it is from */
export function parseUpload(files) {
  if (!Array.isArray(files) || !files.length || files.length > 2 || !files.every((f) => isObj(f) && typeof f.name === 'string' && typeof f.text === 'string')) throw fail('files');
  const lock = files.filter((f) => LOCK_FILES.includes(f.name)), pj = files.filter((f) => f.name === 'package.json');
  if (lock.length > 1 || pj.length > 1 || lock.length + pj.length !== files.length) throw fail('files');
  const pkg = pj.length ? parsePackage(Buffer.from(pj[0].text)) : null;
  if (pj.length && !pkg) throw fail('malformed');
  let r;
  if (lock.length) r = parseLock(lock[0].name, lock[0].text, pkg);
  else {
    // package.json alone: only versions written out exactly say what is installed
    const deps = pkg.deps.filter(([d]) => nameOk(d)), npm = deps.filter(([, s]) => fromNpm(s));
    const direct = npm.filter(([, s]) => exactVersion(s)).map(([dep, s]) => ({ dep, name: dep, version: exactVersion(s) }));
    r = { direct, indirect: [], open: npm.filter(([, s]) => !exactVersion(s)).map(([d]) => d), secret: deps.filter(([, s]) => !fromNpm(s)).map(([d]) => d) };
  }
  if (!r.direct.length) throw fail('empty');
  return { file: lock[0]?.name ?? 'package.json', ...r };
}
