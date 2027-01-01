// Installed packages of the operating system in a container (Alpine, Debian, Ubuntu), for the vulnerability check: part of
// GET /software (software.mjs). Read are /usr/lib/os-release and the list the package manager keeps, as plain files through
// Docker's archive API; nothing runs in the container. Reported is the source package with its version, because the
// databases of the distributions are kept by source package. Pure apart from the injected `docker` – test/os-packages.test.mjs.
//
// The files come from untrusted containers: size caps, only names and versions in the form of the package manager leave
// this module, and a list that is there but not usable is "unreadable", never "no packages".

/** dpkg's list of a full Debian image has some MB; apk's list also names every file */
export const MAX_LIST = 32 * 1024 * 1024;
export const MAX_RELEASE = 64 * 1024;
export const MAX_OS_PACKAGES = 3000;
/** files in the folder images without a package manager have instead of a list (distroless) */
const MAX_ENTRIES = 4000;

const NAME = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const DEB_VERSION = /^(?:\d{1,9}:)?\d[A-Za-z0-9.+~:-]{0,127}$/;
const APK_VERSION = /^\d[0-9A-Za-z._~-]{0,127}$/;
/** the kernel is the host's: a container only has its headers */
const KERNEL = /^linux(?:-(?:headers|libc-dev|signed.*|meta.*|hwe.*|lts|virt))?$/;
/** systems with a database of their own (lib/vulns-os.ts has the same list) */
const LISTS = {
  alpine: { files: ['/lib/apk/db/installed', '/usr/lib/apk/db/installed'], parse: parseApk },
  debian: { files: ['/var/lib/dpkg/status'], dir: '/var/lib/dpkg/status.d', parse: parseDpkg },
  ubuntu: { files: ['/var/lib/dpkg/status'], dir: '/var/lib/dpkg/status.d', parse: parseDpkg },
};

/** os-release → { id, version, name }; null when it names no system */
export function parseRelease(text) {
  const v = {};
  for (const line of text.split('\n').slice(0, 200)) {
    const m = /^(ID|VERSION_ID|NAME)=(?:"([^"\\]{0,100})"|'([^'\\]{0,100})'|([^\s"'\\]{0,100}))\s*$/.exec(line);
    if (m) v[m[1]] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  if (!/^[a-z0-9._-]{1,40}$/.test(v.ID ?? '')) return null;
  return { id: v.ID, version: /^[0-9A-Za-z._-]{1,40}$/.test(v.VERSION_ID ?? '') ? v.VERSION_ID : null, name: /^[A-Za-z0-9][A-Za-z0-9 ./()_-]{0,59}$/.test(v.NAME ?? '') ? v.NAME : v.ID };
}

const collect = () => {
  const out = new Map();
  let installed = 0;
  return {
    /** source null = a package that is none (apk add --virtual) */
    add(source, version, ok) {
      installed++;
      if (!ok || KERNEL.test(source) || out.size >= MAX_OS_PACKAGES) return;
      out.set(`${source} ${version}`, { name: source, version });
    },
    get installed() { return installed; },
    list: () => [...out.values()],
  };
};

/** apk's list: blocks with one letter per line (P name, V version, o source package) */
export function parseApk(text) {
  const c = collect();
  for (const block of text.split(/\n\n+/)) {
    const f = {};
    for (const line of block.split('\n')) {
      if (line[1] !== ':') continue;
      const k = line[0];
      if (k === 'F') break; // from here on files
      if (k === 'P' || k === 'V' || k === 'o') f[k] ??= line.slice(2).trim();
    }
    if (f.P === undefined) continue;
    if (f.P.startsWith('.')) continue; // "apk add --virtual .build-deps": a name for a group, no package
    const source = f.o || f.P;
    c.add(source, f.V, NAME.test(source) && APK_VERSION.test(f.V ?? ''));
  }
  return { packages: c.list(), installed: c.installed };
}

/** dpkg's list: paragraphs; "Source: openssl (3.0.1-1)" names source and version when they differ from the package's.
 *  A paragraph of status.d has no Status: what is there is installed. */
export function parseDpkg(text) {
  const c = collect();
  for (const block of text.split(/\n[ \t]*\n/)) {
    const f = {};
    for (const line of block.split('\n')) {
      if (line.length > 1000) continue; // none of these fields is that long, and the pattern would take its time
      const m = /^(Package|Status|Source|Version): *(.*?)\s*$/.exec(line);
      if (m) f[m[1]] ??= m[2];
    }
    if (f.Package === undefined) continue;
    // "deinstall ok config-files": removed, only its settings are left
    if (f.Status !== undefined && !/^\S+ \S+ (?:installed|unpacked|half-configured|triggers-awaited|triggers-pending)$/.test(f.Status)) continue;
    const s = /^(\S+)(?: \((\S+)\))?$/.exec(f.Source ?? '');
    const source = s?.[1] ?? f.Package, version = s?.[2] ?? f.Version;
    c.add(source, version, NAME.test(source) && DEB_VERSION.test(version ?? ''));
  }
  return { packages: c.list(), installed: c.installed };
}

/** the plain files directly in the folder a tar answer holds, joined as paragraphs; links and anything deeper are left out */
export function paragraphsFromTar(buf, files) {
  const out = [];
  let n = 0;
  for (const { name, data } of files(buf, MAX_ENTRIES)) {
    if (++n > MAX_ENTRIES) break;
    if (!/^\.?\/?status\.d\/[^/]+$/.test(name) || name.endsWith('.md5sums') || !data) continue;
    out.push(data.toString('utf8').trim());
  }
  return out.join('\n\n');
}

const noAnswer = (e) => e?.code === 'timeout' || e?.code === 'docker';

/**
 * The system in one container: { id, version, name, state, packages }. state: ok · unsupported (a system without a
 * database here) · unreadable (its list is missing or not usable). null = no system at all (an image with nothing but the
 * program). `read(path, max)` gives a plain file or null, `readDir(path, max)` a tar of a folder or null; both throw with
 * `code` for everything else. No answer (timeout, docker) is thrown on: then nothing is known, not "no system".
 */
export async function readOs({ read, readDir, files }) {
  let rel = null;
  for (const f of ['/usr/lib/os-release', '/etc/os-release']) {
    let b;
    try { b = await read(f, MAX_RELEASE); } catch (e) {
      if (noAnswer(e)) throw e;
      continue; // a link: the other path has the file
    }
    if (b && (rel = parseRelease(b.toString('utf8')))) break;
  }
  if (!rel) return null;
  const how = Object.hasOwn(LISTS, rel.id) ? LISTS[rel.id] : null;
  if (!how) return { ...rel, state: 'unsupported', packages: [] };
  const bad = { ...rel, state: 'unreadable', packages: [] };
  let text = null;
  try {
    for (const f of how.files) { const b = await read(f, MAX_LIST); if (b?.length) { text = b.toString('utf8'); break; } }
    if (text === null && how.dir) { const b = await readDir(how.dir, MAX_LIST); if (b) text = paragraphsFromTar(b, files); }
  } catch (e) { if (noAnswer(e)) throw e; return bad; }
  const r = text === null ? null : how.parse(text);
  // a list in which nothing can be read is no system without packages
  return r?.packages.length ? { ...rel, state: 'ok', packages: r.packages } : bad;
}
