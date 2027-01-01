// Packages of the operating system in a container (os-packages.mjs): the lists of apk and dpkg, folders of distroless
// images, and what a hostile container could put there. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MAX_LIST, MAX_OS_PACKAGES, paragraphsFromTar, parseApk, parseDpkg, parseRelease, readOs } from '../os-packages.mjs';
import { filesFromTar, readSoftware, softwareReport } from '../software.mjs';

function entry(name, content, type = '0', size) {
  const data = Buffer.from(content), h = Buffer.alloc(512);
  h.write(name, 0, 100, 'latin1'); h.write('0000644\0', 100); h.write(`${(size ?? data.length).toString(8).padStart(11, '0')}\0`, 124);
  h.write('        ', 148); h.write(type, 156); h.write('ustar\x0000', 257, 'latin1');
  h.write(`${[...h].reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
  return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}
const tar = (...e) => Buffer.concat([...e, Buffer.alloc(1024)]);
const DEB = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n';
const STATUS = `Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.17-1~deb12u2
Description: text
 Version: 9.9 in the description is no field
 .

Package: login
Status: install ok installed
Source: shadow (1:4.13+dfsg1-1)
Version: 1:4.13+dfsg1-1+b1

Package: gone
Status: deinstall ok config-files
Version: 1.0

Package: linux-libc-dev
Status: install ok installed
Source: linux
Version: 6.1.1-1

Package: libssl-dev
Status: install ok installed
Source: openssl
Version: 3.0.17-1~deb12u2
`;
const names = (r) => r.packages.map((p) => `${p.name} ${p.version}`);

test('os-release: id, version and name; anything else is no system', () => {
  assert.deepEqual(parseRelease(DEB), { id: 'debian', version: '12', name: 'Debian GNU/Linux' });
  assert.deepEqual(parseRelease("ID=alpine\nVERSION_ID=3.23.8\nNAME='Alpine Linux'\n"), { id: 'alpine', version: '3.23.8', name: 'Alpine Linux' });
  assert.deepEqual(parseRelease('ID=debian\nNAME="<script>"\n'), { id: 'debian', version: null, name: 'debian' });
  for (const s of ['', 'NAME=x', 'ID="$(id)"', 'ID=../x', 'ID=Ä']) assert.equal(parseRelease(s), null, s);
});

test('dpkg: source packages once, only what is installed, no kernel', () => {
  assert.deepEqual(names(parseDpkg(STATUS)), ['openssl 3.0.17-1~deb12u2', 'shadow 1:4.13+dfsg1-1']);
  assert.deepEqual(names(parseDpkg('Package: a\nVersion: 1.0; rm\n\nPackage: ../b\nVersion: 1.0\n\nPackage: c\nSource: $(x)\nVersion: 1\n\nVersion: 2\n')), []);
});

test('apk: the source package (origin), groups and files left out', () => {
  const r = parseApk('C:Q1x\nP:libcrypto3\nV:3.5.4-r0\no:openssl\nF:lib\nR:P:x\nV:9\n\nP:libssl3\nV:3.5.4-r0\no:openssl\n\nP:.build-deps\nV:20260101.1\n\nP:busybox\nV:1.37.0-r30\n\nP:bad name\nV:1\n\n');
  assert.deepEqual(names(r), ['openssl 3.5.4-r0', 'busybox 1.37.0-r30']);
  assert.equal(names(parseApk('P:linux-headers\nV:6.16-r0\n\nP:linux-pam\nV:1.7.1-r2\n')).join(), 'linux-pam 1.7.1-r2', 'the kernel is the host’s, PAM is not the kernel');
});

test('hostile lists take no time', () => {
  const t = performance.now(), mb = 4 * 1024 * 1024;
  for (const s of [`Package: a\nVersion: ${' '.repeat(mb)}x\n`, '\n '.repeat(mb / 2), `Package: ${'('.repeat(mb)}`, 'Package: a\n\n'.repeat(mb / 12)]) { parseDpkg(s); parseApk(s.replaceAll('Package: ', 'P:')); parseRelease(s); }
  assert.ok(performance.now() - t < 8000, String(performance.now() - t));
});

test('no endless list', () => {
  const r = parseDpkg(Array.from({ length: MAX_OS_PACKAGES + 50 }, (_, i) => `Package: p${i}\nVersion: 1.0\n`).join('\n'));
  assert.equal(r.packages.length, MAX_OS_PACKAGES);
});

test('a folder as tar: plain files only, broken archives refused', () => {
  const t = tar(entry('status.d/', '', '5'), entry('status.d/libc6', 'Package: libc6\nVersion: 2.36-9\nSource: glibc\n'), entry('status.d/libc6.md5sums', 'x'),
    entry('status.d/link', '', '2'), entry('status.d/a/b', 'Package: deep\nVersion: 1\n'), entry('PaxHeaders', '20 path=status.d/zzz\n', 'x'), entry('status.d/renamed', 'Package: renamed\nVersion: 1\n'),
    entry('status.d/tz', 'Package: tzdata\nVersion: 2025b-0\n'));
  assert.deepEqual(names(parseDpkg(paragraphsFromTar(t, filesFromTar))), ['glibc 2.36-9', 'tzdata 2025b-0']);
  for (const b of [entry('status.d/x', 'y', '0', 9999), Buffer.alloc(100), entry('status.d/x', 'y')]) assert.throws(() => paragraphsFromTar(b, filesFromTar));
  const loop = tar(...Array.from({ length: 5000 }, () => entry('status.d/x', '')));
  assert.throws(() => paragraphsFromTar(loop, filesFromTar), (e) => e.code === 'too_large');
});

const reader = (files, dirs = {}) => ({ files: filesFromTar, readDir: async (p) => dirs[p] ?? null,
  read: async (p, max) => { assert.ok(max <= MAX_LIST); const f = files[p]; if (f instanceof Error) throw f; return f === undefined ? null : Buffer.from(f); } });
const err = (code) => Object.assign(new Error(code), { code });

test('readOs: list, folder, systems that cannot be compared, no answer', async () => {
  const rel = '/usr/lib/os-release', list = '/var/lib/dpkg/status';
  assert.deepEqual(await readOs(reader({ [rel]: DEB, [list]: STATUS })).then((o) => [o.state, o.version, o.packages.length]), ['ok', '12', 2]);
  // /etc/os-release is used when the other one is missing or a link
  assert.equal((await readOs(reader({ [rel]: err('link'), '/etc/os-release': DEB, [list]: STATUS }))).state, 'ok');
  const folder = { '/var/lib/dpkg/status.d': tar(entry('status.d/libc6', 'Package: libc6\nVersion: 2.36-9\n')) };
  assert.equal((await readOs(reader({ [rel]: DEB }, folder))).packages.length, 1);
  assert.deepEqual(await readOs(reader({ [rel]: 'ID=fedora\nVERSION_ID=43\nNAME="Fedora Linux"\n' })), { id: 'fedora', version: '43', name: 'Fedora Linux', state: 'unsupported', packages: [] });
  assert.equal(await readOs(reader({})), null, 'an image with nothing but the program');
  // never "no packages" when the list is missing, a link or unusable
  for (const f of [{}, { [list]: err('link') }, { [list]: err('too_large') }, { [list]: 'garbage' }, { [list]: '' }]) assert.equal((await readOs(reader({ [rel]: DEB, ...f }))).state, 'unreadable', JSON.stringify(f));
  for (const code of ['timeout', 'docker']) for (const p of [rel, list]) await assert.rejects(readOs(reader({ [rel]: DEB, [p]: err(code) })), (e) => e.code === code);
  assert.equal((await readOs(reader({ [rel]: 'ID=constructor\n' }))).state, 'unsupported');
});

test('an app that is no Node app has its system; without an answer `os` is missing', async () => {
  const id = 'a'.repeat(64);
  const docker = (files) => async (_m, url, _b, o = {}) => {
    if (!o.raw) return { Id: id };
    const p = decodeURIComponent(url.split('path=')[1]);
    if (files[p] instanceof Error) throw files[p];
    if (files[p] === undefined) throw Object.assign(new Error('no'), { status: 404 });
    return tar(entry(p.split('/').pop(), files[p]));
  };
  const c = { Id: id, Name: '/web', Config: { WorkingDir: '/var/www', Env: [], Cmd: ['apache2'] } };
  const good = { '/usr/lib/os-release': DEB, '/var/lib/dpkg/status': STATUS };
  const r = await readSoftware(docker(good), c);
  assert.deepEqual([r.status, r.reason, r.os.state, r.os.packages.length], ['unknown', 'not_node', 'ok', 2]);
  const none = await readSoftware(docker({ ...good, '/var/lib/dpkg/status': Object.assign(new Error('x'), { status: 500 }) }), c);
  assert.equal('os' in none, false);
  let r2seen = 0;
  const replaced = { ...c }, calls = docker({});
  const r2 = await readSoftware(async (m, url, b, o = {}) => (o.raw ? calls(m, url, b, o) : { Id: id, State: { Running: r2seen++ < 1 } }), replaced);
  assert.equal('os' in r2, false, 'replaced while it was read');
  const rep = await softwareReport({ docker: docker(good), sites: [], nginx: 'n', self: null });
  assert.deepEqual(rep.apps, []);
});
