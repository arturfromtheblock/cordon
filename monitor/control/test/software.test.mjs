// Installed software of the apps (software.mjs): reading package.json out of a container through Docker's archive API,
// with everything a hostile app could put there. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { appDirs, cached, fromNpm, lockAllows, MAX_LOCK, exactVersion, fileFromTar, findContainer, MAX_FILE, MAX_PACKAGES, MAX_TAR, nameOk, parsePackage, readContainer, softwareReport, versionOk } from '../software.mjs';

/** a tar archive with one entry, as the archive API answers */
function tar(name, content, { type = '0', size, link = '', pre = [] } = {}) {
  const data = Buffer.from(content);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, 'latin1');
  h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(`${(size ?? data.length).toString(8).padStart(11, '0')}\0`, 124);
  h.write('00000000000\0', 136); h.write('        ', 148); h.write(type, 156); h.write(link, 157, 100, 'latin1');
  h.write('ustar\x0000', 257, 'latin1');
  h.write(`${[...h].reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
  return Buffer.concat([...pre, h, data, Buffer.alloc((512 - (data.length % 512)) % 512 + 1024)]);
}
const pkg = (o) => tar('package.json', JSON.stringify(o));
const code = (c) => (e) => e.code === c;

test('fileFromTar gives the content of a plain file, also after an extended header', () => {
  assert.equal(fileFromTar(tar('package.json', '{"a":1}'), 'package.json').toString(), '{"a":1}');
  const pax = tar('PaxHeaders', '27 mtime=1700000000.123456\n', { type: 'x' }).subarray(0, 1024);
  assert.equal(fileFromTar(tar('package.json', 'x', { pre: [pax] }), 'package.json').toString(), 'x');
});

test('fileFromTar refuses links, folders, devices, big, cut off and broken archives', () => {
  const f = (b) => () => fileFromTar(b, 'package.json');
  assert.throws(f(tar('package.json', '', { type: '2', link: '/etc/shadow' })), code('link'));
  assert.throws(f(tar('package.json', '', { type: '1', link: 'x' })), code('link'));
  for (const type of ['5', '3', '4', '6', 'S', 'Z']) assert.throws(f(tar('package.json', '', { type })), code('not_file'), type);
  assert.throws(f(tar('package.json', 'x', { size: MAX_FILE + 1 })), code('too_large'));
  assert.throws(f(tar('package.json', 'x', { size: 4000 })), code('malformed'), 'shorter than it says');
  assert.throws(f(tar('other.json', 'x')), code('malformed'));
  assert.throws(f(Buffer.alloc(0)), code('malformed'));
  assert.throws(f(Buffer.alloc(2048)), code('malformed'));
  assert.throws(f(Buffer.from('not a tar at all'.repeat(100))), code('malformed'));
  const broken = tar('package.json', 'x'); broken[0] ^= 1;
  assert.throws(f(broken), code('malformed'), 'checksum');
  const base256 = tar('package.json', 'x'); base256[124] = 0x80;
  assert.throws(f(base256), code('malformed'));
  const sized = tar('PaxHeaders', '12 size=9999\n', { type: 'x' }).subarray(0, 1024);
  assert.throws(f(tar('package.json', 'x', { pre: [sized] })), code('malformed'));
  const ext = tar('PaxHeaders', '27 mtime=1700000000.123456\n', { type: 'x' }).subarray(0, 1024);
  assert.throws(f(tar('package.json', 'x', { pre: Array(50).fill(ext) })), code('malformed'), 'endless extended headers');
});

test('names and versions: npm rules, nothing that leaves the folder or a prototype', () => {
  for (const n of ['next', '@scope/pkg', 'lodash.merge', 'JSONStream', '7zip-bin', 'constructor']) assert.ok(nameOk(n), n);
  for (const n of ['__proto__', '..', '.', '../x', 'a/b', '@a/../b', '@a/b/c', '.bin', '_x', 'a b', 'a\n', 'ä', '', 'x'.repeat(215), 'node_modules', null, {}, ['next']]) assert.ok(!nameOk(n), JSON.stringify(n));
  for (const v of ['1.2.3', '16.0.0-canary.5', '1.0.0+build.1']) assert.ok(versionOk(v), v);
  for (const v of ['1.2', '01.2.3', '1.2.3\n', '^1.2.3', 'latest', '1.2.3 || 2', `1.0.0-${'a'.repeat(99)}`, 1, null]) assert.ok(!versionOk(v), String(v));
  assert.equal(exactVersion('=1.2.3'), '1.2.3');
  assert.equal(exactVersion('v1.2.3'), '1.2.3');
  assert.equal(exactVersion('^1.2.3'), null);
});

test('parsePackage takes only own string fields', () => {
  assert.equal(parsePackage(Buffer.from('[1]')), null);
  assert.equal(parsePackage(Buffer.from('{')), null);
  const p = parsePackage(Buffer.from('{"__proto__":{"version":"9.9.9"},"name":{"x":1},"dependencies":{"__proto__":"1.0.0","a":7,"b":"1.0.0"}}'));
  assert.equal(p.version, null);
  assert.equal(p.name, null);
  assert.deepEqual(p.deps, [['__proto__', '1.0.0'], ['a', ''], ['b', '1.0.0']]);
  assert.equal({}.version, undefined);
});

test('appDirs: working folder first, then the folder of the script and its parents', () => {
  assert.deepEqual(appDirs({ WorkingDir: '/app/', Cmd: ['node', 'server.js'] }), ['/app', '/']);
  assert.deepEqual(appDirs({ WorkingDir: '', Entrypoint: ['docker-entrypoint.sh'], Cmd: ['node', '/srv/app/dist/main.mjs'] }), ['/', '/srv/app/dist', '/srv/app', '/srv']);
  assert.deepEqual(appDirs({ WorkingDir: '/', Cmd: ['/bin/sh', '-c', 'cd /x && node /opt/a/index.js'] }), ['/', '/opt/a', '/opt']);
  assert.deepEqual(appDirs({ WorkingDir: 'relative', Cmd: 'node' }), ['/']);
});

const ID = (n) => String(n).padStart(64, 'a');
/** a fake `docker` call over { containers, files: { id: { path: Buffer | Error } } } */
function fake({ containers = [], files = {}, calls = [], strict = false }) {
  return async (method, url, _body, opts = {}) => {
    calls.push(url);
    assert.equal(method, 'GET', 'only reads');
    const notFound = Object.assign(new Error('no such container or file'), { status: 404 });
    if (url === '/containers/json') return containers.filter((c) => c.State !== 'x').map((c) => ({ Id: c.Id, NetworkSettings: c.NetworkSettings }));
    let m = /^\/containers\/([^/]+)\/json$/.exec(url);
    if (m) { const c = containers.find((x) => x.Id === m[1] || x.Name === `/${m[1]}`); if (!c && !strict && files[m[1]]) return { Id: m[1] }; if (!c && !strict && !containers.length) return { Id: m[1] }; if (!c) throw notFound; return c; }
    m = /^\/containers\/([^/]+)\/archive\?path=(.+)$/.exec(url);
    assert.ok(m, url);
    assert.ok(opts.raw && opts.maxBytes <= (/lock\.(?:json|yaml)$|shrinkwrap\.json$|yarn\.lock$/.test(url) ? MAX_LOCK + 8192 : MAX_TAR) && opts.timeout <= 10000 && opts.signal, 'capped and limited');
    const f = files[m[1]]?.[decodeURIComponent(m[2])];
    if (!f) throw notFound;
    if (f instanceof Error) throw f;
    if (typeof f === 'function') return f(opts);
    return f.subarray(0, opts.maxBytes);
  };
}
const box = (n, name, over = {}) => ({
  Id: ID(n), Name: `/${name}`, Config: { WorkingDir: '/app', Env: ['PATH=/bin', 'NODE_VERSION=22.14.0'], Cmd: ['node', 'server.js'], Hostname: `h${n}`, ...over.Config },
  NetworkSettings: { Networks: over.Networks ?? { cordon: { IPAddress: `172.18.0.${n}`, Aliases: [`${name}-svc`], DNSNames: [name] } } },
});

test('readContainer: installed versions of the direct dependencies and the Node version', async () => {
  const c = box(1, 'shop');
  const files = { [ID(1)]: {
    '/app/package.json': pkg({ name: 'shop', dependencies: { next: '^15.0.0', '@scope/a': '1.x', bundled: '2.0.1', ranged: '^3.0.0', alias: 'npm:real@1', local: 'file:../x', gh: 'me/thing', inner: '1.0.0', '../evil': '1.0.0', __proto__x: '1' }, devDependencies: { typescript: '5.0.0' } }),
    '/app/node_modules/next/package.json': pkg({ name: 'next', version: '15.0.3' }),
    '/app/node_modules/@scope/a/package.json': pkg({ name: '@scope/a', version: '1.4.0' }),
    '/app/node_modules/alias/package.json': pkg({ name: 'real', version: '1.0.9' }),
    '/app/node_modules/local/package.json': pkg({ name: 'local', version: '1.0.0' }),
    '/node_modules/inner/package.json': pkg({ name: 'inner', version: '1.0.0', private: true }),
  } };
  const calls = [];
  const r = await readContainer(fake({ files, calls }), c);
  assert.equal(r.status, 'ok');
  assert.equal(r.container, 'shop');
  assert.equal(r.node, '22.14.0');
  assert.deepEqual(r.packages, [{ name: 'next', version: '15.0.3' }, { name: '@scope/a', version: '1.4.0' }, { name: 'bundled', version: '2.0.1' }, { name: 'real', version: '1.0.9' }]);
  assert.deepEqual([r.skipped, r.excluded, r.partial], [3, 3, false]);
  assert.ok(!calls.some((u) => /typescript|evil|local|gh%2F/.test(u)), 'neither development nor foreign packages are read');
});

test('readContainer: a link, a flood or a broken file of one package only skips that package', async () => {
  const files = { [ID(1)]: {
    '/app/package.json': pkg({ dependencies: { good: '^1.0.0', link: '^1.0.0', flood: '^1.0.0', broken: '^1.0.0' } }),
    '/app/node_modules/good/package.json': pkg({ name: 'good', version: '1.0.0' }),
    '/app/node_modules/link/package.json': tar('package.json', '', { type: '2', link: '/etc/passwd' }),
    '/app/node_modules/flood/package.json': tar('package.json', 'x'.repeat(MAX_FILE + 10)),
    '/app/node_modules/broken/package.json': tar('package.json', '{"version":"1.0.0\\u0007"}'),
  } };
  const r = await readContainer(fake({ files }), box(1, 'a'));
  assert.deepEqual([r.status, r.packages, r.skipped], ['ok', [{ name: 'good', version: '1.0.0' }], 3]);
});

test('readContainer: anything that cannot be judged is unknown with a reason', async () => {
  const docker = (f) => fake({ files: { [ID(1)]: f } });
  const noNode = box(1, 'php', { Config: { Env: [], Cmd: ['apache2'] } });
  assert.equal((await readContainer(docker({}), noNode)).reason, 'not_node');
  assert.equal((await readContainer(docker({ '/app/package.json': pkg({ dependencies: { vite: '5.0.0' } }) }), noNode)).reason, 'not_node', 'build tools only');
  assert.equal((await readContainer(docker({ '/app/package.json': tar('package.json', '', { type: '2', link: 'x' }) }), box(1, 'a'))).reason, 'unreadable');
  assert.equal((await readContainer(docker({ '/app/package.json': tar('package.json', 'nope') }), box(1, 'a'))).reason, 'unreadable');
  assert.equal((await readContainer(docker({ '/app/package.json': new Error('socket hang up') }), box(1, 'a'))).reason, 'docker');
  // Docker gone after the first package: no half list
  const half = { '/app/package.json': pkg({ dependencies: { a: '1.0.0', b: '1.0.0' } }), '/app/node_modules/b/package.json': new Error('gone') };
  assert.deepEqual([(await readContainer(docker(half), box(1, 'a'))).reason, (await readContainer(docker(half), box(1, 'a'))).packages], ['docker', []]);
  const slow = { '/app/package.json': (o) => new Promise((_, no) => o.signal.addEventListener('abort', () => no(o.signal.reason))) };
  const keep = setTimeout(() => {}, 1000); // the limit's own timer does not keep the process alive
  assert.equal((await readContainer(docker(slow), box(1, 'a'), { ms: 30 })).reason, 'timeout');
  clearTimeout(keep);
});

test('readContainer: at most 200 packages; Node without a package.json is checked for Node alone', async () => {
  const deps = Object.fromEntries(Array.from({ length: 250 }, (_, i) => [`p${i}`, '1.0.0']));
  const r = await readContainer(fake({ files: { [ID(1)]: { '/app/package.json': pkg({ dependencies: deps }) } } }), box(1, 'a'));
  assert.equal(r.packages.length, MAX_PACKAGES);
  assert.equal(r.skipped, 50);
  const bare = await readContainer(fake({}), box(1, 'a'));
  assert.deepEqual([bare.status, bare.node, bare.packages, bare.partial], ['ok', '22.14.0', [], true]);
  const none = await readContainer(fake({ files: { [ID(1)]: { '/app/package.json': pkg({ name: 'x' }) } } }), box(1, 'a'));
  assert.equal(none.partial, false, 'an app without dependencies is complete');
  const lost = await readContainer(fake({ files: { [ID(1)]: { '/app/package.json': pkg({ dependencies: { a: '^1.0.0' } }) } } }), box(1, 'a'));
  assert.deepEqual([lost.partial, lost.skipped], [true, 1]);
});

test('bundled packages come from the lockfile in the image, with what the others bring along', async () => {
  const REG = 'https://registry.npmjs.org/x.tgz';
  const app = pkg({ dependencies: { next: '^16.0.0', zod: '^4.0.0', closed: '^1.0.0', mine: '^1.0.0', newer: '^1.0.0' } });
  const lock = { packages: { '': {}, 'node_modules/next': { version: '16.0.7', resolved: REG, dependencies: { ms: '2' } }, 'node_modules/ms': { version: '2.1.0' }, 'node_modules/zod': { version: '4.0.1', resolved: REG },
    'node_modules/closed': { version: '1.0.0', dependencies: { deep: '1' } }, 'node_modules/deep': { version: '1.0.0' }, 'node_modules/mine': { version: '1.0.0', resolved: 'https://npm.acme.lan/mine.tgz' } } };
  const base = { '/app/package.json': app, '/app/node_modules/next/package.json': pkg({ name: 'next', version: '16.0.7' }), '/app/node_modules/closed/package.json': pkg({ name: 'closed', version: '1.0.0', private: true }) };
  const read = (over) => readContainer(fake({ containers: [box(1, 'a')], files: { [ID(1)]: { ...base, ...over } } }), box(1, 'a'));
  const file = (o, name = 'package-lock.json') => tar(name, typeof o === 'string' ? o : JSON.stringify(o));
  const r = await read({ '/app/package-lock.json': file(lock) });
  assert.deepEqual(r.packages, [{ name: 'next', version: '16.0.7' }, { name: 'zod', version: '4.0.1' }]);
  assert.deepEqual(r.indirect, [{ name: 'ms', version: '2.1.0', via: 'next' }, { name: 'deep', version: '1.0.0', via: '' }], 'the private one is not named as the way');
  assert.deepEqual([r.missing, r.skipped, r.excluded, r.lock], [['newer'], 1, 2, { file: 'package-lock.json', state: 'ok' }]);
  // beside another state of the app the file is worth nothing
  const old = await read({ '/app/package-lock.json': file({ packages: { ...lock.packages, 'node_modules/next': { version: '16.0.1' } } }) });
  assert.deepEqual([old.packages.length, old.indirect, old.missing, old.lock.state], [1, [], ['zod', 'newer'], 'stale'], 'only the registry it names still counts');
  for (const bad of [file('{'), tar('package-lock.json', '', { type: '2', link: '/etc/passwd' }), tar('package-lock.json', 'x', { size: MAX_LOCK + 1 })]) {
    const b = await read({ '/app/package-lock.json': bad });
    assert.deepEqual([b.status, b.packages.length, b.lock], ['ok', 1, { file: 'package-lock.json', state: 'unreadable' }]);
  }
  assert.equal((await read({})).lock, null);
  assert.equal((await read({ '/app/package-lock.json': new Error('gone') })).reason, 'docker');
  // a full install has npm's own list of what is really there: it comes before the file
  const both = await read({ '/app/package-lock.json': file('{'), '/app/node_modules/.package-lock.json': file(lock, '.package-lock.json') });
  assert.deepEqual([both.lock, both.indirect.length], [{ file: '.package-lock.json', state: 'ok' }, 2]);
});

test('only packages of the public npm registry are named', async () => {
  for (const s of ['', '*', '1.2.3', '^1.0.0 || >=2 <3', '1 - 2', 'latest', '~1.x', 'npm:real@1', 'npm:@a/b@^1', 'catalog:', 'catalog:react']) assert.ok(fromNpm(s), s);
  for (const s of ['git@github.com:acme/secret.git', 'ssh://git@git.acme.lan/x.git', './packages/shared/ui', '../../libs/core', '/opt/libs/core', 'vendor/pkgs/a.tgz', '~/x', 'C:\\x', 'me/thing#v1',
    'file:../x', 'link:../x', 'workspace:*', 'portal:x', 'patch:x', 'git+https://x/y', 'github:a/b', 'https://x/y.tgz', '@acme/x']) assert.ok(!fromNpm(s), s);
  const lock = { packages: { 'node_modules/ws': { resolved: 'packages/ws', link: true }, 'node_modules/reg': { resolved: 'https://npm.acme.lan/reg-1.tgz' }, 'node_modules/evil': { resolved: 'https://registry.npmjs.org.acme.lan/x' }, 'node_modules/pub': { resolved: 'https://registry.npmjs.org/pub/-/pub-1.0.0.tgz' }, 'node_modules/old': {} } };
  assert.deepEqual(['ws', 'reg', 'evil', 'pub', 'old', 'absent', '__proto__'].map((n) => lockAllows(lock, n)), [false, false, false, true, true, true, true]);
  const deps = { ws: '*', reg: '^1.0.0', pub: '1.0.0', pc: '^1.0.0', closed: '^1.0.0' };
  const files = { '/app/package.json': pkg({ dependencies: deps }), '/app/node_modules/.package-lock.json': tar('.package-lock.json', JSON.stringify(lock)) };
  for (const n of Object.keys(deps)) files[`/app/node_modules/${n}/package.json`] = pkg({ name: n, version: '1.0.0', ...(n === 'pc' ? { publishConfig: { registry: 'https://npm.acme.lan' } } : n === 'closed' ? { publishConfig: { access: 'restricted' } } : {}) });
  const r = await readContainer(fake({ containers: [box(1, 'a')], files: { [ID(1)]: files } }), box(1, 'a'));
  assert.deepEqual([r.packages, r.skipped, r.excluded], [[{ name: 'pub', version: '1.0.0' }], 0, 4]);
});

test('a container that is replaced while it is read is "not found", never an app without packages', async () => {
  const c = box(1, 'a');
  for (const files of [{}, { '/app/package.json': pkg({ dependencies: { a: '^1.0.0' } }) }]) {
    assert.equal((await readContainer(fake({ containers: [], files: { [ID(1)]: files }, strict: true }), c)).reason, 'not_found');
    assert.equal((await readContainer(fake({ containers: [{ ...c, State: { Running: false } }], files: { [ID(1)]: files } }), c)).reason, 'not_found');
  }
});

test('softwareReport ends in time: what is left is "timeout"', async () => {
  const containers = [1, 2, 3, 4, 5, 6].map((n) => box(n, `app${n}`));
  const hang = { '/app/package.json': (o) => new Promise((_, no) => o.signal.addEventListener('abort', () => no(o.signal.reason))) };
  const files = Object.fromEntries(containers.map((c) => [c.Id, hang]));
  const keep = setTimeout(() => {}, 3000), from = Date.now();
  const r = await softwareReport({ docker: fake({ containers: [...containers, box(8, 'n'), box(9, 's')], files }), sites: containers.map((c, i) => ({ id: `s${i}`, upstream: `app${i + 1}:80` })), nginx: 'n', self: 's', ms: 80 });
  clearTimeout(keep);
  assert.ok(Date.now() - from < 1000);
  assert.deepEqual(r.apps.map((a) => a.reason), [...Array(6).fill('timeout'), null]);
  assert.equal(r.apps[5].container, 'app6');
});

test('findContainer: name, alias, host name or address, only in the given networks', () => {
  const list = [box(1, 'one'), box(2, 'two'), box(3, 'far', { Networks: { other: { IPAddress: '172.30.0.3', Aliases: ['far'] } } }), { Id: ID(4) }];
  const nets = new Set(['cordon']);
  const n = (h) => findContainer(h, list, nets)?.Name ?? null;
  assert.equal(n('one'), '/one');
  assert.equal(n('TWO-svc'), '/two');
  assert.equal(n('h2'), '/two');
  assert.equal(n('172.18.0.1'), '/one');
  assert.equal(n('far'), null);
  assert.equal(n('172.30.0.3'), null);
  assert.equal(n(''), null);
});

test('softwareReport: one entry per target, sites joined, unknown targets named, the dashboard last', async () => {
  const containers = [box(1, 'shop'), box(9, 'cordon-monitor', { Networks: { x: {} } }), box(8, 'cordon-nginx', { Networks: { cordon: {}, 'cordon-lan': {}, apps: {} } }),
    box(3, 'blog', { Networks: { apps: { IPAddress: '172.19.0.3' } } })];
  const files = { [ID(1)]: { '/app/package.json': pkg({ dependencies: { next: '15.0.3' } }) } };
  const sites = [{ id: 'a', upstream: 'shop:3000' }, { id: 'b', upstream: 'shop:3000' }, { id: 'c', upstream: '192.0.2.4:80' }, { id: 'd', upstream: 'blog:80' }];
  const r = await softwareReport({ docker: fake({ containers, files }), sites, nginx: 'cordon-nginx', self: 'cordon-monitor', now: 0 });
  assert.deepEqual(r.apps.map((a) => [a.upstream, a.self, a.sites, a.container, a.status, a.reason]), [
    ['shop:3000', false, ['a', 'b'], 'shop', 'ok', null],
    ['192.0.2.4:80', false, ['c'], null, 'unknown', 'not_found'],
    ['blog:80', false, ['d'], 'blog', 'ok', null],
    [null, true, [], 'cordon-monitor', 'ok', null],
  ]);
  const down = await softwareReport({ docker: async () => { throw new Error('refused'); }, sites, nginx: 'n', self: 's' });
  assert.deepEqual(down.apps.map((a) => a.reason), ['docker', 'docker', 'docker', 'docker']);
});

test('cached: one run at a time, its answer for the given time, a failure is not kept', async () => {
  let runs = 0, now = 0, bad = false;
  const get = cached(async () => { runs++; if (bad) throw new Error('x'); return runs; }, 100, () => now);
  assert.deepEqual(await Promise.all([get(), get()]), [1, 1]);
  now = 99; assert.equal(await get(), 1);
  now = 101; assert.equal(await get(), 2);
  now = 300; bad = true; await assert.rejects(get);
  bad = false; assert.equal(await get(), 4);
});

test('GET /software on the running agent: token needed, unreadable sites are an error and not "no sites"', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-software-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  const sock = path.join(dir, 'docker.sock');
  const containers = [box(1, 'cordon-monitor')];
  const call = fake({ containers, files: { [ID(1)]: { '/app/package.json': pkg({ dependencies: { next: '15.0.3' } }) } } });
  const srv = http.createServer((req, res) => {
    const archive = req.url.includes('/archive?');
    (req.method === 'GET' ? call('GET', req.url, undefined, { raw: true, maxBytes: 1000, timeout: 1, signal: {} }) : Promise.reject(Object.assign(new Error('no'), { status: 404 })))
      .then((b) => res.end(archive ? b : JSON.stringify(b)), (e) => { res.statusCode = e.status ?? 500; res.end(JSON.stringify({ message: 'no' })); });
  });
  await new Promise((r) => srv.listen(sock, r));
  const port = 21000 + Math.floor(Math.random() * 2000), token = 'test-token-'.padEnd(40, 'x');
  const sites = path.join(dir, 'ctl', 'sites.json');
  writeFileSync(sites, '{broken');
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: token, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'), BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail') }, stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  const get = (headers) => fetch(`http://127.0.0.1:${port}/software`, { headers });
  const auth = { Authorization: `Bearer ${token}` };
  for (let i = 0; i < 50; i++) { try { await get({}); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  assert.equal((await get({})).status, 401);
  assert.equal((await get(auth)).status, 500);
  writeFileSync(sites, '{"version":1,"sites":[]}');
  // an uploaded lockfile: read and answered, a file that cannot be used has a short code
  const up = (files) => fetch(`http://127.0.0.1:${port}/software/lock`, { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' }, body: JSON.stringify({ files }) });
  const good = await up([{ name: 'package.json', text: '{"dependencies":{"a":"1.0.0"}}'.padEnd(100_000) }]);
  assert.deepEqual([good.status, (await good.json()).direct], [200, [{ dep: 'a', name: 'a', version: '1.0.0' }]]);
  const no = await up([{ name: 'yarn.lock', text: '# yarn lockfile v1' }]);
  assert.deepEqual([no.status, await no.json()], [422, { error: 'needsPackage' }]);
  assert.equal((await fetch(`http://127.0.0.1:${port}/software/lock`, { method: 'POST', body: '{}' })).status, 401);
  const r = await get(auth);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.deepEqual(j.apps, [{ upstream: null, self: true, sites: [], container: 'cordon-monitor', status: 'ok', reason: null, node: '22.14.0', packages: [{ name: 'next', version: '15.0.3' }], indirect: [], missing: [], lock: null, skipped: 0, excluded: 0, partial: false, os: null }]);
});
