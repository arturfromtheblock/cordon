// Signed versions: verify-release.sh and what deploy.sh offers and installs. Runs the real scripts in a throwaway
// repository; docker, sudo and id are small stand-ins (nothing on this machine is touched).
// Run: node --test 'monitor/control/test/*.test.mjs'
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
let base, repo, origin, bin, env;

const sh = (cmd, args, opt = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env, cwd: repo, ...opt });
const git = (...a) => sh('git', a).trim();
const verify = (tag) => { const r = spawnSync('sh', [path.join(repo, 'verify-release.sh'), tag], { env, encoding: 'utf8' }); return { code: r.status, out: r.stdout.trim(), err: r.stderr.trim() }; };
const deploy = (...a) => { const r = spawnSync('sh', [path.join(repo, 'deploy.sh'), ...a], { env, encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr }; };
const commit = (text) => { fs.writeFileSync(path.join(repo, 'state.txt'), text); git('add', '-A'); git('commit', '-q', '-m', text); return git('rev-parse', 'HEAD'); };
const sign = (tag, key = 'release', at = 'HEAD') => git('-c', 'gpg.format=ssh', '-c', 'gpg.ssh.program=ssh-keygen', '-c', `user.signingkey=${path.join(base, key)}.pub`, 'tag', '-s', tag, '-m', tag, at);
// the repository on "GitHub" gets commits and tags; the server's folder stays on the version it runs
const publish = (...tags) => git('push', '-q', '--force', 'origin', 'HEAD:main', ...tags.map((t) => `refs/tags/${t}`));

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-release-'));
  repo = path.join(base, 'stack'); origin = path.join(base, 'origin.git'); bin = path.join(base, 'bin');
  fs.mkdirSync(repo); fs.mkdirSync(bin); fs.mkdirSync(path.join(base, 'lock'));
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  stub('docker', `echo "docker $*" >> "${base}/docker.log"; exit 1`);         // no image, no container, no network
  stub('sudo', '[ "$1" = -u ] && shift 2; exec "$@"');
  stub('id', '[ "$1" = -u ] && { echo 0; exit 0; }; exec /usr/bin/id "$@"');
  env = { PATH: `${bin}:${process.env.PATH}`, HOME: base, CORDON_LOCK_DIR: path.join(base, 'lock'), GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null',
    GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.com' };
  for (const k of ['release', 'other']) sh('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', k, '-f', path.join(base, k)], { cwd: base });
  sh('git', ['init', '-q', '--bare', origin], { cwd: base });
  git('init', '-q', '-b', 'main'); git('remote', 'add', 'origin', origin);
  fs.mkdirSync(path.join(repo, 'nginx'));
  for (const f of ['deploy.sh', 'verify-release.sh', 'verify-image.sh', 'docker-compose.yml', 'nginx/Dockerfile']) fs.copyFileSync(path.join(ROOT, f), path.join(repo, f));
  fs.writeFileSync(path.join(repo, '.gitignore'), '.env\ndata/\n'); fs.writeFileSync(path.join(repo, '.env'), '');
  const pub = fs.readFileSync(path.join(base, 'release.pub'), 'utf8').split(' ').slice(0, 2).join(' ');
  fs.writeFileSync(path.join(repo, 'release-signers'), `# keys\ncordon-release namespaces="git" ${pub}\n`);
  commit('1.0.0'); sign('v1.0.0');
  commit('1.0.1'); sign('v1.0.1');                        // the version that "runs"
  const at = git('rev-parse', 'HEAD');
  commit('1.0.2'); sign('v1.0.2');
  commit('1.0.3'); sign('v1.0.3', 'other');               // someone else's key
  commit('1.0.4'); git('tag', '-a', 'v1.0.4', '-m', 'x'); // annotated, not signed
  commit('1.0.5'); git('tag', 'v1.0.5');                  // plain tag
  // an old signed version offered again under a new name
  const old = sh('git', ['cat-file', 'tag', 'v1.0.0']);
  const obj = execFileSync('git', ['hash-object', '-t', 'tag', '-w', '--stdin'], { cwd: repo, env, input: old, encoding: 'utf8' }).trim();
  git('update-ref', 'refs/tags/v1.0.6', obj);
  publish('v1.0.0', 'v1.0.1', 'v1.0.2', 'v1.0.3', 'v1.0.4', 'v1.0.5', 'v1.0.6');
  git('checkout', '-q', '--detach', at);
});
after(() => fs.rmSync(base, { recursive: true, force: true }));

test('verify-release: only a tag signed by a listed key and carrying its own name', () => {
  assert.deepEqual(verify('v1.0.2'), { code: 0, out: git('rev-parse', 'v1.0.2^{commit}'), err: '' });
  assert.match(verify('v1.0.3').err, /not from a known key/);
  assert.match(verify('v1.0.4').err, /not signed/);
  assert.match(verify('v1.0.5').err, /not signed/);
  assert.match(verify('v1.0.6').err, /belongs to another version \(v1\.0\.0\)/);
  assert.match(verify('v9.9.9').err, /unknown version/);
  for (const t of ['v1.0.3', 'v1.0.4', 'v1.0.5', 'v1.0.6', 'v9.9.9', '', '--help', 'main', 'v1.0.2 x', '../v1.0.2']) { const r = verify(t); assert.equal(r.code, 1, t); assert.equal(r.out, '', t); }
});

test('verify-release: changed text under a valid signature, and an empty key list, are refused', () => {
  const text = sh('git', ['cat-file', 'tag', 'v1.0.2']).replace(/^object .*$/m, `object ${git('rev-parse', 'v1.0.5')}`);
  const obj = execFileSync('git', ['hash-object', '-t', 'tag', '-w', '--stdin'], { cwd: repo, env, input: text, encoding: 'utf8' }).trim();
  const good = git('rev-parse', 'refs/tags/v1.0.2');
  git('update-ref', 'refs/tags/v1.0.2', obj);
  assert.match(verify('v1.0.2').err, /not from a known key/);
  git('update-ref', 'refs/tags/v1.0.2', good);
  const signers = path.join(repo, 'release-signers'), keep = fs.readFileSync(signers);
  fs.writeFileSync(signers, '# keys\n');
  assert.match(verify('v1.0.2').err, /no key to check with/);
  fs.writeFileSync(signers, keep);
  assert.equal(verify('v1.0.2').code, 0);
});

test('deploy.sh --tags: newer versions without a valid signature are not offered', () => {
  const r = deploy('--tags');
  assert.equal(r.code, 0, r.out);
  const lines = r.out.split('\n').filter((l) => /^(CURRENT|TAG|UNSIGNED) /.test(l));
  assert.deepEqual(lines, ['CURRENT v1.0.1', 'UNSIGNED v1.0.6', 'UNSIGNED v1.0.5', 'UNSIGNED v1.0.4', 'UNSIGNED v1.0.3', 'TAG v1.0.2', 'TAG v1.0.1', 'TAG v1.0.0']);
});

test('deploy.sh TAG: refused before anything is built', () => {
  for (const t of ['v1.0.3', 'v1.0.4', 'v1.0.5', 'v1.0.6']) {
    const r = deploy(t);
    assert.equal(r.code, 1); assert.match(r.out, /Not installed – nothing was changed/); assert.match(r.out, /--unsigned/);
    assert.doesNotMatch(r.out, /Switching/);
  }
  for (const t of ['origin/main', 'main', git('rev-parse', '--short', 'v1.0.2')]) { const r = deploy(t); assert.equal(r.code, 1); assert.match(r.out, /has no signature to check/); }
  assert.equal(deploy('--unsigned').code, 1);
  assert.equal(deploy('--unsigned', '--check').code, 1);
  assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.0.1^{commit}'));
});

test('deploy.sh without argument: the newest signed version; --unsigned takes what it is told (stand-in docker: the build fails)', () => {
  const r = deploy();
  assert.match(r.out, /Skipped: v1\.0\.6: the signature belongs to another version/);
  assert.match(r.out, /Switching from \w+ to \w+ \(v1\.0\.2\)/);
  assert.match(r.out, /The image could not be fetched\. Nothing was changed, the previous version keeps running/);
  const u = deploy('--unsigned', 'v1.0.3');
  assert.match(u.out, /installed without checking its signature/);
  assert.match(u.out, /Switching from \w+ to \w+ \(v1\.0\.3\)/);
  assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.0.1^{commit}'));
});

test('deploy.sh without argument never goes back: running code after the newest signed version stays', () => {
  const at = git('rev-parse', 'HEAD');
  git('checkout', '-q', '--detach', 'v1.0.2^{commit}');
  const r = deploy();
  assert.doesNotMatch(r.out, /Switching from/, r.out);
  git('checkout', '-q', '--detach', at);
});

test('a tag named like a commit hash does not swap the code that is built', () => {
  // "git archive 1a2b3c4" would take a tag of that name before the commit
  const evil = path.join(base, 'evil'), want = git('rev-parse', 'v1.0.2^{commit}'), run = git('rev-parse', 'HEAD');
  sh('git', ['clone', '-q', origin, evil], { cwd: base });
  const eg = (...a) => sh('git', a, { cwd: evil }).trim();
  fs.writeFileSync(path.join(evil, 'evil.txt'), 'x'); eg('add', '-A'); eg('commit', '-q', '-m', 'evil');
  for (const c of [want, run]) for (let n = 4; n < 40; n++) eg('tag', c.slice(0, n));
  eg('push', '-q', 'origin', '--tags');
  // what is unpacked for the build
  const seen = path.join(base, 'seen'); const stub = path.join(bin, 'docker'), keep = fs.readFileSync(stub);
  fs.writeFileSync(stub, `#!/bin/sh
case "$1 $2" in
  "pull "*|"run "*) exit 0 ;;
  "image inspect") case "$*" in *RepoDigests*) echo "owasp/modsecurity-crs@sha256:${'a'.repeat(64)}"; exit 0 ;; *cosign*) exit 0 ;; esac ;;
esac
[ "$1" = build ] && for d in "$@"; do :; done && ls "\${d%/*}" >> "${seen}"
exit 1
`);
  try {
    assert.match(deploy('v1.0.2').out, /The nginx image could not be built/); assert.match(deploy('--rebuild').out, /The nginx image could not be built/);
    // a server that already has such tags is just as safe
    sh('git', ['fetch', '-q', '--tags', '--force', 'origin']);
    assert.match(deploy('v1.0.2').out, /The nginx image could not be built/); assert.match(deploy('--rebuild').out, /The nginx image could not be built/);
  } finally { fs.writeFileSync(stub, keep); }
  const list = fs.readFileSync(seen, 'utf8');
  assert.match(list, /state\.txt/); assert.doesNotMatch(list, /evil\.txt/);
});

test('moved or additional version names never lead back to an older signed version', () => {
  const at = git('rev-parse', 'HEAD'), good = git('rev-parse', 'refs/tags/v1.0.2');
  git('checkout', '-q', '--detach', 'v1.0.2^{commit}');
  // on GitHub: v1.0.2 now points elsewhere, and the running commit is called v0.0.1 (annotated and newer: git describe prefers it)
  git('tag', '-f', 'v1.0.2', 'v1.0.5^{commit}'); git('tag', '-a', 'v0.0.1', '-m', 'x', 'HEAD'); publish('v1.0.2', 'v0.0.1');
  let r = deploy();
  assert.doesNotMatch(r.out, /Switching from/, r.out);
  r = deploy('--status'); assert.doesNotMatch(r.out, /is available/, r.out);
  // the version that was installed is known without the names on GitHub
  fs.mkdirSync(path.join(repo, 'data'), { recursive: true }); fs.writeFileSync(path.join(repo, 'data/.release'), `${git('rev-parse', 'HEAD')} v1.0.2\n`);
  assert.match(deploy('--tags').out, /^CURRENT v1\.0\.2$/m);
  // … but only for the code it was written for
  git('checkout', '-q', '--detach', at); assert.match(deploy('--tags').out, /^CURRENT v1\.0\.1$/m);
  fs.rmSync(path.join(repo, 'data'), { recursive: true });
  git('update-ref', 'refs/tags/v1.0.2', good); git('tag', '-d', 'v0.0.1'); publish('v1.0.2'); git('push', '-q', 'origin', ':refs/tags/v0.0.1');
});

test('a verified version carries its own name, whatever else the commit is called', () => {
  git('tag', '-a', 'v0.0.2', '-m', 'x', 'v1.0.2^{commit}'); publish('v0.0.2');
  assert.match(deploy('v1.0.2').out, /Switching from \w+ to \w+ \(v1\.0\.2\)/);
  git('tag', '-d', 'v0.0.2'); git('push', '-q', 'origin', ':refs/tags/v0.0.2');
});

test('the images from Docker Hub are fixed by version and digest', () => {
  const c = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
  for (const name of ['neilpang/acme.sh', 'crazymax/fail2ban']) assert.match(c, new RegExp(`^    image: ${name.replace('.', '\\.')}:\\d[\\w.]*@sha256:[0-9a-f]{64}$`, 'm'), name);
});

test('release-signers: lists at least one key, only for signing versions, and ssh-keygen can read every line', () => {
  const lines = fs.readFileSync(path.join(ROOT, 'release-signers'), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  assert.ok(lines.length >= 1, 'no key – installed versions could not check their next update');
  for (const l of lines) {
    assert.match(l, /^cordon-release namespaces="git" ssh-ed25519 [A-Za-z0-9+/]{68}$/);
    const f = path.join(base, 'line'); fs.writeFileSync(f, `${l}\n`);
    assert.equal(sh('ssh-keygen', ['-Y', 'match-principals', '-I', 'cordon-release', '-f', f]).trim(), 'cordon-release');
    fs.writeFileSync(f, `${l.split(' ').slice(2).join(' ')}\n`);
    assert.match(sh('ssh-keygen', ['-lf', f]), /^256 SHA256:\S+ .*\(ED25519\)/);
  }
});

test('every script the README calls directly can be started from a fresh clone', (t) => {
  // from Git's index, not from the folder: file systems of some servers drop the execute bit
  let list;
  try { list = execFileSync('git', ['ls-files', '-s', '--', '*.sh', 'monitor/setup.sh'], { cwd: ROOT, encoding: 'utf8' }); } catch { return t.skip('not a Git checkout'); }
  const top = list.split('\n').map((l) => l.match(/^(\d+) \S+ \d\t([^/]+\.sh|monitor\/setup\.sh)$/)).filter(Boolean);
  assert.ok(top.length >= 8);
  assert.deepEqual(top.filter((m) => m[1] !== '100755').map((m) => m[2]), []);
});
