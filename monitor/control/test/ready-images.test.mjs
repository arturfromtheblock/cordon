// Ready-made images of the dashboard and the agent: verify-image.sh for Cordon's own images and every way through deploy.sh.
// Runs the real scripts in a throwaway repository up to the end of an update; docker, sudo, id and sleep are small stand-ins.
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
const REPO = 'ghcr.io/arturfromtheblock', URL_ = 'https://github.com/arturfromtheblock/cordon.git';
const D = { monitor: `sha256:${'a'.repeat(64)}`, control: `sha256:${'b'.repeat(64)}` };
const NO = 'Error: no matching attestations: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected GithubWorkflowSHA to be "0", got "1"';
let base, repo, env, old, want;
const file = (n) => path.join(repo, n);
const git = (...a) => execFileSync('git', a, { cwd: repo, env, encoding: 'utf8' }).trim();
const run = (script, args, more = {}) => { const r = spawnSync('sh', [file(script), ...args], { env: { ...env, ...more }, encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr }; };
const calls = (re) => { try { return fs.readFileSync(path.join(base, 'docker.log'), 'utf8').split('\n').filter((l) => re.test(l)); } catch { return []; } };
/** the images of the stand-in: name → what it is ("ready v1.0.2 …", "built v1.0.2") */
const images = () => Object.fromEntries(fs.readdirSync(path.join(base, 'img')).map((f) => [f.replaceAll('+', '/'), fs.readFileSync(path.join(base, 'img', f), 'utf8').trim()]));
const TAGGED = () => [`cordon-monitor:${want.slice(0, 12)}`, `cordon-control:${want.slice(0, 12)}`];

// REG: images in the registry ("monitor control") · SIG_monitor/_control: exit code of cosign, SAYS its text · HAVE_*: what the image says it is
const DOCKER = `
echo "$*" >> "$LOG"
f() { echo "$IMG/$(printf '%s' "$1" | tr / +)"; }
name() { n=\${1#${REPO}/cordon-}; echo "\${n%%[:@]*}"; }
digest() { [ "$1" = monitor ] && echo ${D.monitor} || echo ${D.control}; }
for last in "$@"; do :; done
case "$1 $2" in
  "compose version"|"network inspect") [ "$last" != edge-lan ]; exit ;;
  "compose exec") [ -z "\${HEALTH_RC:-}" ] || exit 1; echo "{\\"version\\":\\"$(cat "$IMG/cordon-monitor:latest" | cut -d ' ' -f 2)\\"}"; exit 0 ;;
  "compose "*) exit 0 ;;
  "version -f") echo linux/amd64; exit 0 ;;
  "pull "*) case "$last" in ${REPO}/*) n=$(name "$last")
        case " \${REG-monitor control} " in *" $n "*) ;; *) echo "Error response from daemon: Head https://ghcr.io/v2/: denied" >&2; exit 1 ;; esac
        eval "h=\\\${HAVE_$n:-}"; echo "ready \${h:-v1.0.2 linux/amd64 v1.0.2 cordon-$n}" > "$(f "$last")"
        printf 'a1b2: Pull complete\\nDigest: %s\\nStatus: Downloaded\\n' "$(digest "$n")" ;; esac; exit 0 ;;
  "run "*) eval "rc=\\\${SIG_$(name "$last"):-0}"; [ "$rc" = 0 ] || echo "$SAYS" >&2; exit "$rc" ;;
  "build "*) t=; while [ $# -gt 0 ]; do [ "$1" = -t ] && t=$2; case "$1" in APP_VERSION=*) v=\${1#*=} ;; esac; shift; done; echo "built $v" > "$(f "$t")"; exit 0 ;;
  "tag id"*) echo "\${2#id }" > "$(f "$3")"; exit ;;
  "tag "*) cp "$(f "$2")" "$(f "$3")"; exit ;;
  "rmi "*) rm "$(f "$last")"; exit ;;
  "images "*) case "$2" in -*) ;; *) last=$2 ;; esac
    for i in "$IMG/$(printf '%s' "$last" | tr / +)"[:@]*; do [ -e "$i" ] || continue; i=$(basename "$i" | tr + /)
      case "$*" in *--digests*) [ "\${i#*@}" = "$i" ] && echo "$i \${i%%:*}@$(digest "$(name "$i")")" || echo "\${i%%@*}:<none> $i" ;; *Tag*) echo "\${i#*:}" ;; esac; done; exit 0 ;;
  "inspect "*) case "$*" in *cordon.version*) echo v1.0.1; exit 0 ;; *Health.Status*) echo healthy; exit 0 ;; esac ;;
  "image inspect") case "$3" in -*) ;; *) last=$3 ;; esac; case "$last" in *cosign*|cordon-nginx:local) exit 0 ;; esac
    i=$(f "$last"); [ -e "$i" ] || { echo "Error: No such image" >&2; exit 1; }
    case "$*" in *Os*) cut -d ' ' -f 3- "$i" ;; *image.revision*) grep -q '^ready' "$i" && echo 1234 || echo ;; *.Id*) echo "id $(cat "$i")" ;; esac; exit 0 ;;
esac
exit 1`;

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-ready-')); repo = path.join(base, 'stack');
  const bin = path.join(base, 'bin'), origin = path.join(base, 'origin.git');
  for (const d of [bin, path.join(base, 'lock'), path.join(repo, 'nginx'), path.join(repo, 'monitor/app'), path.join(repo, 'monitor/control')]) fs.mkdirSync(d, { recursive: true });
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  const mktemp = execFileSync('which', ['mktemp'], { encoding: 'utf8' }).trim();
  stub('docker', DOCKER); stub('sleep', 'exit 0');
  stub('mktemp', `[ "$2" = /tmp/cordon-build.XXXXXX ] && exec ${mktemp} -d ${base}/cordon-build.XXXXXX; exec ${mktemp} "$@"`);
  stub('sudo', '[ "$1" = -u ] && shift 2; exec "$@"');
  stub('id', '[ "$1" = -u ] && { echo 0; exit 0; }; exec /usr/bin/id "$@"');
  // the real address of Cordon, but fetched from the folder beside
  fs.writeFileSync(path.join(base, 'gitconfig'), `[url "${origin}"]\n\tinsteadOf = ${URL_}\n\tinsteadOf = https://github.com/somebody/cordon.git\n`);
  env = { PATH: `${bin}:${process.env.PATH}`, HOME: base, LOG: path.join(base, 'docker.log'), IMG: path.join(base, 'img'), CORDON_LOCK_DIR: path.join(base, 'lock'), GIT_CONFIG_GLOBAL: path.join(base, 'gitconfig'), GIT_CONFIG_SYSTEM: '/dev/null',
    GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.com' };
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path.join(base, 'key')]);
  execFileSync('git', ['init', '-q', '--bare', origin], { env });
  git('init', '-q', '-b', 'main'); git('remote', 'add', 'origin', URL_);
  for (const f of ['deploy.sh', 'verify-release.sh', 'verify-image.sh', 'docker-compose.yml', 'nginx/Dockerfile']) fs.copyFileSync(path.join(ROOT, f), file(f));
  fs.writeFileSync(file('.gitignore'), '.env\ndata/\n');
  fs.writeFileSync(file('release-signers'), `cordon-release namespaces="git" ${fs.readFileSync(path.join(base, 'key.pub'), 'utf8').split(' ').slice(0, 2).join(' ')}\n`);
  for (const v of ['v1.0.1', 'v1.0.2']) {
    fs.writeFileSync(file('monitor/app/x'), v); fs.writeFileSync(file('monitor/control/x'), v); git('add', '-A'); git('commit', '-q', '-m', v);
    git('-c', 'gpg.format=ssh', '-c', `user.signingkey=${path.join(base, 'key')}.pub`, 'tag', '-s', v, '-m', v);
  }
  old = git('rev-parse', 'v1.0.1^{commit}'); want = git('rev-parse', 'v1.0.2^{commit}');
  git('push', '-q', 'origin', 'main', 'v1.0.1', 'v1.0.2');
  fs.writeFileSync(file('monitor/.env'), '');
});
beforeEach(() => {
  fs.rmSync(path.join(base, 'docker.log'), { force: true }); fs.rmSync(path.join(base, 'img'), { recursive: true, force: true }); fs.mkdirSync(path.join(base, 'img'));
  for (const n of ['monitor', 'control']) fs.writeFileSync(path.join(base, `img/cordon-${n}:latest`), 'built v1.0.1');
  fs.rmSync(file('data'), { recursive: true, force: true }); fs.mkdirSync(file('data')); fs.writeFileSync(file('.env'), 'READY_IMAGES=1\n');
  git('remote', 'set-url', 'origin', URL_); git('checkout', '-q', '--detach', old);
});
after(() => fs.rmSync(base, { recursive: true, force: true }));

/** what a finished update leaves behind */
const updated = (r, kind) => {
  assert.equal(r.code, 0, r.out); assert.match(r.out, /== Done: v1\.0\.2/); assert.equal(git('rev-parse', 'HEAD'), want);
  const im = images();
  for (const n of [...TAGGED(), 'cordon-monitor:latest', 'cordon-control:latest']) assert.match(im[n] ?? '', new RegExp(`^${kind} v1\\.0\\.2`), `${n}: ${r.out}`);
  assert.deepEqual(Object.keys(im).filter((n) => n.startsWith('ghcr.io')), [], 'no second name is left');
  assert.deepEqual(fs.readdirSync(base).filter((n) => n.startsWith('cordon-build.')), [], 'no build folder left');
};
const untouched = (r) => {
  assert.equal(r.code, 1, r.out); assert.match(r.out, /Nothing was changed/); assert.equal(git('rev-parse', 'HEAD'), old);
  assert.deepEqual(images(), { 'cordon-monitor:latest': 'built v1.0.1', 'cordon-control:latest': 'built v1.0.1' });
  assert.equal(calls(/^build | up /).length, 0); assert.deepEqual(fs.readdirSync(base).filter((n) => n.startsWith('cordon-build.')), []);
};

test('verify-image: an image of Cordon needs the build file, the version and the commit of the signed tag', () => {
  const ref = `${REPO}/cordon-monitor@${D.monitor}`, sha = 'c'.repeat(40);
  const ok = run('verify-image.sh', [ref, 'v1.2.3', sha]);
  assert.equal(ok.code, 0, ok.out); assert.match(ok.out, /Signature of Cordon v1\.2\.3 is valid/);
  const l = calls(/^run /)[0];
  assert.match(l, / verify .*--certificate-identity https:\/\/github\.com\/arturfromtheblock\/cordon\/\.github\/workflows\/release\.yml@refs\/tags\/v1\.2\.3 /);
  assert.ok(l.includes(`--certificate-github-workflow-sha ${sha} --certificate-oidc-issuer https://token.actions.githubusercontent.com ${ref}`), l);
  for (const bad of [[ref], [ref, 'v1.2.3'], [ref, 'v1.2.3', 'main'], [ref, 'v1.2.3', sha.slice(1)], [ref, 'main', sha], [ref, 'v1.2.3', `${sha}\n--x`], [ref.replace('monitor', 'nginx'), 'v1.2.3', sha],
    [ref.replace('ghcr.io/', 'ghcr.io/x/'), 'v1.2.3', sha], [`${REPO}/cordon-monitor:v1.2.3`, 'v1.2.3', sha], [`x\n${ref}`, 'v1.2.3', sha]]) assert.equal(run('verify-image.sh', bad).code, 1, JSON.stringify(bad));
  assert.equal(calls(/^run /).length, 1, 'nothing else reached the checker');
  const says = (SAYS) => run('verify-image.sh', [ref, 'v1.2.3', sha], { SIG_monitor: '1', SAYS }).code;
  assert.equal(says(NO), 1); assert.equal(says('Error: no signatures found'), 1);
  assert.equal(says('Error: GET https://ghcr.io/token: DENIED: requested access to the resource is denied'), 2);
});

test('a signed version: both images downloaded, checked against its commit and used by digest; nothing is built', () => {
  const r = run('deploy.sh', ['v1.0.2']);
  updated(r, 'ready');
  assert.equal(calls(/^build /).length, 0);
  assert.match(r.out, /== Downloading monitor images v1\.0\.2/); assert.doesNotMatch(r.out, /== Building/);
  const cosign = calls(/^run .* verify /);
  assert.equal(cosign.length, 2);
  for (const l of cosign) assert.ok(l.includes(`release.yml@refs/tags/v1.0.2 --certificate-github-workflow-sha ${want} `), l);
  // named only after both were checked, and by digest
  const log = calls(/./), at = (s) => log.findIndex((l) => l.startsWith(s));
  assert.ok(at(`tag ${REPO}/cordon-monitor@${D.monitor} `) > log.lastIndexOf(cosign[1]) && at(`tag ${REPO}/cordon-control@${D.control} `) > 0, log.join('\n'));
});

test('not there, not checkable or not fitting: built on this server – both images, never a mix', () => {
  for (const [more, text] of [
    [{ REG: '' }, /cordon-monitor v1\.0\.2 cannot be downloaded: .*denied/],
    [{ REG: 'monitor' }, /cordon-control v1\.0\.2 cannot be downloaded/],
    [{ SIG_monitor: '1', SAYS: 'dial tcp: i/o timeout' }, /could not be checked/],
    [{ SIG_control: '1', SAYS: 'dial tcp: i/o timeout' }, /could not be checked/],
    [{ HAVE_monitor: 'v1.0.2 linux/arm64 v1.0.2 cordon-monitor' }, /does not fit: linux\/arm64/],
    [{ HAVE_control: 'v1.0.2 linux/amd64 v1.0.0 cordon-control' }, /does not fit: linux\/amd64 v1\.0\.0/],
    [{ HAVE_control: 'v1.0.2 linux/amd64 v1.0.2 cordon-monitor' }, /cordon-control does not fit/],
  ]) {
    git('checkout', '-q', '--detach', old); fs.rmSync(path.join(base, 'img'), { recursive: true }); fs.mkdirSync(path.join(base, 'img')); fs.rmSync(path.join(base, 'docker.log'), { force: true });
    fs.writeFileSync(path.join(base, 'img/cordon-monitor:latest'), 'built v1.0.1'); fs.rmSync(file('data/.release'), { force: true });
    const r = run('deploy.sh', ['v1.0.2'], more);
    assert.match(r.out, text); assert.match(r.out, /built on this server instead/); updated(r, 'built'); assert.equal(calls(/^build /).length, 2);
  }
});

test('a wrong signature on either image stops the update, nothing is changed and nothing stays', () => {
  for (const n of ['monitor', 'control']) {
    const r = run('deploy.sh', ['v1.0.2'], { [`SIG_${n}`]: '1', SAYS: NO });
    untouched(r); assert.match(r.out, /NOT signed by Cordon v1\.0\.2/); assert.match(r.out, /READY_IMAGES=0/);
  }
});

test('always built here: without READY_IMAGES=1 (and without a word about it), --unsigned, --rebuild, --pull and forks', () => {
  const asks = () => calls(/^pull .*ghcr\.io/).length;
  const fresh = () => { git('checkout', '-q', '--detach', old); fs.rmSync(file('data/.release'), { force: true }); for (const n of TAGGED()) fs.rmSync(path.join(base, 'img', n), { force: true }); };
  for (const e of ['', '# READY_IMAGES=1\n', 'READY_IMAGES=\n', 'READY_IMAGES=0\n', 'READY_IMAGES=yes\n', 'READY_IMAGES=1\nREADY_IMAGES=0\n']) {
    fresh(); fs.writeFileSync(file('.env'), e);
    const r = run('deploy.sh', ['v1.0.2']); updated(r, 'built'); assert.equal(asks(), 0, e); assert.doesNotMatch(r.out, /ready-made|ghcr|READY|Download|instead/i);
  }
  fs.writeFileSync(file('.env'), 'READY_IMAGES="1"\n'); git('checkout', '-q', '--detach', old);
  updated(run('deploy.sh', ['--unsigned', 'v1.0.2']), 'built'); assert.equal(asks(), 0);
  for (const a of ['--rebuild', '--pull']) { assert.doesNotMatch(run('deploy.sh', [a]).out, /Downloading monitor/); assert.equal(asks(), 0); }
  fresh();
  git('remote', 'set-url', 'origin', 'https://github.com/somebody/cordon.git');
  updated(run('deploy.sh', ['v1.0.2']), 'built'); assert.equal(asks(), 0);
});

test('images left by an earlier attempt: reused, but a ready-made one not when building is wanted', () => {
  const left = (what) => { for (const n of TAGGED()) fs.writeFileSync(path.join(base, 'img', n), what); };
  left('ready v1.0.2 linux/amd64 v1.0.2 x');
  const r = run('deploy.sh', ['v1.0.2']); updated(r, 'ready'); assert.match(r.out, /already here – reusing/); assert.equal(calls(/^pull .*ghcr/).length, 0);
  git('checkout', '-q', '--detach', old); fs.rmSync(file('data/.release')); left('ready v1.0.2 linux/amd64 v1.0.2 x'); fs.writeFileSync(file('.env'), '');
  updated(run('deploy.sh', ['v1.0.2']), 'built');
});

test('a downloaded version that does not start: the previous images come back', () => {
  const r = run('deploy.sh', ['v1.0.2'], { HEALTH_RC: '1' });
  assert.equal(r.code, 1); assert.match(r.out, /Automatic rollback/); assert.equal(git('rev-parse', 'HEAD'), old);
  assert.equal(images()['cordon-monitor:latest'], 'built v1.0.1'); assert.equal(images()['cordon-control:latest'], 'built v1.0.1');
});

test('names left by a run that was cut off are removed with the older builds', () => {
  for (const n of [`${REPO}/cordon-monitor:v1.0.0`, `${REPO}/cordon-control@${D.control}`, 'cordon-monitor:0123456789ab']) fs.writeFileSync(path.join(base, 'img', n.replaceAll('/', '+')), 'ready v1.0.0');
  fs.writeFileSync(file('.env'), '');
  updated(run('deploy.sh', ['v1.0.2']), 'built'); assert.equal(images()['cordon-monitor:0123456789ab'], undefined);
});

test('setup.sh: the wizard asks once, Enter means "build here"; --defaults never asks and writes nothing about it', () => {
  const dir = path.join(base, 'new'), bin = path.join(base, 'bin');
  const vals = { CORDON_IP: '192.0.2.11', LAN_PARENT: 'eth0', LAN_SUBNET: '192.0.2.0/24', LAN_GATEWAY: '192.0.2.1', MONITOR_IP: '192.0.2.12', ADMIN_EMAIL: 'admin@example.com' };
  for (const n of ['ip', 'ping']) fs.writeFileSync(path.join(bin, n), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  // language, interface, subnet, gateway, nginx, dashboard, two DNS, time zone, account, no token, no site, images, write
  const answers = (ready) => ['en', '', 'eth0', '192.0.2.0/24', '192.0.2.1', '192.0.2.11', '192.0.2.12', '', '', 'UTC', 'admin@example.com', '', '', ready, 'y', ''].join('\n');
  const setup = (mode, input) => {
    fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(path.join(dir, 'monitor'), { recursive: true }); fs.mkdirSync(path.join(dir, 'net/eth0'), { recursive: true });
    for (const f of ['setup.sh', '.env.example', 'monitor/.env.example']) fs.copyFileSync(path.join(ROOT, f), path.join(dir, f));
    // only up to the written files: no folders, networks or owners on this machine
    const s = fs.readFileSync(path.join(dir, 'setup.sh'), 'utf8'); fs.writeFileSync(path.join(dir, 'setup.sh'), s.replaceAll('\nstack_setup() {', '\nstack_setup() { exit 0;'));
    const r = spawnSync('sh', [path.join(dir, 'setup.sh'), mode].filter(Boolean), { env: { ...env, ...(mode === '--defaults' ? { ...vals, READY_IMAGES: '1' } : {}), SETUP_TEST: '1', SETUP_ANSWERS_FROM_STDIN: '1', SETUP_SYS_NET: path.join(dir, 'net') }, input, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    return { out: r.stdout, set: fs.readFileSync(path.join(dir, '.env'), 'utf8').split('\n').filter((l) => l.startsWith('READY_IMAGES')) };
  };
  for (const [a, v] of [['', '0'], ['n', '0'], ['y', '1']]) {
    const r = setup('--wizard', answers(a));
    assert.deepEqual(r.set, [`READY_IMAGES=${v}`]); assert.equal(r.out.split('Download them?').length, 2); assert.match(r.out, /takes over Cordon's GitHub\s+account could then deliver a manipulated image/);
  }
  const d = setup('--defaults', ''); assert.deepEqual(d.set, []); assert.doesNotMatch(d.out, /Download them/);
});

test('release.yml: named as verify-image.sh expects it, publishes only after tag check and tests, rights only in one job, actions fixed', () => {
  const y = fs.readFileSync(path.join(ROOT, '.github/workflows/release.yml'), 'utf8');
  assert.match(y, /^on:\n {2}push:\n {4}tags: \['v\*'\]\npermissions: \{\}$/m);
  const jobs = Object.fromEntries(y.slice(y.indexOf('\njobs:\n') + 7).split(/\n(?= {2}[a-z]+:\n)/).map((j) => [j.trim().split(':')[0], j]));
  assert.deepEqual(Object.keys(jobs).sort(), ['build', 'check', 'publish', 'test']);
  assert.match(jobs.publish, /needs: \[test, build\]/); assert.match(jobs.test, /needs: check/); assert.match(jobs.build, /needs: check/); assert.match(jobs.check, /verify-release\.sh/);
  for (const [n, j] of Object.entries(jobs)) assert.equal(/: write/.test(j), n === 'publish', n);
  for (const m of y.matchAll(/uses: (\S+)(.*)/g)) if (!m[1].startsWith('./')) assert.match(m[1] + m[2], /^actions\/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
  // nothing from outside is written into a command
  for (const m of y.matchAll(/\$\{\{(.*?)\}\}/g)) assert.match(m[1].trim(), /^(github\.(ref|token)|matrix\.(arch|runner)|steps\.build\.outputs\.(amd64|arm64)|needs\.build\.outputs\.(amd64|arm64))$/);
  // … and what is signed is what "build" built
  assert.ok(jobs.publish.indexOf('sha256sum -c --strict') > 0 && jobs.publish.indexOf('sha256sum -c --strict') < jobs.publish.indexOf('docker login'));
});
