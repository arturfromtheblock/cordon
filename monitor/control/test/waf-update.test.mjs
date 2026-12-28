// The nginx/WAF image: verify-image.sh and deploy.sh --waf / --waf-auto up to the switch. Runs the real scripts in a throwaway
// folder; docker, sudo and id are small stand-ins that answer as the environment tells them.
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
const DIGEST = `sha256:${'a'.repeat(64)}`, IMAGE = 'owasp/modsecurity-crs';
let base, repo, env;
const file = (n) => path.join(repo, n);
const run = (script, args, more = {}) => { const r = spawnSync('sh', [file(script), ...args], { env: { ...env, ...more }, encoding: 'utf8' }); return { code: r.status, out: r.stdout + r.stderr }; };
const calls = () => { try { return fs.readFileSync(path.join(base, 'docker.log'), 'utf8').split('\n').filter(Boolean); } catch { return []; } };
const note = () => { try { return JSON.parse(fs.readFileSync(file('data/agent/waf-update.json'), 'utf8')); } catch { return null; } };

// NEW=1: the registry has another image than the running one · SIG: exit code of cosign, SIG_SAYS its text · TRIAL: exit code
const DOCKER = `
echo "$*" >> "$LOG"
case "$1 $2" in
  "pull "*) exit "\${PULL_RC:-0}" ;;
  "run "*) echo "\${SIG_SAYS:-}" >&2; exit "\${SIG:-0}" ;;
  "build "*) exit "\${BUILD_RC:-0}" ;;
  "inspect cordon-nginx") exit 0 ;;
  "inspect -f") case "$*" in *config-hash*) echo "\${HAVE:-abcdef0123456789}"; exit 0 ;; *.Image*cordon-nginx) echo live; exit 0 ;; esac ;;
  "compose version") exit 0 ;;
  "compose config") echo "nginx abcdef0123456789"; exit 0 ;;
  "create --network") [ "$4" = live ] && echo c-from || echo c-to; exit 0 ;;
  "cp "*) d=$(mktemp -d); case "$2" in c-from*) v="\${FROM:-1.30.9+crs4.31.0}" ;; *) v="\${TO:-1.30.9+crs4.32.0}" ;; esac
    echo "# OWASP CRS ver.\${v#*+crs}" > "$d/f"; tar -C "$d" -c f; rm -rf "$d"; exit 0 ;;
  "rm "*) exit 0 ;;
  "image inspect") case "$*" in
      *RepoDigests*) echo "${IMAGE}@${DIGEST}"; exit 0 ;;
      *Layers*live*) [ "\${NEW:-1}" = 1 ] && echo old || printf 'base\\nown\\n'; exit 0 ;;
      *Config.Env*live*) v="\${FROM:-1.30.9+crs}"; echo "NGINX_VERSION=\${v%%+*}"; exit 0 ;;
      *Config.Env*) v="\${TO:-1.30.9+crs}"; echo "NGINX_VERSION=\${v%%+*}"; exit 0 ;;
      *Layers*) echo base; exit 0 ;;
      *cosign*) exit 0 ;;
    esac ;;
esac
exit 1`;

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-waf-')); repo = path.join(base, 'stack');
  const bin = path.join(base, 'bin');
  for (const d of [bin, path.join(base, 'lock'), path.join(repo, 'nginx')]) fs.mkdirSync(d, { recursive: true });
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  stub('docker', DOCKER);
  // the build folder where nobody else (another test file, a real run) has one
  stub('mktemp', `[ "$2" = /tmp/cordon-build.XXXXXX ] && exec ${execFileSync('which', ['mktemp'], { encoding: 'utf8' }).trim()} -d ${base}/cordon-build.XXXXXX; exec ${execFileSync('which', ['mktemp'], { encoding: 'utf8' }).trim()} "$@"`);
  stub('sudo', '[ "$1" = -u ] && shift 2; exec "$@"');
  stub('id', '[ "$1" = -u ] && { echo 0; exit 0; }; exec /usr/bin/id "$@"');
  env = { PATH: `${bin}:${process.env.PATH}`, HOME: base, LOG: path.join(base, 'docker.log'), CORDON_LOCK_DIR: path.join(base, 'lock'), GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null',
    GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.com' };
  for (const f of ['deploy.sh', 'verify-release.sh', 'verify-image.sh', 'docker-compose.yml', 'nginx/Dockerfile']) fs.copyFileSync(path.join(ROOT, f), file(f));
  // the trial itself needs a real Docker: here only its answer
  fs.writeFileSync(file('waf-trial.sh'), 'echo "attack 3 got through"; [ "${TRIAL:-0}" = 0 ] && echo "TRIAL ok 4"; exit "${TRIAL:-0}"\n');
  fs.writeFileSync(file('.gitignore'), '.env\ndata/\n'); fs.writeFileSync(file('.env'), '');
  const git = (...a) => execFileSync('git', a, { cwd: repo, env });
  git('init', '-q', '-b', 'main'); git('add', '-A'); git('commit', '-q', '-m', 'x'); git('tag', 'v1.1.3');
});
beforeEach(() => { fs.rmSync(path.join(base, 'docker.log'), { force: true }); fs.rmSync(file('data'), { recursive: true, force: true }); fs.mkdirSync(file('data/agent'), { recursive: true }); });
after(() => fs.rmSync(base, { recursive: true, force: true }));

test('verify-image: only a digest of the OWASP image, and "no" is something else than "could not check"', () => {
  const ok = run('verify-image.sh', [`${IMAGE}@${DIGEST}`]);
  assert.equal(ok.code, 0, ok.out);
  const cosign = calls().find((l) => l.startsWith('run ')) ?? '';
  assert.match(cosign, /cosign:v[\d.]+@sha256:[0-9a-f]{64} verify /, 'the checker itself is fixed by digest');
  assert.match(cosign, /--certificate-identity https:\/\/github\.com\/coreruleset\/modsecurity-crs-docker\/\.github\/workflows\/publish\.yml@refs\/heads\/main /);
  assert.match(cosign, /--certificate-oidc-issuer https:\/\/token\.actions\.githubusercontent\.com /);
  for (const bad of ['', IMAGE, `${IMAGE}:nginx-alpine`, `evil/modsecurity-crs@${DIGEST}`, `${IMAGE}@sha256:abc`, `x\n${IMAGE}@${DIGEST}x`, `--help`]) assert.equal(run('verify-image.sh', [bad]).code, 1, bad);
  const says = (SIG_SAYS) => run('verify-image.sh', [`${IMAGE}@${DIGEST}`], { SIG: '1', SIG_SAYS }).code;
  assert.equal(says('Error: no signatures found'), 1);
  assert.equal(says('Error: no matching signatures: none of the expected identities matched what was in the certificate'), 1);
  assert.equal(says('Error: Get "https://index.docker.io/v2/": dial tcp: i/o timeout'), 2);
});

test('--waf: every refusal stops before the switch and says why', () => {
  for (const [more, code, text] of [
    [{ PULL_RC: '1' }, 'unchecked', /could not be fetched/],
    [{ SIG: '1', SIG_SAYS: 'no signatures found' }, 'signature', /is refused/],
    [{ SIG: '1', SIG_SAYS: 'i/o timeout' }, 'unchecked', /Without a signature check/],
    [{ BUILD_RC: '1' }, 'build', /could not be built/],
    [{ TRIAL: '1' }, 'trial', /attack 3 got through[\s\S]*is not used/],
    [{ TRIAL: '2' }, 'notrial', /Without a trial run/],
    [{ TO: '1.30.9+crs4.30.0' }, 'older', /is older than the running one/],
    [{ TO: '1.30.7+crs4.33.0' }, 'older', /is older than the running one/],
    [{}, 'build', /could not be named/],
  ]) {
    const r = run('deploy.sh', ['--waf'], more);
    assert.equal(r.code, 1, r.out); assert.match(r.out, text); assert.match(r.out, /Nothing was changed/);
    assert.deepEqual(fs.readdirSync(base).filter((n) => n.startsWith('cordon-build.')), [], 'no build folder left');
    assert.equal(note()?.code, code, r.out); assert.ok(Date.parse(note().at) > Date.now() - 60000);
    assert.ok(!calls().some((l) => / up /.test(l) || /^tag .*:local$/.test(l)), 'the running stack is untouched');
  }
  assert.ok(calls().some((l) => l.startsWith('build ') && l.includes(`BASE_IMAGE=${IMAGE}@${DIGEST}`)), 'built from exactly the checked digest');
});

test('--waf-auto: nothing to do without a newer image; a refused one is not tried again, one that could not be checked is', () => {
  const same = run('deploy.sh', ['--waf-auto'], { NEW: '0' });
  assert.equal(same.code, 0, same.out); assert.match(same.out, /already the newest/); assert.equal(note(), null);
  run('deploy.sh', ['--waf-auto'], { TRIAL: '1' });
  const first = note();
  assert.equal(first.code, 'trial'); assert.equal(first.digest, DIGEST);
  const again = run('deploy.sh', ['--waf-auto']);
  assert.equal(again.code, 0); assert.match(again.out, /already tried and refused/); assert.deepEqual(note(), first);
  assert.match(run('deploy.sh', ['--waf'], { TRIAL: '1' }).out, /is not used/, 'by hand it is tried again');
  run('deploy.sh', ['--waf-auto'], { SIG: '1', SIG_SAYS: 'i/o timeout' });
  fs.writeFileSync(file('data/agent/waf-update.json'), JSON.stringify({ at: 'x', code: 'unchecked', digest: DIGEST }));
  assert.match(run('deploy.sh', ['--waf-auto'], { TRIAL: '1' }).out, /is not used/);
});

test('--waf-auto: what may pass is tried again, other changes on the server and a second deploy.sh stop it', () => {
  for (const more of [{ TRIAL: '2' }, { BUILD_RC: '1' }, { SIG: '1', SIG_SAYS: 'no signatures found' }]) {
    run('deploy.sh', ['--waf-auto'], more);
    assert.doesNotMatch(run('deploy.sh', ['--waf-auto']).out, /already tried/, JSON.stringify(more));
  }
  const same = run('deploy.sh', ['--waf-auto'], { HAVE: '0000000000000000', NEW: '0' });
  assert.match(same.out, /already the newest/, 'without a new image nothing is wrong with edited settings'); assert.equal(note().code, 'ok', 'and an earlier failure is over');
  const edited = run('deploy.sh', ['--waf-auto'], { HAVE: '0000000000000000' });
  assert.equal(edited.code, 1); assert.equal(note().code, 'settings');
  assert.ok(!/are changed since|settings on the server/i.test(run('deploy.sh', ['--waf'], { HAVE: '0000000000000000', TRIAL: '1' }).out), 'by hand it goes on');
  fs.writeFileSync(file('nginx/Dockerfile'), fs.readFileSync(file('nginx/Dockerfile'), 'utf8') + '\n');
  try { assert.equal(run('deploy.sh', ['--waf-auto']).code, 1); assert.equal(note().code, 'changes'); } finally { execFileSync('git', ['checkout', '-q', '--', '.'], { cwd: repo, env }); }
  // a run by hand holds the lock: exit 75, nothing noted
  fs.rmSync(file('data/agent/waf-update.json')); const lock = path.join(base, 'lock/cordon-deploy.lock');
  const other = spawn('sh', ['-c', 'sleep 30; :', 'cordon-deploy.test'], { stdio: 'ignore' });
  fs.mkdirSync(lock); fs.writeFileSync(path.join(lock, 'pid'), String(other.pid));
  try { assert.equal(run('deploy.sh', ['--waf-auto']).code, 75); assert.equal(note(), null); assert.equal(run('deploy.sh', ['--waf']).code, 1); } finally { other.kill(); fs.rmSync(lock, { recursive: true, force: true }); }
});

test('a result file that is a link is not followed', () => {
  fs.writeFileSync(path.join(base, 'target'), 'keep'); fs.symlinkSync(path.join(base, 'target'), file('data/agent/waf-update.json'));
  run('deploy.sh', ['--waf'], { TRIAL: '1' });
  assert.equal(fs.readFileSync(path.join(base, 'target'), 'utf8'), 'keep'); assert.equal(note().code, 'trial');
});
