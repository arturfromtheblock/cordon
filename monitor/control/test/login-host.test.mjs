// The sign-in service on the server: setup.sh --apply switches it on and off, deploy.sh keeps it in step and refuses to go back
// to a version that knows no sign-in while sites are protected. Runs the real scripts in throwaway folders; docker, chown, stat,
// sudo, id and sleep are small stand-ins. Run: node --test 'monitor/control/test/*.test.mjs'
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
let base, env, dir;
const file = (n) => path.join(dir, n);
const put = (n, t, mode = 0o600) => { fs.mkdirSync(path.dirname(file(n)), { recursive: true }); fs.writeFileSync(file(n), t, { mode }); };
const read = (n) => { try { return fs.readFileSync(file(n), 'utf8'); } catch { return null; } };
const run = (script, args, more = {}) => { const r = spawnSync('sh', [file(script), ...args], { env: { ...env, ...more }, encoding: 'utf8', cwd: dir }); return { code: r.status, out: r.stdout + r.stderr }; };
const calls = (re = /./) => { try { return fs.readFileSync(path.join(base, 'docker.log'), 'utf8').split('\n').filter((l) => l && re.test(l)); } catch { return []; } };
const profiles = () => /^COMPOSE_PROFILES=(.*)$/m.exec(read('.env') ?? '')?.[1];

// LOGIN: the container exists · NO_IMAGE/NO_PULL · REFUSED: the service does not accept its settings · SILENT: it does not answer
const DOCKER = `
echo "$*" >> "$LOG"
for last in "$@"; do :; done
case "$1 $2" in
  "compose version") exit 0 ;;
  "compose exec") echo "{\\"version\\":\\"$(cat "$HOME/version")\\"}"; exit 0 ;;
  "compose "*) case "$*" in *" up "*login*) touch "$HOME/up" ;; esac; exit 0 ;;
  "network inspect") [ "$last" != edge-lan ]; exit ;;
  "container inspect") [ "$last" = cordon-login ] && [ -n "$LOGIN" ]; exit ;;
  "inspect "*) case "$*" in *edge-nginx*) exit 1 ;; *Health.Status*) echo healthy ;; *cordon.version*) cat "$HOME/version" ;; *State.Running*) echo true ;; esac; exit 0 ;;
  "image inspect") case "$*" in *authelia*) [ -z "$NO_IMAGE" ] ;; *.Id*) echo id ;; esac; exit ;;
  "pull "*) [ -z "$NO_PULL" ]; exit ;;
  "exec cordon-nginx") case "$*" in *cordon-login*) [ -z "$SILENT" ] && { [ -z "$SILENT_AFTER" ] || [ ! -e "$HOME/up" ]; }; exit ;; esac; exit 0 ;;
  "run --rm") case "$*" in
      *"config validate"*) [ -z "$REFUSED" ] && exit 0; printf 'Error\\n\\nConfiguration parsed and loaded with errors:\\n - session: domain x\\n'; exit 1 ;;
      *"--entrypoint node"*) while [ "$1" != -e ]; do shift; done; [ -z "$NO_NODE" ] || exit 1; exec node "$@" ;; esac; exit 0 ;;
esac
exit 0`;

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-login-host-'));
  const bin = path.join(base, 'bin');
  for (const d of [bin, path.join(base, 'net/eth0'), path.join(base, 'lock')]) fs.mkdirSync(d, { recursive: true });
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  const real = (c) => execFileSync('which', [c], { encoding: 'utf8' }).trim();
  stub('docker', DOCKER); stub('sleep', 'exit 0'); stub('chown', 'exit 0');
  stub('sudo', '[ "$1" = -u ] && shift 2; exec "$@"');
  stub('stat', `[ "$2" = %u ] && { echo 0; exit 0; }; exec ${real('stat')} "$@"`);
  stub('id', '[ "$1" = -u ] && { echo 0; exit 0; }; exec /usr/bin/id "$@"');
  env = { PATH: `${bin}:${process.env.PATH}`, HOME: base, LOG: path.join(base, 'docker.log'), SETUP_TEST: '1', SETUP_SYS_NET: path.join(base, 'net'), CORDON_LOCK_DIR: path.join(base, 'lock'),
    GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_AUTHOR_NAME: 'T', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 'T', GIT_COMMITTER_EMAIL: 't@example.com' };
});
beforeEach(() => { fs.rmSync(path.join(base, 'docker.log'), { force: true }); fs.rmSync(path.join(base, 'up'), { force: true }); });
after(() => fs.rmSync(base, { recursive: true, force: true }));

// ── setup.sh --apply ──
const ENV = 'CORDON_IP=192.0.2.10\nLAN_PARENT=eth0\nLAN_SUBNET=192.0.2.0/24\nLAN_GATEWAY=192.0.2.1\nLAN_DNS_1=192.0.2.1\nLAN_DNS_2=192.0.2.1\nTZ=UTC\n';
function stack(name, pending, more = '') {
  dir = path.join(base, name); fs.mkdirSync(dir, { recursive: true });
  for (const f of ['setup.sh', 'docker-compose.yml']) fs.copyFileSync(path.join(ROOT, f), file(f));
  put('.env', ENV + more); put('data/agent/stack.env', `# x\n${pending}\n`); fs.chmodSync(file('data/agent'), 0o700);
  put('data/login/config/configuration.yml', '{}\n'); put('data/login/config/users.yml', '{}\n');
}
const apply = (more) => run('setup.sh', ['--apply', '--yes'], more);

test('apply: on – checked before anything is written, then started; nothing waits any more', () => {
  stack('on', 'COMPOSE_PROFILES=login');
  const r = apply();
  assert.equal(r.code, 0, r.out); assert.equal(profiles(), 'login'); assert.equal(read('data/agent/stack.env'), null);
  const l = calls(), check = l.findIndex((x) => /--network none .*authelia\/authelia:4\.\S+@sha256:[0-9a-f]{64} config validate/.test(x)), up = l.findIndex((x) => /^compose up -d --no-build$/.test(x));
  assert.ok(check >= 0 && up > check, l.join('\n')); assert.match(r.out, /sign-in service is running/);
  assert.equal(calls(/^pull|^stop|^rm/).length, 0);
});

test('apply: on – no settings, no image or refused settings: nothing is written or started', () => {
  for (const [name, more, text, prep] of [
    ['nofile', {}, /settings of the sign-in service are missing/, () => fs.rmSync(file('data/login/config/configuration.yml'))],
    ['noimage', { NO_IMAGE: '1', NO_PULL: '1' }, /could not be fetched/, () => {}],
    ['refused', { REFUSED: '1' }, /domain x[^]*does not accept its settings/, () => {}],
  ]) {
    stack(name, 'COMPOSE_PROFILES=login\nTZ=Europe/Berlin'); prep(); fs.rmSync(path.join(base, 'docker.log'), { force: true });
    const r = apply(more);
    assert.equal(r.code, 1, name); assert.match(r.out, text); assert.match(r.out, /nothing applied/);
    assert.equal(read('.env'), ENV); assert.match(read('data/agent/stack.env'), /COMPOSE_PROFILES=login/); assert.equal(calls(/^compose up/).length, 0);
  }
});

test('apply: a service that does not answer is said, not hidden', () => {
  stack('silent', 'COMPOSE_PROFILES=login'); const r = apply({ SILENT: '1' });
  assert.equal(r.code, 0, r.out); assert.match(r.out, /WARNING: the sign-in service does not answer/);
});

test('apply: off – the container is stopped and removed, "up" alone would leave it running', () => {
  stack('off', 'COMPOSE_PROFILES=', 'COMPOSE_PROFILES=login\n'); const r = apply({ LOGIN: '1' });
  assert.equal(r.code, 0, r.out); assert.equal(profiles(), '');
  assert.deepEqual(calls(/cordon-login/).slice(-2), ['stop -t 10 cordon-login', 'rm cordon-login']); assert.equal(calls(/validate/).length, 0);
});

test('apply: profiles of an own override file stay, in both directions and for other settings', () => {
  stack('own-on', 'COMPOSE_PROFILES=login', 'COMPOSE_PROFILES="mine, other"\n'); assert.equal(apply().code, 0); assert.equal(profiles(), 'mine,other,login');
  stack('own-off', 'COMPOSE_PROFILES=', 'COMPOSE_PROFILES=mine,login,other\n'); assert.equal(apply({ LOGIN: '1' }).code, 0); assert.equal(profiles(), 'mine,other');
  fs.rmSync(path.join(base, 'docker.log'));
  stack('own-tz', 'TZ=Europe/Berlin', 'COMPOSE_PROFILES=mine,login\n'); const r = apply({ LOGIN: '1' });
  assert.equal(r.code, 0, r.out); assert.equal(profiles(), 'mine,login'); assert.equal(calls(/^stop|validate/).length, 0, 'the service is left alone');
});

test('apply: only "login" or nothing can be switched', () => {
  for (const v of ['other', 'login,other', '*', 'login $(id)']) { stack('bad', `COMPOSE_PROFILES=${v}`); const r = apply(); assert.equal(r.code, 1, v); assert.match(r.out, /invalid value for COMPOSE_PROFILES/); assert.equal(read('.env'), ENV); }
});

// ── deploy.sh ──
const SITES = { version: 1, sites: [
  { id: 'login', kind: 'login', enabled: true, domains: ['login.example.com'], upstream: '' },
  { id: 'shop', enabled: true, domains: ['shop.example.com', 'www.example.com'], upstream: 'shop:80', login: { mode: 'all', free: [] } },
  { id: 'open', enabled: true, domains: ['open.example.com'], upstream: 'open:80', login: null },
] };
/** a repository with v1.2.2 (knows no sign-in), v1.2.3 (running) and v1.2.4 */
function repo(name, sites = SITES) {
  dir = path.join(base, name); fs.mkdirSync(file('monitor/control'), { recursive: true }); fs.mkdirSync(path.join(base, `${name}.git`));
  const git = (...a) => execFileSync('git', a, { cwd: dir, env, encoding: 'utf8' }).trim();
  execFileSync('git', ['init', '-q', '--bare', path.join(base, `${name}.git`)], { env }); git('init', '-q', '-b', 'main'); git('remote', 'add', 'origin', path.join(base, `${name}.git`));
  const compose = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
  put('.gitignore', '.env\ndata/\n');
  for (const f of ['deploy.sh', 'nginx/Dockerfile']) { fs.mkdirSync(path.dirname(file(f)), { recursive: true }); fs.copyFileSync(path.join(ROOT, f), file(f)); }
  for (const v of ['v1.2.2', 'v1.2.3', 'v1.2.4']) {
    put('monitor/x', v); put('docker-compose.yml', v === 'v1.2.2' ? compose.replace(/ {2}login:\n {4}profiles[^]*?\n\n(?=networks:)/, '') : `${compose}# ${v}\n`); if (v !== 'v1.2.2') put('monitor/control/login.mjs', '');
    git('add', '-A'); git('commit', '-q', '-m', v); git('tag', v);
  }
  git('push', '-q', 'origin', 'main', '--tags'); git('checkout', '-q', '--detach', 'v1.2.3');
  put('.env', 'COMPOSE_PROFILES=login\n'); put('monitor/.env', ''); fs.mkdirSync(file('data/agent'), { recursive: true });
  if (sites) put('data/control/sites.json', JSON.stringify(sites, null, 2), 0o644); fs.writeFileSync(path.join(base, 'version'), 'v1.2.3');
  return git;
}
const deploy = (args, more = {}) => { fs.writeFileSync(path.join(base, 'version'), more.V ?? args.find((a) => /^v/.test(a))); return run('deploy.sh', args, { LOGIN: '1', ...more }); };

test('back below v1.2.3 with protected sites: refused, the sites are named, nothing is touched', () => {
  const git = repo('refuse');
  let r = deploy(['--unsigned', 'v1.2.2']);
  assert.equal(r.code, 1, r.out); assert.match(r.out, /shop\.example\.com www\.example\.com/); assert.match(r.out, /login\.example\.com/); assert.doesNotMatch(r.out, /open\.example\.com/);
  assert.match(r.out, /deploy\.sh --unsigned v1\.2\.2 --open-protected-sites/); assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.2.3')); assert.equal(calls(/^build|compose up/).length, 0);
  assert.deepEqual(JSON.parse(read('data/control/sites.json')), SITES);
  r = deploy(['--unsigned', 'v1.2.2'], { NO_NODE: '1' }); assert.equal(r.code, 1); assert.match(r.out, /could not be read/, 'refused without the names too');
  // minified, or something in the field that nobody knows
  put('data/control/sites.json', JSON.stringify([SITES.sites[1]])); assert.equal(deploy(['--unsigned', 'v1.2.2']).code, 1);
  put('data/control/sites.json', JSON.stringify([{ ...SITES.sites[1], login: 'x' }])); assert.equal(deploy(['--unsigned', 'v1.2.2']).code, 1);
});

test('… with --open-protected-sites: the sites lose the sign-in, the list before is kept, the service goes', () => {
  const git = repo('open'); put('data/agent/stack.env', '# x\nCOMPOSE_PROFILES=\n');
  const r = deploy(['--open-protected-sites', '--unsigned', 'v1.2.2']);
  assert.equal(r.code, 0, r.out); assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.2.2'));
  const now = JSON.parse(read('data/control/sites.json')); assert.deepEqual(now.sites.map((s) => s.id), ['shop', 'open']); assert.ok(now.sites.every((s) => !('login' in s)));
  assert.deepEqual(JSON.parse(read('data/agent/sites-protected.json')), SITES);
  assert.equal(read('data/agent/stack.env'), null, 'a setting the older setup.sh refuses'); assert.deepEqual(calls(/ cordon-login$/).slice(-2), ['stop -t 10 cordon-login', 'rm cordon-login']); assert.equal(calls(/compose up .*login/).length, 0);
});

test('… and when that fails, the sign-in is back', () => {
  const git = repo('back');
  const r = deploy(['--unsigned', 'v1.2.2', '--open-protected-sites'], { V: 'other' });
  assert.equal(r.code, 1, r.out); assert.match(r.out, /Automatic rollback/); assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.2.3'));
  assert.deepEqual(JSON.parse(read('data/control/sites.json')), SITES); assert.equal(calls(/compose up -d --no-build login$/).length, 1);
});

test("back to a version without the dashboard's own domain: that address alone goes, and is back when the update fails", () => {
  const list = { version: 1, sites: [{ id: 'dashboard', kind: 'dashboard', enabled: true, domains: ['cordon.example.com'], upstream: 'cordon-dashboard:9091' }, SITES.sites[2]] };
  repo('dash', list); let r = deploy(['--unsigned', 'v1.2.2']); assert.equal(r.code, 0, r.out); assert.match(r.out, /removed from the list of sites/);
  assert.deepEqual(JSON.parse(read('data/control/sites.json')), { version: 1, sites: [SITES.sites[2]] }); assert.deepEqual(JSON.parse(read('data/agent/sites-dashboard.json')), list);
  repo('dash-back', list); r = deploy(['--unsigned', 'v1.2.2'], { V: 'other' }); assert.equal(r.code, 1); assert.deepEqual(JSON.parse(read('data/control/sites.json')), list);
  // together with protected sites
  const both = { version: 1, sites: [list.sites[0], ...SITES.sites] };
  repo('dash-both', both); r = deploy(['--unsigned', 'v1.2.2', '--open-protected-sites'], { V: 'other' }); assert.equal(r.code, 1); assert.deepEqual(JSON.parse(read('data/control/sites.json')), both);
});

test('without protected sites going back is as before', () => {
  repo('free', { version: 1, sites: [SITES.sites[2]] }); const r = deploy(['--unsigned', 'v1.2.2']); assert.equal(r.code, 0, r.out); assert.doesNotMatch(r.out, /sign-in in front/);
  repo('none', null); assert.equal(deploy(['--unsigned', 'v1.2.2']).code, 0);
});

test('update: the service is updated only where it is on; an update after which it is silent goes back', () => {
  repo('upd'); let r = deploy(['--unsigned', 'v1.2.4']);
  assert.equal(r.code, 0, r.out); assert.equal(calls(/^compose up -d --no-build login$/).length, 1); assert.match(r.out, /sign-in service is running/);
  repo('upd-off'); put('.env', '\n'); fs.rmSync(path.join(base, 'docker.log')); r = deploy(['--unsigned', 'v1.2.4'], { LOGIN: '', NO_IMAGE: '1' });
  assert.equal(r.code, 0, r.out); assert.equal(calls(/authelia|login(?! )$/).filter((l) => /^pull|^compose/.test(l)).length, 0, 'neither fetched nor started');
  const git = repo('upd-bad'); fs.rmSync(path.join(base, 'up'), { force: true }); r = deploy(['--unsigned', 'v1.2.4'], { SILENT_AFTER: '1' });
  assert.equal(r.code, 1); assert.match(r.out, /no longer answers/); assert.equal(git('rev-parse', 'HEAD'), git('rev-parse', 'v1.2.3'));
});
