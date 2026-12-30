// Server without a LAN (rented server, NET_MODE=hosted): setup.sh writes an installation with published ports, the dashboard never
// ends up on a public address, --apply takes only what exists there, and nginx trusts no network by itself. A LAN installation stays
// as it was. Runs the real scripts; docker, ip, ss, id and chown are small stand-ins.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { appliedState } from '../local-nets.mjs';
import { STACK_KEYS, stackKeyFits } from '../sites.mjs';

const ROOT = new URL('../../../', import.meta.url).pathname;
const DOCKER = `echo "$*" >> "$LOG"
case "$1 $2" in
  "compose version") exit 0 ;;
  "compose up"|"compose stop"|"compose rm"|"compose down") exit 0 ;;
  "info -f") echo "\${SECOPT:-[name=seccomp]}"; exit 0 ;;
  "version -f") echo "\${DOCKER_V:-29.1.0}"; exit 0 ;;
  "network ls") echo n1; exit 0 ;;
  "network inspect") for l in "$@"; do :; done; [ "$l" = n1 ] && { echo "\${USED:-172.17.0.0/16} "; exit 0; }; [ -e "$NETS/$l" ] || exit 1; echo '192.0.2.0/24|'; exit 0 ;;
  "network create") for l in "$@"; do :; done; : > "$NETS/$l"; exit 0 ;;
esac
exit 1`;
const IP = `case "$*" in
  "-4 route show default") echo "default via 203.0.113.1 dev eth0" ;;
  "-4 route show") printf 'default via 203.0.113.1 dev eth0\\n203.0.113.0/24 dev eth0 scope link\\n%s\\n' "$ROUTE" ;;
  "-4 -o addr show dev eth0") echo "2: eth0    inet \${ETH:-203.0.113.10}/24 scope global eth0" ;;
  "-4 -o addr show") printf '1: lo    inet 127.0.0.1/8 scope host lo\\n2: eth0    inet %s/24 scope global eth0\\n3: wg0    inet 10.8.0.1/24 scope global wg0\\n' "\${ETH:-203.0.113.10}" ;;
esac`;
let base, dir, env;
const p = (n) => path.join(dir, n);
const read = (n) => (fs.existsSync(p(n)) ? fs.readFileSync(p(n), 'utf8') : null);
const val = (file, key) => new RegExp(`^${key}=(.*)$`, 'm').exec(read(file) ?? '')?.[1]?.replace(/^"|"$/g, '');
const log = () => fs.readFileSync(env.LOG, 'utf8').split('\n');
const run = (args, more = {}, input = '') => {
  const r = spawnSync('sh', [p('setup.sh'), ...args], { env: { ...env, SETUP_TEST: '1', SETUP_SYS_NET: path.join(base, 'net'), ...more }, input, encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
};
const HOSTED = { NET_MODE: 'hosted', ADMIN_EMAIL: 'admin@example.com', TZ: 'UTC', LANG_UI: 'en' };
const defaults = (more = {}) => run(['--defaults'], { ...HOSTED, ...more });
const wizard = (answers, more = {}) => run(['--wizard'], { LANG_UI: 'en', SETUP_ANSWERS_FROM_STDIN: '1', ...more }, `${answers.join('\n')}\n`);

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-hosted-'));
  const bin = path.join(base, 'bin'); fs.mkdirSync(bin); fs.mkdirSync(path.join(base, 'net/eth0'), { recursive: true });
  const real = execFileSync('which', ['stat'], { encoding: 'utf8' }).trim();
  const stub = (n, b) => fs.writeFileSync(path.join(bin, n), `#!/bin/sh\n${b}\n`, { mode: 0o755 });
  stub('docker', DOCKER); stub('ip', IP); stub('id', 'echo 0'); stub('chown', 'exit 0'); stub('ping', 'exit 1'); stub('sleep', 'exit 0');
  stub('ss', 'for i in $BUSY; do echo "LISTEN 0 511 0.0.0.0:$i 0.0.0.0:*"; done');
  stub('stat', `[ "$2" = %u ] && { echo 0; exit 0; }; exec ${real} "$@"`);
  env = { PATH: `${bin}:${process.env.PATH}`, NETS: path.join(base, 'nets'), LOG: path.join(base, 'docker.log'), HOME: base };
});
after(() => fs.rmSync(base, { recursive: true, force: true }));
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(base, 'c-'));
  fs.rmSync(env.NETS, { recursive: true, force: true }); fs.mkdirSync(env.NETS); fs.writeFileSync(env.LOG, '');
  for (const f of ['setup.sh', 'docker-compose.yml', '.env.example', 'monitor/setup.sh', 'monitor/.env.example', 'fail2ban/jail.d', 'nginx/entrypoint', 'nginx/scripts']) fs.cpSync(path.join(ROOT, f), p(f), { recursive: true });
});

test('--defaults needs only an e-mail address; two small networks of their own, no network interface, nothing private is trusted', () => {
  const r = defaults(); assert.equal(r.code, 0, r.out);
  for (const f of ['.env', 'monitor/.env']) assert.deepEqual([val(f, 'NET_MODE'), val(f, 'COMPOSE_FILE')], ['hosted', 'docker-compose.yml:docker-compose.hosted.yml'], f);
  assert.deepEqual(['LAN_SUBNET', 'LAN_GATEWAY', 'CORDON_IP', 'LAN_PARENT', 'LAN_DNS_1', 'F2B_IGNORE_IP'].map((k) => val('.env', k)), ['172.30.250.0/29', '172.30.250.1', '172.30.250.2', '', '9.9.9.9', '127.0.0.1/8 ::1']);
  assert.deepEqual(['MONITOR_SUBNET', 'MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_LAN_NETWORK', 'MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT'].map((k) => val('monitor/.env', k)),
    ['172.30.250.8/29', '172.30.250.10', '', 'cordon-monitor-lan', '127.0.0.1', '8080', '8443']);
  const nets = log().filter((l) => l.startsWith('network create'));
  assert.deepEqual(nets, ['network create cordon', 'network create -d bridge --subnet=172.30.250.0/29 --gateway=172.30.250.1 cordon-lan', 'network create -d bridge --subnet=172.30.250.8/29 --gateway=172.30.250.9 cordon-monitor-lan']);
  assert.match(r.out, /ssh -L 8080:127\.0\.0\.1:8080/); assert.match(r.out, /no AAAA record/); assert.doesNotMatch(r.out, /LAN only|macvlan/);
  assert.match(read('fail2ban/jail.d/00-ignore.local'), /^ignoreip = 127\.0\.0\.1\/8 ::1$/m);
  const again = run([]); assert.equal(again.code, 0, again.out); // and once more with .env present
});

test('the own networks keep clear of what the server and Docker use', () => {
  assert.equal(defaults({ USED: '172.30.0.0/16', ROUTE: '172.16.0.0/12 dev wg1 scope link' }).code, 0);
  assert.equal(val('.env', 'LAN_SUBNET'), '10.213.250.0/29');
});

test('the dashboard never gets a public address or every address; an address must belong to this server', () => {
  for (const MONITOR_BIND of ['0.0.0.0', '203.0.113.10', '::', '10.9.0.1', '127.0.0.2']) {
    const r = defaults({ MONITOR_BIND }); assert.equal(r.code, 1, MONITOR_BIND); assert.match(r.out, /Invalid values:.*MONITOR_BIND.*nothing written/); assert.equal(read('.env'), null);
  }
  for (const bad of [{ MONITOR_PORT: '443' }, { MONITOR_PORT: '8443' }, { CORDON_BIND: 'x' }, { NET_MODE: 'cloud' }]) assert.equal(defaults(bad).code, 1, JSON.stringify(bad));
  const r = defaults({ MONITOR_BIND: '10.8.0.1', CORDON_BIND: '203.0.113.10' }); assert.equal(r.code, 0, r.out);
  assert.match(r.out, /http:\/\/10\.8\.0\.1:8080\/ +\(VPN only\)/); assert.equal(val('.env', 'CORDON_BIND'), '203.0.113.10');
  // written by hand afterwards: the network step of the dashboard stops
  fs.writeFileSync(p('monitor/.env'), read('monitor/.env').replace('MONITOR_BIND=10.8.0.1', 'MONITOR_BIND=0.0.0.0'));
  const m = spawnSync('sh', [p('monitor/setup.sh')], { env, encoding: 'utf8' }); assert.equal(m.status, 1); assert.match(m.stdout, /never a public one/);
});

test('a private address on the internet interface is refused: the provider may map the public one to it', () => {
  const ETH = '10.0.0.5';
  const r = defaults({ MONITOR_BIND: ETH, ETH }); assert.equal(r.code, 1); assert.match(r.out, /MONITOR_BIND\(on the internet interface/); assert.equal(read('.env'), null);
  const w = wizard(['2', ETH, '10.8.0.1', '', '', '', 'UTC', 'admin@example.com', '', '', '', 'y'], { ETH });
  assert.equal(w.code, 0, w.out); assert.match(w.out, /map the public address to it/); assert.equal(val('monitor/.env', 'MONITOR_BIND'), '10.8.0.1');
  pend(`MONITOR_BIND=${ETH}\n`); const a = apply({ ETH }); assert.equal(a.code, 1); assert.match(a.out, /could be public.*nothing applied/); assert.equal(val('monitor/.env', 'MONITOR_BIND'), '10.8.0.1');
});

test('rootless Docker is refused, an old one and a taken port 443 are named', () => {
  const r = defaults({ SECOPT: '[name=seccomp name=rootless]' }); assert.equal(r.code, 1); assert.match(r.out, /rootless/); assert.equal(read('.env'), null);
  const o = defaults({ DOCKER_V: '24.0.2', BUSY: '22 443' }); assert.equal(o.code, 0, o.out); assert.match(o.out, /Docker 24\.0\.2/); assert.match(o.out, /port 443/);
});

test('wizard: a public address on the interface suggests the rented server; a taken dashboard port is skipped', () => {
  // kind, dashboard address, port, two DNS, time zone, account, no token, no site, images, write
  const r = wizard(['', '203.0.113.10', '10.8.0.1', '', '', '', 'UTC', 'admin@example.com', '', '', '', 'y'], { BUSY: '8080 18443' });
  assert.equal(r.code, 0, r.out); assert.match(r.out, /1 or 2 \[2\]/); assert.match(r.out, /Invalid value\. 127\.0\.0\.1 or an address of this server in a VPN/);
  assert.deepEqual([val('.env', 'NET_MODE'), val('monitor/.env', 'MONITOR_BIND'), val('monitor/.env', 'MONITOR_PORT')], ['hosted', '10.8.0.1', '8081']);
  assert.match(r.out, /public address of this server \(203\.0\.113\.10\)/);
  // a private one: the LAN, as always – and a cloud server behind the provider's NAT can still choose 2
  fs.rmSync(p('.env')); const l = wizard(['1'], { ETH: '192.168.1.5' }); assert.match(l.out, /1 or 2 \[1\]/);
});

test('a LAN installation is written as before: macvlan, no second compose file', () => {
  const r = run(['--defaults'], { LANG_UI: 'en', CORDON_IP: '192.0.2.11', LAN_PARENT: 'eth0', LAN_SUBNET: '192.0.2.0/24', LAN_GATEWAY: '192.0.2.1', MONITOR_IP: '192.0.2.12', ADMIN_EMAIL: 'admin@example.com', TZ: 'UTC' });
  assert.equal(r.code, 0, r.out);
  for (const f of ['.env', 'monitor/.env']) assert.deepEqual([val(f, 'NET_MODE'), val(f, 'COMPOSE_FILE')], [undefined, undefined]);
  assert.ok(log().includes('network create -d macvlan --subnet=192.0.2.0/24 --gateway=192.0.2.1 -o parent=eth0 cordon-lan'));
  assert.equal(val('monitor/.env', 'MONITOR_LAN_NETWORK'), 'cordon-lan'); assert.match(r.out, /http:\/\/192\.0\.2\.12\/ +\(LAN only\)/);
});

const pend = (text) => { fs.mkdirSync(p('data/agent'), { recursive: true }); fs.chmodSync(p('data/agent'), 0o700); fs.writeFileSync(p('data/agent/stack.env'), text, { mode: 0o600 }); };
const apply = (more) => run(['--apply', '--yes'], more);
test('--apply: another address of the dashboard and a time zone; no network is touched', () => {
  assert.equal(defaults().code, 0); fs.writeFileSync(env.LOG, '');
  pend('MONITOR_BIND=10.8.0.1\nMONITOR_PORT=8090\nTZ=Europe/Vienna\n');
  const r = apply(); assert.equal(r.code, 0, r.out);
  assert.deepEqual([val('monitor/.env', 'MONITOR_BIND'), val('monitor/.env', 'MONITOR_PORT'), val('.env', 'TZ')], ['10.8.0.1', '8090', 'Europe/Vienna']);
  assert.ok(!log().some((l) => /^network (create|rm)/.test(l))); assert.ok(log().includes('compose up -d --no-build')); assert.match(r.out, /http:\/\/10\.8\.0\.1:8090\//);
});
test('--apply refuses, before anything is written: public or missing address, taken or equal port, LAN values here and published ports in a LAN', () => {
  assert.equal(defaults().code, 0); const was = [read('.env'), read('monitor/.env')];
  for (const [text, why, more] of [['MONITOR_BIND=203.0.113.10', /invalid value/], ['MONITOR_BIND=0.0.0.0', /invalid value/], ['MONITOR_BIND=10.8.0.7', /no address of this server/], ['MONITOR_PORT=9000', /Port 9000 is in use/, { BUSY: '9000' }],
    ['MONITOR_PORT=8443', /must differ/], ['CORDON_IP=192.0.2.9', /does not exist in this kind/], ['LAN_PARENT=eth0', /does not exist in this kind/]]) {
    pend(`${text}\n`); const r = apply(more); assert.equal(r.code, 1, text); assert.match(r.out, why); assert.match(r.out, /nothing applied/);
  }
  assert.deepEqual([read('.env'), read('monitor/.env')], was);
  fs.writeFileSync(p('.env'), read('.env').replace(/^NET_MODE=.*$/m, '')); pend('MONITOR_BIND=10.8.0.1\n');
  assert.match(apply().out, /does not exist in this kind/);
});

test('stack settings: each kind of installation has its own; everything else exists in both', () => {
  const only = (hosted) => Object.keys(STACK_KEYS).filter((k) => stackKeyFits(k, hosted) && !stackKeyFits(k, !hosted));
  assert.deepEqual(only(true), ['MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT']);
  assert.deepEqual(only(false), ['CORDON_IP', 'LAN_PARENT', 'LAN_SUBNET', 'LAN_GATEWAY', 'MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY']);
  const sh = fs.readFileSync(path.join(ROOT, 'setup.sh'), 'utf8');
  assert.equal(/^HOSTED_ONLY="(.*)"$/m.exec(sh)[1], only(true).join(' ')); assert.equal(/^LAN_ONLY="(.*)"$/m.exec(sh)[1], only(false).join(' '));
});

// ── nginx ──
const V4 = 'default via 172.30.250.1 dev eth0\n172.30.250.0/29 dev eth0 scope link  src 172.30.250.2\n172.18.0.0/16 dev eth1 scope link  src 172.18.0.2\n';
function nets(more = {}, list) {
  const d = fs.mkdtempSync(path.join(base, 'n-')), f = (n) => path.join(d, n);
  fs.mkdirSync(f('bin')); fs.writeFileSync(f('v4'), V4);
  fs.writeFileSync(f('bin/ip'), `#!/bin/sh\ncase "$*" in "-4 route show") cat "${f('v4')}" ;; "-6 route show") echo "fd00:18::/64 dev eth1 metric 256" ;; esac\n`, { mode: 0o755 });
  if (list !== undefined) fs.writeFileSync(f('list'), list);
  const e = { PATH: `${f('bin')}:${process.env.PATH}`, NET_MODE: 'hosted', LAN_SUBNET: '172.30.250.0/29', ...more };
  execFileSync('sh', [path.join(ROOT, 'nginx/scripts/app-nets.sh'), f('apps')], { env: e });
  const out = execFileSync('sh', [path.join(ROOT, 'nginx/scripts/local-nets.sh'), f('geo'), f('int'), f('list'), f('apps')], { env: e, encoding: 'utf8' });
  const lines = (n) => fs.readFileSync(f(n), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  return { out, apps: lines('apps'), geo: lines('geo'), int: lines('int'), state: appliedState(fs.readFileSync(f('int'), 'utf8')) };
}
test('nginx: every attached network is closed, also the one with the published port; nothing private is local by itself', () => {
  const r = nets(); assert.deepEqual(r.apps, ['172.18.0.0/16 0;', '172.30.250.0/29 0;']); assert.deepEqual([r.int, r.geo, r.state.list], [[], [], 'default']);
  assert.deepEqual(nets({ LOCAL_NETS: '10.8.0.0/24' }).int, ['10.8.0.0/24 1;']);
  assert.deepEqual(nets({ NET_MODE: 'lan' }).apps, ['172.18.0.0/16 0;']); // the same networks in a LAN
});
test('nginx: a saved list decides; an entry inside the own networks is left out; a damaged list makes nothing local', () => {
  const list = (...l) => `# cordon local networks 1\n${l.map((x) => `${x}\n`).join('')}end\n`;
  const r = nets({}, list('vpn 10.8.0.0/24', 'lan 172.30.250.1'));
  assert.deepEqual(r.int, ['10.8.0.0/24 1;', '::1/128 1;', 'fd00:18::/64 0;']); assert.deepEqual(r.state, { list: 'saved', count: 2, leftOut: ['172.30.250.1'] });
  const bad = nets({}, 'x\n'); assert.deepEqual(bad.int, ['::1/128 1;', 'fd00:18::/64 0;']); assert.equal(bad.state.list, 'damaged'); assert.match(bad.out, /no network is local/);
});

test('the second compose files publish exactly these ports, IPv4 only', () => {
  const ports = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8').split('\n').filter((l) => /^ {6}- "/.test(l)).map((l) => l.trim());
  assert.deepEqual(ports('docker-compose.hosted.yml'), ['- "${CORDON_BIND:-0.0.0.0}:443:443"']);
  assert.deepEqual(ports('monitor/docker-compose.hosted.yml'), ['- "${MONITOR_BIND:-127.0.0.1}:${MONITOR_PORT:-8080}:80"', '- "${MONITOR_BIND:-127.0.0.1}:${MONITOR_HTTPS_PORT:-8443}:443"']);
  for (const f of ['docker-compose.yml', 'monitor/docker-compose.yml']) assert.doesNotMatch(fs.readFileSync(path.join(ROOT, f), 'utf8'), /^\s+ports:/m, f);
});
