// nginx/scripts/app-nets.sh: the Docker networks nginx shares with applications are listed as "not internal", the LAN
// never is; without a usable LAN_SUBNET nothing is excluded. Runs the real script with a stand-in for "ip".
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SCRIPT = new URL('../../../nginx/scripts/app-nets.sh', import.meta.url).pathname;
const ROUTES = `default via 172.18.0.1 dev eth0
10.0.8.0/23 dev eth3 scope link  src 10.0.8.11
172.18.0.0/16 dev eth0 scope link  src 172.18.0.2
172.20.0.0/16 dev eth1 scope link  src 172.20.0.3
192.168.96.0/20 dev eth2 scope link  src 192.168.96.2
10.9.0.0/24 via 10.0.8.1 dev eth3
`;

function run(lan, routes = ROUTES, before) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'appnets-'));
  const bin = path.join(dir, 'bin'); fs.mkdirSync(bin);
  fs.writeFileSync(path.join(dir, 'routes'), routes);
  fs.writeFileSync(path.join(bin, 'ip'), `#!/bin/sh\n[ "$1 $2 $3" = "-4 route show" ] && cat "${path.join(dir, 'routes')}"\n`, { mode: 0o755 });
  const out = path.join(dir, 'cordon-app-nets.inc');
  if (before !== undefined) fs.writeFileSync(out, before);
  const env = { PATH: `${bin}:${process.env.PATH}` };
  if (lan !== undefined) env.LAN_SUBNET = lan;
  const log = execFileSync('sh', [SCRIPT, out], { env, encoding: 'utf8' });
  const text = fs.readFileSync(out, 'utf8');
  return { log, text, lines: text.split('\n').filter((l) => l && !l.startsWith('#')), out, env, dir };
}

test('app-nets: every attached network except the LAN is listed with 0 – routed networks and the default route are not', () => {
  const r = run('10.0.8.0/23');
  assert.deepEqual(r.lines, ['172.18.0.0/16 0;', '172.20.0.0/16 0;', '192.168.96.0/20 0;']);
  assert.match(r.log, /not internal: 172\.18\.0\.0\/16 172\.20\.0\.0\/16 192\.168\.96\.0\/20/);
  // every line is something nginx's geo block takes: "<ipv4 network> 0;"
  for (const l of r.lines) assert.match(l, /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2} 0;$/);
});

test('app-nets: nothing is excluded without a usable LAN_SUBNET (missing, no network, not one of this container\'s)', () => {
  for (const [lan, why] of [[undefined, /LAN_SUBNET is not set/], ['', /LAN_SUBNET is not set/], ['10.0.8.11', /not an IPv4 network/], ['10.0.8.0/23; rm -rf /', /not an IPv4 network/],
    ['10.0.8.0/33', /not an IPv4 network/], ['192.0.2.0/24', /is not a network of this container/]]) {
    const r = run(lan);
    assert.deepEqual(r.lines, [], String(lan));
    assert.match(r.log, why, String(lan));
    assert.match(r.text, /^# none: /m);
  }
});

test('app-nets: only the LAN attached → empty list; an unchanged list is not written again', () => {
  const only = run('10.0.8.0/23', '10.0.8.0/23 dev eth0 scope link  src 10.0.8.11\n');
  assert.deepEqual(only.lines, []);
  const r = run('10.0.8.0/23');
  const stat = fs.statSync(r.out);
  const again = execFileSync('sh', [SCRIPT, r.out], { env: r.env, encoding: 'utf8' });
  assert.equal(again, '', 'no log line when nothing changed');
  assert.equal(fs.statSync(r.out).ino, stat.ino, 'file not replaced');
});

test('app-nets: a network connected later is added, a removed one disappears', () => {
  const r = run('10.0.8.0/23', '10.0.8.0/23 dev eth1 scope link\n172.18.0.0/16 dev eth0 scope link\n');
  assert.deepEqual(r.lines, ['172.18.0.0/16 0;']);
  fs.writeFileSync(path.join(r.dir, 'routes'), '10.0.8.0/23 dev eth1 scope link\n172.30.5.0/24 dev eth2 scope link\n');
  execFileSync('sh', [SCRIPT, r.out], { env: r.env });
  assert.deepEqual(fs.readFileSync(r.out, 'utf8').split('\n').filter((l) => l && !l.startsWith('#')), ['172.30.5.0/24 0;']);
});

test('app-nets: odd output of "ip" never reaches the file', () => {
  const r = run('10.0.8.0/23', '10.0.8.0/23 dev eth0\n172.18.0.0/16;}evil dev eth1\n999.1.1.1/8 dev eth2\n172.19.0.0/16 dev eth3 scope link\nunreachable 10.1.0.0/16\n');
  // only real IPv4 networks are written – one line nginx cannot read would keep it from starting
  assert.deepEqual(r.lines, ['172.19.0.0/16 0;']);
  assert.ok(!r.text.includes('evil') && !r.text.includes('unreachable'));
});

test('template includes the list in both geo blocks, the entrypoint writes it before nginx starts, the watcher keeps it current', () => {
  const tpl = fs.readFileSync(new URL('../../../nginx/templates/conf.d/default.conf.template', import.meta.url), 'utf8');
  const block = (name) => { const i = tpl.indexOf(`geo ${name} {`); return tpl.slice(i, tpl.indexOf('\n}', i)); };
  for (const g of ['$geo_ok', '$cordon_internal']) assert.ok(block(g).includes('include /etc/nginx/conf.d/cordon-app-nets.inc;'), g);
  const ep = fs.readFileSync(new URL('../../../nginx/entrypoint/90-cordon.sh', import.meta.url), 'utf8');
  assert.ok(ep.indexOf('sh /opt/cordon/app-nets.sh') > 0 && ep.indexOf('sh /opt/cordon/app-nets.sh') < ep.indexOf('nohup sh /opt/cordon/watch.sh'));
  const w = fs.readFileSync(new URL('../../../nginx/scripts/watch.sh', import.meta.url), 'utf8');
  assert.ok(w.includes('sh /opt/cordon/app-nets.sh') && w.includes('/etc/nginx/conf.d/cordon-app-nets.inc'));
  const dc = fs.readFileSync(new URL('../../../docker-compose.yml', import.meta.url), 'utf8');
  assert.ok(dc.includes('LAN_SUBNET: ${LAN_SUBNET:-}'));
});
