// Attack protection: the setting, the attack mode in the site files, the container of the early drop and its list.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import * as P from '../protect.mjs';
import { ATTACK_BASE, renderSite } from '../sites.mjs';

const root = new URL('../../../', import.meta.url);
const CASES = JSON.parse(readFileSync(new URL('monitor/app/test/fixtures/protect-cases.json', root), 'utf8'));
const NOW = Date.parse('2026-01-10T12:00:00Z'), MIN = 60000;
const site = (over = {}) => ({ id: 'app', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'nextjs', waf: 'on', maxBodyMB: 5, cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null, ...over });

test('setting: shared cases', () => {
  for (const c of CASES.ok) assert.deepEqual(P.checkProtect(c.in), c.out);
  for (const c of CASES.bad) assert.throws(() => P.checkProtect(c.in), (e) => e.status === 422 && e.message === c.error, JSON.stringify(c.in));
  assert.deepEqual(P.storedProtect(P.defaultProtect()), P.defaultProtect(), 'the defaults are a valid setting');
  assert.deepEqual([P.defaultProtect().auto, P.defaultProtect().drop, P.defaultProtect().attack], [false, 'off', null], 'everything off');
});

test('attack mode: by hand, automatic, pause, end', () => {
  const p = { ...P.defaultProtect(), auto: true };
  const hand = P.startAttack(p, { minutes: 60, by: 'a@example.com' }, NOW);
  assert.equal(hand.attack.until, '2026-01-10T13:00:00.000Z');
  assert.ok(P.attackOn(hand, NOW + 59 * MIN) && !P.attackOn(hand, NOW + 60 * MIN));
  assert.equal(P.startAttack(hand, { minutes: 15, auto: true }, NOW + MIN), hand, 'the automatic never touches one switched on by hand');
  assert.ok(P.attackOn(P.startAttack(p, { minutes: null }, NOW), NOW + 1e12), 'without end');
  const auto = P.startAttack(p, { minutes: 15, auto: true }, NOW);
  const again = P.startAttack(auto, { minutes: 15, auto: true }, NOW + 10 * MIN);
  assert.deepEqual([again.attack.since, again.attack.until], [auto.attack.since, '2026-01-10T12:25:00.000Z'], 'renewed, same beginning');
  const off = P.stopAttack(auto, NOW);
  assert.equal(P.startAttack(off, { minutes: 15, auto: true }, NOW + 29 * MIN), off, 'paused after switching off by hand');
  assert.ok(P.attackOn(P.startAttack(off, { minutes: 15, auto: true }, NOW + 31 * MIN), NOW + 32 * MIN));
  assert.ok(P.startAttack(off, { minutes: 15 }, NOW + MIN).attack, 'by hand at any time');
  const none = P.defaultProtect();
  assert.equal(P.startAttack(none, { minutes: 15, auto: true }, NOW), none, 'automatic switched off meanwhile');
  assert.equal(P.stopAttack(none, NOW).pausedUntil, null);
  for (const bad of [0, 4, 1441, 5.5, '60', undefined]) assert.throws(() => P.checkMinutes(bad), { status: 422 });
  assert.equal(P.storedProtect({ ...none, attack: { since: 'x', until: null } }).attack, null);
});

test('site file: attack mode changes check, limits and timeouts and nothing else', () => {
  const s = site({ special: [{ path: '/hook', kind: 'webhook', maxBodyMB: 1, timeoutS: 30, open: true }, { path: '/up', kind: 'upload', maxBodyMB: 100, timeoutS: 300 }] });
  const plain = renderSite(s), hot = renderSite(s, { attack: true });
  assert.equal(renderSite(s, { attack: false }), plain);
  assert.ok(!plain.includes('cordon_attack') && !plain.includes('$cordon_bot_mode'));
  assert.ok(hot.includes('set $cordon_bot_mode "all";') && hot.includes('include /etc/nginx/conf.d/cordon-botcheck-server*.inc;'));
  assert.match(hot, /limit_req_zone \$cordon_limit_key zone=cordon_attack_\w+:10m rate=8r\/s;/);
  const general = hot.split('\n').filter((l) => l.includes('limit_req zone=cordon_general'));
  assert.ok(general.length >= 4);
  assert.equal(hot.split('\n').filter((l) => /limit_req zone=cordon_attack_/.test(l)).length, general.length);
  assert.ok(hot.split('location = ')[0].includes('client_header_timeout 10s;') && !hot.includes('cordon/base.conf'));
  // deliveries of a webhook keep their own limit and are never checked
  const hook = hot.slice(hot.indexOf('zone=cordon_hook_', hot.indexOf('server {')) - 1200, hot.indexOf('limit_req_status 503'));
  assert.ok(!hook.split('location').at(-1).includes('cordon_attack'));
  assert.match(hot, /map \$uri \$cordon_bot_skip_app \{\n    default 0;\n    "~\*\^\/\(hook\)/);
  // a login address has no browser check, only tighter limits
  const login = renderSite({ id: 'signin', kind: 'login', enabled: true, domains: ['login.example.com'], upstream: null, profile: 'generic', waf: 'on', maxBodyMB: 5, cert: 'shared', authPaths: [], hiddenPaths: [], special: [], ingest: null }, { attack: true });
  assert.ok(login.includes('cordon_attack_') && !login.includes('$cordon_bot_mode'));
  // nor has the address of the dashboard: attack mode is switched off there
  const dash = renderSite({ id: 'dashboard', kind: 'dashboard', enabled: true, domains: ['cordon.example.com'], waf: 'on', cert: 'shared' }, { attack: true });
  assert.ok(dash.includes('cordon_attack_') && !dash.includes('$cordon_bot_mode'));
  // no directive of base.conf is lost when that file changes
  const names = (t) => t.split('\n').map((l) => /^([a-z_]+)\s/.exec(l)?.[1]).filter(Boolean);
  const mine = names(ATTACK_BASE.join('\n'));
  for (const n of names(readFileSync(new URL('nginx/includes/base.conf', root), 'utf8'))) assert.ok(mine.includes(n), `${n} is missing in ATTACK_BASE`);
});

test('early drop: when it applies', () => {
  const p = (drop, attack = null) => ({ ...P.defaultProtect(), drop, attack });
  const on = { since: '2026-01-10T11:00:00Z', until: null, auto: false, by: null };
  const open = [site({ special: [{ path: '/hook', kind: 'webhook', open: true }] })];
  assert.equal(P.dropNow(p('off', on), [], NOW), false);
  assert.deepEqual([P.dropNow(p('attack'), [], NOW), P.dropNow(p('attack', on), open, NOW)], [false, true]);
  assert.deepEqual([P.dropNow(p('always'), [site()], NOW), P.dropNow(p('always'), open, NOW), P.dropNow(p('always', on), open, NOW)], [true, false, true]);
  assert.deepEqual(P.keepList([site({ upstream: '203.0.113.9:80' }), site()], ['198.51.100.53', 'x y', 5]), ['198.51.100.53', '203.0.113.9']);
});

test('early drop: the container gets one capability, read-only folders and nothing else', () => {
  const id = 'a'.repeat(64);
  const nginx = { Id: id, State: { Running: true, StartedAt: 't1' }, Mounts: [['/opt/cordon', '/srv/c/nginx/scripts'], ['/etc/nginx/blocklist', '/srv/c/data/blocklist'], ['/etc/nginx/control', '/srv/c/data/control'], ['/etc/nginx/certs', '/srv/c/data/certs']].map(([Destination, Source]) => ({ Destination, Source })) };
  const f2b = { Config: { Image: 'crazymax/fail2ban:1.1.1@sha256:' + 'b'.repeat(64) } };
  const s = P.dropSpec(nginx, f2b, 'v1');
  assert.deepEqual(s.HostConfig.Binds, ['/srv/c/nginx/scripts:/opt/cordon:ro', '/srv/c/data/blocklist:/etc/nginx/blocklist:ro', '/srv/c/data/control:/etc/nginx/control:ro']);
  assert.deepEqual([s.HostConfig.CapDrop, s.HostConfig.CapAdd, s.HostConfig.ReadonlyRootfs, s.HostConfig.NetworkMode], [['ALL'], ['NET_ADMIN'], true, `container:${id}`]);
  assert.notEqual(P.dropSpec({ ...nginx, State: { Running: true, StartedAt: 't2' } }, f2b, 'v1').Labels['cordon.for'], s.Labels['cordon.for'], 'nginx restarted');
  for (const bad of [null, { ...nginx, State: { Running: false } }, { ...nginx, Mounts: nginx.Mounts.slice(1) }, { ...nginx, Mounts: nginx.Mounts.map((m) => ({ ...m, Source: '/a:b' })) }]) assert.equal(P.dropSpec(bad, f2b, 'v1'), null);
  assert.equal(P.dropSpec(nginx, null, 'v1'), null);
  assert.deepEqual(P.dropFigures('x state: 1 networks, 0 busy addresses, 0 refused\nstate: 120 networks, 3 busy addresses, 2 refused\n'), { networks: 120, busy: 3, refused: 2 });
  assert.equal(P.dropFigures('ERROR'), null);
});

test('early drop: which addresses (drop.py plan)', (t) => {
  try { execFileSync('python3', ['-V']); } catch { t.skip('python3 missing'); return; }
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-drop-'));
  const w = (f, x) => writeFileSync(path.join(dir, f), x);
  const plan = () => execFileSync('python3', ['-I', new URL('nginx/scripts/drop.py', root).pathname, 'plan'], { env: { CONTROL_DIR: dir, BLOCKLIST_DIR: dir } }).toString().trim().split('\n').filter(Boolean);
  assert.deepEqual(plan(), [], 'no lists yet');
  // public addresses are needed here (documentation ranges are none and never dropped); nothing is sent to them
  w('threat.conf', '# list\n45.10.0.0/24 2;\n45.20.0.0/16 2;\n5.0.0.0/7 2;\n2a00:1:2::/48 2;\nnonsense 2;\n');
  w('fail2ban.conf', '45.30.0.1 1;\n10.0.0.5 1;\n192.168.1.1 1;\n127.0.0.1 1;\n203.0.113.7 1;\n2a00:1:3::5 1;\n::ffff:45.1.1.1 1;\n');
  w('manual.conf', '45.30.0.2 1;\n45.30.0.3 0;\n#45.30.0.4 1;\n');
  assert.deepEqual(plan(), ['2a00:1:2::/48', '2a00:1:3::5/128', '45.10.0.0/24', '45.20.0.0/16', '45.30.0.1/32', '45.30.0.2/32']);
  // an allowlisted address ("b") keeps the whole list entry around it open – nginx still closes the others; other flags do not count
  w('allowlist.conf', '45.10.0.9 "frb";\n45.30.0.0/31 "b";\n45.30.0.2 "r";\n');
  w('drop-keep.txt', '45.20.3.4\n');
  assert.deepEqual(plan(), ['2a00:1:2::/48', '2a00:1:3::5/128', '45.30.0.2/32']);
});

test('early drop: only established connections of visitors count (drop.py peers)', (t) => {
  try { execFileSync('python3', ['-V']); } catch { t.skip('python3 missing'); return; }
  const row = (local, remote, st) => `   0: ${local} ${remote} ${st} 00000000:00000000 00:00000000 00000000`;
  const text = ['  sl  local_address rem_address   st', row('0B00000A:01BB', '0100002D:C350', '01'), row('0B00000A:0050', '0100002D:C351', '01'),
    row('0B00000A:01BB', '0200002D:C350', '03'), row('0B00000A:C350', '0300002D:01BB', '01')].join('\n');
  const code = "import importlib.util, sys; s = importlib.util.spec_from_file_location('d', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print({str(k): v for k, v in m.peers(sys.argv[2], False).items()})";
  assert.equal(execFileSync('python3', ['-c', code, new URL('nginx/scripts/drop.py', root).pathname, text], { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }).toString().trim(), "{'45.0.0.1': 2}");
});
