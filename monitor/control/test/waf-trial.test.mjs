// waf-trial.sh: what the trial container is started with. The trial itself needs a real Docker; here a small stand-in
// notes the call and lets the start fail.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
let base;
before(() => { base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-trial-test-')); });
after(() => fs.rmSync(base, { recursive: true, force: true }));

test('the trial brings its own resolv.conf: without a network Docker hands in the one of the host, and the image stumbles over a tab in it', () => {
  fs.writeFileSync(path.join(base, 'docker'), `#!/bin/sh
case "$*" in
  "inspect -f {{.Image}}"*) echo old ;;
  *"range .Mounts"*) echo "/etc/nginx/nginx-extra|/nowhere" ;;
  "run "*) echo "$*" > "$OUT/run"; for a in "$@"; do case "$a" in *:/etc/resolv.conf:ro) cp "\${a%%:*}" "$OUT/resolv"; stat -c %a "\${a%%:*}" > "$OUT/mode" ;; esac; done; exit 1 ;;
esac
exit 0
`, { mode: 0o755 });
  const r = spawnSync('sh', [path.join(ROOT, 'waf-trial.sh'), 'new'], { env: { PATH: `${base}:${process.env.PATH}`, OUT: base }, encoding: 'utf8' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(fs.readFileSync(path.join(base, 'run'), 'utf8'), /--network none/);
  assert.equal(fs.readFileSync(path.join(base, 'resolv'), 'utf8'), 'nameserver 127.0.0.11\n');
  assert.equal(fs.readFileSync(path.join(base, 'mode'), 'utf8').trim(), '644', 'nginx reads it as its own user');
});

test('the copies are readable for nginx whatever the rights of the originals say: a NAS grants them with its own lists, which a copy loses', () => {
  const src = path.join(base, 'blocklist'), out = path.join(base, 'acl');
  fs.mkdirSync(src, { mode: 0o700 }); fs.mkdirSync(out);
  fs.writeFileSync(path.join(src, 'threat.conf'), '# none\n', { mode: 0o600 });
  fs.symlinkSync(path.join(base, 'outside'), path.join(src, 'link'));
  fs.writeFileSync(path.join(base, 'outside'), 'x', { mode: 0o600 });
  fs.writeFileSync(path.join(base, 'docker'), `#!/bin/sh
case "$*" in
  "inspect -f {{.Image}}"*) echo old ;;
  *"range .Mounts"*) echo "/etc/nginx/blocklist|${src}" ;;
  "run "*) for a in "$@"; do case "$a" in *:/etc/nginx/blocklist) d="\${a%%:*}"; stat -c %a "$d" "$d/threat.conf" > "$OUT/modes" ; stat -c %a "$(dirname "$(dirname "$d")")" > "$OUT/top" ;; esac; done; exit 1 ;;
esac
exit 0
`, { mode: 0o755 });
  const r = spawnSync('sh', [path.join(ROOT, 'waf-trial.sh'), 'new'], { env: { PATH: `${base}:${process.env.PATH}`, OUT: out }, encoding: 'utf8' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.deepEqual(fs.readFileSync(path.join(out, 'modes'), 'utf8').trim().split('\n'), ['777', '666']);
  assert.equal(fs.readFileSync(path.join(out, 'top'), 'utf8').trim(), '700', 'on the host only root gets to the copies');
  assert.equal(fs.statSync(path.join(base, 'outside')).mode & 0o777, 0o600, 'a link is not followed');
});

test('protected sites: the trial never asks the real sign-in service, and only its own cookie is a session there', () => {
  const src = path.join(base, 'control'), out = path.join(base, 'login');
  fs.mkdirSync(src); fs.mkdirSync(out);
  const socket = 'http://unix:/run/cordon-login/authelia.sock:';
  fs.writeFileSync(path.join(src, 'app.conf'), `server {\n    set $app_up http://app:3000;\n    set $cordon_login_up ${socket}/api/authz/auth-request;\n}\nserver {\n    set $app_up ${socket};\n}\n`);
  fs.writeFileSync(path.join(base, 'docker'), `#!/bin/sh
case "$*" in
  "inspect -f {{.Image}}"*) echo old ;;
  *"range .Mounts"*) echo "/etc/nginx/control|${src}"; echo "/run/cordon-login|/nowhere/run" ;;
  "run "*) echo "$*" > "$OUT/run"; for a in "$@"; do case "$a" in *:/etc/nginx/control*) cat "\${a%%:/etc*}/app.conf" > "$OUT/conf" ;; esac; done; exit 1 ;;
esac
exit 0
`, { mode: 0o755 });
  const r = spawnSync('sh', [path.join(ROOT, 'waf-trial.sh'), 'new'], { env: { PATH: `${base}:${process.env.PATH}`, OUT: out }, encoding: 'utf8' });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.ok(!fs.readFileSync(path.join(out, 'run'), 'utf8').includes('cordon-login'), 'the socket is not handed in');
  const conf = fs.readFileSync(path.join(out, 'conf'), 'utf8');
  assert.ok(!conf.includes('unix:'), conf);
  assert.match(conf, /set \$cordon_login_up http:\/\/127\.0\.0\.1:8099\/api\/authz\/auth-request;/);
  assert.equal(conf.match(/set \$app_up http:\/\/127\.0\.0\.1:8099;/g).length, 2);
});
