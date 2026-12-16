// nginx/entrypoint/90-cordon.sh puts worker_shutdown_timeout into nginx.conf's main context: after a reload (every ban
// reloads nginx) the old workers close what is still open – a WebSocket or a long transfer of an address banned
// meanwhile – instead of keeping it as long as the client likes. The block is run here with sh on a copy of the file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const EP = readFileSync(new URL('../../../nginx/entrypoint/90-cordon.sh', import.meta.url), 'utf8');
const start = EP.indexOf('# Open connections after a reload');
const end = EP.indexOf('# Bot check (Cordon');
const IMAGE_CONF = 'load_module modules/ngx_http_modsecurity_module.so;\n\nworker_processes auto;\npid /tmp/nginx.pid;\n\nevents {\n    worker_connections 1024;\n}\n\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n';

function run(conf) {
  const dir = mkdtempSync(join(tmpdir(), 'cordon-wst-'));
  writeFileSync(join(dir, 'nginx.conf'), conf);
  const block = EP.slice(start, end).replaceAll('/etc/nginx/', `${dir}/`);
  const out = execFileSync('sh', ['-c', `set -eu\nlog() { echo "[cordon] $*"; }\n${block}`], { encoding: 'utf8' });
  return { out, conf: readFileSync(join(dir, 'nginx.conf'), 'utf8') };
}

test('entrypoint: worker_shutdown_timeout 5m in the main context, once, the rest of nginx.conf unchanged', () => {
  assert.ok(start > 0 && end > start, 'block not found in 90-cordon.sh');
  const a = run(IMAGE_CONF);
  assert.equal(a.out, '');
  assert.equal(a.conf, `worker_shutdown_timeout 5m;\n${IMAGE_CONF}`);
  // a restart runs the script again on the same file: still one line
  const b = run(a.conf);
  assert.equal(b.conf, a.conf);
  // an image that sets the directive itself keeps its own value
  const own = IMAGE_CONF.replace('pid /tmp/nginx.pid;', 'pid /tmp/nginx.pid;\nworker_shutdown_timeout 30s;');
  assert.equal(run(own).conf, own);
});
