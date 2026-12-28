// nginx/scripts/logs.sh strip: audit logs written before v1.1.2 still carry every request header (cookies!) and are
// removed when nginx starts; logs in the new format, links and other files stay.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SCRIPT = new URL('../../../nginx/scripts/logs.sh', import.meta.url).pathname;
const OLD = '{"transaction":{"client_ip":"198.51.100.7","request":{"method":"GET","http_version":"1.1","uri":"/a","headers":{"Host":"app.example.com","Cookie":"session=geheim"}},"response":{"http_code":403}}}\n';
const NEW = '{"transaction":{"client_ip":"198.51.100.7","request":{"method":"GET","http_version":"1.1","uri":"/a?x=\\"headers\\":{\\"y\\""},"response":{"http_code":403}}}\n';

test('strip removes audit logs with request headers and nothing else', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'logs-strip-'));
  const f = (n) => path.join(dir, n);
  fs.writeFileSync(f('modsec_audit.log'), NEW + OLD);
  fs.writeFileSync(f('modsec_audit.log.1'), OLD);
  fs.writeFileSync(f('modsec_audit.log.2'), NEW);
  fs.writeFileSync(f('cordon.access.log'), OLD);
  fs.writeFileSync(f('elsewhere'), OLD);
  fs.symlinkSync(f('elsewhere'), f('modsec_audit.log.3'));
  const run = () => execFileSync('sh', [SCRIPT, 'strip'], { env: { PATH: process.env.PATH, CORDON_LOG_DIR: dir }, encoding: 'utf8' });
  const out = run();
  assert.match(out, /removed modsec_audit\.log \(/);
  assert.match(out, /removed modsec_audit\.log\.1 \(/);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['cordon.access.log', 'elsewhere', 'modsec_audit.log.2', 'modsec_audit.log.3']);
  assert.equal(fs.readFileSync(f('elsewhere'), 'utf8'), OLD);
  assert.equal(run(), '');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('the stack asks ModSecurity for the log parts without headers', () => {
  const compose = fs.readFileSync(new URL('../../../docker-compose.yml', import.meta.url), 'utf8');
  assert.match(compose, /^ {6}MODSEC_AUDIT_LOG_PARTS: "AHZ"$/m);
  const entry = fs.readFileSync(new URL('../../../nginx/entrypoint/90-cordon.sh', import.meta.url), 'utf8');
  assert.match(entry, /logs\.sh strip/);
});
