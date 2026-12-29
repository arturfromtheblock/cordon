// npm run demo – the dashboard with invented data on http://127.0.0.1:3000 (DEMO_PORT to change it).
// Builds when there is no build or the sources are newer, then starts the standalone server with DEMO_MODE=1 and a
// throwaway data folder (./.demo-data, gitignored, fresh on every start; --keep reuses it). Sign in as
// demo@example.com with the password cordon-demo (or DEMO_PASSWORD). Nothing outside .demo-data is touched,
// the control agent is never contacted and every change is refused. --setup shows it like a new installation, with the
// setup assistant open and the optional features off.
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const APP = path.resolve(import.meta.dirname, '..');
const SA = path.join(APP, '.next', 'standalone');
const DATA = path.join(APP, '.demo-data');
const keep = process.argv.includes('--keep');
const port = Number(process.env.DEMO_PORT || 3000);
if (!Number.isInteger(port) || port < 1 || port > 65535) { console.error('DEMO_PORT must be a port number'); process.exit(1); }

function newest(p) {
  const st = fs.statSync(p);
  if (!st.isDirectory()) return st.mtimeMs;
  let t = 0;
  for (const e of fs.readdirSync(p)) t = Math.max(t, newest(path.join(p, e)));
  return t;
}
const sources = ['app', 'components', 'lib', 'instrumentation.ts', 'next.config.ts', 'package.json'].map((x) => path.join(APP, x)).filter((x) => fs.existsSync(x));
const server = path.join(SA, 'server.js');
const built = fs.existsSync(server) ? fs.statSync(server).mtimeMs : 0;
if (!built || Math.max(...sources.map(newest)) > built) {
  console.log('[demo] building …');
  const b = spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['run', 'build'], { cwd: APP, stdio: 'inherit' });
  if (b.status !== 0) process.exit(b.status ?? 1);
}
// the standalone server serves static files only from next to itself
fs.cpSync(path.join(APP, '.next', 'static'), path.join(SA, '.next', 'static'), { recursive: true });
if (fs.existsSync(path.join(APP, 'public'))) fs.cpSync(path.join(APP, 'public'), path.join(SA, 'public'), { recursive: true });

if (!keep) fs.rmSync(DATA, { recursive: true, force: true });
fs.mkdirSync(DATA, { recursive: true });

const version = JSON.parse(fs.readFileSync(path.join(APP, 'package.json'), 'utf8')).version;
const env = {
  PATH: process.env.PATH, HOME: process.env.HOME, TZ: process.env.TZ || 'Europe/Berlin',
  NODE_ENV: 'production', PORT: String(port), HOSTNAME: '127.0.0.1',
  DEMO_MODE: '1', DATA_DIR: DATA, GEO_DOWNLOAD: '0', VPN_PREFIXES: '10.8.0.',
  MONITOR_SECRET: crypto.randomBytes(32).toString('base64'), APP_VERSION: `${version}-demo`,
  ...(process.argv.includes('--setup') ? { DEMO_SETUP: '1' } : {}),
  ...(process.env.DEMO_PASSWORD ? { DEMO_PASSWORD: process.env.DEMO_PASSWORD } : {}),
};
console.log(`[demo] starting on http://127.0.0.1:${port} – sign in as demo@example.com`);
const child = spawn(process.execPath, [server], { cwd: SA, env, stdio: 'inherit' });
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => child.kill(s));
child.on('exit', (code) => process.exit(code ?? 0));
