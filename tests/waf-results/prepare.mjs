// Files and settings for the test containers: node prepare.mjs ROOT DIR (called by run.sh)
// The container gets what docker-compose.yml gives the real one: "docker compose config" reads that file, only the engine
// (On), the paranoia level and the data folder are the test's own. The site is rendered by the control agent's own code.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { BOT_GROUPS, renderBotList } from '../../monitor/control/detect.mjs';
import { defaultBanPaths, renderBanPaths } from '../../monitor/control/ban-paths.mjs';
import { renderLocalNets } from '../../monitor/control/local-nets.mjs';
import { renderSite } from '../../monitor/control/sites.mjs';
import { HOST } from './requests.mjs';
import { RUNS } from './report.mjs';

const [ROOT, DIR] = process.argv.slice(2);
const APP = 'http://127.0.0.1:8099';
const write = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
/** a changed line that is no longer there would quietly change what is measured */
const swap = (text, from, to, what) => { if (!text.includes(from)) throw new Error(`${what} not found – adapt tests/waf-results/prepare.mjs`); return text.replaceAll(from, to); };

// a new site as the dashboard makes it, WAF on
const site = renderSite({ id: 'app', enabled: true, domains: [HOST], upstream: 'app:3000', profile: 'generic', waf: 'on', maxBodyMB: 25, cert: 'shared' });
// the app: answers everything inside the same nginx and names the headers it received (samples with "gone")
const stand = `server {
    listen 127.0.0.1:8099;
    modsecurity off;
    access_log off;
    default_type text/plain;
    location / { return 200 "cordon-test-app\\n${['X-Original-URL', 'X-Rewrite-URL', 'X-HTTP-Method-Override', 'X-Forwarded-For', 'True-Client-IP', 'X-Forwarded-Host', 'X-Middleware-Subrequest', 'Proxy']
    .map((h) => `${h.toLowerCase()}=$http_${h.toLowerCase().replaceAll('-', '_')}`).join('\\n')}\\n"; }
}
`;
const template = fs.readFileSync(path.join(ROOT, 'nginx/templates/conf.d/default.conf.template'), 'utf8');

for (const [name, run] of Object.entries(RUNS)) {
  const base = path.join(DIR, name), data = path.join(base, 'data');
  const control = { 'allowlist.conf': '# none\n', 'allow-waf-off.txt': '', 'allow-waf-detect.txt': '', 'sites/app.conf': swap(site, 'set $app_up http://app:3000;', `set $app_up ${APP};`, 'the address of the app'),
    // the requests come from a Docker network and have to count as visitors from the internet
    'local-nets.txt': renderLocalNets([{ kind: 'lan', net: '192.0.2.0/24', name: '' }]),
    ...(run.optional ? { 'ban-paths.conf': renderBanPaths(defaultBanPaths()), 'ua-rules.list.conf': renderBotList(Object.fromEntries(BOT_GROUPS.map((g) => [g, g === 'attack']))) } : {}) };
  for (const [f, text] of Object.entries(control)) write(path.join(data, 'control', f), text);
  for (const f of ['threat', 'fail2ban', 'fail2ban-permanent', 'manual']) write(path.join(data, 'blocklist', `${f}.conf`), '# none\n');
  write(path.join(base, 'app.conf'), stand);
  // a thousand requests in a few seconds from one address: the limit would answer instead of the firewall
  write(path.join(base, 'default.conf.template'), swap(template, 'rate=20r/s', 'rate=100000r/s', 'the rate limit'));
  write(path.join(base, '.env'), `CORDON_IP=192.0.2.11\nLAN_SUBNET=192.0.2.0/24\nLAN_DNS_1=192.0.2.1\nLAN_DNS_2=192.0.2.1\nGEO_FAIL_OPEN=1\nDESEC_TOKEN=\nMODSEC_RULE_ENGINE=On\nMODSEC_PARANOIA=${run.paranoia}\n`);

  const c = spawnSync('docker', ['compose', '--env-file', path.join(base, '.env'), '-f', path.join(ROOT, 'docker-compose.yml'), 'config', '--format', 'json', 'nginx'],
    { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: process.env.HOME ?? '/' } });
  if (c.status !== 0) throw new Error(`docker compose config: ${c.stderr.trim()}`);
  const nginx = JSON.parse(c.stdout).services.nginx;
  const args = Object.entries(nginx.environment).flatMap(([k, v]) => ['-e', `${k}=${v ?? ''}`]);
  for (const v of nginx.volumes) {
    const rel = path.relative(ROOT, v.source);
    if (/^data\/(control|blocklist)$/.test(rel)) args.push('-v', `${path.join(base, rel)}:${v.target}:ro`);
    else if (/^data\//.test(rel)) args.push('--tmpfs', `${v.target}:uid=101,gid=101,mode=755`);
    else if (v.target.endsWith('/default.conf.template')) args.push('-v', `${path.join(base, 'default.conf.template')}:${v.target}:ro`);
    else args.push('-v', `${v.source}:${v.target}:ro`);
  }
  args.push('-v', `${path.join(base, 'app.conf')}:/etc/nginx/conf.d/zzz-app.conf:ro`);
  if (args.some((a) => a.includes('\n'))) throw new Error('a setting with a line break');
  write(path.join(base, 'args'), args.join('\n') + '\n');
}
