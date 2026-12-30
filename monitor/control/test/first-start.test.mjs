// A new installation starts with every optional feature off (setup.sh → first_start_off), everything else stays as it was;
// setup.sh in English and German. Runs the real scripts in a throwaway folder; docker, id and chown are small stand-ins.
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = new URL('../../../', import.meta.url).pathname;
const VALS = { CORDON_IP: '192.0.2.11', LAN_PARENT: 'eth0', LAN_SUBNET: '192.0.2.0/24', LAN_GATEWAY: '192.0.2.1', MONITOR_IP: '192.0.2.12', ADMIN_EMAIL: 'admin@example.com', TZ: 'UTC' };
// where it stands (LAN), interface, subnet, gateway, nginx, dashboard, two DNS, time zone, account, no token, no site, images, write
const ANSWERS = ['', 'eth0', '192.0.2.0/24', '192.0.2.1', '192.0.2.11', '192.0.2.12', '', '', 'UTC', 'admin@example.com', '', '', '', 'y'];
const DOCKER = `case "$1 $2" in
  "compose version") exit 0 ;;
  "network inspect") for l in "$@"; do :; done; [ -e "$NETS/$l" ] || exit 1; echo '192.0.2.0/24|'; exit 0 ;;
  "network create") for l in "$@"; do :; done; : > "$NETS/$l"; exit 0 ;;
esac
exit 1`;
let base, dir, env;
const p = (n) => path.join(dir, n);
const read = (n) => fs.readFileSync(p(n), 'utf8');
const json = (n) => JSON.parse(read(n));
const put = (n, text) => { fs.mkdirSync(path.dirname(p(n)), { recursive: true }); fs.writeFileSync(p(n), text); };
const mode = (n) => (fs.statSync(p(n)).mode & 0o777).toString(8);
const run = (script, args = [], more = {}, input = '') => {
  const r = spawnSync('sh', [p(script), ...args], { env: { ...env, ...more }, input, encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
};
const wizard = (first, more = {}) => run('setup.sh', ['--wizard'], { SETUP_TEST: '1', SETUP_ANSWERS_FROM_STDIN: '1', SETUP_SYS_NET: path.join(base, 'net'), ...more }, [...first, ...ANSWERS, ''].join('\n'));
const defaults = (more = {}) => run('setup.sh', ['--defaults'], { ...VALS, SETUP_TEST: '1', SETUP_SYS_NET: path.join(base, 'net'), ...more });
/** every file under data/ with content, mode and inode change left out */
const tree = (d = p('data')) => Object.fromEntries(fs.readdirSync(d, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => {
  const f = path.join(e.parentPath, e.name); return [path.relative(d, f), `${(fs.statSync(f).mode & 0o777).toString(8)} ${fs.readFileSync(f, 'utf8')}`];
}));
const OFF = ['agent/update-check.json', 'agent/waf-auto.json', 'control/ban-paths.json', 'control/detect.json', 'control/geo.policy'];

before(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-first-'));
  const bin = path.join(base, 'bin'); fs.mkdirSync(bin); fs.mkdirSync(path.join(base, 'net/eth0'), { recursive: true });
  const stub = (n, b) => fs.writeFileSync(path.join(bin, n), `#!/bin/sh\n${b}\n`, { mode: 0o755 });
  stub('docker', DOCKER); stub('id', 'echo 0'); stub('chown', 'exit 0'); stub('ip', 'exit 1'); stub('ping', 'exit 1');
  env = { PATH: `${bin}:${process.env.PATH}`, NETS: path.join(base, 'nets'), HOME: base };
});
after(() => fs.rmSync(base, { recursive: true, force: true }));
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(base, 'c-'));
  fs.rmSync(env.NETS, { recursive: true, force: true }); fs.mkdirSync(env.NETS);
  for (const f of ['setup.sh', '.env.example', 'monitor/setup.sh', 'monitor/.env.example', 'fail2ban/jail.d', 'nginx/entrypoint', 'nginx/scripts', 'migrate.sh']) fs.cpSync(path.join(ROOT, f), p(f), { recursive: true });
  fs.rmSync(p('.env'), { force: true });
});

test('a new installation: every optional feature is written as off, in the form the agent and geo-update.sh read', async () => {
  const r = defaults();
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /Optional features are off/);
  for (const f of OFF) assert.ok(fs.existsSync(p(`data/${f}`)), f);
  const { storedDetect } = await import('../detect.mjs');
  const { storedBanPaths } = await import('../ban-paths.mjs');
  const { wafConf } = await import('../waf-auto.mjs');
  const d = storedDetect(json('data/control/detect.json'));
  assert.deepEqual([d.bots, d.decoyPath, d.watch, d.decoyNames, d.tripwires], [{ attack: false, scraper: false, seo: false, ai: false }, false, false, [], []]);
  assert.deepEqual(storedBanPaths(json('data/control/ban-paths.json')), { set: { rules: [] }, dropped: [] });
  assert.deepEqual(wafConf(json('data/agent/waf-auto.json')), { enabled: false, hour: 4 });
  assert.deepEqual(json('data/agent/update-check.json'), { enabled: false });
  assert.equal(geo(), 'block');
  assert.deepEqual([mode('data/control'), mode('data/control/detect.json'), mode('data/agent'), mode('data/agent/waf-auto.json')], ['755', '644', '700', '600']);
  assert.deepEqual(fs.readdirSync(p('data/.cordon-work')), [], 'nothing left behind');
  assert.match(read('.env'), /^GEO_ALLOW=""$/m);
});

/** what the function policy() of geo-update.sh makes of data/control/geo.policy ("<mode> <countries>") */
function geo(allow = '') {
  const s = fs.readFileSync(path.join(ROOT, 'nginx/scripts/geo-update.sh'), 'utf8');
  const f = `${s.slice(0, s.indexOf('\nsleep 5')).replace('POLICY=/etc/nginx/control/geo.policy', `POLICY='${p('data/control/geo.policy')}'`)}\npolicy`;
  return execFileSync('sh', ['-c', f], { env: { ...process.env, GEO_ALLOW: allow }, encoding: 'utf8' }).trim();
}

test('the version before reads the same files the same way (rollback)', async (t) => {
  try { execFileSync('git', ['rev-parse', '-q', '--verify', 'v1.2.2^{commit}'], { cwd: ROOT }); } catch { return t.skip('no tag v1.2.2 in this checkout'); }
  assert.equal(defaults().code, 0);
  const old = path.join(base, 'v122'); fs.mkdirSync(old);
  execFileSync('sh', ['-c', 'git archive v1.2.2 monitor/control nginx/scripts | tar -x -C "$1"', 'x', old], { cwd: ROOT });
  const load = (n) => import(pathToFileURL(path.join(old, 'monitor/control', n)).href);
  const d = (await load('detect.mjs')).storedDetect(json('data/control/detect.json'));
  assert.deepEqual([d.bots.attack, d.decoyPath, d.watch], [false, false, false]);
  assert.deepEqual((await load('ban-paths.mjs')).storedBanPaths(json('data/control/ban-paths.json')).set.rules, []);
  assert.equal((await load('waf-auto.mjs')).wafConf(json('data/agent/waf-auto.json')).enabled, false);
  assert.equal(fs.readFileSync(path.join(old, 'nginx/scripts/geo-update.sh'), 'utf8').split('\nsleep 5')[0], fs.readFileSync(path.join(ROOT, 'nginx/scripts/geo-update.sh'), 'utf8').split('\nsleep 5')[0]);
});

test('a second run and migrate.sh change nothing, a changed choice stays', () => {
  assert.equal(defaults().code, 0);
  put('data/agent/waf-auto.json', '{"enabled":true,"hour":2}'); fs.rmSync(p('data/control/detect.json'));
  const before = tree();
  const again = run('setup.sh');
  assert.equal(again.code, 0, again.out); assert.doesNotMatch(again.out, /Optional features are off/);
  assert.deepEqual(tree(), before);
  const m = run('migrate.sh'); assert.equal(m.code, 0, m.out);
  for (const f of ['agent/waf-auto.json', 'agent/update-check.json', 'control/ban-paths.json', 'control/geo.policy']) assert.equal(tree()[f], before[f], f);
  assert.ok(!fs.existsSync(p('data/control/detect.json')));
});

test('an existing installation gets none of the files: with data/control (empty or filled) or only the database', () => {
  assert.equal(defaults().code, 0);
  const setups = {
    'empty data/control': () => fs.mkdirSync(p('data/control')),
    'data/control with one saved file': () => put('data/control/detect.json', '{"version":1,"bots":{"attack":true}}'),
    'only the database of the dashboard': () => put('monitor/data/monitor.db', 'x'),
  };
  for (const [name, prepare] of Object.entries(setups)) {
    fs.rmSync(p('data'), { recursive: true }); fs.rmSync(p('monitor/data'), { recursive: true, force: true }); fs.mkdirSync(p('data'));
    prepare();
    for (let i = 0; i < 2; i++) {
      const r = run('setup.sh');
      assert.equal(r.code, 0, `${name}: ${r.out}`); assert.doesNotMatch(r.out, /Optional features/);
      for (const f of OFF.filter((x) => x !== 'control/detect.json' || !name.includes('saved'))) assert.ok(!fs.existsSync(p(`data/${f}`)), `${name}: ${f}`);
      if (name.includes('saved')) assert.equal(read('data/control/detect.json'), '{"version":1,"bots":{"attack":true}}');
      run('migrate.sh');
    }
  }
});

test('a first run that stopped before data/control was in place is still a new installation', () => {
  assert.equal(defaults().code, 0);
  fs.rmSync(p('data/control'), { recursive: true }); fs.rmSync(p('data/agent/update-check.json'));
  put('data/agent/waf-auto.json', '{"enabled":true,"hour":5}');
  const r = run('setup.sh'); assert.equal(r.code, 0, r.out);
  for (const f of OFF) assert.ok(fs.existsSync(p(`data/${f}`)), f);
  assert.equal(json('data/agent/waf-auto.json').hour, 5, 'a file that exists is kept');
});

test('countries given for the installation are a choice: they stay in force', () => {
  const r = defaults({ GEO_ALLOW: 'DE AT' }); assert.equal(r.code, 0, r.out);
  assert.match(read('.env'), /^GEO_ALLOW="DE AT"$/m); assert.match(r.out, /Allowed countries\s+DE AT/);
  assert.ok(!fs.existsSync(p('data/control/geo.policy'))); assert.equal(geo('DE AT'), 'allow DE AT');
  assert.equal(defaults({ GEO_ALLOW: 'Germany' }).code, 1);
});

test('the wizard asks the language first; the choice reaches the texts and the dashboard', () => {
  const de = wizard(['de']);
  assert.equal(de.code, 0, de.out);
  assert.match(de.out, /^Language \/ Sprache \(en, de\) \[en\]: /);
  for (const w of ['Netzwerkschnittstelle dieses Rechners', 'Zeitzone', 'Zusammenfassung', 'Diese Angaben schreiben\\? \\[j/N\\]', 'Ordner anlegen', 'Startpasswort', 'Einrichtung fertig', 'Assistent']) assert.match(de.out, new RegExp(w));
  assert.doesNotMatch(de.out, /Countries allowed|Erlaubte Länder|Creating folders|Setup done|Sign in|An answer|Invalid|Folders|generated|NOTE/);
  assert.match(read('monitor/.env'), /^LANG_UI=de$/m);
  // the values of the summary stand in one column, umlauts or not
  const rows = de.out.slice(de.out.indexOf('Zusammenfassung'), de.out.indexOf('Diese Angaben')).split('\n').filter((l) => /^ {2}\S/.test(l));
  assert.deepEqual([...new Set(rows.map((l) => [...l.slice(0, 29)].length === 29 && l[28] === ' ' && l[29] !== ' '))], [true], rows.join('\n'));
  // a later run keeps the language, --apply and an installation without the entry speak English
  assert.match(run('setup.sh').out, /Ordner anlegen/); assert.match(run('setup.sh', [], { LANG_UI: 'en' }).out, /Creating folders/);
  put('monitor/.env', read('monitor/.env').replace(/^LANG_UI=.*\n/m, ''));
  assert.match(run('setup.sh', [], { LANG: 'de_DE.UTF-8' }).out, /Creating folders/);
  assert.match(run('setup.sh', ['--apply']).out, /Nothing to apply/);
});

test('the terminal gives the default language', () => {
  const def = wizard([''], { LANG: 'de_AT.UTF-8' }); assert.equal(def.code, 0, def.out); assert.match(def.out, /\[de\]: /); assert.match(def.out, /Einrichtung fertig/);
});
test('LANG_UI set: the wizard does not ask for the language', () => {
  const r = wizard([], { LANG_UI: 'en', LANG: 'de_DE.UTF-8' }); assert.equal(r.code, 0, r.out); assert.doesNotMatch(r.out, /Sprache/); assert.match(r.out, /Setup done/);
});
test('an unknown language is asked again', () => {
  const r = wizard(['fr', 'en']); assert.equal(r.code, 0, r.out); assert.match(r.out, /Invalid value\. en \/ de/); assert.match(read('monitor/.env'), /^LANG_UI=en$/m);
});

test('--defaults: LANG_UI for texts, errors and the dashboard; a wrong one stops', () => {
  const miss = run('setup.sh', ['--defaults'], { LANG_UI: 'de' }); assert.equal(miss.code, 1); assert.match(miss.out, /Es fehlen Werte: CORDON_IP .*nichts geschrieben/);
  const bad = defaults({ LANG_UI: 'de', CORDON_IP: '192.0.2.1' }); assert.equal(bad.code, 1); assert.match(bad.out, /CORDON_IP ist dasselbe wie das Gateway – nichts geschrieben/);
  const unknown = defaults({ LANG_UI: 'fr' }); assert.equal(unknown.code, 1); assert.match(unknown.out, /LANG_UI: en \/ de/); assert.ok(!fs.existsSync(p('.env')));
  const r = defaults({ LANG_UI: 'de' }); assert.equal(r.code, 0, r.out); assert.match(r.out, /Einrichtung fertig/); assert.match(read('monitor/.env'), /^LANG_UI=de$/m);
  assert.match(defaults({ LANG_UI: 'de' }).out, /\.env gibt es schon/);
});

test('setup.sh put: writes a value into .env in place, whatever is in it, readable for the owner only', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-put-'));
  const fn = /^put\(\) \{[^]*?^\}/m.exec(fs.readFileSync(new URL('../../setup.sh', import.meta.url), 'utf8'))[0];
  const file = path.join(d, '.env'); fs.writeFileSync(file, '# A=1\nA=old\nAB=keep \\n &\nA=twice\nlast=1', { mode: 0o644 });
  const ino = fs.statSync(file).ino;
  execFileSync('sh', ['-c', `set -e; ${fn}\nput A "$1"; put NEW "$1"`, 'sh', 'x/|&\\+=y'], { cwd: d });
  assert.equal(fs.readFileSync(file, 'utf8'), '# A=1\nA=x/|&\\+=y\nAB=keep \\n &\nlast=1\n\nNEW=x/|&\\+=y\n');
  assert.deepEqual([fs.statSync(file).mode & 0o777, fs.statSync(file).ino, fs.readdirSync(d)], [0o600, ino, ['.env']]);
  fs.rmSync(d, { recursive: true });
});
