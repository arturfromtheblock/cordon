// Sign-in in front of apps: what login.mjs does with its files and the service – against a folder in /tmp and a stand-in for
// the container (the rules alone: login.test.mjs; over HTTP: login-agent.test.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createLogin } from '../login.mjs';

const ADDRESS = { id: 'signin', kind: 'login', enabled: true, domains: ['login.example.com'] };
const SHOP = { id: 'shop', enabled: true, domains: ['shop.example.com'], login: { mode: 'all', free: [] } };
const WIKI = { id: 'wiki', enabled: true, domains: ['wiki.example.com'], login: null };
const MAIL = { host: 'mail.example.com', port: 465, security: 'tls', user: 'cordon', pass: 'pw-"\n  x: 1 #', from: 'cordon@example.com' };
const hash = (c) => `$argon2id$v=19$m=65536,t=3,p=4$${c.repeat(22)}$${c.repeat(43)}`;
/** the file as the service writes it itself */
const block = (users) => `users:\n${Object.entries(users).map(([u, v]) => `    ${u}:\n        disabled: ${v.disabled}\n        displayname: ${JSON.stringify(v.displayname)}\n        password: ${v.password}\n        email: ${v.email}\n        groups:${v.groups.length ? '' : ' []'}\n${v.groups.map((g) => `            - ${g}\n`).join('')}`).join('')}`;

function lab(t, { up = true, sites = [ADDRESS, SHOP, WIKI] } = {}) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-login-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const dir = path.join(base, 'config'), stateFile = path.join(base, 'login.json');
  fs.mkdirSync(dir);
  const L = { base, dir, stateFile, sites, up, exists: up, wanted: null, log: [], calls: [], keys: {}, validate: () => ({ exitCode: 0, output: '' }), healthy: () => true };
  L.users = () => JSON.parse(fs.readFileSync(path.join(dir, 'users.yml'), 'utf8')).users;
  L.usersFile = path.join(dir, 'users.yml'); L.conf = () => JSON.parse(fs.readFileSync(path.join(dir, 'configuration.yml'), 'utf8'));
  L.state = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  L.restarts = () => L.calls.filter((c) => c === 'restart').length;
  L.login = createLogin({
    stateFile, dir, container: 'c-login', nginx: 'c-nginx', tries: 3, uid: process.getuid(), gid: process.getgid(), log: (...a) => L.log.push(a.join(' ')),
    docker: async (m, url) => { assert.match(url, /c-login\/restart/); L.calls.push('restart'); },
    inspect: async () => (L.exists ? { State: { Running: L.up }, Config: { Labels: { 'org.opencontainers.image.version': '4.39.28' } } } : null),
    exec: async (c, cmd) => {
      if (c === 'c-nginx') return L.healthy() ? { exitCode: 0, output: '200' } : { exitCode: 7, output: '000' };
      L.calls.push(cmd.join(' '));
      if (cmd.includes('validate')) return L.validate(fs.readFileSync(path.join(dir, 'configuration.new.yml'), 'utf8'));
      if (cmd.includes('delete')) { delete L.keys[cmd.at(-2)]; return { exitCode: 0, output: '' }; }
      const rows = Object.entries(L.keys);
      return rows.length ? { exitCode: 0, output: `ID RPID KID Description Username\n${rows.map(([u, n], i) => `${i + 1} login.example.com abc key ${u}\n`.repeat(n)).join('')}` } : { exitCode: 1, output: 'Error: no WebAuthn credentials in database' };
    },
    readRegular: async (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : null),
    writeAtomic: async (f, text, mode) => { fs.writeFileSync(`${f}.t`, text, { mode }); fs.renameSync(`${f}.t`, f); },
    sites: async () => { if (L.sites instanceof Error) throw L.sites; return L.sites; },
    wanted: async () => L.wanted, setWanted: async (v) => { L.wanted = v; },
  });
  L.add = async (user, more = {}) => (await L.login.savePerson({ user, name: user, email: `${user}@example.com`, sites: ['shop'], ...more }, { by: 'admin@example.com' })).id;
  /** somebody sets a password: written in place, like the service does */
  L.setPassword = (user, h) => { const u = L.users(); u[user].password = h; fs.writeFileSync(L.usersFile, block(u)); };
  return L;
}
const code = async (p) => { try { await p; } catch (e) { return e.code ?? e.message; } return null; };

test('never used: nothing is read into being, nothing is written', async (t) => {
  const L = lab(t, { up: false });
  await L.login.sync();
  assert.deepEqual(fs.readdirSync(L.base), ['config']); assert.deepEqual(fs.readdirSync(L.dir), []);
  const v = await L.login.view();
  assert.deepEqual([v.on, v.wanted, v.running, v.mail, v.people, v.settings], [false, false, false, false, [], { expirationH: 24, inactivityH: 12 }]);
  assert.deepEqual(fs.readdirSync(L.base), ['config']);
});

test('switching on: mail and address first; the files are there before the container; off only when no site needs it', async (t) => {
  const L = lab(t, { up: false, sites: [WIKI] });
  assert.equal(await code(L.login.setOn(true, {})), 'mail_missing');
  await L.login.setMail(MAIL, { by: 'a@example.com' });
  assert.equal(await code(L.login.setOn(true, {})), 'address_missing');
  L.sites = [ADDRESS, WIKI];
  assert.deepEqual(await L.login.setOn(true, {}), { on: false, wanted: true }); assert.equal(L.wanted, true);
  assert.equal(L.conf().session.cookies[0].domain, 'example.com'); assert.equal(L.conf().notifier.smtp.password, MAIL.pass, 'exactly the password, no line of its own');
  assert.equal(fs.statSync(path.join(L.dir, 'configuration.yml')).mode & 0o777, 0o640); assert.equal(fs.statSync(L.usersFile).mode & 0o777, 0o600); assert.equal(fs.statSync(L.stateFile).mode & 0o777, 0o600);
  assert.equal(await code(L.login.setMail(null, {})), 'mail_needed');
  await L.login.setOn(false, {}); assert.equal(L.wanted, null, 'nothing waits when it was never started');
  L.up = L.exists = true; L.sites = [ADDRESS, SHOP];
  assert.equal(await code(L.login.setOn(false, {})), 'in_use'); assert.equal(await L.login.active(), true);
  L.sites = [ADDRESS, WIKI]; await L.login.setOn(false, {}); assert.equal(L.wanted, false); assert.equal(await L.login.active(), false, 'about to go: no new site may rely on it');
});

test('people: no access before the password is set, then the host names of their sites; no restart, no secret in answer or log', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); const r = L.restarts();
  const id = await L.add('anna');
  assert.deepEqual(L.users().anna.groups, []); assert.equal((await L.login.view()).people[0].passwordSet, false);
  L.setPassword('anna', hash('A')); assert.equal(await L.login.touched(), true); await L.login.sync();
  assert.deepEqual(L.users().anna.groups, ['shop.example.com']); assert.equal(L.users().anna.password, hash('A'));
  await L.login.savePerson({ id, user: 'anna', name: 'Anna: "x"\n'.trim(), email: 'anna@example.com', sites: ['shop', 'wiki'], disabled: true }, {});
  assert.deepEqual([L.users().anna.disabled, L.users().anna.groups], [true, []]);
  assert.equal(L.restarts(), r, 'people never restart the service');
  L.keys = { anna: 2 };
  const v = await L.login.view(); assert.equal(v.people[0].passwordSet, true); assert.equal(v.version, '4.39.28');
  const s = L.state(), out = JSON.stringify(v) + L.log.join('\n');
  for (const x of [hash('A'), s.nobody, MAIL.pass, ...Object.values(s.secrets)]) assert.ok(!out.includes(x));
  assert.doesNotMatch(out, /argon2|pbkdf2/);
});

test('users.yml changed by hand or by the service: only a well-formed new hash counts, the rest is put right', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); await L.add('anna'); await L.add('ben', { sites: [] });
  L.setPassword('anna', hash('A')); await L.login.sync();
  const u = L.users();
  u.ben.groups = ['shop.example.com']; u.ben.password = 'plain'; u.anna.email = 'thief@example.net'; u.mallory = { ...u.anna, displayname: 'm' };
  fs.writeFileSync(L.usersFile, block(u)); await L.login.sync();
  const now = L.users();
  assert.deepEqual([now.ben.groups, now.anna.email, now.mallory], [[], 'anna@example.com', undefined]); assert.match(now.ben.password, /^\$pbkdf2/);
  assert.equal(now.anna.password, hash('A'));
  for (const bad of ['', 'users: [', '\0\0', 'users:\n    anna:\n        password: $argon2id$x\n']) { fs.writeFileSync(L.usersFile, bad); await L.login.sync(); assert.equal(L.users().anna.password, hash('A'), JSON.stringify(bad)); }
  fs.rmSync(L.usersFile); await L.login.sync(); assert.equal(L.users().anna.password, hash('A'));
  // a link in its place is refused, not followed
  fs.rmSync(L.usersFile); fs.writeFileSync(path.join(L.base, 'other'), 'keep'); fs.symlinkSync(path.join(L.base, 'other'), L.usersFile);
  assert.equal(await code(L.login.sync()), 'folder'); assert.equal(fs.readFileSync(path.join(L.base, 'other'), 'utf8'), 'keep');
});

test('a password set during a reconcile is never lost, wherever the write falls', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); const id = await L.add('anna'); L.setPassword('anna', hash('A')); await L.login.sync();
  let n = 0;
  for (const delay of [0, 1, 2, 4, 8, 20, 60, 140, 300, 480]) {
    const h = hash(String.fromCharCode(66 + n)), text = block({ ...L.users(), anna: { ...L.users().anna, password: h } });
    // the service has the file open already: its write goes to the file of before, even after the new one took the name
    const fd = fs.openSync(L.usersFile, 'r+');
    const change = L.login.savePerson({ id, user: 'anna', name: `Anna ${++n}`, email: 'anna@example.com', sites: ['shop'], disabled: false }, {});
    await new Promise((r) => setTimeout(r, delay));
    fs.ftruncateSync(fd); fs.writeSync(fd, text, 0); fs.closeSync(fd);
    await change; await L.login.sync();
    assert.equal(L.state().people[0].hash, h, `written after ${delay} ms`); assert.equal(L.users().anna.password, h); assert.equal(L.users().anna.displayname, `Anna ${n}`);
  }
});

test('reset and delete: passkeys and access go, an old hash never comes back, a reused name starts with nothing', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); const id = await L.add('anna'); L.setPassword('anna', hash('A')); await L.login.sync();
  L.keys = { anna: 2 }; let r = L.restarts();
  await L.login.resetPerson(id, {});
  assert.deepEqual(L.keys, {}); assert.equal(L.restarts(), r + 1, 'every session ends'); assert.deepEqual(L.users().anna.groups, []); assert.notEqual(L.users().anna.password, hash('A'));
  L.setPassword('anna', hash('A')); await L.login.sync(); assert.notEqual(L.users().anna.password, hash('A')); assert.equal(L.state().people[0].set, false);
  L.setPassword('anna', hash('B')); await L.login.sync(); assert.deepEqual(L.users().anna.groups, ['shop.example.com']);
  // stopped: the passkeys are removed as soon as it runs, until then no access
  L.keys = { anna: 1 }; L.up = false; await L.login.deletePerson(id, {}); assert.equal(L.users().anna, undefined); assert.deepEqual(L.state().wipe, ['anna']);
  await L.add('anna'); L.setPassword('anna', hash('C')); await L.login.sync(); assert.deepEqual(L.users().anna.groups, []);
  L.up = true; r = L.restarts(); await L.login.sync(); assert.deepEqual(L.keys, {}); assert.deepEqual(L.state().wipe, []); assert.deepEqual(L.users().anna.groups, ['shop.example.com']);
  assert.equal(await code(L.login.resetPerson('p000000000000', {})), 'unknown_person'); assert.equal(await code(L.login.deletePerson(undefined, {})), 'unknown_person');
});

test('settings the service refuses, or does not start with: the ones before are back, nothing secret in the log', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); await L.login.setSettings({ expirationH: 10, inactivityH: 5 }, {});
  const good = fs.readFileSync(path.join(L.dir, 'configuration.yml'), 'utf8'); const r = L.restarts();
  await L.login.setSettings({ expirationH: 10, inactivityH: 5 }, {}); assert.equal(L.restarts(), r, 'the same again: no restart');
  L.validate = (text) => (text.includes('"33h"') ? { exitCode: 1, output: `bad ${L.state().secrets.session}` } : { exitCode: 0, output: '' });
  assert.equal(await code(L.login.setSettings({ expirationH: 33, inactivityH: 5 }, {})), 'config_refused');
  assert.equal(L.restarts(), r); assert.equal(fs.readFileSync(path.join(L.dir, 'configuration.yml'), 'utf8'), good); assert.equal(L.state().settings.expirationH, 10);
  assert.ok(!L.log.join('\n').includes(L.state().secrets.session));
  assert.deepEqual(fs.readdirSync(L.dir).sort(), ['configuration.yml', 'users.yml'], 'nothing left behind');
  assert.deepEqual((await L.login.view()).problems, []);
  // accepted, but it does not answer afterwards
  L.healthy = () => !fs.readFileSync(path.join(L.dir, 'configuration.yml'), 'utf8').includes('"44h"');
  assert.equal(await code(L.login.setSettings({ expirationH: 44, inactivityH: 5 }, {})), 'not_started');
  assert.equal(fs.readFileSync(path.join(L.dir, 'configuration.yml'), 'utf8'), good); assert.equal(L.state().settings.expirationH, 10); assert.equal(await L.login.health(), true);
});

test('sites: a deleted one takes its people along; a list that cannot be read changes nothing', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); await L.add('anna', { sites: ['shop', 'wiki'] }); L.setPassword('anna', hash('A')); await L.login.sync();
  const before = fs.readFileSync(L.usersFile, 'utf8');
  L.sites = new Error('damaged'); assert.equal(await code(L.login.sync()), 'damaged'); assert.equal(fs.readFileSync(L.usersFile, 'utf8'), before);
  assert.ok((await L.login.view()).problems.includes('sites_unreadable'));
  L.sites = [ADDRESS, { ...WIKI, login: { mode: 'all', free: [] } }]; await L.login.sync();
  assert.deepEqual(L.state().people[0].sites, ['wiki']); assert.deepEqual(L.users().anna.groups, ['wiki.example.com']);
});

test('damaged login.json: refused, never replaced by an empty one', async (t) => {
  const L = lab(t); await L.login.setMail(MAIL, {}); fs.writeFileSync(L.stateFile, '{"people":');
  for (const p of [() => L.login.sync(), () => L.login.setMail(MAIL, {}), () => L.add('anna'), () => L.login.view()]) assert.equal(await code(p()), 'damaged');
  assert.equal(fs.readFileSync(L.stateFile, 'utf8'), '{"people":');
});
