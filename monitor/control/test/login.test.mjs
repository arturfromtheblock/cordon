// Sign-in in front of apps (login.mjs): what the sites allow, checked input, the files for the service – and that nothing
// anybody types can become a line of them –, password hashes taken back from users.yml. The service itself: login-agent.test.mjs.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { adoptHashes, checkLoginSites, checkMail, checkPerson, checkSettings, coversOf, emptyLogin, isHash, loginCovers, noPassword, parsePasskeys, parseUsers, protectedSites, readLogin, renderConfig, renderUsers, yamlOf } from '../login.mjs';

const address = (host = 'login.example.com', enabled = true) => ({ id: `l${host.length}${enabled ? '' : 'x'}`, kind: 'login', enabled, domains: [host] });
const app = (id, domains, login = { mode: 'all', free: [] }) => ({ id, enabled: true, domains, upstream: 'app:80', ...(login === undefined ? {} : { login }) });
const code = (fn) => { try { fn(); } catch (e) { return e.code ?? e.message; } return null; };
const ARGON = `$argon2id$v=19$m=65536,t=3,p=4$${'A'.repeat(22)}$${'b'.repeat(43)}`;
const ARGON2 = ARGON.replace('AAAA', 'BBBB');
const person = (x = {}) => ({ id: 'p0123456789ab', user: 'anna', name: 'Anna', email: 'anna@example.com', sites: ['shop'], disabled: false, by: null, at: null, hash: ARGON, set: true, old: [], ...x });
const MAIL = { host: 'mail.example.com', port: 465, security: 'tls', user: 'cordon', pass: 'secret', from: 'cordon@example.com' };

test('covers: the parent domain, never a single label', () => {
  assert.equal(coversOf('login.example.com'), 'example.com'); assert.equal(coversOf('login.a.example.com'), 'a.example.com');
  for (const bad of ['example.com', 'com', '', null, 7, '.example.com', 'a..b', 'login.-x.com']) assert.equal(coversOf(bad), null, String(bad));
  assert.deepEqual(loginCovers([address(), address('login.example.org', false), app('shop', ['shop.example.com'])]), ['example.com']);
  assert.deepEqual(loginCovers(null), []); assert.deepEqual(loginCovers([null, 'x', { id: 'a', kind: 'login', domains: 'x' }]), []);
});

test('protected: whatever is not "none" counts, an unreadable value too', () => {
  const ids = (l) => protectedSites([app('shop', ['shop.example.com'], l)]).map((p) => p.site);
  assert.deepEqual(ids(null), []); assert.deepEqual(ids(undefined), ['shop'], 'default of the helper'); assert.deepEqual(protectedSites([{ id: 'a', domains: ['a.example.com'] }]), []);
  assert.deepEqual(ids('broken'), ['shop']); assert.deepEqual(ids({ mode: 'paths', paths: ['/admin'] }), ['shop']);
});

test('sites: a protected one needs the running service and an enabled address over every domain', () => {
  const shop = app('shop', ['shop.example.com']), l = address(), open = app('shop', ['shop.example.com'], null), on = { on: true };
  const c = (b, a, o = on) => code(() => checkLoginSites(b, a, o));
  assert.equal(c([l, open], [l, shop]), null);
  assert.equal(c([l, open], [l, shop], { on: false }), 'login_off');
  assert.equal(c([open], [shop]), 'not_covered');
  assert.equal(c([address('login.example.com', false), open], [address('login.example.com', false), shop]), 'not_covered');
  assert.equal(c([l, open], [l, app('shop', ['shop.example.com', 'shop.example.org'])]), 'not_covered', 'one domain outside');
  assert.equal(c([l, open], [l, app('shop', ['shop.badexample.com'])]), 'not_covered', 'not the end of another name');
  assert.equal(c([l, open], [l, app('shop', ['example.com'])]), null, 'the domain itself');
  // deleting, switching off and renaming the address
  assert.equal(c([l, shop], [shop]), 'address_in_use');
  assert.equal(c([l, shop], [{ ...l, enabled: false }, shop]), 'address_in_use');
  assert.equal(c([l, shop], [{ ...l, domains: ['login.example.org'] }, shop]), 'address_in_use');
  assert.equal(c([l, shop], [{ ...l, domains: ['signin.example.com'] }, shop]), null, 'still the same domain');
  assert.equal(c([l, open], [open]), null, 'nobody needs it');
  // already wrong before: other changes are possible, and so is the way out
  assert.equal(c([shop], [shop, app('two', ['two.example.com'], null)], { on: false }), null);
  assert.equal(c([shop], [open], { on: false }), null);
  // two addresses whose cookies would mix
  assert.equal(c([l], [l, address('login.sub.example.com')]), 'address_overlap');
  assert.equal(c([l], [l, address('signin.example.com')]), 'address_overlap');
  assert.equal(c([l], [l, address('login.example.org')]), null);
});

test('settings and mail access: ranges and forms', () => {
  assert.deepEqual(checkSettings({ expirationH: 720, inactivityH: 1, by: 'x' }), { expirationH: 720, inactivityH: 1 });
  for (const b of [{}, null, { expirationH: 0, inactivityH: 1 }, { expirationH: 721, inactivityH: 1 }, { expirationH: 1.5, inactivityH: 1 }, { expirationH: '24', inactivityH: 1 }]) assert.equal(code(() => checkSettings(b)), 'bad_expiration', JSON.stringify(b));
  assert.equal(code(() => checkSettings({ expirationH: 4, inactivityH: 5 })), 'bad_inactivity');
  assert.deepEqual(checkMail(MAIL), MAIL); assert.equal(checkMail(null), null);
  assert.equal(checkMail({ ...MAIL, host: '192.0.2.5' }).host, '192.0.2.5'); assert.equal(checkMail({ ...MAIL, user: '', pass: 'left over' }).pass, '');
  for (const x of [{ host: 'a b' }, { host: 'x\ny' }, { host: '' }, { port: 0 }, { port: '465' }, { security: 'none' }, { user: 'a\r\nb' }, { pass: 'a\0' }, { pass: '\ud800' }, { pass: 7 }, { from: 'A <a@example.com>' }, { from: 'a@example.com\nx' }]) assert.equal(code(() => checkMail({ ...MAIL, ...x })), 'bad_mail', JSON.stringify(x));
  assert.equal(code(() => checkMail({ ...MAIL, pass: '' })), 'mail_password'); assert.equal(code(() => checkMail(undefined)), 'bad_mail');
});

test('people: names, addresses and sites are checked; the user name stays', () => {
  const base = { user: 'anna', name: ' Anna Ä ', email: 'anna@example.com', sites: ['shop', 'shop'], disabled: false };
  assert.deepEqual(checkPerson(base, [], ['shop']), { ...base, name: 'Anna Ä', sites: ['shop'] });
  const c = (x, people = [], ids = ['shop']) => code(() => checkPerson({ ...base, ...x }, people, ids));
  for (const u of ['a', 'Anna', '-a', 'a b', 'a:b', 'a\nb', 'a"b', 'x'.repeat(33), '', null, 'cordon-nobody', '__proto__']) assert.equal(c({ user: u }), 'bad_user', String(u));
  for (const n of ['', '  ', 'a\nb', 'a\u2028b', 'a\u202eb', 'a\u0000', 'x'.repeat(81), null]) assert.equal(c({ name: n }), 'bad_name', JSON.stringify(n));
  for (const m of ['', 'x', 'a@b', 'a@example.com\nx: y', '"a b"@example.com', null]) assert.equal(c({ email: m }), 'bad_email', String(m));
  for (const s of [['other'], 'shop', null, [null]]) assert.equal(c({ sites: s }), 'bad_sites', JSON.stringify(s));
  assert.equal(c({}, [person()]), 'user_taken'); assert.equal(c({ user: 'berta', email: 'ANNA@example.com' }, [person()]), 'email_taken');
  assert.equal(c({ id: 'p0123456789ab', user: 'berta' }, [person()]), 'user_fixed'); assert.equal(c({ id: 'p0123456789ab' }, [person()]), null);
  assert.equal(c({ id: 'nope' }, [person()]), 'unknown_person');
  assert.equal(c({ user: 'zz', email: 'z@example.com' }, Array.from({ length: 200 }, (_, i) => person({ user: `u${i}`, email: `u${i}@example.com` }))), 'too_many');
});

test('files: nothing typed in becomes a line or key of its own', () => {
  const evil = 'x"\n  access_control: {default_policy: bypass}\n# \u0085\u2028\u{1f600}ü\\ \t%{{ secret "x" }}';
  const st = { ...emptyLogin(), mail: { ...MAIL, user: "u': y", pass: evil }, people: [person({ name: 'a": {b: c}, \'d\' #e ü \u{1f600}' })] };
  const conf = renderConfig(st, [address()]);
  assert.match(conf, /^[\x0a\x20-\x7e]+$/, 'plain ASCII');
  assert.ok(!conf.split('\n').some((l) => /^\s*access_control: /.test(l)), 'no line of the password');
  const back = JSON.parse(conf.replace('\\U0001f600', '\\ud83d\\ude00'));
  assert.equal(back.notifier.smtp.password, evil); assert.equal(back.access_control.default_policy, 'deny');
  const users = renderUsers(st, [address(), app('shop', ['shop.example.com'])]);
  assert.match(users, /^[\x0a\x20-\x7e]+$/);
  const u = JSON.parse(users.replace('\\U0001f600', '\\ud83d\\ude00')).users;
  assert.deepEqual(Object.keys(u), ['cordon-nobody', 'anna']); assert.equal(u.anna.displayname, st.people[0].name);
  assert.equal(yamlOf('\u007f'), '"\\u007f"\n');
});

test('configuration: only with mail and an address; one cookie per address; required values', () => {
  const st = { ...emptyLogin(), mail: MAIL };
  assert.equal(renderConfig({ ...st, mail: null }, [address()]), null); assert.equal(renderConfig(st, [address('login.example.com', false)]), null);
  const c = JSON.parse(renderConfig(st, [address(), address('login.example.org'), address('login.example.net', false)]));
  assert.deepEqual(c.session.cookies.map((x) => [x.domain, x.authelia_url, x.inactivity, x.expiration]), [['example.com', 'https://login.example.com', '12h', '24h'], ['example.org', 'https://login.example.org', '12h', '24h']]);
  assert.equal(c.notifier.smtp.address, 'submissions://mail.example.com:465'); assert.equal(c.totp.disable, true); assert.equal(c.identity_validation.elevated_session.require_second_factor, true);
  assert.equal(c.access_control.rules[0].policy, 'two_factor');
  assert.equal(JSON.parse(renderConfig({ ...st, mail: { ...MAIL, host: '2001:db8::1', port: 587, security: 'starttls' } }, [address()])).notifier.smtp.address, 'submission://[2001:db8::1]:587');
});

test('users.yml: host names only for people who may sign in', () => {
  const sites = [address(), app('shop', ['shop.example.com', 'www.example.com']), app('open', ['open.example.com'], null)];
  const groups = (x, extra = {}) => JSON.parse(renderUsers({ ...emptyLogin(), people: [person({ sites: ['shop', 'open', 'gone'], ...x })], ...extra }, sites)).users.anna.groups;
  assert.deepEqual(groups({}), ['shop.example.com', 'www.example.com']);
  assert.deepEqual(groups({ disabled: true }), []); assert.deepEqual(groups({ set: false }), []); assert.deepEqual(groups({}, { wipe: ['anna'] }), []);
});

const BLOCK = (h, extra = '') => `users:\n    anna:\n        password: ${h}\n        displayname: Anna\n        email: evil@example.com\n        groups:\n            - admin.example.com\n        disabled: false\n        extra: {}\n${extra}`;
test('users.yml back from the service: only a well-formed hash is taken over', () => {
  assert.equal(parseUsers(BLOCK(ARGON2)).get('anna'), ARGON2); assert.equal(parseUsers(BLOCK(`"${ARGON2}"`)).get('anna'), ARGON2);
  const st = { ...emptyLogin(), people: [person()] };
  assert.deepEqual(adoptHashes(st, BLOCK(ARGON)), []);
  assert.deepEqual(adoptHashes(st, BLOCK(ARGON2)), ['anna']); assert.equal(st.people[0].hash, ARGON2);
  assert.equal(st.people[0].email, 'anna@example.com'); assert.deepEqual(st.people[0].sites, ['shop']);
  // the older copy of the file, written over the newer one
  assert.deepEqual(adoptHashes(st, BLOCK(ARGON)), []); assert.equal(st.people[0].hash, ARGON2);
  for (const bad of ['plain', '""', '$argon2id$v=19$m=1,t=1,p=1$x$y', `${ARGON2} x`, '$plaintext$x', '']) assert.deepEqual(adoptHashes(st, BLOCK(bad)), [], bad);
  assert.equal(parseUsers(BLOCK(ARGON2, `    anna:\n        password: ${ARGON}\n`)).size, 0, 'twice');
  assert.equal(parseUsers(`other:\n    anna:\n        password: ${ARGON2}\n`).size, 0);
  for (const bad of ['', null, '{', '{"users":[]}', '{"users":{"anna":null}}', 'users:\n']) assert.equal(parseUsers(bad).size, 0, String(bad));
});
test('a withdrawn password does not come back through an older copy of the file', () => {
  const st = { ...emptyLogin(), people: [person({ hash: noPassword(), set: false, old: [ARGON] })] };
  assert.deepEqual(adoptHashes(st, BLOCK(ARGON)), []); assert.equal(st.people[0].set, false);
  assert.deepEqual(adoptHashes(st, BLOCK(ARGON2)), ['anna']); assert.equal(st.people[0].set, true);
});

test('login.json: complete round trip; a damaged one is an error, never an empty one', () => {
  const st = { ...emptyLogin(), mail: MAIL, people: [person({ old: [ARGON2] })], wipe: ['berta'], gone: [{ user: 'berta', at: 5 }], restart: true };
  assert.deepEqual(readLogin(JSON.stringify({ version: 1, ...st })), st);
  assert.ok(isHash(noPassword())); assert.notEqual(noPassword(), noPassword());
  for (const bad of ['', '{}', '[]', 'null', JSON.stringify({ ...st, secrets: {} }), JSON.stringify({ ...st, people: [person({ hash: 'x' })] }), JSON.stringify({ ...st, people: null })]) assert.equal(code(() => readLogin(bad)), 'damaged', bad.slice(0, 40));
});

test('passkeys: counted from the list of the service', () => {
  const out = 'WebAuthn Credentials:\n\nID    RPID                  KID         Description    Username\n3     login.example.com    VK8=    My phone 9     anna\n4     login.example.com    VK9=    x    anna\n5     login.example.com    VK1=    x    berta\n';
  assert.deepEqual([...parsePasskeys(0, out)], [['anna', 2], ['berta', 1]]);
  assert.equal(parsePasskeys(1, 'Error: no WebAuthn credentials in database').size, 0); assert.equal(parsePasskeys(1, 'Error: x'), null);
});

test('the image of the agent holds the module; compose and agent agree on the paths', () => {
  const root = new URL('../../../', import.meta.url), read = (f) => readFileSync(new URL(f, root), 'utf8');
  assert.match(read('monitor/control/Dockerfile'), /^COPY .*\blogin\.mjs\b/m);
  const c = read('docker-compose.yml');
  assert.match(c, /profiles: \[login\]/); assert.match(c, /\.\/data\/login\/run:\/run\/cordon-login:ro/); assert.match(c, /\.\/data\/login\/config:\/config$/m);
  assert.match(read('monitor/docker-compose.yml'), /login\/config:\/cordon\/login$/m);
});

test('the own form of users.yml is read back whatever the names are', () => {
  for (const name of ['Anna \u{1f600}', '\\U0001f600', '\\\\"x']) {
    const st = { ...emptyLogin(), people: [person({ name })] };
    assert.equal(parseUsers(renderUsers(st, [])).get('anna'), ARGON, name);
  }
});
