// App sign-in (Settings › App sign-in): reading the agent's report, the rules for people and durations, the texts for its
// error codes, the actions of /api/app-login with a fake agent (lib/app-login-run.ts), the mail and the view.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkLoginSettings, checkPerson, hostsFor, loginCodeText, loginState, parseLogin, type LoginReport } from '../lib/app-login.ts';
import { passMail, runAppLogin, smtpForAgent, type LoginDeps } from '../lib/app-login-run.ts';
import { appLoginView } from '../lib/app-login-view.ts';
import { demoLogin } from '../lib/demo-login.ts';
import { appLoginMail, type MailSettings } from '../lib/mail.ts';
import { emailOk } from '../lib/email.ts';
import { makeT } from '../lib/i18n/index.ts';
import type { AgentFn } from '../lib/sites-client.ts';

const T = makeT('en'), en = T.t, de = makeT('de').t;
const U = { id: 7, email: 'admin@example.com' };
const SMTP: MailSettings = { smtp: { host: 'mail.example.com', port: 587, security: 'starttls', user: 'cordon', pass: 'smtp-secret', from: 'cordon@example.com' } } as MailSettings;
const REPORT = (x: Partial<LoginReport> = {}): LoginReport => ({ ...demoLogin(1_800_000_000_000), ...x });
const SITES = [{ id: 'shop', domains: ['shop.example.com'] }, { id: 'app', domains: ['app.example.com'] }, { id: 'login', kind: 'login', domains: ['login.example.com'] }];

function mk(o: { report?: Partial<LoginReport>; status?: number; answer?: (p: string, b: any) => any; smtp?: MailSettings; pw?: 'all' | 'system' | 'none'; admin?: boolean; send?: any } = {}) {
  const calls: { m: string; p: string; body: any }[] = [], audits: unknown[][] = [], mails: { to: string; subject: string; text: string }[] = [], marks: unknown[] = [];
  const agent: AgentFn = async (m, p, body) => {
    calls.push({ m, p, body });
    if (p === '/login') return o.status ? { ok: false, status: o.status, data: { error: 'not found' } } : { ok: true, status: 200, data: REPORT(o.report) as any };
    if (p === '/sites') return { ok: true, status: 200, data: { managed: true, sites: SITES, state: {} } as any };
    return o.answer?.(p, body) ?? { ok: true, status: 200, data: { ok: true, id: 'p0123456789ab' } };
  };
  const pw = o.pw ?? 'all';
  const deps: LoginDeps = {
    agent, t: en, locale: 'en', passwordOk: (_u, p) => pw === 'all' && p === 'right', systemPasswordOk: () => pw !== 'none',
    audit: (...a) => { audits.push(a); }, requireActiveAdmin: () => { if (o.admin === false) throw new Error('x'); }, smtp: () => (o.smtp === undefined ? SMTP : o.smtp),
    send: async (_s, to, m) => { mails.push({ to, ...m }); return o.send ?? { ok: true }; }, mailError: () => 'mail failed', mark: (s) => { marks.push(s); },
  };
  const run = (b: Record<string, unknown>) => runAppLogin({ password: 'right', ...b }, U, deps);
  return { run, deps, audits, mails, marks, posts: () => calls.filter((c) => c.m === 'POST') };
}
const PERSON = { user: 'sam', name: 'Sam Stone', email: 'sam@example.com', sites: ['shop'], disabled: false };

test('report: known fields only, null for anything else; the states', () => {
  assert.equal(parseLogin(null), null);
  assert.equal(parseLogin({ error: 'not found' }), null);
  const r = parseLogin({ on: true, people: [{ id: 'p1', user: 'a', hash: '$argon2id$x', passkeys: -1 }, 'x'], secret: 's', settings: { expirationH: 9999 } })!;
  assert.doesNotMatch(JSON.stringify(r), /argon2id|"secret"/);
  assert.equal(r.people.length, 1);
  assert.equal(r.people[0].passkeys, null);
  assert.deepEqual(r.settings, { expirationH: 24, inactivityH: 12 });
  const st = (on: boolean, wanted: boolean, running = on, healthy: boolean | null = true) => loginState({ on, wanted, running, healthy });
  assert.deepEqual([st(false, false), st(false, true), st(true, false), st(true, true), st(true, true, true, false), st(true, true, false)], ['off', 'pendingOn', 'pendingOff', 'running', 'unhealthy', 'stopped']);
  assert.deepEqual(parseLogin(demoLogin(1_800_000_000_000)), demoLogin(1_800_000_000_000), 'the demo has the shape of the agent');
});

test('person: the rules, and what stays as it is when changed', () => {
  const people = demoLogin(0).people, known = ['shop', 'app'];
  const check = (x: Record<string, unknown>) => { const r = checkPerson({ ...PERSON, ...x }, people, known, emailOk); return r.ok ? null : r.problem; };
  assert.equal(check({}), null);
  for (const user of ['', 'a', 'Sam', '-sam', 'sam stone', 'a'.repeat(33), 'sam\n', 'sam"x', 5]) assert.equal(check({ user }), user === 'sam\n' ? null : 'user', String(user));
  assert.equal(check({ user: 'alex' }), 'taken');
  assert.equal(check({ email: 'ALEX@example.com' }), 'emailTaken');
  for (const name of ['', ' ', 'x'.repeat(81), 'a\u202eb', 'a\nb']) assert.equal(check({ name }), 'name', JSON.stringify(name));
  for (const email of ['', 'x', 'a@b\r\nBcc: c@example.com']) assert.equal(check({ email }), 'email', email);
  for (const sites of [['login'], ['nope'], 'shop', [5], Array(51).fill('shop')]) assert.equal(check({ sites }), 'sites', JSON.stringify(sites).slice(0, 40));
  assert.equal(check({ disabled: 'no' }), 'user');
  assert.equal(check({ id: 'p1', user: 'other', email: 'alex@example.com' }), 'user');
  assert.equal(check({ id: 'p1', user: 'alex', email: 'alex@example.com' }), null);
  assert.equal(check({ id: 'p99' }), 'id');
  const full = Array.from({ length: 200 }, (_, i) => ({ ...people[0], id: `x${i}`, user: `u${i}`, email: `u${i}@example.com` }));
  const r = checkPerson(PERSON, full, known, emailOk);
  assert.equal(r.ok ? null : r.problem, 'count');
});

test('durations: 1–720 hours, without activity at most as long', () => {
  assert.deepEqual(checkLoginSettings({ expirationH: 720, inactivityH: 720 }), { ok: true, settings: { expirationH: 720, inactivityH: 720 } });
  for (const [e, i, f] of [[0, 1, 'expirationH'], [721, 1, 'expirationH'], ['24', 1, 'expirationH'], [24, 25, 'inactivityH'], [24, 0, 'inactivityH'], [24, 1.5, 'inactivityH']] as const)
    assert.deepEqual(checkLoginSettings({ expirationH: e, inactivityH: i }), { ok: false, field: f });
});

test('error codes: a text in both languages for every code of the agent; unknown ones are not guessed', () => {
  const codes = ['login_off', 'address_in_use', 'not_covered', 'address_overlap', 'bad_expiration', 'bad_inactivity', 'bad_mail', 'mail_password', 'bad_user', 'unknown_person', 'too_many', 'user_fixed',
    'user_taken', 'bad_name', 'bad_email', 'email_taken', 'bad_sites', 'damaged', 'folder', 'users_busy', 'config_refused', 'not_started', 'passkeys', 'docker', 'bad_value', 'mail_missing', 'address_missing',
    'in_use', 'mail_needed', 'sites_unreadable', 'protected_without_service', 'stopped', 'unhealthy', 'other'];
  for (const c of codes) for (const t of [en, de]) { const s = loginCodeText(c, t); assert.ok(s, c); assert.doesNotMatch(s!, /[{}]/, c); }
  assert.match(loginCodeText('too_many', en)!, /200/);
  assert.equal(loginCodeText('toString', en), null);
  assert.equal(loginCodeText(5, en), null);
});

test('switch on: mail settings first, then on; refused without mail server or login address', async () => {
  const d = mk({ report: { on: false, wanted: false } });
  assert.equal((await d.run({ action: 'on', on: true })).status, 200);
  assert.deepEqual(d.posts().map((c) => c.p), ['/login/mail', '/login/on']);
  assert.deepEqual(d.posts()[0].body, { smtp: { host: 'mail.example.com', port: 587, security: 'starttls', user: 'cordon', pass: 'smtp-secret', from: 'cordon@example.com' }, by: U.email });
  assert.deepEqual(d.marks, ['ok']);
  assert.doesNotMatch(JSON.stringify(d.audits), /smtp-secret/);
  for (const x of [mk({ smtp: null }), mk({ smtp: { smtp: { ...SMTP!.smtp, pass: null } } as unknown as MailSettings }), mk({ report: { addresses: [] } }), mk({ report: { addresses: [{ site: 'l', host: 'l.example.com', covers: 'example.com', enabled: false }] } })]) {
    assert.equal((await x.run({ action: 'on', on: true })).status, 409);
    assert.equal(x.posts().length, 0);
  }
  // the mail settings are refused: the service is not switched on
  const no = mk({ answer: () => ({ ok: false, status: 422, data: { error: 'Mail settings: the server is not valid', code: 'bad_mail' } }) });
  const r = await no.run({ action: 'on', on: true });
  assert.equal(r.json.error, en('appLogin.err.badMail'));
  assert.deepEqual(no.posts().map((c) => c.p), ['/login/mail']);
});

test('switch off: not while a site needs it', async () => {
  const used = mk();
  const r = await used.run({ action: 'on', on: false });
  assert.equal(r.status, 409);
  assert.match(String(r.json.error), /shop\.example\.com/);
  assert.equal(used.posts().length, 0);
  const d = mk({ report: { protected: [] } });
  assert.equal((await d.run({ action: 'on', on: false })).status, 200);
  assert.deepEqual(d.posts().map((c) => c.p), ['/login/on']);
});

test('password: people always ask, switching follows the area "system"; no longer an admin is refused', async () => {
  const actions = [{ action: 'person', person: PERSON }, { action: 'delete', id: 'p1' }, { action: 'reset', id: 'p1' }, { action: 'invite', id: 'p1' }];
  const system = [{ action: 'on', on: true }, { action: 'settings', expirationH: 8, inactivityH: 1 }, { action: 'mail' }];
  for (const b of actions) { const d = mk({ pw: 'system' }); assert.equal((await d.run(b)).status, 403, b.action); assert.equal(d.posts().length + d.mails.length, 0); assert.equal(d.audits[0][4], false); }
  for (const b of system) { assert.equal((await mk({ pw: 'system' }).run(b)).status, 200, b.action); const d = mk({ pw: 'none' }); assert.equal((await d.run(b)).status, 403, b.action); assert.equal(d.posts().length, 0); }
  for (const b of [...actions, ...system]) { const d = mk({ admin: false }); assert.equal((await d.run(b)).status, 403, b.action); assert.equal(d.posts().length + d.mails.length, 0); }
  assert.equal((await mk().run({ action: 'nope' })).status, 400);
  assert.equal((await mk({ status: 404 }).run(actions[0])).status, 409, 'an agent before v1.2.3');
});

test('add a person: sent to the agent, then the invitation with page and user name', async () => {
  const d = mk();
  const r = await d.run({ action: 'person', person: { ...PERSON, evil: 1 }, lang: 'de' });
  assert.equal(r.status, 200);
  assert.deepEqual(d.posts()[0].body, { ...PERSON, by: U.email });
  assert.equal(d.mails[0].to, 'sam@example.com');
  assert.equal(d.mails[0].subject, de('mail.appLoginSubject'));
  assert.match(d.mails[0].text, /https:\/\/login\.example\.com\/reset-password\/step1/);
  assert.match(d.mails[0].text, /Benutzername: sam/);
  assert.equal(r.json.mailed, true);
  // changing somebody sends nothing
  const c = mk();
  await c.run({ action: 'person', person: { id: 'p1', user: 'alex', name: 'Alex M', email: 'alex@example.com', sites: [], disabled: true } });
  assert.equal(c.posts()[0].body.id, 'p1');
  assert.equal(c.mails.length, 0);
  // the code of the agent becomes the text
  const x = await mk({ answer: () => ({ ok: false, status: 422, data: { error: 'This user name exists already', code: 'user_taken' } }) }).run({ action: 'person', person: PERSON });
  assert.equal(x.json.error, en('appLogin.err.taken'));
});

test('mail only while the service runs; the link comes back either way, a failed mail is said', async () => {
  const off = mk({ report: { on: false, wanted: true } });
  const r = await off.run({ action: 'person', person: PERSON });
  assert.equal(r.status, 200);
  assert.equal(r.json.mailed, false);
  assert.equal(r.json.link, 'https://login.example.com/reset-password/step1');
  assert.equal(off.mails.length, 0);
  const f = await mk({ send: { ok: false, category: 'connection' } }).run({ action: 'invite', id: 'p1' });
  assert.deepEqual([f.json.mailed, f.json.mailError], [false, 'mail failed']);
  assert.equal((await mk().run({ action: 'invite', id: 'p4' })).status, 409, 'disabled');
});

test('reset and delete: by id only, unknown ids refused', async () => {
  const d = mk();
  assert.equal((await d.run({ action: 'reset', id: 'p1' })).status, 200);
  assert.deepEqual(d.posts()[0], { m: 'POST', p: '/login/person/reset', body: { id: 'p1', by: U.email } });
  assert.equal(d.mails[0].subject, en('mail.appLoginResetSubject'));
  const x = mk();
  assert.equal((await x.run({ action: 'delete', id: 'p1' })).status, 200);
  assert.deepEqual([x.posts()[0].p, x.mails.length], ['/login/person/delete', 0]);
  for (const id of ['p77', '../x', null]) { const n = mk(); assert.equal((await n.run({ action: 'delete', id })).status, 404); assert.equal(n.posts().length, 0); }
});

test('mail settings changed: handed on only while switched on; a failure is remembered', async () => {
  const on = mk();
  assert.equal(await passMail(on.deps, 'ok', 'a@example.com'), true);
  assert.deepEqual([on.posts().map((c) => c.p), on.marks], [['/login/mail'], ['ok']]);
  const off = mk({ report: { on: false, wanted: false } });
  assert.equal(await passMail(off.deps, null, 'a'), true);
  assert.equal(off.posts().length, 0);
  // an agent before v1.2.3 and never used: silent
  assert.equal(await passMail(mk({ status: 404 }).deps, null, 'a'), true);
  for (const d of [mk({ status: 502 }), mk({ smtp: null }), mk({ answer: () => ({ ok: false, status: 500, data: { error: 'x' } }) })]) {
    assert.equal(await passMail(d.deps, 'ok', 'a'), false);
    assert.deepEqual(d.marks, ['pending']);
    assert.doesNotMatch(JSON.stringify(d.audits), /smtp-secret/);
  }
  assert.equal(smtpForAgent(null), null);
});

test('login addresses a person needs', () => {
  const r = { addresses: [{ site: 'l1', host: 'login.example.com', covers: 'example.com', enabled: true }, { site: 'l2', host: 'login.example.org', covers: 'example.org', enabled: true }, { site: 'l3', host: 'login.example.net', covers: 'example.net', enabled: false }],
    protected: [{ site: 'a', name: 'a', hosts: ['a.example.org'] }, { site: 'b', name: 'b', hosts: ['b.example.com', 'b.example.org'] }] };
  assert.deepEqual(hostsFor(['a'], r), ['login.example.org']);
  assert.deepEqual(hostsFor(['b'], r), ['login.example.com', 'login.example.org']);
  assert.deepEqual(hostsFor([], r), ['login.example.com']);
});

test('mail: both languages, no secret, every login page named', () => {
  const meta = { by: 'admin@example.com', user: 'sam', link: 'https://login.example.com/reset-password/step1', hosts: ['login.example.com', 'login.example.org'], apps: ['shop.example.com'] };
  for (const t of [en, de]) for (const kind of ['invite', 'reset'] as const) {
    const m = appLoginMail(kind, meta, t);
    assert.ok(m.subject && !/[\r\n{}]/.test(m.subject));
    for (const x of ['sam', meta.link, 'https://login.example.org', 'https://shop.example.com', 'admin@example.com']) assert.ok(m.text.includes(x), x);
    assert.doesNotMatch(m.text, /[{}]/);
  }
});

test('view: no secrets, unavailable for an old agent, a problem is said once', () => {
  const base = { error: null, sites: [], mailReady: true, mailPending: false, acmeReady: true };
  assert.equal(appLoginView({ ...base, report: null }, T).available, false);
  const v = appLoginView({ ...base, report: REPORT({ running: false, problems: ['stopped', 'folder'] }) }, T);
  assert.equal(v.state, 'stopped');
  assert.deepEqual(v.problems, [en('appLogin.err.folder')]);
  assert.equal(appLoginView({ ...base, report: REPORT({ mail: false, problems: ['mail_missing'] }) }, T).mailPending, true);
  const off = appLoginView({ ...base, report: REPORT({ on: false, wanted: false, mail: false, running: false, problems: ['protected_without_service'] }) }, T);
  assert.deepEqual([off.state, off.problems, off.mailPending], ['off', [], false]);
});
