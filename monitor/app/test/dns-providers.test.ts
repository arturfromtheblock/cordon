// DNS providers for certificates: dashboard and agent have the same table and decide the same; when a request is possible.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DNS_IDS, DNS_PROVIDERS, certReady, checkDnsAccess, cnameRecords, dnsFields, tokenInEffect, type DnsReport } from '../lib/dns-providers.ts';
import { makeT } from '../lib/i18n/index.ts';

type AgentField = { re: RegExp; optional?: true; plain?: true };
const agent = await import(new URL('../../control/dns-providers.mjs', import.meta.url).href) as {
  DNS_PROVIDERS: Record<string, { fields: Record<string, AgentField> }>; checkAccess: (id: string, raw: unknown) => Record<string, string>;
};

test('dashboard and agent: the same providers and fields; the rules accept the same characters and lengths', () => {
  assert.deepEqual(DNS_IDS, Object.keys(agent.DNS_PROVIDERS));
  const chars = Array.from({ length: 0x180 }, (_, i) => String.fromCharCode(i));
  for (const id of DNS_IDS) {
    const mine = dnsFields(id), theirs = agent.DNS_PROVIDERS[id].fields;
    assert.deepEqual(Object.keys(mine), Object.keys(theirs), id);
    for (const [k, f] of Object.entries(mine)) {
      assert.deepEqual([!!f.optional, !!f.plain], [!!theirs[k].optional, !!theirs[k].plain], k);
      for (const base of ['A', 'a', '1', 'AKIA', 'ovh-eu', 'JBSWY3DPEHPK3PXP']) for (const c of chars) {
        for (const v of [c, base + c, (base + c).padEnd(16, base), (base + c).padEnd(50, base)]) assert.equal(f.re.test(v), theirs[k].re.test(v), `${k} ${JSON.stringify(v)}`);
      }
      for (let n = 0; n < 220; n++) for (const c of ['a', '1', 'A']) assert.equal(f.re.test(c.repeat(n)), theirs[k].re.test(c.repeat(n)), `${k} ${n}`);
      for (const c of f.choices ?? []) assert.ok(f.re.test(c));
    }
  }
});

test('the check of a whole access ends the same on both sides, with the same field', () => {
  const k = (n: number) => 'x'.repeat(n);
  const cases: [string, unknown][] = [
    ['cloudflare', { CF_Token: k(40) }], ['cloudflare', {}], ['cloudflare', { CF_Token: `${k(40)}'` }], ['cloudflare', { CF_Token: k(40), CF_Zone_ID: 'x' }], ['cloudflare', null], ['desec', {}],
    ['netcup', { NC_Apikey: k(64) }], ['netcup', { NC_Apikey: k(50) }], ['netcup', { NC_Apikey: k(50), NC_Apipw: k(20) }], ['netcup', { NC_Apikey: k(50), NC_Apipw: k(20), NC_CID: '12345' }],
    ['inwx', { INWX_User: 'a', INWX_Password: 'a$b;c|d', INWX_Shared_Secret: '' }], ['inwx', { INWX_User: 'a', INWX_Password: 'a b c d' }],
    ['ovh', { OVH_END_POINT: 'https://x', OVH_AK: k(16), OVH_AS: k(32), OVH_CK: k(32) }], ['route53', { AWS_ACCESS_KEY_ID: 'ASIAIOSFODNN7EXAMPLE', AWS_SECRET_ACCESS_KEY: k(40) }],
  ];
  for (const [id, raw] of cases) {
    let theirs: string | Record<string, string>;
    try { theirs = agent.checkAccess(id, raw); } catch (e) { theirs = (e as { field: string }).field; }
    const mine = checkDnsAccess(id as keyof typeof DNS_PROVIDERS, raw);
    if (id === 'desec') { assert.equal(mine.ok, false); assert.equal(theirs, 'provider'); continue; }
    assert.deepEqual(mine.ok ? mine.access : mine.field, theirs, `${id} ${JSON.stringify(raw)}`);
  }
});

test('ready for a request: deSEC needs the alias, another provider its access, both the e-mail; an older agent = deSEC', () => {
  const none = { email: null, alias: null }, base = { email: 'ops@example.com', alias: null, defaults: none };
  const dns = (d: Partial<DnsReport>): DnsReport => ({ provider: 'desec', alias: null, access: {}, ...d });
  assert.equal(certReady(base, true), false);
  assert.equal(certReady({ ...base, defaults: { email: null, alias: 'acme.example.net' } }, true), true);
  assert.equal(certReady({ ...base, dns: dns({}) }, true), false);
  assert.equal(certReady({ ...base, alias: 'acme.example.net', dns: dns({}) }, true), true);
  assert.equal(certReady({ ...base, alias: 'acme.example.net', dns: dns({ provider: 'hetzner' }) }, true), false);
  assert.equal(certReady({ ...base, dns: dns({ provider: 'hetzner', access: { hetzner: { set: ['HETZNER_TOKEN'], certs: 0 } } }) }, true), true);
  assert.equal(certReady({ ...base, email: null, dns: dns({ provider: 'hetzner', access: { hetzner: { set: ['HETZNER_TOKEN'], certs: 0 } } }) }, true), false);
});

test('deSEC is ready only with a token in effect: a saved one that waits for setup.sh does not count', () => {
  const none = { email: null, alias: null }, base = { email: 'ops@example.com', alias: 'acme.example.net', defaults: none };
  const stack = (set: boolean, pending: object = {}) => ({ current: { DESEC_TOKEN: { set } }, pending });
  assert.equal(tokenInEffect(stack(true)), true);
  assert.equal(tokenInEffect(stack(false, { DESEC_TOKEN: { set: true } })), false);
  assert.equal(tokenInEffect(null), null);
  assert.equal(tokenInEffect({ current: {}, pending: {} }), null);
  assert.equal(certReady(base, false), false);
  assert.equal(certReady(base, true), true);
  assert.equal(certReady(base, null), true, 'not known: as before');
  const hetzner: DnsReport = { provider: 'hetzner', alias: null, access: { hetzner: { set: ['HETZNER_TOKEN'], certs: 0 } } };
  assert.equal(certReady({ ...base, dns: hetzner }, false), true, 'another provider needs no deSEC token');
});

test('CNAME records: one per domain, to the zone in use', () => {
  const none = { email: null, alias: null }, base = { email: null, alias: null, defaults: { ...none, alias: 'acme.example.net' } };
  assert.deepEqual(cnameRecords(base, ['app.example.com', 'app.example.com', 'www.example.com']),
    { target: '_acme-challenge.acme.example.net', names: ['_acme-challenge.app.example.com', '_acme-challenge.www.example.com'] });
  assert.equal(cnameRecords({ ...base, alias: 'own.example.org' }, [])?.target, '_acme-challenge.own.example.org');
  assert.equal(cnameRecords({ ...base, defaults: none }, ['app.example.com']), null);
  const dns = (alias: string | null): DnsReport => ({ provider: 'hetzner', alias, access: {} });
  assert.equal(cnameRecords({ ...base, dns: dns(null) }, ['app.example.com']), null, 'directly in the zone of the domain');
  assert.equal(cnameRecords({ ...base, dns: dns('acme.example.org') }, ['app.example.com'])?.target, '_acme-challenge.acme.example.org');
});

test('every provider has a help text and every field a name in both languages', () => {
  for (const l of ['en', 'de'] as const) {
    const { t } = makeT(l);
    for (const p of Object.values(DNS_PROVIDERS)) { assert.notEqual(t(p.help), p.help); for (const f of Object.values(p.fields as Record<string, { label: Parameters<typeof t>[0] }>)) assert.notEqual(t(f.label), f.label); }
  }
});
