// Monitor side of the site rules. The shared fixture cases (test/fixtures/site-cases.json) run here and in the agent's
// suite (monitor/control/test/sites.test.mjs); on top, every case and every injection mutant is run through the agent's
// module as well and both answers must agree.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  checkSites, isIngestToken, pathRegex, STACK_KEYS, validateSite, validateStack, validateStackValue, type Site,
} from '../lib/sites.ts';
// @ts-expect-error – plain JS module of the control agent (no types); used only for the parity check
import * as agent from '../../control/sites.mjs';

type Case = { name: string; patch?: Record<string, unknown>; unset?: string[]; whole?: unknown; others?: Record<string, unknown>[];
  ctx?: Record<string, string>; ok: boolean; field?: string; expect?: Record<string, unknown>; expectKeys?: string[] };
const F = JSON.parse(readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8')) as {
  base: Record<string, unknown>; baseIngest: Record<string, unknown>; sites: Case[];
  lists: { name: string; sites?: Record<string, unknown>[]; raw?: unknown; ok: boolean; field?: string }[];
  stackValues: { key: string; value: unknown; ok: boolean }[];
  stack: { name: string; values?: unknown; raw?: string; current?: Record<string, string>; sites?: Record<string, unknown>[]; ok: boolean; field?: string }[];
};

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
function build(patch: Record<string, unknown> = {}, unset: string[] = []): Record<string, unknown> {
  const s: Record<string, unknown> = { ...clone(F.base), ...clone(patch) };
  for (const k of unset) delete s[k];
  return s;
}
function caseInput(c: Case) {
  const others = checkSites((c.others ?? []).map((o) => build(o))).sites;
  return { site: c.whole !== undefined ? c.whole : build(c.patch, c.unset), others, ctx: c.ctx ?? {} };
}
function agentField(fn: () => unknown): string | null {
  try { fn(); return null; } catch (e) { const x = e as { status?: number; field?: string }; assert.equal(x.status, 400); return x.field ?? '?'; }
}

test('fixture: every site case (and the agent agrees)', () => {
  assert.ok(F.sites.length > 200);
  for (const c of F.sites) {
    const { site, others, ctx } = caseInput(c);
    const r = validateSite(site, others, ctx);
    const a = agentField(() => agent.checkSite(site, others, ctx));
    if (c.ok) {
      assert.ok(r.ok, `${c.name}: ${r.ok ? '' : `${r.field} ${r.message}`}`);
      for (const [k, v] of Object.entries(c.expect ?? {})) assert.deepEqual((r.site as unknown as Record<string, unknown>)[k], v, `${c.name}: ${k}`);
      if (c.expectKeys) assert.deepEqual(Object.keys(r.site).sort(), c.expectKeys, c.name);
      assert.equal(a, null, `agent: ${c.name}`);
      assert.deepEqual(agent.checkSite(site, others, ctx), r.site, `agent output: ${c.name}`);
    } else {
      assert.equal(r.ok ? null : r.field, c.field, c.name);
      assert.equal(a, c.field, `agent: ${c.name}`);
    }
  }
});

test('fixture: site lists', () => {
  for (const c of F.lists) {
    const raw = c.raw ?? { version: 1, sites: c.sites!.map((p) => build(p)) };
    if (c.ok) assert.equal(checkSites(raw).sites.length, c.sites!.length, c.name);
    else {
      assert.throws(() => checkSites(raw), (e: { field?: string }) => e.field === c.field, c.name);
      assert.equal(agentField(() => agent.checkSites(raw)), c.field, `agent: ${c.name}`);
    }
  }
});

test('fixture: stack values and cross-field checks (and the agent agrees)', () => {
  for (const c of F.stackValues) {
    assert.equal(validateStackValue(c.key, c.value), c.ok, `${c.key}=${JSON.stringify(c.value)}`);
    assert.equal(agent.checkStackValue(c.key, c.value), c.ok, `agent ${c.key}=${JSON.stringify(c.value)}`);
  }
  for (const c of F.stack) {
    const values = c.raw ? JSON.parse(c.raw) : c.values;
    const ctx = c.sites ? { sites: checkSites(c.sites.map((p) => build(p))).sites } : {};
    const r = validateStack(values, c.current ?? {}, ctx);
    const a = agentField(() => agent.checkStack(values, c.current ?? {}, ctx));
    if (values && typeof values === 'object' && 'MONITOR_HOSTNAME' in values) {
      const v = (values as Record<string, unknown>).MONITOR_HOSTNAME;
      assert.equal(validateStackValue('MONITOR_HOSTNAME', v, ctx), c.ok, `value ${c.name}`);
      assert.equal(agent.checkStackValue('MONITOR_HOSTNAME', v, ctx), c.ok, `agent value ${c.name}`);
    }
    if (c.ok) { assert.ok(r.ok, c.name); assert.deepEqual(r.values, values); assert.equal(a, null, `agent: ${c.name}`); }
    else { assert.equal(r.ok ? null : r.field, c.field, c.name); assert.equal(a, c.field, `agent: ${c.name}`); }
  }
});

test('STACK_KEYS: same keys, files and secret flags as the agent', () => {
  const mine = Object.entries(STACK_KEYS).map(([k, v]) => [k, v.file, v.secret, !!v.empty]);
  const theirs = Object.entries(agent.STACK_KEYS as Record<string, { file: string; secret: boolean; empty?: boolean }>).map(([k, v]) => [k, v.file, v.secret, !!v.empty]);
  assert.deepEqual(mine, theirs);
});

const NASTY = ['\n', '\r', '\t', ' ', ';', '{', '}', '"', "'", '$', '\\', '#', '(', ')', '|', '^', '?', '%', '&', '=', ',', '\0',
  ' ', ' ', '​', '‮', '／', 'а', 'K', '..', '//'];

test('injection: dangerous characters in every field rejected, same field as the agent', () => {
  for (const ch of NASTY) {
    const seg = ch === '..' ? '/../' : ch;
    const muts: [string, Record<string, unknown>][] = [
      ['domains', { domains: [`ap${ch}p.example.com`] }],
      ['upstream', { upstream: `ap${ch}p:3000` }],
      ['upstream', { upstream: `app:30${ch}00` }],
      ['authPaths', { authPaths: [`/log${seg}in`] }],
      ['hiddenPaths', { hiddenPaths: [`/api/hea${seg}lth`] }],
      ['healthPath', { healthPath: `/api/hea${seg}lth` }],
      ['special', { special: [{ path: `/up${seg}load`, kind: 'upload', maxBodyMB: 10, timeoutS: 60 }] }],
      ['ingest.hostname', { ingest: { ...clone(F.baseIngest), hostname: `in${ch}gest.example.com` } }],
      ['ingest.paths', { ingest: { ...clone(F.baseIngest), paths: [`/api/in${seg}gest`] } }],
      ['ingest.allow', { ingest: { ...clone(F.baseIngest), allow: [`203.0.113.1${ch}`] } }],
      ['id', { id: `ma${ch}in` }],
    ];
    for (const [field, patch] of muts) {
      const r = validateSite(build(patch));
      assert.equal(r.ok ? null : r.field, field, JSON.stringify(patch));
      assert.equal(agentField(() => agent.checkSite(build(patch))), field, `agent ${JSON.stringify(patch)}`);
    }
  }
});

test('uniqueness: domain of another site, ingest host, dashboard host', () => {
  const two = checkSites([build({ id: 'two', domains: ['two.example.com'], ingest: clone(F.baseIngest) })]).sites as Site[];
  const r1 = validateSite(build({ domains: ['TWO.example.com'] }), two);
  assert.deepEqual(r1.ok ? null : r1.field, 'domains');
  const r2 = validateSite(build({ domains: ['ingest.example.com'] }), two);
  assert.deepEqual(r2.ok ? null : r2.field, 'domains');
  const r3 = validateSite(build(), [], { monitorHostname: 'app.example.com' });
  assert.deepEqual(r3.ok ? null : r3.field, 'domains');
  assert.ok(validateSite(build(), two).ok);
});

test('pathRegex matches the agent; isIngestToken', () => {
  for (const [p, exact] of [['/api/c/*/imports', true], ['/login', false], ['/a.b/c', true]] as const)
    assert.equal(pathRegex(p, exact), agent.pathRegex(p, exact));
  assert.equal(pathRegex('/api/c/*/imports', true), '^/api/c/[^/]+/imports$');
  assert.ok(isIngestToken('a'.repeat(32)) && isIngestToken('A-_9'.repeat(32)));
  for (const bad of ['a'.repeat(31), 'a'.repeat(129), `${'a'.repeat(40)}"`, `${'a'.repeat(40)}\n`, 5]) assert.ok(!isIngestToken(bad));
});
