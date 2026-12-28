// item 09: bans of the jails *-xs (requests a browser sent for another site) are labelled in the dashboard and left out
// of abuse reports; the default ban rules are the values of fail2ban/jail.d/cordon.local.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isCrossSiteJail, jailHint } from '../lib/jail-xs.ts';

test('isCrossSiteJail: only the jails cordon-<name>-xs', () => {
  for (const j of ['cordon-probe-xs', 'cordon-trap-xs', 'cordon-modsec-xs', 'cordon-notfound-xs', 'cordon-limit-xs', 'cordon-auth-xs']) assert.equal(isCrossSiteJail(j), true, j);
  for (const j of ['cordon-probe', 'cordon-recidive', 'sshd', 'edge-xs', 'cordon-probe-xs ', 'xcordon-probe-xs', 'cordon--xs', '', null, undefined]) assert.equal(isCrossSiteJail(j), false, String(j));
});

test('DEFAULT_POLICY: the same thresholds as fail2ban/jail.d/cordon.local (ban paths: two requests)', (t) => {
  // lib/policy.ts cannot be loaded here (path alias) – its default block is read as text
  const src = readFileSync(new URL('../lib/policy.ts', import.meta.url), 'utf8');
  const def = new Map([...src.matchAll(/'(cordon-[a-z-]+)': \{ enabled: true, maxretry: (\d+), findtime: (\d+) \}/g)].map((m) => [m[1], { maxretry: m[2], findtime: m[3] }]));
  assert.deepEqual([...def.keys()], ['cordon-probe', 'cordon-notfound', 'cordon-limit', 'cordon-auth', 'cordon-modsec', 'cordon-trap', 'cordon-decoy', 'cordon-decoy-br']);
  assert.deepEqual([def.get('cordon-decoy'), def.get('cordon-decoy-br')], [{ maxretry: '1', findtime: '10' }, { maxretry: '2', findtime: '10' }]);
  const ini = readFileSync(new URL('../../../fail2ban/jail.d/cordon.local', import.meta.url), 'utf8');
  for (const [k, d] of def) {
    // the two jails of v1.2.0 come with the proxy side of the same version
    if (k.startsWith('cordon-decoy') && !ini.includes('[cordon-decoy]')) { t.diagnostic(`${k} is not in cordon.local yet`); continue; }
    const sec = new RegExp(`^\\[${k}\\]\\n((?:[^\\[].*\\n?)*)`, 'm').exec(ini);
    assert.ok(sec, k);
    const v = (o: string) => new RegExp(`^${o}\\s*=\\s*(\\S+)`, 'm').exec(sec[1])?.[1];
    assert.equal(v('maxretry'), d.maxretry, `${k} maxretry`);
    assert.equal(v('findtime'), `${d.findtime}m`, `${k} findtime`);
  }
  assert.equal(def.get('cordon-trap')?.maxretry, '2');
});

test('jailHint: the short note next to a jail name', () => {
  assert.equal(jailHint('cordon-probe-xs'), 'jail.xsHint');
  assert.equal(jailHint('cordon-decoy-br'), 'jail.brHint');
  for (const j of ['cordon-decoy', 'cordon-probe', null, undefined]) assert.equal(jailHint(j), null);
});
