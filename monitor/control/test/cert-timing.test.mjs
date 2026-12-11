// Certificates over deSEC (DNS-01 with a challenge alias). A new TXT record can take a few minutes to reach every
// deSEC location, and Let's Encrypt checks from several places (multi-perspective validation) – after 60 s the
// remote checks could still get NXDOMAIN. acme.sh therefore waits 300 s (deSEC's advice for automated issuance), cert.sh
// as well, and the agent's limits around that wait leave room for it: certificate jobs and POST /cert/renew.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const agent = read('../server.mjs');
const certSh = read('../../../cert.sh');

const MIN_WAIT_S = 300; // deSEC's advice for automated issuance
const CHECK_S = 120;    // after the wait: Let's Encrypt validation (acme.sh polls), install, apply
const MARGIN_S = 5;     // acmeExec stops acme.sh 5 s before the agent gives up

/** a number literal, or a const of server.mjs (a limit read from the environment: its upper bound, Math.min(<cap>, …)) */
function agentValue(token) {
  if (/^\d[\d_]*$/.test(token)) return Number(token.replace(/_/g, ''));
  const m = agent.match(new RegExp(`const ${token} = (?:Math\\.min\\((\\d[\\d_]*),|(\\d[\\d_]*);)`));
  assert.ok(m, `const ${token} not found in server.mjs`);
  return Number((m[1] ?? m[2]).replace(/_/g, ''));
}
function agentWaitS() {
  const m = agent.match(/'--dnssleep', (?:'(\d+)'|String\((\w+)\))/);
  assert.ok(m, '--dnssleep not found in the issue step of server.mjs');
  return m[1] ? Number(m[1]) : agentValue(m[2]);
}
function renewMs() {
  const m = agent.match(/acmeExec\(\['--cron'\], (\w+)\)/);
  assert.ok(m, "acmeExec(['--cron'], …) of POST /cert/renew not found in server.mjs");
  return agentValue(m[1]);
}

test("site certificates: acme.sh waits at least 300 s before Let's Encrypt checks the TXT record", () => {
  assert.ok(agentWaitS() >= MIN_WAIT_S, `waits ${agentWaitS()} s`);
});

test('cert.sh (main and dashboard certificate) waits as long as the agent', () => {
  const m = certSh.match(/--dnssleep (\d+)/);
  assert.ok(m, '--dnssleep not found in cert.sh');
  assert.equal(Number(m[1]), agentWaitS());
  assert.ok(Number(m[1]) >= MIN_WAIT_S, `cert.sh waits ${m[1]} s`);
});

test('a certificate job has time for the wait plus the check', () => {
  const jobS = agentValue('CERT_JOB_TIMEOUT_MS') / 1000 - MARGIN_S;
  assert.ok(jobS >= agentWaitS() + CHECK_S, `job limit ${jobS} s, wait ${agentWaitS()} s`);
});

test('POST /cert/renew lets acme.sh --cron run long enough for the wait plus the check', () => {
  const s = renewMs() / 1000 - MARGIN_S;
  assert.ok(s >= agentWaitS() + CHECK_S, `--cron limit ${s} s, wait ${agentWaitS()} s`);
});
