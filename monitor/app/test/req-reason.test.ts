// Reason texts of rejected requests (lib/req-reason.ts): a banned scanner that fails in the TLS handshake is named as banned.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { reqMessage, reqReason, type ReasonInput } from '../lib/req-reason.ts';
import { makeT } from '../lib/i18n/index.ts';

const en = makeT('en').t, de = makeT('de').t;
const row = (o: Partial<ReasonInput>): ReasonInput => ({ status: 400, method: null, uri: null, geo: 1, ban: 0, mode: 0, uar: 0, bot: null, ...o });

test('400 without method: TLS without domain name, with the ban source when the address is listed', () => {
  assert.equal(reqReason(row({}), en), 'TLS without domain name (IP scan)');
  assert.equal(reqReason(row({ ban: null }), en), 'TLS without domain name (IP scan)');
  assert.equal(reqReason(row({ ban: 1 }), en), 'banned IP · TLS without domain name (IP scan)');
  assert.equal(reqReason(row({ ban: 2 }), en), 'Threat list · TLS without domain name (IP scan)');
  assert.equal(reqReason(row({ ban: 1 }), de), 'gesperrte IP · TLS ohne Domainnamen (IP-Scan)');
  assert.equal(reqMessage(row({ ban: 1 }), en), 'banned IP · TLS without domain name (IP scan)');
});

test('444 keeps its order: user agent, ban, threat list, country, lockdown, probe', () => {
  assert.equal(reqMessage(row({ status: 444, method: 'GET', uri: '/get', ban: 1 }), en), 'banned IP · GET /get');
  assert.equal(reqReason(row({ status: 444, method: 'GET', uar: 1, ban: 1 }), en), en('evt.userAgent'));
  assert.equal(reqReason(row({ status: 444, method: 'GET', uar: 3 }), en), en('evt.attackTool'));
  assert.equal(reqReason(row({ status: 444, method: 'GET', ban: 2 }), en), 'Threat list');
  assert.equal(reqReason(row({ status: 444, method: 'GET', geo: 0 }), en), en('evt.countryBlocked'));
  assert.equal(reqReason(row({ status: 444, method: 'GET', mode: 444 }), en), en('evt.lockdown'));
  assert.equal(reqReason(row({ status: 444, method: 'GET' }), en), en('evt.probe'));
  assert.equal(reqReason(row({ status: 400, method: 'GET', ban: 1 }), en), '');
});

test('444 on the decoy path of a site is named as such, after ban, list and country', () => {
  const decoys = ['/backup-7f3a91c2/'];
  const x = (o: Partial<ReasonInput>) => reqReason(row({ status: 444, method: 'GET', uri: '/backup-7f3a91c2/db.sql', ...o }), en, decoys);
  assert.equal(x({}), en('evt.decoyPath'));
  assert.equal(x({ uri: '/backup-7f3a91c2/' }), en('evt.decoyPath'));
  assert.equal(x({ status: 404 }), en('evt.decoyPath'), 'a browser gets the 404 page');
  assert.equal(x({ status: 404, uri: '/other' }), '');
  assert.equal(x({ uri: '/backup' }), en('evt.probe'));
  assert.equal(x({ ban: 1 }), en('evt.bannedIp'));
  assert.equal(x({ geo: 0 }), en('evt.countryBlocked'));
});
