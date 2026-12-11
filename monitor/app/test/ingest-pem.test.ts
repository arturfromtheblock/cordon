// API ingest files from the browser (lib/ingest-pem.ts): certificate/key pair, CA flag, CRL framing, sizes.
// Throwaway keys and certificates are made with openssl in a temp folder (dummy names only).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { checkIngestFiles, newIngestToken, PemError } from '../lib/ingest-pem.ts';
import { isIngestToken } from '../lib/sites.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ingest-pem-'));
const P: Record<string, string> = {};
const ossl = (...a: string[]) => execFileSync('openssl', a, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
before(() => {
  // CA, a server certificate signed by it, a second unrelated key, and a CRL of the CA
  ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2', '-subj', '/CN=Test Agent CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  ossl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=ingest.example.com');
  ossl('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.crt', '-days', '2');
  ossl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', 'other.key');
  fs.writeFileSync(path.join(dir, 'index.txt'), '');
  fs.writeFileSync(path.join(dir, 'ca.cnf'), `[ca]\ndefault_ca=d\n[d]\ndatabase=${dir}/index.txt\ndefault_md=sha256\ndefault_crl_days=2\n`);
  ossl('ca', '-gencrl', '-config', 'ca.cnf', '-keyfile', 'ca.key', '-cert', 'ca.crt', '-out', 'ca.crl');
  for (const f of ['ca.crt', 'srv.crt', 'srv.key', 'other.key', 'ca.crl']) P[f] = fs.readFileSync(path.join(dir, f), 'utf8');
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const fails = (input: Record<string, unknown>, field: string, key?: string) =>
  assert.throws(() => checkIngestFiles(input), (e) => e instanceof PemError && e.field === field && (!key || e.key === key), `${field} ${key ?? ''}`);

test('a matching pair, chain, CA and CRL pass and come back normalised', () => {
  const r = checkIngestFiles({ serverCrt: `${P['srv.crt']}${P['ca.crt']}`.replace(/\n/g, '\r\n'), serverKey: P['srv.key'], caCrt: P['ca.crt'], caCrl: P['ca.crl'] });
  assert.equal(r.files.serverCrt!.includes('\r'), false);
  assert.ok(r.files.serverCrt!.endsWith('-----END CERTIFICATE-----\n'));
  assert.match(r.serverNotAfter!, /^\d{4}-\d{2}-\d{2}T/);
  assert.deepEqual(Object.keys(r.files), ['serverCrt', 'serverKey', 'caCrt', 'caCrl']);
});

test('certificate and key must come together and match', () => {
  fails({ serverCrt: P['srv.crt'] }, 'serverKey', 'ingest.err.pair');
  fails({ serverKey: P['srv.key'] }, 'serverCrt', 'ingest.err.pair');
  fails({ serverCrt: P['srv.crt'], serverKey: P['other.key'] }, 'serverKey', 'ingest.err.pair');
  fails({ serverCrt: P['srv.key'], serverKey: P['srv.key'] }, 'serverCrt', 'ingest.err.cert');
  fails({ serverCrt: P['srv.crt'], serverKey: P['srv.crt'] }, 'serverKey', 'ingest.err.key');
});

test('agent CA must be one CA certificate; CRL only "X509 CRL" framing', () => {
  assert.ok(checkIngestFiles({ caCrt: P['ca.crt'] }).files.caCrt);
  fails({ caCrt: P['srv.crt'] }, 'caCrt', 'ingest.err.notCa');
  fails({ caCrt: P['ca.crt'] + P['ca.crt'] }, 'caCrt', 'ingest.err.ca');
  fails({ caCrl: P['ca.crt'] }, 'caCrl', 'ingest.err.crl');
  fails({ caCrl: '-----BEGIN X509 CRL-----\nnot base64 !!\n-----END X509 CRL-----\n' }, 'caCrl', 'ingest.err.crl');
  assert.ok(checkIngestFiles({ caCrl: P['ca.crl'] }).files.caCrl);
});

test('text outside the PEM blocks, empty and oversized files are refused', () => {
  fails({ caCrt: `hello\n${P['ca.crt']}` }, 'caCrt');
  fails({ caCrt: `${P['ca.crt']}\nserver { }` }, 'caCrt');
  fails({ caCrt: '   ' }, 'caCrt', 'siteErr.pemSize');
  fails({ caCrl: 'x'.repeat(64 * 1024 + 1) }, 'caCrl', 'siteErr.pemSize');
  fails({ caCrt: 7 }, 'caCrt', 'siteErr.pemSize');
  fails({}, 'files', 'siteErr.noFile');
});

test('generated proxy tokens: 64 hex characters, valid for the agent, never the same', () => {
  const a = newIngestToken(), b = newIngestToken();
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.ok(isIngestToken(a));
  assert.notEqual(a, b);
});

test('an expired server certificate is refused; one about to expire passes with the days left', () => {
  const pair = { serverCrt: P['srv.crt'], serverKey: P['srv.key'] };
  const r = checkIngestFiles(pair);
  assert.ok(r.serverDaysLeft! >= 1 && r.serverDaysLeft! <= 2, String(r.serverDaysLeft));
  const later = Date.parse(r.serverNotAfter!) + 1000;
  assert.throws(() => checkIngestFiles(pair, later), (e) => e instanceof PemError && e.field === 'serverCrt' && e.key === 'ingest.err.expired');
  assert.equal(checkIngestFiles({ caCrt: P['ca.crt'] }).serverDaysLeft, null);
});
