import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { baseUrl, linkFor } from '../lib/links.ts';

const saved = { host: process.env.MONITOR_HOSTNAME, tls: process.env.CORDON_TLS };
afterEach(() => {
  for (const [k, v] of [['MONITOR_HOSTNAME', saved.host], ['CORDON_TLS', saved.tls]] as const) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});
function env(host: string | undefined, tls: string | undefined) {
  if (host === undefined) delete process.env.MONITOR_HOSTNAME; else process.env.MONITOR_HOSTNAME = host;
  if (tls === undefined) delete process.env.CORDON_TLS; else process.env.CORDON_TLS = tls;
}

test('token goes into the fragment, per kind', () => {
  env('monitor.example.com', '1');
  assert.equal(linkFor('invite', 'abc_-123', 'ignored.example.net'), 'https://monitor.example.com/invite#abc_-123');
  assert.equal(linkFor('reset', 'xyz', null), 'https://monitor.example.com/reset#xyz');
});

test('MONITOR_HOSTNAME wins over the request host and is normalised', () => {
  env('  Monitor.Example.COM ', '1');
  assert.equal(linkFor('invite', 't', '192.0.2.10:3000'), 'https://monitor.example.com/invite#t');
});

test('falls back to the request host when MONITOR_HOSTNAME is empty', () => {
  env('', '0');
  assert.equal(linkFor('invite', 't', '192.0.2.10:3000'), 'http://192.0.2.10:3000/invite#t');
  env(undefined, undefined);
  assert.equal(linkFor('reset', 't', '[2001:db8::1]:8080'), 'http://[2001:db8::1]:8080/reset#t');
});

test('scheme is https only when CORDON_TLS is 1', () => {
  env('monitor.example.com', '0');
  assert.equal(linkFor('invite', 't', null), 'http://monitor.example.com/invite#t');
  env('monitor.example.com', undefined);
  assert.equal(linkFor('invite', 't', null), 'http://monitor.example.com/invite#t');
  env(undefined, '1');
  assert.equal(linkFor('invite', 't', 'monitor.example.org'), 'https://monitor.example.org/invite#t');
});

test('a missing or malformed request host falls back to localhost', () => {
  env(undefined, undefined);
  assert.equal(linkFor('invite', 't', null), 'http://localhost/invite#t');
  assert.equal(linkFor('invite', 't', 'evil.example.com/path?x'), 'http://localhost/invite#t');
  assert.equal(linkFor('invite', 't', 'a b'), 'http://localhost/invite#t');
});

test('baseUrl is the same origin without a path', () => {
  env('monitor.example.com', '1');
  assert.equal(baseUrl(null), 'https://monitor.example.com');
});
