// tests/waf-results: the page shows what was measured, and a worse result is noticed. The run itself needs a real Docker.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { requests } from '../../../tests/waf-results/requests.mjs';
import { counts, render, total, worse } from '../../../tests/waf-results/report.mjs';

const ROOT = new URL('../../../', import.meta.url);
const read = (f) => fs.readFileSync(new URL(f, ROOT), 'utf8');
const results = JSON.parse(read('tests/waf-results/results.json'));

test('docs/waf-results.md is what the measured results give, nothing written by hand', () => {
  assert.equal(read('docs/waf-results.md'), render(results), 'run: sh tests/waf-results/run.sh --write');
});

test('every request of the corpus is in the results, and nothing else: a changed corpus needs a new run', () => {
  const sent = requests().map((q) => `${q.kind}/${q.sample} ${q.place}`).sort();
  const got = Object.entries(results.requests).flatMap(([k, t]) => t.split(' ').map((x) => `${k} ${x.split(':')[0]}`)).sort();
  assert.deepEqual(got, sent);
  assert.equal(new Set(sent).size, sent.length);
  assert.equal(total(counts(results, 'default'), false).sent + total(counts(results, 'default'), true).sent, sent.length);
});

test('worse is: an attack that was stopped arrives, or a harmless request is newly refused – per run, never the other way round', () => {
  const before = { requests: { 'sqli/a': 'query:fff form:ppp', 'headers/b': '-:ccc', 'ok-names/c': 'form:pfp', 'ok-names/d': 'form:ppp' } };
  assert.deepEqual(worse(before, before), []);
  assert.deepEqual(worse(before, { requests: { 'sqli/a': 'query:pfn form:fff', 'headers/b': '-:cpf', 'ok-names/c': 'form:fpp', 'ok-names/d': 'form:ppn' } }), [
    ['default', 'sqli/a', 'query', 'attack'], ['strict', 'headers/b', '-', 'attack'], ['default', 'ok-names/c', 'form', 'harmless'], ['optional', 'ok-names/d', 'form', 'harmless']]);
  assert.deepEqual(worse(before, { requests: { 'sqli/new': 'query:ppp', 'ok-names/new': 'form:fff', 'sqli/a': 'path:ppp' } }), [], 'a new request has nothing to be compared with');
});

test('the lines the test containers change are still in the configuration', () => {
  assert.match(read('nginx/templates/conf.d/default.conf.template'), /rate=20r\/s/);
});
