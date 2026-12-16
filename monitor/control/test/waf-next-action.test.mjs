// Next.js server-action exclusions of a site (wafRules, set "nextjs") and of the global transition block: they apply only to
// requests shaped like a real server action – anyone can send the headers.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkSite, wafRules } from '../sites.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const build = (patch = {}) => ({ ...structuredClone(F.base), ...structuredClone(patch) });
const NO_WAF_X = { wafSets: [], wafTextArgs: [], wafRawBodyPaths: [] };

test('wafRules nextjs: server-action exclusions need the shape of a real action – id format, POST, page path, multipart body', () => {
  const rules = wafRules(checkSite(build({ ...NO_WAF_X, wafSets: ['nextjs'] })));
  /** the lines of the chain that starts with the rule id */
  const chain = (id) => {
    const at = rules.findIndex((r) => r.includes(`id:${id},`));
    assert.ok(at >= 0, `rule ${id}`);
    const out = [rules[at]];
    for (let i = at; /[",]chain[",]/.test(rules[i]); i++) out.push(rules[i + 1]);
    return out;
  };
  const idLine = 'SecRule REQUEST_HEADERS:Next-Action "@rx \\A[0-9a-f]{40,42}\\z" "chain"';
  const post = 'SecRule REQUEST_METHOD "@streq POST"';
  const page = 'SecRule REQUEST_FILENAME "!@beginsWith /api/"';
  const multipart = 'SecRule REQUEST_HEADERS:Content-Type "@rx \\Amultipart/form-data[\\s;]" "t:none,t:lowercase,chain"';
  for (const id of [11005, 11008, 11009]) {
    const c = chain(id);
    assert.ok(c[0].startsWith('SecRule REQUEST_HEADERS:Next-Action '), c[0]);
    // the exact action id format is a condition of its own in the chain
    assert.ok(c.includes(idLine), `${id}: action id format`);
    assert.ok(c.some((l) => l.startsWith(post)) && c.some((l) => l.startsWith(page)), `${id}: POST to a page`);
  }
  // the form-field and multipart exclusions only for a multipart body (text/plain is not parsed into ARGS)
  for (const id of [11005, 11009]) assert.ok(chain(id).includes(multipart), `${id}: multipart only`);
  // "$ACTION_…" parts (forms sent before the page loaded, no header): only as a POST to a page as well
  const c10 = chain(11010);
  assert.ok(c10[0].startsWith(`${post} "id:11010,phase:2,`), c10[0]);
  assert.ok(c10.some((l) => l.startsWith(page)) && c10.at(-1).startsWith('SecRule MULTIPART_PART_HEADERS'), c10.join('\n'));
  // the id pattern: what Next.js sends, nothing shorter, longer or with a line around it
  const idRe = new RegExp(/@rx (\S+)"/.exec(idLine)[1].replace('\\A', '^').replace('\\z', '$'));
  for (const yes of ['0'.repeat(40), `7f${'a1'.repeat(20)}`]) assert.ok(idRe.test(yes), yes);
  for (const no of ['0123456789abcdef0123', 'a'.repeat(39), 'a'.repeat(43), 'A'.repeat(42), `${'a'.repeat(42)}\nx`, `x\n${'a'.repeat(42)}`]) assert.ok(!idRe.test(no), JSON.stringify(no));
  const ctRe = /^multipart\/form-data[\s;]/;
  for (const yes of ['multipart/form-data; boundary=----x', 'multipart/form-data;boundary=x']) assert.ok(ctRe.test(yes), yes);
  for (const no of ['application/json', 'application/x-www-form-urlencoded', 'text/plain;charset=utf-8', 'multipart/form-dataX', 'text/plain; multipart/form-data;']) assert.ok(!ctRe.test(no), no);
  // the transition block of the global file (site files of older agents) has the same conditions
  const g = readFileSync(new URL('../../../modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf', import.meta.url), 'utf8');
  assert.equal(g.split(`        ${idLine}\n`).length - 1, 3);
  assert.equal(g.split(`        ${multipart}\n`).length - 1, 2);
  assert.ok(g.includes(`${post} \\\n    "id:10010,phase:2,pass,nolog,chain"\n    ${page} "t:none,t:urlDecodeUni,t:lowercase,chain"\n        SecRule MULTIPART_PART_HEADERS`));
});
