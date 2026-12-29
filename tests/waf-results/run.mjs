// Sends every request to the running test containers and judges the answers: node run.mjs ROOT DIR [--write] (called by run.sh)
// DIR/<run>/ip holds the address of each container, DIR/versions what the image contains.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { controls, HOST, requests } from './requests.mjs';
import { counts, render, RUNS, total, worse } from './report.mjs';

const [ROOT, DIR, ...flags] = process.argv.slice(2);
const RESULTS = path.join(ROOT, 'tests/waf-results/results.json'), PAGE = path.join(ROOT, 'docs/waf-results.md');
const PARALLEL = 12;
const cant = (text) => { console.error(`Test not possible: ${text}`); process.exit(2); };
const read = (f) => fs.readFileSync(path.join(DIR, f), 'utf8').trim();

/** one connection per request → { status (0 = closed without an answer), body, port } */
const send = (ip, data) => new Promise((resolve, reject) => {
  // the certificate is the self-signed one of a fresh start, and the other end is a container this test has started
  const s = tls.connect({ host: ip, port: 443, servername: HOST, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] }, () => { port = s.localPort; s.write(data); });
  const got = []; let port = 0;
  s.setTimeout(10000, () => { s.destroy(); reject(new Error('no answer within 10 s')); });
  // a WebSocket request keeps the connection open: the answer is complete once its announced length is there
  s.on('data', (d) => {
    got.push(d);
    const m = /^HTTP\/1\.1 [\s\S]*?\r\ncontent-length: (\d+)\r\n[\s\S]*?\r\n\r\n/i.exec(Buffer.concat(got).toString('latin1'));
    if (m && Buffer.concat(got).length >= m[0].length + Number(m[1])) s.destroy();
  });
  s.on('error', (e) => { if (!port) reject(e); });
  s.on('close', () => {
    const text = Buffer.concat(got).toString('latin1'), m = /^HTTP\/1\.[01] (\d{3})/.exec(text);
    // nginx closes a connection it dislikes without a word (444); half an answer would be something else
    if (!m && text) reject(new Error('an answer that is not HTTP')); else resolve({ status: m ? Number(m[1]) : 0, body: text.split('\r\n\r\n').slice(1).join('\r\n\r\n'), port });
  });
});
const again = (ip, data) => send(ip, data).catch(() => send(ip, data));

async function each(list, work) {
  let next = 0;
  await Promise.all(Array.from({ length: PARALLEL }, async () => { while (next < list.length) { const i = next++; await work(list[i], i); } }));
}
const reached = (a, method) => a.body.includes('cordon-test-app') || (method === 'HEAD' && a.status === 200);

/** port of the client → rules of the Core Rule Set that matched (without the ones that only add up) */
function audit(name) {
  const out = new Map();
  for (const line of execFileSync('docker', ['exec', name, 'cat', '/var/log/nginx/modsec_audit.log'], { encoding: 'utf8', maxBuffer: 1 << 28 }).split('\n')) {
    if (!line) continue;
    const t = JSON.parse(line).transaction;
    const ids = t.messages.map((m) => m.details.ruleId).filter((id) => !/^(949|959|980)/.test(id));
    out.set(t.client_port, [...new Set([...(out.get(t.client_port) ?? []), ...ids])]);
  }
  return out;
}

const list = requests(), letters = list.map(() => ''), rules = {};
for (const run of Object.keys(RUNS)) {
  const ip = read(`${run}/ip`), name = read(`${run}/name`);
  if (!net.isIPv4(ip)) cant('the container has no address');
  const alive = async () => { for (const c of controls()) if (!reached(await again(ip, c.bytes))) cant(`a plain request does not reach the app (${run}, ${c.place})`); };
  await alive();
  const answers = [];
  await each(list, async (q, i) => { answers[i] = await again(ip, q.bytes).catch((e) => cant(`${q.kind}/${q.sample} (${q.place}): ${e.message}`)); });
  await alive();
  const hits = audit(name);
  rules[run] = {};
  list.forEach((q, i) => {
    const a = answers[i], hit = hits.get(a.port) ?? [];
    if ([429, 500, 502, 503, 504].includes(a.status)) cant(`${q.kind}/${q.sample} (${q.place}) was answered with ${a.status}`);
    const here = reached(a, q.bytes.toString('latin1', 0, 5).trim());
    letters[i] += here ? (q.gone && !a.body.includes(`${q.gone[0]}=${q.gone[1]}\n`) ? 'c' : 'p') : a.status >= 400 && hit.length ? 'f' : 'n';
    if (!here && q.harmless && hit.length) rules[run][`${q.kind}/${q.sample}@${q.place}`] = hit;
  });
}

const now = { date: new Date().toISOString().slice(0, 10), versions: JSON.parse(read('versions')), requests: {}, rules };
list.forEach((q, i) => { const k = `${q.kind}/${q.sample}`; now.requests[k] = `${now.requests[k] ? `${now.requests[k]} ` : ''}${q.place}:${letters[i]}`; });

for (const [run, r] of Object.entries(RUNS)) {
  const c = counts(now, run), a = total(c, false), h = total(c, true);
  console.log(`${r.name}: ${a.sent - a.p} of ${a.sent} attacks stopped, ${h.sent - h.p} of ${h.sent} harmless requests refused`);
}
const before = fs.existsSync(RESULTS) ? JSON.parse(fs.readFileSync(RESULTS, 'utf8')) : null;
const bad = before ? worse(before, now) : [];
if (flags.includes('--write')) {
  fs.writeFileSync(RESULTS, `${JSON.stringify(now, null, 1)}\n`);
  fs.writeFileSync(PAGE, render(now));
  console.log('Written: docs/waf-results.md, tests/waf-results/results.json');
}
if (!before) console.log('No earlier results to compare with.');
else if (!bad.length) console.log(`Not worse than the results of ${before.date} (Core Rule Set ${before.versions.crs}).`);
else {
  console.log(`Worse than the results of ${before.date} (Core Rule Set ${before.versions.crs}):`);
  for (const [run, key, place, what] of bad.slice(0, 40)) console.log(`  ${run}: ${key}${place === '-' ? '' : ` in ${place}`} – ${what === 'attack' ? 'now gets through' : 'harmless, now refused'}`);
  if (bad.length > 40) console.log(`  … and ${bad.length - 40} more`);
  process.exitCode = 1;
}
