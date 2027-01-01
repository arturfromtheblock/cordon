// Demo: results of the vulnerability check for the invented sites (lib/demo-data.ts demoSites). The apps and their versions are
// invented; the entries are real public ones, so the links to osv.dev open. The dashboard itself has none.
import type { DatabaseSync } from 'node:sqlite';
import { SELF_APP, NODE_PACKAGE, type AppSoftware, type Finding, type OsSoftware } from './vulns.ts';
import { saveFindings, saveInventory, saveOsFindings, writeKev, writeState } from './vulns-store.ts';

const HOUR = 3600000, DAY = 24 * HOUR;
const pkgs = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `demo-${i}`, version: '1.0.0' }));
const ind = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `demo-i${i}`, version: '1.0.0', via: 'demo-0' }));
const alpine: OsSoftware = { id: 'alpine', version: '3.24.4', name: 'Alpine Linux', state: 'ok', packages: pkgs(11) };
const debian: OsSoftware = { id: 'debian', version: '12', name: 'Debian GNU/Linux', state: 'ok', packages: pkgs(63) };
const APPS: AppSoftware[] = [
  { app: 'app:3000', sites: ['app'], container: 'app', status: 'ok', reason: null, node: '22.14.0', packages: pkgs(19), skipped: 0, excluded: 0, partial: false, indirect: ind(214), lock: { file: 'package-lock.json', state: 'ok' }, os: alpine },
  { app: 'shop:8080', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.24.0', packages: pkgs(28), skipped: 3, excluded: 0, partial: false, missing: ['date-fns', 'lucide-react', 'zod'], os: alpine },
  { app: 'api:8000', sites: ['api'], container: 'api', status: 'unknown', reason: 'not_node', node: null, packages: [], skipped: 0, excluded: 0, partial: false, os: debian },
  { app: SELF_APP, sites: [], container: 'cordon-monitor', status: 'ok', reason: null, node: '22.24.0', packages: pkgs(8), skipped: 0, excluded: 0, partial: false, indirect: ind(24), lock: { file: 'package-lock.json', state: 'ok' }, os: alpine },
];
const next = { package: 'next', version: '15.2.2', safe: '15.2.6' }, node = { package: NODE_PACKAGE, version: '22.14.0', safe: '22.15.1' };
const FINDINGS: Finding[] = [
  { ...next, id: 'GHSA-9qr9-h5gf-34mp', cve: 'CVE-2025-55182', fixed: '15.2.6', severity: 'critical', exploited: true, summary: 'Next.js is vulnerable to RCE in React flight protocol' },
  { ...next, id: 'GHSA-f82v-jwr5-mffw', cve: 'CVE-2025-29927', fixed: '15.2.3', severity: 'critical', exploited: true, summary: 'Authorization Bypass in Next.js Middleware' },
  { id: 'GHSA-3h5v-q93c-6h6q', cve: 'CVE-2024-37890', package: 'ws', version: '8.17.0', fixed: '8.17.1', safe: '8.17.1', severity: 'high', exploited: false, summary: 'ws affected by a DoS when handling a request with many HTTP headers', via: 'demo-3' },
  { id: 'GHSA-v6h2-p8h4-qcjw', cve: 'CVE-2025-5889', package: 'brace-expansion', version: '2.0.1', fixed: '2.0.2', safe: '2.0.2', severity: 'low', exploited: false, summary: 'brace-expansion Regular Expression Denial of Service vulnerability', via: 'demo-5' },
  { ...node, id: 'BIT-node-2025-23166', cve: 'CVE-2025-23166', fixed: '22.15.1', severity: 'high', exploited: false, summary: 'Incorrect use of ThrowException() in a background thread can crash the Node.js process.' },
  { ...node, id: 'BIT-node-2025-23165', cve: 'CVE-2025-23165', fixed: '22.15.1', severity: 'low', exploited: false, summary: 'A corrupted pointer in ReadFileUtf8 leaks memory.' },
];

const openssl = { package: 'openssl', version: '3.0.18-1~deb12u2', safe: '3.0.22-1~deb12u2', exploited: false }, glibc = { package: 'glibc', version: '2.36-9+deb12u13', safe: '2.36-9+deb12u15', exploited: false };
const SYSTEM: Finding[] = [
  { ...openssl, id: 'DEBIAN-CVE-2026-34182', cve: 'CVE-2026-34182', fixed: '3.0.20-1~deb12u2', severity: 'critical', summary: 'Cryptographic Message Services (CMS) processing fails to perform sufficient input validation.' },
  { ...openssl, id: 'DEBIAN-CVE-2026-34180', cve: 'CVE-2026-34180', fixed: '3.0.20-1~deb12u2', severity: 'high', summary: 'Parsing a crafted DER-encoded ASN.1 structure with a primitive element whose content exceeds 2 gigabytes in length.' },
  { ...openssl, id: 'DEBIAN-CVE-2026-35189', cve: 'CVE-2026-35189', fixed: '3.0.22-1~deb12u2', severity: 'medium', summary: 'A certificate with many CRL distribution points causes disproportionate heap growth.' },
  { ...glibc, id: 'DEBIAN-CVE-2026-121758', cve: 'CVE-2026-121758', fixed: '2.36-9+deb12u15', severity: 'medium', summary: 'Converting crafted ISO-2022-CN-EXT input may result in the converter reading past the input.' },
  ...['perl', 'perl', 'perl', 'tar', 'util-linux'].map((name, i): Finding => ({ id: `DEMO-${i + 1}`, cve: null, package: name, version: '1.0', fixed: null, safe: null, severity: 'low', exploited: false, summary: '' })),
];

/** writes the results as of about two hours ago; called at start and every hour, so they never look stale */
export function seedDemoVulns(d: DatabaseSync, now: number): void {
  const at = now - 100 * 60000;
  saveInventory(d, APPS, at);
  // "known here since": six days ago
  if (!d.prepare('SELECT 1 FROM vuln_findings LIMIT 1').get()) saveFindings(d, 'app:3000', FINDINGS, now - 6 * DAY);
  for (const a of APPS) if (a.status === 'ok') saveFindings(d, a.app, a.app === 'app:3000' ? FINDINGS : [], at, a);
  const first = !d.prepare('SELECT 1 FROM vuln_os LIMIT 1').get();
  for (const a of APPS) if (a.os) {
    const list = a.os === debian ? SYSTEM : [];
    if (first) saveOsFindings(d, a.app, a.os, list, now - 6 * DAY);
    saveOsFindings(d, a.app, a.os, list, at);
  }
  writeKev(d, now - 5 * HOUR, ['CVE-2025-55182', 'CVE-2025-29927']);
  writeState(d, { inventoryAt: now - 40 * 60000, okAt: at, triedAt: at, error: null, hash: null });
}
