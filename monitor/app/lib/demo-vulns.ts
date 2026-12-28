// Demo: results of the vulnerability check for the invented sites (lib/demo-data.ts demoSites). The apps and their versions are
// invented; the entries are real public ones, so the links to osv.dev open. The dashboard itself has none.
import type { DatabaseSync } from 'node:sqlite';
import { SELF_APP, NODE_PACKAGE, type AppSoftware, type Finding } from './vulns.ts';
import { saveFindings, saveInventory, writeKev, writeState } from './vulns-store.ts';

const HOUR = 3600000, DAY = 24 * HOUR;
const pkgs = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `demo-${i}`, version: '1.0.0' }));
const APPS: AppSoftware[] = [
  { app: 'app:3000', sites: ['app'], container: 'app', status: 'ok', reason: null, node: '22.14.0', packages: pkgs(18), skipped: 1, excluded: 0, partial: false },
  { app: 'shop:8080', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.24.0', packages: pkgs(31), skipped: 0, excluded: 0, partial: false },
  { app: 'api:8000', sites: ['api'], container: 'api', status: 'unknown', reason: 'not_node', node: null, packages: [], skipped: 0, excluded: 0, partial: false },
  { app: SELF_APP, sites: [], container: 'cordon-monitor', status: 'ok', reason: null, node: '22.24.0', packages: pkgs(8), skipped: 0, excluded: 0, partial: false },
];
const next = { package: 'next', version: '15.2.2', safe: '15.2.6' }, node = { package: NODE_PACKAGE, version: '22.14.0', safe: '22.15.1' };
const FINDINGS: Finding[] = [
  { ...next, id: 'GHSA-9qr9-h5gf-34mp', cve: 'CVE-2025-55182', fixed: '15.2.6', severity: 'critical', exploited: true, summary: 'Next.js is vulnerable to RCE in React flight protocol' },
  { ...next, id: 'GHSA-f82v-jwr5-mffw', cve: 'CVE-2025-29927', fixed: '15.2.3', severity: 'critical', exploited: true, summary: 'Authorization Bypass in Next.js Middleware' },
  { ...node, id: 'BIT-node-2025-23166', cve: 'CVE-2025-23166', fixed: '22.15.1', severity: 'high', exploited: false, summary: 'Incorrect use of ThrowException() in a background thread can crash the Node.js process.' },
  { ...node, id: 'BIT-node-2025-23165', cve: 'CVE-2025-23165', fixed: '22.15.1', severity: 'low', exploited: false, summary: 'A corrupted pointer in ReadFileUtf8 leaks memory.' },
];

/** writes the results as of about two hours ago; called at start and every hour, so they never look stale */
export function seedDemoVulns(d: DatabaseSync, now: number): void {
  const at = now - 100 * 60000;
  saveInventory(d, APPS, at);
  // "known here since": six days ago
  if (!d.prepare('SELECT 1 FROM vuln_findings LIMIT 1').get()) saveFindings(d, 'app:3000', FINDINGS, now - 6 * DAY);
  for (const a of APPS) if (a.status === 'ok') saveFindings(d, a.app, a.app === 'app:3000' ? FINDINGS : [], at);
  writeKev(d, now - 5 * HOUR, ['CVE-2025-55182', 'CVE-2025-29927']);
  writeState(d, { inventoryAt: now - 40 * 60000, okAt: at, triedAt: at, error: null, hash: null });
}
