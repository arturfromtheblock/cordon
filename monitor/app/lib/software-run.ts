// The logic of POST /api/software: upload a lockfile for a site, or remove it (test/vulns-upload.test.ts). The route has
// checked session, origin and permission "sites"; here: shape and size → password → the site and its target as the agent
// knows them → the agent reads the file → permission as it is now → stored. The file itself is not kept anywhere.
import type { DatabaseSync } from 'node:sqlite';
import type { TKey, Vars } from './i18n/index.ts';
import { AGENT, call, type AgentFn, type SitesReport } from './sites-client.ts';
import { MAX_UPLOAD, parseUploadData, removeUpload, saveUpload, UPLOAD_ERRORS, UPLOAD_FILES } from './vulns-upload.ts';

export interface SoftwareDeps {
  d: DatabaseSync; agent: AgentFn;
  passwordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  t: (key: TKey, vars?: Vars) => string;
  /** still active and allowed to change sites, read fresh */
  stillHas: (userId: number) => boolean;
  /** starts the comparison without waiting for it */
  kick: () => void;
  now: () => number;
}
type Result = { status: number; json: Record<string, unknown> };
const bad = (error: string, status = 400): Result => ({ status, json: { ok: false, error } });
const SITE = /^[a-z][a-z0-9-]{0,30}$/;

/** the files of the request with exactly the fields that are used; null when it is not one or two known files */
function filesOf(v: unknown): { name: string; text: string }[] | null {
  if (!Array.isArray(v) || !v.length || v.length > 2) return null;
  const out: { name: string; text: string }[] = [];
  for (const f of v as { name?: unknown; text?: unknown }[]) {
    const name = UPLOAD_FILES.find((n) => n === f?.name);
    if (!name || typeof f.text !== 'string') return null;
    out.push({ name, text: f.text });
  }
  return out;
}

export async function runSoftwareAction(b: Record<string, unknown>, u: { id: number; email: string }, deps: SoftwareDeps): Promise<Result> {
  const { t, d } = deps;
  if (b.action !== 'upload' && b.action !== 'remove') return bad(t('err.api.unknownAction'));
  const label = b.action === 'upload' ? 'Lockfile uploaded' : 'Lockfile removed';
  const site = typeof b.site === 'string' && SITE.test(b.site) ? b.site : null;
  if (!site) return bad(t('siteErr.unknownSite'), 404);
  const files = b.action === 'upload' ? filesOf(b.files) : [];
  if (!files) return bad(t('vuln.up.err.files'));
  if (files.reduce((n, f) => n + Buffer.byteLength(f.text), 0) > MAX_UPLOAD) return bad(t('vuln.up.err.tooLarge'), 413);
  if (!deps.passwordOk(u.id, typeof b.password === 'string' ? b.password.slice(0, 200) : '')) {
    deps.audit(u.email, label, site, null, false, 'password');
    return bad(t('err.api.wrongPassword'), 403);
  }
  const list = await call<SitesReport>(deps.agent, 'GET', AGENT.sites, undefined, t);
  if (!list.ok) return { status: list.status, json: list.json };
  const s = list.data.sites.find((x) => x.id === site);
  if (!s || s.kind === 'login' || !s.upstream) return bad(t('siteErr.unknownSite'), 404);

  let data = null;
  if (b.action === 'upload') {
    const r = await deps.agent('POST', '/software/lock', { files }, 30_000);
    if (!r.ok) {
      const code = r.status === 422 ? UPLOAD_ERRORS.find((e) => e === r.data.error) : undefined;
      deps.audit(u.email, label, site, null, false, code ?? `status ${r.status}`);
      return code ? bad(t(`vuln.up.err.${code}`), 422) : bad(t('vuln.up.err.agent'), 502);
    }
    data = parseUploadData(r.data);
    if (!data) return bad(t('vuln.up.err.agent'), 502);
  }
  if (!deps.stillHas(u.id)) {
    deps.audit(u.email, label, site, null, false, 'not_allowed');
    return bad(t('err.api.notAllowed'), 403);
  }
  if (data) saveUpload(d, s.upstream, data, deps.now()); else removeUpload(d, s.upstream, deps.now());
  deps.audit(u.email, label, site, null, true, data ? data.file : null);
  deps.kick();
  return { status: 200, json: { ok: true, ...(data ? { message: [t('vuln.up.done', { n: data.direct.length, indirect: data.indirect.length }), data.open.length ? t('vuln.up.open', { n: data.open.length }) : ''].filter(Boolean).join(' ') } : {}) } };
}
