// The POST logic of /api/ban-paths as a function with injected dependencies (testable without Next or a session; the
// route does the session, Origin, permission and stillAllowed checks first). A change: password step-up → read the
// current rules from the agent → apply one operation (a new pattern must not hit a path one of the sites uses) → check
// the whole set (lib/ban-paths.ts, the agent checks it again) → post the complete new set. One change at a time per
// process. Answers for the browser never carry the agent's raw text, except its rule message (status 422).
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { applyBanPathOp, banPathProblem, BanPathConflictError, BanPathError, BanPathOpError, cleanBanPaths, type BanPathChange, type BanPathSet, type SitePaths } from './ban-paths.ts';
import { BP_PRESET_NOTE, bpPresetById, bpPresetMissing } from './ban-path-presets.ts';
import { bpMessage } from './ban-path-messages.ts';
import { BP_MANY_MAX } from './ban-path-limits.ts';
import type { BpStop } from './ban-path-check.ts';
import type { Site } from './sites.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export type BpAgentAnswer = { ok: boolean; status: number; data: Record<string, unknown> & { error?: string } };
export type BpAgentFn = (method: 'GET' | 'POST', path: string, body?: unknown, timeoutMs?: number) => Promise<BpAgentAnswer>;
export interface BpDeps {
  agent: BpAgentFn;
  passwordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  now: () => Date;
  /** the paths the configured sites use (sign-in, special paths …) – a new pattern must not hit one */
  sites: () => SitePaths[];
  /** the paths of a list a site needs, each with the reason (lib/ban-path-facts.ts) */
  check: (paths: readonly string[]) => Promise<ReadonlyMap<string, BpStop>>;
  /** the person as they are now (active, password set, still holds "ban_rules"), read fresh – asked inside the queue,
   *  right before the agent write: a change that waited behind others must not outlive a lock or a role change */
  stillHas: (userId: number) => boolean;
  t?: Tr;
}
export interface BpResult { status: number; json: Record<string, unknown> }
export interface BpActor { id: number; email: string }

export const BP_AGENT = { path: '/ban-paths', readMs: 15000, writeMs: 120000 } as const;
export const BP_OPS = ['add', 'paths', 'preset', 'remove'] as const;

/** the paths of each site a ban path must leave alone (hidden paths too: they are the application's own) */
export function sitePaths(sites: readonly Site[] | null): SitePaths[] {
  return (sites ?? []).map((s) => ({
    id: s.id,
    paths: [...s.authPaths, ...s.hiddenPaths, ...s.special.map((x) => x.path), ...(s.healthPath && s.healthPath !== '/' ? [s.healthPath] : []),
      ...(s.botCheck?.skipPaths ?? []), ...(s.wafRawBodyPaths ?? [])],
  }));
}

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}

const fail = (status: number, error: string): BpResult => ({ status, json: { ok: false, error } });
const cut = (s: string, max = 300) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** the rules in force, read from the agent; 'unavailable' when it cannot be reached or answers without a rule set */
export async function readBanPaths(agent: BpAgentFn): Promise<BanPathSet | 'unavailable'> {
  const r = await agent('GET', BP_AGENT.path, undefined, BP_AGENT.readMs);
  if (!r.ok) return 'unavailable';
  return cleanBanPaths(r.data) ?? 'unavailable';
}

function agentFailure(r: BpAgentAnswer, t: Tr): BpResult {
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 422) return fail(422, bpMessage(r.data.error, t));
  if (r.status === 503) {
    if (/CONTROL_TOKEN missing/.test(r.data.error ?? '')) return fail(503, t('sites.err.notSetUp'));
    return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  }
  if (r.status === 401 || r.status === 403) return fail(502, t('sites.err.agentRefused'));
  return fail(502, t('bp.err.failed'));
}

function auditOf(c: BanPathChange): { label: string; target: string } {
  const many = c.paths.length > 1;
  const label = c.kind === 'add' ? (many ? 'Ban paths added' : 'Ban path added') : (many ? 'Ban paths removed' : 'Ban path removed');
  return { label, target: cut(c.paths.join(', ')) };
}

/** why a path is stopped, as a sentence */
export function stopText(path: string, s: BpStop, t: Tr): string {
  if (s.why === 'log') return t('bp.stop.log', { path: s.path, site: s.site || '–', n: s.n });
  return s.why === 'route' ? t('bp.stop.route', { path: s.path, site: s.site }) : t('bp.err.site', { path, site: `${s.site}: ${s.path}` });
}

function stepUp(u: BpActor, b: Record<string, unknown>, d: BpDeps, t: Tr): BpResult | null {
  const pw = typeof b.password === 'string' && b.password.length <= 200 ? b.password : null;
  if (pw !== null && d.passwordOk(u.id, pw)) return null;
  d.audit(u.email, 'Action refused (ban_rules)', 'ban paths', null, false, 'password');
  return fail(403, t('err.api.wrongPassword'));
}

export function runBanPathsOp(body: Record<string, unknown>, user: BpActor, deps: BpDeps): Promise<BpResult> {
  const t = deps.t ?? makeT('en').t;
  if (!(BP_OPS as readonly unknown[]).includes(body.op)) return Promise.resolve(fail(400, t('err.api.unknownAction')));
  const refused = stepUp(user, body, deps, t);
  if (refused) return Promise.resolve(refused);
  return serial(() => run(body, user, deps, t));
}

async function run(body: Record<string, unknown>, user: BpActor, d: BpDeps, t: Tr): Promise<BpResult> {
  const cur = await readBanPaths(d.agent);
  if (cur === 'unavailable') return fail(502, t('bp.err.unreadable'));
  const sites = d.sites();
  let op = body;
  let skipped = 0;
  if (body.op === 'preset') {
    // the group's paths come from the server's own list (lib/ban-path-presets.ts), never from the browser
    const p = bpPresetById(body.group);
    if (!p) return fail(400, t('err.api.unknownAction'));
    // what a site needs is left out, the rest of the group is added
    const missing = bpPresetMissing(p, cur.rules);
    const stops = await d.check(missing);
    const free = missing.filter((path) => !stops.has(path));
    const [first] = stops;
    if (!free.length && first) return fail(409, stopText(first[0], first[1], t));
    skipped = missing.length - free.length;
    op = { op: 'preset', rules: free.map((path) => ({ path, note: BP_PRESET_NOTE })) };
  }
  if (body.op === 'paths') {
    // several paths picked from a table (WAF hits, tried paths): checked like a template, what a site needs is left out
    const list = body.paths;
    if (!Array.isArray(list) || !list.length || list.length > BP_MANY_MAX || !list.every((x): x is string => typeof x === 'string')) return fail(400, t('err.api.unknownAction'));
    const problem = list.map((path) => banPathProblem({ path, note: body.note })).find((x) => x !== null);
    if (problem) return fail(400, bpMessage(problem, t));
    const stops = await d.check(list);
    const free = list.filter((path) => !stops.has(path));
    const [first] = stops;
    if (!free.length && first) return fail(409, stopText(first[0], first[1], t));
    skipped = list.length - free.length;
    op = { op: 'preset', rules: free.map((path) => ({ path, note: body.note })) };
  }
  let change: BanPathChange;
  try { change = applyBanPathOp(cur, op, d.now(), user.email, sites); } catch (e) {
    if (e instanceof BanPathError) return fail(400, bpMessage(e.message, t));
    if (e instanceof BanPathConflictError) return fail(409, t('bp.err.site', { path: e.path, site: e.site }));
    if (e instanceof BanPathOpError) return e.code === 'notFound' ? fail(404, t('bp.err.notFound')) : e.code === 'nothing' ? fail(400, t('bp.err.nothing')) : fail(400, t('err.api.unknownAction'));
    throw e;
  }
  if (body.op === 'add') {
    const path = change.paths[0];
    const stop = (await d.check([path])).get(path);
    // a site's own path is certain; "an app answered it" can be wrong and may be overruled for this one path
    if (stop && !(stop.why === 'log' && body.force === true)) return fail(409, stopText(path, stop, t));
  }
  const { label, target } = auditOf(change);
  if (!d.stillHas(user.id)) {
    d.audit(user.email, label, target, null, false, 'not_allowed');
    return fail(403, t('err.api.notAllowed'));
  }
  const r = await d.agent('POST', BP_AGENT.path, { rules: change.set.rules }, BP_AGENT.writeMs);
  if (r.ok && r.data.ok !== false) {
    d.audit(user.email, label, target, null, true, null);
    return { status: 200, json: { ok: true, added: change.kind === 'add' ? change.paths.length : 0, skipped } };
  }
  d.audit(user.email, label, target, null, false, r.status === 422 ? cut(String(r.data.error ?? 'refused')) : `agent answered ${r.status}`);
  return agentFailure(r, t);
}
