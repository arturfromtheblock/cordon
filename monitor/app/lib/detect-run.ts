// The POST logic of /api/detect as a function with injected dependencies (testable without Next or a session; the route
// does the session, Origin, permission and stillAllowed checks first). Same flow as lib/ban-paths-run.ts: password
// step-up → read the current set from the agent → apply one change → check the whole set → post it. One change at a
// time per process. Answers for the browser never carry the agent's raw text, except its rule message (status 422).
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { DETECT_DEFAULT } from './detect-limits.ts';
import { applyDetectOp, checkDetect, cleanDetect, DetectError, DetectOpError, type DetectChange, type DetectView } from './detect.ts';
import { detectMessage } from './detect-messages.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export type DtAgentAnswer = { ok: boolean; status: number; data: Record<string, unknown> & { error?: string } };
export type DtAgentFn = (method: 'GET' | 'POST', path: string, body?: unknown, timeoutMs?: number) => Promise<DtAgentAnswer>;
export interface DtDeps {
  agent: DtAgentFn;
  passwordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  now: () => Date;
  /** the person as they are now (active, password set, still holds "ban_rules"), read fresh – asked inside the queue,
   *  right before the agent write: a change that waited behind others must not outlive a lock or a role change */
  stillHas: (userId: number) => boolean;
  t?: Tr;
}
export interface DtResult { status: number; json: Record<string, unknown> }
export interface DtActor { id: number; email: string }

export const DT_AGENT = { path: '/detect', readMs: 15000, writeMs: 120000 } as const;
export const DT_OPS = ['set', 'addNames', 'removeName', 'addTripwire', 'removeTripwire', 'reset'] as const;
const LABEL: Record<DetectChange['kind'], string> = {
  set: 'Detection changed', namesAdded: 'Decoy names added', nameRemoved: 'Decoy name removed', tripwireAdded: 'Tripwire added', tripwireRemoved: 'Tripwire removed', reset: 'Detection reset',
};

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}

const fail = (status: number, error: string): DtResult => ({ status, json: { ok: false, error } });
const cut = (s: string, max = 300) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** the setting in force; 'unavailable' when the agent cannot be reached or is older than v1.2.0 (404), 'broken' when it
 *  cannot read its file (500) – saving a whole new setting repairs that */
export async function readDetect(agent: DtAgentFn): Promise<DetectView | 'unavailable' | 'broken'> {
  const r = await agent('GET', DT_AGENT.path, undefined, DT_AGENT.readMs);
  if (!r.ok) return r.status === 500 ? 'broken' : 'unavailable';
  return cleanDetect(r.data) ?? 'unavailable';
}

function agentFailure(r: DtAgentAnswer, t: Tr): DtResult {
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 422) return fail(422, detectMessage(r.data.error, t));
  if (r.status === 503) {
    if (/CONTROL_TOKEN missing/.test(r.data.error ?? '')) return fail(503, t('sites.err.notSetUp'));
    return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  }
  if (r.status === 401 || r.status === 403) return fail(502, t('sites.err.agentRefused'));
  return fail(502, t('dt.err.failed'));
}

export function runDetectOp(body: Record<string, unknown>, user: DtActor, deps: DtDeps): Promise<DtResult> {
  const t = deps.t ?? makeT('en').t;
  if (!(DT_OPS as readonly unknown[]).includes(body.op)) return Promise.resolve(fail(400, t('err.api.unknownAction')));
  const pw = typeof body.password === 'string' && body.password.length <= 200 ? body.password : null;
  if (pw === null || !deps.passwordOk(user.id, pw)) {
    deps.audit(user.email, 'Action refused (ban_rules)', 'detection', null, false, 'password');
    return Promise.resolve(fail(403, t('err.api.wrongPassword')));
  }
  return serial(() => run(body, user, deps, t));
}

async function run(body: Record<string, unknown>, user: DtActor, d: DtDeps, t: Tr): Promise<DtResult> {
  const cur = await readDetect(d.agent);
  const reset = body.op === 'reset';
  if (cur === 'unavailable' || (cur === 'broken' && !reset)) return fail(502, t('dt.err.unreadable'));
  const now = d.now();
  let change: DetectChange;
  // the defaults, only in place of a file nobody can read any more
  if (cur === 'broken') change = { kind: 'reset', what: ['defaults'], set: checkDetect(DETECT_DEFAULT) };
  else if (reset) return fail(400, t('dt.err.nothing'));
  else try { change = applyDetectOp(cur.set, body, now, user.email); } catch (e) {
    if (e instanceof DetectError) return fail(400, detectMessage(e.message, t));
    if (e instanceof DetectOpError) return e.code === 'notFound' ? fail(404, t('dt.err.notFound')) : fail(400, t(e.code === 'nothing' ? 'dt.err.nothing' : 'err.api.unknownAction'));
    throw e;
  }
  const label = LABEL[change.kind], target = cut(change.what.join(', '));
  if (!d.stillHas(user.id)) {
    d.audit(user.email, label, target, null, false, 'not_allowed');
    return fail(403, t('err.api.notAllowed'));
  }
  const r = await d.agent('POST', DT_AGENT.path, { ...change.set, updated: now.toISOString().replace(/\.\d{3}Z$/, 'Z'), updatedBy: user.email }, DT_AGENT.writeMs);
  if (r.ok && r.data.ok !== false) {
    d.audit(user.email, label, target, null, true, null);
    return { status: 200, json: { ok: true, ...(change.name ? { name: change.name } : {}), ...(change.kind === 'namesAdded' ? { added: change.what.length } : {}) } };
  }
  d.audit(user.email, label, target, null, false, r.status === 422 ? cut(String(r.data.error ?? 'refused')) : `agent answered ${r.status}`);
  return agentFailure(r, t);
}
