// The POST logic of /api/front (the route does the session, Origin and admin checks first): same flow as lib/protect-run.ts –
// password step-up → checks → agent; one change at a time per process. Answers never carry the agent's raw text.
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { checkFront, cleanFront, FRONT_DEFAULT, frontChanges, FrontError, frontMessage, type FrontView } from './front.ts';
import type { DtActor, DtAgentAnswer, DtAgentFn, DtDeps, DtResult } from './detect-run.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export const FRONT_AGENT = { path: '/front', ranges: '/front/ranges', readMs: 15000, writeMs: 120000 } as const;
const LABEL = 'Protection service in front changed';

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}
const fail = (status: number, error: string): DtResult => ({ status, json: { ok: false, error } });
const cut = (s: string, max = 300) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** 'unavailable': the agent cannot be reached or is older (404); 'broken': it cannot read its file (409), saving repairs that */
export async function readFront(agent: DtAgentFn): Promise<FrontView | 'unavailable' | 'broken'> {
  const r = await agent('GET', FRONT_AGENT.path, undefined, FRONT_AGENT.readMs);
  if (!r.ok) return r.status === 409 ? 'broken' : 'unavailable';
  return cleanFront(r.data) ?? 'unavailable';
}

function agentFailure(r: DtAgentAnswer, t: Tr): DtResult {
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 422 || r.status === 409) return fail(r.status, frontMessage(r.data.error, t));
  if (r.status === 503) return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  return fail(502, t('front.err.failed'));
}

export function runFrontSave(body: Record<string, unknown>, user: DtActor, d: DtDeps): Promise<DtResult> {
  const t = d.t ?? makeT('en').t;
  const pw = typeof body.password === 'string' && body.password.length <= 200 ? body.password : null;
  if (pw === null || !d.passwordOk(user.id, pw)) {
    d.audit(user.email, LABEL, null, null, false, 'password');
    return Promise.resolve(fail(403, t('err.api.wrongPassword')));
  }
  return serial(async () => {
    let set;
    try { set = checkFront(body); } catch (e) {
      if (e instanceof FrontError) return fail(400, frontMessage(e.message, t));
      throw e;
    }
    const cur = await readFront(d.agent);
    if (cur === 'unavailable') return fail(502, t('front.unavailable'));
    const what = frontChanges(cur === 'broken' ? FRONT_DEFAULT : cur.set, set);
    if (!what.length && cur !== 'broken') return fail(400, t('prot.err.nothing'));
    const target = cut(what.join('; ') || 'saved again');
    if (!d.stillHas(user.id)) {
      d.audit(user.email, LABEL, target, null, false, 'not_allowed');
      return fail(403, t('err.api.notAllowed'));
    }
    const r = await d.agent('POST', FRONT_AGENT.path, { ...set, meta: { by: user.email } }, FRONT_AGENT.writeMs);
    const ok = r.ok && r.data.ok !== false;
    d.audit(user.email, LABEL, target, null, ok, ok ? null : `agent answered ${r.status}`);
    return ok ? { status: 200, json: { ok: true } } : agentFailure(r, t);
  });
}
