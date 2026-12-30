// The POST logic of /api/protect as a function with injected dependencies (testable without Next or a session; the route does
// the session, Origin, permission and stillAllowed checks first). Same flow as lib/detect-run.ts: password step-up → checks →
// agent; one change at a time per process. Answers never carry the agent's raw text, except its rule message (status 422).
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { checkMinutes, checkProtect, cleanProtect, protectDefaultView, ProtectError, protectMessage, type ProtectView } from './protect.ts';
import type { ProtectSet } from './protect-limits.ts';
import type { DtActor, DtAgentAnswer, DtAgentFn, DtDeps, DtResult } from './detect-run.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export const PROTECT_AGENT = { path: '/protect', attack: '/protect/attack', readMs: 15000, writeMs: 120000 } as const;
/** set: { auto, perMinute, skipSites, drop } · attack: { on: true, minutes } or { on: false } */
export const PROTECT_OPS = ['set', 'attack'] as const;

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}
const fail = (status: number, error: string): DtResult => ({ status, json: { ok: false, error } });
const cut = (s: string, max = 300) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** the setting in force; 'unavailable' when the agent cannot be reached or is older (404), 'broken' when it cannot read its
 *  file (500) – saving the setting again repairs that */
export async function readProtect(agent: DtAgentFn, now: number = Date.now()): Promise<ProtectView | 'unavailable' | 'broken'> {
  const r = await agent('GET', PROTECT_AGENT.path, undefined, PROTECT_AGENT.readMs);
  if (!r.ok) return r.status === 500 ? 'broken' : 'unavailable';
  return cleanProtect(r.data, now) ?? 'unavailable';
}

function agentFailure(r: DtAgentAnswer, t: Tr): DtResult {
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 422) return fail(422, protectMessage(r.data.error, t));
  if (r.status === 503) {
    if (/CONTROL_TOKEN missing/.test(r.data.error ?? '')) return fail(503, t('sites.err.notSetUp'));
    return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  }
  if (r.status === 401 || r.status === 403) return fail(502, t('sites.err.agentRefused'));
  return fail(502, t('prot.err.failed'));
}

/** what changed, for the action log */
export function changes(was: ProtectSet, is: ProtectSet): string[] {
  const out: string[] = [];
  if (was.auto !== is.auto) out.push(`automatic ${is.auto ? 'on' : 'off'}`);
  if (was.perMinute !== is.perMinute) out.push(`threshold ${was.perMinute} → ${is.perMinute} per minute`);
  if (was.drop !== is.drop) out.push(`early drop ${is.drop}`);
  if (was.skipSites.join() !== is.skipSites.join()) out.push(is.skipSites.length ? `left out: ${is.skipSites.join(', ')}` : 'no site left out');
  return out;
}

export function runProtectOp(body: Record<string, unknown>, user: DtActor, deps: DtDeps): Promise<DtResult> {
  const t = deps.t ?? makeT('en').t;
  if (!(PROTECT_OPS as readonly unknown[]).includes(body.op)) return Promise.resolve(fail(400, t('err.api.unknownAction')));
  const pw = typeof body.password === 'string' && body.password.length <= 200 ? body.password : null;
  if (pw === null || !deps.passwordOk(user.id, pw)) {
    deps.audit(user.email, 'Action refused (ban_rules)', 'attack protection', null, false, 'password');
    return Promise.resolve(fail(403, t('err.api.wrongPassword')));
  }
  return serial(() => run(body, user, deps, t));
}

async function run(body: Record<string, unknown>, user: DtActor, d: DtDeps, t: Tr): Promise<DtResult> {
  let label: string, target: string, path: string, send: Record<string, unknown>;
  try {
    if (body.op === 'set') {
      const set = checkProtect(body);
      const cur = await readProtect(d.agent, d.now().getTime());
      if (cur === 'unavailable') return fail(502, t('prot.err.unreadable'));
      const what = changes(cur === 'broken' ? protectDefaultView().set : cur.set, set);
      if (!what.length && cur !== 'broken') return fail(400, t('prot.err.nothing'));
      [label, target, path, send] = ['Attack protection changed', cut(what.join(', ') || 'saved again'), PROTECT_AGENT.path, { ...set }];
    } else {
      if (typeof body.on !== 'boolean') return fail(400, t('err.api.unknownAction'));
      const minutes = body.on ? checkMinutes(body.minutes) : null;
      [label, target, path, send] = [`Attack mode ${body.on ? 'on' : 'off'}`, body.on ? (minutes === null ? 'until switched off' : `${minutes} minutes`) : 'by hand', PROTECT_AGENT.attack, body.on ? { on: true, minutes } : { on: false }];
    }
  } catch (e) {
    if (e instanceof ProtectError) return fail(400, protectMessage(e.message, t));
    throw e;
  }
  if (!d.stillHas(user.id)) {
    d.audit(user.email, label, target, null, false, 'not_allowed');
    return fail(403, t('err.api.notAllowed'));
  }
  const r = await d.agent('POST', path, { ...send, meta: { by: user.email } }, PROTECT_AGENT.writeMs);
  const ok = r.ok && r.data.ok !== false;
  d.audit(user.email, label, target, null, ok, ok ? null : r.status === 422 ? cut(String(r.data.error ?? 'refused')) : `agent answered ${r.status}`);
  return ok ? { status: 200, json: { ok: true } } : agentFailure(r, t);
}
