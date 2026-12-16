// The allowlist branch of /api/control as a function with injected dependencies (testable without Next or a session).
// Reads the current list, applies one operation, posts the complete new list to the agent. The whole read → apply →
// post sequence is serialised per process, so two quick changes cannot overwrite each other.
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { ALLOW_AUDIT_LABEL, AllowlistError, AllowlistNotFound, allowTarget, applyAllowOp, type AllowEntry } from './allowlist.ts';

type AgentAnswer = { ok: boolean; status: number; data: { ok?: boolean; entries?: unknown; error?: string } };
export interface AllowDeps {
  readAllowlist: () => Promise<{ entries: AllowEntry[] } | 'unavailable'>;
  agent: (method: 'POST', path: string, body: unknown, timeoutMs: number) => Promise<AgentAnswer>;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  now: () => Date;
  /** the person as they are now (active, password set, still holds "allowlist"), read fresh – asked inside the queue,
   *  right before the agent write: a change that waited behind others must not outlive a lock or a role change */
  stillHas: (userId: number) => boolean;
  /** language of the answers (default English) */
  t?: (key: TKey, vars?: Vars) => string;
}
export interface AllowResult { status: number; json: Record<string, unknown> }

/** English text for the audit row; the browser gets the same in its language (err.allow.unclear) */
export const ALLOW_UNCLEAR = 'The change may still be applying – reload the page to see the current list.';
const ALLOW_TIMEOUT_MS = 180000;

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}

export function runAllowlistOp(body: Record<string, unknown>, user: { id: number; email: string }, reason: string | null, deps: AllowDeps): Promise<AllowResult> {
  return serial(() => run(body, user, reason, deps));
}

async function run(body: Record<string, unknown>, user: { id: number; email: string }, reason: string | null, d: AllowDeps): Promise<AllowResult> {
  const t = d.t ?? makeT('en').t;
  const cur = await d.readAllowlist();
  if (cur === 'unavailable') return { status: 502, json: { error: t('err.allow.unreadable') } };
  let change;
  try { change = applyAllowOp(cur.entries, body, d.now(), user.email); } catch (e) {
    if (e instanceof AllowlistNotFound) return { status: 404, json: { error: t(e.key, e.vars) } };
    if (e instanceof AllowlistError) return { status: 400, json: { error: t(e.key, e.vars) } };
    throw e;
  }
  const label = ALLOW_AUDIT_LABEL[change.kind];
  const target = allowTarget(change.entry);
  if (!d.stillHas(user.id)) {
    d.audit(user.email, label, target, reason, false, 'not_allowed');
    return { status: 403, json: { error: t('err.api.notAllowed') } };
  }
  const r = await d.agent('POST', '/allowlist', { by: user.email, reason, entries: change.entries }, ALLOW_TIMEOUT_MS);
  if (r.ok && r.data.ok !== false) {
    d.audit(user.email, label, target, reason, true, null);
    return { status: 200, json: { ok: true, entries: r.data.entries ?? change.entries } };
  }
  // 503 = agent unreachable or timed out: it may still be working on it
  if (r.status === 503) {
    d.audit(user.email, label, target, reason, false, `${ALLOW_UNCLEAR} (${r.data.error ?? 'no answer'})`);
    return { status: /timeout|aborted/i.test(r.data.error ?? '') ? 504 : 502, json: { ok: false, error: t('err.allow.unclear') } };
  }
  // the agent refusing our token is a setup problem, not something to hand to the browser
  if (r.status === 401 || r.status === 403) {
    d.audit(user.email, label, target, reason, false, `agent answered ${r.status}`);
    return { status: 502, json: { ok: false, error: t('err.allow.agentRefused') } };
  }
  const error = r.data.error ?? `error ${r.status}`;
  d.audit(user.email, label, target, reason, false, error);
  return { status: r.status >= 400 ? r.status : 502, json: { ok: false, error } };
}
