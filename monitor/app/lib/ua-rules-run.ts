// The POST logic of /api/ua-rules and /api/botcheck as functions with injected dependencies (testable without Next or a
// session; the routes do the session, Origin, permission and stillAllowed checks first). A change: password step-up →
// read the current rules from the agent → apply one operation → check the whole set (lib/ua-rules.ts, the agent checks
// it again) → post the complete new set. The read → apply → post sequence runs one at a time per process, so two quick
// changes cannot overwrite each other. Answers for the browser never carry the agent's raw text, except its rule
// message for a refused rule (status 422). Tested in test/ua-rules-run.test.ts.
import { makeT, type TKey, type Vars } from './i18n/index.ts';
import { applyUaOp, cleanUaRules, UaOpError, UaRuleError, type UaChange, type UaRuleSet } from './ua-rules.ts';
import { PRESET_NOTE, presetById, presetMissing } from './ua-presets.ts';
import { uaMessage } from './ua-messages.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export type UaAgentAnswer = { ok: boolean; status: number; data: Record<string, unknown> & { error?: string } };
export type UaAgentFn = (method: 'GET' | 'POST', path: string, body?: unknown, timeoutMs?: number) => Promise<UaAgentAnswer>;
export interface UaDeps {
  agent: UaAgentFn;
  passwordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  now: () => Date;
  /** the person as they are now (active, password set, still holds "ban_rules"), read fresh – asked inside the queue,
   *  right before the agent write: a change that waited behind others must not outlive a lock or a role change */
  stillHas: (userId: number) => boolean;
  /** language of the answers (default English) */
  t?: Tr;
}
export interface UaResult { status: number; json: Record<string, unknown> }
export interface UaActor { id: number; email: string }

export const UA_AGENT = {
  rules: { path: '/ua-rules', readMs: 15000, writeMs: 120000 },
  bot: { path: '/botcheck', ms: 15000 },
  botReset: { path: '/botcheck/reset', ms: 60000 },
} as const;
export const UA_OPS = ['add', 'preset', 'remove', 'blockEmpty'] as const;

let chain: Promise<unknown> = Promise.resolve();
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}

const fail = (status: number, error: string): UaResult => ({ status, json: { ok: false, error } });
const cut = (s: string, max = 300) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** the rules in force, read from the agent; 'unavailable' when it cannot be reached or answers without a rule set –
 *  callers show "unknown", never an empty list */
export async function readUaRules(agent: UaAgentFn): Promise<UaRuleSet | 'unavailable'> {
  const r = await agent('GET', UA_AGENT.rules.path, undefined, UA_AGENT.rules.readMs);
  if (!r.ok) return 'unavailable';
  return cleanUaRules(r.data) ?? 'unavailable';
}

/** a failed agent write → status and neutral text for the browser (422: the agent's rule message, translated) */
function agentFailure(r: UaAgentAnswer, t: Tr): UaResult {
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 422) return fail(422, uaMessage(r.data.error, t));
  if (r.status === 503) {
    if (/CONTROL_TOKEN missing/.test(r.data.error ?? '')) return fail(503, t('sites.err.notSetUp'));
    return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  }
  if (r.status === 401 || r.status === 403) return fail(502, t('sites.err.agentRefused'));
  return fail(502, t('uar.err.failed'));
}

/** what the action log says about a change: who is the actor column, the texts are the target – nothing else */
function auditOf(c: UaChange): { label: string; target: string } {
  if (c.kind === 'empty') return { label: c.value ? 'Requests without user agent: blocked' : 'Requests without user agent: allowed again', target: 'user-agent rules' };
  const many = c.texts.length > 1;
  const label = c.kind === 'add' ? (many ? 'User-agent rules added' : 'User-agent rule added') : (many ? 'User-agent rules removed' : 'User-agent rule removed');
  return { label, target: cut(c.texts.join(', ')) };
}

/** password step-up: null = go on, else the refusal (logged) */
function stepUp(u: UaActor, b: Record<string, unknown>, what: string, d: UaDeps, t: Tr): UaResult | null {
  const pw = typeof b.password === 'string' && b.password.length <= 200 ? b.password : null;
  if (pw !== null && d.passwordOk(u.id, pw)) return null;
  d.audit(u.email, 'Action refused (ban_rules)', what, null, false, 'password');
  return fail(403, t('err.api.wrongPassword'));
}

export function runUaRulesOp(body: Record<string, unknown>, user: UaActor, deps: UaDeps): Promise<UaResult> {
  const t = deps.t ?? makeT('en').t;
  if (!(UA_OPS as readonly unknown[]).includes(body.op)) return Promise.resolve(fail(400, t('err.api.unknownAction')));
  const refused = stepUp(user, body, 'user-agent rules', deps, t);
  if (refused) return Promise.resolve(refused);
  return serial(() => run(body, user, deps, t));
}

async function run(body: Record<string, unknown>, user: UaActor, d: UaDeps, t: Tr): Promise<UaResult> {
  const cur = await readUaRules(d.agent);
  if (cur === 'unavailable') return fail(502, t('uar.err.unreadable'));
  let op = body;
  if (body.op === 'preset') {
    // the group's texts come from the server's own list (lib/ua-presets.ts), never from the browser
    const p = presetById(body.group);
    if (!p) return fail(400, t('err.api.unknownAction'));
    op = { op: 'preset', rules: presetMissing(p, cur.rules).map((text) => ({ text, action: p.action, note: PRESET_NOTE })) };
  }
  let change: UaChange;
  try { change = applyUaOp(cur, op, d.now(), user.email); } catch (e) {
    if (e instanceof UaRuleError) return fail(400, uaMessage(e.message, t));
    if (e instanceof UaOpError) return e.code === 'notFound' ? fail(404, t('uar.err.notFound')) : e.code === 'nothing' ? fail(400, t('uar.err.nothing')) : fail(400, t('err.api.unknownAction'));
    throw e;
  }
  const { label, target } = auditOf(change);
  if (!d.stillHas(user.id)) {
    d.audit(user.email, label, target, null, false, 'not_allowed');
    return fail(403, t('err.api.notAllowed'));
  }
  const r = await d.agent('POST', UA_AGENT.rules.path, { blockEmpty: change.set.blockEmpty, rules: change.set.rules }, UA_AGENT.rules.writeMs);
  if (r.ok && r.data.ok !== false) {
    d.audit(user.email, label, target, null, true, null);
    return { status: 200, json: { ok: true, added: change.kind === 'add' ? change.texts.length : 0 } };
  }
  d.audit(user.email, label, target, null, false, r.status === 422 ? cut(String(r.data.error ?? 'refused')) : `agent answered ${r.status}`);
  return agentFailure(r, t);
}

// --- bot check: state of the nginx module and the signing key ---

/** on: the check can run · noModule: this nginx image has no script module · noKey: the signing key is missing ·
 *  unknown: the agent did not say */
export type BotState = 'on' | 'noModule' | 'noKey' | 'unknown';

export function botStateOf(data: unknown): BotState {
  const x = data && typeof data === 'object' ? data as { available?: unknown; key?: unknown } : {};
  if (x.available === false) return 'noModule';
  if (x.available !== true) return 'unknown';
  return x.key === true ? 'on' : x.key === false ? 'noKey' : 'unknown';
}

export async function readBotState(agent: UaAgentFn): Promise<BotState> {
  const r = await agent('GET', UA_AGENT.bot.path, undefined, UA_AGENT.bot.ms);
  return r.ok ? botStateOf(r.data) : 'unknown';
}

/** "Reset all checks": the agent makes a new signing key – every visitor is checked again */
export async function runBotReset(body: Record<string, unknown>, user: UaActor, deps: UaDeps): Promise<UaResult> {
  const t = deps.t ?? makeT('en').t;
  const refused = stepUp(user, body, 'bot check', deps, t);
  if (refused) return refused;
  return serial(async () => {
    const label = 'Bot check reset (new signing key)';
    if (!deps.stillHas(user.id)) {
      deps.audit(user.email, label, null, null, false, 'not_allowed');
      return fail(403, t('err.api.notAllowed'));
    }
    const r = await deps.agent('POST', UA_AGENT.botReset.path, {}, UA_AGENT.botReset.ms);
    if (r.ok && r.data.ok !== false) {
      deps.audit(user.email, label, null, null, true, null);
      return { status: 200, json: { ok: true } };
    }
    deps.audit(user.email, label, null, null, false, `agent answered ${r.status}`);
    const f = agentFailure(r, t);
    return f.status === 422 ? fail(502, t('uar.err.failed')) : f;
  });
}
