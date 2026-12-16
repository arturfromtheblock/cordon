// User-agent rules (Bans › User agents). Reading: anyone signed in – the preview of the "Add rule" dialog (how many
// requests of the last 24 hours a text would have matched; it shows nothing the request log does not show). Changing:
// permission "ban_rules" and the password every time, like the ban rules; the logic is in lib/ua-rules-run.ts.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { can } from '@/lib/permissions';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { UA_TEXT_MAX, UA_TEXT_MIN } from '@/lib/ua-limits';
import { uaRuleProblem } from '@/lib/ua-rules';
import { uaMessage } from '@/lib/ua-messages';
import { uaPreview } from '@/lib/ua-preview';
import { runUaRulesOp } from '@/lib/ua-rules-run';

export async function GET(req: Request) {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const text = new URL(req.url).searchParams.get('text') ?? '';
  const problem = uaRuleProblem({ text, action: 'block' });
  // only plain text of a rule's length is looked up (the query is bounded by the last 24 hours); a text browsers send
  // too is still counted, so the dialog shows what it would have hit
  const usable = text.length >= UA_TEXT_MIN && text.length <= UA_TEXT_MAX && /^[\x20-\x7e]+$/.test(text) && text === text.trim();
  const p = usable ? uaPreview(db(), text, Date.now()) : { n: 0, top: [] };
  return Response.json({ ok: true, n: p.n, top: p.top, problem: problem === null ? null : uaMessage(problem, t) });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'ban_rules' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  // the body can arrive long after the headers: check the person again as they are now (also refuses in demo mode)
  const now = await stillAllowed(u, { need: 'ban_rules' });
  if (now instanceof Response) return now;
  const res = await runUaRulesOp(b, now, { agent, passwordOk: passwordFor('ban_rules'), audit, now: () => new Date(), t, stillHas: stillHasBanRules });
  return Response.json(res.json, { status: res.status });
}

// asked inside the queue, right before the agent write: role and lock state read fresh from the database
function stillHasBanRules(id: number): boolean {
  const p = userById(id);
  return !!p && !p.must_change && can(p.perms, 'ban_rules');
}
