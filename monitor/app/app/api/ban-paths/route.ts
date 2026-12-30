// Ban paths (Bans › Ban paths). Reading: anyone signed in – the preview of the "Add rule" dialog (what a pattern would
// have hit in the last 24 hours; nothing the request log does not show) and OK or STOP (does a site need the path) for
// that pattern (?path=), a template (?group=) or the rules in force (?check=rules), and for requests in a table whether
// their paths are banned already, needed or free (?hit=, several). Changing: permission "ban_rules" and the
// password (Settings › System › Password prompt), like the other ban rules; the logic is in lib/ban-paths-run.ts.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { can } from '@/lib/permissions';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { BP_ASK_MAX, BP_PATH_MAX } from '@/lib/ban-path-limits';
import { banCandidate, banPathState } from '@/lib/ban-path-suggest';
import { banPathProblem } from '@/lib/ban-paths';
import { bpVerdicts, type BpVerdicts } from '@/lib/ban-path-facts';
import { bpPresetById, bpPresetMissing } from '@/lib/ban-path-presets';
import { bpMessage } from '@/lib/ban-path-messages';
import { bpPreview } from '@/lib/ban-path-preview';
import { readBanPaths, runBanPathsOp, sitePaths, stopText } from '@/lib/ban-paths-run';
import { readSitesFile } from '@/lib/sites-view';

export async function GET(req: Request) {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const q = new URL(req.url).searchParams;
  const verdicts = (v: BpVerdicts) => ({
    stops: [...v.stops].map(([p, s]) => ({ path: p, why: s.why, text: stopText(p, s, t) })), gaps: v.gaps, unsure: v.partial,
  });
  if (q.has('hit')) {
    const paths = [...new Set(q.getAll('hit'))].slice(0, BP_ASK_MAX).filter((p) => banCandidate(p) !== null);
    const cur = await readBanPaths(agent);
    if (cur === 'unavailable') return Response.json({ ok: false, error: t('bp.err.unreadable') }, { status: 502 });
    const { stops, gaps, partial } = await bpVerdicts(paths);
    return Response.json({ ok: true, hits: paths.map((path) => {
      const stop = stops.get(path);
      return { path, ...banPathState(path, cur.rules, stop), text: stop ? stopText(path, stop, t) : null };
    }), gaps, unsure: partial });
  }
  if (q.has('group') || q.has('check')) {
    const cur = await readBanPaths(agent);
    if (cur === 'unavailable') return Response.json({ ok: false, error: t('bp.err.unreadable') }, { status: 502 });
    const p = bpPresetById(q.get('group'));
    if (q.has('group') && !p) return Response.json({ ok: false, error: t('err.api.unknownAction') }, { status: 400 });
    return Response.json({ ok: true, ...verdicts(await bpVerdicts(p ? bpPresetMissing(p, cur.rules) : cur.rules.map((r) => r.path))) });
  }
  const path = (q.get('path') ?? '').trim();
  const none = { ok: true, n: 0, ips: 0, own: 0, top: [], partial: false, problem: null, stops: [], gaps: [], unsure: false };
  if (!path || path.length > BP_PATH_MAX) return Response.json(none);
  const problem = banPathProblem({ path });
  // only a valid pattern is looked up (the query is bounded by the last 24 hours and a row limit)
  if (problem !== null) return Response.json({ ...none, problem: bpMessage(problem, t) });
  const v = await bpVerdicts([path]);
  return Response.json({ ok: true, ...bpPreview(db(), path, Date.now()), problem: null, ...verdicts(v) });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'ban_rules' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'ban_rules' });
  if (now instanceof Response) return now;
  const res = await runBanPathsOp(b, now, { agent, passwordOk: passwordFor('ban_rules'), audit, now: () => new Date(), sites: () => sitePaths(readSitesFile()),
    check: async (paths) => (await bpVerdicts(paths)).stops, t, stillHas: stillHasBanRules });
  return Response.json(res.json, { status: res.status });
}

// asked inside the queue, right before the agent write: role and lock state read fresh from the database
function stillHasBanRules(id: number): boolean {
  const p = userById(id);
  return !!p && !p.must_change && can(p.perms, 'ban_rules');
}
