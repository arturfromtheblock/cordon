'use client';
// "Ban path" beside a request in a table (WAF hits, tried paths). The table is wrapped in <BanPathHits>, which asks once
// for all its paths what stands against banning them (GET /api/ban-paths?hit=…) after the page is there: reading the apps'
// own pages can take a few seconds. Then each <BanPathHit> shows its answer: a button, "ban path" when a rule covers it
// already, or "used by the app". <BanPathsMany> bans several paths of the table at once. The server checks every
// change again (lib/ban-paths-run.ts).
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { BP_ASK_MAX } from '@/lib/ban-path-limits';
import type { BanPathState } from '@/lib/ban-path-suggest';
import { AddPath, checkOf, Gaps, type Check } from './BanPathDialog';
import { StepUpDialog, send } from './StepUp';

interface Hit { path: string; state: BanPathState; rule: string | null; text: string | null }
/** undefined = still asking; null = no answer (the dialog and the server check then) */
type Answers = { hits: ReadonlyMap<string, Hit>; check: Check } | null | undefined;
const Ctx = createContext<{ answers: Answers; reload: () => void }>({ answers: undefined, reload: () => {} });

async function ask(paths: string[]): Promise<Answers> {
  const hits = new Map<string, Hit>();
  let check = checkOf({});
  try {
    for (let i = 0; i < paths.length; i += BP_ASK_MAX) {
      const q = paths.slice(i, i + BP_ASK_MAX).map((p) => `hit=${encodeURIComponent(p)}`).join('&');
      const res = await fetch(`/api/ban-paths?${q}`, { cache: 'no-store' });
      const d = (await res.json()) as Partial<Check> & { hits?: Hit[] };
      if (!res.ok || !Array.isArray(d.hits)) return null;
      for (const h of d.hits) hits.set(h.path, h);
      check = checkOf({ gaps: d.gaps, unsure: check.unsure || d.unsure });
    }
    return { hits, check };
  } catch { return null; }
}

/** `paths`: the bannable paths of the table (banCandidate), any order, repeats allowed */
export function BanPathHits({ paths, children }: { paths: string[]; children: ReactNode }) {
  const [answers, setAnswers] = useState<Answers>(undefined);
  const [round, setRound] = useState(0);
  const key = useMemo(() => [...new Set(paths)].sort().join('\n'), [paths]);
  useEffect(() => {
    if (!key) return;
    let live = true;
    void ask(key.split('\n')).then((a) => { if (live) setAnswers(a); });
    return () => { live = false; };
  }, [key, round]);
  const reload = useCallback(() => setRound((x) => x + 1), []);
  const value = useMemo(() => ({ answers, reload }), [answers, reload]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

/** `path`: the decoded path, or null when no ban path can stand for it; `note` goes into the note of the new rule */
export function BanPathHit({ path, note }: { path: string | null; note: string }) {
  const { t } = useT();
  const router = useRouter();
  const { answers, reload } = useContext(Ctx);
  const [open, setOpen] = useState(false);
  if (path === null) return null;
  const a = answers?.hits.get(path);
  if (a?.state === 'banned') return <span className="badge neutral" title={t('bp.hit.bannedHint', { rule: a.rule ?? path })}>{t('bp.hit.banned')}</span>;
  if (a?.state === 'needed') return <span className="badge ok" title={a.text ?? undefined}>{t('bp.hit.needed')}</span>;
  return (
    <>
      <button type="button" className="btn xs" disabled={answers === undefined} onClick={() => setOpen(true)}>{t('bp.hit.ban')}</button>
      {open ? <AddPath open from={{ path, note }} onClose={() => setOpen(false)} onAdded={() => { reload(); router.refresh(); }} /> : null}
    </>
  );
}

/** the free ones of `paths` (those that look like probes, lib/ban-path-suggest.ts) in one go: a dialog with a tick box per path */
export function BanPathsMany({ paths, note }: { paths: string[]; note: string }) {
  const { t, f } = useT();
  const router = useRouter();
  const { answers, reload } = useContext(Ctx);
  const [open, setOpen] = useState(false);
  const [off, setOff] = useState<ReadonlySet<string>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);
  const free = [...new Set(paths)].filter((p) => answers?.hits.get(p)?.state === 'free');
  const picked = free.filter((p) => !off.has(p));
  const toggle = (p: string) => setOff((s) => { const n = new Set(s); if (!n.delete(p)) n.add(p); return n; });
  const confirm = async (password: string) => {
    if (!picked.length) return t('bp.many.none');
    const r = await send('/api/ban-paths', 'POST', { op: 'paths', paths: picked, note, password });
    if (!r.ok) return r.error;
    setMsg(t('bp.presetAdded', { n: Number(r.data.added) || 0 }) + (Number(r.data.skipped) > 0 ? ` ${t('bp.presetSkipped', { n: Number(r.data.skipped) })}` : ''));
    reload();
    router.refresh();
    return null;
  };
  return (
    <>
      {msg ? <span className="success small" role="status">{msg}</span> : null}
      {free.length > 1 ? <button type="button" className="btn sm" onClick={() => { setOff(new Set()); setMsg(null); setOpen(true); }}>{t('bp.many', { n: f.n(free.length) })}</button> : null}
      <StepUpDialog area="ban_rules" open={open} onClose={() => setOpen(false)} title={t('bp.many.title')} confirmLabel={t('bp.many.confirm', { n: f.n(picked.length) })} onConfirm={confirm}
        description={(
          <div className="uar-form">
            <span className="muted">{t('bp.many.desc')}</span>
            <div className="bp-many" role="group" aria-label={t('bp.many.title')}>
              {free.map((p) => <label key={p} className="code-pick"><input type="checkbox" checked={!off.has(p)} onChange={() => toggle(p)} /><span className="mono">{p}</span></label>)}
            </div>
            {answers ? <Gaps check={answers.check} /> : null}
          </div>
        )} />
    </>
  );
}
