// Bans › Detection on the server: reads the setting from the control agent and the figures from the database, formats
// both for the client part (components/DetectAdmin.tsx).
import { getT } from '@/lib/i18n/server';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { readDetect } from '@/lib/detect-run';
import { detectStats } from '@/lib/detect-stats';
import { BOT_GROUPS } from '@/lib/detect-limits';
import { readSitesFile } from '@/lib/sites-view';
import { DetectAdmin, DetectReset } from './DetectAdmin';

/** canLog: who changed something is part of the action log, which needs its own permission */
export async function DetectionTab({ canEdit, canLog }: { canEdit: boolean; canLog: boolean }) {
  const { t, f } = await getT();
  const v = await readDetect(agent);
  const head = <div className="page-head"><div><h2 style={{ fontSize: 20 }}>{t('dt.title')}</h2><p className="lead">{t('dt.lead')}</p></div></div>;
  if (v === 'unavailable') return <>{head}<section className="card"><p className="note">{t('dt.unavailable')}</p></section></>;
  if (v === 'broken') return <>{head}<section className="card"><p className="note">{t('dt.broken')}</p>{canEdit ? <DetectReset /> : null}</section></>;
  const { set } = v;
  const stats = detectStats(db(), { paths: v.paths, names: set.decoyNames, wires: set.tripwires.map((w) => w.name) }, Date.now());
  const sites = (readSitesFile() ?? []).filter((s) => s.enabled);
  const label = (id: string) => sites.find((s) => s.id === id)?.domains[0] ?? id;
  const list = (which: typeof sites) => which.map((s) => s.domains[0]).join(', ');
  // names are compared on the sign-in paths of a site, also where the WAF is off; the watch level needs the WAF
  const checked = sites.filter((s) => s.authPaths.length), noAuth = sites.filter((s) => !s.authPaths.length), wafOff = sites.filter((s) => s.waf === 'off');
  const namesNote = [
    checked.length ? t('dt.sites.on', { sites: list(checked) }) : t('dt.sites.none'),
    checked.length && noAuth.length ? t('dt.sites.noAuth', { sites: list(noAuth) }) : '',
  ].filter(Boolean).join(' ');
  // a site that ignores the user-agent rules does not use the shipped list either
  const uaOff = sites.filter((s) => s.uaRules === false);
  const day = (iso: string | null) => { const ms = iso ? Date.parse(iso) : NaN; return Number.isNaN(ms) ? '' : f.day(ms); };
  const changed = v.updated ? f.when(Date.parse(v.updated)) : null;
  return (
    <>
      {head}
      <DetectAdmin canEdit={canEdit} bots={set.bots} attackHits={f.n(stats.attack)} botsNote={uaOff.length ? t('dt.bots.sitesOff', { sites: list(uaOff) }) : ''}
        counts={Object.fromEntries(BOT_GROUPS.flatMap((g) => (v.counts[g] === undefined ? [] : [[g, t('dt.bots.names', { n: f.n(v.counts[g]) })]])))}
        decoyPath={set.decoyPath} paths={Object.entries(v.paths).map(([id, path]) => ({ site: label(id), path, hits: f.n(stats.paths[id] ?? 0) }))}
        names={set.decoyNames.map((name) => ({ name, hits: stats.names.get(name) ?? 0 }))} namesNote={namesNote}
        tripwires={set.tripwires.map((w) => {
          const hit = stats.wires.get(w.name);
          return { name: w.name, note: w.note, used: hit ? t('dt.wire.used', { n: f.n(hit.n), when: f.when(hit.last) }) : null, added: [canLog ? w.by : '', day(w.at)].filter(Boolean).join(' · ') };
        })}
        watch={set.watch} watchNote={[t('dt.watch.count', { n: f.n(stats.watch) }), wafOff.length ? t('dt.watch.wafOff', { sites: list(wafOff) }) : ''].filter(Boolean).join(' · ')} />
      {changed ? <p className="small faint">{v.updatedBy && canLog ? t('dt.changedBy', { when: changed, by: v.updatedBy }) : t('dt.changed', { when: changed })}</p> : null}
      {canEdit ? null : <p className="note">{t('bans.noRole')}</p>}
    </>
  );
}
