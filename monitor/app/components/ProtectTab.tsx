// Bans › Attack protection on the server: reads the setting from the control agent and the traffic figures from the
// database, formats both for the client part (components/ProtectAdmin.tsx).
import Link from 'next/link';
import { getT } from '@/lib/i18n/server';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { readFront } from '@/lib/front-run';
import { readProtect } from '@/lib/protect-run';
import { protectDefaultView } from '@/lib/protect';
import { busiestMinute, requestsLastMinute } from '@/lib/protect-traffic';
import { readSitesFile } from '@/lib/sites-view';
import { ProtectAdmin } from './ProtectAdmin';

/** canLog: who changed something is part of the action log, which needs its own permission */
export async function ProtectTab({ canEdit, canLog }: { canEdit: boolean; canLog: boolean }) {
  const { t, f } = await getT();
  const now = Date.now();
  const [got, front] = await Promise.all([readProtect(agent, now), readFront(agent)]);
  const head = <div className="page-head"><div><h2 style={{ fontSize: 20 }}>{t('prot.title')}</h2><p className="lead">{t('prot.lead')}</p></div></div>;
  if (got === 'unavailable') return <>{head}<section className="card"><p className="note">{t('prot.unavailable')}</p></section></>;
  const v = got === 'broken' ? protectDefaultView() : got;
  const when = (iso: string) => f.when(Date.parse(iso));
  const a = v.attack, d = v.dropping;
  const top = busiestMinute(db(), now);
  const sites = (readSitesFile() ?? []).filter((s) => s.enabled).map((s) => ({ id: s.id, domain: s.domains[0] ?? s.id }));
  const changed = v.updated ? when(v.updated) : null;
  const state = v.set.drop === 'off' ? null : d.failed ? null : !d.on ? t('prot.drop.ready')
    : [t('prot.drop.active', { n: f.n(d.networks ?? 0) }), d.busy ? t('prot.drop.busy', { n: f.n(d.busy) }) : ''].filter(Boolean).join(' · ');
  return (
    <>
      {head}
      {got === 'broken' ? <p className="note">{t('prot.broken')}</p> : null}
      <ProtectAdmin canEdit={canEdit} broken={got === 'broken'} set={v.set} sites={sites}
        attack={a ? {
          auto: a.auto,
          text: [a.until ? t('prot.mode.sinceUntil', { since: when(a.since), until: f.until(Date.parse(a.until)) }) : t('prot.mode.since', { since: when(a.since) }),
            a.auto ? t('prot.mode.byAuto') : a.by && canLog ? t('prot.mode.by', { by: a.by }) : ''].filter(Boolean).join(' '),
        } : null}
        traffic={[t('prot.auto.now', { n: f.n(requestsLastMinute(db(), now)) }), top ? t('prot.auto.busiest', { n: f.n(top.n), when: f.when(top.at) }) : t('prot.auto.none')].join(' ')}
        busiest={top?.n ?? 0} paused={v.set.auto && v.pausedUntil ? t('prot.auto.paused', { when: when(v.pausedUntil) }) : null}
        dropState={state} dropNote={d.failed ? t('prot.drop.failed') : d.held && !a ? t('prot.drop.held') : null} />
      <section className="card" aria-labelledby="pr-limits">
        <h3 id="pr-limits">{t('prot.limits.title')}</h3>
        <p className="muted small dt-lead">{t('prot.limits.text')}</p>
        {typeof front !== 'string' && front.set.enabled ? <p className="note"><span>{t('front.protNote')} <Link href="/settings?tab=system#front-service">{t('front.protLink')}</Link></span></p> : null}
      </section>
      {changed ? <p className="small faint">{v.updatedBy && canLog ? t('prot.changedBy', { when: changed, by: v.updatedBy }) : t('prot.changed', { when: changed })}</p> : null}
      {canEdit ? null : <p className="note">{t('bans.noRole')}</p>}
    </>
  );
}
