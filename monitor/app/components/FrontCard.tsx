// Settings › System › Protection service in front, on the server: reads the setting from the control agent and hands the
// client part (components/FrontSettings.tsx) formatted values.
import { getT } from '@/lib/i18n/server';
import { agent } from '@/lib/control';
import { FRONT_DEFAULT } from '@/lib/front';
import { readFront } from '@/lib/front-run';
import { readSitesFile } from '@/lib/sites-view';
import { FrontSettings } from './FrontSettings';

export async function FrontCard() {
  const { t, f } = await getT();
  const got = await readFront(agent);
  if (got === 'unavailable') return <section className="card" id="front-service"><h3>{t('front.title')}</h3><p className="note">{t('front.unavailable')}</p></section>;
  const v = got === 'broken' ? null : got, set = v?.set ?? { ...FRONT_DEFAULT, nets: [], only: [] };
  const sites = (readSitesFile() ?? []).filter((s) => s.enabled);
  const when = (iso: string) => f.when(Date.parse(iso));
  return (
    <FrontSettings key={v?.updated ?? 'new'} set={set} broken={!v}
      // closed for everyone but the local network already: nothing to limit
      sites={sites.filter((s) => !s.lanOnly).map((s) => ({ id: s.id, domains: s.domains }))}
      direct={sites.flatMap((s) => [...(s.kind === 'dashboard' && s.deviceCert ? s.domains : []), ...(s.ingest?.enabled ? [s.ingest.hostname] : [])])}
      cloudflare={v && set.provider === 'cloudflare' ? { n: v.inForce.length, at: v.rangesAt ? when(v.rangesAt) : null } : null}
      changed={v?.updated ? (v.updatedBy ? t('front.changedBy', { when: when(v.updated), by: v.updatedBy }) : t('front.changed', { when: when(v.updated) })) : null} />
  );
}
