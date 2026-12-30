'use client';
// Known vulnerabilities of one app (Sites: card and form) or of Cordon itself (Control › Updates): one block per package
// with the version that fixes it, the single entries behind "Show". All texts come finished from the server
// (lib/vulns-view.ts); only the entry's own summary is from OSV.dev (plain text, English).
import Link from 'next/link';
import type { SoftwareView } from '@/lib/vulns-view';
import { useT } from '@/lib/i18n/client';
import { usePaged } from './ListPager';

const TONE = { critical: 'bad', high: 'warn', medium: 'neutral', low: 'neutral', unknown: 'neutral' } as const;

/** dot and headline; on the site card this is the line that opens the details */
export function SoftwareHead({ v, short = false }: { v: SoftwareView; short?: boolean }) {
  const tone = v.state === 'found' ? (v.counts.exploited || v.counts.critical ? 'bad' : v.counts.high ? 'warn' : 'info') : v.state === 'none' ? 'ok' : 'unknown';
  return <span className={`stat ${tone}`}><i className="dot" /><span>{short ? v.short : v.title}</span></span>;
}

/** one block per package, in pages */
function PackageList({ groups }: { groups: SoftwareView['groups'] }) {
  const { t } = useT();
  const { rows, bar } = usePaged(groups, t('vuln.packages'));
  if (!groups.length) return null;
  return (
    <>
      <ul className="vl-list">
        {rows.map((g) => (
          <li key={g.key}>
            <div className="vl-pkg">
              <span className="mono vl-name">{g.package}</span>
              <span className="vl-badges">
                {g.exploited ? <span className="badge bad">{t('vuln.exploited')}</span> : null}
                {g.badges.map((b) => <span key={b.severity} className={`badge ${TONE[b.severity]}`}>{b.text}</span>)}
              </span>
            </div>
            <p className="small muted vl-ver">{g.installed} · {g.fix}{g.via ? ` · ${g.via}` : ''}</p>
            <details>
              <summary className="small">{t('vuln.show', { n: g.items.length })}</summary>
              <ul className="vl-items">
                {g.items.map((i) => (
                  <li key={i.id}>
                    <span className="vl-item">
                      <a href={i.url} target="_blank" rel="noopener noreferrer" className="mono small">{i.name}</a>
                      {i.exploited ? <span className="badge bad">{t('vuln.exploited')}</span> : null}
                      <span className={`badge ${TONE[i.severity]}`}>{t(`vuln.sev.${i.severity}`)}</span>
                    </span>
                    {i.summary ? <span className="small" lang="en">{i.summary}</span> : null}
                    <span className="small faint">{i.fix} · {i.since}</span>
                  </li>
                ))}
              </ul>
            </details>
          </li>
        ))}
      </ul>
      {bar}
    </>
  );
}

export function SoftwareInfo({ v, onEdit, inCard = false, inForm = false, self = false }: { v: SoftwareView; onEdit?: () => void; inCard?: boolean; inForm?: boolean; self?: boolean }) {
  const { t } = useT();
  // indirect ones nobody has to act on at once are folded away
  const main = v.groups.filter((g) => !g.minor), minor = v.groups.filter((g) => g.minor);
  return (
    <div className="vl">
      {inCard ? null : <p className="vl-head"><SoftwareHead v={v} /></p>}
      {v.scope ? <p className="small faint">{v.scope}</p> : null}
      {v.notes.map((n) => <p key={n} className="small muted">{n}</p>)}
      {inCard && v.upload?.warn ? <p className="small">{v.upload.text}</p> : null}
      <PackageList groups={main} />
      {minor.length ? (
        <details className="vl-minor">
          <summary className="small">{t('vuln.minor', { n: minor.length })}</summary>
          <PackageList groups={minor} />
        </details>
      ) : null}
      {v.counts.exploited && !self ? (
        <div className="note bad vl-act">
          <span>{t('vuln.act')}</span>
          <span className="vl-links">
            {onEdit && !inForm ? <button type="button" className="btn sm" onClick={onEdit}>{t('vuln.actSite')}</button> : null}
            <Link className="btn sm" href="/control">{t('vuln.actMode')}</Link>
          </span>
        </div>
      ) : null}
      {self && v.counts.total ? <p className="small muted">{t('vuln.selfFix')}</p> : null}
    </div>
  );
}
