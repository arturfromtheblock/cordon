'use client';
// Known vulnerabilities of one app (Sites: card and form) or of Cordon itself (Control › Updates): an
// overview, then a table for the app and one for the system with one line per package; a click shows its entries. All texts
// come finished from the server (lib/vulns-view.ts); only the entry's own summary is from OSV.dev (plain text, English).
import Link from 'next/link';
import { useId, useState, type ReactNode } from 'react';
import type { SoftwareView, VulnGroup } from '@/lib/vulns-view';
import { useT } from '@/lib/i18n/client';
import { usePaged } from './ListPager';

const TONE = { critical: 'bad', high: 'warn', medium: 'neutral', low: 'neutral', unknown: 'neutral' } as const;

/** dot and headline; on the site card this is the line that opens the details */
export function SoftwareHead({ v, short = false }: { v: SoftwareView; short?: boolean }) {
  const tone = v.state === 'found' ? (v.counts.exploited || v.counts.critical ? 'bad' : v.counts.high ? 'warn' : 'info') : v.state === 'none' ? 'ok' : 'unknown';
  return <span className={`stat ${tone}`}><i className="dot" /><span>{short ? v.short : v.title}</span></span>;
}

/** the entries behind one package */
function Entries({ g }: { g: VulnGroup }) {
  const { t } = useT();
  return (
    <>
      <ul className="vl-items" aria-label={t('vuln.entries', { package: g.package })} tabIndex={0}>
        {g.items.map((i) => (
          <li key={i.id}>
            <a href={i.url} target="_blank" rel="noopener noreferrer">{i.name}</a>
            <span className="vl-sev">
              <span className={`badge ${TONE[i.severity]}`}>{t(`vuln.sev.${i.severity}`)}</span>
              {i.exploited ? <span className="badge bad">{t('vuln.exploited')}</span> : null}
            </span>
            <span className="vl-sum">
              {i.summary ? <span lang="en">{i.summary}</span> : null}
              <span className="faint">{i.fix ? `${i.fix} · ` : ''}{i.since}</span>
            </span>
          </li>
        ))}
      </ul>
      {g.more ? <p className="small faint">{g.more}</p> : null}
    </>
  );
}

function PackageRow({ g }: { g: VulnGroup }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <>
      <tr className="vl-row">
        <td className="vl-c-name">
          <button type="button" className="vl-open-b" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen((o) => !o)}>
            <span>{g.package}{g.via ? <span className="sub">{g.via}</span> : null}</span>
          </button>
        </td>
        <td className="vl-c-from"><span className="vl-lab">{t('vuln.col.installed')} </span>{g.installed}</td>
        <td className="vl-c-to">
          <span className="vl-lab">{g.fixed ? `${t('vuln.col.fixed')} ` : ''}</span><span className={g.fixed ? 'vl-to' : 'muted'}>{g.fix}</span>
          {g.fixNote ? <span className="sub">{g.fixNote}</span> : null}
        </td>
        <td className="vl-c-found">
          <span className="vl-badges">
            {g.exploited ? <span className="badge bad">{t('vuln.exploited')}</span> : null}
            {g.badges.map((b) => <span key={b.severity} className={`badge ${TONE[b.severity]}`}>{b.text}</span>)}
          </span>
        </td>
      </tr>
      {open ? <tr className="vl-det" id={id}><td colSpan={4}><Entries g={g} /></td></tr> : null}
    </>
  );
}

/** one line per package, in pages; those nobody has to act on at once come after a click, unless there is nothing else */
function Packages({ groups, minorText, label }: { groups: VulnGroup[]; minorText: string | null; label: string }) {
  const { t } = useT();
  const main = groups.filter((g) => !g.minor), fold = main.length > 0 && main.length < groups.length;
  const [all, setAll] = useState(false);
  const { rows, bar } = usePaged(fold && !all ? main : [...main, ...groups.filter((g) => g.minor)], label);
  if (!groups.length) return null;
  return (
    <>
      <table className="t stack vl-t" aria-label={label}>
        <thead><tr><th>{t('vuln.col.package')}</th><th>{t('vuln.col.installed')}</th><th>{t('vuln.col.fixed')}</th><th>{t('vuln.col.found')}</th></tr></thead>
        <tbody>{rows.map((g) => <PackageRow key={g.key} g={g} />)}</tbody>
      </table>
      {bar}
      {fold ? <button type="button" className="vl-more" aria-expanded={all} onClick={() => setAll((a) => !a)}>{all ? t('vuln.less') : minorText}</button> : null}
    </>
  );
}

/** heading, state and what was compared */
function Section({ title, scope, clean, children }: { title: string; scope: string | null; clean: boolean; children: ReactNode }) {
  const { t } = useT();
  return (
    <section className="vl-sec">
      <div className="vl-sech">
        <h4>{title}</h4>
        {clean ? <span className="stat ok"><i className="dot" /><span>{t('vuln.noneShort')}</span></span> : null}
      </div>
      {scope ? <p className="small faint">{scope}</p> : null}
      {children}
    </section>
  );
}

export function SoftwareInfo({ v, onEdit, inCard = false, inForm = false, self = false }: { v: SoftwareView; onEdit?: () => void; inCard?: boolean; inForm?: boolean; self?: boolean }) {
  const { t } = useT();
  const minor = v.groups.filter((g) => g.minor).length;
  const notes = (list: string[]) => list.map((n) => <p key={n} className="small muted">{n}</p>);
  // the headline already says it when everything is fine; a state per part only where they differ
  const same = v.clean && (!v.os || v.os.clean);
  const upload = inCard && v.upload?.warn ? <p className="small">{v.upload.text}</p> : null;
  return (
    <div className="vl">
      {inCard ? null : <p className="vl-head"><SoftwareHead v={v} /></p>}
      {v.counts.exploited && !self ? (
        <div className="note bad vl-act">
          <span>{t('vuln.act')}</span>
          <span className="vl-links">
            {onEdit && !inForm ? <button type="button" className="btn sm" onClick={onEdit}>{t('vuln.actSite')}</button> : null}
            <Link className="btn sm" href="/control">{t('vuln.actMode')}</Link>
          </span>
        </div>
      ) : null}
      {v.mix.length ? (
        <div className="vl-mix">
          <div className="vl-bar" aria-hidden="true">{v.mix.map((m) => <i key={m.severity} className={`vl-s-${m.severity}`} style={{ flexGrow: m.n }} />)}</div>
          <ul className="vl-key">{v.mix.map((m) => <li key={m.severity}><i className={`vl-s-${m.severity}`} aria-hidden="true" />{m.text}</li>)}</ul>
        </div>
      ) : null}
      {v.app && v.scope ? (
        <Section title={t('vuln.app')} scope={v.scope} clean={v.clean && !same}>
          {notes(v.notes)}
          {upload}
          <Packages groups={v.groups} minorText={t('vuln.minor', { n: minor })} label={t('vuln.app')} />
          {self && v.groups.length ? <p className="small muted">{t('vuln.selfFix')}</p> : null}
        </Section>
      ) : <>{notes(v.notes)}{upload}</>}
      {v.os ? (
        <Section title={v.os.title} scope={v.os.scope} clean={v.os.clean && !same}>
          {notes(v.os.notes)}
          {v.os.fix ? <p className="small muted">{v.os.fix}</p> : null}
          <Packages groups={v.os.groups} minorText={v.os.minorText} label={v.os.title} />
          {v.os.open ? (
            <details>
              <summary className="small">{v.os.open.title}</summary>
              <p className="small muted vl-open">{v.os.open.text}</p>
            </details>
          ) : null}
        </Section>
      ) : null}
    </div>
  );
}
