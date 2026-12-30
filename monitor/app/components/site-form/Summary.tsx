// The settings of a site as a grid of small groups, each with "Change" (lib/site-summary.ts): the review of the new-site
// wizard and the overview of the edit view.
import type { ReactNode } from 'react';
import type { SummaryNote, SummaryRow } from '@/lib/site-summary';
import { useT } from '@/lib/i18n/client';

/** extra: anything below the rows; mark: a badge next to the title; action: the button's
 *  text when it is not "Change" */
export interface SummaryBox { key: string; title: string; rows: SummaryRow[]; mark?: ReactNode; extra?: ReactNode; action?: string; onEdit: () => void }

export function Summary({ boxes, notes, f }: { boxes: SummaryBox[]; notes: SummaryNote[]; f: (k: string) => string }) {
  const { t } = useT();
  return (
    <>
      <div className="wiz-review">
        {boxes.map((g) => (
          <section key={g.key} className="wiz-group" aria-labelledby={f(`rv-${g.key}`)}>
            <div className="wiz-group-h">
              <h4 id={f(`rv-${g.key}`)}>{g.title}{g.mark}</h4>
              <button type="button" className="btn xs" aria-label={g.action ? `${g.action}: ${g.title}` : t('wizard.changeStep', { step: g.title })} onClick={g.onEdit}>{g.action ?? t('wizard.change')}</button>
            </div>
            {g.rows.length ? (
              <dl>
                {g.rows.map(([label, value, mono]) => (
                  <div key={label} className="wiz-row"><dt>{label}</dt><dd className={mono ? 'mono' : undefined}>{value}</dd></div>
                ))}
              </dl>
            ) : null}
            {g.extra}
          </section>
        ))}
      </div>
      {notes.length ? (
        <ul className="wiz-notes">
          {notes.map((n) => <li key={n.text} className={n.warn ? 'note bad small' : 'note small'}>{n.text}</li>)}
        </ul>
      ) : null}
    </>
  );
}
