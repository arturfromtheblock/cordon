// Parts shared by the reports (IP address, abuse): letterhead with the Cordon mark, column chart and bar list. Plain HTML
// without scripts, so the printed page and the PDF look the same. Every number of a chart is also in a table or beside it.
import type { ReactNode } from 'react';
import { Logo } from './Logo';
import { axisTicks, type ChartBar } from '@/lib/report-series';

export function ReportHead({ kind, date }: { kind: string; date: string }) {
  return (
    <div className="rep-head">
      <span className="rep-brand"><Logo size={34} /><span>Cordon</span></span>
      <span className="rep-kind"><strong>{kind}</strong><span className="faint">{date}</span></span>
    </div>
  );
}

/** columns over time: the dark part was stopped, the light part is everything else */
export function ColumnChart({ bars, label, stopped, rest, n, every }: { bars: ChartBar[]; label: string; stopped: string; rest: string; n: (v: number) => string; every?: number }) {
  const ticks = axisTicks(Math.max(0, ...bars.map((b) => b.n)));
  const top = ticks[ticks.length - 1], step = every ?? Math.max(1, Math.ceil(bars.length / 6));
  const pct = (v: number) => `${(v / top) * 100}%`;
  return (
    <figure className="rep-chart" aria-label={label}>
      <figcaption className="rep-legend"><span><i className="k-stop" />{stopped}</span><span><i className="k-rest" />{rest}</span></figcaption>
      <div className="rep-plot" aria-hidden="true">
        {ticks.map((v) => <span key={v} className="rep-tick" style={{ bottom: pct(v) }}><span>{n(v)}</span></span>)}
        <div className={`rep-cols${bars.length > 45 ? ' tight' : ''}`}>
          {bars.map((b, i) => (
            <span key={b.key} className="rep-col" title={`${b.label}: ${n(b.n)} · ${stopped}: ${n(b.stopped)}`}>
              {b.n > b.stopped ? <i className="k-rest" style={{ height: pct(b.n - b.stopped) }} /> : null}
              {b.stopped ? <i className="k-stop" style={{ height: pct(b.stopped) }} /> : null}
              {i % step === 0 ? <span className="rep-x">{b.label}</span> : null}
            </span>
          ))}
        </div>
      </div>
    </figure>
  );
}

/** a ranking: name, number and a bar below them */
export function BarList({ rows, n }: { rows: { key: string; label: ReactNode; n: number }[]; n: (v: number) => string }) {
  const most = Math.max(1, ...rows.map((r) => r.n));
  return (
    <ul className="rep-bars">
      {rows.map((r) => (
        <li key={r.key}>
          <span className="rep-name">{r.label}</span><span className="rep-n">{n(r.n)}</span>
          <span className="rep-track" aria-hidden="true"><i className="k-stop" style={{ width: `${Math.max(0.5, (r.n / most) * 100)}%` }} /></span>
        </li>
      ))}
    </ul>
  );
}
