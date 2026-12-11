'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { T } from '@/lib/i18n';
import type { PresetId } from '@/lib/threat';

interface L { id: number; name: string; url: string; interval_h: number; enabled: number; last_ok: string | null; last_error: string | null; entries: number; skipped: number; next: string | null }
interface Preset { id: PresetId; name: string; url: string; interval_h: number }
const label = (t: T['t'], h: number) => (h < 24 ? t('tla.everyHours', { n: h }) : h === 24 ? t('tla.daily') : h === 168 ? t('tla.weekly') : t('tla.everyDays', { n: h / 24 }));

async function call(t: T['t'], body: unknown): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch('/api/threat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok && data.ok !== false, error: data.error || (res.ok ? undefined : t('ui.errorStatus', { status: res.status })) };
}

/** pager: the paging bar under the table (a server part, components/Pager.tsx) */
export function ThreatLists({ lists, intervals, canEdit, pager }: { lists: L[]; intervals: number[]; canEdit: boolean; pager?: React.ReactNode }) {
  const router = useRouter();
  const { t, f } = useT();
  const [busy, setBusy] = useState<number | 'all' | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  async function act(id: number | 'all', body: Record<string, unknown>, done: string) {
    setBusy(id); setMsg(null);
    const r = await call(t, body);
    setBusy(null);
    setMsg(r.ok ? { ok: true, text: done } : { ok: false, text: r.error ?? t('ui.failed') });
    router.refresh();
  }
  return (
    <section className="card">
      <div className="card-head">
        <h2>{t('pg.threat.lists')}</h2>
        {lists.length && canEdit ? <button type="button" className="btn" disabled={busy !== null} onClick={() => act('all', { action: 'refresh' }, t('tla.allUpdated'))}>{busy === 'all' ? t('tla.updating') : t('tla.updateAll')}</button> : null}
      </div>
      {lists.length === 0 ? <p className="empty">{canEdit ? t('tla.emptyEdit') : t('tla.empty')}</p> : (
        <table className="t stack">
          <thead><tr><th>{t('tla.colList')}</th><th>{t('bview.status')}</th><th className="right">{t('pg.allow.entries')}</th><th>{t('tla.colUpdate')}</th>{canEdit ? <th /> : null}</tr></thead>
          <tbody>
            {lists.map((l) => (
              <tr key={l.id} style={{ opacity: l.enabled ? 1 : 0.55 }}>
                <td className="full" style={{ maxWidth: 420 }}>
                  <span>{l.name}</span>
                  <span className="sub ellipsis" title={l.url}>{l.url}</span>
                </td>
                <td>
                  {!l.enabled ? <span className="badge neutral">{t('overview.off')}</span>
                    : l.last_error ? <span className="badge ban" title={l.last_error}>{t('pg.control.failed')}</span>
                      : l.last_ok ? <span className="badge ok">{t('pg.control.active')}</span> : <span className="badge info">{t('tla.waiting')}</span>}
                  <span className="sub" title={l.last_error ?? undefined}>{l.last_error ? l.last_error.slice(0, 60) : l.last_ok ? t('tla.updated', { when: l.last_ok }) : t('tla.notLoaded')}</span>
                </td>
                <td className="right">{f.n(l.entries)}{l.skipped ? <span className="sub">{t('tla.skipped', { n: f.n(l.skipped) })}</span> : null}</td>
                <td>
                  {canEdit ? <select className="input sm" aria-label={t('tla.intervalAria', { name: l.name })} value={l.interval_h} disabled={busy !== null} style={{ width: 140 }}
                    onChange={(e) => act(l.id, { action: 'update', id: l.id, interval_h: Number(e.target.value) }, t('tla.intervalSet', { name: l.name, interval: label(t, Number(e.target.value)) }))}>
                    {intervals.map((h) => <option key={h} value={h}>{label(t, h)}</option>)}
                  </select> : <span>{label(t, l.interval_h)}</span>}
                  {l.enabled && l.next ? <span className="sub">{t('tla.next', { when: l.next })}</span> : null}
                </td>
                {canEdit ? <td className="right act">
                  <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                    <button type="button" className="btn" disabled={busy !== null || !l.enabled} onClick={() => act(l.id, { action: 'refresh', id: l.id }, t('tla.nameUpdated', { name: l.name }))}>{busy === l.id ? '…' : t('tla.colUpdate')}</button>
                    <button type="button" className="btn" disabled={busy !== null} onClick={() => act(l.id, { action: 'update', id: l.id, enabled: !l.enabled }, l.enabled ? t('tla.switchedOff', { name: l.name }) : t('tla.switchedOn', { name: l.name }))}>{l.enabled ? t('refresh.pause') : t('refresh.resume')}</button>
                    <button type="button" className="btn danger" disabled={busy !== null}
                      onClick={() => { if (window.confirm(t('tla.removeConfirm', { name: l.name }))) void act(l.id, { action: 'remove', id: l.id }, t('ui.nameRemoved', { name: l.name })); }}>{t('ui.remove')}</button>
                  </div>
                </td> : null}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pager}
      {msg ? <p className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</p> : null}
    </section>
  );
}

export function AddThreatList({ presets, existing, intervals }: { presets: Preset[]; existing: string[]; intervals: number[] }) {
  const router = useRouter();
  const { t } = useT();
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [interval, setIntervalH] = useState(24);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setMsg(null);
    const r = await call(t, { action: 'add', name, url, interval_h: interval });
    setBusy(false);
    if (!r.ok) { setMsg({ ok: false, text: r.error ?? t('ui.failed') }); router.refresh(); return; }
    setMsg({ ok: true, text: t('tla.added', { name }) }); setName(''); setUrl('');
    router.refresh();
  }
  const free = presets.filter((p) => !existing.includes(p.url));
  return (
    <section className="card" style={{ flex: '3 1 520px' }}>
      <h2>{t('tla.addTitle')}</h2>
      <form className="toolbar" onSubmit={add}>
        <div className="field" style={{ flex: '1 1 160px' }}><label htmlFor="tl-name">{t('ui.name')}</label>
          <input id="tl-name" className="input" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="field" style={{ flex: '3 1 300px' }}><label htmlFor="tl-url">{t('tla.url')}</label>
          <input id="tl-url" className="input" type="url" required placeholder="https://raw.githubusercontent.com/…/list.txt" value={url} onChange={(e) => setUrl(e.target.value)} /></div>
        <div className="field" style={{ flex: '0 1 150px' }}><label htmlFor="tl-int">{t('tla.colUpdate')}</label>
          <select id="tl-int" className="input" value={interval} onChange={(e) => setIntervalH(Number(e.target.value))}>
            {intervals.map((h) => <option key={h} value={h}>{label(t, h)}</option>)}
          </select></div>
        <button type="submit" className="btn primary lg" disabled={busy}>{busy ? t('tla.loading') : t('tla.addLoad')}</button>
      </form>
      {msg ? <p className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</p> : null}
      {free.length ? (
        <>
          <h3 style={{ margin: '6px 0 0', fontSize: 15, fontWeight: 600 }}>{t('tla.suggestions')}</h3>
          <div className="list">
            {free.map((p) => (
              <div key={p.url} className="li" style={{ gap: 14 }}>
                <span style={{ display: 'flex', flexDirection: 'column', gap: 2, flex: '1 1 auto', minWidth: 0 }}>
                  <span>{p.name} <span className="faint small">· {label(t, p.interval_h)}</span></span>
                  <span className="small faint">{t(`tla.preset.${p.id}`)}</span>
                </span>
                <button type="button" className="btn" onClick={() => { setName(p.name); setUrl(p.url); setIntervalH(p.interval_h); document.getElementById('tl-name')?.focus(); }}>{t('tla.use')}</button>
              </div>
            ))}
          </div>
        </>
      ) : null}
      <p className="card-foot">{t('tla.format')}</p>
    </section>
  );
}

export function ThreatExceptions({ initial, canEdit }: { initial: string; canEdit: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [text, setText] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  return (
    <section className="card" style={{ flex: '2 1 340px' }}>
      <h2>{t('tla.neverTitle')}</h2>
      <p className="muted" style={{ lineHeight: 1.5 }}>{t('tla.neverText')}</p>
      <textarea className="input" aria-label={t('tla.neverAria')} readOnly={!canEdit} value={text} onChange={(e) => setText(e.target.value)} rows={8}
        placeholder={t('tla.neverPlaceholder')} style={{ height: 'auto', minHeight: 180, padding: 12, resize: 'vertical', flex: '1 1 auto' }} />
      {canEdit ? <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <button type="button" className="btn primary" disabled={busy || text === initial} onClick={async () => {
          setBusy(true); setMsg(null);
          const r = await call(t, { action: 'exceptions', text });
          setBusy(false); setMsg(r.ok ? { ok: true, text: t('tla.exceptionsSaved') } : { ok: false, text: r.error ?? t('ui.failed') });
          router.refresh();
        }}>{busy ? t('ui.saving') : t('tla.saveExceptions')}</button>
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : null}
      </div> : <p className="note">{t('pg.noRole')}</p>}
    </section>
  );
}
