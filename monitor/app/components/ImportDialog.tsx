'use client';
// Import of a settings file in a dialog: choose the file → choose the areas → result. Choosing a file only checks it. The
// areas are imported one after the other, each on its own request: the dialog shows how far it is and a long import never
// runs into a time limit. An encrypted file asks for its password first; it is opened on the server only, which gets file and
// password again with every area. Passwords stay in this dialog's state. Logic: lib/transfer-run.ts.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { ImportResult, SectionView } from '@/lib/transfer-run';
import { FILE_KIND, FILE_MAX, isObj, type Obj } from '@/lib/transfer';
import { BigDialog } from './BigDialog';
import { NavIcon } from './NavIcon';
import { send, StepUpButton } from './StepUp';

type Check = { name: string; when: string; body: (id: string) => Obj; sections: SectionView[]; unknown: string[] };
/** the date in the file, in the usual order of the language */
function day(iso: string, locale: string): string {
  const [y, m, d] = iso.slice(0, 10).split('-');
  return locale === 'de' && d ? `${d}.${m}.${y}` : iso.slice(0, 10);
}
type Done = { results: ImportResult[]; stopped: string | null };

function Row({ s, picked, locked, onPick }: { s: SectionView; picked: boolean; locked: boolean; onPick: () => void }) {
  const { t } = useT();
  const id = useId();
  const [open, setOpen] = useState(false);
  const can = s.total > 0 && !s.error;
  const sum = [s.added ? t('tr.sum.new', { n: s.added }) : '', s.total > s.added ? t('tr.sum.changed', { n: s.total - s.added }) : '', s.skipped.length ? t('tr.sum.out', { n: s.skipped.length }) : ''].filter(Boolean).join(' · ');
  return (
    <li>
      <div className="tr-row">
        <label className={can ? undefined : 'off'} htmlFor={`${id}-c`}>
          <input id={`${id}-c`} type="checkbox" checked={can && picked} disabled={!can || locked} onChange={onPick} />
          <span>{s.label}</span>
        </label>
        <span className="tr-sum">{s.error ? <span className="badge bad">{t('tr.error')}</span> : sum}</span>
        <button type="button" className="btn sm ghost" aria-label={t('tr.details', { name: s.label })} aria-expanded={open} aria-controls={`${id}-d`} onClick={() => setOpen((o) => !o)}><NavIcon name="chevron" size={16} /></button>
      </div>
      <div id={`${id}-d`} hidden={!open}>{open ? (
        <div className="tr-more small">
          {s.error ? <p className="error">{s.error}</p> : null}
          {s.changes.length ? (
            <ul className="tr-list">
              {s.changes.map((c, i) => <li key={i}><span className={`badge ${c.op === 'add' ? 'ok' : 'neutral'}`}>{t(c.op === 'add' ? 'tr.new' : 'tr.changed')}</span> {c.name}{c.detail ? <span className="muted"> {c.detail}</span> : null}</li>)}
              {s.total > s.changes.length ? <li className="muted">{t('tr.more', { n: s.total - s.changes.length })}</li> : null}
            </ul>
          ) : null}
          {s.skipped.length ? <div><b>{t('tr.out')}</b><ul className="tr-list">{s.skipped.map((x, i) => <li key={i}>{x.name} <span className="muted">{x.reason}</span></li>)}</ul></div> : null}
          {s.unknown.length ? <p className="muted tr-wrap">{t('tr.unknown', { names: s.unknown.join(', ') })}</p> : null}
          {s.then && s.total ? <p className="muted">{s.then}</p> : null}
        </div>
      ) : null}</div>
    </li>
  );
}

export function ImportDialog({ onClose }: { onClose: () => void }) {
  const { t, locale } = useT();
  const router = useRouter();
  const uid = useId();
  const [over, setOver] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [check, setCheck] = useState<Check | null>(null);
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [run, setRun] = useState<{ name: string; i: number; n: number } | null>(null);
  const [done, setDone] = useState<Done | null>(null);
  /** an encrypted file that waits for its password */
  const [sealed, setSealed] = useState<{ name: string; file: Obj } | null>(null);
  const [filePw, setFilePw] = useState('');

  async function choose(f: File | undefined) {
    if (!f || checking) return;
    setError(null);
    if (f.size > FILE_MAX) { setError(t('tr.tooBig')); return; }
    let file: unknown;
    try { file = JSON.parse(await f.text()); } catch { file = null; }
    if (!isObj(file) || file.kind !== FILE_KIND || !(isObj(file.sections) || isObj(file.encrypted))) { setError(t('tr.err.notSettings')); return; }
    if (file.encrypted) { setFilePw(''); setSealed({ name: f.name, file }); return; }
    const sections = file.sections as Obj, left = isObj(file.left) ? file.left : {};
    await look(f.name, { file }, (id) => ({ data: sections[id], left: left[id] }));
  }
  async function look(name: string, sent: Obj, body: Check['body']) {
    setChecking(true); setError(null);
    const r = await send('/api/transfer', 'POST', { action: 'check', ...sent });
    setChecking(false);
    if (!r.ok) { setError(r.error); return; }
    const sections = r.data.sections as SectionView[];
    setCheck({ name, when: day(String(r.data.exported), locale), body, sections, unknown: r.data.unknown as string[] });
    setPicked(new Set(sections.filter((s) => s.total > 0 && !s.own && !s.error).map((s) => s.id)));
  }
  function restart() { setCheck(null); setSealed(null); setFilePw(''); setError(null); }

  /** the password dialog stays open while the first area is refused (wrong password), then the import goes on by itself */
  async function start(password: string) {
    if (!check) return null;
    const todo = check.sections.filter((s) => picked.has(s.id));
    const one = (s: SectionView) => send('/api/transfer', 'POST', { action: 'import', section: s.id, ...check.body(s.id), password });
    const first = await one(todo[0]);
    if (!first.ok) return first.error;
    void (async () => {
      const results = [first.data.result as ImportResult];
      let stopped: string | null = null;
      for (let i = 1; i < todo.length; i++) {
        setRun({ name: todo[i].label, i: i + 1, n: todo.length });
        const r = await one(todo[i]);
        if (!r.ok) { stopped = r.error; break; }
        results.push(r.data.result as ImportResult);
      }
      setRun(null); setDone({ results, stopped });
      router.refresh();
    })();
    return null;
  }

  if (done && check) {
    const bad = done.results.filter((r) => r.error || r.problems.length || r.skipped.length);
    const n = done.results.filter((r) => r.total && !r.error).length;
    const todo = done.results.filter((r) => r.then && r.total && !r.error);
    // areas that were the same already can still lack a password
    const left = [...done.results, ...check.sections.filter((s) => !s.total && !s.error)].flatMap((r) => r.left.map((l) => l.text));
    return (
      <BigDialog title={t(done.stopped ? 'tr.done.stopped' : 'tr.done.title')} done onClose={onClose} footer={<button type="button" className="btn primary lg" onClick={onClose}>{t('tr.done.close')}</button>}>
        {done.stopped ? <p className="note bad" role="alert">{done.stopped}</p> : null}
        <p role="status">{n ? t('tr.done.n', { n }) : t('tr.done.zero')}</p>
        {bad.length ? (
          <div className="tr-group"><h3>{t('tr.done.problems')}</h3>
            <ul className="tr-list small">{bad.flatMap((r) => [...(r.error ? [r.error] : []), ...r.problems, ...r.skipped.map((s) => `${s.name}: ${s.reason}`)].map((x, i) => <li key={r.id + i}><b>{r.label}</b> {x}</li>))}</ul></div>
        ) : null}
        {todo.length ? <div className="tr-group"><h3>{t('tr.done.todo')}</h3><ul className="tr-list small">{todo.map((r) => <li key={r.id}><b>{r.label}</b> {r.then}</li>)}</ul></div> : null}
        {left.length ? <div className="tr-group"><h3>{t('tr.done.left')}</h3><p className="small muted">{t('tr.done.leftHint')}</p><ul className="tr-list small">{left.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
      </BigDialog>
    );
  }
  if (check) {
    const shown = check.sections.filter((s) => s.total || s.error || s.skipped.length || s.unknown.length);
    const quiet = check.sections.filter((s) => !shown.includes(s));
    const general = shown.filter((s) => !s.own), own = shown.filter((s) => s.own);
    const free = general.filter((s) => s.total && !s.error).map((s) => s.id), all = free.every((x) => picked.has(x));
    const can = shown.some((s) => s.total && !s.error);
    const toggle = (id: string) => setPicked((p) => { const n = new Set(p); if (!n.delete(id)) n.add(id); return n; });
    const rows = (l: SectionView[], label: string) => <ul className="tr-rows" aria-label={label}>{l.map((s) => <Row key={s.id} s={s} picked={picked.has(s.id)} locked={run !== null} onPick={() => toggle(s.id)} />)}</ul>;
    const footer = run ? <div className="tr-run small" role="status"><span>{t('tr.running', { name: run.name, i: run.i, n: run.n })}</span><progress aria-label={t('tr.dlg')} value={run.i - 1} max={run.n} /></div>
      : can ? <StepUpButton label={picked.size ? t('tr.import', { n: picked.size }) : t('tr.none')} buttonClass="btn primary lg" disabled={!picked.size}
        title={t('tr.importTitle')} description={t('tr.importDesc')} confirmLabel={t('tr.importConfirm')} onConfirm={start} />
        : <button type="button" className="btn primary lg" onClick={onClose}>{t('tr.done.close')}</button>;
    return (
      <BigDialog title={t('tr.dlg')} locked={run !== null} onClose={onClose} footer={footer}>
        <div className="tr-line small"><span className="muted">{t('tr.from', { file: check.name, when: check.when })}</span>
          <button type="button" className="btn sm ghost" disabled={run !== null} onClick={restart}>{t('tr.other')}</button></div>
        {can ? null : <p className="note">{t('tr.same')}</p>}
        {general.length ? (
          <div className="tr-group">
            <div className="tr-line small"><span className="muted">{t('tr.keep')}</span>
              {free.length > 1 ? <button type="button" className="btn sm ghost" disabled={run !== null} onClick={() => setPicked((p) => new Set(all ? [...p].filter((x) => !free.includes(x)) : [...p, ...free]))}>{t(all ? 'tr.noneAll' : 'tr.all')}</button> : null}</div>
            {rows(general, t('tr.dlg'))}
          </div>
        ) : null}
        {own.length ? <div className="tr-group"><h3>{t('tr.own')}</h3><p className="small muted">{t('tr.ownHint')}</p>{rows(own, t('tr.own'))}</div> : null}
        {quiet.length && can ? <p className="small muted">{t('tr.unchanged', { names: quiet.map((s) => s.label).join(', ') })}</p> : null}
        {check.unknown.length ? <p className="small muted tr-wrap">{t('tr.unknown', { names: check.unknown.join(', ') })}</p> : null}
        {can ? null : quiet.some((s) => s.left.length) ? <div className="tr-group"><h3>{t('tr.done.left')}</h3><ul className="tr-list small">{quiet.flatMap((s) => s.left).map((l) => <li key={l.text}>{l.text}</li>)}</ul></div> : null}
      </BigDialog>
    );
  }
  if (sealed) {
    const { name, file } = sealed;
    return (
      <BigDialog title={t('tr.dlg')} onClose={onClose} footer={<>
        <button type="button" className="btn lg" onClick={restart}>{t('tr.other')}</button>
        <button type="submit" form={`${uid}-f`} className="btn primary lg" disabled={checking || !filePw}>{t(checking ? 'tr.checking' : 'tr.unlock')}</button></>}>
        <form id={`${uid}-f`} className="tr-group" onSubmit={(e) => { e.preventDefault(); e.stopPropagation(); if (!checking) void look(name, { file, filePassword: filePw }, () => ({ file, filePassword: filePw })); }}>
          <p>{t('tr.sealed', { file: name })}</p>
          <div className="field">
            <label htmlFor={`${uid}-p`}>{t('tr.exp.pw')}</label>
            <input id={`${uid}-p`} className="input" type="password" autoComplete="off" maxLength={200} autoFocus value={filePw} onChange={(e) => setFilePw(e.target.value)} />
          </div>
          {error ? <p className="error" role="alert">{error}</p> : null}
        </form>
      </BigDialog>
    );
  }
  return (
    <BigDialog title={t('tr.dlg')} onClose={onClose}>
      <label className={`tr-drop${over ? ' over' : ''}`} aria-busy={checking || undefined}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); void choose(e.dataTransfer.files[0]); }}>
        <input type="file" accept=".json,application/json" className="sr-only" disabled={checking}
          onChange={(e) => { const f = e.target.files?.[0]; void choose(f); e.target.value = ''; }} />
        {checking ? <span role="status">{t('tr.checking')}</span> : <><b>{t('tr.drop')}</b><span className="muted small">{t('tr.dropHint')}</span></>}
      </label>
      {error ? <p className="error" role="alert">{error}</p> : null}
    </BigDialog>
  );
}
