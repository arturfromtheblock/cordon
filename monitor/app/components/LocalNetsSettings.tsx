'use client';
// Settings › System › Local networks: one table (network, name, LAN or VPN). Until it is saved it shows what counts
// without it. Changes stay in the browser until "Save", which asks for the password (area "system") and applies at once.
import { useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { T } from '@/lib/i18n';
import { checkLocalNets, insideNet, isPublicNet, MAX_LOCAL_NETS, missing, NET_NAME_MAX, nameOk, netProblem, toNet, type LocalNetsView, type NetKind, type NetProblem } from '@/lib/local-nets';
import { NavIcon } from './NavIcon';
import { Seg } from './Seg';
import { StepUpButton, send } from './StepUp';

interface Row { id: number; net: string; name: string; kind: NetKind }
const problemText = (p: NetProblem, t: T['t']) => (p === 'name' ? t('nets.err.name', { n: NET_NAME_MAX }) : p === 'count' ? t('nets.err.count', { n: MAX_LOCAL_NETS }) : t(`nets.err.${p}`));

export function LocalNetsSettings({ v, error }: { v: LocalNetsView | null; error: string | null }) {
  const { t } = useT();
  const uid = useId();
  const router = useRouter();
  const next = useRef(0);
  const fresh = (): Row[] => (v?.rows ?? []).map((r) => ({ id: next.current++, net: r.net, name: r.name, kind: r.kind }));
  const [rows, setRows] = useState<Row[]>(fresh);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  // a new list from the server (saved, reset, somebody else's change) replaces the draft; the message stays
  const sig = JSON.stringify([v?.saved, v?.damaged, v?.rows]);
  const [seen, setSeen] = useState(sig);
  if (sig !== seen) { setSeen(sig); setRows(fresh()); }

  const head = (state: string | null) => (
    <div className="card-head"><h3 id={`${uid}-h`}>{t('nets.title')}</h3><span className="faint small">{state}</span></div>
  );
  if (!v) return <section className="card" id="local-networks" aria-labelledby={`${uid}-h`}>{head(null)}<p className="note bad" role="status">{t('nets.unavailable', { error: error ?? '' })}</p></section>;

  const list = rows.filter((r) => r.net.trim() || r.name.trim());
  const plain = list.map(({ net, name, kind }) => ({ net: net.trim(), name: name.trim(), kind }));
  const problems = new Map<number, NetProblem>();
  for (const r of list) { const p = netProblem(r.net) ?? (nameOk(r.name.trim()) ? null : 'name' as const); if (p) problems.set(r.id, p); }
  const last = new Map(list.flatMap((r) => { const n = toNet(r.net); return n ? [[n.text, r.id] as const] : []; }));
  const over = last.size > MAX_LOCAL_NETS;
  const changed = JSON.stringify(plain) !== JSON.stringify(v.rows.map(({ net, name, kind }) => ({ net, name, kind })));
  const canSave = !problems.size && !over && (changed || v.damaged || (!v.saved && v.rows.some((r) => r.labelOnly)));
  const miss = problems.size ? { me: false, lan: false } : missing(plain, v.me, v.lan);
  const warnings = (canSave || v.saved) && (miss.me || miss.lan) ? (
    <>
      {miss.me ? <span>{t('nets.missMe', { ip: v.me ?? '' })}</span> : null}
      {miss.lan ? <span>{t('nets.missLan', { net: v.lan ?? '' })}</span> : null}
    </>
  ) : null;

  const edit = (id: number, x: Partial<Row>) => { setRows((o) => o.map((r) => (r.id === id ? { ...r, ...x } : r))); setMsg(null); };
  const add = () => {
    const id = next.current++;
    setRows((o) => [...o, { id, net: '', name: '', kind: v?.hosted ? 'vpn' : 'lan' }]); setMsg(null);
    requestAnimationFrame(() => document.getElementById(`${uid}-${id}`)?.focus());
  };
  const post = async (body: Record<string, unknown>, done: string, after?: () => void) => {
    const r = await send('/api/system', 'POST', { action: 'localNets', ...body });
    if (!r.ok) return r.error;
    after?.();
    setMsg({ ok: true, text: done });
    router.refresh();
    return null;
  };

  // as the server stores it (host bits cleared, no network twice): the same list again brings no new one from there
  const tidy = () => setRows(checkLocalNets(plain).map((r) => ({ id: next.current++, net: r.net, name: r.name, kind: r.kind })));

  // a LAN with public addresses of its own needs no warning
  const lan = v.lan ? toNet(v.lan) : null;
  const hint = (r: Row) => {
    const id = `${uid}-${r.id}-n`;
    const p = problems.get(r.id);
    if (p) return <span id={id} className="error small" role="status">{problemText(p, t)}</span>;
    const n = toNet(r.net);
    if (!n) return null;
    if (last.get(n.text) !== r.id) return <span id={id} className="small faint">{t('nets.twice')}</span>;
    if (isPublicNet(n) && !(lan && insideNet(n, lan))) return <span id={id} className="small nets-warn">{t('nets.public')}</span>;
    if (!v.saved && r.kind === 'vpn' && v.rows.some((x) => x.labelOnly && x.net === n.text)) return <span id={id} className="small nets-warn">{t('nets.labelOnly')}</span>;
    return null;
  };
  return (
    <section className="card" id="local-networks" aria-labelledby={`${uid}-h`}>
      {head(`${v.saved ? '' : `${t('nets.default')} · `}${t('sys.certsLive')}`)}
      <p className="muted small">{t('nets.lead')}{v.hosted ? ` ${t('nets.lead.hosted')}` : ''}</p>
      {v.damaged ? <p className="note bad" role="status">{t(v.hosted ? 'nets.damaged.hosted' : 'nets.damaged')}</p> : null}
      {rows.length ? (
        <table className="t stack nets-t">
          <thead><tr><th>{t('nets.net')}</th><th>{t('nets.name')}</th><th>{t('nets.kind')}</th><th><span className="sr-only">{t('ui.remove')}</span></th></tr></thead>
          <tbody>
            {rows.map((r, i) => {
              const h = hint(r);
              return (
                <tr key={r.id}>
                  <td className="nets-net">
                    <input id={`${uid}-${r.id}`} className="input sm mono" value={r.net} maxLength={50} placeholder={v.hosted ? '10.8.0.0/24' : '192.168.1.0/24'} aria-label={`${t('nets.net')} ${i + 1}`}
                      aria-invalid={problems.has(r.id) && problems.get(r.id) !== 'name' ? true : undefined} aria-describedby={h ? `${uid}-${r.id}-n` : undefined}
                      autoComplete="off" autoCapitalize="off" spellCheck={false} onChange={(e) => edit(r.id, { net: e.target.value })} />
                    {h}
                  </td>
                  <td className="nets-name">
                    <input className="input sm" value={r.name} maxLength={NET_NAME_MAX} placeholder={t('nets.nameHint')} aria-label={`${t('nets.name')} ${i + 1}`}
                      autoComplete="off" onChange={(e) => edit(r.id, { name: e.target.value })} />
                  </td>
                  <td className="nets-kind">
                    <Seg size="sm" label={`${t('nets.kind')} ${i + 1}`} items={(['lan', 'vpn'] as const).map((k) => ({ key: k, label: t(`nets.kind.${k}`), current: r.kind === k, onClick: () => edit(r.id, { kind: k }) }))} />
                  </td>
                  <td className="right act">
                    <button type="button" className="btn icon ghost sm" aria-label={t('nets.remove', { n: i + 1 })} onClick={() => { setRows((o) => o.filter((x) => x.id !== r.id)); setMsg(null); }}><NavIcon name="x" size={16} /></button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : <p className="empty">{t('nets.empty')}</p>}
      {rows.length < MAX_LOCAL_NETS ? <div><button type="button" className="btn sm" onClick={add}>{t('nets.add')}</button></div> : null}
      {over ? <p className="error" role="alert">{problemText('count', t)}</p> : null}
      {v.leftOut.length ? <p className="note" role="status">{t('nets.leftOut', { nets: v.leftOut.join(', ') })}</p> : null}
      {v.rest.length ? <p className="note" role="status">{t('nets.rest', { list: v.rest.join(', ') })}</p> : null}
      {warnings ? <div className="note nets-miss" role="status">{warnings}</div> : null}
      <p className="card-foot">{t('nets.foot')}</p>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!canSave} title={t('nets.saveTitle')}
          description={<>{t('nets.saveDesc')}{warnings ? <span className="nets-miss nets-miss-d">{warnings}</span> : null}</>} confirmLabel={t('ui.save')}
          variant={miss.me || miss.lan ? 'danger' : 'normal'} onConfirm={(password) => post({ nets: plain, password }, t('nets.saved'), tidy)} />
        {changed ? <button type="button" className="btn" onClick={() => { setRows(fresh()); setMsg(null); }}>{t('ui.discard')}</button> : null}
        {v.saved ? <StepUpButton area="system" label={t('nets.reset')} buttonClass="btn" title={t('nets.resetTitle')} description={t(v.hosted ? 'nets.resetDesc.hosted' : 'nets.resetDesc')}
          confirmLabel={t('nets.reset')} onConfirm={(password) => post({ reset: true, password }, t('nets.resetDone'))} /> : null}
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : null}
      </div>
    </section>
  );
}
