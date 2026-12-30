import { paginate, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import { readMode, serviceStatus, updateStatus, type Mode } from '@/lib/control';
import { IMAGE_NAMES, imageVersionView, newerVersion, sortTags } from '@/lib/updates';
import { parseWafAuto, wafAutoView } from '@/lib/waf-auto';
import { UpdatesCard, type UpdatesView } from '@/components/UpdatesCard';
import { auditCount, auditList } from '@/lib/queries';
import { ConfirmAction } from '@/components/ConfirmAction';
import { MODE_CONFIRM_KEY } from '@/lib/mode-text';
import { getT } from '@/lib/i18n/server';
import type { TKey } from '@/lib/i18n';
import { NGINX, F2B, MONITOR, ROLE_KEY } from '@/lib/containers';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { db } from '@/lib/db';
import { SELF_APP } from '@/lib/vulns';
import { readApps, readKev, readState, vulnCheckOn } from '@/lib/vulns-store';
import { softwareView, type SoftwareView } from '@/lib/vulns-view';
import { SoftwareInfo } from '@/components/SoftwareInfo';

export const dynamic = 'force-dynamic';

const MODES: { key: Mode; dot: string; danger: boolean }[] = [
  { key: 'normal', dot: 'var(--ok)', danger: false },
  { key: 'lockdown', dot: 'var(--warn)', danger: true },
  { key: 'maintenance', dot: 'var(--accent)', danger: true },
  { key: 'off', dot: 'var(--bad)', danger: true },
];
const BANNER: Record<Exclude<Mode, 'normal'>, TKey> = {
  lockdown: 'pg.control.bannerLockdown',
  maintenance: 'pg.control.bannerMaintenance',
  off: 'pg.control.what.off',
};

export default async function Control({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const T = await getT();
  const { t, f } = T;
  // buttons follow the role (the server checks again on every action)
  const canModes = me.perms.has('modes');
  const canServices = me.perms.has('services');
  const status = await serviceStatus(true);
  // updates: admins only (deploy.sh on the host); times are formatted here, the card only shows them
  let updates: UpdatesView | null = null;
  let software: SoftwareView | null = null; // known vulnerabilities in the dashboard's own packages
  if (me.perms.has('admin')) {
    software = softwareView(readApps(db()).find((a) => a.app === SELF_APP), readState(db()), readKev(db())?.at ?? null, T, Date.now(), vulnCheckOn(db()));
    const up = await updateStatus(true);
    const version = process.env.APP_VERSION || 'dev';
    const tags = sortTags(up?.versions?.tags ?? []);
    const what = (k: string, target: string | null) => (k === 'install' ? t('updates.kind.install', { v: target ?? '' }) : k === 'pull' ? t('updates.kind.pull') : k === 'waf-auto' ? t('updates.kind.waf') : t('updates.kind.check'));
    const last = up?.last ?? null;
    const waf = parseWafAuto(up?.waf);
    updates = {
      version, tags, available: newerVersion(version, tags), agentDown: !up,
      checkedText: up?.versions?.checkedAt ? t('updates.checked', { when: f.when(Date.parse(up.versions.checkedAt)) }) : t('updates.never'),
      checkFailed: !!up?.versions?.failedAt,
      unsigned: newerVersion(version, up?.versions?.unsigned ?? []),
      lastText: last ? (last.ok ? t('updates.lastOk', { what: what(last.kind, last.target), when: f.when(Date.parse(last.finishedAt)) })
        : t('updates.lastFailed', { what: what(last.kind, last.target), code: last.exitCode ?? '?', when: f.when(Date.parse(last.finishedAt)) })) : null,
      lastOk: last ? last.ok : null,
      running: !!up?.running,
      runningText: up?.job ? t('updates.jobRunning', { what: what(up.job.kind, up.job.target), when: f.when(Date.parse(up.job.startedAt)) }) : null,
      log: up?.log ?? '',
      waf: waf ? wafAutoView(waf, T) : null,
      autoOff: up?.autoCheck === false && !waf?.enabled,
      images: IMAGE_NAMES.flatMap((k) => {
        const st = up?.versions?.images?.[k];
        if (!st) return [];
        const ver = imageVersionView(st, up?.versions?.imageVersions?.[k]);
        return [{ key: k, label: t(k === 'fail2ban' ? 'updates.image.bans' : `updates.image.${k}`), state: st, version: ver?.text ?? null, rebuild: !!ver?.rebuild }];
      }),
    };
  }
  const mode = readMode();
  // who and why come from the action log, which needs its own permission
  if (!me.perms.has('action_log')) { mode.by = null; mode.reason = null; }
  const sp = firstParams(await searchParams);
  // the action log needs its own permission (lib/permissions.ts): without it nothing is read and the card is left out
  const canLog = me.perms.has('action_log');
  const auditPage = canLog ? paginate(auditCount(), parsePaging(sp)) : null;
  const audit = auditPage ? auditList(auditPage.per, auditPage.offset) : [];
  const down = !!status.error;
  const nginx = status.containers.find((c) => c.name === NGINX);
  if (nginx && !nginx.running) mode.mode = 'off';
  const containers = status.containers.length ? status.containers
    : Object.keys(ROLE_KEY).map((name) => ({ name, exists: false, running: false, status: 'unknown', health: null, startedAt: null, cpu: null, memory: null }));
  const backToNormal = (
    <ConfirmAction label={t('pg.control.backToNormal')} buttonClass="btn primary lg" title={t('pg.control.backTitle')} disabled={down}
      description={t(MODE_CONFIRM_KEY.normal)} payload={{ action: 'mode', mode: 'normal' }} confirmLabel={t('pg.control.switchTo', { mode: t('mode.normal') })} />
  );
  return (
    <>
      <div className="page-head">
        <div><h1>{t('nav.control')}</h1><p className="lead">{canModes || canServices ? t('pg.control.leadEdit') : t('pg.control.leadView')}</p></div>
        {down
          ? <span className="pill off">{t('layout.agentDownTitle')}</span>
          : <span className="pill normal">{t('pg.control.agentUp')}</span>}
      </div>

      {down ? (
        <p className="note bad">{t('pg.control.agentDownNote', { error: status.error ?? '' })}</p>
      ) : null}

      {mode.mode !== 'normal' ? (
        <section className={`banner ${mode.mode}`}>
          <span className="grow">
            <span className="t">{t('pg.control.isOn', { mode: t(`mode.${mode.mode}`) })}</span>
            <span>{t(BANNER[mode.mode])}{mode.since ? ` ${mode.by ? t('pg.control.sinceBy', { when: f.when(Date.parse(mode.since)), by: mode.by }) : t('pg.control.since', { when: f.when(Date.parse(mode.since)) })}` : ''}{mode.reason ? ` ${t('pg.control.reason', { reason: mode.reason })}` : ''}</span>
          </span>
          {canModes ? backToNormal : null}
        </section>
      ) : null}

      <section className="card">
        <div className="card-head">
          <h2>{t('pg.control.modeTitle')}</h2>
          {mode.mode === 'normal' && mode.since ? <span className="small faint">{mode.by ? t('pg.control.normalSinceBy', { when: f.when(Date.parse(mode.since)), by: mode.by }) : t('pg.control.normalSince', { when: f.when(Date.parse(mode.since)) })}</span> : null}
        </div>
        {canModes ? null : <p className="note">{t('pg.noRole')}</p>}
        <div className="modes" role="radiogroup" aria-label={t('pg.control.modeTitle')}>
          {MODES.map((m) => (
            <ConfirmAction key={m.key} as="mode" hold={m.key === 'lockdown' || m.key === 'off'} ariaChecked={mode.mode === m.key} label={t(`mode.${m.key}`)} disabled={(down || !canModes) && mode.mode !== m.key}
              title={t('pg.control.switchTitle', { mode: t(`mode.${m.key}`) })} description={t(MODE_CONFIRM_KEY[m.key])} payload={{ action: 'mode', mode: m.key }}
              confirmLabel={t('pg.control.switchTo', { mode: t(`mode.${m.key}`) })} variant={m.danger ? 'danger' : 'normal'}>
              <span className="name"><span className="dot" style={{ width: 10, height: 10, background: m.dot }} />{t(`mode.${m.key}`)}{mode.mode === m.key ? <span className="now">{t('pg.control.active')}</span> : null}</span>
              <span className="what">{t(`pg.control.what.${m.key}`)}</span>
              <span className="reach">{t(`pg.control.reach.${m.key}`)}</span>
            </ConfirmAction>
          ))}
        </div>
      </section>

      <section className="card">
        <h2>{t('pg.control.services')}</h2>
        {canServices ? null : <p className="note">{t('pg.noRole')}</p>}
        <div className="scroll-x">
          <table className="t stack" style={{ minWidth: 680 }}>
            <thead><tr><th>{t('pg.control.colContainer')}</th><th>{t('bview.status')}</th><th>{t('pg.control.colRunning')}</th><th>{t('pg.control.colLoad')}</th>{canServices ? <th /> : null}</tr></thead>
            <tbody>
              {containers.map((c) => (
                <tr key={c.name}>
                  <td className="full"><span>{c.name}</span><span className="sub">{ROLE_KEY[c.name] ? t(ROLE_KEY[c.name]) : ''}</span></td>
                  <td>
                    {down ? <span className="faint" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}><i className="dot" style={{ background: 'var(--faint)' }} />{t('layout.svcUnknown')}</span>
                      : c.running
                        ? <span className={c.health === 'unhealthy' ? 'c-warn' : 'c-ok'} style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}><i className="dot" style={{ background: c.health === 'unhealthy' ? 'var(--warn)' : 'var(--ok)' }} />{t('layout.svcRunning')}{c.health && c.health !== 'healthy' ? `, ${c.health === 'unhealthy' ? t('layout.svcUnhealthy') : c.health}` : ''}</span>
                        : <span className="c-bad" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}><i className="dot" style={{ background: 'var(--bad)' }} />{c.status === 'exited' ? t('layout.svcStopped') : c.status}</span>}
                  </td>
                  <td className="muted m-hide">{c.running && c.startedAt ? f.duration(Date.parse(c.startedAt)) : '–'}</td>
                  <td className="muted m-hide">{c.running && c.cpu != null ? `${f.n(c.cpu)} % · ${f.bytes(c.memory)}` : '–'}</td>
                  {canServices ? <td className="right act"><div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                    {down ? (
                      <><button type="button" className="btn" disabled>{t('pg.control.restart')}</button><button type="button" className="btn danger" disabled>{t('pg.control.stop')}</button></>
                    ) : c.running ? (
                      <>
                        <ConfirmAction label={t('pg.control.restartDots')} title={t('pg.control.restartTitle', { name: c.name })} description={t('pg.control.restartText')}
                          payload={{ action: 'restart', target: c.name }} confirmLabel={t('pg.control.restart')} />
                        <ConfirmAction label={t('pg.control.stopDots')} buttonClass="btn danger" variant="danger" title={t('pg.control.stopTitle', { name: c.name })}
                          description={c.name === NGINX ? t('pg.control.stopNginx') : c.name === F2B ? t('pg.control.stopBans') : t('pg.control.stopCert')}
                          payload={{ action: 'stop', target: c.name }} confirmLabel={t('pg.control.stop')} />
                      </>
                    ) : (
                      <ConfirmAction label={t('pg.control.startDots')} buttonClass="btn primary" title={t('pg.control.startTitle', { name: c.name })} description={t('pg.control.startText')}
                        payload={{ action: 'start', target: c.name }} confirmLabel={t('pg.control.start')} disabled={!c.exists} />
                    )}
                  </div></td> : null}
                </tr>
              ))}
              {status.self.map((c) => (
                <tr key={c.name}>
                  <td className="full"><span>{c.name}</span><span className="sub">{ROLE_KEY[c.name] ? t(ROLE_KEY[c.name]) : ''}</span></td>
                  <td>
                    {c.running
                      ? <span className={c.health === 'unhealthy' ? 'c-warn' : 'c-ok'} style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}><i className="dot" style={{ background: c.health === 'unhealthy' ? 'var(--warn)' : 'var(--ok)' }} />{t('layout.svcRunning')}{c.health && c.health !== 'healthy' ? `, ${c.health === 'unhealthy' ? t('layout.svcUnhealthy') : c.health}` : ''}</span>
                      : <span className="faint">{c.status}</span>}
                  </td>
                  <td className="muted m-hide">{c.running && c.startedAt ? f.duration(Date.parse(c.startedAt)) : '–'}</td>
                  <td className="muted m-hide">{c.running && c.cpu != null ? `${f.n(c.cpu)} % · ${f.bytes(c.memory)}` : '–'}</td>
                  {canServices ? <td className="right act"><div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                    <ConfirmAction label={t('pg.control.restartDots')} title={t('pg.control.restartTitle', { name: c.name })}
                      description={c.name === MONITOR ? t('pg.control.restartMonitorText') : t('pg.control.restartAgentText')}
                      payload={{ action: 'restart', target: c.name }} confirmLabel={t('pg.control.restart')} reloadWhenBack={c.name === MONITOR} disabled={down} />
                  </div></td> : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {canServices && status.self.length ? <p className="card-foot">{t('pg.control.selfNote')}</p> : null}
        {canServices ? <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, paddingTop: 16, borderTop: '1px solid var(--line)' }}>
          <ConfirmAction label={t('pg.control.testNginx')} title={t('pg.control.testNginx')} description={t('pg.control.testNginxText')}
            payload={{ action: 'nginx-test' }} confirmLabel={t('pg.control.test')} noPassword showOutput disabled={down} />
          <ConfirmAction label={t('pg.control.reloadDots')} title={t('pg.control.reloadTitle')} description={t('pg.control.reloadText')}
            payload={{ action: 'nginx-reload' }} confirmLabel={t('pg.control.reload')} disabled={down} />
          <ConfirmAction label={t('pg.control.certDots')} title={t('pg.control.certTitle')} description={t('pg.control.certText')}
            payload={{ action: 'cert' }} confirmLabel={t('pg.control.check')} showOutput disabled={down} />
        </div> : null}
      </section>

      {updates ? <UpdatesCard v={updates}>{software ? <div className="vl-self"><h3>{t('vuln.selfTitle')}</h3><SoftwareInfo v={software} self /></div> : null}</UpdatesCard> : null}

      {auditPage ? <section className="card">
        <h2>{t('pg.control.logTitle')}</h2>
        {audit.length === 0 ? <p className="empty">{t('pg.control.logEmpty')}</p> : (
          <table className="t stack">
            <thead><tr><th style={{ width: 140 }}>{t('bview.time')}</th><th style={{ width: 260 }}>{t('pg.control.colWho')}</th><th>{t('pg.control.colWhat')}</th></tr></thead>
            <tbody>
              {audit.map((a) => (
                <tr key={a.id}>
                  <td className="faint nowrap">{f.when(a.ts)}</td>
                  <td className="ellipsis" style={{ maxWidth: 220 }}>{a.actor}</td>
                  <td className="any full">
                    {a.ok ? null : <span className="badge ban" style={{ marginRight: 8 }}>{t('pg.control.failed')}</span>}
                    {a.action}{a.target ? <span className="muted"> {a.target}</span> : null}
                    {a.reason ? <span className="muted"> · {a.reason}</span> : null}
                    {a.detail && !a.ok ? <span className="sub">{a.detail.slice(0, 160)}</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <Pager page={auditPage} sp={sp} label={t('pg.control.logTitle')} />
      </section> : null}
    </>
  );
}
