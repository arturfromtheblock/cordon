import { paginate, pageSlice, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import { activeBans } from '@/lib/bans';
import { banCounts, f2bHistory, f2bHistoryCount, requestCounts } from '@/lib/queries';
import { countryName, flagEmoji } from '@/lib/country';
import { stageTone } from '@/lib/explain';
import { Ip } from '@/components/Ip';
import { Seg } from '@/components/Seg';
import { ConfirmAction } from '@/components/ConfirmAction';
import { BanForm } from '@/components/BanForm';
import { BanPolicyForm } from '@/components/BanPolicyForm';
import { DEFAULT_POLICY, banLevelLabel, fMinutes, jailInfo, readPolicy } from '@/lib/policy';
import { jailHint } from '@/lib/jail-xs';
import { getT } from '@/lib/i18n/server';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { PageTabs } from '@/components/PageTabs';
import { pickTab, tabHref } from '@/lib/tabs';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { MAX_UA_RULES, UA_PARAM, UA_TAB } from '@/lib/ua-limits';
import { uaPrefill } from '@/lib/ua-rules';
import { UA_PRESETS, presetMissing } from '@/lib/ua-presets';
import { uaRuleHits } from '@/lib/ua-preview';
import { readBotState, readUaRules } from '@/lib/ua-rules-run';
import { UaRulesAdmin } from '@/components/UaRulesAdmin';
import { BotCheckCard } from '@/components/BotCheckCard';
import { BP_TAB, MAX_BAN_PATHS } from '@/lib/ban-path-limits';
import { BP_PRESETS, bpPresetMissing } from '@/lib/ban-path-presets';
import { bpRuleHits } from '@/lib/ban-path-preview';
import { readBanPaths } from '@/lib/ban-paths-run';
import { BanPathsAdmin } from '@/components/BanPathsAdmin';
import { DETECT_TAB } from '@/lib/detect-limits';
import { DetectionTab } from '@/components/DetectionTab';
import { PROTECT_TAB } from '@/lib/protect-limits';
import { ProtectTab } from '@/components/ProtectTab';

export const dynamic = 'force-dynamic';
const TABS = ['bans', 'logs', 'rules', UA_TAB, BP_TAB, DETECT_TAB, PROTECT_TAB] as const;

export default async function Bans({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f, locale } = await getT();
  const n = f.n;
  const canBan = me.perms.has('bans');
  const canRules = me.perms.has('ban_rules');
  const canLog = me.perms.has('action_log'); // who changed something is part of the action log
  const sp = firstParams(await searchParams);
  // four main tabs (?tab=logs / ?tab=rules / ?tab=agents); the type filter belongs to the bans tab
  const tab = pickTab(sp.tab, TABS);
  const all = activeBans();
  const filter = sp.type;
  const filtered = filter ? all.filter((b) => b.kind === filter) : all;
  const { rows: bans, page: banPage } = pageSlice(filtered, parsePaging(sp));
  const hits = requestCounts(bans.map((b) => b.ip), Date.now() - 7 * 86400000);
  const histPage = paginate(f2bHistoryCount(), parsePaging(sp, 'h'));
  const hist = f2bHistory(histPage.per, undefined, histPage.offset);
  const day = banCounts(Date.now() - 86400000);
  const pol = readPolicy();
  const st = pol.policy.stages;
  const count = (k: string) => all.filter((b) => b.kind === k).length;
  const tabs: [string, string][] = [['', t('bans.tabAll', { n: all.length })], ['temporary', t('bans.tabTemporary', { n: count('temporary') })], ['permanent', t('bans.tabPermanent', { n: count('permanent') })], ['manual', t('bans.tabManual', { n: count('manual') })]];
  // user-agent rules and the state of the bot check come from the agent – only asked for on their own tab
  const onAgents = tab === UA_TAB;
  const [uaSet, botState] = onAgents ? await Promise.all([readUaRules(agent), readBotState(agent)]) : (['unavailable', 'unknown'] as const);
  const uaHits = uaSet === 'unavailable' ? null : uaRuleHits(db(), uaSet.rules, Date.now());
  const uaPage = pageSlice(uaSet === 'unavailable' ? [] : [...uaSet.rules].reverse(), parsePaging(sp, 'u')); // newest first
  // ban paths: also only on their own tab
  const onPaths = tab === BP_TAB;
  const bpSet = onPaths ? await readBanPaths(agent) : 'unavailable';
  // newest first: what was just added is on the first page
  const bpPage = pageSlice(bpSet === 'unavailable' ? [] : [...bpSet.rules].reverse(), parsePaging(sp, 'b'));
  const bpHits = bpSet === 'unavailable' ? null : bpRuleHits(db(), bpSet.rules, Date.now());
  const stagesLine = `${t('bans.stages', { a: fMinutes(st[0], t), b: fMinutes(st[1], t), c: fMinutes(st[2], t) })}${pol.policy.recidive.enabled ? ` ${t('bans.recidive', { count: pol.policy.recidive.count, days: pol.policy.recidive.days })}` : ''}`;
  return (
    <>
      <div className="page-head">
        <div><h1>{t('bans.title')}</h1><p className="lead">{t(canBan ? 'bans.leadManual' : 'bans.lead')}</p></div>
        {tab === 'bans' ? <Seg label={t('bans.type')} items={tabs.map(([k, l]) => ({ key: k || 'all', label: l, href: k ? `?type=${k}` : '?', current: (filter ?? '') === k }))} /> : null}
      </div>

      <PageTabs label={t('bans.tabs')} items={[
        { key: 'bans', label: t('nav.bans'), count: n(all.length), href: tabHref(sp, 'bans', 'bans'), current: tab === 'bans' },
        { key: 'logs', label: t('bans.logs'), count: n(histPage.total), href: tabHref(sp, 'logs', 'bans'), current: tab === 'logs' },
        { key: 'rules', label: t('bans.rules'), href: tabHref(sp, 'rules', 'bans'), current: tab === 'rules' },
        { key: UA_TAB, label: t('uar.tab'), href: tabHref(sp, UA_TAB, 'bans'), current: onAgents },
        { key: BP_TAB, label: t('bp.tab'), href: tabHref(sp, BP_TAB, 'bans'), current: onPaths },
        { key: DETECT_TAB, label: t('dt.tab'), href: tabHref(sp, DETECT_TAB, 'bans'), current: tab === DETECT_TAB },
        { key: PROTECT_TAB, label: t('prot.tab'), href: tabHref(sp, PROTECT_TAB, 'bans'), current: tab === PROTECT_TAB },
      ]} />

      {tab === 'bans' ? (
        <>
          <div className="row">
            <section className="card" style={{ flex: '3 1 520px' }}>
              <h2>{t('bans.now')}</h2>
              <div className="figs">
                <div className="fig"><span className="v">{n(all.length)}</span><span className="l">{t('bans.figBanned')}</span></div>
                <div className="fig"><span className="v c-warn">{n(count('temporary'))}</span><span className="l">{t('policy.levelTemporary')}</span></div>
                <div className="fig"><span className="v" style={{ color: 'var(--ban-text)' }}>{n(count('permanent') + count('manual'))}</span><span className="l">{t('policy.levelPermanent')}</span></div>
                <div className="fig"><span className="v">{n(day.bans)}</span><span className="l">{t('bans.figToday')}</span></div>
              </div>
              <p className="card-foot">{stagesLine} {canRules ? <a href="?tab=rules">{t('bans.change')}</a> : null}</p>
            </section>
            {canBan ? (
              <section className="card" style={{ flex: '2 1 380px' }}>
                <h2>{t('bans.manualTitle')}</h2>
                <BanForm />
                <p className="card-foot">{t('bans.manualFoot')}</p>
              </section>
            ) : null}
          </div>

          <section className="card">
            {bans.length === 0 ? <p className="empty">{t('bans.empty')}</p> : (
              <div className="scroll-x">
                <table className="t stack" style={{ minWidth: 820 }}>
                  <thead><tr><th>{t('bview.ipAddress')}</th><th>{t('bview.country')}</th><th>{t('bans.reason')}</th><th>{t('bans.stage')}</th><th>{t('bans.since')}</th><th>{t('bans.ends')}</th><th className="right">{t('bans.requestsWeek')}</th>{canBan ? <th /> : null}</tr></thead>
                  <tbody>
                    {bans.map((b) => (
                      <tr key={b.ip}>
                        <td><Ip ip={b.ip} /></td>
                        <td className="muted nowrap"><span aria-hidden="true" style={{ marginRight: 6 }}>{flagEmoji(b.cc)}</span>{countryName(b.cc, locale)}</td>
                        <td className="muted">{b.jail ?? (b.kind === 'manual' ? t('bans.manualReason') : '–')}{jailHint(b.jail) ? <span className="faint small" style={{ display: 'block' }}>{t(jailHint(b.jail)!)}</span> : null}</td>
                        <td><span className={`badge ${stageTone(b.stage)}`}>{banLevelLabel(b.bantime, b.kind, t)}</span>{b.bancount && b.bancount > 1 ? <span className="faint small"> {t('bans.banCount', { n: b.bancount })}</span> : null}</td>
                        <td className="muted nowrap m-hide">{b.since ? f.when(b.since) : '–'}</td>
                        <td className="muted nowrap m-hide">{b.kind === 'temporary' ? f.until(b.until) : '—'}</td>
                        <td className="muted right m-hide">{n(hits.get(b.ip) ?? 0)}</td>
                        {canBan ? (
                          <td className="right act">
                            <ConfirmAction label={t('bans.unban')} buttonClass="btn xs" title={t('bans.unbanTitle', { ip: b.ip })}
                              description={t('bans.unbanDesc')}
                              payload={{ action: 'unban', ip: b.ip }} confirmLabel={t('bans.unban')} noPassword askReason />
                          </td>
                        ) : null}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pager page={banPage} sp={sp} label={t('nav.bans')} />
          </section>

        </>
      ) : null}

      {tab === 'logs' ? (
        <>
          <section className="card">
            {hist.length === 0 ? <p className="empty">{t('bans.noEntries')}</p> : (
              <table className="t stack">
                <thead><tr><th>{t('bview.time')}</th><th>{t('bans.what')}</th><th>{t('bview.ipAddress')}</th><th>Jail</th></tr></thead>
                <tbody>{hist.map((h) => (
                  <tr key={h.id}>
                    <td className="faint nowrap">{f.when(h.ts)}</td>
                    <td><span className={`badge ${h.action === 'unban' ? 'ok' : 'ban'}`}>{h.action === 'unban' ? t('bans.histUnban') : h.action === 'restore' ? t('bans.histRestore') : t('bans.histBan')}</span></td>
                    <td><Ip ip={h.ip} cc={h.cc} /></td>
                    <td className="muted">{h.jail}{jailHint(h.jail) ? <span className="faint small" style={{ display: 'block' }}>{t(jailHint(h.jail)!)}</span> : null}</td>
                  </tr>))}
                </tbody>
              </table>
            )}
            <Pager page={histPage} sp={sp} k="h" label={t('bans.history')} />
          </section>
        </>
      ) : null}

      {tab === 'rules' ? (
        <>
          <div id="rules" className="page-head">
            <div><h2 style={{ fontSize: 20 }}>{t('bans.rulesTitle')}</h2><p className="lead">{t('bans.rulesLead')}</p></div>
          </div>
          {canRules ? (
            <BanPolicyForm initial={pol.policy} defaults={DEFAULT_POLICY} jails={jailInfo(t)} custom={pol.custom}
              savedNote={pol.savedAt ? (pol.by && canLog ? t('bans.changedBy', { when: f.when(Date.parse(pol.savedAt)), by: pol.by }) : t('bans.changed', { when: f.when(Date.parse(pol.savedAt)) })) : null} />
          ) : (
            <section className="card">
              <p className="muted">{stagesLine}</p>
              <p className="note">{t('bans.noRole')}</p>
            </section>
          )}

        </>
      ) : null}

      {onAgents ? (
        <>
          <div className="page-head">
            <div><h2 style={{ fontSize: 20 }}>{t('uar.title')}</h2><p className="lead">{t('uar.lead')}</p></div>
          </div>
          <section className="card" aria-label={t('uar.title')}>
            {uaSet === 'unavailable' || uaHits === null ? <p className="note">{t('uar.unavailable')}</p> : (
              <>
                <UaRulesAdmin blockEmpty={uaSet.blockEmpty} emptyHits={uaSet.blockEmpty ? n(uaHits.empty) : null} canEdit={canRules} max={MAX_UA_RULES} total={uaSet.rules.length}
                  pager={<Pager page={uaPage.page} sp={sp} k="u" label={t('uar.title')} />}
                  prefill={canRules ? uaPrefill(sp[UA_PARAM]) : ''}
                  presets={UA_PRESETS.map((p) => ({ id: p.id, label: t(p.labelKey), warn: p.warn, missing: presetMissing(p, uaSet.rules) }))}
                  rows={uaPage.rows.map((r) => {
                    const at = r.at ? Date.parse(r.at) : NaN;
                    return { text: r.text, action: r.action, note: r.note, hits: n(uaHits.byRule.get(r.text.toLowerCase()) ?? 0),
                      added: [canLog ? r.by : '', Number.isNaN(at) ? '' : f.day(at)].filter(Boolean).join(' · ') || '–' };
                  })} />
                <p className="card-foot">{t('uar.foot')}</p>
                {canRules ? null : <p className="note">{t('bans.noRole')}</p>}
              </>
            )}
          </section>
          <BotCheckCard state={botState} canEdit={canRules} />
        </>
      ) : null}

      {onPaths ? (
        <>
          <div className="page-head">
            <div><h2 style={{ fontSize: 20 }}>{t('bp.title')}</h2><p className="lead">{t('bp.lead')}</p></div>
          </div>
          <section className="card" aria-label={t('bp.title')}>
            {bpSet === 'unavailable' || bpHits === null ? <p className="note">{t('bp.unavailable')}</p> : (
              <>
                <BanPathsAdmin canEdit={canRules} max={MAX_BAN_PATHS} paths={bpSet.rules.map((r) => r.path)}
                  pager={<Pager page={bpPage.page} sp={sp} k="b" label={t('bp.title')} />}
                  presets={BP_PRESETS.map((p) => ({ id: p.id, label: t(p.labelKey), missing: bpPresetMissing(p, bpSet.rules) }))}
                  rows={bpPage.rows.map((r) => {
                    const at = r.at ? Date.parse(r.at) : NaN;
                    return { path: r.path, note: r.note, hits: n(bpHits.byRule.get(r.path.toLowerCase()) ?? 0),
                      added: [canLog ? r.by : '', Number.isNaN(at) ? '' : f.day(at)].filter(Boolean).join(' · ') || '–' };
                  })} />
                {bpHits.partial ? <p className="note">{t('bp.hitsPartial')}</p> : null}
                <p className="card-foot">{t('bp.foot')}</p>
                {canRules ? null : <p className="note">{t('bans.noRole')}</p>}
              </>
            )}
          </section>
        </>
      ) : null}

      {tab === DETECT_TAB ? <DetectionTab canEdit={canRules} canLog={canLog} /> : null}
      {tab === PROTECT_TAB ? <ProtectTab canEdit={canRules} canLog={canLog} /> : null}
    </>
  );
}
