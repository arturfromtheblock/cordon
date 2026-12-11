import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { get, run, setSetting } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { KeyedError } from '@/lib/messages';
import { checkExceptions, checkUrl, compileAndApply, INTERVALS, refreshNow, removeListCache } from '@/lib/threat';

const bad = (error: string, status = 400) => Response.json({ error }, { status });

export async function POST(req: Request) {
  const u = await apiUser({ need: 'threat_lists' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = (await req.json().catch(() => ({}))) as Record<string, unknown>;
  const again = await stillAllowed(u, { need: 'threat_lists' });
  if (again instanceof Response) return again;
  const id = Number(b.id);
  const list = Number.isInteger(id) && id > 0 ? get<{ id: number; name: string; url: string }>('SELECT id, name, url FROM threat_lists WHERE id = ?', id) : undefined;
  try {
    switch (b.action) {
      case 'add': {
        const name = typeof b.name === 'string' ? b.name.trim().slice(0, 80) : '';
        const url = checkUrl(typeof b.url === 'string' ? b.url : '').href;
        const interval = Number(b.interval_h);
        if (!name) return bad(t('err.threat.name'));
        if (!INTERVALS.includes(interval)) return bad(t('err.threat.interval'));
        if (get('SELECT id FROM threat_lists WHERE url = ?', url)) return bad(t('err.threat.exists'), 409);
        const r = run('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at) VALUES (?,?,?,1,?)', name, url, interval, Date.now());
        audit(u.email, 'Threat list added', name, url, true);
        const res = await refreshNow(Number(r.lastInsertRowid));
        const failed = res.results.find((x) => !x.ok);
        return Response.json({ ok: !failed && !res.state.error, error: failed ? t('err.threat.addedFailed', { error: failed.error ?? '' }) : res.state.error ?? undefined, ...res });
      }
      case 'update': {
        if (!list) return bad(t('err.threat.notFound'), 404);
        if (b.enabled !== undefined) run('UPDATE threat_lists SET enabled = ? WHERE id = ?', b.enabled ? 1 : 0, list.id);
        if (b.interval_h !== undefined) {
          if (!INTERVALS.includes(Number(b.interval_h))) return bad(t('err.threat.interval'));
          run('UPDATE threat_lists SET interval_h = ? WHERE id = ?', Number(b.interval_h), list.id);
        }
        audit(u.email, b.enabled === undefined ? 'Threat list interval changed' : b.enabled ? 'Threat list enabled' : 'Threat list disabled', list.name, null, true);
        const state = await compileAndApply();
        return Response.json({ ok: !state.error, state, error: state.error ?? undefined });
      }
      case 'remove': {
        if (!list) return bad(t('err.threat.notFound'), 404);
        run('DELETE FROM threat_lists WHERE id = ?', list.id);
        removeListCache(list.id);
        audit(u.email, 'Threat list removed', list.name, list.url, true);
        const state = await compileAndApply();
        return Response.json({ ok: !state.error, state, error: state.error ?? undefined });
      }
      case 'refresh': {
        if (b.id !== undefined && !list) return bad(t('err.threat.notFound'), 404);
        const res = await refreshNow(list?.id);
        audit(u.email, 'Threat lists updated', list?.name ?? 'all', null, !res.state.error, res.state.error);
        const failed = res.results.find((x) => !x.ok);
        return Response.json({ ok: !failed && !res.state.error, error: failed?.error ?? res.state.error ?? undefined, ...res });
      }
      case 'exceptions': {
        const text = checkExceptions(typeof b.text === 'string' ? b.text : '');
        setSetting('threat_exceptions', text);
        audit(u.email, 'Threat list exceptions changed', null, null, true);
        const state = await compileAndApply();
        return Response.json({ ok: !state.error, state, error: state.error ?? undefined });
      }
      default:
        return bad(t('err.api.unknownAction'));
    }
  } catch (e) {
    if (e instanceof KeyedError) return bad(t(e.key, e.vars));
    // lib/threat.ts rejects bad input with a plain Error carrying an English text (as before): 400 with that text.
    // Anything else (database, type errors, errors with a system code) is unexpected: log, answer generically.
    if (e instanceof Error && e.constructor === Error && !('code' in e)) return bad(e.message);
    console.error('[threat] unexpected error:', e instanceof Error ? `${e.name}: ${e.message}` : 'non-error thrown');
    return bad(t('err.api.wrong'), 500);
  }
}
