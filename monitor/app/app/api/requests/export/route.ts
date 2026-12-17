// Requests › Export: every row of the request log that the page's filter and range show, as CSV (not just one page).
// Everyone who may open the Requests page (signed in, no permission of its own – the same rows are on the page) may
// export; each export goes into the action log. Read only (GET): no body, nothing changes. Rows are read in chunks of
// short queries (lib/queries requestChunk), so a long download never holds a statement open while the log is written.
import { apiUser } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { getRange, firstParams } from '@/lib/range';
import { requestChunk, requestCount, type RequestRow } from '@/lib/queries';
import { requestFilterFrom } from '@/lib/request-filter';
import { hostKind, normHost, type HostKind } from '@/lib/host-kind';
import { BOM, csvFileName, csvLine, csvTime, sepFor } from '@/lib/csv';
import { getT } from '@/lib/i18n/server';
import type { TKey } from '@/lib/i18n';

const CHUNK = 2000;
const TZ = process.env.TZ || 'Europe/Berlin';
const KIND: Record<HostKind, TKey> = { site: 'rq.kind.site', own: 'rq.kind.own', foreign: 'rq.kind.foreign', none: 'rq.kind.none' };

export async function GET(req: Request) {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  const { t, locale } = await getT();
  const sp = firstParams(Object.fromEntries(new URL(req.url).searchParams));
  const r = getRange(sp.r);
  const { filter, known, own } = requestFilterFrom(sp);
  const knownSet = new Set(known);
  const sep = sepFor(locale);
  const total = requestCount(r, filter);
  // what was exported, without the values of the filter (they can hold addresses): the range, the filter names, the size
  const used = ['ip', 'status', 'q', 'cc', 'only', 'host'].filter((k) => sp[k]).join(' ');
  audit(u.email, 'Requests exported', null, null, true, `${r.key} ${total} rows${used ? ` filter: ${used}` : ''}`);

  const head = csvLine([
    t('rq.csv.time'), t('rq.csv.ip'), t('rq.csv.country'), t('rq.csv.status'), t('rq.csv.host'), t('rq.csv.hostKind'), t('rq.csv.method'),
    t('rq.csv.path'), t('rq.csv.durationMs'), t('rq.csv.bytes'), t('rq.csv.userAgent'), t('rq.csv.allowlist'), t('rq.csv.uaRule'), t('rq.csv.botCheck'),
  ], sep);
  const line = (x: RequestRow) => {
    const kind = hostKind(x.host, knownSet, own);
    return csvLine([
      csvTime(x.ts, TZ), x.ip, x.cc, x.status, kind === 'none' ? '' : normHost(x.host), t(KIND[kind]), x.method,
      x.uri ?? (x.method ? '' : t('rq.noSni')), x.rt === null ? null : Math.round(x.rt * 1000), x.bytes, x.ua, x.allow, x.uar, x.bot,
    ], sep);
  };

  const enc = new TextEncoder();
  let after: { ts: number; id: number } | null = null;
  let started = false;
  let done = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(ctrl) {
      if (!started) { started = true; ctrl.enqueue(enc.encode(BOM + head)); return; }
      if (done) { ctrl.close(); return; }
      let rows: RequestRow[];
      try { rows = requestChunk(r, filter, after, CHUNK); } catch { ctrl.error(new Error('export failed')); return; }
      if (rows.length < CHUNK) done = true;
      if (rows.length) {
        const last = rows[rows.length - 1];
        after = { ts: last.ts, id: last.id };
        ctrl.enqueue(enc.encode(rows.map(line).join('')));
      }
    },
  });
  return new Response(stream, {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${csvFileName('cordon-requests', Date.now(), TZ)}"`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
