// Active bans: the block lists nginx reads (source of truth), enriched from the Fail2Ban database
import path from 'node:path';
import { CORDON_BLOCKLIST, FILES } from './paths';
import { all } from './db';
import { readRegularFileSync } from './safe-file';
import { readF2bBans } from './f2b-db';
import { country } from './geo';
import { readPolicy, stageOf } from './policy';

export type BanKind = 'temporary' | 'permanent' | 'manual';
export interface ActiveBan {
  ip: string; cc: string | null; kind: BanKind; jail: string | null; since: number | null; until: number | null;
  bantime: number | null; bancount: number | null;
  /** 0, 1, 2 = 1st, 2nd, 3rd+ stage · 3 = permanent · null = temporary, length unknown */
  stage: number | null;
}

function readList(file: string): string[] {
  try {
    // the folder is writable by Fail2Ban: no links, no FIFOs (see lib/safe-file.ts)
    return readRegularFileSync(path.join(CORDON_BLOCKLIST, file), 64 * 1024 * 1024).split('\n')
      .map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
      .map((l) => l.replace(/\s+1;\s*$/, '')).filter(Boolean);
  } catch { return []; }
}

const f2bInfo = () => readF2bBans(FILES.f2bDb);

export function activeBans(): ActiveBan[] {
  const { policy } = readPolicy();
  const info = f2bInfo();
  const lastBan = new Map<string, { jail: string; ts: number }>();
  for (const r of all<{ ip: string; jail: string; ts: number }>(
    "SELECT ip, jail, MAX(ts) AS ts FROM f2b_events WHERE action IN ('ban','restore') GROUP BY ip")) lastBan.set(r.ip, r);

  const out: ActiveBan[] = [];
  const seen = new Set<string>();
  const add = (ip: string, kind: BanKind) => {
    if (seen.has(ip)) return;
    seen.add(ip);
    const b = info.get(ip);
    const lb = lastBan.get(ip);
    const since = b ? b.timeofban * 1000 : lb?.ts ?? null;
    const bantime = kind === 'temporary' ? (b && b.bantime >= 0 ? b.bantime : null) : -1;
    out.push({
      ip, cc: country(ip), kind,
      jail: kind === 'manual' ? null : b?.name ?? lb?.jail ?? null,
      since, bantime, bancount: b?.bancount ?? null,
      until: kind === 'temporary' && since !== null && bantime !== null ? since + bantime * 1000 : null,
      stage: kind === 'temporary' ? stageOf(bantime, policy) : 3,
    });
  };
  // the strongest ban wins when an address is in several lists (e.g. Fail2Ban banned it for a while and it was then
  // banned by hand) – otherwise the page keeps showing "Banned for now" and offers "Ban permanently" again
  for (const ip of readList('manual.conf')) add(ip, 'manual');
  for (const ip of readList('fail2ban-permanent.conf')) add(ip, 'permanent');
  for (const ip of readList('fail2ban.conf')) add(ip, 'temporary');
  return out.sort((a, b) => (b.since ?? 0) - (a.since ?? 0));
}
