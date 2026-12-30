// Country for an IP – DB-IP "IP to Country Lite" (CC BY 4.0, https://db-ip.com), updated monthly.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import net from 'node:net';
import { Reader, type CountryResponse } from 'maxmind';
import { DATA_DIR } from './db';
import { isPrivate } from './ip-private';
import { savedLabel } from './local-nets-file.ts';
import { monitorSettings } from './settings-store';
import { isHosted } from './hosted.ts';
import { isDemo } from './demo-flag.ts';
import { capped } from './capped.ts';
import { demoCountry } from './demo-data.ts';

const FILE = path.join(DATA_DIR, 'geo', 'dbip-country-lite.mmdb');

/** the download is about 4 MB, unpacked twice that: whatever answers there cannot fill the memory */
const MAX_BYTES = 32 * 1024 * 1024;

type G = { __cordonGeo?: Reader<CountryResponse> | null; __cordonGeoCache?: Map<string, string | null> };
const g = globalThis as G;

function load() {
  try {
    if (fs.existsSync(FILE)) g.__cordonGeo = new Reader<CountryResponse>(fs.readFileSync(FILE));
  } catch (e) {
    console.error('[geo] database not readable:', (e as Error).message);
    g.__cordonGeo = null;
  }
}

export { isPrivate };

export function country(ip: string): string | null {
  if (!ip || !net.isIP(ip)) return null;
  if (isDemo()) return demoCountry(ip); // invented addresses carry their invented country
  // the saved list of local networks decides alone (public addresses in it too; a private one it leaves out has no country)
  const local = savedLabel();
  if (local) { const l = local(ip); if (l || isPrivate(ip)) return l; }
  // no list saved: private = LAN, or VPN by the VPN prefixes (default VPN_PREFIXES), read at use time
  else if (isPrivate(ip)) return monitorSettings().vpnPrefixes.some((p) => ip.startsWith(p)) ? 'VPN' : isHosted() ? null : 'LAN'; // rented server: no LAN
  const cache = (g.__cordonGeoCache ??= new Map());
  if (cache.has(ip)) return cache.get(ip)!;
  if (g.__cordonGeo === undefined) load();
  let cc: string | null = null;
  try { cc = g.__cordonGeo?.get(ip)?.country?.iso_code ?? null; } catch { cc = null; }
  if (cache.size > 50000) cache.clear();
  cache.set(ip, cc);
  return cc;
}

/** Downloads the database if it is missing or older than 35 days. Errors are not critical (country stays empty). */
export async function updateGeoDb(): Promise<void> {
  if (isDemo()) return; // no downloads in the demo
  if (process.env.GEO_DOWNLOAD === '0') { load(); return; }
  try {
    const st = fs.existsSync(FILE) ? fs.statSync(FILE) : null;
    if (st && Date.now() - st.mtimeMs < 35 * 86400000) { if (g.__cordonGeo === undefined) load(); return; }
    fs.mkdirSync(path.dirname(FILE), { recursive: true });
    const now = new Date();
    for (const back of [0, 1]) {
      const d = new Date(now.getFullYear(), now.getMonth() - back, 1);
      const ym = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
      const res = await fetch(`https://download.db-ip.com/free/dbip-country-lite-${ym}.mmdb.gz`, { signal: AbortSignal.timeout(120000) });
      if (!res.ok) continue;
      const buf = zlib.gunzipSync(await capped(res, MAX_BYTES), { maxOutputLength: 4 * MAX_BYTES });
      new Reader<CountryResponse>(buf); // validate before replacing the old file
      fs.writeFileSync(`${FILE}.tmp`, buf);
      fs.renameSync(`${FILE}.tmp`, FILE);
      g.__cordonGeoCache?.clear();
      load();
      console.log(`[geo] country database ${ym} loaded`);
      return;
    }
    console.warn('[geo] country database not available – countries stay empty for now');
    if (g.__cordonGeo === undefined) load();
  } catch (e) {
    console.warn('[geo] download failed:', (e as Error).message);
    if (g.__cordonGeo === undefined) load();
  }
}
