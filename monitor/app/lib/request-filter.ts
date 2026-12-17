// The request log's filter from the page address (Requests page and its CSV export read it the same way, so the export
// holds exactly the rows the filter shows). Server only: reads the sites file and the monitor settings.
import { knownHosts } from './site-stats.ts';
import { readSitesFile } from './sites-view.ts';
import { monitorSettings } from './settings-store.ts';
import { ownHostValues } from './host-kind.ts';
import type { RequestFilter } from './queries';

export interface RequestFilterView { filter: RequestFilter; known: string[]; own: string[] }

/** ?ip= ?status= ?q= ?cc= ?only= ?host= → the filter, the sites' host names and the own public addresses */
export function requestFilterFrom(sp: Record<string, string | undefined>): RequestFilterView {
  const known = knownHosts(readSitesFile());
  const own = monitorSettings().ownAddresses;
  return {
    filter: { ip: sp.ip, status: sp.status, q: sp.q, cc: sp.cc, only: sp.only, host: sp.host, knownHosts: known, ownHosts: ownHostValues(own) },
    known, own,
  };
}
