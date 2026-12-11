// Main tabs of a page (Errors: server errors / error log; Bans: bans / logs / rules) live in the address (?tab=…), so
// reloading and links show the chosen tab. Pure – tested in test/tabs.test.ts.

/** the tab from the address; anything unknown falls back to the first */
export function pickTab<T extends string>(raw: string | undefined, tabs: readonly T[]): T {
  return raw !== undefined && (tabs as readonly string[]).includes(raw) ? (raw as T) : tabs[0];
}

/** link to another tab: keeps only the listed filters (time range, level …); paging starts again on page 1; the
 *  first tab is the default and needs no parameter */
export function tabHref(sp: Record<string, string | undefined>, tab: string, first: string, keep: readonly string[] = []): string {
  const q = new URLSearchParams();
  for (const k of keep) { const v = sp[k]; if (v !== undefined && v !== '') q.set(k, v); }
  if (tab !== first) q.set('tab', tab);
  const s = q.toString();
  return s ? `?${s}` : '?';
}
