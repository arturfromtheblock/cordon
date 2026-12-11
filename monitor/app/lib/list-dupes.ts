// Repeated entries in a form list (domains, paths, addresses): marked while typing, the server rejects them anyway.
// Pure – tested in test/list-dupes.test.ts.

/** indexes of entries that repeat an earlier one (trimmed, case-insensitive) – the server rejects duplicates */
export function duplicateIndexes(items: string[]): Set<number> {
  const seen = new Set<string>(), out = new Set<number>();
  items.forEach((v, i) => {
    const k = v.trim().toLowerCase();
    if (!k) return;
    if (seen.has(k)) out.add(i); else seen.add(k);
  });
  return out;
}
