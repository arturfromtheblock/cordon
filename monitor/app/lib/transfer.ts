// Export and import of the settings (Settings › Backup): the file, merging and comparing. Which settings are part of it is
// in lib/transfer-sections.ts, the actions in lib/transfer-run.ts. The file is for people and other installations: plain
// JSON, without passwords, tokens and keys – it only names what was set (`left`), so the import can say what to enter by
// hand. The complete file holds them too (`secrets`) and is always encrypted (lib/transfer-crypt.ts). The backup (backup.sh)
// stays the full copy of a server, with people, certificates and bans. Pure – tested in test/transfer.test.ts.

export const FILE_KIND = 'cordon-settings';
/** raised only when older versions could misread a file; new settings and sections do not need it */
export const FILE_FORMAT = 1;
/** the dashboard takes at most 1 MB per request (launch.mjs) */
export const FILE_MAX = 900_000;

export type Obj = Record<string, unknown>;
export const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

/** something that is set on the exporting server and not in the file. id: the same thing on another server has the same */
export const LEFT_KINDS = ['mailPassword', 'channelSecret', 'channel', 'list', 'dnsAccess', 'desecToken', 'failoverToken', 'siteCert', 'ingest', 'people'] as const;
export type LeftKind = (typeof LEFT_KINDS)[number];
export interface Left { kind: LeftKind; id: string; name: string }
/** the same with its value: only in an encrypted file */
export interface Secret extends Left { value: Obj }

export interface SettingsFile {
  kind: typeof FILE_KIND; format: number; version: string; exported: string;
  sections: Record<string, Obj>;
  left: Record<string, Left[]>;
  secrets?: Record<string, Secret[]>;
}

export type FileProblem = 'notSettings' | 'newer';
/** `sealed`: the content comes out of an encrypted file, only there secrets count */
export function checkFile(raw: unknown, sealed = false): { ok: true; file: SettingsFile } | { ok: false; problem: FileProblem } {
  if (!isObj(raw) || raw.kind !== FILE_KIND || !Number.isInteger(raw.format) || !isObj(raw.sections)) return { ok: false, problem: 'notSettings' };
  if ((raw.format as number) > FILE_FORMAT) return { ok: false, problem: 'newer' };
  if (!Object.values(raw.sections).every(isObj)) return { ok: false, problem: 'notSettings' };
  const left = isObj(raw.left) ? raw.left : {}, secrets = sealed && isObj(raw.secrets) ? raw.secrets : {};
  return { ok: true, file: {
    kind: FILE_KIND, format: raw.format as number, version: line(raw.version, 40), exported: line(raw.exported, 40),
    sections: raw.sections as Record<string, Obj>, left: Object.fromEntries(Object.entries(left).map(([k, v]) => [k, checkLeft(v)])),
    ...(sealed ? { secrets: Object.fromEntries(Object.entries(secrets).map(([k, v]) => [k, (Array.isArray(v) ? v : []).flatMap((s) => (isObj(s) && isObj(s.value) ? checkLeft([s]).map((l) => ({ ...l, value: s.value as Obj })) : []))])) } : {}),
  } };
}
/** the list is shown only: what is not as expected is dropped */
export function checkLeft(raw: unknown): Left[] {
  return (Array.isArray(raw) ? raw : []).slice(0, 200).flatMap((x) => (isObj(x) && (LEFT_KINDS as readonly unknown[]).includes(x.kind)
    ? [{ kind: x.kind as LeftKind, id: line(x.id, 200), name: line(x.name, 120) }] : []));
}
/** one line of text for the page */
export const line = (v: unknown, max: number): string => (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
  ? String(v).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').slice(0, max) : '');

/** equal as settings: the order of fields does not count, the order of a list does */
export function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i]));
  if (!isObj(a) || !isObj(b)) return false;
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  return [...keys].every((k) => Object.hasOwn(a, k) && Object.hasOwn(b, k) && same(a[k], b[k]));
}

/** a list whose entries are merged one by one: an entry of the file replaces the one with the same key, others stay */
export interface ListRule {
  key: (item: unknown) => string;
  /** shown for the entry; default: its key */
  name?: (item: unknown) => string;
}
export type ListRules = Record<string, ListRule>;

export interface Change { op: 'add' | 'change'; name: string; detail?: string }
export interface Skip { name: string; reason: string }

const plain = (v: unknown): string => (v === null || v === '' || (Array.isArray(v) && !v.length) ? '–' : Array.isArray(v) ? v.map(plain).join(', ')
  : isObj(v) ? Object.entries(v).map(([k, x]) => `${k}: ${plain(x)}`).join('; ') : String(v));
const show = (v: unknown): string => { const s = plain(v); return line(s.length > 80 ? `${s.slice(0, 79)}…` : s, 80); };
/** names of the fields in which two entries differ */
function fields(a: unknown, b: unknown): string {
  if (!isObj(a) || !isObj(b)) return '';
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => !same(a[k], b[k])).map((k) => line(k, 40)).join(', ');
}

/**
 * The settings of a section with those of the file on top. Only fields this version knows (the ones in `cur`) are taken;
 * the names of the others come back in `unknown`. `accept` checks one entry of a list (or throws a reason): an entry that
 * does not pass is skipped, the rest is not.
 */
export function merge(cur: Obj, file: Obj, lists: ListRules, accept: (list: string, item: Obj | string, before: unknown, sofar: unknown[]) => { item: unknown } | { reason: string }): { next: Obj; skipped: Skip[]; unknown: string[] } {
  const skipped: Skip[] = [], unknown: string[] = [];
  const walk = (c: Obj, f: Obj, path: string): Obj => {
    const out: Obj = { ...c };
    for (const [k, v] of Object.entries(f)) {
      const at = path ? `${path}.${k}` : k;
      if (!Object.hasOwn(c, k)) { unknown.push(line(at, 80)); continue; }
      const rule = Object.hasOwn(lists, at) ? lists[at] : undefined;
      if (rule) out[k] = list(at, rule, Array.isArray(c[k]) ? c[k] as unknown[] : [], v);
      else out[k] = isObj(c[k]) && isObj(v) ? walk(c[k], v, at) : v;
    }
    return out;
  };
  const list = (at: string, rule: ListRule, cur: unknown[], raw: unknown): unknown[] => {
    const out = [...cur];
    if (!Array.isArray(raw)) return out;
    const seen = new Set<string>();
    for (const item of raw) {
      if (!isObj(item) && typeof item !== 'string') continue;
      const key = rule.key(item);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      const i = out.findIndex((x) => rule.key(x) === key);
      const full = isObj(item) && i >= 0 && isObj(out[i]) ? { ...out[i] as Obj, ...item } : item;
      if (i >= 0 && same(full, out[i])) continue;
      const r = accept(at, full, i >= 0 ? out[i] : undefined, out);
      if ('reason' in r) { skipped.push({ name: line((rule.name ?? rule.key)(item), 120), reason: r.reason }); continue; }
      if (i >= 0) out[i] = r.item; else out.push(r.item);
    }
    return out;
  };
  return { next: walk(cur, file, ''), skipped, unknown };
}

/** what a section would look like afterwards, entry by entry and field by field */
export function diff(cur: Obj, next: Obj, lists: ListRules, path = ''): Change[] {
  const out: Change[] = [];
  for (const k of Object.keys(next)) {
    const a = cur[k], b = next[k], at = path ? `${path}.${k}` : k;
    if (same(a, b)) continue;
    const rule = Object.hasOwn(lists, at) ? lists[at] : undefined;
    if (rule && Array.isArray(b)) {
      const was = Array.isArray(a) ? a : [];
      for (const item of b) {
        const before = was.find((x) => rule.key(x) === rule.key(item));
        const name = line((rule.name ?? rule.key)(item), 120);
        if (before === undefined) out.push({ op: 'add', name });
        else if (!same(before, item)) out.push({ op: 'change', name, detail: fields(before, item) });
      }
    } else if (isObj(a) && isObj(b)) out.push(...diff(a, b, lists, at));
    else out.push({ op: 'change', name: at, detail: `${show(a)} → ${show(b)}` });
  }
  return out;
}

/** a path segment made of words and short numbers ("firehol_level1.netset", "how-to-2024"): no key */
const plainName = (s: string) => s.length < 8 || (s.length < 64 && s.split(/[^A-Za-z0-9]+/).every((w) => /^(?:[A-Z]?[a-z]{0,19}|[A-Z]{1,12}|v?\d{1,8}|[a-z]{2,12}\d{1,3})$/.test(w)));

/** true for an address that carries its own key: services for chat messages and lists put it into the path or the query */
export function secretUrl(raw: string): boolean {
  let u: URL;
  try { u = new URL(raw); } catch { return true; }
  return !!u.username || !!u.password || [...u.searchParams].some(([k, v]) => v !== '' && (!plainName(v) || /key|token|secret|auth|pass|sig|code|user|id$/i.test(k)))
    || u.pathname.split('/').some((s) => !plainName(s));
}

/** what the exporting server had set and this one has not */
export const stillMissing = <T extends Left>(file: readonly T[], here: readonly Left[]): T[] =>
  file.filter((x) => !here.some((y) => y.kind === x.kind && y.id === x.id));
