// Detection (Bans › Detection): checks of the whole setting and the changes the page can make. The agent
// (monitor/control/detect.mjs) checks the set again before it writes it – same rules, order and messages. Pure – tested in test/detect.test.ts.
import { randomBytes, randomInt } from 'node:crypto';
import {
  BOT_GROUPS, DETECT_DEFAULT, DT_NOTE_MAX, FORM_VALUES, MAX_DECOY_NAMES, MAX_TRIPWIRES, NAME_MAX, NAME_MIN,
  type BotGroup, type DetectSet, type Tripwire,
} from './detect-limits.ts';

/** a rule violation; `message` is neutral English text (lib/detect-messages.ts translates it) */
export class DetectError extends Error {}
const err = (message: string) => new DetectError(message);

const PRINTABLE = /^[\x20-\x7e]+$/;
const NOTE_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const PATH_OK = /^\/[A-Za-z0-9._/-]{1,100}$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
/** names compare without regard to case */
const key = (s: string) => s.toLowerCase();
const same = (a: string) => (b: string) => key(a) === key(b);

function checkName(raw: unknown): string {
  const name = typeof raw === 'string' ? raw.trim() : '';
  if (name.length < NAME_MIN || name.length > NAME_MAX) throw err(`Name: ${NAME_MIN}–${NAME_MAX} characters`);
  if (!PRINTABLE.test(name)) throw err('Name: letters, digits and common punctuation only');
  if (FORM_VALUES.includes(key(name))) throw err('Sign-in forms send this text themselves – it would keep everyone out');
  return name;
}

function checkTripwire(raw: unknown): Tripwire {
  if (!isObj(raw)) throw err('Tripwire missing');
  const name = checkName(raw.name);
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > DT_NOTE_MAX || NOTE_BAD.test(note)) throw err(`Note: at most ${DT_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw err('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw err('Invalid date');
  return { name, note, by: by as string | null, at: at as string | null };
}

const onOff = (v: unknown): boolean => {
  if (typeof v !== 'boolean') throw err('Invalid setting');
  return v;
};

/** the whole setting → clean copy; throws DetectError */
export function checkDetect(raw: unknown): DetectSet {
  if (!isObj(raw)) throw err('Settings missing');
  if (!isObj(raw.bots)) throw err('Invalid setting');
  const b = raw.bots;
  const bots = Object.fromEntries(BOT_GROUPS.map((g) => [g, onOff(b[g])])) as Record<BotGroup, boolean>;
  const decoyPath = onOff(raw.decoyPath), watch = onOff(raw.watch);
  if (!Array.isArray(raw.decoyNames)) throw err('Names are not a list');
  if (raw.decoyNames.length > MAX_DECOY_NAMES) throw err(`At most ${MAX_DECOY_NAMES} names`);
  if (!Array.isArray(raw.tripwires)) throw err('Tripwires are not a list');
  if (raw.tripwires.length > MAX_TRIPWIRES) throw err(`At most ${MAX_TRIPWIRES} tripwires`);
  // a name is either a decoy name or a tripwire, and there once
  const seen = new Set<string>();
  const once = (name: string) => {
    if (seen.has(key(name))) throw err('Duplicate name');
    seen.add(key(name));
  };
  const decoyNames = raw.decoyNames.map(checkName);
  decoyNames.forEach(once);
  const tripwires = raw.tripwires.map(checkTripwire);
  tripwires.forEach((t) => once(t.name));
  return { bots, decoyPath, decoyNames, tripwires, watch };
}

export interface DetectView {
  set: DetectSet;
  /** the decoy path of each site, made by the agent */
  paths: Record<string, string>;
  /** entries per group in the list that ships with Cordon */
  counts: Partial<Record<BotGroup, number>>;
  updated: string | null; updatedBy: string | null;
}

/** the agent's answer (or detect.json, which holds the paths as `paths`) → what the page shows; malformed parts are
 *  skipped, null when it is no such setting at all. A change is always checked as a whole with checkDetect. */
export function cleanDetect(raw: unknown): DetectView | null {
  if (!isObj(raw) || !isObj(raw.bots)) return null;
  const bots = raw.bots;
  const ok = <T,>(list: unknown, max: number, one: (v: unknown) => T): T[] => (Array.isArray(list) ? list.slice(0, max) : []).flatMap((v) => {
    try { return [one(v)]; } catch (e) { if (e instanceof DetectError) return []; throw e; }
  });
  const bool = (v: unknown, dflt: boolean) => (typeof v === 'boolean' ? v : dflt);
  const p = isObj(raw.decoyPaths) ? raw.decoyPaths : isObj(raw.paths) ? raw.paths : {};
  const c = isObj(raw.botCounts) ? raw.botCounts : {};
  return {
    set: {
      bots: Object.fromEntries(BOT_GROUPS.map((g) => [g, bool(bots[g], DETECT_DEFAULT.bots[g])])) as Record<BotGroup, boolean>,
      decoyPath: bool(raw.decoyPath, DETECT_DEFAULT.decoyPath),
      decoyNames: ok(raw.decoyNames, MAX_DECOY_NAMES, checkName),
      tripwires: ok(raw.tripwires, MAX_TRIPWIRES, checkTripwire),
      watch: bool(raw.watch, DETECT_DEFAULT.watch),
    },
    paths: Object.fromEntries(Object.entries(p).filter((e): e is [string, string] => typeof e[1] === 'string' && PATH_OK.test(e[1])).slice(0, 50)),
    counts: Object.fromEntries(BOT_GROUPS.filter((g) => Number.isInteger(c[g]) && (c[g] as number) >= 0).map((g) => [g, c[g]])) as DetectView['counts'],
    updated: typeof raw.updated === 'string' && ISO_RE.test(raw.updated) ? raw.updated : null,
    updatedBy: typeof raw.updatedBy === 'string' && raw.updatedBy ? raw.updatedBy.slice(0, 200) : null,
  };
}

const WORDS = ['svc', 'backup', 'sync', 'deploy', 'ops', 'reports'] as const;
/** a name nobody has: a plausible word and 32 random bits */
export const newTripwireName = (): string => `${WORDS[randomInt(WORDS.length)]}-${randomBytes(4).toString('hex')}`;

/** thrown for a change that names nothing to do */
export class DetectOpError extends Error {
  code: 'op' | 'notFound' | 'nothing';
  constructor(code: 'op' | 'notFound' | 'nothing') { super(code); this.code = code; }
}
export interface DetectChange {
  set: DetectSet;
  kind: 'set' | 'namesAdded' | 'nameRemoved' | 'tripwireAdded' | 'tripwireRemoved' | 'reset';
  /** what changed, for the action log */
  what: string[];
  /** the name of a new tripwire */
  name?: string;
}

/**
 * One change from the browser applied to the current set:
 *   { op: 'set', bots?: { <group>: bool }, decoyPath?: bool, watch?: bool } – switches; what is not named stays
 *   { op: 'addNames', names: [] } – decoy names; the ones already there are left out · { op: 'removeName', name }
 *   { op: 'addTripwire', note } – the name is generated here · { op: 'removeTripwire', name }
 * The result has passed checkDetect as a whole (DetectError otherwise).
 */
export function applyDetectOp(cur: DetectSet, body: Record<string, unknown>, now: Date, by: string): DetectChange {
  switch (body.op) {
    case 'set': {
      const next: DetectSet = { ...cur, bots: { ...cur.bots } };
      const what: string[] = [];
      const put = (label: string, was: boolean, v: unknown, write: (x: boolean) => void) => {
        if (v === undefined) return;
        if (typeof v !== 'boolean') throw new DetectOpError('op');
        if (v !== was) { write(v); what.push(`${label} ${v ? 'on' : 'off'}`); }
      };
      if (body.bots !== undefined) {
        if (!isObj(body.bots) || Object.keys(body.bots).some((k) => !(BOT_GROUPS as readonly string[]).includes(k))) throw new DetectOpError('op');
        for (const g of BOT_GROUPS) put(g, cur.bots[g], body.bots[g], (v) => { next.bots[g] = v; });
      }
      put('decoy path', cur.decoyPath, body.decoyPath, (v) => { next.decoyPath = v; });
      put('watch level', cur.watch, body.watch, (v) => { next.watch = v; });
      if (!what.length) throw new DetectOpError('nothing');
      return { kind: 'set', what, set: checkDetect(next) };
    }
    case 'addNames': {
      if (!Array.isArray(body.names) || body.names.length > MAX_DECOY_NAMES) throw new DetectOpError('op');
      const added: string[] = [];
      for (const raw of body.names) {
        const name = checkName(raw);
        if (![...cur.decoyNames, ...added].some(same(name))) added.push(name);
      }
      if (!added.length) throw new DetectOpError('nothing');
      return { kind: 'namesAdded', what: added, set: checkDetect({ ...cur, decoyNames: [...cur.decoyNames, ...added] }) };
    }
    case 'addTripwire': {
      const taken = [...cur.decoyNames, ...cur.tripwires.map((t) => t.name)];
      let name = newTripwireName();
      while (taken.some(same(name))) name = newTripwireName();
      const wire = { name, note: typeof body.note === 'string' ? body.note.trim() : body.note ?? '', by, at: now.toISOString().replace(/\.\d{3}Z$/, 'Z') };
      return { kind: 'tripwireAdded', what: [name], name, set: checkDetect({ ...cur, tripwires: [...cur.tripwires, wire] }) };
    }
    case 'removeName': case 'removeTripwire': {
      const name = typeof body.name === 'string' ? body.name : '';
      const isIt = same(name);
      const list = body.op === 'removeName' ? cur.decoyNames : cur.tripwires.map((t) => t.name);
      const found = list.find(isIt);
      if (!name || found === undefined) throw new DetectOpError('notFound');
      return body.op === 'removeName'
        ? { kind: 'nameRemoved', what: [found], set: { ...cur, decoyNames: cur.decoyNames.filter((n) => !isIt(n)) } }
        : { kind: 'tripwireRemoved', what: [found], set: { ...cur, tripwires: cur.tripwires.filter((t) => !isIt(t.name)) } };
    }
    default: throw new DetectOpError('op');
  }
}

/** The configured name a hit of rule 12100/12101 is about, from the texts ModSecurity logged; null when none is in there
 *  (removed since, or the value was hidden as a secret). Only a whole word counts, so the field name ("ARGS:admin: root")
 *  is not taken for the value; the longest name wins. */
export function matchName(data: string | null, matched: string | null, names: readonly string[]): string | null {
  const text = `${data ?? ''}\n${matched ?? ''}`.toLowerCase();
  let best: string | null = null;
  for (const n of names) {
    if (best !== null && n.length <= best.length) continue;
    const esc = key(n).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(`(?:^|[\\s"'\`])${esc}(?=$|[\\s"'\`)\\]])`).test(text)) best = n;
  }
  return best;
}
