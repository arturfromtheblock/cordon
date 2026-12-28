// Timer of the log forwarding: looks for new rows every 5 seconds (lib/forward-run.ts), started once per process from
// instrumentation.ts (not in demo mode). Runs never overlap. A new kind of failure is logged once, as its category only.
import os from 'node:os';
import type { DatabaseSync } from 'node:sqlite';
import { db } from './db.ts';
import { syslogLine, type Entry, type ForwardConfig } from './forward.ts';
import { failed, runForward, succeeded } from './forward-run.ts';
import { sendLines, type SendResult } from './forward-send.ts';
import { forwardRev, readForwardState, writeForwardState } from './forward-store.ts';
import { immediate } from './tx.ts';

const EVERY_MS = 5_000;
type G = { __cordonForward?: { running: Promise<void> | null; lastError: string | null; timer?: unknown } };
const g = globalThis as G;
const me = () => (g.__cordonForward ??= { running: null, lastError: null });

const hostName = () => (process.env.MONITOR_HOSTNAME || '').trim() || os.hostname();

export function forwardNow(): Promise<void> {
  const m = me();
  m.running ??= runForward(db(), { send: (c, l) => sendLines(c, l), now: Date.now, host: hostName() })
    .then(() => {
      const { error } = readForwardState(db());
      if (error !== m.lastError) { m.lastError = error; if (error) console.warn(`[forward] receiver not reached: ${error}`); }
    })
    .catch((e) => console.error('[forward] run failed:', e instanceof Error ? e.name : 'error'))
    .finally(() => { m.running = null; });
  return m.running;
}

/** one entry of its own, outside the positions: the test message and the last word to a receiver that is switched off */
export const sendOne = (c: ForwardConfig, e: Omit<Entry, 'ts'>): Promise<SendResult> => sendLines(c, [syslogLine({ ts: Date.now(), ...e }, hostName())]);

/** the test message; its result counts like any other delivery (after a success the backlog follows at once) */
export async function testForward(c: ForwardConfig, by: string, { d = db(), send = sendOne }: { d?: DatabaseSync; send?: typeof sendOne } = {}): Promise<SendResult> {
  const rev = forwardRev(d);
  const r = await send(c, { sev: 6, msgid: 'TEST', p: { actor: by }, msg: 'test message from Cordon' });
  if (c.enabled) {
    // saved meanwhile: the result belongs to the settings before
    const mine = immediate(d, () => {
      if (forwardRev(d) !== rev) return false;
      const s = readForwardState(d);
      writeForwardState(d, r.ok ? succeeded(s, Date.now()) : failed(s, r.category, Date.now()));
      return true;
    });
    if (mine && r.ok) void forwardNow();
  }
  return r;
}

export function startForward(): void {
  const m = me();
  if (m.timer) return;
  const timer = setInterval(() => void forwardNow(), EVERY_MS);
  timer.unref?.();
  m.timer = timer;
}
