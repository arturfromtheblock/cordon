// Stores a checked log forwarding setting with everything that belongs to it: action log, the last word to a receiver that
// hears nothing more, and the next run. Used by the settings page and by the import (lib/transfer-server.ts).
import { audit } from './audit';
import { db } from './db';
import { FORWARD_KINDS, type ForwardConfig } from './forward';
import { hearsLess, movedTarget, readForward, saveForward } from './forward-store';
import { forwardNow, sendOne } from './forward-tick';

export const SAVE = 'Log forwarding changed';
export const forwardTarget = (c: ForwardConfig) => (c.host ? `${c.host}:${c.port} ${c.transport}` : null);
function changes(a: ForwardConfig, b: ForwardConfig): string {
  const kinds = FORWARD_KINDS.filter((k) => a.kinds[k] !== b.kinds[k]).map((k) => `${k} ${b.kinds[k] ? 'on' : 'off'}`);
  return [a.enabled !== b.enabled && (b.enabled ? 'switched on' : 'switched off'), forwardTarget(a) !== forwardTarget(b) && 'receiver changed', a.ca !== b.ca && 'certificate authority changed', ...kinds]
    .filter(Boolean).join('; ') || 'no change';
}

/** throws when the person is no longer an active admin */
export function applyForward(u: { id: number; email: string }, config: ForwardConfig): void {
  const before = readForward(db());
  saveForward(db(), u.id, config);
  const detail = changes(before, config);
  audit(u.email, SAVE, forwardTarget(config), null, true, detail);
  // the last word to a receiver that hears nothing more, or no longer everything: whoever switches this off cannot do it unnoticed
  // (with the action log still on, the entry above reaches it anyway)
  if (before.enabled && (!config.enabled || hearsLess(before, config) || movedTarget(before, config))) {
    void sendOne(before, { sev: 4, msgid: 'ACTION', p: { actor: u.email, action: SAVE, result: 'ok', detail }, msg: `${SAVE} by ${u.email}: ${detail}` }).catch(() => { /* best effort */ });
  }
  if (config.enabled) void forwardNow();
}
