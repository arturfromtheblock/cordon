// Room for anonymous passkey sign-in challenges (lib/webauthn.ts saveChallenge, kind 'auth'). The pool is capped;
// when it is full, the oldest challenge of the address that holds the most open ones goes. A full pool used to refuse
// every new sign-in, so a few addresses at the per-address limit switched passkey sign-in off for everybody. Now an
// address can only push out its own challenges or those of an address holding at least as many: a person with one
// open sign-in loses it only when every open challenge belongs to an address with a single one.
// The owner of each challenge is kept in memory (one process, rows live 5 minutes); rows from before a restart have no
// known owner and count as one holder.
import type { DatabaseSync } from 'node:sqlite';

export const AUTH_POOL_MAX = 500;

export class AuthChallengePool {
  private owners = new Map<string, string>(); // row id → client address

  size() { return this.owners.size; }

  /** Call before inserting a new 'auth' row (expired rows already deleted): drops rows until one more fits. */
  makeRoom(d: DatabaseSync) {
    const rows = d.prepare("SELECT id FROM webauthn_challenges WHERE kind = 'auth' ORDER BY expires_at, rowid").all() as { id: string }[];
    // forget rows that are gone (taken by verify, expired, removed with a person)
    const live = new Set(rows.map((r) => r.id));
    for (const id of this.owners.keys()) if (!live.has(id)) this.owners.delete(id);
    let excess = rows.length - (AUTH_POOL_MAX - 1);
    if (excess <= 0) return;
    // per holder: its rows, oldest first (rows are already in age order)
    const held = new Map<string, string[]>();
    for (const r of rows) {
      const who = this.owners.get(r.id) ?? '';
      const list = held.get(who);
      if (list) list.push(r.id); else held.set(who, [r.id]);
    }
    const age = new Map(rows.map((r, i) => [r.id, i] as const));
    const del = d.prepare('DELETE FROM webauthn_challenges WHERE id = ?');
    while (excess-- > 0) {
      let pick: string[] | null = null;
      for (const list of held.values()) {
        if (!list.length) continue;
        if (!pick || list.length > pick.length || (list.length === pick.length && age.get(list[0])! < age.get(pick[0])!)) pick = list;
      }
      if (!pick) return;
      const id = pick.shift()!;
      del.run(id);
      this.owners.delete(id);
    }
  }

  /** Call after inserting the row */
  add(id: string, ip: string) { this.owners.set(id, ip); }
}
