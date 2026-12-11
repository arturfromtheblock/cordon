// The actor/target check shared by every admin action on a person (lib/users-admin.ts and createReset in
// lib/tokens.ts). Runs inside the caller's BEGIN IMMEDIATE transaction. Pure module.
import type { DatabaseSync } from 'node:sqlite';
import { ROLE_ADMIN } from './schema.ts';

export type AdminRuleCode = 'self' | 'not_admin' | 'last_admin' | 'not_found' | 'role';

export class AdminRuleError extends Error {
  code: AdminRuleCode;
  constructor(code: AdminRuleCode) {
    super(code);
    this.name = 'AdminRuleError';
    this.code = code;
  }
}

export interface Target { id: number; email: string; role_id: number | null; disabled_at: number | null }

/** 'not_admin' unless the actor is still an active admin. Every admin change calls this inside its own
 *  BEGIN IMMEDIATE transaction, so a person locked or demoted while their request was still arriving cannot finish
 *  it on the permission check the route made earlier. */
export function requireActiveAdmin(d: DatabaseSync, actorId: number): void {
  if (!d.prepare('SELECT 1 FROM users WHERE id = ? AND role_id = ? AND disabled_at IS NULL').get(actorId, ROLE_ADMIN)) {
    throw new AdminRuleError('not_admin');
  }
}

/**
 * Loads the target inside the transaction: 'self' before anything else, then 'not_admin' when the actor is no longer
 * an active admin (demoted or disabled after the route's permission check), then 'not_found'.
 */
export function target(d: DatabaseSync, actorId: number, userId: number): Target {
  if (userId === actorId) throw new AdminRuleError('self');
  requireActiveAdmin(d, actorId);
  const t = d.prepare('SELECT id, email, role_id, disabled_at FROM users WHERE id = ?').get(userId) as Target | undefined;
  if (!t) throw new AdminRuleError('not_found');
  return t;
}
