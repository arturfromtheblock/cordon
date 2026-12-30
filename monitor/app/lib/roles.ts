// Role management. Pure module: takes the database handle first, no framework imports.
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { immediate } from './tx.ts';
import { enText, msg, type Msg } from './messages.ts';
import { PERMISSIONS, parsePermissions, roleNameProblem, rolePermissionsProblem, type Permission } from './permissions.ts';

export type RoleErrorCode = 'builtin' | 'in_use' | 'name' | 'permissions' | 'not_found' | 'passkey_unavailable' | 'passkey_missing' | 'passkey_session';

/** message is the English text; `text` is the same as a message to translate (lib/messages.ts) */
export class RoleError extends Error {
  code: RoleErrorCode;
  count?: number;
  text: Msg;
  constructor(code: RoleErrorCode, text: Msg, count?: number) {
    super(enText(text));
    this.name = 'RoleError';
    this.code = code;
    this.count = count;
    this.text = text;
  }
}

/** passkeyOnly: sign-in only with a passkey (lib/passkey-rule.ts); withoutPasskey: active people who have none yet */
export interface RoleRow { id: number; name: string; permissions: Permission[]; builtin: boolean; people: number; passkeyOnly: boolean; withoutPasskey: string[] }

/** Catalogue order, no duplicates */
function normalise(keys: Permission[]): Permission[] {
  const set = new Set(keys);
  return PERMISSIONS.map(p => p.key).filter(k => set.has(k));
}

function validate(name: unknown, perms: unknown): { name: string; perms: Permission[] } {
  const nameProblem = roleNameProblem(name);
  if (nameProblem) throw new RoleError('name', nameProblem);
  const permProblem = rolePermissionsProblem(perms, false);
  if (permProblem) throw new RoleError('permissions', permProblem);
  return { name: (name as string).trim(), perms: normalise(perms as Permission[]) };
}

function isUniqueViolation(e: unknown): boolean {
  return e instanceof Error && /UNIQUE constraint failed/i.test(e.message);
}

/** The role's name, or null when there is no such role (audit rows and mails name the role) */
export function roleName(d: DatabaseSync, id: number | null): string | null {
  if (id === null) return null;
  return (d.prepare('SELECT name FROM roles WHERE id = ?').get(id) as { name: string } | undefined)?.name ?? null;
}

/** Active people of a role without any passkey (addresses, sorted) */
export function withoutPasskey(d: DatabaseSync, roleId: number): string[] {
  return (d.prepare(`SELECT u.email FROM users u WHERE u.role_id = ? AND u.disabled_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id AND p.rp IS NULL) ORDER BY u.email COLLATE NOCASE`).all(roleId) as { email: string }[]).map((r) => r.email);
}

export function listRoles(d: DatabaseSync): RoleRow[] {
  const rows = d.prepare(
    `SELECT r.id, r.name, r.permissions, r.builtin, r.passkey_only,
            (SELECT COUNT(*) FROM users u WHERE u.role_id = r.id) AS people
       FROM roles r ORDER BY r.id`,
  ).all() as { id: number; name: string; permissions: string; builtin: number; passkey_only: number; people: number }[];
  return rows.map(r => ({
    id: r.id,
    name: r.name,
    // the built-in Admin role always has the whole catalogue (lib/auth-db.ts), whatever its stored JSON says
    permissions: r.builtin === 1 ? PERMISSIONS.map((p) => p.key) : normalise([...parsePermissions(r.permissions)]),
    builtin: r.builtin === 1,
    people: r.people,
    passkeyOnly: r.passkey_only === 1,
    withoutPasskey: withoutPasskey(d, r.id),
  }));
}

// Each change takes the acting admin and re-checks them inside the transaction ('not_admin'), like the person actions.
export function createRole(d: DatabaseSync, actorId: number, name: string, perms: Permission[]): number {
  const v = validate(name, perms);
  return immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const now = Date.now();
    try {
      const r = d.prepare('INSERT INTO roles(name, permissions, builtin, created_at, updated_at) VALUES (?,?,0,?,?)')
        .run(v.name, JSON.stringify(v.perms), now, now);
      return Number(r.lastInsertRowid);
    } catch (e) {
      if (isUniqueViolation(e)) throw new RoleError('name', msg('err.role.exists'));
      throw e;
    }
  });
}

export function updateRole(d: DatabaseSync, actorId: number, id: number, name: string, perms: Permission[]): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const row = d.prepare('SELECT builtin FROM roles WHERE id = ?').get(id) as { builtin: number } | undefined;
    if (!row) throw new RoleError('not_found', msg('err.role.notFound'));
    if (row.builtin === 1) throw new RoleError('builtin', msg('err.role.builtinChange'));
    const v = validate(name, perms);
    try {
      d.prepare('UPDATE roles SET name = ?, permissions = ?, updated_at = ? WHERE id = ?')
        .run(v.name, JSON.stringify(v.perms), Date.now(), id);
    } catch (e) {
      if (isUniqueViolation(e)) throw new RoleError('name', msg('err.role.exists'));
      throw e;
    }
  });
}

export function deleteRole(d: DatabaseSync, actorId: number, id: number): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const row = d.prepare('SELECT builtin FROM roles WHERE id = ?').get(id) as { builtin: number } | undefined;
    if (!row) throw new RoleError('not_found', msg('err.role.notFound'));
    if (row.builtin === 1) throw new RoleError('builtin', msg('err.role.builtinDelete'));
    const now = Date.now();
    const users = (d.prepare('SELECT COUNT(*) AS n FROM users WHERE role_id = ?').get(id) as { n: number }).n;
    const open = (d.prepare(
      "SELECT COUNT(*) AS n FROM user_tokens WHERE kind = 'invite' AND role_id = ? AND used_at IS NULL AND expires_at > ?",
    ).get(id, now) as { n: number }).n;
    if (users + open > 0) {
      const count = users + open;
      throw new RoleError('in_use', msg(count === 1 ? 'err.role.inUseOne' : 'err.role.inUse', { count }), count);
    }
    // Used or expired invites would block the delete through the foreign key
    d.prepare("DELETE FROM user_tokens WHERE kind = 'invite' AND role_id = ?").run(id);
    d.prepare('DELETE FROM roles WHERE id = ?').run(id);
  });
}
