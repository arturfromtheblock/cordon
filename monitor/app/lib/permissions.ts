// Fixed permission catalogue. Pure module: no db or framework imports.
import { msg, type Msg } from './messages.ts';
import type { TKey } from './i18n/index.ts';

export type Permission =
  | 'bans' | 'threat_lists' | 'abuse' | 'action_log' | 'modes' | 'services' | 'ban_rules' | 'countries' | 'allowlist' | 'sites' | 'admin';

/** label and help are the English texts (test/i18n.test.ts: same as the dictionary); screens use labelKey/helpKey */
export const PERMISSIONS: { key: Permission; labelKey: TKey; helpKey: TKey; password: boolean }[] = [
  { key: 'bans', labelKey: 'permissions.bans.label', helpKey: 'permissions.bans.help', password: false },
  { key: 'threat_lists', labelKey: 'permissions.threatLists.label', helpKey: 'permissions.threatLists.help', password: false },
  { key: 'abuse', labelKey: 'permissions.abuse.label', helpKey: 'permissions.abuse.help', password: false },
  { key: 'action_log', labelKey: 'permissions.actionLog.label', helpKey: 'permissions.actionLog.help', password: false },
  { key: 'modes', labelKey: 'permissions.modes.label', helpKey: 'permissions.modes.help', password: true },
  { key: 'services', labelKey: 'permissions.services.label', helpKey: 'permissions.services.help', password: true },
  { key: 'ban_rules', labelKey: 'permissions.banRules.label', helpKey: 'permissions.banRules.help', password: true },
  { key: 'countries', labelKey: 'permissions.countries.label', helpKey: 'permissions.countries.help', password: true },
  { key: 'allowlist', labelKey: 'permissions.allowlist.label', helpKey: 'permissions.allowlist.help', password: true },
  { key: 'sites', labelKey: 'permissions.sites.label', helpKey: 'permissions.sites.help', password: true },
  { key: 'admin', labelKey: 'permissions.admin.label', helpKey: 'permissions.admin.help', password: true },
];

const KEYS: ReadonlySet<string> = new Set(PERMISSIONS.map(p => p.key));

function isPermission(v: unknown): v is Permission {
  return typeof v === 'string' && KEYS.has(v);
}

export function parsePermissions(json: string | null): Set<Permission> {
  if (!json) return new Set();
  try {
    const v: unknown = JSON.parse(json);
    if (!Array.isArray(v)) return new Set();
    return new Set(v.filter(isPermission));
  } catch {
    return new Set();
  }
}

export function can(perms: ReadonlySet<Permission>, need: Permission): boolean {
  return perms.has(need);
}

export function rolePermissionsProblem(keys: unknown, builtin: boolean): Msg | null {
  if (!Array.isArray(keys) || !keys.every(isPermission)) return msg('err.role.permission');
  if (!builtin && keys.includes('admin')) return msg('err.role.adminOnly');
  return null;
}

export function roleNameProblem(name: unknown): Msg | null {
  if (typeof name !== 'string') return msg('err.role.nameInvalid');
  const n = name.trim();
  if (n.length < 1 || n.length > 40) return msg('err.role.nameLength', { max: 40 });
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f]/.test(n)) return msg('err.role.nameChars');
  return null;
}

// Permission required per /api/control action.
export const CONTROL_NEED: Record<string, Permission> = {
  ban: 'bans',
  unban: 'bans',
  mode: 'modes',
  start: 'services',
  stop: 'services',
  restart: 'services',
  'nginx-test': 'services',
  'nginx-reload': 'services',
  cert: 'services',
  'f2b-policy': 'ban_rules',
  'geo-policy': 'countries',
  'geo-country': 'countries',
  allowlist: 'allowlist',
  // updates run deploy.sh on the host (code from GitHub, rebuild, restart of everything): admins only
  'update-check': 'admin',
  'update-install': 'admin',
  'update-pull': 'admin',
};
