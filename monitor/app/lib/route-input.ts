// Input checks and error answers for the user-management API routes (spec section 7). Pure module: no framework
// imports, so tests use it directly. Clients never see internal paths, tokens, SMTP replies or stack traces.
import { TokenError } from './tokens.ts';
import { AdminRuleError, isSessionPrefix } from './users-admin.ts';
import { RoleError } from './roles.ts';
import { SettingsError } from './invite-settings.ts';
import { KeyedError, tm, type Translate } from './messages.ts';

export const fail = (error: string, status = 400) => Response.json({ error }, { status });

// Texts for the answers below are dictionary keys (err.api.*): wrongPassword is the one answer to a failed password
// step-up (passwordOk pauses after 10 wrong entries in 15 minutes); linkInvalid, noSecret.

/** The JSON body as an object, or {} for anything else (invalid JSON, arrays, null, scalars) */
export async function body(req: Request): Promise<Record<string, unknown>> {
  const b: unknown = await req.json().catch(() => null);
  return b !== null && typeof b === 'object' && !Array.isArray(b) ? b as Record<string, unknown> : {};
}

/** A string of at most max characters, else null */
export function str(v: unknown, max: number): string | null {
  return typeof v === 'string' && v.length <= max ? v : null;
}

/** A positive integer from a JSON body (numbers only), else null */
export function posInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : null;
}

/** A positive integer from a route parameter ('12'; not '1.5', '0x1' or '1e3'), else null */
export function idParam(v: string): number | null {
  return /^\d{1,15}$/.test(v) ? posInt(Number(v)) : null;
}

/** The session id prefix shown in session lists (12 lowercase hex), else null */
export function sessionPrefix(v: unknown): string | null {
  return isSessionPrefix(v) ? v : null;
}

/** Short refusal code for the audit row (never a message that could carry input) */
export function refusalCode(e: unknown): string {
  if (e instanceof TokenError || e instanceof AdminRuleError || e instanceof RoleError) return e.code;
  if (e instanceof SettingsError) return 'settings';
  return 'error';
}

/** Status and client text for the module errors; null for anything unexpected */
export function errorAnswer(e: unknown, t: Translate): { status: number; error: string } | null {
  const a = (status: number, error: string) => ({ status, error });
  if (e instanceof TokenError) {
    switch (e.code) {
      case 'invalid': return a(400, t('link.invalid'));
      case 'exists': return a(409, t('err.api.personExists'));
      case 'email': return a(400, t('err.api.email'));
      case 'role': return a(400, t('err.api.unknownRole'));
      case 'disabled': return a(409, t('err.api.enableFirst'));
    }
  }
  if (e instanceof AdminRuleError) {
    switch (e.code) {
      case 'self': return a(409, t('err.api.self'));
      case 'last_admin': return a(409, t('err.api.lastAdmin'));
      case 'not_admin': return a(403, t('err.api.notAllowed'));
      case 'not_found': return a(404, t('err.api.notFound'));
      case 'role': return a(400, t('err.api.unknownRole'));
    }
  }
  if (e instanceof RoleError) {
    switch (e.code) {
      case 'builtin': return a(409, tm(t, e.text)); // 'cannot be changed' / 'cannot be deleted'
      case 'passkey_unavailable':
      case 'passkey_missing':
      case 'passkey_session':
      case 'in_use': return a(409, tm(t, e.text));
      case 'name':
      case 'permissions': return a(400, tm(t, e.text));
      case 'not_found': return a(404, tm(t, e.text));
    }
  }
  if (e instanceof SettingsError) return a(400, t(e.key, e.vars));
  if (e instanceof KeyedError) return a(400, t(e.key, e.vars));
  return null;
}

/** errorAnswer as a response; anything unexpected becomes 500 and is logged with name and message only */
export function errorResponse(e: unknown, where: string, t: Translate): Response {
  const known = errorAnswer(e, t);
  if (known) return fail(known.error, known.status);
  console.error(`[${where}] unexpected error:`, e instanceof Error ? `${e.name}: ${e.message}` : 'non-error thrown');
  return fail(t('err.api.wrong'), 500);
}
