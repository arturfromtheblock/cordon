// Status codes that can count as a failed sign-in on a site's login paths (POST, PUT, PATCH, DELETE) – see lib/sites.ts (checkAuthFail)
// and the agent's monitor/control/sites.mjs. Own file without imports, so the browser (site form) can use it too.
export const AUTH_FAIL_CODES: readonly number[] = [400, 401, 403, 422];
/** as before this setting existed */
export const AUTH_FAIL_DEFAULT: readonly number[] = [401, 403];
