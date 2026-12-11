// Origin check for API requests (pure, no framework imports – tested in test/origin.test.ts).

/** Changes (POST/PUT/PATCH/DELETE): the browser's Origin must name this host; without an Origin only a same-origin
 *  fetch (Sec-Fetch-Site) passes – so the protection does not rest on the SameSite cookie alone. An unparsable Origin
 *  ("null", sandboxed frames) is refused instead of throwing.
 *  Reads (`read`, GET handlers only – test/origin.test.ts enforces it): browsers send no Origin on a same-origin GET
 *  and Sec-Fetch-Site only on HTTPS and localhost, so over plain HTTP on a LAN address a read carries neither. Such a
 *  read passes; it changes nothing, and another site cannot read the answer (no CORS headers). A read that names
 *  another site – a foreign Origin or Sec-Fetch-Site other than same-origin/none – is still refused. */
export function originOk(origin: string | null, host: string | null, fetchSite: string | null = null, read = false): boolean {
  if (!origin) {
    if (fetchSite === 'same-origin') return true;
    return read && (fetchSite === null || fetchSite === 'none');
  }
  try { return new URL(origin).host === host; } catch { return false; }
}
