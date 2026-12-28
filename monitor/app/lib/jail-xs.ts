// Fail2Ban jails for requests a browser sent for another site (fail2ban/jail.d/cordon.local: "cordon-probe-xs" …, the
// access log marks such lines with xs=1). The header can be forged, so these requests are banned all the same – but
// the ban may also come from a foreign page or HTML mail that made a visitor's browser send them, and it never becomes
// permanent. The jail "cordon-decoy-br" (v1.2.0) holds decoy hits of a real browser: also never permanent. No imports: usable in client and server components.
export function isCrossSiteJail(jail: string | null | undefined): boolean {
  return typeof jail === 'string' && /^cordon-[a-z]+-xs$/.test(jail);
}

/** the short note next to a jail name that needs one (dictionary key), or null */
export function jailHint(jail: string | null | undefined): 'jail.xsHint' | 'jail.brHint' | null {
  return isCrossSiteJail(jail) ? 'jail.xsHint' : jail === 'cordon-decoy-br' ? 'jail.brHint' : null;
}
