// Fail2Ban jails for requests a browser sent for another site (fail2ban/jail.d/cordon.local: "cordon-probe-xs" …, the
// access log marks such lines with xs=1). The header can be forged, so these requests are banned all the same – but
// the ban may also come from a foreign page or HTML mail that made a visitor's browser send them, and it never becomes
// permanent. No imports: usable in client and server components.
export function isCrossSiteJail(jail: string | null | undefined): boolean {
  return typeof jail === 'string' && /^cordon-[a-z]+-xs$/.test(jail);
}
