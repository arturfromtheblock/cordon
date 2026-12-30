// Links for invitations and resets. Pure module (reads only the environment).
// Host: MONITOR_HOSTNAME when set, else the request's Host header (launch.mjs only lets allowed names through).
// domain: the dashboard's own domain (Settings › Access) when the link leads there – always https, no port.
// Scheme: https when launch.mjs runs TLS (CORDON_TLS = '1'), else http. The token goes into the fragment, so it
// never reaches server logs or a Referer.

import { portSuffix } from './hosted.ts';

const HOST_HEADER_RE = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(:\d{1,5})?$/i;

/** Scheme and host of the dashboard, without a trailing slash */
export function baseUrl(hostHeader: string | null): string {
  const configured = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
  const requested = (hostHeader ?? '').trim();
  const tls = process.env.CORDON_TLS === '1';
  // the Host header brings its port along, the configured name does not
  const host = configured ? `${configured}${portSuffix(tls)}` : (HOST_HEADER_RE.test(requested) ? requested.toLowerCase() : 'localhost');
  return `${tls ? 'https' : 'http'}://${host}`;
}

export function linkFor(kind: 'invite' | 'reset', token: string, hostHeader: string | null, domain: string | null = null): string {
  return `${domain ? `https://${domain}` : baseUrl(hostHeader)}/${kind}#${token}`;
}
