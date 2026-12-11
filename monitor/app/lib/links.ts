// Links for invitations and resets. Pure module (reads only the environment).
// Host: MONITOR_HOSTNAME when set, else the request's Host header (launch.mjs only lets allowed names through).
// Scheme: https when launch.mjs runs TLS (CORDON_TLS = '1'), else http. The token goes into the fragment, so it
// never reaches server logs or a Referer.

const HOST_HEADER_RE = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(:\d{1,5})?$/i;

/** Scheme and host of the dashboard, without a trailing slash */
export function baseUrl(hostHeader: string | null): string {
  const configured = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
  const requested = (hostHeader ?? '').trim();
  const host = configured || (HOST_HEADER_RE.test(requested) ? requested.toLowerCase() : 'localhost');
  return `${process.env.CORDON_TLS === '1' ? 'https' : 'http'}://${host}`;
}

export function linkFor(kind: 'invite' | 'reset', token: string, hostHeader: string | null): string {
  return `${baseUrl(hostHeader)}/${kind}#${token}`;
}
