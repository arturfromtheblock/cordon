// Rented server without a LAN (NET_MODE=hosted, see docker-compose.hosted.yml): the dashboard is published on ports of the
// server – on 127.0.0.1 for an SSH tunnel, or on the server's address in a VPN. Reads only the environment; server only.

type Env = Record<string, string | undefined>;
const port = (v: string | undefined, fallback: number) => (/^[1-9]\d{0,4}$/.test(v ?? '') && Number(v) <= 65535 ? Number(v) : fallback);

export const isHosted = (env: Env = process.env) => env.NET_MODE === 'hosted';
/** port of the dashboard as a browser sees it, with the colon; "" for the usual one */
export function portSuffix(tls: boolean, env: Env = process.env): string {
  if (!isHosted(env)) return '';
  const p = tls ? port(env.MONITOR_HTTPS_PORT, 8443) : port(env.MONITOR_PORT, 8080);
  return p === (tls ? 443 : 80) ? '' : `:${p}`;
}
/** the dashboard is reached through a tunnel: every visitor has the address of Docker's gateway */
export const viaTunnel = (env: Env = process.env) => isHosted(env) && (env.MONITOR_BIND || '127.0.0.1').startsWith('127.');
