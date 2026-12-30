// The dashboard under a domain of its own (Settings › Access): a site of kind "dashboard". nginx hands its requests to the
// dashboard through a socket – no port, not in a network of the applications – and the dashboard's front door
// (app/launch.mjs) accepts them only for this domain. Pure (no I/O); the checks of the fields and the rendering are in
// sites.mjs, which calls this.
//
// Who gets how far: nginx (bans, country filter, limits, WAF, optionally the certificate of the device) → front door
// (without a session opened with a passkey under this domain: only the sign-in pages) → the application (checks again).
import { CORDON_LOG_FORMAT, siteLogTail } from './sites.mjs';

export const MAX_DASHBOARD_SITES = 1;
/** folder data/dashboard/run of the host, mounted read-only into the nginx container */
export const DASH_SOCKET = '/run/cordon-dashboard/dashboard.sock';
export const DASH_APP_UP = `http://unix:${DASH_SOCKET}:`;
/** target in sites.json only, for the reader of the file: the site has none */
export const DASH_STORED_UPSTREAM = 'cordon-dashboard:9091';

/** addresses that take a passkey, a one-time link or a password: request limit of the login paths, and 401 counts as a
 *  failed sign-in (Fail2Ban) */
export const DASH_AUTH_PATHS = ['/api/auth/login', '/api/auth/passkey', '/api/enroll', '/api/invite', '/api/reset'];

/** WAF exceptions (ids 11064–11066). What reaches the application behind the front door comes from a signed-in person and
 *  holds, by design, what a firewall looks for: rules, attack paths, user agents, log lines. So its fields are not scored;
 *  address, headers, cookies and method are checked as on any site. The addresses open to everybody are checked in full, apart
 *  from passwords and one-time tokens, which are neither scored nor quoted in the log. */
const noScore = (targets) => targets.map((t) => `ctl:ruleRemoveTargetByTag=OWASP_CRS;${t}`).join(',');
const OPEN_API = '\\A/api/(?:auth/(?:login|passkey)|enroll|invite|reset)/?\\z';
const OPEN_ANY = '\\A/(?:api/(?:auth/(?:login|passkey)|enroll|invite|reset)|login|enroll|invite|reset)/?\\z'; // and their pages
export const DASH_WAF_RULES = [
  'SecRule REQUEST_METHOD "@rx ^(?:PUT|PATCH|DELETE)$" "id:11064,phase:1,pass,nolog,t:none,chain"',
  'SecRule REQUEST_FILENAME "@rx \\A/api/[A-Za-z0-9/_-]+\\z" "t:none,ctl:ruleRemoveById=911100"',
  `SecRule REQUEST_FILENAME "!@rx ${OPEN_ANY}" "id:11065,phase:1,pass,nolog,t:none,${
    noScore(['ARGS', 'ARGS_NAMES', 'REQUEST_BODY', 'REQUEST_URI', 'REQUEST_URI_RAW', 'REQUEST_HEADERS:Referer'])}"`,
  `SecRule REQUEST_FILENAME "@rx ${OPEN_API}" "id:11066,phase:1,pass,nolog,t:none,${noScore(['ARGS:json.password', 'ARGS:json.token', 'REQUEST_BODY'])}"`,
];

/** serial number of a device certificate as nginx writes it: hexadecimal, capital letters */
export const DEVICE_SERIAL_RE = /^[0-9A-F]{16,40}$/;
/** certificate of the authority that signs the device certificates (public part), written by devices.mjs into control/ */
export const DEVICE_CA_FILE = 'dashboard-devices-ca.crt';

/** the nginx lines. `serials`: the certificates that count, null = the site asks for none. An empty list lets nobody in.
 *  http = in front of the server block, server = in it, check = after the block lists, locations = locations of its own */
export function dashboardParts(sfx, serials) {
  if (serials === null) return { http: [], server: [], check: [], locations: [] };
  for (const s of serials) if (!DEVICE_SERIAL_RE.test(s)) throw new Error('invalid serial number of a device certificate');
  const log = `cordon_nodevice_${sfx}`;
  return {
    http: [
      `map $ssl_client_serial $cordon_device_${sfx} {`,
      '    default 0;',
      ...serials.map((s) => `    "${s}" 1;`),
      '}',
      // up="device": closed because the device has no certificate. Fail2Ban leaves these lines alone – a browser that tries again
      // must not get its owner banned, and nothing was let in
      `log_format ${log} '${CORDON_LOG_FORMAT[0]}'`,
      `                '${CORDON_LOG_FORMAT[1]}'`,
      `                '${CORDON_LOG_FORMAT[2].replace('$upstream_status', 'device')}${siteLogTail(sfx)}';`,
    ],
    server: [
      `ssl_client_certificate /etc/nginx/control/${DEVICE_CA_FILE};`,
      'ssl_verify_client optional;',
      'ssl_verify_depth 1;',
      // 495 = nginx could not verify the certificate, 496 = none (the check below)
      'error_page 495 496 = @cordon_nodevice;',
    ],
    check: ['if ($ssl_client_verify != SUCCESS) { return 496; }', `if ($cordon_device_${sfx} = 0) { return 496; }`],
    locations: [
      'location @cordon_nodevice {',
      '    modsecurity off;',
      `    access_log /var/log/nginx/cordon.access.log ${log};`,
      '    return 444;',
      '}',
    ],
  };
}
