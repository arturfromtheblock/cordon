# Cordon – dashboard internals

This folder holds the dashboard (`app/`) and the control agent (`control/`). Installation, features and operation are
described in the [main README](../README.md); this file is for working on the code.

```
Browser (LAN) ─► cordon-monitor  (Next.js, own LAN IP)
                   ├ reads the proxy's data read-only: logs, Fail2Ban, block lists, control files, certificates
                   └► cordon-control  (internal Docker network, no LAN or internet) ─► Docker socket
```

| Container | Purpose |
|---|---|
| `cordon-monitor` | Next.js standalone server behind `launch.mjs` (HTTP, or HTTPS on 443 with `MONITOR_HOSTNAME` and a certificate; host allowlist; 1 MB body limit). Reads the logs every 2 seconds into SQLite (`data/monitor.db`). The overview's long ranges (7 and 30 days) read hourly sums of the request log instead of every request; the sums are built in the background (after an update: within a few minutes, the figures are right in the meantime). |
| `cordon-control` | Plain Node ESM, no dependencies. The only container with the Docker socket; bearer token `CONTROL_TOKEN`; fixed commands on the three proxy containers only. |

## Development

Node 22.23.4 or newer (the app uses `node:sqlite`).

```sh
cd app
npm install
npm run demo                 # build + start with invented data on http://127.0.0.1:3000
npm run typecheck
npm test                     # node --test on test/*.test.ts
npm run build
node --test '../control/test/*.test.mjs'   # agent: site rules, renderer, e-mail rule, env fallback
```

`npm run demo` signs you in as `demo@example.com` / `cordon-demo`, uses `./.demo-data` (recreated on each
start, `--keep` reuses it) and never contacts a control agent. `DEMO_PORT` changes the port.

`node scripts/screenshots.mjs` takes the README screenshots from the demo (needs Playwright with Chromium; see the
header of the script).

Generated files, rebuilt by scripts and checked by tests:

| File | Script |
|---|---|
| `lib/iso-countries.ts` | `scripts/build-countries.mjs` (country names in English and German) |
| `lib/world-map.json` | `scripts/build-world-map.mjs` (Natural Earth 1:110m via world-atlas, projected at build time) |
| `lib/donate-qr.json` | `scripts/build-donate-qr.mjs` (after changing the address in `lib/donate.ts`) |

## Structure

| Path | Content |
|---|---|
| `app/app/(dash)/` | the signed-in pages: overview, requests, firewall, bans, IP page, countries, errors, threat lists, allowlist, control, sites, settings |
| `app/app/api/` | route handlers; each checks the session itself (`apiUser`), the Origin, the permission, and calls `stillAllowed` after reading the body |
| `app/app/login`, `invite`, `reset` | public pages |
| `app/components/` | client and server components (map, navigation, forms, dialogs) |
| `app/lib/` | pure logic and data access: `ingest.ts` (log reader), `queries.ts`, `auth*.ts`, `permissions.ts`, `roles.ts`, `sites*.ts`, `allowlist*.ts`, `threat.ts`, `geo*.ts`, `i18n/`, `demo*.ts` |
| `app/test/` | node tests with dummy data; `routes.test.ts` checks every route statically for the auth rules |
| `app/lib/notify/` | notifications: `config.ts` (channels, thresholds, sealed secrets), `rules.ts` (one pure function per event), `state.ts` (`alert_state`, queue, retries), `quiet.ts` (quiet hours, digest), `message.ts` (texts), `deliver.ts` and `dest.ts` (sending, address checks), `engine.ts` (the tick), `api.ts`, `view.ts`, `recent.ts` |
| `app/lib/vulns*.ts` | known vulnerabilities: `vulns.ts` (parsing, joining), `vulns-range.ts` (versions), `vulns-distro.ts` (system packages: releases, their end of support, version order of dpkg and apk), `vulns-osv.ts` (OSV.dev, KEV list), `vulns-run.ts` (when and what), `vulns-store.ts` (tables `vuln_*`), `vulns-view.ts` (texts), `vulns-tick.ts` (timer), `vulns-upload.ts` and `software-run.ts` (uploaded lockfiles, table `vuln_uploads`) |
| `app/lib/detect*.ts`, `app/lib/waf-watch.ts` | Bans › Detection: `detect.ts` (rules, the same as in `control/detect.mjs`), `detect-run.ts` (changes), `detect-file.ts` (reads `control/detect.json`), `detect-stats.ts` (figures); `waf-watch.ts` sorts hits of the watch level into the table `waf_watch`, so figures and alerts built on `waf` ignore them |
| `app/lib/login-country.ts`, `login-learn.ts`, `signins.ts` | sign-in from a new country: what a sign-in is, known countries (table `login_countries`), learning from the request log; `login-learn.ts` keeps live sign-ins waiting while that log is read; `signins.ts` connects them to the log reader and the dashboard's own sign-in |
| `app/lib/forward*.ts` | log forwarding: `forward.ts` (checks, message format), `forward-store.ts` (settings, position per table, backlog, row → entry), `forward-send.ts` (TCP, TLS, UDP), `forward-run.ts` (batches, back-off), `forward-tick.ts` (timer), `forward-view.ts` (texts) |
| `app/instrumentation.ts` | starts the log reader, threat-list updates, the notification tick, the log forwarding and (with `DEMO_MODE=1`) the demo |
| `control/server.mjs` | the agent: HTTP API, Docker calls, atomic file writes, sites tick, certificate jobs |
| `control/health.mjs`, `control/renewals.mjs` | target probe and its state machine; outcome of automatic certificate renewals |
| `control/sites.mjs` | site, ingest and stack rules plus the nginx renderer (same rules as `app/lib/sites.ts`, shared fixtures in `app/test/fixtures/`) |

Rules for new code: every page and route checks the session; sensitive writes need the step-up password; input is
validated in the dashboard and again in the agent; no `Intl` or locale-dependent text in client components (generate it
on the server or at build time); all text goes through `lib/i18n`.

## Notifications

The monitor decides, the agent only observes. Data flow: agent → files → monitor → queue → delivery.

- The agent probes every enabled site once a minute (at most 5 at a time): `timeout -k 2 10 wget` with a fixed argument
  array via `docker exec` in the nginx container, target and health path taken from the validated site. The first HTTP
  status line counts (at most 64 KiB of output is read); below 500 is up, 5xx or no answer is a failed probe, 3 in a row
  make the target `down`. The monitor decides from the count of failed probes in a row (`fails`) against its own
  threshold `targetFails`. It writes
  `control/health.json` (`{version, written, sites: {id: {state, fails, since, status, ms, checked}}}`), atomically. With
  nginx stopped the state is `unknown`. A failing Docker call is not a failed probe.
- The agent also records the outcome of its own 12-hourly site certificate renewals in `control/renewals.json` (a short
  fixed error category, never command output). The main certificate renews in the acme container and is not recorded.
- `lib/notify/engine.ts` runs one tick every 60 seconds (first after 30 seconds, never two at once; not in demo mode).
  The rules (`rules.ts`) turn database tables, `health.json` (stale after 5 minutes: no finding), `renewals.json`, the
  certificate folders, container states, update status and mode switches into findings. No finding means "cannot
  judge", never a recovery. With no enabled channel the rules are skipped. Only certificates in use are watched (the main
  and dashboard certificates, and enabled sites with their own certificate); the state of a deleted site or of a
  certificate no longer in use is dropped without a message.
- `state.ts` keeps `alert_state` (key = event and subject, active or not, since, last sent) and announces only changes,
  plus a daily reminder for expiring certificates and a one-hour pause for spikes and sign-in failures. Messages go to
  the `notifications` table (one row per channel; result `pending`, `held`, `sent` or `failed`), pruned with the event
  retention. Both tables are created by `SCHEMA`; no migration step.
- `deliver.ts` sends: retries after 1, 5 and 15 minutes, then `failed`; blocked or unconfigured destinations are not
  retried. Urgent events go first, then the oldest. At most 5 deliveries are in flight; the next one starts as soon as one
  finishes, for up to 50 seconds per tick; what is left waits for the next tick. Log lines carry the
  channel name and an error category only.
- Quiet hours (`quiet.ts`, host time zone): inside the window non-urgent messages are stored as `held` and replaced by one
  digest when it ends. `target_down`, `service_down`, `cert_renew_failed` and `tripwire_hit` are among the urgent ones and always sent at once.
- `tripwire_hit` comes from the table `waf` (rule 12101), one key per tripwire, at most one message per tripwire and hour. Channels that
  listen to `service_down` get it without a change of their settings.
- `vuln-rule.ts` works on the stored result of the vulnerability check: one key per app, package and vulnerability, a second
  one once it is exploited; new ones of one app are joined into one message. Fixed ones clear without a message.
- `login-rule.ts` reports the rows of `login_countries` marked as new (one-off), joins those of one site and pauses a site for an hour after a
  flood (five within an hour) without losing any; `forward-rule.ts` reports a receiver that has not been reached for an hour, and its recovery after a real success.
- Settings are in the `settings` table (`notify_channels`, `notify_thresholds`); secrets are sealed with
  `MONITOR_SECRET`. New events need texts in both languages (`lib/i18n/parts/notify.*.ts`), a rule and a test.

## Log forwarding

- Every 5 seconds `forward-run.ts` reads the rows after the stored position of each table (`f2b_events`, `waf`, `site_signins`, `audit`), at most
  1000 per batch, shared equally between the tables. The position moves only after `sendLines` reports success.
- One connection per batch. Success over TCP and TLS means: everything written, own side closed, the receiver closed its side without an
  error. That is the closest thing to a receipt syslog offers; a break before that repeats the whole batch. After `timeout` or `unconfirmed` the
  batch size is halved (down to 1, kept in `forward:state`) and doubles again only after a batch confirmed within 20 seconds.
- `site_signins` is written only while sign-ins are forwarded. Rows deleted by the cleanup are gone for the receiver too;
  `clampCursors` runs after every cleanup because SQLite can hand out the id of a deleted last row again.
- `test/forward.test.ts` starts its own TCP, UDP and TLS receivers with a throwaway certificate authority (needs `openssl`).

## Environment variables

The values below are read by the monitor container. `monitor/.env` is written by `setup.sh`; see `.env.example` for
descriptions. Paths are set by `docker-compose.yml` and rarely need changing.

| Variable | Meaning |
|---|---|
| `ADMIN_EMAIL`, `ADMIN_INITIAL_PASSWORD` | initial account, created on first start; the password must be changed after signing in |
| `CONTROL_TOKEN`, `CONTROL_URL` | token and address of the control agent |
| `MONITOR_SECRET` | 32 random bytes (base64), encrypts stored secrets such as the SMTP password |
| `MONITOR_IP`, `MONITOR_HOSTNAME` | the dashboard's address and optional host name (HTTPS, passkeys, links in e-mails) |
| `MONITOR_TLS_CERT`, `MONITOR_TLS_KEY` | certificate files for HTTPS (default under `data/certs/monitor/`) |
| `KEEP_REQUESTS_DAYS`, `KEEP_EVENTS_DAYS`, `VPN_PREFIXES` | defaults; Settings › System overrides them |
| `MAX_REQUEST_ROWS`, `MAX_EVENT_ROWS` | upper row limits per table (default 3,000,000 and 1,000,000) |
| `MAX_DB_MB` | upper size of the database in MB (default 4096, at least 256), checked after every log read: above it the oldest requests, WAF hits and nginx errors are deleted |
| `TZ` | time zone for display and daily figures |
| `DATA_DIR` | the monitor's own data (database, threat lists, country database) |
| `CORDON_LOGS`, `CORDON_F2B`, `CORDON_F2B_DB`, `CORDON_BLOCKLIST`, `CORDON_CONTROL`, `CORDON_CERTS`, `CORDON_SITECERTS`, `CORDON_GEO` | read-only mounts of the proxy's data |
| `NGINX_CONTAINER`, `F2B_CONTAINER`, `ACME_CONTAINER` | container names shown on the Control page |
| `CORDON_DOMAIN`, `DOMAIN` | header display while no site exists |
| `GEO_DOWNLOAD` | `0` turns off the monthly DB-IP download |
| `DEMO_MODE`, `DEMO_PASSWORD` | demo mode (only `DEMO_MODE=1` turns it on) |

The agent reads `CONTROL_TOKEN`, the container names, the data folders (`CONTROL_DIR`, `BLOCKLIST_DIR`, `INGEST_DIR`,
`SITECERTS_DIR`, `AGENT_DIR`), `MONITOR_IP`, `MONITOR_HOSTNAME` and `MONITOR_LAN_NETWORK` from `docker-compose.yml`.

## Agent API

All endpoints except `GET /health` need `Authorization: Bearer <CONTROL_TOKEN>`. Every POST takes a `by` field for the
log. Errors are `{error}` in neutral English without paths; validation errors add `field`.

| Endpoint | Does |
|---|---|
| `GET /health`, `GET /status` | liveness; container states with CPU and memory |
| `POST /containers/<name>/start\|stop\|restart` | only for the three proxy containers |
| `POST /mode` | operating mode (`mode.conf`) |
| `POST /ban`, `POST /unban` | manual block list |
| `POST /f2b/policy` | ban stages and triggers (`fail2ban-client -t` before restart) |
| `POST /geo/policy` | country filter |
| `GET\|POST /allowlist` | allowlist and its generated nginx, ModSecurity and Fail2Ban files |
| `GET\|POST /ua-rules` | user-agent rules: validate, render the nginx map entries, `nginx -t`, reload, roll back on failure |
| `GET\|POST /detect` | detection: user-agent groups, decoy path, decoy names, tripwires, watch level (`detect.json`); GET adds the decoy path per site and the size of each group; rendered into the site files, `nginx -t`, reload, roll back on failure |
| `GET /botcheck`, `POST /botcheck/reset` | bot check: whether nginx runs it and can read the key; replace the signing key |
| `POST /threat/apply` | installs the threat list prepared by the monitor, after checking every line again |
| `POST /nginx/test`, `POST /nginx/reload`, `POST /cert/renew` | maintenance |
| `GET /sites`, `POST /sites/save`, `POST /sites/delete` | sites: validate, render, `nginx -t`, reload, roll back on failure |
| `GET /software` | installed packages and Node.js version of the app behind each site and of the dashboard, read through Docker's archive API (`control/software.mjs`, lockfiles: `control/lockfile.mjs`), and the system packages of the container (`control/os-packages.mjs`); kept for 5 minutes |
| `POST /software/lock` | reads an uploaded lockfile (`{ files: [{ name, text }] }`) and answers with names and versions; keeps nothing. 422 with a short code when it cannot be used |
| `GET /routes` | pages and API paths of the app behind each site, from the route lists a Next.js build keeps (`control/routes.mjs`), read the same way; new ban paths are checked against them; kept for a minute |
| `POST /sites/cert`, `GET /sites/cert-jobs` | certificate job per site (one at a time, 10 min timeout) |
| `POST /sites/ingest-files`, `/sites/ingest-token`, `/sites/ingest-adopt` | API ingest files and token per site |
| `GET\|POST /acme` | Let's Encrypt e-mail and ACME alias; GET adds the DNS provider and which access fields are set, never a value |
| `POST /acme/dns`, `POST /acme/dns/remove` | DNS provider for new certificates with its access (`data/agent/dns.json`, 0600); remove an access |
| `GET\|POST /stack`, `POST /stack/discard` | system settings waiting for `setup.sh --apply` (`data/agent/stack.env`) |

Files are written atomically and never through symlinks (`writeAtomic`, `readRegular`); writes that touch nginx are
serialised and tested with `nginx -t` before the reload.

## Using the dashboard with another nginx stack

The dashboard expects the log format and files of this repository's nginx configuration: the `cordon` log format
(`nginx/templates/conf.d/default.conf.template`) with `geo=`, `ban=`, `mode=`, `allow=` and `host=` fields (sites add `uar=` and `bot=` at the line end), the
ModSecurity audit log as JSON in `data/logs/modsec_audit.log`, Fail2Ban's log and database in `data/fail2ban/`, and the
block lists in `data/blocklist/`. Copy those parts if you run your own nginx.
