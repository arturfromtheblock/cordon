<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" width="96" height="96" alt="Cordon logo: a dashed ring around a dot">
  </picture>
</p>

<h1 align="center">Cordon</h1>

<p align="center">A hardened entry point for self-hosted web apps, with a private dashboard to watch and control it.</p>

<p align="center"><a href="https://arturfromtheblock.github.io/cordon/">Website</a> · English · <a href="#deutsch">Deutsch</a></p>

Cordon puts nginx, ModSecurity with the OWASP Core Rule Set, Fail2Ban and Let's Encrypt in front of your apps and adds a
dashboard that shows what reaches them and what was turned away. Everything runs in Docker.

![A short tour: the overview with the flat map, the globe and the radar, then requests, firewall, bans, one address and the sites](docs/screenshots/tour.webp)

## What it is

Cordon is for people who run one or more web apps on a server at home or in an office and want to put them on
the internet without exposing the server itself. The router forwards TCP 443 to a dedicated nginx container with its
own LAN address. nginx terminates TLS, filters by country, drops banned and listed addresses, limits request rates and
runs every request through ModSecurity before it reaches an app. Fail2Ban reads the logs and bans addresses that probe,
brute-force or trigger the firewall.

The dashboard sits on a second LAN address and is not published through the proxy unless you give it a domain of its own. It
shows what the proxy is doing and lets you change it: sites, certificates, bans, country filter, operating mode, users and roles.

Cordon also runs on a rented server that has only a public address, see [Rented server](#rented-server-without-a-lan).

## Features

**Protection layers**
- TLS with Let's Encrypt certificates via DNS-01, so port 80 stays closed. DNS provider: deSEC (recommended), Cloudflare,
  Hetzner, IONOS, INWX, netcup, OVH or Route 53.
- Country filter (allow only, or block a list) with country networks from ipdeny.com.
- Block lists: Fail2Ban bans, manual bans and public threat lists (FireHOL, IPsum, Spamhaus DROP, Tor exit nodes and others,
  https only). They are optional: a new installation starts without any, the Tor exit node list is only there to switch on.
- Rate limits per address, a stricter limit on login paths, a connection limit.
- User-agent rules: requests are closed by a part of their `User-Agent` header (scanners, crawlers, script libraries,
  requests without one), with suggestions to pick from and a preview of what a rule would have hit.
- Ban paths: a request for a path only scanners ask for (`/.git/config`, `/.env`, `/wp-login.php` …) is closed and its
  address is banned on the second hit. Version control and secret files are on from the start; groups for WordPress,
  PHP tools, admin consoles and backups are one click away, and any path in a firewall hit or on an IP page can be banned right
  there (see [Ban paths](#ban-paths)).
- Detection: a shipped list of attack tools banned on the first request, a decoy path per site, decoy user names,
  tripwires (invented credentials to leave where nobody should look) and a stricter firewall level that only watches
  (see [Detection](#detection)). Every part can be switched off.
- Bot check per site: suspicious visitors, or all of them, solve a short proof-of-work task in the browser before the
  site answers. Self-hosted, no pictures to click, no third-party service.
- Attack protection (optional, off at first): an attack mode for floods from many addresses, by hand or automatic, and
  banned addresses dropped before they reach nginx (see [Attack protection](#attack-protection)).
- Works behind a protection service such as Cloudflare (optional, off at first): the visitor's real address for bans, limits and
  the country filter (see [Protection service in front](#protection-service-in-front)).
- App sign-in (optional, off at first): a login page with password and passkey in front of apps without a good sign-in of
  their own (see [App sign-in](#app-sign-in)).
- Local network only per site: the app keeps a valid certificate, but only LAN and VPN addresses reach it.
- Local networks: one table decides which addresses count as LAN or VPN (see [Local networks](#local-networks)).
- ModSecurity v3 with the OWASP Core Rule Set, per site `on`, `detect` (log only) or `off`.
- Measured firewall: [what it stops, what gets through and what it refuses by mistake](docs/waf-results.md), with a script to
  repeat the test.
- Fail2Ban jails for probes, 404 floods, rate-limit hits, failed logins, WAF blocks, ban paths and decoys. Bans go in
  stages (10 min, 1 hour, 1 day) and become permanent after repeated offences from at least two different triggers; stages and triggers
  are editable in the dashboard. Requests a browser sent for another site (`Sec-Fetch-Site: cross-site` or `same-site`:
  an image or a form on a foreign page or in an HTML mail) are banned the same way, but in jails of their own (`*-xs`)
  whose bans never become permanent; the dashboard labels them "possibly triggered by another site".

**Dashboard**
- Live world map with arcs from the source country to the proxy, plus layers for rejected traffic, rate limits, WAF
  hits, bans and all traffic. Three views, chosen per person on the map or under Settings › Appearance: the flat map,
  a dotted globe that turns to where events come from, and a radar with the proxy in the middle and rings for the
  distance.
- Pages for requests, firewall hits per rule, bans, countries, nginx errors, threat lists and the allowlist.
- Requests can be exported as CSV: every row of the current filter and range, not just the page shown. The Site column
  marks host names that belong to no site ("foreign host") and the proxy's own public addresses ("own line", e.g. a
  scanner calling the main or failover connection by its IP), set under Settings › System › Monitor.
- An IP page per address: overview, WAF hits, paths it tried and bans, with network, abuse contact (RDAP) and the actions at the
  top. For every ban it says whether it expired, was lifted by hand or ended for another reason.
  **Full report** shows everything stored about the address on one page for a chosen period, with charts, to print or
  save as PDF. The abuse report is ready to send: kinds of attack, activity per day and log lines in UTC, with values
  that look like secrets masked, a report with charts as PDF and the evidence as a CSV file to attach.
- Long lists are tables with 10 to 200 rows per page.
- Time ranges 1 h, 24 h, 7 days, 30 days. Light, dark or following the system.
- Fully usable on a phone, with four navigation styles to choose from.

**Control**
- Operating modes: normal, lockdown, maintenance, off.
- Start, stop and restart the containers; test and reload nginx; renew the certificate.
- Ban and unban addresses, edit the ban rules and the user-agent rules, maintain an allowlist that can skip single
  protection layers.
- DNS failover for two internet lines: when the main line fails, one A record at deSEC is pointed to the failover line,
  and back once the main line is stable again (see [DNS failover](#dns-failover)).

**Notifications and monitoring**
- The proxy reports by itself when something needs attention: target not reachable (and reachable again), certificate
  expiring (14 days or less, one reminder per day), failed certificate renewal, container stopped or unhealthy, attack
  spike (WAF blocks or new bans), operating mode or attack mode changed, failed dashboard sign-ins, DNS failover switched (and
  back), tripwire used to sign in, access data exported, known vulnerabilities in an app (critical, high or actively exploited), and, off by default,
  a new version.
- A successful sign-in from a country that was not seen on that site for 90 days, see
  [Sign-in from a new country](#sign-in-from-a-new-country).
- Webhook paths, both off by default: a delivery the app accepted came from an address not seen there for 90 days, or the
  proxy itself refused a delivery, see [Webhook senders](#webhook-senders).
- Log forwarding (optional): bans, firewall hits, sign-ins and the action log go to another device as syslog, see
  [Log forwarding](#log-forwarding).
- Channels: e-mail (through the SMTP settings), webhook (JSON `POST`, optional secret header) and ntfy; up to 10, each
  with its own events, language and quiet hours. Telegram, Slack and similar services connect through the webhook.
- Every site's target is probed once a minute from inside the nginx container; the Sites page shows state, response time
  and certificate expiry. A target counts as down after the set number of failed checks in a row (3 by default).
  Thresholds are editable within fixed limits.
- Quiet hours hold back everything but the urgent events (target down, service down, renewal failed, DNS failover,
  tripwire used, attack mode, access data exported) and send it as one digest when the window ends. Urgent messages are sent first. Every delivery is retried after 1, 5 and
  15 minutes; the latest ones are listed under Settings › Notifications, and admins see a hint in the header when a delivery failed.

**Sites and certificates**
- Several apps behind one proxy, each with its own domains, target, body limit, WAF mode, login paths, hidden paths and
  special upload, download or webhook paths.
- Per site: the main certificate, or its own Let's Encrypt certificate requested and renewed from the dashboard.
- The Sites page is a list with one line per site, or cards. A new site is added in a dialog with a step-by-step wizard; editing one
  opens an overview and one section per topic.
- Known vulnerabilities in the Node.js apps behind the proxy and in the system packages of their containers (Alpine, Debian,
  Ubuntu): which package is affected, which version fixes it, and whether attackers already use it, see [Known vulnerabilities in the apps](#known-vulnerabilities-in-the-apps).

**API ingest with client certificates**
- An optional extra host name per site for machine clients (agents, connectors) that only accepts clients with a
  certificate from your own CA, from allowed source addresses, and only POST on the paths you list.

**Users and roles**
- Admin, Operator and Viewer, plus custom roles built from single permissions.
- Invitations by link or e-mail, password resets, disabled accounts, session lists, passkeys.
- Per role: sign in only with a passkey, so a stolen or guessed password opens nothing.
- Choose how the dashboard is reached: local network, SSH tunnel, VPN, or (optional, off at first) a domain of its own that
  opens with a passkey only, on request also only for devices with a certificate. See [Access to the dashboard](#access-to-the-dashboard).
- Sensitive changes ask for the password again; every change is written to the action log.

**Backup**
- One encrypted file per night with settings, sites, users, rules and certificates, written into a folder of your choice.
  Only the private key, shown once, opens it. `restore.sh` tests a backup or brings it back on a new server.
- All settings as one file to export and import: readable without access data, or complete with passwords, tokens and keys and then
  always encrypted (see [Export and import settings](#export-and-import-settings)).

**Languages**
- English and German, chosen per user.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/overview-globe.png" alt="Overview with the globe"></td>
    <td width="50%"><img src="docs/screenshots/overview-radar.png" alt="Overview with the radar around the proxy"></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/overview-dark.png" alt="Overview with the flat map"></td>
    <td><img src="docs/screenshots/overview-light.png" alt="Overview in light mode"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><img src="docs/screenshots/overview-de.png" alt="Overview in German" width="50%"></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/requests.png" alt="Requests"></td>
    <td><img src="docs/screenshots/firewall.png" alt="Firewall: hits per rule and latest hits"></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/bans.png" alt="Bans with stages and end times"></td>
    <td><img src="docs/screenshots/ip.png" alt="IP page with timeline and abuse contact"></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/sites.png" alt="Sites"></td>
    <td><img src="docs/screenshots/settings-system.png" alt="Settings, System"></td>
  </tr>
</table>

<table>
  <tr>
    <td width="25%"><img src="docs/screenshots/phone-overview.png" alt="Phone: overview"></td>
    <td width="25%"><img src="docs/screenshots/phone-defense.png" alt="Phone: defense pages"></td>
    <td width="25%"><img src="docs/screenshots/phone-quick-action.png" alt="Phone: quick actions"></td>
    <td width="25%"><img src="docs/screenshots/phone-sites.png" alt="Phone: sites"></td>
  </tr>
</table>

All screenshots and the tour at the top come from the demo mode with invented data
(`node monitor/app/scripts/screenshots.mjs`, `node monitor/app/scripts/tour.mjs`).

## How it works

![Architecture: the router forwards TCP 443 to cordon-nginx; fail2ban, acme, the dashboard and the control agent run next to it](docs/architecture.svg)

- **cordon-nginx** has its own address in your LAN (macvlan), so the router forwards to that address and the host stays
  out of sight. It reaches the apps over an internal Docker network named `cordon`.
- **cordon-fail2ban** reads the nginx and ModSecurity logs and writes block lists that nginx includes.
- **cordon-acme** runs acme.sh and proves domain ownership with a TXT record in a small deSEC zone (DNS-01). Your domain
  stays with its current DNS provider; only a CNAME per name points to deSEC. [Other DNS providers](#other-dns-providers)
  work too, with or without such a zone.
- **cordon-monitor** reads the logs into SQLite every 2 seconds and serves the dashboard on its own LAN address.
- **cordon-control** is the only container with access to the Docker socket. It accepts requests only from the dashboard
  (bearer token), runs a fixed set of commands on the three proxy containers, and writes the generated nginx and
  Fail2Ban files.
- **cordon-drop** exists only while [early dropping](#attack-protection) is on.

## Requirements

- A Linux host with Docker and Docker Compose v2.
- One or two free addresses in your LAN: one for nginx, one for the dashboard. They can share a network interface.
- A network interface that supports macvlan.
- For Let's Encrypt: a free [deSEC](https://desec.io) account for the DNS-01 challenge (or an API access at one of the
  [other DNS providers](#other-dns-providers)), and access to your domain's DNS records. Without it nginx serves a self-signed certificate.
- A router where you can forward TCP 443.

No LAN, only a public address? Then see [Rented server](#rented-server-without-a-lan); addresses, macvlan and router do not apply there.

## Quick start

```sh
git clone https://github.com/arturfromtheblock/cordon.git && cd cordon
sudo ./setup.sh               # the wizard: asks for the values and writes .env and monitor/.env
sudo ./deploy.sh --rebuild    # builds the images and starts everything
```

The wizard first asks for the language (English or German) and whether Cordon runs in your own network or on a
[rented server](#rented-server-without-a-lan). In your own network it detects your interface, subnet and gateway, proposes two
free addresses (checked with ping), and asks for DNS servers, time zone, the admin e-mail, an optional deSEC token with
ACME alias and Let's Encrypt e-mail (another DNS provider is chosen later in the dashboard), an optional first site (domain
and target), and whether updates [download ready-made images](#ready-made-images) (default: no, this server builds them).
At the end it prints the dashboard address and the initial password. `sudo ./setup.sh --defaults` does the same without
questions, from environment variables (`LANG_UI=de` for German).

Then open the dashboard (`http://<dashboard IP>/`), sign in and set your own password. The **setup assistant** opens and
leads through seven steps. None is required, "Later" leaves it, and it continues where it stopped:

1. **Language** of the dashboard, English or German.
2. **Basics:** the addresses from the wizard, your own public address, local networks.
3. **E-mail** (optional) for invitations and messages.
4. **Certificates:** DNS provider and Let's Encrypt e-mail.
5. **Sites:** add one app after the other and request a certificate for each (try the staging switch first). A first site
   given to the wizard is listed and can be taken over. Only domain and target (`container:port`) have to be filled in;
   everything else starts with values that fit most applications. The app has to be in the Docker network `cordon`
   (`networks: [cordon]` with `external: true` in its compose file).
6. **Features:** rate limits and bans protect from the start; the firewall of a new installation only logs until it is
   switched to Block (see below). Everything optional is off until it is chosen here, with one button for the recommended
   ones: attack tools, secret files, decoy path, sign-ins from new countries, nightly firewall update, regular checks.
7. **What is left:** run `sudo ./setup.sh --apply` if saved settings wait for it, create the CNAME records listed there
   (only with an ACME alias), point each domain's A record to your public IP and forward **TCP 443** on the router to the
   nginx address. Port 80 is not needed.

The **Getting started** card on the overview shows what is still open. The assistant can be opened again under Settings ›
System. An update from an earlier version changes no setting and does not open it.

If the wizard set up a first site (`DOMAIN` in `.env`), `sudo ./cert.sh --test` and then `sudo ./cert.sh` issue the main
certificate for that domain; without `DOMAIN`, `LETSENCRYPT_EMAIL` and `ACME_ALIAS` in `.env`, cert.sh stops and points to the
Sites page (with another DNS provider it needs no `ACME_ALIAS`).

Let the firewall only log for a few days, check the Firewall page for false positives from your own app (a hit can
be excluded for its site right there), then switch it to Block under Settings › System and run `sudo ./setup.sh --apply`.

### Rented server without a LAN

Cordon also runs on a VPS or root server that has nothing but a public address. Choose "rented server" in the wizard, or
without questions:

```sh
sudo NET_MODE=hosted ADMIN_EMAIL=you@example.com ./setup.sh --defaults
sudo ./deploy.sh --rebuild
```

nginx then listens on port 443 of the server's public IPv4 address. The dashboard is **not public** unless you give it a
[domain of its own](#access-to-the-dashboard) later. It listens on
`127.0.0.1` only and is reached through an SSH tunnel from your own computer:

```sh
ssh -L 8080:127.0.0.1:8080 USER@SERVER        # leave it open, then: http://localhost:8080/
```

**Dashboard over a VPN instead** (WireGuard, Tailscale …): enter the server's address in the VPN, such as `10.8.0.1`, in
the wizard, or later under Settings › System › Network, and run `sudo ./setup.sh --apply`. Public addresses are refused, and so is a private
address on the internet interface, because many clouds map the public address to it. The address has
to exist before Docker starts; if the VPN comes up later, the dashboard container does not start. A machine in the same network segment as the
server can send packets for the VPN address straight to it and would see the sign-in page. This rule closes that (`wg0` = VPN
interface; it does not survive a restart by itself):

```sh
iptables -I DOCKER-USER ! -i wg0 -p tcp -m conntrack --ctorigdst 10.8.0.1 --ctdir ORIGINAL -j DROP
```

What to watch on such a server:

- **DNS:** an A record per domain to the public address, no AAAA record. Cordon answers over IPv4 only here.
- **Firewall:** allow TCP 443 at the provider. Port 80 is not needed.
- **Apps must not publish ports** (`ports:` in their compose file). Docker opens published ports past `ufw`, and visitors
  would get around Cordon. The Docker network `cordon` is enough.
- **Nothing counts as local** until a network is entered under [Local networks](#local-networks). Until then lockdown and
  maintenance shut everyone out of the sites, and a site set to "Local network only" answers nobody. The dashboard is not affected.
- **VPN clients** appear with their own address only if the VPN does not rewrite it (Tailscale as a subnet router does unless it runs with `--snat-subnet-routes=false`).
- **A container that calls its own public domain** gets no answer (444). Let apps talk to each other by container name.
- **Docker** 28 or newer is recommended: older versions let machines in the same network segment reach ports published on `127.0.0.1`.
  Rootless Docker and `"iptables": false` do not work, because nginx would no longer see the visitors' addresses.
- **Your own `docker-compose.override.yml`** has to be added to `COMPOSE_FILE` in `.env`.

HTTPS and passkeys for the dashboard work here too: set a host name, point it to `127.0.0.1` (tunnel) or to the VPN address, and use
port 8443, for example `https://cordon.example.com:8443/`.

An installation keeps its kind. To move from your own network to a rented server or back, set Cordon up anew; a backup made on the
other kind is not converted, the addresses in `.env` and `monitor/.env` have to be adjusted by hand.

### DNS for the DNS-01 challenge

1. Create a zone at deSEC for a subdomain you will use only for challenges, e.g. `acme.example.com` (the ACME alias),
   and a token under Token Management.
2. At your domain's DNS provider:

| Name | Type | Target |
|---|---|---|
| `acme` | NS | the deSEC name servers (`ns1.desec.io.`, `ns2.desec.org.`) |
| `_acme-challenge.app` | CNAME | `_acme-challenge.acme.example.com.` |

Add one CNAME per domain that gets a certificate. `dig NS acme.example.com +short` should list the deSEC servers.

This is the recommended way: the token on the server reaches only the challenge zone, never your domain.

### Other DNS providers

Settings › System › Certificates has a choice of the DNS provider for new certificates. Two ways:

- **Directly in the domain's zone** (forwarding zone left empty): no CNAME and no second account. Whoever gets hold of the
  access can usually change the whole domain, so limit it as far as the provider allows.
- **With a forwarding zone**: a CNAME per domain as above, `_acme-challenge.app` → `_acme-challenge.<forwarding zone>`; the
  zone is held at the chosen provider and the access only has to reach it.

| Provider | Access | Limit it to | Waits |
|---|---|---|---|
| deSEC | token, set with `sudo ./setup.sh --apply`; always with the ACME alias | the challenge zone | 5 min |
| Cloudflare | API token | Zone › Zone › Read and Zone › DNS › Edit for the one zone | 1 min |
| Hetzner | API token (Read & Write) of the project in the Hetzner console that holds the zone | a project of its own for the zone; tokens of the former DNS console (switched off in 2026) do not work | 2 min |
| IONOS | API key: prefix and secret | not possible, reaches all domains of the account | 3 min |
| INWX | user name, password, two-factor secret if it is switched on (the long key, not the six-digit code) | a sub-account with DNS rights only | 3 min |
| netcup | API key (64 characters), or the older key with API password and customer number | not possible with the older key | 7 min |
| OVH | region, application key, application secret, consumer key | GET, POST and DELETE on `/domain/zone/<domain>` and `/domain/zone/<domain>/*`; validity "Unlimited", or the renewal fails later | 2 min |
| Route 53 | access key of an IAM user | `route53:ChangeResourceRecordSets`, `ListResourceRecordSets` for the hosted zone, `ListHostedZones` for all | 1 min |

acme.sh 3.1.8 picks the wrong domain in a netcup account with several domains (its issue 7544). Cordon corrects this with
`monitor/control/dns_netcup.sh`.

"Waits" is the time between creating the record and the check by Let's Encrypt. Try the staging switch first, with a new site or a test domain:
on a site in use the untrusted test certificate replaces the real one.

- One provider at a time is used for new certificates, also by `cert.sh`. Existing certificates keep renewing the way they
  were issued: the earlier access stays until no certificate needs it and is then deleted by itself. A failed request changes nothing about them.
- **Remove access** deletes it at once. Certificates that were requested with it no longer renew.
- An access is checked when a certificate is requested, not when it is saved. It lies in `data/agent/dns.json` and, for
  the renewals, in `data/acme/account.conf`; both are readable only by root and part of the encrypted backup. nginx never
  gets it, and the dashboard, the logs and the action log show at most which fields are set.
- After going back to a version before v1.2.3, existing certificates keep renewing; new ones use deSEC again.

## What you set where

| Where | What | Takes effect |
|---|---|---|
| Dashboard | sites (with the health path), site certificates, API ingest, notification channels, events, thresholds and quiet hours, bans, ban rules, country filter, allowlist, threat lists, operating mode, users and roles, e-mail, Let's Encrypt e-mail, DNS provider for certificates with its access and ACME alias, retention, encrypted backup, export and import of the settings, local networks, location on the map, own public addresses, nightly firewall update, regular checks (new versions, known vulnerabilities), DNS failover, protection service in front, sign-ins from new countries, log forwarding, log rotation (size, old copies, rotate or delete now), appearance, language | at once |
| Dashboard, then `sudo ./setup.sh --apply` | proxy and dashboard addresses (on a rented server: address and ports of the dashboard), interface, subnet, gateway, DNS, time zone, WAF engine and paranoia level, anomaly thresholds, Fail2Ban exceptions, deSEC token, dashboard host name, app sign-in on or off | on the host, after `--apply` shows old → new and you confirm |
| Only on the host | `CONTROL_TOKEN`, `MONITOR_SECRET`, the initial admin password, own error pages (`PAGES_DIR`), container names | edit `.env` / `monitor/.env`, then `sudo ./deploy.sh --rebuild` |

Values from Settings › System wait in `data/agent/stack.env` until you run `--apply`. `deploy.sh` reminds you while
something is pending. `--apply` validates every line again, backs up both `.env` files, and recreates networks and
containers only when network values changed.

## Sites and certificates

A site is one app behind the proxy. The Sites page lists them one line each, or as cards (chosen per person); "Details"
opens the rest of a site. New sites are added with a step-by-step wizard in a dialog. "Edit" on an existing one opens its
own view: an overview of every value, and one section each for basics, firewall, sign-in, bots, paths and sizes,
certificate and headers, ingest host and vulnerabilities. Changes in several sections are saved together. Each setting has an info button (ⓘ) that explains what it does, what to enter
and its default. "Next" in the wizard checks the site with the same rules as saving, without saving anything. Its
settings:

| Setting | Values |
|---|---|
| Domains | 1–10 host names, unique across all sites |
| Target | `host:port` on the `cordon` network, e.g. `app:3000` |
| Profile | `generic`, or `nextjs` (static assets under `/_next/static/` skip the WAF and are cached) |
| WAF | `on`, `detect` (log only), `off` |
| Body limit | 1–1024 MB |
| Certificate | `shared` (the main certificate, e.g. with several names) or `own` |
| Additional request methods | `PUT`, `PATCH` and `DELETE`, each on its own; default none. GET, HEAD, POST and OPTIONS always pass, any other method is refused by the WAF (rule 911100, 403). A ticked method only skips this one rule, every other rule still checks the request. Webhook paths pass on POST only, download paths do not take these methods, and upload paths take every method because the WAF is off there. On login paths they count like POST for the rate limit and for failed sign-ins. The site form shows how often the WAF refused one of them in the last 30 days (counted from v1.2.3 on; fewer days when the logs are kept for a shorter time). A version before v1.2.3 drops the ticks as soon as a site is saved there |
| Login paths | up to 10 prefixes with a strict rate limit for POST, PUT, PATCH and DELETE |
| Failed sign-in | which answers to a POST, PUT, PATCH or DELETE on a login path count as a failed sign-in (400, 401, 403, 422; default 401 and 403). nginx marks them in the access log (`login=1`), Fail2Ban's jail `cordon-auth` bans on the mark – on every site |
| Local network only | the site answers only addresses from the [local networks](#local-networks), the same ones lockdown and maintenance let through. Every other connection is closed without an answer (444), the allowlist included; webhook paths too. The certificate is issued via DNS-01 and stays valid. An ingest host of the site keeps its own access rules. Default off; the Sites list marks such a site `LAN only` |
| Hidden paths | up to 20 prefixes that answer 404 from outside (e.g. `/api/health`), for Next.js also the data files of these pages. Only these addresses: a page the application also serves under another one (`/index.php/…`, `/admin.json`, a Next.js server action called from an open page) has to be protected in the application or with the [sign-in](#sign-in-in-front-of-a-site) |
| Health path | the path the once-a-minute target probe requests, default `/`. Any answer below 500 counts as reachable; no answer or 5xx counts as a failed probe, and the target is reported down after 3 in a row. Not part of the nginx configuration |
| WAF exceptions | for this site only: bundles for Next.js and better-auth, parameters with free text (the command-injection rules skip them), paths whose request the WAF does not read. Rendered into the site's server block – nothing an application needs applies to the other sites |
| Single exceptions | false positives taken out on the Firewall page ("Exclude" on a hit, permission `sites` and the password): one rule of the Core Rule Set stops checking one path of this site – only the parameter, cookie or header the hit names when there is one. Up to 30 per site, listed and removable in the site form. The blocking rules (949110, 959100) and the proxy's own rules cannot be excluded |
| Response headers | frame protection (`app decides`, `deny`, `own site only` – X-Frame-Options plus `frame-ancestors`, the application's X-Frame-Options is replaced), search engines kept out (X-Robots-Tag and a robots.txt answered by nginx; when off, robots.txt is the application's), a Permissions-Policy that switches off camera, microphone, location, payment and USB. HSTS, X-Content-Type-Options and Referrer-Policy are always sent; the proxy's own error pages are never shown in a frame |
| Do not cache pages | every HTML answer (`Content-Type: text/html`, 304 answers included) carries `Cache-Control: no-cache`, replacing the application's own value (an application's `no-store` is kept, it is stricter), so browsers revalidate a page before showing it and never start an old page whose scripts were replaced by an update. Scripts, styles, images and the hashed files under `/_next/static/` keep their cache times. A 304 without a content type counts as a page when the application sends no `Cache-Control` with it. Default off: the application decides |
| User-agent rules | whether the rules under Bans › User agents apply to this site (default on) |
| Sign-in in front of the site | `None` (default), `Whole site` with up to 20 free paths, or `Only paths` with up to 20 protected paths and everything below them. How it behaves: [Sign-in in front of a site](#sign-in-in-front-of-a-site); setting it up: [App sign-in](#app-sign-in) |
| Bot check | `off` (default), `suspicious visitors` or `all visitors`; how long a passed check stays valid (1–168 hours, default 24); up to 20 paths without check (webhooks, public API, feeds) |
| Special paths | up to 20 upload paths (WAF off, no buffering, up to 16 GB, long timeout), download paths (no buffering) or webhook paths (POST only; HEAD, which some services use to check the address, is answered with 200 by the proxy itself; WAF and bot check off, 1–16 MB, 5–120 s timeout, own rate limit of 50 requests per second with bursts up to 500 per address; the proxy answers 503 with Retry-After instead of 429, so senders retry). A webhook path can accept deliveries from any address, see [Webhook senders](#webhook-senders); default off |

Sites are stored in `data/control/sites.json`. The control agent renders one nginx server block per site, runs
`nginx -t`, reloads, and restores the previous files if the test fails. Without any site, nginx serves the app from
`DOMAIN` and `UPSTREAM` in `.env`, so older installs keep working unchanged.

A site with an own certificate gets a job in the dashboard: acme.sh issues it through the chosen DNS provider and installs it to
`data/sitecerts/<site>/`; the agent renews it every 12 hours when due, and nginx reloads by itself when the file
changes.

### Sign-in in front of a site

A site can ask for a sign-in before a request reaches its application. This needs a **login address**: a site of the kind
`login` with exactly one domain, e.g. `login.example.com`. It covers `example.com` and every name below it, so one session is
valid for all protected sites there. Up to five login addresses, none below the domain of another; names directly below a shared suffix
(`login.co.uk`, `login.duckdns.org`) are refused, browsers accept no cookie for them.

- **Closed by default.** nginx asks the sign-in service for every request of a protected site, static files of the
  application, uploads, downloads and WebSocket connections included. Service stopped, no answer or an unexpected one: 503, never the application.
- **What needs no sign-in:** webhook paths (the application has to check its key), the address of the bot check, and the "Free paths".
  A free path is one exact address without wildcard. Another spelling (`/HEALTH`, `/health/`, `/%68ealth`) needs the sign-in, and so does a Next.js server action or (profile `nextjs`) a form sent to it.
- **Order:** country filter, bans, `Local network only`, the operating mode, hidden paths, rate limits, WAF and bot check work as before and come first or in addition.
- **Without a session** page views are sent to the login address; every other request (scripts, POST, API clients) gets a 401. CORS preflights and
  API clients without a cookie need a free path. Signed in, but without permission for the site: a 403 page of its own with a button to change the account.
- **The application** never sees the sign-in cookie `cordon_login`. Headers such as `Remote-User` or `X-Forwarded-User` are removed. The sign-in
  does not tell the application who is there; it keeps its own accounts.
- **`Only paths` is the weaker choice.** `/admin` covers `/admin`, `/admin/…`, `/admin.json` and the page data of Next.js, in upper or lower case. An
  address in an unusual spelling needs the sign-in as well. Cordon cannot know other ways to the same content: an API under another path,
  language prefixes (`/de/admin`), pages chosen by a parameter (`/?page=admin`), or Next.js server actions, which can be called from any page.
  List them all, or protect the whole site.
- A refused request is logged with `up="login"` and counts in no jail. Wrong passwords at the login address count in `cordon-auth`.
- **Names below the domain that do not run behind Cordon** receive the sign-in cookie too: browsers send it to every name below the domain of the login
  address. Where somebody else runs such a server, use a part of its own, for example `login.apps.example.com` for `*.apps.example.com`.
- After 5 wrong passwords within 2 minutes the sign-in service refuses the address (not the person) for 5 minutes. It also limits reset mails per address, but not
  per person: many addresses together could fill somebody's mailbox.
- A WebSocket connection that is open stays open after signing out, until one side closes it.

## Known vulnerabilities in the apps

Cordon compares the software of the apps behind it with public vulnerability data and shows the result on the Sites page (line
"Software" on each card, badge next to the site name) and, for Cordon itself, under Control › Updates.

- **What is read:** the app's `package.json`, the `package.json` of each package named there, and the Node.js version of the
  container. The control agent reads these files through Docker's archive interface. Nothing is started in the app's container.
  A lockfile adds what is missing there, see [below](#lockfile-for-bundled-packages). From every container, also of apps that are
  not Node.js, it reads the name and version of the operating system and the package manager's list of what is installed, see
  [System packages](#system-packages).
- **What is sent:** package names and versions, `node` with its version, and the system packages with the release of the system, to [OSV.dev](https://osv.dev) (run by Google). No site names, domains
  or addresses. Left out are packages from a file, a Git address, a workspace
  or another registry, and packages marked private or restricted. Cordon sees that from `package.json` and from npm's own list in
  `node_modules` or a lockfile. Without them, and with pnpm, whose lockfile usually does not name the registry: a package of your own that is written like one from npm and
  not marked `"private": true` is asked for by its name. The entries
  are matched with the [list of exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of the US agency CISA (its copy on GitHub, once a day).
- **Switch:** Settings › System › Regular checks. Off on a new installation until it is chosen, on after an update from an earlier version.
- **When:** every 6 hours, and within about an hour after an app was updated. The dashboard needs internet access to `api.osv.dev` and
  `raw.githubusercontent.com`.
- **When a check fails**, the last result stays with its date and the page says so. "No known vulnerabilities" appears
  only after a check that worked, is at most 12 hours old and saw packages of the app, and never for a system that no longer gets
  security updates.
- **Notification:** "Known vulnerability in an app" is sent once per app and vulnerability when it is critical, high or actively
  exploited, and again when a known one becomes actively exploited. New ones of the same app come in one message.

### System packages

The container of every app, and of Cordon's dashboard, is also checked for the packages of its operating system, such as OpenSSL or the C library. That
works for releases of Alpine, Debian and Ubuntu, including small images without a package manager (distroless).

- **What counts:** a vulnerability for which the distribution has a fixed version, or one that is actively exploited. Only these are in the number, the badge and the
  notification (one line per app for the whole system). Distributions also list many that have no update yet. They are folded away, with the
  names of the packages, and do not count, because there is nothing to install.
- **What to do:** the fixed versions come with a newer image. Pull the app's current image, or rebuild your own with `docker build --pull`.
- **Release without security updates:** the databases stop listing new vulnerabilities for it. Cordon says so and does not report "none known".
- **Left out:** the kernel, which is the host's, and entries the distribution calls unimportant for its package. Rolling releases (Alpine edge,
  Debian testing) have no database.
- **Names:** compared are source packages (`openssl` for `libssl3`). Packages you built yourself are asked for by their name as well.

### Lockfile for bundled packages

Slimmed-down builds such as `output: 'standalone'` of Next.js put many packages into the built code and leave out their folders. `package.json` often names
only a range like `^4.0.0`, so Cordon lists these packages as "not readable" and does not check them. The lockfile names every version, also those of the
packages your packages bring along. There are two ways to give it to Cordon:

1. **In the image (recommended):** copy it next to `package.json` in the last stage of the app's Dockerfile. It then always belongs to the running
   version, and there is nothing to do after an update.

   ```dockerfile
   COPY package-lock.json ./
   ```

2. **Upload:** Sites › Edit › Vulnerabilities, with the permission "Sites" and the password. For `yarn.lock` (and `package-lock.json` of npm 6 and older) choose
   `package.json` as well. Cordon keeps names, versions and the date, not the file. After an update of the app, upload the new file: when a
   version in it differs from one read in the container, Cordon stops using it and says so. A change that only concerns bundled packages cannot be noticed that way.
   For an app outside of Docker or on another machine there is nothing to compare with; the page then reminds you after 30 days.

Read are `package-lock.json` and `npm-shrinkwrap.json`, `pnpm-lock.yaml` (format 5 to 9) and `yarn.lock`, up to 8 MB. What was read from the container always
comes first. After a complete `npm ci` in the image no lockfile is needed, because npm leaves its own list in `node_modules`.

Indirect packages are marked with the package that brings them along. Those with only medium or low findings are folded away on the page; the
notification covers critical, high and actively exploited ones, like for direct packages. Development packages and packages for other operating systems are left out.

If a vulnerability is already being exploited and the app cannot be updated at once, limit the site to the local network or switch it off in its
settings, or use maintenance mode. Cordon does not update the apps.

Limits: of the apps themselves only Node.js ones are checked; programs copied into an image without a package manager are not seen. Without an uploaded lockfile the app has to run in a container on the same host, found by the site's target (container name,
alias or address in Cordon's Docker networks). Entries rated only with CVSS 4 are shown as "not rated". Without a lockfile only direct dependencies are
checked, and one the build has bundled only when `package.json` names its version exactly.

## Access to the dashboard

Settings › Access shows every way to the dashboard and its state. They can be combined.

| Way | Where | Needs |
|---|---|---|
| Local network | your own network | nothing, always on |
| SSH tunnel | [rented server](#rented-server-without-a-lan) | SSH access to the server, always on |
| VPN | your own network, or a rented server with the dashboard on its VPN address | a VPN you run |
| Domain of its own | both, off at first | a free host name such as `cordon.example.com` with a DNS record, and a passkey |
| Device certificate | extra lock for the domain, off at first | a certificate file on every device |

**Domain of its own.** Enter the host name under Settings › Access. nginx then serves the dashboard like a site, with bans, country filter,
firewall and limits. Differences:

- Passwords are refused there. The first passkey comes from a one-time link (15 minutes, one use) that Settings › Access and
  Settings › Your account create over one of the other ways. A passkey belongs to one address, so the one for the domain is separate.
- Without a session only the sign-in page and its addresses answer. This is checked in front of the application as well as inside it.
- Lockdown and maintenance do not close it, so that they can be ended. It is not exempt from the country filter: abroad it answers
  only if that country is allowed.
- On a rented server, invitations and password resets point to this domain. A password reset also removes the person's passkeys for it.
- It never replaces the other way in. If something goes wrong, use the local network, the VPN or the SSH tunnel and switch it off there.

**Device certificate.** Create a file per device under Settings › Access, install it with the password shown once, then switch on "Require a device
certificate". Every other device gets no answer at all, not even the sign-in page. Certificates last two years; removing a device
closes the domain to it at once. The key that signs them stays in `data/agent`, readable by root only.

**Which to choose.** The fewer people can knock, the better: the tunnel or a VPN shows nothing to the internet. The domain is the convenient way without
extra software, and with device certificates strangers see as little as with a VPN. The host name itself is not secret: a certificate
of its own is listed in public certificate logs; the shared wildcard certificate does not reveal it.

nginx reaches the dashboard through a socket in `data/dashboard/run`, not over a network. After an update from an earlier version, run
the full `sudo ./deploy.sh` once so that nginx has that folder.

## User-agent rules and bot check

**User-agent rules** (Bans › User agents) are one list for all sites. A rule is a plain part of the `User-Agent` header,
compared without regard to case – no regular expressions – with one of two actions:

- `Block`: the connection is closed without an answer (444), like a ban.
- `Check`: the client gets the bot check, on sites whose bot check is on.

A switch closes requests that send no `User-Agent` at all. Suggestions add common scanners, AI crawlers, SEO crawlers or
script libraries in one click; before a rule is saved the dialog shows how many requests of the last 24 hours it would
have hit, and a text that is part of what ordinary browsers send is refused. Up to 200 rules. Changing them needs the
permission `ban_rules` and the password.

Rules never apply to LAN and VPN addresses, allowlisted addresses or the ingest hosts. A hit does not ban the address:
the header is whatever the client claims, so bans keep coming from behaviour (WAF hits, probes, limits). The access log
marks a closed request with `uar=1`.

**Bot check** (Sites › a site › Bot check). A visitor who has to be checked gets a small page instead of the site
(HTTP 403, not cached). Its script solves a proof-of-work task (SHA-256, about a second on a desktop, a few on a phone), posts the
solution to the proxy and receives a cookie; the page then loads again by itself. The cookie is signed and bound to the
address, the browser's `User-Agent` and the site (`HttpOnly`, `Secure`, `SameSite=Lax`).

- `Suspicious visitors`: a user-agent rule with the action `Check` matched, the `User-Agent` is not a browser's or names
  an automation tool (headless Chrome, Selenium, Playwright …), or `Accept-Language` or `Accept-Encoding` is missing.
- `All visitors`: everyone without a valid cookie. This keeps out search engines and every client without JavaScript.
- Only page views (GET that accepts HTML) show the page; other requests without a valid cookie get a plain 403. API
  clients, webhooks and feeds therefore need a path without check, or an allowlist entry.
- LAN, VPN and allowlisted addresses are never checked.
- A check that was not solved does not ban the address; a wrong or forged solution counts like a probe (jail
  `cordon-probe`). The access log marks the check's own answers with `bot=c` (page shown), `bot=d` (refused without
  page), `bot=p` (passed) and `bot=f` (wrong or forged solution); the site card counts them.
- Attack and probe paths (`/.env`, `/wp-login.php` …) are not checked: they keep their 444, so scanners are banned as
  before.
- Site icons and web app manifests are never checked (GET and HEAD only, exactly these names at the root):
  `/favicon.ico|svg|png`, `/icon.svg|png`, `/apple-icon.png`, `/apple-touch-icon.png` with its size and `-precomposed`
  variants, `/manifest.webmanifest`, `/site.webmanifest`. Browsers fetch them in a context of their own (Safari: without
  the site's cookies and with another `User-Agent`), so they could never pass the check. WAF, bans, country filter,
  limits and modes still apply to them.
- A path without check cannot start with `*`.

The check runs in nginx's script module (njs, part of the nginx image, loaded by the container's entrypoint). The signing
key lives in `data/control/botcheck.key`, readable for nginx only; "Reset all checks" under Bans › User agents replaces
it, so every visitor is checked again. When the module or the key is missing, sites are served without the check and the
dashboard says so; a key nginx cannot read is also reported in nginx's error log.

What it does and does not do: it stops scripts, scanners and simple bots that do not run JavaScript, and makes mass
requests cost computing time. A real browser driven by automation solves the task like any other browser, and so does
a script written to compute the task – the check filters, it does not prove a person.

## Ban paths

**Ban paths** (Bans › Ban paths) are one list for all sites, up to 400 rules. A request for one of these paths is closed
without an answer (444), and Fail2Ban's jail `cordon-trap` bans the address on the second hit within 10 minutes, with
the usual stages (one request alone – a link or an image on a foreign page – does not ban). A rule
is a path pattern, compared without regard to case after nginx has decoded the path (`/%2egit/config` hits `/.git/`):

| Pattern | Hits |
|---|---|
| `/.env` | exactly this path |
| `/.git/` | (ends in `/`) the folder and everything in it |
| `*` | any characters inside one path segment: `/.env.*`, `/*.sql` |
| `**/` at the start | at any depth: `**/.env` also hits `/app/.env` |

A path can also be banned right where it shows up: every WAF hit (Firewall and the page of an address) and every path an
address tried has **Ban path…**, with the path filled in and, where it fits, the same file in every folder
(`**/config.json`) or the whole hidden folder (`**/.git/`) as the wider choice. Several paths of a table can be banned in
one go; only hits on the path itself (not on a parameter) and paths nobody answered are offered there. The check below
applies to all of them; a path an app uses says so instead of the button.

Rules come in groups that are added in one click. The setup assistant offers the version control and secret file groups (`**/.git/`,
`**/.env`, `**/.aws/`, `**/id_rsa` …); a new installation starts without rules, one from before v1.2.3 keeps its own. More groups: WordPress, PHP tools and script files, admin consoles, products and
devices, credentials and configuration files, backups and archives, AI tools, and API endpoints (only for installations
whose applications offer none of them).
Patterns that are too broad, hit paths ordinary visitors request or hit a path one of the sites uses (sign-in, special,
hidden and health paths) are refused. Before a rule is saved the dialog shows what it would have hit in the last
24 hours and says **OK** or **STOP**: STOP when the path is entered for a site, is a page or an API path of the app (read
from its build – Next.js apps only), or was answered by an app with content in the kept request log. A redirect does not
count, because apps with a sign-in redirect every unknown path. A template leaves stopped paths out; only a STOP from the
request log can be overruled, for one path at a time. The table shows the newest rules first, 10 to 200 per page. Rules in
force that an app needs by now are marked in it; those on another page are named above the table. Changing them needs the permission `ban_rules` and the
password. The jail "Ban paths" under Bans › Rules can be switched off or set to more hits.

Ban paths never apply to LAN and VPN addresses, allowlisted addresses or addresses that are already banned. Hits are
written to a log of their own (`cordon.trap.log`), which only this jail reads; the access log keeps the 444 line.

## Detection

**Detection** (Bans › Detection) recognises attackers by what no visitor does. Its five parts apply to all sites. Attack
tools, the decoy path and the watch level are on after an update from an earlier version; on a new installation everything is off until it
is chosen. Changes need the permission `ban_rules` and the password.

| Part | What it does |
|---|---|
| Attack tools and crawlers | A list of user agents shipped with Cordon, in four groups. Attack tools (sqlmap, nikto, nuclei …) are closed and banned on the first request, except on webhook paths. Website copiers, SEO and monitoring services and AI crawlers are off by default and only closed when switched on. A name counts as a whole word. Own user-agent rules come first. |
| Decoy path | Each site gets a path that does not exist, such as `/backup-4c1e90b7/`. Only `robots.txt` mentions it, as a path not to open. A program that opens it is closed and banned; a browser gets a 404 page and is banned on the second hit. Search engines, link previews and mail programs, known by their user agent, only get the 404 page. |
| Decoy names | User names nobody has but attackers try first, such as `admin`. A sign-in with one is refused (403) and banned. Up to 50 names; empty at the start. |
| Tripwires | Cordon invents a user name to store in a password manager, a wiki or a backup, next to any password. A sign-in with it means somebody read that place: it is refused, banned and sent as the urgent event "Tripwire used". Up to 20. |
| Watch level | ModSecurity also checks the address line of GET requests with the next stricter rule level, without blocking. What only that level finds is listed under Firewall › Watch level, apart from the hits. |

Names are compared on the login paths of a site, also where the firewall is off: in the body of a POST, PUT or PATCH request, in
fields named like a user name (containing `user`, `login`, `mail`, `name`, `account` …), never in a password field or the query
string. So a decoy name must not be one a real person signs in with, nor a value the form sends by itself. A site without login paths
checks no names, a site with the firewall off has no watch level, and a site with its user-agent rules switched off does not use the
shipped list.

The watch level looks only at the address line (path and query string) of GET and HEAD requests. Forms and other bodies, cookies
and headers are not checked by the stricter rules, so their contents do not get into the log that way. Requests on login paths and
requests with a query field that sounds like a secret (`token`, `password`, `api_key`, `code` …) are left out altogether. As
before, a request the firewall blocks is logged with the value that set off the rule.

Bans come from the jails `cordon-decoy` (first hit) and `cordon-decoy-br` (second hit within 10 minutes, for requests that look
like a browser; never permanent). Both can be changed under Bans › Rules. LAN and VPN addresses and allowlisted
addresses are never banned by them; a decoy name is refused there as well.

## Attack protection

**Attack protection** (Bans › Attack protection) helps when many addresses flood the sites with requests at the same time.
All of it is off until it is switched on. Changes need the permission for ban rules and the password.

| Part | What it does |
|---|---|
| Attack mode | Every visitor of every site gets the [bot check](#user-agent-rules-and-bot-check), each address 8 requests per second (bursts up to 120), and slow connections are closed after 10 to 15 seconds. For 15 minutes up to 24 hours, or until it is switched off. |
| Switch on automatically | Every 10 seconds Cordon counts the requests of the last minute from the internet (without local networks, allowlisted addresses and requests closed without an answer). Two counts in a row at or above the limit switch the attack mode on. It ends 15 minutes after the number has fallen below half the limit. The page shows the busiest minute of the last 24 hours as a guide. After switching it off by hand, the automatic waits 30 minutes. |
| Drop banned addresses early | nginx closes a banned address only after the TLS handshake. With this, the kernel throws its first packet away: `in attack mode` or `always`. An address with more than 300 connections at once is dropped as well, for 10 minutes. |

- **Not affected by the attack mode:** local networks, allowlisted addresses, webhook paths, the paths without check of a site, and login
  addresses (they only get the tighter limits). Single sites can be left out.
- **Programs without a browser** (an app or a script that calls an API) cannot pass the check. Leave such a site out, add the path to
  its paths without check, or put the caller on the allowlist.
- **How early dropping works:** the control agent starts the container `cordon-drop` in the network of cordon-nginx. It has one
  capability (`NET_ADMIN`), read-only files and no access to Docker, and it sets a blackhole route for every address on the ban and
  threat lists. The host's own network is not touched. It exists only while the setting is on, and removes its routes when it stops or
  when the control agent has been silent for 10 minutes. Before `docker compose down`, switch it off or remove it with
  `docker rm -f cordon-drop`.
- **Dropped attempts leave no line in the request log**, so figures about banned addresses are lower while it is active.
- **Webhook paths that accept deliveries from any address** let banned senders in as well. With such a path, `always` acts like
  `in attack mode`.
- **Notification** "Attack mode switched" (urgent) for on and off, by hand or automatic.
- **What it cannot do:** when an attack fills the internet line, the packets have arrived before Cordon sees them. Only the hoster, the
  internet provider or a protection service in front of the server can help then. See
  [Protection service in front](#protection-service-in-front).

## Protection service in front

For domains that lead to a service such as Cloudflare first. nginx then sees the addresses of the service, so bans, limits and the
country filter would hit the service and with it everybody. **Settings › System › Protection service in front** makes nginx take
the visitor's address from the header the service sets. Off by default; without it nothing changes.

**The order matters: switch it on in Cordon first, then change the DNS. Going back, change the DNS first and switch it off last.**

1. Switch it on and choose the service. The networks of Cloudflare are built in; for another service enter its networks and the header
   that carries the visitor's address.
2. Move the DNS. With the Free and Pro plans, Cloudflare runs the whole DNS of the domain: add the domain there, compare all records
   (mail included), switch DNSSEC off at the old provider at least 24 hours earlier, then enter its name servers at the registrar.
   Keeping the DNS elsewhere and using a CNAME needs the Business plan. Many other services only need a CNAME or an A record.
3. SSL/TLS mode **Full (strict)**; Cordon's Let's Encrypt certificates fit.
4. Records of the sites: "Proxied". These stay on "DNS only": every `_acme-challenge` record, ingest hosts (mutual TLS) and a dashboard
   domain that asks for a device certificate. A service ends the TLS connection, so a client certificate never arrives here.
5. If certificates were requested through the DNS of the old provider, enter a Cloudflare token under Settings › System ›
   Certificates. With an ACME alias, copying the `_acme-challenge` CNAME records is enough.
6. "Check" asks a public name server (`dns.google`, only on click) where the domains lead, and counts requests that still carry an
   address of the service. A site whose domains lead to the service can then be limited to it: direct requests get status 421.

How it works and what it trusts:

- The header counts only on connections from the networks of the service. From `X-Forwarded-For` the last address outside those
  networks is taken; what a visitor wrote in front of it is ignored.
- Requests that claim an address of the local network, and requests sent by a Cloudflare Worker of a foreign zone (such a script can
  name any visitor address), are refused with status 421. No ban counts these.
- Once a day the dashboard compares the built-in networks with `www.cloudflare.com/ips-v4` and `ips-v6`, only while the setting is on. A
  list that differs too much is refused and noted in the action log. Without an answer the last list stays.
- With the DNS failover, a proxied CNAME can point to the record Cordon switches.
- "Drop banned addresses early" leaves the networks of the service out. Bans of visitors behind it still apply, in nginx.
- Leave "Pseudo IPv4" in Cloudflare off or on "Add header": "Overwrite headers" replaces IPv6 addresses with invented ones.
- Uploads are limited by the service (Cloudflare: 100 MB with Free and Pro), and it can read the traffic.

## API ingest for agents (mutual TLS)

Some apps receive data from machine clients, for example agents or connectors on other systems. For those, a site can have an
ingest host: a separate host name (no public DNS entry needed) that accepts only:

- clients with a certificate signed by your agent CA (checked against your CRL),
- from the source addresses you allow (1–100 networks),
- `POST` on the exact paths you list, with its own body limit (1–64 MB) and rate (1–100 requests per second).

Everything else gets no answer. nginx passes the verified client certificate and a proxy token to the app, so the app
can check that the request really came through the proxy; the token is shown once in the dashboard and never stored by
it. You upload the server certificate and key, the CA certificate and the CRL in the site's form. The same paths
answer 404 on the site's public host.

## Operating modes

| Mode | From outside | LAN / VPN |
|---|---|---|
| Normal | allowed countries | yes |
| Lockdown | no answer (444) | yes |
| Maintenance | maintenance page (503) | yes |
| Off | nginx stopped | no |

Modes also apply to ingest hosts (lockdown: no answer; maintenance: 503, so agents retry later). Switching needs the
`modes` permission and the password. Lockdown has its own button in the header and in the quick-action sheet on phones.

## Local networks

Settings › System › Local networks is one table that says which addresses count as local. Local means: no rate limits, no
bot check, let in by lockdown and maintenance and by sites set to "Local network only". Each row has a network (IPv4 or
IPv6), an optional name and a kind: the dashboard shows addresses as "own network" (LAN) or "VPN".

- **Until the table is saved** it shows what counts by itself: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, the networks from
  `LOCAL_NETS` in `.env`, and the VPN prefixes. On a [rented server](#rented-server-without-a-lan) only `LOCAL_NETS`. A VPN prefix outside these networks is only a name so far; it is marked, and becomes
  local when you save. A prefix that matches no whole network is listed below the table.
- **Once saved**, only the table counts (and loopback). `LOCAL_NETS` and the VPN prefixes are no longer used. A change applies within
  seconds, without a command on the host. "Reset to default" removes the table.
- **A private network that is not in the table** is treated like the internet: limits, lockdown, no access to local sites. Only
  the country filter still lets it through.
- **Public addresses** are possible, for example an office with a fixed address. The table shows a warning, because everyone in that
  network counts as local.
- **Never local:** the Docker networks nginx shares with applications, even when they are in the table. The dashboard names them.
- Up to 50 networks, nothing broader than /8 (IPv4) or /16 (IPv6), no loopback, link-local, multicast or reserved ranges.
- Before saving, the dashboard warns when your own address or the proxy's subnet would no longer be local.
- Fail2Ban still bans local addresses unless they are in its own exceptions (Firewall defaults).
- The name in the dashboard changes for new entries only; stored ones keep theirs.

The list is stored in `data/control/local-nets.txt` (part of the backup) and turned into nginx's files by
`nginx/scripts/local-nets.sh`. If the file is damaged, only `LAN_SUBNET` (on a rented server nothing) is local until the table is saved again. A version
before v1.2.3 ignores the file and goes by `LOCAL_NETS` and the VPN prefixes; after the next update the table counts again.

## DNS failover

With a second internet line (a router that switches to WAN2 when WAN1 fails), Cordon can keep your domains reachable
when the main line goes down. The dashboard checks every 30 seconds which line the proxy uses to reach the internet, by
asking two address services (`checkipv4.dedyn.io` and `api.ipify.org`). After three agreeing checks on the failover
line it points one A record at deSEC to the failover address; it switches back once the main line has been seen for
10 minutes without a break. Answers that match neither line, or that disagree, change nothing. Every 10 minutes the
record is read again and put right if someone changed it.

The router must use the second line only as a failover, not for load balancing, or the outgoing address says nothing.

Set-up:

1. Pick a record in your deSEC zone, e.g. `edge.acme.example.com` (Cordon creates it if it is missing, with the zone's
   minimum TTL).
2. At your domain's DNS provider, replace the A record of each domain with a CNAME to that record:

| Name | Type | Target |
|---|---|---|
| `app` | CNAME | `edge.acme.example.com.` |

3. Create a deSEC token that may change only that record. Policies can be set only through the API, with a token that
   has the "manage tokens" permission (`$ADMIN`); `$ID` is the id of the new token:

```sh
API=https://desec.io/api/v1/auth/tokens/$ID/policies/rrsets/
curl -X POST $API -H "Authorization: Token $ADMIN" -H "Content-Type: application/json" \
  --data '{"domain": null, "subname": null, "type": null}'
curl -X POST $API -H "Authorization: Token $ADMIN" -H "Content-Type: application/json" \
  --data '{"domain": "acme.example.com", "subname": "edge", "type": "A", "perm_write": true}'
```

   The first policy forbids writing anything, the second allows exactly this record. Reading stays possible for every
   token (deSEC does not restrict it); the ACME TXT records keep using their own token.
4. Under Settings › System › DNS failover enter both public addresses, the zone, the record name and the token, and
   switch it on. Saving asks for the password. The token is stored encrypted with `MONITOR_SECRET` and never shown
   again.

The card shows where the record points, the last check and the last switch. "Check now" runs a check at once; a fixed
mode ("always main line", "always failover line") sets the record at once and ignores the checks until it is set back to
automatic. Every switch is written to the action log and sent as the urgent event "DNS failover switched".

How fast it switches: about 90 seconds to notice, plus the TTL of the record (deSEC allows 3600 s by default, lower on
request) and the TTL of the CNAME at your provider. Visitors that cached the old address keep it until then.

## Webhook senders

Services that deliver by webhook rarely promise a fixed address. An allowlist entry for today's address stops helping on the day
the provider moves, and a delivery refused then is often lost. Three things help, all off by default:

- **Accept deliveries from any address** (site form, on each webhook path): the country filter, the threat lists and bans set by
  Fail2Ban do not apply to `POST` and `HEAD` on this path. Addresses banned by hand, lockdown, maintenance, "Local network only",
  own user-agent rules, the size limit and the rate limit still apply, and every other path of the site keeps all rules. One
  address may hold 200 connections there instead of 60. Switch it on only when the app checks the sender's key: the WAF is off on
  webhook paths anyway, so the key is what protects them.
- **New webhook sender** (event under Settings › Notifications): the app accepted a delivery (2xx) from an address that was not seen
  on this path for 90 days. The message names the address, its country, the path and the addresses known so far. Senders in the
  stored request log count as known; a path without earlier deliveries learns for 7 days. Local networks and your own public
  addresses never count. Senders are compared only while a channel has the event switched on; after a day or more without, the
  first check only learns.
- **Webhook delivery refused** (event): the proxy itself turned a delivery away. The message names the most frequent reason: ban,
  threat list, country, lockdown, maintenance, user-agent rule, size or rate limit. An answer of the app itself (e.g. 401 for a
  wrong key) is no refusal, and an app that does not answer is reported as "Target not reachable".

Each event sends at most one message per site and hour.

## Sign-in from a new country

Cordon remembers for each site, and for the dashboard itself, which countries successful sign-ins came from. A sign-in from a
country that was not seen there for 90 days raises the event "Sign-in from a new country" with site, country and address. It is
on after an update from an earlier version and off on a new installation; the switch and the list of known countries are under Settings › Notifications.

- **What counts:** a `POST` to one of the site's login paths that the app answered with 2xx, 302 or 303 and that is not marked as a
  failed sign-in. Cordon sees that a sign-in worked, not whose it was.
- **Learning time:** the first 7 days after the first sign-in of a site only learn. After the update the stored request log is
  read once, so a site in use for longer starts right away.
- **Never a new country:** the local networks and your own public addresses. They do start the learning time: the first
  sign-in from outside to something that was only used at home is worth a message.
- **Several new countries** of one site come in one message. Five or more within an hour are reported once with the hint that the app may
  answer failed sign-ins with 200; what follows on that site is collected and sent an hour later at the earliest.
- **Without a country database** nothing is recorded and nothing is reported. Sign-ins from an unknown country during the learning time start it again.

Limits: an app that answers a failed sign-in with 200 makes it look like a success. Other forms below a login path (a
password reset, for example) count as sign-ins as well. Links from an e-mail that sign in with a `GET` are not seen. A country
that shows up during the learning time is taken as known. A VPN exit abroad is a new country, and an attacker in your own country is not.

## App sign-in

Off until somebody switches it on. Before a protected app opens, visitors sign in on a login page with their password and a passkey.
It suits apps that have no sign-in of their own or a weak one. The work is done by [Authelia](https://www.authelia.com), as a further
container `cordon-login` (fixed version and digest). While the sign-in is off, its image is neither downloaded nor started. Its people
are separate from the users of the dashboard, which keeps its own sign-in. What a protected site does with a request is described
under [Sign-in in front of a site](#sign-in-in-front-of-a-site).

Setting it up, under Settings › App sign-in:

1. A mail server (Settings › Invitations). People set their password through a link sent by e-mail.
2. A login address under the domain of the apps, for example `login.example.com`, with a DNS record and a certificate like any site. It
   works for `example.com` and every name below it. Up to five are possible, one per domain.
3. **Switch on**, then on the server `sudo ./setup.sh --apply`. It downloads the image, checks the configuration and starts the service.
4. Add people and tick the sites each of them may open. They get an e-mail with the login page and the first steps.
5. In the settings of a site choose `Whole site` or `Only paths` under "Sign-in in front of the site". With `Whole site`, "Free paths"
   need no sign-in; with `Only paths`, only the "Protected paths" ask for one.

- **Password:** adding, changing, resetting or deleting people always asks for the admin's password.
- **Closed when in doubt:** while the service is stopped or does not answer, protected sites show an error page. They never open by themselves.
- **At once or with a restart:** changes to people and sites take effect within seconds. New login addresses, changed
  durations and a changed mail server (Settings › Invitations, passed on by itself) restart the service. So does a reset of
  a person. Sign-ins are kept in memory only, so after every restart everybody signs in again.
- **What it reaches:** nothing listens on a port. nginx talks to the service through a socket in `data/login/run`; e-mail is its only way out.
- **Files:** `data/agent/login.json` holds people, mail access and keys (readable only by root). The agent writes `data/login/config` from it and puts changes
  made there by hand right again. The only thing it takes over is a new password hash. Passkeys are in the database `data/login/state`.
- **Switching off** is possible once no site needs the sign-in. It takes effect with `sudo ./setup.sh --apply` as well; people and login addresses are kept.

In an emergency:

| What happened | What helps |
|---|---|
| Somebody lost the passkey or the password | A forgotten password: "Reset password?" on the login page. A lost passkey: Settings › App sign-in › People › **Reset access**. Password and passkeys are removed, all sessions end, and the person sets both again. |
| Protected sites show an error page | `docker logs --tail 50 cordon-login` names the reason. `docker restart cordon-login` starts the service again; so does the button in the dashboard. |
| The service does not come back, but a site has to open | In the dashboard open the site and set the sign-in to "None". This works without the service, because the dashboard does not depend on it. The site is then open to everybody; "local network only" limits it. |
| No e-mail arrives | Check the mail server under Settings › Invitations with a test e-mail. After several requests for a link the service makes the same address wait for some minutes. |

Versions before v1.2.3 know no app sign-in: a protected site would be open to everybody there. `deploy.sh` therefore refuses to go back below
v1.2.3 while there is a protected site or a login address, and names them. `--open-protected-sites` accepts it: the sign-in and the login addresses are removed from the
list of sites, and the list before is kept in `data/agent/sites-protected.json`.

## Log forwarding

Off until a receiver is entered under Settings › System › Log forwarding. Cordon then sends new entries every few seconds to
another device, so that a trace remains even if this server is taken over or its logs are deleted.

- **What is sent**, each kind with its own switch: bans and unbans, firewall hits (rule, address, path), sign-ins (sites and
  dashboard), the action log. IP addresses and the e-mail addresses of dashboard users are included. Passwords, cookies,
  request bodies, query strings and the text a rule matched are not. Path segments that look like a token (20 or more characters with a digit, such as
  a JWT, a reset link or a UUID) are replaced by `…`. A token that is shorter or has no digit stays readable. The names of tripwires and decoy
  names, which are secret, are never sent; the log then says only that one was added, removed or used.
- **Format:** syslog RFC 5424, facility `local0`, UTF-8, app name `cordon`, message types `BAN`, `UNBAN`, `WAF`, `SIGNIN`,
  `ACTION` and `TEST`. The values are in the structured data `[cordon@32473 …]`; every entry except the test carries an `id`.
- **Transport:** TLS (usual port 6514), TCP or UDP (514). With TLS the certificate and the name in it are always checked; for a
  receiver with its own certificate authority, paste that authority in PEM format, then only it is trusted. TCP and UDP are not encrypted: use them only in your own network.
- **Receiver:** TCP and TLS use octet counting (RFC 6587, RFC 5425). rsyslog understands it as it is (`imtcp`). syslog-ng needs the
  `syslog()` source; its `network()` source runs the messages together. An address of the dashboard itself is refused.
- **Receiver not reachable:** entries wait and are sent later, in order, with pauses from 5 seconds up to 5 minutes. After one hour the event
  "Log forwarding interrupted" is sent.
- **Slow receiver:** when it does not finish a batch in time, the next ones are smaller. The entries of the unfinished batch are sent again, with the same `id`.
- **When it is switched off** or gets another receiver, the old receiver is told so in a last message. Entries still waiting go to the new
  receiver; when forwarding is switched off, they are not sent.

A receiver for a first test, rsyslog on another machine:

```
module(load="imtcp")
input(type="imtcp" port="514" ruleset="cordon")
template(name="cordon" type="string" string="%timereported:::date-rfc3339% %msgid% %structured-data% %msg%\n")
ruleset(name="cordon") { action(type="omfile" file="/var/log/cordon.log" template="cordon") }
```

## Security model

- The dashboard is reachable only in your LAN: it has its own macvlan address and no route through the proxy, unless it is given
  a [domain of its own](#access-to-the-dashboard) (off at first, passkey only, optionally only for devices with a certificate). Optional
  HTTPS and passkeys with a local host name (`sudo ./cert.sh --monitor`).
- On a [rented server](#rented-server-without-a-lan) the dashboard listens on `127.0.0.1` or a VPN address, never on a public one; setup, dashboard and
  agent each refuse that. Its own domain goes through nginx.
- When nginx and the dashboard use the same network interface, the wizard puts both on one macvlan network
  (`cordon-lan`), so the internet-facing nginx and the dashboard share one LAN segment. Where you can, give the dashboard
  its own interface or VLAN (`MONITOR_PARENT`, `MONITOR_LAN_NETWORK=cordon-monitor-lan`).
- `cordon-control` is the only container with the Docker socket. It has no LAN or internet access, needs a bearer token,
  and runs fixed commands with argument arrays on the three proxy containers. No shell interpolation.
- Every page and every API route checks the session itself. Roles decide what a person may change. Sensitive changes
  (modes, services, ban rules, country filter, allowlist, sites, system settings, users, passkeys) ask for the password
  again; banning, unbanning and threat lists do not.
- A role can be set to "sign in only with a passkey" (Settings › Roles). The password then opens no session, not even a
  correct one, and the answer does not reveal which of the two was the case. A person of that role without a passkey signs
  in once with the password and sees nothing but the dialog to create one. A passkey for either address of the dashboard
  counts: whoever has only the one for its own domain needs a password reset to get in under the usual address. The last
  passkey of such a person cannot be removed, and an admin can switch the rule on for their own role only from a session
  opened with a passkey. Way back in when every passkey is lost: `sudo ./cordon.sh passkey-rule off` on the server.
- Updates are installed only from signed versions, see [Updating and rollback](#updating-and-rollback).
- The WAF log holds no request headers and no bodies. Where a rule quotes what it matched, the values of cookies, sign-in headers,
  password and token fields are replaced before a hit is stored in the dashboard; the raw file in `data/logs` can hold such a quote
  until it is rotated. The access log still contains the query string of a URL.
- Input is validated twice: in the dashboard and again in the agent (addresses, host names, paths, certificates, list
  lines), with the same rules and shared test fixtures.
- Generated nginx and Fail2Ban files are written atomically and never through symlinks. Every change is tested with
  `nginx -t` (or `fail2ban-client -t`) before reload and rolled back if the test fails.
- Never stored by the dashboard: the ingest proxy token (shown once; the control agent keeps it only in the site's
  ingest folder, readable by root and nginx), the deSEC token (write-only; it lives in `.env` on the host), the access to
  another DNS provider (write-only; only root can read it, see [Other DNS providers](#other-dns-providers)), passwords in
  clear text (scrypt). The SMTP password is encrypted with `MONITOR_SECRET`.
- One way out for these secrets: the [complete export](#export-and-import-settings), which root has to release on the server for
  15 minutes and one file. The dashboard passes them on only encrypted with the password of that file.
- Notifications: channels, events, thresholds and quiet hours can only be changed by an admin with the password again,
  and every change is written to the action log; the list of recent messages needs only a session. Webhook header values
  and ntfy tokens are write-only: sealed with `MONITOR_SECRET` like the SMTP password and never sent back to the browser.
  A changed destination (address, header name or topic) drops the stored secret unless a new one is entered.
  Outgoing destinations are `https` only, without credentials in the address, redirects are not followed, at most 4 KB of
  the answer is read and every send ends after 10 seconds. The name is resolved at every send and each answer is checked:
  loopback, link-local, unspecified and reserved addresses (also in IPv6 spellings), the dashboard's own addresses and the
  network between dashboard and control agent are refused; other LAN addresses stay allowed, for a self-hosted ntfy server. A message holds the site name,
  counts, times and, for a mode change, the person and their reason. It never holds tokens, request content, paths or
  query strings; attacking addresses appear only as a count. The exceptions are "Sign-in from a new country" and the two
  webhook events, which name the address, and the webhook path as it is entered in the site.
- Log forwarding: only an admin can change it, with the password again. Text in log fields is chosen by attackers, so control characters and line
  breaks are removed, values are quoted and cut, and the length stands in front of each message: no content can forge a second
  entry (over UDP every entry is its own packet). The receiver's address is checked at every connection like that of a notification.
- The target probe runs in the control agent: one `curl` (redirects are not followed) with a fixed argument array inside the nginx container, built
  only from a validated site, no shell string. The agent has no new network, the dashboard no new route to the apps.
- Headers that only the proxy may set (`X-Forwarded-*`, `X-Ingest-*`) are overwritten or cleared before a request
  reaches an app, so a client cannot forge them.
- Other headers applications tend to trust are cleared too: further ways to name the client address (`Forwarded`,
  `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, …), path and method overrides (`X-Original-URL`, `X-Rewrite-URL`,
  `X-HTTP-Method-Override`) and `X-Middleware-Subrequest` – see `nginx/includes/proxy.conf`.
- Docker networks are not "internal". nginx counts the [local networks](#local-networks) as LAN (no rate limits,
  lockdown does not apply) – except the networks it shares with applications: every network of the nginx container
  other than `LAN_SUBNET` gets no answer (`nginx/scripts/app-nets.sh`, kept current while nginx runs). An application
  that was taken over cannot pass as LAN.
  An entry in the table of local networks does not change that. Give each application its own network, so they cannot reach each other
  either: `docker network create --internal cordon-<app>`, attach the application to it instead of `cordon`, and add the
  networks to the nginx service in a local `docker-compose.override.yml` (not in Git; Compose reads it automatically).
- Containers of the proxy stack run with the capabilities they need and no more: nginx only `NET_BIND_SERVICE` (ports
  80/443 as the user `nginx`), Fail2Ban only `DAC_OVERRIDE` with `no-new-privileges` and without a network, acme.sh
  with `no-new-privileges`.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

### Known limitations

- The attack-tool list goes by the `User-Agent` header, which every program can change. It stops careless scans only.
- Secrets in WAF hits are recognised by where they were found (cookies, sign-in headers, request bodies, XML, fields named like a
  password or token). A secret in a field with an unusual name is stored with the hit. The copies of the database made before the
  update to v1.1.2 (`monitor/data/backups`) still contain the old texts until ten updates have replaced them.
- The bot check is a proof-of-work task, not a human test: an automated real browser or a purpose-built script passes it. Its cookie is bound to
  the client address, so a visitor whose address changes (mobile networks) is checked again.
- In `suspicious visitors` mode a search engine crawler that does not send a browser's `User-Agent` gets the check page
  (403) and will not index the site.
- A failed automatic renewal of the main certificate (the acme container's own schedule) is not recorded anywhere; it
  shows up as "certificate expires" once 14 days remain. Renewals of site certificates and manual jobs report at once.
- Notifications are delivered at least once: a message in flight while the dashboard restarts may be sent again. A
  channel that fails is not replaced by another one.
- Log forwarding delivers at least once over TCP and TLS: if the connection breaks while a batch is on its way, or the receiver does not finish it within about a minute, up to 1000 entries arrive
  again, with the same `id`. Syslog has no receipt; an entry counts as delivered when the receiver took the data and closed the connection cleanly.
  UDP can lose entries without anyone noticing. Entries wait only as long as the retention and the size limit of the database keep them.
  An outage is noticed only when there is something to send.
- "Sign-in from a new country" depends on the answer of the app, see [its limits](#sign-in-from-a-new-country).
- Fail2Ban and acme.sh run at a fixed image version (digest in `docker-compose.yml`) that changes with a Cordon version.
  The OWASP nginx image is not fixed: the nightly firewall update and "Update images" take the newest signed one, so rule updates
  arrive without waiting for a Cordon version.
- The Node image of the dashboard and the agent carries no signature Cordon could check. It is therefore never updated by itself,
  only with "Update images" or a new version. [Ready-made images](#ready-made-images) contain the Node image of the day of the release.
- The trial run of a new firewall image uses copies of your configuration and a small stand-in application. It proves that attacks
  are refused and plain requests pass, not that every page of your application still works with changed rules.
- The vulnerability check covers Node.js apps, and indirect packages only with a lockfile. "No known
  vulnerabilities" is no proof that an app is safe.
- An encrypted backup in the default folder (`data/backups`) lies on the same disk as Cordon. It protects against mistakes, not
  against the loss of the server; have the folder copied elsewhere.
- Every certificate request runs with `--force`. Repeated requests for the same domains can hit Let's Encrypt's limit
  for duplicate certificates; use the staging switch while you try things out.
- Site files rendered by a version before v0.11.0 (no WAF settings of their own) still get the old application
  exclusions from the transition block in `modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf` until the site is
  saved again. The Referer header is excluded on every site from four rules only (921140, 941100, 941101, 941110 in
  `modsecurity/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`): notice texts with line breaks in a page URL set them off.
- Disabling or deleting the last site brings back the site from `DOMAIN`/`UPSTREAM` in `.env` (if set), so that domain
  stays online until those values are removed.

## Updating and rollback

```sh
sudo ./deploy.sh              # newest signed version
sudo ./deploy.sh v1.2.3       # a certain version, newer or older
sudo ./deploy.sh --unsigned v1.1.1   # a version, commit or branch without a valid signature
sudo ./deploy.sh --status     # what is running, what would be new
sudo ./deploy.sh --rebuild    # rebuild and restart everything
sudo ./deploy.sh --pull       # same version, newest base images (OWASP nginx, Node)
sudo ./deploy.sh --waf        # same version, only the newest firewall image (nginx and OWASP rules)
sudo ./deploy.sh --tags       # list the versions on GitHub
sudo ./deploy.sh --check      # versions plus base images: which ones are newer than the running stack
sudo ./deploy.sh v1.2.2 --open-protected-sites   # below v1.2.3 although sites have an app sign-in
```

From v1.1.2 on every version is a Git tag signed by the maintainer. `deploy.sh` installs a version only when its signature matches
a key in `release-signers`, and it takes script and key list from the version already running. Somebody who takes over the
GitHub account can therefore not push other code onto your server, nor lead it back to an older version by moving tags ([Ready-made images](#ready-made-images), off by default, are the exception). `sh ./verify-release.sh v1.1.2` does the same check by hand.
Versions before v1.1.2 carry no signature; going back to one needs `--unsigned`, which works only on the server and never from the
dashboard. If you maintain your own fork, put your own key into `release-signers` and sign
your tags with `git tag -s` (`gpg.format ssh`).

`deploy.sh` builds or downloads only the images that changed, backs up the monitor database (the last 10 backups are kept), makes an
encrypted backup if that is set up (a failure there does not stop the update), runs the
migration steps of the new version, recreates what changed and checks it (`nginx -t`, container health,
`/api/health`). If a check fails, it rolls back to the previous version. If the operating mode is "off", nginx stays
stopped. After a successful run it removes what is no longer needed: older builds of its own images (a rollback fetches or
rebuilds them), base images replaced by a pull, unused layers and the build cache. Only one `deploy.sh` runs at a time on a host
(lock in `/run/cordon-deploy.lock`, taken over when its process is gone): a second run started by hand or from the
dashboard stops with a message, the version check waits. Containers that Docker Compose left behind as `<id>_<name>`
after an interrupted recreate are removed before the stack is started again.

Admins can do the same from the dashboard (Control › Updates): the control agent checks GitHub and the base images
(OWASP nginx, Fail2Ban, acme.sh, Node) every 3 hours (switch: Settings › System › Regular checks, off on a new installation until it is chosen), shows a hint in the header when a newer version or newer images exist (with the version of each image in use and in the registry), and installs it or updates the base images on request (password asked). It
starts a short-lived helper container (`cordon-updater`, privileged, host PID namespace) that runs this `deploy.sh` on the
host, so signature check, backup, checks and rollback are the same. Only versions newer than the running one can be installed there; a
rollback to an older version stays a step on the server (`sudo ./deploy.sh <tag>`).

### Ready-made images

From v1.2.3 on GitHub builds the images of the dashboard and its agent for every version (`.github/workflows/release.yml`, for amd64 and
arm64) and publishes them at `ghcr.io/arturfromtheblock/cordon-monitor` and `cordon-control`. By default your server ignores them and
builds everything itself. With `READY_IMAGES=1` in `.env` (the wizard asks for it on a new installation) an update downloads them:
that is faster and needs less memory, but trusts GitHub's build. The nginx image is always built on the server, because the nightly firewall update needs that anyway. The
update *to* v1.2.3 itself still builds: it is done by the version installed before.

With `READY_IMAGES=1` the order of the checks stays: first the signature of the version tag, then the signature of the images. `verify-image.sh` asks whether
both were built by exactly this workflow, for this version and from the commit of the signed tag. The images are then used by their digest.

| What happens | Then |
|---|---|
| images there, signature valid | downloaded, both together |
| images not there (older version, not finished yet), no connection, signature could not be checked | built on the server as before |
| signature wrong, or for other code | the update stops, nothing is changed |

Also with it the server builds itself for `--rebuild` (so for the first installation, too), `--pull`, `--unsigned` and forks. After
switching it off, `sudo ./deploy.sh --rebuild` replaces images that were downloaded before.

What the signature proves: the image came out of Cordon's build on GitHub, started for the code the maintainer signed. What it does not prove:
that the build machine was clean, or that the npm and Alpine packages and the Node image used there are harmless. Somebody who has
taken over the whole GitHub account could probably let the build run on a machine of their own, which the check does not notice, and so
deliver a manipulated image. Building on the server uses the same packages, but no build machine of somebody else; that is why it is
the default. The Node image inside is the one of the release day;
"Update images" brings in a newer one by building on the server.

By hand, in the Cordon folder:

```sh
docker pull ghcr.io/arturfromtheblock/cordon-monitor:v1.2.3    # prints "Digest: sha256:…"
sh ./verify-image.sh ghcr.io/arturfromtheblock/cordon-monitor@sha256:… v1.2.3 "$(sh ./verify-release.sh v1.2.3)"
```

The download needs outgoing HTTPS to `ghcr.io` and `pkg-containers.githubusercontent.com`, the check to the addresses named at the end of the next section.

For the maintainer: GitHub creates both packages as private with the first release. Switch them to public once (Packages ›
`cordon-monitor` and `cordon-control` › Package settings › Change visibility); until then every server builds, also with `READY_IMAGES=1`.

### Nightly firewall update

Most successful attacks use holes for which a fix already exists. Cordon can therefore install new versions of the firewall
image (nginx and the OWASP Core Rule Set) by itself, every night at 04:00; hour and switch are under Settings › System. It is on after an
update from an earlier version; on a new installation the setup assistant offers it. A
new image passes four steps, each of which can stop it:

1. **Signature.** `verify-image.sh` checks with [cosign](https://github.com/sigstore/cosign) that the image was built by the OWASP
   project's own GitHub build. The image is then used by its digest, so what is checked is what runs.
2. **Trial run.** `waf-trial.sh` starts a second container without any network, with copies of your configuration, and sends seven
   test attacks and four plain requests to a page with the full rules, where every attack has to be refused, and to each site, where the
   answers have to be the same as with the running image.
3. **Switch.** Only nginx is recreated; that takes a few seconds, open connections are cut.
4. **Check.** If nginx does not answer properly, the previous image comes back by itself.

An image that is older than the running one is refused, too, even when it is correctly signed. When settings on the server (`.env`,
`docker-compose.override.yml`) were edited and not applied yet, the nightly run waits and says so: at night nothing but the image changes.

Nothing happens without a new image. One that failed the trial run or the start is not tried again; the next one is. After a failure that may
pass (no connection, signature not published yet, full disk) the server tries again an hour later. Lockdown and maintenance mode
can be switched on at any time, also while an update runs. The result is shown under Control › Updates, and
the event "Firewall update refused" goes to the notification channels that listen to it. `--pull` runs the same four steps; a new version of Cordon that rebuilds the image checks the signature and, instead of the trial run, the
whole stack after the switch. `sudo ./deploy.sh --waf` starts the update by hand. The first installation with `setup.sh`
builds the image without these checks.

The signature check needs outgoing HTTPS from the server to Docker Hub, `gcr.io` (the checker, once) and `tuf-repo-cdn.sigstore.dev`.
Without it nothing is installed and the running firewall stays.

A rollback does not restore the database; the backups taken before each update are in `monitor/data/backups/`. An older version drops events it
does not know when a notification channel is saved there: after the next update, tick the new events in that channel again.

## Backup and restore

Settings › Backup sets it up: choose a folder on the server (empty = `data/backups`), confirm with the password, and Cordon creates a
key pair ([age](https://age-encryption.org)). The private key appears once and is stored nowhere on the server, so put it into a
password manager. Then approve key and folder on the server; the same applies to every later change of either:

```sh
sudo ./backup.sh --approve    # shows the public key and the folder, asks, and makes the first backup
```

A backup holds every key and token of the server. The approval keeps a dashboard that somebody has taken over from having it encrypted
for themselves. From then on a file `cordon-YYYYMMDD-HHMMSS.age` is written every night after 02:00, before each update, and with
**Back up now**. The last file of each of the newest 30 days stays. The folder
must not lie inside the Cordon folder (except `data/backups`) or in Docker's storage. Let a backup program or cloud sync (on a NAS for example Hyper Backup or Cloud Sync) carry
the folder to another place; the files are encrypted before they get there.

| In the file | Not in the file |
|---|---|
| both `.env` files, sites, ban rules, allowlist, country filter, Fail2Ban settings and bans, certificates and ACME account, ingest files, own error pages and branding, `docker-compose.override.yml`; people, settings, keys and passkeys of the app sign-in; from the database people, roles, passkeys, settings and the action log | requests, WAF hits, Fail2Ban events, nginx errors and other logs; sessions (everybody signs in again after a restore) |

If the database with the passkeys of the app sign-in cannot be copied, the backup is made without it and says so; after a restore
these people then add their passkeys again. Where the app sign-in was on, `restore.sh` leaves it on.

If the last good backup is more than two days old, the event "Backup missing" goes to the notification channels that listen to it.

```sh
sudo ./restore.sh --check /path/to/cordon-….age   # decrypts and tests a backup, changes nothing
sudo ./backup.sh                                  # a backup now; --list shows the files

# on a new server
git clone https://github.com/arturfromtheblock/cordon.git && cd cordon
sudo ./restore.sh /path/to/cordon-….age           # then the commands it prints
```

`restore.sh` asks for the private key and refuses to run where Cordon is already set up, so nothing is overwritten. On a new
server, check out the version you want and compare `release-signers` with the copy of a machine you trust before you enter the key.
Encryption does not prove who made a backup: whoever knows the public key and may write into the backup folder can put a file of
their own there. `restore.sh` therefore names the parts that could run commands as root (`docker-compose.override.yml`, unusual lines
in `.env`) and asks first. If the server has other addresses or another network interface, correct them in `.env` and `monitor/.env` before the first start. Everyone who holds the private key and a
file can read all secrets of the installation: store the two in different places.

### Export and import settings

Settings › Backup also writes the settings into one JSON file, and imports such a file on the same or another server. It does not
replace the encrypted backup:

| | Encrypted backup | Settings file |
|---|---|---|
| For | the emergency: the server is gone | looking things up, going back after a change, a second server set up the same way |
| Holds | everything, with keys, people and bans | settings, and the access data if wanted |
| Brought back with | `restore.sh` on a new server | the dashboard, area by area, while everything runs |

There are two kinds of file:

- **Without access data:** readable. Passwords, tokens and private keys are not in it, nor are channel and list addresses that contain
  a key. The file only names them, and the import lists what has to be entered by hand.
- **Complete:** with the access data for the DNS provider, deSEC, DNS failover, mail server, notification channels and threat lists, and
  with the certificate files and tokens of webhook receivers. It is always encrypted with a password of its own (scrypt, AES-256-GCM);
  without that password nobody can open it. The import sees that a file is encrypted and asks for the password.

A complete export asks for more than any other action, and the server checks all of it:

1. An admin with the password of the account.
2. The passkey, asked for afresh. Under an address where the person's passkey does not work the export is refused; somebody without a
   passkey confirms with the password only.
3. A release by root on the server, valid for 15 minutes and one export. The control agent holds DNS access and webhook keys and gives
   them out only then, so a stolen session or a dashboard somebody has taken over cannot fetch them:

   ```sh
   sudo ./cordon.sh secrets
   ```

   The command lists the admins with their passkeys and asks whether the list is right. The export works only for these
   accounts, and only while passkeys and password are the ones of that moment: changing them in the dashboard takes no more than
   the password. Whoever wants more than that switches on "sign in only with a passkey" for the role.

Every complete export and every refused attempt is in the action log; an export also raises the notification "Access data exported",
which does not wait for quiet hours.

- Export and import are for admins and always ask for the account's password. Both are in the action log, without any secret.
- Either file is confidential: it shows domains, internal addresses, ban rules, the names of tripwires and the topics of ntfy channels,
  which are readable by everyone who knows them on a public ntfy server.
- Choosing a file only checks it. The dialog lists what is new or different per area; each area can be left out. Areas that belong to
  one server (addresses, local networks, DNS failover, the dashboard's domain, the protection service in front) are not selected by
  default.
- An import adds and changes, it never deletes. Access data stored on the importing server stays; only what is missing there is taken
  from the file. Every value passes the same checks as on its own page; an entry that does not pass is left out and named with the reason.
- In neither file: people, passkeys, certificates of sites (request them again after the import), device certificates, bans, logs, the
  operating mode and the attack mode.

A new setting is added in `monitor/app/lib/transfer-sections.ts`; `test/transfer.test.ts` fails for one that is neither exported nor
left out with a reason.

## Demo mode

```sh
cd monitor/app && npm install && npm run demo
```

This builds the dashboard and starts it on <http://127.0.0.1:3000> with 14 days of invented traffic, bans and WAF hits
(documentation address ranges only), three sample sites and a simulated control agent. Sign in as `demo@example.com`
with the password `cordon-demo`. Every change is refused with "Not available in the demo". The data lives in
`monitor/app/.demo-data/` and is recreated on each start (`npm run demo -- --keep` reuses it).
`npm run demo -- --setup` shows it like a new installation, with the setup assistant and the optional features off.

Demo mode is on only when `DEMO_MODE=1` is set. A data folder that the demo seeded refuses sign-in without it, so it
cannot turn into a real install with a published password.

## Languages

The dashboard is in English and German. Each person picks a language under Settings › Your account; the sign-in,
invitation and reset pages follow the browser's language. `setup.sh` speaks both too: it asks first, or takes `LANG_UI=en` or
`LANG_UI=de`, and the first account starts in that language.

To add a language:

1. Create `monitor/app/lib/i18n/<code>.ts` and the matching files in `lib/i18n/parts/`, copied from the English ones,
   and translate the values.
2. In `lib/i18n/index.ts`, add the code to `LOCALES`, the dictionary to `DICTS` and the number format to `INTL`, and add
   a `language.<code>` label to every dictionary.
3. Add country names for the language in `scripts/build-countries.mjs` and `scripts/build-world-map.mjs`. Country names
   are generated at build time, never in the browser.

The dictionaries are typed against the English keys, so a missing key fails the typecheck, and `test/i18n.test.ts`
checks that both dictionaries have the same keys and placeholders. Extend it to the new language.

## Project layout

| Path | Content |
|---|---|
| `docker-compose.yml`, `.env.example` | the proxy stack: `cordon-nginx`, `cordon-acme`, `cordon-fail2ban`, optional `cordon-login` |
| `docker-compose.hosted.yml`, `monitor/docker-compose.hosted.yml` | additions for a rented server (`NET_MODE=hosted`) |
| `nginx/` | image, http template, fallback site, ingest template, includes, error pages, helper scripts, the bot check (`botcheck/`) |
| `modsecurity/` | rule exclusions before and after the Core Rule Set |
| `fail2ban/` | jails, filters and the action that writes the block lists |
| `setup.sh` | wizard on a first install, folders and networks, `--apply` for dashboard system settings |
| `deploy.sh`, `migrate.sh` | update and rollback, migration steps per version |
| `verify-release.sh`, `release-signers` | signature check of a version, keys of the maintainer |
| `verify-image.sh`, `waf-trial.sh` | signature check of the firewall image and of ready-made images, trial run of a new firewall image |
| `backup.sh`, `restore.sh` | encrypted backup, test and restore |
| `cert.sh`, `cordon.sh` | main and dashboard certificates; status, bans, mode and logs from the shell |
| `monitor/` | the dashboard (`app/`) and the control agent (`control/`), see [monitor/README.md](monitor/README.md) |
| `docs/screenshots/` | the pictures in this file |
| `docs/waf-results.md`, `tests/waf-results/` | what the firewall stops, and the script that measures it |

Not in Git: `.env`, `monitor/.env`, `data/`, `monitor/data/`, own error pages.

## Operations from the shell

| Command | |
|---|---|
| `sudo ./cordon.sh status` | containers, certificate, country list, bans, mode |
| `sudo ./cordon.sh bans` / `ban IP` / `unban IP` | list, add or lift bans |
| `sudo ./cordon.sh modsec` | matched WAF rules |
| `sudo ./cordon.sh mode [normal\|lockdown\|maintenance]` | show or set the operating mode |
| `sudo ./cordon.sh logs` | live log |
| `sudo ./cordon.sh passkey-rule [off]` | roles that sign in only with a passkey; switch the rule off for all of them |
| `sudo ./cordon.sh secrets` | release one complete export of the settings with all access data, for 15 minutes |
| `sudo ./backup.sh [--list]` | encrypted backup now; list the files |
| `sudo ./backup.sh --approve` | put the backup key and folder chosen in the dashboard to use |
| `sudo ./restore.sh [--check] FILE` | restore a backup into a fresh copy; `--check` only tests it |

Error and maintenance pages: Cordon ships its own for 403, 413, 429, 500 and maintenance (`nginx/pages/`, light and
dark, English or German after the browser's language, no external files). To use your own, put `__error-403.html`,
`__error-413.html`, `__error-429.html`, `__error-500.html` and `__maintenance.html` in a folder and set `PAGES_DIR` in
`.env`. Two more belong to the sign-in: `__error-permission.html` (no permission for this site) and `__error-login.html`
(sign-in service unavailable); without them the 403 and the maintenance page are shown.

## Deutsch

Cordon ist ein abgesicherter Eingang für selbst gehostete Web-Apps, mit einem Dashboard im LAN zum Beobachten und
Steuern. Vor deine Apps kommen nginx, ModSecurity mit dem OWASP Core Rule Set, Fail2Ban und Let's-Encrypt-Zertifikate;
alles läuft in Docker. Der Router leitet TCP 443 an einen eigenen nginx-Container mit eigener LAN-Adresse weiter. Das
Dashboard hat eine zweite LAN-Adresse und ist nicht über den Proxy erreichbar, solange es keine eigene Domain bekommt. Cordon läuft
auch auf einem gemieteten Server, der nur eine öffentliche Adresse hat.

Was Cordon tut:
- TLS mit Let's Encrypt über DNS-01, Port 80 bleibt zu. DNS-Anbieter: deSEC (empfohlen), Cloudflare, Hetzner, IONOS, INWX,
  netcup, OVH oder Route 53, zu wählen unter Einstellungen › System › Zertifikate (Rechte je Anbieter oben unter
  „Other DNS providers“).
- Länderfilter, Sperrlisten (eigene Bans, öffentliche Threat-Listen), Ratenlimits pro Adresse.
- Web Application Firewall (ModSecurity + OWASP CRS) pro Site an, nur protokollieren oder aus. Was sie aufhält, was durchkommt und was sie
  zu Unrecht ablehnt, steht gemessen in [docs/waf-results.md](docs/waf-results.md) (englisch), mit Skript zum Wiederholen.
- Fail2Ban sperrt Adressen, die scannen, Passwörter durchprobieren oder die Firewall auslösen – in Stufen bis dauerhaft.
- Sperrpfade (`/.git/config`, `/.env`, `/wp-login.php` …) sperren beim zweiten Treffer und lassen sich direkt aus einem
  Firewall-Treffer oder von der IP-Seite anlegen. User-Agent-Regeln und eine
  Bot-Prüfung ohne Fremddienst halten Scanner fern. Site-Icons (`/favicon.ico`, `/apple-touch-icon.png` …) und
  Web-App-Manifeste sind von der Bot-Prüfung ausgenommen, weil Browser sie ohne Cookie abrufen.
- Erkennung (Sperren › Erkennung): bekannte Angriffswerkzeuge werden bei der ersten Anfrage gesperrt, dazu ein Köderpfad je Site,
  Ködernamen und Stolperdrähte (erfundene Zugangsdaten für Passwort-Manager, Wiki oder Backup; eine Anmeldung damit löst eine
  dringende Benachrichtigung aus). Eine strengere Firewall-Stufe beobachtet nur und sperrt niemanden. Jeder Teil lässt
  sich abschalten.
- Angriffsschutz (Sperren › Angriffsschutz, ab Werk aus): ein Angriffsmodus gegen Fluten von vielen Adressen, von Hand oder
  automatisch, mit Browser-Prüfung für alle und engeren Limits. Auf Wunsch werden gesperrte Adressen schon vor nginx verworfen. Eine
  überfüllte Internetleitung kann nur der Hoster oder ein Schutzdienst davor entlasten.
- Betrieb hinter einem Schutzdienst wie Cloudflare (Einstellungen › System › Schutzdienst vor dem Server, ab Werk aus): Sperren,
  Limits und Länderfilter gelten für die echte Besucheradresse. Zuerst in Cordon einschalten, dann das DNS umstellen (Ablauf oben
  unter „Protection service in front“).
- Sites als Liste oder Karten; eine neue Site führt ein Assistent in einem Dialog durch alle Schritte, beim Bearbeiten hat jedes Thema
  einen eigenen Bereich.
- Dashboard mit Live-Weltkarte, Anfragen, Firewall-Treffern, Bans, IP-Seiten mit Abuse-Bericht, Betriebsmodi, Benutzern
  und Passkeys; auf dem Handy voll nutzbar, auf Deutsch und Englisch.
- Anfragen lassen sich als CSV exportieren (alle Zeilen des aktiven Filters und Zeitraums). Hosts ohne Site erscheinen als
  „fremder Host“, die eigenen öffentlichen Adressen (z. B. Haupt- und Failover-Leitung, Einstellungen › System › Monitor)
  als „eigene Leitung“.
- DNS-Failover für zwei Internetleitungen: Fällt die Hauptleitung aus, stellt Cordon einen A-Eintrag bei deSEC auf die
  Ersatzleitung um und danach wieder zurück. Die eigenen Domains zeigen per CNAME auf diesen Eintrag; einrichten unter
  Einstellungen › System › DNS-Failover, mit einem Token, der nur diesen Eintrag ändern darf (Befehle oben unter
  „DNS failover“).
- Lokale Netze: Eine Tabelle unter Einstellungen › System legt fest, welche Adressen als eigenes Netz oder VPN gelten. Bis
  zum ersten Speichern bleibt alles wie bisher; danach gilt nur noch die Tabelle.
- Bekannte Schwachstellen in den Node.js-Apps hinter Cordon und in den Systempaketen ihrer Container (Alpine, Debian, Ubuntu): Alle 6 Stunden werden Paketnamen und Versionen mit OSV.dev verglichen;
  die Seite Sites zeigt betroffene Pakete, die Version mit der Behebung und ob Angreifer die Lücke bereits ausnutzen, auf Wunsch mit
  Benachrichtigung. Systempakete zählen nur mit, wenn es eine korrigierte Version gibt. Die Apps laufen dafür in
  Containern auf demselben Host. Schalter: Einstellungen ›
  System › Regelmäßige Prüfungen, bei einer neuen Installation anfangs aus.
- Anmeldung aus neuem Land: Cordon merkt sich je Site und für das Dashboard die Länder erfolgreicher Anmeldungen und meldet ein Land,
  das dort 90 Tage lang nicht dabei war, mit Site, Land und Adresse. Die ersten 7 Tage je Site wird nur gelernt.
  Schalter (bei einer neuen Installation anfangs aus) und bekannte Länder: Einstellungen › Benachrichtigungen.
- Protokolle weiterleiten (optional, anfangs aus): Sperren, Firewall-Treffer, Anmeldungen und Aktionsprotokoll gehen laufend per
  Syslog (TLS, TCP oder UDP) an ein anderes Gerät, einzurichten unter Einstellungen › System. Passwörter, Cookies, Inhalte von
  Anfragen und Query-Strings werden nicht mitgeschickt. Hinweise zum Empfänger stehen oben unter „Log forwarding“.
- Je Rolle „Anmeldung nur mit Passkey“ (Einstellungen › Rollen): Ein gestohlenes Passwort allein öffnet nichts mehr.
- Anmeldung vor Apps (optional, anfangs aus): eine Anmeldeseite mit Passwort und Passkey vor Apps ohne eigene oder mit schwacher
  Anmeldung, für eine ganze Site oder bestimmte Pfade. Einrichten unter Einstellungen › Anmeldung vor Apps; nötig sind ein
  Mailserver, eine Anmeldeadresse wie `login.example.com` und einmal `sudo ./setup.sh --apply`. Die Personen dafür sind von den
  Benutzern des Dashboards getrennt.
- Verschlüsseltes Backup jede Nacht in einen Ordner nach Wahl (Einstellungen › Backup). Den Ordner sollte ein
  Backup-Programm oder Cloud-Sync an einen anderen Ort übertragen. Der private Schlüssel erscheint nur einmal; ohne ihn
  lässt sich kein Backup öffnen. Schlüssel und Ordner gelten erst nach der Freigabe auf dem Server
  (`sudo ./backup.sh --approve`).
- Einstellungen exportieren und importieren (Einstellungen › Backup): ohne Zugangsdaten als lesbare Datei, oder vollständig mit
  Passwörtern, Tokens und Schlüsseln und dann immer mit einem eigenen Passwort verschlüsselt. Der vollständige Export braucht
  zusätzlich den Passkey, falls vorhanden, und eine Freigabe auf dem Server (`sudo ./cordon.sh secrets`, dort
  auch die Liste der Passkeys bestätigen). Der Import zeigt zuerst, was sich ändert, und löscht nichts. Personen, Passkeys, Zertifikate der Sites und Bans enthält nur das verschlüsselte Backup.

### Installation

Voraussetzungen: ein Linux-Host mit Docker und Docker Compose v2, eine oder zwei freie Adressen im LAN, eine
Netzwerkschnittstelle mit macvlan, ein Router mit Weiterleitung von
TCP 443 und für Let's Encrypt ein kostenloses [deSEC](https://desec.io)-Konto oder
einen API-Zugang bei einem der anderen DNS-Anbieter.

```sh
git clone https://github.com/arturfromtheblock/cordon.git && cd cordon
sudo ./setup.sh               # Assistent: fragt die Werte ab und schreibt .env und monitor/.env
sudo ./deploy.sh --rebuild    # baut die Images und startet alles
```

Der Assistent fragt zuerst nach der Sprache (Englisch oder Deutsch) und danach, ob Cordon im eigenen Netz oder auf einem
gemieteten Server läuft. `sudo ./setup.sh --defaults` läuft ohne Fragen mit
Umgebungsvariablen, `LANG_UI=de` stellt dabei Deutsch ein.

Danach das Dashboard öffnen (`http://<Dashboard-IP>/`), anmelden und ein eigenes Passwort setzen. Es öffnet sich der
**Einrichtungsassistent** mit sieben Schritten. Keiner ist Pflicht, „Später“ verlässt ihn, und er macht dort weiter, wo er
aufgehört hat:

1. **Sprache** des Dashboards, Deutsch oder Englisch.
2. **Grundlagen:** die Adressen aus der Installation, die eigene öffentliche Adresse, lokale Netze.
3. **E-Mail** (optional) für Einladungen und Meldungen.
4. **Zertifikate:** DNS-Anbieter und E-Mail-Adresse für Let's Encrypt.
5. **Sites:** eine App nach der anderen hinzufügen und je ein Zertifikat anfordern (zuerst mit dem Staging-Schalter testen).
   Eine schon bei der Installation angegebene Site wird angezeigt und lässt sich übernehmen. Die App muss im Docker-Netz
   `cordon` sein (`networks: [cordon]` mit `external: true` in ihrer Compose-Datei).
6. **Funktionen:** Ratenbegrenzung und Sperren schützen von Anfang an; die Firewall einer neuen Installation protokolliert
   nur, bis sie auf „Blockieren“ steht (siehe unten). Alles Optionale ist aus, bis es hier ausgewählt wird; die empfohlenen
   Funktionen lassen sich zusammen auswählen.
7. **Was noch offen ist:** `sudo ./setup.sh --apply` ausführen, falls gespeicherte Einstellungen darauf warten, die
   angezeigten CNAME-Einträge anlegen (nur mit ACME-Alias), den A-Eintrag jeder Domain auf die öffentliche IP setzen und im
   Router **TCP 443** an die nginx-Adresse weiterleiten.

Die Karte **Erste Schritte** in der Übersicht zeigt, was noch offen ist. Der Assistent lässt sich unter Einstellungen › System
wieder öffnen. Ein Update von einer früheren Version ändert keine Einstellung und öffnet ihn nicht.

Die Firewall zuerst ein paar Tage nur protokollieren lassen, Fehlalarme der eigenen App auf der Firewall-Seite
ausnehmen, dann unter Einstellungen › System auf „Blockieren“ stellen und `sudo ./setup.sh --apply` ausführen.

### Zugang zum Dashboard

Einstellungen › Zugang zeigt alle Wege zum Dashboard, sie lassen sich kombinieren: lokales Netz oder SSH-Tunnel (immer an), VPN, eine
eigene Domain (anfangs aus, nur mit Passkey) und dazu Gerätezertifikate (anfangs aus).

- Den ersten Passkey für die eigene Domain erstellt ein Einmal-Link aus Einstellungen › Zugang. Passwörter gelten dort nicht.
- Bei Lockdown und Wartung bleibt sie erreichbar, Sperren und Länderfilter gelten auch für sie.
- Mit „Gerätezertifikat verlangen“ bekommen alle anderen Geräte gar keine Antwort.
- Am wenigsten sichtbar sind Tunnel und VPN. Die eigene Domain ist bequemer und braucht keine zusätzliche Software.

### Gemieteter Server ohne LAN

Cordon läuft auch auf einem VPS oder Root-Server, der nur eine öffentliche Adresse hat. Im Assistenten „gemieteter Server“
wählen, oder ohne Fragen:

```sh
sudo NET_MODE=hosted LANG_UI=de ADMIN_EMAIL=admin@example.com ./setup.sh --defaults
sudo ./deploy.sh --rebuild
```

nginx nimmt Besucher dann auf Port 443 der öffentlichen IPv4-Adresse an. Das Dashboard ist nicht öffentlich, sondern nur über
einen SSH-Tunnel erreichbar: `ssh -L 8080:127.0.0.1:8080 BENUTZER@SERVER`, danach `http://localhost:8080/`. Für den Zugang über
ein VPN die Adresse des Servers im VPN eintragen (im Assistenten oder unter Einstellungen › System › Netzwerk, dann
`sudo ./setup.sh --apply`). Öffentliche Adressen werden abgelehnt. Eine eigene Domain für das Dashboard lässt sich unter
Einstellungen › Zugang einschalten, siehe „Zugang zum Dashboard“.

- Je Domain ein A-Eintrag auf die öffentliche Adresse, kein AAAA-Eintrag: Cordon antwortet dort nur über IPv4.
- Beim Hoster TCP 443 erlauben. Apps dürfen keine eigenen Ports veröffentlichen, weil Docker sie an `ufw` vorbei öffnet.
- Als lokal zählt nichts, bis unter „Lokale Netze“ ein VPN eingetragen ist. Bis dahin sperren Lockdown, Wartung und „Nur aus dem
  lokalen Netz“ alle aus; das Dashboard bleibt erreichbar.
- Docker ab Version 28 wird empfohlen, Rootless-Docker geht nicht.

Weitere Hinweise, auch zum Absichern des VPN-Zugangs, stehen oben unter „Rented server without a LAN“.

### Aktualisieren

```sh
sudo ./deploy.sh              # neueste signierte Version
sudo ./deploy.sh v1.2.3       # eine bestimmte Version
sudo ./deploy.sh --status     # was läuft, was wäre neu
```

`deploy.sh` sichert vorher die Datenbank, prüft nach dem Start alle Container und springt bei einem Fehler auf die
vorige Version zurück. Admins können Updates auch im Dashboard unter Steuerung › Updates einspielen. Ab v1.1.2 wird
nur installiert, was mit dem Schlüssel des Herausgebers signiert ist; ältere Versionen brauchen `--unsigned`.

Die Images von Dashboard und Agent baut der Server selbst. Ab v1.2.3 kann ein Update sie mit `READY_IMAGES=1` in `.env` stattdessen
fertig von `ghcr.io` laden, wenn ihre Signatur zum signierten Stand der Version passt. Das geht schneller und braucht weniger
Arbeitsspeicher, setzt aber Vertrauen in den Bau bei GitHub voraus: Über ein übernommenes GitHub-Konto könnte dann ein manipuliertes Image
kommen. Fehlen die Images oder lässt sich die Signatur nicht prüfen, baut der Server selbst; bei einer falschen Signatur bricht das
Update ab.

Auf Wunsch aktualisiert Cordon die Firewall (nginx und OWASP-Regeln) nachts um 4 Uhr selbst (nach einem Update von einer
früheren Version an, bei einer neuen Installation anfangs aus): Signatur prüfen, Probelauf mit
Testangriffen in einem Container ohne Netzwerk, umschalten, bei einem Fehler zurück. Uhrzeit und Schalter stehen unter
Einstellungen › System, von Hand geht es mit `sudo ./deploy.sh --waf`.

### Wiederherstellen

```sh
sudo ./restore.sh --check /pfad/cordon-….age   # Backup testen, ohne etwas zu ändern
sudo ./restore.sh /pfad/cordon-….age           # in eine frische Kopie auf einem neuen Server, danach die angezeigten Befehle
```

Alle weiteren Details stehen oben im englischen Teil.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, tests and commit style, and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities privately.

## Credits

Cordon is glue around the work of many people. Thank you to:

- [nginx](https://nginx.org), which does the actual work at the proxy.
- [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) (libmodsecurity v3) and the
  [ModSecurity-nginx connector](https://github.com/owasp-modsecurity/ModSecurity-nginx), maintained by OWASP.
- The [OWASP Core Rule Set](https://coreruleset.org) team, whose rules catch the attacks this dashboard shows, and the
  [owasp/modsecurity-crs](https://github.com/coreruleset/modsecurity-crs-docker) Docker image the nginx container is
  built on.
- [Fail2Ban](https://github.com/fail2ban/fail2ban), for turning log lines into bans.
- [acme.sh](https://github.com/acmesh-official/acme.sh), [Let's Encrypt](https://letsencrypt.org) for free certificates,
  and [deSEC](https://desec.io) for a free DNS service with an API.
- [Authelia](https://www.authelia.com) (Apache License 2.0), the optional sign-in in front of apps.
- [Docker](https://www.docker.com) and Docker Compose.
- [Next.js](https://nextjs.org), [React](https://react.dev), and [SQLite](https://sqlite.org) through Node's built-in
  `node:sqlite`.
- [SimpleWebAuthn](https://simplewebauthn.dev) for passkeys and [Nodemailer](https://nodemailer.com) for invitation
  e-mails.
- [Natural Earth](https://www.naturalearthdata.com) for the map data (public domain), via
  [world-atlas](https://github.com/topojson/world-atlas), [d3-geo](https://github.com/d3/d3-geo) and
  [topojson-client](https://github.com/topojson/topojson-client); the flat map is rendered at build time, globe and
  radar are projected in the browser from the same data (`scripts/build-world-geo.mjs`).
- [i18n-iso-countries](https://github.com/michaelwittig/node-i18n-iso-countries) for country names in English and German.
- [ipdeny.com](https://www.ipdeny.com) for the country network lists used by the country filter.
- Country lookups use the IP to Country Lite database by DB-IP, read with
  [node-maxmind](https://github.com/runk/node-maxmind):
  <a href="https://db-ip.com">IP Geolocation by DB-IP</a>, licensed under
  [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/). The dashboard downloads the file
  monthly; it is not part of this repository.
- The public block lists offered as suggestions: [FireHOL](https://iplists.firehol.org),
  [IPsum](https://github.com/stamparm/ipsum), [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/),
  [blocklist.de](https://www.blocklist.de) and [CINS Army](https://cinsscore.com).
- [Inter](https://github.com/rsms/inter) (SIL Open Font License), via Fontsource.

## License

[MIT](LICENSE).

## Donate

If Cordon protects your apps and you want to give something back, the Bitcoin address and QR code are behind
"Donate" in the dashboard footer:

`bc1qlpdkr5djv0mpz948wh2dutq48qnaazaauxxlh0`
