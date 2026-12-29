#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Start preparation inside the nginx container (runs before nginx):
#  1. Certificate: a self-signed one until Let's Encrypt delivered (otherwise nginx does not start)
#  2. Geo blocking: country list present? Otherwise start open or closed depending on GEO_FAIL_OPEN
#  3. Fallback site from .env (DOMAIN → UPSTREAM) while the dashboard has not rendered any site, and the legacy
#     ingest host (INGEST_DOMAIN) while no site has its own ingest host
#  4. Bot check: load nginx's script module and enable the snippets the sites include
#  5. Background: geo update (daily) and watcher (block list/certificate/geo/mode/site changed → reload nginx)
# ─────────────────────────────────────────────────────────────
set -eu
log() { echo "[cordon] $*"; }

# ── value checks (same rules as monitor/control/sites.mjs) – nothing unchecked reaches an nginx file ──
# one DNS name: lowercase labels [a-z0-9-] (1–63, no hyphen at either end), at least two labels, ≤ 253 characters,
# the last label not numeric (no IP addresses)
valid_host() {
  case "$1" in ""|*[!a-z0-9.-]*|.*|*.|*..*) return 1;; esac
  [ "${#1}" -le 253 ] || return 1
  printf '%s\n' "$1" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' || return 1
  case "${1##*.}" in *[!0-9]*) ;; *) return 1;; esac
  case "${1##*.}" in 0x*) return 1;; esac
  return 0
}
# host:port – host a DNS name (one label allowed, e.g. "app"; "_" inside a label for Docker container names) or an
# IPv4 address; never this host or the stack itself
valid_upstream() {
  case "$1" in *:*) ;; *) return 1;; esac
  _h=${1%:*}; _p=${1##*:}
  case "$_p" in ""|0*|*[!0-9]*) return 1;; esac
  [ "${#_p}" -le 5 ] && [ "$_p" -le 65535 ] || return 1
  case "$_h" in ""|*[!a-z0-9._-]*|.*|*.|*..*) return 1;; esac
  case "$_h" in localhost|cordon-control|cordon-monitor|cordon-nginx|cordon-fail2ban|cordon-acme|0.*|127.*|169.254.*) return 1;; esac
  printf '%s\n' "$_h" | grep -Eq '^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$' || return 1
  case "${_h##*.}" in *[!0-9]*) case "${_h##*.}" in 0x*) return 1;; esac; return 0;; esac
  # all-numeric last label: only a full IPv4 address below 224.0.0.0
  printf '%s\n' "$_h" | grep -Eq '^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$' || return 1
  [ "${_h%%.*}" -lt 224 ]
}
# a glob that matched at least one existing file
any_file() { for _f in "$@"; do [ -f "$_f" ] && return 0; done; return 1; }

# DOMAIN: one or more names separated by single spaces (max. 10), upper case is lowered
DOMAIN_OK=""; UPSTREAM_OK=""
if [ -n "${DOMAIN:-}" ]; then
  _d=$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z'); _n=0; _bad=0
  case "$_d" in *[!a-z0-9.\ -]*|" "*|*" "|*"  "*) _bad=1;; esac
  if [ "$_bad" = 0 ]; then
    for _x in $_d; do _n=$((_n + 1)); valid_host "$_x" || _bad=1; done
    [ "$_n" -ge 1 ] && [ "$_n" -le 10 ] || _bad=1
  fi
  if [ "$_bad" = 0 ]; then DOMAIN_OK=$_d; else log "ERROR: DOMAIN in .env is not a valid host name (or list of up to 10) – no fallback site"; fi
fi
if [ -n "${UPSTREAM:-}" ]; then
  _u=$(printf '%s' "$UPSTREAM" | tr 'A-Z' 'a-z')
  if valid_upstream "$_u"; then UPSTREAM_OK=$_u; else log "ERROR: UPSTREAM in .env must be name:port or IPv4:port (not this host, not the stack) – no fallback site"; fi
fi

# logs of the ban paths and the detection: Fail2Ban's jails "cordon-trap" and "cordon-decoy" need the files to start
# (setup.sh/migrate.sh create them too; this catches a stack started without them). nginx runs as its own user and owns
# /var/log/nginx – a regular file is kept.
for JAIL_LOG in /var/log/nginx/cordon.trap.log /var/log/nginx/cordon.decoy.log; do
  if [ ! -e "$JAIL_LOG" ] && [ ! -L "$JAIL_LOG" ]; then : > "$JAIL_LOG" 2>/dev/null || log "WARNING: $JAIL_LOG could not be created"; fi
done
# audit logs of older versions contain the headers of every flagged request (session cookies) – gone before nginx starts
sh /opt/cordon/logs.sh strip 2>&1 | while IFS= read -r l; do log "logs: $l"; done

CERTS=/etc/nginx/certs
if [ ! -s "$CERTS/fullchain.pem" ] || [ ! -s "$CERTS/privkey.pem" ]; then
  log "no certificate yet – creating a temporary self-signed one (valid until Let's Encrypt is done)"
  cn=${DOMAIN_OK%% *}; [ -n "$cn" ] || cn=localhost
  openssl req -x509 -nodes -newkey rsa:2048 -days 7 -subj "/CN=$cn" \
    -keyout "$CERTS/privkey.pem" -out "$CERTS/fullchain.pem" >/dev/null 2>&1 \
    || log "ERROR: openssl not available – cannot create a temporary certificate"
fi

GEO=/etc/nginx/geo
# The fail-open seed carries a marker line, so it is never mistaken for a real list: geo-update.sh replaces it with
# the first usable list, and a later start with GEO_FAIL_OPEN=0 closes it again.
SEED='# cordon: fail-open seed – replaced by the first country list'
if [ -s "$GEO/allow.conf" ] && [ "${GEO_FAIL_OPEN:-1}" != "1" ] && head -1 "$GEO/allow.conf" | grep -qE '^(# (cordon|edge): fail-open seed|0\.0\.0\.0/0 1;$)'; then   # also the unmarked seed of older versions
  log "GEO_FAIL_OPEN=0: removing the fail-open seed – only private networks allowed until the country list is loaded"
  printf '# empty\n' > "$GEO/allow.conf"
fi
if [ ! -s "$GEO/allow.conf" ]; then
  if [ "${GEO_FAIL_OPEN:-1}" = "1" ]; then
    log "no country list yet – starting WITHOUT geo blocking for now (it will be loaded shortly)"
    printf '%s\n0.0.0.0/0 1;\n' "$SEED" > "$GEO/allow.conf"
  else
    log "no country list yet – only private networks allowed until it is loaded"
    printf '# empty\n' > "$GEO/allow.conf"
  fi
fi

# Fallback site from .env: only while the dashboard has not rendered any site (/etc/nginx/control/sites/*.conf).
# The control agent removes this file itself when it applies the first site; a restart brings it back only while
# there is still no rendered site.
SITES=/etc/nginx/control/sites
FALLBACK=/etc/nginx/conf.d/zz-env-site.conf
if any_file "$SITES"/*.conf; then
  [ -e "$FALLBACK" ] && log "sites: rendered by the dashboard – env fallback removed"
  rm -f "$FALLBACK"
elif [ -n "$DOMAIN_OK" ] && [ -n "$UPSTREAM_OK" ]; then
  t=$(mktemp /etc/nginx/conf.d/.zz-env-site.XXXXXX)
  DOMAIN="$DOMAIN_OK" UPSTREAM="$UPSTREAM_OK" envsubst '${DOMAIN} ${UPSTREAM}' < /opt/cordon-fallback/site-env.conf.template > "$t"
  mv -f "$t" "$FALLBACK"
  log "sites: none rendered yet – env fallback for $DOMAIN_OK → $UPSTREAM_OK"
else
  rm -f "$FALLBACK"
  [ -n "${DOMAIN:-}" ] || log "sites: none rendered and DOMAIN not set – no application is served"
fi

# Legacy ingest host for POS agents (mutual TLS, INGEST_DOMAIN + files directly in /etc/nginx/ingest): only while
# no site has its own ingest host (/etc/nginx/ingest/<id>/ingest.conf, rendered by the dashboard)
ING=/etc/nginx/ingest
rm -f /etc/nginx/conf.d/ingest.conf
if [ -n "${INGEST_DOMAIN:-}" ]; then
  missing=""
  for f in server.crt server.key agent-ca.crt agent-ca.crl allow.conf; do [ -s "$ING/$f" ] || missing="$missing $f"; done
  _i=$(printf '%s' "$INGEST_DOMAIN" | tr 'A-Z' 'a-z')
  if any_file "$ING"/*/ingest.conf; then
    log "ingest: ingest hosts rendered by the dashboard – INGEST_DOMAIN from .env is not used"
  elif ! valid_host "$_i"; then
    log "ingest: INGEST_DOMAIN is not a valid host name – ingest host NOT enabled"
  elif [ -z "$UPSTREAM_OK" ]; then
    log "ingest: UPSTREAM missing or invalid – ingest host NOT enabled"
  elif [ -n "$missing" ]; then
    log "ingest: INGEST_DOMAIN is set but files are missing in data/ingest:$missing – ingest host NOT enabled"
  elif tok="${INGEST_PROXY_TOKEN:-}"; [ ${#tok} -lt 32 ] || [ ${#tok} -gt 128 ] || case "$tok" in *[!A-Za-z0-9_-]*) true;; *) false;; esac; then
    log "ingest: INGEST_PROXY_TOKEN must be 32–128 characters A–Z, a–z, 0–9, \"_\" or \"-\" – ingest host NOT enabled"
  else
    INGEST_DOMAIN="$_i" UPSTREAM="$UPSTREAM_OK" envsubst '${INGEST_DOMAIN} ${UPSTREAM} ${INGEST_PROXY_TOKEN}' < /opt/cordon-ingest/ingest.conf.template > /etc/nginx/conf.d/ingest.conf
    log "ingest: host $_i enabled"
  fi
fi

# networks shared with applications are not internal (the geo blocks include this file – it must exist before nginx starts)
sh /opt/cordon/app-nets.sh || : > /etc/nginx/conf.d/cordon-app-nets.inc
# local networks – two files included by the geo blocks, they must exist too. After app-nets.sh: it leaves out what lies
# inside a network shared with applications
sh /opt/cordon/local-nets.sh || for f in cordon-local-nets.inc cordon-internal-nets.inc; do
  [ -f "/etc/nginx/conf.d/$f" ] || printf '# none: could not be written\n' > "/etc/nginx/conf.d/$f"
done

# Open connections after a reload: every ban, unban and setting change reloads nginx, but the old workers keep the
# connections they hold – an upgraded WebSocket or a long transfer of an address banned meanwhile – until they end.
# worker_shutdown_timeout closes whatever is still open 5 minutes after a reload (the usual 300 s of an upload or
# download path; a longer transfer that overlaps a reload is cut). The directive only works in nginx.conf's main
# context, which has no include – it is put in front here, the file written next to the old one and moved over it.
if ! grep -Eq '^[[:space:]]*worker_shutdown_timeout[[:space:]]' /etc/nginx/nginx.conf; then
  { printf 'worker_shutdown_timeout 5m;\n'; cat /etc/nginx/nginx.conf; } > /etc/nginx/.nginx.conf.cordon 2>/dev/null \
    && [ "$(wc -l < /etc/nginx/.nginx.conf.cordon)" -gt 1 ] && mv /etc/nginx/.nginx.conf.cordon /etc/nginx/nginx.conf \
    || log "ERROR: worker_shutdown_timeout could not be set – connections of banned addresses stay open after a reload"
  rm -f /etc/nginx/.nginx.conf.cordon
fi

# Bot check (Cordon → Sites → Bot check): needs nginx's script module. It ships with the image but is not loaded
# by its nginx.conf, so it is loaded here and the two snippets the sites rely on are put in place. Sites include the
# server snippet with a glob – without it (module missing in an older image) they are served without the check.
BOT=/opt/cordon-botcheck
rm -f /etc/nginx/conf.d/cordon-botcheck.conf /etc/nginx/conf.d/cordon-botcheck-server.inc
if [ -f /etc/nginx/modules/ngx_http_js_module.so ] && [ -f "$BOT/botcheck.js" ] && [ -f "$BOT/http.conf" ] && [ -f "$BOT/server.inc" ]; then
  # already loaded (by this script on an earlier start, or by the image itself)?
  _js='^[[:space:]]*load_module[^;#]*ngx_http_js_module\.so'
  if ! grep -Eq "$_js" /etc/nginx/nginx.conf; then
    # the module has to fit this nginx: tried on a configuration of its own first, so a module that does not load
    # leaves the edge running without the check instead of not starting. The new nginx.conf is written next to the
    # old one and moved over it – a start that is cut off never leaves half a file.
    _t=/etc/nginx/.cordon-js-test.conf
    printf 'load_module modules/ngx_http_js_module.so;\npid /tmp/.cordon-js-test.pid;\nerror_log stderr;\nevents {}\nhttp { access_log off; }\n' > "$_t" 2>/dev/null
    if nginx -t -q -c "$_t" 2>/dev/null; then
      { printf 'load_module modules/ngx_http_js_module.so;\n'; cat /etc/nginx/nginx.conf; } > /etc/nginx/.nginx.conf.cordon 2>/dev/null \
        && [ "$(wc -l < /etc/nginx/.nginx.conf.cordon)" -gt 1 ] && mv /etc/nginx/.nginx.conf.cordon /etc/nginx/nginx.conf \
        || log "ERROR: bot check – nginx.conf could not be changed"
    else
      log "ERROR: bot check – the script module does not load in this nginx"
    fi
    rm -f "$_t" /etc/nginx/.nginx.conf.cordon
  fi
  if grep -Eq "$_js" /etc/nginx/nginx.conf; then
    cp "$BOT/http.conf" /etc/nginx/conf.d/cordon-botcheck.conf && cp "$BOT/server.inc" /etc/nginx/conf.d/cordon-botcheck-server.inc \
      && log "bot check: available" \
      || { rm -f /etc/nginx/conf.d/cordon-botcheck.conf /etc/nginx/conf.d/cordon-botcheck-server.inc; log "ERROR: bot check – snippets could not be written, sites are served without the check"; }
  else
    log "bot check: sites are served without the check"
  fi
else
  log "bot check: script module or files missing – sites are served without the check"
fi

# background processes (keep running next to nginx)
nohup sh /opt/cordon/geo-update.sh >> /var/log/nginx/cordon-scripts.log 2>&1 &
nohup sh /opt/cordon/watch.sh      >> /var/log/nginx/cordon-scripts.log 2>&1 &
# block lists must exist (created by setup.sh) – otherwise nginx does not start
for f in fail2ban.conf fail2ban-permanent.conf manual.conf threat.conf; do
  [ -f "/etc/nginx/blocklist/$f" ] || log "ERROR: /etc/nginx/blocklist/$f is missing – run sudo ./setup.sh"
done
log "ready"
