#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Get a Let's Encrypt certificate via DNS challenge (no open port 80 needed):
#   sudo ./cert.sh --test      trial against the Let's Encrypt staging environment (no rate limits)
#   sudo ./cert.sh             real certificate for DOMAIN in .env (the wizard's first site) – renews itself afterwards
#                              (acme.sh daemon, checked daily); sites added in the dashboard: Sites › Request certificate
#   sudo ./cert.sh --monitor   certificate for the dashboard (MONITOR_HOSTNAME from monitor/.env) – Cordon then
#                              switches to HTTPS and passkeys become available; can be combined with --test
# Requirements (README, certificate): deSEC zone ACME_ALIAS + token; at the domain's DNS provider an
#   NS delegation of the subzone to deSEC and CNAME  _acme-challenge.<name> → _acme-challenge.<ACME_ALIAS>
#   (for --monitor the same CNAME for MONITOR_HOSTNAME)
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"
. ./.env
SERVER=letsencrypt
MONITOR=0
for a in "$@"; do
  case "$a" in
    --test) SERVER=letsencrypt_test; echo "Test certificate (not trusted) – for trying things out only" ;;
    --monitor) MONITOR=1 ;;
    *) echo "Unknown option: $a"; exit 1 ;;
  esac
done
# the values come from .env; sites created in the dashboard get their certificates there (Sites › Request certificate)
need() { # name value
  [ -n "$2" ] || { echo "$1 is not set in .env – set it there, or request certificates per site in the dashboard (Sites › Request certificate)"; exit 1; }
}
need LETSENCRYPT_EMAIL "${LETSENCRYPT_EMAIL:-}"
need ACME_ALIAS "${ACME_ALIAS:-}"
NAME="${DOMAIN:-}"
if [ "$MONITOR" = 0 ]; then
  [ -n "$NAME" ] || { echo "DOMAIN is not set in .env – request certificates per site in the dashboard (Sites › Request certificate)"; exit 1; }
fi
if [ "$MONITOR" = 1 ]; then
  NAME=$(grep '^MONITOR_HOSTNAME=' monitor/.env 2>/dev/null | cut -d= -f2- | tr -d '"' | tr -d "'" | tr -d ' ')
  [ -n "$NAME" ] || { echo "MONITOR_HOSTNAME is not set in monitor/.env"; exit 1; }
  # data/certs is writable by the nginx group (sticky): the dashboard key folder must be a real folder owned by root,
  # otherwise nginx could have planted it and would own the key installed into it.
  # A missing folder is created with its final mode in one step; mkdir without -p fails if anything (also a link)
  # appeared in its place meanwhile. The checks run after that: once the folder is root's, the sticky bit stops nginx
  # from renaming or replacing it, so the chmod by path below reaches this folder.
  if [ ! -e data/certs/monitor ] && [ ! -L data/certs/monitor ]; then
    mkdir -m 700 data/certs/monitor || { echo "data/certs/monitor could not be created – refusing (check it, run again)"; exit 1; }
  fi
  if [ -L data/certs/monitor ] || [ ! -d data/certs/monitor ]; then
    echo "data/certs/monitor is not a plain folder – refusing"; exit 1
  fi
  if [ "$(stat -c %u data/certs/monitor)" != 0 ]; then
    echo "data/certs/monitor is not owned by root – refusing (check it, remove it, run again)"; exit 1
  fi
  chmod 700 data/certs/monitor || { echo "data/certs/monitor could not be prepared"; exit 1; }
fi
DC="docker compose exec -T acme"
$DC --set-default-ca --server "$SERVER" >/dev/null
$DC --register-account -m "$LETSENCRYPT_EMAIL" --server "$SERVER" >/dev/null 2>&1 || true
# wait 300 s after adding the TXT record: a new record can take a few minutes to reach every deSEC location,
# and Let's Encrypt checks from several places
$DC --issue --server "$SERVER" --dns dns_desec --dnssleep 300 \
  -d "$NAME" --challenge-alias "$ACME_ALIAS" --force
if [ "$MONITOR" = 1 ]; then
  # for Cordon (runs as root, reads the key read-only); it picks up renewals within 10 minutes
  $DC --install-cert -d "$NAME" --ecc \
    --key-file /certs/monitor/privkey.pem --fullchain-file /certs/monitor/fullchain.pem \
    --reloadcmd "chmod 600 /certs/monitor/privkey.pem; chmod 644 /certs/monitor/fullchain.pem"
  echo "Certificate for $NAME installed. Restart the dashboard once:  (cd monitor && sudo docker compose restart monitor)"
  echo "Then open https://$NAME (the name must point to MONITOR_IP in your local DNS)."
  exit 0
fi
# hand over to nginx (user nginx, UID 101); the watcher in the nginx container reloads.
# nginx can replace both files once they are its own (acme.sh saves this command and runs it again as root on every
# renewal): a link there is left alone (chown -h, no chmod) and the reload reports a failure
$DC --install-cert -d "$DOMAIN" --ecc \
  --key-file /certs/privkey.pem --fullchain-file /certs/fullchain.pem \
  --reloadcmd "for f in /certs/privkey.pem /certs/fullchain.pem; do if [ -L \"\$f\" ] || [ ! -f \"\$f\" ]; then echo \"\$f is not a plain file\"; exit 1; fi; done; chown -h 101:101 /certs/privkey.pem /certs/fullchain.pem && chmod 600 /certs/privkey.pem && chmod 644 /certs/fullchain.pem"
echo "Certificate installed – nginx reloads within a few seconds.  Check: sudo ./cordon.sh status"
