#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Set up Cordon (once):  sudo ./setup.sh   – a first install runs it from the proxy folder's  sudo ./setup.sh
# Requirement: the proxy stack's data folder (CORDON_DATA_DIR) exists. Network values are changed in the dashboard
# (Settings › System) and applied with  sudo ../setup.sh --apply.
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"

# language: handed over by ../setup.sh, later the one written to .env
[ -n "${LANG_UI:-}" ] || LANG_UI=$(sed -n 's/^LANG_UI=//p' .env 2>/dev/null | tail -1)
L() { if [ "$LANG_UI" = de ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }   # English German

if [ ! -f .env ]; then
  # secrets are written into it below: nobody else may read it, not even for a moment
  (umask 077; cp .env.example .env)
  chmod 600 .env
  echo "== .env created from .env.example – adjust MONITOR_* and ADMIN_EMAIL, then run setup.sh again"
  NEW_ENV=1
fi
# writes NAME=value into .env (the first line of that name, else at the end). The value never becomes an argument of a command:
# every account of the server can read those while the command runs
put() {
  _new=$(umask 077; mktemp ./.env.XXXXXX); _done=0
  while IFS= read -r _l || [ -n "$_l" ]; do
    case $_l in "$1="*) [ "$_done" = 1 ] || printf '%s=%s\n' "$1" "$2"; _done=1 ;; *) printf '%s\n' "$_l" ;; esac
  done < .env > "$_new"
  [ "$_done" = 1 ] || printf '\n%s=%s\n' "$1" "$2" >> "$_new"
  chmod 600 .env; cat "$_new" > .env; rm -f "$_new"   # in place: the owner stays
}
if ! grep -q '^CONTROL_TOKEN=..*' .env; then
  token=$(openssl rand -hex 32)
  put CONTROL_TOKEN "$token"
  L "== key for the control agent generated" "== Schlüssel für den Control-Agent erzeugt"
fi
# key that seals stored secrets (SMTP password) – 32 random bytes, base64
if ! grep -q '^MONITOR_SECRET=..*' .env; then
  secret=$(openssl rand -base64 32)
  put MONITOR_SECRET "$secret"
  L "== key for stored secrets generated" "== Schlüssel für gespeicherte Geheimnisse erzeugt"
fi
# initial dashboard password: random per install (a known default would belong to whoever signs in first)
cur=$(grep '^ADMIN_INITIAL_PASSWORD=' .env | cut -d= -f2-)
if [ "${#cur}" -lt 16 ] || [ "$cur" = "123456" ]; then
  pw=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-20)
  put ADMIN_INITIAL_PASSWORD "$pw"
  L "== initial dashboard password generated: ${pw}" "== Startpasswort des Dashboards erzeugt: ${pw}"
  L "   (only used when the user database is empty – you choose your own password at the first sign-in)" "   (gilt nur, solange es kein Konto gibt – bei der ersten Anmeldung wird ein eigenes Passwort gesetzt)"
fi
chmod 600 .env
[ "${NEW_ENV:-0}" = "1" ] && exit 0
set -a; . ./.env; set +a
CORDON_DATA_DIR="${CORDON_DATA_DIR:-../data}"

L "== Folders" "== Ordner"
mkdir -p data "$CORDON_DATA_DIR/control"
chmod 755 "$CORDON_DATA_DIR/control"
# pending system settings (Settings › System → stack.env, applied with  sudo ../setup.sh --apply): only the control
# agent and the host read this folder – root only, never a link
if [ -L "$CORDON_DATA_DIR/agent" ] || { [ -e "$CORDON_DATA_DIR/agent" ] && [ ! -d "$CORDON_DATA_DIR/agent" ]; }; then
  echo "$CORDON_DATA_DIR/agent is not a plain folder – please check it"; exit 1
fi
mkdir -p "$CORDON_DATA_DIR/agent"
chown -h root:root "$CORDON_DATA_DIR/agent" && chmod 700 "$CORDON_DATA_DIR/agent" || {
  echo "$CORDON_DATA_DIR/agent: could not set owner root and mode 700 – please check it"; exit 1; }
for d in logs fail2ban blocklist certs; do
  [ -d "$CORDON_DATA_DIR/$d" ] || L "WARNING: $CORDON_DATA_DIR/$d is missing – is CORDON_DATA_DIR in .env correct?" "WARNUNG: $CORDON_DATA_DIR/$d fehlt – stimmt CORDON_DATA_DIR in .env?"
done

# address inside a network (IPv4 dotted, "a.b.c.d/len") – awk, the values come from .env
in_cidr() {
  awk -v ip="$1" -v net="$2" 'function n(a,  p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    BEGIN { split(net, c, "/"); b = (c[2] == "") ? 32 : c[2]; m = 1; for (i = b; i < 32; i++) m *= 2; exit !(int(n(ip) / m) == int(n(c[1]) / m)) }'
}
LANNET=${MONITOR_LAN_NETWORK:-cordon-monitor-lan}
HOSTED=0; [ "${NET_MODE:-lan}" != hosted ] || HOSTED=1
case $LANNET in
  cordon-lan|cordon-monitor-lan) ;;
  *) echo "MONITOR_LAN_NETWORK in .env must be cordon-lan or cordon-monitor-lan"; exit 1 ;;
esac
if [ "$HOSTED" = 1 ]; then
  # rented server: an ordinary Docker network of its own, the port is published on MONITOR_BIND (docker-compose.hosted.yml)
  case ${MONITOR_BIND:-127.0.0.1} in
    127.0.0.1|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) ;;
    *) echo "MONITOR_BIND in monitor/.env must be 127.0.0.1 or a private or VPN address of this server – never a public one"; exit 1 ;;
  esac
  [ "$LANNET" = cordon-monitor-lan ] || { echo "MONITOR_LAN_NETWORK in monitor/.env must be cordon-monitor-lan on a rented server"; exit 1; }
  L "== Dashboard on ${MONITOR_BIND:-127.0.0.1}:${MONITOR_PORT:-8080}, Docker network \"cordon-monitor-lan\" (${MONITOR_SUBNET})" "== Dashboard auf ${MONITOR_BIND:-127.0.0.1}:${MONITOR_PORT:-8080}, Docker-Netz \"cordon-monitor-lan\" (${MONITOR_SUBNET})"
  docker network inspect cordon-monitor-lan >/dev/null 2>&1 || docker network create -d bridge --subnet="${MONITOR_SUBNET}" --gateway="${MONITOR_GATEWAY}" cordon-monitor-lan
elif [ "$LANNET" = cordon-lan ]; then
  # one macvlan network per parent interface: the dashboard joins nginx's network (created by ../setup.sh)
  L "== Own LAN IP: ${MONITOR_IP} in nginx's macvlan network \"cordon-lan\" (shared)" "== Eigene LAN-IP: ${MONITOR_IP} im macvlan-Netz \"cordon-lan\" von nginx (gemeinsam)"
  info=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}|{{.IPRange}}{{end}}' cordon-lan 2>/dev/null | sed 's/invalid Prefix//g')  # newer Docker: "invalid Prefix" = no ip-range
  [ -n "$info" ] || {
    echo "The network cordon-lan does not exist yet – run  sudo ./setup.sh  in the proxy folder first"; exit 1; }
  sub=${info%%|*}; rng=${info#*|}
  if [ -z "$sub" ] || ! in_cidr "${MONITOR_IP}" "$sub"; then
    echo "MONITOR_IP ${MONITOR_IP} is not inside cordon-lan's subnet ${sub:-?} – correct MONITOR_IP or the network"; exit 1
  fi
  if [ -n "$rng" ] && ! in_cidr "${MONITOR_IP}" "$rng"; then
    echo "cordon-lan only hands out ${rng} (--ip-range) – recreate it without --ip-range (see setup.sh --help) or use"
    echo "MONITOR_LAN_NETWORK=cordon-monitor-lan with its own parent interface"; exit 1
  fi
elif ! docker network inspect cordon-monitor-lan >/dev/null 2>&1; then
  echo "== Own LAN IP: ${MONITOR_IP} on ${MONITOR_PARENT} (macvlan \"cordon-monitor-lan\")"
  docker network create -d macvlan \
    --subnet="${MONITOR_SUBNET}" --gateway="${MONITOR_GATEWAY}" --ip-range="${MONITOR_IP}/32" \
    -o parent="${MONITOR_PARENT}" cordon-monitor-lan
else
  echo "== Own LAN IP: ${MONITOR_IP} on ${MONITOR_PARENT} (macvlan \"cordon-monitor-lan\")"
  echo "   (network exists already – to change the address: Settings › System in the dashboard, then  sudo ../setup.sh --apply)"
fi

# the proxy folder's setup.sh (first install) prints its own summary
if [ "${SETUP_FROM_WIZARD:-0}" != 1 ]; then
  echo
  _at=${MONITOR_IP}; [ "$HOSTED" = 0 ] || _at=${MONITOR_BIND:-127.0.0.1}:${MONITOR_PORT:-8080}
  echo "Done. Next, in the proxy folder:  cd .. && sudo ./deploy.sh --rebuild   →   http://$_at/"
fi
