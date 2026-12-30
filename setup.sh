#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Set up Cordon (POSIX sh, run as root)
#
#   sudo ./setup.sh               first install without .env (in a terminal): asks for the values step by step,
#                                 writes .env and monitor/.env, creates folders and networks, runs monitor/setup.sh;
#                                 with .env present: re-creates folders, networks and the Fail2Ban exceptions
#   sudo ./setup.sh --wizard      the questions (first install only)
#   sudo ./setup.sh --defaults    first install without questions – values from environment variables of the same
#                                 names, e.g.  sudo CORDON_IP=… LAN_PARENT=… LAN_SUBNET=… LAN_GATEWAY=… MONITOR_IP=…
#                                 ADMIN_EMAIL=… ./setup.sh --defaults
#                                 rented server without a LAN:  sudo NET_MODE=hosted ADMIN_EMAIL=… ./setup.sh --defaults
#                                 (optional: MONITOR_BIND, MONITOR_PORT, MONITOR_HTTPS_PORT, LAN_DNS_1/2, CORDON_BIND)
#                                 LANG_UI=en|de sets the language of this script and the first language of the
#                                 dashboard (the wizard asks for it; default: the language of the terminal, else en)
#   sudo ./setup.sh --apply [--yes]
#                                 apply the system settings saved in the dashboard (Settings › System), which wait in
#                                 data/agent/stack.env: shows old → new, asks (unless --yes), writes .env/monitor/.env
#                                 and recreates only what changed
#
# Test hooks (automated tests only, active only together with SETUP_TEST=1): SETUP_ANSWERS_FROM_STDIN=1 lets the
# questions and the --apply confirmation read answers from stdin without a terminal (piped "y" then acts like --yes);
# SETUP_SYS_NET=<folder> replaces /sys/class/net for the interface check. sudo drops both unless passed explicitly.
#
# Networks: nginx and the dashboard share one macvlan network ("cordon-lan", no --ip-range – both containers have a
# fixed address) when MONITOR_LAN_NETWORK=cordon-lan in monitor/.env (what a first install writes: Docker allows only
# one macvlan network per parent interface). Older installs keep two networks (cordon-lan, cordon-monitor-lan), each
# limited to its one address with --ip-range=<ip>/32.
# Rented server (NET_MODE=hosted in both .env files): the same two networks are ordinary Docker networks with small subnets of
# their own; port 443 is published on the public address, the dashboard on 127.0.0.1 (SSH tunnel) or a VPN address –
# docker-compose.hosted.yml, added by COMPOSE_FILE in .env.
# Backups of .env / monitor/.env before --apply and its progress marker live in .setup-state/ (root only).
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"

MODE=setup; YES=0
for a in "$@"; do
  case $a in
    --wizard) MODE=wizard ;;
    --defaults) MODE=defaults ;;
    --apply) MODE=apply ;;
    --yes|-y) YES=1 ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "Unknown option: $a  (see: ./setup.sh --help)"; exit 2 ;;
  esac
done
if [ "$YES" = 1 ] && [ "$MODE" != apply ]; then echo "--yes only goes with --apply"; exit 2; fi
[ "$(id -u)" = 0 ] || { echo "Run as root:  sudo ./setup.sh"; exit 1; }
# containers of an earlier version (named edge-*) are switched once by hand, not set up again
if docker inspect edge-nginx >/dev/null 2>&1 || docker network inspect edge-lan >/dev/null 2>&1; then
  echo "Containers of an earlier version (edge-*) run on this server – switch them first; setup.sh does not."; exit 1
fi

NL='
'
CR=$(printf '\r')
STTY_OFF=0; WORK=; APPLY_STAGE=0
STATE=.setup-state
cleanup() {
  _ec=$?
  if [ "$STTY_OFF" = 1 ]; then stty echo 2>/dev/null || true; fi
  if [ "$APPLY_STAGE" = 1 ] && [ "$_ec" != 0 ]; then recovery_help >&2; fi
  if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
}
recovery_help() {
  echo
  echo "--apply stopped half-way – containers of the stack may be stopped."
  echo "  Previous settings: $STATE/env.before-apply and $STATE/monitor-env.before-apply (root only)."
  echo "  Either fix the cause and run  sudo ./setup.sh --apply  again (the settings keep waiting),"
  echo "  or go back:  sudo cp $STATE/env.before-apply .env  and  sudo cp $STATE/monitor-env.before-apply monitor/.env,"
  echo "  then  sudo ./setup.sh  (recreates missing networks),  sudo docker compose up -d --no-build"
  echo "  and  cd monitor && sudo sh ./setup.sh && sudo docker compose up -d --no-build"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
die() { echo "$*" >&2; exit 1; }
test_hook() { [ "${SETUP_TEST:-0}" = 1 ] && [ -n "${1:-}" ]; }
# language of the questions and of a first install: LANG_UI=en|de, else (wizard, --defaults) the terminal's language;
# later runs keep what the first install wrote to monitor/.env (--apply speaks English)
UI=
L() { if [ "$UI" = de ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }   # English German
lang_ok() { [ "$1" = en ] || [ "$1" = de ]; }
lang_init() {
  if [ -n "${LANG_UI:-}" ]; then lang_ok "$LANG_UI" || die "LANG_UI: en / de"; UI=$LANG_UI; return 0; fi
  UI=$(env_get monitor/.env LANG_UI); if lang_ok "$UI"; then return 0; fi
  UI=en
  if [ "$1" = new ]; then case ${LC_ALL:-${LC_MESSAGES:-${LANG:-}}} in de|de[_.@-]*) UI=de ;; esac; fi
}
answers_ok() { [ -t 0 ] || { test_hook "${SETUP_ANSWERS_FROM_STDIN:-}" && [ "$SETUP_ANSWERS_FROM_STDIN" = 1 ]; }; }
# the address arithmetic needs 64-bit shell math (dash, bash, busybox with SH_MATH_64)
[ "$(( 0x100000000 >> 1 ))" = 2147483648 ] || die "This shell has no 64-bit arithmetic – run:  sudo bash ./setup.sh $*"
SYSNET=/sys/class/net; if test_hook "${SETUP_SYS_NET:-}"; then SYSNET=$SETUP_SYS_NET; fi
iface_exists() { [ ! -d "$SYSNET" ] || [ -d "$SYSNET/$1" ]; }
if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi

# ── value checks – the same rules as STACK_KEYS in monitor/control/sites.mjs (the agent checks them too) ──
one_line() { case $1 in *"$NL"*|*"$CR"*) return 1 ;; esac; return 0; }
re() { one_line "$2" && printf '%s\n' "$2" | grep -Eq -- "$1"; }
v_ipv4() { re '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$' "$1"; }
# a host address on the LAN: not 0/8, loopback, multicast/reserved
v_hostip4() { v_ipv4 "$1" || return 1; _hf=${1%%.*}; [ "$_hf" -ne 0 ] && [ "$_hf" -ne 127 ] && [ "$_hf" -lt 224 ]; }
# IPv6 in plain hex notation (no zone id, no embedded IPv4)
v_ipv6() {
  re '^[0-9a-fA-F:]{2,39}$' "$1" || return 1
  case $1 in *:::*) return 1 ;; esac
  case $1 in
    *::*)
      _6h=${1%%::*}; _6t=${1#*::}
      case $_6t in *::*) return 1 ;; esac
      _6g=0
      for _6p in "$_6h" "$_6t"; do
        [ -z "$_6p" ] && continue
        re '^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4})*$' "$_6p" || return 1
        _6g=$((_6g + $(printf '%s' "$_6p" | tr -cd : | wc -c) + 1))
      done
      [ "$_6g" -le 7 ] ;;
    *) re '^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){7}$' "$1" ;;
  esac
}
# address or network; $2/$3: broadest accepted prefix for IPv4/IPv6
v_cidr() {
  _ca=${1%%/*}; _cp=
  case $1 in */*/*) return 1 ;; */*) _cp=${1#*/}; re '^(0|[1-9][0-9]{0,2})$' "$_cp" || return 1 ;; esac
  if v_ipv4 "$_ca"; then [ -z "$_cp" ] || { [ "$_cp" -le 32 ] && [ "$_cp" -ge "$2" ]; }
  elif v_ipv6 "$_ca"; then [ -z "$_cp" ] || { [ "$_cp" -le 128 ] && [ "$_cp" -ge "$3" ]; }
  else return 1; fi
}
ip2n() { _io=$1; _ia=${_io%%.*}; _io=${_io#*.}; _ib=${_io%%.*}; _io=${_io#*.}; _ic=${_io%%.*}; _id=${_io#*.}
  echo $(( _ia * 16777216 + _ib * 65536 + _ic * 256 + _id )); }   # only for checked addresses
n2ip() { echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"; }
mask() { echo $(( 0x100000000 - (0x100000000 >> $1) )); }   # prefix → netmask as a number
# network /8–/30, host bits zero
v_subnet4() {
  case $1 in */*/*) return 1 ;; */*) ;; *) return 1 ;; esac
  _sa=${1%/*}; _sp=${1#*/}
  v_hostip4 "$_sa" && re '^([89]|[12][0-9]|30)$' "$_sp" || return 1
  _sn=$(ip2n "$_sa"); [ $(( _sn & $(mask "$_sp") )) -eq "$_sn" ]
}
# 0 = $1 is a host address inside $2 (not the network or broadcast address); 1 = outside; 2 = network/broadcast
in_net() {
  _np=${2#*/}; _nm=$(mask "$_np"); _nn=$(ip2n "${2%/*}"); _ni=$(ip2n "$1")
  [ $(( _ni & _nm )) -eq "$_nn" ] || return 1
  if [ "$_ni" -eq "$_nn" ] || [ "$_ni" -eq $(( _nn | (~_nm & 0xFFFFFFFF) )) ]; then return 2; fi
  return 0
}
# rented server: where the dashboard listens – 127.0.0.1 (SSH tunnel) or a private/VPN address, never a public one or 0.0.0.0
v_private() { v_ipv4 "$1" && re '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)' "$1"; }
v_bind() { [ "$1" = 127.0.0.1 ] || v_private "$1"; }
v_hostport() { re '^[1-9][0-9]{3,4}$' "$1" && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]; }
v_iface() { re '^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$' "$1"; }
v_tz() { [ "${#1}" -le 64 ] && re '^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$' "$1"; }
v_dns() { v_hostip4 "$1" || v_ipv6 "$1"; }
v_anomaly() { re '^([1-9]|[1-9][0-9]|100)$' "$1"; }
# 1–30 addresses/networks separated by single spaces, nothing broader than /8 or /16
v_f2b() {
  [ "${#1}" -le 1500 ] && re '^[0-9A-Fa-f:./]+( [0-9A-Fa-f:./]+){0,29}$' "$1" || return 1
  for _fe in $1; do v_cidr "$_fe" 8 16 || return 1; done   # characters checked above: no globbing possible
}
# extra local networks: up to 20 addresses/networks, nothing broader than /8 or /16 (the agent also wants them canonical)
v_localnets() {
  [ "${#1}" -le 1000 ] && re '^[0-9a-f:./]+( [0-9a-f:./]+){0,19}$' "$1" || return 1
  for _fe in $1; do v_cidr "$_fe" 8 16 || return 1; done   # characters checked above: no globbing possible
}
v_desec() { re '^[A-Za-z0-9_-]{20,128}$' "$1"; }
# host name: lower case ASCII, labels [a-z0-9-] without leading/trailing hyphen, ≥ 2 labels, last one not numeric
v_host() {
  [ "${#1}" -le 253 ] && re '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$' "$1" || return 1
  case ${1##*.} in *[!0-9]*) ;; *) return 1 ;; esac
  ! re '^((0x[0-9a-f]*|[0-9]+)\.)*(0x[0-9a-f]*|[0-9]+)$' "$1"
}
v_email() {
  [ "${#1}" -le 200 ] || return 1
  case $1 in *@*@*|-*) return 1 ;; *@*) ;; *) return 1 ;; esac
  re '^[A-Za-z0-9._%+-]{1,64}$' "${1%@*}" && v_host "${1#*@}"
}
# target of the first site: host:port – DNS name (one label allowed, "_" inside for Docker names) or IPv4
v_upstream() {
  [ "${#1}" -le 260 ] || return 1
  case $1 in ?*:*) ;; *) return 1 ;; esac
  _uh=${1%:*}; _up=${1##*:}
  re '^[1-9][0-9]{0,4}$' "$_up" && [ "$_up" -le 65535 ] || return 1
  if v_ipv4 "$_uh"; then
    _uf=${_uh%%.*}; _ur=${_uh#*.}; _us=${_ur%%.*}
    [ "$_uf" -ne 0 ] && [ "$_uf" -ne 127 ] && [ "$_uf" -lt 224 ] && ! { [ "$_uf" -eq 169 ] && [ "$_us" -eq 254 ]; }
    return
  fi
  re '^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$' "$_uh" || return 1
  case ${_uh##*.} in *[!0-9]*) ;; *) return 1 ;; esac
  re '^((0x[0-9a-f]*|[0-9]+)\.)*(0x[0-9a-f]*|[0-9]+)$' "$_uh" && return 1
  case $_uh in localhost|cordon-control|cordon-monitor|cordon-nginx|cordon-fail2ban|cordon-acme|monitor|control|nginx|acme|fail2ban) return 1 ;; esac
  return 0
}
v_countries() { re '^[A-Z]{2}( [A-Z]{2}){0,49}$' "$1"; }

CORDON_KEYS="CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY LAN_DNS_1 LAN_DNS_2 TZ MODSEC_RULE_ENGINE MODSEC_PARANOIA MODSEC_ANOMALY_INBOUND MODSEC_ANOMALY_OUTBOUND F2B_IGNORE_IP GEO_FAIL_OPEN LOCAL_NETS DESEC_TOKEN COMPOSE_PROFILES"
MON_KEYS="MONITOR_IP MONITOR_PARENT MONITOR_SUBNET MONITOR_GATEWAY MONITOR_HOSTNAME MONITOR_BIND MONITOR_PORT MONITOR_HTTPS_PORT"
# addresses in a LAN exist only there, published ports only on a rented server (as stackKeyFits in sites.mjs)
LAN_ONLY="CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY MONITOR_IP MONITOR_PARENT MONITOR_SUBNET MONITOR_GATEWAY"
HOSTED_ONLY="MONITOR_BIND MONITOR_PORT MONITOR_HTTPS_PORT"
is_stack_key() { case " $CORDON_KEYS $MON_KEYS " in *" $1 "*) return 0 ;; esac; return 1; }
is_edge_key() { case " $CORDON_KEYS " in *" $1 "*) return 0 ;; esac; return 1; }
# one stack value (fixed key list; "" only where the dashboard allows it)
check_stack() {
  # "" only for the dashboard host name, the extra local networks and the switch of the sign-in service
  if [ -z "$2" ]; then case $1 in MONITOR_HOSTNAME|LOCAL_NETS|COMPOSE_PROFILES) return 0 ;; esac; return 1; fi
  case $1 in
    CORDON_IP|LAN_GATEWAY|MONITOR_IP|MONITOR_GATEWAY) v_hostip4 "$2" ;;
    LAN_PARENT|MONITOR_PARENT) v_iface "$2" ;;
    LAN_SUBNET|MONITOR_SUBNET) v_subnet4 "$2" ;;
    LAN_DNS_1|LAN_DNS_2) v_dns "$2" ;;
    TZ) v_tz "$2" ;;
    MODSEC_RULE_ENGINE) [ "$2" = On ] || [ "$2" = DetectionOnly ] ;;
    MODSEC_PARANOIA) re '^[1-4]$' "$2" ;;
    MODSEC_ANOMALY_INBOUND|MODSEC_ANOMALY_OUTBOUND) v_anomaly "$2" ;;
    F2B_IGNORE_IP) v_f2b "$2" ;;
    LOCAL_NETS) v_localnets "$2" ;;
    GEO_FAIL_OPEN) [ "$2" = 0 ] || [ "$2" = 1 ] ;;
    DESEC_TOKEN) v_desec "$2" ;;
    COMPOSE_PROFILES) [ "$2" = login ] ;;
    MONITOR_HOSTNAME) v_host "$2" ;;
    MONITOR_BIND) v_bind "$2" ;;
    MONITOR_PORT|MONITOR_HTTPS_PORT) v_hostport "$2" ;;
    *) return 1 ;;
  esac
}
# cross-field rules (as stackCross in sites.mjs): address and gateway inside the subnet, neither the network nor the
# broadcast address, address ≠ gateway; edge and dashboard differ. Prints the problem and returns 1.
cross_pair() { # names: ip gateway subnet, values: ip gateway subnet
  if [ -n "$4" ] && [ "$4" = "$5" ]; then L "$1 equals the gateway" "$1 ist dasselbe wie das Gateway"; return 1; fi
  [ -n "$6" ] || return 0
  for _xk in "$1=$4" "$2=$5"; do
    _xv=${_xk#*=}; [ -n "$_xv" ] || continue
    _xr=0; in_net "$_xv" "$6" || _xr=$?
    [ "$_xr" = 1 ] && { L "${_xk%%=*} is not inside $3" "${_xk%%=*} liegt nicht in $3"; return 1; }
    [ "$_xr" = 2 ] && { L "${_xk%%=*} is the network or broadcast address" "${_xk%%=*} ist die Netz- oder Broadcast-Adresse"; return 1; }
  done
  return 0
}
cross_check() { # CORDON_IP LAN_GATEWAY LAN_SUBNET MONITOR_IP MONITOR_GATEWAY MONITOR_SUBNET
  cross_pair CORDON_IP LAN_GATEWAY LAN_SUBNET "$1" "$2" "$3" || return 1
  cross_pair MONITOR_IP MONITOR_GATEWAY MONITOR_SUBNET "$4" "$5" "$6" || return 1
  if [ -n "$1" ] && [ "$1" = "$4" ]; then L "Edge and dashboard need different addresses" "nginx und Dashboard brauchen verschiedene Adressen"; return 1; fi
  return 0
}

# ── .env files: read one value, write checked values (never sed with user input) ──
env_get() { # file key → value of the last KEY= line, surrounding quotes removed
  [ -f "$1" ] || return 0
  awk -v k="$2" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2); s = 1 }
    END { if (s && length(v) >= 2 && (v ~ /^".*"$/ || v ~ /^\047.*\047$/)) v = substr(v, 2, length(v) - 2); printf "%s", v }' "$1"
}
# src → dest with the KEY<TAB>value lines of $3 replacing KEY= lines (missing keys appended); values were checked
# (no quotes, $, backticks, newlines); values with a space are quoted
env_write() {
  _wt=$(mktemp "$(dirname "$2")/.env.new.XXXXXX")
  awk -F '\t' '
    function fmt(k, v) { return (v ~ / / || k == "F2B_IGNORE_IP" || k == "GEO_ALLOW") ? k "=\"" v "\"" : k "=" v }
    NR == FNR { if ($1 != "") { val[$1] = $2; ord[++n] = $1 } next }
    { hit = ""
      for (k in val) if (index($0, k "=") == 1) { hit = k; break }
      if (hit == "") { print; next }
      if (!(hit in done)) { print fmt(hit, val[hit]); done[hit] = 1 } }
    END { first = 1
      for (i = 1; i <= n; i++) if (!(ord[i] in done)) {
        if (first) { print ""; first = 0 }
        print fmt(ord[i], val[ord[i]]); done[ord[i]] = 1 } }' "$3" "$1" > "$_wt"
  chmod 600 "$_wt"
  mv -fT "$_wt" "$2"
}
work() { [ -n "$WORK" ] || WORK=$(mktemp -d); }
upd() { printf '%s\t%s\n' "$2" "$3" >> "$1"; }   # file key value
safe_dir() { # folder → plain folder (never a link), created if missing
  if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then die "$1 is not a plain folder – please check it"; fi
  mkdir -p "$1"
}
write_ignore() { # F2B_IGNORE_IP → fail2ban/jail.d/00-ignore.local (renamed into place, never written through a link)
  _gf=fail2ban/jail.d/00-ignore.local
  if [ -d "$_gf" ]; then die "$_gf is a folder – please check it"; fi
  safe_dir data/.cordon-work; chmod 700 data/.cordon-work
  _gt=$(mktemp data/.cordon-work/ignore.XXXXXX)
  printf '# generated by setup.sh from F2B_IGNORE_IP – do not edit by hand\n[DEFAULT]\nignoreip = %s\n' "$1" > "$_gt"
  chmod 644 "$_gt"; mv -fT "$_gt" "$_gf"
}
lan_create() { # name subnet gateway ip-range ("" = none) parent
  if [ "$HOSTED" = 1 ]; then docker network create -d bridge --subnet="$2" --gateway="$3" "$1"
  elif [ -n "$4" ]; then docker network create -d macvlan --subnet="$2" --gateway="$3" --ip-range="$4" -o parent="$5" "$1"
  else docker network create -d macvlan --subnet="$2" --gateway="$3" -o parent="$5" "$1"; fi
}
# "subnet|gateway|ip-range|parent" of a network (nothing when it does not exist)
# (newer Docker prints an unset ip-range as "invalid Prefix")
lan_get() { _lg=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}}|{{.IPRange}}{{end}}|{{index .Options "parent"}}' "$1" 2>/dev/null) || return 1; printf '%s\n' "$_lg" | sed 's/invalid Prefix//g'; }
# 0 = network exists with exactly these values, 1 = exists with others, 2 = missing
lan_is() { # name subnet gateway ip-range parent
  _lc=$(lan_get "$1") || return 2
  [ "$_lc" = "$2|$3|$4|$5" ]
}
# rented server without a LAN (NET_MODE in .env)
HOSTED=0
net_mode() { # → HOSTED from .env; anything but lan/hosted stops
  case $(env_get .env NET_MODE) in ''|lan) HOSTED=0 ;; hosted) HOSTED=1 ;; *) die "NET_MODE in .env: lan / hosted" ;; esac
}
own_addr() { # is this an address of this host? (yes when that cannot be told)
  [ "$1" = 127.0.0.1 ] && return 0
  _oa=$(ip -4 -o addr show 2>/dev/null) || return 0
  printf '%s\n' "$_oa" | grep -qF " inet $1/"
}
front_addr() { # does this address sit on the interface that leads to the internet? Many clouds map the public address to a
  # private one there, so a dashboard on it would be public
  [ "$1" = 127.0.0.1 ] && return 1
  for _fi in $(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }'); do
    ip -4 -o addr show dev "$_fi" 2>/dev/null | grep -qF " inet $1/" && return 0
  done
  return 1
}
port_used() { # does something on this host listen on the TCP port already?
  command -v ss >/dev/null 2>&1 && ss -Hltn 2>/dev/null | awk -v p=":$1" '{ if (substr($4, length($4) - length(p) + 1) == p) f = 1 } END { exit !f }'
}
# how the dashboard of a rented server is opened: address, port, HTTPS port, host name ("" = none)
dash_hint() {
  if [ "$1" = 127.0.0.1 ]; then
    L "  Dashboard:  only through an SSH tunnel – on your own computer:
                ssh -L $2:127.0.0.1:$2 USER@THIS-SERVER
              and while it is open:  http://localhost:$2/
" "  Dashboard:  nur über einen SSH-Tunnel – auf dem eigenen Rechner:
                ssh -L $2:127.0.0.1:$2 BENUTZER@DIESER-SERVER
              und solange er offen ist:  http://localhost:$2/
"
  elif [ -n "$4" ]; then L "  Dashboard:  https://$4:$3/   (VPN only; DNS record → $1; certificate: sudo ./cert.sh --monitor – until then http://$1:$2/)
" "  Dashboard:  https://$4:$3/   (nur im VPN; DNS-Eintrag → $1; Zertifikat: sudo ./cert.sh --monitor – bis dahin http://$1:$2/)
"
  else L "  Dashboard:  http://$1:$2/   (VPN only)
" "  Dashboard:  http://$1:$2/   (nur im VPN)
"; fi
}
shared_lan() { [ "$(env_get monitor/.env MONITOR_LAN_NETWORK)" = cordon-lan ]; }

# ── a new installation starts with every optional feature off (the assistant in the dashboard offers them) ──
# Without these files the control agent and geo-update.sh switch their defaults on, as they always did – so they are
# written only where neither data/control nor the dashboard's database exists. data/control is filled aside and renamed
# into place as a whole: a run that stops before that is a new installation again next time. A file that exists is kept.
first_start_off() {
  for _n in data/control monitor/data/monitor.db; do if [ -e "$_n" ] || [ -L "$_n" ]; then return 0; fi; done
  mkdir -p data
  safe_dir data/.cordon-work; chmod 700 data/.cordon-work
  safe_dir data/agent; chown -h root:root data/agent && chmod 700 data/agent || die "data/agent: could not set owner root and mode 700 – please check it"
  # nightly firewall update, regular check for new versions
  for spec in 'waf-auto.json|{"enabled":false,"hour":4}' 'update-check.json|{"enabled":false}'; do
    _n=data/agent/${spec%%|*}; if [ -e "$_n" ] || [ -L "$_n" ]; then continue; fi
    t=$(mktemp data/.cordon-work/new.XXXXXX); printf '%s\n' "${spec#*|}" > "$t"; chmod 600 "$t"; mv -fT "$t" "$_n"
  done
  _cd=$(mktemp -d data/.cordon-work/control.XXXXXX)
  # detection (Bans › Detection) and ban paths
  printf '%s\n' '{' '  "version": 1,' '  "bots": { "attack": false, "scraper": false, "seo": false, "ai": false },' '  "decoyPath": false,' \
    '  "decoyNames": [],' '  "tripwires": [],' '  "watch": false,' '  "updated": null,' '  "updatedBy": null,' '  "paths": {}' '}' > "$_cd/detect.json"
  printf '%s\n' '{ "version": 1, "rules": [], "savedAt": null, "by": null }' > "$_cd/ban-paths.json"
  # country filter: countries given in .env are a choice and stay in force
  if [ -z "${GEO_ALLOW:-}" ]; then
    printf '%s\n' '# Country filter – written by Cordon (Settings → Countries). Changes here are overwritten.' 'mode=block' 'countries=' > "$_cd/geo.policy"
  fi
  chmod 644 "$_cd"/*; chmod 755 "$_cd"
  mv -T "$_cd" data/control
  L "== Optional features are off – the dashboard offers them after the first sign-in" "== Optionale Funktionen sind aus – das Dashboard bietet sie nach der ersten Anmeldung an"; echo
}

# ── existing behaviour: folders, files, networks from .env ──
stack_setup() {
. ./.env
net_mode

# older .env: the target was stored under a different name (…_UPSTREAM) → copy it to UPSTREAM
if ! grep -q '^UPSTREAM=' .env && grep -q '^[A-Z]*_UPSTREAM=' .env; then
  printf '\n# taken over from the previous entry\nUPSTREAM=%s\n' "$(grep '^[A-Z]*_UPSTREAM=' .env | head -1 | cut -d= -f2-)" >> .env
  echo "== .env: UPSTREAM added"
fi
if [ -z "${DESEC_TOKEN:-}" ]; then
  L "NOTE: DESEC_TOKEN is empty – no Let's Encrypt certificates until it is set (Settings › System in the dashboard,
      then sudo ./setup.sh --apply) or another DNS provider is chosen there; nginx uses a self-signed certificate meanwhile
" "HINWEIS: DESEC_TOKEN ist leer – keine Zertifikate von Let's Encrypt, bis er gesetzt ist (Einstellungen › System im
      Dashboard, dann sudo ./setup.sh --apply) oder dort ein anderer DNS-Anbieter gewählt wird; bis dahin nutzt nginx ein
      selbst signiertes Zertifikat
"
fi

chmod 600 .env   # contains DESEC_TOKEN
L "== Creating folders" "== Ordner anlegen"; echo
# scripts that run inside the containers need their execute bit – some NAS shares drop it on checkout (nginx then skips
# its start script "not executable" and stops on missing files)
exec_bits() { chmod 755 nginx/entrypoint/90-cordon.sh nginx/scripts/logs.sh nginx/scripts/watch.sh cordon.sh cert.sh backup.sh restore.sh 2>/dev/null || true; }
exec_bits
first_start_off
mkdir -p data/certs data/acme data/logs data/geo data/blocklist data/fail2ban data/control
# acme.sh keeps account keys and the access to the DNS provider there and creates its files readable for everybody
[ -L data/acme ] || { chown -h root:root data/acme && chmod 700 data/acme; } || { echo "data/acme: could not set owner root:root and mode 700 – please check it"; exit 1; }
# create log files up front – otherwise Fail2Ban does not start while nginx has not written anything yet.
# data/logs and data/fail2ban are writable by the nginx and Fail2Ban containers, so nothing there is opened by path
# (touch would follow a planted link): a missing file is created in the root-only data/.cordon-work and renamed into
# place – rename replaces a link instead of following it, -T never moves the file into a folder. Existing regular
# files are left alone, a folder is reported and left alone.
safe_dir data/.cordon-work; chmod 700 data/.cordon-work
for d in data/logs data/fail2ban; do
  if [ -L "$d" ] || [ ! -d "$d" ]; then echo "$d is not a plain folder – please check it"; exit 1; fi
done
for f in data/logs/cordon.access.log data/logs/cordon.trap.log data/logs/cordon.decoy.log data/logs/cordon.error.log data/logs/modsec_audit.log data/fail2ban/fail2ban.log; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then continue; fi
  if [ -d "$f" ] && [ ! -L "$f" ]; then echo "$f is a folder – please check it"; continue; fi
  # a link is removed first (rm never follows it); should another one appear meanwhile, rename still replaces it
  if [ -L "$f" ]; then rm -f "$f"; echo "$f was a link – replaced by an empty log file"; fi
  t=$(mktemp data/.cordon-work/new.XXXXXX); chmod 644 "$t"
  mv -fT "$t" "$f" || { rm -f "$t"; echo "$f could not be created – please check it"; }
done
# logs and country lists: nginx (uid 101) writes here. The folders and their direct entries are handed over one at a
# time, never recursively (same reasoning as for data/certs below): a recursive chown resolves deeper paths through
# folders nginx can swap for links while it runs – whether it is safe would depend on the host's chown. nginx only uses
# flat files in both folders.
for d in data/logs data/geo; do
  if [ -L "$d" ] || [ ! -d "$d" ]; then echo "$d is not a plain folder – please check it"; exit 1; fi
  chown -h 101:101 "$d"
  for f in "$d"/* "$d"/.[!.]*; do
    if [ -f "$f" ] && [ ! -L "$f" ]; then chown -h 101:101 "$f"; fi
  done
done
# certificates: nginx (uid 101) owns its own files – but never the dashboard's key in data/certs/monitor
# (cert.sh --monitor creates it for root only). The folder itself stays root's: owned by nginx, it could rename
# monitor/ and get the key handed over by the next run. Group nginx may create files (self-signed fallback),
# the sticky bit stops it from renaming or deleting entries it does not own.
# Only direct entries are handed over, one at a time, never recursively: a path with more components
# (data/certs/x/monitor/…) would be resolved through a folder nginx can swap for a link meanwhile, and
# chown -h only protects the last component. nginx itself only uses flat files here.
chown -h root:101 data/certs && chmod 1770 data/certs || { echo "data/certs: could not set owner root:101 and mode 1770 – please check it"; exit 1; }
for f in data/certs/* data/certs/.[!.]*; do
  if [ "$f" != data/certs/monitor ] && [ -f "$f" ] && [ ! -L "$f" ]; then chown -h 101:101 "$f"; fi
done
# block lists: data/blocklist is writable by the Fail2Ban container – missing files are created in a root-only
# folder and renamed into place (rename replaces a planted link instead of writing through it); existing files are
# never opened, touched or chmod-ed by path from here
safe_dir data/.cordon-work; chmod 700 data/.cordon-work
for spec in "fail2ban.conf|" "fail2ban-permanent.conf|" "manual.conf|# Manually banned IPs (permanent) – one per line:  1.2.3.4 1;" \
            "threat.conf|# no threat lists (managed by Cordon)"; do
  name=${spec%%|*}; text=${spec#*|}
  [ -f "data/blocklist/$name" ] && [ ! -L "data/blocklist/$name" ] && continue
  # a folder (or a link to one) there would make mv move the file into it – leave it and say so
  if [ -d "data/blocklist/$name" ]; then echo "data/blocklist/$name is a folder – please check it"; continue; fi
  t=$(mktemp data/.cordon-work/new.XXXXXX); [ -n "$text" ] && printf '%s\n' "$text" > "$t"; chmod 644 "$t"
  mv -fT "$t" "data/blocklist/$name"
done
# operating mode (Cordon): folder must be readable for nginx; no mode.conf → normal
chmod 755 data/control
# sites (Cordon → Sites): the control agent renders one file per site into data/control/sites, cordon-acme puts
# own certificates into data/sitecerts/<id>/ – both root's, readable for nginx. data/ingest (ingest hosts, per site
# in data/ingest/<id>/) holds private keys and proxy tokens: root and group nginx (101) only; setgid, so folders the
# control agent creates there get group nginx too. data/agent holds what only the control agent and this script
# read (pending stack settings, stack.env): root only. data/login is the optional sign-in service (user 8201, group nginx):
# settings root's, database and socket its own. data/dashboard/run holds the socket nginx reaches the dashboard through (setgid:
# the socket gets group nginx). Only the folders themselves are changed, never their
# contents (existing files stay as they are).
for spec in "data/control/sites|root:root|755" "data/sitecerts|root:root|755" "data/ingest|root:101|2750" \
            "data/agent|root:root|700" "data/login|root:root|755" "data/login/config|root:101|750" \
            "data/login/state|8201:101|700" "data/login/run|8201:101|750" \
            "data/dashboard|root:root|755" "data/dashboard/run|root:101|2750"; do
  d=${spec%%|*}; rest=${spec#*|}; own=${rest%%|*}; mode=${rest#*|}
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then echo "$d is not a plain folder – please check it"; exit 1; fi
  mkdir -p "$d"
  chown -h "$own" "$d" && chmod "$mode" "$d" || { echo "$d: could not set owner $own and mode $mode – please check it"; exit 1; }
done
# allowlist (Cordon → Allowlist, rewritten by the control agent): nginx includes allowlist.conf and ModSecurity
# reads the two WAF files, so all of them must exist – empty means "no entries". The Fail2Ban part starts as [DEFAULT]
# without an ignoreip line, so the exceptions from 00-ignore.local stay as they are. Created like the block lists above
# (root-only folder, then renamed into place), world-readable; existing files are left alone.
for spec in "data/control/allowlist.conf|# no allowlist entries (managed by Cordon)" \
            "data/control/allow-waf-off.txt|" "data/control/allow-waf-detect.txt|" \
            'data/control/allowlist.json|{"version":1,"entries":[]}' \
            "fail2ban/jail.d/zz-allowlist.local|# allowlist – written by Cordon (control agent), do not edit by hand\n[DEFAULT]"; do
  path=${spec%%|*}; text=${spec#*|}
  [ -f "$path" ] && [ ! -L "$path" ] && continue
  if [ -d "$path" ]; then echo "$path is a folder – please check it"; continue; fi
  t=$(mktemp data/.cordon-work/new.XXXXXX); [ -n "$text" ] && printf '%b\n' "$text" > "$t"; chmod 644 "$t"
  mv -fT "$t" "$path"
done
chmod +x nginx/entrypoint/90-cordon.sh nginx/scripts/*.sh ./*.sh

echo "$(L "== Fail2Ban exceptions from .env" "== Fail2Ban-Ausnahmen aus .env")"
write_ignore "${F2B_IGNORE_IP:-127.0.0.1/8 ::1}"

L "== Docker network \"cordon\" (nginx ↔ application)" "== Docker-Netz \"cordon\" (nginx ↔ Anwendung)"; echo
docker network inspect cordon >/dev/null 2>&1 || docker network create cordon

if [ "$HOSTED" = 1 ]; then L "== Rented server: port 443 on the public address, Docker network \"cordon-lan\" (${LAN_SUBNET})" "== Gemieteter Server: Port 443 an der öffentlichen Adresse, Docker-Netz \"cordon-lan\" (${LAN_SUBNET})"
else L "== Own LAN IP for nginx: ${CORDON_IP} on ${LAN_PARENT} (macvlan \"cordon-lan\")" "== Eigene LAN-IP für nginx: ${CORDON_IP} an ${LAN_PARENT} (macvlan \"cordon-lan\")"; fi; echo
if ! docker network inspect cordon-lan >/dev/null 2>&1; then
  # shared with the dashboard: no ip-range (both containers have fixed addresses); alone: only CORDON_IP
  if shared_lan; then lan_create cordon-lan "${LAN_SUBNET}" "${LAN_GATEWAY}" "" "${LAN_PARENT}"
  else lan_create cordon-lan "${LAN_SUBNET}" "${LAN_GATEWAY}" "${CORDON_IP}/32" "${LAN_PARENT}"; fi
fi
}

# ── first install: questions (wizard) or environment variables (--defaults) ──
ask() { # var label default check hint [optional|secret]
  _qo=${6:-}
  while :; do
    if [ -n "$3" ]; then printf '%s [%s]: ' "$2" "$3"; else printf '%s: ' "$2"; fi
    if [ "$_qo" = secret ]; then
      if stty -echo 2>/dev/null; then STTY_OFF=1; fi
    fi
    _qa=; _qe=0
    read -r _qa || _qe=1
    if [ "$STTY_OFF" = 1 ]; then stty echo 2>/dev/null || true; STTY_OFF=0; echo; fi
    if [ "$_qe" = 1 ] && [ -z "$_qa" ]; then echo; die "$(L "Input ended – nothing written." "Eingabe beendet – nichts geschrieben.")"; fi
    [ -n "$_qa" ] || _qa=$3
    if [ -z "$_qa" ]; then
      case $_qo in optional|secret) break ;; esac
      echo "  $(L "An answer is needed." "Hier wird eine Angabe gebraucht.") $5"; continue
    fi
    if $4 "$_qa"; then break; fi
    echo "  $(L "Invalid value." "Ungültiger Wert.") $5"
  done
  eval "$1=\$_qa"
}
yes_no() { # question → 0 for yes (default no)
  printf '%s %s: ' "$1" "$(L "[y/N]" "[j/N]")"
  _yn=; read -r _yn || true
  case $_yn in y|Y|yes|Yes|YES) return 0 ;; j|J|ja|Ja|JA) [ "$UI" != de ] || return 0 ;; esac
  return 1
}
pinged() { command -v ping >/dev/null 2>&1 && ping -c1 -W1 "$1" >/dev/null 2>&1; }
# first address in $1 (after .10, at most 20 tries) that does not answer a ping and is none of $2…
propose_free() {
  _pnet=$1; shift
  _pn=$(ip2n "${_pnet%/*}"); _psz=$(( 0x100000000 >> ${_pnet#*/} ))
  if [ "$_psz" -gt 32 ]; then _pi=11; else _pi=1; fi
  _ptr=0
  while [ "$_pi" -lt $(( _psz - 1 )) ] && [ "$_ptr" -lt 20 ]; do
    _pc=$(n2ip $(( _pn + _pi ))); _pi=$(( _pi + 1 ))
    _psk=0; for _px in "$@"; do [ "$_pc" = "$_px" ] && _psk=1; done
    [ "$_psk" = 1 ] && continue
    _ptr=$(( _ptr + 1 ))
    pinged "$_pc" || { echo "$_pc"; return 0; }
  done
  return 0
}
detect_tz() {
  _z=
  [ -f /etc/timezone ] && _z=$(head -1 /etc/timezone 2>/dev/null | tr -d ' \t') || true
  if ! v_tz "${_z:-x/}"; then _z=$(readlink /etc/localtime 2>/dev/null || true); _z=${_z#*zoneinfo/}; fi
  v_tz "${_z:-x/}" && echo "$_z" || echo UTC
}
# address/prefix of the interface → sets DET_HOSTIP, DET_SUBNET
detect_addr() {
  DET_HOSTIP=; DET_SUBNET=
  _dap=$(ip -4 -o addr show dev "$1" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { print $(i + 1); exit } }') || true
  _da=${_dap%/*}; _dp=${_dap#*/}
  if v_hostip4 "$_da" && re '^([89]|[12][0-9]|30)$' "$_dp"; then
    DET_HOSTIP=$_da; DET_SUBNET="$(n2ip $(( $(ip2n "$_da") & $(mask "$_dp") )))/$_dp"
  fi
}
# ── rented server ──
nets_meet() { # do two IPv4 networks overlap?
  _ma=${1#*/}; _mb=${2#*/}; [ "$_ma" -le "$_mb" ] || _ma=$_mb
  _mm=$(mask "$_ma"); [ $(( $(ip2n "${1%/*}") & _mm )) -eq $(( $(ip2n "${2%/*}") & _mm )) ]
}
# two small networks (/29) that neither this host nor Docker uses → W_CORDON_IP … W_MONITOR_GATEWAY
hosted_nets() {
  _hn=$(ip -4 route show 2>/dev/null | awk '$1 ~ /^[0-9.]+\/[0-9]+$/ { print $1 }') || _hn=
  for _hd in $(docker network ls -q 2>/dev/null); do
    _hn="$_hn $(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$_hd" 2>/dev/null)" || true
  done
  for _hb in 172.30.250 172.29.250 172.31.250 10.213.250 10.87.250 192.168.250; do
    _hc=0
    for _ho in $_hn; do
      re '^[0-9.]+/([0-9]|[12][0-9]|3[0-2])$' "$_ho" && v_ipv4 "${_ho%/*}" || continue
      [ "${_ho#*/}" = 0 ] || ! nets_meet "$_hb.0/28" "$_ho" || _hc=1
    done
    [ "$_hc" = 0 ] || continue
    W_LAN_PARENT=; W_LAN_SUBNET=$_hb.0/29; W_LAN_GATEWAY=$_hb.1; W_CORDON_IP=$_hb.2
    W_MONITOR_SUBNET=$_hb.8/29; W_MONITOR_GATEWAY=$_hb.9; W_MONITOR_IP=$_hb.10
    return 0
  done
  die "$(L "No free address range for Cordon's own Docker networks – nothing written." "Kein freier Adressbereich für die Docker-Netze von Cordon – nichts geschrieben.")"
}
# what a rented server needs from Docker, and what gets in the way
hosted_checks() {
  case $(docker info -f '{{.SecurityOptions}}' 2>/dev/null) in *rootless*) die "$(L "Docker runs rootless here: nginx would not see the addresses of the visitors, so bans and filters could not work. Use Docker installed as root – nothing written." \
    "Docker läuft hier ohne Root-Rechte (rootless): nginx sähe die Adressen der Besucher nicht, Sperren und Filter wären wirkungslos. Docker als root installieren – nichts geschrieben.")" ;; esac
  _hv=$(docker version -f '{{.Server.Version}}' 2>/dev/null) || _hv=
  if re '^[0-9]+\.' "$_hv" && [ "${_hv%%.*}" -lt 28 ]; then
    L "  NOTE: Docker $_hv – up to version 27, other servers in the same network segment of the provider can reach ports that are
  published on 127.0.0.1. The dashboard still asks for its password; Docker 28 or newer closes this.
" "  HINWEIS: Docker $_hv – bis Version 27 erreichen andere Server im selben Netzsegment des Hosters auch Ports, die nur auf
  127.0.0.1 veröffentlicht sind. Das Dashboard verlangt trotzdem sein Passwort; ab Docker 28 ist das behoben.
"
  fi
  if port_used 443; then
    L "  NOTE: something on this server already listens on port 443 (a web server?). Cordon needs that port – stop it before the start.
" "  HINWEIS: Auf diesem Server lauscht schon etwas auf Port 443 (ein Webserver?). Cordon braucht den Port – vor dem Start beenden.
"
  fi
}
w_mode() { [ "$1" = 1 ] || [ "$1" = 2 ]; }
w_bind() { v_bind "$1" && own_addr "$1" && ! front_addr "$1"; }
w_port() { v_hostport "$1" && [ "$1" != "$W_MONITOR_HTTPS_PORT" ] && ! port_used "$1"; }
w_iface() { v_iface "$1" && iface_exists "$1"; }
w_subnet_ip() { v_hostip4 "$1" && in_net "$1" "$W_LAN_SUBNET"; }
w_edge_ip() { w_subnet_ip "$1" && [ "$1" != "$W_LAN_GATEWAY" ] && [ "$1" != "${DET_HOSTIP:-}" ]; }
w_mon_ip() { w_edge_ip "$1" && [ "$1" != "$W_CORDON_IP" ]; }
w_upstream() { v_upstream "$1" && [ "${1%:*}" != "$W_CORDON_IP" ] && [ "${1%:*}" != "$W_MONITOR_IP" ] && [ "${1%:*}" != "$W_DOMAIN" ]; }
ask_free_ip() { # var label default check hint-suffix
  while :; do
    ask "$1" "$2" "$3" "$4" "$(L "A free address inside $W_LAN_SUBNET – not the gateway, not this host's own address$5." "Eine freie Adresse in $W_LAN_SUBNET – nicht das Gateway, nicht die Adresse dieses Rechners$5.")"
    eval "_fv=\$$1"
    if pinged "$_fv"; then
      echo "$(L "  $_fv answers to ping – it seems to be in use." "  $_fv antwortet auf Ping – sie ist wohl schon vergeben.")"
      yes_no "$(L "  Use it anyway?" "  Trotzdem verwenden?")" && break
      continue
    fi
    break
  done
}

wizard() {
  answers_ok || die "$(L "The questions need a terminal – run  sudo ./setup.sh  in a terminal, or use --defaults (see --help)." \
    "Die Fragen brauchen ein Terminal –  sudo ./setup.sh  in einem Terminal starten oder --defaults verwenden (siehe --help).")"
  # the first question is in both languages; an explicit LANG_UI answers it
  if [ -z "${LANG_UI:-}" ]; then ask UI "Language / Sprache (en, de)" "$UI" lang_ok "en / de"; echo; fi
  L "Cordon setup – answer the questions, [value] is the default (Enter takes it).
This script asks only what the server needs to start. An assistant in the dashboard leads through the rest.
" "Cordon einrichten – [Wert] ist die Vorgabe, Enter übernimmt sie.
Hier kommt nur, was der Server zum Start braucht. Durch alles Weitere führt ein Assistent im Dashboard.
"
  echo
  _wr=$(ip -4 route show default 2>/dev/null | head -1) || _wr=
  DET_GW=$(printf '%s\n' "$_wr" | awk '{ for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')
  DET_IF=$(printf '%s\n' "$_wr" | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
  v_iface "${DET_IF:-}" || DET_IF=
  v_hostip4 "${DET_GW:-}" || DET_GW=
  # an address of the internet on the interface itself: a rented server
  _wd=1; DET_PUBLIC=
  if [ -n "$DET_IF" ]; then
    _wp=$(ip -4 -o addr show dev "$DET_IF" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { sub(/\/.*/, "", $(i + 1)); print $(i + 1); exit } }') || _wp=
    if v_hostip4 "${_wp:-}" && ! v_private "$_wp" && ! re '^169\.254\.' "$_wp"; then _wd=2; DET_PUBLIC=$_wp; fi
  fi
  L "Where does this server stand?
  1 = in an own network behind a router (home, office)
  2 = rented server (VPS, root server, cloud) with a public address and without a LAN
" "Wo steht dieser Server?
  1 = im eigenen Netz hinter einem Router (zu Hause, Büro)
  2 = gemieteter Server (VPS, Root-Server, Cloud) mit öffentlicher Adresse und ohne LAN
"
  ask W_MODE "$(L "  1 or 2" "  1 oder 2")" "$_wd" w_mode "1 / 2"
  [ "$W_MODE" != 2 ] || HOSTED=1
  echo
  if [ "$HOSTED" = 1 ]; then wizard_hosted; else wizard_lan; fi
  wizard_rest
}
wizard_hosted() {
  hosted_checks
  L "The dashboard is never open to the internet. 127.0.0.1 = reachable through an SSH tunnel only (always works).
If this server is in a VPN (WireGuard, Tailscale …), enter its address there instead. Both can be changed later.
" "Das Dashboard ist nie aus dem Internet erreichbar. 127.0.0.1 = nur über einen SSH-Tunnel (geht immer).
Steht dieser Server in einem VPN (WireGuard, Tailscale …), stattdessen seine Adresse dort angeben. Beides lässt sich später ändern.
"
  W_MONITOR_HTTPS_PORT=8443; while port_used "$W_MONITOR_HTTPS_PORT" && [ "$W_MONITOR_HTTPS_PORT" -lt 8499 ]; do W_MONITOR_HTTPS_PORT=$((W_MONITOR_HTTPS_PORT + 1)); done
  ask W_MONITOR_BIND "$(L "  Address for the dashboard" "  Adresse für das Dashboard")" 127.0.0.1 w_bind "$(L "127.0.0.1 or an address of this server in a VPN (private range or 100.64.0.0/10), never a public one and not the one on the internet interface: some providers map the public address to it." "127.0.0.1 oder eine Adresse dieses Servers in einem VPN (privater Bereich oder 100.64.0.0/10), nie eine öffentliche und nicht die an der Internet-Schnittstelle: Manche Hoster leiten die öffentliche Adresse dorthin.")"
  _wq=8080; while port_used "$_wq" && [ "$_wq" -lt 8099 ]; do _wq=$((_wq + 1)); done
  ask W_MONITOR_PORT "$(L "  Port for the dashboard" "  Port für das Dashboard")" "$_wq" w_port "$(L "A free port from 1024 on, not $W_MONITOR_HTTPS_PORT." "Ein freier Port ab 1024, nicht $W_MONITOR_HTTPS_PORT.")"
  hosted_nets
  ask W_LAN_DNS_1 "$(L "  DNS server 1" "  DNS-Server 1")" "9.9.9.9" v_dns "$(L "IPv4 or IPv6 address." "IPv4- oder IPv6-Adresse.")"
  ask W_LAN_DNS_2 "$(L "  DNS server 2" "  DNS-Server 2")" "1.1.1.1" v_dns "$(L "IPv4 or IPv6 address." "IPv4- oder IPv6-Adresse.")"
}
wizard_lan() {
  echo "$(L "Network – nginx and the dashboard get their own addresses in your LAN (macvlan)." "Netzwerk – nginx und das Dashboard bekommen je eine eigene Adresse im LAN (macvlan).")"
  ask W_LAN_PARENT "$(L "  Network interface of this host" "  Netzwerkschnittstelle dieses Rechners")" "$DET_IF" w_iface "$(L "Name of an existing interface, e.g. eth0 (see: ip -4 addr)." "Name einer vorhandenen Schnittstelle, z. B. eth0 (siehe: ip -4 addr).")"
  detect_addr "$W_LAN_PARENT"
  ask W_LAN_SUBNET "$(L "  LAN subnet" "  Subnetz im LAN")" "$DET_SUBNET" v_subnet4 "$(L "IPv4 network /8–/30 with the host part zero, e.g. 192.0.2.0/24." "IPv4-Netz /8–/30, Rechnerteil null, z. B. 192.0.2.0/24.")"
  _wg=$DET_GW; { [ -n "$_wg" ] && in_net "$_wg" "$W_LAN_SUBNET"; } || _wg=
  ask W_LAN_GATEWAY "$(L "  Gateway (router)" "  Gateway (Router)")" "$_wg" w_subnet_ip "$(L "An address inside $W_LAN_SUBNET." "Eine Adresse in $W_LAN_SUBNET.")"
  _wh=$( [ -n "$DET_HOSTIP" ] && in_net "$DET_HOSTIP" "$W_LAN_SUBNET" && L " (this host: $DET_HOSTIP)" " (dieser Rechner: $DET_HOSTIP)" ) || true
  echo "$(L "  Looking for free addresses …$_wh" "  Suche nach freien Adressen …$_wh")"
  _we=$(propose_free "$W_LAN_SUBNET" "$W_LAN_GATEWAY" "${DET_HOSTIP:-}")
  W_CORDON_IP=
  ask_free_ip W_CORDON_IP "$(L "  Address for nginx (edge) – outside the DHCP range" "  Adresse für nginx (Eingang) – außerhalb des DHCP-Bereichs")" "$_we" w_edge_ip ""
  _wm=$(propose_free "$W_LAN_SUBNET" "$W_LAN_GATEWAY" "${DET_HOSTIP:-}" "$W_CORDON_IP")
  ask_free_ip W_MONITOR_IP "$(L "  Address for the dashboard – outside the DHCP range" "  Adresse für das Dashboard – außerhalb des DHCP-Bereichs")" "$_wm" w_mon_ip "$(L ", not the nginx address" ", nicht die Adresse von nginx")"
  ask W_LAN_DNS_1 "$(L "  DNS server 1" "  DNS-Server 1")" "$W_LAN_GATEWAY" v_dns "$(L "IPv4 or IPv6 address." "IPv4- oder IPv6-Adresse.")"
  ask W_LAN_DNS_2 "$(L "  DNS server 2" "  DNS-Server 2")" "9.9.9.9" v_dns "$(L "IPv4 or IPv6 address." "IPv4- oder IPv6-Adresse.")"
  W_MONITOR_SUBNET=$W_LAN_SUBNET; W_MONITOR_GATEWAY=$W_LAN_GATEWAY
}
wizard_rest() {
  echo
  ask W_TZ "$(L "Time zone" "Zeitzone")" "$(detect_tz)" v_tz "$(L "e.g. Europe/Berlin or UTC." "z. B. Europe/Berlin oder UTC.")"
  ask W_ADMIN_EMAIL "$(L "E-mail address of the first dashboard account" "E-Mail-Adresse des ersten Dashboard-Kontos")" "" v_email "$(L "A plain address such as admin@example.com." "Eine einfache Adresse wie admin@example.com.")"
  echo
  L "Certificates (Let's Encrypt via DNS at deSEC, desec.io) – optional, can be added later in the dashboard.
Other DNS providers (Cloudflare, Hetzner, IONOS …): press Enter here, the assistant in the dashboard asks for them.
" "Zertifikate (Let's Encrypt über DNS bei deSEC, desec.io) – optional, geht auch später im Dashboard.
Andere DNS-Anbieter (Cloudflare, Hetzner, IONOS …): hier Enter drücken, der Assistent im Dashboard fragt danach.
"
  ask W_DESEC_TOKEN "$(L "  deSEC token (input hidden, Enter = skip)" "  deSEC-Token (Eingabe unsichtbar, Enter = überspringen)")" "" v_desec "$(L "20–128 characters A–Z, a–z, 0–9, _ or -." "20–128 Zeichen A–Z, a–z, 0–9, _ oder -.")" secret
  W_ACME_ALIAS=; W_LETSENCRYPT_EMAIL=
  if [ -n "$W_DESEC_TOKEN" ]; then
    ask W_ACME_ALIAS "$(L "  ACME alias (deSEC subzone for the challenge records)" "  ACME-Alias (Zone bei deSEC für die Prüfeinträge)")" "" v_host "$(L "Host name such as acme.example.com." "Hostname wie acme.example.com.")"
    ask W_LETSENCRYPT_EMAIL "$(L "  E-mail for Let's Encrypt (expiry notices)" "  E-Mail für Let's Encrypt (Hinweise zum Ablauf)")" "$W_ADMIN_EMAIL" v_email "$(L "A plain address such as admin@example.com." "Eine einfache Adresse wie admin@example.com.")"
  fi
  echo
  echo "$(L "First site – optional; more sites (and changes) in the dashboard under Sites." "Erste Site – optional; weitere Sites und Änderungen im Dashboard unter Sites.")"
  W_DOMAIN=; W_UPSTREAM=
  ask W_DOMAIN "$(L "  Domain (Enter = skip)" "  Domain (Enter = überspringen)")" "" v_host "$(L "Host name such as app.example.com." "Hostname wie app.example.com.")" optional
  if [ -n "$W_DOMAIN" ]; then
    ask W_UPSTREAM "$(L "  Target in the Docker network \"cordon\" (name:port or IPv4:port)" "  Ziel im Docker-Netz \"cordon\" (Name:Port oder IPv4:Port)")" "" w_upstream "$(L "e.g. app:3000 – not loopback, not the stack itself." "z. B. app:3000 – nicht loopback, nicht Cordon selbst.")"
  fi
  W_MONITOR_HOSTNAME=; W_GEO_ALLOW=   # country filter: off, chosen in the dashboard
  echo
  L "Updates – this server can build the images of the dashboard itself or download them ready-made from GitHub.
  Downloading is faster and needs less memory, but trusts GitHub's build: somebody who takes over Cordon's GitHub
  account could then deliver a manipulated image.
" "Updates – dieser Server kann die Images des Dashboards selbst bauen oder fertig von GitHub laden.
  Laden geht schneller und braucht weniger Arbeitsspeicher, setzt aber Vertrauen in den Bau bei GitHub voraus: Über ein
  übernommenes GitHub-Konto von Cordon könnte dann ein manipuliertes Image kommen.
"
  W_READY_IMAGES=0; if yes_no "$(L "  Download them?" "  Fertig laden?")"; then W_READY_IMAGES=1; fi
}

# --defaults: values from environment variables of the same names
from_env() {
  case ${NET_MODE:-lan} in lan) _req="CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY MONITOR_IP ADMIN_EMAIL" ;; hosted) HOSTED=1; _req=ADMIN_EMAIL ;; *) die "NET_MODE: lan / hosted" ;; esac
  _miss=
  for k in $_req; do
    eval "_v=\${$k:-}"; [ -n "$_v" ] || _miss="$_miss $k"
  done
  if [ -n "${DESEC_TOKEN:-}" ]; then
    for k in ACME_ALIAS LETSENCRYPT_EMAIL; do eval "_v=\${$k:-}"; [ -n "$_v" ] || _miss="$_miss $k"; done
  fi
  if [ -n "${DOMAIN:-}" ] && [ -z "${UPSTREAM:-}" ]; then _miss="$_miss UPSTREAM"; fi
  if [ -n "${UPSTREAM:-}" ] && [ -z "${DOMAIN:-}" ]; then _miss="$_miss DOMAIN"; fi
  [ -z "$_miss" ] || die "$(L "Missing required values:$_miss  (set them as environment variables, see --help) – nothing written." "Es fehlen Werte:$_miss  (als Umgebungsvariablen setzen, siehe --help) – nichts geschrieben.")"
  if [ "$HOSTED" = 1 ]; then
    hosted_checks; hosted_nets
    W_MONITOR_BIND=${MONITOR_BIND:-127.0.0.1}; W_MONITOR_PORT=${MONITOR_PORT:-8080}; W_MONITOR_HTTPS_PORT=${MONITOR_HTTPS_PORT:-8443}
    W_LAN_DNS_1=${LAN_DNS_1:-9.9.9.9}; W_LAN_DNS_2=${LAN_DNS_2:-1.1.1.1}
  else
    W_CORDON_IP=$CORDON_IP; W_LAN_PARENT=$LAN_PARENT; W_LAN_SUBNET=$LAN_SUBNET; W_LAN_GATEWAY=$LAN_GATEWAY
    W_MONITOR_IP=$MONITOR_IP; W_MONITOR_SUBNET=$LAN_SUBNET; W_MONITOR_GATEWAY=$LAN_GATEWAY
    W_LAN_DNS_1=${LAN_DNS_1:-$LAN_GATEWAY}; W_LAN_DNS_2=${LAN_DNS_2:-9.9.9.9}
  fi
  W_ADMIN_EMAIL=$ADMIN_EMAIL
  W_TZ=${TZ:-$(detect_tz)}; W_GEO_ALLOW=${GEO_ALLOW:-}
  W_DESEC_TOKEN=${DESEC_TOKEN:-}; W_ACME_ALIAS=${ACME_ALIAS:-}; W_LETSENCRYPT_EMAIL=${LETSENCRYPT_EMAIL:-}
  W_DOMAIN=${DOMAIN:-}; W_UPSTREAM=${UPSTREAM:-}; W_MONITOR_HOSTNAME=${MONITOR_HOSTNAME:-}
  DET_HOSTIP=
}

# every value once more (both paths), then the cross-field rules; prints all problems
check_new() {
  _bad=
  _cl="LAN_PARENT"; [ "$HOSTED" = 0 ] || _cl=$HOSTED_ONLY
  for k in CORDON_IP $_cl LAN_SUBNET LAN_GATEWAY LAN_DNS_1 LAN_DNS_2 TZ MONITOR_HOSTNAME; do
    eval "_cv=\$W_$k"; check_stack "$k" "$_cv" || _bad="$_bad $k"
  done
  check_stack MONITOR_IP "$W_MONITOR_IP" || _bad="$_bad MONITOR_IP"
  [ -z "$W_DESEC_TOKEN" ] || check_stack DESEC_TOKEN "$W_DESEC_TOKEN" || _bad="$_bad DESEC_TOKEN"
  v_email "$W_ADMIN_EMAIL" || _bad="$_bad ADMIN_EMAIL"
  if [ "$HOSTED" = 1 ]; then
    own_addr "$W_MONITOR_BIND" || _bad="$_bad MONITOR_BIND($(L "no address of this server" "keine Adresse dieses Servers"))"
    ! front_addr "$W_MONITOR_BIND" || _bad="$_bad MONITOR_BIND($(L "on the internet interface, could be public" "an der Internet-Schnittstelle, könnte öffentlich sein"))"
    [ "$W_MONITOR_PORT" != "$W_MONITOR_HTTPS_PORT" ] || _bad="$_bad MONITOR_HTTPS_PORT($(L "same as MONITOR_PORT" "gleich MONITOR_PORT"))"
    [ -z "${CORDON_BIND:-}" ] || [ "$CORDON_BIND" = 0.0.0.0 ] || v_hostip4 "$CORDON_BIND" || _bad="$_bad CORDON_BIND"
  else iface_exists "$W_LAN_PARENT" || _bad="$_bad LAN_PARENT($(L "no such interface" "Schnittstelle fehlt"))"; fi
  [ -z "$W_GEO_ALLOW" ] || v_countries "$W_GEO_ALLOW" || _bad="$_bad GEO_ALLOW"
  [ -z "$W_ACME_ALIAS" ] || v_host "$W_ACME_ALIAS" || _bad="$_bad ACME_ALIAS"
  [ -z "$W_LETSENCRYPT_EMAIL" ] || v_email "$W_LETSENCRYPT_EMAIL" || _bad="$_bad LETSENCRYPT_EMAIL"
  [ -z "$W_DOMAIN" ] || v_host "$W_DOMAIN" || _bad="$_bad DOMAIN"
  [ -z "$W_UPSTREAM" ] || v_upstream "$W_UPSTREAM" || _bad="$_bad UPSTREAM"
  [ -z "$_bad" ] || die "$(L "Invalid values:$_bad – nothing written." "Ungültige Werte:$_bad – nichts geschrieben.")"
  _cx=$(cross_check "$W_CORDON_IP" "$W_LAN_GATEWAY" "$W_LAN_SUBNET" "$W_MONITOR_IP" "$W_MONITOR_GATEWAY" "$W_MONITOR_SUBNET") || die "$_cx – $(L "nothing written." "nichts geschrieben.")"
  if [ -n "$W_UPSTREAM" ] && { [ "${W_UPSTREAM%:*}" = "$W_CORDON_IP" ] || [ "${W_UPSTREAM%:*}" = "$W_MONITOR_IP" ] || [ "${W_UPSTREAM%:*}" = "$W_DOMAIN" ] || [ "${W_UPSTREAM%:*}" = "${W_MONITOR_BIND:-}" ]; }; then
    die "$(L "UPSTREAM cannot be the edge, the dashboard or the site's own domain – nothing written." "UPSTREAM darf nicht nginx, das Dashboard oder die eigene Domain der Site sein – nichts geschrieben.")"
  fi
}

# label (padded by characters, printf counts bytes) and value
row() {
  _rl=$(printf '%s' "$1" | LC_ALL=C tr -d '\200-\277' | wc -c); printf '  %s' "$1"
  while [ "$_rl" -lt 27 ]; do printf ' '; _rl=$((_rl + 1)); done
  printf '%s\n' "$2"
}
summary_new() {
  echo
  L "Summary" "Zusammenfassung"; echo
  if [ "$HOSTED" = 1 ]; then
    row "$(L "Kind of server" "Art des Servers")" "$(L "rented server, no LAN" "gemieteter Server, kein LAN")"
    _sv=${CORDON_BIND:-}; [ "$_sv" != 0.0.0.0 ] || _sv=
    row "$(L "Visitors" "Besucher")" "$(L "port 443 on ${_sv:-the public address} (IPv4)" "Port 443 an ${_sv:-der öffentlichen Adresse} (IPv4)")"
    if [ "$W_MONITOR_BIND" = 127.0.0.1 ]; then row "Dashboard" "127.0.0.1:$W_MONITOR_PORT ($(L "SSH tunnel" "SSH-Tunnel"))"
    else row "Dashboard" "$W_MONITOR_BIND:$W_MONITOR_PORT (VPN)"; fi
  else
    row "$(L "Interface" "Schnittstelle")" "$W_LAN_PARENT"
    row "$(L "Subnet" "Subnetz")" "$W_LAN_SUBNET"
    row "Gateway" "$W_LAN_GATEWAY"
    row "$(L "nginx (edge) address" "Adresse von nginx")" "$W_CORDON_IP"
    row "$(L "Dashboard address" "Adresse des Dashboards")" "$W_MONITOR_IP"
  fi
  row "DNS" "$W_LAN_DNS_1 $W_LAN_DNS_2"
  row "$(L "Time zone" "Zeitzone")" "$W_TZ"
  if [ -n "$W_GEO_ALLOW" ]; then row "$(L "Allowed countries" "Erlaubte Länder")" "$W_GEO_ALLOW"; fi
  row "$(L "Dashboard account" "Dashboard-Konto")" "$W_ADMIN_EMAIL"
  row "$(L "Dashboard language" "Sprache des Dashboards")" "$(L "English" "Deutsch")"
  if [ -n "$W_DESEC_TOKEN" ]; then
    row "$(L "deSEC token" "deSEC-Token")" "$(L "set (hidden)" "gesetzt (verborgen)")"
    row "$(L "ACME alias" "ACME-Alias")" "$W_ACME_ALIAS"
    row "$(L "Let's Encrypt e-mail" "E-Mail für Let's Encrypt")" "$W_LETSENCRYPT_EMAIL"
  else
    row "$(L "deSEC token" "deSEC-Token")" "$(L "not set – self-signed certificate until it is added" "nicht gesetzt – bis dahin ein selbst signiertes Zertifikat")"
  fi
  if [ -n "$W_DOMAIN" ]; then row "$(L "First site" "Erste Site")" "$W_DOMAIN → $W_UPSTREAM"
  else row "$(L "First site" "Erste Site")" "$(L "none – add sites in the dashboard" "keine – Sites im Dashboard anlegen")"; fi
  if [ "${W_READY_IMAGES:-0}" = 1 ]; then row "$(L "Images for updates" "Images für Updates")" "$(L "downloaded from GitHub" "fertig von GitHub")"
  else row "$(L "Images for updates" "Images für Updates")" "$(L "built on this server" "auf diesem Server gebaut")"; fi
  echo
}

write_new() {
  [ -f .env.example ] || die "$(L ".env.example is missing – is this the cordon-monitor folder?" ".env.example fehlt – ist das der Ordner von Cordon?")"
  [ -f monitor/.env.example ] || die "$(L "monitor/.env.example is missing – is this the cordon-monitor folder?" "monitor/.env.example fehlt – ist das der Ordner von Cordon?")"
  work
  _e=$WORK/edge; _m=$WORK/monitor; : > "$_e"; : > "$_m"
  for k in CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY LAN_DNS_1 LAN_DNS_2 TZ GEO_ALLOW DESEC_TOKEN ACME_ALIAS LETSENCRYPT_EMAIL DOMAIN UPSTREAM; do
    eval "upd \"\$_e\" $k \"\$W_$k\""
  done
  # rented server: the second compose file publishes the ports. Nothing private is trusted there – the addresses around the
  # server may belong to others
  if [ "$HOSTED" = 1 ]; then
    upd "$_e" NET_MODE hosted; upd "$_e" COMPOSE_FILE docker-compose.yml:docker-compose.hosted.yml
    [ -z "${CORDON_BIND:-}" ] || upd "$_e" CORDON_BIND "$CORDON_BIND"
    upd "$_e" F2B_IGNORE_IP "127.0.0.1/8 ::1"
    upd "$_m" NET_MODE hosted; upd "$_m" COMPOSE_FILE docker-compose.yml:docker-compose.hosted.yml
    for k in $HOSTED_ONLY; do eval "upd \"\$_m\" $k \"\$W_$k\""; done
  fi
  # only the wizard asks; --defaults leaves it out (built on this server)
  if [ "$MODE" = wizard ]; then upd "$_e" READY_IMAGES "$W_READY_IMAGES"; fi
  # optional stack values for --defaults (the wizard keeps the example's values)
  if [ "$MODE" = defaults ]; then
    for k in MODSEC_RULE_ENGINE MODSEC_PARANOIA MODSEC_ANOMALY_INBOUND MODSEC_ANOMALY_OUTBOUND F2B_IGNORE_IP GEO_FAIL_OPEN; do
      eval "_v=\${$k:-}"; [ -n "$_v" ] || continue
      check_stack "$k" "$_v" || die "$(L "Invalid value for $k – nothing written." "Ungültiger Wert für $k – nichts geschrieben.")"
      upd "$_e" "$k" "$_v"
    done
  fi
  # the dashboard joins nginx's macvlan network (one network per parent interface); on a rented server it has its own
  _mn=cordon-lan; [ "$HOSTED" = 0 ] || _mn=cordon-monitor-lan
  upd "$_m" MONITOR_IP "$W_MONITOR_IP"; upd "$_m" MONITOR_PARENT "$W_LAN_PARENT"
  upd "$_m" MONITOR_SUBNET "$W_MONITOR_SUBNET"; upd "$_m" MONITOR_GATEWAY "$W_MONITOR_GATEWAY"
  upd "$_m" MONITOR_LAN_NETWORK "$_mn"; upd "$_m" TZ "$W_TZ"
  upd "$_m" ADMIN_EMAIL "$W_ADMIN_EMAIL"; upd "$_m" MONITOR_HOSTNAME "$W_MONITOR_HOSTNAME"
  upd "$_m" LANG_UI "$UI"   # first language of the dashboard
  env_write .env.example .env "$_e"
  # an existing monitor/.env keeps its secrets – only these keys are replaced
  if [ -f monitor/.env ]; then env_write monitor/.env monitor/.env "$_m"; else env_write monitor/.env.example monitor/.env "$_m"; fi
  echo "$(L "== .env and monitor/.env written (readable for root only)" "== .env und monitor/.env geschrieben (nur für root lesbar)")"
}

finish_new() {
  echo
  echo "== Cordon (monitor/setup.sh)"
  SETUP_FROM_WIZARD=1 LANG_UI=$UI sh monitor/setup.sh
  _pw=$(env_get monitor/.env ADMIN_INITIAL_PASSWORD)
  echo
  L "Setup done." "Einrichtung fertig."; echo
  L "  1. Start everything:   sudo ./deploy.sh --rebuild" "  1. Alles starten:      sudo ./deploy.sh --rebuild"; echo
  if [ -n "$W_DESEC_TOKEN" ] && [ -n "$W_DOMAIN" ]; then L "  2. Certificate:        sudo ./cert.sh --test   then   sudo ./cert.sh" "  2. Zertifikat:         sudo ./cert.sh --test   dann   sudo ./cert.sh"
  else L "  2. Sign in – an assistant leads through certificates, sites and features" "  2. Anmelden – ein Assistent führt durch Zertifikate, Sites und Funktionen"; fi
  echo
  if [ "$HOSTED" = 1 ]; then dash_hint "$W_MONITOR_BIND" "$W_MONITOR_PORT" "$W_MONITOR_HTTPS_PORT" "$W_MONITOR_HOSTNAME"
  else L "  Dashboard:  http://$W_MONITOR_IP/   (LAN only)
" "  Dashboard:  http://$W_MONITOR_IP/   (nur im LAN)
"; fi
  L "  Sign in:    $W_ADMIN_EMAIL  with the initial password  $_pw
              (you choose your own password at the first sign-in)
" "  Anmeldung:  $W_ADMIN_EMAIL  mit dem Startpasswort  $_pw
              (bei der ersten Anmeldung wird ein eigenes Passwort gesetzt)
"
  if [ "$HOSTED" = 1 ]; then
    L "  Domains:    an A record per domain to the public address of this server${DET_PUBLIC:+ ($DET_PUBLIC)}, no AAAA record (IPv4 only)
  Firewall:   allow TCP 443 at the provider. Apps must not publish ports of their own – Docker opens them past ufw
" "  Domains:    je Domain ein A-Eintrag auf die öffentliche Adresse dieses Servers${DET_PUBLIC:+ ($DET_PUBLIC)}, kein AAAA-Eintrag (nur IPv4)
  Firewall:   TCP 443 beim Hoster freigeben. Apps dürfen keine eigenen Ports veröffentlichen – Docker öffnet sie an ufw vorbei
"
  fi
}

# ── --apply: pending system settings from the dashboard ──
# file content with a time limit (a FIFO swapped in by the agent must not hang the run)
read_limited() {
  if command -v timeout >/dev/null 2>&1; then timeout 10 cat -- "$1"; else cat -- "$1"; fi
}
# stack.env checks: plain folder and regular file, owned by root, not writable for others, one name only
agent_file_ok() { # file → 0, else prints the problem
  if [ -L "$1" ] || [ ! -f "$1" ]; then echo "$1 is not a regular file"; return 1; fi
  [ "$(stat -c %u "$1")" = 0 ] || { echo "$1 is not owned by root"; return 1; }
  [ "$(stat -c %h "$1")" = 1 ] || { echo "$1 has more than one name (hard link)"; return 1; }
  case $(stat -c %a "$1") in *[2367]?|*[2367]) echo "$1 is writable for others"; return 1 ;; esac
  return 0
}
# root-only folder for backups and the progress marker (never mounted into a container)
state_dir() {
  safe_dir "$STATE"
  chown -h root:root "$STATE" && chmod 700 "$STATE" || die "$STATE: could not make it root-only – nothing applied."
}
key_in() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }
# COMPOSE_PROFILES in .env: only "login" is switched from the dashboard, profiles of an own docker-compose.override.yml stay
has_login() { case ",$(env_get .env COMPOSE_PROFILES | tr -d ' ')," in *,login,*) return 0 ;; esac; return 1; }
with_profiles() { # login|"" → the value for .env
  printf '%s,%s\n' "$(env_get .env COMPOSE_PROFILES | tr -d ' ')" "$1" | awk -F, -v on="$1" '{ for (i = 1; i <= NF; i++)
    if ($i != "" && ($i != "login" || on != "") && !seen[$i]++) printf "%s%s", (n++ ? "," : ""), $i }'
}
# before anything is written: the settings of the sign-in service are there, its image too, and it accepts them
login_ready() {
  _li=$(sed -n 's/^    image: \(authelia\/[A-Za-z0-9._:@/-]*\)$/\1/p' docker-compose.yml | head -n 1)
  [ -n "$_li" ] || die "docker-compose.yml names no image for the sign-in service – nothing applied."
  { [ -f data/login/config/configuration.yml ] && [ -f data/login/config/users.yml ]; } \
    || die "The settings of the sign-in service are missing – switch it on again in the dashboard (Settings › App sign-in) – nothing applied."
  docker image inspect "$_li" >/dev/null 2>&1 || { echo "== Fetching the image of the sign-in service"; docker pull "$_li" || die "The image could not be fetched – nothing applied."; }
  if ! docker run --rm --network none --user 8201:101 --read-only --cap-drop ALL --security-opt no-new-privileges \
       -v "$(pwd -P)/data/login/config:/config:ro" --entrypoint authelia "$_li" config validate --config /config/configuration.yml > "$WORK/login.check" 2>&1; then
    sed -n '/^Configuration parsed/,$p' "$WORK/login.check" | grep -E 'domain|server|address' | cut -c1-300 >&2 || true
    die "The sign-in service does not accept its settings – change them in the dashboard (Settings › App sign-in) – nothing applied."
  fi
}
# up to 30 seconds after the start; asked through nginx, which is the only one that reaches it
login_answers() {
  _lw=0
  while [ "$_lw" -lt 15 ]; do
    docker exec cordon-nginx curl -sf -o /dev/null -m 3 --unix-socket /run/cordon-login/authelia.sock http://localhost/api/health 2>/dev/null && return 0
    _lw=$((_lw + 1)); sleep 2
  done
  return 1
}
apply() {
  [ -f .env ] || die "No .env – set up first:  sudo ./setup.sh"
  net_mode
  _d=data/agent; _f=$_d/stack.env
  if [ -L "$_d" ] || { [ -e "$_d" ] && [ ! -d "$_d" ]; }; then die "$_d is not a plain folder – nothing applied."; fi
  if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then echo "Nothing to apply – no settings are waiting ($_f)."; exit 0; fi
  [ "$(stat -c %u "$_d")" = 0 ] || die "$_d is not owned by root – nothing applied."
  case $(stat -c %a "$_d") in *[2367]?|*[2367]) die "$_d is writable for others – nothing applied." ;; esac
  _x=$(agent_file_ok "$_f") || die "$_x – nothing applied."

  # 1. snapshot, then read and check every line – any problem stops before anything is written
  work; _snap=$WORK/stack.env
  read_limited "$_f" > "$_snap" 2>/dev/null || die "$_f could not be read – nothing applied."
  _x=$(agent_file_ok "$_f") || die "$_x – nothing applied."
  [ "$(wc -c < "$_snap")" -le 65536 ] || die "$_f is too large – nothing applied."
  for k in $CORDON_KEYS $MON_KEYS; do unset "NEW_$k"; done   # nothing from the caller's environment
  _ln=0; _keys=
  while IFS= read -r _line || [ -n "$_line" ]; do
    _ln=$((_ln + 1))
    case $_line in ''|'#'*) continue ;; *=*) ;; *) die "stack.env line $_ln: not KEY=value – nothing applied." ;; esac
    [ "${#_line}" -le 1600 ] || die "stack.env line $_ln: too long – nothing applied."
    _key=${_line%%=*}; _val=${_line#*=}
    is_stack_key "$_key" || die "stack.env line $_ln: unknown setting – nothing applied."
    _no=$HOSTED_ONLY; [ "$HOSTED" = 0 ] || _no=$LAN_ONLY
    key_in "$_key" "$_no" && die "stack.env line $_ln: $_key does not exist in this kind of installation (NET_MODE) – nothing applied."
    key_in "$_key" "$_keys" && die "stack.env line $_ln: $_key appears twice – nothing applied."
    check_stack "$_key" "$_val" || die "stack.env line $_ln: invalid value for $_key – nothing applied."
    eval "NEW_$_key=\$_val"; _keys="$_keys $_key"
  done < "$_snap"
  [ -n "$_keys" ] || { echo "stack.env holds no settings – nothing to apply."; finish_pending; exit 0; }

  # which stacks are touched; one shared macvlan network → its values belong to both
  _shared=0; _mfile=0
  if [ -f monitor/.env ]; then
    _mfile=1
    case $(env_get monitor/.env MONITOR_LAN_NETWORK) in
      ''|cordon-monitor-lan) ;;
      cordon-lan) _shared=1 ;;
      *) die "MONITOR_LAN_NETWORK in monitor/.env must be cordon-lan or cordon-monitor-lan – nothing applied." ;;
    esac
  fi
  _edge=0; _mon=0
  for k in $_keys; do if is_edge_key "$k"; then _edge=1; else _mon=1; fi; done
  _netkeys="LAN_PARENT LAN_SUBNET LAN_GATEWAY MONITOR_PARENT MONITOR_SUBNET MONITOR_GATEWAY"
  if [ "$_shared" = 1 ]; then for k in $_netkeys; do key_in "$k" "$_keys" && { _edge=1; _mon=1; }; done; fi
  # the dashboard and the agent use TZ too
  if key_in TZ "$_keys" && [ "$_mfile" = 1 ]; then _mon=1; fi
  if [ "$_mon" = 1 ] && [ "$_mfile" = 0 ]; then die "monitor/.env is missing – nothing applied."; fi

  # 2. merged values: new, else the current one – a current value that is not valid stops here
  for k in $CORDON_KEYS $MON_KEYS; do
    if is_edge_key "$k"; then _o=$(env_get .env "$k"); _src=.env; else _o=$(env_get monitor/.env "$k"); _src=monitor/.env; fi
    [ "$k" != COMPOSE_PROFILES ] || { if has_login; then _o=login; else _o=; fi; }
    eval "OLD_$k=\$_o"
    eval "_s=\${NEW_$k+x}"
    if [ -n "$_s" ]; then eval "M_$k=\$NEW_$k"; continue; fi
    if [ -n "$_o" ] && ! check_stack "$k" "$_o"; then
      # only values of a file that is about to be rewritten matter
      _touch=$_mon; is_edge_key "$k" && _touch=$_edge
      [ "$_touch" = 0 ] || die "$k in $_src is not valid – correct it there (or set it in the dashboard, Settings › System) – nothing applied."
      _o=
    fi
    eval "M_$k=\$_o"
  done
  # shared network: the dashboard follows the edge's interface, subnet and gateway
  _follow=
  if [ "$_shared" = 1 ]; then
    for p in PARENT SUBNET GATEWAY; do
      eval "_lv=\$M_LAN_$p; _mv=\$M_MONITOR_$p; _s=\${NEW_MONITOR_$p+x}"
      if [ -n "$_s" ] && [ "$_mv" != "$_lv" ]; then
        die "The dashboard shares the network cordon-lan with nginx: MONITOR_$p must equal LAN_$p – nothing applied."
      fi
      eval "M_MONITOR_$p=\$_lv; _ov=\$OLD_MONITOR_$p"
      [ -n "$_s" ] || [ "$_ov" = "$_lv" ] || _follow="$_follow MONITOR_$p"
    done
  fi
  _need=
  [ "$_edge" = 1 ] && _need="CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY"
  [ "$_mon" = 1 ] && _need="$_need MONITOR_IP MONITOR_PARENT MONITOR_SUBNET MONITOR_GATEWAY"
  for k in $_need; do
    case $HOSTED:$k in 1:*_PARENT) continue ;; esac   # an ordinary Docker network has no interface
    eval "_v=\$M_$k"; [ -n "$_v" ] || die "$k is not set in .env/monitor/.env – set it in the dashboard (Settings › System) – nothing applied."
  done
  _x=$(cross_check "$M_CORDON_IP" "$M_LAN_GATEWAY" "$M_LAN_SUBNET" "$M_MONITOR_IP" "$M_MONITOR_GATEWAY" "$M_MONITOR_SUBNET") \
    || die "$_x – nothing applied."
  if [ "$HOSTED" = 1 ]; then
    if [ -n "$M_MONITOR_PORT" ] && [ "$M_MONITOR_PORT" = "$M_MONITOR_HTTPS_PORT" ]; then die "MONITOR_PORT and MONITOR_HTTPS_PORT must differ – nothing applied."; fi
    # Docker could not start the dashboard with an address this server does not have, or on a port that is taken
    if key_in MONITOR_BIND "$_keys"; then own_addr "$M_MONITOR_BIND" || die "$M_MONITOR_BIND is no address of this server – is the VPN running? (MONITOR_BIND) – nothing applied."
      ! front_addr "$M_MONITOR_BIND" || die "$M_MONITOR_BIND sits on the internet interface: some providers map the public address to it, the dashboard could be public (MONITOR_BIND) – nothing applied."; fi
    for k in MONITOR_PORT MONITOR_HTTPS_PORT; do
      eval "_v=\$M_$k; _o=\$OLD_$k"
      if key_in "$k" "$_keys" && [ "$_v" != "$_o" ] && port_used "$_v"; then die "Port $_v is in use on this server ($k) – nothing applied."; fi
    done
  fi
  if [ "$HOSTED" = 0 ] && [ "$_edge" = 1 ]; then iface_exists "$M_LAN_PARENT" || die "Interface $M_LAN_PARENT does not exist on this host (LAN_PARENT) – nothing applied."; fi
  if [ "$HOSTED" = 0 ] && [ "$_mon" = 1 ]; then iface_exists "$M_MONITOR_PARENT" || die "Interface $M_MONITOR_PARENT does not exist on this host (MONITOR_PARENT) – nothing applied."; fi

  # 3. old → new
  echo "Settings from the dashboard (data/agent/stack.env):"
  _changed=
  for k in $_keys $_follow; do
    eval "_new=\$M_$k; _old=\$OLD_$k"
    [ "$_old" = "$_new" ] || _changed="$_changed $k"
    _note=; key_in "$k" "$_follow" && _note="   (follows ${k#MONITOR_} of the edge – shared network)"
    if [ "$k" = DESEC_TOKEN ]; then
      _os=$([ -n "$_old" ] && echo "(set)" || echo "(not set)"); _ns="(new token)"; [ "$_old" = "$_new" ] && _ns="(same token)"
    else
      _os=$(printf '%s' "$_old" | tr -d '\000-\037\177' | cut -c1-200); _ns=$_new
      [ -n "$_os" ] || _os="(empty)"; [ -n "$_ns" ] || _ns="(empty)"
    fi
    if [ "$_old" = "$_new" ]; then printf '  %-24s %s (unchanged)\n' "$k" "$_ns"
    else printf '  %-24s %s → %s%s\n' "$k" "$_os" "$_ns" "$_note"; fi
  done
  state_dir
  _unfinished=0; [ -f "$STATE/apply.unfinished" ] && _unfinished=1
  # after a run that stopped half-way .env already holds the new F2B_IGNORE_IP: count it as changed, so 00-ignore.local
  # is written again and a rollback restores it from the backup
  if [ "$_unfinished" = 1 ] && key_in F2B_IGNORE_IP "$_keys" && ! key_in F2B_IGNORE_IP "$_changed"; then
    _changed="$_changed F2B_IGNORE_IP"
  fi
  [ "$_unfinished" = 1 ] && echo "  (a previous --apply did not finish – the containers are brought up to date again)"
  if [ "$YES" != 1 ]; then
    answers_ok || die "No terminal to ask – run  sudo ./setup.sh --apply --yes  to apply without asking."
    yes_no "Apply these settings?" || { echo "Nothing applied – the settings keep waiting."; exit 1; }
  fi

  _login=; if key_in COMPOSE_PROFILES "$_keys"; then _login=off; [ -z "$M_COMPOSE_PROFILES" ] || { _login=on; login_ready; }; fi

  # 4. write .env / monitor/.env (the previous ones stay in .setup-state/, only the last copy is kept)
  : > "$WORK/edge"; : > "$WORK/monitor"
  for k in $_keys $_follow; do
    eval "_val=\$M_$k"
    [ "$k" != COMPOSE_PROFILES ] || _val=$(with_profiles "$_val")
    if is_edge_key "$k"; then upd "$WORK/edge" "$k" "$_val"; else upd "$WORK/monitor" "$k" "$_val"; fi
  done
  if key_in TZ "$_keys" && [ "$_mfile" = 1 ]; then upd "$WORK/monitor" TZ "$NEW_TZ"; fi
  # after a run that stopped half-way, .env holds the new values already – the backups from that run are the real
  # previous settings and stay as they are
  if [ "$_unfinished" = 0 ]; then
    cp .env "$STATE/env.before-apply"; chmod 600 "$STATE/env.before-apply"
    rm -f "$STATE/monitor-env.before-apply"
    if [ "$_mfile" = 1 ]; then cp monitor/.env "$STATE/monitor-env.before-apply"; chmod 600 "$STATE/monitor-env.before-apply"; fi
  fi
  : > "$STATE/apply.unfinished"
  APPLY_STAGE=1
  [ -s "$WORK/edge" ] && env_write .env .env "$WORK/edge"
  [ -s "$WORK/monitor" ] && env_write monitor/.env monitor/.env "$WORK/monitor"
  echo "== .env files written (previous versions: $STATE/)"
  if key_in F2B_IGNORE_IP "$_changed"; then echo "== Fail2Ban exceptions"; write_ignore "$NEW_F2B_IGNORE_IP"; fi

  # 5. containers – a macvlan network only when its values changed (or a previous run stopped half-way)
  _downmon=0
  if [ "$_shared" = 1 ]; then
    _nets="cordon-lan"
    _want_edge="$M_LAN_SUBNET|$M_LAN_GATEWAY||$M_LAN_PARENT"; _keys_edge=$_netkeys
  else
    _nets="cordon-lan cordon-monitor-lan"
    _want_edge="$M_LAN_SUBNET|$M_LAN_GATEWAY|$M_CORDON_IP/32|$M_LAN_PARENT"; _keys_edge="CORDON_IP LAN_PARENT LAN_SUBNET LAN_GATEWAY"
    _want_mon="$M_MONITOR_SUBNET|$M_MONITOR_GATEWAY|$M_MONITOR_IP/32|$M_MONITOR_PARENT"
    _keys_mon="MONITOR_IP MONITOR_PARENT MONITOR_SUBNET MONITOR_GATEWAY"
  fi
  for _net in $_nets; do
    if [ "$_net" = cordon-lan ]; then _want=$_want_edge; _nk=$_keys_edge; _on=$_edge; else _want=$_want_mon; _nk=$_keys_mon; _on=$_mon; fi
    [ "$_on" = 1 ] || continue
    _hasnk=0; _hit=0
    for k in $_nk; do key_in "$k" "$_keys" && _hasnk=1; key_in "$k" "$_changed" && _hit=1; done
    [ "$_hasnk" = 1 ] || continue
    _rc=0; lan_is "$_net" "${_want%%|*}" "$(echo "$_want" | cut -d'|' -f2)" "$(echo "$_want" | cut -d'|' -f3)" "${_want##*|}" || _rc=$?
    [ "$_rc" = 0 ] && continue
    [ "$_rc" = 2 ] || [ "$_hit" = 1 ] || [ "$_unfinished" = 1 ] || continue
    swap_network "$_net" "$_want" "$_shared"
    if [ "$_net" = cordon-monitor-lan ] || [ "$_shared" = 1 ]; then _downmon=1; fi
  done
  # "up" starts a service whose profile was added, but never stops one whose profile is gone
  if [ "$_login" = off ] && docker container inspect cordon-login >/dev/null 2>&1; then
    echo "== Stopping the sign-in service"; docker stop -t 10 cordon-login >/dev/null; docker rm cordon-login >/dev/null
  fi
  if [ "$_edge" = 1 ]; then echo "== Proxy stack: recreating changed containers"; $DC up -d --no-build; fi
  if [ "$_login" = on ]; then
    if login_answers; then echo "The sign-in service is running."
    else echo "WARNING: the sign-in service does not answer yet – sites that ask for it stay closed. Its messages:  sudo docker logs cordon-login"; fi
  fi
  if [ "$_mon" = 1 ] || [ "$_downmon" = 1 ]; then echo "== Dashboard: recreating changed containers"; (cd monitor && $DC up -d --no-build); fi

  # 6. done
  APPLY_STAGE=0
  rm -f "$STATE/apply.unfinished"
  finish_pending
  echo
  if [ -n "$_changed" ]; then echo "Applied:$_changed"; else echo "Applied – the values were already in .env; the containers are up to date now."; fi
  if key_in CORDON_IP "$_changed"; then echo "Router: the port forwarding (TCP 443) and internal DNS records must point to $M_CORDON_IP now."; fi
  if [ "$HOSTED" = 1 ]; then
    for k in $HOSTED_ONLY MONITOR_HOSTNAME; do
      if key_in "$k" "$_changed"; then dash_hint "${M_MONITOR_BIND:-127.0.0.1}" "${M_MONITOR_PORT:-8080}" "${M_MONITOR_HTTPS_PORT:-8443}" "$M_MONITOR_HOSTNAME"; break; fi
    done
  elif key_in MONITOR_IP "$_changed" || key_in MONITOR_HOSTNAME "$_changed"; then
    if [ -n "$M_MONITOR_HOSTNAME" ]; then
      echo "Dashboard now: https://$M_MONITOR_HOSTNAME/  (local DNS record → $M_MONITOR_IP; certificate: sudo ./cert.sh --monitor)"
    else echo "Dashboard now: http://$M_MONITOR_IP/"; fi
  fi
  return 0
}
# recreate one macvlan network with the stack(s) on it stopped; when the new one cannot be created, the previous network
# and .env files come back and the containers start again
swap_network() { # name "subnet|gateway|range|parent" shared
  _sn=$1; _sw=$2
  _sub=${_sw%%|*}; _gw=$(echo "$_sw" | cut -d'|' -f2); _rg=$(echo "$_sw" | cut -d'|' -f3); _par=${_sw##*|}
  _prev=$(lan_get "$_sn") || _prev=
  echo "== Network \"$_sn\": $_sub via $_gw on $_par is recreated"
  if [ "$_sn" = cordon-lan ]; then $DC stop nginx; $DC rm -f nginx; fi
  if [ "$_sn" = cordon-monitor-lan ] || [ "$3" = 1 ]; then (cd monitor && $DC down); fi
  if [ -n "$_prev" ]; then docker network rm "$_sn"; fi
  lan_create "$_sn" "$_sub" "$_gw" "$_rg" "$_par" && return 0
  echo "ERROR: the network \"$_sn\" could not be created with the new values – going back to the previous settings." >&2
  rollback "$_sn" "$_prev"
}
rollback() { # name previous "subnet|gateway|range|parent"
  # copies are staged in .setup-state (same file system as .env) so the rename is atomic
  cp "$STATE/env.before-apply" "$STATE/env.old" && chmod 600 "$STATE/env.old" && mv -fT "$STATE/env.old" .env
  if [ -f "$STATE/monitor-env.before-apply" ]; then
    cp "$STATE/monitor-env.before-apply" "$STATE/menv.old" && chmod 600 "$STATE/menv.old" && mv -fT "$STATE/menv.old" monitor/.env
  fi
  # the Fail2Ban exceptions follow the restored .env again
  if key_in F2B_IGNORE_IP "$_changed"; then
    _ri=$(env_get .env F2B_IGNORE_IP); v_f2b "${_ri:-x}" || _ri="127.0.0.1/8 ::1"
    write_ignore "$_ri"
  fi
  _ok=1
  if [ -n "$2" ]; then
    _ps=${2%%|*}; _pg=$(echo "$2" | cut -d'|' -f2); _pr=$(echo "$2" | cut -d'|' -f3); _pp=${2##*|}
    # values reported by Docker are checked like any other before they go back into a command
    if v_subnet4 "$_ps" && v_hostip4 "$_pg" && { [ -z "$_pr" ] || v_cidr "$_pr" 8 16; } && v_iface "$_pp"; then
      lan_create "$1" "$_ps" "$_pg" "$_pr" "$_pp" || _ok=0
    else _ok=0; fi
  else _ok=0; fi
  $DC up -d --no-build || _ok=0
  if [ -f monitor/.env ]; then (cd monitor && $DC up -d --no-build) || _ok=0; fi
  [ "$_ok" = 1 ] || exit 1   # recovery_help (EXIT) explains the manual way back
  APPLY_STAGE=0
  rm -f "$STATE/apply.unfinished"
  echo "The previous settings are active again (.env and monitor/.env restored, network \"$1\" recreated)." >&2
  echo "The new settings keep waiting in data/agent/stack.env – check the interface and addresses, then run" >&2
  echo "sudo ./setup.sh --apply again (or change them in the dashboard)." >&2
  exit 1
}
# stack.env → stack.env.applied, but only when it is still the file that was applied (a newer save keeps waiting).
# Writes into data/agent are renames of entries only, never through a link: stack.env is renamed, then the DESEC_TOKEN
# line is dropped from the renamed copy (the token lives in .env – no second copy stays behind).
finish_pending() {
  _f=data/agent/stack.env
  if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then echo "(stack.env was discarded in the dashboard meanwhile)"; return 0; fi
  if agent_file_ok "$_f" >/dev/null && read_limited "$_f" > "$WORK/stack.now" 2>/dev/null && cmp -s "$WORK/stack.now" "$WORK/stack.env"; then
    if [ -L "$_f.applied" ] || { [ -e "$_f.applied" ] && [ ! -f "$_f.applied" ]; }; then
      echo "NOTE: $_f.applied is not a regular file – $_f stays (applying it again changes nothing)."
    else
      mv -fT "$_f" "$_f.applied"
      if grep -q '^DESEC_TOKEN=' "$WORK/stack.env"; then
        _at=$(mktemp data/agent/.applied.XXXXXX)
        grep -v '^DESEC_TOKEN=' "$WORK/stack.env" > "$_at" || true
        printf '# DESEC_TOKEN was set (the value is kept in .env only)\n' >> "$_at"
        chmod 600 "$_at"; mv -fT "$_at" "$_f.applied"
      fi
    fi
  else
    echo "NOTE: newer settings were saved in the dashboard while this ran – they keep waiting:  sudo ./setup.sh --apply"
  fi
}

# ── main ──
case $MODE in
  apply) apply ;;
  wizard|defaults)
    lang_init new
    [ ! -f .env ] || die "$(L ".env exists already – change values in the dashboard (Settings › System, Sites) and apply them with  sudo ./setup.sh --apply" \
      ".env gibt es schon – Werte im Dashboard ändern (Einstellungen › System, Sites) und mit  sudo ./setup.sh --apply  übernehmen")"
    if [ "$MODE" = wizard ]; then wizard; else from_env; fi
    check_new
    summary_new
    if [ "$MODE" = wizard ]; then yes_no "$(L "Write these settings?" "Diese Angaben schreiben?")" || { L "Nothing written." "Nichts geschrieben."; echo; exit 1; }; fi
    write_new
    stack_setup
    finish_new ;;
  setup)
    if [ ! -f .env ]; then
      lang_init new
      if [ -t 0 ]; then
        MODE=wizard; wizard; check_new; summary_new
        yes_no "$(L "Write these settings?" "Diese Angaben schreiben?")" || { L "Nothing written." "Nichts geschrieben."; echo; exit 1; }
        write_new; stack_setup; finish_new; exit 0
      fi
      die "$(L "No .env yet – run  sudo ./setup.sh  in a terminal (it asks for the values), or  sudo ./setup.sh --defaults  (see --help)." \
        "Noch keine .env –  sudo ./setup.sh  in einem Terminal starten (es fragt die Werte ab) oder  sudo ./setup.sh --defaults  (siehe --help).")"
    fi
    lang_init again
    stack_setup
    echo
    L "Done. Next:  sudo ./deploy.sh --rebuild   then   sudo ./cert.sh --test   or   sudo ./cert.sh" "Fertig. Weiter mit:  sudo ./deploy.sh --rebuild   dann   sudo ./cert.sh --test   oder   sudo ./cert.sh"; echo ;;
esac
