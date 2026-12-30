#!/bin/sh
# Local networks: no rate limits, no bot check, let in by lockdown and maintenance and by sites set to "local network
# only" ($cordon_internal), no country filter ($geo_ok). Two files, included by the geo blocks of default.conf.template:
#   cordon-internal-nets.inc  everything local → $cordon_internal (loopback stands in the template, it is always local)
#   cordon-local-nets.inc     what is not a private network anyway → $geo_ok
# Where the list comes from:
#   - control/local-nets.txt, written by the control agent (Cordon → Settings › System › Local networks): it alone decides
#   - no such file: the private IPv4 networks and LOCAL_NETS from .env; on a rented server (NET_MODE=hosted) LOCAL_NETS only –
#     the private addresses around it may belong to other customers
#   - the file is there but damaged: LAN_SUBNET only – nobody else gets in as local, the own LAN is not locked out
#     (rented server: nothing is local)
# The dashboard and the agent checked the values; they are checked here once more and written only when every line passes.
# A network shared with applications (scripts/app-nets.sh, run before this one) is never local: that file is included after
# this one and wins over a broader or equal entry; an entry inside such a network would win over it, so it is left out here.
# Called by the entrypoint before nginx starts, by watch.sh every few seconds and by the agent after a change. Writes only
# when the content changes.
#   sh local-nets.sh [geo output] [internal output] [saved list] [application networks]
set -u
OUT=${1:-/etc/nginx/conf.d/cordon-local-nets.inc}
INT=${2:-/etc/nginx/conf.d/cordon-internal-nets.inc}
LIST=${3:-/etc/nginx/control/local-nets.txt}
APPS=${4:-/etc/nginx/conf.d/cordon-app-nets.inc}
log() { echo "[cordon-local] $*"; }
HOSTED=0; LAN=${LAN_SUBNET:-}
if [ "${NET_MODE:-lan}" = hosted ]; then HOSTED=1; LAN=""; fi
OCT='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
# IPv4 address or network /8–/32; IPv6 address or network /16–/128 (characters and shape – the agent checked the rest)
ok4() { printf '%s\n' "$1" | grep -Eq "^($OCT\.){3}$OCT(/([89]|[12][0-9]|3[0-2]))?\$"; }
ok6() { printf '%s\n' "$1" | grep -Eq '^[0-9a-f:]{2,39}(/(1[6-9]|[2-9][0-9]|1[01][0-9]|12[0-8]))?$' && case $1 in *:*) true ;; *) false ;; esac; }

# replace FILE TEXT → 0 written, 1 unchanged, 2 failed
replace() {
  [ -f "$1" ] && [ "$2" = "$(cat "$1" 2>/dev/null)" ] && return 1
  _t="$1.$$.tmp"
  printf '%s\n' "$2" > "$_t" && mv -f "$_t" "$1" && return 0
  rm -f "$_t"; log "ERROR: could not write $1"; return 2
}

# IPv6 networks of the interfaces shared with applications (app-nets.sh lists IPv4 only): every one but the LAN's, and
# none when app-nets.sh could not tell which one the LAN is
apps6() {
  if [ ! -f "$APPS" ] || grep -q '^# none:' "$APPS"; then return 0; fi
  _dev=$(ip -4 route show 2>/dev/null | awk -v lan="$LAN" '$1 == lan && $2 == "dev" { print $3; exit }')
  [ -n "$_dev" ] || [ "$HOSTED" = 1 ] || return 0
  ip -6 route show 2>/dev/null | awk -v lan="$_dev" '$1 ~ /^[0-9a-f:]+\/[0-9]+$/ && $2 == "dev" && $3 != lan && $1 !~ /^f[ef]/ { print $1 }' | sort -u
}

# Reads "<lan|vpn> <network> [name]" lines and prints "I <network>" (local), "G <network>" (local and no private network),
# "S <network>" (left out: inside a network of applications), or "E <reason>" for the first thing that is wrong.
# Addresses are compared as strings of 0 and 1, so IPv4 and IPv6 take the same way.
CHECK='
function bin(n, w,   s) { s = ""; while (w-- > 0) { s = (n % 2) s; n = int(n / 2) } return s }
function hex(g,   i, s) { s = "0000000000000000"; for (i = 1; i <= length(g); i++) s = s H[substr(g, i, 1)]; return substr(s, length(s) - 15) }
function bits(a,   n, i, s, o, l, r, nl, nr, x, y) {
  if (a !~ /:/) {
    n = split(a, o, "."); if (n != 4) return ""
    s = ""
    for (i = 1; i <= 4; i++) { if (o[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || o[i] + 0 > 255) return ""; s = s bin(o[i] + 0, 8) }
    return s
  }
  if (a !~ /^[0-9a-f:]+$/ || length(a) > 39) return ""
  i = index(a, "::"); nr = 0
  if (i) {
    l = substr(a, 1, i - 1); r = substr(a, i + 2)
    nl = l == "" ? 0 : split(l, x, ":"); nr = r == "" ? 0 : split(r, y, ":")
    if (nl + nr > 7) return ""
  } else { nl = split(a, x, ":"); if (nl != 8) return "" }
  s = ""
  for (i = 1; i <= nl; i++) { if (x[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return ""; s = s hex(x[i]) }
  for (i = nl + nr; i < 8; i++) s = s "0000000000000000"
  for (i = 1; i <= nr; i++) { if (y[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return ""; s = s hex(y[i]) }
  return s
}
# network → B (bits) and P (prefix); false when it is none
function net(c,   p, n) {
  n = split(c, p, "/"); if (n < 1 || n > 2) return 0
  B = bits(p[1]); if (B == "") return 0
  P = length(B)
  if (n == 2) { if (p[2] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || p[2] + 0 > P) return 0; P = p[2] + 0 }
  return 1
}
function inside(b, p, c, q) { return length(b) == length(c) && p >= q && substr(b, 1, q) == substr(c, 1, q) }
function set(name, list,   a, n, i) { n = split(list, a, " "); N[name] = 0; for (i = 1; i <= n; i++) if (net(a[i])) { N[name]++; SB[name, N[name]] = B; SP[name, N[name]] = P } }
function among(name, b, p,   i) { for (i = 1; i <= N[name]; i++) if (inside(b, p, SB[name, i], SP[name, i])) return 1; return 0 }
function meets(name, b, p,   i) { for (i = 1; i <= N[name]; i++) if (inside(b, p, SB[name, i], SP[name, i]) || inside(SB[name, i], SP[name, i], b, p)) return 1; return 0 }
function bad(why) { if (!err) err = why }
BEGIN {
  for (i = 0; i < 16; i++) H[substr("0123456789abcdef", i + 1, 1)] = bin(i, 4)
  set("never", "0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/3 ::/8 fe80::/10 ff00::/8")
  set("private", "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7")
  set("apps", apps)
}
NR == 1 { if ($0 != "# cordon local networks 1") bad("first line"); next }
ended { bad("text after the end"); next }
/^#/ { next }
$0 == "end" { ended = 1; next }
{
  if ($1 != "lan" && $1 != "vpn") { bad("line " NR); next }
  if (!net($2)) { bad("line " NR ": no network"); next }
  if (P < (length(B) == 32 ? 8 : 16)) { bad("line " NR ": too broad"); next }
  if (substr(B, P + 1) ~ /1/) { bad("line " NR ": address inside a network"); next }
  if (meets("never", B, P)) { bad("line " NR ": reserved"); next }
  if (seen[B "/" P]++) { bad("line " NR ": twice"); next }
  if (++count > 50) { bad("more than 50 networks"); next }
  if (among("apps", B, P)) { out[++k] = "S " $2; next }
  out[++k] = "I " $2
  if (!among("private", B, P)) out[++k] = "G " $2
}
END { if (!ended) bad("end is missing"); if (err) print "E " err; else { print "N " count + 0; for (i = 1; i <= k; i++) print out[i] } }
'
# plan TEXT → output of the check
plan() { printf '%s\n' "$1" | awk -v apps="$(sed -n 's/ 0;$//p' "$APPS" 2>/dev/null | tr '\n' ' ')$A6" "$CHECK"; }

note=""; bad=""
if [ -e "$LIST" ] || [ -L "$LIST" ]; then
  A6=$(apps6 | tr '\n' ' ')
  got="E not readable"
  if [ -f "$LIST" ] && [ ! -L "$LIST" ] && [ -r "$LIST" ]; then
    text=$(head -c 16385 "$LIST" 2>/dev/null)
    if [ "${#text}" -gt 16384 ]; then got="E too large"; else got=$(plan "$text"); fi
  fi
  case $got in
    "N "*) n=$(printf '%s\n' "$got" | sed -n 's/^N //p'); head="# saved list: $n" ;;
    *)
      why=${got#E }
      if [ "$HOSTED" = 1 ]; then
        bad="the saved list is damaged ($why) – no network is local; save the list again in Cordon"
        head="# saved list damaged ($why): no network"
        got=""
      else
        bad="the saved list is damaged ($why) – only LAN_SUBNET is local; save the list again in Cordon"
        head="# saved list damaged ($why): LAN_SUBNET only"
        got=$(plan "# cordon local networks 1
lan $LAN
end")
        case $got in "N "*) ;; *) got=""; bad="the saved list is damaged and LAN_SUBNET is missing or invalid – no network is local; save the list again in Cordon" ;; esac
      fi ;;
  esac
  geo=$(printf '%s\n' "$got" | sed -n 's/^G \(.*\)$/\1 1;/p')
  int=$(printf '%s\n' "$got" | sed -n 's/^I \(.*\)$/\1 1;/p')
  skip=$(printf '%s\n' "$got" | sed -n 's/^S //p' | tr '\n' ' ')
  [ -z "$skip" ] || note="left out, shared with applications: $skip"
  # loopback over IPv6, then the IPv6 networks shared with applications (they win over a broader entry above)
  int="${int:+$int
}::1/128 1;"
  for n in $A6; do int="$int
$n 0;"; done
else
  # as before the list existed: the private networks and LOCAL_NETS
  head="# default list"
  v=${LOCAL_NETS:-}; geo=""
  if [ -z "$v" ]; then :
  elif [ "${#v}" -gt 1000 ] || ! printf '%s' "$v" | grep -Eq '^[0-9a-f:./]+( [0-9a-f:./]+){0,19}$'; then bad="LOCAL_NETS is invalid – none used"
  else
    for n in $v; do   # characters checked above: no globbing possible
      if ok4 "$n" || ok6 "$n"; then geo="${geo:+$geo
}$n 1;"
      else bad="LOCAL_NETS entry $n is invalid – none used"; geo=""; break; fi
    done
  fi
  if [ "$HOSTED" = 1 ]; then int=$geo; head="# default list (rented server)"
  else int="10.0.0.0/8 1;
172.16.0.0/12 1;
192.168.0.0/16 1;${geo:+
$geo}"; fi
fi

top="# written by /opt/cordon/local-nets.sh – local networks (see that script)
$head"
rc=0; new=0
for f in geo int; do
  if [ "$f" = geo ]; then replace "$OUT" "$top${geo:+
$geo}"; else replace "$INT" "$top${note:+
# $note}
$int"; fi
  case $? in 0) new=1 ;; 2) rc=1 ;; esac
done
if [ "$new" = 1 ]; then
  [ -z "$bad" ] || log "ERROR: $bad"
  [ -z "$note" ] || log "$note"
  log "local: $(printf '%s\n' "$int" | sed -n 's/ 1;$//p' | tr '\n' ' ')"
fi
exit $rc
