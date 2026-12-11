#!/bin/sh
# Extra local networks (LOCAL_NETS from .env, Cordon → Settings → System): treated like the private networks in
# the geo blocks $geo_ok and $cordon_internal of default.conf.template – no country filter, no rate limits, no bot check,
# lockdown and maintenance let them in, and so do sites set to "local network only". Meant for a VPN outside the private
# ranges (e.g. 100.64.0.0/10 for Tailscale) or a fixed office address.
# The value was checked by the dashboard, the control agent and setup.sh; it is checked here once more and written only
# when every entry passes (otherwise nothing is local in addition – fail closed). Networks shared with applications are
# included after this file and win (scripts/app-nets.sh). Called by the entrypoint before nginx starts.
#   sh local-nets.sh [output file]
set -u
OUT=${1:-/etc/nginx/conf.d/cordon-local-nets.inc}
log() { echo "[cordon-local] $*"; }
OCT='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
# IPv4 address or network /8–/32; IPv6 address or network /16–/128 (characters and shape – the agent checked the rest)
ok4() { printf '%s\n' "$1" | grep -Eq "^($OCT\.){3}$OCT(/([89]|[12][0-9]|3[0-2]))?\$"; }
ok6() { printf '%s\n' "$1" | grep -Eq '^[0-9a-f:]{2,39}(/(1[6-9]|[2-9][0-9]|1[01][0-9]|12[0-8]))?$' && case $1 in *:*) true ;; *) false ;; esac; }

v=${LOCAL_NETS:-}
new="# written by /opt/cordon/local-nets.sh from LOCAL_NETS – extra local networks (see that script)"
why=""
if [ -z "$v" ]; then why="none"
elif [ "${#v}" -gt 1000 ] || ! printf '%s' "$v" | grep -Eq '^[0-9a-f:./]+( [0-9a-f:./]+){0,19}$'; then why="LOCAL_NETS is invalid – none used"
else
  for n in $v; do   # characters checked above: no globbing possible
    if ok4 "$n" || ok6 "$n"; then new="$new
$n 1;"
    else why="LOCAL_NETS entry $n is invalid – none used"; break; fi
  done
fi
[ -n "$why" ] && new="# written by /opt/cordon/local-nets.sh from LOCAL_NETS – extra local networks (see that script)
# $why"

tmp="$OUT.$$.tmp"
if printf '%s\n' "$new" > "$tmp" && mv -f "$tmp" "$OUT"; then
  case $why in none) ;; "") log "local in addition: $(printf '%s\n' "$new" | sed -n 's/ 1;$//p' | tr '\n' ' ')" ;; *) log "ERROR: $why" ;; esac
else
  rm -f "$tmp"; log "ERROR: could not write $OUT"; exit 1
fi
