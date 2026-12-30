#!/bin/sh
# Networks nginx shares with the applications (Docker networks) are NOT "internal".
#
# The template counts every private address as internal: no country filter, no rate limits, lockdown and maintenance do
# not apply. That is meant for the LAN and the VPN. But nginx also sits in one Docker network per application, and those
# use private addresses too – an application that was taken over could reach nginx from there and would pass as LAN.
# This script lists every network this container is attached to, except the LAN (LAN_SUBNET from .env), as
# "<network> 0;" – included in the geo blocks $geo_ok and $cordon_internal of default.conf.template, where the more
# specific prefix wins. Requests from those networks get no answer (444), like any address the country filter rejects.
#
# On a rented server (NET_MODE=hosted) nginx has no address in a LAN: port 443 is published on the public address and Docker
# keeps the address of the visitor. Every attached network is listed then, also the one nginx is published through: a
# request that carries the address of its gateway came from the server itself or through a proxy of Docker, not from a LAN.
#
# Otherwise nothing is excluded (empty list, behaviour as before) when LAN_SUBNET is missing, not a network, or not one of
# this container's networks.
# Called by the entrypoint before nginx starts and by watch.sh every few seconds (a network connected later is picked
# up without a restart). Writes only when the content changes.
#   sh app-nets.sh [output file]
set -u
OUT=${1:-/etc/nginx/conf.d/cordon-app-nets.inc}
log() { echo "[cordon-nets] $*"; }
# an IPv4 network as nginx's geo block accepts it (octets 0–255, prefix 0–32) – anything else is never written
OCT='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
is_net() { printf '%s\n' "$1" | grep -Eq "^($OCT\.){3}$OCT/([0-9]|[12][0-9]|3[0-2])\$"; }

lan=${LAN_SUBNET:-}
# directly attached IPv4 networks: "<network>/<prefix> dev <if> …" (no "default", no "via")
nets=$(ip -4 route show 2>/dev/null | awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ && $2 == "dev" { print $1 }' | sort -u)
why=""
if [ "${NET_MODE:-lan}" = hosted ]; then lan=""   # no LAN: nothing is spared
elif [ -z "$lan" ]; then why="LAN_SUBNET is not set"
elif ! is_net "$lan"; then why="LAN_SUBNET is not an IPv4 network"
elif ! printf '%s\n' "$nets" | grep -qxF "$lan"; then why="LAN_SUBNET $lan is not a network of this container"
fi

new="# written by /opt/cordon/app-nets.sh – networks shared with applications, never internal (see that script)"
if [ -z "$why" ]; then
  for n in $nets; do
    [ "$n" = "$lan" ] && continue
    is_net "$n" || continue
    new="$new
$n 0;"
  done
else
  new="$new
# none: $why"
fi

old=$(cat "$OUT" 2>/dev/null || true)
[ "$new" = "$old" ] && [ -f "$OUT" ] && exit 0
tmp="$OUT.$$.tmp"
if printf '%s\n' "$new" > "$tmp" && mv -f "$tmp" "$OUT"; then
  if [ -n "$why" ]; then log "no application network excluded – $why"
  else log "not internal: $(printf '%s\n' "$new" | sed -n 's/ 0;$//p' | tr '\n' ' ')"; fi
else
  rm -f "$tmp"; log "ERROR: could not write $OUT"; exit 1
fi
