#!/bin/sh
# Download country lists (IPv4 + IPv6) for geo blocking – on start, daily, and within 30 s after the country filter
# was changed in Cordon. Source: ipdeny.com (aggregated zones per country). On errors the last good list stays active.
#
# Country filter: control/geo.policy (written by Cordon, Settings → Countries) or, without it, GEO_ALLOW from .env.
#   mode=allow  only the listed countries get through  → listed networks "1", everything else falls to "default 0"
#   mode=block  all countries except the listed ones   → 0.0.0.0/0 and ::/0 "1", listed networks "0" (more specific wins)
# Private networks (LAN, VPN) are allowed in the nginx template either way.
log() { echo "[cordon-geo] $*"; }
GEO=/etc/nginx/geo
POLICY=/etc/nginx/control/geo.policy

# prints "<mode> <CC CC …>": the dashboard's choice when the file is a regular file in the expected form, else GEO_ALLOW
policy() {
  if [ -f "$POLICY" ] && [ ! -L "$POLICY" ]; then
    body=$(head -c 4096 "$POLICY" 2>/dev/null)
    m=$(printf '%s\n' "$body" | grep -E '^mode=(allow|block)$' | head -1 | cut -d= -f2)
    c=$(printf '%s\n' "$body" | grep -E '^countries=([A-Z]{2}( [A-Z]{2}){0,249})?$' | head -1 | cut -d= -f2)
    # the countries line must be well-formed itself – a broken line must never turn into "block nothing" (= open)
    if [ -n "$m" ] && printf '%s\n' "$body" | grep -qE '^countries=([A-Z]{2}( [A-Z]{2}){0,249})?$'; then
      if [ "$m" = "block" ] || [ -n "$c" ]; then echo "$m $c"; return; fi
    fi
    [ "${1:-}" = "quiet" ] || log "control/geo.policy is not in the expected form – using GEO_ALLOW" >&2
  fi
  c=""
  for cc in $(echo "${GEO_ALLOW:-DE}" | tr 'a-z' 'A-Z'); do
    case "$cc" in [A-Z][A-Z]) c="$c $cc";; *) log "GEO_ALLOW: ignoring \"$cc\"" >&2;; esac
  done
  [ -n "$c" ] || c=" DE"
  echo "allow$c"
}

sleep 5
while :; do
  sig=$(policy)
  mode=${sig%% *}
  case "$sig" in *" "*) list=${sig#* };; *) list="";; esac
  if [ "$mode" = "block" ]; then val="0"; word="blocked"; else val="1"; word="allowed"; fi
  tmp=$(mktemp)
  : > "$tmp.raw"
  ok=1
  for cc in $list; do
    c=$(echo "$cc" | tr 'A-Z' 'a-z')
    if wget -q -T 30 -O - "https://www.ipdeny.com/ipblocks/data/aggregated/${c}-aggregated.zone" >> "$tmp.raw" 2>/dev/null; then :; else ok=0; log "IPv4 list for $cc not reachable"; fi
    wget -q -T 30 -O - "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/${c}-aggregated.zone" >> "$tmp.raw" 2>/dev/null || log "IPv6 list for $cc not reachable"
  done
  # keep valid networks only
  # IPv4: four octets 0-255, prefix 8-32; IPv6: hex groups, prefix 12-128. Anything broader (0.0.0.0/0, ::/0)
  # or malformed is dropped – it would open geo blocking or make nginx -t fail for every later reload.
  # IPv6 is checked for real address syntax (1-4 hex digits per group, 8 groups or one "::"), not just characters:
  # ":::/64" or nine groups would pass a character check and break nginx -t.
  awk -F/ -v val="$val" 'function v6(a,   n, g, i, e, dc) {
      if (a !~ /^[0-9a-fA-F:]+$/ || a ~ /:::/) return 0
      dc = gsub(/::/, "::", a); if (dc > 1) return 0
      if (a ~ /^:[^:]/ || a ~ /[^:]:$/) return 0
      n = split(a, g, ":"); e = 0
      for (i = 1; i <= n; i++) { if (g[i] == "") continue; if (length(g[i]) > 4) return 0; e++ }
      if (dc && e == 7 && a ~ /::$/) return 0   # "1:2:3:4:5:6:7::" – nginx rejects it (invalid network)
      return dc ? (e <= 7) : (e == 8)
    }
    NF==2 && $2 ~ /^[0-9]+$/ {
      if ($1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { n=split($1,o,"."); ok=($2>=8 && $2<=32); for(i=1;i<=4;i++) if (o[i]>255) ok=0; if (ok) print $0 " " val ";"; }
      else if ($2>=12 && $2<=128 && v6($1)) print $0 " " val ";";
    }' "$tmp.raw" > "$tmp"
  rm -f "$tmp.raw"
  lines=$(wc -l < "$tmp")
  # enough networks? An allow list must be substantial (a truncated one would shut out real visitors);
  # a block list needs at least one network per listed country set, an empty block list means "no country is blocked"
  if [ "$mode" = "block" ]; then
    if [ -z "$list" ] || [ "$lines" -gt 0 ]; then enough=1; else enough=0; fi
  else
    if [ "$lines" -gt 100 ]; then enough=1; else enough=0; fi
  fi
  # the fail-open seed from 90-cordon.sh (all of IPv4) is replaced by any usable list, even if one country failed –
  # a partial list is closer to the intent than "everyone"; a real list is only replaced by a complete one
  seed=0; head -1 "$GEO/allow.conf" 2>/dev/null | grep -qE '^(# (cordon|edge): fail-open seed|0\.0\.0\.0/0 1;$)' && seed=1   # also the unmarked seed of older versions
  head=$(echo "$list" | sed 's/^ *//')
  if { [ "$ok" = "1" ] || [ "$seed" = "1" ]; } && [ "$enough" = "1" ] \
     && { echo "# $word countries: $head – updated $(date '+%Y-%m-%d %H:%M')"
          if [ "$mode" = "block" ]; then echo "0.0.0.0/0 1;"; echo "::/0 1;"; fi
          cat "$tmp"; } > "$GEO/allow.conf.new" \
     && [ "$(wc -l < "$GEO/allow.conf.new")" -gt "$lines" ]; then
    mv "$GEO/allow.conf.new" "$GEO/allow.conf"
    log "country list updated: $word ${head:-(none)} ($lines networks)"
    wait=86400
  else
    rm -f "$GEO/allow.conf.new"
    log "country list NOT updated (download failed) – the previous one stays active"
    [ "$seed" = "1" ] && log "WARNING: geo blocking is still OPEN (fail-open seed, no country list loaded yet)"
    wait=600
  fi
  rm -f "$tmp"
  # next run: daily (after errors in 10 minutes) – or as soon as the country filter changes in Cordon
  n=0
  while [ "$n" -lt "$wait" ]; do
    sleep 30; n=$((n + 30))
    [ "$(policy quiet)" != "$sig" ] && { log "country filter changed in Cordon – loading the lists"; break; }
  done
done
