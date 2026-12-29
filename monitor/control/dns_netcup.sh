#!/usr/bin/env sh
# shellcheck disable=SC2154,SC2020  # variables of acme.sh and of its netcup script
# Placed next to the netcup script of acme.sh as /acmebin/dnsapi/dns_netcup: acme.sh looks for a name without ".sh" first, so
# certificates keep "dns_netcup" as their provider, also after going back to an older version of Cordon.
#
# netcup answers the question for one domain with every domain of the account that ends with the same letters, and the script
# of acme.sh takes the first one: the record then lands at another domain, or nowhere (acme.sh issue 7544, open in December
# 2026). Here the answer is reduced to the domain that was asked for. Everything else is done by the script of acme.sh.
# Not needed any more once a release of acme.sh compares the names itself.
. "$_SCRIPT_HOME/dnsapi/dns_netcup.sh"

# method endpoint [data] → $response
_nc_rest() {
  export _H1="Authorization: Bearer $NC_Apikey"
  export _H2="" _H3="" _H4="" _H5=""
  if [ "$1" = GET ]; then response=$(_get "$_nc_endrest/$2"); else response=$(_post "$3" "$_nc_endrest/$2" "" "$1" "application/json"); fi || return
  case "$1 $2" in "GET domain?fqdn="*) ;; *) return 0 ;; esac
  _contains "$response" '"success": *true' || return 0
  # one entry per line, only the one with exactly this name; none = not a domain of this account, the search goes on above it
  _nc_one=$(printf '%s' "$response" | tr -d '\r\n' | tr '{}' '\n\n' | awk -v d="${2#domain?fqdn=}" '
    { l = $0; gsub(/[ \t]/, "", l) } index(tolower(l), "\"fqdn\":\"" tolower(d) "\"") { print; exit }')
  response="{\"success\": true, \"data\": [${_nc_one:+{$_nc_one\}}]}"
}
