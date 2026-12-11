#!/bin/sh
# Adds or removes one address in a block list that nginx includes ("<ip> 1;" per line).
#   sh /data/action.d/blocklist.sh ban|unban <file> <ip>
# Used by nginx-deny.conf (all jails write to the same file, each in its own thread) and by cordon-control for unban.
# Every change holds a lock on <file>.lock, so a ban appended meanwhile is never lost by an unban rewriting the file.
set -u
op=${1:-} file=${2:-} ip=${3:-}
case "$ip" in ""|*[!0-9A-Fa-f:.]*) echo "blocklist.sh: not a plain IP address: $ip" >&2; exit 2 ;; esac
case "$file" in /blocklist/*.conf) ;; *) echo "blocklist.sh: unexpected file: $file" >&2; exit 2 ;; esac
[ -L "$file" ] && { echo "blocklist.sh: $file is a link – refusing" >&2; exit 2; }

if command -v flock >/dev/null 2>&1; then
  exec 9>>"$file.lock"
  # BusyBox flock (the Fail2Ban image) knows no -w: wait without a timeout – Fail2Ban's action timeout still applies
  flock 9 || { echo "blocklist.sh: lock on $file not available" >&2; exit 1; }
fi

case "$op" in
  ban)
    grep -qxF "$ip 1;" "$file" 2>/dev/null || echo "$ip 1;" >> "$file" ;;
  unban)
    [ -f "$file" ] || exit 0
    tmp="$file.$$.tmp"
    grep -vxF "$ip 1;" "$file" > "$tmp"
    rc=$?
    # 0 = lines kept, 1 = nothing left; anything else is a read error – then leave the list untouched
    if [ "$rc" -le 1 ]; then cat "$tmp" > "$file"; fi
    rm -f "$tmp"
    [ "$rc" -le 1 ] ;;
  *) echo "blocklist.sh: ban|unban expected" >&2; exit 2 ;;
esac
