#!/bin/sh
# Log rotation for the files in /var/log/nginx (Cordon → Settings › System › Logs).
#   logs.sh auto    rotate every file over the size limit (watch.sh, every few seconds)
#   logs.sh rotate  rotate every non-empty file now
#   logs.sh strip   remove ModSecurity audit logs that still contain request headers, i.e. cookies (written before v1.1.2;
#                   90-cordon.sh, before nginx starts – the dashboard has read them already)
#   logs.sh purge   delete the old copies (file.log.N); a .1 younger than 5 minutes stays, the monitor may still read it
# Settings: /etc/nginx/control/logs.conf (max_mb=5…1000, keep=0…9), written by the control agent; without the file or
# with an invalid value: 50 MB and one old copy (the behaviour before the setting existed).
# keep=0 empties a file instead of moving it. cordon-scripts.log is always emptied (its writers keep the file open).
# Only regular files directly in the folder are touched, never links. Output: one line per changed file.
set -u
DIR=${CORDON_LOG_DIR:-/var/log/nginx}
CONF=/etc/nginx/control/logs.conf
MAX_MB=50
KEEP=1
if [ -f "$CONF" ] && [ ! -L "$CONF" ]; then
  v=$(sed -n 's/^max_mb=\([1-9][0-9]\{0,3\}\)$/\1/p' "$CONF" | head -n 1)
  if [ -n "$v" ] && [ "$v" -ge 5 ] && [ "$v" -le 1000 ]; then MAX_MB=$v; fi
  v=$(sed -n 's/^keep=\([0-9]\)$/\1/p' "$CONF" | head -n 1)
  if [ -n "$v" ]; then KEEP=$v; fi
fi
MAX=$((MAX_MB * 1048576))

reopen=0; reload=0
# file → file.1 → … → file.KEEP; copies beyond KEEP are removed
rotate_one() {
  f=$1
  case "$f" in
    *cordon-scripts.log) : > "$f"; echo "emptied ${f##*/}"; return;;
  esac
  if [ "$KEEP" -eq 0 ]; then : > "$f"; echo "emptied ${f##*/}"; return; fi
  i=$KEEP
  while [ "$i" -gt 1 ]; do
    p=$((i - 1))
    if [ -f "$f.$p" ] && [ ! -L "$f.$p" ]; then mv -f "$f.$p" "$f.$i"; fi
    i=$p
  done
  mv -f "$f" "$f.1"
  echo "rotated ${f##*/}"
  # ModSecurity opens its audit log when the configuration is loaded – a reopen does not reach it
  case "$f" in *modsec_audit.log) reload=1;; *) reopen=1;; esac
}

# copies above KEEP (also after KEEP was lowered); purge: all of them
trim() {
  limit=$1
  for c in "$DIR"/*.log.[0-9] "$DIR"/*.log.[0-9][0-9]; do
    [ -f "$c" ] && [ ! -L "$c" ] || continue
    n=${c##*.log.}
    [ "$n" -gt "$limit" ] || continue
    if [ "$limit" -eq 0 ] && [ "$n" -eq 1 ] && [ -n "$(find "$c" -mmin -5 2>/dev/null)" ]; then continue; fi
    rm -f "$c" && echo "deleted ${c##*/}"
  done
}

cmd=${1:-auto}
case "$cmd" in
  auto|rotate)
    for f in "$DIR"/*.log; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      size=$(stat -c %s "$f" 2>/dev/null || echo 0)
      if [ "$cmd" = rotate ]; then [ "$size" -gt 0 ] || continue; else [ "$size" -gt "$MAX" ] || continue; fi
      rotate_one "$f"
    done
    trim "$KEEP"
    ;;
  purge) trim 0 ;;
  strip)
    # only the real JSON key matches: the same text inside a request is written with escaped quotes
    for f in "$DIR"/modsec_audit.log "$DIR"/modsec_audit.log.[0-9] "$DIR"/modsec_audit.log.[0-9][0-9]; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      grep -Fq ',"headers":{"' "$f" 2>/dev/null || continue
      rm -f "$f" && echo "removed ${f##*/} (contained request headers)"
    done
    exit 0
    ;;
  *) echo "usage: logs.sh auto|rotate|strip|purge" >&2; exit 2 ;;
esac

if [ "$reload" -eq 1 ]; then
  if nginx -t -q 2>/dev/null; then nginx -s reload; else nginx -s reopen; fi
elif [ "$reopen" -eq 1 ]; then
  nginx -s reopen
fi
exit 0
