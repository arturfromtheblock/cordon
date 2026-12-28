#!/bin/sh
# Runs inside a container that sees only the target folder (/out); started by backup.sh with the collected files on
# standard input:  store NAME RECIPIENT KEEP BYTES  → prints the size of the finished file.
# Exit codes: 10 not writable · 11 not stored completely · 12 encryption failed · 13 input cut off (BYTES expected)
set -u
umask 022   # the file is encrypted: Cloud Sync and the like may read it as a normal user
OUT=${CORDON_OUT:-/out}; TMP=${CORDON_TMP:-/tmp}
name=$1; recipient=$2; keep=$3; bytes=$4
part=${OUT:?}/.${name:?}.partial
# left by a run that was killed
find "${OUT:?}" -maxdepth 1 -type f -name '.cordon-*.age.partial' -mmin +120 -delete 2>/dev/null
( set -C; : > "$part" ) 2>/dev/null || exit 10
{ tee /dev/fd/3 | wc -c > "$TMP/in"; } 3>&1 | { age -r "$recipient"; echo $? > "$TMP/rc"; } | tee "$part" 2>/dev/null | sha256sum > "$TMP/sent"
if [ "$(cat "$TMP/rc")" != 0 ]; then rm -f "${part:?}"; exit 12; fi
# the sender died half-way: age cannot tell that from the end of the data
if [ "$(tr -cd '0-9' < "$TMP/in")" != "$bytes" ]; then rm -f "${part:?}"; exit 13; fi
sync 2>/dev/null
sha256sum < "$part" > "$TMP/stored" 2>/dev/null
if ! cmp -s "$TMP/sent" "$TMP/stored" || ! [ -s "$part" ]; then rm -f "${part:?}"; exit 11; fi
mv -f "$part" "$OUT/$name" 2>/dev/null || { rm -f "${part:?}"; exit 10; }
# keep the last one of each of the newest KEEP days, so many backups on one day cannot push out the older ones; the names
# sort by date, and only files with a name this script gives count
ls -1 "$OUT" | grep -E '^cordon-[0-9]{8}-[0-9]{6}\.age$' | sort -r | awk -v keep="$keep" '{ d = substr($0, 8, 8) } d != last { last = d; n++; if (n <= keep) next } { print }' | while read -r old; do
  if [ -f "$OUT/$old" ] && [ ! -L "$OUT/$old" ]; then rm -f "${OUT:?}/${old:?}"; fi
done
wc -c < "$OUT/$name"
