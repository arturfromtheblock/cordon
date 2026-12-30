#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Test or restore an encrypted backup of Cordon (run as root)
#
#   sudo ./restore.sh --check FILE       → decrypts the backup and tests what is in it; changes nothing
#   sudo ./restore.sh FILE               → restores it into a fresh copy of Cordon; refused where Cordon is set up already
#   … --key-file KEY                     → reads the private key from a file instead of asking for it
#   … --yes                              → does not ask before restoring files that can run commands as root (see below)
#
# On a new server:
#   git clone https://github.com/arturfromtheblock/cordon.git && cd cordon
#   sudo ./restore.sh /path/to/cordon-YYYYMMDD-HHMMSS.age
# and then the commands it prints. The private key (AGE-SECRET-KEY-1…) is the one the dashboard showed when the backup was
# set up; without it nobody can open the file. It is never written to disk here and does not appear in the process list.
#
# Encryption keeps others from reading a backup; it does not prove who made it. Whoever knows the public key and may write
# into the folder with the backups can put a file of their own there. Restore only files from a place you trust. Parts that
# could run commands as root (docker-compose.override.yml, unusual lines or names in .env, commands for acme.sh or Fail2Ban,
# another key for later backups) are listed and need a "yes".
# ─────────────────────────────────────────────────────────────
set -eu
FROM=$(pwd)
cd "$(dirname "$0")"
umask 077
AGENT_IMAGE=${CORDON_AGENT_IMAGE:-cordon-control:latest}

CHECK=0; YES=0; FILE=; KEYFILE=
while [ $# -gt 0 ]; do
  case $1 in
    --check) CHECK=1 ;;
    --yes) YES=1 ;;
    --key-file) shift; KEYFILE=${1:-}; [ -n "$KEYFILE" ] || { echo "--key-file needs a file"; exit 2; } ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1  (see: ./restore.sh --help)"; exit 2 ;;
    *) [ -z "$FILE" ] || { echo "Only one file, please."; exit 2; }; FILE=$1 ;;
  esac
  shift
done
[ -n "$FILE" ] || { echo "Which backup?  sudo ./restore.sh [--check] /path/to/cordon-….age"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Run as root:  sudo ./restore.sh …"; exit 1; }
case $FILE in /*) ;; *) FILE=$FROM/$FILE ;; esac
case $KEYFILE in /*|"") ;; *) KEYFILE=$FROM/$KEYFILE ;; esac

W=; TTY=0
cleanup() {
  if [ "$TTY" = 1 ]; then stty echo 2>/dev/null || true; fi
  if [ -n "$W" ]; then rm -rf "${W:?}"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
die() { echo; echo "$1" >&2; echo "Nothing was changed." >&2; exit 1; }

[ -f "$FILE" ] || die "$FILE does not exist."
[ "$(head -c 21 "$FILE" | tr -d '\0')" = "age-encryption.org/v1" ] || die "$FILE is not an encrypted backup of Cordon."

# ── only into a fresh copy ───────────────────────────────────
if [ "$CHECK" = 0 ]; then
  found=
  for p in .env monitor/.env monitor/data/monitor.db data/control/sites.json data/agent/backup.env data/acme/account.conf; do
    if [ -e "$p" ] || [ -L "$p" ]; then found="$found $p"; fi
  done
  for c in cordon-nginx cordon-fail2ban cordon-acme cordon-login cordon-monitor cordon-control; do
    # "container": an image of that name (cordon-control, built below) does not count
    if docker container inspect "$c" >/dev/null 2>&1; then found="$found $c"; fi
  done
  [ -z "$found" ] || die "Cordon is already set up here (found:$found). A backup is restored only into a fresh copy, so nothing is overwritten."
fi

# age and Node come from the control agent's image; on a new server it is built first
has_tools() { docker run --rm --network none --entrypoint sh "$AGENT_IMAGE" -c 'command -v age && command -v node' >/dev/null 2>&1; }
if ! has_tools; then
  echo "Building the image with the decryption tool (once) …"
  docker build -q -t "$AGENT_IMAGE" monitor/control >/dev/null || die "The image could not be built – is Docker running and the internet reachable?"
  has_tools || die "The image $AGENT_IMAGE does not contain the decryption tool."
fi

# ── private key ──────────────────────────────────────────────
if [ -n "$KEYFILE" ]; then
  [ -f "$KEYFILE" ] || die "$KEYFILE does not exist."
  KEY=$(grep -m 1 '^[[:space:]]*AGE-SECRET-KEY-1' "$KEYFILE" || true)
else
  printf 'Private key (AGE-SECRET-KEY-1…, not shown while typing): '
  if [ -t 0 ] && stty -echo 2>/dev/null; then TTY=1; fi
  KEY=; read -r KEY || true
  if [ "$TTY" = 1 ]; then stty echo 2>/dev/null || true; TTY=0; fi
  echo
fi
KEY=$(printf '%s' "$KEY" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
printf '%s\n' "$KEY" | grep -Eq '^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}$' || die "This is not a private key of a backup (it starts with AGE-SECRET-KEY-1 and has 74 characters)."

# ── decrypt into a folder only root can open ─────────────────
if [ -L data ] || { [ -e data ] && [ ! -d data ]; }; then die "data is not a plain folder."; fi
if [ -L data/.cordon-work ] || { [ -e data/.cordon-work ] && [ ! -d data/.cordon-work ]; }; then die "data/.cordon-work is not a plain folder."; fi
[ -d data ] || mkdir -m 755 data
mkdir -p data/.cordon-work && chmod 700 data/.cordon-work
W=$(mktemp -d data/.cordon-work/restore.XXXXXX)
echo "Decrypting …"
# the key travels as the first line of standard input: not an argument, not a variable, not a file on this server
rc=0
{ printf '%s\n' "$KEY"; cat -- "$FILE"; } | docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp --entrypoint sh "$AGENT_IMAGE" -c 'umask 077; t=${CORDON_TMP:-/tmp}; IFS= read -r k; printf "%s\n" "$k" > "$t/key"; age -d -i "$t/key" && echo "pub $(age-keygen -y "$t/key" 2>/dev/null)" >&2' \
  > "$W/all.tar" 2>"$W/said" || rc=$?
KEY=
if [ "$rc" != 0 ] || [ ! -s "$W/all.tar" ]; then
  if grep -qi 'no identity matched' "$W/said"; then die "This key does not belong to this backup."; fi
  die "The backup could not be decrypted – the file is damaged or incomplete."
fi
PUB=$(sed -n 's/^pub //p' "$W/said" | head -n 1)   # the public key that belongs to the private key just typed
mkdir "$W/in"
tar -C "$W/in" -xpf "$W/all.tar" --numeric-owner || die "The backup could not be unpacked."
rm -f "${W:?}/all.tar"

# ── what is in it ────────────────────────────────────────────
M=$W/in/cordon-backup/manifest
{ [ -f "$M" ] && [ ! -L "$M" ] && [ "$(head -n 1 "$M")" = "cordon-backup 1" ]; } || die "The file was decrypted, but it is not a backup of Cordon (or one of a newer version)."
field() { sed -n "s/^$1 //p" "$M" | head -n 1 | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-200; }
CREATED=$(field created); VERSION=$(field version); PAGES=$(field pages)
case /$PAGES/ in
  //) ;;
  //*|*/../*|*/./*|/data/*|/monitor/*|/fail2ban/*|/nginx/*|/.git/*) die "The backup names an unexpected folder ($PAGES)." ;;
esac
# a folder of the operator's own: never a file, and never something this copy of Cordon brings along (setup.sh, modsecurity …)
if [ -n "$PAGES" ] && { [ ! -d "$W/in/$PAGES" ] || [ -L "$W/in/$PAGES" ] || { [ "$CHECK" != 1 ] && { [ -e "$PAGES" ] || [ -L "$PAGES" ]; }; }; }; then
  die "The backup names an unexpected folder ($PAGES)."
fi
# only the paths backup.sh collects, only files and folders: whoever knows the public key could have made this file
known() {
  case $1 in
    .env|monitor/.env|docker-compose.override.yml|monitor/docker-compose.override.yml|branding|cordon-backup) return 0 ;;
    data/control|data/agent|data/acme|data/certs|data/sitecerts|data/ingest|data/blocklist|data/login/config) return 0 ;;
    fail2ban/jail.d/cordon.local) return 1 ;;
    fail2ban/jail.d/*/*) return 1 ;;
    fail2ban/jail.d/*.local) return 0 ;;
  esac
  [ -n "$PAGES" ] && [ "$1" = "$PAGES" ]
}
parent() { # a folder that only leads to known paths
  case $1 in monitor|data|data/login|fail2ban|fail2ban/jail.d) return 0 ;; esac
  case $PAGES in "$1"/*) return 0 ;; esac
  return 1
}
: > "$W/take"
walk() { # FOLDER-IN-BACKUP → fills $W/take
  find "$W/in${1:+/$1}" -mindepth 1 -maxdepth 1 | while IFS= read -r e; do
    r=${e#"$W/in/"}
    if known "$r"; then printf '%s\n' "$r" >> "$W/take"
    elif parent "$r" && [ -d "$e" ] && [ ! -L "$e" ]; then walk "$r"
    else echo "Unexpected in the backup: $r" >> "$W/bad"; fi
  done
}
walk ""
if [ -f "$W/bad" ]; then tr -cd '[:print:]\n' < "$W/bad" | head -n 20 >&2; die "This file was not made by backup.sh."; fi
LINKS=$(find "$W/in" ! -type f ! -type d | wc -l)
if [ "$LINKS" -gt 0 ]; then
  echo "NOTE: $LINKS links or special files in the backup are left out."
  find "$W/in" ! -type f ! -type d -delete
fi
find "$W/in" -type f -perm /6000 -exec chmod ug-s {} +

DB=$W/in/cordon-backup/monitor.db
{ [ -f "$DB" ] && [ -f "$W/in/.env" ] && [ -f "$W/in/monitor/.env" ]; } || die "The backup is incomplete (database or settings are missing)."
FACTS=$(docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp --entrypoint node \
  "$AGENT_IMAGE" --no-warnings --input-type=module -e "$(cat monitor/db-check.mjs)" < "$DB") || die "The database in the backup is damaged."
FACTS=$(printf '%s' "$FACTS" | tr -cd 'a-z0-9 ,')
sed -n 's/^has //p' "$M" | while IFS= read -r p; do
  [ -e "$W/in/$p" ] || printf '%s\n' "$p" | tr -cd '[:print:]\n'
done > "$W/missing"
[ ! -s "$W/missing" ] || die "The backup is incomplete, missing: $(tr '\n' ' ' < "$W/missing")"
CERTS=$(find "$W/in/data/certs" "$W/in/data/sitecerts" -name fullchain.pem 2>/dev/null | wc -l)
FILES=$(find "$W/in" -type f | wc -l)
echo
echo "Backup of   $CREATED"
echo "Version     ${VERSION:-unknown}"
echo "Database    intact: $FACTS"
echo "Files       $FILES, among them $CERTS certificates"

# what root runs later: Compose reads the override files (they can mount any folder), setup.sh reads .env as shell text
odd() { # FILE → the lines that are more than NAME=value
  awk -v q="'" 'BEGIN { v = "(" q "[^" q "]*" q "|\"[^\"$`\\\\]*\"|[^][:space:]\"$`\\\\;&|<>()#" q "]*)" }
    /^[ \t\r]*(#.*)?$/ { next } $0 !~ ("^[A-Za-z_][A-Za-z0-9_]*=" v "[ \t\r]*([ \t]#.*)?$") { printf "%s ", NR }' "$1"
}
# names no version of Cordon writes (PATH, LD_PRELOAD, DOCKER_HOST …), and those that decide which files Compose reads or
# where root writes, unless they have the value setup.sh gives them
foreign() { # FILE EXAMPLE → the names
  awk -v ex="$2" 'BEGIN { while ((getline l < ex) > 0) if (match(l, /^#? ?[A-Z][A-Z0-9_]*=/)) { k = substr(l, 1, RLENGTH - 1); sub(/^#? ?/, "", k); ok[k] = 1 }
      ok["COMPOSE_FILE"] = 1 }
    match($0, /^[A-Za-z_][A-Za-z0-9_]*=/) { k = substr($0, 1, RLENGTH - 1); v = substr($0, RLENGTH + 1); sub(/[ \t\r]+(#.*)?$/, "", v); gsub(/^["\047]|["\047]$/, "", v)
      if (!(k in ok) || (k == "COMPOSE_FILE" && v != "" && v != "docker-compose.yml" && v != "docker-compose.yml:docker-compose.hosted.yml") ||
          (k == "CORDON_DATA_DIR" && v != "" && v != "../data") || (k == "PAGES_DIR" && v ~ /^\/|(^|\/)\.\.(\/|$)/)) printf "%s ", k }' "$1"
}
# acme.sh reads its .conf files as shell text and runs the commands named in them, in the certificate container
acme() { # → the files that hold more than Cordon writes
  find "$W/in/data/acme" -type f \( -name '*.conf' -o -name '*.sh' \) 2>/dev/null | sort | while IFS= read -r f; do
    r=$(awk -F= '/^Le_ReloadCmd=/ { gsub(/^[^=]*=|\047|__ACME_BASE64__(START|END)_/, ""); print }' "$f" | base64 -d 2>/dev/null | tr '\n' ' ')
    case $f in *.sh) ;; *) if [ -z "$(odd "$f")" ] && ! grep -Eq "^Le_(Pre|Post|Renew)Hook=['\"]?[^'\"]" "$f" && printf '%s\n' "$r" | awk '{ gsub(/;|&&|\|\|/, " ")
      for (i = 1; i <= NF; i++) if ($i !~ /^(chmod|chown|-h|for|f|in|do|done|if|then|fi|echo|exit|\[|\]|!|-L|-f|"?\$f"?|[0-9:]+|\/(certs|sitecerts)\/[A-Za-z0-9._\/-]+|is|not|a|plain|file")$/) exit 1 }'; then continue; fi ;; esac
    printf '%s\n' "${f#"$W/in/"}" | tr -cd '[:print:]\n'
  done
}
RISK=
for p in docker-compose.override.yml monitor/docker-compose.override.yml; do [ ! -f "$W/in/$p" ] || RISK="$RISK
  $p"; done
for p in .env monitor/.env; do
  l=$(odd "$W/in/$p"); [ -z "$l" ] || RISK="$RISK
  $p, line $l"
  l=$(foreign "$W/in/$p" "${p%.env}.env.example"); [ -z "$l" ] || RISK="$RISK
  $p: $l"
done
l=$(acme | sed 's/^/  /'); [ -z "$l" ] || RISK="$RISK
$l"
# Cordon's own jail files hold numbers and addresses only; Fail2Ban also runs commands named in such a file
for f in "$W/in/fail2ban/jail.d"/*.local; do
  [ -f "$f" ] && grep -Eiq '^[[:space:]]*([a-z_.]*(action|command)[a-z_.]*|before|after)[[:space:]]*[=:]' "$f" || continue
  RISK="$RISK
  fail2ban/jail.d/$(basename "$f" | tr -cd '[:print:]')"
done
# later backups are encrypted for the key in this file: it has to be the one that just opened this backup
if [ -f "$W/in/data/agent/backup.env" ] && [ "$(sed -n 's/^RECIPIENT=//p' "$W/in/data/agent/backup.env" | sort -u)" != "$PUB" ]; then
  RISK="$RISK
  data/agent/backup.env: later backups would open with another key than this one"
fi
if [ -n "$RISK" ]; then
  echo
  echo "These parts can run commands as root on this server or in its containers, or let others read its secrets:$RISK"
  echo "They are fine if they are your own. A backup does not prove who made it."
fi

if [ "$CHECK" = 1 ]; then
  echo
  echo "The backup is complete and can be restored. Nothing was changed."
  exit 0
fi

# ── version: the database only moves forward ─────────────────
OWNER=$(stat -c %U .)
if [ "$OWNER" != root ]; then HAVE=$(sudo -u "$OWNER" git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true)
else HAVE=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true); fi
older() { printf '%s %s\n' "${1#v}" "${2#v}" | awk '{ split($1, a, "."); split($2, b, "."); for (i = 1; i <= 3; i++) if (a[i] + 0 != b[i] + 0) exit !(a[i] + 0 < b[i] + 0); exit 1 }'; }
BASE=$(printf '%s\n' "$VERSION" | sed -n 's/^\(v[0-9]*\.[0-9]*\.[0-9]*\).*/\1/p')
if [ -n "$HAVE" ] && [ -n "$BASE" ] && older "$HAVE" "$BASE"; then
  die "This copy of Cordon is $HAVE, the backup comes from $BASE. Get that version or a newer one first (git fetch --tags && git checkout $BASE)."
fi

# ── restore ──────────────────────────────────────────────────
echo
if [ -n "$RISK" ] && [ "$YES" = 0 ]; then
  printf 'Does this backup come from a place only you can write to? [yes/no] '
  read -r answer || answer=
  [ "$answer" = yes ] || die "Not restored."
fi
echo "Restoring …"
trap 'echo "Stopped half-way. Remove this folder, clone Cordon again and start over – the backup file is unchanged." >&2; cleanup' EXIT
while IFS= read -r p; do
  case $p in cordon-backup|.env|monitor/.env) continue ;; esac
  d=$(dirname "$p"); [ -d "$d" ] || mkdir -p -m 755 "$d"
  cp -a "$W/in/$p" "$d/"
done < "$W/take"
# the message about missing backups counts from today, not from the day the old server was set up
if [ -f data/agent/backup.env ]; then
  sed "s/^SINCE=.*/SINCE=$(date -u '+%Y-%m-%dT%H:%M:%SZ')/" "$W/in/data/agent/backup.env" > data/agent/backup.env
fi
mkdir -p -m 755 monitor/data data/fail2ban data/fail2ban/db
cp "$DB" monitor/data/monitor.db; chmod 600 monitor/data/monitor.db
if [ -f "$W/in/cordon-backup/fail2ban.sqlite3" ]; then
  cp "$W/in/cordon-backup/fail2ban.sqlite3" data/fail2ban/db/fail2ban.sqlite3; chmod 644 data/fail2ban/db/fail2ban.sqlite3
fi
# database of the sign-in service: its user needs it, setup.sh gives the folders their owners
if [ -f "$W/in/cordon-backup/login.sqlite3" ]; then
  mkdir -p -m 755 data/login; mkdir -p -m 700 data/login/state
  cp "$W/in/cordon-backup/login.sqlite3" data/login/state/db.sqlite3; chmod 600 data/login/state/db.sqlite3; chown 8201:101 data/login/state/db.sqlite3 data/login/state
fi
# last: from here on the folder counts as set up
cp -a "$W/in/monitor/.env" monitor/.env
cp -a "$W/in/.env" .env
trap cleanup EXIT

val() { awk -v k="$2" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2) } END { gsub(/^["\047]|["\047]$/, "", v); printf "%s", v }' "$1"; }
IFACE=$(val .env LAN_PARENT); MIF=$(val monitor/.env MONITOR_PARENT)
echo
echo "Restored. Before the first start:"
if [ "$(val .env NET_MODE)" = hosted ]; then
  B=$(val monitor/.env MONITOR_BIND)
  echo "  1. The domains (A records) must point to the public address of this server."
  if [ "${B:-127.0.0.1}" != 127.0.0.1 ]; then echo "     The dashboard listens on $B: this server needs that address in the VPN, or set MONITOR_BIND=127.0.0.1 in monitor/.env."; fi
  IFACE=; MIF=
else echo "  1. The old server must be off or disconnected: both would use the addresses $(val .env CORDON_IP) and $(val monitor/.env MONITOR_IP)."; fi
for i in $IFACE $MIF; do
  if [ -d /sys/class/net ] && [ ! -e "/sys/class/net/$i" ]; then
    echo "     This server has no network interface \"$i\" – correct LAN_PARENT in .env and MONITOR_PARENT in monitor/.env first."; break
  fi
done
echo "  2. sudo ./setup.sh && sudo sh monitor/setup.sh"
echo "  3. sudo ./deploy.sh --rebuild"
echo "Then everyone signs in again; passwords and passkeys are the ones from the backup."
if [ -f data/agent/backup.env ]; then echo "The backup keeps its key; check its folder under Settings › Backup."; fi
