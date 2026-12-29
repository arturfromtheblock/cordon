#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Encrypted backup of Cordon (run as root)
#
#   sudo ./backup.sh           → makes a backup now
#   sudo ./backup.sh --list    → shows the backups in the target folder
#   sudo ./backup.sh --approve → puts the key and folder chosen in the dashboard to use (asks first), then makes a backup
#
# Set up in the dashboard (Settings › Backup): it creates the key pair, shows the private key once and leaves only the
# public one here. This server can therefore write backups but not read them. Key and folder wait in
# data/agent/backup-new.env until they are approved here: a backup holds every secret of this server, and a dashboard that
# somebody has taken over must not be able to have it encrypted for themselves. The control agent starts this script every
# night, deploy.sh before every update.
#
# In the backup: people, roles, passkeys, settings, threat lists and action log (small copy of the dashboard's database),
# sites, people and passkeys of the app sign-in, ban rules, bans, allowlist, certificates and keys, .env and monitor/.env, docker-compose.override.yml, own error
# pages. Not in it: request statistics and logs, country lists, images – and no other folder of this server.
#
# Every backup is one file, cordon-YYYYMMDD-HHMMSS.age, encrypted with age (https://age-encryption.org). The last one
# of each of the newest 30 days is kept. It appears under its name only when it is complete and was read back; a second copy elsewhere (Hyper Backup, Cloud
# Sync, rsync …) belongs to every plan. Restoring: restore.sh.
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"
HERE=$(pwd -P)
umask 077
CONF=data/agent/backup.env
NEXT=data/agent/backup-new.env
STORE=cordon-backup-store   # container that encrypts and writes the file
AGENT_IMAGE=${CORDON_AGENT_IMAGE:-cordon-control:latest}
KEEP=30
MAX_DB=536870912   # a copy of the database larger than this (512 MB) is an error

APPROVE=0
case "${1:-}" in
  ""|--list) ;;
  --approve) APPROVE=1 ;;
  -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
  *) echo "Unknown option: $1  (see: ./backup.sh --help)"; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "Run as root:  sudo ./backup.sh"; exit 1; }

# data/agent is root's alone and mounted only into the control agent, which reads the result for the dashboard
W=; STARTED=0
# lim SECONDS COMMAND… – a network drive or a container that no longer answers must not hold up everything after it
lim() { if command -v timeout >/dev/null 2>&1; then timeout -k 10 "$@"; else shift; "$@"; fi; }
cleanup() {
  if [ "$STARTED" = 1 ]; then lim 30 docker rm -f "$STORE" >/dev/null 2>&1 || true; fi
  if [ -n "$W" ]; then rm -rf "${W:?}"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
result() { # FILE JSON
  _r=$(mktemp data/agent/.backup.XXXXXX) && printf '%s\n' "$2" > "$_r" && mv -fT "$_r" "data/agent/$1"
}
now() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
# fail CODE TEXT – the code is what the dashboard translates (monitor/app/lib/backup.ts)
fail() {
  if [ "$APPROVE" = 1 ]; then echo "Not approved: $2" >&2; exit 1; fi
  echo "Backup failed: $2" >&2
  result backup-failed.json "{\"at\":\"$(now)\",\"code\":\"$1\"}" || true
  exit 1
}

plain() { [ -f "$1" ] && [ ! -L "$1" ]; }
conf() { awk -v k="$1" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2) } END { printf "%s", v }' "$CONF"; }
OLDKEY=; SINCE=
if [ "$APPROVE" = 1 ]; then
  plain "$NEXT" || { echo "Nothing is waiting for approval (Settings › Backup in the dashboard)."; exit 3; }
  if plain "$CONF"; then OLDKEY=$(conf RECIPIENT); SINCE=$(conf SINCE); fi
  CONF=$NEXT
fi
plain "$CONF" || {
  echo "The backup is not set up yet – in the dashboard under Settings › Backup."
  if plain "$NEXT"; then echo "A key is waiting for approval:  sudo ./backup.sh --approve"; fi
  exit 3
}
# read once: what is shown below is what is used
RECIPIENT=$(conf RECIPIENT); TARGET=$(conf TARGET)
printf '%s\n' "$RECIPIENT" | grep -Eq '^age1[02-9ac-hj-np-z]{58}$' || fail key "no valid public key in $CONF"

# ── target folder ────────────────────────────────────────────
if [ -z "$TARGET" ]; then
  # data/ itself is in no container: only root can put something here
  DIR=$HERE/data/backups
  if [ -L "$DIR" ] || { [ -e "$DIR" ] && [ ! -d "$DIR" ]; }; then fail folder "$DIR is not a plain folder"; fi
  { mkdir -p "$DIR" && chmod 755 "$DIR"; } || fail folder "$DIR could not be created"
else
  # never created here: a folder that is missing is a drive that is not mounted or a typing error
  case $TARGET in /*) ;; *) fail folder "$TARGET is not an absolute path" ;; esac
  lim 20 test -d "$TARGET" || fail missing "the folder $TARGET does not exist"
  DIR=$(cd "$TARGET" 2>/dev/null && pwd -P) || fail missing "the folder $TARGET cannot be opened"
  # not into the folder of Cordon (its containers read and write there, and Git would take the files for changes), not into
  # the storage of Docker (every container sees its own part of it) and not into the system
  DOCKER=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)
  case $DOCKER in /?*) DOCKER=$(cd "$DOCKER" 2>/dev/null && pwd -P || printf '%s' "$DOCKER") ;; *) DOCKER=/var/lib/docker ;; esac
  case $DIR/ in
    "$HERE"/data/backups/) ;;
    "$HERE"/*|"$DOCKER"/*|/var/lib/docker/*|/var/lib/containerd/*|//|/etc/*|/proc/*|/sys/*|/dev/*|/run/*|/boot/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/usr/*)
      fail folder "$DIR is a folder of the system or of Cordon itself" ;;
  esac
  case $DIR in *,*|*\"*) fail folder "the folder's name contains a comma or a quotation mark" ;; esac
fi

if [ "${1:-}" = --list ]; then
  echo "$DIR:"
  ls -lh "$DIR" | grep -E ' cordon-[0-9]{8}-[0-9]{6}\.age$' || echo "no backup yet"
  exit 0
fi

if [ "$APPROVE" = 1 ]; then
  echo "Folder:      $DIR"
  echo "Public key:  $RECIPIENT"
  if [ "$RECIPIENT" != "$OLDKEY" ]; then
    echo
    if [ -n "$OLDKEY" ]; then echo "This key is new. Backups made from now on open only with its private key; older ones still need the old key."; fi
    echo "The dashboard showed the private key once, and the saved file names the public key above."
    echo "Is the private key stored in a safe place, away from this server? If not, create a new one in the dashboard."
    SINCE=$(now)
  fi
  printf 'Use this key and folder? [yes/no] '
  read -r answer || answer=
  [ "$answer" = yes ] || { echo; echo "Nothing was changed."; exit 1; }
  result backup.env "$(printf '# approved with backup.sh --approve\nRECIPIENT=%s\nTARGET=%s\nSINCE=%s' "$RECIPIENT" "$TARGET" "${SINCE:-$(now)}")"
  rm -f "$NEXT" data/agent/backup-failed.json
  APPROVE=0
  echo "Approved. Making a backup now."
fi

docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1 || fail image "the image $AGENT_IMAGE is missing"
[ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" = true ] || fail monitor "the dashboard (cordon-monitor) is not running"

# ── collect ──────────────────────────────────────────────────
if [ -L data/.cordon-work ] || { [ -e data/.cordon-work ] && [ ! -d data/.cordon-work ]; }; then fail work "data/.cordon-work is not a plain folder"; fi
{ mkdir -p data/.cordon-work && chmod 700 data/.cordon-work; } || fail work "data/.cordon-work could not be created"
# left by a run that was killed: it holds unencrypted copies
find data/.cordon-work -mindepth 1 -maxdepth 1 -type d \( -name 'backup.*' -o -name 'restore.*' \) -mmin +120 -exec rm -rf {} + 2>/dev/null || true
W=$(mktemp -d data/.cordon-work/backup.XXXXXX) || fail work "no temporary folder"
mkdir "$W/cordon-backup"

# export_db NAME PROGRAM COMMAND… – output is a database; complete only when the checksum the program reports fits
export_db() {
  _out=$W/cordon-backup/$1; _prog=$2; shift 2
  { lim 600 "$@" < "$_prog" 2>"$W/said" || true; } | head -c "$MAX_DB" > "$_out"
  _want=$(sed -n 's/^ok \([0-9a-f]\{64\}\) [0-9]*$/\1/p' "$W/said" | tail -n 1)
  [ -n "$_want" ] && [ "$(sha256sum < "$_out" | cut -d' ' -f1)" = "$_want" ] && return 0
  # the one line that says why, not the lines around it
  { grep -E '^[A-Za-z0-9_.]*Error' "$W/said" || grep -v '^ok ' "$W/said"; } | tail -n 1 | tr -cd '[:print:]\n' | cut -c1-300 >&2 || true
  rm -f "${_out:?}"
  return 1
}
echo "Collecting …"
export_db monitor.db monitor/db-export.mjs docker exec -i cordon-monitor node --no-warnings --input-type=module - \
  || fail database "the dashboard's database could not be copied"
if [ "$(docker inspect -f '{{.State.Running}}' cordon-fail2ban 2>/dev/null)" = true ]; then
  export_db fail2ban.sqlite3 fail2ban/db-export.py docker exec -i cordon-fail2ban python3 - \
    || echo "NOTE: Fail2Ban's ban database could not be copied – permanent bans are in the backup, running ones are not."
else
  echo "NOTE: Fail2Ban is not running – its ban database is not in this backup (permanent bans are)."
fi

# the sign-in service (optional): its database as a copy, taken by a container that runs as its user and sees nothing else –
# the folder belongs to the service, so root opens nothing in it. Its settings and people are in data/agent and data/login/config.
if [ -d data/login/state ] && [ ! -L data/login/state ] && [ -e data/login/state/db.sqlite3 ]; then
  export_db login.sqlite3 monitor/login-export.mjs docker run --rm -i --network none --read-only --user 8201:101 --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp --mount "type=bind,source=$HERE/data/login/state,target=/state" --entrypoint node "$AGENT_IMAGE" --no-warnings --input-type=module - \
    || echo "NOTE: the database of the sign-in service could not be copied – after a restore its people have to add their passkeys again."
fi

# what belongs to the backup, as far as it exists (restore.sh accepts exactly these paths)
set --
for p in .env monitor/.env docker-compose.override.yml monitor/docker-compose.override.yml branding \
         data/control data/agent data/acme data/certs data/sitecerts data/ingest data/blocklist data/login/config fail2ban/jail.d/*.local; do
  case $p in fail2ban/jail.d/cordon.local) continue ;; esac   # part of the version
  if [ -e "$p" ] && [ ! -L "$p" ]; then set -- "$@" "$p"; fi
done
# own error pages: a folder inside this one; anything else is not Cordon's to copy
PAGES=$(awk 'index($0, "PAGES_DIR=") == 1 { v = substr($0, 11) } END { gsub(/^["\047]|["\047]$/, "", v); printf "%s", v }' .env 2>/dev/null || true)
PAGES=${PAGES#./}; PAGES=${PAGES%/}
KEEPS=$(printf '%s' "$PAGES" | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-200)   # restore.sh accepts only such names
case /$PAGES/ in
  //|/nginx/pages/|/branding/*) PAGES= ;;   # none, the ones of the version, or already in the list above
  //*|*/../*|*/./*|/data/*|/monitor/*|/fail2ban/*|/nginx/*|/.git/*)
    echo "NOTE: own error pages ($PAGES) are not in the backup – only a folder of their own inside this one is."; PAGES= ;;
  *) if [ "$KEEPS" != "$PAGES" ]; then
       echo "NOTE: own error pages ($PAGES) are not in the backup – the folder's name may only contain A-Z a-z 0-9 . _ : - and spaces."; PAGES=
     elif [ -d "$PAGES" ] && [ ! -L "$PAGES" ]; then set -- "$@" "$PAGES"; else PAGES=; fi ;;
esac

{
  echo "cordon-backup 1"
  echo "created $(now)"
  echo "version $(docker inspect -f '{{ index .Config.Labels "cordon.version" }}' cordon-monitor 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-64)"
  echo "pages $PAGES"
  for p in "$@"; do case $p in fail2ban/*) ;; *) echo "has $p" ;; esac; done   # restore.sh misses what is not there
} > "$W/cordon-backup/manifest"
# Containers may write into some of these folders: tar never follows a link while it walks through them, and restore.sh
# leaves links out (Cordon makes none). No list of names decides what is skipped – a container could choose such a name. Exit code 1 = a file changed while it was read – every file here is replaced as
# a whole by its writer.
tar -C "$W" -cf "$W/all.tar" --numeric-owner --exclude='@eaDir' --exclude='*@SynoEAStream' \
  --exclude='data/agent/update*' --exclude='data/agent/backup-*.json' --exclude='data/agent/backup-new.env' --exclude='data/agent/.*' \
  cordon-backup -C "$HERE" "$@" || [ "$?" = 1 ] || fail read "a file could not be read"

# ── encrypt and store ────────────────────────────────────────
# Inside a container that sees nothing but the target folder: other people may be allowed to write there (a share), so
# root never opens a name in it on the host itself, where it could be a link to somewhere else.
NAME=cordon-$(date '+%Y%m%d-%H%M%S').age
echo "Encrypting …"
rc=0
lim 30 docker rm -f "$STORE" >/dev/null 2>&1 || true
STARTED=1
SIZE=$(lim 1800 docker run --name "$STORE" --rm -i --network none --read-only --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
  --tmpfs /tmp --mount "type=bind,source=$DIR,target=/out" --entrypoint sh "$AGENT_IMAGE" -c "$(cat monitor/control/backup-store.sh)" \
  store "$NAME" "$RECIPIENT" "$KEEP" "$(wc -c < "$W/all.tar" | tr -cd '0-9')" < "$W/all.tar") || rc=$?
case $rc in
  0) ;;
  10) fail write "the folder $DIR is not writable" ;;
  11) fail space "the file could not be written completely to $DIR – is the disk full?" ;;
  12) fail encrypt "encryption failed" ;;
  13) fail store "the data did not arrive completely at the encryption" ;;
  124|137) fail store "$DIR did not answer in time" ;;
  *) fail store "the file could not be stored in $DIR" ;;
esac
SIZE=$(printf '%s' "$SIZE" | tr -cd '0-9')
result backup-ok.json "{\"at\":\"$(now)\",\"file\":\"$NAME\",\"size\":${SIZE:-0}}"
rm -f data/agent/backup-failed.json
echo "Backup complete: $DIR/$NAME (${SIZE:-0} bytes)"
