#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Update or roll back Cordon (proxy stack and dashboard) on the server
#
#   sudo ./deploy.sh              → latest state from GitHub (main)
#   sudo ./deploy.sh v0.2.0       → specific version (tag)
#   sudo ./deploy.sh 4be350a      → specific commit (rollback)
#   sudo ./deploy.sh --rebuild    → rebuild and restart the current state completely (e.g. the first time)
#   sudo ./deploy.sh --status     → shows what is running and what would be new
#   sudo ./deploy.sh --pull       → same version, newest base images: pulls acme.sh and Fail2Ban, rebuilds the own images
#                                   with fresh bases (OWASP nginx/CRS, Node) and recreates everything
#   sudo ./deploy.sh --tags       → fetches and lists the versions on GitHub ("TAG vX.Y.Z" lines), changes nothing
#   sudo ./deploy.sh --check      → --tags plus the base images: pulls them and says per image whether the running
#                                   stack uses an older one ("IMAGE <name> new|current|error"); nothing is recreated
#   Both are also started from the dashboard (Control › Updates) through the control agent.
#
# Steps:
#   1. build the images that changed – the running version stays untouched (build error → nothing happens)
#   2. back up the monitor database (monitor/data/backups, the last 10 are kept); if the monitor is running and the
#      backup fails, the update stops here (nothing changed yet) – people and roles cannot be rebuilt from the logs
#   3. switch the code
#   4. proxy stack (only if nginx/, modsecurity/, fail2ban/ or docker-compose.yml changed): recreate nginx and
#      Fail2Ban, check the nginx configuration and health
#   5. monitor (only if monitor/ changed): restart, check /api/health
#   If 4 or 5 fails, everything rolls back to the previous version automatically.
#   6. remove older builds of the own images, unused images and the build cache
# One run at a time per host (lock /run/cordon-deploy.lock); Compose leftovers "<id>_<name>" are removed before "up".
#
# The server never changes code itself. .env, monitor/.env and data/ are not in Git and stay untouched.
# If the operating mode is "off" (nginx deliberately stopped), nginx stays off.
# ─────────────────────────────────────────────────────────────
set -eu
export GIT_PAGER=cat PAGER=cat

# The script may change itself when the code switches → run from a copy
if [ -z "${CORDON_DEPLOY_COPY:-}" ]; then
  DIR=$(cd "$(dirname "$0")" && pwd)
  TMP=$(mktemp /tmp/cordon-deploy.XXXXXX)
  cp "$0" "$TMP"
  CORDON_DEPLOY_COPY=1 CORDON_DIR="$DIR" exec sh "$TMP" "$@"
fi
cd "$CORDON_DIR"
SELF=$0

# one deploy.sh at a time on this host (by hand and from the dashboard): a lock folder in /run (root only, gone after a
# reboot) holding the pid; a lock whose process is gone is taken over
LOCK="${CORDON_LOCK_DIR:-/run}/cordon-deploy.lock"
LOCKED=0
lock_owner() { cat "$LOCK/pid" 2>/dev/null || true; }
lock_alive() { p=$(lock_owner); [ -n "$p" ] && kill -0 "$p" 2>/dev/null && grep -q cordon-deploy "/proc/$p/cmdline" 2>/dev/null; }
take_lock() { # take_lock WAIT_SECONDS → 0 when taken
  waited=0
  while :; do
    if mkdir "$LOCK" 2>/dev/null; then
      echo "$$" > "$LOCK/pid"; date '+%Y-%m-%d %H:%M:%S' > "$LOCK/since"; LOCKED=1; return 0
    fi
    # unreadable or not a folder (a link, a file): never touch it
    if [ -L "$LOCK" ] || [ ! -d "$LOCK" ]; then echo "$LOCK is not a lock folder – remove it by hand"; return 2; fi
    if ! lock_alive; then
      # left by a deploy.sh that is gone (killed, power loss): take over, but only once and only if it is still stale
      sleep 1
      if ! lock_alive; then rm -rf "$LOCK" 2>/dev/null || true; continue; fi
    fi
    [ "$waited" -ge "$1" ] && return 1
    sleep 5; waited=$((waited + 5))
  done
}
unlock() { if [ "$LOCKED" = 1 ] && [ "$(lock_owner)" = "$$" ]; then rm -rf "$LOCK"; fi; LOCKED=0; }
finish() { unlock; rm -f "$SELF"; }
trap 'finish' EXIT
# a stop signal ends the script through the EXIT trap (rollback once the code switch has started)
trap 'exit 130' INT TERM HUP

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo ./deploy.sh"
  exit 1
fi
[ -f .env ] || { echo "No .env in the proxy folder – first:  cp .env.example .env  and  sudo ./setup.sh"; exit 1; }
# containers of an earlier version (named edge-*) are switched once by hand, never by this script
if docker inspect edge-nginx >/dev/null 2>&1 || docker network inspect edge-lan >/dev/null 2>&1; then
  echo "Containers of an earlier version (edge-*) run on this server – switch them first; deploy.sh does not."; exit 1
fi

case "${1:-}" in
  --status) ;;
  # the version check waits (a deploy takes minutes), a change never waits: it says who holds the lock
  --tags|--check) take_lock 900 || { [ "$?" = 2 ] && exit 1; echo "Another deploy.sh is still running – check skipped."; exit 1; } ;;
  *) take_lock 0 || { [ "$?" = 2 ] && exit 1; echo "Another deploy.sh is running (pid $(lock_owner), since $(cat "$LOCK/since" 2>/dev/null || echo '?')) – wait until it has finished."; exit 1; } ;;
esac

OWNER=$(stat -c %U .)          # Git runs as the owner of the folder
asowner() { sudo -u "$OWNER" env GIT_PAGER=cat PAGER=cat "$@"; }
if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
mon() { (cd monitor && $DC "$@"); }
log() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
label() { docker inspect --format '{{ index .Config.Labels "cordon.version" }}' "$1" 2>/dev/null || true; }

# system settings saved in the dashboard (Settings › System) wait in data/agent/stack.env until applied on the host
# (the old place data/control/stack.env counts as well until migrate.sh has moved it)
pending_hint() {
  if { [ -f data/agent/stack.env ] && [ ! -L data/agent/stack.env ]; } || { [ -f data/control/stack.env ] && [ ! -L data/control/stack.env ]; }; then
    printf '\nSettings changed in the dashboard are waiting: sudo ./setup.sh --apply\n'
  fi
  return 0
}

# monitor only if it is set up (monitor/.env + network)
MON=0
# its macvlan network: cordon-monitor-lan, or nginx's cordon-lan when both share one interface (MONITOR_LAN_NETWORK)
# (read like setup.sh does: the last MONITOR_LAN_NETWORK= line, surrounding quotes removed)
env_get() { # file key → value
  [ -f "$1" ] || return 0
  awk -v k="$2" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2); s = 1 }
    END { if (s && length(v) >= 2 && (v ~ /^".*"$/ || v ~ /^\047.*\047$/)) v = substr(v, 2, length(v) - 2); printf "%s", v }' "$1"
}
MON_NET=cordon-monitor-lan
[ "$(env_get monitor/.env MONITOR_LAN_NETWORK)" = cordon-lan ] && MON_NET=cordon-lan
[ -f monitor/.env ] && docker network inspect "$MON_NET" >/dev/null 2>&1 && MON=1

# do not treat permission changes (chmod by setup.sh, NAS shares) as code changes
asowner git config core.fileMode false
# some NAS systems create @eaDir folders inside .git too – Git takes them for broken branches
find .git -name "@eaDir" -type d -prune -exec rm -rf {} + 2>/dev/null || true
find .git -name "*@SynoEAStream" -delete 2>/dev/null || true

# older .env: the target was stored under a different name (…_UPSTREAM)
if ! grep -q '^UPSTREAM=' .env && grep -q '^[A-Z]*_UPSTREAM=' .env; then
  printf '\n# taken over from the previous entry\nUPSTREAM=%s\n' "$(grep '^[A-Z]*_UPSTREAM=' .env | head -1 | cut -d= -f2-)" >> .env
  echo ".env: UPSTREAM added"
fi

# ── Determine versions ───────────────────────────────────────
log "Fetching from GitHub"
asowner git fetch --tags --force --prune origin

TARGET="${1:-origin/main}"
CURRENT=$(asowner git rev-parse --short HEAD)

if [ "$TARGET" = "--status" ]; then
  echo "Code:       $CURRENT  $(asowner git log -1 --format='%s (%cr)' HEAD)"
  echo "nginx:      $(label cordon-nginx)"
  echo "Monitor:    $( [ "$MON" = 1 ] && label cordon-monitor || echo 'not set up')"
  echo "GitHub:     $(asowner git rev-parse --short origin/main)  $(asowner git log -1 --format='%s (%cr)' origin/main)"
  echo "New since then:"
  asowner git log --oneline HEAD..origin/main || true
  echo; $DC ps
  [ "$MON" = 1 ] && { echo; mon ps; }
  pending_hint
  exit 0
fi

# ── Checks for the dashboard (machine-readable lines, nothing is changed in the running stack) ─────────────
# image_layers IMAGE → its layer digests, one per line
image_layers() { docker image inspect -f '{{range .RootFS.Layers}}{{println .}}{{end}}' "$1" 2>/dev/null | grep . || true; }
# img_version IMAGE → its version for the dashboard: NGINX_VERSION / NODE_VERSION of the image, else its OCI version
# label (not "master"/"latest"/"main"), else the day it was built; "-" when unknown. Only [A-Za-z0-9._+-], ≤ 40 characters.
img_version() {
  v=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" 2>/dev/null | sed -n -e 's/^NGINX_VERSION=//p' -e 's/^NODE_VERSION=//p' | head -n 1)
  if [ -z "$v" ]; then
    v=$(docker image inspect -f '{{with .Config.Labels}}{{index . "org.opencontainers.image.version"}}{{end}}' "$1" 2>/dev/null || true)
    case "$v" in master|latest|main|"<no value>") v= ;; esac
  fi
  [ -n "$v" ] || v=$(docker image inspect -f '{{.Created}}' "$1" 2>/dev/null | cut -c1-10)
  v=$(printf '%s' "$v" | tr -cd 'A-Za-z0-9._+-' | cut -c1-40)
  echo "${v:--}"
}
# base_state NAME BASE BUILT… → "IMAGE NAME new|current|error RUNNING LATEST": pulls BASE; new when a built image does
# not contain BASE's top layer (it was built on an older base). RUNNING is the version of the first built image.
base_state() {
  name=$1; base=$2; shift 2
  if ! docker pull -q "$base" >/dev/null 2>&1; then echo "IMAGE $name error"; return 0; fi
  top=$(image_layers "$base" | tail -n 1)
  [ -n "$top" ] || { echo "IMAGE $name error"; return 0; }
  vers="$(img_version "$1") $(img_version "$base")"
  for img in "$@"; do
    image_layers "$img" | grep -qx "$top" || { echo "IMAGE $name new $vers"; return 0; }
  done
  echo "IMAGE $name current $vers"
}
# pulled_state NAME CONTAINER → pulls the container's image tag; new when the running container uses an older image
pulled_state() {
  name=$1; ref=$(docker inspect -f '{{.Config.Image}}' "$2" 2>/dev/null || true)
  [ -n "$ref" ] && docker pull -q "$ref" >/dev/null 2>&1 || { echo "IMAGE $name error"; return 0; }
  running=$(docker inspect -f '{{.Image}}' "$2" 2>/dev/null || true)
  vers="$(img_version "$running") $(img_version "$ref")"
  if [ "$running" = "$(docker image inspect -f '{{.Id}}' "$ref")" ]; then echo "IMAGE $name current $vers"; else echo "IMAGE $name new $vers"; fi
}
if [ "$TARGET" = "--tags" ] || [ "$TARGET" = "--check" ]; then
  # the running code, then the version tags, newest first
  echo "CURRENT $(asowner git describe --tags --always HEAD 2>/dev/null || echo "$CURRENT")"
  asowner git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' | head -n 30 | sed 's/^/TAG /'
  if [ "$TARGET" = "--check" ]; then
    # base images: pulled now (the running stack is untouched – "Update images" then only recreates)
    log "Checking base images"
    base_state nginx "$(sed -n 's/^FROM \([^ ]*\).*/\1/p' nginx/Dockerfile | head -n 1)" cordon-nginx:local
    pulled_state fail2ban cordon-fail2ban
    pulled_state acme cordon-acme
    [ "$MON" = 1 ] && base_state node "$(sed -n 's/^ARG NODE_IMAGE=//p' monitor/app/Dockerfile | head -n 1)" cordon-monitor:latest cordon-control:latest
  fi
  exit 0
fi

REBUILD=0; PULL=0
if [ "$TARGET" = "--rebuild" ]; then REBUILD=1; TARGET=HEAD; fi
if [ "$TARGET" = "--pull" ]; then REBUILD=1; PULL=1; TARGET=HEAD; fi

NEW=$(asowner git rev-parse --short "$TARGET^{commit}" 2>/dev/null) || { echo "Unknown version: $TARGET"; exit 1; }
VERSION=$(asowner git describe --tags --always "$NEW" 2>/dev/null || echo "$NEW")

if [ -n "$(asowner git status --porcelain)" ]; then
  echo "Aborted: the folder has local changes that are not in Git:"
  asowner git status --short
  echo "Changes belong in the repository. Reset changed files with:  git checkout -- ."
  exit 1
fi

changed() { [ "$REBUILD" = 1 ] || ! asowner git diff --quiet "$CURRENT" "$NEW" -- "$@"; }
STACK=0; NGINX_IMG=0; MONUP=0
changed docker-compose.yml nginx modsecurity fail2ban && STACK=1
{ changed nginx/Dockerfile || ! docker image inspect cordon-nginx:local >/dev/null 2>&1; } && NGINX_IMG=1 && STACK=1
if [ "$MON" = 1 ]; then
  { changed monitor || [ "$(label cordon-monitor)" != "$VERSION" ]; } && MONUP=1
fi

if [ "$STACK" = 0 ] && [ "$MONUP" = 0 ] && [ "$CURRENT" = "$NEW" ]; then
  echo "Already up to date ($VERSION) – nothing to do.  (Rebuild everything: sudo ./deploy.sh --rebuild)"
  pending_hint
  exit 0
fi
if [ "$CURRENT" != "$NEW" ]; then
  echo "Switching from $CURRENT to $NEW ($VERSION):"
  if asowner git merge-base --is-ancestor "$CURRENT" "$NEW"; then asowner git log --oneline "$CURRENT..$NEW"; else echo "(going back / other branch – rollback)"; fi
fi
echo "Proxy stack: $( [ "$STACK" = 1 ] && echo 'will be updated' || echo 'unchanged')$( [ "$NGINX_IMG" = 1 ] && echo ' (new nginx image)')"
echo "Monitor:     $( [ "$MON" = 0 ] && echo 'not set up – skipped' || { [ "$MONUP" = 1 ] && echo 'will be updated' || echo 'unchanged'; })"

# ── 1. Build images ──────────────────────────────────────────
BUILD=$(mktemp -d /tmp/cordon-build.XXXXXX)
asowner git archive "$NEW" | tar -x -C "$BUILD"
fail_build() { rm -rf "$BUILD"; echo; echo "Build failed – nothing was changed, the previous version keeps running."; exit 1; }
if [ "$PULL" = 1 ]; then
  log "Pulling acme.sh and Fail2Ban images"
  $DC pull acme fail2ban || fail_build
fi
if [ "$NGINX_IMG" = 1 ]; then
  log "Building nginx image $VERSION"
  docker build --pull --label cordon.version="$VERSION" -t "cordon-nginx:$NEW" "$BUILD/nginx" || fail_build
fi
if [ "$MONUP" = 1 ]; then
  if docker image inspect "cordon-monitor:$NEW" >/dev/null 2>&1 && docker image inspect "cordon-control:$NEW" >/dev/null 2>&1 && [ "$REBUILD" = 0 ]; then
    log "Monitor images $NEW are already built – reusing them"
  else
    log "Building monitor images $VERSION (takes a few minutes the first time)"
    docker build --pull --build-arg APP_VERSION="$VERSION" --label cordon.version="$VERSION" -t "cordon-monitor:$NEW" "$BUILD/monitor/app" || fail_build
    docker build --pull --build-arg APP_VERSION="$VERSION" --label cordon.version="$VERSION" -t "cordon-control:$NEW" "$BUILD/monitor/control" || fail_build
  fi
fi
rm -rf "$BUILD"

# ── 2. Back up the monitor database ──────────────────────────
BACKUP="–"
if [ "$MONUP" = 1 ] && [ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" = "true" ]; then
  log "Backing up the monitor database"
  # monitor/data is writable by the monitor container: never follow a link there, never word-split names
  # mode changes happen inside the container (its own files) – a host-side chmod by path would follow a link the
  # container can plant there and change a host file as root
  if [ -L monitor/data/backups ] || { [ -e monitor/data/backups ] && [ ! -d monitor/data/backups ]; }; then
    echo "monitor/data/backups is not a plain folder – no backup possible"; MONUP_BACKUP=0
  else
    MONUP_BACKUP=1
  fi
  NAME="monitor-$(date +%Y%m%d-%H%M%S)-vor-$NEW.db"
  if [ "$MONUP_BACKUP" = 1 ] && mon exec -T monitor node -e "const fs=require('fs');fs.mkdirSync('/data/backups',{recursive:true,mode:0o700});fs.chmodSync('/data/backups',0o700);process.umask(0o077);new (require('node:sqlite').DatabaseSync)('/data/monitor.db').exec(\"VACUUM INTO '/data/backups/$NAME'\");fs.chmodSync('/data/backups/$NAME',0o600)"; then
    BACKUP="monitor/data/backups/$NAME"
    echo "Saved: $BACKUP ($(du -h "$BACKUP" | cut -f1))"
  else
    # no code has been switched yet: stopping here leaves the running version untouched
    echo
    echo "Backup of the monitor database failed – update stopped, nothing was changed."
    echo "Statistics could be re-read from the logs, but people, roles and passkeys cannot."
    echo "Fix the cause shown above (disk space, monitor/data/backups) and run deploy.sh again."
    exit 1
  fi
  # keep the 10 newest (names carry date and time, so they sort by name); only names we create ourselves
  i=0
  [ "$MONUP_BACKUP" = 1 ] && for f in $(ls -1 monitor/data/backups 2>/dev/null | grep -E '^monitor-[0-9]{8}-[0-9]{6}-vor-[0-9a-f]+\.db$' | sort -r); do
    i=$((i + 1)); [ "$i" -le 10 ] && continue
    p="monitor/data/backups/$f"; [ -f "$p" ] && [ ! -L "$p" ] && rm -f -- "$p"
  done || true
fi

# ── 3. Switch the code ───────────────────────────────────────
PREV_NGINX=$(docker image inspect cordon-nginx:local --format '{{.Id}}' 2>/dev/null || true)
PREV_MONITOR=$(docker image inspect cordon-monitor:latest --format '{{.Id}}' 2>/dev/null || true)
PREV_CONTROL=$(docker image inspect cordon-control:latest --format '{{.Id}}' 2>/dev/null || true)
# containers that Docker Compose renamed to "<id>_<name>" while recreating and left behind when it was interrupted:
# they block the next "up" (name in use, two containers for one service). Only the stack's own names and projects.
clear_leftovers() {
  docker ps -a --filter label=com.docker.compose.project --format '{{.ID}} {{.Names}} {{.Label "com.docker.compose.project"}}' 2>/dev/null \
    | while read -r id name project; do
        case "$project" in cordon|cordon-monitor) ;; *) continue ;; esac
        echo "$name" | grep -Eq '^[0-9a-f]{12}_cordon-(nginx|fail2ban|acme|monitor|control)$' || continue
        echo "Removing left-over container $name"
        docker rm -f "$id" >/dev/null 2>&1 || echo "  could not remove $name"
      done
  return 0
}
# remove_old_builds KEEP → untags every cordon-nginx/-monitor/-control build except KEEP, latest and local (-f: a tag still
# used by a running container – the update helper – is only untagged; the image goes with the next prune)
remove_old_builds() {
  for img in cordon-nginx cordon-monitor cordon-control; do
    docker images "$img" --format '{{.Tag}}' | grep -v -e '^latest$' -e '^local$' -e "^$1\$" -e '^<none>$' \
      | while read -r tag; do docker rmi -f "$img:$tag" >/dev/null 2>&1 || true; done
  done
  remove_unused_images
}
# images no tag and no container refers to any more (old base images after a pull, intermediate build layers) and the
# build cache; images in use are never removed by Docker
remove_unused_images() {
  before=$(docker system df --format '{{.Type}} {{.Size}}' 2>/dev/null | sed -n 's/^Images //p' || true)
  docker image prune -f >/dev/null 2>&1 || true
  docker builder prune -f >/dev/null 2>&1 || true
  after=$(docker system df --format '{{.Type}} {{.Size}}' 2>/dev/null | sed -n 's/^Images //p' || true)
  [ -n "$before" ] && echo "Unused images removed – images now use $after (before $before)."
  return 0
}
switch_code() {
  [ "$CURRENT" = "$NEW" ] && return 0
  if [ "$TARGET" = "origin/main" ]; then
    asowner git checkout -q main
    asowner git merge -q --ff-only origin/main
  else
    asowner git checkout -q --detach "$NEW"
  fi
}
# mode "off" counts only while nginx really is stopped (it may have been started by hand since)
NGINX_OFF=0
grep -q '"mode": *"off"' data/control/state.json 2>/dev/null \
  && [ "$(docker inspect -f '{{.State.Running}}' cordon-nginx 2>/dev/null)" != "true" ] && NGINX_OFF=1

# scripts that run inside the containers need their execute bit – some NAS shares drop it on checkout (nginx then skips
# its start script "not executable" and stops on missing files)
exec_bits() { chmod 755 nginx/entrypoint/90-cordon.sh nginx/scripts/logs.sh nginx/scripts/watch.sh cordon.sh cert.sh 2>/dev/null || true; }
stack_up() {
  exec_bits
  clear_leftovers
  if [ "$NGINX_OFF" = 1 ]; then
    echo "Operating mode \"off\" – nginx stays stopped, only Fail2Ban is recreated."
    $DC up -d --no-build --force-recreate fail2ban
  else
    $DC up -d --no-build --force-recreate nginx fail2ban
  fi
  # new acme.sh image (--pull): recreate it too; its state lives in data/acme
  if [ "$PULL" = 1 ]; then $DC up -d --no-build --force-recreate acme; fi
}
stack_ok() {
  [ "$NGINX_OFF" = 1 ] && return 0
  i=0
  while [ "$i" -lt 150 ]; do
    if [ "$(docker inspect -f '{{.State.Health.Status}}' cordon-nginx 2>/dev/null)" = "healthy" ] \
       && docker exec cordon-nginx nginx -t -q >/dev/null 2>&1; then return 0; fi
    i=$((i + 5)); sleep 5
  done
  return 1
}
rollback() {
  trap - EXIT
  set +e   # a rollback step that fails must not end the rollback halfway
  log "Automatic rollback to $CURRENT"
  [ "$CURRENT" != "$NEW" ] && asowner git checkout -q "$CURRENT" 2>/dev/null || true
  if [ "$STACK" = 1 ]; then
    [ -n "$PREV_NGINX" ] && docker tag "$PREV_NGINX" cordon-nginx:local
    stack_up || true
  fi
  if [ "$MONUP" = 1 ] && [ -n "$PREV_MONITOR" ] && [ -n "$PREV_CONTROL" ]; then
    docker tag "$PREV_MONITOR" cordon-monitor:latest
    docker tag "$PREV_CONTROL" cordon-control:latest
    clear_leftovers
    mon up -d --no-build --remove-orphans || true
  fi
  echo "$(date '+%Y-%m-%d %H:%M:%S')  FAILED $VERSION – back to $CURRENT" >> data/deploy.log
  # say what really runs now instead of assuming it
  if [ "$STACK" = 1 ] && ! stack_ok; then
    echo "WARNING: nginx is not healthy after the rollback either – check with ./cordon.sh status"
  elif [ "$MONUP" = 1 ] && [ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" != "true" ]; then
    echo "WARNING: the monitor is not running after the rollback – check with: cd monitor && docker compose ps"
  else
    echo "The previous version is running again."
  fi
  finish
  exit 1
}

log "Switching code to $VERSION"
# from here on any failing command (set -e) rolls back instead of leaving the new code half deployed
trap 'rc=$?; [ "$rc" -ne 0 ] && rollback; finish' EXIT
switch_code
# migrations of the new version (create files/folders new code relies on) – idempotent
if [ -f ./migrate.sh ]; then sh ./migrate.sh; fi

# ── 4. Proxy stack ───────────────────────────────────────────
if [ "$STACK" = 1 ]; then
  log "Updating proxy stack (nginx, Fail2Ban)"
  [ "$NGINX_IMG" = 1 ] && docker tag "cordon-nginx:$NEW" cordon-nginx:local
  stack_up
  if stack_ok; then
    echo "nginx is running, configuration OK."
  else
    echo "nginx does not start or the configuration is invalid:"
    docker exec cordon-nginx nginx -t 2>&1 | tail -5 || true
    $DC logs --tail 30 nginx || true
    rollback
  fi
fi

# ── 5. Monitor ───────────────────────────────────────────────
if [ "$MONUP" = 1 ]; then
  log "Updating monitor"
  docker tag "cordon-monitor:$NEW" cordon-monitor:latest
  docker tag "cordon-control:$NEW" cordon-control:latest
  clear_leftovers
  mon up -d --no-build --remove-orphans
  i=0; ok=0
  while [ "$i" -lt 120 ]; do
    if mon exec -T monitor wget -qO- http://127.0.0.1/api/health 2>/dev/null | grep -q "\"version\":\"$VERSION\"" \
       && [ "$(docker inspect -f '{{.State.Health.Status}}' cordon-control 2>/dev/null)" = "healthy" ]; then ok=1; break; fi
    i=$((i + 5)); sleep 5
  done
  if [ "$ok" = 1 ]; then
    echo "Monitor is running ($VERSION)."
  else
    echo "The monitor does not answer with the new version:"
    mon logs --tail 30 monitor control || true
    rollback
  fi
fi

echo "$(date '+%Y-%m-%d %H:%M:%S')  $CURRENT -> $VERSION  ($TARGET)  Stack: $STACK  Monitor: $MONUP  backup: $BACKUP" >> data/deploy.log

# remove what this version no longer needs: older builds of the own images (a rollback rebuilds them), base images
# replaced by a pull, build layers
remove_old_builds "$NEW"
remove_unused_images
trap 'finish' EXIT
log "Done: $VERSION"
pending_hint
