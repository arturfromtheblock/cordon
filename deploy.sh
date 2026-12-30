#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Update or roll back Cordon (proxy stack and dashboard) on the server
#
#   sudo ./deploy.sh              → newest signed version on GitHub
#   sudo ./deploy.sh v1.1.2       → specific version (tag), newer or older
#   sudo ./deploy.sh --unsigned X → version, commit or branch X without a valid signature (e.g. a version before v1.1.2
#                                   or origin/main) – only by hand on this server, never from the dashboard
#   … --open-protected-sites      → only for going back below v1.2.3: older versions know no sign-in in front of sites, so protected
#                                   ones would be open to everybody. Refused without this word; the list of sites before is kept
#   sudo ./deploy.sh --rebuild    → rebuild and restart the current state completely (e.g. the first time)
#   sudo ./deploy.sh --status     → shows what is running and what would be new
#   sudo ./deploy.sh --pull       → same version, newest base images: pulls acme.sh and Fail2Ban, rebuilds the own images
#                                   with fresh bases (OWASP nginx/CRS, Node) and recreates everything
#   sudo ./deploy.sh --waf        → same version, only the newest nginx/WAF image (OWASP): signature, trial run, switch
#   sudo ./deploy.sh --waf-auto   → the same as started every night (Settings › System); an image that failed is not tried again
#   sudo ./deploy.sh --tags       → fetches and lists the versions on GitHub, changes nothing ("TAG vX.Y.Z"; a newer
#                                   version without a valid signature is listed as "UNSIGNED vX.Y.Z" instead)
#   sudo ./deploy.sh --check      → --tags plus the base images: pulls them and says per image whether the running
#                                   stack uses an older one ("IMAGE <name> new|current|error"); nothing is recreated
#   Both are also started from the dashboard (Control › Updates) through the control agent.
#
# Signatures: a version is installed only when its tag is signed with a key from release-signers. The check
# (verify-release.sh) and the key list are those of the version running now, never of the one to be installed – whoever
# gets hold of the GitHub account cannot bring their own key. Going back after a failed update needs no check.
#
# The nginx/WAF image: its base is built only when it carries the signature of the OWASP project (verify-image.sh), and with
# the version unchanged it replaces the running one only after a trial run with test attacks (waf-trial.sh).
#
# The dashboard and agent images are built here. With READY_IMAGES=1 in .env a signed version downloads them ready-made (ghcr.io)
# instead, but only with a signature that names Cordon's own build and the commit of the signed tag (verify-image.sh). None there, no
# connection, no checker → built here as before; a wrong signature stops the update. Always built here: --rebuild, --pull,
# --unsigned and a fork.
#
# Steps:
#   1. build (or download) the images that changed – the running version stays untouched (build error → nothing happens)
#   2. back up the monitor database (monitor/data/backups, the last 10 are kept); if the monitor is running and the
#      backup fails, the update stops here (nothing changed yet) – people and roles cannot be rebuilt from the logs
#      and, once the encrypted backup is set up (Settings › Backup), make one of those too (backup.sh; if it fails, the
#      update goes on – a missing backup drive must not hold up a security fix)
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
# the result of the last change of the nginx/WAF image, for the dashboard (data/agent is written by root only)
WAF_DIGEST=""; WAF_FROM=""; WAF_TO=""
waf_note() { # waf_note CODE (WAF_CODES in monitor/control/waf-auto.mjs)
  [ -d data/agent ] && [ ! -L data/agent ] || return 0
  n=$(mktemp data/agent/.waf-update.XXXXXX) || return 0
  printf '{"at":"%s","code":"%s","digest":"%s","from":"%s","to":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$WAF_DIGEST" "$WAF_FROM" "$WAF_TO" > "$n" \
    && mv -fT "$n" data/agent/waf-update.json || rm -f "$n"
}
# containers of an earlier version (named edge-*) are switched once by hand, never by this script
if docker inspect edge-nginx >/dev/null 2>&1 || docker network inspect edge-lan >/dev/null 2>&1; then
  echo "Containers of an earlier version (edge-*) run on this server – switch them first; deploy.sh does not."; exit 1
fi

# may stand anywhere: deploy.sh v1.2.2 --open-protected-sites
OPEN_SITES=0; i=$#
while [ "$i" -gt 0 ]; do
  a=$1; shift; i=$((i - 1))
  if [ "$a" = --open-protected-sites ]; then OPEN_SITES=1; else set -- "$@" "$a"; fi
done

case "${1:-}" in
  --status) ;;
  # the version check waits (a deploy takes minutes), a change never waits: it says who holds the lock
  --tags|--check) take_lock 900 || { [ "$?" = 2 ] && exit 1; echo "Another deploy.sh is still running – check skipped."; exit 1; } ;;
  *) take_lock 0 || { [ "$?" = 2 ] && exit 1; echo "Another deploy.sh is running (pid $(lock_owner), since $(cat "$LOCK/since" 2>/dev/null || echo '?')) – wait until it has finished."; [ "$1" != --waf-auto ] || exit 75; exit 1; } ;;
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
TARGET="${1:-}"
case "$TARGET" in
  --waf|--waf-auto) ;;   # only an image: works without GitHub
  *) log "Fetching from GitHub"
    asowner git fetch --no-tags --force --prune origin
    asowner git fetch --no-tags --force origin '+refs/tags/v*:refs/tags/v*' ;;   # only names of versions
esac
# Commits go to Git only with all 40 characters: a shorter one is also looked up as a name, and whoever holds the GitHub
# account can publish a tag that is named like it. short() is for the screen, image tags and file names.
CURRENT=$(asowner git rev-parse HEAD)
short() { printf '%s\n' "$1" | cut -c1-12; }
SIGNED=0   # 1 = a version whose signature was checked in this run
UNSIGNED=0
if [ "$TARGET" = "--unsigned" ]; then
  UNSIGNED=1; TARGET="${2:-}"
  case "$TARGET" in ""|-*) echo "Which one?  sudo ./deploy.sh --unsigned v1.1.1   (or a commit, or origin/main)"; exit 1;; esac
fi

# version names on GitHub, newest first
release_tags() { asowner git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -E '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' | head -n 30; }
# newer A B → 0 when version A is higher than B (B empty = unknown: everything counts as newer)
newer() {
  [ -n "$2" ] || return 0
  printf '%s %s\n' "${1#v}" "${2#v}" | awk '{ split($1, a, "."); split($2, b, "."); for (i = 1; i <= 3; i++) if (a[i] + 0 != b[i] + 0) exit !(a[i] + 0 > b[i] + 0); exit 1 }'
}
# verified TAG → prints its commit; the reason goes to standard error (checked by the version running now, see the header)
verified() { sh ./verify-release.sh "$1"; }
# version_of COMMIT → its version name: what was installed here (data/.release, written below), else a signed tag on it,
# else what the names on GitHub say (those can be moved), "v1.1.2-3-g1a2b3c4" for commits after a version, else the commit
version_of() {
  if [ -f data/.release ] && [ ! -L data/.release ]; then
    v=$(sed -n "s/^$1 \(v[0-9]*\.[0-9]*\.[0-9]*[0-9a-z-]*\)\$/\1/p" data/.release | tail -n 1)
    [ -z "$v" ] || { echo "$v"; return 0; }
  fi
  for v in $(asowner git tag --points-at "$1" -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname 2>/dev/null | grep -E '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' | head -n 5); do
    [ "$(verified "$v" 2>/dev/null)" != "$1" ] || { echo "$v"; return 0; }
  done
  v=$(asowner git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' "$1" 2>/dev/null | grep -E '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(-[0-9]+-g[0-9a-f]+)?$' || true)
  echo "${v:-$(short "$1")}"
}
HAVE=$(version_of "$CURRENT")
# the version the running code is based on (v1.1.2 also for commits after it), empty when unknown
RUNNING=$(printf '%s\n' "$HAVE" | grep -Eo '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' || true)
# included COMMIT → 0 when the running code already contains it: never an update, whatever the version is called
included() { asowner git merge-base --is-ancestor "$1" "$CURRENT" 2>/dev/null; }

if [ "$TARGET" = "--status" ]; then
  echo "Code:       $(short "$CURRENT")  $(asowner git log -1 --format='%s (%cr)' HEAD)"
  echo "nginx:      $(label cordon-nginx)"
  echo "Monitor:    $( [ "$MON" = 1 ] && label cordon-monitor || echo 'not set up')"
  for t in $(release_tags); do
    newer "$t" "$RUNNING" || break
    if why=$(verified "$t" 2>&1); then included "$why" || echo "Version:    $t is available (signed)"; else echo "Version:    $why – not installed"; fi
  done
  echo "GitHub:     $(asowner git rev-parse --short origin/main)  $(asowner git log -1 --format='%s (%cr)' origin/main)"
  echo "New since then:"
  asowner git log --oneline HEAD..origin/main || true
  echo; $DC ps
  [ "$MON" = 1 ] && { echo; mon ps; }
  pending_hint
  exit 0
fi

# compose_image FILE SERVICE → the image the compose file names for a service ("" when it is not a plain image name)
compose_image() {
  awk -v s="  $2:" '$0 == s { on = 1; next } on && /^  [^ ]/ { exit } on && $1 == "image:" { print $2; exit }' "$1" | grep -E '^[a-z0-9][A-Za-z0-9._/:@-]*$' || true
}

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
# waf_version IMAGE → "1.30.9+crs4.32.0" (nginx and rule set); the file is copied out, nothing of the image is started
waf_version() {
  c=$(docker create --network none "$1" 2>/dev/null) || { img_version "$1"; return 0; }
  r=$(docker cp "$c:/etc/modsecurity.d/owasp-crs/crs-setup.conf" - 2>/dev/null | tar -xO 2>/dev/null | sed -n 's/^# OWASP CRS ver\.\([0-9.]\{1,20\}\).*/\1/p' | head -n 1 || true)
  docker rm "$c" >/dev/null 2>&1 || true
  echo "$(img_version "$1")${r:++crs$r}"
}
# nginx_image → the image nginx runs with. Not the name cordon-nginx:local: after a run that was cut off it can already mean another one
nginx_image() { docker inspect -f '{{.Image}}' cordon-nginx 2>/dev/null | grep . || echo cordon-nginx:local; }
# older A B → 0 when version A ("1.30.9+crs4.31.0") has an older nginx or an older rule set than B; a missing part counts as older
older() {
  awk -v a="$1" -v b="$2" 'function lt(x, y,  p, q, i) { split(x, p, "."); split(y, q, "."); for (i = 1; i <= 4; i++) if (p[i] + 0 != q[i] + 0) return p[i] + 0 < q[i] + 0; return 0 }
    BEGIN { split(a, m, "[+]crs"); split(b, n, "[+]crs"); exit !(lt(m[1], n[1]) || lt(m[2], n[2])) }'
}
# built_on BASE IMAGE → 0 when IMAGE was built on exactly this BASE: it starts with all of its layers. One layer alone says
# nothing – the last ones of the OWASP image (an empty folder) are the same in every release.
built_on() {
  b=$(image_layers "$1"); [ -n "$b" ] || return 1
  [ "$(image_layers "$2" | head -n "$(printf '%s\n' "$b" | grep -c .)")" = "$b" ]
}
# base_state NAME BASE BUILT… → "IMAGE NAME new|current|error RUNNING LATEST": pulls BASE; new when a built image was built
# on an older one. RUNNING is the version of the first built image.
base_state() {
  name=$1; base=$2; shift 2
  if ! docker pull -q "$base" >/dev/null 2>&1; then echo "IMAGE $name error"; return 0; fi
  [ -n "$(image_layers "$base")" ] || { echo "IMAGE $name error"; return 0; }
  if [ "$name" = nginx ]; then vers="$(waf_version "$1") $(waf_version "$base")"; else vers="$(img_version "$1") $(img_version "$base")"; fi
  for img in "$@"; do
    built_on "$base" "$img" || { echo "IMAGE $name new $vers"; return 0; }
  done
  echo "IMAGE $name current $vers"
}
# pulled_state NAME CONTAINER SERVICE → pulls the image docker-compose.yml names for the service (a fixed version and
# digest); new when the running container still uses another one
pulled_state() {
  name=$1; ref=$(compose_image docker-compose.yml "$3")
  [ -n "$ref" ] && docker pull -q "$ref" >/dev/null 2>&1 || { echo "IMAGE $name error"; return 0; }
  running=$(docker inspect -f '{{.Image}}' "$2" 2>/dev/null || true)
  vers="$(img_version "$running") $(img_version "$ref")"
  if [ "$running" = "$(docker image inspect -f '{{.Id}}' "$ref")" ]; then echo "IMAGE $name current $vers"; else echo "IMAGE $name new $vers"; fi
}
# waf_base DOCKERFILE → the base image of our nginx image (named directly up to v1.1.2)
waf_base() {
  b=$(sed -n 's/^ARG BASE_IMAGE=\([^ ]*\).*/\1/p' "$1" | head -n 1)
  [ -n "$b" ] || b=$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$1" | head -n 1)
  echo "$b"
}
if [ "$TARGET" = "--tags" ] || [ "$TARGET" = "--check" ]; then
  # the running code, then the version tags, newest first. TAG = can be installed: a version newer than the running one
  # is only listed as such when its signature is valid. At most 5 are checked – a flood of tags must not block this.
  echo "CURRENT $HAVE"
  n=0
  for t in $(release_tags); do
    if newer "$t" "$RUNNING"; then
      n=$((n + 1))
      why="$t: not checked"
      if [ "$n" -le 5 ] && why=$(verified "$t" 2>&1); then echo "TAG $t"; else echo "UNSIGNED $t"; echo "$why"; fi
    else
      echo "TAG $t"
    fi
  done
  if [ "$TARGET" = "--check" ]; then
    # base images: pulled now (the running stack is untouched – "Update images" then only recreates)
    log "Checking base images"
    base_state nginx "$(waf_base nginx/Dockerfile)" "$(nginx_image)"
    pulled_state fail2ban cordon-fail2ban fail2ban
    pulled_state acme cordon-acme acme
    [ "$MON" = 1 ] && base_state node "$(sed -n 's/^ARG NODE_IMAGE=//p' monitor/app/Dockerfile | head -n 1)" cordon-monitor:latest cordon-control:latest
  fi
  exit 0
fi

REBUILD=0; PULL=0; WAF=0
if [ "$TARGET" = "--rebuild" ]; then REBUILD=1; TARGET=HEAD; fi
if [ "$TARGET" = "--pull" ]; then REBUILD=1; PULL=1; TARGET=HEAD; fi
if [ "$TARGET" = "--waf" ]; then WAF=1; TARGET=HEAD; fi
if [ "$TARGET" = "--waf-auto" ]; then WAF=2; TARGET=HEAD; fi

if [ -z "$TARGET" ]; then
  # no argument: the newest signed version, never an older one than the running code
  n=0
  for t in $(release_tags); do
    n=$((n + 1)); { newer "$t" "$RUNNING" && [ "$n" -le 5 ]; } || break
    if why=$(verified "$t" 2>&1); then included "$why" && continue; TARGET=$t; break; fi
    echo "Skipped: $why"
  done
  [ -n "$TARGET" ] || TARGET=HEAD
fi
if [ "$TARGET" = HEAD ]; then
  COMMIT=$(asowner git rev-parse HEAD)   # the running code – nothing new to check
elif [ "$UNSIGNED" = 1 ]; then
  COMMIT=$(asowner git rev-parse -q --verify "$TARGET^{commit}" 2>/dev/null) || { echo "Unknown version: $TARGET"; exit 1; }
  echo "NOTE: $TARGET is installed without checking its signature (--unsigned)."
elif printf '%s\n' "$TARGET" | grep -Eq '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'; then
  # the commit comes out of the signed text, not from looking the name up a second time
  if ! COMMIT=$(verified "$TARGET"); then
    echo "Not installed – nothing was changed. Only versions signed by the maintainer are installed (release-signers)."
    echo "If you know why (e.g. a version before v1.1.2):  sudo ./deploy.sh --unsigned $TARGET"
    exit 1
  fi
  SIGNED=1
else
  echo "$TARGET is not a version. A commit or branch has no signature to check – if you want it anyway:"
  echo "  sudo ./deploy.sh --unsigned $TARGET"
  exit 1
fi
NEW=$(asowner git rev-parse -q --verify "$COMMIT^{commit}" 2>/dev/null) || { echo "Unknown version: $TARGET"; exit 1; }
case $TARGET in v[0-9]*.[0-9]*.[0-9]*) VERSION=$TARGET ;; *) VERSION=$(version_of "$NEW") ;; esac
printf '%s\n' "$VERSION" | grep -Eq '^[A-Za-z0-9.-]{1,64}$' || VERSION=$(short "$NEW")
TAG=$(short "$NEW")   # of the images built here

# rented server without a LAN (NET_MODE=hosted): a version from before that would find neither its networks nor its ports
if [ "$(env_get .env NET_MODE)" = hosted ] && ! asowner git cat-file -e "$NEW:docker-compose.hosted.yml" 2>/dev/null; then
  echo "$VERSION cannot run on a server without a LAN (NET_MODE=hosted in .env). Nothing was changed."; exit 1
fi

# ── Sign-in in front of apps (optional service "login", from v1.2.3) ──
login_on() { case ",$(env_get .env COMPOSE_PROFILES | tr -d ' ')," in *,login,*) return 0 ;; esac; return 1; }
login_ok() { docker exec cordon-nginx curl -sf -o /dev/null -m 3 --unix-socket /run/cordon-login/authelia.sock http://localhost/api/health 2>/dev/null; }
# protected_sites names|open < sites.json → the domains behind a sign-in (and the login addresses), or the list without them.
# Runs in the agent's image: there is no JSON tool to count on here
protected_sites() {
  docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint node cordon-control:latest -e '
    const j = JSON.parse(require("fs").readFileSync(0, "utf8")), list = Array.isArray(j) ? j : j.sites;
    const page = (s) => s.kind === "login", locked = (s) => page(s) || (s.login !== undefined && s.login !== null);
    if (process.argv[1] === "names") for (const s of list.filter(locked)) console.log(`  ${s.domains.join(" ")}${page(s) ? "  (login address, removed)" : ""}`);
    else { const sites = list.filter((s) => !page(s)).map(({ login, ...s }) => s); console.log(JSON.stringify(Array.isArray(j) ? sites : { ...j, sites }, null, 2)); }' "$1"
}
SITES=data/control/sites.json
DROP_LOGIN=0
if [ -f "$SITES" ] && [ ! -L "$SITES" ] && ! asowner git cat-file -e "$NEW:monitor/control/login.mjs" 2>/dev/null \
   && grep -Eq '"login"[[:space:]]*:[[:space:]]*[^n[:space:]]|"kind"[[:space:]]*:[[:space:]]*"login"' "$SITES"; then
  echo "$VERSION knows no sign-in in front of sites. These would be open to everybody who reaches them:"
  names=$(protected_sites names < "$SITES" | tr -cd '[:print:]\n')
  [ -n "$names" ] || names="  (the list could not be read – see Sites in the dashboard)"
  printf '%s\n' "$names"
  if [ "$OPEN_SITES" = 0 ]; then
    echo "Nothing was changed. Switch these sites off or limit them to the local network in the dashboard first – or accept it:"
    echo "  sudo ./deploy.sh $( [ "$UNSIGNED" = 1 ] && echo '--unsigned ')$TARGET --open-protected-sites"
    exit 1
  fi
  DROP_LOGIN=1
fi

# ── The dashboard's own domain: a version from before that refuses the whole list of sites with it. Closing this way in opens
# nothing; the others (LAN, SSH tunnel, VPN) stay ──
DROP_DASHBOARD=0
if [ -f "$SITES" ] && [ ! -L "$SITES" ] && ! asowner git cat-file -e "$NEW:monitor/control/site-dashboard.mjs" 2>/dev/null \
   && grep -Eq '"kind"[[:space:]]*:[[:space:]]*"dashboard"' "$SITES"; then
  echo "$VERSION cannot serve the dashboard under a domain of its own: this address is removed from the list of sites."
  DROP_DASHBOARD=1
fi

if [ -n "$(asowner git status --porcelain)" ]; then
  [ "$WAF" = 0 ] || waf_note changes
  echo "Aborted: the folder has local changes that are not in Git:"
  asowner git status --short
  echo "Changes belong in the repository. Reset changed files with:  git checkout -- ."
  exit 1
fi

changed() { [ "$REBUILD" = 1 ] || ! asowner git diff --quiet "$CURRENT" "$NEW" -- "$@"; }
STACK=0; NGINX_IMG=0; MONUP=0
changed docker-compose.yml nginx modsecurity fail2ban && STACK=1
[ "$(env_get .env NET_MODE)" = hosted ] && changed docker-compose.hosted.yml && STACK=1
{ changed nginx/Dockerfile || ! docker image inspect cordon-nginx:local >/dev/null 2>&1; } && NGINX_IMG=1 && STACK=1
if [ "$MON" = 1 ]; then
  { changed monitor || [ "$(label cordon-monitor)" != "$VERSION" ]; } && MONUP=1
fi

# only the nginx/WAF image: everything else stays as it runs
if [ "$WAF" != 0 ]; then STACK=1; NGINX_IMG=1; MONUP=0; fi

if [ "$STACK" = 0 ] && [ "$MONUP" = 0 ] && [ "$CURRENT" = "$NEW" ]; then
  echo "Already up to date ($VERSION) – nothing to do.  (Rebuild everything: sudo ./deploy.sh --rebuild)"
  pending_hint
  exit 0
fi
if [ "$CURRENT" != "$NEW" ]; then
  echo "Switching from $(short "$CURRENT") to $TAG ($VERSION):"
  if asowner git merge-base --is-ancestor "$CURRENT" "$NEW"; then asowner git log --oneline "$CURRENT..$NEW"; else echo "(going back / other branch – rollback)"; fi
fi
echo "Proxy stack: $( [ "$STACK" = 1 ] && echo 'will be updated' || echo 'unchanged')$( [ "$NGINX_IMG" = 1 ] && echo ' (new nginx image)')"
echo "Monitor:     $( [ "$MON" = 0 ] && echo 'not set up – skipped' || { [ "$MONUP" = 1 ] && echo 'will be updated' || echo 'unchanged'; })"

# ── 1. Build images ──────────────────────────────────────────
BUILD=$(mktemp -d /tmp/cordon-build.XXXXXX)
asowner git archive "$NEW" | tar -x -C "$BUILD"
fail_build() { rm -rf "$BUILD"; echo; echo "Build failed – nothing was changed, the previous version keeps running."; exit 1; }
waf_stop() { waf_note "$1"; docker rmi cordon-nginx:candidate >/dev/null 2>&1 || true; rm -rf "${BUILD:?}/"; echo; echo "$2 Nothing was changed, the previous version keeps running."; exit 1; }
WAF_READY=""
build_nginx() {
  base=$(waf_base "$BUILD/nginx/Dockerfile"); live=$(nginx_image)
  log "Fetching the nginx/WAF image"
  docker pull -q "$base" || waf_stop unchecked "The image could not be fetched."
  WAF_DIGEST=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$base" | sed -n "s|^${base%%[:@]*}@\(sha256:[0-9a-f]\{64\}\)\$|\1|p" | head -n 1)
  WAF_FROM=$(waf_version "$live")
  if [ "$WAF" != 0 ]; then
    if built_on "$base" "$live"; then
      # what was refused before has been solved another way: the message about it ends
      if [ -f data/agent/waf-update.json ] && [ ! -L data/agent/waf-update.json ] && ! grep -q '"code":"ok"' data/agent/waf-update.json; then WAF_TO=$WAF_FROM; WAF_FROM=""; waf_note ok; WAF_FROM=$WAF_TO; fi
      rm -rf "${BUILD:?}/"; echo "The nginx/WAF image is already the newest one ($WAF_FROM) – nothing to do."; exit 0
    fi
    if [ "$WAF" = 2 ] && [ -n "$WAF_DIGEST" ] && [ -f data/agent/waf-update.json ] && [ ! -L data/agent/waf-update.json ] \
       && grep -Eq '"code":"(trial|switch|down)"' data/agent/waf-update.json && grep -qF "\"$WAF_DIGEST\"" data/agent/waf-update.json; then
      rm -rf "${BUILD:?}/"; echo "This image was already tried and refused – waiting for the next one (by hand: sudo ./deploy.sh --waf)."; exit 0
    fi
    # at night nothing but the image changes: settings that were edited on the server and never applied would come along, untested
    if [ "$WAF" = 2 ]; then
      want=$($DC config --hash nginx 2>/dev/null | sed -n 's/^nginx  *\([0-9a-f]\{16,\}\)$/\1/p'); have=$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.config-hash" }}' cordon-nginx 2>/dev/null || true)
      if [ -n "$want" ] && [ -n "$have" ] && [ "$want" != "$have" ]; then
        waf_stop settings "The settings on the server (.env, docker-compose.override.yml) or Docker Compose changed since nginx was started. By hand: sudo ./deploy.sh --waf"
      fi
    fi
  fi
  if [ "$UNSIGNED" = 1 ]; then
    echo "NOTE: the signature of the nginx/WAF image is not checked (--unsigned)."
  else
    log "Checking the signature of the nginx/WAF image"
    [ -n "$WAF_DIGEST" ] || waf_stop signature "The image has no digest to check."
    # the check of the version to be installed: its own signature was checked above, and only it knows a new build address
    v="$BUILD/verify-image.sh"; [ -f "$v" ] || v=./verify-image.sh
    rc=0; sh "$v" "${base%%[:@]*}@$WAF_DIGEST" || rc=$?
    [ "$rc" != 1 ] || waf_stop signature "The nginx/WAF image is refused."
    [ "$rc" = 0 ] || waf_stop unchecked "Without a signature check the image is not used."
  fi
  WAF_TO=$(waf_version "$base")
  # correctly signed, but older: a name on Docker Hub can be pointed back. By hand it is possible with --rebuild
  if { [ "$WAF" != 0 ] || [ "$PULL" = 1 ]; } && older "$WAF_TO" "$WAF_FROM"; then waf_stop older "The offered nginx/WAF image ($WAF_TO) is older than the running one ($WAF_FROM)."; fi
  log "Building nginx image $VERSION"
  docker build --build-arg BASE_IMAGE="${base%%[:@]*}@$WAF_DIGEST" --label cordon.version="$VERSION" -t cordon-nginx:candidate "$BUILD/nginx" || waf_stop build "The nginx image could not be built."
  # same version, new image: try it beside the running one first. A new version of Cordon brings its own configuration
  # and migrations – it is checked after the switch, with the rollback below.
  if [ "$CURRENT" = "$NEW" ] && docker inspect cordon-nginx >/dev/null 2>&1; then
    log "Trial run of the new image with test attacks"
    rc=0; sh "$BUILD/waf-trial.sh" cordon-nginx:candidate > "$BUILD/trial.log" 2>&1 || rc=$?
    grep -v '^TRIAL ' "$BUILD/trial.log" || true
    if [ "$rc" = 0 ]; then WAF_READY=$(sed -n 's/^TRIAL ok \([0-9]\{1,4\}\)$/\1/p' "$BUILD/trial.log")
    # --rebuild is the way out of a broken stack: a trial that is not possible does not hold it up, a failed one does
    elif [ "$rc" = 2 ] && [ "$PULL" = 0 ] && [ "$WAF" = 0 ]; then echo "Going on without it (--rebuild)."
    elif [ "$rc" = 1 ]; then waf_stop trial "The new nginx/WAF image is not used."
    else waf_stop notrial "Without a trial run the image is not used."; fi
  fi
  docker tag cordon-nginx:candidate "cordon-nginx:$TAG" || waf_stop build "The new image could not be named."
  docker rmi cordon-nginx:candidate >/dev/null 2>&1 || true
}
# ── ready-made images of the dashboard and the agent (.github/workflows/release.yml)
READY_REPO=ghcr.io/arturfromtheblock
READY_DEFAULT=0   # without READY_IMAGES in .env: 0 = build here, 1 = download
# use_ready → 0 when they may be used: switched on, a signed version, nothing that asks for a build, and this is not a fork (its versions
# have other commits, the images on ghcr.io never belong to them)
use_ready() {
  want=$(env_get .env READY_IMAGES)
  [ "${want:-$READY_DEFAULT}" = 1 ] && [ "$SIGNED" = 1 ] && [ "$REBUILD" = 0 ] \
    && asowner git config --get remote.origin.url | grep -Eqi '[:/]arturfromtheblock/cordon(\.git)?/?$'
}
# is_ready IMAGE → 0 when a local image came from there (images built here carry no commit)
is_ready() { [ -n "$(docker image inspect -f '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$1" 2>/dev/null | grep -v '^<no value>$')" ]; }
# ready_clean → removes the ghcr.io names; what is tagged cordon-…:$TAG stays, everything else goes
ready_clean() {
  for n in monitor control; do
    docker images --digests --format '{{.Repository}}:{{.Tag}} {{.Repository}}@{{.Digest}}' "$READY_REPO/cordon-$n" 2>/dev/null \
      | while read -r a b; do docker rmi "$a" >/dev/null 2>&1 || true; docker rmi "$b" >/dev/null 2>&1 || true; done
  done
  return 0
}
# ready_image NAME → fetches and checks one image and sets READY_REF (by digest); 1 = not usable, 2 = refused. Nothing is started.
ready_image() {
  ref="$READY_REPO/cordon-$1"
  if ! out=$(docker pull "$ref:$VERSION" 2>&1); then
    echo "cordon-$1 $VERSION cannot be downloaded: $(printf '%s\n' "$out" | tail -n 1 | tr -cd '\40-\176' | cut -c1-200)"; return 1
  fi
  digest=$(printf '%s\n' "$out" | sed -n 's/^Digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p' | tail -n 1)
  [ -n "$digest" ] || { echo "cordon-$1 $VERSION has no digest to check."; return 1; }
  READY_REF="$ref@$digest"
  echo "$READY_REF"
  # from here on only the digest counts. The check is the one of the version running now, like that of the tag
  rc=0; sh ./verify-image.sh "$READY_REF" "$VERSION" "$NEW" || rc=$?
  [ "$rc" != 1 ] || return 2
  [ "$rc" = 0 ] || return 1
  docker pull -q "$READY_REF" >/dev/null 2>&1 || { echo "cordon-$1 cannot be downloaded by digest."; return 1; }
  # the signature is the same for both images: the name inside tells them apart
  want="$(docker version -f '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null) $VERSION cordon-$1"
  have=$(docker image inspect -f '{{.Os}}/{{.Architecture}} {{ index .Config.Labels "cordon.version" }} {{ index .Config.Labels "org.opencontainers.image.title" }}' "$READY_REF" 2>/dev/null || true)
  [ "$have" = "$want" ] || { echo "cordon-$1 does not fit: $(printf '%s' "$have" | tr -cd '\40-\176' | cut -c1-120) instead of $want"; return 1; }
}
# fetch_ready → 0 when both images are here as cordon-monitor:$TAG and cordon-control:$TAG; both or none
fetch_ready() {
  log "Downloading monitor images $VERSION"
  got=0; ready_image monitor || got=$?
  if [ "$got" = 0 ]; then monitor_ref=$READY_REF; ready_image control || got=$?; fi
  if [ "$got" = 0 ]; then docker tag "$monitor_ref" "cordon-monitor:$TAG" && docker tag "$READY_REF" "cordon-control:$TAG" || got=1; fi
  ready_clean
  if [ "$got" = 2 ]; then
    rm -rf "${BUILD:?}/"
    echo; echo "The ready-made images are refused: they were not built from the signed code of $VERSION. Nothing was changed, the previous version keeps running."
    echo "If the version came out a few minutes ago, its images may not be finished – try again later. Without them:"
    echo "READY_IMAGES=0 in .env builds them on this server."
    exit 1
  fi
  [ "$got" = 0 ] || { echo "The images are built on this server instead."; return 1; }
}
if [ "$PULL" = 1 ]; then
  log "Pulling acme.sh and Fail2Ban images"
  $DC pull acme fail2ban || fail_build
  if login_on; then $DC pull login || fail_build; fi
fi
if [ "$NGINX_IMG" = 1 ]; then build_nginx; fi
if [ "$MONUP" = 1 ]; then
  READY=0; use_ready && READY=1
  if docker image inspect "cordon-monitor:$TAG" >/dev/null 2>&1 && docker image inspect "cordon-control:$TAG" >/dev/null 2>&1 && [ "$REBUILD" = 0 ] \
     && { [ "$READY" = 1 ] || { ! is_ready "cordon-monitor:$TAG" && ! is_ready "cordon-control:$TAG"; }; }; then
    log "Monitor images $TAG are already here – reusing them"
  elif [ "$READY" = 1 ] && fetch_ready; then :
  else
    log "Building monitor images $VERSION (takes a few minutes the first time)"
    docker build --pull --build-arg APP_VERSION="$VERSION" --label cordon.version="$VERSION" -t "cordon-monitor:$TAG" "$BUILD/monitor/app" || fail_build
    docker build --pull --build-arg APP_VERSION="$VERSION" --label cordon.version="$VERSION" -t "cordon-control:$TAG" "$BUILD/monitor/control" || fail_build
  fi
fi
# Fail2Ban and acme.sh come from Docker Hub in the exact version docker-compose.yml names: fetched now, so a failed
# download stops here and not between the old and the new stack
if [ "$STACK" = 1 ] && [ "$WAF" = 0 ]; then
  for svc in fail2ban acme login; do
    if [ "$svc" = login ] && ! login_on; then continue; fi
    img=$(compose_image "$BUILD/docker-compose.yml" "$svc")
    [ -n "$img" ] || continue
    docker image inspect "$img" >/dev/null 2>&1 || { log "Fetching the $svc image"; docker pull "$img" || fail_build; }
  done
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
  NAME="monitor-$(date +%Y%m%d-%H%M%S)-vor-$TAG.db"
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

if [ "$WAF" = 0 ] && [ -f data/agent/backup.env ] && [ -f backup.sh ]; then
  log "Encrypted backup"
  # with a limit: a network drive that no longer answers must not hold the update
  if command -v timeout >/dev/null 2>&1; then timeout 900 sh ./backup.sh || BACKUP_NOTE=1; else sh ./backup.sh || BACKUP_NOTE=1; fi
  [ -z "${BACKUP_NOTE:-}" ] || echo "The update goes on without it – please look at Settings › Backup afterwards."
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
        echo "$name" | grep -Eq '^[0-9a-f]{12}_cordon-(nginx|fail2ban|acme|login|monitor|control)$' || continue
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
  ready_clean   # left by a run that was cut off
  # earlier versions of the images named by digest: Docker keeps them until told otherwise (one in use is refused)
  for svc in fail2ban acme login; do
    ref=$(compose_image docker-compose.yml "$svc"); keep=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null || true)
    repo=${ref%%@*}; repo=${repo%:*}
    [ -n "$keep" ] && [ -n "$repo" ] || continue
    docker images -q --no-trunc "$repo" 2>/dev/null | sort -u | grep -vx "$keep" | while read -r id; do docker rmi "$id" >/dev/null 2>&1 || true; done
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
exec_bits() { chmod 755 nginx/entrypoint/90-cordon.sh nginx/scripts/logs.sh nginx/scripts/watch.sh cordon.sh cert.sh backup.sh restore.sh 2>/dev/null || true; }
acme_changed() {
  want=$(docker image inspect -f '{{.Id}}' "$(compose_image docker-compose.yml acme)" 2>/dev/null || true)
  [ -n "$want" ] && [ "$(docker inspect -f '{{.Image}}' cordon-acme 2>/dev/null)" != "$want" ]
}
# the sign-in service follows COMPOSE_PROFILES in .env; a version that does not know it leaves nothing of it running. Without a new
# image or other settings of the container it is not restarted (that would sign everybody out)
login_up() {
  if login_on && [ -n "$(compose_image docker-compose.yml login)" ]; then $DC up -d --no-build login
  elif docker container inspect cordon-login >/dev/null 2>&1; then
    echo "Stopping the sign-in service."; docker stop -t 10 cordon-login >/dev/null; docker rm cordon-login >/dev/null
  fi
}
# open_sites → going back below v1.2.3 on request: the list of sites without the sign-in; the one before stays in data/agent
open_sites() {
  t=$(mktemp data/control/.sites.XXXXXX) && protected_sites open < "$SITES" > "$t" && [ -s "$t" ] || { rm -f "${t:-}"; echo "The list of sites could not be rewritten."; return 1; }
  cp "$SITES" data/agent/sites-protected.json && chmod 600 data/agent/sites-protected.json && chmod 644 "$t" && mv -fT "$t" "$SITES" || return 1
  OPENED=1
  # an older setup.sh --apply stops at a setting it does not know
  if [ -f data/agent/stack.env ] && [ ! -L data/agent/stack.env ] && grep -q '^COMPOSE_PROFILES=' data/agent/stack.env; then
    t=$(mktemp data/agent/.stack.XXXXXX) && { grep -v '^COMPOSE_PROFILES=' data/agent/stack.env > "$t" || true; } && chmod 600 "$t" && mv -fT "$t" data/agent/stack.env
    grep -q '^[A-Z]' data/agent/stack.env || rm -f data/agent/stack.env
  fi
  echo "The sign-in in front of the sites above is removed (list before: data/agent/sites-protected.json)."
}
# drop_dashboard → going back to a version without the dashboard's own domain: the list without it; the one before stays in data/agent
drop_dashboard() {
  t=$(mktemp data/control/.sites.XXXXXX) && docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint node cordon-control:latest -e '
    const j = JSON.parse(require("fs").readFileSync(0, "utf8")), sites = (Array.isArray(j) ? j : j.sites).filter((s) => s.kind !== "dashboard");
    console.log(JSON.stringify(Array.isArray(j) ? sites : { ...j, sites }, null, 2));' < "$SITES" > "$t" && [ -s "$t" ] || { rm -f "${t:-}"; echo "The list of sites could not be rewritten."; return 1; }
  cp "$SITES" data/agent/sites-dashboard.json && chmod 600 data/agent/sites-dashboard.json && chmod 644 "$t" && mv -fT "$t" "$SITES" || return 1
  DASHBOARD_DROPPED=1
  echo "The dashboard is no longer reachable under its own domain (list before: data/agent/sites-dashboard.json)."
}
stack_up() {
  exec_bits
  clear_leftovers
  if [ "$WAF" != 0 ]; then
    # only nginx; stopped on purpose = the new image is used at its next start
    if [ "$NGINX_OFF" = 1 ]; then $DC up --no-start --no-build --force-recreate nginx; else $DC up -d --no-build --force-recreate nginx; fi
    return
  fi
  if [ "$NGINX_OFF" = 1 ]; then
    echo "Operating mode \"off\" – nginx stays stopped, only Fail2Ban is recreated."
    $DC up -d --no-build --force-recreate fail2ban
  else
    $DC up -d --no-build --force-recreate nginx fail2ban
  fi
  # other acme.sh image: recreate it too; its state lives in data/acme
  if [ "$PULL" = 1 ] || acme_changed; then $DC up -d --no-build --force-recreate acme; fi
  login_up
}
stack_ok() {
  [ "$NGINX_OFF" = 1 ] && return 0
  # asked directly (Docker's own health check looks only every 30 seconds). How long a start takes is known after a trial
  # run; without one 150 seconds. A container that keeps ending is given up at once.
  limit=150; [ -z "$WAF_READY" ] || limit=$((30 + WAF_READY * 5)); [ "$limit" -le 150 ] || limit=150
  end=$(($(date +%s) + limit))
  while [ "$(date +%s)" -lt "$end" ]; do
    if docker exec cordon-nginx wget -qO- http://127.0.0.1/nginx-health >/dev/null 2>&1 \
       && docker exec cordon-nginx nginx -t -q >/dev/null 2>&1; then return 0; fi
    [ "$(docker inspect -f '{{.RestartCount}}' cordon-nginx 2>/dev/null || echo 0)" -lt 3 ] || return 1
    sleep 2
  done
  return 1
}
rollback() {
  trap - EXIT
  set +e   # a rollback step that fails must not end the rollback halfway
  WAF_READY=""   # the previous version gets the full time to start
  [ "$NGINX_STEP" = 1 ] && [ "$CURRENT" = "$NEW" ] && waf_note switch
  log "Automatic rollback to $(short "$CURRENT")"
  [ "$CURRENT" != "$NEW" ] && asowner git checkout -q "$CURRENT" 2>/dev/null || true
  # the sign-in in front of the sites comes back before anything of the previous version starts
  [ "$OPENED" = 1 ] && cp data/agent/sites-protected.json data/control/.sites.back && chmod 644 data/control/.sites.back && mv -fT data/control/.sites.back "$SITES"
  [ "$DASHBOARD_DROPPED" = 1 ] && cp data/agent/sites-dashboard.json data/control/.sites.back && chmod 644 data/control/.sites.back && mv -fT data/control/.sites.back "$SITES"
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
  echo "$(date '+%Y-%m-%d %H:%M:%S')  FAILED $VERSION – back to $(short "$CURRENT")" >> data/deploy.log
  # say what really runs now instead of assuming it
  if [ "$STACK" = 1 ] && ! stack_ok; then
    [ "$NGINX_IMG" = 1 ] && waf_note down
    echo "WARNING: nginx is not healthy after the rollback either – check with ./cordon.sh status"
  elif [ "$MONUP" = 1 ] && [ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" != "true" ]; then
    echo "WARNING: the monitor is not running after the rollback – check with: cd monitor && docker compose ps"
  else
    echo "The previous version is running again."
  fi
  finish
  exit 1
}

NGINX_STEP=0   # 1 while a new nginx image is being put to use
OPENED=0       # 1 once open_sites has rewritten the list of sites
DASHBOARD_DROPPED=0   # 1 once drop_dashboard has
LOGIN_BEFORE=0; if login_on && login_ok; then LOGIN_BEFORE=1; fi
log "Switching code to $VERSION"
# from here on any failing command (set -e) rolls back instead of leaving the new code half deployed
trap 'rc=$?; [ "$rc" -ne 0 ] && rollback; finish' EXIT
if [ "$DROP_DASHBOARD" = 1 ]; then drop_dashboard; fi
if [ "$DROP_LOGIN" = 1 ]; then open_sites; fi
switch_code
# migrations of the new version (create files/folders new code relies on) – idempotent
if [ -f ./migrate.sh ]; then sh ./migrate.sh; fi

# ── 4. Proxy stack ───────────────────────────────────────────
if [ "$STACK" = 1 ]; then
  log "Updating proxy stack (nginx, Fail2Ban)"
  [ "$NGINX_IMG" = 1 ] && NGINX_STEP=1 && docker tag "cordon-nginx:$TAG" cordon-nginx:local
  stack_up
  if stack_ok; then
    echo "nginx is running, configuration OK."
    NGINX_STEP=0
    if [ "$NGINX_IMG" = 1 ]; then echo "nginx/WAF image: $WAF_TO (before: $WAF_FROM)"; fi
    # protected sites are closed without the sign-in service: one that answered before has to answer again
    if [ "$LOGIN_BEFORE" = 1 ] && [ "$NGINX_OFF" = 0 ] && [ "$DROP_LOGIN" = 0 ]; then
      i=0; while [ "$i" -lt 30 ] && ! login_ok; do i=$((i + 1)); sleep 2; done
      if login_ok; then echo "The sign-in service is running."
      else echo "The sign-in service no longer answers:"; docker logs --tail 20 cordon-login 2>&1 || true; rollback; fi
    fi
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
  docker tag "cordon-monitor:$TAG" cordon-monitor:latest
  docker tag "cordon-control:$TAG" cordon-control:latest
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

# early dropping (container cordon-drop, started by the control agent): a version from before does not know it and would leave it.
# Only now: until the agent is replaced it would start the container again
if ! asowner git cat-file -e "$NEW:monitor/control/protect.mjs" 2>/dev/null; then docker rm -f cordon-drop >/dev/null 2>&1 || true; fi

[ "$NGINX_IMG" = 1 ] && waf_note ok
echo "$(date '+%Y-%m-%d %H:%M:%S')  $(short "$CURRENT") -> $VERSION  ($TARGET$( [ "$UNSIGNED" = 1 ] && echo ', unsigned'))  Stack: $STACK  Monitor: $MONUP  backup: $BACKUP" >> data/deploy.log

# which version this code is, for the next run (data/ itself is in no container)
R=$(mktemp data/.release.XXXXXX) && printf '%s %s\n' "$NEW" "$VERSION" > "$R" && mv -fT "$R" data/.release

# remove what this version no longer needs: older builds of the own images (a rollback fetches or rebuilds them), base images
# replaced by a pull, build layers
remove_old_builds "$TAG"
remove_unused_images
trap 'finish' EXIT
log "Done: $VERSION"
pending_hint
