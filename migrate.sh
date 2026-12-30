#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Small, repeatable data migrations – run by deploy.sh right after the code switch (from the NEW version),
# before any container is recreated. Every step must be safe to run again.
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"
# a failing mkdir/chown/chmod/mv stops the update with a message (deploy.sh rolls back) – never a "created" after it
fail() { echo "migrate: $1 – stopped"; exit 1; }

# v0.3.4: block list for the threat lists (nginx includes it, so it has to exist)
# (created in a root-only folder and renamed into place – data/blocklist is writable by the Fail2Ban container;
# -T: a link to a folder planted there is replaced or the rename fails, the file never lands in that folder)
if [ -d data/blocklist ] && [ ! -e data/blocklist/threat.conf ] && [ ! -L data/blocklist/threat.conf ]; then
  { mkdir -p data/.cordon-work && chmod 700 data/.cordon-work; } || fail "data/.cordon-work could not be prepared"
  t=$(mktemp data/.cordon-work/new.XXXXXX) || fail "no temporary file"
  { printf '# no threat lists (managed by Cordon)\n' > "$t" && chmod 644 "$t"; } || fail "data/blocklist/threat.conf could not be written"
  mv -fT "$t" data/blocklist/threat.conf || fail "data/blocklist/threat.conf could not be written"
  echo "migrate: data/blocklist/threat.conf created"
fi

# v0.7.1: allowlist files (nginx includes allowlist.conf, ModSecurity reads the WAF files – they must exist before
# nginx is recreated; empty = no entries). Same as setup.sh: created in a root-only folder and renamed into place,
# world-readable, only where nothing exists yet.
if [ -d data/control ]; then
  for spec in "data/control/allowlist.conf|# no allowlist entries (managed by Cordon)" \
              "data/control/allow-waf-off.txt|" "data/control/allow-waf-detect.txt|" \
              'data/control/allowlist.json|{"version":1,"entries":[]}' \
              "fail2ban/jail.d/zz-allowlist.local|# allowlist – written by Cordon (control agent), do not edit by hand\n[DEFAULT]"; do
    path=${spec%%|*}; text=${spec#*|}
    [ -e "$path" ] || [ -L "$path" ] && continue
    { mkdir -p data/.cordon-work && chmod 700 data/.cordon-work; } || fail "data/.cordon-work could not be prepared"
    t=$(mktemp data/.cordon-work/new.XXXXXX) || fail "no temporary file"
    if [ -n "$text" ]; then printf '%b\n' "$text" > "$t" || fail "$path could not be written"; fi
    chmod 644 "$t" || fail "$path could not be written"
    mv -fT "$t" "$path" || fail "$path could not be written"
    echo "migrate: $path created"
  done
fi

# v0.8.0: sites from the dashboard – rendered site files (data/control/sites), own certificates per site
# (data/sitecerts), ingest hosts per site (data/ingest/<id>/ – keys and proxy tokens: root and group nginx only;
# setgid 2750, so the per-site folders the control agent creates inherit group nginx), and the control agent's own
# folder (data/agent, root only, mounted into the agent alone: pending stack settings incl. DESEC_TOKEN, certificate
# jobs, acme.sh state per site).
# Only the folders themselves are created or corrected, never their contents (legacy ingest files stay as they are).
# v1.2.3: data/login = the optional sign-in service (user 8201): its settings are root's, its database and socket its own.
# data/dashboard/run = the socket nginx reaches the dashboard through (setgid, so the socket gets group nginx).
# A link or a file in their place stops the update (compose would mount whatever a link points to); so does a
# mkdir/chown/chmod that fails.
for spec in "data/control/sites|0:0|755|root:root" "data/sitecerts|0:0|755|root:root" "data/ingest|0:101|2750|root:101" "data/agent|0:0|700|root:root" \
            "data/login|0:0|755|root:root" "data/login/config|0:101|750|root:101" "data/login/state|8201:101|700|8201:101" "data/login/run|8201:101|750|8201:101" \
            "data/dashboard|0:0|755|root:root" "data/dashboard/run|0:101|2750|root:101"; do
  d=${spec%%|*}; rest=${spec#*|}; want=${rest%%|*}; rest=${rest#*|}; mode=${rest%%|*}; own=${rest#*|}
  [ -d data ] || continue
  [ "$d" = data/control/sites ] && [ ! -d data/control ] && continue
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then echo "migrate: $d is not a plain folder – please check it"; exit 1; fi
  if [ ! -d "$d" ]; then
    mkdir -m 700 "$d" || fail "$d could not be created"
    chown -h "$own" "$d" || fail "$d: owner could not be set"
    chmod "$mode" "$d" || fail "$d: mode could not be set"
    echo "migrate: $d created ($own, $mode)"
  elif [ "$(stat -c '%u:%g %a' "$d")" != "$want $mode" ]; then
    chown -h "$own" "$d" || fail "$d: owner could not be set"
    chmod "$mode" "$d" || fail "$d: mode could not be set"
    echo "migrate: $d now $own, mode $mode"
  fi
done
# v1.2.3: data/acme for root alone – acme.sh keeps account keys and the access to the DNS provider there and creates its
# files readable for everybody. Only the folder itself: the acme container writes what is in it. A link somebody set up on
# purpose stays as it is.
if [ -d data/acme ] && [ ! -L data/acme ] && [ "$(stat -c '%u:%g %a' data/acme)" != "0:0 700" ]; then
  chown -h root:root data/acme && chmod 700 data/acme || fail "data/acme: owner/mode could not be set"
  echo "migrate: data/acme now root:root, mode 700"
fi
# v0.8.0: pending stack settings (DESEC_TOKEN!) and the certificate job list move out of data/control (which the
# monitor and nginx mount) into data/agent. Regular files only (a link stays where it is and is reported); a copy
# that already exists in data/agent is newer – the old one is removed.
if [ -d data/agent ] && [ ! -L data/agent ] && [ -d data/control ]; then
  for f in stack.env cert-jobs.json; do
    src=data/control/$f; dst=data/agent/$f
    [ -e "$src" ] || [ -L "$src" ] || continue
    if [ -L "$src" ] || [ ! -f "$src" ]; then echo "migrate: $src is not a regular file – left in place, please check it"; continue; fi
    if [ -e "$dst" ] || [ -L "$dst" ]; then
      rm -f "$src" || fail "$src could not be removed"
      echo "migrate: $src removed (data/agent/$f is newer)"
    else
      mv "$src" "$dst" || fail "$src could not be moved"
      chown -h root:root "$dst" && chmod 600 "$dst" || fail "$dst: owner/mode could not be set"
      echo "migrate: $src moved to data/agent/ (root, 0600)"
    fi
  done
fi

# v0.22.0 and v1.2.0: logs of the ban paths and of the detection (Fail2Ban's jails "cordon-trap" and "cordon-decoy" read them
# and do not start without them; nginx creates them only once a rendered site refers to them). Created like setup.sh does:
# in the root-only data/.cordon-work, handed to nginx (uid 101, it writes data/logs) and renamed into place – rename
# replaces a planted link instead of following it (-T: also a link to a folder, instead of moving the file into that folder).
for f in data/logs/cordon.trap.log data/logs/cordon.decoy.log; do
  [ -d data/logs ] && [ ! -L data/logs ] && [ ! -e "$f" ] && [ ! -L "$f" ] || continue
  { mkdir -p data/.cordon-work && chmod 700 data/.cordon-work; } || fail "data/.cordon-work could not be prepared"
  t=$(mktemp data/.cordon-work/new.XXXXXX) || fail "no temporary file"
  { chmod 644 "$t" && chown 101:101 "$t"; } || fail "$f could not be prepared"
  mv -fT "$t" "$f" || fail "$f could not be written"
  echo "migrate: $f created"
done

# v0.3.4: folder the monitor prepares threat lists in (the control agent reads it)
if [ -d monitor ] && [ ! -d monitor/data/threat ]; then
  mkdir -p monitor/data/threat || fail "monitor/data/threat could not be created"
  echo "migrate: monitor/data/threat created"
fi
# v0.4.0: data/certs belongs to root (group nginx, sticky) instead of nginx – otherwise the internet-facing nginx
# container could rename data/certs/monitor and get the dashboard key handed over by the next setup.sh run
if [ -d data/certs ] && [ ! -L data/certs ] && [ "$(stat -c '%u:%a' data/certs)" != "0:1770" ]; then
  { chown root:101 data/certs && chmod 1770 data/certs; } || fail "data/certs: owner/mode could not be set"
  echo "migrate: data/certs now root:101, mode 1770"
  if [ -d data/certs/monitor ] && [ "$(stat -c %u data/certs/monitor)" != 0 ]; then
    echo "migrate: WARNING – data/certs/monitor is not owned by root; check it and run sudo ./cert.sh --monitor again"
  fi
fi

# v0.7.1: key that seals the stored SMTP password (setup.sh creates it on new installs)
if [ -f monitor/.env ] && ! grep -q '^MONITOR_SECRET=..*' monitor/.env; then
  secret=$(openssl rand -base64 32)
  # the value never becomes an argument of a command: every account of the server can read those while it runs
  new=$(umask 077; mktemp monitor/.env.XXXXXX)
  { grep -v '^MONITOR_SECRET=' monitor/.env; printf '\nMONITOR_SECRET=%s\n' "$secret"; } > "$new"
  chmod 600 monitor/.env; cat "$new" > monitor/.env; rm -f "$new"   # in place: the owner stays
  echo "migrate: MONITOR_SECRET added to monitor/.env"
fi
exit 0
