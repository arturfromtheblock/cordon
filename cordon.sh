#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Operations tool:
#   sudo ./cordon.sh status              state of all containers, certificate, country list, bans
#   sudo ./cordon.sh bans                currently banned IPs (temporary and permanent)
#   sudo ./cordon.sh ban 1.2.3.4         ban permanently (manual)
#   sudo ./cordon.sh unban 1.2.3.4       lift a ban (Fail2Ban and manual list)
#   sudo ./cordon.sh modsec              report: which ModSecurity rules matched
#   sudo ./cordon.sh mode [normal|lockdown|maintenance]   show / set the operating mode (same as Cordon)
#   sudo ./cordon.sh passkey-rule [off]  which roles may sign in only with a passkey / switch it off for all of them
#                                        (way back into the dashboard when every passkey is lost)
#   sudo ./cordon.sh secrets             shows the admins' passkeys and releases one complete export of the settings with all
#                                        access data (15 minutes)
#   sudo ./cordon.sh test                check the nginx configuration
#   sudo ./cordon.sh logs                live nginx log
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"
. ./.env
DC="docker compose"
case "${1:-status}" in
  status)
    $DC ps
    echo; echo "Certificate:"; openssl x509 -in data/certs/fullchain.pem -noout -subject -issuer -enddate 2>/dev/null || echo "  none"
    echo; echo "Country list:"; head -1 data/geo/allow.conf 2>/dev/null; echo "  $(grep -c ' 1;' data/geo/allow.conf 2>/dev/null || echo 0) networks"
    echo; echo "Bans: $(grep -c ' 1;' data/blocklist/fail2ban.conf || true) temporary, $(grep -c ' 1;' data/blocklist/fail2ban-permanent.conf || true) permanent (Fail2Ban), $(grep -v '^#' data/blocklist/manual.conf | grep -c ' 1;' || true) manual"
    echo; echo "Mode: $(sh "$0" mode)"
    ;;
  bans)
    echo "temporary:";  grep ' 1;' data/blocklist/fail2ban.conf | sed 's/ 1;//' || true
    echo "permanent:";  grep ' 1;' data/blocklist/fail2ban-permanent.conf data/blocklist/manual.conf | sed 's/ 1;//' || true
    ;;
  ban)
    ip="${2:?IP missing}"
    case "$ip" in *[!0-9A-Fa-f:.]*|"") echo "Not a plain IP address: $ip"; exit 1;; esac
    # own networks, VPN and reserved ranges: bans are checked before the LAN exemption – you would lock yourself out
    case "$ip" in
      0.*|10.*|127.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|::|::1|[fF][cCdD]*|[fF][eE][89aAbB]*|::[fF][fF][fF][fF]:*)
        echo "$ip is an own/reserved address – not banned"; exit 1 ;;
    esac
    # data/blocklist is shared with the Fail2Ban container: root never opens a path there (a link swapped in between
    # a check and the open would redirect the read or write). The list is renamed into the root-only data/.cordon-work
    # (rename moves a link instead of following it), checked there, and the new version is renamed back.
    # Renames back into data/blocklist use mv -T: a link to a folder planted there meanwhile is replaced (GNU) or the
    # rename fails (BusyBox) – the file is never moved into that folder.
    f=data/blocklist/manual.conf; W=data/.cordon-work
    mkdir -p "$W" && chmod 700 "$W" || { echo "$W could not be prepared"; exit 1; }
    old=$(mktemp "$W/old.XXXXXX"); new=$(mktemp "$W/new.XXXXXX")
    mv -f "$f" "$old"
    if [ -L "$old" ] || [ ! -f "$old" ]; then mv -fT "$old" "$f"; rm -f "$new"; echo "$f is not a plain file – refusing"; exit 1; fi
    if grep -qxF "$ip 1;" "$old"; then mv -fT "$old" "$f"; rm -f "$new"; echo "$ip is already banned"; exit 0; fi
    { cat "$old"; echo "$ip 1;"; } > "$new"; chmod 644 "$new"
    mv -fT "$new" "$f" || { echo "$f could not be replaced – the old list is kept in $old"; exit 1; }
    # nginx must accept the list (e.g. 999.1.1.1 or "1.2.3" pass the character check) – otherwise every later reload fails
    if [ "$(docker inspect -f '{{.State.Running}}' cordon-nginx 2>/dev/null)" = "true" ] && ! docker exec cordon-nginx nginx -t -q >/dev/null 2>&1; then
      mv -fT "$old" "$f"
      echo "nginx rejects \"$ip\" – not banned"; exit 1
    fi
    rm -f "$old"
    echo "$ip banned permanently (effective within a few seconds)"
    ;;
  unban)
    ip="${2:?IP missing}"
    case "$ip" in *[!0-9A-Fa-f:.]*|"") echo "Not a plain IP address: $ip"; exit 1;; esac
    $DC exec -T fail2ban fail2ban-client unban "$ip" >/dev/null 2>&1 || true
    # Fail2Ban's own lists are changed inside its container under the lock its ban action takes (it appends to them
    # at any time); manual.conf and threat.conf are swapped via the root-only work folder like in "ban"
    for n in fail2ban.conf fail2ban-permanent.conf; do
      $DC exec -T fail2ban sh /data/action.d/blocklist.sh unban "/blocklist/$n" "$ip" >/dev/null 2>&1 || true
    done
    W=data/.cordon-work; mkdir -p "$W" && chmod 700 "$W" || { echo "$W could not be prepared"; exit 1; }
    for n in manual.conf threat.conf; do
      f=data/blocklist/$n
      [ -e "$f" ] || continue
      old=$(mktemp "$W/old.XXXXXX"); new=$(mktemp "$W/new.XXXXXX")
      mv -f "$f" "$old"
      if [ -L "$old" ] || [ ! -f "$old" ]; then mv -fT "$old" "$f"; rm -f "$new"; echo "$f is not a plain file – skipped"; continue; fi
      # grep: 0 = lines kept, 1 = nothing left; anything else (read error) keeps the old file
      rc=0; grep -vxF -e "$ip 1;" "$old" > "$new" || rc=$?
      if [ "$rc" -le 1 ]; then chmod 644 "$new"; mv -fT "$new" "$f" || { echo "$f could not be replaced – the old list is kept in $old"; exit 1; }; rm -f "$old"; else mv -fT "$old" "$f"; rm -f "$new"; fi
    done
    echo "$ip unbanned"
    ;;
  modsec)
    echo "ModSecurity – matched rules (from data/logs/modsec_audit.log*):"
    echo "Count   Rule ID"
    grep -ho '"ruleId":"[0-9]*"' data/logs/modsec_audit.log* 2>/dev/null | sed 's/"ruleId":"\([0-9]*\)"/\1/' | sort | uniq -c | sort -rn | head -30
    echo; echo "Most affected URIs:"
    grep -ho '"uri":"[^"]*"' data/logs/modsec_audit.log* 2>/dev/null | sort | uniq -c | sort -rn | head -15
    echo; echo "False positives can be excluded in modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf."
    ;;
  mode)
    mkdir -p data/control
    case "${2:-}" in
      "")          if grep -q '444;' data/control/mode.conf 2>/dev/null; then echo lockdown; elif grep -q '503;' data/control/mode.conf 2>/dev/null; then echo maintenance; else echo normal; fi ;;
      normal)      printf '# normal operation\n' > data/control/mode.conf; echo "Mode: normal (effective within a few seconds)" ;;
      lockdown)    printf '# lockdown – LAN/VPN only\n0 444;\n' > data/control/mode.conf; echo "Mode: lockdown (effective within a few seconds)" ;;
      maintenance) printf '# maintenance – external clients see the maintenance page\n0 503;\n' > data/control/mode.conf; echo "Mode: maintenance (effective within a few seconds)" ;;
      *) echo "unknown: $2 (normal|lockdown|maintenance)"; exit 1 ;;
    esac ;;
  passkey-rule)
    case "${2:-}" in ""|off) ;; *) echo "unknown: $2 (nothing or off)"; exit 1 ;; esac
    [ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" = "true" ] || { echo "The dashboard (cordon-monitor) is not running – start it first: cd monitor && docker compose up -d"; exit 1; }
    # the database belongs to the dashboard: changed inside its container; the change is written to its action log
    docker exec -i -e CORDON_RULE_OFF="$( [ "${2:-}" = off ] && echo 1 || echo 0)" cordon-monitor node - <<'JS'
const { DatabaseSync } = require('node:sqlite');
const d = new DatabaseSync(`${process.env.DATA_DIR || '/data'}/monitor.db`);
d.exec('PRAGMA busy_timeout = 5000');
const on = d.prepare('SELECT name FROM roles WHERE passkey_only = 1 ORDER BY id').all().map((r) => r.name);
if (process.env.CORDON_RULE_OFF === '1' && on.length) {
  d.exec('BEGIN IMMEDIATE');
  d.prepare('UPDATE roles SET passkey_only = 0, updated_at = ? WHERE passkey_only = 1').run(Date.now());
  d.prepare('INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?,?,?,?,?,1,?)')
    .run(Date.now(), 'server', 'Passkey rule switched off', on.join(', '), null, 'cordon.sh passkey-rule off');
  d.exec('COMMIT');
  console.log(`Switched off for: ${on.join(', ')}. Signing in with e-mail and password works again.`);
} else console.log(on.length ? `Sign-in only with a passkey: ${on.join(', ')}` : 'No role is limited to passkeys.');
JS
    ;;
  secrets)
    # read by the control agent (POST /secrets/read), which removes it after one reading. data/agent belongs to root alone
    [ -d data/agent ] && [ ! -L data/agent ] || { echo "data/agent is missing – run setup.sh first"; exit 1; }
    # a password alone can add or remove passkeys in the dashboard. So the release names the ones that count: those shown
    # here and confirmed now. Whoever's passkeys or password differ when the export is made gets nothing, nor does a new admin.
    [ "$(docker inspect -f '{{.State.Running}}' cordon-monitor 2>/dev/null)" = "true" ] || { echo "The dashboard (cordon-monitor) is not running – start it first: cd monitor && docker compose up -d"; exit 1; }
    keys=$(docker exec -i cordon-monitor node --no-warnings - <<'JS'
const { DatabaseSync } = require('node:sqlite');
const d = new DatabaseSync(`${process.env.DATA_DIR || '/data'}/monitor.db`, { readOnly: true });
const mark = (s) => '.' + require('node:crypto').createHash('sha256').update(s).digest('hex').slice(0, 16);
const plain = (s) => String(s ?? '').replace(/[^\p{L}\p{N}\p{P}\p{S} ]/gu, ' ').slice(0, 80);
for (const u of d.prepare('SELECT id, email, pw_hash FROM users WHERE role_id = 1 AND disabled_at IS NULL ORDER BY email').all()) {
  const list = d.prepare('SELECT id, name, created_at, rp FROM passkeys WHERE user_id = ? ORDER BY created_at').all(u.id);
  console.log(`# ${plain(u.email)}${list.length ? '' : ': no passkey, the password is enough'}`);
  console.log(`${u.id} ${mark(u.pw_hash)}`); // an account or a password that is newer than this list gets nothing either
  for (const p of list) {
    if (!/^[A-Za-z0-9_-]{1,1400}$/.test(p.id)) throw new Error('unexpected passkey id');
    console.log(`#   passkey "${plain(p.name)}", added ${new Date(p.created_at).toISOString().slice(0, 16).replace('T', ' ')} UTC${p.rp ? `, for ${plain(p.rp)}` : ''}`);
    console.log(`${u.id} ${p.id}`);
  }
}
JS
    ) || { echo "The passkeys of the admins could not be read – nothing released"; exit 1; }
    echo "Admins and their passkeys:"
    printf '%s\n' "$keys" | sed -n 's/^#/ /p'
    printf 'Is this list right, with nothing added or missing? Type "yes" to release the export: '
    read -r answer || answer=
    [ "$answer" = yes ] || { echo "Not released."; exit 1; }
    new=$(umask 077; mktemp data/agent/.secrets-open.XXXXXX)
    { echo $(( $(date +%s) + 900 )); printf '%s\n' "$keys" | grep -v '^#' || true; } > "$new"
    mv -f "$new" data/agent/secrets-open
    echo "Released for 15 minutes and one export: Settings › Backup › Export, \"Complete\"."
    ;;
  test) $DC exec -T nginx nginx -t ;;
  logs) tail -f data/logs/cordon.access.log ;;
  *) echo "unknown: $1"; exit 1 ;;
esac
