#!/bin/sh
# Watcher: reloads nginx as soon as the block lists (Fail2Ban), country list, operating mode, the networks shared with
# applications (app-nets.sh), the local networks (local-nets.sh), allowlist (incl. the ModSecurity address files), rendered sites, certificates (main and per site), ingest hosts (allowlist, agent CRL,
# rendered config – legacy and per site) change, and rotates the log files before they grow too large.
log() { echo "[cordon-watch] $*"; }
state() {
  { cat /etc/nginx/blocklist/*.conf /etc/nginx/geo/allow.conf /etc/nginx/control/*.conf /etc/nginx/ingest/allow.conf /etc/nginx/ingest/agent-ca.crl \
        /etc/nginx/conf.d/cordon-app-nets.inc /etc/nginx/conf.d/cordon-local-nets.inc /etc/nginx/conf.d/cordon-internal-nets.inc 2>/dev/null
    # with file names: an address moved from allow-waf-off.txt to allow-waf-detect.txt must change the sum too, and a
    # site file renamed or removed as well
    grep -H '' /etc/nginx/control/allow-waf-*.txt /etc/nginx/control/sites/*.conf 2>/dev/null
    grep -H '' /etc/nginx/ingest/*/allow.conf /etc/nginx/ingest/*/agent-ca.crl /etc/nginx/ingest/*/ingest.conf 2>/dev/null
    stat -c '%n %Y %s' /etc/nginx/certs/fullchain.pem /etc/nginx/sitecerts/*/fullchain.pem 2>/dev/null; } | md5sum
}
sleep 10
last=$(state)
while :; do
  sleep 5
  # a Docker network connected or removed while nginx runs: list the application networks again
  sh /opt/cordon/app-nets.sh
  # the local networks: a list saved in the dashboard (the agent applies it at once, this is the safety net)
  sh /opt/cordon/local-nets.sh
  now=$(state)
  if [ "$now" != "$last" ]; then
    if nginx -t -q 2>/dev/null; then
      nginx -s reload && log "change detected – nginx reloaded"
    else
      log "ERROR: new configuration invalid – nginx keeps the previous one"; nginx -t 2>&1 | tail -3
    fi
    last=$now
  fi
  # rotate logs over the size limit (Cordon → Settings › System › Logs; default 50 MB, one old copy)
  sh /opt/cordon/logs.sh auto 2>&1 | while IFS= read -r l; do log "logs: $l"; done
done
