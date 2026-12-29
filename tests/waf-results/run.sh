#!/bin/sh
# ─────────────────────────────────────────────────────────────
# What the firewall stops: starts Cordon's nginx with the WAF on, sends the requests of corpus.mjs and compares the result with
# the one in this repository (docs/waf-results.md, results.json)
#
#   sh tests/waf-results/run.sh [--write] [IMAGE]     default image: cordon-nginx:local
#     exit 0: not worse than before · 1: an attack that was stopped gets through, or a harmless request is newly refused
#          2: the test was not possible
#
# Needs Linux, Docker with Compose and Node 22. The containers are called waf-…, sit in a network without a way out (Docker
# "--internal") and are removed at the end; a running Cordon is not touched.
# ─────────────────────────────────────────────────────────────
set -eu
cant() { echo "Test not possible: $1" >&2; exit 2; }
WRITE=""; IMAGE=cordon-nginx:local
for a in "$@"; do
  case "$a" in
    --write) WRITE=--write ;;
    -*) echo "Usage: sh tests/waf-results/run.sh [--write] [IMAGE]" >&2; exit 2 ;;
    *) IMAGE=$a ;;
  esac
done
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
command -v docker >/dev/null 2>&1 || cant "docker is missing"
command -v node >/dev/null 2>&1 || cant "node is missing"
docker compose version >/dev/null 2>&1 || cant "docker compose is missing"
docker image inspect "$IMAGE" >/dev/null 2>&1 || cant "image $IMAGE is not here (docker build -t cordon-nginx:local nginx)"

RUNS="default strict optional"
NET=waf-results-$$
T=$(mktemp -d)
cleanup() {
  trap - EXIT INT TERM HUP
  for r in $RUNS; do docker rm -f "waf-$r-$$" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

(umask 022; node "$HERE/prepare.mjs" "$ROOT" "$T") || cant "the configuration could not be prepared"
# what the image contains, read from its files
docker run --rm --name "waf-versions-$$" --network none --entrypoint sh "$IMAGE" -c '
  n=$(nginx -v 2>&1 | sed -n "s#^nginx version: nginx/##p")
  m=$(ls /usr/local/modsecurity/lib/ | sed -n "s/^libmodsecurity\.so\.\([0-9]*\.[0-9]*\.[0-9]*\)$/\1/p" | head -n 1)
  c=$(sed -n "s/^# OWASP CRS ver\.\([0-9.]*\).*/\1/p" /etc/modsecurity.d/owasp-crs/crs-setup.conf | head -n 1)
  printf "{\"nginx\":\"%s\",\"modsecurity\":\"%s\",\"crs\":\"%s\"}\n" "$n" "$m" "$c"' > "$T/versions" || cant "the versions could not be read"
grep -Eq '^\{"nginx":"[0-9.]+","modsecurity":"[0-9.]+","crs":"[0-9.]+"\}$' "$T/versions" || cant "the versions could not be read"

docker network create --internal "$NET" >/dev/null || cant "no network"
for r in $RUNS; do
  # like the service in docker-compose.yml (prepare.mjs); the sysctl lets the plain OWASP image open port 443 as well
  set -- docker run -d --name "waf-$r-$$" --network "$NET" --cap-drop ALL --cap-add NET_BIND_SERVICE --sysctl net.ipv4.ip_unprivileged_port_start=0 --pids-limit 512
  while IFS= read -r a; do set -- "$@" "$a"; done < "$T/$r/args"
  "$@" "$IMAGE" >/dev/null || cant "the container did not start"
  echo "waf-$r-$$" > "$T/$r/name"
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "waf-$r-$$" > "$T/$r/ip"
done
for r in $RUNS; do
  i=0
  until docker exec "waf-$r-$$" wget -qO- http://127.0.0.1/nginx-health >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ] || [ "$(docker inspect -f '{{.State.Running}}' "waf-$r-$$")" != true ]; then
      docker logs --tail 15 "waf-$r-$$" >&2 2>&1; cant "nginx did not start"
    fi
    sleep 1
  done
done

node "$HERE/run.mjs" "$ROOT" "$T" $WRITE
