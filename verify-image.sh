#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Was this image really built by the project it claims to come from?
#
#   sh ./verify-image.sh owasp/modsecurity-crs@sha256:…             → the nginx/WAF base image, built by the OWASP project
#   sh ./verify-image.sh ghcr.io/arturfromtheblock/cordon-monitor@sha256:… v1.2.3 COMMIT
#                                                                   → a ready-made image of Cordon (also cordon-control),
#                                                                     built from this commit of this version
#   exit 0: yes · 1: no (unsigned, or signed by somebody else) · 2: could not be checked (no internet, tool missing)
#
# Both projects sign every image in their GitHub build (Sigstore, no key to look after): the signature names the build file
# it came from, and that has to be the one below. For Cordon it also names the commit: COMMIT is what verify-release.sh
# printed for the version, so an image counts only when it was built from the code the maintainer signed.
# The check runs in Sigstore's own tool "cosign", fixed by digest, in a container without rights and without anything
# of this host. Only a digest is accepted, never a tag – what is checked is then exactly what gets built and started.
# ─────────────────────────────────────────────────────────────
set -eu
COSIGN=gcr.io/projectsigstore/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
ISSUER=https://token.actions.githubusercontent.com
REF="${1:-}"
SHOWN=$(printf '%s' "$REF" | tr -cd 'A-Za-z0-9._:/@-' | cut -c1-120)
# one line only (grep would accept a good line among others)
case "$REF${2:-}${3:-}" in *"
"*) echo "Not an image by digest: $SHOWN" >&2; exit 1 ;; esac
is() { printf '%s\n' "$1" | grep -Eq "$2"; }
if is "$REF" '^owasp/modsecurity-crs@sha256:[0-9a-f]{64}$'; then
  WHO="the OWASP project"
  set -- --certificate-identity https://github.com/coreruleset/modsecurity-crs-docker/.github/workflows/publish.yml@refs/heads/main
elif is "$REF" '^ghcr\.io/arturfromtheblock/cordon-(monitor|control)@sha256:[0-9a-f]{64}$'; then
  { is "${2:-}" '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' && is "${3:-}" '^[0-9a-f]{40}$'; } || { echo "Which version and commit?  sh ./verify-image.sh $SHOWN v1.2.3 COMMIT" >&2; exit 1; }
  WHO="Cordon $2"
  set -- --certificate-identity "https://github.com/arturfromtheblock/cordon/.github/workflows/release.yml@refs/tags/$2" --certificate-github-workflow-sha "$3"
else
  echo "Not an image of the OWASP project or of Cordon by digest: $SHOWN" >&2; exit 1
fi

if ! docker image inspect "$COSIGN" >/dev/null 2>&1; then
  echo "Fetching the signature checker (once, about 250 MB)"
  docker pull -q "$COSIGN" >/dev/null || { echo "The signature checker could not be fetched – signature not checked." >&2; exit 2; }
fi
docker rm -f cordon-verify >/dev/null 2>&1 || true
rc=0
# CORDON_COSIGN_OPTS / _ARGS: more options for tests (proxy, trust root)
# shellcheck disable=SC2086
OUT=$(docker run --rm --name cordon-verify --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 200 --tmpfs /tmp -e HOME=/tmp ${CORDON_COSIGN_OPTS:-} \
  "$COSIGN" verify --timeout 2m ${CORDON_COSIGN_ARGS:-} "$@" --certificate-oidc-issuer "$ISSUER" "$REF" 2>&1) || rc=$?
if [ "$rc" = 0 ]; then echo "Signature of $WHO is valid."; exit 0; fi
printf '%s\n' "$OUT" | tr -cd '\n\40-\176' | cut -c1-300 | tail -n 4 >&2
# a clear "no" only for answers that say so – everything else (no connection, registry down) is "not checked"
if printf '%s\n' "$OUT" | grep -Eqi 'no signatures found|no matching (signatures|attestations|CertificateIdentity)|invalid signature|failed to verify (signature|certificate)'; then
  echo "The image is NOT signed by $WHO." >&2; exit 1
fi
echo "The signature could not be checked." >&2
exit 2
