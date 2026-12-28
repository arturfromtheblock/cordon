#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Was this nginx/WAF base image really built by the OWASP Core Rule Set project?
#
#   sh ./verify-image.sh owasp/modsecurity-crs@sha256:…   → exit 0: yes · 1: no (unsigned, or signed by somebody else)
#                                                             2: could not be checked (no internet, tool missing)
#
# The project signs every image in its GitHub build (Sigstore, no key to look after): the signature names the build file
# it came from, and that has to be the one below. The check runs in Sigstore's own tool "cosign", fixed by digest, in a
# container without rights and without anything of this host. Only a digest is accepted, never a tag – what is
# checked is then exactly what gets built and started.
# ─────────────────────────────────────────────────────────────
set -eu
COSIGN=gcr.io/projectsigstore/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
SIGNER=https://github.com/coreruleset/modsecurity-crs-docker/.github/workflows/publish.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com
REF="${1:-}"
printf '%s\n' "$REF" | grep -Eq '^owasp/modsecurity-crs@sha256:[0-9a-f]{64}$' || { echo "Not an image of the OWASP project by digest: $(printf '%s' "$REF" | tr -cd 'A-Za-z0-9._:/@-' | cut -c1-120)" >&2; exit 1; }

if ! docker image inspect "$COSIGN" >/dev/null 2>&1; then
  echo "Fetching the signature checker (once, about 250 MB)"
  docker pull -q "$COSIGN" >/dev/null || { echo "The signature checker could not be fetched – signature not checked." >&2; exit 2; }
fi
docker rm -f cordon-verify >/dev/null 2>&1 || true
rc=0
# CORDON_COSIGN_OPTS / _ARGS: more options for tests (proxy, trust root)
# shellcheck disable=SC2086
OUT=$(docker run --rm --name cordon-verify --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 200 --tmpfs /tmp -e HOME=/tmp ${CORDON_COSIGN_OPTS:-} \
  "$COSIGN" verify --timeout 2m ${CORDON_COSIGN_ARGS:-} --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" "$REF" 2>&1) || rc=$?
if [ "$rc" = 0 ]; then echo "Signature of the OWASP project is valid."; exit 0; fi
printf '%s\n' "$OUT" | tr -cd '\n\40-\176' | cut -c1-300 | tail -n 4 >&2
# a clear "no" only for answers that say so – everything else (no connection, registry down) is "not checked"
if printf '%s\n' "$OUT" | grep -Eqi 'no signatures found|no matching (signatures|attestations|CertificateIdentity)|invalid signature|failed to verify (signature|certificate)'; then
  echo "The image is NOT signed by the OWASP project." >&2; exit 1
fi
echo "The signature could not be checked." >&2
exit 2
