#!/bin/sh
# Release build (.github/workflows/release.yml): joins the amd64 and arm64 builds of one image into one and pushes it by
# digest only, without a name anybody would find. Prints the digest. Needs skopeo and jq (on GitHub's runners).
#
#   sh .github/push-image.sh ghcr.io/OWNER/cordon-monitor v1.2.3 COMMIT amd64.tar arm64.tar      (tars of `docker save`)
set -eu
REF=$1; VERSION=$2; COMMIT=$3; NAME=${REF##*/}
L=$(mktemp -d); trap 'rm -rf "$L"' EXIT
file_of() { echo "$L/blobs/sha256/${1#sha256:}"; }

list=""
for arch in amd64 arm64; do
  [ "$arch" = amd64 ] && tar=$4 || tar=$5
  skopeo copy -q "docker-archive:$tar" "oci:$L:$arch" >&2
  one=$(jq -ce --arg a "$arch" '.manifests[] | select(.annotations["org.opencontainers.image.ref.name"] == $a) | {mediaType, digest, size}' "$L/index.json")
  # the build says itself what it is: a mixed-up file stops here
  conf=$(file_of "$(jq -re .config.digest "$(file_of "$(echo "$one" | jq -re .digest)")")")
  jq -e --arg a "$arch" --arg v "$VERSION" --arg c "$COMMIT" --arg n "$NAME" '.os == "linux" and .architecture == $a and (.config.Labels
    | .["cordon.version"] == $v and .["org.opencontainers.image.revision"] == $c and .["org.opencontainers.image.title"] == $n)' "$conf" >/dev/null \
    || { echo "$tar is not $NAME $VERSION for $arch" >&2; exit 1; }
  list="$list$(echo "$one" | jq -c --arg a "$arch" '. + {platform: {architecture: $a, os: "linux"}}')
"
done

T=application/vnd.oci.image.index.v1+json
printf '%s' "$list" | jq -cjs --arg t "$T" '{schemaVersion: 2, mediaType: $t, manifests: .}' > "$L/both"
D=sha256:$(sha256sum "$L/both" | cut -d ' ' -f 1); SIZE=$(wc -c < "$L/both")
mv "$L/both" "$(file_of "$D")"
jq -cn --arg t "$T" --arg d "$D" --argjson s "$SIZE" '{schemaVersion: 2, manifests: [{mediaType: $t, digest: $d, size: $s}]}' > "$L/index.json"
# shellcheck disable=SC2086
skopeo copy -q --all --preserve-digests ${SKOPEO_OPTS:-} "oci:$L" "docker://$REF@$D" >&2
echo "$D"
