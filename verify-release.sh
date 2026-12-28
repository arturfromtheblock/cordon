#!/bin/sh
# ─────────────────────────────────────────────────────────────
# Is this version really from the maintainer?
#
#   sh ./verify-release.sh v1.2.3     → prints the commit of the version (exit 0), or the reason why not (exit 1)
#
# A version counts only when its Git tag is signed with a key listed in release-signers. deploy.sh asks the script and
# the key list of the version that is RUNNING – never those of the version to be installed. Checked here:
#   - the tag object carries an SSH signature by a listed key (git's own format, `git tag -s`)
#   - the name inside the signed text is the name asked for: otherwise an old signed version could be offered again
#     under a new, higher name
#   - it points to a commit
# Uses ssh-keygen from the control agent's image (same version everywhere), else the one of the host.
# ─────────────────────────────────────────────────────────────
set -eu
cd "$(dirname "$0")"
TAG="${1:-}"
SIGNERS=release-signers
ID=cordon-release
AGENT_IMAGE=${CORDON_AGENT_IMAGE:-cordon-control:latest}
no() { echo "$TAG: $1" >&2; exit 1; }

printf '%s\n' "$TAG" | grep -Eq '^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' || { TAG=version; no "not a version name (vX.Y.Z)"; }
{ [ -f "$SIGNERS" ] && [ ! -L "$SIGNERS" ] && grep -Eq "^$ID .*ssh-" "$SIGNERS"; } || no "this version of Cordon has no key to check with ($SIGNERS)"

# Git runs as the owner of the folder (deploy.sh runs as root)
OWNER=$(stat -c %U .)
if [ "$(id -u)" -eq 0 ] && [ "$OWNER" != root ]; then g() { sudo -u "$OWNER" git "$@"; }; else g() { git "$@"; }; fi

OBJ=$(g rev-parse -q --verify "refs/tags/$TAG" 2>/dev/null) || no "unknown version"
[ "$(g cat-file -t "$OBJ" 2>/dev/null)" = tag ] || no "not signed"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/cordon-verify.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM HUP
g cat-file tag "$OBJ" > "$TMP/tag" || no "could not be read"
# signed text = everything before the signature block
sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' "$TMP/tag" > "$TMP/text"
sed -n '/^-----BEGIN SSH SIGNATURE-----$/,/^-----END SSH SIGNATURE-----$/p' "$TMP/tag" > "$TMP/sig"
[ -s "$TMP/sig" ] || no "not signed"

check() {
  # inputs reach the container as variables and standard input: nothing of the host is mounted
  if docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1 \
     && docker run --rm --network none --entrypoint sh "$AGENT_IMAGE" -c 'command -v ssh-keygen' >/dev/null 2>&1; then
    docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp --entrypoint sh \
      -e SIGNERS="$(cat "$SIGNERS")" -e SIG="$(cat "$TMP/sig")" "$AGENT_IMAGE" -c \
      'umask 077; printf "%s\n" "$SIGNERS" > /tmp/signers; printf "%s\n" "$SIG" > /tmp/sig; exec ssh-keygen -Y verify -f /tmp/signers -I "$1" -n git -s /tmp/sig' \
      verify "$ID" < "$TMP/text" >/dev/null 2>&1
  elif command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -Y verify -f "$SIGNERS" -I "$ID" -n git -s "$TMP/sig" < "$TMP/text" >/dev/null 2>&1
  else
    no "cannot be checked – ssh-keygen is missing"
  fi
}
check || no "signature is not from a known key"

# from here on only the signed text counts (its header lines end at the first empty line)
head_of() { sed '/^$/,$d' "$TMP/text" | sed -n "s/^$1 //p"; }
[ "$(head_of tag)" = "$TAG" ] || no "the signature belongs to another version ($(head_of tag | head -n 1 | tr -cd 'A-Za-z0-9._-' | cut -c1-40))"
[ "$(head_of type)" = commit ] || no "does not point to a commit"
COMMIT=$(head_of object)
printf '%s\n' "$COMMIT" | grep -Eq '^([0-9a-f]{40}|[0-9a-f]{64})$' || no "does not point to a commit"
printf '%s\n' "$COMMIT"
