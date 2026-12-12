#!/usr/bin/env bash
# Write SHA256SUMS over the artifacts in a directory and sign every artifact and SHA256SUMS with
# the release key (minisign format, rsign2). Used by the Release workflow's publish job and by
# notarize-macos.sh.
#
# Usage: apps/desktop/release/sign.sh <dir>
#   The secret key comes from $MINISIGN_SECRET_KEY (its content; CI) or the key file
#   ($RTCI_CHAT_MINISIGN_KEY, default ~/.rtci-chat/minisign.key). With neither, the checksums are
#   written, nothing is signed, and the script says so and exits 3: the caller decides whether
#   an unsigned set may go anywhere (the workflow keeps it as a draft).
#   When apps/desktop/release/rtci-chat-minisign.pub is committed, every signature is verified
#   against it, so a key that does not match the published one fails here.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

DIR="${1:?usage: sign.sh <dir>}"
[[ -d "$DIR" ]] || die "no directory $DIR"
write_checksums "$DIR"

key="$MINISIGN_KEY"
if [[ -n "${MINISIGN_SECRET_KEY:-}" ]]; then
  key="$(mktemp)"
  trap 'rm -f "$key"' EXIT
  printf '%s\n' "$MINISIGN_SECRET_KEY" > "$key"
  chmod 600 "$key"
fi
if [[ ! -f "$key" ]]; then
  warn "no signing key (MINISIGN_SECRET_KEY unset and no $MINISIGN_KEY): nothing is signed"
  exit 3
fi
require_cmd rsign "cargo install --locked rsign2"

for f in "$DIR"/*; do
  case "$f" in *.minisig) continue ;; esac
  [[ -f "$f" ]] || continue
  sign_file "$f" "$key"
done
log "signed $(find "$DIR" -maxdepth 1 -name '*.minisig' | wc -l | tr -d ' ') files"

if [[ -f "$MINISIGN_PUB" ]]; then
  for f in "$DIR"/*.minisig; do
    rsign verify -q -p "$MINISIGN_PUB" -x "$f" "${f%.minisig}" \
      || die "$(basename "${f%.minisig}") does not verify against $MINISIGN_PUB: wrong key"
  done
  log "every signature verifies against the committed public key"
else
  warn "no committed public key ($MINISIGN_PUB): signatures made but not checked; run setup-keys.sh and commit the key"
fi
