#!/usr/bin/env bash
# One-time: make the desktop release signing key (minisign format, made with rsign2).
#
# Writes the SECRET key to ~/.rtci-chat/minisign.key (0600; override with RTCI_CHAT_MINISIGN_KEY)
# and the public key to apps/desktop/release/rtci-chat-minisign.pub, which is committed. The key
# is password-less so CI can sign without a prompt: keep the file 0600 and off every
# repository, image and backup that others can read.
#
# Then give CI the same secret key: repository secret MINISIGN_SECRET_KEY = the whole content of
# the secret key file (`gh secret set MINISIGN_SECRET_KEY < ~/.rtci-chat/minisign.key`).
#
# Usage: apps/desktop/release/setup-keys.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

require_cmd rsign "cargo install --locked rsign2"
[[ -f "$MINISIGN_KEY" ]] && die "a secret key already exists at $MINISIGN_KEY; move it aside first to rotate"

mkdir -p "$(dirname "$MINISIGN_KEY")"
chmod 700 "$(dirname "$MINISIGN_KEY")"
rsign generate -W -f -s "$MINISIGN_KEY" -p "$MINISIGN_PUB" -c "RTCI Chat desktop release signing key"
chmod 600 "$MINISIGN_KEY"

log "secret key: $MINISIGN_KEY (keep private)"
log "public key: $MINISIGN_PUB (commit it)"
echo "Next: gh secret set MINISIGN_SECRET_KEY --repo $GH_REPO < $MINISIGN_KEY"
echo "      git add $MINISIGN_PUB && git commit -m 'desktop release: minisign public key'"
