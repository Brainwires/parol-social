#!/usr/bin/env bash
# The manual macOS step of a desktop release, run on a Mac after the Release workflow has made
# the draft release for a tag: Developer ID signing, notarization and stapling of the macOS
# DMGs, then new checksums and signatures, uploaded over the draft's assets.
#
# Usage: apps/desktop/release/notarize-macos.sh <tag>        (e.g. v0.2.0)
#
# Needs, on this Mac:
#   - gh, logged in with write access to the repository
#   - RTCI_CHAT_SIGN_ID: a "Developer ID Application: <name> (<team>)" identity in the keychain
#     (`security find-identity -v -p codesigning` lists them)
#   - a notarytool keychain profile: RTCI_CHAT_NOTARY_PROFILE, default brainwires-terminal
#     (made once with `xcrun notarytool store-credentials <profile> --apple-id ... --team-id ...`)
#   - the release signing key (~/.rtci-chat/minisign.key, or RTCI_CHAT_MINISIGN_KEY) and rsign2
#   - an unlocked screen: notarytool and codesign cannot reach a locked login keychain
#
# It does not publish the release: check it, then `gh release edit <tag> --draft=false`.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

TAG="${1:?usage: notarize-macos.sh <tag>}"
VERSION="$(resolve_version "$TAG")"
PROFILE="${RTCI_CHAT_NOTARY_PROFILE:-brainwires-terminal}"
[[ "$(uname -s)" == Darwin ]] || die "run this on macOS"
[[ -n "${RTCI_CHAT_SIGN_ID:-}" ]] || die "set RTCI_CHAT_SIGN_ID to a Developer ID Application identity"
[[ -f "$MINISIGN_KEY" ]] || die "no release signing key at $MINISIGN_KEY"
require_cmd gh
require_cmd rsign "cargo install --locked rsign2"
require_cmd xcrun

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ASSETS="$WORK/assets"
mkdir -p "$ASSETS"
log "downloading the assets of $TAG"
gh release download "$TAG" --repo "$GH_REPO" --dir "$ASSETS"
rm -f "$ASSETS"/*.minisig

shopt -s nullglob
dmgs=("$ASSETS"/RTCI Chat-"$VERSION"-macos-*.dmg)
[[ ${#dmgs[@]} -gt 0 ]] || die "no RTCI Chat-$VERSION-macos-*.dmg in $TAG"

for dmg in "${dmgs[@]}"; do
  name="$(basename "$dmg")"
  log "$name: re-sign with $RTCI_CHAT_SIGN_ID"
  mnt="$WORK/mnt"
  root="$WORK/root-$name"
  mkdir -p "$mnt" "$root"
  hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mnt" "$dmg"
  # ditto keeps the bundle intact; the /Applications symlink is copied as a link.
  ditto "$mnt" "$root"
  hdiutil detach -quiet "$mnt"

  app="$root/RtciChat.app"
  codesign --force --timestamp --options runtime \
    --entitlements "$DESKTOP_DIR/macos/entitlements.plist" \
    --sign "$RTCI_CHAT_SIGN_ID" "$app"
  codesign --verify --strict --deep "$app"

  rm -f "$dmg"
  hdiutil create -quiet -volname "RTCI Chat $VERSION" -srcfolder "$root" -fs HFS+ -format UDZO "$dmg"
  codesign --force --timestamp --sign "$RTCI_CHAT_SIGN_ID" "$dmg"

  log "$name: notarize (profile $PROFILE; this waits for Apple)"
  xcrun notarytool submit "$dmg" --keychain-profile "$PROFILE" --wait
  xcrun stapler staple "$dmg"
  spctl --assess --type open --context context:primary-signature --verbose "$dmg"
done

log "new checksums and signatures over every asset"
bash "$REL_DIR/sign.sh" "$ASSETS"

log "uploading the notarized DMGs, SHA256SUMS and every signature to the draft"
gh release upload "$TAG" --repo "$GH_REPO" --clobber \
  "${dmgs[@]}" "$ASSETS"/SHA256SUMS "$ASSETS"/*.minisig

echo
echo "Done. Check the draft at https://github.com/$GH_REPO/releases/tag/$TAG, then publish it:"
echo "  gh release edit $TAG --repo $GH_REPO --draft=false"
