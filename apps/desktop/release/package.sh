#!/usr/bin/env bash
# Package the desktop app built by `cargo build --release --locked` (in apps/desktop) for one
# platform into $DIST_DIR (default dist/desktop at the repository root).
#
# Usage: apps/desktop/release/package.sh <label> [version]
#   label    linux-x64 | macos-arm64 | macos-x64 | windows-x64 | windows-arm64
#   version  a tag (v0.2.0) or a version; default: the root workspace version
#
# What it makes:
#   linux-*    rtci-chat-desktop-<v>-<label>.tar.gz and rtci-chat-desktop_<v>_<arch>.deb (libvpx and
#              the window-system libraries are the distribution's: the .deb depends on them)
#   macos-*    RtciChat-<v>-<label>.dmg holding RtciChat.app. Without RTCI_CHAT_SIGN_ID the app is
#              ad-hoc signed (it runs, but Gatekeeper calls it unidentified: right-click, Open).
#              With RTCI_CHAT_SIGN_ID (a "Developer ID Application: ..." identity in the keychain)
#              it is signed with the hardened runtime and macos/entitlements.plist, ready for
#              notarize-macos.sh. libvpx is linked statically (Homebrew's libvpx.a), so the app
#              needs no Homebrew; its minimum macOS is the build host's (Homebrew's archive is
#              built for it), recorded as LSMinimumSystemVersion.
#   windows-*  rtci-chat-desktop-<v>-<label>.zip with the executable (unsigned: no Authenticode
#              certificate exists; THREAT_MODEL §3.5)
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

LABEL="${1:?usage: package.sh <label> [version]}"
VERSION="$(resolve_version "${2:-}")"
BIN_DIR="$DESKTOP_DIR/target/release"
NAME="rtci-chat-desktop"
mkdir -p "$DIST_DIR"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

docs_into() { # DIR: the licence texts and a short note
  cp "$REPO_ROOT/LICENSE-MIT" "$REPO_ROOT/LICENSE-APACHE" "$1/"
  cat > "$1/README.txt" <<TXT
RTCI Chat desktop $VERSION ($LABEL)

Source: https://github.com/$GH_REPO (tag v$VERSION)
Verify this download: SHA256SUMS and the .minisig signatures on the release page
(apps/desktop/release/README.md in the source says how).
What RTCI Chat protects and what it does not: THREAT_MODEL.md in the source.
TXT
}

case "$LABEL" in
  linux-*)
    [[ -x "$BIN_DIR/$NAME" ]] || die "no $BIN_DIR/$NAME: build first (cargo build --release --locked)"
    dir="$STAGE/$NAME-$VERSION-$LABEL"
    mkdir -p "$dir"
    install -m 0755 "$BIN_DIR/$NAME" "$dir/$NAME"
    docs_into "$dir"
    tar -C "$STAGE" -czf "$DIST_DIR/$NAME-$VERSION-$LABEL.tar.gz" "$(basename "$dir")"

    require_cmd dpkg-deb
    arch="$(dpkg --print-architecture)"
    deb="$STAGE/deb"
    mkdir -p "$deb/DEBIAN" "$deb/usr/bin" "$deb/usr/share/doc/$NAME" \
      "$deb/usr/share/applications" "$deb/usr/share/icons/hicolor/512x512/apps"
    install -m 0755 "$BIN_DIR/$NAME" "$deb/usr/bin/$NAME"
    install -m 0644 "$REPO_ROOT/LICENSE-MIT" "$REPO_ROOT/LICENSE-APACHE" "$deb/usr/share/doc/$NAME/"
    install -m 0644 "$REPO_ROOT/web/public/icons/icon-512.png" \
      "$deb/usr/share/icons/hicolor/512x512/apps/$NAME.png"
    cat > "$deb/usr/share/applications/$NAME.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=RTCI Chat
Comment=End-to-end encrypted calls and messages
Exec=$NAME
Icon=$NAME
Categories=Network;Chat;InstantMessaging;
DESKTOP
    # The runtime packages of the libraries the release build links (the build packages the
    # release workflow installs on Ubuntu 24.04).
    cat > "$deb/DEBIAN/control" <<CONTROL
Package: $NAME
Version: $VERSION
Architecture: $arch
Maintainer: RTCI Chat <https://github.com/$GH_REPO>
Homepage: https://github.com/$GH_REPO
Section: net
Priority: optional
Depends: libvpx9, libasound2t64, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-xcb1, libxcb1, libfontconfig1, libvulkan1
Description: RTCI Chat desktop client
 End-to-end encrypted calls, messages and files, with no account.
CONTROL
    dpkg-deb --root-owner-group --build "$deb" "$DIST_DIR/${NAME}_${VERSION}_${arch}.deb" >/dev/null
    ;;

  macos-*)
    [[ -x "$BIN_DIR/$NAME" ]] || die "no $BIN_DIR/$NAME: build first (cargo build --release --locked)"
    require_cmd hdiutil
    require_cmd codesign
    app="$STAGE/dmg/RtciChat.app"
    mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    install -m 0755 "$BIN_DIR/$NAME" "$app/Contents/MacOS/$NAME"

    # The icon, from the web app's 512 px PNG.
    iconset="$STAGE/RtciChat.iconset"
    mkdir -p "$iconset"
    for s in 16 32 128 256 512; do
      sips -z "$s" "$s" "$REPO_ROOT/web/public/icons/icon-512.png" --out "$iconset/icon_${s}x${s}.png" >/dev/null
      d=$((s * 2))
      [[ $d -le 512 ]] && sips -z "$d" "$d" "$REPO_ROOT/web/public/icons/icon-512.png" \
        --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
    done
    iconutil -c icns "$iconset" -o "$app/Contents/Resources/RtciChat.icns"

    # The bundle's Info.plist: macos/Info.plist (the camera and microphone usage strings the
    # executable also embeds, build.rs) plus the bundle keys.
    minos="$(sw_vers -productVersion | cut -d. -f1).0"
    plist="$app/Contents/Info.plist"
    cp "$DESKTOP_DIR/macos/Info.plist" "$plist"
    pb() { /usr/libexec/PlistBuddy -c "$1" "$plist"; }
    pb "Add :CFBundleIdentifier string dev.brainwires.rtci-chat.desktop"
    pb "Add :CFBundleDisplayName string RTCI Chat"
    pb "Add :CFBundleExecutable string $NAME"
    pb "Add :CFBundlePackageType string APPL"
    pb "Add :CFBundleShortVersionString string $VERSION"
    pb "Add :CFBundleVersion string $VERSION"
    pb "Add :CFBundleIconFile string RtciChat"
    pb "Add :LSMinimumSystemVersion string $minos"
    pb "Add :NSHighResolutionCapable bool true"
    plutil -lint "$plist" >/dev/null

    if [[ -n "${RTCI_CHAT_SIGN_ID:-}" ]]; then
      log "codesign: $RTCI_CHAT_SIGN_ID, hardened runtime"
      codesign --force --timestamp --options runtime \
        --entitlements "$DESKTOP_DIR/macos/entitlements.plist" \
        --sign "$RTCI_CHAT_SIGN_ID" "$app"
    else
      log "codesign: ad hoc (no RTCI_CHAT_SIGN_ID)"
      codesign --force --sign - "$app"
    fi
    codesign --verify --strict "$app"

    ln -s /Applications "$STAGE/dmg/Applications"
    docs_into "$STAGE/dmg"
    dmg="$DIST_DIR/RtciChat-$VERSION-$LABEL.dmg"
    rm -f "$dmg"
    hdiutil create -quiet -volname "RTCI Chat $VERSION" -srcfolder "$STAGE/dmg" -fs HFS+ \
      -format UDZO "$dmg"
    if [[ -n "${RTCI_CHAT_SIGN_ID:-}" ]]; then
      codesign --force --timestamp --sign "$RTCI_CHAT_SIGN_ID" "$dmg"
    fi
    ;;

  windows-*)
    exe="$BIN_DIR/$NAME.exe"
    [[ -f "$exe" ]] || die "no $exe: build first (cargo build --release --locked)"
    dir="$STAGE/$NAME-$VERSION-$LABEL"
    mkdir -p "$dir"
    cp "$exe" "$dir/"
    docs_into "$dir"
    zip="$DIST_DIR/$NAME-$VERSION-$LABEL.zip"
    rm -f "$zip"
    if command -v 7z >/dev/null 2>&1; then
      (cd "$STAGE" && 7z a -tzip -bd "$zip" "$(basename "$dir")" >/dev/null)
    elif command -v zip >/dev/null 2>&1; then
      (cd "$STAGE" && zip -qr "$zip" "$(basename "$dir")")
    else
      powershell -NoProfile -Command \
        "Compress-Archive -Path '$(cygpath -w "$dir")' -DestinationPath '$(cygpath -w "$zip")'"
    fi
    ;;

  *) die "unknown label: $LABEL" ;;
esac

log "packaged $LABEL $VERSION:"
ls -l "$DIST_DIR"
