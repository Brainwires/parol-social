# Desktop release

How the desktop app (`apps/desktop`) becomes downloadable files, and exactly what is and is not
provided. Modelled on ReachMyDevice's `deploy/release` (minisign signatures made with rsign2, a
per-release `SHA256SUMS`, macOS notarization from a Mac).

## What is provided

| Step | Where | Status |
|---|---|---|
| Build for Linux x64, macOS arm64 and x64, Windows x64 and arm64 | `.github/workflows/desktop-release.yml`, on a `v*` tag or by hand | provided |
| Packages: Linux `.tar.gz` and `.deb`; macOS `.dmg` with `RtciChat.app` (libvpx linked statically); Windows `.zip` | `package.sh` | provided |
| `SHA256SUMS` over every file, and a minisign signature (`.minisig`) for every file and for `SHA256SUMS` | `sign.sh`, in the workflow's publish job | provided **once the key exists** (below); without it the draft says UNSIGNED |
| A **draft** GitHub release with all of it | the workflow, tags only | provided; a person publishes it |
| macOS Developer ID signing (hardened runtime, `macos/entitlements.plist`: camera and microphone only), notarization and stapling | `notarize-macos.sh`, run by hand on a Mac | provided **once the Apple account pieces exist** (below); until then the DMGs are ad hoc signed |

## What is not provided

- **Reproducible builds.** The release is built from a clean checkout with the locked
  dependencies and pinned toolchain (`apps/desktop/rust-toolchain.toml`, `--locked`, no build
  cache), but nobody has shown that two builds give the same bytes, and nothing compares them.
- **An updater and a signed update manifest.** The app does not check for, download or verify
  updates; users download a new release themselves and verify it as below.
- **Windows code signing.** No Authenticode certificate exists; the `.zip` is unsigned
  (THREAT_MODEL §3.5 allows this).
- **Linux AppImage / Flatpak, and macOS before the build host's version.** The `.deb` depends on
  the distribution's libvpx and window-system libraries (Ubuntu 24.04 package names). The macOS
  app is linked against Homebrew's static libvpx, which is built for the runner's macOS (15),
  so `LSMinimumSystemVersion` is 15.0; supporting older macOS needs libvpx built with a lower
  deployment target.

## What you must provide (one time)

1. **The release signing key** (needed for signatures; without it every draft says UNSIGNED):
   ```sh
   cargo install --locked rsign2
   apps/desktop/release/setup-keys.sh          # secret key: ~/.rtci-chat/minisign.key (0600)
   gh secret set MINISIGN_SECRET_KEY --repo Brainwires/rtci-chat < ~/.rtci-chat/minisign.key
   git add apps/desktop/release/rtci-chat-minisign.pub && git commit -m "desktop release: public key"
   ```
   Once `rtci-chat-minisign.pub` is committed, `sign.sh` refuses a key that does not match it.
2. **For macOS notarization**, on the Mac that runs `notarize-macos.sh`:
   - a *Developer ID Application* certificate and its private key in the login keychain
     (Apple Developer Program membership; `security find-identity -v -p codesigning` shows it).
     Pass its name as `RTCI_CHAT_SIGN_ID="Developer ID Application: <name> (<team id>)"`.
   - a notarytool keychain profile, made once:
     `xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team id>` (an
     app-specific password). `RTCI_CHAT_NOTARY_PROFILE` names it; the default is
     `brainwires-terminal`, the profile this Mac already uses for ReachMyDevice.
   - the same `~/.rtci-chat/minisign.key` as in CI, and `rsign2`.

Nothing else is needed: the workflow uses only `GITHUB_TOKEN` and the optional
`MINISIGN_SECRET_KEY`.

## Cutting a release

1. Bump the version (root `Cargo.toml` `[workspace.package]`), merge, then tag and push the tag:
   `git tag v0.2.0 && git push origin v0.2.0`.
2. The Desktop release workflow builds all five platforms and makes the draft release `v0.2.0`.
3. On the Mac, with the screen unlocked (the keychain must be reachable):
   `RTCI_CHAT_SIGN_ID="Developer ID Application: ..." apps/desktop/release/notarize-macos.sh v0.2.0`.
   It downloads the draft's assets, re-signs each `RtciChat.app` with the Developer ID and the
   hardened runtime, rebuilds and signs the DMG, notarizes and staples it, then writes a new
   `SHA256SUMS`, signs everything again and replaces the draft's assets.
4. Check the draft and publish it: `gh release edit v0.2.0 --draft=false`.

A dispatch of the workflow (no tag) builds, packages and signs, and leaves the files as a
workflow artifact; it makes no release.

## Verifying a download

```sh
minisign -Vm RTCI Chat-0.2.0-macos-arm64.dmg -p rtci-chat-minisign.pub   # or: rsign verify -p ... file
minisign -Vm SHA256SUMS -p rtci-chat-minisign.pub && sha256sum -c --ignore-missing SHA256SUMS
```

The public key is `apps/desktop/release/rtci-chat-minisign.pub` in the source. The trusted
comment of each signature names the file it is for. On macOS, `spctl --assess --type open
--context context:primary-signature -v RtciChat-*.dmg` says whether the DMG is notarized.

## Files

- `common.sh`: shared helpers (version, checksums, signing).
- `package.sh <label> [version]`: package one platform's build into `dist/desktop/`.
- `sign.sh <dir>`: `SHA256SUMS` and a signature for every file; exits 3 without a key.
- `setup-keys.sh`: make the signing key pair once.
- `notarize-macos.sh <tag>`: the manual macOS step.
- `../macos/entitlements.plist`: the hardened-runtime entitlements (camera, microphone).
