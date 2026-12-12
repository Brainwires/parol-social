# `rtci-chat-ffi` — Mobile Core C-ABI (ABI v1) & Swift/Kotlin Bindings

`rtci-chat-ffi` exposes the headless RTCI Chat client core (`rtci-chat-app`) over a hardened,
zero-`MPL-2.0`, `MIT OR Apache-2.0` C11 ABI (`cdylib` + `staticlib` + `rlib`) for iOS and Android
clients, alongside idiomatic Swift (`bindings/swift/RtciChat.swift`) and Kotlin
(`bindings/kotlin/RtciChat.kt`) wrappers.

## ABI v1 Guarantees

- **Explicit versioning**: `rtci_chat_abi_version()` returns `RTCI_CHAT_ABI_VERSION` (`1`).
  Wrappers verify the ABI version before opening a handle.
- **Panic containment**: every `extern "C"` entrypoint wraps its body in
  `std::panic::catch_unwind`. Panics never unwind across FFI; any caught panic returns
  `RTCI_CHAT_STATUS_ERR_PANIC` (`6`) and stores diagnostics in `rtci_chat_last_error()`.
- **Structured status codes + thread-local errors**:
  - `0` — `RTCI_CHAT_STATUS_OK`
  - `1` — `RTCI_CHAT_STATUS_ERR_NULL_ARG`
  - `2` — `RTCI_CHAT_STATUS_ERR_INVALID_UTF8`
  - `3` — `RTCI_CHAT_STATUS_ERR_INVALID_JSON`
  - `4` — `RTCI_CHAT_STATUS_ERR_RUNTIME`
  - `5` — `RTCI_CHAT_STATUS_ERR_CLOSED`
  - `6` — `RTCI_CHAT_STATUS_ERR_PANIC`
- **Zeroizing memory release**: every heap string written to a `char **` out-parameter MUST be
  freed via `rtci_chat_string_free(ptr)`, which wipes the buffer with `zeroize` before freeing.
- **Platform key wrapping**: supply a 32-byte key from iOS Keychain or Android Keystore via
  `store_key_hex` / `store_key_base64` (or a user `passphrase` stretched with Argon2id). The
  SQLCipher database key is wrapped with ChaCha20-Poly1305 and never stored in plaintext.
- **Decoy mode**: setting `"decoy_mode": true` isolates storage to `<data_dir>/decoy` so the
  real encrypted store is never opened or modified.
- **Permissive licensing**: strictly `MIT OR Apache-2.0` with no `MPL-2.0` (no `uniffi`) and no
  copyleft dependencies.

## Layout

| Path | Purpose |
| --- | --- |
| `include/rtci_chat.h` | C11-clean, C++-compatible ABI v1 header |
| `bindings/swift/RtciChat.swift` | Swift wrapper (`AsyncThrowingStream`, Keychain helper, `deinit` cleanup) |
| `bindings/kotlin/RtciChat.kt` | Kotlin JNA wrapper (`Flow<RtciChatEvent>`, Android Keystore helper, `Closeable`) |

## Building for iOS (XCFramework)

Install the Apple targets:

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
```

Build static libraries for device and simulator:

```bash
cargo build -p rtci-chat-ffi --release --target aarch64-apple-ios
cargo build -p rtci-chat-ffi --release --target aarch64-apple-ios-sim
cargo build -p rtci-chat-ffi --release --target x86_64-apple-ios

# Combine simulator slices into a universal simulator archive
mkdir -p target/ios-sim-universal
lipo -create \
  target/aarch64-apple-ios-sim/release/librtci_chat_ffi.a \
  target/x86_64-apple-ios/release/librtci_chat_ffi.a \
  -output target/ios-sim-universal/librtci_chat_ffi.a
```

Create a `module.modulemap` next to `include/rtci_chat.h`:

```text
module CRtciChat {
    header "rtci_chat.h"
    export *
}
```

Package the XCFramework:

```bash
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/librtci_chat_ffi.a \
  -headers crates/rtci-chat-ffi/include \
  -library target/ios-sim-universal/librtci_chat_ffi.a \
  -headers crates/rtci-chat-ffi/include \
  -output target/RtciChatFFI.xcframework
```

SQLCipher automatically uses Apple's CommonCrypto on iOS targets (no vendored OpenSSL needed).

## Building for Android (NDK + `jniLibs`)

Install the Android targets and `cargo-ndk` (with Android NDK r26+ installed):

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
```

Build shared libraries directly into your Android app's `jniLibs` directory:

```bash
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o apps/android/app/src/main/jniLibs \
  build -p rtci-chat-ffi --release
```

On Android targets, `rtci-chat-store` compiles SQLCipher with statically linked OpenSSL
`libcrypto` (Apache-2.0), so `librtci_chat_ffi.so` has no external OpenSSL runtime dependency.

## Verifying the C11 Header

```bash
cc -std=c11 -Wall -Wextra -Werror -fsyntax-only -I crates/rtci-chat-ffi/include -x c - <<'EOF'
#include "rtci_chat.h"
int main(void) { return rtci_chat_abi_version() == RTCI_CHAT_ABI_VERSION ? 0 : 1; }
EOF
```
