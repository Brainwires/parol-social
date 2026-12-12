# RTCI Chat - Claude Code Instructions

## Project Overview

RTCI Chat is a general-purpose, decentralized, end-to-end encrypted communication system: 1:1 and group voice / video, screen share, messages, files and application-defined data channels. It ships as Rust crates, a federated relay anyone can run, GPUI desktop clients (`apps/desktop`) and the PWA. Everything is end-to-end encrypted, there is no account (no phone / email / username), keys live only on devices, relays and SFUs are untrusted, and an account spans several devices. See `THREAT_MODEL.md` (1.0) for what the default mode does and does not protect.

## Build & Test Commands

```bash
cargo check --workspace          # Verify compilation
cargo test --workspace           # Run all tests
cargo doc --workspace --no-deps  # Generate docs
wasm-pack build crates/rtci-chat-wasm  # Build WASM bindings
cargo deny check licenses sources bans  # Licence gate (no GPL / LGPL / AGPL)
```

The desktop app (`apps/desktop`) is its own Cargo workspace with its own toolchain pin
(`apps/desktop/rust-toolchain.toml`) and needs libvpx; build it from that directory. Its licence
gate is `cargo deny --manifest-path apps/desktop/Cargo.toml --config apps/desktop/deny.toml check
licenses sources bans`.

## Coding Conventions

- **Rust edition 2024**, MSRV 1.91
- **Error handling**: Use `thiserror` for error enums, propagate with `?`
- **Async**: Use `tokio` directly (no runtime abstraction)
- **Serialization**: CBOR via `ciborium` + `serde`
- **Traits**: Use `async-trait` for async trait methods
- **Logging**: Use `tracing` crate

## Security Invariants (ALWAYS ENFORCE)

These are non-negotiable and must be maintained in every change:

1. **No identifying registration** - `PeerId = SHA-256(Ed25519_pubkey)`. No phone numbers, emails, usernames, or any external identifiers anywhere in the codebase.
2. **Zeroize all key material** - Every struct holding secret key material MUST derive `Zeroize` and `ZeroizeOnDrop`.
3. **Messages are padded** - No unpadded message may reach the transport layer. Use `PaddingStrategy` trait. Media and bulk transfers (calls, RCP-010 file records) are not padded.
4. **No compression before encryption** - Prevents CRIME/BREACH-style attacks.
5. **Constant-time crypto** - Use `subtle` crate for comparisons. ChaCha20-Poly1305 is the default AEAD (constant-time without AES-NI).
6. **No C dependencies for E2EE crypto** - The end-to-end layer (`rtci-chat-crypto`, MLS, SFrame keying) is pure Rust (no openssl, no system libraries). The realtime engine's DTLS / SRTP provider is ring (C and assembly); a pure-Rust provider is optional engine work (E12).

## Dependency Policy

- Use latest stable versions of all dependencies
- No C dependencies for end-to-end cryptography (see invariant 6 for the engine's transport crypto)
- Licences: permissive only (MIT, Apache-2.0, BSD, ISC, Zlib, ...). No GPL / LGPL / AGPL, ever; MPL-2.0 only for the crates `deny.toml` names. `cargo-deny` enforces it in CI
- The realtime engine is `rtci` from crates.io (formerly `rtc`; repository `Brainwires/rtci`, formerly `Brainwires/webrtc-rs-rtc`), with its socket driver `rtci-stream-driver` at the same version, a released version in the root `Cargo.toml`, pinned by exact version in `Cargo.lock` (both workspaces); never a git branch. RTCI Chat never carries engine patches: fixes land in the engine with a release first
- GPUI is pinned exactly (`gpui-pre`, `gpui-component`) in `apps/desktop/Cargo.toml` with `Cargo.lock` committed; upgrades are their own change
- `rtci-chat-crypto`, `rtci-chat-protocol` and `rtci-chat-transfer` must remain WASM-compatible (no tokio dependency)
- Prefer audited, well-maintained crates from established projects (dalek-cryptography, RustCrypto)

## Documentation Requirements

- Keep `README.md` updated when adding new crates, changing architecture, or adding features
- Keep `CHANGELOG.md` updated with every meaningful change (new features, breaking changes, security fixes)
- Protocol specs in `specs/` are the source of truth for wire formats and behavior

## Crate Dependency Order

```
rtci-chat-crypto (no workspace deps, WASM-compatible)
  |
  v
rtci-chat-protocol (depends on crypto, WASM-compatible)
  |
  v
rtci-chat-transport (depends on crypto + protocol, native only)
  |
  +---> rtci-chat-mesh (+ transport)
  +---> rtci-chat-relay (+ transport)
  |
  v
rtci-chat-core (depends on all above)

rtci-chat-mls (depends on crypto + protocol, pure Rust, WASM-compatible; RFC 9420 MLS groups, RCP-012)

rtci-chat-wasm (depends on crypto + protocol + transfer + core (feature `wasm`), WASM target only)

rtci-chat-transfer (RCP-010 file transfer, sans-I/O; no workspace deps, WASM-compatible: no tokio)

rtci-chat-rtc (native only; a façade over the sans-I/O `rtci` engine driven by
  `rtci-stream-driver`'s `PeerDriver` on a runtime (tokio's by default); no workspace deps)
  |
  +---> rtci-chat-simnet (test-only; an in-memory network on `rtci-stream-driver`'s
          `MockRuntime` that runs rtci-chat-rtc in virtual time, and the M1 call checks;
          + rtci-audio (`opus`), rtci-capture (`synthetic`, `convert`), rtci-video (`libvpx` opt-in);
          rtci-chat-app and rtci-chat-transfer as dev-dependencies only, for the call rules and
          the RCP-010 record stream its tests replay)
rtci-chat-store (native only; encrypted persistence: SQLite + SQLCipher, key in the OS keychain; no workspace deps)
  |
  v
rtci-chat-app (native; headless client core: crypto + protocol + core (no default features) + rtc + store
  + transfer)

apps/desktop (own workspace; GPUI; depends on rtci-chat-app, rtci-chat-rtc, and external rtci 0.8.3
  media crates rtci-audio (`opus`, `aec3`, `audio-io`), rtci-capture (`synthetic`, `convert`, `camera`),
  and rtci-video (`libvpx`))
```

`rtci-chat-store` encrypts local storage with SQLCipher, whose cipher is C (CommonCrypto on Apple
systems, a vendored OpenSSL libcrypto elsewhere). Security invariant 6 covers the E2EE layer
(`rtci-chat-crypto`, `rtci-chat-protocol`); at-rest storage encryption is outside it.

`rtci-chat-core` features: `native` (default), `mesh` (default; store-forward and LAN discovery),
`codec2` (opt-in, LGPL-2.1, being removed), `wasm`.

## Protocol Specifications

The `specs/` directory contains formal RFC-style specifications (RCP-001 through RCP-011, RCP-014 multi-device accounts and RCP-015 the post-quantum ratchet; RCP-010 is file transfer and supersedes RCP-007 §7; RCP-011 is 1:1 calls and supersedes RCP-007's call and media sections). These define the wire formats, state machines, and behavioral rules. Code implementations must match the specs. If the spec needs to change, update the spec document first, then update the code.
