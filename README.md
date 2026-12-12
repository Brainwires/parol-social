# RTCI Chat

**Calls, messages, files and data between people and apps, end-to-end encrypted, on servers anyone
can run, with no account.**

RTCI Chat is a decentralized, end-to-end encrypted communication system: 1:1 and group voice and
video, screen sharing, messages, file transfer, and application-defined data channels. It ships as

- **Rust crates** others can build on (identity, sessions, the realtime engine driver, transfer),
- **a federated relay** anyone can run (signaling only by default; store-and-forward, directory,
  federation and TURN credentials in its relay profile),
- **desktop clients** built with [GPUI](https://www.gpui.rs/) for macOS, Windows and Linux,
- **the PWA**, which stays a first-class client on the same protocol.

It stays strong where it counts: everything is end-to-end encrypted, there is no phone number, email
or username, keys live only on devices, relays and media servers are treated as untrusted, and one
account spans several devices.

> Built on the [`rtci`](https://github.com/Brainwires/rtci) sans-I/O WebRTC engine and pure-Rust post-quantum cryptography.

**Status: pre-release, milestone M2.** Desktop and web 1:1 (M1) works: pairing, chat, files and
voice / video calls. Multi-device accounts (RCP-014) are implemented in the native client up to
linking a device and calls on several devices, without the device-management interface; MLS
groups, SFrame and the SFU are not built. Nothing is audited yet (a third-party audit is planned
before 1.0). Read
[IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [THREAT_MODEL.md](THREAT_MODEL.md) before
relying on it. What the public service at rtci.chat (and Cloudflare in front of it) sees and
keeps is in [PRIVACY.md](PRIVACY.md).

---

## What it protects, and what it does not

- **Content.** Messages, files, calls and data channels are end-to-end encrypted between devices.
  Relays, TURN servers and (from M2) media servers see ciphertext only.
- **Identity.** An identity is an Ed25519 key; its `PeerId` is the SHA-256 of the public key. You
  add contacts by QR code or a pairing code, compare a short verification code with them while you
  do, and can compare safety numbers later. There is nothing to register.
- **Post-quantum.** Sessions are established by PQXDH
  ([RCP-002 §11](specs/RCP-002-handshake-protocol.md): an ML-KEM-1024 secret in the handshake
  next to X25519) and kept fresh by a sparse ML-KEM ratchet ([RCP-015](specs/RCP-015-post-quantum-ratchet.md)),
  so that messages and files recorded today cannot be read by a quantum computer later; signed
  pre-keys rotate weekly, `pq_policy` (default `required`) is a stored setting, and no session is
  ever in a backup. Calls between two native clients are keyed post-quantum too: DTLS 1.3 with
  the hybrid `SecP384r1MLKEM1024` (ML-KEM-1024 with P-384, RFC 10024), which the engine
  (`rtci` 0.8.3) offers first at RTCI Chat's setting, with `X25519MLKEM768` second for browser
  peers; a callee whose caller lists `pq-dtls` (another native client) requires the hybrid, so
  such a call fails rather than key classically (RCP-011 §5.2). Not post-quantum:
  signatures (Ed25519); a call with a browser peer is as the browser's DTLS is, and is not
  claimed. The per-path statement is
  [THREAT_MODEL.md §8](THREAT_MODEL.md).
- **Servers anyone can run.** Relays federate; you choose your home relay or run your own.
- **Signaling-only public relay.** By default a relay only helps contacts set up direct connections
  (registration, WebRTC offer / answer / ICE between two online contacts, presence, STUN URIs); no
  message, file, group, call or decoy traffic transits or is stored on it
  ([RCP-001 §10.5](specs/RCP-001-wire-protocol.md)). Content travels peer to peer, so a contact you
  connect to sees your IP address unless you relay through your own TURN server (Settings; the
  relay never offers one and the apps have none built in; [TURN-SELF-HOST.md](TURN-SELF-HOST.md)
  walks through running one with coturn and entering it); messages to an offline
  contact wait on your device. Operators who want store-and-forward, tokens, TURN credentials or
  federation run the relay profile (`SIGNALING_ONLY=0`). A registration is signed for the relay
  it is made at (its `host:port`, which an operator sets in `RELAY_PUBLIC_NAMES`), so one relay
  cannot register you at another, and a signaling-only relay answers no HTTP request about who
  is online ([RCP-001 §10.7](specs/RCP-001-wire-protocol.md)).
- **Metadata, honestly stated.** Your home relay learns your `PeerId`, your IP address, when you are
  online and the `PeerId`s you exchange signaling with (and, on a relay-profile relay, envelopes). A media server (M2) learns who is in a room
  and packet sizes and timing. The default mode does **not** hide that you use RTCI Chat, resist
  traffic analysis, circumvent censorship or offer deniability. The experimental `hardened` mode
  (onion circuits, bridges, traffic shaping, messages only) is described with its limits in
  [THREAT_MODEL.md](THREAT_MODEL.md), appendix A.

## Architecture

```
apps/desktop (GPUI)      web/ (TS + wasm)        later: iOS / Android shells (UniFFI)
        \                    |                         /
         rtci-chat-app   (headless app core: accounts, devices, conversations, 1:1 calls)
            |             |                |               |
   rtci-chat-core   rtci-chat-transfer   rtci-chat-store   rtci-chat-rtc
                                                          └─ rtci-stream-driver (PeerDriver: sockets, timers)
                                                               └─ rtci (sans-I/O: ICE, STUN, TURN, DTLS, SRTP, SCTP)
   rtci-audio / rtci-capture / rtci-video (external rtci 0.8.3 media crates; used by apps/desktop)
   rtci-chat-relay-server (signaling-only by default)   a TURN server of the user's own (coturn)
   planned (M2, not in the tree): rtci-chat-mls, rtci-chat-sframe, rtci-chat-sfu
```

| Crate | Role | State |
| --- | --- | --- |
| `rtci-chat-crypto` | Ed25519 identity, X3DH and PQXDH (ML-KEM-1024), Double Ratchet and the RCP-015 post-quantum ratchet, AEAD, KDF (pure Rust, wasm) | exists |
| `rtci-chat-protocol` | Envelopes, CBOR, message padding, the RCP-006 send scheduler (bandwidth modes, send slots, jitter) (wasm) | exists |
| `rtci-chat-transport`, `-relay`, `-mesh` | Relay connections, federation, directory, tokens; onion circuits (RCP-004: relay node and service, circuit builder and pool, descriptor publishing) with RCP-006 cover traffic, an HTTP/2-framed TLS transport and the gossip mesh (RCP-005: validation and forwarding, store-and-forward, sync, scoring, mDNS and UDP discovery). Library code and the opt-in relay profile; the default clients do not use them | exists |
| `rtci-chat-core` | Client library: bootstrap, sessions (PQXDH and the RCP-015 ratchet), groups, files, and the RCP-014 device layer (`device::`: per-device sessions, device lists, linking) | exists |
| `rtci-chat-wasm` | Browser bindings for the PWA | exists |
| `rtci-chat-relay-server` | Axum relay: signaling-only by default (register, SDP / ICE, presence, STUN URIs); opt-in relay profile with store-and-forward, federation, TURN credentials | exists |
| `rtci-chat-rtc` | Async façade (`RtcHandle` / `RtcEvent`) over the sans-I/O [`rtci`](https://crates.io/crates/rtci) ([source](https://github.com/Brainwires/rtci)) engine (native), driven by [`rtci-stream-driver`](https://crates.io/crates/rtci-stream-driver)'s `PeerDriver`: sockets on every interface (IPv4 and IPv6), the engine's STUN and TURN gathering for the user's servers, data channels, RTP with RTX, ICE restart, track renegotiation, the congestion controller's estimate, a statistics digest; runs on tokio or, in virtual time, on `rtci-chat-simnet` | M1 |
| `rtci-chat-store` | Encrypted native persistence: SQLite with SQLCipher (bundled), database key in the OS keychain (`keyring`) or an owner-only key file on machines without one; identity, contacts, sessions, messages, sender queue, settings; schema migrations, incremental transactional writes, import of the earlier plaintext data directory, wipe | M1 |
| `rtci-chat-app` | Headless client core: identity, RCP-003 pairing (code or QR, verification code, the same exchange as the web app), signaling-only relay client, a direct data channel per contact bound to the E2EE session (DTLS fingerprints, RCP-001 §10.5.1), 1:1 encrypted chat paced by the RCP-006 bandwidth mode, sender-side queue, 1:1 voice / video calls, file transfer that survives a lost connection and a restart (RCP-010); multi-device accounts (RCP-014: one device of its account, linking a device, calls ringing every device), `pq_policy` and signed pre-key rotation; the user's own TURN server ([TURN-SELF-HOST.md](TURN-SELF-HOST.md)) | M1 / M2 |
| `apps/desktop` | GPUI desktop client: contacts, pairing, chat (UI v0), 1:1 calls with camera, echo cancellation and device menus; the M0 video spike behind `--spike` | M1 |
| `rtci-chat-mls` | Pure-Rust, WASM-compatible RFC 9420 MLS groups (RCP-012) with RCP-014 device credentials and RFC 9605 SFrame key export | M2 |
| `rtci-audio`, `rtci-capture`, `rtci-video` (external `rtci` 0.8.3) | Call media for native clients: frames, capture traits and synthetic sources, resampling, Opus, echo cancellation / noise suppression / gain (AEC3), audio duplex, VP8 (libvpx), audio I/O (cpal), camera capture | M1 |
| `rtci-chat-transfer` | File transfer (RCP-010) without I/O, for native and wasm: the offer and its answers, sealed 64 KiB records (ChaCha20-Poly1305, STREAM nonces, a key per attempt), resume at the record the receiver names, the final SHA-256 check, limits. `rtci-chat-app` streams files from and to disk with it; the web app drives it through `rtci-chat-wasm` | M1 |
| `rtci-chat-simnet` | Test-only: a deterministic in-memory network (loss, jitter, reordering, a rate cap) on `rtci-stream-driver`'s `MockRuntime` that runs `rtci-chat-rtc` in virtual time, and the M1 call checks on it (setup, renegotiation, ICE restart, the end of a call that lost its path, the estimate; 2% loss, 300 kbit/s cap, 100 ms jitter); a call replays exactly from its seed (`rtci-stream-driver`'s `MockRuntime::deterministic`, test-only) | M1 |
| `rtci-chat-cli` | Headless test client (QR bootstrap, messaging over the relay WebSocket) | exists |
| `rtci-chat-authority-cli` | Operator CLI: authority keys, relay endorsements | exists |
| `rtci-chat-clause`, `rtci-chat-conformance`, `xtask` | The `#[clause]` attribute, the spec-clause test suite, `cargo xtask clauses` | test / tooling |
| `rtci-chat-mls`, `-sframe`, `-sfu` | MLS groups, SFrame, the SFU | M2, planned, not in the tree |

Media: Opus audio with echo cancellation (AEC3), VP8 video (VP9 / AV1 later), DTLS-SRTP end to end
for 1:1 and mesh calls, SFrame keyed from MLS for SFU calls.

## Protocol specifications

The specs in [`specs/`](specs/) are the source of truth for wire formats and behaviour.

| Spec | Name | Notes |
|------|------|-------|
| [RCP-001](specs/RCP-001-wire-protocol.md) | Wire Protocol | Envelopes, padding of messages |
| [RCP-002](specs/RCP-002-handshake-protocol.md) | Handshake Protocol | X3DH + Double Ratchet (1:1 until MLS replaces it in M4); §11 PQXDH: ML-KEM-1024 pre-keys in every bundle, every session post-quantum unless the local policy allows a classical one |
| [RCP-003](specs/RCP-003-bootstrap-protocol.md) | Bootstrap Protocol | QR / passphrase pairing |
| [RCP-004](specs/RCP-004-relay-circuit.md) | Relay Circuit Protocol | Onion circuits: experimental, `hardened` only |
| [RCP-005](specs/RCP-005-gossip-mesh.md) | Gossip/Mesh Protocol | Store-and-forward, LAN discovery: optional (`mesh`) |
| [RCP-006](specs/RCP-006-traffic-shaping.md) | Traffic Shaping Protocol | Experimental, `hardened` only |
| [RCP-007](specs/RCP-007-media-file-transfer.md) | Media and File Transfer | Superseded: §7 by RCP-010, calls (§4-§6, §8) by RCP-011 |
| [RCP-008](specs/RCP-008-relay-federation.md) | Relay Federation | Directory, federation, bridges |
| [RCP-009](specs/RCP-009-group-communication.md) | Group Communication | Sender keys: replaced by MLS (RCP-012) in M2 |
| [RCP-010](specs/RCP-010-file-transfer.md) | File Transfer | Sealed records on a data channel of their own, resume |
| [RCP-011](specs/RCP-011-calls.md) | 1:1 Calls | Signals inside the session, DTLS-SRTP, Opus and VP8 |
| [RCP-014](specs/RCP-014-multi-device.md) | Multi-Device Accounts | Draft (M2): the identity key is the account key, each device has its own key, a signed device list, a session per pair of devices; a new device is linked by a code it shows and a SAS compared on both screens (native clients: `rtci-chat-core::device::link`, `rtci-chat-app`) |
| [RCP-015](specs/RCP-015-post-quantum-ratchet.md) | Post-Quantum Ratchet | Draft: a sparse ML-KEM-1024 ratchet beside the Double Ratchet in every post-quantum session; hybrid message keys, an epoch per round trip |

## Building

```bash
cargo check --workspace                 # the library, relay and CLI crates
cargo test --workspace
wasm-pack build crates/rtci-chat-wasm    # the wasm core (web/ builds it with `denext task build-wasm`)
cargo deny check licenses sources bans  # the licence gate (no GPL / AGPL)
cd fuzz && cargo +nightly fuzz build    # fuzz targets for the untrusted decoders (fuzz/README.md)
```

The desktop app is its own Cargo workspace (it needs a newer toolchain and system libraries):

```bash
brew install libvpx                     # macOS; apt install libvpx-dev (+ X11/Wayland headers) on Linux;
                                        # vcpkg install libvpx:x64-windows-static-md on Windows
cd apps/desktop && cargo run --release  # see apps/desktop/README.md
```

Desktop releases: a `v*` tag runs the Desktop release workflow, which builds Linux (`.tar.gz`,
`.deb`), macOS (`.dmg`) and Windows (`.zip`) packages and puts them, with `SHA256SUMS` and a
minisign signature per file, in a draft GitHub release; the macOS DMGs are then signed with
Developer ID and notarized by hand on a Mac before the draft is published. Signing needs keys the
maintainer sets up once. There is no updater, no signed update manifest and no reproducible
desktop build yet, and Windows builds are unsigned. See
[apps/desktop/release/README.md](apps/desktop/release/README.md).

### Relay server and web app (deployment)

The relay image builds everything from source: the relay binary, the wasm core and the web
app's static export (`web/out`), which nginx serves at `/pwa/` with its Content-Security-Policy
and cache rules, the relay behind it at the same origin. Nothing has to be built on the host
first. To deploy or update:

```bash
scripts/deploy.sh
```

It refuses a checkout with local changes, runs `git pull --ff-only`, builds with `BUILD_COMMIT`
(the full commit), `BUILD_VERSION` and `BUILD_DATE`, has the image build check every source
file in the context against that commit (`build-manifest.sha256`; a stale context or layer fails
the build), restarts the service, and fails unless `/health` then reports the commit it built.
Build arguments: `AUTHORITY_PUBKEYS` (comma-separated hex Ed25519 keys) and
`AUTHORITY_THRESHOLD` are baked into the wasm core (the dev placeholder keys when empty);
`BUILD_COMMIT`, `BUILD_VERSION`, `BUILD_DATE` are printed by the container at startup, and
`/health` reports `commit` and `built`. The
first build takes a while (Rust twice: the relay and the wasm core); later builds reuse the
Rust and Denext layers when only the app changes. `scripts/image-smoke.sh http://127.0.0.1:1411`
checks a running container (CI's `image` job runs it). See [server/README.md](server/README.md).

### Web app rewrite (`web/`)

The PWA is rewritten as a [Denext](https://denext.dev) app with a new design
([docs/ux/web-app.md](docs/ux/web-app.md)). `web/` is the whole client now: a UI-free engine
(identity, relay, pairing, the bound data channel, chat with its queue, verification, 1:1 calls,
IndexedDB storage; [docs/web-port/engine.md](docs/web-port/engine.md)) and the screens on it
(first run, adding a contact by QR code or pasted code, conversations, safety numbers, calls,
settings; [docs/web-port/app.md](docs/web-port/app.md)), exported as static files that run under
`/pwa/` behind a strict CSP. What it keeps on a device is encrypted at rest and can be locked
with a passphrase ([docs/web-port/at-rest.md](docs/web-port/at-rest.md), which also says what
that does not protect against); a device can be backed up to one encrypted file and restored
from it ([docs/web-port/backup.md](docs/web-port/backup.md)). Nine languages, eight of them
machine-translated and awaiting review. It passes the seven desktop ↔ browser interop cases in Chromium,
Firefox and WebKit. It is the client the relay image serves at `/pwa/`; the legacy vanilla-JS client it replaced
has been removed from the repository (what [app.md](docs/web-port/app.md#still-owed) lists as
owed still applies). See [web/README.md](web/README.md).

```bash
cd web
denext task build-wasm   # crates/rtci-chat-wasm -> web/public/wasm
denext task build:test   # the test build (state lab, test hooks) in web/out-test
denext task build        # the production export in web/out
denext task test         # unit tests; `denext task e2e` and `e2e:flows` run the three browsers
```

## Roadmap

| Milestone | Scope |
| --- | --- |
| **M0** | GPUI + `webrtc-rs-rtc` spike, licence gate, repositioning |
| **M1** | Desktop 1:1: pairing, messages, RCP-010 file transfer, voice and video calls with the PWA |
| **M2** | Multi-device accounts (RCP-014) first, then MLS groups, SFrame, the SFU, group calls (this) |
| **M3** | Screen sharing |
| **M4** | 1:1 on MLS, fuzzing, external audit, 1.0 |

The milestone notes live in [`docs/`](docs/); the M0 findings are in
[docs/m0-spike.md](docs/m0-spike.md). The project's earlier strategy and roadmap documents are kept
in [`docs/archive/`](docs/archive/).

## Licence

MIT OR Apache-2.0, at your option. Dependencies must carry a permissive licence; `cargo-deny`
enforces it in CI.
