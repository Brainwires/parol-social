# RTCI Chat Implementation Status

### Document Status: CURRENT CODE SNAPSHOT
### Date: 2026-12-07 (milestone M2)

This document records what the repository implements today versus what the protocol
specifications and the plan describe. The `specs/` directory is the design target; each spec's
Implementation Note says how far the code follows it, and [CHANGELOG.md](CHANGELOG.md) has every
change in detail. This page is the overview; where it and a spec's note disagree, the note is
newer.

## Summary

RTCI Chat is a general-purpose, decentralized, end-to-end encrypted communication system: calls,
messages, files and data channels, with Rust crates, a federated relay, a GPUI desktop client and
the web app. See [README.md](README.md) and [THREAT_MODEL.md](THREAT_MODEL.md) (version 1.0).

It is pre-release and unaudited. M1 (desktop and web 1:1: pairing, chat, files, voice and video
calls) works; M2 has begun with multi-device accounts (RCP-014) in the native client.

## Workspace

The root Cargo workspace has 18 crates and `xtask`; the desktop app is a separate workspace.

| Crate | Current role |
|------|--------------|
| `rtci-chat-crypto` | Ed25519 identity, X3DH and PQXDH (ML-KEM-1024), Double Ratchet and the RCP-015 post-quantum ratchet, AEAD, HKDF, sender keys, device certificates |
| `rtci-chat-protocol` | Wire types, CBOR codec, envelopes with the padding inside the AEAD (RCP-001 v0.23), the RCP-006 send scheduler, device lists and messages, federation messages |
| `rtci-chat-transport` | Native TLS (HTTP/2-framed, RCP-006) and WebSocket transport building blocks, TLS camouflage profiles, pluggable transports |
| `rtci-chat-mesh` | Gossip, peer manager, store-forward, UDP broadcast discovery and mDNS (`_rtci-chat._tcp.local.`, RCP-005 §5.9) |
| `rtci-chat-relay` | Relay cells, onion circuits (relay node and service, builder, pool), relay directory, health scoring, bridges, federation |
| `rtci-chat-core` | Client library: bootstrap, sessions (PQXDH, RCP-015), groups, files (RCP-007 §7 helpers, unused by the clients), the RCP-014 device layer (`device::`: per-device sessions, lists, linking), panic wipe and decoy helpers (unused by the clients) |
| `rtci-chat-wasm` | Browser bindings for the web app's core (crypto, sessions, bootstrap, transfer) |
| `rtci-chat-relay-server` | Axum relay. Default signaling-only profile (registration, SDP / ICE between online peers, presence push, directory read, STUN URIs; resource bounds per RCP-001 §10.6); opt-in relay profile adds store-forward, tokens, onion cells, gossip, TURN credentials to signed requests (MUST-092), federation |
| `rtci-chat-authority-cli` | Authority key and relay endorsement CLI |
| `rtci-chat-cli` | Headless test client (QR bootstrap, messaging over the relay) |
| `rtci-chat-clause`, `rtci-chat-conformance` | Spec-clause attribute and the conformance suite |
| `rtci-chat-mls` | Pure-Rust, WASM-compatible RFC 9420 MLS groups (RCP-012): device-certified credentials, RCP-001 bucket padding, RFC 9605 SFrame base key export |
| `rtci-chat-rtc` | Async façade over the sans-I/O `rtci` engine (0.8.3, pinned in `Cargo.lock`) driven by `rtci-stream-driver`'s `PeerDriver`: host, STUN and user TURN candidates, data channels, RTP, ICE restart, renegotiation, statistics |
| `rtci-chat-store` | Encrypted native persistence: SQLite with SQLCipher, key in the OS keychain or a key file; identity, contacts, sessions, messages, queue, device records, settings and the rest of the app's state (transfers among it) |
| `rtci-chat-app` | Headless native client core: identity, pairing, signaling, bound direct data channels, 1:1 chat, calls, RCP-010 files, multi-device accounts, `pq_policy`, the user's TURN server |
| `rtci-chat-transfer` | RCP-010 file transfer without I/O (native and wasm) |
| `rtci-audio` / `rtci-capture` / `rtci-video` (`rtci` 0.8.3) | External call-media crates for native clients: Opus, AEC3 / noise suppression / gain, libvpx VP8, audio I/O (cpal), camera capture and pixel conversion |
| `rtci-chat-simnet` | Test-only in-memory network that runs `rtci-chat-rtc` in virtual time, and the call checks on it |
| `xtask` | Clause and test-vector tooling |
| `apps/desktop` (own workspace) | GPUI client: contacts, pairing, chat, files, 1:1 calls with camera and echo cancellation, the TURN settings; no device-management screens yet |

## What the clients do

- **Sessions.** Every session a client makes with a post-quantum bundle is PQXDH (RCP-002 §11)
  with the RCP-015 ratchet beside the Double Ratchet, in the native and the web client;
  `pq_policy` (default `required`) is a stored setting; signed pre-keys rotate weekly
  (THREAT_MODEL.md §8).
- **Transport.** One direct WebRTC connection per contact (per contact device, native), its data
  channel bound to the session by the DTLS fingerprints (RCP-001 §10.5.1). STUN from the relay;
  TURN only from the user ([TURN-SELF-HOST.md](TURN-SELF-HOST.md), RCP-001-MUST-082), as one more
  candidate or relay-only. Nothing of a message, file or call goes through a signaling-only
  relay; messages to an offline contact wait in a sender-side queue.
- **Chat, files, calls.** 1:1 text (RCP-001), files as sealed records on a data channel of
  their own with resume (RCP-010), 1:1 voice and video calls (RCP-011: signals in the session,
  DTLS-SRTP, Opus and VP8; DTLS 1.3 with `SecP384r1MLKEM1024` between two native clients).
- **Multi-device (native client).** One device of its account, sessions per pair of devices,
  device lists, identity rotation, linking a device by code and SAS (RCP-014 §6), calls that ring
  every device of an account (§10). Not done: the per-device file offer (§11), unlink in the
  client, and every device-management screen (the desktop ignores the device layer's events
  until phase 4d). The web app is a single-device client (RCP-014 §9.7).

## Web app (`web/`): the client that replaced the PWA

The relay image serves it at `/pwa/`; the legacy vanilla-JS PWA it replaced has been removed
from the repository. [docs/web-port/app.md](docs/web-port/app.md#still-owed) lists what is still
owed (migration or a notice for people who have the old PWA, translations, ...).

- **Engine** (`web/src/engine`, [docs/web-port/engine.md](docs/web-port/engine.md)): identity,
  relay client, RCP-003 pairing, one bound data channel per contact, 1:1 text with a sender-side
  queue (edit and take-back of what still waits), verification state, removal of a contact, the
  user's own TURN server, 1:1 calls, RCP-010 files, PQXDH and the RCP-015 ratchet, IndexedDB
  storage sealed at rest (an optional passphrase; [docs/web-port/at-rest.md](docs/web-port/at-rest.md)),
  an encrypted backup file, one tab at a time.
- **App**: first run, add a contact (QR code made and scanned on the device, or a pasted code),
  conversations on real state, safety numbers, calls, settings, "open in another tab" with
  take-over; nine locales, English complete.
- **Desktop ↔ web app** (`node apps/desktop/interop/pwa-interop.mjs`, steps of the CI job
  `pwa-interop`; the seven cases of the legacy PWA's matrix below, and files, the web app driven
  through its interface):

  | | Chromium | Firefox | WebKit (Playwright, Linux) |
  |---|---|---|---|
  | Pairing both ways, chat, sender queue, refused tampered binding (cases 1-4) | pass | pass | pass |
  | Video calls both ways, VP8 + Opus decoded on both sides (cases 5-6) | pass | pass | pass |
  | Web-offered data channel while holding media (case 7) | pass | pass | pass |
  | Host candidates covered | mDNS names, loopback | mDNS names, loopback | plain address only |

- **Web ↔ web** (`web/tests/e2e/real.flows.ts`, the production export behind the production
  CSP with a real relay at the same origin, in the same three browsers): first run, pairing by
  paste and by camera, chat, the queue, unread counts, a video call, a second tab, settings,
  delete all data. No CSP violation, no console error, no request leaving the test server.
- Not covered: real Safari (macOS / iOS), a phone's camera, STUN / TURN paths in a browser,
  notifications (the permission cannot be granted in these runs).

## Library code the default clients do not use

- Onion circuits (RCP-004): relay node, builder, pool and descriptor publishing; the relay server
  processes cells in the relay profile with a single-relay MVP (3 hops simulated on one relay).
  Production multi-relay circuits are not built.
- Gossip mesh (RCP-005): validation, forwarding, store-and-forward, sync, scoring, UDP broadcast
  discovery and mDNS. `rtci-chat-core`'s `mesh` feature (on by default) builds it.
- Traffic shaping (RCP-006): the native client paces what it sends on direct data channels by
  the bandwidth mode; constant-rate padding and cover traffic exist for library circuits
  (`rtci_chat_relay::shaped`). The library TLS transport frames its traffic as HTTP/2 DATA; the
  clients' relay socket is a WebSocket over HTTP/1.1. TLS camouflage follows a fingerprint
  profile as far as rustls allows (no full browser ClientHello mimicry).
- Federation (RCP-008 v0.11): signed descriptors, directory sync and the federation link in the
  relay profile.
- The RCP-007 call and file helpers in `rtci-chat-core` / `rtci-chat-wasm` (superseded by RCP-011
  and RCP-010), RCP-009 sender keys, panic wipe and decoy helpers.

## Not yet implemented

- MLS groups (RCP-012), SFrame (RCP-013), the SFU and group calls (M2).
- Device-management screens; unlink in the clients; the per-device file offer.
- A `hardened` build feature separating the onion / bridge / shaping modules.
- Release and update-manifest signing, an updater, code signing.
- TURN over TCP (native) and over TLS (both clients).
- BLE bootstrap; production multi-relay onion routing; constant-rate cover traffic on the relay
  socket; certificate pinning.

## Known Dependency Advisories

`cargo deny check advisories` reports advisories on the existing tree (for example
`hickory-proto` 0.24, `crypto-bigint` 0.5, `anyhow` 1.0.102) and unmaintained crates in GPUI's
graph. CI gates licences, sources and bans today; advisories become a gate once these are updated
(M1 dependency train).

## Documentation Rule

When docs say "RTCI Chat provides" a property, that statement must refer to code exercised by the current application path. When docs describe a protocol target, they should say "the protocol is designed to" or "RCP-00X specifies" unless the feature is wired into the current app.
