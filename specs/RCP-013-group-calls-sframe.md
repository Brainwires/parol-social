# RCP-013: SFrame and SFU Group Calls

### Status: DRAFT
### Version: 0.1
### Date: 2026-12-12

---

## Changelog

**v0.1 (2026-12-12) — Initial draft**

- Defines RTCI Chat's end-to-end encrypted group voice and video call profile over an untrusted Selective Forwarding Unit (SFU), using **SFrame (RFC 9605)** keyed directly from **RCP-012 MLS** group epochs (`MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`).
- Pins pure-Rust, WASM-compatible SFrame AEAD cipher suites `AES_128_GCM_SHA256_128` (`0x0004`, MTI default) and `AES_256_GCM_SHA512_128` (`0x0005`), canonical `MlsKeyIdLayout` bit widths (`E = 4` epoch bits, `S = 8` sender leaf index bits), per-SSRC key derivation (`draft-ietf-avtcore-rtp-sframe` §7), anti-replay windowing, and bounded stale-epoch purge.
- Enforces the `THREAT_MODEL.md §3.2, §5, §7` **zero-plaintext SFU invariant**: the SFU receives zero MLS/SFrame media keys and forwards SFrame-encrypted RTP payloads untouched byte-for-byte, routing purely on cleartext RTP headers (`SSRC`, `RID`, RFC 6464 `AudioLevelExtension`, and AOM `DependencyDescriptor`).
- Specifies domain-separated 32-byte SFU room identifiers (`SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)`) and deterministic CBOR Ed25519-signed `RoomAdmissionToken`s binding each participant's RCP-014 `DeviceCertificate` to the MLS group's `(group_id, epoch, leaf_index)` with epoch-bound roster eviction.
- Clauses `RCP-013-MUST-001` through `RCP-013-MUST-022`, `RCP-013-SHOULD-001` through `RCP-013-SHOULD-004`, `RCP-013-MAY-001` through `RCP-013-MAY-002`. Test vectors in `specs/vectors/RCP-013/`.

---

## Implementation Note

Implemented at the cryptographic, SFU routing, and native audio playout layers by:
- `rtci-chat-sframe` (pure Rust, WASM-compatible, zero C dependencies, wrapping `rtci-sframe` with `default-features = false` and a pure-Rust `RtciChatSFrameCryptoProvider`);
- `rtci-chat-sfu` (sans-I/O SFU policy wrapper over `rtci-sfu` enforcing signed `RoomAdmissionToken` verification, epoch-bound roster eviction, and zero-plaintext payload forwarding);
- `rtci-chat-rtc` (native receiver audio path upgraded to `rtci-audio::NetEq`).

Relay SFU signaling transport and desktop/PWA UI wiring follow in subsequent M2 slices.

---

## 1. Overview

One-to-one calls (RCP-011) rely on hop-by-hop DTLS-SRTP between two endpoints. In a multi-party group call routed through a Selective Forwarding Unit (SFU), the SFU terminates DTLS-SRTP on each participant's transport leg in order to selectively forward streams, switch simulcast/SVC video layers, and run congestion control. Without an inner end-to-end media encryption layer, a compromised SFU (`R-ADV`, `THREAT_MODEL.md §3.2`) would observe plaintext audio and video.

This specification defines **RTCI Chat Group Calls** by layering **SFrame (RFC 9605)** inside SRTP and keying SFrame directly from the group's **RCP-012 MLS** epoch schedule:

- **Zero-plaintext SFU (`THREAT_MODEL.md §3.2, §5, §7`).** Encoded media frames (Opus audio frames and encoded video frames) are encrypted end-to-end with SFrame at the sending endpoint and decrypted only at authorized receiving endpoints. The SFU never receives MLS secrets or SFrame media keys and forwards SFrame-encrypted RTP payloads untouched.
- **Cleartext RTP metadata routing.** The SFU performs subscriber fanout, simulcast/SVC layer selection, bandwidth allocation, and active-speaker detection using only cleartext RTP headers (`SSRC`, `sequence_number`, `timestamp`, `RID`), RFC 6464 `AudioLevelExtension`, and the AOM `DependencyDescriptor` RTP header extension.
- **Pure-Rust E2EE and WASM compatibility (Invariants 2 & 6).** The SFrame cryptographic layer (`rtci-chat-sframe`) uses zero C dependencies (`ring`, `aws-lc-rs`, and `openssl` are forbidden in the E2EE layer), compiles cleanly for `wasm32-unknown-unknown`, and zeroizes all key material and decrypted media buffers on drop.
- **Zero identifying registration (Invariant 1).** SFU rooms are identified by a 32-byte domain-separated hash of `(group_id, call_id)`. Participants authenticate to the SFU using Ed25519-signed `RoomAdmissionToken`s bound to their RCP-014 `DeviceCertificate` (`PeerId`, `DeviceId`, `DK_pub`) and MLS `(group_id, epoch, leaf_index)`.

---

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **SFrame Cipher Suite**: An RFC 9605 §4.5 authenticated encryption and HKDF algorithm suite identified by a 16-bit IANA code point.
- **KID (Key Identifier)**: A 64-bit unsigned integer in the SFrame header identifying the epoch, sender leaf, and track context under which a frame was encrypted.
- **CTR (Counter)**: A per-KID monotonically increasing 64-bit unsigned frame counter used to construct the SFrame AEAD nonce (`nonce = salt XOR ctr_be96`).
- **SFrame Base Key**: The per-epoch key exported from RCP-012 MLS via `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`.
- **Media Metadata (AAD)**: Caller-supplied cleartext bytes authenticated alongside the SFrame header (`aad = header || metadata`) without being transmitted inside the SFrame ciphertext.
- **SFU (Selective Forwarding Unit)**: An untrusted media router terminating DTLS-SRTP per participant leg and forwarding opaque SFrame-encrypted RTP payloads.
- **Room ID**: A 32-byte domain-separated identifier uniquely naming an SFU call room (`SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)`).
- **Room Admission Token**: A deterministic CBOR credential signed by a participant's certified Ed25519 device key (`DK`) proving membership authorization to join an SFU room without revealing any media decryption key.

---

## 3. SFrame Profile and Pure-Rust E2EE

### 3.1 Supported Cipher Suites

This specification profiles the two RFC 9605 §4.5 AES-GCM cipher suites:

| Code | Name | AEAD | HKDF Hash | `Nk` (bytes) | `Nn` (bytes) | `Nt` (bytes) | Role |
|------|------|------|-----------|--------------|--------------|--------------|------|
| `0x0004` | `AES_128_GCM_SHA256_128` | AES-128-GCM | SHA-256 | 16 | 12 | 16 | MTI default |
| `0x0005` | `AES_256_GCM_SHA512_128` | AES-256-GCM | SHA-512 | 32 | 12 | 16 | High-security 256-bit option |

An implementation MUST support both `AES_128_GCM_SHA256_128` (`0x0004`, default) and `AES_256_GCM_SHA512_128` (`0x0005`), and MUST reject any unknown, unallocated, or unsupported SFrame cipher suite identifier before deriving keys or encrypting/decrypting frames (per RCP-002-MUST-064). **RCP-013-MUST-001**

### 3.2 Pure-Rust E2EE, WASM Compatibility, and Secret Zeroization

All SFrame key derivation (HKDF-SHA-256 / HKDF-SHA-512), AEAD encryption and decryption (AES-128-GCM / AES-256-GCM), and `RoomAdmissionToken` signature verification MUST be implemented in pure Rust with zero C dependencies (`ring`, `aws-lc-rs`, and `openssl` MUST NOT appear in the `rtci-chat-sframe` dependency graph, CLAUDE.md Invariant 6). The SFrame crate MUST remain `wasm32-unknown-unknown`-compatible with zero `tokio` or `web-time` dependencies. Every struct or buffer holding SFrame base keys, derived per-SSRC keys, epoch secrets, or decrypted frame plaintexts MUST be zeroized on drop (`Zeroize` / `ZeroizeOnDrop` / `Zeroizing`, CLAUDE.md Invariant 2). **RCP-013-MUST-002**

### 3.3 Whole-Frame Encryption Without Padding or Pre-Encryption Compression

SFrame encrypts whole encoded media frames (e.g., an encoded Opus frame or an encoded video frame) prior to RTP packetization (or per packet payload when a single frame fits in one RTP packet):

1. An implementation MUST NOT apply RCP-001 §3.6 bucket padding to SFrame media frames (CLAUDE.md Invariant 3 explicitly exempts media from message bucket padding).
2. An implementation MUST NOT apply general-purpose lossless compression before SFrame encryption (CLAUDE.md Invariant 4).
3. An implementation MUST reject any plaintext frame exceeding `MAX_SFRAME_FRAME_BYTES` (1,048,576 bytes) before encrypting. **RCP-013-MUST-003**

### 3.4 Cipher Suite Agility

Because the SFrame cipher suite is bound into every derived key and salt via HKDF `info` (`"SFrame 1.0 Secret key " || kid_be64 || suite_id_be16`), a future revision of this specification MAY enable additional IANA-registered SFrame cipher suites (such as `AES_128_CTR_HMAC_SHA256_80` or post-quantum-keyed MLS exporter suites) without altering the KID layout or `RoomAdmissionToken` format. **RCP-013-MAY-001**

---

## 4. MLS Key Binding and KID Layout (RFC 9605 §5.2)

### 4.1 MLS Exporter Binding

For every MLS epoch `e` of an RCP-012 group, each member derives the epoch's SFrame base key directly from `MlsGroup::export_sframe_base_key(suite.key_len())` (RCP-012 §9, RFC 9605 §5.2):

```
sframe_base_key = MLS-Exporter("SFrame 1.0 Base Key", "", suite.key_len())
```

where `suite.key_len()` is `16` for `AES_128_GCM_SHA256_128` (`0x0004`) and `32` for `AES_256_GCM_SHA512_128` (`0x0005`).

An implementation MUST obtain every epoch's SFrame base key from the group's RCP-012 MLS exporter with exact label `"SFrame 1.0 Base Key"`, empty context `""`, and length `suite.key_len()`, and MUST reject an empty or wrong-length base key before installing an epoch. **RCP-013-MUST-004**

### 4.2 Canonical `MlsKeyIdLayout`

Following RFC 9605 §5.2 Figure 8, RTCI Chat fixes the canonical KID bit allocation to:

- **`E = 4` epoch bits** (bits `0..4`, allowing 16 distinct epoch slots modulo 16),
- **`S = 8` sender leaf index bits** (bits `4..12`, supporting all `MAX_GROUP_MEMBERS = 256` MLS leaves per RCP-012-MUST-013), and
- **`64 - S - E = 52` context ID bits** (bits `12..64`, distinguishing tracks/streams of the same sender, e.g. `0` = audio, `1` = camera video, `2` = screen share):

```
  64 - S - E = 52 bits      S = 8 bits     E = 4 bits
 <----------------------> <------------> <------------>
+------------------------+--------------+--------------+
|       Context ID       |  Leaf Index  |  Epoch % 16  |
+------------------------+--------------+--------------+

KID = (context_id << 12) | ((sender_leaf_index & 0xFF) << 4) | (epoch & 0x0F)
```

An implementation MUST use `MlsKeyIdLayout { epoch_bits: 4, sender_bits: 8 }` as the canonical RTCI Chat KID layout, MUST enforce `sender_leaf_index < 256` and `context_id < (1 << 52)`, and MUST reject any out-of-range sender leaf index or context ID. **RCP-013-MUST-005**

### 4.3 Strict Send/Receive Role Isolation

Within an SFrame group session, a member's own `sender_leaf_index` identifies keys used strictly for outbound encryption; all other leaf indices identify keys used strictly for inbound decryption.

An implementation MUST refuse to decrypt any SFrame ciphertext whose KID encodes the local member's own `sender_leaf_index` (returning a typed `KeyRoleConflict` error) so that a compromised SFU or network attacker cannot reflect a participant's own encrypted frames back to them. **RCP-013-MUST-006**

### 4.4 Per-SSRC Key Derivation (`draft-ietf-avtcore-rtp-sframe` §7)

When a sender transmits multiple independent RTP streams (distinct `SSRC`s, such as simultaneous simulcast video encodings) under the same epoch base key without allocating distinct `context_id` values per SSRC, independent frame counters on each SSRC would otherwise collide under the same `(key, nonce)`.

To prevent nonce reuse across independent RTP streams sharing a base key, an implementation MUST provide and use RFC-aligned per-SSRC key derivation (`rtci_sframe::derive_ssrc_key`):

```
ssrc_base_key = HKDF-Expand(
    HKDF-Extract(salt = ssrc_be32, ikm = base_key),
    info = "SFrame 1.0 RTP Stream",
    L = Hash.Nh
)
```

where `ssrc_be32` is the 4-byte big-endian SSRC and `Hash.Nh` is `32` (SHA-256) or `64` (SHA-512), returning the derived key in `Zeroizing<Vec<u8>>`. **RCP-013-MUST-007**

---

## 5. Wire Format, Header Encoding, Associated Data, and Anti-Replay

### 5.1 Minimal SFrame Header Encoding (RFC 9605 §4.3)

Every SFrame ciphertext begins with a variable-length header (1 to 17 bytes):

```
 0 1 2 3 4 5 6 7
+-+-+-+-+-+-+-+-+------------+------------+
|X|  K  |Y|  C  |   KID...   |   CTR...   |
+-+-+-+-+-+-+-+-+------------+------------+
```

Values `0..=7` are encoded inline in the 3-bit `K` or `C` field (`X = 0` or `Y = 0`). Larger values set the extended flag (`X = 1` or `Y = 1`), encode `byte_len - 1` in `K` or `C`, and append the value in its shortest big-endian byte form with no leading zero bytes.

Senders MUST emit minimal SFrame headers per RFC 9605 §4.3, and receivers MUST reject truncated headers, truncated ciphertexts (shorter than `header_len + Nt`), and non-minimal headers (`NonMinimalHeader`) before attempting decryption. **RCP-013-MUST-008**

### 5.2 Authenticated Metadata (AAD)

SFrame AEAD encryption and decryption bind both the wire SFrame header and caller-supplied cleartext metadata (e.g., RTP SSRC, payload type, or Dependency Descriptor bytes):

```
aad = sframe_header_bytes || metadata
```

An implementation MUST pass `aad = sframe_header_bytes || metadata` to the SFrame AEAD on both encryption and decryption; any 1-bit modification to the SFrame header, ciphertext body, authentication tag, or associated metadata MUST fail authentication and yield zero plaintext bytes. **RCP-013-MUST-009**

### 5.3 Monotonic Counters and Anti-Replay Window

For each `(epoch, context_id)` sending key, the sender MUST increment the 64-bit SFrame counter `CTR` strictly monotonically (`0, 1, 2, ...`) on every encrypted frame and MUST NEVER reuse a counter under the same key. Each receiving key MUST enforce a bounded anti-replay sliding window (default `DEFAULT_REPLAY_WINDOW = 128`) and MUST reject any replayed or below-window counter with a typed `Replayed` error without returning plaintext. **RCP-013-MUST-010**

---

## 6. Epoch Rotation, Forward Secrecy, and Post-Compromise Security

### 6.1 Synchronized Epoch Rotation

Whenever an RCP-012 MLS group advances from epoch `e` to `e + 1` (due to Add, Remove, or Update Commit), every remaining member MUST export epoch `e + 1`'s `sframe_base_key` (MUST-004), install it into its SFrame context, and switch outbound media encryption to epoch `e + 1`. **RCP-013-MUST-011**

### 6.2 Bounded Grace Window and Stale-Epoch Purge

Because RTP packets travel asynchronously over UDP/SFU paths, a few packets encrypted under epoch `e` may still be in flight briefly after a receiver advances to epoch `e + 1`.

1. A receiver MUST retain at most `MAX_RETAINED_SFRAME_EPOCHS = 2` active epochs at any time (the current epoch `e` and at most its immediate predecessor `e - 1`), and MUST immediately purge and zeroize all epochs strictly older than `e.saturating_sub(1)` upon advancing to `e`.
2. An implementation MUST reject any attempt to re-introduce an epoch `<=` an already-introduced epoch occupying the same low-`E`-bit slot (`StaleEpoch`) so a retired epoch can never be replayed with reset counters. **RCP-013-MUST-012**

### 6.3 Member-Removal Post-Compromise Security

Immediately after an MLS Remove Commit advances a group from epoch `e` to `e + 1` removing a device or account:

1. Remaining members' SFrame frames encrypted under epoch `e + 1` MUST be indecipherable by the removed member (decryption fails with `UnknownKeyId` or `AuthenticationFailed`).
2. Any SFrame frame forged by the removed member claiming epoch `e + 1` (e.g., encrypted with the old epoch `e` key or arbitrary key material) MUST fail AEAD authentication at every remaining member. **RCP-013-MUST-013**

After a member-removal Commit (as opposed to an additive or routine self-update Commit), remaining endpoints SHOULD promptly retire the pre-removal epoch `e` (`retire_epoch(e)`) immediately (or after a short bounded drain <= 1 s) so the removed member cannot continue injecting frames under epoch `e`. **RCP-013-SHOULD-001**

---

## 7. Zero-Plaintext SFU and Clear RTP Header Extensions (`THREAT_MODEL.md §3.2, §5, §7`)

### 7.1 Zero-Plaintext SFU Invariant

The SFU terminates DTLS-SRTP on each participant's peer connection, but sits strictly outside the E2EE media boundary:

1. An SFU MUST NEVER be given MLS group secrets, exported SFrame base keys, or derived SFrame media keys.
2. When forwarding an inbound RTP packet from a publisher to subscribed participants, the SFU MUST forward `packet.payload` untouched byte-for-byte (never decrypting, inspecting codec bitstream bytes, or applying payload-mutating codec rewriters such as VP8/VP9 payload-descriptor rewriters over SFrame-encrypted payloads). **RCP-013-MUST-014**

### 7.2 Cleartext RTP Header Extension Routing

All SFU routing intelligence MUST rely exclusively on cleartext RTP headers and RTP header extensions:

- **Simulcast & Track Routing**: RTP `SSRC`, track ID, and simulcast `RID`.
- **Active-Speaker Detection**: RFC 6464 `AudioLevelExtension` (1-byte RTP header extension containing voice activity bit `V` and audio level `0..=127` dBov, where `0` is 0 dBov loudest and `127` is digital silence).
- **SVC / Frame-Level Video Switching**: AOM `DependencyDescriptor` RTP header extension (`CodecRewriter::DependencyDescriptor { ext_id }`), exposing frame dependency structure, spatial/temporal layer indices, and `frame_number` without reading encrypted video bitstreams.

An SFU MUST perform active-speaker detection, simulcast/SVC layer selection, and bandwidth allocation purely from these cleartext RTP headers and extensions, and MUST reject publishing an SFrame video track configured with a payload-mutating codec rewriter (`CodecRewriter::Vp8` or `CodecRewriter::Vp9`). **RCP-013-MUST-015**

### 7.3 Continuous Outgoing RTP Stream Rewriting

Because a subscriber receives one continuous RTP stream per subscribed track even as the SFU switches simulcast RIDs, drops non-selected SVC layers, or pauses/resumes tracks under congestion:

The SFU MUST rewrite outgoing RTP `sequence_number`, `timestamp`, and (when `CodecRewriter::DependencyDescriptor { ext_id }` is configured) the cleartext AOM `DependencyDescriptor` `frame_number` per subscriber so each subscriber observes a continuous, gap-free RTP stream while `packet.payload` remains byte-for-byte identical to the publisher's SFrame ciphertext. **RCP-013-MUST-016**

### 7.4 Active-Speaker Priority and Multi-Track Bandwidth Allocation

When forwarding multiple video publishers to a bandwidth-constrained subscriber, the SFU SHOULD pair RFC 6464 active-speaker detection with priority-weighted bandwidth allocation (`Pinned > ActiveSpeaker > Normal > Background`) so that the dominant speaker's video is preserved at higher quality while background streams downgrade to lower simulcast/SVC layers or pause gracefully. **RCP-013-SHOULD-002**

### 7.5 Adaptive Receiver Audio Playout (`NetEq`)

Native RTCI Chat audio receivers SHOULD de-jitter and play out received audio through an adaptive NetEQ-class pipeline (`rtci-audio::NetEq`, pure Rust `#![forbid(unsafe_code)]`) providing histogram-based 97th-percentile adaptive target delay, ICE path-change rebasing (RFC 8445 §12.2), Opus packet loss concealment (PLC), in-band FEC recovery, comfort noise generation (CNG), and WSOLA time-stretching. **RCP-013-SHOULD-003**

---

## 8. Cryptographic Room Admission Tokens

### 8.1 Zero-Identifying SFU Room Identifier

Every group call hosted on an SFU is addressed by a 32-byte domain-separated room identifier derived from the MLS `group_id` (32 bytes, RCP-012 §5.1) and a 16-byte random `call_id`:

```
room_id = SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)
```

where `"RCP-013-sfu-room-id-v1"` is 22 ASCII bytes.

An implementation MUST derive SFU room identifiers using this exact formula, MUST reject any `room_id` not equal to 32 bytes, and MUST NOT include user-chosen room names, usernames, emails, or phone numbers in SFU admission messages (CLAUDE.md Invariant 1). **RCP-013-MUST-017**

### 8.2 Signed `RoomAdmissionToken` Wire Format

To join an SFU room, a participant presents a deterministic CBOR (RFC 8949 §4.2.1) `RoomAdmissionToken` signed by its certified Ed25519 device key (`DK`, RCP-014 §3.2):

```
RoomAdmissionToken = CBOR Map (deterministic RFC 8949 §4.2.1 key order):
  {
    "v"           : uint8,     -- 1
    "alg"         : uint8,     -- 0x01 (Ed25519, per RCP-002 §12)
    "room_id"     : bstr(32),  -- SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)
    "group_id"    : bstr(32),  -- 32-byte MLS group_id (RCP-012)
    "epoch"       : uint64,    -- MLS group epoch at token issuance
    "leaf_index"  : uint32,    -- Participant's MLS leaf index (< 256)
    "peer_id"     : bstr(32),  -- SHA-256(cert.ak)
    "device_id"   : bstr(32),  -- SHA-256("RCP-014-device-id-v1" || cert.dk)
    "device_cert" : bstr,      -- CBOR-encoded RCP-014 §3.2 DeviceCertificate
    "issued_at"   : uint64,    -- Unix timestamp (seconds)
    "expires_at"  : uint64,    -- Unix timestamp (seconds)
    "nonce"       : bstr(16),  -- 16-byte CSPRNG anti-replay nonce
    "sig"         : bstr(64)   -- Ed25519 signature by cert.dk over signing_input
  }
```

The signing input is domain-separated with the 25-byte ASCII label `"RCP-013-room-admission-v1"`:

```
signing_input = "RCP-013-room-admission-v1" || deterministic_cbor(RoomAdmissionToken_without_sig)
```

An implementation MUST encode and sign `RoomAdmissionToken`s using this exact schema and signing input, and MUST NEVER include any MLS secret, SFrame base key, or media decryption key inside a `RoomAdmissionToken`. **RCP-013-MUST-018**

### 8.3 Mandatory Admission Verification

Before admitting a participant to an SFU room, the SFU MUST verify all of the following conditions:

1. `"v" == 1`, `"alg" == 0x01` (rejecting unknown algorithms before cryptographic operations per RCP-002-MUST-064), `room_id`, `group_id`, `peer_id`, and `device_id` are each 32 bytes, `nonce` is 16 bytes, `sig` is 64 bytes, and `leaf_index < 256`;
2. `device_cert` decodes as a valid RCP-014 §3.2 `DeviceCertificate`, its `cert.sig` verifies under `cert.ak`, `SHA-256(cert.ak) == peer_id` (constant time), and `SHA-256("RCP-014-device-id-v1" || cert.dk) == device_id` (constant time);
3. `sig` verifies under `cert.dk` over `signing_input`;
4. `issued_at <= now <= expires_at` and `expires_at - issued_at <= MAX_ADMISSION_TOKEN_TTL_SECS` (3,600 seconds);
5. `room_id` and `group_id` match the target SFU room's bound `(room_id, group_id)` in constant time;
6. When the room holds an authorized epoch roster snapshot (list of authorized `(leaf_index, peer_id, device_id, dk_pub)` entries for `room.min_epoch`), `token.epoch >= room.min_epoch` and `(leaf_index, peer_id, device_id, cert.dk)` matches an entry in the authorized roster;
7. `nonce` has not been previously consumed in this room (checked against a bounded per-room replay cache).

Failure of any check MUST reject admission without modifying room state, publishing tracks, or forwarding media. **RCP-013-MUST-019**

Clients SHOULD mint `RoomAdmissionToken`s with a short default lifetime (`DEFAULT_ADMISSION_TOKEN_TTL_SECS = 300` seconds) and issue a fresh token on reconnect or epoch advance. **RCP-013-SHOULD-004**

### 8.4 Epoch-Bound Roster Eviction

When a group's membership changes (e.g., an MLS Remove Commit advances the group from epoch `e` to `e + 1`), the SFU room's authorized roster is updated to epoch `e + 1`.

Upon advancing a room's authorized roster to a strictly newer epoch `e + 1`, the SFU MUST immediately evict every currently admitted participant whose `(peer_id, device_id)` is absent from the new roster (unpublishing all of their tracks and cancelling all of their subscriptions), and MUST reject any subsequent `RoomAdmissionToken` with `epoch < e + 1` or an unauthorized device credential. **RCP-013-MUST-020**

### 8.5 Resource Bounds (RCP-001 §10.6)

To bound memory, CPU, and bandwidth on SFU nodes and clients against hostile or malformed inputs, implementations MUST enforce the following hard limits and reject violating inputs without mutating state:

| Limit | Value | Scope |
|-------|-------|-------|
| `MAX_ROOM_PARTICIPANTS` | 64 | Maximum active participants in one SFU room |
| `MAX_TRACKS_PER_PARTICIPANT` | 8 | Maximum concurrent published tracks per participant |
| `MAX_ADMISSION_TOKEN_TTL_SECS` | 3,600 s (1 hour) | Maximum `expires_at - issued_at` lifetime on a `RoomAdmissionToken` |
| `MAX_ADMISSION_NONCE_CACHE` | 4,096 | Maximum consumed admission nonces retained per room |
| `MAX_SFRAME_FRAME_BYTES` | 1,048,576 bytes (1 MiB) | Maximum plaintext encoded media frame size |
| `MAX_RETAINED_SFRAME_EPOCHS` | 2 | Maximum simultaneous SFrame epoch secrets retained |
| `DEFAULT_REPLAY_WINDOW` | 128 | Default per-KID SFrame anti-replay window size |

An implementation MUST enforce every bound in this table and reject inputs exceeding them before mutating room or cipher state. **RCP-013-MUST-021**

### 8.6 Multi-Node SFU Cascading

For large or geographically distributed deployments, an SFU implementation MAY cascade rooms across multiple SFU nodes (e.g., via `rtci-sfu::cascade`) provided that every SFU node upholds the zero-plaintext invariant (MUST-014) and verifies `RoomAdmissionToken`s at ingress (MUST-019). **RCP-013-MAY-002**

---

## 9. Logging-SFU Adversarial Verification (`THREAT_MODEL.md §7`)

To continuously verify `THREAT_MODEL.md §7`'s zero-plaintext SFU requirement:

The conformance test suite MUST execute an adversarial "logging SFU" that records every inbound and outbound RTP packet payload, header, and `RoomAdmissionToken` observed across a multi-party group call and asserts that:
1. No plaintext audio or video marker bytes appear anywhere in the SFU's captured payloads or admission tokens;
2. Every forwarded RTP payload is bit-for-bit identical to the publisher's SFrame ciphertext; and
3. Any 1-bit tamper applied by the logging SFU to a forwarded payload, SFrame header, or authenticated metadata causes AEAD decryption failure at every subscriber. **RCP-013-MUST-022**

---

## 10. Security and Privacy Considerations

- **Compromised SFU (`R-ADV`, `THREAT_MODEL.md §3.2, §5`).** The SFU learns room membership by `(PeerId, DeviceId)`, RTP headers (`SSRC`, sequence numbers, timestamps, audio-level extensions, Dependency Descriptor structure), packet sizes, and timing. It never learns MLS secrets, SFrame keys, or media content, cannot inject forged media frames (AEAD authentication), cannot reflect a sender's own frames back to them (MUST-006), and cannot replay captured frames (MUST-010).
- **Removed Member (`THREAT_MODEL.md §3.3`).** Removal operates at two independent layers: the SFU evicts the participant and rejects stale tokens (MUST-020), and even if a compromised SFU continues forwarding packets to the removed member, MLS epoch rotation immediately rotates `sframe_base_key` so the removed member cannot decrypt or forge epoch `e + 1` media (MUST-013).
- **Clear RTP Header Extensions.** RFC 6464 audio levels and AOM Dependency Descriptors are intentionally visible to the SFU for active-speaker switching and SVC routing. They reveal speaking cadence and video frame hierarchy (documented in `THREAT_MODEL.md §5`), never media content.
- **Post-Quantum Posture (`THREAT_MODEL.md §8`).** Between native clients and the SFU, DTLS 1.3 transport hops can negotiate hybrid key exchange, while SFrame end-to-end media keys derive from the RCP-012 MLS epoch exporter (classical `0x0003` today; post-quantum MLS ciphersuites upgrade SFrame base keys automatically via RCP-012-MAY-001 without changing RCP-013).

---

## 11. Parameters

| Parameter | Value | Reference |
|-----------|-------|-----------|
| MTI SFrame Cipher Suite | `0x0004` (`AES_128_GCM_SHA256_128`, `Nk=16, Nn=12, Nt=16`) | §3.1 |
| High-Security SFrame Suite | `0x0005` (`AES_256_GCM_SHA512_128`, `Nk=32, Nn=12, Nt=16`) | §3.1 |
| MLS Exporter Label | `"SFrame 1.0 Base Key"` (19 ASCII bytes), context `""` | §4.1 |
| `MlsKeyIdLayout` | `E = 4` epoch bits, `S = 8` sender leaf bits, 52 context bits | §4.2 |
| Per-SSRC HKDF Label | `"SFrame 1.0 RTP Stream"` (21 ASCII bytes), salt `ssrc_be32` | §4.4 |
| Room ID Label | `"RCP-013-sfu-room-id-v1"` (22 ASCII bytes) | §8.1 |
| Admission Token Sign Label | `"RCP-013-room-admission-v1"` (25 ASCII bytes) | §8.2 |
| `DEFAULT_ADMISSION_TOKEN_TTL_SECS` | 300 s (5 minutes) | §8.3 |
| `MAX_ADMISSION_TOKEN_TTL_SECS` | 3,600 s (1 hour) | §8.5 |
| `MAX_ROOM_PARTICIPANTS` | 64 | §8.5 |
| `MAX_TRACKS_PER_PARTICIPANT` | 8 | §8.5 |
| `MAX_ADMISSION_NONCE_CACHE` | 4,096 | §8.5 |
| `MAX_SFRAME_FRAME_BYTES` | 1,048,576 bytes (1 MiB) | §8.5 |
| `MAX_RETAINED_SFRAME_EPOCHS` | 2 | §6.2, §8.5 |
| `DEFAULT_REPLAY_WINDOW` | 128 | §5.3, §8.5 |

---

## 12. Cross-Protocol References

| Spec | Relation |
|------|----------|
| RCP-001 (Wire Protocol) | §10.6 resource bounds principle; CLAUDE.md Invariant 3 explicitly exempts call media from §3.6 bucket padding. |
| RCP-002 (Handshake) | §12 algorithm-identifier / reject-unknown-before-crypto rule (`RCP-002-MUST-064`) governs SFrame cipher suite IDs and `RoomAdmissionToken.alg`. |
| RCP-011 (1:1 Calls) | Governs 1:1 DTLS-SRTP calls; RCP-013 extends RTCI Chat calling to SFU-routed multi-party group calls with inner SFrame E2EE. |
| RCP-012 (MLS Groups) | Provides `group_id`, ratchet-tree leaf indices (`< 256`), epoch progression, and `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)` (§9). |
| RCP-014 (Multi-Device Accounts) | Provides `AK`, `PeerId`, `DK`, `DeviceId`, and `DeviceCertificate` (§3.2) carried in `RoomAdmissionToken`s. |
| `THREAT_MODEL.md` | §2 (SFrame confidentiality, signed admission tokens), §3.2 (`R-ADV` untrusted SFU), §3.3 (malicious/removed group member), §5 (SFU metadata statement), §7 (logging-SFU verification). |

---

## 13. Test Vectors

`specs/vectors/RCP-013/` contains deterministic JSON test vectors validated by `cargo xtask vectors --validate` and verified by `crates/rtci-chat-conformance`:

| File | Clauses | Contents |
|------|---------|----------|
| `rfc9605_gcm_vectors.json` | `RCP-013-MUST-001`, `RCP-013-MUST-008`, `RCP-013-MUST-009` | Official RFC 9605 Appendix C.3 KATs for `AES_128_GCM_SHA256_128` (`0x0004`) and `AES_256_GCM_SHA512_128` (`0x0005`) |
| `mls_kid_layout.json` | `RCP-013-MUST-005` | Canonical `MlsKeyIdLayout(E=4, S=8)` KID composition/decomposition vectors and out-of-range error cases |
| `ssrc_key_derivation.json` | `RCP-013-MUST-007` | Deterministic `draft-ietf-avtcore-rtp-sframe` §7 per-SSRC HKDF derivation KATs for both GCM cipher suites |
| `room_admission_token.json` | `RCP-013-MUST-017`, `RCP-013-MUST-018`, `RCP-013-MUST-019` | Deterministic `room_id` derivation and Ed25519-signed deterministic CBOR `RoomAdmissionToken` for RCP-014 `device_1` |
