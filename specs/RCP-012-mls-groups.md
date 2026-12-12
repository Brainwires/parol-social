# RCP-012: MLS Groups

### Status: DRAFT
### Version: 0.1
### Date: 2026-12-12

---

## Changelog

**v0.1 (2026-12-12) — Initial draft**

- Defines RTCI Chat's RFC 9420 Messaging Layer Security (MLS) profile for end-to-end encrypted groups, superseding RCP-009 sender-key groups in M2 while keeping the RCP-014 account and device layer unchanged (RCP-014 §14).
- Pins MTI ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (`0x0003`, aligning with Invariant 5 ChaCha20-Poly1305 + Ed25519 and Invariant 6 pure-Rust E2EE) with a post-quantum ciphersuite agility hook per RCP-002 §12.
- Specifies the `MlsDeviceCredential` leaf credential carrying a RCP-014 `DeviceCertificate` (`PeerId = SHA-256(AK_pub)`, `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`), with mandatory verification against the account key and accepted RCP-014 device list on every Welcome, Add, Update, and Commit.
- Specifies domain-separated 32-byte group ID derivation (`SHA-256("RCP-012-group-id-v1" || entropy_32)`), resource bounds per RCP-001 §10.6, Delivery Service (DS) opaque commit sequencing with client-side fork detection and refusal (`THREAT_MODEL.md §2, §3.2`), mandatory RCP-001 §3.6 bucket padding inside MLS application ciphertexts (Invariant 3), and RFC 9605 §5.2 SFrame base-key export (`MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`) for RCP-013 group calls.
- Allocates message types `0x19 MLS_WELCOME`, `0x1A MLS_COMMIT`, `0x1B MLS_APP`, `0x1C MLS_PROPOSAL`, and `0x1D MLS_KEY_PACKAGE` in RCP-001 §3.4 (v0.26).
- Clauses `RCP-012-MUST-001` through `RCP-012-MUST-026`, `RCP-012-SHOULD-001` through `RCP-012-SHOULD-004`, `RCP-012-MAY-001` through `RCP-012-MAY-002`. Test vectors in `specs/vectors/RCP-012/`.

---

## Implementation Note

Implemented at the cryptographic and protocol layer by `rtci-chat-mls` (pure Rust, WASM-compatible, zero C dependencies, built on `mls-rs` + `mls-rs-crypto-rustcrypto`) and `rtci-chat-protocol` (`MessageType` codes `0x19..=0x1D`). Encrypted persistence (`rtci-chat-store`), relay Delivery Service endpoints (`rtci-chat-relay-server`), and client engine integration (`rtci-chat-app` / `rtci-chat-wasm`) follow in subsequent M2 slices.

---

## 1. Overview

RCP-009 implemented groups with pairwise-distributed sender keys, which do not provide tree-based post-compromise security (PCS), scale poorly across multi-device accounts, and do not provide a single epoch-synchronized group secret for SFrame media encryption over an SFU (RCP-013).

This specification profiles **Messaging Layer Security (MLS, RFC 9420)** for RTCI Chat groups on top of the RCP-014 multi-device account layer (RCP-014 §14):

- **Zero identifying registration (Invariant 1).** An account has only its Ed25519 account key (`AK`) and `PeerId = SHA-256(AK_pub)`. A group member is an account; each certified device (`DK`, `DeviceId`) of that account occupies one leaf in the MLS ratchet tree. No username, email address, phone number, or free-text device label appears in any MLS credential.
- **Authenticated multi-device leaves.** Every leaf node carries a `BasicCredential` encoding a deterministic CBOR `MlsDeviceCredential` containing the device's RCP-014 `DeviceCertificate` (`cert`), `peer_id`, and `device_id`. The leaf's MLS signature key MUST equal `cert.dk`. Every member verifies the certificate chain and device-list membership before accepting any KeyPackage, Welcome, Add, Update, or Commit.
- **Untrusted Delivery Service (DS).** A RTCI Chat relay acting as Delivery Service receives only opaque MLS `PrivateMessage` ciphertexts and orders Commits atomically by monotonic `(group_id, epoch)`. Clients verify strict monotonic epoch progression and refuse forks (`THREAT_MODEL.md §2, §3.2`).
- **Mandatory payload padding (Invariants 3 & 4).** Every MLS application plaintext is framed with RCP-001 §3.6 `BucketPadding` (`[256, 1024, 4096, 16384]` bytes) inside the MLS AEAD ciphertext, with no compression prior to encryption.
- **SFrame media key export (RFC 9605 §5.2).** Every epoch exports a synchronized `sframe_base_key` via `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)` so RCP-013 SFU group calls plug directly into the group's epoch schedule.

---

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **Account / PeerId**: An Ed25519 account key (`AK`) and its 32-byte `PeerId = SHA-256(AK_pub)` (RCP-014 §3.1).
- **Device / DeviceId**: One device of an account, holding an Ed25519 device key (`DK`), `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`, and a RCP-014 §3.2 `DeviceCertificate` signed by `AK`.
- **Leaf / MLS Member**: One certified RTCI Chat device represented as a leaf node in an MLS ratchet tree (RFC 9420 §7). An account with `k` active devices occupies `k` leaves.
- **Group ID**: A 32-byte domain-separated identifier uniquely naming an MLS group (§5.1).
- **Epoch**: A monotonically increasing `u64` counter (`0, 1, 2, ...`) incremented by exactly 1 on each accepted Commit.
- **Delivery Service (DS)**: A relay service that stores KeyPackages, sequences opaque Commits per `(group_id, epoch)`, and broadcasts opaque MLS messages to group members without holding any group secrets.
- **Commit Digest**: `SHA-256(commit_wire_bytes)` recorded per epoch for client-side fork detection (§6.2).
- **SFrame Base Key**: The per-epoch media base key exported from MLS via `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)` (RFC 9605 §5.2).

---

## 3. MLS Profile and Ciphersuite

### 3.1 Protocol Version and Mandatory Ciphersuite

RTCI Chat groups run **MLS version `mls10`** (RFC 9420, wire value `0x0001`).

The mandatory-to-implement (MTI) and sole active ciphersuite of this version is:

| Value | Name | KEM | AEAD | Hash | Signature |
|-------|------|-----|------|------|-----------|
| `0x0003` | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` | DHKEM(X25519, HKDF-SHA256) | ChaCha20Poly1305 | SHA-256 | Ed25519 |

Ciphersuite `0x0003` aligns directly with RTCI Chat Security Invariant 5 (ChaCha20-Poly1305 constant-time AEAD + Ed25519) and Invariant 6 (pure-Rust E2EE crypto with zero C dependencies).

An implementation MUST use MLS protocol version `mls10` and ciphersuite `0x0003` (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) for every group and KeyPackage it creates, and MUST reject any KeyPackage, Welcome, GroupInfo, or GroupContext carrying an unknown or unsupported protocol version or ciphersuite before performing any cryptographic operation on it (per RCP-002-MUST-064). **RCP-012-MUST-001**

### 3.2 Pure-Rust E2EE and Secret Zeroization

All MLS cryptographic operations MUST be implemented in pure Rust with zero C dependencies (CLAUDE.md Invariant 6), and every struct or buffer holding secret MLS key material — including device signing secret keys, HPKE private keys, epoch secrets, exported SFrame base keys, serialized group snapshots, and decrypted application plaintexts — MUST be zeroized on drop (`Zeroize` / `ZeroizeOnDrop` / `Zeroizing`, CLAUDE.md Invariant 2) and MUST NOT be logged or emitted in plaintext. **RCP-012-MUST-002**

### 3.3 PrivateMessage Framing

To ensure a Delivery Service or network observer learns neither sender leaf indices, proposal contents, nor application payloads:

An implementation MUST encode all MLS application messages, Proposals, and Commits transmitted through a Delivery Service as RFC 9420 `PrivateMessage`s (`encrypt_control_messages = true`), and MUST NOT emit plaintext `PublicMessage` framing for application payloads or commits sent to a Delivery Service. **RCP-012-MUST-003**

### 3.4 Post-Quantum Ciphersuite Agility (RCP-002 §12)

Because the 16-bit MLS ciphersuite identifier is authenticated inside every KeyPackage signature, Welcome GroupInfo, and `GroupContext` transcript hash, a future revision of this specification MAY allocate one or more hybrid post-quantum MLS ciphersuites (e.g., ML-KEM-1024 + X25519 KEM and/or ML-DSA signatures per `draft-ietf-mls-pq-ciphersuites` and RCP-002 §12) without changing the `MlsDeviceCredential` framing, wire message types (`0x19..=0x1D`), or Delivery Service framing. **RCP-012-MAY-001** Because MUST-001 rejects unknown ciphersuites before processing, ciphersuite identifiers are not a downgrade surface.

---

## 4. Leaf Credentials and Verification (RCP-014 §14)

### 4.1 Zero Identifying Registration

An MLS leaf credential MUST identify a device solely by its cryptographic `(PeerId, DeviceId)` and RCP-014 `DeviceCertificate`, and MUST NOT contain any username, email address, phone number, server account handle, or free-text device label (CLAUDE.md Invariant 1; RCP-014 §1). **RCP-012-MUST-004**

### 4.2 Credential Wire Encoding

Every RTCI Chat MLS leaf uses RFC 9420 `BasicCredential` (`credential_type = 0x0001`). Its opaque `identity` byte string is the **deterministic CBOR** (RFC 8949 §4.2.1; keys sorted by bytewise order of encoded key) encoding of `MlsDeviceCredential`:

```
MlsDeviceCredential = CBOR Map (deterministic RFC 8949 §4.2.1 key order):
  {
    "v"         : uint8,     -- 1
    "cert"      : bstr,      -- CBOR-encoded RCP-014 §3.2 DeviceCertificate
    "peer_id"   : bstr(32),  -- SHA-256(cert.ak)
    "device_id" : bstr(32)   -- SHA-256("RCP-014-device-id-v1" || cert.dk)
  }
```

An implementation MUST encode every leaf credential as an RFC 9420 `BasicCredential` whose `identity` bytes are the deterministic CBOR encoding of `MlsDeviceCredential` with `"v" = 1`, `"cert"` holding the device's RCP-014 §3.2 CBOR `DeviceCertificate`, `"peer_id"` holding `SHA-256(cert.ak)`, and `"device_id"` holding `SHA-256("RCP-014-device-id-v1" || cert.dk)`. **RCP-012-MUST-005**

### 4.3 Signature Key Binding

The MLS leaf node's `signature_key` (RFC 9420 §7.2) MUST equal the certified device public key `cert.dk` (32-byte Ed25519 public key), compared in constant time. **RCP-012-MUST-006**

The device's RCP-014 `DeviceKeyPair` (`DK`) signs all MLS leaf nodes, KeyPackages, Proposals, Commits, and application messages directly; the account key (`AK`) never signs MLS messages and need not be present on non-link-capable devices (RCP-014 §3.1, §14).

### 4.4 Mandatory Credential Verification

Before accepting any KeyPackage (when adding a member), any Welcome (when joining a group), or any Add, Update, or Commit (when advancing an epoch), a verifier MUST perform all of the following checks on every leaf node's `SigningIdentity` being introduced, updated, or present in the ratchet tree:

1. The credential MUST be an RFC 9420 `BasicCredential` whose `identity` bytes decode cleanly as `MlsDeviceCredential` with `"v" == 1`, 32-byte `peer_id`, and 32-byte `device_id`.
2. `cert` MUST decode as a valid RCP-014 §3.2 `DeviceCertificate`, rejecting any unknown `alg` or `dk_alg` before cryptographic verification (RCP-002-MUST-064).
3. `SHA-256(cert.ak)` MUST equal `peer_id` in constant time, and `SHA-256("RCP-014-device-id-v1" || cert.dk)` MUST equal `device_id` in constant time.
4. `cert.sig` MUST verify under `cert.ak` over `RCP-014-device-cert-v2 || ...` (RCP-014-MUST-004).
5. The MLS `SigningIdentity.signature_key` MUST equal `cert.dk` in constant time (MUST-006).

Failure of any check MUST reject the KeyPackage, Welcome, Proposal, or Commit without mutating group state. **RCP-012-MUST-007**

### 4.5 Contact Trust Anchor and Device-List Verification

A self-signed `DeviceCertificate` proves that *some* account key `cert.ak` certified `cert.dk`, but does not by itself prove that `cert.ak` is the trusted account key of a contact or that the device has not been unlinked (RCP-014 §3.2, §7).

When a verifier holds a known account key `AK_known` for `peer_id`, an accepted RCP-014 `DeviceList` for `peer_id`, or a set of revoked device IDs, the verifier MUST additionally check:
1. `cert.ak == AK_known` in constant time;
2. `(device_id, cert.dk)` appears on the accepted RCP-014 `DeviceList` for `peer_id` (and is not absent/unlinked); and
3. `device_id` is not in the verifier's revoked device set.

Any leaf failing these trust-anchor, device-list, or revocation checks MUST be rejected before accepting the KeyPackage, Welcome, Add, Update, or Commit. **RCP-012-MUST-008**

### 4.6 Leaf Update Continuity

During an MLS `Update` proposal or Commit path update, a leaf node's successor `SigningIdentity` MUST carry a valid `MlsDeviceCredential` (MUST-007, MUST-008) with the exact same `(peer_id, device_id)` as the previous leaf; a leaf MUST NOT change its owning `PeerId` or `DeviceId` via an in-place Update. **RCP-012-MUST-009**

---

## 5. Group ID, KeyPackages, Multi-Device Membership and Resource Bounds

### 5.1 Group ID Derivation

When creating a new group, the creator draws 32 cryptographically random bytes `entropy` from a CSPRNG and derives:

```
group_id = SHA-256("RCP-012-group-id-v1" || entropy)    (label: 19 ASCII bytes)
```

An implementation MUST derive new group IDs exactly this way and MUST reject any group, Welcome, or wire message whose `group_id` is not exactly 32 bytes. **RCP-012-MUST-010**

### 5.2 KeyPackage Hygiene and Lifetimes

Every KeyPackage generated by a device MUST carry a lifetime extension (`not_before`, `not_after`) bounded to at most `MAX_KEY_PACKAGE_LIFETIME = 2_592_000` seconds (30 days), and MUST be single-use: once a device joins a group using a KeyPackage's Welcome, the device MUST delete that KeyPackage's private init key from local storage so it cannot be reused. A verifier MUST reject any KeyPackage whose lifetime is expired (`now > not_after`), not yet valid (`now < not_before`), or exceeds `MAX_KEY_PACKAGE_LIFETIME`. **RCP-012-MUST-011**

A device SHOULD maintain a pool of fresh KeyPackages (recommended default 16, capped at `MAX_KEY_PACKAGES_PER_DEVICE = 64`) and proactively replenish and rotate them before expiry or depletion. **RCP-012-SHOULD-001**

### 5.3 Multi-Device Account Membership

A RTCI Chat group's logical participants are accounts (`PeerId`s), while MLS leaves are devices (`(PeerId, DeviceId)`):

1. When adding a contact account to a group, an implementation MUST add a leaf for every active device on that contact's accepted RCP-014 `DeviceList` for which a valid KeyPackage is supplied (in a single atomic Commit where possible).
2. When removing a contact account from a group, an implementation MUST remove every leaf in the group's ratchet tree whose `peer_id` equals that account's `PeerId`. **RCP-012-MUST-012**

When a group member learns through RCP-014 §5 that a participant unlinked a device (or linked a new device), it SHOULD promptly propose and commit the corresponding leaf removal (or addition, once a KeyPackage is obtained) so removed devices lose access at the next epoch. **RCP-012-SHOULD-002**

### 5.4 Resource Bounds (RCP-001 §10.6)

To bound memory, CPU, and bandwidth on clients and relays against malicious or malformed inputs, an implementation MUST enforce the following hard limits and MUST reject any operation or wire message that exceeds them without mutating state:

| Limit | Value | Scope |
|-------|-------|-------|
| `MAX_GROUP_MEMBERS` | 256 | Maximum active leaves in a group ratchet tree |
| `MAX_PENDING_PROPOSALS` | 64 | Maximum queued proposals per group |
| `MAX_KEY_PACKAGES_PER_DEVICE` | 64 | Maximum active KeyPackages stored per device |
| `MAX_KEY_PACKAGE_LIFETIME` | 2,592,000 s (30 days) | Maximum KeyPackage validity window |
| `MAX_RETAINED_EPOCH_HASHES` | 64 | Maximum accepted Commit digests retained for fork detection |
| `MAX_MLS_MESSAGE_BYTES` | 65,536 bytes (64 KiB) | Maximum serialized `mls` or `key_package` byte length in wire bodies |

An implementation MUST enforce every bound in this table and reject inputs exceeding them before committing state or unbounded allocations. **RCP-012-MUST-013**

---

## 6. Delivery Service (DS) Commit Sequencing and Fork Refusal

### 6.1 Monotonic Epoch Processing

An MLS group's epoch begins at `0` at creation and increments by `1` on each accepted Commit. When a client receives an incoming Commit for `group_id`:

The client MUST check that the Commit's MLS epoch equals the group's current `local_epoch` (so the Commit advances `local_epoch -> local_epoch + 1`). Any Commit whose epoch is strictly less than `local_epoch` (stale/replayed) or strictly greater than `local_epoch` (missing intermediate epoch) MUST be rejected with a typed epoch error without mutating group state. **RCP-012-MUST-014**

### 6.2 Client-Side Fork Detection and Refusal (`THREAT_MODEL.md §2, §3.2`)

A compromised or equivocating Delivery Service could attempt to split a group by delivering two distinct valid Commits for the same epoch `e` to different subsets of members, or by re-delivering a conflicting Commit for an already-accepted epoch.

For every accepted Commit advancing epoch `e -> e + 1` (whether locally generated and applied or received from the DS), a client MUST record `(e, SHA-256(commit_wire_bytes))` in a bounded per-group history (`MAX_RETAINED_EPOCH_HASHES = 64`). If the client ever receives a Commit for an epoch `e` already in its history whose `SHA-256(commit_wire_bytes)` differs from the recorded digest — or receives a second distinct Commit competing for the same epoch while a pending commit is held — it MUST reject the conflicting Commit with a typed `ForkDetected` error and MUST NOT silently overwrite group state or accept the fork. **RCP-012-MUST-015**

Furthermore, MLS's `confirmation_tag` (RFC 9420 §8.1) authenticates the entire `GroupContext` (including `confirmed_transcript_hash` and `tree_hash`), ensuring two members on divergent branches cannot decrypt each other's messages or agree on exported SFrame keys.

### 6.3 Delivery Service Opacity and Sequencing Contract

A RTCI Chat relay operating as a Delivery Service for a group:
1. MUST treat every `MLS_WELCOME`, `MLS_COMMIT`, `MLS_APP`, `MLS_PROPOSAL`, and `MLS_KEY_PACKAGE` payload as opaque bytes and MUST NEVER receive or require plaintext, signing keys, or group secrets;
2. MUST track the canonical `current_epoch` per `group_id` and accept at most one Commit for each `(group_id, epoch)` via atomic first-writer-wins compare-and-swap advancing `epoch -> epoch + 1`; and
3. MUST reject any competing Commit submitted for an already-committed or mismatched `epoch` with a conflict/stale-epoch error rather than broadcasting both. **RCP-012-MUST-016**

### 6.4 Delivery Service Failover

Because a Delivery Service holds no cryptographic secrets, group security does not depend on any single relay's liveness. If a group's primary Delivery Service becomes unreachable, clients SHOULD support failing over to an alternate relay Delivery Service (configured per group or via the members' home relays), seeding the fallback DS with the group's current epoch and continuing strict monotonic sequencing; clients MUST preserve MUST-014 and MUST-015 across any failover so a malicious relay cannot replay or fork epochs during failover. **RCP-012-SHOULD-003**

---

## 7. Wire Message Types and Framing (RCP-001 §3.4)

### 7.1 Message Type Registry Allocation

This specification allocates five codes in the canonical RCP-001 §3.4 registry (RCP-001 v0.26):

| Code | Name | Description |
|------|------|-------------|
| `0x19` | `MLS_WELCOME` | RFC 9420 Welcome inviting a device into an MLS group |
| `0x1A` | `MLS_COMMIT` | RFC 9420 Commit (`PrivateMessage`) advancing a group epoch |
| `0x1B` | `MLS_APP` | RFC 9420 Application message (`PrivateMessage`) carrying bucket-padded content |
| `0x1C` | `MLS_PROPOSAL` | RFC 9420 Proposal (`PrivateMessage`: Add, Remove, Update) |
| `0x1D` | `MLS_KEY_PACKAGE` | RFC 9420 KeyPackage published by a device |

An implementation MUST use these exact RCP-001 §3.4 message type codes for MLS wire traffic and MUST keep `0x1E–0xFF` unassigned/reserved. **RCP-012-MUST-017**

### 7.2 CBOR Wire Bodies

The payload body of `0x19 MLS_WELCOME`, `0x1A MLS_COMMIT`, `0x1B MLS_APP`, and `0x1C MLS_PROPOSAL` is a deterministic CBOR map:

```
MlsGroupMessageBody = CBOR Map (deterministic RFC 8949 §4.2.1 key order):
  {
    "v"        : uint8,     -- 1
    "mls"      : bstr,      -- RFC 9420 TLS-encoded MLSMessage (<= 65536 bytes)
    "epoch"    : uint64,    -- Group epoch (for Welcome: target epoch; for Commit/App/Proposal: sender epoch)
    "group_id" : bstr(32)   -- 32-byte group_id (§5.1)
  }
```

The payload body of `0x1D MLS_KEY_PACKAGE` is a deterministic CBOR map:

```
MlsKeyPackageBody = CBOR Map (deterministic RFC 8949 §4.2.1 key order):
  {
    "v"           : uint8,  -- 1
    "key_package" : bstr    -- RFC 9420 TLS-encoded MLSMessage(KeyPackage) (<= 65536 bytes)
  }
```

A receiver MUST reject any MLS wire body whose `"v"` is not `1`, whose `"group_id"` is not exactly 32 bytes, or whose `"mls"` / `"key_package"` exceeds `MAX_MLS_MESSAGE_BYTES` (65,536 bytes); after parsing the inner RFC 9420 `MLSMessage`, the receiver MUST verify that the outer `group_id` and `epoch` match the authenticated MLS message fields and reject on any mismatch. **RCP-012-MUST-018**

### 7.3 Welcome Delivery and Ratchet Tree Extension

When adding a new device to a group, the committer MUST include the RFC 9420 `ratchet_tree` extension inside the encrypted `Welcome` (`ratchet_tree_extension = true`) so the joining device receives and verifies the entire group tree without trusting the Delivery Service, and MUST transmit `MLS_WELCOME` (`0x19`) either inside an authenticated 1:1 E2EE session (RCP-002 / RCP-014) or directly addressed to the invitee's verified KeyPackage. **RCP-012-MUST-019**

An implementation MAY additionally support out-of-band ratchet tree export (`export_tree`) for diagnostics or custom transport profiles while keeping `ratchet_tree_extension = true` as the default. **RCP-012-MAY-002**

---

## 8. Mandatory Application Payload Padding (Invariants 3 & 4)

MLS `PrivateMessage` provides optional zero-padding at the MLS layer, but RTCI Chat enforces uniform power-of-four bucket sizes across all message paths (CLAUDE.md Invariant 3; RCP-001 §3.6) and forbids pre-encryption compression (Invariant 4).

### 8.1 Sender Padding

Before passing an application plaintext `P` to MLS `encrypt_application_message`:
1. The sender MUST NOT compress `P` prior to encryption (Invariant 4).
2. The sender MUST frame `P` with RCP-001 §3.6 `BucketPadding`:
   ```
   padded = uint32_be(len(P)) || P || random_bytes
   ```
   such that `len(padded)` equals the smallest size in `BUCKET_SIZES = [256, 1024, 4096, 16384]` that accommodates `4 + len(P)`, using cryptographically secure random bytes for `random_bytes`.
3. If `len(P) > 16380` (`16384 - 4`), the sender MUST reject the message as too large (larger payloads MUST be fragmented above MLS per RCP-001 §3.9). **RCP-012-MUST-020**

### 8.2 Receiver Unpadding and Validation

After MLS decryption verifies and returns the application payload `padded`:
1. The receiver MUST verify that `len(padded)` is an exact member of `BUCKET_SIZES = [256, 1024, 4096, 16384]`; any unpadded or non-bucket-sized MLS application plaintext MUST be rejected.
2. The receiver MUST parse the leading 4-byte big-endian length `len` and reject the message if `4 + len > len(padded)` (RCP-001-MUST-091).
3. The receiver MUST return `padded[4..4 + len]` wrapped in `Zeroizing<Vec<u8>>` and zeroize the intermediate `padded` buffer on drop. **RCP-012-MUST-021**

---

## 9. SFrame Media Key Export (RFC 9605 §5.2 / RCP-013)

Group voice and video calls (RCP-013) encrypt encoded media frames end-to-end with **SFrame (RFC 9605)** using an epoch-synchronized base key exported from the group's MLS key schedule (`rtci-sframe::MLS_EXPORTER_LABEL`):

```
sframe_base_key = MLS-Exporter("SFrame 1.0 Base Key", "", Nk)
```

where:
- `label` is exact ASCII `"SFrame 1.0 Base Key"` (19 bytes: `534672616d6520312e302042617365204b6579`),
- `context` is the empty byte string `""` (0 bytes), and
- `Nk` is the SFrame cipher suite key length in bytes (e.g., `16` for AES-128-GCM / AES-128-CTR-HMAC, `32` for AES-256-GCM / ChaCha20-Poly1305).

An implementation MUST export SFrame base keys using this exact `MLS-Exporter` label and empty context, MUST enforce `16 <= Nk <= 64` (rejecting zero or out-of-range key lengths), and MUST return the exported key in `Zeroizing<Vec<u8>>`. **RCP-012-MUST-022**

Every member of the group in epoch `e` MUST derive the exact same `sframe_base_key` for a given `Nk`, and every epoch transition (`e -> e + 1` via Add, Remove, or Update Commit) MUST produce a fresh, cryptographically independent `sframe_base_key` that a removed member cannot compute. **RCP-012-MUST-023**

---

## 10. Forward Secrecy, Post-Compromise Security and State Persistence

### 10.1 Forward Secrecy

Upon advancing from epoch `e` to epoch `e + 1` (either by applying a local Commit or processing a remote Commit), an implementation MUST immediately discard and zeroize epoch `e`'s symmetric message keys and exporter secrets (zero prior-epoch retention by default). Any application message or Commit from an epoch `< local_epoch` MUST be rejected. **RCP-012-MUST-024**

### 10.2 Post-Compromise Security (PCS)

1. Every Commit that removes one or more members or performs a leaf self-update MUST include an updated commit path (`path_required = true`), refreshing HPKE keypairs along the committer's direct path to the root so that removed members cannot decrypt any application message or derive any SFrame key for epoch `e + 1` or later.
2. A member performing `self_update` MUST rotate its leaf HPKE keypair and direct-path secrets via a Commit so that a prior compromise of that device's MLS state heals once the Commit is applied by the group. **RCP-012-MUST-025**

In active groups, clients SHOULD periodically perform a `self_update` Commit (recommended: every 7 days or every 1,000 sent messages, whichever comes first) to maintain continuous post-compromise security. **RCP-012-SHOULD-004**

### 10.3 Encrypted State Persistence Format

To support encrypted at-rest persistence (e.g., `rtci-chat-store` SQLCipher or web IndexedDB), `MlsGroup` state serialization MUST emit a versioned CBOR blob (`v = 1`) wrapped in `Zeroizing<Vec<u8>>` containing the encoded MLS group snapshot together with the group's accepted epoch commit-digest history (§6.2), and deserialization MUST reject malformed or unknown-version blobs without panicking. **RCP-012-MUST-026**

---

## 11. Security and Privacy Considerations

- **Untrusted Delivery Service (`R-ADV`, `THREAT_MODEL.md §3.2`).** Because all Proposals, Commits, and Application messages are `PrivateMessage`s (MUST-003) and application payloads are bucket-padded (MUST-020), a compromised relay DS sees only `group_id`, `epoch`, ciphertext size buckets, and delivery timing. It cannot read messages, forge members (blocked by RCP-014 `DeviceCertificate` verification, MUST-007/008), add itself, or fork the group silently (blocked by MUST-014/015 and MLS confirmation tags).
- **Malicious Group Member (`THREAT_MODEL.md §3.3`).** A legitimate member can read messages while in the group, but cannot forge messages attributed to another device's leaf (Ed25519 leaf signatures bound to `cert.dk`), cannot retain read access after removal (MUST-025), and cannot decrypt messages from prior epochs if compromised later (MUST-024).
- **Stolen / Unlinked Device (`D-ADV`, `THREAT_MODEL.md §3.4`).** Once a link-capable device unlinks a stolen device in RCP-014 §7, group members remove that device's leaf (SHOULD-002), and MUST-008 prevents the unlinked device from rejoining using its old `DeviceCertificate`.
- **Deniability.** As noted in `THREAT_MODEL.md §4`, MLS signs group messages with the sender's leaf signing key (`DK`), so MLS group messages are non-deniable to other group members.
- **Post-quantum posture.** Ciphersuite `0x0003` is classical (X25519 + Ed25519 + ChaCha20-Poly1305); post-quantum MLS ciphersuites plug in via §3.4 (MAY-001) once standardized without wire format breakage (`THREAT_MODEL.md §8`).

---

## 12. Parameters

| Parameter | Value | Reference |
|-----------|-------|-----------|
| MLS Protocol Version | `mls10` (`0x0001`) | §3.1 |
| MTI Ciphersuite | `0x0003` (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) | §3.1 |
| Group ID label | `"RCP-012-group-id-v1"` (19 ASCII bytes) | §5.1 |
| Group ID length | 32 bytes | §5.1 |
| SFrame Exporter label | `"SFrame 1.0 Base Key"` (19 ASCII bytes) | §9 |
| SFrame Exporter context | `""` (empty) | §9 |
| SFrame `Nk` range | `16..=64` bytes | §9 |
| Application padding buckets | `[256, 1024, 4096, 16384]` bytes | §8.1 |
| `MAX_GROUP_MEMBERS` | 256 leaves | §5.4 |
| `MAX_PENDING_PROPOSALS` | 64 | §5.4 |
| `MAX_KEY_PACKAGES_PER_DEVICE` | 64 (default pool: 16) | §5.2, §5.4 |
| `MAX_KEY_PACKAGE_LIFETIME` | 2,592,000 s (30 days) | §5.2, §5.4 |
| `MAX_RETAINED_EPOCH_HASHES` | 64 | §5.4, §6.2 |
| `MAX_MLS_MESSAGE_BYTES` | 65,536 bytes (64 KiB) | §5.4, §7.2 |
| Wire `MessageType` codes | `0x19..=0x1D` | §7.1 |

---

## 13. Cross-Protocol References

| Spec | Relation |
|------|----------|
| RCP-001 (Wire Protocol) | Allocates `0x19..=0x1D` in §3.4 (v0.26); reuses §3.6 `BucketPadding` and §10.6 resource-bounds principles. |
| RCP-002 (Handshake) | §12 algorithm-identifier / no-downgrade principle (`RCP-002-MUST-064`) governs ciphersuite rejection and future PQ MLS ciphersuites. |
| RCP-009 (Group Communication) | Superseded by RCP-012 in M2. |
| RCP-013 (SFU Group Calls, future) | Consumes `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)` per §9 and `rtci-sframe`. |
| RCP-014 (Multi-Device Accounts) | Provides `AK`, `PeerId`, `DK`, `DeviceId`, `DeviceCertificate` (§3.2), and `DeviceList` (§3.3) used in §4 and §5.3 (RCP-014 §14). |
| `THREAT_MODEL.md` | §2 (MLS membership integrity, SFrame keying), §3.2 (`R-ADV` commit sequencing & fork refusal), §3.3 (`Malicious group member`), §3.4 (`D-ADV`), §8 (post-quantum posture). |

---

## 14. Test Vectors

`specs/vectors/RCP-012/` contains deterministic JSON test vectors validated by `cargo xtask vectors --validate` and verified by `crates/rtci-chat-conformance`:

| File | Clauses | Contents |
|------|---------|----------|
| `group_id_derivation.json` | `RCP-012-MUST-010` | Domain-separated `SHA-256("RCP-012-group-id-v1" \|\| entropy)` for fixed 32-byte entropy inputs |
| `device_credential.json` | `RCP-012-MUST-004`, `RCP-012-MUST-005`, `RCP-012-MUST-006`, `RCP-012-MUST-007` | Deterministic CBOR `MlsDeviceCredential` wrapping RCP-014's `device_1` certificate (`0x01*32` AK, `0x02*32` DK) |
| `wire_messages.json` | `RCP-012-MUST-017`, `RCP-012-MUST-018` | RCP-001 §3.4 message type codes `0x19..=0x1D` and canonical CBOR encodings for `MlsGroupMessageBody` and `MlsKeyPackageBody` |
| `sframe_exporter_params.json` | `RCP-012-MUST-022`, `RCP-012-MUST-023` | RFC 9605 §5.2 exporter label/context and RFC 9420 §8.5 `MLS-Exporter` KAT for ciphersuite `0x0003` (`exporter_secret = 0x42*32`, `Nk = 16` and `32`) |
