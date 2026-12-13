# RCP-016: Sealed Sender Envelopes & Hardened Store-and-Forward Mailbox

### Status: DRAFT
### Version: 0.1
### Date: 2026-12-12

---

## Changelog

**v0.1 (2026-12-12) — Initial draft**

- Defines RTCI Chat's hybrid post-quantum Sealed Sender outer envelope (`v = 1`): ephemeral `X25519` + `ML-KEM-1024` (`kem_id = 0x02`) KEM to a recipient's published `DeliveryKeyPair` / `DeliveryKeyBundle`, `HKDF-SHA256` with domain separation `"rtci-chat-sealed-sender-v1"` deriving a one-time `ChaCha20-Poly1305` key and nonce, encrypting a bucket-padded inner `SealedPayload { sender_cert, inner_envelope_bytes }`.
- Eliminates cleartext sender and message-type metadata on relay-profile and federated store-and-forward paths: only `version`, `kem_id`, `delivery_key_id`, `mailbox_target`, `ephemeral_x25519_pub`, `ml_kem_ciphertext`, and `ciphertext` appear on the wire — zero `source_hint`, zero `sender_peer_id`, zero `sender_device_id`, zero `msg_type`, and zero unpadded payload length.
- Specifies decentralized, account-signed `SenderCertificate` (zero central CA, zero phone numbers/usernames/emails per Invariant 1), optionally carrying an RCP-014 §3.2 `DeviceCertificate`, with mandatory `<= 7d` validity bounds and recipient-side verification against trusted contacts and RCP-014 `DeviceList`s.
- Specifies blinded mailbox routing (`HMAC-SHA256(mailbox_key, "RCP-016-mailbox-id-v1" || dest_peer_id)`) and sender-anonymous spam gating via per-mailbox `DeliveryAuthToken` verifier digests (`SHA-256` commitments checked in constant time).
- Specifies the hardened store-and-forward mailbox (`SealedMailboxStore`): opaque-only storage, outer framing validation, per-mailbox `DeliveryAuthToken` enforcement, bounded per-mailbox and global quotas, TTL expiry, zero-on-pop / zero-on-expire memory hygiene, and optional ChaCha20-Poly1305 encrypted-at-rest atomic persistence across relay restarts.
- Clauses `RCP-016-MUST-001` through `RCP-016-MUST-022`, `RCP-016-SHOULD-001` through `RCP-016-SHOULD-004`, `RCP-016-MAY-001` through `RCP-016-MAY-002`. Test vectors in `specs/vectors/RCP-016/`.

---

## Implementation Note

Implemented at the cryptographic layer by `rtci-chat-crypto::sealed_sender` (pure Rust, WASM-compatible, zero C dependencies, zeroized secrets) and at the relay storage layer by `rtci-chat-relay-server::storage::SealedMailboxStore` (in-memory and optional ChaCha20-Poly1305 encrypted-at-rest persistent mode). Relay HTTP/WebSocket submission endpoints and client-side automatic sealed delivery (`rtci-chat-app`, `rtci-chat-wasm`) follow in subsequent M2 slices.

---

## 1. Overview

In RTCI Chat's default signaling-only relay profile (`THREAT_MODEL.md §5`), no envelopes transit the relay. In the opt-in relay profile (`SIGNALING_ONLY=0`, store-and-forward and federation), however, cleartext outer envelope headers expose `sender_peer_id` / `source_hint`, `msg_type`, timestamp, and routing fields to the relay (`R-ADV`, `THREAT_MODEL.md §3.2, §5`).

This specification defines **Sealed Sender Envelopes** and a **Hardened Store-and-Forward Mailbox** to minimize metadata exposed to untrusted relays while preserving post-quantum harvest-now-decrypt-later resistance (`THREAT_MODEL.md §8`) and RTCI Chat's zero-registration architecture:

- **Hybrid post-quantum outer confidentiality.** Every `SealedEnvelope` (`v = 1`) combines an ephemeral `X25519` Diffie-Hellman exchange with an `ML-KEM-1024` (FIPS 203, `kem_id = 0x02`) key encapsulation to the recipient's published `DeliveryPublicKey`, deriving a one-time `ChaCha20-Poly1305` key and nonce via `HKDF-SHA256` (`info = "rtci-chat-sealed-sender-v1"`). An adversary recording relay traffic today cannot uncover sender identity, inner message type, or inner envelope headers even with a future quantum computer capable of breaking Curve25519.
- **Zero central CA and zero identifying registration (Invariant 1).** Unlike centralized sealed-sender systems that rely on a phone-number-bound server CA, RTCI Chat uses an account-signed, short-lived (`<= 7d`) `SenderCertificate` signed by the sender's Ed25519 Account Key (`AK`, where `PeerId = SHA-256(AK_pub)`), optionally bundling the device's RCP-014 §3.2 `DeviceCertificate`. Recipients verify the certificate *after* decrypting the outer envelope against contacts they already trust.
- **Mandatory bucket padding & no pre-encryption compression (Invariants 3 & 4).** Every inner `SealedPayload` is padded inside the outer ChaCha20-Poly1305 AEAD to standard bucket boundaries (`[256, 1024, 4096, 16384]` bytes) using CSPRNG bytes, with no compression before encryption. Relays cannot distinguish short text messages, control frames, receipts, or handshakes by byte length.
- **Sender-anonymous spam defense & hardened mailbox.** Recipients may publish an opaque `DeliveryAuthToken` to trusted contacts and register only its `SHA-256` verifier digest on the relay. The relay enforces token authentication, outer framing checks, per-mailbox/global quotas, TTL expiry, zero-on-pop/expire memory hygiene, and optional encrypted-at-rest durable storage without ever learning who sent a message.

---

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **Account Key (`AK`) / `PeerId`**: The long-lived Ed25519 account signing key and `PeerId = SHA-256(AK_pub)` (RCP-014 §3.1).
- **Device Key (`DK`) / `DeviceId`**: A per-device Ed25519 signing key and `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)` (RCP-014 §3.1), certified by `AK` in an RCP-014 §3.2 `DeviceCertificate`.
- **`DeliveryKeyPair` / `DeliveryPublicKey`**: A recipient's hybrid `(X25519, ML-KEM-1024)` keypair identified by `delivery_key_id: u32` used exclusively to receive sealed outer envelopes.
- **`DeliveryKeyBundle`**: A `DeliveryPublicKey` signed by the recipient's `AK` with an expiry timestamp `not_after_ms`.
- **`SenderCertificate`**: A short-lived (`<= 7d`), account-signed statement binding `(sender_peer_id, sender_device_id, sender_ak_pub, sender_dk_pub, delivery_key_id, not_before_ms, not_after_ms)` carried *inside* the encrypted outer AEAD.
- **`SealedPayload`**: The plaintext structure (`SenderCertificate` + `inner_envelope_bytes`) serialized and bucket-padded inside the outer AEAD.
- **`SealedEnvelope`**: The wire-format hybrid-PQ outer envelope delivered through a relay mailbox.
- **`mailbox_target`**: The 32-byte mailbox routing identifier visible to the relay — either raw `dest_peer_id` or a blinded mailbox routing token `HMAC-SHA256(mailbox_key, "RCP-016-mailbox-id-v1" || dest_peer_id)`.
- **`DeliveryAuthToken`**: A 32-byte opaque bearer token derived per `(delivery_auth_key, mailbox_target, token_epoch)` enabling sender-anonymous spam gating at the relay via a registered `SHA-256` verifier commitment.

---

## 3. Cryptographic Profile and Invariants

### 3.1 Pure-Rust E2EE, WASM Compatibility and Secret Zeroization

All cryptographic operations of this specification (`DeliveryKeyPair`, `DeliveryKeyBundle`, `SenderCertificate`, `SealedEnvelope`, blinded mailbox routing, and `DeliveryAuthToken`) MUST be implemented in pure Rust inside `rtci-chat-crypto` with zero C dependencies and full `wasm32-unknown-unknown` compatibility (CLAUDE.md Invariant 6). Every type or buffer holding secret key material — including `DeliveryKeyPair` private keys, ephemeral X25519 secrets, ML-KEM decapsulation seeds and shared secrets, HKDF input/output key material, derived AEAD keys and nonces, `DeliveryAuthKey`, intermediate padded plaintexts, and decrypted `UnsealedMessage` buffers — MUST implement `Zeroize` / `ZeroizeOnDrop` or be wrapped in `Zeroizing` and MUST NOT be logged in plaintext (CLAUDE.md Invariant 2). **RCP-016-MUST-001**

### 3.2 Protocol Version and Algorithm Agility (RCP-002 §12)

This version pins the following algorithm identifiers:

| Field | Value | Meaning |
|-------|-------|---------|
| `version` | `0x01` | RCP-016 sealed sender format version 1 |
| `kem_id` | `0x02` | `ML-KEM-1024` (FIPS 203; matches RCP-002 §11.2, `0x01` ML-KEM-768 is retired and refused) |
| `sig_alg` | `0x01` | `Ed25519` (RFC 8032; matches RCP-002 §12) |
| AEAD | ChaCha20-Poly1305 | Constant-time 256-bit key, 96-bit nonce, 128-bit tag (Invariant 5) |
| KDF / MAC / Hash | HKDF-SHA256 / HMAC-SHA256 / SHA-256 | RFC 5869 / RFC 2104 / FIPS 180-4 |

An implementation MUST verify `version == 0x01`, `kem_id == 0x02`, and `sig_alg == 0x01` before performing any cryptographic operation on a `DeliveryPublicKey`, `DeliveryKeyBundle`, `SenderCertificate`, or `SealedEnvelope`, and MUST reject any unknown or retired identifier (including `kem_id = 0x01`) per RCP-002-MUST-064. **RCP-016-MUST-002**

A future revision of this specification MAY allocate new `version`, `kem_id`, or `sig_alg` values (for example, ML-DSA signatures for `SenderCertificate` and `DeliveryKeyBundle` per `THREAT_MODEL.md §8`) without altering the v1 wire framing, because all version and algorithm bytes are bound into associated data and signature inputs. **RCP-016-MAY-001**

---

## 4. Delivery Keys (`DeliveryKeyPair`, `DeliveryPublicKey`, `DeliveryKeyBundle`)

### 4.1 Key Composition and Deterministic Encoding

A recipient's `DeliveryKeyPair` holds:
- `delivery_key_id: u32` — caller-assigned rotation identifier;
- `x25519_secret: StaticSecret` (32 bytes, zeroized on drop) with public key `x25519_pub: [u8; 32]`;
- `ml_kem_dk: MlKemDecapsulationKey` (64-byte FIPS 203 seed `d || z`, zeroized on drop) with encapsulation key `ml_kem_ek: MlKemEncapsulationKey` (1,568 bytes).

The canonical binary encoding of `DeliveryPublicKey` is exactly **1,605 bytes**:

```
DeliveryPublicKey (1605 bytes):
  delivery_key_id : u32 BE     (4 bytes)
  kem_id          : u8 = 0x02  (1 byte)
  x25519_pub      : [u8; 32]   (32 bytes)
  ml_kem_ek       : [u8; 1568] (1568 bytes)
```

A `DeliveryKeyPair` MUST pair an X25519 keypair with an ML-KEM-1024 (`kem_id = 0x02`) keypair, MUST zeroize all secret material on drop, and its `DeliveryPublicKey` MUST serialize deterministically to the exact 1,605-byte format above (rejecting any slice of another length or unknown `kem_id`). **RCP-016-MUST-003**

### 4.2 Public-Key Validation and Authenticated `DeliveryKeyBundle`

To bind a `DeliveryPublicKey` to a recipient's account identity, a recipient can sign a `DeliveryKeyBundle`:

```
delivery_key_bundle_signing_input (1669 bytes):
  label           : "RCP-016-delivery-key-v1"  (23 ASCII bytes)
  sig_alg         : u8 = 0x01                  (1 byte)
  peer_id         : SHA-256(ak_pub)            (32 bytes)
  delivery_key_id : u32 BE                     (4 bytes)
  kem_id          : u8 = 0x02                  (1 byte)
  x25519_pub      : [u8; 32]                   (32 bytes)
  ml_kem_ek       : [u8; 1568]                 (1568 bytes)
  not_after_ms    : u64 BE                     (8 bytes)
```

(`ak_pub` is verified against `peer_id = SHA-256(ak_pub)` and serves as the Ed25519 verifying key.)

Before encapsulating or sealing to a `DeliveryPublicKey`, a sender MUST run the FIPS 203 §7.2 encapsulation key check (type check and modulus check) on `ml_kem_ek` and MUST verify that the ephemeral X25519 shared secret is contributory (`was_contributory()`), rejecting low-order points before any KDF invocation. When validating a `DeliveryKeyBundle`, a sender MUST verify `sig_alg == 0x01`, `kem_id == 0x02`, `SHA-256(ak_pub) == expected_peer_id` in constant time, `now_ms <= not_after_ms`, `ml_kem_ek.check()`, and the Ed25519 signature over `delivery_key_bundle_signing_input`. **RCP-016-MUST-004**

Recipients SHOULD rotate their `DeliveryKeyPair` periodically (recommended: every 7 days, retaining the previous generation for a 7-day grace window to drain in-flight mailbox messages before zeroizing and discarding the old keypair) to limit retroactive exposure of stored sealed envelopes if a device is later compromised. **RCP-016-SHOULD-001**

---

## 5. Decentralized `SenderCertificate` (Zero Central CA)

### 5.1 Structure and Invariant 1 Compliance

`SenderCertificate` proves to the recipient *inside* the encrypted outer envelope which account and device authored the message, without requiring any central certificate authority or external identifier:

```
SenderCertificate:
  version          : u8 = 0x01
  sig_alg          : u8 = 0x01 (Ed25519)
  sender_peer_id   : [u8; 32]  -- SHA-256(sender_ak_pub)
  sender_device_id : [u8; 32]  -- SHA-256("RCP-014-device-id-v1" || sender_dk_pub)
  sender_ak_pub    : [u8; 32]  -- Sender's Ed25519 Account Key public key
  sender_dk_pub    : [u8; 32]  -- Sender's Ed25519 Device Key public key
  delivery_key_id  : u32       -- Bound delivery/cert key generation ID
  not_before_ms    : u64       -- Validity start (Unix epoch milliseconds)
  not_after_ms     : u64       -- Validity end (Unix epoch milliseconds)
  ak_signature     : [u8; 64]  -- Ed25519 signature by sender_ak_pub
  device_cert      : Option<DeviceCertificate> -- Optional RCP-014 §3.2 binding
```

Canonical binary encoding inside `SealedPayload`:
- Fixed core (214 bytes): `version (1) || sig_alg (1) || sender_peer_id (32) || sender_device_id (32) || sender_ak_pub (32) || sender_dk_pub (32) || delivery_key_id (u32 BE, 4) || not_before_ms (u64 BE, 8) || not_after_ms (u64 BE, 8) || ak_signature (64)`.
- Optional device certificate trailer: `0x00` (1 byte, absent) OR `0x01 || alg (1) || ak (32) || dk_alg (1) || dk (32) || created (u64 BE, 8) || sig (64)` (139 bytes total when present).

A `SenderCertificate` MUST carry only cryptographic account/device identifiers and validity timestamps; it MUST NOT carry any phone number, email address, username, server-issued handle, or central CA signature (CLAUDE.md Invariant 1). **RCP-016-MUST-005**

### 5.2 Short-Lived Validity Window

To bound the replay window of a captured `SenderCertificate`:

`MAX_SENDER_CERT_LIFETIME_MS = 604_800_000` (7 days = `7 * 86_400 * 1_000` milliseconds).

Both `SenderCertificate::sign` and `SenderCertificate::verify` MUST enforce `not_before_ms <= not_after_ms` and `not_after_ms - not_before_ms <= MAX_SENDER_CERT_LIFETIME_MS`; any certificate with inverted timestamps or a lifetime exceeding 7 days MUST be rejected. **RCP-016-MUST-006**

### 5.3 Signing Input and Cryptographic Verification

The exact 172-byte signing input covered by `ak_signature` is:

```
sender_cert_signing_input (172 bytes):
  label            : "RCP-016-sender-cert-v1"  (22 ASCII bytes)
  version          : u8                        (1 byte)
  sig_alg          : u8                        (1 byte)
  sender_peer_id   : [u8; 32]                  (32 bytes)
  sender_device_id : [u8; 32]                  (32 bytes)
  sender_ak_pub    : [u8; 32]                  (32 bytes)
  sender_dk_pub    : [u8; 32]                  (32 bytes)
  delivery_key_id  : u32 BE                    (4 bytes)
  not_before_ms    : u64 BE                    (8 bytes)
  not_after_ms     : u64 BE                    (8 bytes)
```

`SenderCertificate::verify(now_ms)` MUST check ALL of the following before accepting the certificate:
1. `version == 0x01` and `sig_alg == 0x01` (MUST-002);
2. `not_before_ms <= not_after_ms` and `not_after_ms - not_before_ms <= 604_800_000` (MUST-006);
3. `not_before_ms <= now_ms && now_ms <= not_after_ms` (wall-clock freshness);
4. `SHA-256(sender_ak_pub) == sender_peer_id` in constant time (`subtle::ConstantTimeEq`);
5. `SHA-256("RCP-014-device-id-v1" || sender_dk_pub) == sender_device_id` in constant time;
6. `ak_signature` verifies under `sender_ak_pub` over `sender_cert_signing_input`;
7. If `device_cert` is `Some(dc)`, `dc.verify_under_account_key(&sender_ak_pub)` succeeds (RCP-014-MUST-004) AND `dc.dk == sender_dk_pub` in constant time.

Failure of any check MUST reject the certificate. **RCP-016-MUST-007**

### 5.4 Recipient Contact & Device-List Binding

A self-consistent `SenderCertificate` proves only that *some* account key signed it; it does not prove that the sender is a trusted contact or that the device has not been unlinked.

When unsealing a `SealedEnvelope`, the recipient MUST verify `SenderCertificate` against its trusted contact policy (e.g., `expected_peer_id` or a contact trust anchor mapping `PeerId -> allowed DeviceIds`, rejecting unrecognized or revoked senders/devices) in addition to MUST-007, and MUST reject expired, not-yet-valid, forged, or mismatched sender certificates without returning plaintext to the application layer. **RCP-016-MUST-008**

---

## 6. Hybrid Post-Quantum Sealed Outer Envelope (`v = 1`)

### 6.1 Wire Structure and Cleartext Metadata Minimization

A `SealedEnvelope` has the following canonical wire encoding:

```
SealedEnvelope wire format:
  -- Cleartext Header (1638 bytes, authenticated as AAD) --
  version              : u8 = 0x01            (1 byte)
  kem_id               : u8 = 0x02            (1 byte)
  delivery_key_id      : u32 BE               (4 bytes)
  mailbox_target       : [u8; 32]             (32 bytes: dest_peer_id or blinded_mailbox_id)
  ephemeral_x25519_pub : [u8; 32]             (32 bytes)
  ml_kem_ciphertext    : [u8; 1568]           (1568 bytes)

  -- Ciphertext Framing --
  ciphertext_len       : u32 BE               (4 bytes: bucket_size + 16)
  ciphertext           : [u8; ciphertext_len] (ChaCha20-Poly1305 ciphertext || 16-byte tag)
```

Total wire length is `1642 + bucket_size + 16 = 1658 + bucket_size` bytes:

| Inner Bucket Size | Ciphertext Length (incl. 16B tag) | Total `SealedEnvelope` Wire Length |
|-------------------|-----------------------------------|------------------------------------|
| 256 bytes | 272 bytes | 1,914 bytes |
| 1,024 bytes | 1,040 bytes | 2,682 bytes |
| 4,096 bytes | 4,112 bytes | 5,754 bytes |
| 16,384 bytes | 16,400 bytes | 18,042 bytes |

### 6.2 Hybrid KEM and HKDF-SHA256 Key Schedule

To seal a `SealedPayload` for recipient `DeliveryPublicKey` (`recipient_x25519_pub`, `recipient_ml_kem_ek`, `delivery_key_id`) addressed to `mailbox_target`:

1. Validate `recipient.kem_id == 0x02` and `recipient.ml_kem_ek.check()` (MUST-002, MUST-004).
2. Generate a fresh ephemeral X25519 secret `eph_sk` from the OS CSPRNG, compute `ephemeral_x25519_pub = X25519_pub(eph_sk)` and `dh_ss = X25519(eph_sk, recipient_x25519_pub)`. Reject if `!dh_ss.was_contributory()` (MUST-004).
3. Run `(ml_kem_ciphertext, kem_ss) = recipient.ml_kem_ek.encapsulate()` (FIPS 203 Algorithm 20).
4. Compute the 32-byte domain-separated transcript salt:
   ```
   salt = SHA-256(
       "rtci-chat-sealed-sender-salt-v1"      (31 ASCII bytes)
       || version                             (1 byte = 0x01)
       || kem_id                              (1 byte = 0x02)
       || delivery_key_id                     (u32 BE, 4 bytes)
       || mailbox_target                      (32 bytes)
       || recipient_x25519_pub                (32 bytes)
       || ephemeral_x25519_pub                (32 bytes)
       || SHA-256(recipient_ml_kem_ek)        (32 bytes)
       || SHA-256(ml_kem_ciphertext)          (32 bytes)
   )
   ```
5. Concatenate `ikm = dh_ss (32 bytes) || kem_ss (32 bytes)` (64 bytes, zeroized immediately after HKDF).
6. Run `HKDF-SHA256(salt = salt, ikm = ikm, info = "rtci-chat-sealed-sender-v1", L = 44)`:
   - `aead_key   = okm[0..32]`  (32-byte ChaCha20-Poly1305 key)
   - `aead_nonce = okm[32..44]` (12-byte one-time ChaCha20-Poly1305 nonce)
7. Zeroize `eph_sk`, `dh_ss`, `kem_ss`, `ikm`, and `okm` as soon as the AEAD cipher is constructed.

An implementation MUST derive the outer one-time ChaCha20-Poly1305 key and nonce using this exact hybrid X25519 + ML-KEM-1024 + HKDF-SHA256 (`info = "rtci-chat-sealed-sender-v1"`) construction. **RCP-016-MUST-009**

### 6.3 Associated Data (AAD) and Integrity

The outer AEAD authenticates the entire cleartext header:

```
AAD (1659 bytes) = "RCP-016-sealed-aad-v1" (21 ASCII bytes) || header_bytes (1638 bytes)
```

where `header_bytes` is the exact serialized `version || kem_id || delivery_key_id || mailbox_target || ephemeral_x25519_pub || ml_kem_ciphertext`.

Every `SealedEnvelope` MUST authenticate this exact `AAD` under ChaCha20-Poly1305; any single-bit modification to any header field, the ML-KEM ciphertext, or the AEAD ciphertext/tag MUST cause `unseal` to fail with `CryptoError::DecryptionFailed` (or header validation error). **RCP-016-MUST-010**

A serialized `SealedEnvelope` MUST NOT expose any `source_hint`, `sender_peer_id`, `sender_device_id`, `msg_type`, timestamp, or unpadded inner payload length in cleartext anywhere outside the AEAD ciphertext. **RCP-016-MUST-011**

### 6.4 Inner `SealedPayload` and Mandatory Bucket Padding (Invariants 3 & 4)

The inner `SealedPayload` binary encoding is:

```
SealedPayload:
  payload_version    : u8 = 0x01
  sender_cert_bytes  : encoded SenderCertificate (215 bytes without device_cert; 353 bytes with device_cert)
  inner_envelope_len : u32 BE (4 bytes)
  inner_envelope     : [u8; inner_envelope_len]
```

Before outer encryption:
1. The sender MUST NOT compress `SealedPayload` or `inner_envelope` prior to encryption (CLAUDE.md Invariant 4).
2. The sender MUST frame `serialized = encode(SealedPayload)` with RCP-001 §3.6 bucket padding:
   ```
   padded = uint32_be(len(serialized)) || serialized || csprng_random_bytes
   ```
   where `len(padded)` is the smallest value in `SEALED_BUCKET_SIZES = [256, 1024, 4096, 16384]` such that `len(padded) >= 4 + len(serialized)`.
3. If `4 + len(serialized) > 16384` (i.e., `len(serialized) > 16380`), `seal` MUST fail rather than emitting an unpadded or oversized envelope (larger payloads are fragmented above the sealed layer per RCP-001 §3.9).

On `unseal`, after outer AEAD decryption succeeds:
1. The receiver MUST verify `len(padded)` is an exact element of `[256, 1024, 4096, 16384]`; any non-bucket-sized inner buffer MUST be rejected.
2. The receiver MUST parse the 4-byte big-endian length prefix `L` and reject if `4 + L > len(padded)` (RCP-001-MUST-091), and MUST verify that `SealedPayload` decoding consumes all `L` bytes exactly (no trailing unparsed bytes). **RCP-016-MUST-012**

### 6.5 Decapsulation, Implicit Rejection, and Zeroization

On `unseal(envelope, delivery_keypair, now_ms, policy)`:
1. Verify `envelope.version == 0x01`, `envelope.kem_id == 0x02` (MUST-002), and `envelope.delivery_key_id == delivery_keypair.delivery_key_id` (mismatch fails cleanly).
2. Compute `dh_ss = X25519(delivery_keypair.x25519_secret, envelope.ephemeral_x25519_pub)` (rejecting non-contributory points, MUST-004).
3. Compute `kem_ss = delivery_keypair.ml_kem_dk.decapsulate(&envelope.ml_kem_ciphertext)`. Per FIPS 203 Algorithm 18, decapsulation with a wrong key or modified ciphertext produces an unrelated pseudorandom shared secret via implicit rejection; the subsequent HKDF + ChaCha20-Poly1305 decryption fails cleanly with `CryptoError::DecryptionFailed` without leaking plaintext or distinguishing failure causes. **RCP-016-MUST-013**
4. Decrypt outer ciphertext into a `Zeroizing<Vec<u8>>` buffer, validate bucket padding (MUST-012), parse `SealedPayload`, verify `SenderCertificate` (MUST-007, MUST-008), and return `Zeroizing<UnsealedMessage>` while zeroizing all intermediate secrets and padded plaintext on every success and error path. **RCP-016-MUST-014**

---

## 7. Blinded Mailbox Routing and `DeliveryAuthToken`

### 7.1 Blinded Mailbox Routing Token

A recipient MAY route sealed envelopes to its raw `dest_peer_id` or to a blinded 32-byte mailbox routing identifier derived from a shared 32-byte `mailbox_key`:

```
blinded_mailbox_id = HMAC-SHA256(
    key = mailbox_key (32 bytes),
    msg = "RCP-016-mailbox-id-v1" (21 ASCII bytes) || dest_peer_id (32 bytes)
)
```

An implementation MUST derive `blinded_mailbox_id` using this exact HMAC-SHA256 formula and 21-byte domain label. **RCP-016-MUST-015**

### 7.2 Sender-Anonymous Spam Gating (`DeliveryAuthToken`)

Because `SealedEnvelope` hides the sender's identity from the relay, an adversary who learns a recipient's `mailbox_target` could attempt to flood that mailbox. To stop anonymous flooding without revealing the sender to the relay:

1. The recipient generates a random 32-byte `DeliveryAuthKey` (zeroized on drop).
2. For a given `mailbox_target` (32 bytes) and monotonic `token_epoch: u64`, the recipient derives a 32-byte `DeliveryAuthToken`:
   ```
   token = HMAC-SHA256(
       key = delivery_auth_key (32 bytes),
       msg = "RCP-016-delivery-token-v1" (25 ASCII bytes)
             || mailbox_target (32 bytes)
             || token_epoch (u64 BE, 8 bytes)
   )
   ```
   and distributes `token` to trusted contacts inside their existing E2EE session (or pairing bundle).
3. The recipient registers ONLY the 32-byte verifier commitment on the relay for `mailbox_target`:
   ```
   token_verifier = SHA-256("RCP-016-delivery-verifier-v1" (28 ASCII bytes) || token (32 bytes))
   ```
4. When a sender submits a `SealedEnvelope` to `mailbox_target`, the sender presents `token`. The relay computes `SHA-256("RCP-016-delivery-verifier-v1" || presented_token)` and checks equality against the mailbox's registered verifier digests in **constant time** (`subtle::ConstantTimeEq`).

An implementation MUST compute `DeliveryAuthToken` and its `token_verifier` using these exact domain-separated formulas and MUST verify presented tokens in constant time. **RCP-016-MUST-016**

Recipients SHOULD rotate `token_epoch` periodically (or immediately if spam reaches a mailbox), registering at most `MAX_DELIVERY_AUTH_VERIFIERS = 4` active verifier digests per mailbox during rotation overlap so in-flight senders are not disrupted. **RCP-016-SHOULD-002**

A recipient MAY leave a mailbox open (zero registered `DeliveryAuthToken` verifiers) for initial pairing/discovery mailboxes, relying on per-mailbox quotas and relay rate limits. **RCP-016-MAY-002**

---

## 8. Hardened Store-and-Forward Mailbox (`rtci-chat-relay-server`)

### 8.1 Opaque Storage and Zero Sender Metadata

A hardened relay store-and-forward mailbox (`SealedMailboxStore`) holds queued sealed envelopes solely as `(mailbox_target: [u8; 32], envelope_bytes: Vec<u8>, stored_at_ms: u64, expires_at_ms: u64)` plus optional `auth_verifiers: Vec<[u8; 32]>`.

The relay mailbox MUST NOT require, store, index, or log `source_hint`, `sender_peer_id`, `sender_device_id`, sender IP, or inner `msg_type` for any sealed submission. **RCP-016-MUST-017**

### 8.2 Outer Framing Validation on Submit

Before admitting a sealed submission to `mailbox_target`, the relay MUST validate the outer cleartext wire framing without inspecting any encrypted payload:
1. Total length is within `[1914, 18042]` bytes (or `<= MAX_SEALED_ENVELOPE_BYTES = 18_432`);
2. `version == 0x01` and `kem_id == 0x02`;
3. The header's `mailbox_target` equals the submitted target `mailbox_target` in constant time;
4. `ciphertext_len` equals `envelope_bytes.len() - 1642` AND `ciphertext_len - 16` is an exact member of `SEALED_BUCKET_SIZES = [256, 1024, 4096, 16384]`.

Any submission failing these checks MUST be rejected (`InvalidEnvelope` / `TooLarge`) before consuming quota or mutating state. **RCP-016-MUST-018**

### 8.3 `DeliveryAuthToken` Enforcement

When a mailbox has one or more `DeliveryAuthToken` verifier digests registered (maximum `MAX_DELIVERY_AUTH_VERIFIERS = 4`), every `submit` to that mailbox MUST include a `DeliveryAuthToken` whose verifier digest matches at least one registered verifier in constant time (MUST-016). Any missing or invalid token MUST be rejected with `Unauthorized` without storing the envelope or evicting existing messages. **RCP-016-MUST-019**

### 8.4 Resource Bounds, Quotas, and TTL Expiry

To protect relays against storage exhaustion and fake-mailbox flooding (extending RCP-001 §10.6 and RCP-014-MUST-065):

| Parameter | Default Limit | Scope |
|-----------|---------------|-------|
| `MAX_SEALED_ENVELOPE_BYTES` | 18,432 bytes | Single sealed envelope hard cap (largest bucket = 18,042 B) |
| `MAX_SEALED_MESSAGES_PER_MAILBOX` | 256 | Max queued envelopes per `mailbox_target` (oldest evicted on overflow) |
| `MAX_SEALED_BYTES_PER_MAILBOX` | 4 MiB (4,194,304 B) | Max queued bytes per `mailbox_target` (oldest evicted on overflow) |
| `MAX_SEALED_MAILBOXES` | 4,096 | Max distinct active mailboxes globally |
| `MAX_SEALED_TOTAL_BYTES` | 64 MiB (67,108,864 B) | Max queued bytes across all mailboxes globally |
| `MIN_SEALED_TTL_MS` | 60,000 ms (1 min) | Minimum clamped message TTL |
| `DEFAULT_SEALED_TTL_MS` | 604,800,000 ms (7 days) | Default message TTL |
| `MAX_SEALED_TTL_MS` | 604,800,000 ms (7 days) | Maximum clamped message TTL |
| `MAX_DELIVERY_AUTH_VERIFIERS` | 4 | Max concurrent `DeliveryAuthToken` verifier digests per mailbox |

The mailbox MUST enforce all per-mailbox and global limits above, clamp requested TTLs to `[MIN_SEALED_TTL_MS, MAX_SEALED_TTL_MS]`, reject global-cap overflows with `Full`, and NEVER return an expired message (`now_ms >= expires_at_ms`) on `fetch`. **RCP-016-MUST-020**

### 8.5 Zero-on-Pop and Zero-on-Expire Hygiene

Whenever a queued sealed envelope is delivered via `fetch` (popped from the mailbox), evicted due to per-mailbox quota overflow, or purged by TTL expiry (`expire` or lazy expiry during `fetch`), the relay MUST zeroize the in-memory envelope buffer before releasing it, and MUST immediately reflect the removal in persistent storage when durable persistence is enabled. **RCP-016-MUST-021**

### 8.6 Encrypted-at-Rest Durable Persistence

A relay MAY run `SealedMailboxStore` in pure in-memory mode or in durable persistent mode backed by an on-disk snapshot file. When persistent mode is enabled:

```
Durable Mailbox File Format:
  magic      : "RCP16MBX" (8 ASCII bytes)
  format_ver : u8 = 0x01  (1 byte)
  nonce      : [u8; 12]   (fresh CSPRNG ChaCha20-Poly1305 nonce per write)
  ciphertext : [u8; ..]   (ChaCha20-Poly1305 over CBOR snapshot; AAD = magic || format_ver)
```

1. Every state-mutating persistence flush MUST encrypt the serialized mailbox state (queued sealed envelopes and registered verifier digests) with `ChaCha20-Poly1305` under a relay-local 32-byte storage key using a fresh 12-byte random nonce and `AAD = "RCP16MBX" || 0x01`, writing to a sibling temporary file, fsyncing, and atomically renaming over the target path.
2. On reload (`open_persistent`), the relay MUST authenticate and decrypt the file, reject any tampered file or wrong storage key without loading partial state, and immediately purge and zeroize any envelopes whose `expires_at_ms <= now_ms`. **RCP-016-MUST-022**

### 8.7 Operational Telemetry and Client Usage

A relay running the hardened mailbox SHOULD run periodic TTL expiry sweeps and SHOULD emit only aggregate counters (active mailbox count, total queued bytes, expired count) in logs and telemetry — never per-`mailbox_target` or sender-identifying fields. **RCP-016-SHOULD-003**

Clients submitting envelopes through an untrusted relay-profile or federated store-and-forward mailbox SHOULD wrap them in a `SealedEnvelope` whenever the recipient has published a verified `DeliveryKeyBundle`, falling back to cleartext-header envelopes only for peers that have not published one. **RCP-016-SHOULD-004**

---

## 9. Security and Privacy Considerations

- **Compromised Relay (`R-ADV`, `THREAT_MODEL.md §3.2, §5`).** On a relay-profile or federated mailbox using RCP-016, the relay sees only `mailbox_target` (blinded if §7.1 is used), `delivery_key_id`, `ephemeral_x25519_pub`, `ml_kem_ciphertext`, a bucket-quantized ciphertext size (`[256, 1024, 4096, 16384]` + 16B tag), submission timing, and an opaque `DeliveryAuthToken` (if enabled). It learns neither `sender_peer_id`, `source_hint`, `sender_device_id`, `msg_type`, nor unpadded payload length.
- **Harvest-Now-Decrypt-Later (`THREAT_MODEL.md §8`).** Because the outer AEAD key mixes both an ephemeral X25519 shared secret and an ML-KEM-1024 shared secret (MUST-009), a recorded `SealedEnvelope` remains confidential — hiding even the `SenderCertificate` and inner `msg_type` — against a future quantum computer capable of solving Curve25519 discrete logarithms.
- **Sender Impersonation & Replay.** Forging a `SenderCertificate` requires compromising the sender's `AK` (Ed25519). Replaying an old `SenderCertificate` is bounded by the `<= 7d` validity window (MUST-006) and, at the inner layer, by Double Ratchet / PQXDH / MLS replay protection.
- **Anonymous Spam & Storage Exhaustion.** `DeliveryAuthToken` verifier digests (MUST-016, MUST-019) stop arbitrary unauthenticated senders from filling a recipient's mailbox while keeping authorized senders mutually indistinguishable to the relay. Even if the relay's disk is seized, the relay stores only `SHA-256` verifier commitments (never raw tokens or `DeliveryAuthKey`), and the persistent file is encrypted at rest under the relay's local key (MUST-022).
- **Non-Goals (`THREAT_MODEL.md §4`).** Sealed sender does NOT hide the submitter's IP address from the receiving relay (that requires an onion circuit or Tor/proxy, Appendix A) nor does it eliminate traffic-analysis timing/volume correlation.

---

## 10. Parameters

| Parameter | Value | Reference |
|-----------|-------|-----------|
| Format version | `0x01` | §3.2, §6.1 |
| KEM identifier | `0x02` (`ML-KEM-1024`, FIPS 203) | §3.2, §4.1 |
| Signature identifier | `0x01` (`Ed25519`, RFC 8032) | §3.2, §5.1 |
| `DeliveryPublicKey` wire size | 1,605 bytes | §4.1 |
| Outer cleartext header size | 1,638 bytes | §6.1 |
| Outer AAD prefix | `"RCP-016-sealed-aad-v1"` (21 bytes) | §6.3 |
| Outer KDF salt prefix | `"rtci-chat-sealed-sender-salt-v1"` (31 bytes) | §6.2 |
| Outer KDF info | `"rtci-chat-sealed-sender-v1"` (26 bytes) | §6.2 |
| `DeliveryKeyBundle` sign label | `"RCP-016-delivery-key-v1"` (23 bytes) | §4.2 |
| `SenderCertificate` sign label | `"RCP-016-sender-cert-v1"` (22 bytes) | §5.3 |
| `MAX_SENDER_CERT_LIFETIME_MS` | 604,800,000 ms (7 days) | §5.2 |
| `SEALED_BUCKET_SIZES` | `[256, 1024, 4096, 16384]` bytes | §6.4 |
| Blinded mailbox label | `"RCP-016-mailbox-id-v1"` (21 bytes) | §7.1 |
| Delivery token label | `"RCP-016-delivery-token-v1"` (25 bytes) | §7.2 |
| Delivery verifier label | `"RCP-016-delivery-verifier-v1"` (28 bytes) | §7.2 |
| `MAX_SEALED_ENVELOPE_BYTES` | 18,432 bytes | §8.4 |
| `MAX_SEALED_MESSAGES_PER_MAILBOX` | 256 | §8.4 |
| `MAX_SEALED_BYTES_PER_MAILBOX` | 4,194,304 bytes (4 MiB) | §8.4 |
| `MAX_SEALED_MAILBOXES` | 4,096 | §8.4 |
| `MAX_SEALED_TOTAL_BYTES` | 67,108,864 bytes (64 MiB) | §8.4 |
| `MIN_SEALED_TTL_MS` / `MAX_SEALED_TTL_MS` | 60,000 ms / 604,800,000 ms | §8.4 |
| `MAX_DELIVERY_AUTH_VERIFIERS` | 4 | §7.2, §8.4 |
| Durable file magic & version | `"RCP16MBX"` + `0x01` | §8.6 |

---

## 11. Cross-Protocol References

| Spec | Relation |
|------|----------|
| RCP-001 (Wire Protocol) | Reuses §3.6 bucket sizes `[256, 1024, 4096, 16384]` and 4-byte BE length-prefix framing (`RCP-001-MUST-091`), hides §3.4 `msg_type` and `source_hint` (`RCP-001-MUST-063`) on relay paths, extends §10.6 resource bounds. |
| RCP-002 (Handshake) | Reuses §11.2 `ML-KEM-1024` (`kem_id = 0x02`) and §12 algorithm-identifier / no-downgrade rules (`RCP-002-MUST-064`). |
| RCP-014 (Multi-Device Accounts) | Reuses `AK`, `PeerId`, `DK`, `DeviceId`, `DeviceCertificate` (§3.2, `RCP-014-MUST-004`), `DeviceList` (§3.3), and account mailbox quota principles (`RCP-014-MUST-065`). |
| `THREAT_MODEL.md` | Addresses §5 relay-profile metadata exposure, §3.2 `R-ADV`, and §8 harvest-now-decrypt-later resistance. |

---

## 12. Test Vectors

`specs/vectors/RCP-016/` contains deterministic JSON test vectors validated by `cargo xtask vectors --validate` and verified by `crates/rtci-chat-conformance`:

| File | Clauses | Contents |
|------|---------|----------|
| `sealed_envelope_kdf.json` | `RCP-016-MUST-009`, `RCP-016-MUST-010`, `RCP-016-MUST-012` | Deterministic hybrid X25519 + ML-KEM-1024 KDF (`salt`, `aead_key`, `aead_nonce`), AAD digest, bucket-padded `SealedEnvelope` wire length (`1914` bytes for 256B bucket) and SHA-256 digest |
| `sender_certificate.json` | `RCP-016-MUST-005`, `RCP-016-MUST-006`, `RCP-016-MUST-007` | Canonical 172-byte `SenderCertificate` signing input, Ed25519 signature, and 215-byte binary encoding (`AK = 0x01*32`, `DK = 0x02*32`, `delivery_key_id = 7`) |
| `mailbox_routing.json` | `RCP-016-MUST-015`, `RCP-016-MUST-016` | Blinded mailbox ID (`HMAC-SHA256`), `DeliveryAuthToken`, and `SHA-256` verifier commitment for fixed keys and `token_epoch = 42` |
