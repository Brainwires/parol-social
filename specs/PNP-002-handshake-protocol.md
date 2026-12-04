# PNP-002: ParolNet Handshake Protocol

### Status: CANDIDATE
### Version: 0.8
### Date: 2026-12-04

---

## Changelog

**v0.8 (2026-12-04) — Forward references to multi-device accounts (PNP-014)**

- No clause changes. Under PNP-014 (DRAFT) the identity key is the *account key* and is not on every device; each device has a device key that takes the identity key's place in X3DH (§5.1) and in the pre-key bundle (§3.1), which then carries a device certificate signed by the account key. Sessions are keyed by `(PeerId, device_id)` (§8.5). Identity rotation (§8) re-certifies every device under the new key (PNP-014 §13). Safety numbers (§10) are unchanged: they compare account keys. Forward references at each place; nothing a v0.7 implementation does changes.
- §8.5 and §8.6 referred to "§7.4" and "§7" for the rotation rules, the section's number before v0.3 renumbered it; they now say §8.4 and §8.
- §5.2 (MUST-009): forward reference to PNP-014 §9.2 for how a handshake between two devices without a session is carried (a `handshake` data-channel frame, or an envelope with `dest_device_id`).

**v0.7 (2026-11-21) — Counter limits**

- Added §5.9 "Counter Limits". A chain carries at most `MAX_CHAIN_LENGTH` = 2^24 messages: a sender at that length does not encrypt and reports an error (**PNP-002-MUST-045**), a receiver rejects a `message_number` or `previous_chain_length` past it before doing anything else with the message (**PNP-002-MUST-046**), no counter wraps, all counter arithmetic is checked and saved state with a counter past its limit is refused (**PNP-002-MUST-047**), and a send that fails changes no session state (**PNP-002-MUST-048**). MUST count: 48.
- Before, the specification said nothing about a counter at the end of its range. An implementation that let `message_number` wrap would have gone back to number 0 on the same ratchet key.
- Wire format unchanged. A header whose `message_number` is 2^24 or more, or whose `previous_chain_length` is above 2^24, was valid under v0.6 and is rejected now; no honest sender comes near either value.

**v0.6 (2026-11-21) — Authenticated ratchet header, bounded skipped message keys (wire-incompatible)**

- §5.7 now defines the Double Ratchet header and requires all of it in the AEAD associated data: `ratchet_key (32) || previous_chain_length (u32 big-endian) || message_number (u32 big-endian)`, followed by the caller's associated data. Allocated **PNP-002-MUST-042**. Before, only `ratchet_key` was in the associated data, `message_number` was bound through the nonce alone and `previous_chain_length` was bound to nothing, so whoever relayed the first message of a new sending chain could rewrite it. PNP-001 v0.14 §3.3 (MUST-007) follows.
- **Wire-incompatible** with v0.5 and earlier: a Double Ratchet message produced under one version does not authenticate under the other, in either direction. Key derivations, the nonce and the session state are unchanged. No version field is bumped and nothing is negotiated (PNP-001 v0.14 changelog): both ends must run v0.6.
- Added §5.8 "Skipped Message Keys": one message makes a receiver derive at most 1000 skipped keys (**PNP-002-MUST-043**), a session stores at most 2000 and deletes the oldest first when it is full (**PNP-002-MUST-044**), so stored keys can no longer make a session refuse out-of-order messages forever. MUST count: 44.

**v0.5 (2026-11-21) — Atomic receive**

- Added §5.7 "Receiving Double Ratchet Messages": a receiver changes no session state for a message that fails authentication. Allocated **PNP-002-MUST-041**. MUST count: 41.

**v0.4 (2026-11-20) — Safety numbers**

- Added §10 "Safety Numbers": the 60-digit number two contacts compare out of band, derived from both PeerIds so both screens show the same digits. Allocated **PNP-002-MUST-040**. MUST count: 40.

**v0.3 (2026-04-17) — Identity rotation (H5)**

- Added §8 "Identity Rotation": specifies the signed key-update message flow that lets a user regenerate their Ed25519 identity (and therefore their PeerId) while preserving established Double Ratchet sessions with existing contacts. New clauses: `PNP-002-MUST-036` through `PNP-002-MUST-039`, `PNP-002-SHOULD-011` and `PNP-002-SHOULD-012`. Existing "Cross-Protocol References" table renumbered from §8 to §9.
- PNP-001 §3.4 cross-referenced: code `0x13 IDENTITY_ROTATE` carries the signed rotation payload.

**v0.2 (2026-04-17) — Harmonization pass**

- Status bumped from DRAFT to CANDIDATE.
- Added clause IDs to every RFC 2119 statement (`PNP-002-MUST-NNN`, `-SHOULD-NNN`, `-MAY-NNN`).
- Clarified that the `init_key` / `init_iv` derivation corresponds to scheme `N-HANDSHAKE` in PNP-001 §9 Nonce Construction Catalog.
- Clarified the `aead_algo` field semantics (§3.2): if the field is absent or set to 0x00, ChaCha20-Poly1305 MUST be used. Only explicit mutual agreement on 0x02 may select AES-256-GCM, and this selection governs only the PNP-001 session-layer AEAD (never the PNP-004 onion-layer AEAD).
- Completed cross-reference table.

**v0.1 (2026-04-10)** — Initial draft.

---

## 1. Overview

The ParolNet Handshake Protocol (PHP) defines how two peers establish an encrypted session. It adapts the Extended Triple Diffie-Hellman (X3DH) key agreement protocol for a fully decentralized environment where no central key server exists. Pre-key bundles are distributed through the relay network, direct exchange, or out-of-band mechanisms (PNP-003).

Upon completion of the handshake, both peers derive a shared secret that initializes a Double Ratchet session for ongoing message encryption. The protocol provides forward secrecy, future secrecy (via rekeying), and cryptographic deniability.

## 2. Terminology

All RFC 2119 keywords apply as defined in PNP-001 Section 2. Additional terms:

- **IK**: Identity Key. A long-term Ed25519 keypair. The public key hashes to the PeerId. Under PNP-014 this is the *account key*; it lives only on link-capable devices, and each device's own Ed25519 *device key* takes its place in the handshake (PNP-014 §3.1, §9.2).
- **SPK**: Signed Pre-Key. A medium-term X25519 keypair, signed by the IK. Rotated periodically (RECOMMENDED: every 7-30 days).
- **OPK**: One-Time Pre-Key. An ephemeral X25519 keypair, used once and discarded. Peers SHOULD maintain a pool of 20-100 OPKs.
- **EK**: Ephemeral Key. A single-use X25519 keypair generated at handshake initiation time.
- **Pre-Key Bundle**: The set {IK_pub, SPK_pub, SPK_sig, [OPK_pub]} published by a peer.
- **KDF**: Key Derivation Function. HKDF-SHA-256 (RFC 5869).

## 3. Message Format

### 3.1 Pre-Key Bundle

The pre-key bundle is CBOR-encoded and distributed via the relay network, direct transfer, or out-of-band (PNP-003). It is wrapped in a PNP-001 envelope with `msg_type = 0x05` (HANDSHAKE).

```
PreKeyBundle = CBOR Map:
  {
    "ik"      : bstr(32),       -- Ed25519 identity public key.
    "spk"     : bstr(32),       -- X25519 signed pre-key public key.
    "spk_id"  : uint32,         -- Signed pre-key identifier.
    "spk_sig" : bstr(64),       -- Ed25519 signature over (spk || spk_id).
    "opks"    : [                -- Array of one-time pre-keys. MAY be empty.
                  {
                    "id"  : uint32,    -- One-time pre-key identifier.
                    "key" : bstr(32)   -- X25519 one-time pre-key public key.
                  }
                ]
  }
```

A peer SHOULD publish a new pre-key bundle whenever its OPK pool is depleted or its SPK is rotated. **PNP-002-SHOULD-001**

Under PNP-014 §3.4 the bundle is per device (`DevicePreKeyBundle`): `ik` is the device key, `spk_sig` is made with it, and a device certificate signed by the account key is added (see PNP-014).

### 3.2 Handshake Initiation Message (Alice -> Bob)

```
HandshakeInit = CBOR Map:
  {
    "type"       : uint8,          -- 0x01 (INIT).
    "ik_a"       : bstr(32),       -- Alice's Ed25519 identity public key.
    "ek_a"       : bstr(32),       -- Alice's ephemeral X25519 public key.
    "spk_id_b"   : uint32,         -- ID of Bob's signed pre-key Alice used.
    "opk_id_b"   : uint32 / null,  -- ID of Bob's one-time pre-key Alice used,
                                      or null if none was available.
    "nonce"      : bstr(16),       -- 128-bit cryptographically random nonce.
    "ciphertext" : bstr,           -- Initial message encrypted with derived key.
    "aead_algo"  : uint8           -- 0x01 = ChaCha20-Poly1305 (default),
                                      0x02 = AES-256-GCM,
                                      0x00 / absent = ChaCha20-Poly1305 (implicit).
  }
```

The `aead_algo` field selects the **session-layer AEAD cipher only** (PNP-001 §3.3). It does NOT affect the PNP-004 onion-layer AEAD, which is fixed to ChaCha20-Poly1305. If the field is absent or set to 0x00, ChaCha20-Poly1305 MUST be used. **PNP-002-MUST-001** An implementation MUST refuse to negotiate any value other than 0x01 or 0x02. **PNP-002-MUST-002**

### 3.3 Handshake Response Message (Bob -> Alice)

```
HandshakeResponse = CBOR Map:
  {
    "type"       : uint8,         -- 0x02 (RESPONSE).
    "ik_b"       : bstr(32),      -- Bob's Ed25519 identity public key.
    "ek_b"       : bstr(32),      -- Bob's ephemeral X25519 public key.
    "nonce"      : bstr(16),      -- 128-bit cryptographically random nonce.
    "ciphertext" : bstr,          -- Response encrypted with session key.
    "ratchet_key": bstr(32)       -- Bob's initial Double Ratchet public key.
  }
```

### 3.4 Rekeying Message

```
RekeyMessage = CBOR Map:
  {
    "type"         : uint8,       -- 0x03 (REKEY).
    "new_spk"      : bstr(32),    -- New X25519 signed pre-key public key.
    "new_spk_id"   : uint32,      -- New signed pre-key identifier.
    "new_spk_sig"  : bstr(64),    -- Ed25519 signature over (new_spk || new_spk_id).
    "nonce"        : bstr(16),    -- 128-bit cryptographically random nonce.
    "ciphertext"   : bstr         -- Confirmation, encrypted with current session.
  }
```

### 3.5 Close Message

```
CloseMessage = CBOR Map:
  {
    "type"       : uint8,         -- 0x04 (CLOSE).
    "nonce"      : bstr(16),      -- 128-bit cryptographically random nonce.
    "ciphertext" : bstr           -- Reason/confirmation, encrypted.
  }
```

## 4. State Machine

```
                         publish PreKeyBundle
                                |
                                v
                        +-------+-------+
          (Alice)       |     INIT      |       (Bob)
       generate EK ---->               <---- waiting for contact
                        +-------+-------+
                                |
                  Alice sends HandshakeInit
                                |
                                v
                        +-------+-------+
                        |    OFFERED    |
                        | (Alice waits) |
                        +-------+-------+
                                |
                  Bob validates, sends HandshakeResponse
                                |
                                v
                        +-------+-------+
                        |   ACCEPTED   |
                        | (Bob waits   |
                        |  for first   |
                        |  DR message) |
                        +-------+-------+
                                |
                  Alice validates, sends first DR message
                                |
                                v
                        +-------+-------+
                        |  ESTABLISHED |
                        | (both peers  |
                        |  in Double   |
                        |  Ratchet)    |
                        +-------+-------+
                           |         |
              rekey trigger|         | close trigger
                           v         v
                   +-------+--+  +---+--------+
                   | REKEYING |  |   CLOSED   |
                   +-------+--+  +------------+
                           |
                   rekey complete
                           |
                           v
                   +-------+-------+
                   |  ESTABLISHED  |
                   +---------------+
```

State transition table:

| Current State | Event | Next State | Action |
|--------------|-------|------------|--------|
| INIT | Alice sends HandshakeInit | OFFERED | Start timeout (60s) |
| INIT | Bob receives HandshakeInit | ACCEPTED | Validate, derive keys, send HandshakeResponse |
| OFFERED | Alice receives HandshakeResponse | ESTABLISHED | Validate, derive keys, init Double Ratchet |
| OFFERED | Timeout (60s) | INIT | MAY retry with new EK |
| ACCEPTED | Bob receives first DR message | ESTABLISHED | Confirm session |
| ACCEPTED | Timeout (120s) | INIT | Discard session state |
| ESTABLISHED | Either peer sends RekeyMessage | REKEYING | Begin key rotation |
| REKEYING | Peer confirms rekey | ESTABLISHED | Update session keys |
| REKEYING | Timeout (60s) | ESTABLISHED | Abort rekey, keep old keys |
| ESTABLISHED | Either peer sends CloseMessage | CLOSED | Destroy session state |
| Any | Unrecoverable error | CLOSED | Destroy session state |

## 5. Processing Rules

### 5.1 X3DH Key Agreement (Adapted for Decentralized Use)

The X3DH computation proceeds as follows. Alice has obtained Bob's pre-key bundle through one of:
- The relay network (Bob published it as a HANDSHAKE message).
- Direct exchange (Bluetooth, local network, USB).
- Out-of-band bootstrap (PNP-003).

Alice MUST verify `spk_sig` against `ik` before proceeding. **PNP-002-MUST-003** If verification fails, the handshake MUST be aborted. **PNP-002-MUST-004**

Alice converts her Ed25519 IK to an X25519 key for DH computation (using the birational map defined in RFC 8032, Section 5.1.5). Bob's IK is similarly converted. Under PNP-014 §9.2 each side's **device key** stands in for IK in DH1 and DH2, and Bob's bundle is verified through its certificate first; the computation is otherwise unchanged (see PNP-014).

Alice computes:

```
DH1 = X25519(IK_a_x25519_private, SPK_b)
DH2 = X25519(EK_a_private, IK_b_x25519)
DH3 = X25519(EK_a_private, SPK_b)
DH4 = X25519(EK_a_private, OPK_b)      -- only if OPK_b is available
```

The shared secret is:

```
If OPK used:
  SK = HKDF-SHA-256(
    salt = 32 zero bytes,
    ikm  = 0xFF repeated 32 bytes || DH1 || DH2 || DH3 || DH4,
    info = "ParolNet_X3DH_v1",
    len  = 32
  )

If no OPK:
  SK = HKDF-SHA-256(
    salt = 32 zero bytes,
    ikm  = 0xFF repeated 32 bytes || DH1 || DH2 || DH3,
    info = "ParolNet_X3DH_v1",
    len  = 32
  )
```

The leading 32 bytes of 0xFF serve as a domain separator (consistent with the Signal X3DH specification).

### 5.2 Handshake Initiation (Alice)

1. Alice MUST generate a fresh ephemeral X25519 keypair (EK_a). **PNP-002-MUST-005**
2. Alice MUST perform the X3DH computation as described in §5.1. **PNP-002-MUST-006**
3. Alice MUST derive the initial encryption key and IV from SK per nonce scheme `N-HANDSHAKE` (PNP-001 §9):
   ```
   init_key = HKDF-SHA-256(salt=SK, ikm="ParolNet_init_key", len=32)
   init_iv  = HKDF-SHA-256(salt=SK, ikm="ParolNet_init_iv",  len=12)
   ```
   **PNP-002-MUST-007**
4. Alice MUST encrypt her initial payload (which MAY include an initial text message, or MAY be empty) using the negotiated AEAD with `init_key` and `init_iv`. **PNP-002-MUST-008**
5. Alice MUST send the HandshakeInit in a PNP-001 envelope with `msg_type = 0x05`. **PNP-002-MUST-009** Under PNP-014 §9.2 (MUST-103) a handshake between two devices that have no session yet travels on a direct data channel as a `handshake` frame, and over a relay as such an envelope with `dest_device_id` set, processed as the bootstrap-completing envelope of PNP-001 §5.3.1 (see PNP-014).
6. Alice MUST transition to the OFFERED state and start a 60-second timeout. **PNP-002-MUST-010**
7. Alice MUST retain `EK_a` private key material only until the session is ESTABLISHED. Alice MUST delete it upon ESTABLISHED or on handshake failure, whichever comes first. **PNP-002-MUST-011**

### 5.3 Handshake Response (Bob)

1. Bob MUST verify that `spk_id_b` matches a current or recent SPK. **PNP-002-MUST-012** Bob SHOULD accept SPKs from the previous rotation period (to handle race conditions). **PNP-002-SHOULD-002**
2. If `opk_id_b` is present, Bob MUST verify it matches an unused OPK and MUST delete that OPK after use (one-time property). **PNP-002-MUST-013**
3. Bob MUST perform the X3DH computation (DH operations are symmetric). **PNP-002-MUST-014**
4. Bob MUST derive the same `init_key` and `init_iv` and verify Alice's ciphertext. **PNP-002-MUST-015**
5. Bob MUST generate a fresh ephemeral key (EK_b) and a Double Ratchet initial keypair. **PNP-002-MUST-016**
6. Bob MUST send the HandshakeResponse. **PNP-002-MUST-017**
7. Bob MUST transition to the ACCEPTED state. **PNP-002-MUST-018**

### 5.4 Session Establishment

1. Upon receiving the HandshakeResponse, Alice MUST verify Bob's identity key and derive the session keys. **PNP-002-MUST-019**
2. Both peers MUST initialize the Double Ratchet with:
   - `SK` as the root key.
   - Bob's `ratchet_key` as the initial ratchet public key.
   **PNP-002-MUST-020**
3. Alice MUST send the first Double Ratchet message (which performs the first ratchet step) to confirm the session. **PNP-002-MUST-021**
4. Both peers MUST transition to ESTABLISHED upon successful completion. **PNP-002-MUST-022**

### 5.5 Rekeying

1. Either peer MAY initiate rekeying. **PNP-002-MAY-001** Implementations SHOULD rekey after 7 days or 10,000 messages, whichever comes first. **PNP-002-SHOULD-003**
2. The initiating peer MUST generate a new SPK and sign it with their IK. **PNP-002-MUST-023**
3. The RekeyMessage MUST be encrypted with the current Double Ratchet session. **PNP-002-MUST-024**
4. The receiving peer MUST verify the new SPK signature and acknowledge the rekey. **PNP-002-MUST-025**
5. Both peers MUST derive a new root key:
   ```
   new_root = HKDF-SHA-256(
     salt = current_root_key,
     ikm  = DH(old_ratchet_private, new_spk),
     info = "ParolNet_rekey_v1",
     len  = 32
   )
   ```
   **PNP-002-MUST-026**
6. Both peers MUST continue accepting messages encrypted with the old keys for a grace period of 120 seconds after rekey completion, to handle in-flight messages. **PNP-002-MUST-027**

### 5.6 Session Closure

1. Either peer MAY send a CloseMessage at any time. **PNP-002-MAY-002**
2. Upon sending or receiving a CloseMessage, the peer MUST securely erase all session state: root key, chain keys, message keys, ratchet keypairs. **PNP-002-MUST-028**
3. A peer MUST NOT reuse any key material from a closed session. **PNP-002-MUST-029**
4. After closure, a new handshake (starting from INIT) is REQUIRED to re-establish communication. **PNP-002-MUST-030**

### 5.7 Receiving Double Ratchet Messages

Processing a received Double Ratchet message is all-or-nothing. To find the message key the receiver may have to take a stored skipped message key, perform a DH ratchet step for the ratchet key in the message header, derive and store skipped message keys up to the header's counters, and advance the receiving chain. All of these depend on header fields that are not authenticated until the AEAD tag of the message has been verified under the resulting message key.

1. A receiver MUST NOT change session state for a message that fails authentication. **PNP-002-MUST-041** If AEAD verification fails, or processing stops before it for any other reason (for example the skipped-message-key limit), the root key, both chain keys, the DH ratchet keypair, the remote ratchet public key, every counter and the stored skipped message keys are exactly what they were before the message was processed. In particular a skipped message key is deleted only by a message that authenticates under it, and no skipped message key is stored for a message that does not authenticate. The new state is committed only after successful AEAD verification.

2. The sender and the receiver MUST include the complete ratchet header of a message in the associated data of its AEAD. **PNP-002-MUST-042** The Double Ratchet header has three fields: `ratchet_key`, the sender's current ratchet public key (32 bytes); `previous_chain_length`, the number of messages the sender sent in its previous sending chain (uint32); and `message_number`, the number of the message in the current sending chain, starting at 0 (uint32). The associated data is the fixed 40-byte encoding of the header followed by the associated data the layer above supplies (for a PNP-001 envelope the CBOR bytes of the cleartext header, PNP-001 §3.3; empty when there is none):

   ```
   AD = ratchet_key (32 bytes)
     || previous_chain_length (4 bytes, big-endian)
     || message_number        (4 bytes, big-endian)
     || upper_layer_ad
   ```

   The receiver builds `AD` from the header as it arrived, for a message decrypted with a stored skipped message key as for any other. The nonce is unchanged (the first 8 bytes of `ratchet_key` followed by `message_number`, 4 bytes big-endian). The header prefix has a fixed length, so the concatenation is unambiguous.

   The header travels in the clear and the receiver has to act on it before it can verify anything. `ratchet_key` and `message_number` select the message key, but `previous_chain_length` selects no key of the message that carries it: it only tells the receiver how many keys of the previous chain to keep for late messages. Outside the associated data, whoever relays the first message of a new chain could raise it, making the receiver derive and store keys for messages that were never sent, or lower it, making the receiver close the previous chain early so that its late messages can never be decrypted; the message would still authenticate. With the whole header authenticated, a message whose header was altered in transit fails verification and, by rule 1, changes nothing.

Without rule 1 any party able to deliver one message to a session (a relay, a peer connected under another PeerId before the channel binding of PNP-001 §10.5.1 is verified, or a corrupted frame) could desynchronize it permanently. The same rule covers session creation: a session derived for a first message (PNP-001 §5.3.1) is kept only if that message authenticates, and does not replace an existing session otherwise.

### 5.8 Skipped Message Keys

When a message arrives ahead of the receiving chain, or closes the previous chain with messages still missing, the receiver derives the message keys of the messages it has not seen and stores them, each under its `(ratchet_key, message_number)`, so that those messages can be decrypted when they arrive. A stored key is deleted when its message authenticates under it (§5.7).

1. A receiver MUST NOT derive more than `MAX_SKIP` = 1000 skipped message keys for one received message, counting the keys of the previous receiving chain (up to `previous_chain_length`) and of the new one (up to `message_number`) together. A message that would need more MUST be rejected, without any change to the session (§5.7). **PNP-002-MUST-043** This bounds the work a message can cost before it is authenticated. The number of keys already stored plays no part in this limit.
2. A receiver MUST NOT keep more than `MAX_STORED_SKIPPED` = 2000 skipped message keys per session. When a new skipped key has to be stored and the session already holds that many, the receiver MUST delete the oldest stored key first (the one stored earliest, whatever chain it belongs to) and MUST NOT reject the message on account of the keys it holds. **PNP-002-MUST-044** A deleted skipped key, used or evicted, is securely erased like any other session key (§5.6), and the message it belonged to can no longer be decrypted.

Rule 2 bounds the memory and the stored size of a session (2000 keys of 68 bytes) and keeps the bound from becoming a dead end: a store that refused new keys once full would make the session reject every later out-of-order message for good, since stored keys otherwise leave only when their messages arrive. Evicting the oldest key gives up the message that has been missing the longest instead. Eviction happens when the new state is committed, after the message that causes it has authenticated, so a forged message can evict nothing. The order of the stored keys is part of the session state and is preserved when a session is saved and restored.

`MAX_STORED_SKIPPED` is twice `MAX_SKIP` so that the keys of a full gap closed on the previous chain and a full gap on the current one can be held together. Rule 1 has a consequence that no storage policy removes: if more than `MAX_SKIP` consecutive messages of one sending chain are lost, the receiver rejects every later message of that chain, and of the chain after it, whose `previous_chain_length` exceeds the receiver's position by more than `MAX_SKIP`. Such a session recovers only if enough of the lost messages are delivered after all, or through a new handshake.

### 5.9 Counter Limits

A Double Ratchet session has five counters. Three are in the session state: the number of messages sent in the current sending chain (`Ns`, the `message_number` of the next message), the number received in the current receiving chain (`Nr`), and the length of the previous sending chain (`PN`, sent as `previous_chain_length`). Two are on the wire, as unsigned 32-bit integers in the ratchet header (§5.7): `message_number` and `previous_chain_length`. `message_number` is the index of the message key in its chain and the last four bytes of the AEAD nonce.

| Counter | Width | Use | Limit |
|---------|-------|-----|-------|
| `message_number` (wire), `Ns`, `Nr` | uint32 | key index in the chain; nonce bytes 8-11 | a message number is at most `MAX_CHAIN_LENGTH` - 1; `Ns` and `Nr` are at most `MAX_CHAIN_LENGTH` |
| `previous_chain_length` (wire), `PN` | uint32 | how many keys of the previous chain to keep | at most `MAX_CHAIN_LENGTH` |
| stored skipped message keys | count | memory | `MAX_STORED_SKIPPED` (§5.8) |
| DH ratchet steps | not counted | none | none: no field or state counts them |

`MAX_CHAIN_LENGTH` = 2^24 = 16,777,216.

1. A chain MUST NOT carry more than `MAX_CHAIN_LENGTH` messages: its message numbers are 0 to `MAX_CHAIN_LENGTH` - 1. A sender whose sending chain has reached that length MUST NOT encrypt another message under it and MUST NOT derive another message key from it; it MUST report the condition to the layer above as an error of its own, distinct from any other failure. **PNP-002-MUST-045** The sending chain is replaced, and its numbering restarts at 0, by the DH ratchet step the sender performs when a message with a new ratchet key arrives from the peer; from then on the session sends again. A sender that cannot wait for that closes the session (§5.6) and performs a new handshake. It MUST NOT continue the chain, restart its numbering, or generate a new ratchet key pair on its own.
2. A receiver MUST reject a message whose `message_number` is `MAX_CHAIN_LENGTH` or more, or whose `previous_chain_length` is more than `MAX_CHAIN_LENGTH`, before any other processing of the message, a look-up among the stored skipped message keys included, and without any change to the session (§5.7). **PNP-002-MUST-046**
3. No counter of a session may wrap. Every addition to a counter MUST be checked, and a result outside the counter's limit is an error that leaves the session unchanged; an implementation MUST NOT use arithmetic that wraps or saturates silently, and MUST NOT narrow a counter to a smaller type. A saved session whose `Ns`, `Nr` or `PN` is above `MAX_CHAIN_LENGTH`, or which holds a skipped message key with a message number of `MAX_CHAIN_LENGTH` or more, MUST be rejected when it is restored. **PNP-002-MUST-047**
4. A send that fails MUST NOT change session state. **PNP-002-MUST-048** The sending chain key and `Ns` advance together, and only once the message has been produced: after a failed send (rule 1, or any other failure) the chain key, `Ns` and every other part of the session are what they were before. This is the sending side of §5.7 rule 1. A chain key that advanced without `Ns`, or the reverse, would put every later message of the chain under a key the receiver derives for another number.

**Why 2^24.** A sender cannot replace its sending chain by itself: the DH ratchet step needs a new ratchet key from the peer, which arrives with the peer's next message of any kind. The limit therefore has to sit where no conversation reaches it. 2^24 messages are 64 GiB of 4096-byte envelopes sent in one direction without a single message coming back, and 1677 times the 10,000 messages after which §5.5 recommends rekeying. It is also 256 times below the range of the wire fields, so no sum formed from these counters (a message number plus `MAX_SKIP`, a chain length plus one) can come near 2^32. `previous_chain_length` may equal `MAX_CHAIN_LENGTH`: that is the length of a chain that was used to its end.

**What the limit is not for.** Nonce uniqueness does not rest on it. Each message key is the output of one chain step and encrypts exactly one message, so a (key, nonce) pair repeats only if the same chain step is used twice. The nonce (§5.7) adds the first 8 bytes of the chain's ratchet key and the message number. What the limit rules out is the repetition a wrapped counter would produce: message number 0 again under the same ratchet key, with a receiver that has long consumed that number. For the same reason the DH ratchet steps need no counter: each step derives its chains from a fresh DH output, the chains are told apart by their ratchet keys, and a session may take any number of steps.

One way to use a chain step twice remains, and no counter rule removes it: sending from a copy of the session state that is older than a message already sent (a backup restored, a write that was lost). The restored state derives the same message key and nonce for a different plaintext. This revision adds no rule for it. The defence is in how state is stored, not in a counter: the advanced state is made durable before the message leaves the device, and a session known to come from an older copy is closed and replaced by a new handshake.

## 6. Security Considerations

1. **Forward Secrecy**: The use of ephemeral keys (EK_a, EK_b) and the Double Ratchet ensures that compromise of long-term identity keys does not reveal past session content. Each message uses a unique key derived through the ratchet.

2. **Key Compromise Impersonation (KCI)**: If Alice's IK is compromised, an attacker can impersonate Alice to Bob but cannot impersonate Bob to Alice (because the attacker does not know Bob's IK private key). This is a property inherited from X3DH.

3. **One-Time Pre-Key Exhaustion**: If Bob's OPK pool is exhausted, the handshake falls back to 3-DH (DH1, DH2, DH3). This provides weaker forward secrecy for the initial handshake (compromise of Bob's SPK and IK would reveal the initial messages). Implementations SHOULD replenish OPK pools proactively. **PNP-002-SHOULD-004**

4. **SPK Rotation**: The SPK SHOULD be rotated every 7-30 days. **PNP-002-SHOULD-005** The previous SPK SHOULD be retained for one additional rotation period to handle in-flight handshakes. **PNP-002-SHOULD-006** SPKs older than two rotation periods MUST be deleted. **PNP-002-MUST-031**

5. **Ed25519 to X25519 Conversion**: The birational map from Ed25519 to X25519 is well-defined and safe. Implementations MUST use a well-audited library for this conversion (e.g., the dalek-cryptography crate). **PNP-002-MUST-032**

6. **Nonce Reuse Prevention**: Every handshake message includes a fresh 128-bit random nonce. Implementations MUST use a cryptographically secure random number generator. **PNP-002-MUST-033**

7. **Timeout Handling**: The 60-second timeout in OFFERED state prevents resource exhaustion from unanswered handshakes. Implementations MUST limit the number of concurrent pending handshakes. **PNP-002-MUST-034** The RECOMMENDED maximum is 32 concurrent pending handshakes per peer. **PNP-002-SHOULD-007**

8. **Deniability**: The handshake does not produce a non-repudiable transcript. The X3DH shared secret can be computed by either party, so neither can prove to a third party that the other participated. The SPK signature proves that Bob published a pre-key bundle, but does not prove that a specific session was established. Implementations MUST NOT add signatures or MACs over the handshake transcript that would break deniability. **PNP-002-MUST-035**

## 7. Privacy Considerations

1. **Identity Key Exposure**: The HandshakeInit message contains Alice's identity public key (`ik_a`) in the cleartext header of the handshake payload. To mitigate this, `ik_a` SHOULD be placed inside the encrypted portion of the envelope payload when possible (i.e., when both peers have an existing session or a shared secret from PNP-003). **PNP-002-SHOULD-008**

2. **Pre-Key Bundle Metadata**: Publishing pre-key bundles through the relay network reveals that a PeerId exists and is active. Implementations SHOULD publish pre-key bundles at regular intervals regardless of activity **PNP-002-SHOULD-009** and MAY publish decoy bundles for non-existent PeerIds. **PNP-002-MAY-003**

3. **Handshake Correlation**: An observer who sees both a HandshakeInit and HandshakeResponse can correlate them by timing and the `spk_id_b` / `opk_id_b` values. These values are inside the encrypted payload and thus protected from relay observers, but the timing correlation remains. Implementations SHOULD add random delay before responding (100-2000ms). **PNP-002-SHOULD-010**

4. **Session Duration**: Long-lived sessions can be correlated by traffic patterns. Periodic rekeying (§5.5) does not change the session's traffic pattern. For stronger privacy, peers MAY close and re-establish sessions periodically through different relay paths. **PNP-002-MAY-004**

## 8. Identity Rotation

### 8.1 Motivation

A ParolNet PeerId is stable: `PeerId = SHA-256(Ed25519_identity_public_key)`. A single one-time correlation (e.g., an observer logging a PeerId alongside an IP address at any point in a user's life) therefore links that user's activity forever under that identity. Identity rotation is an opt-in, user-initiated operation that lets a user discard the correlated PeerId and continue communicating with all existing contacts under a fresh identity without re-running the X3DH handshake.

The mechanism preserves Double Ratchet session state (forward secrecy is not compromised) while unlinking future activity from the old PeerId for any network observer that is not already a contact. Contacts, by construction, learn that the two identities are the same user — this is acceptable because they already know the user through the previous identity.

Identity rotation is orthogonal to SPK rotation (§6.4). SPK rotation happens automatically every 7–30 days and keeps the same IK; identity rotation replaces the IK and is user-initiated (e.g., after a suspected device compromise).

### 8.2 Rotation Message Format

The rotating party (Alice) signs an `IdentityRotationPayload` with her OLD Ed25519 secret key. The payload is serialized (CBOR for the native wire, JSON-with-hex for the PWA/WASM wire — both encode the same six fields) and delivered inside each contact's existing Double Ratchet session as a PNP-001 envelope with `msg_type = 0x13` (IDENTITY_ROTATE, see PNP-001 §3.4).

```
IdentityRotationPayload = CBOR Map:
  {
    "old_peer_id"      : bstr(32),  -- SHA-256(old Ed25519 pub).
    "new_peer_id"      : bstr(32),  -- SHA-256(new Ed25519 pub).
    "new_ed25519_pub"  : bstr(32),  -- New Ed25519 identity public key.
    "rotated_at"       : uint64,    -- Unix seconds at signing time.
    "grace_expires_at" : uint64,    -- rotated_at + 604800 (7 days).
    "signature"        : bstr(64)   -- Ed25519 signature by OLD secret key.
  }
```

### 8.3 Signed Byte Sequence (Domain Separation)

The signature covers the following concatenation (all integers big-endian, matching PNP-001 conventions):

```
signed_bytes =
    "ParolNet-IdentityRotation-v1"
    || old_peer_id           (32 bytes)
    || new_peer_id           (32 bytes)
    || new_ed25519_pub       (32 bytes)
    || rotated_at            (8 bytes, big-endian)
    || grace_expires_at      (8 bytes, big-endian)
```

The fixed ASCII prefix `ParolNet-IdentityRotation-v1` is a domain-separation tag. Its purpose is to guarantee that an Ed25519 signature produced in any other PNP-XXX protocol context (e.g., SPK attestation, authority directory signing, relay challenge-response) cannot be repurposed as a valid identity-rotation attestation. Implementations MUST use exactly this byte sequence for both signing and verification.

### 8.4 Normative Rules

1. A rotation message MUST be signed by the OLD Ed25519 secret key. **PNP-002-MUST-036**
2. A receiver MUST verify the signature with the OLD Ed25519 public key that was stored at original contact-add time (i.e., the pubkey from which the contact's current PeerId was derived). **PNP-002-MUST-037**
3. `grace_expires_at` MUST equal `rotated_at + 604800` (exactly 7 days in seconds). A receiver MUST reject any payload where this invariant does not hold. **PNP-002-MUST-038**
4. After `grace_expires_at` has passed, the rotating party MUST zeroize the old Ed25519 secret key from all client storage. **PNP-002-MUST-039**
5. During the grace window, the rotating party SHOULD accept incoming PNP-001 envelopes addressed to either the old PeerId or the new PeerId. **PNP-002-SHOULD-011**
6. A receiver SHOULD surface the successful rotation in the contact UI (e.g., a "identity rotated <date>" badge, or a prompt to re-verify the safety number) so the user can recognize the change. **PNP-002-SHOULD-012**

### 8.5 Receiver Behavior

Upon receipt of an IDENTITY_ROTATE envelope decrypted successfully against the existing session:

1. Parse the `IdentityRotationPayload`.
2. Look up the OLD Ed25519 pubkey associated with the sender's contact record.
3. Run signature verification per §8.4 clauses 1–3. If any check fails, the frame MUST be treated as malformed and silently discarded (per PNP-001-MUST-008 behavior for unrecognized/invalid content).
4. If all checks pass, auto-remap the contact record's `peer_id` field from `old_peer_id` to `new_peer_id`, retaining the Double Ratchet session (the session is keyed by peer identity, not PeerId, so no ratchet state changes). Under PNP-014 §9.1 the identity a session is keyed by is the device, `(PeerId, device_id)`, and the rotation is followed by a new device list under the new key (PNP-014 §13).
5. Store the new Ed25519 pubkey as the contact's "current" key and retain the old one for at least the duration of the grace window to validate any in-flight rotation retransmissions.
6. Surface the rotation to the user (§8.4 clause 6).

The X3DH handshake is NOT re-run. The session's forward/future secrecy guarantees (§6.1) carry over unchanged.

### 8.6 Security Considerations

**Compromise of the OLD secret key**: If Alice's old Ed25519 secret key is compromised before rotation, the attacker can forge a rotation payload to her contacts, binding the attacker's new pubkey to her identity. Implementations SHOULD surface the rotation prominently enough that users can recognize a rotation they did not perform and revert via out-of-band re-verification. This is equivalent to the trust assumption of the original X3DH (§6.1): an attacker who compromises Alice's IK can impersonate Alice to new contacts; §8 extends that to existing contacts only during the rotation window.

**Replay**: The `rotated_at` field is monotonically increasing from the user's perspective. A receiver MAY reject rotation payloads with `rotated_at` older than the already-recorded rotation timestamp for the same contact, though this is not normatively required because the signature is still valid and the payload still nominates a specific `new_peer_id`.

**Linkability to contacts**: Identity rotation unlinks the user's future activity from the old PeerId for network observers only. Existing contacts learn the rotation by design. Users concerned about revealing past identities to specific contacts should instead close the session (§5.6) and re-add them via a new QR code from the new identity.

**Grace window rationale**: The 7-day grace window is chosen to cover common offline intervals (travel, device swap) so that messages in transit to the old PeerId via store-and-forward relays still reach the user. After the window closes, the old PeerId becomes unreachable. This upper bound is a deliberate privacy/availability trade-off.

## 9. Cross-Protocol References

| Spec | Relationship |
|------|-------------|
| PNP-001 (Wire Protocol) | Handshake messages carried in envelopes with `msg_type = 0x05`. Identity rotation messages (§8) carried in envelopes with `msg_type = 0x13`. Nonce scheme `N-HANDSHAKE` defined in PNP-001 §9 governs the `init_iv` derivation in §5.2.3. Session-layer AEAD negotiated here governs PNP-001 §3.3. |
| PNP-003 (Bootstrap) | Out-of-band bootstrap produces a shared secret that MAY seed the initial pre-key bundle exchange, avoiding disclosure over public relays. |
| PNP-004 (Relay Circuit) | Onion-layer AEAD is independent of the session-layer AEAD negotiated here (ChaCha20-Poly1305 only, no negotiation). |
| PNP-005 (Gossip Mesh) | Pre-key bundles MAY be distributed via gossip. |
| PNP-009 (Group Communication) | Group sender-key setup reuses the pairwise session established here. |
| PNP-014 (Multi-Device Accounts, DRAFT) | IK is the account key; the device key takes its place in X3DH and in the bundle, which carries a device certificate (§3.1, §5.1); sessions are per device (§8.5); rotation re-certifies devices (PNP-014 §13); safety numbers are unchanged (§10). |

## 10. Safety Numbers

Two contacts verify that their session was set up with each other's real identity keys by comparing a safety number through a channel they trust (in person, a call). The number depends only on the two PeerIds (each the SHA-256 of an Ed25519 identity key, §3), so it is the same on both screens and changes when either identity key is substituted.

Derivation: concatenate the two 32-byte PeerIds in ascending byte order (the smaller first), take SHA-256 of the 64 bytes, split the first 30 bytes of the digest into six 5-byte groups, read each group as a big-endian unsigned integer, reduce it modulo 10^10 and write it as exactly 10 decimal digits (with leading zeros). The safety number is the six groups separated by single spaces (60 digits). Every client MUST derive and display it exactly this way. **PNP-002-MUST-040**

Test vector: PeerIds `11…11` (32 bytes of 0x11) and `22…22` (32 bytes of 0x22), in either order, give `vectors/PNP-002/safety_number.json`.

A client SHOULD show the safety number on the contact's screen and SHOULD prompt to compare it again after the contact's identity rotates (§8.5, **PNP-002-SHOULD-012**).

Under PNP-014 the PeerIds are those of the two account keys, so one safety number covers all of a contact's devices and does not change when a device is added or removed (PNP-014 §1, §9.6).
