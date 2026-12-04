# PNP-015: Post-Quantum Ratchet

### Status: DRAFT
### Version: 0.3
### Date: 2026-12-05

---

## Changelog

**v0.3 (2026-12-05) — Implementation note**

- No clause changes. The Implementation Note says where MUST-023 is met: the native client has no backup, and the web app's backup (`docs/web-port/backup.md`) is format 2, which holds no session; a format 1 file's sessions are dropped when it is read, and every contact of a restored device is shown as needing a new pairing.

**v0.2 (2026-12-05) — Amendments from the phase-1 implementation**

- **MUST-014** (amended in place; a DRAFT correction): the encapsulator also repeats its pending ciphertext in the first message it sends after any authenticated message from the peer whose `pq_epoch` is below its own. v0.1 repeated it only at the start of a new sending chain, and that deadlocks: a sending chain starts only when the peer's ratchet key changes (PNP-002 §5.4), the holder's key changes only when it decrypts a message of ours, and once the message that carried the ciphertext is lost it can decrypt nothing of ours (everything after it is under the new epoch); the holder's nudge arrived under its unchanged key, no chain restarted, the epoch never completed. The "MUST NOT put `pq_ct` in any other message" sentence goes with it. Cost: one 1088-byte header per holder message that crossed the ciphertext, normally none (section 8).
- **SHOULD-001** (rewritten): the holder's nudge is what tells the encapsulator, by the amended rule, that the ciphertext has not arrived; the repeat still has to be *sent*, so an encapsulator with a repeat due and nothing queued sends an empty CONTROL message to carry it. v0.1 said the nudge would make the peer "start a new sending chain", which it does not.
- Implementation Note updated: the crypto and protocol layer is implemented (PR #88); the clients are not yet wired.
- Section 5.5 gains the loss case; section 8 the cost row. No other clause changes.

**v0.1 (2026-12-04) — Initial draft**

- A sparse ML-KEM-768 ratchet that runs alongside the Double Ratchet of PNP-002 in every session that PQXDH (PNP-002 §11) established. The session advances through numbered *epochs*; each epoch mixes one fresh ML-KEM shared secret into an epoch key chain, and every message key is the KDF of the Double Ratchet's message key and the epoch key under which the message was sent, so a message is read only by whoever breaks both X25519 and ML-KEM (hybrid). An epoch is one round trip: the epoch's *holder* sends an encapsulation key in a message header, the other side (the *encapsulator*) answers with a ciphertext in a header and moves to the epoch, and the holder follows when the ciphertext arrives. Holders alternate by epoch parity, one epoch is in flight at a time, so there is no race to resolve, and a lost header is repeated at the start of the next sending chain. No chunking: ParolNet envelopes are padded to the buckets of PNP-001 §3.6 and a key or ciphertext fits one envelope; section 8 says what that costs.
- Wire: three elements added to the ratchet header of a post-quantum session (`pq_epoch`, `pq_ek`, `pq_ct`; PNP-001 §3.1), all of them in the AEAD associated data; nothing changes for a classical session.
- Clauses PNP-015-MUST-001 to MUST-024, SHOULD-001, MAY-001 and MAY-002. Test vectors in `specs/vectors/PNP-015/`.

---

## Implementation Note

Implemented: `parolnet-crypto::pq_ratchet::PqRatchetSession` carries the ratchet in pure Rust (RustCrypto `ml-kem`, CLAUDE.md invariant 6), WASM-compatible, with every secret zeroized on drop (invariant 2), around an unchanged Double Ratchet (PNP-002 §5.4 to §5.9); `parolnet-core::session::Ratchet` is a session of either kind, and every session PQXDH (PNP-002 §11) established in the native and web clients runs this ratchet, one per `(PeerId, device_id)` session (section 7.3), with its epoch state persisted in the same record as the Double Ratchet state (section 7.5). A session that was not established with PQXDH has no epoch 0 key and does not run it. The empty CONTROL messages of section 6.3 are sent by the client layer (`DeviceEngine::pq_maintenance`, the web engine's `pqMaintenance`). No epoch state reaches a backup (MUST-023): the native client has no backup, and the web app's backup file (`docs/web-port/backup.md`, format 2) holds no session of either kind; the sessions in a format 1 file are dropped when it is read (PNP-014-MUST-084), and a restored device opens new sessions by pairing again with each contact.

---

## 1. Overview

PQXDH (PNP-002 §11) makes the shared secret of a session post-quantum: an adversary who records everything and later runs a quantum computer cannot derive `SK`, so cannot read the session. What it does not give is post-quantum *post-compromise security within the session*: after PQXDH the only fresh key material a session mixes in is the X25519 Diffie-Hellman of the Double Ratchet, so an attacker who obtains one device's session state and later breaks X25519 reads every message sent after the compromise, for as long as the session lasts. This specification adds the missing freshness: a sparse ML-KEM-768 ratchet, in the spirit of Signal's Sparse Post-Quantum Ratchet (SPQR) and the Triple Ratchet it is built on [SPQR, TR], reduced to what ParolNet's transport needs.

The design, in one paragraph. A session has an **epoch** number, 0 at establishment. Each epoch `e` has an **epoch key** `K_e`; `K_0` comes from `SK`, and `K_e` is the KDF of `K_{e-1}` and a fresh ML-KEM-768 shared secret `SS_e`. Every message says in its header which epoch it is under, and its message key is the KDF of the Double Ratchet's message key and that epoch's key. Epochs advance by a round trip: the epoch's **holder** generates an ML-KEM key pair and sends the encapsulation key in a message header; the peer, the **encapsulator**, encapsulates to it, derives `K_e`, moves to epoch `e` and sends the ciphertext in the header of its next message; the holder decapsulates, derives the same `K_e` and moves to `e`. Holders alternate (the responder holds the even epochs, starting with epoch 0 whose key was the PQXDH pre-key; the initiator holds the odd ones), only one epoch is ever in flight, and headers that may have been lost are repeated at the start of the next sending chain. The epoch key chain gives forward secrecy of the post-quantum part (an epoch key and the decapsulation key are deleted as soon as they have done their work) and post-compromise security (a completed epoch after the compromise has a shared secret the attacker never saw), and the per-message KDF makes every key hybrid: reading a message means breaking X25519 *and* ML-KEM.

Signal's SPQR splits each 1184-byte encapsulation key and 1088-byte ciphertext into erasure-coded chunks spread over many messages so that no single message grows much and no single loss stalls the ratchet [SPQR]. ParolNet does not chunk (section 8): its envelopes are padded to the buckets 256 / 1024 / 4096 / 16384 of PNP-001 §3.6, so an unchunked key or ciphertext moves two envelopes per epoch to the 4096 bucket and leaves every other message at its size, which an observer of the relay path already cannot tell from a long message; and ParolNet's paths (a reliable ordered data channel, or a sender-side queue that holds every message until it is delivered) lose and reorder messages rarely enough that repeating a header at the start of the next chain covers it.

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **ML-KEM-768**: the module-lattice key-encapsulation mechanism of FIPS 203 [FIPS203] at its 768 parameter set (security category 3): encapsulation key 1184 bytes, decapsulation key 2400 bytes (or its 64-byte seed `d || z`), ciphertext 1088 bytes, shared secret 32 bytes (FIPS 203 Table 3).
- **Post-quantum session**: a PNP-002 session whose shared secret `SK` was derived by PQXDH (PNP-002 §11). A **classical session** is one established by X3DH alone (PNP-002 §5.1); it does not run this ratchet.
- **Initiator**, **responder**: the two sides of the session as PNP-002 §3.2 and §3.3 name them (the sender of `HandshakeInit`, and of `HandshakeResponse`).
- **Epoch** `e`: a number starting at 0 for the session's first key and growing by one each time a fresh ML-KEM shared secret is mixed in. **Epoch key** `K_e`: the 32-byte key of epoch `e` (section 4).
- **Holder** of epoch `e`: the side that holds the ML-KEM decapsulation key of that epoch: the responder when `e` is even, the initiator when `e` is odd. The **encapsulator** of epoch `e` is the other side.
- **Current epoch** of a side: the highest epoch whose key it has derived. It sends under its current epoch.
- **Sending chain**: the Double Ratchet's sending chain of PNP-002 §5.7; its first message has `message_number` 0.
- **DR message key** `mk`: the key the Double Ratchet derives for a message (PNP-002 §5.4, the output of the chain step). **Message key** `mk'`: the key the AEAD uses, section 5.

## 3. Wire Format

### 3.1 The ratchet header

In a post-quantum session the ratchet header of every envelope (PNP-001 §3.1, element `[1]`) has six elements instead of three:

```
ratchet_header = CBOR Array(6 items):
  [0] ratchet_pub         : bstr(32)        -- as PNP-001 §3.1
  [1] prev_chain_len      : uint            -- as PNP-001 §3.1
  [2] msg_number          : uint            -- as PNP-001 §3.1
  [3] pq_epoch            : uint32          -- the epoch the message is under (section 5)
  [4] pq_ek               : bstr(1184) / null  -- an ML-KEM-768 encapsulation key for epoch pq_epoch + 1, or null
  [5] pq_ct               : bstr(1088) / null  -- the ML-KEM-768 ciphertext of epoch pq_epoch, or null
```

1. In a post-quantum session a sender MUST put all six elements in every ratchet header, with `pq_ek` and `pq_ct` null when the message carries none, and a receiver MUST reject an envelope of a post-quantum session whose ratchet header has any other number of elements, or whose `pq_ek` is neither null nor 1184 bytes, or whose `pq_ct` is neither null nor 1088 bytes. In a classical session the ratchet header has three elements and a receiver MUST reject one with more. **PNP-015-MUST-001** A session is one or the other from its handshake (PNP-002 §11.7), so the count is never ambiguous and nothing is negotiated per message.

The same six elements are carried wherever PNP-002 carries a Double Ratchet header in a post-quantum session: the elements `[3]` to `[5]` follow `message_number` in every encoding of the header.

### 3.2 Associated data

PNP-002 §5.7 (MUST-042) puts the Double Ratchet header into the AEAD associated data as a fixed 40-byte prefix, and PNP-001 §3.3 (MUST-007) follows it with the CBOR cleartext header. In a post-quantum session the three new elements are in the associated data too:

```
pq_header_bytes = pq_epoch (4 bytes, big-endian)
               || pq_flags (1 byte)        -- bit 0: pq_ek present; bit 1: pq_ct present; other bits 0
               || pq_ek    (1184 bytes, present iff bit 0)
               || pq_ct    (1088 bytes, present iff bit 1)

AD = ratchet_header_bytes (40 bytes, PNP-002 §5.7) || pq_header_bytes || upper_layer_ad
```

2. In a post-quantum session the sender and the receiver MUST build the associated data as `ratchet_header_bytes || pq_header_bytes || upper_layer_ad`, with `pq_header_bytes` built from the header as it was sent or as it arrived. **PNP-015-MUST-002** Every part has a length fixed by `pq_flags`, so the concatenation is unambiguous, and whoever alters an epoch number, strips a key or a ciphertext, or swaps one for another, makes the message fail authentication, after which PNP-002-MUST-041 leaves the session unchanged. The nonce is unchanged (`N-SESSION`, PNP-001 §9).

### 3.3 Sizes

With `pq_ek` and `pq_ct` null the header grows by 3 bytes for epochs up to 23 and by at most 7 bytes for any epoch (the CBOR of a uint32 and two nulls); a header carrying an encapsulation key grows by 1189 bytes and one carrying a ciphertext by 1093 (vectors/PNP-015/pq_ratchet.json). Section 8 puts these against the padding buckets.

## 4. Keys

### 4.1 Epoch keys

```
K_0 = HKDF-SHA-256(
    salt = 32 zero bytes,
    ikm  = SK,                                   -- the PQXDH secret, PNP-002 §11.4
    info = "ParolNet_PQ_epoch_v1" || 0x00000000,
    len  = 32)

K_e = HKDF-SHA-256(                               -- e >= 1
    salt = K_{e-1},
    ikm  = SS_e,                                 -- the ML-KEM-768 shared secret of epoch e
    info = "ParolNet_PQ_epoch_v1" || e (4 bytes, big-endian),
    len  = 32)
```

3. Both sides MUST derive `K_0` from `SK` exactly so when the session is established, and `K_e` from `K_{e-1}` and `SS_e` exactly so when they obtain `SS_e` (the encapsulator from encapsulation, the holder from decapsulation). **PNP-015-MUST-003** The chain makes `K_e` depend on every shared secret so far and on `SK`; an attacker who learns one `K_e` learns nothing of `K_{e-1}` (HKDF is one way in its salt), and nothing of `K_{e+1}` without `SS_{e+1}`.

### 4.2 Message keys

The Double Ratchet derives `mk` for a message as PNP-002 §5.4 says (the output of a chain step, `ParolNet_msg_key`). The key the AEAD uses is

```
mk' = HKDF-SHA-256(
    salt = 32 zero bytes,
    ikm  = mk || K_e,                            -- e = the message's pq_epoch
    info = "ParolNet_PQ_msg_key_v1",
    len  = 32)
```

4. In a post-quantum session a sender MUST encrypt every message under `mk'` derived from the DR message key and the key of the epoch named in the message's `pq_epoch`, and a receiver MUST decrypt under the same; `mk` MUST NOT be used as an AEAD key in a post-quantum session. **PNP-015-MUST-004** This is the hybrid step: `mk` is secret as long as X25519 is (and the handshake's secret, which under PQXDH is already hybrid), `K_e` as long as ML-KEM-768 is, and HKDF-Extract on their concatenation is pseudorandom if either input is [TR §1; RFC 10024 §4.3 uses the same concatenation for TLS]. Skipped message keys (PNP-002 §5.8) are stored as the Double Ratchet derives them, `mk`, and combined with the epoch key when their message arrives: the epoch is in that message's header.

### 4.3 What a side keeps

5. A side MUST keep the key of its current epoch and of the `PQ_EPOCHS_KEPT` = 2 epochs before it, and MUST securely erase every older epoch key; it MUST erase the decapsulation key of an epoch as soon as it has decapsulated the epoch's ciphertext, and MUST erase `SS_e` as soon as `K_e` is derived. **PNP-015-MUST-005** Two previous epoch keys are kept for late messages (section 6.4): a message that arrives after its epoch has been superseded twice can no longer be decrypted, like a message whose skipped key was evicted (PNP-002-MUST-044). The decapsulation key lives from the moment the holder sends the encapsulation key until the ciphertext arrives, and no longer: this is the window in which a compromise of the holder exposes the next epoch's secret (section 9).

6. Every secret of this ratchet (epoch keys, shared secrets, decapsulation keys or their seeds, and the ciphertext until it has been sent for the last time) MUST be held in memory that is zeroized on release and MUST be securely erased when the session closes (PNP-002-MUST-028). **PNP-015-MUST-006** A decapsulation key MAY be stored as its 64-byte seed `d || z` (FIPS 203 §7.1 allows the seed to stand for the key; it is then the key material and is handled as such). **PNP-015-MAY-002**

## 5. The Epoch Protocol

### 5.1 State

In addition to the Double Ratchet state, a post-quantum session holds:

| Field | Meaning |
|---|---|
| `epoch` | the current epoch `e` (section 2); 0 after the handshake |
| `K[e], K[e-1], K[e-2]` | epoch keys (§4.3) |
| `pending_dk` | holder of `e+1`: the decapsulation key (or seed) while the encapsulation key is out; else none |
| `pending_ek` | holder of `e+1`: the encapsulation key to repeat (§5.4); else none |
| `pending_ct` | encapsulator of `e`: the ciphertext to repeat until the holder has shown it has it (§5.4); else none |
| `peer_epoch` | the highest `pq_epoch` of a message from the peer that authenticated; 0 at first |
| `count`, `epoch_started` | messages sent and received under `epoch`, and when it began (for §5.2) |
| `held` | envelopes waiting for an epoch key (§6.3), at most `PQ_MAX_HELD` |

The holder of epoch `e+1` is known from `e` alone (section 2), so no field records roles.

### 5.2 Starting an epoch (the holder)

The holder of epoch `e+1` starts it. It may do so only once epoch `e` is **complete in its view**: as the encapsulator of `e` it has received a message from the peer with `pq_epoch` ≥ `e` (its `pending_ct` is gone), or `e` = 0. Since the holder of `e+1` is the encapsulator of `e` (parities alternate), "epoch `e` complete" always means exactly that, and the peer, which holds `e`, is at epoch `e` by then.

7. A side MUST NOT start an epoch while it is the holder of a pending one (`pending_dk` set) or the encapsulator of one it has not seen the peer reach (`pending_ct` set), MUST NOT start an epoch it does not hold (section 2), and MUST NOT start epoch `e+1` before its current epoch is `e`. **PNP-015-MUST-007** At most one epoch is therefore ever in flight in a session, in either direction, and no two encapsulation keys cross.

8. When it is allowed to start epoch `e+1`, the holder MUST do so with the next message it sends once `count` ≥ `PQ_EPOCH_MESSAGES` = 50 or `epoch_started` is `PQ_EPOCH_AGE` = 24 hours ago or more, and MAY do so with any earlier message. **PNP-015-MUST-008** To start it, the holder generates a fresh ML-KEM-768 key pair with `ML-KEM.KeyGen` (FIPS 203 Algorithm 19), keeps the decapsulation key as `pending_dk` and the encapsulation key as `pending_ek`, and puts the encapsulation key in `pq_ek` of that message, whose `pq_epoch` is still `e`. The schedule bounds how long a compromise stays useful (section 9); starting earlier buys more freshness for more bytes (section 8), and an implementation MAY choose a shorter schedule. **PNP-015-MAY-001** The holder MUST NOT send a message only to carry an encapsulation key: a key waits for a message the layer above sends. **PNP-015-MUST-009** (A session in which nothing is sent has nothing to protect; the ratchet advances in conversation, as the DH ratchet does.)

### 5.3 Answering (the encapsulator)

9. A receiver that authenticates a message whose header carries `pq_ek` MUST act on it only if all of these hold: the message's `pq_epoch` equals the receiver's current epoch `e`; the receiver is the encapsulator of `e+1` (that is, the sender holds `e+1` by parity); and the receiver has no `pending_ct`. Any other `pq_ek` (a repeat of a key already answered, a key for an epoch the receiver has left, a key from the side that does not hold `e+1`) MUST be ignored without change of state; the message itself is processed as usual. **PNP-015-MUST-010** The repeat case is the normal one after a lost header (§5.4): the holder repeats the key until it sees the ciphertext, and the encapsulator, already at `e+1`, drops the repeats.

10. Before encapsulating, the encapsulator MUST run the encapsulation key check of FIPS 203 §7.2 (type check: 1184 bytes; modulus check) on the key as received; a key that fails it MUST be treated as an unrecoverable error of the session (PNP-002 §4: the session is closed and the layer above told), since the key arrived in an authenticated message and an honest peer never sends one. **PNP-015-MUST-011**

11. To answer, the encapsulator MUST run `ML-KEM.Encaps` (FIPS 203 Algorithm 20) on the checked key with fresh randomness, derive `K_{e+1}` from the shared secret (MUST-003), erase the shared secret, set its current epoch to `e+1`, keep the ciphertext as `pending_ct`, and put the ciphertext in `pq_ct` of the next message it sends, which, like every message it sends from then on, has `pq_epoch` = `e+1`. **PNP-015-MUST-012** All of this is committed together with the authenticated message that carried the key (PNP-002-MUST-041): a message that fails authentication starts nothing.

The encapsulator moves to `e+1` before the holder has the ciphertext. Its messages under `e+1` reach a holder that cannot read them until the ciphertext does: that is why the first of them carries it, why it is repeated (§5.4), and why the holder holds what arrives early (§6.3).

### 5.4 Completing (the holder), and repeats

12. A holder that receives a message with `pq_epoch` = `e+1`, where `e` is its current epoch and it holds `e+1` with `pending_dk` set, and whose header carries `pq_ct`, MUST run the decapsulation input check of FIPS 203 §7.3 (1088 bytes) and `ML-KEM.Decaps` (Algorithm 21) with `pending_dk`, derive the candidate `K_{e+1}` (MUST-003), and attempt to authenticate the message under the message key of §4.2 with that candidate; if the message authenticates, the holder MUST commit, with the message, its current epoch `e+1`, the key `K_{e+1}`, and the erasure of `pending_dk`, `pending_ek` and the shared secret; if it does not, the holder MUST discard the candidate key and change nothing (PNP-002-MUST-041). **PNP-015-MUST-013** ML-KEM decapsulation never fails: a ciphertext that was not made for this key yields an unrelated secret by implicit rejection (FIPS 203 Algorithm 18), and the message then fails authentication, which is the check.

13. The encapsulator MUST put `pending_ct` in `pq_ct` of (a) the first message it sends after encapsulating and (b) the first message it sends after any message from the peer authenticates whose `pq_epoch` is below the encapsulator's current epoch, and MUST clear `pending_ct` when a message from the peer with `pq_epoch` ≥ `e+1` authenticates. The holder MUST put `pending_ek` in `pq_ek` of the first message of every sending chain it starts while `pending_ek` is set, and MUST NOT put it anywhere else. **PNP-015-MUST-014**

    Why (b) and not "the first message of every later sending chain", which v0.1 said. A new sending chain starts only when the peer's ratchet key changes (PNP-002 §5.4), and the holder's ratchet key changes only when it has decrypted a message of ours. Once the message that carried the ciphertext is lost, it cannot: everything we send after it is under `e+1`, which it cannot read until it has the ciphertext, so it holds those messages (§6.3), its ratchet key never changes, no sending chain of ours ever restarts, the ciphertext is never repeated, and the epoch never completes; the holder's nudge (SHOULD-001) does not help by itself, since it arrives under the holder's unchanged key. (b) breaks the cycle: a message from the holder under an epoch below ours is the holder's authenticated word that it has not completed the epoch, and our next message repeats the ciphertext. The chain-start case is a consequence: a new chain follows an authenticated message from the peer, which either clears `pending_ct` or triggers (b). A peer that has the ciphertext drops the repeat (MUST-010; the holder, at `e+1`, has no `pending_dk`, so MUST-013 does not fire on a repeated ciphertext, and the message is processed as usual). The cost is one 1088-byte header per holder message that crossed the ciphertext: in the common case the holder's next message is under `e+1` (nothing was lost) and no repeat is sent; after a loss, one; while the holder keeps sending under `e` because the repeat is on its way, one per batch of its messages (section 8).

14. A side MUST set `pq_epoch` of every message to its current epoch, and MUST set `peer_epoch` to the highest `pq_epoch` of a message from the peer that has authenticated. **PNP-015-MUST-015** `peer_epoch` is how the encapsulator learns that the holder completed the epoch (rule 13) and how the holder of the next one knows it may start (rule 7).

### 5.5 Both ends, in order

For epoch `e+1`, with H its holder and E the encapsulator (E holds `e`, and completed it as rule 7 says):

```
H  (at e)   sends  [pq_epoch = e,   pq_ek = EK_{e+1}]          -- §5.2; KeyGen; pending_dk, pending_ek
E  (at e)   checks EK, Encaps -> (CT, SS); K_{e+1}; moves to e+1   -- §5.3; pending_ct = CT
E  (at e+1) sends  [pq_epoch = e+1, pq_ct = CT]                -- §5.4 rule 13; mk' under K_{e+1}
H  (at e)   Decaps -> SS; K_{e+1}; authenticates; moves to e+1  -- §5.4 rule 12; pending_dk erased
H  (at e+1) sends  [pq_epoch = e+1]                             -- E clears pending_ct on receipt
E           may now start e+2, which it holds                   -- §5.2
```

If E's message with `CT` is lost, H stays at `e`, holds whatever E sends next (under `e+1`, §6.3) and, after `PQ_HOLD_NUDGE`, sends an empty CONTROL under `e` (SHOULD-001); that message authenticates at E with `pq_epoch` = `e` < `e+1`, so E's next message (an empty CONTROL if nothing is queued) carries `CT` again (rule 13 (b)); H decapsulates, moves to `e+1`, and processes what it held.

### 5.6 Limits

15. `pq_epoch` is a uint32 and an epoch number MUST NOT exceed `MAX_PQ_EPOCH` = 2^24: a holder whose current epoch is `MAX_PQ_EPOCH` MUST NOT start another, and a receiver MUST reject a message whose `pq_epoch` is above `MAX_PQ_EPOCH`, before any other processing and without change of state. Epoch arithmetic is checked, never wrapping (PNP-002-MUST-047 applies). **PNP-015-MUST-016** An epoch is at least one round trip, so no session reaches the limit; it exists so that the field has a range, as the chain counters do (PNP-002 §5.9).

## 6. Receiving

### 6.1 Classification

A receiver in a post-quantum session, after the checks of MUST-001 and MUST-016 and before it touches the Double Ratchet, reads `pq_epoch` of the message, `p`, against its current epoch `e`:

| `p` | Action |
|---|---|
| `e - 2` ≤ `p` ≤ `e` | decrypt under `K_p` (§4.2); the DR processes the message as PNP-002 §5.7 says |
| `p` = `e + 1`, `pq_ct` present, this side holds `e+1` with `pending_dk` | MUST-013: decapsulate and try |
| `p` = `e + 1`, otherwise | hold (§6.3) |
| `p` < `e - 2`, or `p` > `e + 1` | reject, no change of state |

16. A receiver MUST classify every message of a post-quantum session this way, MUST reject (without change of state) a message whose epoch is more than one ahead of its own or more than `PQ_EPOCHS_KEPT` behind, and MUST NOT advance any state for a message it holds. **PNP-015-MUST-017** A message two epochs ahead cannot come from an honest peer: the peer reaches `e+2` only after this side reached `e+1` (rule 7).

### 6.2 Atomicity

17. Everything this ratchet changes on receipt (the current epoch, epoch keys, `pending_*`, `peer_epoch`, `count`, the release of held messages) MUST be committed only together with the Double Ratchet state of a message that authenticated, and nothing MUST change for one that did not (PNP-002-MUST-041 extended to this state). **PNP-015-MUST-018**

### 6.3 Held messages

A message under epoch `e+1` can arrive before the message that lets this side derive `K_{e+1}`: the holder gets the encapsulator's second message of the epoch before the first (reordering), or after the first was lost. Such a message cannot be authenticated yet; it is held, and processed when `K_{e+1}` exists.

18. A receiver MUST hold at most `PQ_MAX_HELD` = 16 envelopes per session, evicting the oldest when a new one has to be held and the queue is full; MUST process the held envelopes, in the order held, as soon as a message commits the epoch they wait for, each as a newly arrived envelope (so that each is classified, authenticated and committed, or rejected, on its own); and MUST discard them all when the session closes. **PNP-015-MUST-019** A held envelope is unauthenticated data from the path: holding it costs memory, bounded here (16 envelopes of at most 16384 bytes), and nothing else, and a flood of them evicts genuine ones, which is a loss the path could inflict anyway by dropping them.

19. A holder with a `pending_dk` that has held a message for `PQ_HOLD_NUDGE` = 5 seconds, and has nothing to send, SHOULD send a CONTROL message (PNP-001 §3.4, 0x03) with no content, padded like any message, under its current epoch: by rule 13 (b) that tells the encapsulator the ciphertext has not arrived. An encapsulator whose repeat is due (rule 13 (b)) and which has nothing queued to send SHOULD send such an empty CONTROL message at once to carry it, rather than wait for the layer above. **PNP-015-SHOULD-001** The nudge carries nothing and starts no chain; it is the signal. The repeat has to be *sent*, and only the encapsulator can send it, so both halves are needed: without the first, the encapsulator learns of the loss only when the holder's user writes something; without the second, the repeat waits for the encapsulator's user. Either way the held messages are delivered when the ciphertext is, and nothing is lost but time.

### 6.4 Late messages

A message under an epoch this side has left (`p` < `e`) is decrypted under the kept key `K_p` (MUST-005) and otherwise handled as a late or skipped message of the Double Ratchet (PNP-002 §5.8): nothing about epochs changes for it. One kept epoch would cover a message delayed across one epoch boundary; two cover a message delayed while the next epoch, a round trip later, also completed. Since an epoch is at least 50 messages or 24 hours (rule 8) on an honest schedule, a message later than two epochs is as lost as one whose skipped key was evicted.

## 7. The Session Around the Ratchet

### 7.1 Establishment

20. A post-quantum session MUST start at epoch 0 with `K_0` (MUST-003), `peer_epoch` 0, no pending state and an empty hold queue, on both sides when the Double Ratchet is initialized (PNP-002-MUST-020); the first Double Ratchet message (PNP-002-MUST-021) is under epoch 0. **PNP-015-MUST-020** Epoch 0's shared secret is the PQXDH one: the responder was its holder (its PQ pre-key), the initiator its encapsulator, which is why the initiator holds epoch 1.

21. A classical session MUST NOT carry `pq_epoch`, `pq_ek` or `pq_ct` and MUST NOT derive message keys as §4.2 says; it is the Double Ratchet of PNP-002 as it stands. A classical session is not upgraded in place: a post-quantum session with that peer is a new handshake (PNP-002 §11.7). **PNP-015-MUST-021**

### 7.2 Rekeying, closure, identity rotation

PNP-002 §5.5 (the `RekeyMessage`, which folds a DH with a new signed pre-key into the root key) is unchanged and does not touch epochs; the post-quantum freshness it would add is what this ratchet provides. Closure (PNP-002 §5.6) erases this state with the rest (MUST-006). Identity rotation (PNP-002 §8) keeps the session, and with it the epoch state: the ratchet does not restart.

### 7.3 Multi-device fan-out

Under PNP-014 a session is between two devices, and a message to a contact is encrypted once per device of the contact (PNP-014 §9.3) and once per sibling (§9.4). Each of those sessions runs its own epoch protocol: its own keys, holders, schedule and headers.

22. The epoch state of a session MUST be kept per `(PeerId, device_id)` session (PNP-014-MUST-066), and a fanned-out message MUST carry, in each envelope, only the `pq_ek` or `pq_ct` that the session of that envelope is due to carry. **PNP-015-MUST-022** A device that talks to eight devices of a contact runs eight ratchets, and an epoch of one has no effect on the others.

### 7.4 Backups and restored state

23. Epoch keys, decapsulation keys and pending ciphertexts are session state and MUST NOT be written to a backup (PNP-014-MUST-084 already excludes sessions); a restored device opens new sessions (PNP-014-MUST-085), and so starts at epoch 0 of each. **PNP-015-MUST-023** PNP-002 §5.9's warning about sending from an older copy of a session applies here with one more consequence: an old copy that still holds a `pending_dk` would complete an epoch the live session completed differently, and the two copies would then disagree on every later key.

### 7.5 Persistence

24. An implementation that persists sessions MUST persist the epoch state with the Double Ratchet state of the session, in the same encrypted store and in the same transaction, so that the two never disagree, and MUST reject on restore a session whose epoch state is inconsistent (an epoch above `MAX_PQ_EPOCH`, a `pending_dk` without `pending_ek` or the reverse, both `pending_dk` and `pending_ct` set). **PNP-015-MUST-024** Held envelopes need not be persisted: a lost held message is repeated by the peer (rule 13) or lost as any message in flight at a restart is.

## 8. Cost

A post-quantum session adds, over a classical one:

| Where | Bytes | How often |
|---|---|---|
| ratchet header, no key or ciphertext | +3 (epoch ≤ 23), at most +7 | every message |
| ratchet header with `pq_ek` | +1189 | one message per epoch, plus repeats after a loss |
| ratchet header with `pq_ct` | +1093 | one message per epoch, plus repeats after a loss |
| repeat of `pq_ct` after a holder message crossed it (rule 13 (b)) | +1093 | once per batch of holder messages sent under the old epoch while the ciphertext was in flight; normally none, one after a loss |
| associated data (not on the wire) | +5, +1189, +1093 | as above |
| session state | 3 epoch keys (96 bytes); while an epoch is in flight, a 64-byte seed and a 1184-byte key, or a 1088-byte ciphertext | — |
| computation | one `KeyGen` and one `Decaps` (holder), one `Encaps` (encapsulator) per epoch; one HKDF per message | — |

**Against the padding buckets (PNP-001 §3.6).** Every envelope is padded to 256, 1024, 4096 or 16384 bytes. The 3 bytes of a plain header move an envelope to the next bucket only when it was within 3 bytes of a bucket boundary, which for the 256-byte bucket means a text body about 3 bytes shorter fits (a short text envelope is about 205 bytes plus its body). An envelope that carries a key or a ciphertext is at least 1130 bytes and lands in the 4096 bucket when its classical size was up to about 2900 bytes, and in the 16384 bucket otherwise. On the schedule of rule 8 that is two envelopes per 50 messages moved from (typically) the 256 bucket to the 4096 one: 2 × 3840 / 50 ≈ 154 bytes per message amortized, against the 1024 and 4096 bytes a single long message costs at any time. An observer of the path sees two 4096-byte envelopes per epoch where it would have seen smaller ones, which it cannot tell from a message of a few kilobytes or from a file-transfer offer; section 10 says what it learns.

**Why not chunk.** SPQR's erasure-coded chunks [SPQR] serve a transport in which every message is a separate datagram that may be lost and must stay small. ParolNet's messages are envelopes of fixed buckets on a reliable, ordered data channel (PNP-001 §10.5) or in a sender-side queue drained in order (PNP-014 §9.3); loss is the exception, handled by rule 13's repeat, and a 1184-byte key costs one bucket step. Chunking would spread the key over 5 to 40 envelopes, make every one of them carry state, require the receiver to assemble before it can act, and still need the repeat rule for the chunks that were lost. The bucket is the cheaper mechanism here, and the specification stays small enough to verify. An implementation that wants more freshness starts epochs more often (MAY-001); it cannot chunk, since the header encoding of §3.1 has no place for a chunk (MUST-001).

## 9. Security Considerations

**What the ratchet adds, and when.** Let an attacker obtain one side's complete session state at some moment (keys of the Double Ratchet and of this ratchet), and later also be able to break X25519 (a cryptographically relevant quantum computer) but not ML-KEM-768. Without this ratchet that attacker reads every message of the session sent after the compromise, for as long as the session lasts: the only freshness the Double Ratchet mixes in is X25519, whose outputs the attacker computes from the ratchet keys in the headers. Messages sent *before* the compromise stay safe even then: their chain and message keys were deleted, the root chain's earlier states cannot be computed from a later one (HKDF is one way), and the chain's start, `SK`, is protected by PQXDH; forward secrecy against this attacker therefore comes from PQXDH and the Double Ratchet's deletions, not from this specification. What this specification adds is the healing: messages after the first epoch that **completes after the compromise** (both a fresh `KeyGen` and a fresh `Encaps` happened after it) are under an epoch key the attacker cannot derive: `K_{e+1}` needs `SS_{e+1}`, and the attacker has neither the fresh decapsulation key (if the holder was compromised before it generated it) nor the ciphertext's randomness (if the encapsulator was); this is post-compromise security of the post-quantum part, within one epoch (at most 50 messages or 24 hours of conversation, rule 8) of the compromise ending. The erasure of old epoch keys (MUST-005) keeps a later compromise from reaching back through `K_e`: with the two kept keys gone, a message's `mk'` needs a `K_e` that no longer exists anywhere.

**The window.** From the moment the holder sends an encapsulation key until it decapsulates, its state holds the decapsulation key; a compromise in that window gives the attacker `SS_{e+1}` once the ciphertext passes, and epoch `e+1` is then no healing. The next epoch is. A compromise that persists (malware that stays) is outside what any ratchet repairs (THREAT_MODEL §4).

**Hybrid, not replacement.** The message key (§4.2) needs both `mk` and `K_e`. An attacker who breaks ML-KEM-768 but not X25519 is where the Double Ratchet was before this specification; one who breaks X25519 but not ML-KEM is where the paragraphs above put it; neither reads a message alone. The HKDF combination of two secrets, one of which may be known to the attacker, is the construction of RFC 10024 §4.3 for TLS 1.3 and of the Triple Ratchet [TR]; X-Wing [XWING §6] discusses when a KEM's ciphertext must also go into such a combiner and why ML-KEM-768's need not, which is why `SS_e` is mixed in alone and the ciphertext is bound by the associated data (MUST-002) instead.

**Authentication of the ratchet material.** `pq_ek` and `pq_ct` travel in the clear but in the associated data, under the message key of a message that only the peer can produce. The path cannot substitute a key (it would have to forge the AEAD), and a substituted key would in any case only make the next epoch's messages unreadable to the honest holder, not readable to the attacker, since the epoch key still chains from `K_e`. The ratchet is not signed and adds nothing non-repudiable (PNP-002-MUST-035): a key or ciphertext is as deniable as the message that carries it.

**Randomness.** `KeyGen` and `Encaps` take fresh randomness (FIPS 203 §3.3). A side whose generator repeats produces an epoch the attacker may know; the other side's contribution (the other role in the next epoch) is what then restores secrecy, as in the DH ratchet.

**Decapsulation key handling.** The key, or its seed, is key material (FIPS 203 §7.1): zeroized, never logged, never backed up (MUST-006, MUST-023).

**Downgrade.** There is none within a session: a post-quantum session carries the three elements in every header (MUST-001), and whether a session is post-quantum is decided by the handshake, where PNP-002 §11.7 governs the fallback and the user sees it.

## 10. Privacy Considerations

An observer of the path (a relay, the network) sees that an envelope is in the 4096 bucket where the session's envelopes were mostly in the 256 one, about twice per epoch. It cannot tell that envelope from a long text, a file-transfer offer, or a device-list push, all of which land in the same bucket; and it cannot tell a post-quantum session from a classical one by the three extra header bytes, which are inside the bucket. What it can do is count: a session in which 4096-byte envelopes appear in pairs every 50 messages is likely post-quantum. Nothing in this specification hides that, and the metadata statement of THREAT_MODEL §5 (sizes to the bucket, and timing) already concedes it. The epoch number is in the ratchet header, which relays see; it says how many epochs the session has had, which with the schedule of rule 8 is roughly how long or how busy it has been, information the relay has from the envelopes themselves.

## 11. Parameters

| Parameter | Value | Where |
|---|---|---|
| KEM | ML-KEM-768 (FIPS 203) | §2 |
| `PQ_EPOCH_MESSAGES` | 50 | §5.2 |
| `PQ_EPOCH_AGE` | 24 h | §5.2 |
| `PQ_EPOCHS_KEPT` | 2 | §4.3 |
| `PQ_MAX_HELD` | 16 envelopes | §6.3 |
| `PQ_HOLD_NUDGE` | 5 s (SHOULD) | §6.3 |
| `MAX_PQ_EPOCH` | 2^24 | §5.6 |
| `pq_flags` | bit 0 `pq_ek`, bit 1 `pq_ct` | §3.2 |
| KDF labels | `ParolNet_PQ_epoch_v1`, `ParolNet_PQ_msg_key_v1` | §4 |

## 12. Cross-Protocol References

| Spec | Relation |
|---|---|
| PNP-001 (Wire Protocol) | The ratchet header gains elements `[3]` to `[5]` in a post-quantum session (§3.1 there); the AAD's ratchet-header part grows with them (§3.3 there, MUST-007 applied through MUST-002 here); bucket sizes (§3.6) and the cost of section 8. |
| PNP-002 (Handshake) | PQXDH (§11) gives `SK`, and so `K_0`, and decides whether a session is post-quantum (§11.7); the Double Ratchet (§5.4 to §5.9) is wrapped unchanged; MUST-041 and MUST-042 extend to the epoch state and the new header elements. |
| PNP-003 (Bootstrap) | A session from a bootstrap is post-quantum when its bundle was (PNP-002 §11.8). |
| PNP-010 (File Transfer) | File keys travel in offers inside the session; a post-quantum session gives them its protection. |
| PNP-011 (Calls) | Call signals travel inside the session; the media keys are DTLS's (PNP-011 §5.2). |
| PNP-014 (Multi-Device Accounts) | One ratchet per device-pair session (§7.3); no session, so no epoch state, in a backup (§7.4). |
| THREAT_MODEL.md | §8 states what is and is not post-quantum per path. |

## 13. References

- [FIPS203] NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, FIPS 203, August 2024. Algorithms 16 to 21; §7.1 to §7.3 (input checks); Table 3 (sizes).
- [PQXDH] E. Kret, R. Schmidt, *The PQXDH Key Agreement Protocol*, Signal, revision 3, 2023-05-24 (last updated 2024-01-23). https://signal.org/docs/specifications/pqxdh/
- [SPQR] G. Connell, R. Schmidt, *Signal Protocol and Post-Quantum Ratchets*, Signal blog, 2025-10-02. https://signal.org/blog/spqr/
- [TR] Y. Dodis, D. Jost, S. Katsumata, T. Prest, R. Schmidt, *Triple Ratchet: A Bandwidth Efficient Hybrid-Secure Signal Protocol*, IACR ePrint 2025/078 (EUROCRYPT 2025). https://eprint.iacr.org/2025/078
- [RFC10024] K. Kwiatkowski, P. Kampanakis, B. Westerbaan, D. Stebila, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, RFC 10024, August 2026. §4.3 (shared secret as the concatenation of the ML-KEM and X25519 secrets), §6.
- [XWING] D. Connolly, P. Schwabe, B. Westerbaan, *X-Wing: general-purpose hybrid post-quantum KEM*, draft-connolly-cfrg-xwing-kem-09, September 2025. §5.3 (combiner), §6 (why ML-KEM-768's ciphertext can be left out of it).

## 14. Test Vectors

`specs/vectors/PNP-015/pq_ratchet.json` gives, from the PQXDH secret of `vectors/PNP-002/pqxdh.json`: `K_0`; two epochs (the ML-KEM-768 keys from fixed seeds `d || z`, the ciphertexts and shared secrets from a fixed `m`, `K_1` and `K_2`); the message key of a fixed DR message key under epoch 0 and epoch 1; the associated-data prefixes of a header with and without a key or a ciphertext; and the CBOR ratchet headers with their sizes. ML-KEM values are what FIPS 203's internal algorithms (16 and 17) give for those seeds, as RustCrypto `ml-kem` 0.3.4 computes them; an implementation that follows FIPS 203 reproduces every value.
