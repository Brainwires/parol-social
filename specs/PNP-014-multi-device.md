# PNP-014: Multi-Device Accounts

### Status: DRAFT
### Version: 0.6
### Date: 2026-12-07

---

## Changelog

**v0.6 (2026-12-07) — Calls on several devices: a decline, a late offer, liveness of a sibling's call (phase-4c implementation)**

- §10 said what the first `answer` does and what the caller's timeout does, and nothing about a `reject` from one of several ringing devices, nor about a caller's `hangup` before any answer. A caller that ended the call on the `reject` would leave the other devices ringing until their own 60-second timer and then record a missed call the user had declined; one that kept ringing the rest would turn "decline" into "decline on this device only", which a busy `reject` (busy is per account, item 4, so every device of the account sends it) cannot mean. New clause **PNP-014-MUST-113** (item 2a): before an answer every `hangup` of the caller goes to every device it offered to; the first `reject` before an answer ends the call as declined and the caller sends `hangup` to the other devices; after an answer won, a `reject` or `hangup` from any other device is ignored (it is not a signal of the call the caller holds).
- The caller's `offer` and a sibling's `answeredElsewhere` travel in different sessions, over different connections, with no order between them: a device can learn that its sibling took a call before that call's offer reaches it. Item 4 then counts the account busy and PNP-011-MUST-009 would answer the offer with a `reject` and record nothing. New clause **PNP-014-MUST-114** (item 3): a device that holds a call id as answered elsewhere does not ring for, and does not answer, an `offer` of it that arrives later.
- SHOULD-007 (stop counting a sibling's call after 2 minutes without word from the sibling) gave no way to hear from a sibling during a long call: nothing in §10 is sent between `answeredElsewhere` and `endedElsewhere`, so every call longer than 2 minutes would stop making the account busy. The clause (same identifier) now says that a verified data connection with the sibling counts as hearing from it; only a sibling that is gone for 2 minutes stops counting.
- MUST count: 114.

**v0.5 (2026-12-07) — How the link exchange travels and which session the grant rides (phase-4b implementation)**

- §6.3 said that L's first envelope to N is processed "exactly as PNP-001 §5.3.1 processes a bootstrap-completing envelope, with `ls` in the place of `seed`". That cannot be done: step 4 of PNP-001 §5.3.1 builds the candidate responder session from BS **and the presenter's `ratchet_secret`**, whose public half PNP-003's QR payload carries as `rk`; the LinkPayload (§6.1) has no ratchet key, so the new device has nothing to build the session from. Nor would a session derived from `ls` alone protect what follows it: whoever saw the code and sits on the path can run one such session with each side and pass the LinkHandshakes and confirmations through unchanged (the proofs bind `dk`, `ek` and the nonce, not the session's ratchet keys), the SAS matches on both screens, and the `Grant` — which carries the account secret when N is link-capable (MUST-042) — would be read in the middle. **PNP-014-MUST-033** is restated (same identifier): on the direct channel the link messages travel as `link` frames (new in §4.5), outside any envelope, as the device handshake of §9.2 already does (MUST-103); they carry only public keys, nonces and MACs under LS. New clause **PNP-014-MUST-112** (§6.5): once both confirmations have verified, N opens the own-device session as the initiator of the §9.2 handshake on the certified bundle L sent in LINK_INIT, so that the session is keyed by the device keys the SAS authenticated; L sends `Grant` and `State` only in that session, and only after the channel binding of PNP-001 §10.5.1 has verified in it. The sentence of §6.5 that called the grant's session "the PNP-002 session the link handshake produced (MUST-033)" now says this. Linking in the relay profile, which has no direct channel, is not specified by this version (§6.3).
- §6.7: the row "SHOWING, an envelope that does not authenticate: drop it, keep the pending link" contradicted MUST-034 (a proof that fails aborts the attempt and erases LS and `ls`); with link frames a LINK_INIT authenticates by its proof alone, so the row now follows MUST-034. The new device's state machine gains OPENING (its HandshakeInit sent) between SAS_PENDING and AWAITING_GRANT, and the linker's SESSION between SAS_PENDING and GRANTING. §6.6 says what a client that made an account at its first start (MUST-016) does when the user links it instead: it may be linked only while that account has no contact and no other device, and the account it made is discarded when the grant is installed.
- MUST count: 112.

**v0.4 (2026-12-05) — ML-KEM-1024 pre-keys (PNP-002 v0.12)**

- No clause changes. The post-quantum pre-keys of the `DevicePreKeyBundle` (§3.4) are ML-KEM-1024 keys of 1568 bytes (were ML-KEM-768, 1184 bytes), as PNP-002 v0.12 §11.1 now defines them; the AD of a device-pair PQXDH (§9.2) carries `kem_id` 0x02. A device bundle with eight classical and four one-time PQ pre-keys and the certificate is under 9 KiB as CBOR, inside the 16384 bucket wherever it travels as an envelope; the reference client's `identity` frame (§4.5) takes a bundle of up to 16384 bytes. Pre-keys stored under v0.3 (ML-KEM-768 seeds) are refused when read, not reinterpreted: a 64-byte seed is also a valid ML-KEM-1024 seed and would give a key other than the one signed.

**v0.3 (2026-12-05) — Post-quantum notes from the phase-3 implementation**

- No clause changes. §9.7 states what PNP-002 §11 already implies for a single-device peer of a revision before PNP-002 §11 (a classical bundle, X3DH only): by PNP-002-MUST-058 it pairs only as the responder of the PNP-002 handshake, and by PNP-002-MUST-060 only where the device's `pq_policy` is `allowed`; that refusal is for the missing post-quantum key and so does not contradict MUST-107. §12's introduction says that `docs/web-port/backup.md` format 2 carries no session (format 1 did; its sessions are ignored on import, MUST-084). The Implementation Note says what is implemented.

**v0.2 (2026-12-04) — Post-quantum pre-keys per device (PNP-002 §11, PNP-015)**

- The `DevicePreKeyBundle` (§3.4) carries the post-quantum pre-keys of PNP-002 §11.1 (`pqspk`, `pqspk_id`, `pqopks`, before `cert`), signed by the device key as PNP-002 §11.2 says; a session between devices (§9.2) is established by PQXDH. The `DeviceEntry` of a device list gains an OPTIONAL `pq` flag (§3.3; bit 1 of the entry's `flags` byte in the signing input, which was reserved as 0) that says the device publishes post-quantum bundles; a contact that holds the list refuses a classical bundle from such a device (PNP-002-MUST-061), so a relay cannot make a post-quantum device look classical. New clauses **PNP-014-MUST-111** (the issuer sets `pq` from what the device publishes) and **PNP-014-SHOULD-013** (a device that starts publishing PQ pre-keys asks for a new list). Existing lists and vectors are unchanged: an entry without `pq` has bit 1 clear. Each device-pair session runs its own PNP-015 ratchet (§9.1); no session, so no epoch state, is in a backup (§12). MUST count: 103.

**v0.1 (2026-12-04) — Initial draft**

- One account, several devices, without a server that holds anything about the account: the identity key of PNP-002 becomes the *account key*, each device gets a key of its own, the account key certifies devices and signs a versioned device list that contacts verify against the PeerId they already trust. Sessions are per pair of devices (the Sesame model); a message is encrypted once per device of the recipient and once per other device of the sender. Linking is a PNP-003-style exchange between the new device and a device that holds the account key, with its own labels and a short authentication string the user compares. Unlinking is a new list without the device. The relay registers devices, not accounts, and learns no more than it needs to route.
- Allocates message types `0x16 DEVICE_LIST`, `0x17 DEVICE_LINK` and `0x18 DEVICE_SYNC` in the PNP-001 §3.4 registry, handshake sub-types `0x20`–`0x22` in the HANDSHAKE (`0x05`) payload, the call signals `answeredElsewhere`, `startedElsewhere` and `endedElsewhere` (PNP-011 §3.2), the file-transfer cancel reason `5 elsewhere` (PNP-010 §4.4), the optional eighth cleartext-header field `dest_device_id` and the optional plaintext-map key `dlv` (PNP-001 §3.2, §3.3), and the relay frames and fields of section 8.
- Forks: two link-capable devices can issue the same version at once, and a removal must never be lost to that race. A receiver that holds two lists of one version encrypts only to the devices on every one of them until a merge arrives, and forwards the conflict; a link-capable device issues the merge (removal wins), which names the branches it supersedes (`supersedes`, section 3.3, section 5.6; PNP-014-MUST-089 to MUST-092, SHOULD-010). A merge that would leave no link-capable device, or none of the merging device, is issued only after the user confirms on that device, receivers with an empty intersection send nothing new and say so, and a merge never exceeds eight devices (MUST-093 to MUST-095).
- MUST-092 names the two merges a checking receiver accepts besides the rule-2 set: the confirmed merge of MUST-093 (one link-capable device of the issuer's own branch added back) and the over-limit merge of MUST-095 (a subset of at most 8 that keeps the common devices). MUST-029 bounds a future-dated `ts` as PNP-003-MUST-011 does. MUST-039 names the keys of `LINK_SAS_CONFIRM` (`type`, `sas_mac`, `nonce`).
- Relay details from the phase-2 implementation: a signaling-only relay accepts `device_revoke` (MUST-062, PNP-001-MUST-071 forward reference); the total revocation cap evicts only revocations of accounts with no registered device and otherwise refuses with `revocations_full` (MUST-063); a repeat registration of one `(peer_id, device_id)` replaces the first without telling the earlier socket (MUST-055); an unnamed (legacy or provisional) registration occupies a slot, may coexist with named devices and is never listed in `presence.devices` (MUST-056, MUST-061); the push goes to the watching account's sockets that watch the account in question (MUST-061); the signaling caps of PNP-001-MUST-074 are per account and a fan-out counts once (MUST-099).
- From the phase-3 (core sessions) implementation: a device absent from a branch of a fork waits and does not wipe (MUST-089, MUST-094); envelopes from a device on any branch are accepted, only sending uses the intersection (MUST-101); DEVICE_SYNC `id` is the logical message id, the first content envelope's `message_id` (§4.4); MUST-020 announces added devices only for a list that replaces a held one; after an identity rotation the rotating device re-certifies each sibling with a DEVICE_LINK `Recert` accepted only under the key the rotation announced (MUST-100), and a contact's old-key devices stay known until the first new-key list arrives (MUST-102).
- From the phase-4a (app wiring) implementation: the carrier of a device-to-device handshake, a `handshake` channel frame or a HANDSHAKE envelope with `dest_device_id` (MUST-103, §4.5, §9.2; PNP-002-MUST-009 forward reference); a `State{contacts}` MAY be sent to siblings whenever a contact is added or changed (MAY-003, MUST-104); an account may watch its own PeerId and learns its siblings' presence (MUST-105; PNP-001-MUST-076 forward reference); a `Recert` to a link-capable sibling carries the new account secret key (MUST-106, §4.3); a link-capable device MUST still pair and talk with a single-device peer, which authenticates us by the account key alone (MUST-107); a device without the account key MUST NOT attempt that and shows such a contact read-only through DEVICE_SYNC copies, a new `Received` carrying what the link-capable device receives from the peer (MUST-109, MUST-110, §4.4; the relay-through-sibling alternative is deferred, §9.7); a fanned-out message counts as sent on the first device's acknowledgment and its other copies stay queued per device (MUST-108, MAY-004).
- No login: the only credentials of an account are its keys on its devices (MUST-096). The link code has a text form, `pnlink:` + base45, for copy / share / paste like a contact code, with the same lifetime, one use and "only while shown" (MUST-097, MUST-098, SHOULD-011, SHOULD-012).
- Test vectors in `specs/vectors/PNP-014/`.

---

## Implementation Note

Partly implemented. The cryptographic and data-type layer (`parolnet-crypto`, `parolnet-protocol`), the session layer (`parolnet-core::device`), the reference relay (per-device registration, section 8) and the device layer of the native client (`parolnet-app`: one device of its account, sessions per pair of devices, pairing between devices, identity rotation, post-quantum bundles per device with their `pq` list flag and signed pre-key rotation per PNP-002 §6.4 and §11.9) linking a new device on a direct channel (section 6: `parolnet-core::device::link` and the native client's link flow) and calls on several devices (section 10: every device rings, the first answer wins, `answeredElsewhere`, busy per account) follow this document; the per-device file-transfer offer (section 11) and the user interfaces of the device layer are not done yet. The web app is a client of the single-device kind (section 9.7); its backup (`docs/web-port/backup.md`, format 2) carries no session, and the sessions of a format 1 file are dropped on import (section 12, MUST-084). Where this document changes what another specification says, that specification carries a forward reference to the section here; the clause identifiers there are unchanged.

---

## 1. Overview

A ParolNet account is an Ed25519 key, and its PeerId is the SHA-256 of the public key (PNP-001 §2, PNP-002 §2). That does not change: the key is now called the **account key** (AK), it is the only identifier an account has, safety numbers (PNP-002 §10) are still derived from PeerIds, and every contact and verification a user has made survives.

What changes is that an account can have up to eight **devices**. Each device holds an Ed25519 **device key** (DK) of its own, with its own signed pre-key and one-time pre-keys (PNP-002 §3.1). The account key certifies each device (a **device certificate**) and signs a **device list**: the set of devices, numbered by a version that only grows. A contact who holds an account's list encrypts every message to every device on it, over a Double Ratchet session per pair of devices; a device that is not on the list gets nothing. Removing a device is a new list without it.

The account key is not on every device. It lives on the first device and on the devices the user marks **link-capable**, and only those can add or remove devices. A device that does not hold the account key cannot put itself back on the list once removed, which is what makes remote unlink mean something when the removed device was stolen.

Nothing about the account lives on a server. The relay registers devices (so that it can route to them) and learns the device count and each device's presence; it never sees a device list, a label or any key but the public ones it needs to check a registration. Contacts learn the list from the account's own devices, inside their end-to-end encrypted sessions.

**There is no login.** An account has no password, username, PIN, recovery phrase held by a server, account server or session token, and adding a device is not signing in: it is the same act as adding a contact today (a code shown on one screen and scanned or pasted on another, good for a few minutes, working once), authenticated by the keys the devices hold and by the user comparing a short string on both screens. The only credentials of an account are the account key and the device keys, held on the devices and nowhere else, plus the link secret of an attempt while the new device shows it; an implementation MUST NOT create, store, transmit or accept any other credential for an account (section 6). **PNP-014-MUST-096**

Groups are out of scope; they move to MLS (PNP-012) later without changing the account and device layer defined here (section 14).

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **Account key (AK)**: the Ed25519 key that PNP-002 calls the identity key (IK). `PeerId = SHA-256(AK public key)`. It signs device certificates and device lists and nothing else that this specification adds.
- **Device key (DK)**: an Ed25519 key generated on one device and never leaving it. It takes the identity key's place in the handshake (section 9.2), signs the device's pre-keys and its relay registration.
- **Device id**: `SHA-256("PNP-014-device-id-v1" || DK public key)` (section 3.1).
- **Device certificate**: the account key's signature binding a device key to the account (section 3.2).
- **Device list**: the signed, versioned set of an account's devices (section 3.3).
- **Link-capable device**: a device that holds the account key and may therefore issue device lists.
- **Linking**: adding a device to an account (section 6). **Unlinking**: removing one (section 7).
- **New device**, **linker**: during linking, the device being added, and the link-capable device adding it.
- **Own devices**: the other devices of the same account, as seen from one of them.
- **Sibling**: another device of the same account.
- **Session**: a PNP-002 Double Ratchet session. Sessions are between devices and keyed by `(PeerId, device id)` (section 9.1).
- **Fan-out**: sending the same message as separate envelopes to every device that should receive it (section 9.3, 9.4).
- **Provisional PeerId**: `SHA-256(DK public key)` of a device that is not yet certified, used only to reach it during linking (section 6.2). It is a PeerId as far as PNP-001 §10.7 is concerned and is not a device id (section 3.1).

Everything about an account that this specification defines is the account key, device keys and what the account key signs. There is no name, number, address or other identifier (CLAUDE.md, security invariant 1). A device **label** is free text the user chooses for a device; it is shown to the user and to contacts and identifies nothing outside the account's own list.

## 3. Keys, Identifiers and Signed Objects

### 3.1 Account key, device key, device id

The account key is the Ed25519 identity key of PNP-002 §2; nothing about its generation, its PeerId or its use for safety numbers (PNP-002 §10) changes. An implementation MUST derive the PeerId as `SHA-256(AK public key)` and MUST NOT give an account any other identifier. **PNP-014-MUST-001**

Each device generates an Ed25519 device key when it is set up or when it starts linking, and its device id is

```
device_id = SHA-256("PNP-014-device-id-v1" || DK_public)     (label: 20 ASCII bytes)
```

An implementation MUST compute device ids exactly this way and MUST generate a new device key, never one it or another device has used before, each time a device is set up or linked. **PNP-014-MUST-002**

The hash is domain-separated from the PeerId's for two reasons. Device ids and PeerIds are both 32 bytes and both key tables in a client, and a device key is also a usable Ed25519 identity: during linking a new device registers at a relay under the plain `SHA-256(DK)` (section 6.2). With the label, no byte string is both a PeerId and a device id, so no table lookup, session key or routing decision can take one for the other, and a device key used as an identity key somewhere would have a PeerId that is not its device id. (A relay still sees the same DK public key in both registrations and can link them; section 16 says so.)

Both keys are secret key material: a device MUST hold its DK, and a link-capable device its AK, in storage zeroized on release (CLAUDE.md, invariant 2), and a device MUST NOT send its DK secret or the AK secret to any other party, the exception being the account state a linker sends to a new device it marks link-capable (section 6.5). **PNP-014-MUST-003**

### 3.2 Device certificate

A device certificate is the account key's signature over

```
device_certificate_input =
    label      (22 bytes)  ASCII "PNP-014-device-cert-v1"
 || peer_id    (32 bytes)  SHA-256(AK public key)
 || device_id  (32 bytes)  section 3.1
 || dk         (32 bytes)  the device's Ed25519 public key
 || created    ( 8 bytes)  Unix seconds at signing, big-endian
```

On the wire it travels with the values it covers:

```
DeviceCertificate = CBOR Map:
  {
    "ak"      : bstr(32),   -- AK public key
    "dk"      : bstr(32),   -- DK public key
    "created" : uint64,     -- Unix seconds
    "sig"     : bstr(64)    -- Ed25519 signature by AK over device_certificate_input
  }
```

`peer_id` and `device_id` are derived, not carried. A certificate MUST be signed exactly over these bytes with the account key, and a verifier MUST compute `peer_id` from `ak` and `device_id` from `dk` (section 3.1), rebuild the input and verify `sig` under `ak`; a certificate that does not verify, or whose `ak` does not hash to the PeerId the verifier expected, MUST be rejected. **PNP-014-MUST-004** Every field has a fixed length, so two inputs never give the same bytes, and the label keeps the signature from being taken for any other statement the account key makes (a device list, an identity rotation, a relay register answer).

A certificate says that the account authorised this device key at `created`. It does not say the device is still on the list: that is the list's job (section 3.3). A certificate has no expiry and is not renewed; the certificate of a device that was removed from the list stays valid as a signature and is refused by the account's relays after a revocation (section 8.4).

### 3.3 Device list

```
DeviceList = CBOR Map (keys in this order):
  {
    "v"         : uint8,          -- 1
    "peer_id"   : bstr(32),
    "version"   : uint,           -- 1 for the first list; grows by at least 1 per list
    "created"   : uint64,         -- Unix seconds at signing (for display only)
    "prev_hash" : bstr(32) / null,-- SHA-256 of the previous list's signing input; null when version = 1
    "supersedes": [ bstr(32) ],   -- OPTIONAL; only on a merge (section 5.6): the signing-input hashes
                                  --   of the same-version lists it resolves, ascending, 2 to 8 of them
    "devices"   : [ DeviceEntry ],-- 1 to 8 entries, ascending by id
    "sig"       : bstr(64)        -- Ed25519 signature by AK over device_list_signing_input
  }

DeviceEntry = CBOR Map (keys in this order):
  {
    "id"    : bstr(32),           -- device id
    "dk"    : bstr(32),           -- DK public key
    "label" : tstr,               -- OPTIONAL; 1 to 64 bytes of UTF-8
    "added" : uint64,             -- Unix seconds the device was added
    "link"  : bool,               -- true: link-capable (holds the account key)
    "pq"    : bool                -- OPTIONAL; true: the device publishes post-quantum bundles (PNP-002 §11);
                                  --   absent means false
  }
```

The signature is over a fixed-layout byte string, not over the CBOR:

```
device_list_signing_input =
    label      (22 bytes)  ASCII "PNP-014-device-list-v1"
 || peer_id    (32 bytes)
 || version    ( 8 bytes, big-endian)
 || created    ( 8 bytes, big-endian)
 || prev_hash  (32 bytes; 32 zero bytes when the list has none)
 || count      ( 1 byte )  number of entries
 || entries, in ascending order of device id, each:
      id        (32 bytes)
   || dk        (32 bytes)
   || added     ( 8 bytes, big-endian)
   || flags     ( 1 byte )  bit 0: link; bit 1: pq; other bits 0
   || label_len ( 1 byte )  0 when there is no label
   || label     (label_len bytes, UTF-8)
 || sup_count  ( 1 byte )  number of superseded hashes; 0 for every list that is not a merge
 || superseded hashes, ascending, 32 bytes each
```

1. A device list MUST be signed by the account key over exactly `device_list_signing_input`, MUST have 1 to `MAX_DEVICES` = 8 entries with distinct ids, each with `id = SHA-256("PNP-014-device-id-v1" || dk)`, listed in ascending order of `id`, and MUST have at least one entry with `link` true. **PNP-014-MUST-005**
2. `version` MUST be at least 1 and at most `MAX_LIST_VERSION` = 2^53 − 1; a list with `version` 1 MUST have `prev_hash` null, and a list with a higher version MUST carry in `prev_hash` the SHA-256 of the signing input of the list it replaces. **PNP-014-MUST-006**
3. A verifier MUST rebuild the signing input from the fields as received (sorting nothing: a list whose entries are not in ascending order of `id` is rejected), verify `sig` under the AK public key it holds for `peer_id`, check rules 1 and 2, and reject a list that fails any of it. **PNP-014-MUST-007**
4. `supersedes`, when present, MUST hold 2 to 8 distinct 32-byte hashes in ascending order, and the signing input MUST end with their count and the hashes in that order (a count of 0 and nothing after it for a list without the field); a verifier MUST reject a list whose `supersedes` is empty, unsorted, repeats a hash or has more than 8, and MUST rebuild the trailer from the field as received. **PNP-014-MUST-091** The trailer has a fixed length per count, so a list with the field and one without never share a signing input.

The test vectors `vectors/PNP-014/device_list.json` give a version 1 and a version 2 list with their signing inputs, signatures and CBOR; `device_list_merge.json` gives a fork at version 3 and its merge.

5. An issuer MUST set an entry's `pq` (and bit 1 of its `flags`) to true exactly when the newest bundle it holds for that device carries post-quantum pre-keys (PNP-002 §11.1): its own, and a sibling's from the link exchange (section 6.3) or from the sibling's `identity` frame. **PNP-014-MUST-111** A contact that holds the list rejects a classical bundle from a device whose entry says `pq` (PNP-002-MUST-061): the flag is the account's signed word that the device has post-quantum keys, which a relay that strips them cannot change. A link-capable device SHOULD issue a new list when the `identity` frame of a sibling's own-device channel (MUST-013) shows a post-quantum bundle and the newest list says the sibling is not `pq`, or the reverse. **PNP-014-SHOULD-013** Until then the device's bundles are verified as post-quantum bundles (PNP-002 §11.2) without the list's second check, and a device that was listed `pq` and publishes a classical bundle is refused, which is the safe side.

`created` and `added` are for the user ("added 4 December 2026, 'Studio desktop'"); no acceptance rule depends on them, since clocks differ. `label` is what the user named the device; a client MUST treat it as untrusted text when it shows it (it comes from the account's own devices, but a compromised one can write anything) and MUST NOT let it exceed 64 bytes. **PNP-014-MUST-008**

### 3.4 Device pre-key bundle

The pre-key bundle of PNP-002 §3.1 is per device, since the pre-keys are, and it carries the certificate that ties the device to the account:

```
DevicePreKeyBundle = CBOR Map (keys in this order):
  {
    "dk"      : bstr(32),    -- the device's Ed25519 public key (in the place of PNP-002's "ik")
    "spk"     : bstr(32),    -- X25519 signed pre-key
    "spk_id"  : uint32,
    "spk_sig" : bstr(64),    -- Ed25519 signature BY DK over (spk || spk_id), as PNP-002 §3.1 under IK
    "opks"    : [ { "id": uint32, "key": bstr(32) } ],
    "pqspk"   : bstr(1568),  -- PNP-002 §11.1: ML-KEM-1024 last-resort pre-key
    "pqspk_id": uint32,
    "pqopks"  : [ { "id": uint32, "key": bstr(1568), "sig": bstr(64) } ],   -- one-time PQ pre-keys, signed by DK
    "cert"    : DeviceCertificate     -- section 3.2; its "dk" MUST equal this "dk"
  }
```

A device MUST sign its pre-keys with its device key, MUST put its certificate in every bundle it publishes, and a verifier MUST verify the certificate (MUST-004) against the AK it holds for the contact and then `spk_sig` under `dk`, rejecting the bundle when either fails. **PNP-014-MUST-009** The account key never signs a pre-key: it is not on the device that rotates them.

The three post-quantum fields are those of PNP-002 §11.1, in a post-quantum bundle, with `spk_sig` over `prekeys_v2_input` and each `pqopks[i].sig` over `pqopk_signature_input`, both by the device key (PNP-002 §11.2); a device bundle without them is a classical bundle, accepted only as PNP-002 §11.7 allows and never from a device whose list entry says `pq` (PNP-002-MUST-061). The `LinkBundle` of the link exchange (section 6.3) carries the same fields.

## 4. Message Types, Frames and Header Fields

### 4.1 Codes

This specification allocates, in the PNP-001 §3.4 registry:

| Code | Name | Description |
|------|------|-------------|
| 0x16 | DEVICE_LIST | A signed device list, or a request for one (section 4.2) |
| 0x17 | DEVICE_LINK | Linking and unlinking between devices of one account (section 4.3) |
| 0x18 | DEVICE_SYNC | A copy, for the sender's own devices, of a message the sender sent (section 4.4) |

In the HANDSHAKE (`0x05`) payload, whose `type` field PNP-002 uses for `0x01`–`0x04` and PNP-003 for `0x10`–`0x12`, it allocates `0x20 LINK_INIT`, `0x21 LINK_RESP` and `0x22 LINK_SAS_CONFIRM` (section 6.3, 6.4); on a direct channel these payloads travel in `link` frames (section 4.5, MUST-033), and the `type` values keep them apart from every other handshake payload.

In PNP-011 §3.2 it allocates the call signals `answeredElsewhere`, `startedElsewhere` and `endedElsewhere` (section 10). In PNP-010 §4.4 it allocates the cancel reason `5 elsewhere` (section 11).

### 4.2 DEVICE_LIST (0x16)

The plaintext of a DEVICE_LIST envelope is a CBOR map with text keys, like PNP-010's control messages:

```
List    = { "v": 1, "t": "list",    "list": DeviceList }
Request = { "v": 1, "t": "request", "of": bstr(32) }      -- the PeerId whose list is wanted
```

`list` carries the list of the sender's own account, or, in answer to a `request` for `of` = the receiver's account, the newest list the sender holds *of the receiver's account* (section 5.3). A receiver MUST ignore a body that is not one well-formed CBOR map of this shape with `v` = 1 and a `t` it knows, MUST ignore keys it does not know, and MUST verify a `list` under section 3.3 before acting on it. **PNP-014-MUST-010**

### 4.3 DEVICE_LINK (0x17)

Sent only between devices of one account (section 6, 7), inside their session:

```
Grant  = { "v": 1, "t": "grant",  "cert": DeviceCertificate, "list": DeviceList,
           "ak": bstr(32) / null,         -- the AK SECRET key when the new device is link-capable, else null
           "chunks": uint }               -- how many State messages follow
State  = { "v": 1, "t": "state",  "seq": uint, "kind": tstr, "data": bstr }
Done   = { "v": 1, "t": "done",   "device_id": bstr(32) }
Unlink = { "v": 1, "t": "unlink", "device_id": bstr(32), "list": DeviceList }
Leave  = { "v": 1, "t": "leave",  "device_id": bstr(32) }
Recert = { "v": 1, "t": "recert", "cert": DeviceCertificate, "list": DeviceList,
           "ak": bstr(32) / null }        -- after an identity rotation (section 13); "ak": the NEW account
                                          --   secret key when the receiver is link-capable on "list", else null
```

`kind` is one of `contacts`, `settings`, `history`; `data` is at most 16384 bytes of the kind's CBOR, cut at arbitrary byte boundaries and reassembled in `seq` order (0-based), one sequence for all kinds together (section 6.5). A receiver MUST ignore a DEVICE_LINK body that is malformed in the sense of MUST-010, MUST ignore one that does not arrive in a session with a device of its own account, and MUST verify any `list` or `cert` it carries before acting on it. **PNP-014-MUST-011** `Recert` is accepted only under the conditions of section 13 (MUST-100, MUST-105).

A `State` with `kind` `contacts` is not only for linking. Any device MAY send one to each of its siblings, in their own-device sessions, whenever a contact is added (a pairing completed, section 9.6) or changed (renamed, verified, its account key rotated), carrying that contact's record in the form of section 6.5, so that a contact added on one device reaches every device of the account. **PNP-014-MAY-003** A sibling MUST accept such a `State` only in a session with a device of its own account (MUST-011), MUST merge it (a record for a known `peer_id` updates name, verification and list under the rules of section 5.2; a new `peer_id` is added with its account key, which from then on is the key the sibling holds for that contact) and MUST NOT let it lower a verification state the sibling already holds. **PNP-014-MUST-104** A contact learned this way is reached as any other (section 9.3); the sibling has its account key and list, connects to its devices and opens sessions (section 9.2).

### 4.4 DEVICE_SYNC (0x18)

```
Sent     = { "v": 1, "t": "sent",     "to":   bstr(32), "mt": uint8, "id": bstr(16), "ts": uint64, "body": bstr }
Received = { "v": 1, "t": "received", "from": bstr(32), "mt": uint8, "id": bstr(16), "ts": uint64, "body": bstr }
                                      -- only for a message from a single-device peer (section 9.7, MUST-110)
```

`to` is the PeerId the original message went to, `mt` its message type, `id` the **logical message id**: one value for the message, the same on every copy of it, which is the `message_id` (PNP-001 §3.2) of the first content envelope the sender produced for that message (the copy to the first device of its fan-out, MUST-068); the other copies have `message_id`s of their own (PNP-001-MUST-028) and `id` is not any of those. `ts` is the sender's wall-clock Unix seconds when it was sent (this is inside the end-to-end encryption, so PNP-001-MUST-046 does not apply), `body` the original plaintext `body`. A receiver MUST ignore a DEVICE_SYNC that does not arrive in a session with a device of its own account, and MUST treat `body` exactly as it would treat a message of type `mt` that it had itself sent to `to`: it is shown as sent by the user, never as received from `to`. **PNP-014-MUST-012** A `Received` is the mirror for the one case in which a contact's message reaches a single device of the account — a single-device peer (section 9.7) — and a receiver treats its `body` as a message of type `mt` received from `from` with `id` as its message id, deduplicated by `(from, id)`, under the same own-device-session condition (MUST-110).

### 4.5 Data-channel frames

The `identity` frame that each side sends when a direct data channel opens (PNP-011 §8.2; `{"type":"identity","peerId":…,"features":[…]}`) gains three members:

```
{"type":"identity", "peerId":<64 hex>, "deviceId":<64 hex>, "features":[…],
 "bundle":<hex of CBOR DevicePreKeyBundle>, "list":<hex of CBOR DeviceList>}
```

A new frame answers a stale or missing list without opening a session:

```
{"type":"device_list", "list":<hex of CBOR DeviceList>}
```

A handshake that opens a session between two devices that have none travels, on a direct channel, as its own frame (section 9.2):

```
{"type":"handshake", "payload":<hex of CBOR HandshakeInit or HandshakeResponse (PNP-002 §3.2, §3.3)>}
```

The messages of a link exchange (section 6.3) travel on the channel L opens to N's provisional PeerId as their own frame:

```
{"type":"link", "payload":<hex of CBOR LinkHandshake, LinkSasConfirm, HandshakeInit or HandshakeResponse>}
```

A device MUST send `deviceId`, `bundle` (its current bundle) and `list` (its account's newest list) in every `identity` frame, and MUST treat an `identity` frame without them as coming from a client that does not implement this specification (section 9.7). **PNP-014-MUST-013** Both the bundle and the list are signed by the account key or by a key it certified, so carrying them in the clear on the channel (which only the two devices read; the relay is not on it) gives an attacker nothing to forge and a receiver everything it needs to verify (section 5.2, 9.2).

### 4.6 The envelope: `dest_device_id` and `dlv`

The cleartext header of PNP-001 §3.2 gains an OPTIONAL eighth element:

```
  [7] dest_device_id : bstr(32) / null   -- OPTIONAL. The device the envelope is for.
```

A sender MUST put the recipient device's id in `dest_device_id` on every envelope it sends to a device whose id it knows (every envelope of a session, since sessions are per device), and a receiver MUST discard an envelope whose `dest_device_id` is present and is not its own device id. **PNP-014-MUST-014** The field is covered by the AEAD like the rest of the header (PNP-001-MUST-007), so a relay cannot move an envelope to a sibling without the tag failing; the sibling could not have decrypted it anyway, and the check saves it the trial decryptions.

The plaintext map of PNP-001 §3.3 gains an OPTIONAL key `"dlv"` (uint, up to 2^53 − 1): the version of the *recipient account's* device list that the sender used to decide which devices to send to. It sits between `"chain"` and `"flags"` in the lexicographic order PNP-001-MUST-023 requires. A sender SHOULD include it on every content envelope to a contact's device; a receiver whose own account's list is newer MUST answer by sending its list (section 5.4). **PNP-014-SHOULD-001** It costs a few bytes inside the padding bucket and nothing on the wire.

## 5. Device Lists: Issuing, Accepting, Distributing

### 5.1 Issuing

Only a link-capable device issues lists, since only it has the key. A device MUST NOT issue a list unless it holds the account key, and when it does it MUST base the new list on the newest list it holds (the devices of that list, with the one added or removed), give it `version` = that list's version + 1 and `prev_hash` = SHA-256 of that list's signing input, and MUST NOT issue a list with more than 8 devices or with no link-capable device. **PNP-014-MUST-015** The first device of a new account issues version 1 with itself alone, `link` true, when the account is created. **PNP-014-MUST-016**

Two link-capable devices that issue at the same time produce two lists with the same version: a fork. Section 5.6 says how receivers behave while it lasts (they encrypt only to the devices on every branch) and how a link-capable device merges it (a device removed on any branch stays removed). An implementation SHOULD avoid the race by having a linker fetch its siblings' newest list (section 5.3) before it issues. **PNP-014-SHOULD-002**

### 5.2 Accepting

For every account it knows (its own, and each contact), a device keeps the newest list it has accepted. On receiving a list for account P:

1. It MUST verify the list under section 3.3 with the AK public key it already holds for P, and MUST NOT accept a list for a PeerId it has no account key for, nor take the account key from the list or from the same message. **PNP-014-MUST-017** The key a contact holds for P came from pairing (PNP-003) and is what its safety number vouches for; a list signed by any other key is an impostor's.
2. It MUST accept the list only if its `version` is greater than the version it holds for P (or it holds none), and MUST refuse one whose version is equal or lower: a rolled-back list, however validly signed, is not accepted. **PNP-014-MUST-018** A list with the same version as the one held and a different signing input is not accepted as the newest list either, but it is not discarded: it is a fork, and section 5.6 applies.
3. On accepting, it MUST replace the held list, MUST stop sending to devices that left it and start fanning out to devices that joined it (section 9.3), and, when P is its own account and its own id is not on the list, MUST act as a removed device (section 7.2). **PNP-014-MUST-019**
4. A client MUST tell its user when a contact's accepted list **replaces a list the client already held** for that contact and names a device the held list did not, naming the device's label (or "unnamed device") and the time it was added, in the conversation with that contact; it SHOULD do the same when a device is removed. The first list accepted for a contact (at pairing, or the first one a contact of an earlier revision sends) is not announced: there is nothing to compare it with, and the devices it names are the contact as the user met them. **PNP-014-MUST-020** Section 15 says why this is a MUST.

A list whose `prev_hash` is not the hash of the list the receiver held (and the version is higher) is accepted all the same: the signature is the account's, and the receiver may simply have missed a list. A client MAY note the gap to the user. **PNP-014-MAY-001**

### 5.3 Distributing

A list reaches those who need it in three ways:

1. **Push on change.** The device that issued a list MUST send it, as a DEVICE_LIST `list`, in every session it has: to each of its own devices and to every device of every contact; its siblings MUST forward a list they accepted for their own account to every contact device they have a session with. **PNP-014-MUST-021** A device that has no session with some device on a contact's list opens one (section 9.2); the push then rides on the new session.
2. **On the channel.** Every `identity` frame carries the sender's account's newest list (MUST-013), so a device that connects learns the list before it has to decide anything.
3. **On request.** A device MAY send a DEVICE_LIST `request` with `of` = a PeerId to any device it has a session with. **PNP-014-MAY-002** The receiver MUST answer a `request` whose `of` is its own account with its own newest list, and one whose `of` is the requester's account with the newest list it holds of the requester's account (or nothing when it holds none), as a DEVICE_LIST `list` in the same session. **PNP-014-MUST-022** The second form is how a link-capable device that was restored from a backup, or that was offline for a long time, learns the version its contacts are at (section 12).

A device that receives a list for account P with `version` lower than the one it holds, from a device of P itself, MUST reply with the list it holds, as a DEVICE_LIST `list`, in the same session, and on a direct channel MAY instead answer with a `device_list` frame (section 4.5). **PNP-014-MUST-023** This is what brings a device that fell behind back to the newest list; the reply is a list of the receiver's *contact's* account, which is why `list` in section 4.2 may carry either.

### 5.4 Stale lists

A sender whose list of the recipient is out of date sends to a device that was removed (it decrypts nothing: the removed device no longer has the session on a device the account controls, and the relay refuses it once revoked) and not to a device that was added. The `dlv` key (section 4.6) lets the receiving device notice: a device that receives a content envelope with `dlv` lower than its own account's list version MUST send its list to the sending device (as in MUST-023), and SHOULD do so at most once per minute per sending device. **PNP-014-MUST-024** Until the sender catches up, the added device misses messages; the sender's queue for it starts when the new list arrives.

### 5.5 Messages from a device not on the list

A device may receive a handshake or an envelope from a contact's device it does not have on its list of that contact: the contact added it and the new list has not arrived yet, or the device was removed and the sender is stale, or the sender is lying about which account it belongs to.

1. On a direct channel the `identity` frame carries the sender's list. The receiver MUST verify it; if it is newer than the one held and names the sender device, the receiver accepts the list and the device; if it does not name the sender device, or does not verify, the receiver MUST close the connection without opening a session. **PNP-014-MUST-025**
2. Where no `identity` frame precedes the envelope (a relay-profile mailbox), the receiver MUST hold the envelope, request the sender's list (MUST-022) from any device of that account it has a session with, and process the envelope only once a list that names the sender device is accepted; it MUST drop held envelopes after 60 seconds and MUST hold at most 16 envelopes per contact and 64 in all. **PNP-014-MUST-026**
3. An envelope or handshake for which no account key is held (an account that is not a contact) is handled as PNP-001 §5.3.1 handles a stranger's: with a pending bootstrap it is a bootstrap candidate, otherwise it is dropped.

### 5.6 Forks

Two link-capable devices of one account can issue a list at the same time, both based on version `v`, both signed by the account key, both numbered `v + 1`: a **fork**. The two branches may disagree in the one way that matters: one removes a device (a stolen one, say) while the other, issued without knowledge of it, still lists it and perhaps adds another. A rule that keeps "whichever arrived first" could keep the branch that still lists the stolen device, and a later list built on that branch would carry it forward. A removal must never be lost to that race, so forks are resolved by intersection while they last and by a merge in which removal wins.

Two lists of account P are *branches of a fork at version `v`* when both verify under section 3.3, both have `version` = `v`, and their signing inputs differ. Lists with the same version and the same `devices` (differing only in `created` or `prev_hash`) are branches in this sense too, but a merge of them changes nothing (below).

1. A receiver that holds a list of P at version `v` and is shown another branch of `v` (or holds several) MUST keep every branch it has verified, and, until it accepts a list of a higher version, MUST send new content only to the devices that are present on **every** branch it holds, treating a device absent from any branch as removed for sending (MUST-068, MUST-069). When P is its own account and its own id is absent from any branch, the device MUST send nothing new to the account's contacts or siblings and wait; it MUST NOT wipe (section 7.2) on a branch: a wipe would destroy a device freshly added on one branch, and the very device rule 5 asks the user to confirm. It wipes only when an accepted list that is not a branch of a fork, or the merge that resolves the fork, omits it (MUST-019, MUST-049). It MUST forward each branch it holds to every device of P it has a session with, as a DEVICE_LIST `list`, so that the account's devices learn of the fork, and it MUST answer a `request` for P's list (MUST-022) with every branch it holds. **PNP-014-MUST-089** The intersection is the only set that no branch removed; a device added on one branch waits for the merge.
2. A link-capable device that learns of a fork at version `v` of its own account MUST issue `v + 1` as a **merge**: its `devices` are, relative to the common parent `c` (the list both branches' `prev_hash` names), `(c ∩ A ∩ B) ∪ (A ∖ c) ∪ (B ∖ c)` for branches `A` and `B` (and so on for more), so that a device removed on any branch stays removed and a device added on a branch is kept; each kept entry is taken as the branch that holds it has it (an entry present on several branches is taken from the branch the issuer holds). Its `prev_hash` is the hash of the branch the issuer holds, and `supersedes` lists the signing-input hashes of every branch of `v` the issuer knows, ascending. A link-capable device MUST keep, for its own account, the list that its current list replaced (so that it holds the common parent); when it does not hold `c`, it MUST use the intersection of the branches as the merged set. **PNP-014-MUST-090** A merge adds no device that no branch added and removes none that no branch removed: it is a list the user never has to review.
3. A receiver accepts a merge by version like any list (MUST-018: `v + 1` is above every branch of `v`), whichever branch its `prev_hash` names, and on accepting it forgets the branches. A receiver that holds the common parent and every branch the merge names in `supersedes` MUST compute the rule-2 set itself and MUST accept the merge only if its `devices` (compared by id, ignoring labels, `added` and `link`) are **exactly one** of: the rule-2 set; **(a)** the rule-2 set plus exactly one device that is on the branch the merge's `prev_hash` names and has `link` true there (the confirmed merge of rule 5); or **(b)**, only when the rule-2 set has more than 8 devices, a subset of the rule-2 set of at most 8 that contains every device of `c ∩ A ∩ B` (the merge of rule 7). Any other `devices` MUST be refused. A receiver that cannot compute the set (it lacks the parent or a branch) accepts the merge as signed. **PNP-014-MUST-092** The refusal protects a removal only against an honest mistake and against a confirmed merge that adds back more than the one device on the issuer's own branch: a link-capable device that wants a removed device back can issue `v + 2` (any higher version is accepted), as it can do anything else the account key allows (section 15).
4. When several link-capable devices learn of a fork, the one with the lowest device id among those on every branch SHOULD issue the merge and the others SHOULD wait 10 minutes for it before issuing their own; a fork whose branches all have the same `devices` needs no merge, since the intersection is the set itself, and its branches SHOULD be left to be superseded by the next ordinary list. **PNP-014-SHOULD-010** Two merges issued at once have the same `devices` (the rule is deterministic given the branches) and so form a fork that needs no merge.
5. **Mutual removal.** When the merged set of rule 2 would hold no link-capable device, or would not hold the merging device itself (two link-capable devices removed each other, which is what a fork looks like when one of them is compromised), the merging device MUST NOT issue the merge automatically. It MUST show its user both branches — which device removed which, with labels and times — and MUST issue a merge only after the user, on that device, confirms keeping it: that merge is the set of rule 2 with the merging device added back (its entry as the branch it holds has it; the merging device is on that branch, link-capable, so allowance (a) of rule 3 accepts it), `prev_hash` and `supersedes` as in rule 2. Without that confirmation it issues nothing, and the fork stands. **PNP-014-MUST-093**
6. **An empty intersection.** A receiver whose branches of a fork have no device in common (rule 1) MUST send nothing new to that account until a list of a higher version is accepted, MUST keep what it would have sent in its queues (MUST-069) for the devices the merge turns out to name, and MUST tell its user that the contact's devices are in conflict; a device of the account itself in that position (its own id on no common set) waits under rule 1, sending nothing new and not wiping. **PNP-014-MUST-094**
8. **Receiving during a fork.** A receiver MUST accept envelopes and handshakes from a device that is on **any** branch it holds of P's fork (every branch is signed by P's account key, so every device on one was authorised by P), exactly as from a device on an accepted list; only sending is restricted to the intersection (rule 1). **PNP-014-MUST-101** What a removed device could still send is what it could send before the removal reached the receiver; what matters is that nothing new is encrypted to it.
7. **Over the limit.** When the merged set of rule 2 would exceed `MAX_DEVICES` = 8 (additions on several branches), the merging device MUST NOT issue a list of more than 8: it MUST keep every device of `c ∩ A ∩ B` and ask its user which of the added devices to keep, making no choice of its own; when no user interaction is possible (an unattended device), it MUST keep the additions of the branch it holds, in that branch's order (ascending by device id, section 3.3), up to the limit, and drop the other branches' additions. Either way the result is a subset of the rule-2 set of at most 8 that keeps `c ∩ A ∩ B`, which allowance (b) of rule 3 accepts. **PNP-014-MUST-095** A device dropped this way is told as any removed device is (section 7.2: the merge is a list that does not name it) and can be linked again (section 6).

The vector `vectors/PNP-014/device_list_merge.json` gives a fork at version 3 (one branch removes a device, the other adds one) and its merge; `device_list_mutual_removal.json` gives two link-capable devices removing each other, the empty intersection, the merge that is not issued, the one issued after confirmation (accepted by a checking receiver) and two that a checking receiver refuses; `device_list_merge_limit.json` gives a rule-2 set of 10 devices, the unattended merge that keeps the issuer's branch, and two refusals.

## 6. Linking a Device

### 6.1 Roles and the link payload

The new device N shows a **link code**, as a QR code and as text; a link-capable device L of the account scans it or takes its text by paste. (The direction is fixed so that a stolen or lost link-capable device cannot be made to display something that adds an attacker; what L scans or pastes, L chose to, in a screen that says what it does.) The flow is the one the user already knows from adding a contact (`docs/ux/web-app.md`, "Add a contact"): the code, "Good for {n} minutes. Works once.", [Copy code] and [Share], [Scan theirs] / [Paste theirs] on the other side, and a code that lives only while its screen is open. There is no login (MUST-096): this code and the SAS of section 6.4 are the whole of it.

```
LinkPayload = CBOR Map (keys in this order), carried as the link code below:
  {
    "v"     : uint8,        -- 1
    "dk"    : bstr(32),     -- N's device public key
    "ls"    : bstr(32),     -- link secret: 32 bytes from a CSPRNG, new for every attempt
    "relay" : tstr / null,  -- relay N registered at (canonical name, PNP-001 §10.7), or null
    "ts"    : uint64,       -- coarsened timestamp (5-minute bucket) of generation
    "net"   : uint8         -- 0x01 internet relay, 0x02 LAN, 0x03 Bluetooth (as PNP-003)
  }
```

1. N MUST generate `ls` from a CSPRNG for each attempt, MUST show the payload only while it is waiting to be linked and MUST discard `ls` when it stops. **PNP-014-MUST-027**
2. The payload has `dk` and `ls` and no `ik` or `seed`, so it is not a PNP-003 QR payload. A device scanning for a *contact* (PNP-003) MUST refuse a LinkPayload, and a device scanning to *link a device* MUST refuse a PNP-003 QRPayload, each telling the user which kind of code it saw; a device MUST NOT infer the kind from the payload and switch to the other flow. **PNP-014-MUST-028** The two flows end differently (a contact, or a device with access to everything), so what the user asked for is what happens.
3. L MUST reject a payload whose `ts` is more than 30 minutes before, or more than 30 minutes after, the current coarsened time: the bound PNP-003-MUST-011 sets for a QR payload ("within 30 minutes of the current coarsened time", either way). **PNP-014-MUST-029** A future-dated code is as suspect as a stale one (a clock set wrong on the new device, or a code made to outlive its screen), and the lifetime the new device shows (SHOULD-011) is counted from `ts`, not from the scan.
4. The link-a-device screen on L MUST say, in one sentence, that the device being linked will read the account's messages and that the user should link only a device they hold. **PNP-014-MUST-030**

**The link code.** The code is one string, used for both the QR and the text:

```
link_code = "pnlink:" || base45(CBOR(LinkPayload))        -- base45 as RFC 9285, PNP-003-MUST-007
```

For copying and sharing, every blank of the base45 text is written as `_` (the form PNP-003's pairing code uses for the same reason: blanks are what messengers and text fields eat), and a decoder takes both forms, after removing the white space, line breaks and quotes that copying adds. The prefix is lowercase ASCII, which the base45 alphabet (`0-9 A-Z space $%*+-./:`) does not contain, so a PNP-003 contact-code decoder refuses a link code at its first character, and a contact code, which starts with a base45 character, has no prefix to satisfy a link-code decoder. The QR carries the same string (in byte mode where the prefix forces it; a link payload is some 180 characters, far inside one QR code).

5. N MUST render the link code exactly as above, as a QR code and, behind [Copy code] / [Share] and a "show as text" disclosure, as its copy form; L MUST accept the code from its camera or from pasted text alike, MUST refuse text that does not begin with `pnlink:` or whose remainder is not valid base45 of a LinkPayload, and a PNP-003 contact flow MUST refuse any text that begins with `pnlink:` (MUST-028 restated for the text). **PNP-014-MUST-097**
6. The text form is the same code as the QR, not a second one: it carries the same `ls`, is good for the same 30 minutes (MUST-029), works once (MUST-035; N accepts one authenticating LINK_INIT per `ls` and then no other), and is valid only while N's link screen is open — copying or sharing it MUST NOT extend its life or keep it valid once N leaves the screen (MUST-027), and N MUST make a new code when it returns, when one expires and after one was used. **PNP-014-MUST-098** N SHOULD show the code's remaining lifetime and that it works once, in the words the contact code uses ("Good for {n} minutes. Works once."), and SHOULD offer [Copy code] and, where the platform allows, [Share]. **PNP-014-SHOULD-011**

The vectors `vectors/PNP-014/link_exchange.json` and `link_code_text.json` give a payload's CBOR and its link code in both forms.

### 6.2 Reaching the new device

N is not yet a device of the account, so no relay knows it. Before showing the payload, N MUST register at the relay it names in `relay` under its provisional PeerId `SHA-256(dk)` by PNP-001 §10.7 as it stands (the device key is the registering key; no `device_id`, no certificate), and L reaches it by that PeerId: `rtc_offer` to it on a signaling-only relay, or a `message` frame to it in the relay profile. **PNP-014-MUST-031** On a LAN (`net` = 0x02) the discovery of PNP-003 §5.6 applies with `bs_hint` = the first 4 bytes of `SHA-256(LS)`. The provisional registration is one more free registration (THREAT_MODEL §3.2); section 16 says what the relay learns from it. N MUST drop the provisional registration once it has registered as a device (section 6.6) or the attempt failed. **PNP-014-MUST-032**

### 6.3 The link secret and the handshake

Both derive the link secret once L's device key is known to N:

```
LS = HKDF-SHA-256(
  salt = "ParolNet_link_v1",
  ikm  = ls,
  info = dk_new || dk_linker,     -- fixed role order, not sorted: the roles are not interchangeable
  len  = 32)
```

L sends `LINK_INIT`, N answers `LINK_RESP`, both `link` frames (section 4.5) whose payload is

```
LinkHandshake = CBOR Map:
  {
    "type"   : uint8,           -- 0x20 LINK_INIT (linker → new) or 0x21 LINK_RESP (new → linker)
    "dk"     : bstr(32),        -- sender's device public key
    "ek"     : bstr(32),        -- sender's ephemeral X25519 public key, new for this exchange
    "nonce"  : bstr(16),        -- 128 random bits
    "proof"  : bstr(32),        -- HMAC-SHA-256(LS, "PNP-014-link-proof-v1" || role || dk || ek || nonce)
    "bundle" : DevicePreKeyBundle  -- the sender's; in LINK_RESP, "cert" is CBOR null (N has none yet)
  }
```

`role` is one byte: `0x01` for the new device, `0x02` for the linker.

1. L opens a direct data channel to N's provisional PeerId (section 6.2); N's `identity` frame on it has no `deviceId` (N is not a device yet), L's is a device's (MUST-013). On that channel `LINK_INIT`, `LINK_RESP`, both `LINK_SAS_CONFIRM` and the PNP-002 HandshakeInit and HandshakeResponse of MUST-112 MUST travel as `link` frames, in that order, outside any envelope, and nothing else of the link exchange may: a device MUST ignore a `link` frame on a channel that is not the one of the link exchange it is running, and MUST NOT send anything secret before the own-device session of MUST-112 exists. **PNP-014-MUST-033** No session exists to carry an envelope before then (PNP-001 §5.3.1 cannot be applied: its candidate session needs a ratchet key the LinkPayload does not carry, and one derived from `ls` alone would be readable by anyone who saw the code), and none is needed: every frame carries only public keys, nonces and MACs under LS, each authenticated by its own MAC, as the `handshake` frame of MUST-103 carries only what is self-protecting. LS is derived with labels of its own, so a link exchange and a contact pairing can never produce the same secret from the same bytes. In the relay profile, which has no direct channel, linking is not specified by this version.
2. Each side MUST compute `proof` exactly as shown, with its own role byte, and MUST verify the peer's proof with the peer's role byte before anything else; a proof that fails MUST abort the attempt and erase LS and `ls`. **PNP-014-MUST-034** The role byte keeps a LINK_INIT from being replayed to its sender as a LINK_RESP.
3. L MUST abort if `dk` in LINK_RESP is not the `dk` it scanned, and MUST accept at most one LINK_RESP per `ls`. **PNP-014-MUST-035**
4. A device MUST reject a LinkHandshake whose `nonce` it has seen in the last 60 minutes. **PNP-014-MUST-036**
5. Either side MUST abandon an exchange that has not reached SAS_PENDING within 5 minutes of the payload being scanned, erasing LS and `ls`. **PNP-014-MUST-037**

### 6.4 The short authentication string

```
sas_material = HKDF-SHA-256(
  salt = LS,
  ikm  = dk_new || dk_linker || ek_new || ek_linker,
  info = "ParolNet_link_SAS_v1",
  len  = 5)
sas_digits   = decimal(uint40_be(sas_material) mod 1000000), zero-padded to 6 digits
sas_emoji    = the 5 bytes as indices into the emoji table of PNP-003-MUST-027
```

1. Both devices MUST compute and display the SAS exactly this way, in digits and as emoji, once both proofs have verified, and MUST NOT proceed until the user confirms on **both** screens that the two match. **PNP-014-MUST-038** Unlike PNP-003's SAS this one is not optional: the screens are in the same hands, so the comparison costs nothing, and it is the one step that defeats a linker that was tricked into scanning an attacker's payload shown on another screen (section 15).
2. On confirmation each side MUST send `LINK_SAS_CONFIRM`, a `link` frame whose payload is the CBOR map `{ "type": 0x22, "sas_mac": bstr(32), "nonce": bstr(16) }` (the keys and order of PNP-003 §3.4's `SASVerify`), with `sas_mac = HMAC-SHA-256(LS, "PNP-014-link-sas-confirm-v1" || role || sas_digits)` (the six ASCII digits) and `nonce` 16 random bytes, and MUST verify the peer's `sas_mac` with the peer's role byte before going on. **PNP-014-MUST-039**
3. A mismatch reported by the user on either screen, or 10 minutes in SAS_PENDING, MUST abort the attempt and erase every secret of it. **PNP-014-MUST-040**

The vector `vectors/PNP-014/link_exchange.json` gives LS, both proofs, the SAS and both confirmations for fixed keys.

### 6.5 The grant and the account state

Once both confirmations have verified, each side knows the other's device key as the user confirmed it, and the own-device session is opened on those keys. N MUST verify the certificate in the bundle of L's LINK_INIT (MUST-004, under the `ak` it carries, which is the account N is joining) and that bundle's pre-key signatures (MUST-009), and then open the session as the initiator of the handshake of section 9.2 on that bundle, sending its HandshakeInit in a `link` frame; L MUST accept a HandshakeInit only from the `dk` it scanned and only after both confirmations, and answers in a `link` frame. Each side then sends its CHANNEL_BINDING (PNP-001 §10.5.1) in that session, N first (its first message gives L's responder session its sending chain, PNP-002 §5.4), and L MUST NOT send `Grant` or `State` before N's binding has verified, nor in any other session. **PNP-014-MUST-112** This session is keyed by the device keys the SAS authenticated, so whoever saw the code and sits on the path cannot read the grant; it is the own-device session between L and N from then on. The bundle of N's LINK_RESP serves MUST-111 (whether N publishes post-quantum pre-keys); L computes no session on it.

L MUST then, in this order: ask the user whether N is to be link-capable (default: no) and for a label; sign N's device certificate (section 3.2); issue the next device list with N added (section 5.1, `link` as chosen); and send `Grant` followed by `chunks` `State` messages in the session with N. **PNP-014-MUST-041** (The user's answers may be taken before the confirmations, with the confirmation itself; nothing is signed before them.)

`Grant.ak` MUST be the account's Ed25519 secret key when and only when N's entry has `link` true, and null otherwise. **PNP-014-MUST-042** This is the only time the account key crosses between devices, inside a session whose peer the user just verified on both screens.

The account state is what N needs to be a device of the account, not a copy of L:

| `kind` | CBOR | Required |
|---|---|---|
| `contacts` | array of `{ "peer_id": bstr(32), "ak": bstr(32), "name": tstr, "added": uint64, "verified": uint8 (0 no, 1 compared, 2 in person), "verified_at": uint64 / null, "list": DeviceList / null }` | yes |
| `settings` | map of the account's settings as the implementation defines them (the user's TURN server with its credential, preferences that belong to the account and not to a device) | yes |
| `history` | the implementation's message rows, as `docs/web-port/backup.md` describes them for a backup; sent only when the user chose to include history on L | no |

L MUST send `contacts` with every contact's account key, verification state and newest device list, and `settings`; it MUST send `history` only when the user asks; and it MUST NOT send any session, ratchet state, pre-key, device key or other device's secret. **PNP-014-MUST-043** N derives its sessions itself (section 9.2); a ratchet copied to a second device would be sent from twice (PNP-002 §5.9, "What the limit is not for").

N MUST verify `Grant.cert` (it is for N's own `dk`, under the account key of the account N is joining: the `ak` in the certificate is the one N trusts from then on) and `Grant.list` (section 3.3: signed by that `ak`, naming N with `link` matching whether `ak` is present), reassemble the state, and MUST discard everything and report failure if any of it fails. **PNP-014-MUST-044**

### 6.6 Completion

N installs the state, registers at its relay as `(PeerId, device_id)` with its certificate (section 8.1), drops its provisional registration (MUST-032), and sends `Done` to L. L MUST push the new list to its contacts and siblings (MUST-021) when it receives `Done`, or 10 minutes after sending the grant if `Done` has not arrived, and MUST tell the user when `Done` did not arrive. **PNP-014-MUST-045** The list is valid from the moment L signed it, so a device that was granted and went silent is on the list until the user removes it (section 7).

A client that made an account at its first start (MUST-016) is not a device of the account it is being linked to: while that account has no contact and no other device, it MAY be linked, and the account it made is discarded (its keys erased) when the grant is installed; a client whose account has a contact or another device MUST NOT start linking, since installing a grant would discard them. (Its user leaves or wipes that account first, section 7.)

N then fans out to every contact device (section 9.3): it has the contacts' account keys and lists, connects to each device, presents its bundle (with its certificate) and its account's list in the `identity` frame, and the contact's device, finding N on a list newer than the one it holds, accepts both (MUST-025).

### 6.7 State machines

The new device:

```
IDLE ──generate DK, ls; register provisional──▶ SHOWING
SHOWING ──LINK_INIT's proof verifies (MUST-034)──▶ RESPONDED (LINK_RESP sent)
RESPONDED ──both proofs hold──▶ SAS_PENDING
SAS_PENDING ──user confirms, both LINK_SAS_CONFIRM verify──▶ OPENING (HandshakeInit sent, MUST-112)
OPENING ──HandshakeResponse completes the session──▶ AWAITING_GRANT (binding sent)
AWAITING_GRANT ──Grant and all State verify (MUST-044)──▶ LINKED (register as device, send Done)
any state but LINKED ──abort, timeout, mismatch──▶ IDLE (erase ls, LS, EK; keep or discard DK)
```

| State | Event | Next | Action |
|---|---|---|---|
| IDLE | user starts linking | SHOWING | new DK (or reuse the unused one), new `ls`, provisional registration, show payload |
| SHOWING | timeout 30 min, or user cancels | IDLE | erase `ls` |
| SHOWING | LINK_INIT's proof verifies | RESPONDED | derive LS, EK, send LINK_RESP |
| SHOWING | a LINK_INIT whose proof fails | IDLE | erase `ls` and LS (MUST-034); a new code is made |
| RESPONDED | — (the new device has nothing more to verify here) | SAS_PENDING | show SAS |
| SAS_PENDING | user confirms match | SAS_PENDING | send LINK_SAS_CONFIRM; wait for L's |
| SAS_PENDING | L's LINK_SAS_CONFIRM verifies and the user has confirmed | OPENING | verify L's bundle, send HandshakeInit (MUST-112) |
| SAS_PENDING | user reports mismatch, or 10 min | IDLE | erase all |
| OPENING | HandshakeResponse completes the session | AWAITING_GRANT | send CHANNEL_BINDING in the session |
| OPENING | the handshake fails, or 10 min | IDLE | erase all |
| AWAITING_GRANT | Grant and State complete and verify | LINKED | install state, register as device, drop provisional, send Done |
| AWAITING_GRANT | verification fails, or 10 min | IDLE | erase all |

The linker:

```
IDLE ──scan LinkPayload (MUST-028, MUST-029)──▶ SCANNED (connect to provisional PeerId)
SCANNED ──channel open──▶ INIT_SENT (LINK_INIT in a link frame)
INIT_SENT ──LINK_RESP proof verifies (MUST-034, MUST-035)──▶ SAS_PENDING
SAS_PENDING ──user confirms, both LINK_SAS_CONFIRM verify──▶ CONFIRMED (await N's HandshakeInit)
CONFIRMED ──HandshakeInit from the scanned dk──▶ SESSION (HandshakeResponse sent, MUST-112)
SESSION ──N's binding verifies in the session──▶ GRANTING (sign cert, issue list, send Grant + State)
GRANTING ──Done received, or 10 min──▶ DONE (push list; MUST-045)
any state but DONE ──abort, timeout, mismatch──▶ IDLE (erase ls, LS, EK; the list, if issued, stands)
```

### 6.8 Limits

A device MUST run at most one link exchange at a time in either role, and a link-capable device MUST refuse to start one when the newest list it holds already has 8 devices. **PNP-014-MUST-046** A device SHOULD accept at most 5 LINK_INIT attempts per hour under one provisional registration. **PNP-014-SHOULD-003**

## 7. Unlinking and Leaving

### 7.1 Remote unlink

The user, on a link-capable device L, removes device D. L MUST issue a new list without D (section 5.1), push it (MUST-021), send `Unlink` naming D with the new list to D if it has a session with D, and send the revocation of D to every relay it is registered at (section 8.4). **PNP-014-MUST-047** Every other device, own or contact's, stops sending to D the moment it accepts the list (MUST-019): that, and nothing D does, is what ends D's access. Unlink needs no cooperation from D and works while D is off, lost or in other hands.

A link-capable device MUST NOT remove the last link-capable device from a list (MUST-005 forbids the list; this forbids the attempt), and MUST NOT remove itself except by section 7.3. **PNP-014-MUST-048**

### 7.2 The removed device

A device that accepts a list of its own account that does not name it (MUST-019; a branch of a fork is not an accepted list and does not count, section 5.6 rule 1), or an `Unlink` naming it whose list verifies, MUST at once erase every key and session it holds, every contact, message and file key, and the account key if it had one, and MUST tell the user that this device was removed from the account; it MUST NOT send anything to any contact afterwards. **PNP-014-MUST-049** Only an AK-signed list does this: a relay's refusal (section 8.4), a sibling's unsigned word or the absence of messages MUST NOT make a device wipe. **PNP-014-MUST-050** The wipe is for the user's benefit (a device that was lost and found, or sold) and for the honest case; a device in an attacker's hands keeps what it has, which is why the content it already holds is counted as exposed (section 15).

### 7.3 Leaving

A device D that leaves on its own (the user chooses "Remove this device from the account" on D) MUST send `Leave` naming itself to every own device it has a session with, then wipe as in section 7.2; a link-capable device that receives a `Leave` in a session with D MUST issue the list without D and push it, and MUST tell the user. **PNP-014-MUST-051** The `Leave` arrives authenticated by the own-device session, so the user is told, not asked. A link-capable device that leaves and holds the account key issues the list without itself before wiping, if it is not the last link-capable device.

### 7.4 The last link-capable device

If the last link-capable device is lost, no device can issue a list again: devices can still talk, but none can be added or removed. The way back is the encrypted backup (section 12), which holds the account key. A client MUST warn when the user is about to leave, wipe or delete the data of the only link-capable device, MUST say that the account key is lost with it unless a backup exists, and SHOULD offer to make one first. **PNP-014-MUST-052** A client SHOULD suggest marking a second device link-capable, or making a backup, when an account has had one link-capable device for a week. **PNP-014-SHOULD-004**

### 7.5 States of a device

```
                     Grant verified (6.5)                      list without self, or Unlink (7.2)
  (not a device) ────────────────────────────▶ LINKED ─────────────────────────────────────▶ WIPED
                                                  │  Leave sent (7.3)                           ▲
                                                  └─────────────────────────────────────────────┘
```

## 8. Relay Behaviour

The relay's job is unchanged in kind: route signaling (both profiles) and envelopes (relay profile) to registered sockets. The unit it registers becomes the device.

### 8.1 Registration per device

The exchange of PNP-001 §10.7 gains a device id and a certificate:

```
client → relay   {"type":"register","peer_id":<64 hex>,"device_id":<64 hex>}
relay  → client  {"type":"challenge","nonce":<64 hex>,"peer_id":<64 hex>,"device_id":<64 hex>}
client → relay   {"type":"register","peer_id":…,"device_id":…,"pubkey":<DK, 64 hex>,
                  "signature":<128 hex>,"nonce":<64 hex>,"relay":<relay name>[,"relay_key":<64 hex>],
                  "cert":{"ak":<64 hex>,"created":<uint>,"sig":<128 hex>}}
relay  → client  {"type":"registered","peer_id":…,"device_id":…,"profile":…}
            or   {"type":"error","code":"register_failed" | "device_revoked","message":…}
```

The client signs, with its **device** key:

```
device_register_message =
    label      (26 bytes)  ASCII "PNP-014-device-register-v1"
 || peer_id    (32 bytes)
 || device_id  (32 bytes)
 || nonce      (32 bytes)  the relay's challenge
 || pin        ( 1 byte )  as PNP-001 §10.7
 || relay_key  (32 bytes)  as PNP-001 §10.7
 || name_len   ( 2 bytes)  big-endian
 || name       (name_len)  the canonical relay name (PNP-001 §10.7)
```

1. A device MUST register as `(peer_id, device_id)` with `signature` its DK signature over exactly `device_register_message`, built under the rules of PNP-001-MUST-084 and -085 (the challenge handling of MUST-083 is unchanged), and MUST send its certificate in `cert`. **PNP-014-MUST-053**
2. The relay MUST verify, and refuse with `register_failed` otherwise, that `peer_id` = SHA-256(`cert.ak`); that `device_id` = SHA-256("PNP-014-device-id-v1" || `pubkey`); that `cert.sig` verifies under `cert.ak` over `device_certificate_input` built from `peer_id`, `device_id`, `pubkey` and `cert.created` (section 3.2); that `relay` is one of its configured names (PNP-001-MUST-086); that `signature` verifies under `pubkey` over the message built from its own nonce and that name, with the pin rules of PNP-001-MUST-087; and that the device is not revoked (section 8.4, `device_revoked`). **PNP-014-MUST-054**
3. The relay MUST hold at most `MAX_DEVICES` = 8 registered `(peer_id, device_id)` pairs per `peer_id` at a time, an unnamed registration (rule 4) counting as one of them, and refuse a ninth with `register_failed`; a second registration of the same pair replaces the first: the relay routes to the newer socket from then on and MUST NOT tell the earlier socket, which stays connected and receives nothing further for that registration (exactly what PNP-001 §10.7 does today for a PeerId registered twice). **PNP-014-MUST-055**
4. A `register` without `device_id` is the registration of PNP-001 §10.7 as it stands; the relay MUST keep accepting it (a client of an earlier revision; a provisional registration, section 6.2) and treat such a socket as the single **unnamed device** of its PeerId: it occupies one of the account's 8 slots, it MAY coexist with named devices of the same PeerId (a legacy client and this specification's devices under one account), it receives frames without `to_device` like every other device of the account and is never addressable by `to_device`, and it is never listed in a `presence` push's `devices` (section 8.3). **PNP-014-MUST-056**

The vector `vectors/PNP-014/device_register.json` gives a register message and its signature.

### 8.2 Routing

The outer frame of PNP-001 §10.1 and the signaling frames of §10.5 gain an optional `to_device` (64 hex) next to `to`, and `from` on forwarded signaling gains `from_device`:

1. A frame with `to_device` MUST be delivered to the socket registered as `(to, to_device)` and to no other; when none is registered, a signaling frame is answered `{type:"error", code:"peer_offline", peer_id:<to>, device_id:<to_device>}` (PNP-001-MUST-073 for the device) and a `message` frame in the relay profile is queued for that device (PNP-001-MUST-068 for the device). **PNP-014-MUST-057**
2. A frame without `to_device` MUST be delivered to every socket registered under `to`, and MUST be treated as `peer_offline` / queued only when none is. **PNP-014-MUST-058**
3. The relay MUST set `from_device` to the sender's registered device id on every signaling frame it forwards, as it sets `from`, and MUST NOT let the client supply either. **PNP-014-MUST-059**
4. A client that implements this specification MUST set `to_device` on every frame to a device whose id it knows, and MUST NOT send an `rtc_offer` without it to an account whose list it holds: an offer fanned out to eight devices gets eight answers for one connection. **PNP-014-MUST-060**

Envelopes carry `dest_device_id` inside (section 4.6); the relay reads only the outer frame.

### 8.3 Presence

`watch` (PNP-001 §10.5) names PeerIds, as before: a contact is one account. The `presence` push gains the devices:

```
{"type":"presence","peer_id":<hex>,"online":true,"devices":[<64 hex>, …]}
{"type":"presence","peer_id":<hex>,"online":false}
```

The relay MUST send `presence` for X to W, under the mutuality rule of PNP-001-MUST-076 taken at the account level (any device of X watches W and any device of W watches X), whenever the set of X's registered devices changes, delivering the push to those sockets of W that watch X (a socket of W that does not watch X gets nothing), listing the **named** device ids registered at that moment and `online:true` while any device of X, named or unnamed (MUST-056), is registered; a push for an account whose only registered device is unnamed carries `online:true` and no `devices` member; `online:false` goes out when no device of X is registered. **PNP-014-MUST-061** A watcher that receives `online:true` without `devices` treats the account as a single unnamed device (section 9.7).

An account may watch itself: the relay MUST accept a `watch` that names the watching socket's own `peer_id` (PNP-001 §10.5 drops the sender's own id; under this specification it is kept), and MUST then push to that socket the presence of the account's **other** registered devices (`devices` listing their ids, the watching device's own id left out; `online:false` when none), whenever that set changes, and to no other socket on account of this watch. **PNP-014-MUST-105** This is how siblings learn which of their own devices are online without a contact in between; the mutuality rule of MUST-061 is trivially met (the account watches itself) and nothing is disclosed that the account's own devices do not already know. Who learns it is unchanged: a mutual watcher, which is a contact. What it learns grows by the device ids, which it needs to open a data connection to each (MUST-060) and would learn from the first `peer_offline` otherwise.

### 8.4 Revocation

A link-capable device tells the account's relays that a device is gone, so that the relay stops routing to it even if it still holds a valid certificate:

```
client → relay   {"type":"device_revoke","peer_id":<64 hex>,"device_id":<64 hex>,"signature":<128 hex>}
relay  → client  {"type":"revoked","peer_id":…,"device_id":…}
            or   {"type":"error","code":"revoke_failed"}

device_revoke_message =
    label      (24 bytes)  ASCII "PNP-014-device-revoke-v1"
 || peer_id    (32 bytes)
 || device_id  (32 bytes)
```

1. The relay MUST accept a `device_revoke` only on a socket registered as a device of `peer_id` whose `signature` verifies under that account's key (the `cert.ak` of the socket's registration) over `device_revoke_message`, and on accepting it MUST close any socket registered as `(peer_id, device_id)` and refuse that pair's registration (`device_revoked`) for as long as it remembers the revocation; it MUST remember it while any device of `peer_id` is registered and SHOULD remember it for 30 days. A relay of **either** profile MUST accept `device_revoke` and answer it with `revoked` or `error` / `revoke_failed`: the list of frame types a signaling-only relay accepts (PNP-001-MUST-071) gains it, since revocation is part of routing, not of carrying content. **PNP-014-MUST-062**
2. A relay MUST cap revocations it stores per `peer_id` at 64, dropping that account's oldest when a 65th arrives, and in all at a configured number (the reference relay: 65536). At the total cap it MUST make room only by evicting, oldest first, revocations of accounts that have **no** registered device; a revocation of an account with a registered device is never evicted by the total cap. When nothing can be evicted the relay MUST refuse the new revocation with `{type:"error", code:"revoke_failed", reason:"revocations_full"}`, and the revoker retries later (and at its other relays). **PNP-014-MUST-063** Rule 1's promise ("remembered while any device of the account is registered") therefore holds against the total cap; an operator who sees `revocations_full` raises the number.

Only the account key can produce the signature, so only a link-capable device can revoke; a relay's refusal is not a reason for the refused device to wipe (MUST-050), since any relay can refuse anything. The message carries no time: a device id is never reused (MUST-002), so a revocation is permanent and a replay says nothing new. The vector `vectors/PNP-014/device_register.json` gives one.

### 8.5 Caps and store-and-forward

The per-address and per-socket caps of PNP-001-MUST-075 stay as written, with these readings: the "64 PeerIds registered at once from one address" (PNP-001 v0.24; 3 before) counts distinct `peer_id`s, so an account's several devices on one network count once; sockets, register frames and frame budgets are per socket as before. **PNP-014-MUST-064**

The signaling caps of PNP-001-MUST-074 (60 frames per minute and 240 per hour per sender; 64 per 10 minutes per sender–recipient pair) are per **account**: the sender is the sending socket's `peer_id`, whatever its device, so an account's devices share its budgets, and the recipient is the `to` account, whether the frame names a device or not; a frame without `to_device` that the relay fans out to several devices (MUST-058) MUST count once against each budget, not once per copy. **PNP-014-MUST-099** A modified client gains nothing by registering eight devices, and a fan-out costs the sender what one frame costs.

In the relay profile, the per-recipient store-and-forward bounds (PNP-005 §5.4, PNP-001-MUST-077: 256 messages, 4 MB, the recipient count cap and the total cap) apply **per account**: all queued frames for all devices of a `peer_id` share one budget. **PNP-014-MUST-065** The operator's exposure per account therefore does not depend on how many devices its user has, which the relay cannot bound otherwise (it verifies certificates, not lists, and a link-capable device can mint eight). The cost falls on the account that chose many devices: a sender fanning out to a recipient with eight devices fills that recipient's mailbox eight times faster. In the default signaling-only profile nothing is queued at the relay, and the sender's own queue per device (section 9.3) is the only buffer.

The relay SHOULD apply PNP-001-SHOULD-017 to device ids as to PeerIds: none at the default log level, none paired with addresses, none in request URLs. **PNP-014-SHOULD-005**

## 9. Sessions and Fan-out

### 9.1 Session keying

A session is between two devices. An implementation MUST key its sessions by `(PeerId, device_id)` of the remote device and MUST NOT look a session up by PeerId alone; where PNP-001 §5.3.1 (MUST-064) commits a bootstrap session "keyed by the scanner's PeerId", the key is `(SHA-256(candidate_IK), device_id)` with the device id taken from the bundle inside the bootstrap handshake, and where PNP-002 §8.5 keeps a session "keyed by peer identity" across a rotation, the identity is the device. **PNP-014-MUST-066** A device has one session per remote device, and up to 8 per contact; with its own account's other devices it has up to 7.

### 9.2 Opening a session with a device

A device A of account P opens a session with a device B of account Q (Q may equal P) by the X3DH of PNP-002 §5.1 with these substitutions, and no others:

- the identity key of each side is its **device key** (converted to X25519 as PNP-002-MUST-032 converts the identity key): `DH1 = X25519(DK_A, SPK_B)`, `DH2 = X25519(EK_A, DK_B)`, `DH3`, `DH4` as written;
- B's bundle is a `DevicePreKeyBundle` (section 3.4), and A MUST verify B's certificate against the account key A holds for Q and B's `spk_sig` under B's `dk` before computing anything (MUST-009), and MUST verify that B's device id is on the newest list A holds for Q, or on the list B's `identity` frame carried if that one is newer (section 5.5). **PNP-014-MUST-067**

What authenticates the session is the chain *account key the user verified → certificate → device key → pre-keys*, in the place of the bare identity key. The handshake stays deniable (PNP-002-MUST-035): the certificate is the account's statement about its own device, made once, not a statement about any session.

With a post-quantum bundle the handshake is PQXDH (PNP-002 §11.8): the device encapsulates to B's one-time or last-resort PQ pre-key, `SK` is derived as PNP-002 §11.4 says with the device keys where it says IK, and the associated data of PNP-002 §11.5 is `DK_A || DK_B || kem_id || PQPK_B`. The session then runs the PNP-015 ratchet, one per device-pair session (PNP-015 §7.3).

A device obtains a bundle from the `identity` frame of the direct channel (MUST-013), from a bootstrap handshake (PNP-003 §3.3, whose `prekey_bundle` is a DevicePreKeyBundle under this specification), or by any path PNP-002 §5.1 allows. The HandshakeInit (PNP-002 §3.2) carries the device key in `ik_a` and the session is keyed as section 9.1 says.

**Carrying the handshake.** PNP-002-MUST-009 puts the HandshakeInit in a PNP-001 envelope with `msg_type` 0x05, which presumes a way to encrypt an envelope to a peer one has no session with; the bootstrap solves it with a secret from the QR (PNP-001 §5.3.1) and this specification has to solve it for every new device pair. A HandshakeInit or HandshakeResponse between two devices that have no session yet MUST be carried: on a direct data channel, as the plaintext frame `{"type":"handshake","payload":<hex of its CBOR>}` (section 4.5), sent after the `identity` frames and before any envelope, with the responder's HandshakeResponse on the same channel; over a relay (a `message` frame in the relay profile, or a store-and-forward delivery), as a HANDSHAKE (0x05) envelope with `dest_device_id` set and `source_hint` carrying the sender's device key, processed as PNP-001 §5.3.1 processes a bootstrap-completing envelope with the X3DH shared secret `SK` in the place of `BS`. In both forms the receiver MUST verify the initiator's bundle and certificate (MUST-067) before it computes anything, and a handshake frame on a channel whose peer's `identity` frame did not verify, or that arrives after a session exists, MUST be ignored. **PNP-014-MUST-103** The handshake messages are self-protecting (their `ciphertext` is under the X3DH-derived key, PNP-002-MUST-007), so the plaintext frame exposes only what the envelope's cleartext would: that a handshake happens, and the public keys in it.

### 9.3 Fan-out to a contact

A device that sends a content message to a contact Q MUST encrypt and send it, as a separate envelope with its own `message_id`, `dest_device_id` and `dlv`, to **every** device on the newest list it holds for Q, over the session with that device, opening the session first where none exists, and MUST NOT send it to a device that is not on that list. **PNP-014-MUST-068** A device for which no path exists now (offline, no verified connection) gets its copy from the sender's queue when one does; the sender MUST keep a queue per `(PeerId, device_id)` and MUST drop the queue of a device that leaves the list. **PNP-014-MUST-069** The sender's own queue is where an offline device's messages wait in the default profile (PNP-001 §10.5), so an unlinked device's queued messages are simply discarded, unsent.

**When a message counts as sent.** A fanned-out message has one meaning to the user and several copies on the wire. A sender MUST show the message as delivered ("sent" in the user interface; PNP-001 §10.1.1's provisional `queued` state does not count) once the **first** device of the contact acknowledges its copy (an acknowledgment inside the session, PNP-001 `requires_ack` / CONTROL 0x03), MUST keep every other copy in its per-device queue (MUST-069) until that device acknowledges its own copy or leaves the contact's list, and MUST NOT show the message as failed while any copy is still queued for a device on the list. **PNP-014-MUST-108** One device having it means the contact has it; the others get theirs when they come online, and a client MAY show the per-device state behind the message's details. **PNP-014-MAY-004** A copy to the sender's own devices (section 9.4) is never part of this: it is for the account's own record, and a sibling that is off for a week does not keep a message "unsent".

Content messages are TEXT (0x01), CONTROL (0x03), FILE_TRANSFER (0x15) and CALL_SIGNAL (0x0B, with the exceptions of section 10); HANDSHAKE, CHANNEL_BINDING, DEVICE_LIST, DEVICE_LINK and DEVICE_SYNC are per session or per account and are not fanned out as content.

The envelopes of one message to the devices of one contact SHOULD be sent together, so that the contact's devices see it at the same time, and a sender SHOULD pace fan-out so that it stays within PNP-006 and the relay's caps rather than send eight copies in one burst. **PNP-014-SHOULD-006**

### 9.4 Fan-out to own devices

A device that sends a content message of type TEXT, CONTROL or FILE_TRANSFER to a contact MUST also send it to each of its own other devices on the newest list of its own account, wrapped as a DEVICE_SYNC `Sent` (section 4.4) with the original `to`, type, `message_id` and plaintext body, so that the conversation reads the same on every device of the account. **PNP-014-MUST-070** CALL_SIGNAL is not synced this way (section 10 has its own signals); a received message is not synced at all, since the contact's device sent it to every device already.

A sibling that receives a `Sent` MUST record it as a message its own account sent to `to`, deduplicated by `(to, id)`, and MUST NOT act on it as if it had arrived from `to`: a synced FILE_TRANSFER `offer` shows as an offer the account made, which this device cannot serve (section 11); a synced `accept` shows that another device of the account took the file. **PNP-014-MUST-071**

### 9.5 Designated initiator

PNP-011 §2 names the designated initiator of a pair of peers as the one with the lower PeerId; it offers the data connection. Between devices of two accounts that rule stands per account pair: the device of the account with the lower PeerId offers, for each pair of devices. Between two devices of one account, the device with the lower device id MUST offer. **PNP-014-MUST-072**

### 9.6 Pairing under this specification

PNP-003 pairs accounts, and runs between one device of each. The QR payload's `ik` and the BootstrapHandshake's `ik` remain the **account** key (the presenting device need not hold its secret: BS and the proof use public keys and BS), `prekey_bundle` is the device's `DevicePreKeyBundle`, the scanner's first envelope carries the account key in `source_hint` (PNP-001-MUST-063), and the session is keyed by `(PeerId, device_id)` (MUST-066). On CONTACT_ESTABLISHED each device MUST send its account's newest list in the session (it is also in the `identity` frame of the channel), and each then fans out to the other account's remaining devices (section 9.2, 9.3). **PNP-014-MUST-073** The safety number (PNP-002 §10) compares account keys and is compared once per contact, not per device.

### 9.7 Peers that do not implement this specification

A device whose `identity` frame has no `deviceId` (MUST-013) is a client of an earlier revision: one device, one identity, sessions keyed by PeerId. A device MUST treat such a peer as an account with a single unnamed device, send to it without `dest_device_id` and `to_device`, and MUST NOT send it DEVICE_LIST, DEVICE_LINK or DEVICE_SYNC. **PNP-014-MUST-074** Such a peer treats every device of this account as the same contact and replies to whichever it is connected to; what it sends reaches one device only. Nothing is deployed that has to interoperate this way (the implementation note), and this rule exists so that the transition has a defined behaviour, not so that it lasts.

Such a peer runs PNP-002 and PNP-003 on identity keys alone: it computes X3DH against our **account** key (`DH1`/`DH2` with the key its PeerId hashes, PNP-002 §5.1) and cannot verify a device certificate, so the only device of ours that can hold a session with it is one that holds the account key's secret. A **link-capable** device MUST pair with such a peer (section 9.6: the bootstrap runs between the two account keys exactly as PNP-003 says; the peer's `prekey_bundle` is a plain PNP-002 bundle whose `ik` is its identity key, taken as its single unnamed device certified by nothing but that key; our side uses the account key as its IK for that session, as a client of the earlier revision would), MUST talk to it by this section's path, and MUST NOT refuse, drop or warn about a peer, or a pairing, for the sole reason that it has no `deviceId`, no certificate or no list. **PNP-014-MUST-107** A contact is a contact whether or not it has more than one device; the safety number (PNP-002 §10) is the same either way.

A single-device peer that implements PNP-002 §11 publishes post-quantum bundles and pairs by PQXDH on the identity keys, in either role. One of a revision before PNP-002 §11 publishes a classical bundle and runs X3DH only. Under PNP-002-MUST-058 a device whose bundle is post-quantum refuses the classical `HandshakeInit` such a peer would send against it, so the peer pairs only as the **responder** of the PNP-002 handshake (it shows the code, PNP-003 §5.4, and the device initiates on the peer's classical bundle), and under PNP-002-MUST-060 only where the device's `pq_policy` is `allowed`; under `required` the pairing fails and the user is told that the contact offers no post-quantum key. That refusal is for the missing post-quantum key, not for the missing `deviceId`, certificate or list, so MUST-107 does not require the device to pair; a classical session made under `allowed` is recorded and shown as classical (PNP-002-MUST-060).

A device **without** the account key cannot hold a session with such a peer. It MUST NOT attempt a handshake with a peer it knows to be single-device (from a `State{contacts}` record whose list is null and whose devices are unknown, MAY-003, or from an `identity` frame without `deviceId`); it MUST show such a contact as reachable through the account's link-capable devices, read-only: it displays the conversation from the DEVICE_SYNC copies (`Sent` from the siblings that wrote to the contact, `Received` under MUST-110) and does not offer to send. A user who tries to pair with a single-device peer from such a device (the peer's BootstrapHandshake arrives with a plain PNP-002 bundle, no certificate) MUST be told to pair from a link-capable device, and the attempt MUST be abandoned without a session. **PNP-014-MUST-109**

A link-capable device that holds a session with a single-device peer MUST send each of its siblings, as a DEVICE_SYNC `Received` (section 4.4), every content message (TEXT, CONTROL, FILE_TRANSFER) it receives from that peer, with `from` = the peer's PeerId, `mt`, the envelope's `message_id` as `id`, its own receipt time as `ts` and the plaintext `body`; a sibling MUST record a `Received` that arrives in an own-device session as a message received from `from`, deduplicated by `(from, id)`, and MUST ignore one that names a `from` whose list it holds (a multi-device contact sends to every device itself; a `Received` for it is a mistake or a forgery by a sibling). **PNP-014-MUST-110** Together with the `Sent` copies of section 9.4 this gives every device of the account the whole conversation with a single-device contact; only writing to that contact is confined to the devices that can.

**Why read-only rather than relay-through-sibling (this version).** The alternative — a non-link-capable device handing its message to a link-capable sibling, which sends it on in its legacy session — would be a second delivery path with its own queueing (the sibling may be off for days), acknowledgment, ordering and failure semantics, and a message the user wrote on one device that silently waits on another. Single-device peers are a transitional case (the paragraph above: this section exists so that the transition has a defined behaviour, not so that it lasts), and the account's link-capable device, which the user holds, can always write to them. This version therefore states the limitation and keeps the protocol small; a later version may add a relayed send if the transition lasts long enough to need it. Section 15 says what the limitation does and does not cost.

## 10. Calls

PNP-011 defines a call between two peers on their verified data connection. Under this specification:

1. A caller MUST send the call's `offer`, with one `callId` and one description, in the session of **every** device of the callee with which it has a verified data connection at that moment, and `ice` signals found before an answer to the same devices; every callee device that receives the offer rings as PNP-011 §4 says. **PNP-014-MUST-075**
2. The first `answer` the caller receives wins: the caller applies it, continues the call with that device alone, and MUST send `answeredElsewhere` with `callId` and `deviceId` = the answering device's id to every other device it offered to; later `answer`s for that `callId` MUST be ignored. **PNP-014-MUST-076**

   2a. Until an `answer` has won, the caller's `hangup` (the user ending the call, or a failure) goes to every device it offered to. A `reject` from one of those devices before any `answer` ends the call: the caller reports it declined (PNP-011 §4.1) and MUST send `hangup` to every other device it offered to. Once an `answer` has won, a `reject` or `hangup` for the call from any device but the answering one MUST be ignored. **PNP-014-MUST-113** A decline is the account's answer, as busy is (item 4); a device that wants to stop ringing only for itself has nothing to send.
3. A callee device that accepts MUST send `answeredElsewhere` with its own `deviceId` to its own other devices (in their own-device sessions), and a device that receives `answeredElsewhere` for a call it is ringing for MUST stop ringing and record the call as answered on another device, not as missed; one that had itself answered and receives `answeredElsewhere` naming another device MUST end its call connection without a `hangup` and report the same. **PNP-014-MUST-077** A device that holds a call id as answered on another device (it received `answeredElsewhere` for it, from a sibling or from the caller) MUST NOT ring for an `offer` of that call id that arrives afterwards and MUST NOT answer it, not even with `reject`: the sibling's signal and the caller's offer travel in different sessions and either may come first. **PNP-014-MUST-114**
4. **Busy is per account.** A device MUST treat its account as busy (PNP-011-MUST-009) while it holds a call itself or while a sibling has told it, by `startedElsewhere` or `answeredElsewhere` without a following `endedElsewhere`, that the sibling holds one. A device that sends an `offer` MUST send `startedElsewhere` (`callId`, `deviceId`, `peerId` of the callee) to its own other devices, and a device whose call ends in any way MUST send `endedElsewhere` (`callId`) to them. **PNP-014-MUST-078** A device that has heard nothing from a sibling for 2 minutes after a `startedElsewhere` or `answeredElsewhere` with no `endedElsewhere` SHOULD stop counting that call as held; a sibling with which it has a verified data connection counts as heard from, since nothing else is sent between the two signals however long the call lasts. **PNP-014-SHOULD-007**
5. The 60-second ringing timeout (PNP-011-MUST-010) is the caller's: when it fires the caller sends `hangup` to every device it offered to, and each reports a missed call; a client SHOULD show one missed call per `callId`. **PNP-014-SHOULD-008**
6. The designated initiator for the data connection is section 9.5. A `callId` names one call across all of a pair's devices; a signal that names a call held with another account than its sender is ignored (PNP-011 §4.1).

The three signals are JSON members of CALL_SIGNAL bodies as PNP-011 §3.2 defines them; a peer that does not know them ignores them (PNP-011-MUST-004). `answeredElsewhere` is the one signal here that crosses accounts (caller to the callee's other devices); `startedElsewhere` and `endedElsewhere` travel only between own devices, and a device MUST ignore either when it arrives from another account. **PNP-014-MUST-079**

## 11. File Transfers

A PNP-010 transfer is scoped to a pair of peers; under this specification it is offered to an account and received by one device.

1. The sender fans the `offer` out to every device of the receiver (MUST-068) with the same `id`. The first `accept` wins: the sender MUST serve records to the accepting device alone (the channel `pn-file/<id>` is on the connection to that device), and MUST send `cancel` with reason `5 elsewhere` to every other device it offered to; a later `accept` from another device MUST be answered with `cancel` reason 5. **PNP-014-MUST-080**
2. A receiver device that gets `cancel` reason 5 MUST move the transfer to `cancelled` as PNP-010-MUST-035 says and MUST show it as received on another device, not as failed. **PNP-014-MUST-081**
3. Resume (PNP-010 §7.1) stays with the accepting device: only it opens the transfer's channel, and the sender MUST close a `pn-file/<id>` channel opened by any other device (PNP-010-MUST-012 applies with "that peer" read as that device). **PNP-014-MUST-082**
4. The offering device alone can serve the file. Siblings learn of the offer by DEVICE_SYNC (MUST-071) and MUST NOT answer a channel for it. **PNP-014-MUST-083**

The reason code is added to PNP-010 §4.4:

| Code | Name | Meaning |
|------|------|---------|
| 5 | elsewhere | Another device of the receiver's account accepted the transfer. |

## 12. Backup and Restore

`docs/web-port/backup.md` specifies an encrypted backup file holding the identity secret (now: the account key), contacts, settings and optionally history. Its format 1 also held sessions; format 2 holds none, and a format 1 file's sessions are dropped when it is read (rule 1). Under this specification:

1. A backup MUST carry the account key only if the device making it is link-capable, MUST carry the account's newest device list, and MUST NOT carry the device key or any session; a reader MUST ignore sessions in a backup of an earlier format. **PNP-014-MUST-084**
2. A device restored from a backup is a **new device**: it MUST generate a new device key and a new device id, MUST NOT reuse any ratchet state, and MUST open new sessions with every contact device. **PNP-014-MUST-085** Two devices with one device key would send from one ratchet twice (PNP-002 §5.9).
3. A restore with the account key makes the device link-capable. Before it issues a list it MUST, for up to 30 seconds, obtain the newest list of its account that it can — from any sibling that answers, and from contacts by the `request` of MUST-022 over channels it opens with the backup's contact keys — and MUST then issue, as the next version after the newest list obtained (or after the backup's list when nothing newer was obtained), a list with that list's devices plus itself; a client MUST show the user the devices that list names before it is issued. **PNP-014-MUST-086** A backup made before a stolen device was unlinked would otherwise bring that device back.
4. A restore without the account key (the backup was made on a device that was not link-capable) cannot make the device a member of the account. The client MUST say so, MUST offer to link the device (section 6) instead, and MAY import the backup's history and contact names once the device is linked. **PNP-014-MUST-087**

The contact's view: a restored device is a device added to the list (MUST-020 tells them), with new sessions; nothing about a contact "coming back from a backup" needs to be shown, and the stale-session failure that format 1 of `backup.md` had does not arise, because no session is restored (format 2, "No session in a backup"). Since no session is in a backup, no PNP-015 epoch state (epoch keys, a pending ML-KEM decapsulation key) is either (PNP-015 §7.4), and no PQ pre-key secret: the restored device generates new ones with its new device key.

## 13. Identity Rotation

PNP-002 §8 replaces the identity key, and so the PeerId. Under this specification the rotated key is the account key, and only a link-capable device can rotate. A rotating device MUST issue, under the new account key, a certificate for every device on the newest list (same device keys, same device ids) and a device list with `version` 1, `prev_hash` null and the same entries, and MUST send the IDENTITY_ROTATE envelope in every session it has — to every contact device, as PNP-002 §8 says, and to every sibling — followed in the same session by that list; a receiver MUST accept the new list only after the rotation payload verified, and MUST hold it for the new PeerId. **PNP-014-MUST-088** The grace window and the receiver behaviour of PNP-002 §8 are unchanged.

**Re-certifying the siblings.** A sibling's certificate is signed by the old account key and is no good under the new PeerId. Right after the IDENTITY_ROTATE and the new list, the rotating device MUST send each sibling, in their own-device session, a DEVICE_LINK `Recert` (section 4.3) carrying that sibling's new certificate (for the sibling's own `dk`, under the new account key) and the new list. A sibling MUST accept a `Recert` only when all of these hold: it arrives in a session with a device of its own account; an IDENTITY_ROTATE from its own account has verified in that session (PNP-002-MUST-037) and `cert.ak` is exactly the `new_ed25519_pub` that rotation announced; `cert` verifies (MUST-004) and is for the sibling's own `dk`; and `list` verifies under `cert.ak` with `version` 1 and names the sibling. On accepting, the sibling installs the certificate, holds the list for the new PeerId, re-registers at its relays as `(new PeerId, device_id)` (section 8.1) and uses the new certificate in its bundles (section 3.4) from then on; a `Recert` that fails any condition MUST be ignored without change of state. **PNP-014-MUST-100** A `Recert` to a sibling whose entry on the new list has `link` true MUST carry the new account secret key in `ak`, and one to any other sibling MUST carry `ak` null; the sender MUST send it only inside the own-device session (as `Grant.ak`, MUST-042) and zeroize its copy of the message, and the receiver MUST install the key only after every check of MUST-100 has passed (in particular that `cert.ak` is the public key of what `ak` holds, and that the list it is link-capable on is signed by it), MUST hold it as MUST-003 requires, and MUST discard `ak` unread when any check fails or when its own entry is not link-capable. **PNP-014-MUST-106** Without this a link-capable device would lose the account key at every rotation; with it the rotation changes which key the account is, not which devices hold it. The rotation payload is what authorises the new key (it is signed by the old one); the `Recert` only carries what that key then signed, so it cannot move a device to a key the rotation did not announce.

**A contact's rotation.** When a contact rotates, the devices of the newest list the receiver holds for the contact's **old** PeerId MUST stay known — accepted as senders (section 5.5) and sent to (section 9.3) — under the new PeerId until the first list under the new account key is accepted, at which point that list governs. **PNP-014-MUST-102** The new list arrives from one of those devices (MUST-088); were they unknown under the new PeerId, the list would be held as an envelope from an unknown device (MUST-026) and dropped after 60 seconds, and the contact never reached again.

## 14. Groups and MLS

This specification covers one account's devices and the 1:1 sessions between devices of two accounts. Groups (PNP-009 today; MLS, PNP-012, in M2) are built on top of it: a group's members are accounts, and a member's devices are what the group protocol addresses. When groups move to MLS, and when own-device synchronisation later moves to an MLS group of the account's own devices, the account key, the device certificate, the device list and its acceptance rules (sections 3 and 5), linking (section 6), unlinking (section 7) and the relay's view (section 8) do not change: MLS leaf credentials for a device are its device key and certificate, and membership of the account's own-device group follows the device list. Nothing in sections 9 to 11 is designed to be preserved under MLS; those sections describe the Sesame model this specification uses.

## 15. Security Considerations

**A device is compromised (not link-capable).** The attacker has that device's device key, its sessions, and the content on it. It can read and send in those sessions until the user unlinks it, and nothing it holds lets it add a device or sign a list: the account key is not there (section 3.1). After the device leaves the list, no contact device and no sibling encrypts to it (MUST-019, MUST-068), the relay refuses it once revoked (section 8.4), and its queued messages are dropped at the senders (MUST-069): it decrypts nothing new, which is THREAT_MODEL §3.4's promise. If the attacker's access ends while the device is still linked, the Double Ratchet's post-compromise security applies per session as in PNP-002 §6: each session heals at its next DH ratchet step. Content already on the device is exposed as THREAT_MODEL §4 says of any compromised endpoint; the wipe of section 7.2 is for honest devices and lost ones, not a defence against an attacker who already copied the data.

**A link-capable device is compromised.** The attacker holds the account key: it can issue lists, add a device of its own, remove the user's devices and, as with any identity key compromise (PNP-002 §6.2), impersonate the account to new contacts. The user's devices can no more stop it than it can stop them; both hold the key. What remains is **detection**: the attacker's device is on a list every contact and every sibling accepts, and MUST-020 makes every client say so, naming the label and the time, in the conversation — the user's own devices show it in the device list, and the contacts' do in their conversations with the user. This is a MUST rather than a SHOULD because it is the only path by which a user, or a contact, learns that the account has an extra reader: nothing on the wire differs, the attacker's device reads what the honest devices read, and a client that stays quiet turns an undetectable compromise into a permanent one. Signal makes the same choice. After detection the user unlinks the device (the attacker can re-add it: the race is lost by whoever is offline) and rotates the identity (PNP-002 §8, section 13), which the attacker can also do; recovering from a compromised account key is, as in PNP-002, a matter of re-verifying with contacts out of band, and this specification does not pretend otherwise. Marking few devices link-capable (the default: only the first) bounds how many devices expose the key.

**Rollback.** A receiver accepts a list only above the version it holds (MUST-018), so a relay or an attacker that replays an older list signed by the account key — one that still names a removed device — is refused. The order is per receiver: a contact that never saw version 5 accepts a replayed version 4, which is why devices answer stale lists with their newest (MUST-023, MUST-024) and why a list is pushed in every session (MUST-021) and carried in every `identity` frame (MUST-013). `prev_hash` chains lists so that a receiver can tell a missed list from a fork.

**Forks.** Two valid lists of one version (section 5.6) are the one case where "newest wins" has no answer, and the dangerous outcome is a removal lost: a stolen device unlinked on one branch, still listed on the other, carried forward by whoever built on the wrong branch. Section 5.6 closes it from both ends. While a receiver holds two branches it encrypts only to the devices on both (MUST-089), so from the moment any receiver has seen the removing branch, the removed device gets nothing new from that receiver, whichever branch arrived first; and the merge is defined so that removal wins and a receiver that can check it refuses one that resurrects a device (MUST-090, MUST-092). A device that was *added* on one branch waits for the merge: availability yields to the removal. The remaining exposure is the window before the removing branch reaches a receiver at all, which is the same window an unforked removal has, and the account key itself, whose holder can issue any later version (the compromise above). Branches are forwarded (MUST-089), so a fork does not stay hidden on the device that saw it: every device of the account learns of it and a link-capable one merges it.

**Freezing an account by mutual removal.** A compromised link-capable device can issue a list removing the user's link-capable device while the user's device removes it: the merged set has no link-capable device, no merge is issued automatically (MUST-093), and receivers that hold both branches have an empty intersection and send nothing new to the account (MUST-094). The attacker has frozen the account for those receivers; it has not taken it over. Nothing lets the attacker's device become the sole survivor: no merge is accepted that a receiver can check and that resurrects a removed device (MUST-092), and the automatic merge rule never adds a device back. The user resolves it from the device they hold, after seeing both branches, by confirming that device (MUST-093): a checking receiver accepts that merge because the one device added back is on the branch the merge's `prev_hash` names and was link-capable there (allowance (a) of MUST-092). The attacker can do the same from its device — but only on its **own** branch: a confirmed merge that adds back a device from the other branch, or more than one device, is refused by every receiver that can check it, so the attacker's device cannot confirm the user's device away, nor the user's device the attacker's; each side can at most restore itself. Two confirmed merges at the same version are a fork again, with an empty intersection, and the freeze continues. Rotating the identity (section 13), which an account-key holder on either side can also do, is the other way out. As with every account-key compromise, the end is re-verification with contacts out of band; what the mechanism guarantees is that until then no receiver encrypts to a device the user removed.

**A malicious relay hiding devices.** The relay never carries a list and cannot forge one. It can withhold a device's presence, drop frames to or from it and refuse its registration: that device is cut off (a denial of service the relay can always perform), but no sender stops encrypting to it (the list, not the relay, decides) and its messages wait in the senders' queues. It cannot make a sender skip a device, add a device, or deliver an envelope meant for one device to another (MUST-014). It can delay the list push by cutting the connections it rides on, which the devices notice as connections failing.

**Linking phishing.** The attack is: make the victim scan, on their link-capable device, a link payload shown by the attacker's device. Three things stand in the way. The payload is of a kind the victim's client refuses outside the "link a new device" screen (MUST-028), which says what it does (MUST-030); the SAS must be confirmed on both screens (MUST-038), so the victim must be reading digits off a device they do not hold and be told they match by the attacker, in a flow that told them not to; and the result is announced to every contact and shown on every device (MUST-020). A remote attacker can still talk a determined victim through it, as with any pairing; the flow is designed so that doing it by accident is not possible.

**An intercepted link code.** The text form exists so that a user can carry the code from the new device to the linker by [Copy code] / [Share] and [Paste theirs]; a user who sends it over another channel instead (a message to themselves, an e-mail, a cloud clipboard) exposes it to whoever reads that channel. The code alone never suffices. An interceptor who uses it first can run the exchange with the new device — as a would-be linker, offering the new device a place in the *interceptor's* account, since the interceptor has no key of the victim's — and the exchange then stops at the SAS: the user's own linker took no part, shows no SAS (or, having lost the race, a failure), and the comparison on both screens (MUST-038) cannot succeed, so the user does not confirm and the attempt is erased (MUST-040). The code gives the interceptor nothing about the victim's account: it carries a fresh device key and a one-time secret, not the account key, and it was shown by a device that has nothing yet. What the interceptor can do is spend the code (it works once), which the user notices as a link that did not happen and starts again from a fresh code. A client SHOULD say, next to [Share], that the code is for the user's own other device and should not be sent to anyone else. **PNP-014-SHOULD-012**

**Single-device peers.** A peer of the earlier revision authenticates us by the account key alone, so only a device holding it can speak to that peer (MUST-107); a device without it is read-only towards that contact and sees the conversation through `Sent` and `Received` copies from its siblings (MUST-109, MUST-110). Security-wise this costs nothing new: the account key is already on every link-capable device, the legacy session is the PNP-002 session the peer would have had with a single-device account, and the `Received` copies travel only inside own-device sessions. What it does not provide is a way for a non-link-capable device to write to such a contact; a malicious sibling could also forge a `Received` for a single-device contact (it could forge a `Sent` already, section 16), which is within what a compromised sibling can do and no worse. A `Received` for a contact whose list the sibling holds is refused (MUST-110), so the path cannot be used to inject messages "from" a multi-device contact.

**No credential to steal or phish.** There is no password, server account or token for an account (MUST-096), so there is nothing a server breach, a phishing page or a reused password can yield. What an attacker has to obtain is a device key with its certificate, or the account key — key material that never leaves a device except the account key's one crossing inside a SAS-verified link session (MUST-042) and the user's own encrypted backup.

**Replay and reflection in linking.** Proofs and confirmations carry role bytes (MUST-034, MUST-039), nonces are refused when seen (MUST-036), one LINK_RESP per link secret is accepted (MUST-035), LS is derived with labels of its own (section 6.3) so that nothing computed in a PNP-003 pairing is valid in a link exchange or the reverse, and every secret of a failed attempt is erased (MUST-037, MUST-040).

**The account key in transit.** The key crosses between devices once per link-capable device, inside the own-device session that N opened on L's certified bundle after the user confirmed the SAS on both screens (MUST-042, MUST-112): that session's keys come from the device keys the SAS authenticated, so someone who saw the link code and relays the exchange learns nothing from it. It is never in a certificate, a list, a relay frame or a contact's session.

**The relay's certificate check.** A relay accepts a registration only with a certificate signed by the key the PeerId hashes to (MUST-054), so nobody can register as a device of an account they do not hold the key for, which would otherwise let anyone receive an account's signaling and (relay profile) ciphertext and learn its contacts' PeerIds. Revocation (section 8.4) closes the gap that a certificate without expiry leaves.

**Denial of service.** Link exchanges are one at a time and rate-limited (MUST-046, SHOULD-003); held envelopes from unknown devices are bounded in number and time (MUST-026); a device list is at most 8 entries with 64-byte labels, so a push is one envelope; a device has at most 8 registrations per account and the per-address caps stand (MUST-055, MUST-064); revocations are capped (MUST-063); fan-out multiplies a sender's traffic by at most 15 (8 recipient devices, 7 own), and the sender paces it (SHOULD-006); store-and-forward is budgeted per account (MUST-065). A compromised link-capable device can remove every other device; that is the compromise above, not a separate attack.

**What is not protected.** As PNP-002: a compromised account key; a device whose storage the attacker reads while unlocked (THREAT_MODEL §3.4); deniability is as PNP-002 gives it (the certificate and the list are signed statements about the account's own devices, made once, not about messages).

## 16. Privacy Considerations

**What the relay learns, stated exactly.** From each registration: the account's PeerId and public key, the device's public key and id, when the device's certificate was made, and when the device is online (its socket). From routing: which device each signaling frame and (relay profile) each envelope is for, so with the account's online devices the relay learns how many devices an account has (an upper bound: devices that never come online are invisible to it) and which of them is active when. From revocation: that a device was removed, and when. From linking: a provisional registration under a PeerId that hashes a device key the relay later sees registered as a device of some account, so it learns which socket did the linking and when. It does **not** learn labels, which device is link-capable, the device list, its version or its history, which contact's message went to which device of the recipient beyond the routing of that envelope, or anything a relay did not learn before (THREAT_MODEL §5). To keep it so: the list and labels travel only inside sessions (sections 4.2, 4.5); the register frame carries no label and no `link` flag; the relay logs device ids as it logs PeerIds (SHOULD-005).

**What a contact learns.** The account's device list: how many devices, their labels as the user wrote them, when each was added, which are link-capable, and each device's presence when they are mutual watchers (section 8.3). A user who does not want a contact to know a device's name labels it blandly; a client SHOULD say, where labels are set, that contacts see them. **PNP-014-SHOULD-009** Contacts already learned, under PNP-001 §10.5, each other's online times and network addresses on direct connections; per device that is now per device.

**What a sibling learns.** Everything: that is the point of a device of the account. Own-device sync (section 9.4) carries what the user sent to every device the user has; history is sent at linking only when the user chooses (MUST-043).

**What nobody else learns.** A party that is not a contact and holds no socket at the account's relay learns nothing new; a party that does hold one learns, as before, whether a PeerId it knows is online (THREAT_MODEL §3.2) and now whether any device of it is.

**Labels are free text.** They are chosen by the user, carried only inside sessions, bounded (MUST-008), and are not an identifier of the account or the person: the device list does not change what the account is identified by (MUST-001).

## 17. Parameters

| Parameter | Value | Where |
|---|---|---|
| `MAX_DEVICES` | 8 | §3.3, §5.1, §8.1 |
| `MAX_LIST_VERSION` | 2^53 − 1 | §3.3 |
| label length | 1–64 bytes UTF-8 | §3.3 |
| `supersedes` entries on a merge | 2–8 | §3.3, §5.6 |
| wait for the lowest-id link-capable device to merge a fork | 10 min (SHOULD) | §5.6 |
| link payload freshness (QR and text alike) | 30 min | §6.1 |
| link code text prefix | `pnlink:` | §6.1 |
| link exchange to SAS_PENDING | 5 min | §6.3 |
| SAS_PENDING, AWAITING_GRANT, GRANTING | 10 min | §6.4, §6.5, §6.7 |
| LinkHandshake nonce memory | 60 min | §6.3 |
| LINK_INIT attempts per provisional registration | 5 / h (SHOULD) | §6.8 |
| `State.data` size | ≤ 16384 bytes | §4.3 |
| held envelopes from unknown devices | 16 per contact, 64 in all, 60 s | §5.5 |
| `dlv` replies | ≤ 1 / min per sending device (SHOULD) | §5.4 |
| registered devices per PeerId at a relay | 8 | §8.1 |
| revocations remembered | per PeerId 64; in all 65536 (reference), evicting only accounts with no registered device, else `revocations_full`; 30 days (SHOULD) | §8.4 |
| signaling caps (PNP-001-MUST-074) | per account; a fan-out counts once | §8.5 |
| store-and-forward budget | per account (PNP-005 §5.4 values) | §8.5 |
| restore: list discovery | 30 s | §12 |
| sibling call state without `endedElsewhere` | 2 min (SHOULD) | §10 |

## 18. Cross-Protocol References

| Spec | Relation |
|---|---|
| PNP-001 (Wire Protocol) | Allocates 0x16–0x18 in §3.4; adds the optional `dest_device_id` header field (§3.2) and `dlv` plaintext key (§3.3); restates the keying of §5.3.1 (MUST-064) per device; per-device registration, routing, presence and caps in §10.1, §10.5, §10.6, §10.7 (MUST-068, -073, -075, -076, -077). |
| PNP-002 (Handshake) | The identity key is the account key; the device key takes its place in X3DH (§5.1) and in the bundle (§3.1), which carries the certificate; sessions are per device (§8.5); identity rotation re-certifies devices (section 13). Safety numbers (§10) are unchanged. Under §11 (PQXDH) the device bundle carries PQ pre-keys signed by the device key (section 3.4), the device session is PQXDH (section 9.2) and the list's `pq` flag is the second check against stripping (section 3.3, PNP-002-MUST-061). |
| PNP-015 (Post-Quantum Ratchet, DRAFT) | One ratchet per device-pair session; no epoch state in a backup (section 12). |
| PNP-003 (Bootstrap) | The link exchange reuses the QR, handshake and SAS machinery with labels of its own; a LinkPayload is not a QRPayload (§3.1); handshake types 0x20–0x22 (§3.3); pairing's bundle is a DevicePreKeyBundle and its session is per device (section 9.6). |
| PNP-005 (Gossip Mesh) | Store-and-forward bounds of §5.4 are per account (section 8.5). |
| PNP-009 (Group Communication) | Unchanged by this version; groups move to MLS (section 14). |
| PNP-010 (File Transfer) | A transfer is offered to an account and received by one device; cancel reason 5 (section 11). |
| PNP-011 (1:1 Calls) | Every device rings; the first answer wins; busy is per account; `answeredElsewhere`, `startedElsewhere`, `endedElsewhere` (section 10). |
| PNP-012 (MLS, future) | Takes the account and device layer as given (section 14). |
| THREAT_MODEL.md | §1 (the device list contacts verify), §2 (device loss handling), §3.4 (D-ADV: unlink decrypts nothing new), §5 (what the relay learns) point here. |
| `docs/web-port/backup.md` | A restore is a new device (section 12). |

## 19. Test Vectors

`specs/vectors/PNP-014/` holds, in the `{clause(s), description, input, expected}` form of the other vector sets, values computed with Ed25519 (ed25519-dalek semantics, RFC 8032), SHA-256, HKDF-SHA-256, HMAC-SHA-256 and X25519:

| File | What |
|---|---|
| `device_id.json` | Device ids of two device keys (§3.1), and the plain SHA-256 that is not one |
| `device_certificate.json` | Two certificates: signing inputs and signatures (§3.2) |
| `device_list.json` | A version 1 and a version 2 list: signing inputs, signatures, `prev_hash`, CBOR (§3.3) |
| `device_list_merge.json` | A fork at version 3 (one branch removes a device, the other adds one), the intersection a receiver sends to meanwhile, and the merge at version 4 with its `supersedes` (§5.6) |
| `device_list_mutual_removal.json` | Two link-capable devices removing each other: the empty intersection, the automatic merge that is not issued, the merge issued after the user confirms on one device (accepted by a checking receiver) and two merges a checking receiver refuses (§5.6 rules 3, 5 and 6) |
| `device_list_merge_limit.json` | A rule-2 set of 10 devices: the unattended merge that keeps the issuer's branch (accepted), a merge that drops a common device and one with 9 devices (refused) (§5.6 rules 3 and 7) |
| `link_exchange.json` | A LinkPayload's CBOR, LS, both proofs, the SAS (digits and emoji indices) and both confirmations (§6) |
| `link_code_text.json` | The link code of that payload: `pnlink:` + base45, and its copy form with `_` for blanks (§6.1) |
| `device_register.json` | A device register message with and without a pinned relay key, its certificate, and a revocation (§8.1, §8.4) |

The secrets are fixed seeds (`0x01`×32 for the account key, `0x02`×32, `0x03`×32 and `0x04`×32 for the device keys, and so on); Ed25519 signatures are deterministic, so an implementation reproduces every value. No entry in these vectors has `pq` set, so every `flags` byte has bit 1 clear and the vectors of v0.1 hold unchanged under v0.2. The post-quantum bundle and handshake vectors are PNP-002's (`vectors/PNP-002/pqxdh.json`, `pq_prekey_signatures.json`, `pq_bundle.json`), made with an identity key where a device key would stand: the computations are the same.
