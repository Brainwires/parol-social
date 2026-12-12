# RCP-003: RTCI Chat Bootstrap Protocol

### Status: CANDIDATE
### Version: 0.7
### Date: 2026-12-07

---

## Changelog

**v0.7 (2026-12-07) — The SAS request is a field of the handshake and under its proof (wire-incompatible)**

- §3.3: the `BootstrapHandshake` map gains `sas`, a boolean the sender sets when it asks for SAS verification (§5.5 step 1); absent means false. The reference implementation carried the field since the pairing flow was built, outside the specification. §5.4 step 2 (**RCP-003-MUST-021** restated, same clause ID): `proof = HMAC-SHA-256(BS, ik || ek || nonce || sas)` with `sas` one byte (`0x01` requested, `0x00` not), the value as carried. Until now a relay could clear the flag on both messages so that neither side showed the SAS unless its user had asked locally (security review L-9); it is now under the proof, which a party without BS cannot make. **Wire-incompatible** for the proof; nothing deployed relies on it.

**v0.6 (2026-12-07) — The SAS confirmation names its sender's role**

- §3.4, §5.5 step 6 (**RCP-003-MUST-029** restated, same clause ID; new **RCP-003-MUST-053**): `sas_mac` was `HMAC-SHA-256(session_key, sas_string || "confirm")`, the same bytes from both peers, so a party on the path could reflect each peer's own SAS_CONFIRM back to it and both would take the other as confirmed (security review M-5). It is now `HMAC-SHA-256(BS, "RCP-003-sas-confirm-v1" || role || sas_string)` with the sender's role byte (`0x01` the peer that scanned the code or entered the passphrase, the initiator; `0x02` the peer that showed it, the responder), and a receiver verifies it with the *peer's* role: its own confirmation reflected does not verify. The key is BS, the bootstrap secret of §5.1 / §5.2 (earlier revisions wrote `session_key` for the same value; no other key exists at that point). The SASVerify `nonce` is recorded against replay like the handshake nonces (§5.3). **Wire-incompatible** for SAS_CONFIRM; nothing deployed relies on it.

**v0.5 (2026-12-05) — ML-KEM-1024 in the pairing bundle (RCP-002 v0.12)**

- No clause changes. The post-quantum pre-keys in the `prekey_bundle` of a `BootstrapHandshake` (§3.3) are ML-KEM-1024 keys (RCP-002 v0.12 §11.1), and the PQXDH after the proof encapsulates with ML-KEM-1024. The handshake envelope stays in the 4096 bucket: with a RCP-014 device bundle (one classical and one one-time PQ pre-key, the certificate) the BootstrapHandshake is 3778 bytes and its envelope 3900 before padding; with a single-device bundle 3615 and 3737.

**v0.4 (2026-12-04) — Forward references to the post-quantum handshake (RCP-002 §11)**

- No clause changes. The `prekey_bundle` of a `BootstrapHandshake` (§3.3) is a post-quantum bundle under RCP-002 §11.1 (an ML-KEM-768 last-resort pre-key, signed with the SPK, and one-time PQ pre-keys; a bundle handed over directly like this one SHOULD carry at least one, RCP-002-SHOULD-013), and the RCP-002 handshake that follows the proof (§5.4 step 4) is PQXDH (RCP-002 §11.8). The bundle travels under the bootstrap secret, so nothing on the path can strip it; a pairing with a device that publishes only classical bundles follows RCP-002 §11.7's policy. The handshake envelope grows from the 1024 bucket to the 4096 one (RCP-001 §3.6). Implemented in `rtci-chat-core::bootstrap::pairing` (the bundle is `BootstrapBundle`: the RCP-002 §3.1 map or RCP-014's `DevicePreKeyBundle`, both with the §11.1 fields).

**v0.3 (2026-12-04) — Forward references to multi-device accounts (RCP-014)**

- No clause changes. RCP-014 (DRAFT) reuses this protocol's QR, handshake and SAS machinery, with labels of its own, to link a new device to an account: its `LinkPayload` (§3.1) is deliberately not a `QRPayload` and a scanner refuses the one it was not asked for; handshake `type` codes `0x20`–`0x22` in the HANDSHAKE payload are allocated to it (§3.3). Under RCP-014 pairing runs between one device of each account: `ik` stays the account key, `prekey_bundle` is a `DevicePreKeyBundle` and the resulting session is keyed by `(PeerId, device_id)` (RCP-014 §9.6).

**v0.2 (2026-04-17) — Harmonization pass**

- Status bumped from DRAFT to CANDIDATE.
- Assigned a normative BLE service UUID for §5.7 Bluetooth bootstrap (previously TBD): `b51e4c00-50ef-4e6c-9a83-d2b4f0ae1c01`. Characteristic UUIDs are derived siblings within the same service.
- Added clause IDs to every RFC 2119 statement (`RCP-003-MUST-NNN`, `-SHOULD-NNN`, `-MAY-NNN`).
- Clarified that the 30-minute QR freshness window (§5.1.6) is scoped to the bootstrap layer and is unrelated to the envelope-level replay/timestamp windows tabulated in RCP-001 §5.4.
- Completed cross-reference table.

**v0.1 (2026-04-10)** — Initial draft.

---

## Implementation Note

Implemented by `rtci-chat-core::bootstrap` and both clients: pairing by QR code or pasted code with the SAS (the native client in `rtci-chat-app`, the web app through `rtci-chat-wasm`), over the internet relay (`net` = 0x01). Local discovery code exists in `rtci-chat-mesh` (obfuscated UDP broadcast, and mDNS for RCP-005 §5.9) but the default clients do not pair over a LAN; BLE has its identifiers and a transport type in `rtci-chat-transport::ble` and no platform implementation.

---

## 1. Overview

The RTCI Chat Bootstrap Protocol (PBP) defines how two peers establish initial contact with zero pre-existing infrastructure. It covers the out-of-band exchange of identity material, the derivation of a shared authentication secret, and the first authenticated handshake. The protocol is designed so that no data is ever stored on any server, and the entire process can occur over local connectivity (LAN, Bluetooth) or through physical proximity (QR code scanning).

PBP produces a shared secret and authenticated identity binding that feeds into RCP-002 (Handshake Protocol) for session establishment.

## 2. Terminology

All RFC 2119 keywords apply. Additional terms:

- **Bootstrap Secret (BS)**: A shared secret established through out-of-band exchange.
- **QR Payload**: The data encoded in a QR code for peer introduction.
- **SAS**: Short Authentication String. A human-readable string derived from key material for voice verification.
- **mDNS**: Multicast DNS (RFC 6762), used for local peer discovery.
- **Contact Binding**: The association between a PeerId and a Bootstrap Secret, stored locally by each peer.
- **Passphrase**: A human-memorable string used as an alternative to QR scanning.

## 3. Message Format

### 3.1 QR Code Payload

The QR payload is CBOR-encoded, then base45-encoded (for efficient QR representation), and presented as a QR code. The total payload MUST fit within a single QR code (maximum 2953 bytes for alphanumeric mode at error correction level M). **RCP-003-MUST-001**

```
QRPayload = CBOR Map:
  {
    "v"    : uint8,           -- Protocol version. MUST be 0x01.
    "ik"   : bstr(32),        -- Ed25519 identity public key of the QR presenter.
    "seed" : bstr(32),        -- 256-bit cryptographically random shared secret seed.
    "relay" : tstr / null,    -- OPTIONAL. Relay hint (hostname:port or onion address).
    "ts"   : uint64,          -- Coarsened timestamp (5-min bucket) of QR generation.
    "net"  : uint8            -- Network hint: 0x01=internet relay, 0x02=LAN, 0x03=BT.
  }
```

The `v` field MUST be set to 0x01 for this version of the protocol. **RCP-003-MUST-002**

CBOR byte-level layout example (approximate):

```
A6                          -- CBOR map(6)
  61 76                     -- key "v" (text, 1 byte)
  01                        -- value 1 (unsigned int)
  62 69 6B                  -- key "ik" (text, 2 bytes)
  58 20 <32 bytes>          -- value: bstr(32)
  64 73 65 65 64            -- key "seed" (text, 4 bytes)
  58 20 <32 bytes>          -- value: bstr(32)
  65 72 65 6C 61 79         -- key "relay" (text, 5 bytes)
  F6                        -- value: null (or tstr if present)
  62 74 73                  -- key "ts" (text, 2 bytes)
  1A XXXXXXXX               -- value: uint32 (coarsened timestamp)
  63 6E 65 74               -- key "net" (text, 3 bytes)
  01                        -- value: 1 (internet relay)
```

Total CBOR size: approximately 82 bytes (without relay hint), well within QR capacity.

RCP-014 §6.1 defines a `LinkPayload` (keys `dk`, `ls` in place of `ik`, `seed`) for linking a device to an account. It is not a QRPayload: a scanner in this protocol's contact flow refuses it, and a scanner in the link flow refuses a QRPayload (RCP-014-MUST-028). The validation of MUST-010 covers the refusal (see RCP-014).

### 3.2 Passphrase-Based Bootstrap

When QR scanning is not feasible (e.g., phone call, text message), peers MAY use a passphrase instead:

```
PassphrasePayload = CBOR Map:
  {
    "v"       : uint8,         -- Protocol version. MUST be 0x01.
    "ik"      : bstr(32),      -- Identity public key.
    "phrase"  : tstr           -- Human-readable passphrase (see Section 5.3).
  }
```

The `v` field MUST be set to 0x01. **RCP-003-MUST-003** The passphrase is communicated verbally or through an existing trusted channel. It MUST NOT be transmitted over the RTCI Chat network. **RCP-003-MUST-004**

### 3.3 Bootstrap Handshake Message

After BS derivation, the first authenticated contact uses this message, wrapped in a RCP-001 envelope with `msg_type = 0x05`:

```
BootstrapHandshake = CBOR Map:
  {
    "type"          : uint8,         -- 0x10 (BOOTSTRAP_INIT) or 0x11 (BOOTSTRAP_RESP).
    "ik"            : bstr(32),      -- Sender's Ed25519 identity public key.
    "ek"            : bstr(32),      -- Ephemeral X25519 public key.
    "proof"         : bstr(32),      -- HMAC-SHA-256(BS, ik || ek || nonce || sas), §5.4 step 2.
    "nonce"         : bstr(16),      -- 128-bit random nonce.
    "prekey_bundle" : PreKeyBundle,  -- Sender's pre-key bundle (Section 3.1 of RCP-002).
    "sas"           : bool           -- OPTIONAL; the sender asks for SAS verification (§5.5
                                     -- step 1). Absent means false. Under the proof.
  }
```

`type` codes `0x20 LINK_INIT`, `0x21 LINK_RESP` and `0x22 LINK_SAS_CONFIRM` are allocated to RCP-014 (§6.3, §6.4) for the link exchange between two devices of one account; under RCP-014 `prekey_bundle` is a `DevicePreKeyBundle` and `ik` stays the account key (RCP-014 §9.6).

Under RCP-002 §11 `prekey_bundle` carries the post-quantum pre-keys (`pqspk`, `pqspk_id`, `pqopks`) and the handshake that follows is PQXDH (RCP-002 §11.8); the presenter SHOULD include a one-time PQ pre-key, since this bundle serves exactly one handshake (RCP-002-SHOULD-013).

### 3.4 SAS Verification Message

```
SASVerify = CBOR Map:
  {
    "type"       : uint8,       -- 0x12 (SAS_CONFIRM).
    "sas_mac"    : bstr(32),    -- HMAC-SHA-256(BS, "RCP-003-sas-confirm-v1" || role || sas_string);
                                -- role is one byte: 0x01 from the initiator (the peer
                                -- that scanned or typed), 0x02 from the responder (the
                                -- peer that showed the code). See §5.5 step 6.
    "nonce"      : bstr(16)     -- 128-bit random nonce.
  }
```

### 3.5 Local Discovery Announcement (mDNS/BT)

For LAN or Bluetooth discovery, peers broadcast:

```
DiscoveryAnnouncement = CBOR Map:
  {
    "v"       : uint8,         -- Protocol version. MUST be 0x01.
    "peer_id" : bstr(32),      -- PeerId (SHA-256 of identity public key).
    "port"    : uint16,        -- TCP/UDP port for direct connection.
    "nonce"   : bstr(8),       -- 64-bit random nonce (rotated each broadcast).
    "bs_hint" : bstr(4)        -- First 4 bytes of SHA-256(BS), to help the
                                  matching peer identify the announcement without
                                  revealing BS to observers.
  }
```

The `v` field MUST be set to 0x01. **RCP-003-MUST-005**

## 4. State Machine

```
                  +-------------------+
                  | NO_CONTACT        |
                  | (peers unknown    |
                  |  to each other)   |
                  +---------+---------+
                            |
            QR scan / passphrase exchange / BT tap
                            |
                            v
                  +---------+---------+
                  | SECRET_SHARED     |
                  | (BS derived,      |
                  |  not yet verified)|
                  +---------+---------+
                            |
              BootstrapHandshake exchange
                            |
                            v
                  +---------+---------+
                  | AUTHENTICATED     |
                  | (proof verified,  |
                  |  identities bound)|
                  +---------+---------+
                            |
                   +--------+--------+
                   |                 |
            SAS requested     SAS skipped
                   |                 |
                   v                 |
          +--------+--------+       |
          | SAS_PENDING      |       |
          | (awaiting voice  |       |
          |  confirmation)   |       |
          +--------+---------+       |
                   |                 |
             SAS confirmed           |
                   |                 |
                   v                 v
          +--------+---------+------+--+
          | CONTACT_ESTABLISHED         |
          | (transition to RCP-002      |
          |  full handshake)            |
          +-----------------------------+
```

State transition table:

| Current State | Event | Next State | Action |
|--------------|-------|------------|--------|
| NO_CONTACT | QR scanned (either direction) | SECRET_SHARED | Derive BS from seed |
| NO_CONTACT | Passphrase exchanged | SECRET_SHARED | Derive BS from passphrase |
| NO_CONTACT | BT/NFC tap | SECRET_SHARED | Exchange QR payloads over BT, derive BS |
| SECRET_SHARED | Send/receive BootstrapHandshake | AUTHENTICATED | Verify proof HMAC |
| SECRET_SHARED | Proof verification fails | NO_CONTACT | Abort, erase BS |
| SECRET_SHARED | Timeout (5 minutes) | NO_CONTACT | Erase BS |
| AUTHENTICATED | SAS verification requested | SAS_PENDING | Compute and display SAS |
| AUTHENTICATED | SAS skipped by both peers | CONTACT_ESTABLISHED | Accept risk, proceed |
| SAS_PENDING | SAS confirmed by both peers | CONTACT_ESTABLISHED | Proceed to RCP-002 |
| SAS_PENDING | SAS mismatch / rejection | NO_CONTACT | Abort, erase all state |
| SAS_PENDING | Timeout (10 minutes) | NO_CONTACT | Abort, erase all state |
| CONTACT_ESTABLISHED | Initiate RCP-002 handshake | (RCP-002 INIT) | Use BS-authenticated IK binding |

## 5. Processing Rules

### 5.1 QR Code Bootstrap

1. The QR presenter (Alice) MUST generate a fresh 32-byte `seed` using a CSPRNG. **RCP-003-MUST-006**
2. Alice MUST encode the QRPayload as CBOR, then base45-encode the result. **RCP-003-MUST-007**
3. The QR code MUST use error correction level M or higher. **RCP-003-MUST-008**
4. Alice MUST display the QR code only while actively waiting for contact. **RCP-003-MUST-009** The QR SHOULD include a visual expiration indicator (RECOMMENDED: 10 minutes). **RCP-003-SHOULD-001**
5. The QR scanner (Bob) MUST decode and validate the QR payload. **RCP-003-MUST-010**
6. Bob MUST verify that the timestamp `ts` is within 30 minutes of the current coarsened time. QR codes older than 30 minutes MUST be rejected. **RCP-003-MUST-011**
7. Both peers derive the Bootstrap Secret: **RCP-003-MUST-012**
   ```
   BS = HKDF-SHA-256(
     salt = "RtciChat_bootstrap_v1",
     ikm  = seed,
     info = sorted_concat(IK_alice_pub, IK_bob_pub),
     len  = 32
   )
   ```
   The `info` field uses the lexicographically smaller public key first, ensuring both peers derive the same BS regardless of who presented the QR.

### 5.2 Shared Secret Derivation (Passphrase)

1. The passphrase MUST be at least 6 words from a standardized wordlist (BIP-39 English wordlist, 2048 words, yielding at least 66 bits of entropy). **RCP-003-MUST-013**
2. The passphrase MUST be transmitted out-of-band (voice, existing trusted channel). It MUST NOT be transmitted over the RTCI Chat network. **RCP-003-MUST-014**
3. Both peers derive BS from the passphrase: **RCP-003-MUST-015**
   ```
   BS = HKDF-SHA-256(
     salt = "RtciChat_passphrase_v1",
     ikm  = Argon2id(passphrase, salt="RtciChat", t=3, m=65536, p=4),
     info = sorted_concat(IK_alice_pub, IK_bob_pub),
     len  = 32
   )
   ```
   Argon2id is used to strengthen the passphrase against brute-force attacks on the BS.
4. After BS derivation, the passphrase MUST be securely erased from memory. **RCP-003-MUST-016**

### 5.3 Passphrase Generation

1. Implementations MUST provide a passphrase generator that selects words uniformly at random from the BIP-39 English wordlist. **RCP-003-MUST-017**
2. The default passphrase length MUST be 8 words (88 bits of entropy). **RCP-003-MUST-018**
3. Implementations MAY support other wordlists for localization, provided the wordlist contains at least 2048 words and the entropy per word is clearly communicated to the user. **RCP-003-MAY-001**
4. Implementations MUST display the entropy of the generated passphrase to the user. **RCP-003-MUST-019**

### 5.4 Bootstrap Handshake

1. The peer who scanned the QR (or both peers simultaneously after passphrase exchange) MUST send a BootstrapHandshake message. **RCP-003-MUST-020**
2. The `proof` field MUST be computed as: **RCP-003-MUST-021**
   ```
   proof = HMAC-SHA-256(BS, ik_sender || ek_sender || nonce || sas)
   ```
   where `sas` is one byte: `0x01` when the message's `sas` field is true, `0x00` when it is false or absent. A receiver computes it from the field as received, so a party on the path that changes whether SAS verification was asked for makes the proof fail (§5.4 step 3).
3. The receiver MUST verify the `proof` by recomputing the HMAC with the received values and the locally derived BS. If verification fails, the bootstrap MUST be aborted and BS MUST be erased. **RCP-003-MUST-022**
4. After successful proof verification, both peers MUST exchange PreKeyBundles (included in the BootstrapHandshake) and transition to RCP-002 handshake. **RCP-003-MUST-023**
5. Both peers MUST erase the `seed` and BS from memory after the RCP-002 session reaches ESTABLISHED state. The long-term contact binding is maintained through the identity key association, not the bootstrap secret. **RCP-003-MUST-024**

### 5.5 SAS Verification

1. After the AUTHENTICATED state is reached, either peer MAY request SAS verification. **RCP-003-MAY-002**
2. The SAS is computed as: **RCP-003-MUST-025**
   ```
   sas_material = HKDF-SHA-256(
     salt = BS,
     ikm  = IK_alice_pub || IK_bob_pub || EK_alice_pub || EK_bob_pub,
     info = "RtciChat_SAS_v1",
     len  = 5
   )
   sas_string = encode_as_digits(sas_material)  -- 6-digit decimal number
   ```
   The 5 bytes (40 bits) are converted to a 6-digit decimal string by taking `uint40 mod 1000000` and zero-padding.
3. Both peers MUST display the SAS to the user. **RCP-003-MUST-026** Users SHOULD compare the SAS over a voice channel or in person. **RCP-003-SHOULD-002**
4. Implementations MUST also support an emoji-based SAS (for accessibility): the 5 bytes are split into 5 values (0-255), each mapped to one of 256 distinct emoji. **RCP-003-MUST-027**
5. After the user confirms the SAS matches, the confirming peer MUST send a SASVerify message. **RCP-003-MUST-028**
6. Both peers MUST receive the SASVerify message and verify the `sas_mac` before transitioning to CONTACT_ESTABLISHED. **RCP-003-MUST-029** The MAC is `HMAC-SHA-256(BS, "RCP-003-sas-confirm-v1" || role || sas_string)`, keyed with the bootstrap secret of §5.1 / §5.2, where `role` is one byte naming the sender: `0x01` for the initiator (the peer that scanned the code or entered the passphrase) and `0x02` for the responder (the peer that showed it). A receiver MUST verify the MAC with the peer's role byte, never its own, so that its own confirmation reflected back to it does not verify and MUST be treated as a SAS mismatch (the pairing is aborted); and it MUST record the SASVerify `nonce` and refuse a repeated one as §5.3 refuses a repeated handshake nonce. **RCP-003-MUST-053** Without the role, the two confirmations are the same bytes and a party on the path can make each peer believe the other confirmed by returning its own message.

### 5.6 Local Network Discovery (mDNS)

1. For LAN bootstrap, peers MUST announce their presence using mDNS with service type `_rtci-chat._tcp`. **RCP-003-MUST-030**
2. The TXT record MUST contain the CBOR-encoded DiscoveryAnnouncement, base64-encoded. **RCP-003-MUST-031**
3. The `bs_hint` field allows a peer who already has a BS (from QR/passphrase) to identify the correct announcement without revealing the BS to network observers.
4. The `nonce` MUST be rotated with each mDNS announcement (RECOMMENDED interval: 30 seconds). **RCP-003-MUST-032**
5. After discovering a matching peer, the peers MUST establish a direct TCP connection and proceed with the BootstrapHandshake over that connection. **RCP-003-MUST-033**
6. All mDNS announcements MUST cease once the connection is established. **RCP-003-MUST-034**

### 5.7 Bluetooth Bootstrap

1. For Bluetooth bootstrap, peers MUST advertise a BLE service with service UUID `b51e4c00-50ef-4e6c-9a83-d2b4f0ae1c01`. **RCP-003-MUST-035** The service exposes two GATT characteristics:
   - QR Exchange Characteristic: `b51e4c00-50ef-4e6c-9a83-d2b4f0ae1c02` (write + notify, carries a QRPayload equivalent in CBOR).
   - BS Confirmation Characteristic: `b51e4c00-50ef-4e6c-9a83-d2b4f0ae1c03` (write + notify, carries the BootstrapHandshake message).
2. The BLE advertisement MUST include the `bs_hint` (4 bytes) in the service data. **RCP-003-MUST-036**
3. Upon BLE connection, peers MUST exchange QRPayload-equivalent data over the QR Exchange Characteristic. **RCP-003-MUST-037**
4. The BLE connection MUST be encrypted at the link layer (BLE Secure Connections, LE Secure Connections pairing with Numeric Comparison or Passkey). **RCP-003-MUST-038**
5. After exchanging identity material, the peers MUST proceed with the BootstrapHandshake either over BLE or by transitioning to a TCP connection using information from the exchange. **RCP-003-MUST-039**

## 6. Security Considerations

1. **QR Code Interception**: An attacker who photographs the QR code obtains the `seed` and the presenter's identity key. This allows them to derive BS and potentially impersonate the scanner. To mitigate this: (a) QR codes SHOULD be displayed briefly **RCP-003-SHOULD-003**, (b) the QR presenter MUST accept only one bootstrap per seed **RCP-003-MUST-040**, (c) SAS verification SHOULD be performed for high-security contacts. **RCP-003-SHOULD-004**

2. **Passphrase Brute-Force**: With 8 BIP-39 words (88 bits of entropy) and Argon2id strengthening, offline brute-force is computationally infeasible. Implementations MUST NOT accept passphrases shorter than 6 words. **RCP-003-MUST-041** The Argon2id parameters (t=3, m=64MB, p=4) SHOULD be tuned for a computation time of 500ms-2s on the target platform. **RCP-003-SHOULD-005**

3. **Man-in-the-Middle**: Without SAS verification or a pre-existing trusted channel, a MITM attacker can intercept the QR scan and substitute their own identity key. SAS verification detects this attack with probability `1 - 10^-6` (for 6-digit SAS). Implementations SHOULD strongly encourage SAS verification for initial contacts **RCP-003-SHOULD-006** and MUST make the verification option prominently visible. **RCP-003-MUST-042**

4. **Replay of Bootstrap Messages**: The 128-bit nonce in BootstrapHandshake prevents replay. The timestamp in the QR payload provides an additional time-bound. Implementations MUST reject bootstrap handshakes with nonces seen in the last 60 minutes. **RCP-003-MUST-043**

5. **BS Erasure**: The bootstrap secret is ephemeral and MUST be erased after RCP-002 session establishment. **RCP-003-MUST-044** If BS is compromised after erasure, it does not affect the ongoing Double Ratchet session (forward secrecy is provided by RCP-002).

6. **Local Network Exposure**: mDNS announcements reveal that a RTCI Chat peer exists on the local network. The `bs_hint` partially mitigates indiscriminate correlation, but a local network observer can detect RTCI Chat usage. For high-risk environments, implementations SHOULD prefer Bluetooth or direct QR exchange over mDNS. **RCP-003-SHOULD-007**

7. **Bluetooth Security**: BLE advertisements are inherently public. The `bs_hint` prevents casual observers from associating an advertisement with a specific bootstrap exchange, but an attacker who has the BS can match it. BLE Secure Connections provides link-layer encryption, but implementations MUST NOT rely solely on BLE link-layer security; the BootstrapHandshake HMAC proof provides application-layer authentication. **RCP-003-MUST-045**

## 7. Privacy Considerations

1. **No Server Storage**: At no point during bootstrap is any data stored on any server, relay, or third-party infrastructure. All data exchange occurs directly between the two peers (QR, voice, BLE, LAN) or through existing trusted channels.

2. **Ephemeral Discovery**: mDNS announcements and BLE advertisements MUST cease once the bootstrap is complete. **RCP-003-MUST-046** The `nonce` rotation ensures that passive observers cannot track a peer across announcements.

3. **Identity Key Exposure**: The QR payload and BootstrapHandshake contain the identity public key in cleartext (or base45-encoded). This is acceptable because bootstrap is inherently an identity-revealing operation -- you are introducing yourself to a specific person. However, the identity key MUST NOT be broadcast beyond the intended recipient. **RCP-003-MUST-047**

4. **No Breadcrumbs**: After successful bootstrap:
   - The QR code MUST be cleared from the display and any screenshot buffer. **RCP-003-MUST-048**
   - The passphrase MUST be erased from memory. **RCP-003-MUST-049**
   - The BS MUST be erased after RCP-002 session establishment. **RCP-003-MUST-050**
   - mDNS/BLE advertisements MUST be stopped. **RCP-003-MUST-051**
   - No logs, analytics, or telemetry regarding the bootstrap event MUST be transmitted or stored persistently. Local secure logs MAY be kept if the user explicitly opts in. **RCP-003-MUST-052**

5. **Contact Graph Protection**: The bootstrap process creates a contact binding that is stored only on the two peers' devices. No central directory, social graph, or contact list exists on any server. If a peer's device is compromised, only that peer's contact list is exposed -- there is no server-side graph to seize.

6. **Relay Hint Privacy**: The optional `relay` field in the QR payload reveals a relay that the presenter uses. This relay could be monitored. Implementations SHOULD rotate relay hints **RCP-003-SHOULD-008** and MAY omit the relay hint entirely if the peers are bootstrapping on the same local network. **RCP-003-MAY-003**

## 8. Cross-Protocol References

| Spec | Relationship |
|------|-------------|
| RCP-001 (Wire Protocol) | BootstrapHandshake messages transmitted as RCP-001 envelopes with `msg_type = 0x05`. The 30-minute QR freshness window defined in §5.1.6 is scoped to bootstrap only and is separate from the envelope-level timestamp / replay windows in RCP-001 §5.4. |
| RCP-002 (Handshake) | PBP produces an authenticated IK binding + BS that feeds RCP-002. After RCP-002 ESTABLISHED, BS is erased. |
| RCP-004 (Relay Circuit) | Relay hints in QR payloads may reference RCP-004 relays. |
| RCP-005 (Gossip Mesh) | Pre-key bundles exchanged during bootstrap may subsequently be republished via gossip. |
| RCP-014 (Multi-Device Accounts, DRAFT) | Reuses the QR, handshake and SAS machinery, with its own labels, to link a device (`LinkPayload`, types 0x20–0x22); pairing runs between one device of each account with a `DevicePreKeyBundle` (RCP-014 §6, §9.6). |
| RCP-002 §11 (PQXDH) | The bundle in the `BootstrapHandshake` is a post-quantum bundle and the handshake after the proof is PQXDH (RCP-002 §11.8); the bootstrap secret protects the bundle on the way, so the PQ pre-keys cannot be stripped there. |

## 9. Cross-Protocol Dependencies

```
+-------------------+
|     RCP-003       |
|   Bootstrap       |
| (initial contact) |
+--------+----------+
         |
         | produces: authenticated IK binding + BS
         v
+--------+----------+
|     RCP-002       |
|   Handshake       |
| (session setup)   |
+--------+----------+
         |
         | produces: Double Ratchet session
         v
+--------+----------+
|     RCP-001       |
|   Wire Protocol   |
| (message envelope)|
+-------------------+
```

All messages from all three protocols are transmitted as RCP-001 envelopes. RCP-002 and RCP-003 messages use `msg_type = 0x05` (HANDSHAKE) in the RCP-001 cleartext header; the specific handshake sub-type is determined by the `type` field inside the encrypted payload.
