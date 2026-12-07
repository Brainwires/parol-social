# PNP-001: ParolNet Wire Protocol

### Status: CANDIDATE
### Version: 0.24
### Date: 2026-12-07

---

## Changelog

**v0.24 (2026-12-07) — Relay resource bounds: the outbound queue, the client address, TURN credentials**

- §10.6 (new **PNP-001-MUST-093**): a relay's per-socket outbound queue is bounded (256 frames in the reference relay); a frame offered to a full queue is dropped, a socket that has had 32 frames dropped in a row is closed with code 1008, and close and error frames are never queued behind data. The reference relay used an unbounded queue, so a registered client that held its socket open without reading made the relay buffer every frame sent to it until memory ran out (security review M-3).
- §10.6 (**PNP-001-MUST-075**, same clause ID, restated): the per-address caps are 120 new sockets per minute, 128 concurrent sockets and 64 registered PeerIds (were 20, 8 and 3, which locked out the fourth user behind one office or carrier-grade-NAT address; production-readiness B5); the per-account and per-socket budgets stay the abuse control. One sentence added on the client address: behind a trusted proxy the client address is the proxy's single-valued header when it sets one, else the rightmost `X-Forwarded-For` entry that is not a trusted proxy; an entry a client put there itself is never taken. The reference relay took the leftmost entry (security review M-2). IPv6 clients are keyed on their /64 for every per-address limit.
- §10.5 (new **PNP-001-MUST-092**): a relay-profile relay issues TURN credentials only to a request authenticated with the `PNP-Ed25519` scheme of PNP-008 §10.8.1 (request kind `0x03`) by a peer registered on it at that moment, rate-limited per client address, with a lifetime of at most one hour; to any other request it answers STUN URIs only, as a signaling-only relay does. The reference relay handed 24-hour credentials to anyone (security review M-1).

**v0.23 (2026-12-07) — Padding inside the AEAD: a relay learns the bucket, not the length**

- §3.1, §3.3, §3.6 (**PNP-001-MUST-010** to **PNP-001-MUST-013** restated, same clause IDs; new **PNP-001-MUST-090**, **PNP-001-MUST-091**): v0.3 to v0.22 carried the bucket padding as a fourth envelope element, a `bstr` beside the ciphertext. A relay (or anyone holding a frame) read the ciphertext's own length prefix and so the plaintext length to the byte, which is what the buckets exist to hide; THREAT_MODEL §5 promised sizes to the bucket. The envelope is now a three-element array `[cleartext_header, ratchet_header, encrypted_payload]`, and the padding is inside the plaintext: `uint32 length || plaintext || random bytes`, sized so that the ciphertext, and with it the serialized envelope, is exactly as long as the bucket requires. Outside the ciphertext an envelope holds only the headers the relay sees anyway, so the ciphertext length is a function of the bucket and of those headers (MUST-090). The receiver reads the length prefix after the AEAD verifies and discards an envelope whose prefix exceeds the plaintext (MUST-091). The padding is under the AEAD, so a relay can neither tell it from content nor alter it; the four unreachable distances of v0.20 keep their values (the ciphertext's `bstr` prefix now plays the role the padding's did). §3.3 no longer forbids a `pad` key in the plaintext map for the reason it gave (the map's padding was moved to the wire); the key stays unused. §7 item 4 states what a relay still learns: the bucket, the timing, and the cleartext `msg_type` of §3.4 (the type is relay-visible by design: RELAY_CONTROL is addressed to relays, §3.7's MAY-001 lets a decoy take any type code, and §3.9's MUST-062 inherits it from the cleartext header of the first fragment). **Wire-incompatible**; nothing deployed relies on the old form.
- `vectors/PNP-001/padding_inside_aead.json` (new, written by `scripts/gen-pnp001-padding-vectors.py`): for a set of envelope base lengths and plaintext lengths, the bucket and the ciphertext length of §3.6 steps 4 and 5, the unreachable distances included. `bucket_boundaries.json` keeps describing the plain bucket padder (a 4-byte prefix plus the data to the next bucket), which group payloads and PNP-010 control bodies use as a size check.

**v0.22 (2026-12-05) — Post-quantum sizes for ML-KEM-1024 (PNP-002 v0.12, PNP-015 v0.4)**

- No clause changes. The §3.6 note on post-quantum sizes follows PNP-002 v0.12, whose KEM is now ML-KEM-1024 (keys and ciphertexts 1568 bytes): a bundle with a last-resort and one one-time PQ pre-key is 3452 bytes and a post-quantum `HandshakeInit` 1768, both still in the 4096 bucket as envelopes (a PNP-003 BootstrapHandshake with a device bundle is a 3900-byte envelope); a ratchet header carrying `pq_ek` or `pq_ct` adds 1573 bytes, so such an envelope is in the 4096 bucket when its classical size was up to about 2500 bytes (was 2900) and in the 16384 bucket otherwise. The buckets are unchanged.
- §3.6 names the carrier of PNP-015 §5.7 (an empty CONTROL message before a content message that a due key or ciphertext would push past the largest bucket) and adds an informative note on text messages: the reference clients refuse a text of more than 15000 bytes when it is sent, and every text of that length fits the 16384 bucket in either envelope form.
- Implementation note, no spec change: §3.3 has always said `body` is a `bstr`; the reference implementation wrote the `body` of a PNP-014 device envelope's plaintext map (and some byte fields of other messages: PeerIds and group ids, PNP-007 `call_id` / `file_id` / `sha256`, PNP-009 sender keys and group operations, the PNP-002 §8 rotation payload) as CBOR arrays of integers, which made a text in a device envelope about twice its size. They are byte strings now.
- §10.6 notes that the relay profile's 131072-byte WebSocket cap holds a `message` frame with the largest envelope (16384 bytes, 32768 hex characters, in JSON), and that the signaling-only cap of 32768 bytes never meets an envelope, which that profile does not carry (MUST-071).

**v0.21 (2026-12-05) — Forward references to the post-quantum handshake (PNP-002 §11) and ratchet (PNP-015)**

- No clause changes. In a post-quantum session (one PQXDH established, PNP-002 §11) the ratchet header of §3.1 has six elements instead of three (`pq_epoch`, `pq_ek`, `pq_ct`; PNP-015 §3.1) and the ratchet-header part of the AAD of §3.3 grows with them (PNP-015 §3.2); a classical session is byte for byte what v0.20 describes. §3.6 notes what the new material does to bucket sizes: a bundle or a `HandshakeInit` with ML-KEM-768 keys moves up one bucket, and an envelope carrying an encapsulation key or a ciphertext lands in the 4096 bucket about twice per 50 messages (PNP-015 §8). Nothing implements either yet.

**v0.20 (2026-12-05) — Padding: the four distances no padding can reach**

- §3.6 steps 4 to 6 (**PNP-001-MUST-011**, **PNP-001-MUST-012**, same clause IDs): a bucket exactly 24, 257, 65538 or 65539 bytes above the unpadded envelope cannot be hit by any `padding` length (the bstr length prefix gains a byte exactly where the one-byte-longer padding would have filled the gap), so step 4 excludes those buckets and takes the next; step 5 computes the one exact `pad_length`; step 6 no longer claims one fixpoint iteration always suffices (it does not for those four). No wire change: every envelope that could be produced before is produced as before; the ones that failed are now padded to the next bucket.

**v0.19 (2026-12-04) — Message types 0x16–0x18 for PNP-014; forward references to multi-device accounts**

- §3.4: codes `0x16 DEVICE_LIST`, `0x17 DEVICE_LINK` and `0x18 DEVICE_SYNC` are allocated to PNP-014 (Multi-Device Accounts, DRAFT). The reserved range is now `0x19–0xFF`.
- Forward references, without any change of clause text or identifier: §3.2 (PNP-014 §4.6 adds an OPTIONAL eighth cleartext-header element `dest_device_id`), §3.3 (an OPTIONAL plaintext key `dlv`), §5.3.1 (MUST-064: under PNP-014 a session is keyed by `(PeerId, device_id)`), §10.1.1 (MUST-068), §10.5 (MUST-071: a signaling-only relay also accepts `device_revoke`; MUST-073; MUST-074: signaling caps are per account; MUST-076, including a socket watching its own PeerId), §10.6 (MUST-075, MUST-077) and §10.7 (registration is per device under PNP-014 §8). Nothing in this revision changes what a client or relay built to v0.18 does; PNP-014 is a draft and nothing implements it.

**v0.18 (2026-11-28) — The end of candidates on the data connection**

- §10.5 gains "End of candidates (client)": an `rtc_ice` whose `candidate` is empty is the end-of-candidates indication of RFC 8838 section 13. A client signals the end of every gathering of a data connection, in the description (`a=end-of-candidates`) or with such an `rtc_ice`, and applies the one it receives. Before, no client sent one and receivers dropped it; an ICE agent that follows W3C webrtc-pc section 5.6.4 then never reports the connection `failed`. New clauses **PNP-001-MUST-088**, **PNP-001-MUST-089**. No change for the relay, which forwards `rtc_ice` payloads as before. MUST count: 89.

**v0.17 (2026-11-21) — Registration is bound to the relay; no presence over HTTP on a signaling-only relay (wire-incompatible)**

- Added §10.7 "Registration". It specifies the register challenge, which earlier revisions left to the reference implementation, and changes what the client signs: no longer the relay's bare nonce but a register message made of a domain-separation label, the nonce, an optional pinned relay identity key and the **canonical name of the relay the client dialed** (`host:port`). A relay accepts an answer only for a name it is configured to serve. Before, a relay E that a client connected to could open a socket to another relay R in the client's name, pass R's nonce on as its own challenge and present the client's answer at R: E was then registered at R as that client and received its signaling. New clauses: **PNP-001-MUST-083** … **PNP-001-MUST-087**, **PNP-001-MAY-006**.
- §10.5: a signaling-only relay no longer serves `GET /peers/presence` and `GET /peers/lookup` (PNP-008 §10.5, §10.6). Both answered anyone, so anyone could ask whether a given PeerId was online. Presence on a signaling-only relay is now learned only over a registered socket. **PNP-001-MUST-071** is restated accordingly (same clause ID); relay-profile relays keep the endpoints behind request signatures (PNP-008 v0.8 §10.8).
- §10.5 (SHOULD-017): the reference relay's `GET /bootstrap` now returns an empty list in the relay profile too. It listed up to 20 online PeerIds to any caller: the same disclosure, unauthenticated.
- **Wire-incompatible** with v0.16 and earlier: the `register` answer carries a new `relay` field and a signature over a different message, so a v0.14 client cannot register at a v0.15 relay or the reverse. No deployed implementation of an earlier revision has to be kept working. MUST count: 87.

**v0.16 (2026-11-21) — Nonce catalog matches the session and sender-key layers**

- §3.3 (**PNP-001-MUST-006**, same clause ID) and the `N-SESSION` row of §9 now state the nonce the session layer has used throughout and PNP-002 §5.7 already describes: the first 8 bytes of the message's ratchet public key followed by `msg_number` (4 bytes, big-endian). The former text (`chain_index (4B) || seq_number (8B)`) described no implementation and named counters that do not exist in the Double Ratchet state. §6 item 2 no longer derives uniqueness from `chain_index` and `sequence_number`: every message has its own message key, and `msg_number` varies the nonce within a chain. The `N-SENDERKEY` row of §9 now agrees with PNP-009 §5.4: the first 8 bytes of `SHA-256(signing_public_key)` followed by `chain_index` (4 bytes, big-endian). No wire change.
- §9 points to the limits of the counters that feed these nonces: PNP-002 §5.9, PNP-009 §5.9 and PNP-004 §5.1. No counter wraps.

**v0.15 (2026-11-21) — Message type 0x15 FILE_TRANSFER**

- §3.4: code `0x15 FILE_TRANSFER` is allocated to PNP-010 (File Transfer): the offer and the accept / decline / cancel / complete messages of a transfer whose records flow on a data channel of their own. The reserved range is now `0x16–0xFF`. Codes 0x02, 0x09 and 0x0A stay allocated; the file transfer they belonged to (PNP-007 §7) is superseded by PNP-010. No clause changes.

**v0.14 (2026-11-21) — The whole ratchet header is associated data (wire-incompatible)**

- §3.3: the session AEAD's associated data now starts with the complete Double Ratchet header, encoded as `ratchet_public_key (32) || prev_chain_len (u32 big-endian) || msg_number (u32 big-endian)`, in place of the 32-byte ratchet public key alone; the cleartext header bytes follow as before. **PNP-001-MUST-007** is restated accordingly (same clause ID); the rule itself is **PNP-002-MUST-042** (PNP-002 v0.6 §5.7). §3.1, §3.5, §3.6 and §3.9.2 (MUST-057) follow.
- Before, `prev_chain_len` was authenticated by nothing: whoever relayed the first message of a new sending chain could raise it (the receiver derived and stored keys for messages that do not exist) or lower it (late messages of the previous chain became undecryptable), and the message still verified. `msg_number` was bound only through the nonce.
- **Wire-incompatible** with v0.13 and earlier: a message protected under one version fails AEAD verification under the other. The `version` field of the cleartext header (§3.2) stays 0x01: no deployed implementation of an earlier revision exists, both reference clients are built from the same crates, and this specification defines no negotiation of envelope versions. MUST count unchanged: 82.

**v0.13 (2026-11-21) — Client ICE policy: TURN is the user's own; re-probing after `peer_offline`**

- §10.5 gains "TURN is user-supplied": a client never takes a TURN server from a signaling-only relay and ships none; the only TURN server it uses is one the user configured, either as one more candidate or, in relay-only mode, as the only path, with no fallback to a direct connection when that server gives no relay candidate. **PNP-001-MUST-082**
- §10.5 gains "Presence without a push": a `peer_offline` answer that no `presence` push backs is provisional, so the client offers again with exponential backoff and jitter under a budget well below the relay's signaling caps, whether or not messages are queued. Before, a contact that did not (yet) watch back, or lay beyond the 256 watched ids, stayed "offline" until the user intervened. **PNP-001-SHOULD-019**
- MUST count: 82.

**v0.12 (2026-11-20) — Direct data-channel binding**

- Added §10.5.1 "Direct Data-Channel Binding". On a signaling-only relay the data channel's SDP crosses the relay in plaintext, so a hostile relay could replace both DTLS fingerprints and terminate DTLS on each side. Each peer now sends a CHANNEL_BINDING message (new code 0x14) inside the end-to-end encrypted session, on the channel itself, naming its own DTLS fingerprints and the ones it received; the receiver compares them with its own view and drops the connection on a mismatch or when no binding arrives.
- New clauses: **PNP-001-MUST-079** … **PNP-001-MUST-081**, **PNP-001-SHOULD-018**. MUST count: 81.

**v0.11 (2026-11-20) — Signaling-only relay profile; resource bounds for every relay**

- Added §10.5 "Signaling-Only Relay Profile". A relay in this profile only helps peers establish direct connections: registration, WebRTC SDP / ICE exchange between two online peers, presence, directory reads and STUN URIs. It accepts no `message` / `gossip` frames and no onion cells, holds no store-and-forward buffer, mints no Privacy Pass tokens, issues no TURN credentials and does not federate, so no user content transits or rests on it. It is the default profile of the reference relay; the full feature set (now called the *relay profile*) is an explicit operator opt-in.
- Added §10.6 "Resource Bounds" with frame-size, rate, connection, registration and storage caps that apply to every relay, closing unbounded-memory and unmetered-forwarding paths reachable by anonymous clients.
- New clauses: **PNP-001-MUST-070** … **PNP-001-MUST-078**, **PNP-001-SHOULD-016**, **PNP-001-SHOULD-017**. §10.2 issuance accounting now points at MUST-078 for per-address issuance limits. MUST count: 78.

**v0.10 (2026-04-19) — Client-relay WS liveness, queued-response semantics, token epoch hygiene**

- Added §10.3 "Client-Relay WebSocket Liveness" formalizing the application-layer ping/pong heartbeat between a client and its home relay. Prior drafts assumed TCP keepalive (PNP-006) would suffice, but observed stuck-state bugs in the reference PWA showed that a silently-dead WebSocket can leave `relayConnected` reading true for hours — clients kept writing to a dead socket, the relay kept the peer in its `local` presence map, and inbound messages vanished. The new ping/pong + 40 s dead-threshold + 60 s presence reap closes that window.
- Added **PNP-001-MUST-065** (client MUST ping every 20 s), **PNP-001-MUST-066** (client MUST treat WS dead after 40 s silence from server), **PNP-001-MUST-067** (relay MUST reap `local` presence on client close within 60 s), **PNP-001-SHOULD-014** (relay SHOULD close idle client sockets at 60 s).
- Extended §10.1 with **PNP-001-MUST-068** defining the `{type:"queued"}` response frame as a *provisional-delivery signal* (peer offline + relay accepted into store-and-forward), and **PNP-001-SHOULD-015** telling clients how to render it without alarming users.
- Added **PNP-001-MUST-069** to §10.2 requiring clients to purge retired-epoch Privacy Pass tokens on rotation. MUST-050 already forbade the relay from accepting stale tokens; the reciprocal client obligation was missing.
- MUST count: 69. New SHOULDs: 014, 015.

**v0.9 (2026-04-18) — QR bootstrap: scanner IK travels in `source_hint`**

- SHOULD-003 (§5.1) gets an explicit bootstrap carve-out. During QR pairing the scanner's FIRST envelope to the presenter MUST set `source_hint` to the scanner's 32-byte Ed25519 identity public key. Without this, the presenter cannot derive the bootstrap shared secret (PNP-003 §5.1 step 7) and cannot materialize the responder Double Ratchet session — pairing stalls in `SECRET_SHARED` forever. This was the root cause of the "contact added on one side, never appears on the other" bug observed in the reference PWA.
- Added §5.3.1 "Bootstrap Session Materialization" specifying the receive-side rule: the presenter derives BS from `source_hint`, constructs the candidate responder session, attempts AEAD decryption, and only on success commits the session to the session manager and consumes `pending_bootstrap`. AEAD failure drops the frame without touching session state, so a forged `source_hint` cannot poison the session table.
- Post-bootstrap envelopes return to the default SHOULD-003 (null `source_hint`). Only the exactly-one bootstrap-completing envelope carries the IK.
- Allocated `PNP-001-MUST-063`, `PNP-001-MUST-064`, `PNP-001-SHOULD-013`. MUST count: 64.
- Privacy note: the scanner's IK is visible to the relay on this one frame. This is strictly no worse than `/peers/presence` (PNP-008) which exposes PeerIds post-pairing anyway, and is a necessary consequence of QR being a one-way (presenter → scanner) out-of-band channel.

**v0.8 (2026-04-18) — Issuance rate limit demoted to optional**

- §10.2 issuance accounting reworked from `PNP-001-MUST-063` (cumulative cap REQUIRED) to `PNP-001-MAY-005` (cumulative cap OPTIONAL). Identity creation is free in PNP-002, so a per-identity budget cannot stop an adversary — they just rotate keys. Legitimate users (browser reloads, multi-tab workflows) were the ones getting rate-limited. MUST-050 (per-epoch spent-set) and MUST-052 (Ed25519 sig gate) are the real defenses and stand on their own; network-layer abuse is the job of fail2ban on the deployment host, not the application layer.
- The MAY form still describes the exact accounting any opt-in deployment MUST use (running total, 429 without advance, epoch-reset) so a relay that chooses to enable it stays interoperable. Default relay builds no longer enforce the cap.
- PNP-001 MUST count drops back to 62 (MUST-063 promoted to MAY-005).

**v0.7 (2026-04-18) — Token issuance accounting clarified — superseded by v0.8**

- Added `PNP-001-MUST-063` to §10.2 making the `budget_per_epoch` cap explicitly cumulative per (identity, epoch). Relaxed in v0.8 after the cap was shown to gate legitimate reloads without deterring identity-rotating attackers.

**v0.6 (2026-04-17) — Envelope fragmentation & reassembly**

- Added §3.9 "Fragmentation" defining the normative reassembly algorithm for application bodies that overflow the 16384-byte bucket ceiling. Formalizes use of the `is_fragment` and `is_final_fragment` flag bits (already reserved in §3.3 v0.3) and introduces two optional plaintext fields `fragment_id` (16 random bytes shared across all fragments of one message) and `fragment_seq` (u32, 0-based).
- Allocated clauses `PNP-001-MUST-053` through `PNP-001-MUST-062` covering fragment identity, in-order & out-of-order reassembly, per-sender buffer caps, 30-second reassembly timeout, AAD binding of fragment metadata, and duplicate-fragment handling. Closes the last wire-format ambiguity that was blocking multi-envelope message transport through 3-hop onion circuits.
- Added `specs/vectors/PNP-001/fragment_*.json` test vectors.
- §3.3 plaintext map description extended to list the two new optional keys; lex ordering (MUST-023) preserved.

**v0.5 (2026-04-17) — Outer Relay Frame + H9 Privacy Pass token auth**

- Added §4 "Outer Relay Frame" specifying the JSON envelope the relay sees on the WebSocket (wraps the CBOR envelope defined in §3). The frame is `{type, to, token, payload}`; the prior `from` field is removed — relays no longer learn per-frame sender identity.
- Added §4.2 "Token Auth (Privacy Pass)" defining the VOPRF-backed rotating-token scheme (RFC 9578 Privacy Pass + RFC 9497 VOPRF, ciphersuite `Ristretto255-SHA512`). Epoch length 3600 s, grace window 300 s, per-client budget 8192 tokens/epoch.
- Allocated clauses `PNP-001-MUST-048` through `PNP-001-MUST-052` for the new outer-frame / token-auth rules.

**v0.4 (2026-04-17) — Identity rotation message type**

- Extended §3.4 Message Types table to include code `0x13 IDENTITY_ROTATE` from PNP-002 §7 (H5 identity rotation). Reserved-code range shifted to `0x14–0xFF`.

**v0.3 (2026-04-17) — Wire-level envelope padding + AAD binding**

- §3.1 Envelope Structure rewritten: envelope is now a 4-element CBOR array `[cleartext_header, ratchet_header, encrypted_payload, padding]`. The Double Ratchet header is carried explicitly so the receiver can advance state before AEAD decryption. Padding is applied to the serialized envelope (wire level), not inside the plaintext payload, so the final CBOR byte sequence lands exactly on a bucket boundary.
- §3.3 Encrypted Payload: removed the `pad` field from the plaintext CBOR map. Padding is now a sibling field of the ciphertext at the envelope level, not a field inside the ciphertext. The plaintext map is now `{body, chain, flags, seq}` in lexicographic order.
- §3.5 MAC: the 16-byte AEAD tag is now the trailing 16 bytes of the `encrypted_payload` byte-string (in-place, as produced by ChaCha20-Poly1305 / AES-256-GCM). There is no separate `mac` field on the wire.
- §3.6 Padding Scheme rewritten: padding is applied to the serialized envelope. The sender iteratively sizes `padding` so that `len(CBOR(envelope))` equals exactly the chosen bucket size. A single fixpoint iteration suffices to absorb the CBOR `bstr` length-prefix tier delta.
- PNP-001-MUST-007 (AAD binding) now reads as: AEAD AAD is `ratchet_public_key || CBOR(cleartext_header)`. The session AEAD tag therefore binds both the Double Ratchet identity of the message and every relay-visible field.

**v0.2 (2026-04-17) — Harmonization pass**

- Status bumped from DRAFT to CANDIDATE (spec is now the authoritative oracle for conformance tests).
- Extended §3.4 Message Types table to include codes 0x07–0x11 from PNP-007 and PNP-009. PNP-001 is now the canonical message-type registry.
- Added §5.4 "Replay / Seen-Message Windows" — single table consolidating all cache retention and timestamp windows that appear across this spec.
- Added §6.6 "AEAD Layering" — clarifies that PNP-001 governs the *session-layer* AEAD and that PNP-004 onion layers have independent cipher rules (ChaCha20-Poly1305 only; no negotiation).
- Added §9 "Nonce Construction Catalog" — names the four nonce schemes used across the stack (`N-SESSION`, `N-HANDSHAKE`, `N-ONION`, `N-SENDERKEY`) to prevent cross-context nonce misuse.
- Added numbered normative clause IDs (`PNP-001-MUST-NNN`, `-SHOULD-NNN`, `-MAY-NNN`) to every RFC 2119 statement. IDs are stable across versions — new clauses receive new numbers, retired clauses retain their numbers as `RESERVED`.
- Completed §8 cross-reference table.

**v0.1 (2026-04-10)** — Initial draft.

---

## Implementation Note

Implemented by `parolnet-protocol` (envelopes, CBOR, the padding inside the AEAD) and the clients: the native client (`parolnet-app`) and the web app (`web/`, through `parolnet-wasm`) send every envelope over a direct data channel bound to the session (§10.5.1), and register with and signal through the relay (§10.5, §10.7). The relay server implements both profiles of §10.5. What a relay and the network still see is stated in THREAT_MODEL.md §5: the default mode does not make traffic indistinguishable from other HTTPS traffic.

## 1. Overview

The ParolNet Wire Protocol (PWP) defines the envelope format for all messages transmitted between peers in the ParolNet network. Every message -- whether it carries user content, control signaling, handshake material, or decoy traffic -- is encapsulated in a single, uniform envelope. The protocol is designed so that an observer with access to the wire sees only fixed-size, encrypted, authenticated blobs that are indistinguishable from one another in structure and from normal HTTPS traffic in transit.

PWP sits above the transport layer (TLS 1.3 over TCP or WebSocket) and below session-layer protocols such as the Handshake Protocol (PNP-002) and application-layer message handling.

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **Peer**: Any node in the ParolNet network, identified by a PeerId.
- **PeerId**: A 32-byte value computed as `SHA-256(Ed25519_identity_public_key)`.
- **Envelope**: The complete wire-level unit of transmission.
- **Bucket Size**: One of the four fixed sizes to which all envelopes are padded: 256, 1024, 4096, or 16384 bytes.
- **Coarsened Timestamp**: A Unix timestamp truncated to the nearest 5-minute (300-second) boundary: `floor(unix_epoch_seconds / 300) * 300`.
- **Decoy Message**: A message carrying no semantic content, generated to provide cover traffic.
- **Hop**: One relay forwarding step between the origin and the destination.
- **AEAD**: Authenticated Encryption with Associated Data. The session-layer AEAD cipher is either ChaCha20-Poly1305 (primary / MTI) or AES-256-GCM (optional). Relay-layer (onion) AEAD cipher rules are defined in PNP-004; they are scoped independently and are NOT negotiable.
- **Clause ID**: A stable identifier of the form `PNP-XXX-(MUST|SHOULD|MAY)-NNN` placed at the end of a normative sentence. Used by the `parolnet-conformance` test suite and the `cargo xtask clauses` coverage gate.

## 3. Message Format

### 3.1 Envelope Structure

Every envelope on the wire is a single definite-length CBOR array with three elements. The final serialized byte sequence is the envelope as it appears on the wire.

```
Envelope = CBOR Array(3 items):
  [0] cleartext_header    : CBOR array (see §3.2)
  [1] ratchet_header      : CBOR array [ratchet_pub(32B), prev_chain_len, msg_number]
  [2] encrypted_payload   : bstr   -- ciphertext including 16-byte AEAD tag (§3.5);
                                      the padding is inside it (§3.6)
```

```
+-----------+-----------+--------------------------------------+
| cleartext | ratchet   | encrypted_payload                    |
| header    | header    | AEAD(len || plaintext || pad) || tag |
+-----------+-----------+--------------------------------------+
|<---------- total CBOR length == bucket size ---------------->|
```

The total envelope (the serialized CBOR array, including its own outer length prefixes) MUST equal exactly one of the bucket sizes: 256, 1024, 4096, or 16384 bytes. **PNP-001-MUST-001**

Using an array (rather than a map) at the outer level keeps the envelope compact enough that small messages still fit in the 256-byte bucket after accounting for the cleartext header, the ratchet header, and AEAD overhead. The ratchet header is carried on the wire so the receiver can advance the Double Ratchet state before AEAD decryption; it is not encrypted, but every field of it is authenticated: the encoded ratchet header is the first component of the AEAD AAD (see §3.3 / MUST-007).

PNP-015 §3.1 gives the ratchet header of a post-quantum session (PNP-002 §11) three more elements, `[3] pq_epoch`, `[4] pq_ek / null` and `[5] pq_ct / null`, all of them in the AAD (PNP-015 §3.2); a classical session's header is the three-element array above (see PNP-015).

### 3.2 Cleartext Header

The cleartext header is the only portion of the envelope visible to intermediary relays. It is CBOR-encoded (RFC 8949) as a definite-length CBOR array. **PNP-001-MUST-002**

```
Cleartext Header = CBOR Array(6 or 7 items):
  [0] version        : uint8       -- Protocol version. MUST be 0x01 for this spec.
  [1] msg_type        : uint8       -- Message type code (see Section 3.4).
  [2] dest_peer_id    : bstr(32)   -- Destination PeerId. 32 bytes.
  [3] message_id      : bstr(16)   -- Random 128-bit message identifier.
  [4] timestamp       : uint64     -- Coarsened Unix timestamp (5-min bucket).
  [5] ttl_and_hops    : uint16     -- Upper 8 bits: TTL (max remaining hops).
                                      Lower 8 bits: hop count (hops so far).
  [6] source_hint     : bstr(32)   -- OPTIONAL. Source PeerId hint.
                        / null         If omitted for anonymity, encode as CBOR null.
```

The `version` field MUST be set to 0x01 for this specification. **PNP-001-MUST-003**

Field details:

| Field | CBOR Major Type | Size | Notes |
|-------|----------------|------|-------|
| version | 0 (unsigned int) | 1 byte value | MUST be 1 |
| msg_type | 0 (unsigned int) | 1 byte value | See Section 3.4 |
| dest_peer_id | 2 (byte string) | 32 bytes | SHA-256 of destination Ed25519 public key |
| message_id | 2 (byte string) | 16 bytes | Cryptographically random, unique per message |
| timestamp | 0 (unsigned int) | 8 bytes value | `floor(now / 300) * 300` |
| ttl_and_hops | 0 (unsigned int) | 2 byte value | TTL in bits [15:8], hops in bits [7:0] |
| source_hint | 2 (byte string) / 7 (simple: null) | 32 bytes or 1 byte | OPTIONAL sender identity hint |

PNP-014 §4.6 adds an OPTIONAL eighth element, `[7] dest_device_id : bstr(32) / null`, naming the device of the destination account the envelope is for; it is covered by the AAD like every other header field (see PNP-014).

### 3.3 Encrypted Payload

The encrypted payload carries the actual message content. It is encrypted using the session AEAD (ChaCha20-Poly1305 or AES-256-GCM) derived from the Double Ratchet session state. **PNP-001-MUST-004**

```
Plaintext (before encryption) = CBOR Map (keys in lexicographic order):
  {
    "body"         : bstr,            -- The application-layer content
                                      -- (one fragment's slice if is_fragment=1).
    "chain"        : uint32,          -- Ratchet chain index.
    "flags"        : uint8,           -- Bitfield (see below).
    "fragment_id"  : bstr (16 bytes), -- OPTIONAL; present iff is_fragment=1.
                                      -- See §3.9.
    "fragment_seq" : uint32,          -- OPTIONAL; present iff is_fragment=1.
                                      -- See §3.9.
    "seq"          : uint64           -- Sequence number within the Double
                                      -- Ratchet chain (independent of fragment_seq).
  }
```

The plaintext CBOR map carries no `pad` key: the padding is not a key of the map but the length-prefixed framing of §3.6 around the whole plaintext (the map, or the raw body of the single-device form of PNP-014 §9.7), inside the AEAD.

PNP-014 §4.6 adds an OPTIONAL key `"dlv"` (uint), the version of the recipient account's device list the sender used; it sorts between `"chain"` and `"flags"` (see PNP-014).

Flags bitfield:

| Bit | Meaning |
|-----|---------|
| 0 | `is_decoy`: 1 if this is a decoy message |
| 1 | `requires_ack`: 1 if sender expects acknowledgment |
| 2 | `is_fragment`: 1 if this is a fragment of a larger message |
| 3 | `is_final_fragment`: 1 if this is the last fragment |
| 4-7 | Reserved, MUST be 0 **PNP-001-MUST-005** |

The AEAD nonce for the session layer MUST be constructed per scheme `N-SESSION` defined in §9:

```
nonce (12 bytes) = ratchet_public_key[0..8] (8 bytes) || msg_number (4 bytes, big-endian)
```

**PNP-001-MUST-006**

`ratchet_public_key` and `msg_number` are the fields of the message's ratchet header (§3.1). `msg_number` never reaches 2^24 and never wraps (PNP-002 §5.9), and every message is encrypted under a message key of its own, so no (key, nonce) pair repeats.

The AEAD additional authenticated data (AAD) MUST be the concatenation of the encoded Double Ratchet header of the message (all three fields of the wire ratchet header, in the fixed 40-byte encoding of PNP-002 §5.7) followed by the serialized CBOR bytes of the cleartext header:

```
ratchet_header_bytes (40 bytes) = ratchet_public_key (32 bytes)
                               || prev_chain_len (4 bytes, big-endian)
                               || msg_number     (4 bytes, big-endian)

AAD = ratchet_header_bytes || CBOR(cleartext_header)
```

**PNP-001-MUST-007**

This construction makes the AEAD tag tamper-evident with respect to (a) every relay-visible field in the cleartext header, and (b) the Double Ratchet identity of the sending state. A relay cannot rewrite `dest_peer_id`, `msg_type`, `message_id`, `timestamp`, `ttl_and_hops`, or `source_hint` without causing AEAD tag verification to fail on the receiver. An attacker cannot attach a stolen ciphertext to a different ratchet public key without the same tag failure. The `ratchet_header` fields `prev_chain_len` and `msg_number` are part of the AAD as well (**PNP-002-MUST-042**): the receiver acts on both before it can verify the tag, and `prev_chain_len` in particular selects no key of the message it travels in, so only the AAD binds it. A relay that rewrites any ratchet header field causes AEAD tag verification to fail, and the receiver's session is left unchanged (**PNP-002-MUST-041**).

In a post-quantum session (PNP-002 §11) the ratchet-header part of the AAD is the 40 bytes above followed by `pq_header_bytes` (the epoch, a flags byte, and the encapsulation key or ciphertext the header carries, PNP-015 §3.2), then the cleartext header as here (see PNP-015).

### 3.4 Message Types

Codes 0x01–0x06 and 0x14 are allocated by this specification. Codes 0x07–0x0B are allocated by PNP-007 (Media & File Transfer). Codes 0x0C–0x12 are allocated by PNP-009 (Group Communication). Code 0x13 is allocated by PNP-002 (Handshake Protocol) for identity rotation. Code 0x15 is allocated by PNP-010 (File Transfer). Codes 0x16–0x18 are allocated by PNP-014 (Multi-Device Accounts). PNP-001 is the canonical registry — new message types MUST be assigned here in future revisions.

| Code | Name | Allocated By | Description |
|------|------|-------------|-------------|
| 0x01 | TEXT | PNP-001 | User text message |
| 0x02 | FILE | PNP-001 | File transfer payload or fragment |
| 0x03 | CONTROL | PNP-001 | Session control (ack, typing indicator, read receipt) |
| 0x04 | DECOY | PNP-001 | Cover traffic; indistinguishable from real messages |
| 0x05 | HANDSHAKE | PNP-001 | Session establishment (PNP-002 messages) |
| 0x06 | RELAY_CONTROL | PNP-001 | Relay-layer signaling (routing, keepalive, congestion) |
| 0x07 | AUDIO | PNP-007 | Audio stream frame (Opus/Codec2) |
| 0x08 | VIDEO | PNP-007 | Video stream frame |
| 0x09 | FILE_CHUNK | PNP-007 | File transfer chunk (see PNP-007 §5) |
| 0x0A | FILE_CONTROL | PNP-007 | File transfer control signaling |
| 0x0B | CALL_SIGNAL | PNP-007 | Call state-machine signaling |
| 0x0C | GROUP_TEXT | PNP-009 | Group text message (sender-key encrypted) |
| 0x0D | GROUP_CALL_SIGNAL | PNP-009 | Group call state-machine signaling |
| 0x0E | GROUP_FILE_OFFER | PNP-009 | Group file offer |
| 0x0F | GROUP_FILE_CHUNK | PNP-009 | Group file transfer chunk |
| 0x10 | GROUP_FILE_CONTROL | PNP-009 | Group file transfer control |
| 0x11 | SENDER_KEY_DISTRIBUTION | PNP-009 | Sender key distribution |
| 0x12 | GROUP_ADMIN | PNP-009 | Group admin operation (invite, member add/remove; see PNP-009 §6.2) |
| 0x13 | IDENTITY_ROTATE | PNP-002 | Signed identity rotation notification (see PNP-002 §7) |
| 0x14 | CHANNEL_BINDING | PNP-001 | DTLS fingerprints of a direct data channel (§10.5.1) |
| 0x15 | FILE_TRANSFER | PNP-010 | File transfer offer and control (accept, decline, cancel, complete); the records flow on the transfer's own data channel |
| 0x16 | DEVICE_LIST | PNP-014 | A signed device list of an account, or a request for one (PNP-014 §4.2) |
| 0x17 | DEVICE_LINK | PNP-014 | Linking and unlinking between devices of one account (PNP-014 §4.3) |
| 0x18 | DEVICE_SYNC | PNP-014 | A copy, for the sender's own devices, of a message the sender sent (PNP-014 §4.4) |

Codes 0x19–0xFF are reserved for future assignment.

Implementations MUST treat unrecognized message type codes as DECOY and silently discard them after decryption. **PNP-001-MUST-008**

### 3.5 MAC

The AEAD tag is the trailing 16 bytes of `encrypted_payload` (produced in-place by ChaCha20-Poly1305 or AES-256-GCM). There is NO separate `mac` field on the wire. The tag authenticates the ciphertext and the AAD defined in §3.3 (`ratchet_header_bytes || CBOR(cleartext_header)`). **PNP-001-MUST-009**

### 3.6 Padding Scheme

All envelopes MUST be padded to the smallest bucket size that can accommodate the complete envelope after CBOR serialization. **PNP-001-MUST-010** The bucket sizes are:

```
BUCKET_SIZES = [256, 1024, 4096, 16384]
```

Padding is applied to the plaintext, inside the AEAD. The plaintext of §3.3 is framed as

```
padded = len(P) (4 bytes, uint32 big-endian) || P || R
```

where `P` is the plaintext (the §3.3 map, or the raw body of the single-device form of PNP-014 §9.7) and `R` is `pad_length` cryptographically random bytes, and `padded` is what the session AEAD encrypts. `pad_length` is chosen so that the ciphertext, and with it the serialized envelope, is exactly as long as the bucket requires. The envelope carries no padding element: outside `encrypted_payload` it holds only the cleartext header and the ratchet header, which a relay reads anyway, so the length of `encrypted_payload` is a function of the bucket and of those headers and tells a relay nothing about the length of `P` beyond the bucket. An envelope MUST NOT carry any element or field, outside the AEAD ciphertext, whose length or presence depends on the length of `P`. **PNP-001-MUST-090** The padding bytes are under the AEAD: a relay can neither distinguish them from content nor alter them.

The padding procedure is:

1. Serialize the cleartext header to CBOR bytes: `H`.
2. Determine the ratchet header `RH` the message will carry: the sender knows it before it encrypts (the Double Ratchet's next header, PNP-002 §5.7; in a post-quantum session with the PNP-015 elements that are due, whose lengths are fixed).
3. Serialize the envelope `[cleartext_header, ratchet_header, bstr(0)]` (an empty `encrypted_payload`) to CBOR bytes and measure its length `L0`.
4. Let `c_min = 4 + len(P) + 16` (the length prefix, the plaintext, the AEAD tag). Select the smallest bucket size `B` such that `B >= L0 - 1 + cbor_bstr_header_size(c_min) + c_min` and `B - L0` is not one of 24, 257, 65538, 65539: an `encrypted_payload` of `c` bytes replaces the empty bstr (one byte) with `c` bytes and a length prefix of 1 (`c <= 23`), 2 (`c <= 255`), 3 (`c <= 65535`) or 5 bytes, so the envelope grows by every amount but those four, each of which falls where the prefix gains a byte, and a bucket exactly that far from `L0` cannot be reached by any ciphertext length and does not accommodate the envelope. If no bucket qualifies, the message MUST be fragmented (§3.9). **PNP-001-MUST-011**
5. Compute `c` as the one value for which `L0 - 1 + cbor_bstr_header_size(c) + c = B` (it exists for every `B` step 4 allows, and `c >= c_min` because `c + cbor_bstr_header_size(c)` grows with `c`), set `pad_length = c - 16 - 4 - len(P)`, and build `padded` with `pad_length` cryptographically random bytes. **PNP-001-MUST-012**
6. Encrypt `padded` under the session AEAD with the AAD of §3.3; the ciphertext `C` (tag included) is `c` bytes long.
7. Serialize the envelope `[cleartext_header, ratchet_header, C]`; its length is `B` by construction. The final envelope bytes MUST be exactly `B` bytes long. **PNP-001-MUST-013**

A receiver, once the AEAD has verified, reads the first 4 bytes of the plaintext as `len`, and MUST discard the envelope if `4 + len` exceeds the plaintext's length; otherwise `P` is the `len` bytes that follow the prefix, and the bytes after `P` MUST be ignored. **PNP-001-MUST-091** The check happens after authentication, so it tells the receiver about a malformed sender, never an attacker about the plaintext.

Implementations MUST NOT leak the original message size through timing, error responses, or any other side channel. **PNP-001-MUST-014**

**Post-quantum sizes.** ML-KEM-1024 keys and ciphertexts are 1568 bytes each (FIPS 203 Table 3; PNP-002 v0.12), so the material of PNP-002 §11 and PNP-015 moves some envelopes up a bucket: a pre-key bundle with a last-resort PQ pre-key and one one-time PQ pre-key is 3452 bytes against 207 for the classical one, and a `HandshakeInit` 1768 against 167 (`vectors/PNP-002/pq_bundle.json`), so a bootstrap handshake or a handshake init that was in the 1024 bucket is in the 4096 one (a BootstrapHandshake with a PNP-014 device bundle is a 3900-byte envelope); a ratchet header carrying `pq_ek` or `pq_ct` adds 1573 bytes, which puts that envelope in the 4096 bucket (or 16384 when the classical envelope exceeded about 2500 bytes), about twice per 50 messages; every other envelope of a post-quantum session grows by 3 bytes (PNP-015 §8). A content message that would reach no bucket with a due key or ciphertext but would without them is preceded by an empty CONTROL message that carries them (the carrier of PNP-015 §5.7). The buckets are unchanged.

**Text messages (informative).** The reference clients (native and web) accept a text of at most 15000 bytes of UTF-8 and refuse a longer one when it is sent, before anything is queued. Every text of that length fits the 16384-byte bucket in one envelope, in the single-device form and in a PNP-014 device envelope (whose plaintext map carries `body` as a `bstr`, §3.3, one byte per byte), in a classical and in a post-quantum session, the latter with the carrier of PNP-015 §5.7 when a key or ciphertext is due. Longer application bodies are fragmented (§3.9).

### 3.7 Decoy Messages

Decoy messages MUST be constructed identically to real messages:

1. The `msg_type` in the cleartext header MUST be set to 0x04 (DECOY) by default. **PNP-001-MUST-015** However, when decoys are used for traffic analysis resistance, an implementation MAY set `msg_type` to any valid type code (such as 0x01) so that even the type field does not distinguish real from decoy traffic at the cleartext header level. **PNP-001-MAY-001**
2. The `dest_peer_id` SHOULD be a valid PeerId known to the sender (e.g., a recent contact or a well-known relay). **PNP-001-SHOULD-001**
3. The `body` field MUST contain cryptographically random bytes of a plausible length. **PNP-001-MUST-016**
4. The `is_decoy` flag (bit 0 of `flags`) MUST be set to 1 inside the encrypted payload so the recipient can discard it after decryption. **PNP-001-MUST-017**
5. All other fields (message_id, timestamp, ttl_and_hops) MUST be populated normally. **PNP-001-MUST-018**

An intermediary relay MUST NOT be able to distinguish a decoy from a real message. **PNP-001-MUST-019**

### 3.8 CBOR Encoding Rules

1. All CBOR encoding MUST use definite-length encoding. Indefinite-length encoding MUST NOT be used. **PNP-001-MUST-020**
2. Integer values MUST use the shortest CBOR encoding that can represent the value. **PNP-001-MUST-021**
3. Byte strings MUST use definite-length encoding. **PNP-001-MUST-022**
4. Map keys in the encrypted payload MUST be text strings and MUST appear in lexicographic order. **PNP-001-MUST-023**
5. Implementations MUST reject envelopes containing duplicate map keys. **PNP-001-MUST-024**
6. Implementations MUST ignore unknown map keys in the encrypted payload (forward compatibility). **PNP-001-MUST-025**

### 3.9 Fragmentation

Application bodies that would produce an envelope larger than the 16384-byte ceiling (§3.6) MUST be fragmented. Each fragment is a fully-formed envelope (own ratchet header, own AEAD tag, bucket-padded per §3.6) carrying one slice of the body plus reassembly metadata.

#### 3.9.1 Fragment identity & ordering

**PNP-001-MUST-053**: When a sender decides to fragment a message it MUST generate a cryptographically random 16-byte `fragment_id` and include it in the plaintext map (§3.3) of every fragment produced from that message. A `fragment_id` MUST NOT be reused across different source messages.

**PNP-001-MUST-054**: Each fragment MUST carry a `fragment_seq` value in the plaintext map — a 0-based monotonically increasing `uint32` indexing its position in the original body. The first fragment has `fragment_seq = 0`.

**PNP-001-MUST-055**: Exactly one fragment in a message MUST have its `is_final_fragment` bit set (§3.3 bit 3); that fragment MUST also have the highest `fragment_seq` value of the message.

**PNP-001-MUST-056**: The `is_fragment` bit (§3.3 bit 2) MUST be set on every fragment of a fragmented message. If `is_fragment = 0` the `fragment_id` and `fragment_seq` fields MUST be absent from the plaintext map; if `is_fragment = 1` both fields MUST be present (MUST-024 still forbids duplicate keys regardless).

#### 3.9.2 AAD binding

**PNP-001-MUST-057**: When `is_fragment = 1`, the AEAD AAD defined in §3.3 is extended to `ratchet_header_bytes || CBOR(cleartext_header) || fragment_id || fragment_seq_be`, where `fragment_seq_be` is the 4-byte big-endian encoding of `fragment_seq`. This prevents a relay from reshuffling fragments across messages or splicing a fragment from one message into another while keeping the AEAD tag valid.

#### 3.9.3 Reassembly

**PNP-001-MUST-058**: Receivers MUST buffer fragments keyed by `(sender_peer_id, fragment_id)` until every `fragment_seq` from `0` through the seq of the `is_final_fragment = 1` fragment has been observed, then concatenate the `body` fields in `fragment_seq` order to produce the reassembled message. Fragments arriving out of order MUST be held without dropping until reassembly completes or the timeout expires.

**PNP-001-MUST-059**: Receivers MUST enforce a 30-second reassembly timeout measured from the arrival of the first fragment of a given `(sender, fragment_id)` tuple. On timeout the buffer MUST be dropped without reassembly and MUST NOT be retained.

**PNP-001-MUST-060**: Receivers MUST enforce an 8-messages-per-sender in-flight cap and a 256-fragments-per-message limit. Excess fragments on either limit MUST be dropped; the receiver MAY decrement the sender's peer score per PNP-004 §5.7 if the limits are repeatedly exceeded.

**PNP-001-MUST-061**: Duplicate fragments (same `(sender_peer_id, fragment_id, fragment_seq)` tuple, AEAD-verified) MUST be silently discarded; the first successful instance is retained. A duplicate whose AEAD verification fails MUST cause the original buffer to be dropped under the assumption an attacker is attempting content substitution.

**PNP-001-MUST-062**: Reassembled messages inherit the `msg_type` and all other cleartext-header fields from the fragment with `fragment_seq = 0`; receivers MUST reject the reassembled message if fragments within the same `fragment_id` carry inconsistent values for `msg_type`, `dest_peer_id`, or `source_hint`.

## 4. State Machine

The Wire Protocol itself is stateless at the envelope level. Each envelope is independently parseable. Session state is managed by higher-layer protocols (PNP-002 for handshakes, Double Ratchet for ongoing sessions).

Envelope processing follows this flow:

```
                    +------------------+
                    |  Receive Bytes   |
                    +--------+---------+
                             |
                    +--------v---------+
                    | Validate Length   |
                    | (must be bucket)  |
                    +--------+---------+
                             |
                   +---------v----------+
                   | Decode Cleartext   |
                   | Header (CBOR)      |
                   +---------+----------+
                             |
              +--------------+--------------+
              |                             |
     +--------v--------+          +--------v--------+
     | Dest is self?    |          | Dest is other?  |
     | Decrypt payload  |          | Relay / drop    |
     +--------+---------+          | (check TTL)     |
              |                    +-----------------+
     +--------v---------+
     | Validate MAC     |
     +--------+---------+
              |
     +--------v---------+
     | Decode payload   |
     | (CBOR map)       |
     +--------+---------+
              |
     +--------v---------+
     | Check is_decoy   |-----> Discard silently
     +--------+---------+
              |
     +--------v---------+
     | Dispatch to       |
     | handler by type   |
     +-------------------+
```

## 5. Processing Rules

### 5.1 Sending

1. A sender MUST populate all cleartext header fields. **PNP-001-MUST-026**
2. A sender MUST set `timestamp` to the current coarsened timestamp. Implementations MUST NOT use the actual wall-clock time directly. **PNP-001-MUST-027**
3. A sender MUST generate a cryptographically random `message_id` for each envelope. **PNP-001-MUST-028**
4. A sender MUST set `ttl_and_hops` with TTL in the upper 8 bits and hop count 0x00 in the lower 8 bits. **PNP-001-MUST-029**
5. A sender SHOULD set a default TTL of 7. **PNP-001-SHOULD-002** A sender MAY use a lower TTL for latency-sensitive messages. **PNP-001-MAY-002**
6. A sender SHOULD omit `source_hint` (encoding it as CBOR null) unless the recipient needs it for initial contact resolution. **PNP-001-SHOULD-003** The QR-bootstrap carve-out of §5.3.1 is the single normative exception: on the scanner's first envelope after `process_scanned_qr`, `source_hint` MUST carry the scanner's 32-byte Ed25519 identity public key (**PNP-001-MUST-063**). On every envelope sent over a session already committed to the session manager, `source_hint` SHOULD return to CBOR null. **PNP-001-SHOULD-013**
7. A sender MUST pad the envelope to the appropriate bucket size per Section 3.6. **PNP-001-MUST-030**
8. A sender SHOULD generate decoy messages at random intervals to maintain a minimum baseline traffic rate. **PNP-001-SHOULD-004**

### 5.2 Relaying

1. A relay MUST increment the hop count (lower 8 bits of `ttl_and_hops`) by 1. **PNP-001-MUST-031**
2. A relay MUST drop the envelope if the hop count equals or exceeds the TTL (upper 8 bits). **PNP-001-MUST-032**
3. A relay MUST NOT modify any other cleartext header fields. **PNP-001-MUST-033**
4. A relay MUST NOT attempt to decrypt the payload. **PNP-001-MUST-034**
5. A relay SHOULD forward the envelope within 50ms plus a random jitter of 0-200ms to frustrate timing correlation. **PNP-001-SHOULD-005**
6. A relay MAY batch-forward multiple envelopes simultaneously. **PNP-001-MAY-003**
7. A relay MUST maintain a seen-message cache keyed by `message_id` and MUST drop duplicate envelopes. **PNP-001-MUST-035** The cache SHOULD retain entries for at least 30 minutes. **PNP-001-SHOULD-006**

### 5.3 Receiving

1. A receiver MUST verify that the envelope length matches a valid bucket size. If not, the envelope MUST be silently discarded. **PNP-001-MUST-036**
2. A receiver MUST verify the AEAD authentication tag. If verification fails, the envelope MUST be silently discarded. **PNP-001-MUST-037**
3. A receiver MUST check the `message_id` against a replay cache. Duplicate message IDs MUST be silently discarded. **PNP-001-MUST-038** The cache SHOULD retain entries for at least 60 minutes. **PNP-001-SHOULD-007**
4. A receiver MUST verify the timestamp is within an acceptable window. The timestamp MUST NOT be more than 30 minutes (6 buckets) in the past or more than 1 bucket (5 minutes) in the future. Messages outside this window MUST be discarded. **PNP-001-MUST-039**
5. A receiver SHOULD process decoy messages (is_decoy flag set) identically to real messages up to the point of application delivery, then discard them. **PNP-001-SHOULD-008**

### 5.3.1 Bootstrap Session Materialization

A receiver in the QR-presenter role (holding a pending bootstrap: `seed` + `ratchet_secret` from `generate_qr_payload`, and no committed session for the sender) processes an incoming envelope as follows:

1. Run normal trial-decrypt against every committed session. If any session AEAD-decrypts the envelope, deliver the plaintext and stop.
2. If no committed session decrypts, AND the receiver has a pending bootstrap, AND the envelope's `source_hint` is a 32-byte value (not CBOR null), treat `source_hint` as the scanner's Ed25519 identity public key candidate.
3. Derive `BS = HKDF-SHA-256(salt="ParolNet_bootstrap_v1", ikm=seed, info=sorted_concat(our_IK, candidate_IK))` (PNP-003 §5.1 step 7).
4. Construct a **candidate** responder Double Ratchet session from `BS` + `ratchet_secret`. This session MUST NOT yet be committed to the session manager.
5. Attempt AEAD decryption of the envelope under the candidate session.
6. **On AEAD success**: commit the candidate session to the session manager keyed by `SHA-256(candidate_IK)` (the scanner's PeerId), erase the pending bootstrap, and deliver the plaintext. **PNP-001-MUST-064** Under PNP-014 §9.1 the key is `(SHA-256(candidate_IK), device_id)`, the device id taken from the bundle in the handshake; the atomicity rule is unchanged (see PNP-014).
7. **On AEAD failure**: discard the candidate session without committing and drop the envelope silently. The pending bootstrap MUST remain intact so a subsequent legitimate first-envelope can still be processed.

The atomicity of step 6 (commit-on-AEAD-success) is the security property of MUST-064: an attacker cannot poison the session manager by shipping a frame with a `source_hint` they control, because the AEAD tag verifies only under the `BS` that requires knowledge of `seed` (which was transferred out-of-band via QR). A forged `source_hint` produces a candidate session that fails AEAD immediately.

### 5.4 Replay / Seen-Message Windows

Several caches and windows are defined across this spec. They serve different purposes and have different scopes. This table is normative.

| Window | Purpose | Minimum Duration | Where |
|--------|---------|------------------|-------|
| Timestamp freshness (past) | Reject stale messages | 30 minutes (6 coarsened buckets) | §5.3 item 4 |
| Timestamp freshness (future) | Reject future-dated messages | 5 minutes (1 coarsened bucket) | §5.3 item 4 |
| Relay seen-message cache | Drop duplicate relays | 30 minutes | §5.2 item 7 |
| Receiver replay cache | Reject replayed deliveries | 60 minutes | §5.3 item 3 |

QR-code freshness (30 minutes) is defined in PNP-003 §5.1.6 and is unrelated to the envelope-level windows above.

## 6. Security Considerations

1. **Indistinguishability**: The bucket padding scheme ensures that message lengths do not leak content type or size. Implementations MUST NOT compress payloads before encryption, as compression ratios can leak information about plaintext content (CRIME/BREACH-style attacks). **PNP-001-MUST-040**

2. **Nonce Reuse**: Every message is encrypted under its own message key (the Double Ratchet derives one per message from the chain key and uses it once), and within one sending chain the nonce differs from message to message through `msg_number` (§3.3), so no (key, nonce) pair repeats within a Double Ratchet session. Implementations MUST NOT reuse a (key, nonce) pair. **PNP-001-MUST-041** If the sequence number overflows 2^64, the session MUST be rekeyed. **PNP-001-MUST-042**

3. **Replay Protection**: The combination of message_id uniqueness checking and timestamp windowing prevents replay attacks. The seen-message cache MUST be persisted across brief restarts (up to 60 minutes of downtime). **PNP-001-MUST-043**

4. **Relay Integrity**: Relays can observe cleartext headers. The `dest_peer_id` reveals the intended recipient to every relay on the path. For stronger anonymity, implementations SHOULD use onion-style layered encryption (PNP-004) where each relay only sees the next hop, not the final destination. **PNP-001-SHOULD-009**

5. **Timing Attacks**: Random relay jitter (§5.2.5) provides partial protection. Implementations SHOULD also implement constant-rate traffic shaping (PNP-006) to prevent traffic analysis. **PNP-001-SHOULD-010**

6. **AEAD Layering**: PNP-001 defines the **session-layer AEAD** applied to the encrypted payload of every envelope. ChaCha20-Poly1305 MUST be the default session-layer AEAD. **PNP-001-MUST-044** AES-256-GCM MAY be used as the session-layer AEAD when hardware AES acceleration is available and both peers explicitly agree during the PNP-002 handshake. **PNP-001-MAY-004** An implementation MUST NOT downgrade from ChaCha20-Poly1305 to AES-256-GCM without explicit peer negotiation. **PNP-001-MUST-045**

   PNP-004 onion layers use a separate, independently scoped AEAD: ChaCha20-Poly1305 ONLY, with no negotiation (see PNP-004 §5.1). The session-layer cipher chosen here does NOT affect the onion-layer cipher.

## 7. Privacy Considerations

1. **Source Anonymity**: The `source_hint` field is OPTIONAL and SHOULD be omitted (CBOR null) in most cases. When it is present, it reveals the sender's identity to any relay that can observe the cleartext header.

2. **Destination Privacy**: The `dest_peer_id` is always visible in the cleartext header. This is a necessary trade-off for relay routing. To mitigate this, peers SHOULD use ephemeral forwarding PeerIds that rotate periodically and are known only to their contacts. **PNP-001-SHOULD-011**

3. **Timestamp Coarsening**: Timestamps are coarsened to 5-minute buckets to prevent precise timing correlation. Implementations MUST NOT include sub-bucket timing information anywhere in the envelope. **PNP-001-MUST-046**

4. **Traffic Analysis**: Fixed bucket sizes and decoy traffic reduce the effectiveness of traffic analysis. What a relay learns of an envelope is its bucket (§3.6), its timing, and its cleartext header (§3.2), `msg_type` included: the type is visible by design (RELAY_CONTROL is addressed to relays, MAY-001 lets a decoy carry any type code, MUST-062 inherits it from the first fragment's header), and a sender that wants its types hidden uses decoys under MAY-001. However, long-term observation of traffic patterns (volume, timing, source/destination pairs) can still reveal communication patterns. Implementations SHOULD use constant-rate traffic scheduling (PNP-006) where feasible. **PNP-001-SHOULD-012**

5. **Message ID Linkability**: The `message_id` is random and does not link to sender identity. However, if the same message is observed at multiple points in the relay path, the `message_id` can be used to correlate them. Implementations MAY re-encrypt and assign a new `message_id` at each relay hop at the cost of losing deduplication capability. **PNP-001-MAY-005**

## 8. Cross-Protocol References

| Spec | Relationship |
|------|-------------|
| PNP-002 (Handshake) | HANDSHAKE message type (0x05) carries PNP-002 payloads. Session AEAD cipher is negotiated in PNP-002 handshake. |
| PNP-003 (Bootstrap) | Initial session keys derived from PNP-003 bootstrap before any PNP-001 envelope is exchanged. |
| PNP-004 (Relay Circuit) | Envelopes may be carried inside relay circuit DATA cells. Onion-layer AEAD is scoped separately (see §6.6). |
| PNP-005 (Gossip Mesh) | Gossip messages are transmitted as PNP-001 envelopes. |
| PNP-006 (Traffic Shaping) | Governs timing and padding behavior for envelope transmission. |
| PNP-007 (Media & File) | Allocates message-type codes 0x07–0x0B (§3.4). |
| PNP-008 (Relay Federation) | Directory-sync messages are PNP-001 envelopes with RELAY_CONTROL (0x06). |
| PNP-009 (Group Communication) | Allocates message-type codes 0x0C–0x12 (§3.4). |
| PNP-002 (Handshake Protocol) | Allocates message-type code 0x13 IDENTITY_ROTATE (§3.4) for H5 identity rotation. |
| PNP-010 (File Transfer) | Allocates message-type code 0x15 FILE_TRANSFER (§3.4); reserves data-channel labels under `pn-` on the direct connection of §10.5. |
| PNP-014 (Multi-Device Accounts, DRAFT) | Allocates message-type codes 0x16–0x18 (§3.4); adds the OPTIONAL `dest_device_id` header element (§3.2) and `dlv` plaintext key (§3.3); registration, routing, presence and caps per device (§10.1, §10.5, §10.6, §10.7). |
| PNP-002 §11 (PQXDH), PNP-015 (Post-Quantum Ratchet, DRAFT) | In a post-quantum session the ratchet header has six elements (§3.1) and the AAD's ratchet-header part grows with them (§3.3); the bucket consequences are noted in §3.6. No code, header field or plaintext key is allocated. |

## 9. Nonce Construction Catalog

Multiple independently scoped AEAD contexts exist in the ParolNet stack. Each uses its own nonce construction. This catalog names each scheme so that implementations and specifications can reference them unambiguously. **Cross-context nonce reuse is a critical security failure**; each scheme is scoped to one context and MUST NOT be reused elsewhere.

| Scheme | Context | Construction | Size | Defined |
|--------|---------|--------------|------|---------|
| `N-SESSION` | Session-layer envelope AEAD (§3.3) | `ratchet_public_key[0..8] \|\| msg_number (4B BE)` | 12 bytes | PNP-001 §3.3, PNP-002 §5.7 |
| `N-HANDSHAKE` | PNP-002 X3DH-derived handshake AEAD | HKDF-SHA-256 of shared secret with context label | 12 bytes | PNP-002 §5.2 |
| `N-ONION` | PNP-004 onion-layer AEAD (per hop) | `nonce_seed (12B) XOR counter (12B BE)` | 12 bytes | PNP-004 §5.1.5 |
| `N-SENDERKEY` | PNP-009 group sender-key AEAD | `SHA-256(signing_public_key)[0..8] \|\| chain_index (4B BE)` | 12 bytes | PNP-009 §5.4 |

The counters in these constructions have limits, and none may wrap: `msg_number` in PNP-002 §5.9 (**PNP-002-MUST-045** to **MUST-048**), `chain_index` in PNP-009 §5.9 (**PNP-009-MUST-078** to **MUST-081**), the onion `counter` in PNP-004 §5.1 (**PNP-004-MUST-019**, **MUST-056**, **MUST-059**).

Implementations MUST NOT construct an AEAD nonce by any scheme other than those listed here in the context specified. **PNP-001-MUST-047** Future nonce schemes MUST be added to this catalog in a future revision of PNP-001.

## 10. Outer Relay Frame

The CBOR envelope defined in §3 is the *inner* wire unit — it is what end-to-end recipients decrypt. When a client pushes that envelope through the WebSocket to a relay, the envelope rides as the `payload` field of a JSON-encoded **outer relay frame**. This section normatively defines that outer frame. Logically it is a layer **above** §3 — the relay sees only the outer frame, never the plaintext of the envelope it carries.

### 10.1 Outer Frame Schema

The outer frame is a JSON object with four required fields:

```
OuterMessageFrame = {
  "type"    : "message",     -- string literal
  "to"      : hex(bstr32),   -- destination PeerId (hex-encoded)
  "token"   : hex(bstr),     -- CBOR-serialized Privacy Pass Token (hex-encoded)
  "payload" : hex(bstr)      -- the §3 envelope, hex-encoded
}
```

The frame MUST carry a non-empty `token` field. There is no `from` field. **PNP-001-MUST-048** The relay therefore does not see a sender identity on any per-frame send; sender authentication is discharged at *issuance* time (§10.2), not at *spend* time.

Any frame that reaches the relay without a valid, non-empty `token` field MUST be dropped silently — no error response is returned, so an adversary cannot probe which identity a frame belonged to.

#### 10.1.1 The `queued` Response

When the sender's outer `message` frame passes token auth but the recipient is not in the relay's local `peers` map, the relay accepts the frame into store-and-forward and emits the following JSON response back to the sender:

```
QueuedResponse = {
  "type"    : "queued",
  "message" : "peer offline, message stored"
}
```

The relay MUST emit `{type:"queued"}` on the sender's WebSocket IFF: (a) the outer frame passed token auth, AND (b) the recipient was not in the local `peers` map, AND (c) the relay successfully enqueued the frame into store-and-forward for later delivery. **PNP-001-MUST-068** `queued` is a **provisional-delivery signal**, not a failure. If any of (a)(b)(c) fails, the relay MUST NOT emit `queued`. Under PNP-014 §8.2 a frame with `to_device` is queued for that device, and one without for the account when none of its devices is online (see PNP-014).

Clients SHOULD render the `queued` state on a per-message basis as a visible provisional indicator (e.g. a clock icon or single tick) distinct from both "sending" (local-in-flight, not yet at the relay) and "delivered" (peer has end-to-end acknowledged). Clients MUST NOT render `queued` as an error, MUST NOT display a modal toast for it, and MUST NOT re-queue the message locally — the relay already owns the retry. **PNP-001-SHOULD-015**

### 10.2 Token Auth (Privacy Pass)

ParolNet relays authenticate per-frame sends with [RFC 9578] Privacy Pass tokens backed by a [RFC 9497] VOPRF. The ciphersuite is **`Ristretto255-SHA512`** (RFC 9497 §4.1).

**Issuance.** A client presents its long-term Ed25519 identity to the relay over `POST /tokens/issue`:

```
TokenIssueRequest = CBOR map {
  "ed25519_pubkey_hex"    : tstr,                -- 32-byte key, hex
  "ed25519_sig_hex"       : tstr,                -- 64-byte signature, hex
  "challenge_nonce_hex"   : tstr,                -- 32-byte nonce, hex
  "blinded_bytes_list"    : [ bstr, bstr, ... ]  -- up to `budget_per_epoch`
                                                  --   serialized BlindedElements
}
```

The relay MUST reject any issuance request whose Ed25519 signature does not verify under the supplied public key over the supplied challenge nonce. **PNP-001-MUST-052** On success the relay runs `blind_evaluate` (RFC 9497 §3.3.2) on each `BlindedElement` under the **active epoch's** VOPRF secret and returns a `TokenIssueResponse`:

```
TokenIssueResponse = CBOR map {
  "epoch_id"     : bstr(4),         -- opaque 4-byte epoch identifier
  "activated_at" : uint,            -- Unix seconds the epoch started
  "expires_at"   : uint,            -- Unix seconds it fully expires (past grace)
  "ciphersuite"  : tstr("ristretto255-SHA512"),
  "budget"       : uint,            -- per-epoch budget
  "evaluated"    : [ bstr, ... ]    -- serialized EvaluationElements
}
```

The client unblinds each `EvaluationElement` via `OprfClient::finalize` to recover the per-token output, packages each as a `Token`, and stores the batch.

**Spend.** Each outer frame's `token` is the hex-encoded CBOR serialization of:

```
Token = CBOR map {
  "epoch_id"    : bstr(4),
  "nonce"       : bstr(32),   -- the 32-byte VOPRF input chosen at blind time
  "evaluation"  : bstr        -- the client-unblinded VOPRF output
}
```

On receiving an outer frame the relay MUST:

1. Parse the `token` field and identify its epoch by `epoch_id`. If the epoch id matches neither the active nor the prior-within-grace epoch, reject.
2. Recompute `OprfServer::evaluate(sk, nonce)` under the located epoch's VOPRF secret and compare against `token.evaluation` in constant time. If the comparison fails, reject. **PNP-001-MUST-049**
3. Check the per-epoch spent-set for `nonce`. If the nonce is already present, reject. Otherwise insert it and route the frame. **PNP-001-MUST-050**

All three rejection paths drop the frame silently (no error to the sender).

**Issuance accounting.** Independently of any per-identity budget, a relay MUST bound issuance per client network address and per request (§10.6, **PNP-001-MUST-078**); a signaling-only relay (§10.5) does not offer issuance at all. Relays MAY enforce a per-identity cumulative budget on BlindedElements evaluated per (identity, epoch). Such a budget is a belt-and-suspenders abuse control on top of the two real defenses — the Ed25519 signature gate (MUST-052) and the per-epoch spent-set (MUST-050) — and is NOT REQUIRED. **PNP-001-MAY-005** Identity creation is free (PNP-002 requires no registration), so a per-identity budget does not deter attackers; network-layer rate limiting (e.g., fail2ban on `POST /tokens/issue`) is the deployment-preferred abuse control. If a relay does enforce a cumulative budget, it MUST track the running total per (identity, epoch), reject overflow with HTTP 429 without advancing the counter, and reset on epoch rotation so that partial-batch rejections leave the cap intact.

> **Implementation note (non-normative).** The reference relay in this repo — `crates/parolnet-relay-server` — ships with the cumulative-budget rate limit **disabled** as of PNP-001 v0.8. The earlier v0.7 draft required the cap (then `MUST-063`), but operational experience showed it rejected legitimate clients — a browser tab across a handful of reloads would exhaust the 8192 budget while an attacker rotating identities never hit it. The `budget_per_epoch` parameter in the table below and the `budget` field in `TokenIssueResponse` above are still honoured by the protocol: they describe what a relay would enforce *if* it opted back in via MAY-005. Operators considering re-enabling the cap should treat it as a tunable response to observed abuse, not a default.

**Epoch rotation.** Each epoch lasts **3600 seconds**. At every epoch boundary the relay generates a fresh VOPRF secret for the new epoch and retains the previous epoch's secret for a **300-second grace window** so tokens that were issued just before the boundary still verify. Once the grace window elapses, the prior secret and its spent-set MUST be dropped. **PNP-001-MUST-051**

| Parameter | Value |
|-----------|-------|
| `epoch_secs` | 3600 |
| `grace_secs` | 300 |
| `budget_per_epoch` | 8192 |
| Ciphersuite | `Ristretto255-SHA512` (RFC 9497 §4.1) |

**Zeroization.** The relay's implementation MUST hold the VOPRF server secret behind a `Zeroize + ZeroizeOnDrop` wrapper so epoch rotation leaves no secret residue in freed heap memory (see `CLAUDE.md` §"Security Invariants").

**Rate-limit.** Each identity is entitled to at most one `TokenIssueResponse` per active epoch; repeat requests from the same `ed25519_pubkey_hex` within a single epoch return `429 Too Many Requests`.

**Client-side epoch hygiene.** A client MUST NOT spend a Privacy Pass token whose `epoch_id` matches neither the relay's currently-active epoch NOR the prior-within-grace epoch. **PNP-001-MUST-069** On observing an epoch rotation (via the next `TokenIssueResponse`'s `epoch_id` changing, or via the `expires_at` timestamp of a previously-issued batch elapsing), the client MUST purge all tokens whose `epoch_id` matches a retired epoch from its local pool BEFORE the next spend. Spending a retired-epoch token is indistinguishable from a double-spend at the relay (MUST-050 drops the frame silently), so this is the only way to prevent silent message loss across epoch boundaries.

### 10.3 Client-Relay WebSocket Liveness

A client maintains a persistent WebSocket (`/ws`) to its home relay for the lifetime of the app session. TCP keepalive (PNP-006) guards the transport layer, but does not detect application-layer silence — a NAT rebind, a backgrounded mobile tab, or a service-worker eviction can leave the socket in a `readyState === OPEN` state while no frames flow either direction. This section defines the application-layer heartbeat and silence timeouts.

**Ping / Pong frames.** The client sends a JSON frame:

```
PingFrame = {
  "type" : "ping",
  "ts"   : uint   -- client-local Unix milliseconds
}
```

The relay replies with:

```
PongFrame = {
  "type" : "pong",
  "ts"   : uint   -- verbatim echo of the client's ts
}
```

The `ts` echo lets the client measure round-trip time and unambiguously match pongs to pings.

**Cadence.**

1. Whenever its WebSocket is in `OPEN`, the client MUST send a `ping` every 20 seconds. **PNP-001-MUST-065** Missing a ping (for example because the SW was sleeping at the 20 s mark) is acceptable but SHOULD trigger an immediate catch-up ping when the client next executes.

2. The client MUST treat its WebSocket as *dead* and tear it down (`close()` + schedule a fresh reconnect) if it has not received ANY frame — pong, message, queued, registered, etc. — from the relay in the last 40 seconds. **PNP-001-MUST-066** The 40 s ceiling is 2× ping interval + 1× slack; any inbound frame resets the silence timer, not just pongs, because the relay's response to other traffic is equally strong evidence of liveness.

3. The relay SHOULD close client WebSockets that have sent no frame in the last 60 seconds. **PNP-001-SHOULD-014** This bounds the zombie-peer window in `local` presence.

**Presence reap.** On any path that terminates the WebSocket — client-initiated close, idle-timeout close (SHOULD-014), or abrupt TCP RST — the relay MUST call `remove_local(peer_id)` on its presence authority within 60 seconds of the last observed frame. **PNP-001-MUST-067** Without this, federation presence lookups (`/peers/lookup`, PNP-008) report dead peers as online and senders send into a black hole.

| Parameter | Value |
|-----------|-------|
| `ping_interval_secs` | 20 |
| `dead_threshold_secs` (client-side) | 40 |
| `idle_close_secs` (relay-side SHOULD) | 60 |
| `presence_reap_secs` (relay-side MUST) | 60 |

**Interaction with SHOULD-013 sealed-sender default.** The `ping` frame carries no `source_hint` equivalent — it is an outer-relay-frame concern, not an envelope concern, and the relay already knows the client's PeerId from the registered WebSocket session. No sealed-sender accommodation is needed.

### 10.4 Cross-References

| Construct | Where |
|-----------|-------|
| `Token` type, `TokenAuthority`, epoch rotation | `crates/parolnet-relay/src/tokens.rs` |
| `POST /tokens/issue` + frame router | `crates/parolnet-relay-server/src/main.rs` |
| Profile, admission checks, signaling / connection limits, presence watch | `crates/parolnet-relay-server/src/policy.rs` |
| Store-and-forward bounds (relay profile) | `crates/parolnet-relay-server/src/storage.rs` |
| Register challenge, relay names, register-answer verification (§10.7) | `crates/parolnet-relay-server/src/challenge.rs` |
| Register message, canonical relay name (§10.7) | `crates/parolnet-protocol/src/relay_auth.rs` |
| VOPRF crate | `voprf = "0.5"` (audited, RustCrypto-adjacent) |

### 10.5 Signaling-Only Relay Profile

A relay operates in exactly one of two profiles:

- **signaling-only** — the relay helps peers set up direct connections and carries nothing else. It is the default profile of the reference relay.
- **relay** — the full feature set of §10.1 – §10.2 (store-and-forward, Privacy Pass tokens, onion cells per PNP-004, gossip per PNP-005, TURN credentials, federation per PNP-008). An operator selects it explicitly (`SIGNALING_ONLY=0` in the reference relay).

**Profile announcement.** The relay MUST include `profile` in every `registered` frame, with the value `"signaling-only"` or `"relay"`, and MUST include the same `profile` field in its `GET /turn-credentials` response. **PNP-001-MUST-070** A client that receives no `profile` field MUST treat the relay as `"relay"` (pre-v0.11 relays). The reference relay MUST default to `"signaling-only"` when no profile is configured.

**What a signaling-only relay accepts.** On the client WebSocket a signaling-only relay MUST accept only the text frame types `register`, `ping`, `rtc_offer`, `rtc_answer`, `rtc_ice` and `watch`, MUST answer any other type with `{type:"error", code:"signaling_only"}` without acting on it, and MUST close the socket (close code 1003) on a binary frame. **PNP-001-MUST-071** Under PNP-014 §8.4 the list gains `device_revoke`, answered `revoked` or `error` with code `revoke_failed`, in both profiles (see PNP-014). It MUST NOT keep a store-and-forward buffer, MUST NOT serve `POST /tokens/issue`, `POST /telemetry`, `POST /endorse`, `POST /directory/push`, the federation link, `GET /peers/presence` or `GET /peers/lookup` (each is answered 404, whatever the request carries), and MUST NOT issue TURN credentials: `GET /turn-credentials` returns only STUN URIs with empty `username` / `credential`. `GET /directory` stays readable.

**Who learns that a peer is online.** A signaling-only relay tells nobody over HTTP which PeerIds are connected to it: it does not serve the presence and lookup endpoints of PNP-008 §10.5 – §10.6 (MUST-071 above), `GET /bootstrap` returns an empty list, and `GET /peers` is the operator's (an admin token). Whether a peer is online is learned only over a socket that has registered per §10.7: by the `presence` push between mutual watchers (MUST-076) and by the `peer_offline` answer to a signaling frame (MUST-073), both within the caps of MUST-074. Registration is free, so this does not hide presence from a determined party that knows a PeerId; it makes asking cost a registered, rate-limited socket where it used to cost one anonymous HTTP request.

**TURN credentials (relay profile).** A relay-profile relay MUST issue TURN credentials from `GET /turn-credentials` only to a request that authenticates with the `PNP-Ed25519` scheme of PNP-008 §10.8.1 (request kind `0x03`, the same label, timestamp and relay name rules) by a key whose SHA-256 is a PeerId registered on the relay at that moment; it MUST rate-limit the endpoint per client network address (10 requests per minute in the reference relay, HTTP 429 beyond); the credentials it issues MUST NOT be valid for more than 3600 seconds; and to a request that carries no `Authorization` header it MUST answer as a signaling-only relay does, STUN URIs with empty `username` / `credential`, so that a client that wants STUN alone (the reference clients, MUST-082) needs no signature. A header that does not authenticate is answered HTTP 401, an authenticated key that is not registered HTTP 403. **PNP-001-MUST-092** Without this the operator's TURN server is an open relay for anyone on the Internet.

**Signaling frames.** `rtc_offer` / `rtc_answer` / `rtc_ice` MUST be forwarded only from a registered socket to a peer that is registered and online at that moment, with `from` set to the sender's registered PeerId; they MUST NOT be queued for a peer that is offline. When the recipient is not online the relay MUST answer `{type:"error", code:"peer_offline", peer_id:<to>}`. **PNP-001-MUST-073** Under PNP-014 §8.2 the recipient of a frame with `to_device` is one device, the answer names it, and a frame without `to_device` goes to every registered device of the PeerId (see PNP-014). The `payload` of an `rtc_offer` or `rtc_answer` MUST NOT exceed 16384 bytes and that of an `rtc_ice` MUST NOT exceed 2048 bytes; a larger payload is refused with `code:"payload_too_large"`. **PNP-001-MUST-072** Per registered sender the relay MUST forward at most 60 signaling frames per minute and 240 per hour, and at most 64 frames per 10 minutes for one (sender, recipient) pair, refusing the excess with `code:"rate_limited"`. **PNP-001-MUST-074** Under PNP-014 §8.5 "sender" and "recipient" are accounts: an account's devices share its budgets, and a frame fanned out to several devices counts once (see PNP-014). With these caps a modified client can tunnel at most a few kilobytes per second to one cooperating online peer, which is the floor for any signaling service.

**Presence push.** A registered client MAY send `{type:"watch", peer_ids:[<hex PeerId>, …]}`. Each `watch` replaces the sender's previous set; the relay keeps at most 256 ids per sender and drops malformed ids and the sender's own id. The relay MUST report presence only between **mutual** watchers: it sends `{type:"presence", peer_id:X, online:true}` to W only if W watches X and X watches W — immediately after either `watch` makes the pair mutual while both are online, and when X registers later — and `{type:"presence", peer_id:X, online:false}` when X's socket closes. **PNP-001-MUST-076** Under PNP-014 §8.3 the push lists X's registered device ids, mutuality is taken at the account level, `online:false` means no device of X is registered, and a socket may watch its own PeerId to be pushed the presence of its account's other devices, which this section's "drops the sender's own id" no longer applies to (see PNP-014, MUST-105). A stranger who watches a PeerId therefore learns nothing from the push. The watch set is dropped when the socket closes. `watch` and `presence` are available in both profiles.

**Client behaviour (non-normative rationale, normative SHOULD).** Because a signaling-only relay forwards at most a few dozen signaling frames per minute per sender, clients SHOULD send connection SDP non-trickle (wait for ICE gathering to complete, bounded at a few seconds, and send the candidates inside the offer / answer), SHOULD stagger new connection attempts, and SHOULD back off on `rate_limited` instead of retrying at once. **PNP-001-SHOULD-016** With no relay message path, all content (chat, group fan-out, files, call signalling) rides the direct peer-to-peer data channel; messages for a contact who is offline queue on the sender until both are online. Direct connections reveal each side's network address to the contact (never to strangers, since connections are only attempted to contacts); clients SHOULD say so plainly and SHOULD let the user configure their own TURN server, which then relays only for that user.

**End of candidates (client).** The `payload` of an `rtc_ice` is a JSON `RTCIceCandidateInit` (`candidate`, `sdpMid`, `sdpMLineIndex`, `usernameFragment`); one whose `candidate` is the empty string is an end-of-candidates indication (RFC 8838 section 13; W3C webrtc-pc `addIceCandidate`) for the ICE generation that `usernameFragment` names, or the latest one when it is absent. A client MUST signal the end of its candidates after each gathering of a data connection (the first one, and that of every ICE restart, PNP-011 section 8.2): a description sent once gathering has finished carries `a=end-of-candidates` in its media sections (RFC 9429 sections 5.2.2 and 5.3.2), and a client whose description went out before gathering finished (the bound of PNP-001-SHOULD-016) sends one such `rtc_ice` once it has, even when it found no further candidate. **PNP-001-MUST-088** A client MUST apply an end-of-candidates indication it receives, in a description or an `rtc_ice`, to the connection it belongs to (RFC 9429 section 5.10), holding an `rtc_ice` that arrives before the description is applied as it holds a candidate, and MUST ignore, without giving the connection up, one that names an ICE generation the connection does not have. **PNP-001-MUST-089** An ICE agent that follows W3C webrtc-pc section 5.6.4 reports `failed` only once it has the peer's end of candidates, and a peer may never send one: a client keeps timers of its own for a connection that has no path.

**TURN is user-supplied (client).** A TURN server sits on the path of every packet it relays and learns both endpoints' addresses, so which one is used is the user's decision alone. A client MUST NOT gather relay candidates from, or send any traffic through, a TURN server announced by a relay whose profile is `signaling-only` (it takes only the `stun:` URIs of that relay's `/turn-credentials` answer and ignores every other URI and any `username` / `credential`), and MUST NOT have a TURN server built in. The only TURN server such a client uses is one the user configured with its own credential. That server is used in one of two ways, which the user chooses: as one more candidate next to the direct ones (for pairs with no direct path), or **relay-only**, where the client MUST gather and signal relay candidates from that server only (no host or server-reflexive candidate, and no related address that names one), MUST NOT send connectivity checks to, or answer them from, any address but through that server, and, when the server yields no relay candidate (unreachable, credential refused), MUST NOT fall back to a direct connection: the contact is reported as having no path, and the user is told why. **PNP-001-MUST-082** The reference native client applies the first sentence to relays of either profile. Relay-only hides the user's address from contacts; the TURN server's operator still sees it, which is why it must be the user's own.

**Presence without a push (client).** A `peer_offline` answer says only that the recipient was not registered at that moment. Unless the pair are mutual watchers within the 256-id limit, the relay never reports that this changed. A client whose only evidence that a contact is offline is a `peer_offline` answer (no `presence` push for that contact since) SHOULD treat it as provisional and offer again with exponential backoff and jitter, whether or not messages are queued for the contact (the reference client: after 15 seconds, doubling up to 5 minutes for a contact that has queued messages or that the user asked to connect to, and up to 15 minutes for any other), and SHOULD stop when a connection comes up or a `presence` push for the contact arrives; a push is authoritative in both directions, so a contact pushed offline is not probed. A user's explicit request to connect SHOULD offer at once and start the backoff over. All such probes together SHOULD stay well below the per-sender caps of MUST-074 (the reference client: a bucket of 12 probes refilled one per minute, at most 72 an hour, contacts the user waits for first) and SHOULD pause while the client backs off after `rate_limited`. **PNP-001-SHOULD-019**

**Logging.** A relay SHOULD NOT write PeerIds at its default log level, SHOULD NOT write access logs that pair client addresses with PeerIds, and SHOULD NOT accept PeerIds in request URLs; the reference relay, in both profiles, answers `GET /bootstrap` with an empty list and ignores its `exclude` parameter (through v0.14 a relay-profile relay listed up to 20 online PeerIds there to any caller). **PNP-001-SHOULD-017**

#### 10.5.1 Direct Data-Channel Binding

The data channel's SDP (offer and answer, with each side's DTLS certificate fingerprint) crosses the relay in plaintext. A relay that replaced both fingerprints with its own could terminate DTLS towards each peer and relay between them: it could not read end-to-end encrypted envelopes, but it would sit on the "direct" path, learn its timing and sizes, and drop envelopes the sender believes delivered. The binding below detects that.

**The binding message.** A CHANNEL_BINDING envelope (`msg_type = 0x14`) carries a CBOR map `{ "v": 1, "local": [fp, …], "remote": [fp, …] }`. Each `fp` is a text string `"<hash function> <fingerprint>"` taken from an `a=fingerprint:` line (RFC 8122), the hash function in lower case and the fingerprint in upper-case hex with colons; each list is sorted, has no duplicates and holds 1 to 8 entries. `local` lists the fingerprints of the sender's own local description for the connection the channel runs on; `remote` lists those of the remote description the sender applied. The envelope is an ordinary Double Ratchet envelope (§3), padded like any other.

**Sending.** Once the data channel of a direct connection is open and the sender holds a session with the peer, it MUST send exactly one CHANNEL_BINDING envelope on that channel. The QR scanner (PNP-003) sends its bootstrap-completing envelope (§5.3.1) first and its binding right after it; the presenter sends its binding once that envelope has materialized its session. **PNP-001-MUST-079**

**Verifying.** The receiver MUST compare the binding with its own view of the same connection: the peer's `local` list MUST equal the fingerprints of the remote description the receiver applied, and the peer's `remote` list MUST equal the fingerprints of the receiver's own local description. On any difference, or a binding that does not decode, the receiver MUST close the connection without sending further envelopes on it and MUST tell the user that the direct connection failed its end-to-end check. **PNP-001-MUST-080**

**Before verification.** Until the peer's binding has verified, a client MUST NOT send call signals (PNP-007 `CALL_SIGNAL`) on the channel and MUST NOT present the path to the user as a direct connection. A client that has not received a valid binding within 20 seconds of the channel opening MUST close the connection (it MAY retry with a new connection). **PNP-001-MUST-081** A client SHOULD hold every content envelope other than the bootstrap-completing envelope and its own binding until the peer's binding has verified, so that envelopes reported as sent did not go to an interposed relay. **PNP-001-SHOULD-018**

Call connections need no separate binding: their offer and answer travel as `CALL_SIGNAL` envelopes inside the session, so their fingerprints are end-to-end authenticated already. A user who also compares safety numbers (PNP-002 §10) knows the session itself is with the right person.

### 10.6 Resource Bounds

These bounds apply to every relay, whatever its profile. They close paths by which an anonymous client could make a relay hold unbounded memory or forward unmetered traffic.

**Connections and registration.** The relay MUST: cap the size of one WebSocket message (32768 bytes in the signaling-only profile, 131072 bytes in the relay profile; larger messages close the socket; the relay-profile cap holds a `message` frame with the largest envelope, 16384 bytes as 32768 hex characters in JSON, about 33 KB, and a signaling-only relay carries no envelope, MUST-071); limit new WebSockets per client network address (120 per minute) and concurrent WebSockets per address (128) and in total (5000 by default); close a socket that has not completed registration within 10 seconds; accept from an unregistered socket only `register` and `ping` (anything else is refused with `code:"not_registered"`, including onion cells and `message` / `gossip` frames in the relay profile); allow at most 4 `register` frames per socket and at most 64 PeerIds registered at once from one address (an address is shared by an office, a campus or a carrier-grade NAT; the per-account and per-socket budgets are the abuse control); and apply a per-socket frame budget to every frame, registered or not. **PNP-001-MUST-075** Behind a reverse proxy the client address is the one the proxy reports, accepted only from configured trusted proxies: a single-valued header the proxy sets (`X-Real-IP` in the reference deployment, carrying the edge's `CF-Connecting-IP`) or, failing that, the rightmost `X-Forwarded-For` entry that is not itself a trusted proxy; an entry the client put in the header itself is never taken, since a proxy that appends the connecting address leaves it on the left. For IPv6 the per-address limits are keyed on the client's /64. Under PNP-014 §8.5 "64 PeerIds registered at once from one address" counts distinct PeerIds, so one account's devices on one network count once, and a relay holds at most 8 registered devices per PeerId (see PNP-014).

**Store-and-forward (relay profile).** The per-recipient bounds of PNP-005 §5.4 (256 messages, 4 MB) are not sufficient on their own because the recipient PeerId is never checked to exist. The relay MUST refuse to buffer a frame larger than the per-recipient size cap, MUST cap the number of recipients with buffered messages (4096 in the reference relay) and MUST cap the total bytes buffered across all recipients (64 MB in the reference relay); a refused frame is answered with an `error` frame, not `queued`. **PNP-001-MUST-077** Under PNP-014 §8.5 the per-recipient bounds are per account: all queued frames for all devices of a PeerId share one budget (see PNP-014).

**Issuance and onion state (relay profile).** The relay MUST cap the BlindedElements accepted in one `POST /tokens/issue` request (1024) and MUST rate-limit issuance requests per client network address (10 per minute), answering the excess with HTTP 429; it MUST cap the onion circuits one socket may hold (64). **PNP-001-MUST-078**

**Outbound queue.** The relay MUST bound the frames it holds for one client socket that has not yet written them (256 frames in the reference relay). A frame offered to a full queue MUST be dropped rather than held (a `message`, `gossip` or `presence` frame has no delivery guarantee on this path; a `message` dropped here is not queued for store-and-forward either, the recipient being online), a socket that has had 32 frames dropped in a row without draining any MUST be closed (close code 1008), and close and `error` frames MUST NOT wait behind queued data. **PNP-001-MUST-093** A client that holds its socket open but does not read it (a suspended page, or a party that registers a second identity only to have others send to it) otherwise makes the relay buffer without bound.

| Parameter | Value |
|-----------|-------|
| `max_ws_message_bytes` (signaling-only / relay) | 32768 / 131072 |
| `max_sdp_payload_bytes` / `max_ice_payload_bytes` | 16384 / 2048 |
| signaling per sender | 60 / min, 240 / h |
| signaling per (sender, recipient) | 64 / 10 min |
| new sockets per address | 120 / min |
| concurrent sockets per address / total | 128 / 5000 |
| register deadline | 10 s |
| register frames per socket | 4 |
| registered PeerIds per address | 64 |
| watch ids per socket | 256 |
| buffered recipients / total bytes (relay profile) | 4096 / 64 MB |
| BlindedElements per issuance request / requests per address (relay profile) | 1024 / 10 per min |
| onion circuits per socket (relay profile) | 64 |
| register challenge lifetime | 60 s |

### 10.7 Registration

A client registers a PeerId on a relay socket by proving that it holds the Ed25519 key the PeerId is the hash of. Everything a relay does for a PeerId (forwarding signaling to it, reporting its presence, delivering its mailbox in the relay profile) goes to the socket that registered it, so a registration obtained in someone else's name is an impersonation towards everyone who signals to that PeerId.

Under PNP-014 §8.1 the unit of registration is a device: the frames carry a `device_id` and a certificate signed by the account key, the signature is the device key's over a message of its own, and a relay holds up to eight registered devices per PeerId. The exchange below, without `device_id`, remains valid and is what a client of this revision, and a device registering provisionally during linking (PNP-014 §6.2), sends (see PNP-014).

**The exchange.**

```
client → relay   {"type":"register","peer_id":<64 hex>}
relay  → client  {"type":"challenge","nonce":<64 hex>,"peer_id":<64 hex>}
client → relay   {"type":"register","peer_id":<64 hex>,"pubkey":<64 hex>,
                  "signature":<128 hex>,"nonce":<64 hex>,"relay":<relay name>
                  [,"relay_key":<64 hex>]}
relay  → client  {"type":"registered","peer_id":…,"profile":…}
            or   {"type":"error","code":"register_failed","message":…}
```

**The challenge.** The nonce MUST be 32 bytes from a cryptographically secure random source, issued by the relay on that socket in answer to a `register` without credentials. The relay MUST accept a `register` with credentials only if its `nonce` equals (compared in constant time) the nonce outstanding on **that socket**, issued no more than 60 seconds earlier and not yet answered; the relay MUST verify the signature over its own copy of the nonce, never the client's; and every `register` with credentials MUST spend the outstanding nonce, whether it is accepted or refused, so that one nonce is checked against at most one signature. **PNP-001-MUST-083** A relay MAY return the same nonce to a second credential-less `register` that arrives while one is outstanding; its lifetime is not extended. A refusal carries no new nonce: the client asks again, within the register-frame limit of §10.6.

**The register message.** The client MUST compute `signature` as its Ed25519 signature, with the identity key, over exactly these bytes:

```
register_message =
    label      (25 bytes)  ASCII "PNP-001-relay-register-v1"
 || nonce      (32 bytes)  the relay's challenge
 || pin        ( 1 byte )  0x01 if the client pins the relay's identity key, else 0x00
 || relay_key  (32 bytes)  that Ed25519 public key; 32 zero bytes when pin = 0x00
 || name_len   ( 2 bytes)  length of name in bytes, big-endian
 || name       (name_len)  the canonical relay name (below), ASCII
```

Every field but the last has a fixed length and the last is length-prefixed, so two different inputs never give the same bytes. A client MUST NOT answer a challenge whose nonce is not 32 bytes, and MUST NOT sign the nonce in any other form (least of all the nonce alone, as revisions before v0.15 did). **PNP-001-MUST-084** The label keeps the signature from being taken for any other statement made with the identity key (and any of those for a register answer).

**The relay name.** The name is `host ":" port`, at most 259 bytes:

- `host` is the host of the URL the client opened the socket to: a DNS name or IPv4 literal in lowercase ASCII (letters, digits, `.`, `-`, `_`; an internationalised name in its A-label form; a single trailing dot removed), or an IPv6 literal in square brackets, in lowercase hexadecimal without leading zeros, the first longest run of two or more zero groups written `::`, and no dotted-decimal part.
- `port` is always present, in decimal without leading zeros. When the URL names no port it is the default of the URL's scheme: 443 for `wss` (and `https`), 80 for `ws` (and `http`).

`wss://Parol.Social/ws` gives `parol.social:443`; `ws://127.0.0.1:9000/ws` gives `127.0.0.1:9000`; `wss://[2001:DB8::1]:8443/ws` gives `[2001:db8::1]:8443`. The client MUST derive the name from the URL it opens the socket to, so that it names the host and port the socket actually goes to, and from nothing the relay sends; it MUST send the name in the `relay` field, and it MUST NOT open the socket when the URL has no such name (user information in the URL, a host outside the alphabet above, a scheme other than the four named). **PNP-001-MUST-085** The reference web client takes host and port from the browser's URL parser, the one the WebSocket constructor itself uses; the native client refuses any URL that is not a plain `scheme://host[:port]` followed by a path in that alphabet, so that no URL can be read as one host by it and as another by the library that connects.

**What the relay checks.** A relay is configured with the names its clients dial it under (`RELAY_PUBLIC_NAMES` in the reference relay). On a `register` with credentials whose nonce passed MUST-083 the relay MUST verify, and MUST answer `{type:"error", code:"register_failed"}` without registering the socket when any of it fails, that: `peer_id` is the SHA-256 of `pubkey`; `relay` is a relay name in canonical form, byte for byte, and one of the relay's configured names; and `signature` verifies under `pubkey` over the register message built from the relay's own copy of the nonce and that configured name. **PNP-001-MUST-086** An answer the client made for another relay therefore fails at this one, whether it is presented as made (the name is not this relay's) or with the `relay` field rewritten (the signature covers the other name). A relay with no configured name MUST accept only loopback names (`localhost`, an address in `127.0.0.0/8`, `[::1]`; any port) and no other: a client that signed a loopback name was talking to its own machine, so the default serves development on one host and gives nothing to a relay elsewhere.

**Pinning the relay's identity key.** A client that already knows the Ed25519 identity key of the relay it means to reach (from a descriptor that passed PNP-008 §6.3, or out of band) MAY bind it: it sets `pin` to 0x01, puts the key in `relay_key` of the register message and sends the key as the `relay_key` field. **PNP-001-MAY-006** The client MUST NOT take that key from the socket it is registering on. A relay that receives a `relay_key` field MUST refuse the answer unless the field equals its own identity key, and MUST verify the signature over the register message with `pin` = 0x01 and its own key; when the field is absent it MUST verify with `pin` = 0x00 and 32 zero bytes. **PNP-001-MUST-087** Neither side can therefore add or remove the pin after the fact. Neither reference client pins today: on a signaling-only relay a client knows only the relay's URL.

**What this does and does not establish.** The binding is to the name the client dialed. A client that dials relay E gives E an answer that only E can use. It does not protect a client that reaches an impostor under the genuine relay's own name: over `wss` that takes a certificate for that name, and over plain `ws` only control of the network path, which is why a client outside development uses `wss`. Two processes configured with one name are one relay as far as registration goes; an operator who runs several behind one name intends exactly that.

[RFC 9497]: https://www.rfc-editor.org/rfc/rfc9497.html
[RFC 9578]: https://www.rfc-editor.org/rfc/rfc9578.html
