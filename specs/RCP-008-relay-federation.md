# RCP-008: Relay Federation & Network Resilience

**Version:** 0.14
**Status:** CANDIDATE
**Last-Updated:** 2026-12-07

## Changelog

- **v0.14 (2026-12-07):** Algorithm identifiers (RCP-002 §12) in every signed structure of this specification, signing inputs for the two authority formats that had none, and endorsements in bootstrap bundles. (1) New **RCP-008-MUST-113** (§3): every map of this specification that carries a signing key or a signature carries `alg`, the one-byte identifier of its algorithm (`0x01` = Ed25519, the only value), under that map's signature; a receiver refuses a value it does not know before any cryptographic operation, and the `alg` of a `FederationSync` or `FederationHeartbeat` has to be the `alg` of the peer's relay descriptor. `relay-descriptor` carries `alg` (the algorithm of `identity_key`, `next_pubkey` and `signature`; `x25519_key` has none, as RCP-002 §12 says of a key its protocol is particular to), `endorsement` carries `alg` (the authority key's), `FederationSync` and `FederationHeartbeat` carry `alg` (the sender's relay identity key's), `PublicKeyBundle` carries `alg` before `identity_key`. **RCP-008-MUST-001**, **RCP-008-MUST-007**, **RCP-008-MUST-107**, **RCP-008-MUST-110** and **RCP-008-MUST-111** are restated (same clause IDs) to refuse an unknown `alg` first. (2) **RCP-008-MUST-002** is restated (same clause ID): an endorsement's signature is over `endorsement_signing_input = "RCP-008-endorsement-v1" || det_cbor({ "alg", "authority_pubkey", "descriptor" })`, where `descriptor` is the descriptor's deterministic CBOR as before (the relay's signature included, no endorsement), so that the endorsement's own `alg` and key are under its signature; what an endorsement stands for (one descriptor, for its lifetime) is unchanged, and the digest of MUST-106 is unchanged. §3 names the pair `{ descriptor, endorsements }` `endorsed-descriptor`; §4.1.1's `response-descriptor` is that map, and so are the entries of the two authority formats below. (3) New §6.6 defines the authority's signed directory snapshot (`SignedDirectory`, which the reference implementation carried with a signature over an ad-hoc hash): a map with `alg` and `authority_pubkey`, its entries `endorsed-descriptor`s, signed over `"RCP-008-signed-directory-v1" || det_cbor(map without "signature")`; new **RCP-008-MUST-114**. (4) §8.3's `BootstrapBundle` (**RCP-008-MUST-042** and **RCP-008-MUST-043** restated, same clause IDs) is a map with `alg` and `authority_pubkey`, its `descriptors` entries `endorsed-descriptor`s, signed over `"RCP-008-bootstrap-bundle-v1" || det_cbor(map without "signature")`; new **RCP-008-MUST-115**: a receiver runs MUST-027 on every entry with that entry's endorsements and uses no entry that fails, which is what MUST-038 and MUST-049 required of a channel's data and which a bundle of bare descriptors could not satisfy. (5) §6.4 (MUST-030, clause text unchanged) says which bytes the equal-timestamp tie-break compares (`descriptor_cbor`) and that the retained descriptor keeps the endorsements held for it. Known-answer vectors regenerated (`federation_message_signing.json`, `bridge_announcement_signing.json`) and new (`directory_and_bundle_signing.json`). **Wire-incompatible** for every signed structure of this specification; nothing was deployed that relies on them.
- **v0.13 (2026-12-07):** No clause added. §10.8.1 (`RCP-008-MUST-100`, same clause ID) lists request kind `0x03`, `GET /turn-credentials` on a relay-profile relay, which RCP-001 §10.5 (v0.24, `RCP-001-MUST-092`) authenticates with this scheme; `target` is 32 zero bytes for it, as for presence. §10.8.2 says who it is answered to (a registered peer; RCP-001's rule). No change for presence and lookup.
- **v0.12 (2026-12-07):** The remaining signed structures get a defined signing input, endorsements travel with the descriptors a `FederationSync` returns, and unknown map keys are refused. (1) `RCP-008-MUST-001` is restated (same clause ID): a relay descriptor's signature is Ed25519 over `"RCP-008-relay-descriptor-v1" || det_cbor(descriptor map without "signature")`, the shape §4.1.2 gives the two federation messages. The clause already required the deterministic CBOR; the reference implementation signed a hand-made concatenation of the fields. §3 now gives the descriptor and the endorsement in CDDL; the bytes MUST-002 endorses and the digest of MUST-106 keep their definitions (the whole descriptor's deterministic CBOR, which now holds a signature over the new input). (2) A `response_descriptors` entry is no longer a bare descriptor: MUST-027 item 2 requires an endorsement check on every received descriptor and the message gave the receiver nothing to check. Each entry is now `{ "descriptor": bstr, "endorsements": [* endorsement] }`, the descriptor's deterministic CBOR (still what the digest is computed over) beside the endorsements its sender holds; new `RCP-008-MUST-108` (the entry) and `RCP-008-MUST-109` (the receiver runs MUST-027 on every entry with that entry's endorsements and drops, without rejecting the message, an entry that fails or whose bytes are not deterministic). `RCP-008-MUST-103` and `RCP-008-MUST-106` are restated for the entry's `descriptor` field (same clause IDs). (3) New §4.3.1 gives `BridgeAnnouncement` and `BridgeDescriptor` (§9.1) in CDDL, with their `PluggableTransport` and `PublicKeyBundle`, and their signing inputs, labels `RCP-008-bridge-descriptor-v1` and `RCP-008-bridge-announcement-v1`; both are signed by the bridge's identity key, whose hash is the descriptor's `peer_id`. New `RCP-008-MUST-110` (descriptor) and `RCP-008-MUST-111` (announcement). (4) New `RCP-008-MUST-112`: a map of this specification's CDDL that carries a key its definition does not give, or lacks one it gives, is rejected; the reference implementation skipped unknown keys. Known-answer vectors: `specs/vectors/RCP-008/federation_message_signing.json` (regenerated) and `specs/vectors/RCP-008/bridge_announcement_signing.json`. **Wire-incompatible** for descriptor signatures (so for endorsements and digests too), `response_descriptors` and bridge messages; nothing was deployed that relies on them.
- **v0.11 (2026-12-07):** The federation messages' digest, encoding and signatures are defined, and the signature covers `timestamp`. (1) §4.1.1 defines the descriptor digest that `requested_digests` and the IBLT carry, which no revision defined: `SHA-256("RCP-008-descriptor-digest-v1" || descriptor_cbor)` over the descriptor's deterministic CBOR (the bytes MUST-002 endorses), new `RCP-008-MUST-106`. (2) New §4.1.2 gives the signing input of both messages: a label, then the deterministic CBOR of the message's map without `signature`. `RCP-008-MUST-007` is restated on it (same clause ID) and new `RCP-008-MUST-107` does the same for `FederationHeartbeat`, whose signature no clause covered. The structs of §4.1 and §4.2 listed `signature` before `timestamp` while MUST-007 said the signature covers "all preceding fields", which left `timestamp`, the replay bound of MUST-008, unsigned by its letter; `timestamp` now comes first and the signature covers every field but itself. The reference implementation signed a domain-separated SHA-256 over a hand-made concatenation of the fields, not their CBOR. (3) `RCP-008-MUST-078` is restated (same clause ID): the frame is `len_be32 || type || cbor_bytes`, with the payload type code as one byte ahead of the CBOR (RCP-005 §5.7's type prefix) and `cbor_bytes` deterministic. It said the first byte of the CBOR doubled as the type discriminator, which a CBOR map's header cannot be; the reference implementation wrote ciborium's externally tagged enum (`{"Sync": {...}}`) with keys in field order. `RCP-008-MUST-080`'s check now reads that byte. Known-answer vectors: `specs/vectors/RCP-008/federation_message_signing.json`. **Wire-incompatible** for every federation frame and signature; nothing was deployed that relies on them.
- **v0.10 (2026-12-07):** `FederationSync.requested_digests` gets a wire encoding. §4.1 wrote it `Option<Vec<Digest>>` and defined neither `Digest` nor its CBOR form; the reference implementation wrote each digest as a CBOR array of 32 integers. New §4.1.1 "Encoding" gives the `FederationSync` and `FederationHeartbeat` maps in CDDL (RFC 8610) and adds `RCP-008-MUST-103` through `RCP-008-MUST-105`: every byte field of the two messages is a CBOR byte string of the stated length (103); `requested_digests` is null or an array of at most 500 distinct `bstr .size 32` (104); a receiver rejects the whole message when any of that is broken, answers none of its digests and closes the link (105). A known-answer vector is in §4.1.1 and `specs/vectors/RCP-008/federation_sync_requested_digests.json`. `sync_id`, `iblt`, `response_descriptors` and `signature` were already written as byte strings; what changes for them is that a receiver no longer accepts them as arrays of integers. **Wire-incompatible** for a `FederationSync` that carries `requested_digests`; nothing was deployed that relies on it.
- **v0.9 (2026-12-05):** No clause changes. The note on `RCP-008-MUST-002` (§3) now says which fields of the descriptor's CBOR data model are byte strings: `peer_id`, `identity_key`, `x25519_key` and `next_pubkey` are `bstr32` (null when there is no next key), `signature` `bstr64`, as an endorsement's `authority_pubkey` and a signed directory's are. Implementations before this revision (the reference relay and client) wrote `peer_id`, the two keys, `next_pubkey` and `authority_pubkey` as CBOR arrays of 32 integers, so the bytes they signed for MUST-001 and MUST-002 differ from v0.9's: their descriptors, endorsements and directories do not verify under v0.9, and the reverse. The socket address stays serde's standard form (`{"V4": [[a, b, c, d], port]}`). **Wire-incompatible** for descriptors, endorsements and signed directories; nothing was deployed that relies on them.
- **v0.8 (2026-11-21):** Presence and lookup are no longer public. §10.5 – §10.7 answered `GET /peers/presence` and `GET /peers/lookup` to anyone, which made every relay an oracle for "is this PeerId online right now". Added §10.8 "Who May Ask" with `RCP-008-MUST-099` through `RCP-008-MUST-102`: a signaling-only relay serves neither endpoint; a relay-profile relay answers only requests signed with Ed25519 for that relay (label, kind, time, target, the relay's name), `/peers/presence` only to federation peers its operator configured and `/peers/lookup` only to those and to peers registered on it. `RCP-008-MUST-063` and `RCP-008-MUST-069` are restated accordingly (same clause IDs). **Wire-incompatible** for callers of the two endpoints, which now send an `Authorization` header. Separately, §3 gains a note on `RCP-008-MUST-002` (clause text unchanged): the reference implementation now does what the clause says. An endorsement is an authority's signature over the deterministic CBOR encoding of the descriptor it endorses, the relay's signature included, where it used to be a signature over `SHA-256(peer_id || endorsed_at || expires_at)`; the `AuthorityEndorsement` structure loses its `relay_peer_id`, `endorsed_at` and `expires_at` fields. **Wire-incompatible** for endorsements: those made before do not verify.
- **v0.7 (2026-04-18):** Locked the §9.2 Pluggable Transport contract so bridge relays can ship obfuscated wire protocols without each implementation re-inventing the trait boundary. Added `RCP-008-MUST-091` through `RCP-008-MUST-098` covering: bidirectional reliable stream invariant (091), session-to-transport affinity (092), transport registry identifiers (093), domain-fronting SNI/Host split (094), obfuscation randomness + length distribution (095/096), mandatory `direct_tls` baseline (097), and per-session uniform transport selection (098). The registry codifies `domain_front`, `obfs`, `direct_tls` as the v1 identifiers; new transports extend the registry in later spec versions.
- **v0.6 (2026-04-17):** Tightened §9 Bridge Relays with explicit probe-resistance and audit-log normatives. Added §9.1.1 "Cover-Page Probe Resistance" with `RCP-008-MUST-085` through `RCP-008-MUST-088` (HTTP 200 + text/html cover body, forbidden tokens, 250 ms latency budget, no probe-source state). Added §9.1.2 "Disclosure Rate Limiting & Audit Log" with `RCP-008-MUST-089` (ephemeral in-memory disclosure counter, no cross-restart persistence) and `RCP-008-MUST-090` (scheduled ≤3600 s IP-log scrubber enforcing the 24 h purge). Clarifies MUST-052/053/054 into implementable requirements. No wire-format changes.
- **v0.5 (2026-04-17):** Locked the federation-link on-wire shape. Added §5.5 "On-Wire Framing" with `RCP-008-MUST-077` through `RCP-008-MUST-082` (WSS on `/federation/v1`, length-prefixed CBOR frames, 2 MiB cap, unknown-type = close, initial FederationSync ordering, mid-SYNC heartbeat policy). Added §5.6 "Link Deduplication & Close" with `RCP-008-MUST-083` and `RCP-008-MUST-084` (one link per peer, close semantics). No new payload types — these clauses lock what implementations must send on an already-allocated 0x06/0x07 frame.
- **v0.4 (2026-04-17):** Tightened §8 Bootstrap Channels with six supplemental MUST clauses (`RCP-008-MUST-071` through `RCP-008-MUST-076`) covering BootstrapBundle version gating, 7-day freshness bound, DHT BEP-44 salt constant, per-channel 10-second attempt timeout, seed-list load-without-network invariant, and HTTPS content-type rejection. Addresses stale-bundle replay, cross-network DHT collisions, and content-sniffing attacks. No wire-format changes — existing clients that already validate signatures remain interoperable once they apply the new bounds.
- **v0.3 (2026-04-17):** Added §Presence (`GET /peers/presence`), §Peer Lookup (`GET /peers/lookup?id=`), and §Federation Presence Fetch describing the 5-min poll and 1-hr TTL federation cache that underpins H12 Phase 2 cross-relay routing (client-side Option α). Added 8 new MUST clauses `RCP-008-MUST-063` through `RCP-008-MUST-070`. No breaking changes to the v0.2 federation state machine.
- **v0.2 (2026-04-17):** Full rewrite from phased implementation plan to RFC-2119 normative specification. Split implementation roadmap to `/FEDERATION-IMPLEMENTATION.md`. Defined wire formats for `FederationSync` (0x06), `FederationHeartbeat` (0x07), `BridgeAnnouncement` (0x08) gossip payload types. Defined federation peer state machine, IBLT sync parameters, descriptor endorsement chain, reputation score rules, bootstrap channel fallback, bridge descriptor format. Added numbered `RCP-008-(MUST|SHOULD|MAY)-NNN` clause IDs.
- **v0.1:** Initial phased implementation plan (now at `/FEDERATION-IMPLEMENTATION.md`).

---

## 1. Purpose & Scope

This specification defines how RTCI Chat relays discover each other across administrative boundaries, maintain consistent views of the relay directory under partitions, score peer behavior, operate bridge relays outside the public directory, and bootstrap into the network through multiple independent channels. The goal is **survivability under regional censorship and single-host takedowns**.

Non-goals:
- Onion circuit construction (see RCP-004).
- User-to-user gossip message dissemination (see RCP-005).
- LAN discovery or QR/passphrase pairing (see RCP-003).

Throughout this document the key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, **MAY**, **REQUIRED**, and **OPTIONAL** are to be interpreted as described in RFC 2119.

---

## 2. Terminology

- **Authority** — A long-lived Ed25519 keypair whose public component ships compiled into RTCI Chat releases. Authorities endorse relay descriptors. Analogous to Tor directory authorities.
- **Relay Descriptor** — Signed record containing a relay's `PeerId`, transport endpoints, public keys, capabilities, and timestamp. Defined in RCP-005 §4.
- **Endorsed Descriptor** — A relay descriptor carrying one or more authority signatures covering the descriptor bytes.
- **Federation Peer** — A relay that has established a persistent federation link to another relay per §5.
- **Federation Link** — A TLS-camouflaged (RCP-006 §2) long-lived connection between two federation peers used exclusively for directory synchronization and heartbeat.
- **Bridge Relay** — A relay whose descriptor is deliberately excluded from public gossip; discoverable only through out-of-band channels (§9).
- **Reputation Score** — Floating-point value in `[0.0, 1.0]` maintained locally for each known relay (§7).
- **Bootstrap Channel** — A mechanism by which a node obtains an initial set of relay descriptors without any prior network state (§8).

---

## 3. Cryptographic Primitives

All primitives are those specified in RCP-001 §2. In particular:

**RCP-008-MUST-001**: A relay descriptor's `signature` MUST be the signature, by the key in the descriptor's `identity_key` under the algorithm its `alg` names (RCP-002 §12; `0x01` = Ed25519, the only value this version defines), over `descriptor_signing_input`: the ASCII label `RCP-008-relay-descriptor-v1`, then the deterministic CBOR (as the note on MUST-002 gives it) of the descriptor's map with its `"signature"` entry removed. A receiver MUST refuse a descriptor whose `alg` it does not know before it verifies anything, and MUST rebuild the input from the fields it decoded, not from the bytes it received.

```
descriptor_signing_input = "RCP-008-relay-descriptor-v1" || det_cbor(descriptor map without "signature")   (label: 27 ASCII bytes)
```

> **Note on MUST-001 (v0.12, v0.14).** The clause asked for the deterministic CBOR of the descriptor body from the start; the reference implementation signed a hand-made concatenation of the fields instead (the PeerId, the keys, a family byte, the address, the counters, a presence byte for `next_pubkey`). The label is a domain-separation tag, as the labels of §4.1.2 are: the relay identity key also signs `FederationSync` and `FederationHeartbeat` messages (MUST-007, MUST-107) and presence entries (MUST-064). The bytes MUST-002 endorses and the digest of MUST-106 keep their definitions; they are the whole descriptor's deterministic CBOR, `signature` included, so they change with it. `alg` (v0.14) is the algorithm of `identity_key`, of `next_pubkey` when there is one (it is the relay's next identity key) and of `signature`; it is in the map, so it is under the relay's signature and under every endorsement. `x25519_key` carries no identifier: it is the onion key of RCP-004's circuit construction, which is particular to X25519 as X3DH is to Ed25519 (RCP-002 §12); a circuit protocol with another key agreement is a later revision of RCP-004.

**RCP-008-MUST-002**: An authority endorsement's `signature` MUST be the signature, by the key in its `authority_pubkey` under the algorithm its `alg` names, over `endorsement_signing_input`: the ASCII label `RCP-008-endorsement-v1`, then the deterministic CBOR of the map `{ "alg": alg, "authority_pubkey": authority_pubkey, "descriptor": descriptor_cbor }`, where `descriptor_cbor` is the deterministic CBOR encoding of the descriptor *including* the relay's own signature and *excluding* every endorsement. A verifier MUST refuse an endorsement whose `alg` it does not know before it verifies anything, and MUST build `descriptor_cbor` from the descriptor it decoded.

```
endorsement_signing_input = "RCP-008-endorsement-v1" || det_cbor({ "alg": alg, "authority_pubkey": authority_pubkey, "descriptor": descriptor_cbor })   (label: 22 ASCII bytes)
```

> **Note on MUST-002 (v0.8, v0.9, v0.14).** An endorsement is the map `{ alg: uint, authority_pubkey: bstr32, signature: bstr64 }`. In the descriptor's data model `peer_id`, `identity_key` and `x25519_key` are `bstr32`, `next_pubkey` is `bstr32` or null, `signature` is `bstr64`, `alg`, the counters and the bandwidth class are unsigned integers, and `addr` is the socket address as `{"V4": [[a, b, c, d], port]}` (or `"V6"` with sixteen octets). `descriptor_cbor` is the descriptor's CBOR data model in the deterministic encoding of RFC 8949 §4.2.1: map entries sorted by the bytewise order of their encoded keys, definite lengths, integers and lengths in their shortest form. It contains the relay's own `signature` field and nothing of any endorsement, so adding or removing other authorities' endorsements does not disturb one. Until v0.13 the authority signed `descriptor_cbor` itself; it now signs a map that holds those bytes beside its own `alg` and key, so that the endorsement's identifier is under its signature (MUST-113) and an endorsement cannot be presented as another authority's or another algorithm's. Three things follow, as before. (1) An endorsement stands for one descriptor: change the address, a key, the timestamp or the relay's signature and it no longer verifies, even when the relay itself signed the change. A relay that publishes a new descriptor needs new endorsements. (2) An endorsement carries no lifetime of its own, because a field outside the signed bytes could be rewritten by whoever passes it on; it is valid for as long as its descriptor is, which §6.3 bounds at seven days from the descriptor's `timestamp`. (3) Holding a relay's identity key is no longer enough to move an endorsed relay to another address or to give it other onion keys.

In CDDL (RFC 8610; as in §4.1.1, the order of the keys below is not their order on the wire):

```cddl
relay-descriptor = {
  "peer_id":            bstr .size 32,        ; SHA-256(identity_key)
  "alg":                uint,                 ; RCP-002 §12: 0x01 = Ed25519 (MUST-113)
  "identity_key":       bstr .size 32,        ; a key of algorithm alg
  "x25519_key":         bstr .size 32,
  "addr":               { "V4": [[4*4 uint], uint] } / { "V6": [[16*16 uint], uint] },
  "bandwidth_class":    uint,
  "uptime_secs":        uint,
  "timestamp":          uint,
  "signature":          bstr .size 64,        ; MUST-001, under alg
  "bandwidth_estimate": uint,
  "next_pubkey":        bstr .size 32 / null, ; a key of algorithm alg
}

endorsement = {
  "alg":              uint,                   ; the authority key's algorithm (MUST-113)
  "authority_pubkey": bstr .size 32,
  "signature":        bstr .size 64,          ; MUST-002, over endorsement_signing_input
}

endorsed-descriptor = {
  "descriptor":   bstr,                       ; descriptor_cbor: det_cbor(relay-descriptor), no endorsement
  "endorsements": [* endorsement],            ; those the sender holds for this descriptor
}
```

`endorsed-descriptor` is how a descriptor travels with its endorsements wherever this specification carries both: a `response_descriptors` entry of a `FederationSync` (§4.1.1, where it is named `response-descriptor`), an entry of an authority's signed directory (§6.6) and of a bootstrap bundle (§8.3). The descriptor is a byte string, not a nested map, so that the bytes the receiver hashes (MUST-106) and checks the endorsements over (MUST-002) are the bytes it received, and the receiver refuses an entry whose bytes are not the deterministic CBOR of the descriptor they decode to (MUST-109).

**RCP-008-MUST-113**: Every map this specification defines that carries a signing key or a signature (`relay-descriptor`, `endorsement`, `FederationSync`, `FederationHeartbeat`, `PublicKeyBundle`, `signed-directory`, `bootstrap-bundle`) MUST carry `alg`, the one-byte identifier of that key's algorithm from the registry of RCP-002 §12 (`0x01` = Ed25519; no other value is defined by this version), as a field under that map's signature (`endorsement`'s under `endorsement_signing_input`). A receiver MUST reject, before any cryptographic operation on it, a map whose `alg` it does not know, and MUST verify the signature under the algorithm the `alg` as received names; it MUST NOT negotiate an algorithm. The `alg` of a `FederationSync` or `FederationHeartbeat` MUST equal the `alg` of the relay descriptor whose key verifies it; a message whose `alg` differs is rejected as MUST-105 rejects a malformed message. A `BridgeAnnouncement`'s signature is under the `alg` of the `PublicKeyBundle` it carries (§4.3.1).

A later version that adds an algorithm defines its value, lengths and the maps that may carry it, as RCP-002 §12 says; a verifier of this version refuses that value, and nothing it accepts can have been made under an algorithm it does not know, because the identifier is under the signature it checks.

**RCP-008-MUST-003**: Federation peer identity MUST be authenticated using the peer's relay descriptor public key via the RCP-002 handshake, layered inside the RCP-006 TLS camouflage.

**RCP-008-SHOULD-001**: Authorities SHOULD store their private keys in an HSM or equivalent offline-signing configuration and SHOULD rotate endorsement keys at most annually.

---

## 4. Gossip Payload Types

Extending the message-type allocation registry in RCP-001 §3.4:

| Code | Name | Direction | Payload Summary |
|------|------|-----------|-----------------|
| 0x06 | `FederationSync` | relay ↔ relay | IBLT-encoded set of known descriptor IDs + delta request |
| 0x07 | `FederationHeartbeat` | relay ↔ relay | Liveness probe with monotonic counter |
| 0x08 | `BridgeAnnouncement` | bridge → recipient | Out-of-band bridge descriptor delivery (never gossiped) |

**RCP-008-MUST-004**: Type codes 0x06–0x08 MUST NOT be emitted over the public gossip mesh defined in RCP-005; they are confined to federation links established per §5 (0x06, 0x07) or out-of-band channels per §9 (0x08).

**RCP-008-MUST-005**: A relay receiving 0x06 or 0x07 on a non-federation transport MUST drop the message and MUST NOT penalize the sender (permitting legitimate NAT rebinding).

### 4.1 FederationSync (0x06)

```
struct FederationSync {
    sync_id: [u8; 16],                       // request correlation ID
    since_timestamp: u64,                    // only descriptors with ts >= this
    iblt: Iblt,                              // set of descriptor digests held locally
    scope: SyncScope,                        // DescriptorsOnly | DescriptorsAndGossipIds
    requested_digests: Option<Vec<Digest>>,  // explicit fetch list after IBLT decode (§4.1.1)
    response_descriptors: Option<Vec<ResponseDescriptor>>,  // each a descriptor and its endorsements (§4.1.1)
    timestamp: u64,
    alg: u8,                                 // the sender's relay identity key's algorithm (RCP-002 §12, MUST-113)
    signature: [u8; 64],                     // by the sender's relay key, under alg, over every other field (§4.1.2)
}
```

**RCP-008-MUST-006**: `sync_id` MUST be a cryptographically random 128-bit value; receivers MUST reject duplicate `sync_id` seen within the last 5 minutes.

**RCP-008-MUST-007**: `signature` MUST be the signature, by the sender's relay identity key under the algorithm `alg` names (MUST-113), over `sync_signing_input` (§4.1.2), which covers every field of the `FederationSync` except `signature` itself, `timestamp` and `alg` included. A receiver MUST refuse a message whose `alg` it does not know, or that is not the `alg` of the federation peer's relay descriptor, before it verifies anything, and MUST verify the signature against the federation peer's relay descriptor public key before processing.

**RCP-008-MUST-008**: `timestamp` MUST be within ±300 seconds of the receiver's clock; messages outside this window MUST be rejected as replayed.

**RCP-008-MUST-009**: When `requested_digests` is present, the receiver MUST either populate `response_descriptors` with matching descriptors (for known entries) or omit unknown entries; it MUST NOT fabricate descriptors.

#### 4.1.1 Encoding

The structs of §4.1 and §4.2 are written as CBOR maps keyed by their field names as text strings, in the deterministic encoding MUST-078 requires. In CDDL (RFC 8610; the order of the keys below is not their order on the wire, which the deterministic encoding sorts):

```cddl
FederationSync = {
  "sync_id":              bstr .size 16,
  "since_timestamp":      uint,
  "iblt":                 bstr,
  "scope":                "DescriptorsOnly" / "DescriptorsAndGossipIds",
  "requested_digests":    [* descriptor-digest] / null,  ; at most 500, no two equal
  "response_descriptors": [* response-descriptor] / null,  ; MUST-108
  "timestamp":            uint,
  "alg":                  uint,          ; the sender's relay identity key's algorithm (MUST-113)
  "signature":            bstr .size 64,
}

descriptor-digest = bstr .size 32

response-descriptor = endorsed-descriptor   ; §3: det_cbor(relay-descriptor) beside the endorsements the sender holds

FederationHeartbeat = {
  "counter":   uint,
  "load_hint": { "circuits": uint, "bandwidth_bps": uint },
  "flags":     uint,
  "timestamp": uint,
  "alg":       uint,                     ; the sender's relay identity key's algorithm (MUST-113)
  "signature": bstr .size 64,
}
```

A `Digest` (`descriptor-digest`) is the digest of one relay descriptor, an entry of the set the IBLT summarizes:

```
descriptor_digest = SHA-256( "RCP-008-descriptor-digest-v1" || descriptor_cbor )     (label: 28 ASCII bytes)
```

`descriptor_cbor` is the descriptor's deterministic CBOR as the note on MUST-002 (§3) gives it: the relay's own `signature` included, no endorsement. It is the byte string an authority endorses (MUST-002), the tie-break of MUST-030 compares and the `descriptor` field of a `response_descriptors` entry carries, so a receiver pairs an entry with the digest it requested by hashing that field. The label keeps descriptor digests apart from the other SHA-256 values a relay keeps in 32-byte tables (PeerIds, gossip message ids), as RCP-014 §3.1 does for device ids.

**RCP-008-MUST-106**: A descriptor digest, in `requested_digests`, as an IBLT key (MUST-023) and wherever else this specification names one, MUST be `descriptor_digest` above. A receiver MUST compute the digest of a `response_descriptors` entry over the bytes of the entry's `descriptor` field as received.

**RCP-008-MUST-103**: Every byte field of a `FederationSync` (`sync_id`, `iblt`, each entry of `requested_digests`, the `descriptor` of each entry of `response_descriptors` and each of its endorsements' `authority_pubkey` and `signature`, `signature`) and of a `FederationHeartbeat` (`signature`) MUST be a CBOR byte string (major type 2), never an array of integers, of the length the CDDL above gives where it gives one. A receiver MUST reject a message in which one is of another type or another length.

**RCP-008-MUST-104**: `requested_digests` MUST be either null (no fetch request) or a definite-length CBOR array of at most 500 entries, each a `descriptor-digest` (a byte string of exactly 32 bytes), no two of them equal. An empty array is valid; it is what MUST-024's upgraded-tier `FederationSync` carries. 500 is tier L's intended |Δ| (§6.2) and the number of descriptors MUST-079's frame cap is sized for: a relay that needs more sends further `FederationSync` messages.

**RCP-008-MUST-105**: A receiver MUST reject the whole `FederationSync` when its `requested_digests` breaks MUST-103 or MUST-104: an entry that is not a byte string or not 32 bytes long, more than 500 entries, or the same digest twice. It MUST NOT answer any digest of a rejected message (no partial answer and no truncation to the first 500) and MUST close the federation link. A message that breaks MUST-103 in another field is rejected the same way.

**RCP-008-MUST-108**: Each entry of `response_descriptors` MUST be a `response-descriptor` map: `descriptor`, the descriptor's deterministic CBOR (§3) as a byte string, and `endorsements`, the authority endorsements (MUST-002) the sender holds for that descriptor. A sender MUST NOT return a descriptor for which it holds no endorsement that passes MUST-027 item 2.

**RCP-008-MUST-109**: A receiver MUST run the checks of MUST-027 on every `response_descriptors` entry before it stores, forwards or uses the entry's descriptor: it decodes `descriptor`, checks the relay's signature (item 1, MUST-001), checks the entry's `endorsements` against that descriptor (item 2: an entry without an endorsement, or with none that verifies under a trusted authority key, fails) and checks the descriptor's age (item 3). It MUST also refuse an entry whose `descriptor` bytes are not the deterministic CBOR of the descriptor they decode to. A refused entry is dropped (MUST-028) and counted (MUST-029); it does not reject the other entries or the message.

The endorsements ride beside the descriptor, not inside it, because the digest (MUST-106) and the endorsements' own signed bytes (MUST-002) are over the descriptor without them, so that adding an authority's endorsement changes neither. A receiver that took the descriptor alone would have nothing to check item 2 against. The determinism check keeps one digest per descriptor: the receiver verifies the relay's signature and the endorsements over the encoding it rebuilds (MUST-001, MUST-002), and an entry in any other encoding would hash to a digest no peer requested while verifying all the same.

**RCP-008-MUST-112**: A receiver MUST reject a map defined in this specification's CDDL (§3, §4.1.1, §4.3.1) that carries a key its definition does not give or lacks a key its definition gives; it MUST NOT skip a key it does not know. A `FederationSync` or `FederationHeartbeat` holding such a map outside a `descriptor` byte string is rejected as MUST-105 rejects one; a relay descriptor with such a map, the `descriptor` of a `response_descriptors` entry included, is refused as MUST-109 refuses an entry (MUST-028, MUST-029); a `BridgeAnnouncement` with one is rejected.

Federation maps do not have the forward compatibility of the RCP-005 gossip mesh, as their frame types do not (MUST-080): a receiver rebuilds every signing input from the fields it decoded (§4.1.2, MUST-001), so a key it skipped would ride along outside every signature, and a descriptor carrying one would hash (MUST-106) to another digest while verifying as the same. Extensions take a new protocol version (MUST-062) or a capability bit (SHOULD-011).

Known-answer vector (`specs/vectors/RCP-008/federation_sync_requested_digests.json`). With the two digests `01` × 32 and `02` × 32, the `requested_digests` entry of the map (the key, then the value) is these 87 bytes:

```
71 72 65 71 75 65 73 74 65 64 5f 64 69 67 65 73 74 73  ; text(17) "requested_digests"
82                                                ; array(2)
   58 20 0101010101010101010101010101010101010101010101010101010101010101
   58 20 0202020202020202020202020202020202020202020202020202020202020202
```

An absent fetch list is the key followed by `f6` (null), an empty one the key followed by `80`. The encoding before v0.10 wrote each digest as `98 20` followed by 32 integers, an array this vector does not accept.

#### 4.1.2 Signing Input

Both federation messages are signed by the sender's relay identity key over a signing input made of an ASCII label and the deterministic CBOR (MUST-078) of the message's map of §4.1.1 with its `"signature"` entry removed:

```
sync_signing_input      = "RCP-008-federation-sync-v1"      || det_cbor(FederationSync map without "signature")       (label: 26 ASCII bytes)
heartbeat_signing_input = "RCP-008-federation-heartbeat-v1" || det_cbor(FederationHeartbeat map without "signature")  (label: 31 ASCII bytes)
```

The map without `signature` holds the other eight entries of a `FederationSync` and the other five of a `FederationHeartbeat`, `timestamp` and `alg` among them, so the signature covers every field but itself. Ed25519 signs these bytes directly, with no hash in between. A receiver rebuilds the input from the fields it decoded, not from the bytes it received. The label is a domain-separation tag, as the labels of RCP-001 §10.7's register message and RCP-002 §8.3's identity rotation are: the relay identity key also signs descriptors (MUST-001) and presence entries (MUST-064), and the labels keep the two messages' inputs apart from those and from each other.

Known-answer vector (`specs/vectors/RCP-008/federation_message_signing.json`): a `FederationSync` and a `FederationHeartbeat` with their signing inputs, signatures, deterministic CBOR and frames (MUST-078); a descriptor with its signing input and signature (MUST-001), its deterministic CBOR and digest (MUST-106) and an authority's endorsement of it (MUST-002); the `FederationSync` returns that descriptor and endorsement as one `response-descriptor` (MUST-108).

### 4.2 FederationHeartbeat (0x07)

```
struct FederationHeartbeat {
    counter: u64,                  // monotonically increasing per sender
    load_hint: LoadHint,           // { circuits: u32, bandwidth_bps: u64 }
    flags: HeartbeatFlags,         // BRIDGE_CAPABLE, ACCEPTING_CIRCUITS, READ_ONLY
    timestamp: u64,
    alg: u8,                       // the sender's relay identity key's algorithm (RCP-002 §12, MUST-113)
    signature: [u8; 64],           // by the sender's relay key, under alg, over every other field (§4.1.2)
}
```

**RCP-008-MUST-107**: `signature` MUST be the signature, by the sender's relay identity key under the algorithm `alg` names (MUST-113), over `heartbeat_signing_input` (§4.1.2), which covers every field of the `FederationHeartbeat` except `signature` itself, `timestamp` and `alg` included. A receiver MUST refuse a heartbeat whose `alg` it does not know, or that is not the `alg` of the federation peer's relay descriptor, before it verifies anything, and MUST verify the signature against the federation peer's relay descriptor public key before acting on the heartbeat (MUST-010, MUST-011).

**RCP-008-MUST-010**: `counter` MUST strictly increase within a single federation link; a receiver MUST drop heartbeats with non-increasing `counter` and MUST treat repeated violations as a peer protocol fault per §7.

**RCP-008-MUST-011**: A federation peer MUST emit a heartbeat at least every 60 seconds. A receiver MUST consider the peer unreachable after 180 seconds of silence.

**RCP-008-SHOULD-002**: `load_hint` fields SHOULD reflect current operating state averaged over the last 60 seconds. Senders SHOULD NOT report values designed to attract or repel traffic.

### 4.3 BridgeAnnouncement (0x08)

```
struct BridgeAnnouncement {
    bridge_descriptor: BridgeDescriptor,   // see §9
    issued_at: u64,
    expires_at: u64,                       // MUST NOT exceed issued_at + 7 * 86400
    distribution_token: [u8; 32],          // uniquely identifies this disclosure
    signature: [u8; 64],                   // Ed25519 by the bridge's identity key over every other field (§4.3.1)
}
```

**RCP-008-MUST-012**: `BridgeAnnouncement` messages MUST NOT be forwarded beyond the immediate recipient and MUST NOT be inserted into any gossip mesh or public directory.

**RCP-008-MUST-013**: Recipients MUST reject `BridgeAnnouncement` where `now > expires_at` or where `expires_at - issued_at > 7 * 86400`.

**RCP-008-MUST-014**: Implementations MUST NOT log, export, or sync `distribution_token` values across nodes; tokens are private to the recipient.

#### 4.3.1 Encoding and Signing Input

A `BridgeAnnouncement` and the `BridgeDescriptor` of §9.1 are CBOR maps keyed by their field names as text strings, in the deterministic encoding of MUST-078 (RFC 8949 §4.2.1). In CDDL (the order of the keys below is not their order on the wire):

```cddl
BridgeAnnouncement = {
  "bridge_descriptor":  BridgeDescriptor,
  "issued_at":          uint,
  "expires_at":         uint,            ; MUST-013
  "distribution_token": bstr .size 32,
  "signature":          bstr .size 64,   ; MUST-111
}

BridgeDescriptor = {
  "peer_id":      bstr .size 32,         ; SHA-256(public_keys.identity_key)
  "transports":   [+ PluggableTransport],
  "public_keys":  PublicKeyBundle,
  "capabilities": uint,                  ; u32
  "issued_at":    uint,
  "signature":    bstr .size 64,         ; MUST-110
}

PublicKeyBundle = {
  "alg":          uint,                  ; the identity key's algorithm (RCP-002 §12, MUST-113)
  "identity_key": bstr .size 32,         ; a key of algorithm alg (RCP-002 identity key)
  "x25519_key":   bstr .size 32,
}

PluggableTransport = {
  "id":   tstr,                          ; a §9.2.1 registry identifier, [a-z0-9_-]{1,32} (MUST-093)
  "args": { * tstr => tstr },            ; transport parameters (endpoint, front domain, ...)
}
```

`args` is the one open map of this specification: its keys are the parameters of the transport `id` names (for example the address to dial, or for `domain_front` the front domain and the inner `Host`), not fields of the descriptor, and MUST-112 does not apply to them. Every byte field above is a CBOR byte string of the length given, as MUST-103 requires of the federation messages.

Both structures are signed by the bridge's identity key, `bridge_descriptor.public_keys.identity_key`, under the algorithm `public_keys.alg` names (MUST-113), over a label and the deterministic CBOR of the map without its `"signature"` entry:

```
bridge_descriptor_signing_input   = "RCP-008-bridge-descriptor-v1"   || det_cbor(BridgeDescriptor map without "signature")    (label: 28 ASCII bytes)
bridge_announcement_signing_input = "RCP-008-bridge-announcement-v1" || det_cbor(BridgeAnnouncement map without "signature")  (label: 30 ASCII bytes)
```

The announcement's input holds the whole `bridge_descriptor` map, the descriptor's own `signature` included. Bridge descriptors are not authority-endorsed (§9.1): the key a recipient checks the signatures against is the one the descriptor carries, tied to the bridge's `peer_id` as a relay descriptor's key is tied to its PeerId (MUST-027 item 1); the out-of-band channel that delivered the announcement (SHOULD-009) is what vouches for that `peer_id`.

**RCP-008-MUST-110**: A `BridgeDescriptor`'s `signature` MUST be the signature, by `public_keys.identity_key` under the algorithm `public_keys.alg` names, over `bridge_descriptor_signing_input`; `peer_id` MUST be `SHA-256(public_keys.identity_key)`; and `transports` MUST hold at least one entry, each `id` a MUST-093 identifier. A recipient MUST refuse a descriptor whose `public_keys.alg` it does not know before it verifies anything, and MUST check all of this, rebuilding the input from the fields it decoded, before it uses the descriptor.

**RCP-008-MUST-111**: A `BridgeAnnouncement`'s `signature` MUST be the signature, by `bridge_descriptor.public_keys.identity_key` under the algorithm `bridge_descriptor.public_keys.alg` names, over `bridge_announcement_signing_input`. A recipient MUST verify it and the descriptor's (MUST-110) and MUST reject the announcement when either fails, as it rejects one MUST-013 refuses.

Known-answer vector (`specs/vectors/RCP-008/bridge_announcement_signing.json`): a `BridgeDescriptor` and a `BridgeAnnouncement` carrying it, with their signing inputs, signatures and deterministic CBOR.

---

## 5. Federation Peer State Machine

Each relay maintains an independent state per potential federation peer.

```
      +---------+
      |  INIT   |
      +----+----+
           | connect()
           v
      +---------+    bad signature / timeout
      |HANDSHAKE|---------------------------+
      +----+----+                           |
           | valid handshake + desc         |
           v                                |
      +---------+                           |
      |  SYNC   |  initial FederationSync   |
      +----+----+                           |
           | IBLT decoded                   |
           v                                |
      +---------+                           |
      |  ACTIVE |<-- heartbeats, periodic   |
      +----+----+    syncs every 300 s      |
           | 180 s silence OR fault         |
           v                                |
      +---------+                           |
      |  IDLE   |------- reconnect delay ---+
      +----+----+       (§5.3 backoff)
           |
           | banned per §7
           v
      +---------+
      | BANNED  |
      +---------+
```

### 5.1 Peer Selection

**RCP-008-MUST-015**: A relay MUST maintain no more than 8 concurrent ACTIVE federation peers.

**RCP-008-MUST-016**: A relay SHOULD select federation peers such that no two peers share the same IPv4 /16 or IPv6 /32 subnet, except where fewer than 3 candidates from distinct subnets are known.

**RCP-008-MUST-017**: A relay MUST include at least one federation peer endorsed by each authority it trusts, when such an endorsed peer is reachable, to prevent eclipse by a single authority's compromise.

### 5.2 Handshake

**RCP-008-MUST-018**: Federation links MUST be initiated inside the TLS camouflage profile defined in RCP-006 §2 and MUST complete the RCP-002 handshake before any `FederationSync` (0x06) or `FederationHeartbeat` (0x07) message is exchanged.

**RCP-008-MUST-019**: A relay MUST close the underlying transport if the peer's relay descriptor cannot be verified against a locally known descriptor or fetched live and verified against an authority endorsement per §6.3.

### 5.3 Reconnect Backoff

**RCP-008-MUST-020**: After a failed connection attempt, a relay MUST NOT retry the same peer sooner than the computed backoff: `delay = min(3600, 30 * 2^failures) ± jitter_25%` seconds.

**RCP-008-MUST-021**: After a successful ACTIVE session ends, `failures` MUST be reset to 0 only after at least one subsequent ACTIVE session of ≥ 300 seconds duration.

### 5.4 Rate Limiting

**RCP-008-MUST-022**: Per-federation-peer, a relay MUST enforce a token bucket rate limit of at most 100 descriptor deliveries per minute and at most 10 `FederationSync` initiations per hour. Exceeding either limit MUST trigger a reputation decrement per §7.

### 5.5 On-Wire Framing

Federation links run inside the TLS camouflage tunnel established by MUST-018. Inside that tunnel each `FederationSync` / `FederationHeartbeat` message is serialized per §4 and transmitted as a length-prefixed frame. The framing rules below apply to every byte that flows over the federation link after the RCP-002 handshake completes.

**RCP-008-MUST-077**: Federation links MUST be carried over WebSocket Secure (WSS) at path `/federation/v1`. The TLS layer MUST use the camouflage profile from RCP-006 §2; the WebSocket sub-protocol header MUST be absent so probe traffic sees a generic-looking WSS upgrade. Path version bumps (e.g. `/federation/v2`) indicate breaking wire changes.

**RCP-008-MUST-078**: Each federation message MUST be sent as a single binary WebSocket frame whose payload is `len_be32 || type || cbor_bytes`, where `type` is one byte, the message's payload type code from §4 (`0x06` for a `FederationSync`, `0x07` for a `FederationHeartbeat`); `cbor_bytes` is the deterministic CBOR encoding of that message's map (§4.1.1) in the sense of RFC 8949 §4.2.1 (map entries sorted by the bytewise order of their encoded keys, definite lengths, integers and lengths in their shortest form), with no further CBOR structure around it; and `len_be32` is the big-endian 32-bit length of `type || cbor_bytes`.

The `type` byte is the payload type discriminator, read before any CBOR is parsed (MUST-080); it is the type prefix RCP-005 §5.7 puts on its sync messages. Revisions before v0.11 said the first byte of `cbor_bytes` doubled as the discriminator, which the header byte of a CBOR map cannot do. The frames of the vector of §4.1.2 are examples.

**RCP-008-MUST-079**: Receivers MUST reject any frame whose declared length exceeds `2 * 1024 * 1024` bytes (2 MiB) and MUST close the transport immediately on such a frame. 2 MiB fits an IBLT at tier L (≈ 136 KiB) plus up to ~500 descriptors and leaves margin for CBOR overhead; legitimate federation traffic never approaches this bound.

**RCP-008-MUST-080**: Receivers MUST close the transport immediately if a frame's `type` byte (MUST-078) is an unknown payload type code, that is, neither `0x06` nor `0x07`. Federation links do NOT have the forward-compatibility property of the RCP-005 gossip mesh — a peer sending an unrecognised type is either buggy or adversarial.

**RCP-008-MUST-081**: After the RCP-002 handshake completes, the initiating peer MUST send a `FederationSync` before any `FederationHeartbeat`. The responding peer MUST answer with a `FederationSync` of its own carrying its local IBLT before either side transitions out of SYNC. Only after both sides have exchanged a `FederationSync` does either transition to ACTIVE.

**RCP-008-MUST-082**: `FederationHeartbeat` frames MAY arrive during SYNC (the network path is live, and heartbeats piggyback liveness detection). A receiver MUST process such heartbeats per §4.2 semantics but MUST NOT use them to advance the peer state beyond SYNC.

### 5.6 Link Deduplication & Close

**RCP-008-MUST-083**: A relay MUST maintain at most one concurrent federation link per peer. If an inbound connection request arrives while an outbound link to the same peer is ACTIVE, the relay MUST close the newer connection with a clean WebSocket close frame (status 4000) and MUST NOT transition peer state.

**RCP-008-MUST-084**: Federation-link close is transport-initiated: clean close uses WSS close frame status 1000 for protocol-normal shutdown, status 4001 for rate-limit violation, status 4002 for unknown-type rejection (MUST-080), status 4003 for frame-oversize rejection (MUST-079). Any close transitions the peer state machine to IDLE and starts the MUST-020 backoff clock.

---

## 6. Directory Synchronization

### 6.1 Full Sync

**RCP-008-MUST-023**: Upon entering SYNC state, a relay MUST issue a `FederationSync` with an IBLT summarizing all known descriptor digests whose `timestamp > now - 24*3600`.

**RCP-008-SHOULD-003**: Relays SHOULD perform an incremental re-sync every 300 seconds (±30 s jitter) while ACTIVE.

### 6.2 IBLT Sizing

IBLT cell counts are tiered to match expected set-difference sizes:

| Tier | Cells | Hashes | Intended |Δ| |
|------|-------|--------|-----------|
| S    | 80    | 3      | ≤ 20 |
| M    | 400   | 3      | ≤ 100 |
| L    | 2000  | 4      | ≤ 500 |

**RCP-008-MUST-024**: Senders MUST select the smallest tier whose expected decode probability exceeds 0.99 given the current directory size; if decode fails, receivers MUST respond with an upgraded-tier `FederationSync` containing `requested_digests` empty and the larger IBLT.

**RCP-008-MUST-025**: Implementations MUST cap IBLT cells at 2000; requests exceeding this bound MUST be rejected.

**RCP-008-MUST-026**: IBLT hash seeds MUST be derived from `HKDF(salt="RCP-008-IBLT", info=sync_id, out=len(cells))` to prevent precomputed collision attacks across sessions.

### 6.3 Descriptor Validation

**RCP-008-MUST-027**: Every received `RelayDescriptor` MUST be verified by:
1. Checking descriptor signature against the embedded relay public key;
2. Checking at least one authority endorsement signature against a compiled-in authority key OR against an authority certified by a trusted authority path of depth ≤ 1;
3. Checking `timestamp > now - 7*86400` (descriptors older than 7 days MUST be rejected).

**RCP-008-MUST-028**: Descriptors failing any check MUST be dropped without being stored, forwarded, or used for routing.

**RCP-008-MUST-029**: The count of failed validations per federation peer MUST be recorded and MUST contribute to the `malformed_contrib` reputation term in §7.

### 6.4 Conflict Resolution

**RCP-008-MUST-030**: When a received descriptor has the same `peer_id` as a locally stored descriptor:
- If the received `timestamp` is strictly greater, the local descriptor MUST be replaced;
- If timestamps are equal, the descriptor with the lexicographically smaller deterministic-CBOR encoding MUST be retained (deterministic tie-break, not first-arrival);
- If the received `timestamp` is strictly lesser, it MUST be discarded without generating any peer score penalty (legitimate race).

The encoding the tie-break compares is `descriptor_cbor` (§3, §4.1.1): the bytes the digest is computed over, compared as byte strings (shorter is smaller when one is a prefix of the other). Two descriptors of one relay with the same `timestamp` and the same `descriptor_cbor` are the same descriptor: the receiver keeps the one it holds and adds to it the endorsements of the received one that verify (MUST-002) and that it does not hold yet. When a descriptor is replaced or discarded, the endorsements held for it go with it; the retained descriptor's endorsements are the ones a relay returns for it (MUST-108).

### 6.5 Descriptor Expiry

**RCP-008-MUST-031**: Relays MUST remove descriptors from the active directory once `timestamp + 7*86400 < now`.

**RCP-008-SHOULD-004**: Relays SHOULD retain expired descriptor digests for an additional 24 hours to suppress re-acceptance of replays.

### 6.6 Authority Directory Snapshot

An authority can publish its view of the directory as one signed object, for a relay or a client that starts from nothing but the authority keys and for tooling (`rtci-chat-authority-cli sign-directory`). In CDDL (the order of the keys below is not their order on the wire):

```cddl
signed-directory = {
  "descriptors":      [* endorsed-descriptor],   ; §3
  "timestamp":        uint,                      ; when the snapshot was made
  "alg":              uint,                      ; the authority key's algorithm (MUST-113)
  "authority_pubkey": bstr .size 32,
  "signature":        bstr .size 64,             ; MUST-114
}

signed_directory_signing_input = "RCP-008-signed-directory-v1" || det_cbor(signed-directory map without "signature")   (label: 27 ASCII bytes)
```

**RCP-008-MUST-114**: A signed directory's `signature` MUST be the signature, by the key in `authority_pubkey` under the algorithm `alg` names, over `signed_directory_signing_input`. A receiver MUST refuse a snapshot whose `authority_pubkey` is not a compiled-in authority key or whose `alg` it does not know before it verifies anything, MUST verify the signature over the input rebuilt from the fields it decoded, and MUST then run the checks of MUST-109 on every entry with that entry's endorsements: an entry that fails is dropped (MUST-028) and the rest of the snapshot is used. The authority's signature says who assembled the snapshot and when; it does not stand in for the endorsements (MUST-027 item 2), which are per descriptor and may come from other authorities.

Known-answer vector (`specs/vectors/RCP-008/directory_and_bundle_signing.json`): a signed directory and a bootstrap bundle (§8.3) carrying the endorsed descriptor of §4.1.2's vector, with their signing inputs, signatures and deterministic CBOR.

---

## 7. Reputation & Peer Scoring

Each relay maintains per-peer reputation state:

```
struct Reputation {
    score: f64,            // [0.0, 1.0], initial 0.5
    successes: u64,
    failures: u64,
    malformed_contrib: u64,
    flags: RelayFlags,
    last_update: u64,
}
```

### 7.1 Score Update

**RCP-008-MUST-032**: On each observed event, score MUST be updated by EWMA:
`score ← 0.9 * score + 0.1 * observation`
where `observation ∈ [0.0, 1.0]` is the normalized success value of that event.

**RCP-008-MUST-033**: Events and their observation values:

| Event | Observation |
|-------|-------------|
| Successful federation sync round | 1.0 |
| Heartbeat on time | 1.0 |
| Heartbeat missed (180 s silence) | 0.0 |
| Descriptor with valid signature | 1.0 |
| Descriptor with invalid signature | 0.0 |
| Rate limit exceeded | 0.0 |
| Replay within window | 0.0 |

### 7.2 Flags

**RCP-008-MUST-034**: A relay MUST set `SUSPECT` when `score < 0.2` for more than 15 consecutive minutes; it MUST cease new circuit selection for SUSPECT peers but MAY keep the federation link open for observation.

**RCP-008-MUST-035**: A relay MUST set `BANNED` when `score < 0.05` OR when a peer emits more than 3 invalid signatures within any 60-second window; BANNED peers MUST be disconnected and MUST NOT be reconnected for ≥ 24 hours.

**RCP-008-SHOULD-005**: A relay SHOULD promote a peer to `STABLE` after ≥ 7 consecutive days ACTIVE with `score ≥ 0.8` and SHOULD prefer STABLE peers for circuit construction when available.

**RCP-008-MAY-001**: A relay MAY promote a peer to `GUARD_ELIGIBLE` if STABLE for ≥ 30 days; guard selection policy is defined in RCP-004 §4.

### 7.3 Persistence

**RCP-008-MUST-036**: Reputation state MUST be persisted to durable storage at intervals not exceeding 10 minutes and on clean shutdown.

**RCP-008-MUST-037**: Persisted reputation MUST NOT be exported, synced, or otherwise leave the node; it is a private local signal.

---

## 8. Bootstrap Channels

A node with no prior state MUST obtain at least one valid relay descriptor before it can participate. Channels are attempted in priority order with a per-channel attempt timeout bounded by `RCP-008-MUST-074`.

### 8.1 Channel Registry

| Priority | Channel | Normative Section |
|----------|---------|-------------------|
| 1 | Compiled-in seed relays | §8.2 |
| 2 | DNS TXT | §8.3 |
| 3 | HTTPS directory | §8.4 |
| 4 | Mainline DHT (BEP-44) | §8.5 |
| 5 | Manual / LAN (RCP-003) | RCP-003 §3 |

**RCP-008-MUST-038**: Every channel MUST return data that is independently verifiable via the authority endorsement chain per §6.3. A descriptor fetched through any channel MUST NOT be used if it fails validation, regardless of the channel's perceived trustworthiness.

**RCP-008-MUST-039**: The node MUST NOT trust a bootstrap channel as a routing authority; channels deliver *candidate descriptors only*.

**RCP-008-SHOULD-006**: The node SHOULD stop after obtaining ≥ 3 distinct valid descriptors from at least 2 distinct channels.

### 8.2 Seed Relays

**RCP-008-MUST-040**: Seed relay addresses MUST be compiled into the release binary and MUST include both an IP address and an authority-endorsed public key fingerprint.

**RCP-008-SHOULD-007**: Each release SHOULD ship between 5 and 10 seed addresses operated by independent entities.

### 8.3 DNS TXT

**RCP-008-MUST-041**: DNS TXT bootstrap records MUST be queried at `_rtci-chat-relay._tcp.<domain>` where `<domain>` is supplied by configuration.

**RCP-008-MUST-042**: The TXT record MUST contain a base64-encoded, deterministic-CBOR-encoded `BootstrapBundle`: a CBOR map keyed by its field names, in the deterministic encoding of MUST-078 (RFC 8949 §4.2.1), with exactly these entries (MUST-112 applies):

```cddl
bootstrap-bundle = {
  "version":          uint,                      ; = 1 (MUST-071)
  "descriptors":      [* endorsed-descriptor],   ; §3: each descriptor with its endorsements (MUST-115)
  "issued_at":        uint,                      ; Unix seconds (MUST-072)
  "alg":              uint,                      ; the authority key's algorithm (MUST-113)
  "authority_pubkey": bstr .size 32,             ; a compiled-in authority key
  "signature":        bstr .size 64,             ; MUST-043
}

bootstrap_bundle_signing_input = "RCP-008-bootstrap-bundle-v1" || det_cbor(bootstrap-bundle map without "signature")   (label: 27 ASCII bytes)
```

> **Note on MUST-042 (v0.14).** Until v0.13 the bundle was written as a Rust struct with bare `RelayDescriptor`s and a signature over an ad-hoc hash of their fields; a receiver that was told to validate each descriptor "per §6.3" (MUST-038, MUST-049) had no endorsement to check item 2 of MUST-027 against. The entries are now `endorsed-descriptor`s, the same map a `FederationSync` returns (§4.1.1), and the bundle is signed as every other map of this specification is.

**RCP-008-MUST-043**: The bundle `signature` MUST be the signature, by the key in `authority_pubkey` under the algorithm `alg` names, over `bootstrap_bundle_signing_input`. A receiver MUST refuse a bundle whose `authority_pubkey` is not a compiled-in authority key or whose `alg` it does not know, and MUST verify the signature over the input rebuilt from the fields it decoded, before any descriptor within the bundle is parsed (after the version gate of MUST-071 and before the freshness check of MUST-072).

**RCP-008-MUST-115**: After the checks of MUST-071, MUST-043 and MUST-072, a receiver MUST run the checks of MUST-109 on every entry of `descriptors` with that entry's endorsements, and MUST use no entry that fails (MUST-038, MUST-049, MUST-028); an entry that fails does not reject the bundle. The authority's signature on the bundle says who assembled it; a descriptor is trusted on its endorsements (MUST-027 item 2), as it is when it arrives by any other way.

**RCP-008-MUST-044**: TXT records may be split across multiple segments by DNS length limits; implementations MUST concatenate all segments of a single TXT record set in lexicographic order before base64 decoding.

### 8.4 HTTPS Directory

**RCP-008-MUST-045**: HTTPS directory URLs MUST be served over TLS and MUST return `application/cbor` bodies containing a `BootstrapBundle` (same format as §8.3).

**RCP-008-MUST-046**: Clients MUST verify the bundle signature independently of the TLS channel; a compromised CA MUST NOT be sufficient to inject descriptors.

**RCP-008-MAY-002**: Clients MAY use domain fronting per RCP-006 §3 when fetching HTTPS directories.

### 8.5 Mainline DHT (BEP-44)

**RCP-008-MUST-047**: DHT bootstrap MUST use BEP-44 mutable items keyed by a compiled-in Ed25519 public key assigned by an authority.

**RCP-008-MUST-048**: The DHT value MUST be a deterministic-CBOR `BootstrapBundle`; the BEP-44 sequence number MUST correspond to `issued_at` truncated to seconds.

**RCP-008-MUST-049**: Retrieved values MUST be signature-verified per §6.3 before any descriptor is used.

### 8.6 Failure Policy

**RCP-008-MUST-050**: If all channels fail for 600 consecutive seconds, the node MUST emit a user-visible "no bootstrap" error and MUST NOT fall back to any unauthenticated discovery mechanism.

**RCP-008-SHOULD-008**: Implementations SHOULD randomize the order within each priority tier (e.g., DNS domains, HTTPS URLs) to avoid deterministic censorship targeting.

### 8.7 Bundle Integrity & Channel Hardening

The clauses in this subsection are supplementary to §§8.2–8.6. They are non-optional security bounds that the individual channel descriptions elided for readability.

**RCP-008-MUST-071**: Receivers MUST reject any `BootstrapBundle` whose `version` byte is not `0x01`. The version byte MUST be validated *before* the signature is verified so malformed bundles are discarded cheaply.

**RCP-008-MUST-072**: Receivers MUST reject any `BootstrapBundle` where `now − issued_at > 7 × 86400` (7 days). The freshness check MUST be applied after the signature verifies but before any descriptor inside the bundle is parsed. An expired bundle constitutes a replay attack; the retrieving channel MUST be treated as failed for the purpose of the fallback chain in §8.6.

**RCP-008-MUST-073**: Mainline DHT (§8.5) BEP-44 mutable-item lookups MUST use the constant salt `"RCP-008-bootstrap"` (ASCII, 17 bytes, no trailing null). Implementations MUST NOT reuse this salt for any other purpose and MUST NOT accept DHT values retrieved under a different salt. The salt domain-separates RTCI Chat bootstrap records from arbitrary third-party BEP-44 traffic under the same public key.

**RCP-008-MUST-074**: Every bootstrap channel attempt (seed connect, DNS TXT query, HTTPS GET, DHT `get`) MUST enforce a 10-second per-attempt timeout measured from the first outbound byte. A timeout MUST be reported to the fallback chain as a channel failure; implementations MUST NOT retry the same endpoint within 60 seconds of a timeout.

**RCP-008-MUST-075**: Seed-relay bundles (§8.2) MUST be available at node startup without requiring network access. Implementations MUST validate the compiled-in seed bundle signatures before any network channel is attempted and MUST fail startup if the compiled-in bundle fails `RCP-008-MUST-071` or `RCP-008-MUST-072`.

**RCP-008-MUST-076**: HTTPS directory clients (§8.4) MUST reject responses whose `Content-Type` is not `application/cbor` (or `application/cbor; charset=binary`). The rejection MUST happen before body bytes are parsed, even if the body would have been a valid bundle. This defends against content-sniffing attacks where a malicious reverse proxy reclassifies the payload as `text/html` in hopes of triggering a browser-side parser.

---

## 9. Bridge Relays

Bridge relays serve clients in environments where the public directory is actively censored.

### 9.1 Bridge Descriptor

```
struct BridgeDescriptor {
    peer_id: [u8; 32],
    transports: Vec<PluggableTransport>,   // e.g. domain-front, obfs
    public_keys: PublicKeyBundle,          // RCP-002 identity keys
    capabilities: u32,
    issued_at: u64,
    signature: [u8; 64],                   // Ed25519 by public_keys.identity_key (§4.3.1, MUST-110)
    // NOTE: bridge descriptors are NOT authority-endorsed
}
```

Its encoding, `PluggableTransport` and `PublicKeyBundle` included, and its signing input are those of §4.3.1.

**RCP-008-MUST-051**: `BridgeDescriptor` MUST NOT be distributed through any mechanism that gossips, mirrors, or aggregates descriptors — in particular it MUST NOT appear in `FederationSync` (0x06), the RCP-005 mesh, the RCP-003 LAN beacon, or any bootstrap channel defined in §8.

**RCP-008-MUST-052**: Bridge operators MUST rate-limit distribution per user/token to prevent enumeration; recommended limits are ≤ 3 descriptors per email/hour, ≤ 1 per QR session.

**RCP-008-MUST-053**: Bridges MUST serve a plausible cover response (default: a static HTTPS page) to any TCP connection whose first bytes do not match the negotiated pluggable transport handshake.

**RCP-008-MUST-054**: Bridges MUST NOT log client IP addresses beyond the minimum needed for per-IP rate limiting, and MUST purge such logs within 24 hours.

**RCP-008-SHOULD-009**: Bridge descriptors SHOULD be delivered via end-to-end encrypted channels (Signal, PGP email, in-person QR) so the `BridgeAnnouncement` payload itself is confidential.

### 9.1.1 Cover-Page Probe Resistance

MUST-053 says a bridge SHOULD look like a web server to any prober. This subsection makes that requirement concrete enough to implement without leaking bridge-ness through HTTP response fingerprints or timing side channels.

**RCP-008-MUST-085**: The cover response to any non-pluggable-transport connection MUST be an HTTP/1.1 response with status `200 OK` and `Content-Type: text/html; charset=utf-8`. The body MUST be at least 256 bytes of plausible HTML (e.g. a bundled generic landing page). Empty or single-line bodies are forbidden.

**RCP-008-MUST-086**: The cover response body MUST NOT contain any of the literal tokens `RTCI Chat`, `rtci-chat`, `federation`, `bridge`, or the bridge's own peer-id hex. A receiver MUST be able to serve the same response byte-for-byte to a harmless tourist and a probing censor.

**RCP-008-MUST-087**: Cover responses MUST be served within the same time budget a normal static-HTTP server would take on the hosting operator's hardware — specifically within `cover_latency_budget_ms = 250` milliseconds of the probe's first byte. Delays above the budget are themselves a side channel and MUST be rejected by CI benchmarks during release gating.

**RCP-008-MUST-088**: A bridge that has just served a cover response MUST NOT treat the probing source IP specially on subsequent connections — no denylist, no alternate fingerprint, no increased latency. The censor-probing state machine is stateless at the bridge, in line with MUST-054.

### 9.1.2 Disclosure Rate Limiting & Audit Log

**RCP-008-MUST-089**: A bridge operator MUST maintain an ephemeral per-user-token disclosure counter covering a rolling 60-minute window. The counter MUST enforce the limits in MUST-052 (≤ 3 descriptors per email/hour, ≤ 1 per QR session) and MUST reject further disclosures with an operator-visible error. The counter MUST be held in process memory only; persistence across restarts is forbidden so that a seized bridge yields no disclosure history.

**RCP-008-MUST-090**: The per-IP rate-limit audit log permitted by MUST-054 MUST be purged by a scheduled scrubber task that runs at least every 3600 seconds and removes every entry whose first-observed timestamp is older than 86_400 seconds. The scrubber MUST run independently of request traffic so that an idle bridge still purges on schedule.

### 9.2 Client Use of Bridges

**RCP-008-MUST-055**: A client using a bridge MUST route all relay-directory traffic through that bridge until a public relay is confirmed reachable; fallback to direct connection MUST be a deliberate user action.

**RCP-008-MUST-056**: A client MUST NOT report bridge descriptors back to the public directory, authorities, or telemetry endpoints.

**RCP-008-MAY-003**: Clients MAY implement automatic bridge rotation across ≥ 2 configured bridges with per-session random selection.

### 9.2 Pluggable Transports

Bridge relays MUST expose at least one pluggable transport whose wire fingerprint is indistinguishable from high-volume benign traffic. This section defines the contract any transport implementation MUST satisfy so that the rest of the system can layer RCP-002 handshakes, federation links, and client circuits on top of them without knowing which transport is in play.

#### 9.2.1 Transport Contract

**RCP-008-MUST-091**: A pluggable transport MUST expose a bidirectional, ordered, reliable, binary-safe byte stream. Frame boundaries visible to upper layers (envelope padding, federation framing) MUST NOT leak through to the transport; any packetisation on the wire MUST be transport-internal.

**RCP-008-MUST-092**: A pluggable transport MUST support both a `listen` (accept) and `connect` (dial) role. A bridge MAY offer multiple transports; a client MUST pick exactly one transport per session and MUST NOT multiplex a single session across transports.

**RCP-008-MUST-093**: Every pluggable transport MUST declare a short stable identifier (ASCII `[a-z0-9_-]{1,32}`) registered in the transport registry. Identifiers registered by this version of the spec:

| id              | §      | Description                                                 |
|-----------------|--------|-------------------------------------------------------------|
| `domain_front`  | 9.2.2  | TLS to a CDN fronting domain; inner `Host` routes to bridge |
| `obfs`          | 9.2.3  | Obfs4-style obfuscated stream                               |
| `direct_tls`    | 9.2.4  | Raw RCP-006 camouflaged TLS (baseline, no obfuscation)      |

#### 9.2.2 Domain Fronting

**RCP-008-MUST-094**: A domain-fronted transport MUST open TLS to a CDN-hosted front domain advertised by the bridge, send the bridge's true hostname as the inner HTTP `Host:` header (or HTTP/2 `:authority` pseudo-header), and accept replies whose TLS certificate chains to the front domain — not the bridge. The SNI presented during TLS handshake MUST match the front domain; the inner `Host`/`:authority` MUST match the bridge's cover hostname. A bridge MUST reject connections where the two agree (that indicates a non-fronted client that would defeat censorship resistance).

#### 9.2.3 Obfuscation

**RCP-008-MUST-095**: An obfuscated transport MUST randomize the first N ≥ 32 bytes on the wire per session so that a DPI engine scanning for TLS ClientHello, SSH banners, or known protocol magic numbers sees no repeated structure. The per-session obfuscation key MUST be negotiated over an authenticated channel (e.g. the obfs4 `iat-mode=1` node-identity exchange) before any RCP-002 frame is transmitted.

**RCP-008-MUST-096**: Obfuscated transports MUST pad each wire frame to a sender-chosen length drawn from a distribution indistinguishable from the cover traffic profile (e.g. HTTP/1.1 pipelined requests, DNS-over-HTTPS). Length leakage from per-frame sizing SHALL be considered a transport-layer bug at release-gating time.

#### 9.2.4 Baseline TLS

**RCP-008-MUST-097**: `direct_tls` is the compiled-in baseline transport; every implementation MUST include it so operators always have a fallback. `direct_tls` MUST use the RCP-006 TLS camouflage profile; no additional obfuscation layer is required.

#### 9.2.5 Selection Policy

**RCP-008-MUST-098**: Client transport selection per session MUST be randomized over the set of transports the bridge advertises — no deterministic preference tied to client identity, installation timestamp, or prior-session choice. Operators MAY configure an operator-level allowlist that restricts the set, but within the allowlist the per-session pick MUST be uniform.

---

## 10. Security Considerations

### 10.1 Authority Compromise

**RCP-008-MUST-057**: Implementations MUST ship with ≥ 3 independent compiled-in authority public keys and MUST require endorsements from at least 2 distinct authorities before trusting a relay descriptor for guard-position use.

**RCP-008-SHOULD-010**: Release channels SHOULD publish a transparency log of all authority endorsements (analogous to Certificate Transparency) so compromise is detectable by independent observers.

### 10.2 Eclipse Resistance

**RCP-008-MUST-058**: A node MUST NOT accept a consensus of relays where all ACTIVE federation peers share any one of: /16 IPv4 subnet, /32 IPv6 subnet, or autonomous system number, when alternatives are available.

### 10.3 Partition Healing

**RCP-008-MUST-059**: Upon reconnection after a partition, both sides MUST perform a full `FederationSync` (tier selected per §6.2) rather than relying on heartbeat state.

**RCP-008-MUST-060**: Descriptors exchanged during partition healing MUST pass the same validation chain as descriptors from normal sync (§6.3); there is no "trusted partition" bypass.

### 10.4 Reputation Poisoning

**RCP-008-MUST-061**: A peer's reputation MUST NOT be used as an input to any signal published to other nodes; reputation remains local (cf. §7.3). This prevents coordinated slander.

---

## 10.5 Presence

H12 Phase 2 introduces a lightweight presence endpoint so that client libraries and federation peers can answer the question *"which relay is peer X currently connected to?"* without depending on the full RCP-008 federation state machine defined in §§4–7. The endpoints of §10.5 and §10.6 exist only on a relay in the relay profile (RCP-001 §10.5) and answer only the callers of §10.8. Through v0.7 they answered anyone; that made each relay an oracle for whether a given PeerId was online, which no caller without a relationship to that relay had any need for.

### 10.5.1 `GET /peers/presence`

Returns a CBOR-serialized `Vec<PresenceEntry>` of peers currently connected to this relay:

```
struct PresenceEntry {
    peer_id: bstr32,       // 32-byte PeerId
    last_seen: uint,       // Unix seconds; updated on connect and on heartbeat
    signature: bstr64,     // Ed25519 signature, see §10.5.2
}
```

**RCP-008-MUST-063**: A relay in the relay profile MUST expose `GET /peers/presence` to its federation peers (§10.8), returning a CBOR-serialized `Vec<PresenceEntry>` covering exactly the peers currently connected to that relay. The endpoint MUST NOT include peers buffered-for-delivery-only, peers from the federation cache, or historical entries.

**RCP-008-MUST-064**: Each `PresenceEntry` MUST carry an Ed25519 signature by the relay's identity key over the canonical 32-byte hash `SHA-256(relay_peer_id || peer_id || last_seen.to_be_bytes())`. Clients and federation peers MUST verify this signature against the relay's authority-verified directory entry before trusting the entry; entries that fail to verify MUST be dropped.

### 10.5.2 Canonical Signable Bytes

The canonical byte layout for a presence signature is exactly:

```
sha256_input = relay_peer_id (32 bytes) || peer_id (32 bytes) || last_seen (8 bytes, big-endian u64)
signable = SHA-256(sha256_input)     // 32 bytes
signature = Ed25519(relay_signing_key, signable)
```

The hash is domain-separated by the two concatenated `PeerId` inputs — a signature over one relay's peer can never be replayed as a signature for another relay because each relay's `PeerId` (derived from its Ed25519 pubkey per RCP-002) is distinct.

## 10.6 Peer Lookup

### 10.6.1 `GET /peers/lookup?id=<peer_id_hex>`

Returns a CBOR-serialized `LookupResult` on hit, HTTP 404 on miss:

```
struct LookupResult {
    home_relay_url: tstr,  // public URL of the peer's home relay
    last_seen: uint,       // Unix seconds
    signature: bstr64,     // Ed25519 signature by the home relay (§10.5.2 layout)
}
```

The signature is the same signature carried by the corresponding `PresenceEntry` at the home relay — it binds (home_relay_peer_id, peer_id, last_seen) together so the client can verify it against the home relay's authority-verified directory entry.

**RCP-008-MUST-065**: A relay answering `GET /peers/lookup?id=` MUST consult its own connected-peer presence map first, and only fall back to the federation-cache populated per §10.7 if the peer is not locally connected. This ordering guarantees the freshest authoritative answer always wins over stale federation data.

**RCP-008-MUST-066**: A relay MUST rate-limit `GET /peers/lookup` to at most 10 requests per second per client IP (respecting `X-Forwarded-For` from trusted proxies), rejecting excess requests with HTTP 429.

### 10.6.2 Client Caching & Verification

**RCP-008-MUST-067**: Clients MUST cache `LookupResult` values with a TTL of at most 3600 seconds (1 hour). Expired entries MUST be re-fetched before use.

**RCP-008-MUST-068**: Clients MUST verify the `LookupResult` signature against the Ed25519 verifying key of the claimed `home_relay_url` as drawn from the authority-verified directory entry (§3). A `LookupResult` whose signature does not verify MUST be discarded and MUST NOT be cached.

## 10.7 Federation Presence Fetch

Relays populate their federation-cache by polling each configured peer relay's `/peers/presence` endpoint, signing each request per §10.8 with their relay identity key for the relay they ask.

**RCP-008-MUST-069**: Each relay in the relay profile MUST poll every entry of its `PEER_RELAY_URLS` configuration for `/peers/presence` at an interval of at most 300 seconds, each request signed per §10.8. Fetch failures (a refusal by a peer that has not listed this relay among its federation peers included) MUST be logged and MUST NOT crash the relay.

**RCP-008-MUST-070**: Federation-cache entries MUST expire at a TTL of at most 3600 seconds measured from the time they were fetched. A relay answering `GET /peers/lookup?id=` MUST treat expired federation-cache entries as misses.

Relays verify each fetched `PresenceEntry` signature against the home relay's Ed25519 verifying key (resolved through the authority-verified directory cache) before inserting it into the federation cache. Entries with invalid signatures MUST be rejected — this is a direct corollary of RCP-008-MUST-064.

## 10.8 Who May Ask

`/peers/presence` lists every PeerId connected to a relay and `/peers/lookup` says whether one PeerId is online and where. Neither is answered to an anonymous caller.

**RCP-008-MUST-099**: A relay MUST NOT disclose, over any HTTP endpoint, which PeerIds are connected to it, to a caller that has not authenticated per this section (an endpoint that only the relay's own operator can use, behind an operator credential, is not such a disclosure). A relay in the signaling-only profile MUST NOT serve `GET /peers/presence` or `GET /peers/lookup` at all (HTTP 404, whatever the request carries; RCP-001-MUST-071): there, whether a peer is online is learned only over a registered client socket (RCP-001 §10.5). A relay in the relay profile MUST answer the two endpoints only as MUST-100 through MUST-102 allow.

### 10.8.1 Request Signature

The request carries the header

```
Authorization: RCP-Ed25519 key=<64 hex>,ts=<decimal>,relay=<relay name>,sig=<128 hex>
```

with each of the four parameters exactly once: `key` is the requester's Ed25519 public key, `ts` the Unix time in seconds at which the request was signed, `relay` the canonical name of the relay the request is sent to (`host:port` as defined in RCP-001 §10.7, derived from the URL the requester dials) and `sig` the signature.

**RCP-008-MUST-100**: `sig` MUST be the Ed25519 signature, by the key in `key`, over exactly these bytes:

```
peers_request =
    label      (24 bytes)  ASCII "RCP-008-peers-request-v1"
 || kind       ( 1 byte )  0x01 for /peers/presence, 0x02 for /peers/lookup,
                           0x03 for /turn-credentials (RCP-001 §10.5, MUST-092)
 || timestamp  ( 8 bytes)  the value of ts, big-endian
 || target     (32 bytes)  the PeerId in the id parameter of a lookup; 32 zero bytes otherwise
 || name_len   ( 2 bytes)  length of name in bytes, big-endian
 || name       (name_len)  the value of relay, ASCII
```

Every field but the last has a fixed length and the last is length-prefixed. The signature therefore covers what is asked, about whom, when and of which relay.

**RCP-008-MUST-101**: Before it reads any presence state for the request, the relay MUST verify that the header is well formed, that `relay` is one of its own configured names (RCP-001-MUST-086), that `ts` is within 60 seconds of its own clock in either direction, and that `sig` verifies for the kind of the endpoint and, for a lookup, for the PeerId in `id`. A request that fails any of these MUST be answered HTTP 401 and nothing else: the answer MUST be the same whether or not the PeerId asked about is online. A request signed for another relay, for another PeerId or more than a minute ago is thereby of no use.

### 10.8.2 Authorization

**RCP-008-MUST-102**: A relay MUST answer an authenticated `GET /peers/presence` only when `key` is the relay identity key of a federation peer that its operator configured (`FEDERATION_PEER_KEYS` in the reference relay; none by default). It MUST answer an authenticated `GET /peers/lookup` only when `key` is such a federation peer's key or the identity key of a peer registered on this relay at that moment (the SHA-256 of `key` is a currently registered PeerId). Any other authenticated request MUST be answered HTTP 403, again the same whether or not the PeerId asked about is online. An authenticated `GET /turn-credentials` (kind `0x03`) is answered to a peer registered on the relay at that moment, as RCP-001 §10.5 (MUST-092) says; a federation peer's key alone does not qualify.

Registration is free (RCP-001 §10.7), so MUST-102 does not hide a peer's presence on a relay-profile relay from a party that registers there; it removes the anonymous, unmetered query, and it stops a party with no socket on the relay from enumerating everyone connected to it. The 60-second window of MUST-101 is not a replay cache: within it, whoever can read the header (the relay's own TLS terminator) can repeat the same question to the same relay and gets the answer the requester got.

## 11. Versioning

**RCP-008-MUST-062**: Federation handshake messages MUST include a `protocol_version` byte (currently `0x01`); peers MUST downgrade only to versions explicitly enumerated in a future RCP-008 revision.

**RCP-008-SHOULD-011**: Implementations SHOULD include a capability bitmap in heartbeats to negotiate extensions without full protocol version bumps.

---

## 12. Normative Clause Summary

This specification declares:

- **115 MUST** clauses (`RCP-008-MUST-001` through `RCP-008-MUST-115`)
- **11 SHOULD** clauses (`RCP-008-SHOULD-001` through `RCP-008-SHOULD-011`)
- **3 MAY** clauses (`RCP-008-MAY-001` through `RCP-008-MAY-003`)

Every clause is independently testable and is tracked in `crates/rtci-chat-conformance` per the RCP-008 test plan.

## 13. Implementation Roadmap

The phased engineering plan for landing RCP-008 in the codebase (file paths, crate boundaries, migration strategy) lives at `/FEDERATION-IMPLEMENTATION.md`. That document is non-normative.
