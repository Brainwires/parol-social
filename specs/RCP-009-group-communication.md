# RCP-009: RTCI Chat Group Communication Protocol

### Status: CANDIDATE
### Version: 0.4
### Date: 2026-12-07

---

## Changelog

**v0.4 (2026-12-07) — Algorithm identifiers (wire-incompatible)**

- Every format of this specification that carries a signing key or a signature carries `alg`, the one-byte signature algorithm identifier of RCP-002 §12 (`0x01` = Ed25519, the only value): `SenderKeyDistribution` before `signing_public_key` (§5.2), `SenderKeyMessage` (§5.6), `GroupOperation` before `admin_id` (§6.2). New **RCP-009-MUST-084**: a receiver refuses a value it does not know before any cryptographic operation; a `SenderKeyMessage`'s `alg` has to be that of the distribution its chain came from; nothing is negotiated.
- §5.5 (**RCP-009-MUST-010** restated, same clause ID): the signature is over `alg || chain_index.to_be_bytes() || ciphertext`, so the identifier is under it. §6.3 (**RCP-009-MUST-020** restated, same clause ID): the signed map holds `alg`. The distribution has no signature of its own; its `alg` is authenticated by the pairwise Double Ratchet session that carries it (MUST-004).
- Why: the December 2026 post-quantum brief (RCP-002 v0.14 §12). Adding ML-DSA or SLH-DSA for sender keys or admin keys is then a new value and the verifiers that know it, not a new format. §12 layouts updated; vectors `specs/vectors/RCP-009/sender_key_signing.json` and `group_operation_signing.json` (`cargo xtask spec-vectors`). MUST count: 84. **Wire-incompatible** for the three formats; nothing deployed relies on them (no default client has groups).

**v0.3 (2026-11-21) — Counter limits**

- Added §5.9 "Counter Limits". A sender key chain carries at most `MAX_SENDER_CHAIN_LENGTH` = 2^16 messages: a sender at that length does not encrypt and rotates its sender key (**RCP-009-MUST-078**), a receiver rejects a SenderKeyMessage (**RCP-009-MUST-079**) or a SenderKeyDistribution (**RCP-009-MUST-080**) whose `chain_index` is 2^16 or more, no counter wraps and a send that fails changes no state (**RCP-009-MUST-081**).
- §6.4: a group `version` is at most `MAX_GROUP_VERSION` = 2^53 - 1. An admin does not issue an operation past it (**RCP-009-MUST-082**) and a recipient rejects one (**RCP-009-MUST-083**). MUST count: 83.
- Before, the specification said nothing about either counter at the end of its range.
- Wire format unchanged. A `chain_index` of 2^16 or more and a `version` of 2^53 or more were valid under v0.2 and are rejected now.

**v0.2 (2026-04-17) — Harmonization pass**

- Status bumped from DRAFT to CANDIDATE.
- Added clause IDs to every RFC 2119 statement (`RCP-009-MUST-NNN`, `-SHOULD-NNN`, `-MAY-NNN`).
- Clarified `MAX_SKIP = 1000` semantics (§5.7): the limit is a resource-management rule, not a security rule — discarding a message that would require >1000 skipped keys is intended to bound memory consumption. A legitimate sender who exceeds MAX_SKIP SHOULD rotate their sender key.
- Cross-referenced message-type code allocation against RCP-001 §3.4 canonical registry (0x0C–0x11).
- Linked §5.4 nonce construction to scheme `N-SENDERKEY` in RCP-001 §9 Nonce Construction Catalog.
- Completed cross-reference table.

**v0.1 (2026-04-15)** — Initial draft.

---

## Implementation Note

Implemented as library code: sender keys in `rtci-chat-crypto`, group management with signed operations in `rtci-chat-core` (`group`, `group_file`, `group_call`) and their WASM bindings. Neither default client has groups; MLS groups (RCP-012) are planned for M2 and replace this design.

---

## 1. Overview

The RTCI Chat Group Communication Protocol (PGCP) extends RTCI Chat to support N-party communication, including group text messaging, group voice/video calls, and group file transfer. Groups enable up to 256 members for text messaging and file transfer, and up to 8 participants for real-time voice and video calls. All group traffic is routed through existing 3-hop onion relay circuits (RCP-004) and is indistinguishable from 1:1 traffic to any observer -- whether a network intermediary, a compromised relay, or a state-level adversary performing DPI.

PGCP employs two distinct cryptographic strategies optimized for their respective use cases:

1. **Sender Keys** for text and file messages: Each group member maintains a symmetric sender key chain. When sending a message, the sender encrypts once using their own chain key. All other members decrypt using their copy of the sender's chain. This achieves O(1) encryption cost regardless of group size, making it efficient for large groups.

2. **Full-mesh pairwise WebRTC** for voice and video calls: Group calls use direct pairwise Double Ratchet sessions between every pair of participants, preserving the post-compromise security guarantees of the Double Ratchet that sender keys cannot provide for real-time media streams.

## 2. Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

- **Sender Key**: A symmetric key chain held by a single group member and used to encrypt that member's outbound messages. All other group members hold a copy of the sender key to decrypt those messages.
- **Chain Key**: The current symmetric key in a sender key chain. Deriving the next chain key from the current one advances the chain.
- **Chain Index**: A monotonically increasing counter tracking the position in a sender key chain. Each message increments the index by one.
- **Group ID**: A 32-byte cryptographic identifier uniquely identifying a group. Derived from the creator's peer ID and a random nonce.
- **Group Role**: The privilege level of a group member. Either Admin (can modify group membership and metadata) or Member (can send and receive messages).
- **Sender Key Distribution**: A message containing a member's current sender key material, distributed to other group members via pairwise encrypted sessions.
- **Full-Mesh**: A network topology where every participant maintains a direct connection to every other participant. For N participants, this yields N*(N-1)/2 pairwise connections.
- **SFU (Selective Forwarding Unit)**: A server-side media relay that forwards streams selectively. RTCI Chat does NOT use SFUs; full-mesh is used instead to avoid centralized infrastructure.

## 3. Message Types

### 3.1 New Wire Protocol Message Types

The following message type codes are allocated by this specification as part of the canonical registry in RCP-001 §3.4:

| Code | Name | Description |
|------|------|-------------|
| 0x0C | GROUP_TEXT | Group text message encrypted with sender key |
| 0x0D | GROUP_CALL_SIGNAL | Group call signaling (invite, join, leave, mute, end) |
| 0x0E | GROUP_FILE_OFFER | File offer to a group |
| 0x0F | GROUP_FILE_CHUNK | File transfer data chunk for a group |
| 0x10 | GROUP_FILE_CONTROL | File transfer control for a group (accept, cancel, pause, resume) |
| 0x11 | SENDER_KEY_DISTRIBUTION | Sender key distribution message |

These message types are carried in the `msg_type` field of the RCP-001 cleartext header. Unrecognized codes MUST be treated as DECOY and silently discarded after decryption (RCP-001 §3.4 / RCP-001-MUST-008).

### 3.2 MessageFlags Extension

Bit 0x10 of the MessageFlags field (RCP-001 §3.3) is defined as the **group message flag**. When set, the message is a group message and the payload MUST contain a `group_id` field. Implementations MUST check this bit to determine whether to process a message through the group decryption path or the pairwise decryption path. **RCP-009-MUST-001**

## 4. Group Identifiers

### 4.1 Derivation

A Group ID is computed as:

```
GroupId = SHA-256(creator_peer_id || creation_nonce)
```

Where:
- `creator_peer_id` is the 32-byte PeerId of the group creator (SHA-256 of their Ed25519 public key, per RCP-001 §2).
- `creation_nonce` is a 32-byte cryptographically random value generated at group creation time. **RCP-009-MUST-002**

### 4.2 Properties

1. **Collision resistance**: SHA-256 provides 128-bit collision resistance, making accidental GroupId collisions negligible.
2. **No central registry**: GroupIds are derived locally without coordination with any server or registry.
3. **Derivable by creator**: The creator can rederive the GroupId from their own PeerId and the stored creation nonce.
4. **Unlinkable to creator**: Without knowledge of the creation nonce, an observer cannot determine which peer created a given group.

### 4.3 Wire Representation

GroupId is always represented as a 32-byte (256-bit) value. In CBOR encoding, it is a byte string of length 32.

## 5. Sender Key Protocol

### 5.1 Key Generation

Each group member generates their own sender key chain consisting of:

1. A **chain key**: 32-byte random symmetric key, generated from a cryptographically secure random source. **RCP-009-MUST-003**
2. An **Ed25519 signing key pair**: Used to sign each message, binding the ciphertext to the sender's identity.
3. A **chain index**: Initialized to 0, incremented with each message sent.

### 5.2 Sender Key Distribution

When a member joins a group or rotates their keys, they distribute their sender key material to all other group members. Distribution MUST occur via pairwise Double Ratchet sessions (RCP-002), ensuring that sender key material is never exposed in transit. **RCP-009-MUST-004**

The distribution message is a SENDER_KEY_DISTRIBUTION (0x11) message type containing:

```
SenderKeyDistribution = {
  "sender_peer_id"    : bstr(32),    -- PeerId of the sender key owner
  "chain_key"         : bstr(32),    -- Current symmetric chain key
  "chain_index"       : uint32,      -- Current chain index
  "alg"               : uint8,       -- Algorithm of signing_public_key (RCP-002 §12): 0x01 = Ed25519
  "signing_public_key": bstr(32)     -- Public key for signature verification, of algorithm alg
}
```

`alg` stands before the key it describes (RCP-002 §12). The distribution carries no signature of its own: it is authenticated, `alg` included, by the pairwise Double Ratchet session that carries it (MUST-004), and a receiver that does not know the value refuses the distribution and keeps no state from it (MUST-084).

Each distribution message MUST be sent individually to each group member through their respective pairwise Double Ratchet session. **RCP-009-MUST-005** The sender MUST NOT broadcast sender key material through the group channel. **RCP-009-MUST-006**

### 5.3 Symmetric Ratchet

The sender key chain advances using HKDF-SHA-256:

```
next_chain_key = HKDF-SHA-256(
  salt: [0x02],
  ikm:  current_chain_key,
  info: "RtciChat_sender_chain_v1",
  len:  32
)
```

The message key for encryption is derived from the current chain key before advancing:

```
message_key = HKDF-SHA-256(
  salt: [0x01],
  ikm:  current_chain_key,
  info: "RtciChat_sender_key_v1",
  len:  32
)
```

After deriving the message key, the chain key MUST be advanced immediately. The previous chain key MUST be zeroized. **RCP-009-MUST-007**

### 5.4 Encryption

Messages are encrypted using ChaCha20-Poly1305 (RFC 8439) with the derived message key. **RCP-009-MUST-008** The 12-byte nonce is constructed per scheme `N-SENDERKEY` in RCP-001 §9 Nonce Construction Catalog: **RCP-009-MUST-009**

```
nonce = SHA-256(signing_public_key)[0..8] || chain_index.to_be_bytes()
```

Where:
- `SHA-256(signing_public_key)[0..8]` is the first 8 bytes of the SHA-256 hash of the sender's signing public key.
- `chain_index.to_be_bytes()` is the 4-byte big-endian encoding of the current chain index.

This construction ensures nonce uniqueness: the signing key prefix differentiates senders, and the monotonic chain index differentiates messages from the same sender.

### 5.5 Signature

After encryption, the sender computes an Ed25519 signature over the concatenation:

```
signature = Sign_alg(signing_private_key, alg || chain_index.to_be_bytes() || ciphertext)
```

where `alg` is the one byte the message carries (§5.6), the algorithm of the signing key and so of this signature (`0x01` = Ed25519). **RCP-009-MUST-010** The identifier is the first signed byte, so a party on the path cannot have the signature read under another algorithm (RCP-002-MUST-064).

Recipients MUST verify this signature before decryption. If verification fails, the message MUST be discarded. **RCP-009-MUST-011**

### 5.6 SenderKeyMessage Wire Format

```
SenderKeyMessage = {
  "chain_index" : uint32,           -- Sender's chain index for this message
  "ciphertext"  : bstr,             -- ChaCha20-Poly1305 encrypted payload
  "alg"         : uint8,            -- Algorithm of the signature (RCP-002 §12): 0x01 = Ed25519
  "signature"   : bstr(64)          -- Signature over (alg || chain_index || ciphertext), §5.5
}
```

`alg` MUST be the `alg` of the SenderKeyDistribution the recipient holds for the sender (§5.2); a message whose `alg` differs from it, or is a value the recipient does not know, is refused before the signature is checked (MUST-084).

### 5.7 Out-of-Order Handling

Messages may arrive out of order due to network conditions. Implementations MUST support out-of-order decryption by advancing the chain and storing skipped message keys: **RCP-009-MUST-012**

1. If a received `chain_index` is greater than the expected next index, the implementation MUST derive and store all intermediate message keys up to the received index. **RCP-009-MUST-013**
2. The maximum number of skipped keys that MAY be stored is MAX_SKIP = 1000. If a message would require skipping more than MAX_SKIP keys, it MUST be discarded. **RCP-009-MUST-014** This limit is a **resource-management** rule, not a security rule — the discarded message would otherwise be cryptographically valid. A legitimate sender who habitually exceeds MAX_SKIP SHOULD rotate their sender key (§7). Implementations MUST NOT treat a MAX_SKIP exceedance as a security failure nor penalize the sender via peer scoring.
3. Stored skipped message keys MUST be indexed by `(sender_peer_id, chain_index)`. **RCP-009-MUST-015**
4. When a stored key is used for decryption, it MUST be deleted immediately after use. **RCP-009-MUST-016**
5. Stored keys SHOULD be expired after 7 days to limit memory consumption. **RCP-009-SHOULD-001**

### 5.8 Replay Protection

The chain index is monotonically increasing. Implementations MUST track the highest chain index received from each sender and MUST reject any message with a chain index that has already been processed (either directly or via a stored skipped key). **RCP-009-MUST-017** Duplicate messages MUST be silently discarded. **RCP-009-MUST-018**

### 5.9 Counter Limits

The sender key chain has one counter, the `chain_index`: an unsigned 32-bit integer in the sender's state, in each receiver's state, in the SenderKeyMessage (§5.6) and in the SenderKeyDistribution (§5.2). It is the index of the message key in the chain and the last four bytes of the AEAD nonce (§5.4).

`MAX_SENDER_CHAIN_LENGTH` = 2^16 = 65,536.

1. A sender key chain MUST NOT carry more than `MAX_SENDER_CHAIN_LENGTH` messages: its chain indexes are 0 to `MAX_SENDER_CHAIN_LENGTH` - 1. A sender whose chain has reached that length MUST NOT encrypt another message under it and MUST NOT derive another message key from it; it MUST report the condition as an error of its own and MUST rotate its sender key (§7.3) before it sends to the group again. **RCP-009-MUST-078**
2. A recipient MUST reject a SenderKeyMessage whose `chain_index` is `MAX_SENDER_CHAIN_LENGTH` or more, before any other processing of the message and without any change to its state for that sender. **RCP-009-MUST-079**
3. A recipient MUST reject a SenderKeyDistribution whose `chain_index` is `MAX_SENDER_CHAIN_LENGTH` or more, and keeps the sender key state it had for that member. **RCP-009-MUST-080** A chain that starts at its limit can carry no message; a sender at the limit distributes the rotated key, not the exhausted one.
4. The `chain_index` MUST NOT wrap. Every addition to it MUST be checked, an implementation MUST NOT narrow it to a smaller type, and a send that fails (rule 1, or any other failure) MUST leave the sender's chain key and `chain_index` exactly as they were. **RCP-009-MUST-081** The chain key and the index advance together, once the message has been produced.

**Why 2^16.** Rotation is the sender's own act: a new chain key, a new signing key and one SenderKeyDistribution to each member (§7.3), with no round trip to wait for. §7.2 recommends it every 1000 messages or 24 hours. A limit of 65,536 is 65 times that recommendation, so a sender that follows §7.2 never meets it, and it is 65,536 times below the range of the 32-bit field, so the counter cannot come near wrapping. A chain this short also bounds what a member who was given the chain key at index 0 can read without a rotation (§11.1).

Nonce uniqueness does not rest on the limit: each message key comes from one chain step and encrypts one message. What the limit rules out is a wrapped index, which would repeat index 0 under the same signing key with a receiver that has already consumed it.

## 6. Group Membership Management

### 6.1 Roles

Each group member holds one of two roles:

| Role | Permissions |
|------|------------|
| Admin | Send/receive messages, add/remove members, promote/demote admins, update group name, initiate key rotation |
| Member | Send/receive messages |

The group creator is automatically the first Admin. A group MUST have at least one Admin at all times. **RCP-009-MUST-019**

### 6.2 Group Operations

Group membership and metadata changes are expressed as signed GroupOperation messages:

```
GroupOperation = {
  "group_id"   : bstr(32),          -- Target group
  "version"    : uint64,            -- Monotonically increasing operation version
  "op_type"    : tstr,              -- Operation type (see below)
  "payload"    : any,               -- Operation-specific payload
  "alg"        : uint8,             -- Algorithm of the admin's identity key (RCP-002 §12): 0x01 = Ed25519
  "admin_id"   : bstr(32),          -- PeerId of the admin performing the operation
  "signature"  : bstr(64)           -- Signature by the admin's identity key, under alg (§6.3)
}
```

#### 6.2.1 Operation Types

| op_type | Payload | Description |
|---------|---------|-------------|
| "add_member" | `{ "peer_id": bstr(32), "role": "member" }` | Add a new member to the group |
| "remove_member" | `{ "peer_id": bstr(32) }` | Remove a member from the group |
| "promote_admin" | `{ "peer_id": bstr(32) }` | Promote a member to admin |
| "demote_admin" | `{ "peer_id": bstr(32) }` | Demote an admin to member |
| "update_name" | `{ "name": tstr }` | Change the group display name |
| "rotate_keys" | `{}` | Signal all members to rotate sender keys |

### 6.3 Operation Verification

1. The `signature` field MUST be the signature, by the admin's identity key under the algorithm `alg` names, over the CBOR-encoded GroupOperation (`group_id`, `version`, `op_type`, `payload`, `alg`, `admin_id`, `signature`, in that order) with the `signature` field set to a zero-length byte string; `alg` is therefore under the signature. **RCP-009-MUST-020**
2. Recipients MUST verify that `admin_id` corresponds to a current Admin of the group. **RCP-009-MUST-021**
3. Recipients MUST verify the signature against the admin's known Ed25519 public key. **RCP-009-MUST-022**
4. If verification fails, the operation MUST be discarded. **RCP-009-MUST-023**
5. Every format of this specification that carries a signing key or a signature (`SenderKeyDistribution`, `SenderKeyMessage`, `GroupOperation`) MUST carry `alg`, the one-byte identifier of its algorithm from the registry of RCP-002 §12 (`0x01` = Ed25519; no other value is defined by this version). A receiver MUST reject, before any cryptographic operation on it, one whose `alg` it does not know, and a `SenderKeyMessage` whose `alg` is not that of the sender's distribution; it MUST verify under the algorithm the `alg` as received names and MUST NOT negotiate one. **RCP-009-MUST-084** The operation's and the message's `alg` are under their signatures (MUST-020, MUST-010); the distribution's is under the AEAD of the session that carries it (MUST-004).

### 6.4 Version Ordering

The `version` field is a monotonically increasing counter. Recipients MUST reject any GroupOperation with a `version` less than or equal to the highest version they have already processed for that group. **RCP-009-MUST-024** This prevents replay of stale operations.

`version` is an unsigned 64-bit integer. `MAX_GROUP_VERSION` = 2^53 - 1 = 9,007,199,254,740,991.

1. An admin MUST NOT issue a GroupOperation whose `version` is above `MAX_GROUP_VERSION`. The version of a new operation is the current version plus one, computed with checked arithmetic; when the current version is `MAX_GROUP_VERSION` the admin MUST NOT issue the operation, MUST leave the group state unchanged and MUST report an error. **RCP-009-MUST-082** The group can then no longer be changed, and its members move to a new group.
2. A recipient MUST reject a GroupOperation, or group metadata offered to it for joining, whose `version` is above `MAX_GROUP_VERSION`, without any change to the group. **RCP-009-MUST-083**

The version orders operations and is in no key or nonce. The limit is the largest integer that every implementation holds exactly, including one whose numbers are IEEE 754 doubles (the web client); at one operation every millisecond it is reached after 285,000 years, and the 64-bit field is 2048 times wider. Without rule 2, a single operation with `version` = 2^64 - 1 would leave the group with no next version: the admin's next operation would overflow, and every recipient would reject anything else as stale. With it, the highest version an admin can force is one that rule 1 already handles without overflow.

### 6.5 Distribution

GroupOperations are distributed via the gossip protocol (RCP-005) using GossipPayloadType 0x04. The gossip payload contains the CBOR-encoded GroupOperation. Only group members participate in gossip for a given group's operations; non-members MUST discard gossip payloads for groups they do not belong to. **RCP-009-MUST-025**

## 7. Key Rotation

### 7.1 Mandatory Rotation

Key rotation is REQUIRED in the following circumstances:

1. **Member removal**: When any member is removed from the group (voluntarily or by admin action), ALL remaining members MUST generate new sender keys and distribute them to all other remaining members. **RCP-009-MUST-026** This prevents the removed member from decrypting future messages.
2. **Suspected compromise**: If any member suspects their key material has been compromised, they MUST immediately rotate their sender key and notify the group admin. **RCP-009-MUST-027**

### 7.2 Recommended Rotation

Key rotation is RECOMMENDED:

1. Every 1000 messages sent by a given member. **RCP-009-SHOULD-002**
2. Every 24 hours, regardless of message count. **RCP-009-SHOULD-003**

Implementations SHOULD track message count and time since last rotation and initiate rotation automatically when either threshold is reached. **RCP-009-SHOULD-004**

### 7.3 Rotation Procedure

1. The rotating member generates a new random 32-byte chain key. **RCP-009-MUST-028**
2. The rotating member generates a new Ed25519 signing key pair. **RCP-009-MUST-029**
3. The chain index is reset to 0. **RCP-009-MUST-030**
4. The rotating member creates a new SenderKeyDistribution message containing the new key material.
5. The SenderKeyDistribution MUST be sent to every other group member via their pairwise Double Ratchet session. **RCP-009-MUST-031**
6. Recipients MUST replace the old sender key state for that member with the new state upon receipt. **RCP-009-MUST-032**
7. The old chain key and signing private key MUST be zeroized immediately after the new key is distributed. **RCP-009-MUST-033**

### 7.4 Member Addition

When a new member is added to the group:

1. The admin sends an "add_member" GroupOperation (§6.2.1). **RCP-009-MUST-034**
2. Each existing member sends their current SenderKeyDistribution to the new member via the pairwise Double Ratchet session between them and the new member. **RCP-009-MUST-035**
3. The new member generates their own sender key chain and distributes it to all existing members. **RCP-009-MUST-036**
4. Existing members do NOT rotate their keys on member addition (the new member receives the current chain state and can decrypt only messages sent after their addition).

## 8. Group Text Messaging

### 8.1 Sending

To send a text message to a group:

1. The sender constructs the plaintext message payload.
2. The plaintext MUST be padded per the PaddingStrategy trait (RCP-001 §3.6) before encryption. **RCP-009-MUST-037**
3. The sender derives the message key from their current chain key (§5.3).
4. The sender encrypts the padded plaintext with ChaCha20-Poly1305 using the derived message key and constructed nonce (§5.4). **RCP-009-MUST-038**
5. The sender signs the (chain_index || ciphertext) with their signing key (§5.5). **RCP-009-MUST-039**
6. The sender constructs a SenderKeyMessage (§5.6).
7. The SenderKeyMessage is wrapped in a GROUP_TEXT (0x0C) envelope with the group message flag (0x10) set. **RCP-009-MUST-040**
8. The envelope is sent to each of the N-1 other group members via their respective 3-hop onion circuits. **RCP-009-MUST-041**

### 8.2 Receiving

To receive a group text message:

1. The recipient checks the group message flag (0x10) in MessageFlags. **RCP-009-MUST-042**
2. The recipient looks up the sender's SenderKeyState by the sender's PeerId.
3. The recipient verifies the Ed25519 signature (§5.5). If verification fails, the message MUST be discarded. **RCP-009-MUST-043**
4. The recipient checks the chain index for replay (§5.8). If the index has been seen, the message MUST be discarded. **RCP-009-MUST-044**
5. If the chain index is ahead of the expected index, skipped keys are derived and stored (§5.7). **RCP-009-MUST-045**
6. The recipient derives the message key and decrypts the ciphertext. **RCP-009-MUST-046**
7. Padding is removed from the plaintext.
8. The chain key is advanced. **RCP-009-MUST-047**

### 8.3 Delivery

Each group message MUST be sent individually to each recipient through their respective pairwise relay circuits. **RCP-009-MUST-048** From the perspective of relay nodes, group messages are indistinguishable from 1:1 messages: each transmission is a standard RCP-001 envelope traversing a 3-hop circuit (RCP-004). The group semantics exist only at the application layer.

## 9. Group Call Protocol

### 9.1 Topology

Group calls use a **full-mesh** topology. Each pair of participants establishes a direct pairwise connection through separate 3-hop onion relay circuits. For N participants, this yields N*(N-1)/2 pairwise circuits. **RCP-009-MUST-049**

The maximum number of participants in a group call is 8, yielding a maximum of 28 pairwise circuits at full mesh. **RCP-009-MUST-050** This limit prevents resource exhaustion on participating nodes.

Sender keys are NOT used for group call media. Each pairwise media stream is encrypted using SRTP keys derived from the pairwise Double Ratchet session between the two participants (RCP-007 §§5.2, 6.6). **RCP-009-MUST-051** This preserves the post-compromise security guarantees of the Double Ratchet for real-time streams.

### 9.2 Call Identifiers

Each group call is identified by a **Call ID**: a cryptographically random 128-bit (16-byte) value generated by the call initiator. The Call ID MUST be unique and MUST be generated using a cryptographically secure random source. **RCP-009-MUST-052**

### 9.3 Signaling Messages

Group call signaling messages are carried as GROUP_CALL_SIGNAL (0x0D) message types. All signaling messages are CBOR-encoded maps:

```
GroupCallInvite = {
  "type"     : "invite",
  "call_id"  : bstr(16),            -- Random 128-bit call identifier
  "group_id" : bstr(32)             -- Group in which the call is initiated
}

GroupCallJoin = {
  "type"     : "join",
  "call_id"  : bstr(16),
  "sdp"      : tstr                 -- SDP offer/answer for pairwise negotiation
}

GroupCallLeave = {
  "type"     : "leave",
  "call_id"  : bstr(16)
}

GroupCallMute = {
  "type"     : "mute",
  "call_id"  : bstr(16),
  "muted"    : bool                 -- true = muted, false = unmuted
}

GroupCallEnd = {
  "type"     : "end_call",
  "call_id"  : bstr(16)
}

GroupCallScreenShareStart = {
  "type"     : "screen_share_start",
  "call_id"  : bstr(16),
  "config"   : VideoConfig           -- Encoding parameters for the screen share stream
}

GroupCallScreenShareStop = {
  "type"     : "screen_share_stop",
  "call_id"  : bstr(16)
}
```

### 9.4 Call Flow

1. **Initiation**: The initiator generates a Call ID and sends a GroupCallInvite as a group text message (GROUP_TEXT). All group members see the invite.
2. **Joining**: Each member who wishes to join sends a GroupCallJoin message pairwise to every other participant who has already joined. **RCP-009-MUST-053** The SDP offer/answer exchange is performed pairwise via Double Ratchet sessions.
3. **SDP Negotiation**: Each pair of participants exchanges SDP offers and answers through their pairwise Double Ratchet session. SRTP keys are derived from the Double Ratchet state per RCP-007 §5.2.
4. **Media Flow**: Once SDP negotiation completes for a pair, media flows between them on a dedicated relay circuit. Each participant maintains a separate circuit for each peer in the call.
5. **Leaving**: A participant sends a GroupCallLeave to all other participants. Other participants tear down the pairwise circuits with the leaving participant.
6. **Ending**: Any participant MAY send a GroupCallEnd. Upon receiving it, all participants SHOULD leave the call. The initiator SHOULD send GroupCallEnd when they leave. **RCP-009-SHOULD-005**

### 9.5 Late Join

A participant MAY join an in-progress call at any time by sending GroupCallJoin to all current participants. **RCP-009-MAY-001** Current participants are discovered by tracking GroupCallJoin and GroupCallLeave messages for the active Call ID.

### 9.6 Participant Limit

Implementations MUST enforce a maximum of 8 participants per group call. **RCP-009-MUST-054** If a 9th participant attempts to join, their GroupCallJoin MUST be rejected by existing participants. **RCP-009-MUST-055**

### 9.7 Screen Sharing

#### 9.7.1 Single Sharer Policy

At most one participant MAY share their screen at any given time during a group call. **RCP-009-MAY-002** This constraint prevents bandwidth explosion in the full-mesh topology (N-1 screen share streams per sharer, multiplied by concurrent sharers).

1. A participant wishing to share their screen MUST send `GroupCallScreenShareStart` to all other participants. **RCP-009-MUST-056**
2. If another participant is already sharing (tracked locally by prior receipt of their `GroupCallScreenShareStart` without a subsequent `GroupCallScreenShareStop`), the new request MUST be rejected locally. **RCP-009-MUST-057** Implementations SHOULD notify the user that another participant is currently sharing. **RCP-009-SHOULD-006**
3. The one-stream-per-user rule from RCP-007 §6.7.2 applies: the sharer's camera video MUST be paused while screen sharing is active. **RCP-009-MUST-058**

#### 9.7.2 Screen Share Flow

1. The sharer sends `GroupCallScreenShareStart` (with `VideoConfig`) to all current participants via pairwise GROUP_CALL_SIGNAL messages. **RCP-009-MUST-059**
2. All participants update their local state to reflect that this peer is now the active screen sharer.
3. The sharer's subsequent video frames carry `MediaSource = Screen` (0x01) in the encrypted payload (RCP-007 §6.7.1).
4. When the sharer stops, they send `GroupCallScreenShareStop` to all participants and resume camera video. **RCP-009-MUST-060**
5. If the sharer leaves the call while screen sharing, other participants MUST treat the departure as an implicit screen share stop. **RCP-009-MUST-061**

#### 9.7.3 SRTP

Screen share frames in group calls reuse the pairwise video SRTP context for each pair, following RCP-007 §6.7.5. No additional SRTP context is needed.

## 10. Group File Transfer

### 10.1 File Offer

A group file transfer begins when the sender transmits a GROUP_FILE_OFFER (0x0E) message:

```
GroupFileOffer = {
  "type"       : "offer",
  "file_id"    : bstr(16),          -- Random 128-bit file transfer identifier
  "group_id"   : bstr(32),          -- Target group
  "file_name"  : tstr,              -- Original file name (UTF-8)
  "file_size"  : uint64,            -- Total file size in bytes
  "chunk_size" : uint32,            -- Chunk size in bytes (default 4096, matches RCP-007 §11.1)
  "sha256"     : bstr(32)           -- SHA-256 hash of the complete plaintext file
}
```

1. The `file_id` MUST be cryptographically random and unique per transfer. **RCP-009-MUST-062**
2. The `chunk_size` MUST default to 4096 bytes, matching RCP-007 §11.1 so group file chunks fit within the 4096-byte RCP-001 envelope bucket. **RCP-009-MUST-063**
3. The `sha256` hash MUST be computed over the plaintext file content before any chunking or encryption. **RCP-009-MUST-064**

### 10.2 File Chunks

After sending the offer, the sender transmits file data as GROUP_FILE_CHUNK (0x0F) messages:

```
GroupFileChunk = {
  "file_id"     : bstr(16),
  "chunk_index" : uint64,           -- Zero-based chunk index
  "chunk_data"  : bstr,             -- Chunk payload (up to chunk_size bytes)
  "is_last"     : bool              -- true if this is the final chunk
}
```

Each chunk is encrypted using the sender's sender key chain (§5.4). The sender encrypts once; all group members decrypt using their copy of the sender's chain. The chain index advances with each chunk.

### 10.3 File Control

Recipients MAY send GROUP_FILE_CONTROL (0x10) messages to manage the transfer:

```
GroupFileCancel = {
  "type"    : "cancel",
  "file_id" : bstr(16)
}

GroupFilePause = {
  "type"    : "pause",
  "file_id" : bstr(16)
}

GroupFileResume = {
  "type"      : "resume",
  "file_id"   : bstr(16),
  "resume_from" : uint64            -- Chunk index to resume from
}
```

### 10.4 Out-of-Order Reassembly

Chunks MAY arrive out of order. Implementations MUST support reassembly regardless of arrival order by buffering received chunks and tracking which chunk indices have been received. **RCP-009-MUST-065**

### 10.5 Integrity Verification

1. Upon receiving the final chunk (`is_last` = true), the receiver MUST reconstruct the complete file and compute its SHA-256 hash. **RCP-009-MUST-066**
2. The computed hash MUST be compared with the `sha256` value from the GroupFileOffer. **RCP-009-MUST-067**
3. If the hashes do not match, the receiver MUST discard the file **RCP-009-MUST-068** and SHOULD notify the user of a transfer integrity failure. **RCP-009-SHOULD-007**
4. Hash comparison MUST use constant-time comparison (the `subtle` crate) to prevent timing side channels. **RCP-009-MUST-069**

### 10.6 Resume Support

If a transfer is interrupted, the sender MAY resume by retransmitting from a given chunk index. **RCP-009-MAY-003** Recipients track received chunks and can request resumption by sending a GroupFileResume with `resume_from` set to the first missing chunk index.

## 11. Security Considerations

### 11.1 Sender Key Forward Secrecy Limitations

Sender keys provide a weaker form of forward secrecy compared to the Double Ratchet. Because there is no Diffie-Hellman ratchet in the sender key chain, compromise of a chain key reveals all future messages until the next key rotation. Mandatory key rotation (§7.1) and recommended periodic rotation (§7.2) mitigate this limitation. Implementations MUST enforce the rotation requirements. **RCP-009-MUST-070**

### 11.2 Key Rotation on Member Removal

When a member is removed from a group, key rotation is REQUIRED (§7.1). All remaining members MUST generate new sender keys and distribute them. Failure to rotate keys after member removal would allow the removed member to continue decrypting group messages.

### 11.3 Admin Operation Authentication

All GroupOperations MUST be signed by an admin's Ed25519 identity key (§6.3). Recipients MUST verify both the signature and the admin status of the signer before applying any operation. Unsigned or improperly signed operations MUST be discarded. **RCP-009-MUST-071**

### 11.4 Group Membership Confidentiality

Group membership is hidden from non-members and from the network:

1. SenderKeyDistribution messages are sent via pairwise encrypted Double Ratchet sessions, not broadcast.
2. GroupOperation messages are distributed via gossip only among group members.
3. Group metadata (name, member list, roles) is encrypted and accessible only to current members.
4. Relay nodes see only standard encrypted cells and cannot determine whether traffic is group-related or 1:1.

### 11.5 No Sender Key for Media Streams

Group calls deliberately avoid sender keys for media encryption. Real-time media streams use pairwise SRTP keyed from Double Ratchet sessions (§9.1). This preserves post-compromise security: if a participant's key material is compromised and later recovered, the Double Ratchet's DH ratchet ensures that future media sessions are secure.

### 11.6 Screen Share Indistinguishability

Screen sharing in group calls uses the same `VIDEO` (0x08) message type and pairwise SRTP contexts as camera video (§9.7.3, RCP-007 §6.7). The `MediaSource` field is inside the encrypted payload. Network observers and relay nodes cannot determine whether a participant is sharing their screen or transmitting camera video. The single-sharer policy (§9.7.1) and one-stream-per-user rule (RCP-007 §6.7.2) ensure that screen sharing does not alter observable traffic patterns.

### 11.7 Replay Protection

The monotonically increasing chain index (§5.8) provides replay protection for sender key messages. Implementations MUST track processed chain indices per sender and reject duplicates. For group operations, the monotonic version field (§6.4) provides equivalent protection.

### 11.8 Memory Exhaustion Mitigation

The MAX_SKIP limit of 1000 (§5.7) prevents an attacker from forcing a recipient to derive and store an unbounded number of skipped message keys. An attacker who sends a message with chain_index far ahead of the expected index cannot force more than 1000 key derivations. As clarified in §5.7 item 2, exceeding MAX_SKIP is a **resource-management** outcome, not a security signal — implementations MUST NOT penalize senders who exceed it via peer scoring.

### 11.9 Zeroization

All sender key state -- including chain keys, message keys, signing private keys, and skipped message keys -- MUST implement `Zeroize` and `ZeroizeOnDrop` (from the `zeroize` crate). **RCP-009-MUST-072** When a sender key is rotated or a member leaves a group, the old key material MUST be zeroized immediately. **RCP-009-MUST-073**

The `panic_wipe` handler MUST clear all group state, including all sender key chains, group metadata, and buffered file transfer state. **RCP-009-MUST-074**

### 11.10 Group Size Limits

Group size limits prevent resource exhaustion:

- **Text and file transfer**: Maximum 256 members. Each message requires N-1 relay circuit transmissions; 256 is the maximum practical group size.
- **Voice and video calls**: Maximum 8 participants. Full-mesh at 8 participants requires 28 pairwise circuits; beyond this, bandwidth and processing costs become prohibitive.

Implementations MUST enforce the 256-member text/file limit. **RCP-009-MUST-075** Implementations MUST enforce the 8-participant call limit. **RCP-009-MUST-076** Operations that would exceed either limit MUST be rejected. **RCP-009-MUST-077**

## 12. Wire Format Diagrams

### 12.1 SenderKeyMessage Layout

```
+-----------------------------------------------+
| SenderKeyMessage                               |
+-------------------+---------------------------+
| Field             | Size                      |
+-------------------+---------------------------+
| chain_index       | 4 bytes (uint32, BE)      |
+-------------------+---------------------------+
| ciphertext_len    | 4 bytes (uint32, BE)      |
+-------------------+---------------------------+
| ciphertext        | variable (ciphertext_len) |
+-------------------+---------------------------+
| alg               | 1 byte (RCP-002 §12)      |
+-------------------+---------------------------+
| signature         | 64 bytes (Ed25519)        |
+-------------------+---------------------------+

Total: 73 + ciphertext_len bytes
```

### 12.2 SenderKeyDistribution Layout

```
+-----------------------------------------------+
| SenderKeyDistribution                          |
+---------------------+-------------------------+
| Field               | Size                    |
+---------------------+-------------------------+
| sender_peer_id      | 32 bytes                |
+---------------------+-------------------------+
| chain_key           | 32 bytes                |
+---------------------+-------------------------+
| chain_index         | 4 bytes (uint32, BE)    |
+---------------------+-------------------------+
| alg                 | 1 byte (RCP-002 §12)    |
+---------------------+-------------------------+
| signing_public_key  | 32 bytes                |
+---------------------+-------------------------+

Total: 101 bytes (fixed)
```

### 12.3 GroupOperation Layout

```
+-----------------------------------------------+
| GroupOperation                                 |
+-------------------+---------------------------+
| Field             | Size                      |
+-------------------+---------------------------+
| group_id          | 32 bytes                  |
+-------------------+---------------------------+
| version           | 8 bytes (uint64, BE)      |
+-------------------+---------------------------+
| op_type_len       | 2 bytes (uint16, BE)      |
+-------------------+---------------------------+
| op_type           | variable (UTF-8 string)   |
+-------------------+---------------------------+
| payload_len       | 4 bytes (uint32, BE)      |
+-------------------+---------------------------+
| payload           | variable (CBOR-encoded)   |
+-------------------+---------------------------+
| alg               | 1 byte (RCP-002 §12)      |
+-------------------+---------------------------+
| admin_id          | 32 bytes                  |
+-------------------+---------------------------+
| signature         | 64 bytes (Ed25519)        |
+-------------------+---------------------------+
```

## 13. Cross-Protocol References

| Spec | Relationship |
|------|-------------|
| RCP-001 (Wire Protocol) | GROUP_TEXT (0x0C), GROUP_CALL_SIGNAL (0x0D), GROUP_FILE_OFFER (0x0E), GROUP_FILE_CHUNK (0x0F), GROUP_FILE_CONTROL (0x10), SENDER_KEY_DISTRIBUTION (0x11) message types are allocated by this spec and registered in RCP-001 §3.4. MessageFlags bit 0x10 indicates group messages. Nonce scheme `N-SENDERKEY` defined in RCP-001 §9 governs §5.4. |
| RCP-002 (Handshake) | Pairwise Double Ratchet sessions established via RCP-002 are used to distribute sender key material (§5.2) and to derive SRTP keys for group call media (§9.1). The `alg` of §5.2, §5.6 and §6.2 is RCP-002 §12's signature algorithm identifier (MUST-084). |
| RCP-004 (Relay Circuit) | All group traffic flows through 3-hop onion circuits. Group messages are indistinguishable from 1:1 messages at the relay layer. |
| RCP-005 (Gossip Mesh) | GroupOperations are distributed via gossip with GossipPayloadType 0x04 (§6.5). |
| RCP-006 (Traffic Shaping) | Group call circuits use MediaCall bandwidth mode (RCP-007 §8) for real-time media streams. |
| RCP-007 (Media & File) | Group calls reuse the SRTP key derivation (RCP-007 §§5.2, 6.6) and codec negotiation (RCP-007 §5.3) mechanisms for pairwise media streams within the full-mesh topology. |
