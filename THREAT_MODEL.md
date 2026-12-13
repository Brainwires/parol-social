# RTCI Chat Threat Model

### Version: 1.0 (outline, M2)
### Date: 2026-12-07
### Supersedes: version 0.2 ([docs/archive/THREAT_MODEL-0.2.md](docs/archive/THREAT_MODEL-0.2.md))

This is the threat model of the repositioned RTCI Chat: a general-purpose, decentralized,
end-to-end encrypted system for calls, messages, files and data channels. Version 0.2 modelled a
censorship-circumvention tool against national firewalls and global observers; those adversaries
now appear only in Appendix A, which says what the experimental `hardened` mode does and does not
do.

M0 fixes the structure, the adversaries, the stated non-goals and the metadata statement. Each
section gains its detailed analysis with the milestone that builds the mechanism (noted per
section). Where the code does not yet do what a section describes, the section says so; the
current state of the code is in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). Nothing
here has been audited; a third-party audit of the E2EE layer, SFrame keying and the relay / SFU
trust boundary is planned before 1.0.

---

## 1. System and assets

**Components.** Clients (GPUI desktop, the PWA, later mobile shells), each holding device keys;
home relays (signaling over `/ws` only, in the default signaling-only profile; store-and-forward,
federation, directory and TURN credentials in the opt-in relay profile, RCP-001 §10.5); TURN
servers (coturn until a Rust one; the reference clients use only one the user runs or rents,
RCP-001-MUST-082); SFUs hosted by relays (M2); the update channel.

**Assets, in order.**
1. Content: messages, files, call media, application data-channel payloads.
2. Keys: the account Ed25519 key, device keys, session / ratchet state, MLS group state (M2).
3. The social graph: who is a contact of whom, who is in which group or call.
4. Activity metadata: when a device is online, with whom it exchanges traffic, how much.
5. Integrity of the software a user runs (releases, updates, dependencies).

**Identity.** `PeerId = SHA-256(account Ed25519 public key)`. No phone number, email or username
exists anywhere. Contacts are added by QR code or pairing code (RCP-003) and verified by safety
number. From M2 the account key signs a versioned device list; contacts verify it against the
`PeerId` they already trust (RCP-014, draft). The account key lives only on the devices the user
marks link-capable; every other device holds a device key the account key certified.

## 2. Security goals (default mode)

| Goal | Mechanism | From |
| --- | --- | --- |
| Confidentiality and integrity of messages | X3DH + Double Ratchet (RCP-002), one session per pair of devices (RCP-014); MLS (RFC 9420) for groups, then for 1:1 | M1 / M2 / M4 |
| Confidentiality of 1:1 and mesh call media | DTLS-SRTP with certificate fingerprints carried in E2EE call signals, so the session authenticates them | M1 (RCP-011) |
| Confidentiality of SFU call media | SFrame (RFC 9605) on whole encoded frames, keys from the MLS exporter per epoch and sender | M2 (RCP-013) |
| Confidentiality and integrity of files | Per-file key in the E2EE offer; 64 KiB ChaCha20-Poly1305 STREAM records; SHA-256 check | M1 (RCP-010) |
| Forward secrecy and post-compromise security | Ratchet (1:1, per device pair), MLS epochs (groups) | M1 / M2 |
| Post-quantum confidentiality of sessions (harvest now, decrypt later) | PQXDH: ML-KEM-1024 pre-keys in every bundle, the KEM secret in the handshake KDF (RCP-002 §11); a sparse ML-KEM-1024 ratchet for post-compromise security within a session (RCP-015); no session in a backup. Call media between two native clients: DTLS 1.3 with the hybrid `SecP384r1MLKEM1024` (RFC 10024), which the engine (the pinned `rtci`, 0.7.0 in `Cargo.lock`) offers first at RTCI Chat's setting, and which a callee requires when its caller lists `pq-dtls` (another native client), so such a call fails rather than key classically; a call with a browser peer is as the browser's DTLS is, and is not claimed. Section 8 | implemented for sessions (native and web clients) and for call media between native clients; not claimed for call media with a browser peer |
| Membership integrity | MLS commits ordered by a sequencing relay; clients refuse forks; signed room admission tokens | M2 |
| Device loss handling | At-rest encryption keyed from the OS keychain; remote unlink issues a device list without the device, after which nothing is encrypted to it (RCP-014; in `rtci-chat-core`, not yet offered by the native client) | M1 / M2 |
| Software integrity | Signed releases and update manifests (Ed25519), reproducible builds, `cargo-deny` licence / source gate | M1 (`cargo-deny` and the relay's reproducible-build check exist; desktop releases get `SHA256SUMS`, minisign signatures and macOS notarization once the keys exist, §3.5; the updater, update manifests and reproducible desktop builds are not built) |

## 3. Adversaries in scope

### 3.1 Network observer of content (L-ADV)
Anyone on the path: Wi-Fi operator, ISP, a hostile network. Can read, drop, delay, replay and inject
packets. **Must not** learn content or forge messages, media or files. **Can** see IP addresses,
timing, volume, that RTCI Chat is in use, and which relay and TURN servers a device talks to.
*Detail: M1 (RCP-010, RCP-011).*

### 3.2 Compromised relay, TURN server or SFU (R-ADV)
A server the user did not choose to trust, or one that was compromised. A home relay sees the
`PeerId`s its clients exchange envelopes with, their IPs and timing. A TURN server sees both peers'
addresses and traffic volume. An SFU (M2) sees who is in a room, RTP headers, packet sizes and
timing, never media. **Must not** read content, impersonate a participant, add itself to a group or
room, or fork a group's history unnoticed. **Can** deny service, drop or delay traffic, and log
metadata. *Detail: M2 (SFU trust boundary, commit sequencing, RCP-012 / RCP-013).*

A relay's **TLS edge** is part of this adversary. rtci.chat sits behind Cloudflare, which
terminates TLS for `/`, `/pwa/` and `/ws` and reaches the relay host through a tunnel: Cloudflare
sees everything the relay sees (every client's IP address and every RCP-001 §10 signaling frame in
plaintext, PeerIds, device ids and public keys, and the SDP of each data connection with its
candidate addresses and DTLS fingerprints), and could alter frames the way a compromised relay
could. The same limits hold for it: it cannot read content, which is end-to-end encrypted, and a
substituted DTLS fingerprint fails the channel binding (RCP-001 §10.5.1). A relay someone else
runs has whatever edge its operator chose. What rtci.chat and its operator keep is in
[PRIVACY.md](PRIVACY.md).

A relay **must not** be able to register a client's `PeerId` at another relay: the answer to a
relay's register challenge is signed for the `host:port` the client dialed and a relay accepts
only its own names (RCP-001 §10.7). A party with no socket on a relay **must not** learn from it
who is online: a signaling-only relay answers no HTTP request about presence, and a relay-profile
relay answers only signed requests from its federation peers and its own registered peers
(RCP-008 §10.8). A party that registers an identity of its own on a relay can still learn whether
a `PeerId` it knows is online there; registration is free.

### 3.3 Malicious group member
A legitimate member who misbehaves. Can read what the group can read while a member, and share it.
**Must not** forge other members' messages or media, keep reading after removal (at the next
epoch), or split the group's view of membership. *Detail: M2.*

### 3.4 Compromised or stolen linked device (D-ADV)
Reduced in scope from version 0.2. RTCI Chat encrypts data at rest with a key held by the OS
keychain. The protocol lets a link-capable device unlink another (RCP-014 §7, implemented in
`rtci-chat-core`); once unlinked it decrypts nothing new. The native client does not offer unlink
yet.
"Delete all data on this device" erases local state. A device that is unlocked and in the
attacker's hands while linked exposes what it holds. A device that does not hold the account key
cannot put itself back on the device list, and a compromised link-capable device (which does) is
detected by the "new device added" notice every contact and sibling shows (RCP-014 §15).
*Detail: M1 (storage), M2 (unlink, RCP-014).*

As built in M1 (`rtci-chat-store`): the identity secret, ratchet sessions, contacts, history and
the sender queue are in one SQLCipher database (every page encrypted and authenticated, the
write-ahead log included); its random 256-bit key is in the OS keychain. An attacker with the
disk but not the user's login (a powered-off or locked device, a backup, a copied profile
directory) learns the database's size and that RTCI Chat was used, not its content. An attacker
who runs code as the logged-in user can ask the keychain for the key: that case is the unlocked
device above. Headless installations without a keychain service keep the key in an owner-only
file next to the database (an explicit setting, never a silent fallback), which protects nothing
once the directory is copied. Deleting all data removes the key first, then the files; on flash
storage old blocks may persist until reused, but without the key they are noise. SQLCipher's
cipher is a C library (CommonCrypto, or OpenSSL's libcrypto), outside the pure-Rust E2EE layer.

As built for linking (RCP-014 §6, native client): the new device shows a link code (a QR code or
its text) that carries its device key and a fresh link secret, works once and only while its
screen is open, and is refused when more than 30 minutes from its timestamp (MUST-027, -029,
-098). The two devices prove knowledge of the secret to each other and then show a short
authentication string that the user must confirm on **both** screens (MUST-038, -039); a mismatch
or ten minutes without confirmation erases the attempt (MUST-040). Only then is an own-device
PQXDH session opened on the confirmed keys (MUST-112), and the grant, the account secret key
included when and only when the new device is made link-capable (MUST-042), travels inside that
session. A relay forwards the exchange and sees the new device's provisional `PeerId`
(`SHA-256` of its device key) and the timing, never the link secret or the grant. Someone who saw
the code (on the screen, or where it was pasted) can try to answer it first, but the code works
once and the SAS comparison on both screens is the step that catches a linker that reached the
wrong device (RCP-014 §15).

The web app has no OS keychain to rely on (`docs/web-port/at-rest.md`). It seals every row of
its IndexedDB database with AES-256-GCM under a WebCrypto key that script cannot export; the
key is stored in the same browser profile. That stops what reads the database as data, and only
partly stops an attacker who copies the whole profile (how well depends on the browser). The
protection against a seized device in a browser is the optional passphrase: with it the profile
holds no key, only one wrapped under Argon2id (64 MiB, 3 passes) of the passphrase, and the app
asks for it at every start. Neither protects against script running in the app's origin (a
compromised server serving a changed app): section 3.5 and the Content-Security-Policy are the
defences there. A forgotten passphrase is not recoverable; an encrypted backup file
(`docs/web-port/backup.md`) is the person's own safeguard against losing the device.

### 3.5 Malicious update channel and supply chain
A compromised build host, release server, dependency or update feed. Releases and update manifests
are signed with a key held offline; clients verify before installing; builds are reproducible;
dependencies are pinned with lockfiles, licence- and source-checked by `cargo-deny`, and the
realtime engine is the released `rtci` crate from crates.io, its exact version pinned in
`Cargo.lock`, never a git branch; RTCI Chat carries no engine patches. Code signing:
macOS Developer ID and notarization; Windows builds ship unsigned until an Authenticode
certificate exists. **What exists** for the desktop app (`apps/desktop/release/README.md`): a
release workflow that builds Linux, macOS and Windows packages from a clean checkout on a version
tag, writes `SHA256SUMS` and signs every file with an Ed25519 minisign key into a draft release,
and a manual step on a Mac that signs the macOS app with Developer ID (hardened runtime, camera
and microphone entitlements only), notarizes and staples it. Signatures and notarization start
once the signing key and the Apple Developer ID exist (until then the draft says it is
unsigned); the key is held by the maintainer and in the repository's CI secrets, not offline.
**Not built yet:** an updater and a signed update manifest (users download and verify releases
themselves), client-side verification before install, reproducible desktop builds (nothing
compares two builds), and Windows code signing. `cargo-deny` and a reproducible-build check of
the relay artefacts (`Dockerfile.release`) run in CI. *Detail: M1 (packaging and updater).*

## 4. Explicit non-goals of the default mode

The default mode does **not** provide:
- **Traffic-analysis resistance.** Timing and volume are visible to the network and to servers.
- **Hiding that RTCI Chat is in use.** Its relays, TURN servers and protocols are recognisable.
- **Censorship circumvention.** A network that blocks the relays blocks RTCI Chat.
- **Coercion resistance.** A user forced to unlock a device exposes what it holds; there is no
  decoy mode in the desktop client.
- **Deniability.** The Double Ratchet's deniability lasts only while 1:1 uses it; MLS (M4) signs
  messages, so it goes.
- **Protection from a compromised endpoint.** Malware on a device sees what the user sees.

## 5. Metadata statement

Stated exactly, for the default mode:
- **A signaling-only relay (the default profile)** learns each client's `PeerId`, IP address and
  online times, and the `PeerId`s it forwards offers, answers and ICE candidates between, with
  their timing; the data connection's offer and answer cross it in plaintext (their candidates
  name the two ends' addresses; RCP-001 §10.5.1 binds their DTLS fingerprints into the session).
  No envelope transits it.
- **A relay-profile relay** (`SIGNALING_ONLY=0`) learns the same, and the `PeerId`s it
  exchanges envelopes with (sender and recipient of each envelope it routes or stores), with
  envelope sizes to the bucket and no finer (256, 1024, 4096 or 16384 bytes: the padding is
  inside the AEAD, RCP-001 §3.6 v0.23, so the ciphertext length is a function of the bucket and
  of the headers the relay reads anyway; media and bulk transfers are not padded), timing, and
  the cleartext header of each envelope: the message type (`msg_type`, RCP-001 §3.4: text,
  control, call signal, file transfer, device list, and so on, unless the sender hides it with
  decoys under RCP-001 MAY-001), the coarsened timestamp, the TTL and hop count, and the
  `source_hint` when a sender sets one (the reference clients set it only on the bootstrap
  envelope, RCP-001 MUST-063).
  **Sealed sender (RCP-016, draft; library & relay storage implemented, not yet wired into
  default clients):** RCP-016 specifies a hybrid post-quantum (`X25519` + `ML-KEM-1024`,
  `ChaCha20-Poly1305`) outer envelope (`rtci-chat-crypto::sealed_sender`) with mandatory bucket
  padding (`[256, 1024, 4096, 16384]` bytes) and an account-signed `SenderCertificate` inside
  the AEAD, paired with an opaque hardened mailbox (`rtci-chat-relay-server::storage::SealedMailboxStore`)
  supporting blinded mailbox routing (`HMAC-SHA256`), sender-anonymous `DeliveryAuthToken` spam
  gating, zero-on-pop/expire hygiene, and optional encrypted-at-rest persistence. When clients
  and relay HTTP/WebSocket handlers adopt RCP-016 on relay-profile paths, the relay will see
  only `mailbox_target`, `delivery_key_id`, ephemeral KEM material, bucketed ciphertext length,
  timing, and an opaque delivery token — never `sender_peer_id`, `source_hint`, `msg_type`, or
  unpadded length. Until wired into the reference clients, the default relay-profile statement
  above still holds verbatim.
- **A relay of either profile**, with multi-device accounts (RCP-014), also learns which devices
  of an account register (their device ids and public keys,
  so an upper bound on the device count), when each is online, and which device each frame it
  routes is for; never a device's label, the device list or which device is link-capable
  (RCP-014 §16).
- **A federated relay** forwarding an envelope learns the same for that envelope.
- **The relay's TLS edge** (for rtci.chat, Cloudflare) learns everything the relay learns
  (§3.2). rtci.chat's own logs: [PRIVACY.md](PRIVACY.md) (an abuse access log of IP, time,
  path and user agent kept 14 days; the container log, which names no `PeerId`).
- **A STUN server** learns the public address and port of each device that asks it, and when.
- **A TURN server** learns both endpoints' addresses and the traffic volume and timing of each
  connection it relays (messages and files as well as calls).
- **An SFU** learns room membership by connection, RTP headers (SSRCs, sequence numbers,
  timestamps, header extensions such as audio level), packet sizes and timing.
- **Contacts you connect to** (the data channel for messages and files, and calls) learn your IP
  address unless you set your own TURN server with relay-only on (Settings, "Relay through my own
  TURN server"; `TurnSettings::relay_only`); the relay offers no TURN server and the apps have
  none built in ([TURN-SELF-HOST.md](TURN-SELF-HOST.md)).
- **Nothing outside the devices** learns content, contact names, or the account key.

## 6. Trust boundaries

| Boundary | Inside | Outside | Detail |
| --- | --- | --- | --- |
| Device | Keys, plaintext, local database | Everything else | M1 |
| E2EE session / MLS group | Members' devices | Relays, SFUs, TURN, network | M1 / M2 |
| Media path | Encoder and decoder at the endpoints | Packetizer clear ranges, SFU, TURN | M1 / M2 |
| Relay | Its own logs and metadata | Content (ciphertext only) | M2 |
| Relay TLS edge (rtci.chat: Cloudflare) | The same metadata as the relay: IPs, signaling frames, SDP | Content (ciphertext only) | [PRIVACY.md](PRIVACY.md) |
| Update channel | Signing key (offline) | Release hosting, CDN | M1 |

## 7. Analysis to come (per milestone)

- **M1:** STRIDE per component for `rtci-chat-rtc`, RCP-010 and RCP-011; signaling authentication
  of DTLS fingerprints; ICE / TURN policies (the user's TURN server and relay-only); storage and
  keychain; updater.
- **M2:** devices (RCP-014: signed device lists, linking, unlink, the relay's per-device view);
  MLS for groups (commit sequencing, fork refusal, failover); SFrame key schedule and
  clear ranges; SFU admission tokens; a test relay that logs everything it can see, with the check
  that it yields no plaintext media or message bytes.
- **M3:** screen capture permission flows and what a shared screen exposes.
- **Post-quantum sessions** (RCP-002 §11 PQXDH, RCP-015 ratchet; implemented, section 8 states
  what they protect): analysis still owed of the downgrade paths, the held-message bound and the
  decapsulation-key window; ML-KEM in the audit's scope.
- **M4:** 1:1 on MLS; fuzzing of every parser added in M1..M3; the audit's findings and fixes.

## 8. Post-quantum

**The adversary.** One who records traffic today and, later, has a cryptographically relevant
quantum computer: it then solves the discrete logarithm on Curve25519 (X25519, Ed25519) and
factoring, but not module-lattice problems (ML-KEM-1024, FIPS 203, security category 5), and it
gains nothing against 256-bit symmetric keys that matters here. "Harvest now, decrypt later" is
the attack: everything it recorded that was protected by X25519 alone becomes readable then.
Authentication is different: a signature made today was checked today, and a forgery the
adversary could make later does not change what happened; so Ed25519 identity keys, device
certificates, device lists and pre-key signatures are not where this adversary bites. ML-DSA for
them is future work, needed before that computer exists, not before it is used on recordings.

**What is post-quantum, exactly.** Four things, and only these:

1. **Handshake confidentiality against harvest-now-decrypt-later.** Every session a client of
   this revision makes with a post-quantum bundle is established by PQXDH (RCP-002 §11): the
   session secret `SK` is the KDF of the four X25519 values *and* an ML-KEM-1024 shared secret,
   so a recording of the handshake and of everything under the session stays unreadable to an
   adversary who later breaks X25519 but not ML-KEM. Every bundle a client of this revision
   publishes is post-quantum (the native client's device bundles, the bundle of every RCP-003
   pairing, the web client's), and the signed pre-keys rotate every 7 days with the previous
   generation answered for one more and deleted after two (RCP-002 §6.4, §11.9), which bounds
   what a later theft of a last-resort decapsulation key exposes.
2. **Post-compromise security of the ratchet, post-quantum, through epochs.** In such a session
   the RCP-015 ratchet runs beside the Double Ratchet: every message key is the KDF of the
   Double Ratchet's key and an epoch key that chains fresh ML-KEM-1024 secrets, one epoch per
   round trip, at least every 50 messages or 24 hours. An attacker who copied a device's
   session state, and later breaks X25519, loses the session again at the next epoch it did not
   watch; the Double Ratchet alone would heal only against a classical attacker.
3. **Nothing in a backup undoes either.** No session state, classical or post-quantum (epoch
   keys, decapsulation keys, pending ciphertexts), is written to a backup (RCP-015-MUST-023,
   RCP-014-MUST-084): the native client has no backup, and the web app's backup file (format 2,
   `docs/web-port/backup.md`) holds none; a restored device pairs again with each contact.
4. **Call media between two native clients.** The SRTP keys of a call come from the call
   connection's DTLS handshake, not from the session. The realtime engine pinned here, `rtci`
   0.8.3 (`Cargo.lock`) on its default ring provider, negotiates DTLS 1.3; RTCI Chat turns on its
   `with_prefer_post_quantum_1024` setting, so the engine offers the hybrid group
   `SecP384r1MLKEM1024` (RFC 10024: ML-KEM-1024 with P-384 ECDH, code point 0x11ED) first, with
   a key share, and `X25519MLKEM768` (ML-KEM-768 with X25519, 0x11EC) second, also with a share.
   Two native clients therefore key their calls with `SecP384r1MLKEM1024`, the KEM parameter set
   RTCI Chat's own handshake and ratchet use (below), and media recorded today stays unreadable
   to an adversary who later breaks the elliptic curve but not ML-KEM. RTCI Chat does not change
   the engine's DTLS versions or provider. TURN over TLS and over DTLS, where the setting applies
   too, are not used (a user's TURN server is `turn:` over UDP).
   Between two native clients the classical fallback is also closed: every native client lists
   `pq-dtls` in its call `offer` and `answer` (RCP-011-MUST-038), and a callee whose caller lists
   it requires a hybrid key exchange (`AppConfig::require_pq_calls`, on by default;
   `RtcConfig::require_post_quantum`, the engine's `with_require_post_quantum_key_exchange`
   since 0.6.9; RCP-011-SHOULD-009): DTLS 1.3 only with the two hybrids alone, so a handshake
   that would key with a curve, or fall back to DTLS 1.2, fails and the call with it. The
   feature list travels inside the end-to-end session, so the path cannot strip it. Only the
   callee can require it: the caller makes its offer before it learns whether the callee is a
   native client, and the web app (the PWA) is a browser whose WebRTC DTLS is 1.2 with no
   hybrid, so a caller that required it would fail every call to the web app; the callee's
   requirement is enough to settle the one handshake. A call with the web app lists no
   `pq-dtls` and keeps the fallback.

**What is not post-quantum.**

- **Signatures and authentication.** Identity keys, account and device keys, device
  certificates, device lists, pre-key signatures, safety numbers and the SAS rest on Ed25519,
  which stays classical. That does not expose recordings (a signature checked today cannot be
  forged into the past, and `SK` does not come from the signatures), but an adversary with the
  quantum computer could impersonate from then on. ML-DSA is future work. What is in place for
  it (RCP-002 §12, December 2026): every signed format of RCP-002, RCP-014 and RCP-001 §10.7
  (the device certificate, the device list, the register messages, the identity rotation
  payload) names the algorithm of the keys it carries with a one-byte `alg`, and every
  post-quantum bundle and handshake names its KEM with `kem_id`, each under the signature or
  the associated data of its object; a verifier refuses a value it does not know before any
  cryptographic operation, and nothing is negotiated. Adding ML-DSA, SLH-DSA or a non-lattice
  KEM is a new value and the verifiers that know it, not a new format per object. The
  identifiers are not a downgrade surface: changing one changes signed or authenticated bytes.
  The RCP-008 federation and descriptor signatures and the RCP-009 sender-key and group formats
  do not carry `alg` yet; the relay and authority keys are the longest-lived roots and the
  first that should move, with a dual (ML-DSA plus SLH-DSA) form still to be specified.
- **Calls and media with a browser peer.** The SRTP keys of a call come from the call
  connection's DTLS handshake, not from the session. Between two native clients that handshake
  is post-quantum (the call media row below); with a browser peer (the web app) it is whatever
  the browser's DTLS stack negotiates: the engine on the native side sends key shares for
  `SecP384r1MLKEM1024` and `X25519MLKEM768`, so a browser that has only the latter takes it with
  no HelloRetryRequest, takes `X25519MLKEM768` when the browser offers it as the DTLS client, and
  otherwise ends on the browser's classical group (ECDHE on P-256 or X25519, in DTLS 1.3 or 1.2;
  as the DTLS client the native side then costs one HelloRetryRequest for that curve, which it
  no longer sends a share for). RTCI Chat makes no claim for that case. The engine reports the
  group (`tlsGroup`, `RTCStatsReport::tls_group`, since `rtci` 0.6.6); neither client shows it
  yet. The
  call's signals (offers, answers, ICE) travel in the session and are as protected as it is.
  Authentication of the call is the certificate fingerprints in those signals, which stays
  classical (as above).
- **Groups, MLS and SFrame.** RCP-009 sender keys are carried in pairwise sessions, so a group
  key is as protected as the weakest session that carried it, and the sender-key chain adds no
  post-quantum freshness; MLS (RCP-012) and SFrame (RCP-013) are not built, and no key of
  either derives from a post-quantum session today.
- **A session that a peer's classical bundle made**, under the `pq_policy` setting `allowed`
  (below).

**Per path (RCP-002 §11 and RCP-015 are implemented in the native and web clients; the per-contact
policy override of RCP-002-MAY-005 is not):**

| Path | Post-quantum? | Why |
| --- | --- | --- |
| 1:1 and device-pair sessions: messages, control, file offers (RCP-001/-002) | **Yes** when the handshake was PQXDH (the responder's bundle carried ML-KEM-1024 pre-keys, which every bundle a client of this revision publishes does); the session's kind is recorded with its state and shown per device (`SessionView`, `ContactView::classical_session`) | `SK` mixes an ML-KEM-1024 shared secret with the four DH values (RCP-002 §11.4); every message key is the KDF of the Double Ratchet key and an epoch key that chains ML-KEM secrets (RCP-015 §4). A compromise of a device heals, post-quantum, within one RCP-015 epoch (50 messages or 24 h). |
| Same, when a peer published only classical bundles | **No**, and only if the user set `pq_policy` to `allowed` (a stored setting: `AppHandle::set_pq_policy`, the web engine's `setPqPolicy`); the session is shown as classical and is never upgraded in place; when that device's bundle turns post-quantum, the classical session is closed and a PQXDH one made (RCP-002-SHOULD-014) | RCP-002 §11.7. The default is `required`: no session, and the user is told (`AppEvent::NoPostQuantumKey`). A change back to `required` tears no existing classical session down (its kind is fixed for its lifetime, MUST-060) but marks it below the policy (`SessionView::below_policy`). A stripped bundle fails verification (§11.2) and a device the account's list marks `pq` is never accepted classical (RCP-002-MUST-061). A classical `HandshakeInit` against this client's post-quantum bundle is refused (MUST-058), so a peer of a revision before RCP-002 §11 can pair only as the responder and only under `allowed` (RCP-014 §9.7). |
| File contents (RCP-010) | As the session: the file key travels in the offer | The records are ChaCha20-Poly1305 under a 256-bit key; what the adversary needs is the key, which the session carried. |
| Call media (RCP-011) between two native clients | **Yes**: DTLS 1.3 whose key exchange is `SecP384r1MLKEM1024` (RFC 10024: ML-KEM-1024 and P-384 ECDH; code point 0x11ED), which both sides offer first, so the SRTP keys DTLS exports do not rest on the elliptic curve alone; the call signals are as protected as the session | `rtci` 0.8.3 (crates.io, tag `v0.8.3`; `with_prefer_post_quantum_1024` since 0.6.7) on its default ring provider, with `SettingEngineBuilder::with_prefer_post_quantum_1024` on (`rtci-chat-rtc`), and on the callee of a caller that lists `pq-dtls` `with_require_post_quantum_key_exchange` too (0.6.9; RCP-011 section 5.2), so no classical or DTLS 1.2 fallback between native clients: the DTLS 1.3 groups `[SecP384r1MLKEM1024, X25519MLKEM768, P-256, X25519, P-384]` with key shares for the two hybrids, and a server that takes the first of the client's groups it has a share for. RTCI Chat sets neither the DTLS versions nor the provider (DTLS 1.2 to 1.3, 1.3 preferred). The ClientHello is three datagrams (two before). Checked in virtual time by `rtci-chat-simnet`'s `the_call_negotiates_dtls_1_3_with_the_hybrid_key_exchange` (the engine's `tlsVersion` "FEFC" and `tlsGroup` "SecP384r1MLKEM1024" on both peers; the ServerHello's `key_share` 0x11ED read off the wire; no HelloRetryRequest; a three-datagram ClientHello), and with the callee requiring the hybrid by `a_callee_that_requires_the_hybrid_still_keys_with_secp384r1mlkem1024`; the conformance test of RCP-011-SHOULD-009 runs the same on two real connections. |
| Call media (RCP-011) with a browser peer (web app) | **Not claimed**: as the browser's DTLS negotiates; the call signals are as protected as the session | The native side offers `SecP384r1MLKEM1024` and `X25519MLKEM768`, each with a share, and accepts either: a browser that has `X25519MLKEM768` gets it with no HelloRetryRequest; one that offers neither gets a classical group. |
| TURN (the user's own server) | **No**; it carries what is already encrypted end to end (DTLS-SRTP, the data channel) | `turn:` over UDP only; TURN over TLS is not used. |
| The relay's TLS (the `/ws` connection, HTTP) | **Native clients: the hybrid is offered first.** The app's TLS (the relay WebSocket and its HTTPS requests) runs on the engine's ring provider (`rtci-dtls` 0.8.3 `ring_crypto_provider`), key exchange groups `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`, with key shares for X25519MLKEM768 and for X25519 (the hybrid's X25519 half); a server without the hybrid takes the X25519 share with no HelloRetryRequest and the connection is classical (X25519). `X25519MLKEM768` stays first here, not `SecP384r1MLKEM1024` as in calls: the rtci.chat edge (Cloudflare) negotiates X25519MLKEM768 and refuses SecP384r1MLKEM1024 offered alone (handshake_failure; checked 2026-12-05 with OpenSSL 4.1.1, as was X25519MLKEM768), so preferring 1024 would add 1665 bytes to every ClientHello and gain nothing there. The tunnel from the edge to the relay host is post-quantum only since 2026-12-04. A relay someone else runs is as its TLS is. The web app's TLS is the browser's, not claimed. Irrelevant to content, which is end-to-end encrypted under it | Metadata on that link (the frames of RCP-001 §10) is protected only by TLS. Tests: `rtci-chat-app`'s `relay_socket` (the configuration's group order; an in-memory TLS 1.3 handshake negotiating X25519MLKEM768; a classical server reached on X25519 with no HelloRetryRequest). |
| Groups (RCP-009 sender keys today; RCP-012 MLS, RCP-013 SFrame, not built) | **No** today; MLS's post-quantum ciphersuites are separate work | Sender keys are distributed in pairwise sessions, so a group's keys are as protected as the weakest session that carried them, and the sender-key ratchet itself adds no post-quantum freshness. |
| Bootstrap (RCP-003) | The bootstrap secret is from a QR / passphrase, symmetric: post-quantum by nature; the bundle it carries is post-quantum under RCP-002 §11.8, made for that pairing alone and erased when it ends | — |
| Backup (web app, format 2) | No session in it, so nothing of one to break; the identity secret in it is an Ed25519 key (above) | `docs/web-port/backup.md`; RCP-015-MUST-023, RCP-014-MUST-084. |
| Identity, device certificates, device lists, pre-key signatures, safety numbers | **Classical signatures (Ed25519)**; not retroactively breakable; ML-DSA is future work | Every one of these formats (and the relay register message and the rotation payload) carries the key's algorithm identifier under the signature (RCP-002 §12, RCP-002-MUST-064), so the move needs no flag day per format. |
| At-rest storage (SQLCipher, WebCrypto AES-GCM) | Symmetric, 256-bit: unaffected | — |

**Cost and what the path sees.** A post-quantum bundle is about 3.2 KB larger, a handshake init
1.6 KB larger, and twice per RCP-015 epoch an envelope carries a 1.6 KB key or ciphertext: those
envelopes are in the 4096-byte bucket instead of the 256 one (RCP-001 §3.6, RCP-015 §8). When the
message due to carry one is a text near the 15000-byte limit, the key or ciphertext goes first, in an
empty CONTROL envelope of 4096 bytes, and the text follows in 16384 (RCP-015 §5.7): a 4096-byte
envelope right before a 16384-byte one, as a short message followed by a long one looks. A relay can count such envelopes and guess that a session is post-quantum; it already
sees sizes to the bucket (§5). Nothing else about the metadata statement changes.

**Trust in the primitives.** ML-KEM is NIST's FIPS 203 (2024); RTCI Chat's own handshake and
ratchet use its 1024 parameter set (security category 5). The implementation is pure Rust
(RustCrypto `ml-kem`, checked against NIST's ACVP known answers for FIPS 203 final), within the
E2EE layer's no-C rule (CLAUDE.md invariant 6), and unaudited, like the rest of the layer; the
planned audit covers it.

**Why ML-KEM-1024 and not 768 (RCP-002 v0.12, RCP-015 v0.4).** Until v0.11 the handshake and
the ratchet used ML-KEM-768 (category 3). The module-lattice results published around 30
November 2026 (a quantum quasi-polynomial-time algorithm from Anthropic, and subexponential
classical algorithms derived from work by OpenAI and ETH Zürich) are far from practical against
ML-KEM-768. The CIRG statement of 2026-11-30 (cirg.org/statements/1) nonetheless advises choosing
the highest security level each application can support, inside hybrid constructions. RTCI Chat's
handshake and ratchet are hybrids that can support it: Signal's PQXDH already uses the 1024
parameter set, the cost is 384 bytes more per key and 480 per ciphertext, and RTCI Chat was
pre-launch, so nothing deployed had to be carried along. The key exchanges RTCI Chat does not
define follow where their peers can: a call's DTLS between two native clients uses
`SecP384r1MLKEM1024` (ML-KEM-1024 with P-384, RFC 10024; `rtci` 0.6.7 and later), the same KEM parameter
set, and still offers `X25519MLKEM768` for browser peers; the relay's TLS keeps
`X25519MLKEM768` (ML-KEM-768 with X25519) first, the group the rtci.chat edge supports (it
refuses `SecP384r1MLKEM1024`); what those rows of the table say holds for those groups. The hybrid constructions
(the KDF of both secrets) mean a flaw in ML-KEM or its implementation leaves the classical
security exactly where it is.

---

## Appendix A: the `hardened` mode (experimental)

The onion circuits (`rtci-chat-relay::circuit`, `onion`; RCP-004), bridges and domain fronting
(RCP-008), traffic shaping and cover traffic (RCP-006) and TLS camouflage remain in the tree as an
experimental mode for **messages only, never media**. They are kept behind a `hardened` build
feature (being separated in M1; today they are built by default) and are documented as
experimental.

What it is designed to do: hide the sender's IP from the destination relay (3-hop circuits), make
relay discovery harder to block (bridges), and blur timing and size (padding, cover traffic).

What it does **not** do today: production multi-relay circuits (the relay runs a single-relay MVP
of 3 hops), constant-rate cover traffic on the PWA path, browser-grade TLS fingerprint mimicry, or
any protection for calls, which always use direct or TURN paths. It does not defend against a
national firewall operator or a global passive adversary (the adversaries of version 0.2): those
are out of scope for RTCI Chat. If the mode is still partial at M4 it is removed.

## Appendix B: Revision history

| Version | Date | Change |
| --- | --- | --- |
| 0.1 / 0.2 | 2026-04 | STRIDE model of the censorship-circumvention design (archived) |
| 1.0 (outline) | 2026-11-20 | Repositioning: new scope, adversaries, non-goals, metadata statement; `hardened` moved to Appendix A |
| 1.0 (outline) | 2026-12-04 | Devices in M2 follow RCP-014 (signed device lists, per-device Double Ratchet sessions, link-capable devices hold the account key); MLS stays for groups. §1, §2, §3.4, §5 and §7 updated; every other promise unchanged |
| 1.0 (outline) | 2026-12-04 | Post-quantum: §8 added (the harvest-now-decrypt-later adversary, what is and is not post-quantum per path once RCP-002 §11 and RCP-015 are implemented), a row in §2, an M3 line in §7. Nothing implemented yet; no other promise changes |
| 1.0 (outline) | 2026-12-04 | §8 final for the implementation: what is post-quantum (handshake confidentiality, ratchet PCS through epochs, no session in a backup) and what is not (Ed25519 authentication; call media, whose DTLS is classical with `rtci` 0.6.4 on ring; TURN; groups). The earlier row that called call media post-quantum between RTCI Chat clients is corrected |
| 1.0 (outline) | 2026-12-04 | §8 and §2: call media between two native clients is post-quantum (`rtci` 0.6.5: DTLS 1.3 with `X25519MLKEM768` offered first on the ring provider), with a test; with a browser peer it is not claimed. Replaces the statement that call media is classical with `rtci` 0.6.4. The relay-TLS row: native clients offer `X25519MLKEM768` first; the rtci.chat edge negotiates it |
| 1.0 (outline) | 2026-12-04 | §8 and §2: RTCI Chat's handshake (PQXDH) and ratchet (RCP-015) use ML-KEM-1024 (RCP-002 v0.12, RCP-015 v0.4), with the reason; relay TLS and call DTLS keep `X25519MLKEM768`. Sizes in "Cost" updated; the carrier of RCP-015 §5.7 in "Cost" |
| 1.0 (outline) | 2026-12-05 | §8 and §2: call media between two native clients is keyed with `SecP384r1MLKEM1024` (`rtci` 0.6.7, `with_prefer_post_quantum_1024`; the engine reports the group as `tlsGroup`), browser peers still get `X25519MLKEM768` with no HelloRetryRequest. The relay-TLS row: `rtci-dtls` 0.6.7's provider also sends an X25519 share (a classical server costs no HelloRetryRequest); `X25519MLKEM768` stays first because the rtci.chat edge refuses `SecP384r1MLKEM1024` (checked) |
| 1.0 (outline) | 2026-12-07 | §5: the metadata statement names what a relay reads of an envelope: the bucket and no finer (RCP-001 v0.23 moves the padding inside the AEAD; until then a relay read the ciphertext length to the byte), the cleartext `msg_type`, timestamp, TTL and `source_hint` (security review H-1, I-1) |
| 1.0 (outline, M2) | 2026-12-07 | Documentation audit: §1 and §5 distinguish the signaling-only default from the relay profile (no envelope transits the default relay; the data connection's SDP crosses it); §5 says contacts learn your address for messages and files as well as calls, unless relay-only is on with the user's own TURN server (the setting was misnamed "Always relay calls"); §3.4 states what linking a device protects (RCP-014 §6 as built) and that unlink is not offered by the native client yet; §2 and §3.5: release signing and the updater are not built, the engine comes from crates.io; the pinned `rtci` is 0.6.8; §7 now precedes §8 and its post-quantum line is "analysis owed"; the revision dates above follow the commits |
| 1.0 (outline, M2) | 2026-12-07 | §8: `rtci` 0.6.9; a native callee requires the hybrid key exchange of a caller that lists `pq-dtls` (RCP-011 v0.7, SHOULD-009), so a call between two native clients can no longer key classically; the caller cannot know its peer before its offer and the web app's DTLS is 1.2, so a call with the web app keeps the fallback. 0.6.9 also drops forged unauthenticated DTLS 1.3 records after the hellos, caps a peer's KeyUpdates, and raises its rustls / rustls-webpki floors to 0.23.46 / 0.103.16 (both lock files already had 0.23.48 / 0.103.17, which the app's relay TLS runs on) |
| 1.0 (outline, M2) | 2026-12-07 | §3.2, §5, §6: the relay's TLS edge (Cloudflare for rtci.chat) sees what the relay sees; a STUN server sees each asking device's address; what rtci.chat keeps is in PRIVACY.md (production-readiness B7) |
| 1.0 (outline, M2) | 2026-12-07 | §3.5: what the desktop release path provides (tagged builds for Linux, macOS and Windows, `SHA256SUMS` and minisign signatures in a draft release, manual Developer ID signing and notarization on a Mac) and what it does not (updater, signed update manifest, client verification, reproducible desktop builds, Windows signing); the signing key is not yet offline (production-readiness B6) |
| 1.0 (outline, M2) | 2026-12-12 | §5: notes RCP-016 (draft) hybrid-PQ sealed sender (`rtci-chat-crypto::sealed_sender`) and hardened opaque mailbox (`rtci-chat-relay-server::storage::SealedMailboxStore`) as implemented at the library/storage layer and not yet wired into default client relay paths |
