# ParolNet Threat Model

### Version: 1.0 (outline, M0)
### Date: 2026-11-20
### Supersedes: version 0.2 ([docs/archive/THREAT_MODEL-0.2.md](docs/archive/THREAT_MODEL-0.2.md))

This is the threat model of the repositioned ParolNet: a general-purpose, decentralized,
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
home relays (signaling over `/ws`, store-and-forward, federation, directory, TURN credentials);
TURN servers (coturn until a Rust one); SFUs hosted by relays (M2); the update channel.

**Assets, in order.**
1. Content: messages, files, call media, application data-channel payloads.
2. Keys: the account Ed25519 key, device keys, session / ratchet state, MLS group state (M2).
3. The social graph: who is a contact of whom, who is in which group or call.
4. Activity metadata: when a device is online, with whom it exchanges traffic, how much.
5. Integrity of the software a user runs (releases, updates, dependencies).

**Identity.** `PeerId = SHA-256(account Ed25519 public key)`. No phone number, email or username
exists anywhere. Contacts are added by QR code or pairing code (PNP-003) and verified by safety
number. From M2 the account key signs a versioned device list; contacts verify it against the
`PeerId` they already trust (PNP-014, draft). The account key lives only on the devices the user
marks link-capable; every other device holds a device key the account key certified.

## 2. Security goals (default mode)

| Goal | Mechanism | From |
| --- | --- | --- |
| Confidentiality and integrity of messages | X3DH + Double Ratchet (PNP-002), one session per pair of devices (PNP-014); MLS (RFC 9420) for groups, then for 1:1 | M1 / M2 / M4 |
| Confidentiality of 1:1 and mesh call media | DTLS-SRTP with certificate fingerprints carried in E2EE call signals, so the session authenticates them | M1 (PNP-011) |
| Confidentiality of SFU call media | SFrame (RFC 9605) on whole encoded frames, keys from the MLS exporter per epoch and sender | M2 (PNP-013) |
| Confidentiality and integrity of files | Per-file key in the E2EE offer; 64 KiB ChaCha20-Poly1305 STREAM records; SHA-256 check | M1 (PNP-010) |
| Forward secrecy and post-compromise security | Ratchet (1:1, per device pair), MLS epochs (groups) | M1 / M2 |
| Post-quantum confidentiality of sessions (harvest now, decrypt later) | PQXDH: ML-KEM-768 pre-keys in every bundle, the KEM secret in the handshake KDF (PNP-002 §11); a sparse ML-KEM-768 ratchet for post-compromise security within a session (PNP-015); DTLS `X25519MLKEM768` for call media (PNP-011 §5.2). Section 8 | spec only (M3) |
| Membership integrity | MLS commits ordered by a sequencing relay; clients refuse forks; signed room admission tokens | M2 |
| Device loss handling | At-rest encryption keyed from the OS keychain; remote unlink issues a device list without the device, after which nothing is encrypted to it (PNP-014) | M1 / M2 |
| Software integrity | Signed releases and update manifests (Ed25519), reproducible builds, `cargo-deny` licence / source gate | M1 |

## 3. Adversaries in scope

### 3.1 Network observer of content (L-ADV)
Anyone on the path: Wi-Fi operator, ISP, a hostile network. Can read, drop, delay, replay and inject
packets. **Must not** learn content or forge messages, media or files. **Can** see IP addresses,
timing, volume, that ParolNet is in use, and which relay and TURN servers a device talks to.
*Detail: M1 (PNP-010, PNP-011).*

### 3.2 Compromised relay, TURN server or SFU (R-ADV)
A server the user did not choose to trust, or one that was compromised. A home relay sees the
`PeerId`s its clients exchange envelopes with, their IPs and timing. A TURN server sees both peers'
addresses and traffic volume. An SFU (M2) sees who is in a room, RTP headers, packet sizes and
timing, never media. **Must not** read content, impersonate a participant, add itself to a group or
room, or fork a group's history unnoticed. **Can** deny service, drop or delay traffic, and log
metadata. *Detail: M2 (SFU trust boundary, commit sequencing, PNP-012 / PNP-013).*

A relay **must not** be able to register a client's `PeerId` at another relay: the answer to a
relay's register challenge is signed for the `host:port` the client dialed and a relay accepts
only its own names (PNP-001 §10.7). A party with no socket on a relay **must not** learn from it
who is online: a signaling-only relay answers no HTTP request about presence, and a relay-profile
relay answers only signed requests from its federation peers and its own registered peers
(PNP-008 §10.8). A party that registers an identity of its own on a relay can still learn whether
a `PeerId` it knows is online there; registration is free.

### 3.3 Malicious group member
A legitimate member who misbehaves. Can read what the group can read while a member, and share it.
**Must not** forge other members' messages or media, keep reading after removal (at the next
epoch), or split the group's view of membership. *Detail: M2.*

### 3.4 Compromised or stolen linked device (D-ADV)
Reduced in scope from version 0.2. ParolNet encrypts data at rest with a key held by the OS
keychain and lets the user unlink a device remotely; once unlinked it decrypts nothing new.
"Delete all data on this device" erases local state. A device that is unlocked and in the
attacker's hands while linked exposes what it holds. A device that does not hold the account key
cannot put itself back on the device list, and a compromised link-capable device (which does) is
detected by the "new device added" notice every contact and sibling shows (PNP-014 §15).
*Detail: M1 (storage), M2 (unlink, PNP-014).*

As built in M1 (`parolnet-store`): the identity secret, ratchet sessions, contacts, history and
the sender queue are in one SQLCipher database (every page encrypted and authenticated, the
write-ahead log included); its random 256-bit key is in the OS keychain. An attacker with the
disk but not the user's login (a powered-off or locked device, a backup, a copied profile
directory) learns the database's size and that ParolNet was used, not its content. An attacker
who runs code as the logged-in user can ask the keychain for the key: that case is the unlocked
device above. Headless installations without a keychain service keep the key in an owner-only
file next to the database (an explicit setting, never a silent fallback), which protects nothing
once the directory is copied. Deleting all data removes the key first, then the files; on flash
storage old blocks may persist until reused, but without the key they are noise. SQLCipher's
cipher is a C library (CommonCrypto, or OpenSSL's libcrypto), outside the pure-Rust E2EE layer.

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
realtime engine is consumed by git tag from the project's fork, never a branch. Code signing:
macOS Developer ID and notarization; Windows builds ship unsigned until an Authenticode
certificate exists. *Detail: M1 (packaging and updater).*

## 4. Explicit non-goals of the default mode

The default mode does **not** provide:
- **Traffic-analysis resistance.** Timing and volume are visible to the network and to servers.
- **Hiding that ParolNet is in use.** Its relays, TURN servers and protocols are recognisable.
- **Censorship circumvention.** A network that blocks the relays blocks ParolNet.
- **Coercion resistance.** A user forced to unlock a device exposes what it holds; there is no
  decoy mode in the desktop client.
- **Deniability.** The Double Ratchet's deniability lasts only while 1:1 uses it; MLS (M4) signs
  messages, so it goes.
- **Protection from a compromised endpoint.** Malware on a device sees what the user sees.

## 5. Metadata statement

Stated exactly, for the default mode:
- **The home relay learns** each client's `PeerId`, IP address and online times, and the `PeerId`s
  it exchanges envelopes with (sender and recipient of each envelope it routes or stores), with
  envelope sizes (messages are padded to buckets; media and bulk transfers are not) and timing.
  From M2 it also learns which devices of an account register (their device ids and public keys,
  so an upper bound on the device count), when each is online, and which device each frame it
  routes is for; never a device's label, the device list or which device is link-capable
  (PNP-014 §16).
- **A federated relay** forwarding an envelope learns the same for that envelope.
- **A TURN server** learns both endpoints' addresses and the call's traffic volume and timing.
- **An SFU** learns room membership by connection, RTP headers (SSRCs, sequence numbers,
  timestamps, header extensions such as audio level), packet sizes and timing.
- **Peers in a direct call** learn each other's IP addresses unless "Always relay calls" is on.
- **Nothing outside the devices** learns content, contact names, or the account key.

## 6. Trust boundaries

| Boundary | Inside | Outside | Detail |
| --- | --- | --- | --- |
| Device | Keys, plaintext, local database | Everything else | M1 |
| E2EE session / MLS group | Members' devices | Relays, SFUs, TURN, network | M1 / M2 |
| Media path | Encoder and decoder at the endpoints | Packetizer clear ranges, SFU, TURN | M1 / M2 |
| Relay | Its own logs and metadata | Content (ciphertext only) | M2 |
| Update channel | Signing key (offline) | Release hosting, CDN | M1 |

## 8. Post-quantum

**The adversary.** One who records traffic today and, later, has a cryptographically relevant
quantum computer: it then solves the discrete logarithm on Curve25519 (X25519, Ed25519) and
factoring, but not module-lattice problems (ML-KEM-768, FIPS 203, security category 3), and it
gains nothing against 256-bit symmetric keys that matters here. "Harvest now, decrypt later" is
the attack: everything it recorded that was protected by X25519 alone becomes readable then.
Authentication is different: a signature made today was checked today, and a forgery the
adversary could make later does not change what happened; so Ed25519 identity keys, device
certificates, device lists and pre-key signatures are not where this adversary bites. ML-DSA for
them is future work, needed before that computer exists, not before it is used on recordings.

**Per path (PNP-002 §11 and PNP-015 are implemented in the native and web clients; the per-contact
policy override of PNP-002-MAY-005 is not):**

| Path | Post-quantum? | Why |
| --- | --- | --- |
| 1:1 and device-pair sessions: messages, control, file offers (PNP-001/-002) | **Yes** when the handshake was PQXDH (the responder's bundle carried ML-KEM-768 pre-keys, which every bundle a client of this revision publishes does); the session's kind is recorded with its state and shown per device (`SessionView`, `ContactView::classical_session`) | `SK` mixes an ML-KEM-768 shared secret with the four DH values (PNP-002 §11.4); every message key is the KDF of the Double Ratchet key and an epoch key that chains ML-KEM secrets (PNP-015 §4). A compromise of a device heals, post-quantum, within one PNP-015 epoch (50 messages or 24 h). |
| Same, when a peer published only classical bundles | **No**, and only if the local policy `allowed` was set (`AppConfig::pq_policy`, the web app's `set_pq_policy`); the session is shown as classical and is never upgraded in place (a post-quantum bundle from that device later makes a new session) | PNP-002 §11.7. The default is `required`: no session, and the user is told (`AppEvent::NoPostQuantumKey`). A stripped bundle fails verification (§11.2) and a device the account's list marks `pq` is never accepted classical (PNP-002-MUST-061). A classical `HandshakeInit` against this client's post-quantum bundle is refused (MUST-058), so a peer of an earlier revision can pair only as the responder and only under `allowed`. |
| File contents (PNP-010) | As the session: the file key travels in the offer | The records are ChaCha20-Poly1305 under a 256-bit key; what the adversary needs is the key, which the session carried. |
| Call media (PNP-011) between two ParolNet clients | **Yes**: DTLS negotiates `X25519MLKEM768` (RFC 10024) because `rtci` offers it first on both crypto backends from 0.6.5 | The SRTP keys come from DTLS, not from the session; the hybrid shared secret is `ss_mlkem \|\| ss_x25519`. |
| Call media with a browser peer whose DTLS does not offer the hybrid | **No** (classical X25519); the call signals are as protected as the session | The browser's WebRTC stack decides; the client shows it. |
| The relay's TLS (the `/ws` connection, HTTP) | Whatever the host's TLS stack offers; irrelevant to content, which is end-to-end encrypted under it | Metadata on that link (the frames of PNP-001 §10) is protected only by TLS. |
| Groups (PNP-009 sender keys today; PNP-012 MLS, PNP-013 SFrame, not built) | **No** today; MLS's post-quantum ciphersuites are separate work | Sender keys are distributed in pairwise sessions, so a group's keys are as protected as the weakest session that carried them, and the sender-key ratchet itself adds no post-quantum freshness. |
| Bootstrap (PNP-003) | The bootstrap secret is from a QR / passphrase, symmetric: post-quantum by nature; the bundle it carries is post-quantum under PNP-002 §11.8 | — |
| Identity, device certificates, device lists, pre-key signatures, safety numbers | **Classical signatures (Ed25519)**; not retroactively breakable; ML-DSA is future work | — |
| At-rest storage (SQLCipher, WebCrypto AES-GCM) | Symmetric, 256-bit: unaffected | — |

**Cost and what the path sees.** A post-quantum bundle is about 2.5 KB larger, a handshake init
1.1 KB larger, and twice per PNP-015 epoch an envelope carries a 1.2 KB key or a 1.1 KB
ciphertext: those envelopes are in the 4096-byte bucket instead of the 256 one (PNP-001 §3.6,
PNP-015 §8). A relay can count such envelopes and guess that a session is post-quantum; it already
sees sizes to the bucket (§5). Nothing else about the metadata statement changes.

**Trust in the primitives.** ML-KEM-768 is NIST's FIPS 203 (2024). The implementation is pure
Rust (RustCrypto `ml-kem`), within the E2EE layer's no-C rule (CLAUDE.md invariant 6), and
unaudited, like the rest of the layer; the planned audit covers it. The hybrid constructions
(the KDF of both secrets) mean a flaw in ML-KEM or its implementation leaves the classical
security exactly where it is.

## 7. Analysis to come (per milestone)

- **M1:** STRIDE per component for `parolnet-rtc`, PNP-010 and PNP-011; signaling authentication
  of DTLS fingerprints; ICE / TURN policies ("Always relay calls"); storage and keychain; updater.
- **M2:** devices (PNP-014: signed device lists, linking, unlink, the relay's per-device view);
  MLS for groups (commit sequencing, fork refusal, failover); SFrame key schedule and
  clear ranges; SFU admission tokens; a test relay that logs everything it can see, with the check
  that it yields no plaintext media or message bytes.
- **M3:** screen capture permission flows and what a shared screen exposes.
- **M3:** post-quantum sessions (PNP-002 §11 PQXDH, PNP-015 ratchet): the downgrade paths of
  section 8, the held-message bound, the decapsulation-key window; ML-KEM in the audit's scope.
- **M4:** 1:1 on MLS; fuzzing of every parser added in M1..M3; the audit's findings and fixes.

---

## Appendix A: the `hardened` mode (experimental)

The onion circuits (`parolnet-relay::circuit`, `onion`; PNP-004), bridges and domain fronting
(PNP-008), traffic shaping and cover traffic (PNP-006) and TLS camouflage remain in the tree as an
experimental mode for **messages only, never media**. They are kept behind a `hardened` build
feature (being separated in M1; today they are built by default) and are documented as
experimental.

What it is designed to do: hide the sender's IP from the destination relay (3-hop circuits), make
relay discovery harder to block (bridges), and blur timing and size (padding, cover traffic).

What it does **not** do today: production multi-relay circuits (the relay runs a single-relay MVP
of 3 hops), constant-rate cover traffic on the PWA path, browser-grade TLS fingerprint mimicry, or
any protection for calls, which always use direct or TURN paths. It does not defend against a
national firewall operator or a global passive adversary (the adversaries of version 0.2): those
are out of scope for ParolNet. If the mode is still partial at M4 it is removed.

## Appendix B: Revision history

| Version | Date | Change |
| --- | --- | --- |
| 0.1 / 0.2 | 2026-04 | STRIDE model of the censorship-circumvention design (archived) |
| 1.0 (outline) | 2026-11-20 | Repositioning: new scope, adversaries, non-goals, metadata statement; `hardened` moved to Appendix A |
| 1.0 (outline) | 2026-12-04 | Devices in M2 follow PNP-014 (signed device lists, per-device Double Ratchet sessions, link-capable devices hold the account key); MLS stays for groups. §1, §2, §3.4, §5 and §7 updated; every other promise unchanged |
| 1.0 (outline) | 2026-12-04 | Post-quantum: §8 added (the harvest-now-decrypt-later adversary, what is and is not post-quantum per path once PNP-002 §11 and PNP-015 are implemented), a row in §2, an M3 line in §7. Nothing implemented yet; no other promise changes |
