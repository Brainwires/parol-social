//! # rtci-chat-app
//!
//! The headless RTCI Chat client core that native clients (the GPUI desktop today, mobile
//! shells later) build on: commands in, observable state out, no UI types.
//!
//! M1:
//! - **Identity**: an Ed25519 key (`PeerId = SHA-256(pubkey)`). Under RCP-014 it is the
//!   **account key**: this client is one *device* of the account, with a device key, a
//!   certificate the account key signed and the account's signed device list
//!   ([`Snapshot::devices`]). A store written before RCP-014 adopts its identity as the
//!   account key on first start (the PeerId does not change) and becomes the account's first,
//!   link-capable device. Sessions are per remote device, content is fanned out to every
//!   device of a contact and copied to the account's other devices (shown as sent there),
//!   and a contact's device changes are reported ([`AppEvent::ContactDeviceAdded`]). Linking
//!   a second device, calls and transfers across devices and the UI are later phases.
//! - **Post-quantum** (RCP-002 §11, RCP-015): every bundle this device publishes carries
//!   ML-KEM-1024 pre-keys, every handshake it initiates against such a bundle is PQXDH, and the
//!   session that results runs the RCP-015 ratchet beside the Double Ratchet. A peer whose
//!   bundle is classical gets what [`AppConfig::pq_policy`] says: no session under
//!   `Required` (the default; [`AppEvent::NoPostQuantumKey`]), a classical session under
//!   `Allowed`, marked as such ([`ContactView::classical_session`], [`SessionView`],
//!   [`AppEvent::ClassicalSession`]) and never upgraded in place.
//! - **Storage** ([`store`]): the identity, contacts, sessions, history and queue live in an
//!   encrypted database in the data directory (`rtci-chat-store`: SQLite with SQLCipher); its
//!   key is kept where [`AppConfig::key_storage`] says. [`delete_all_data`] removes both.
//! - **Pairing**: the QR / code bootstrap (RCP-003 + RCP-001 §5.3.1). The presenter shows
//!   [`AppHandle::create_pairing_code`] (the base45 text of a QR code); the scanner calls
//!   [`AppHandle::pair_with_code`], which derives the Bootstrap Secret and sends its
//!   BootstrapHandshake as the bootstrap envelope over the first data channel. Both prove
//!   knowledge of the secret, exchange pre-key bundles, compare a Short Authentication String
//!   when either asked for it ([`AppConfig::request_sas`], [`AppEvent::SasVerification`],
//!   [`AppHandle::confirm_sas`]) and run the RCP-002 handshake, whose session replaces the
//!   bootstrap one ([`AppEvent::PairingComplete`]). A pairing that fails removes the contact
//!   it added ([`AppEvent::PairingFailed`], [`AppEvent::ContactRemoved`]).
//! - **Signaling**: the relay's signaling-only profile (register by challenge, `watch` /
//!   `presence`, non-trickle `rtc_offer` / `rtc_answer`, `rtc_ice` for late candidates).
//! - **Transport**: one direct WebRTC connection per contact through `rtci-chat-rtc`, with
//!   the `rtci-chat` data channel and the PWA's JSON frames on it. ICE is host candidates on
//!   every interface, IPv4 and IPv6, and STUN (from the relay's `/turn-credentials`). When
//!   the machine's network changes ([`AppHandle::network_changed`], called by the core's own
//!   interface watch) connections restart ICE in place where the contact's app can, and are
//!   rebuilt where it cannot or the restart fails. TURN is never taken from a relay: only the server the
//!   user configured ([`TurnSettings`], [`AppHandle::set_turn_settings`]) is used, as one
//!   more candidate or, with `relay_only`, as the only path (the contact then sees that
//!   server's address instead of ours).
//! - **Channel binding** (RCP-001 §10.5.1): both DTLS fingerprints are bound into the session
//!   by a CHANNEL_BINDING envelope on the channel; content and call signals wait for it.
//! - **Chat**: 1:1 text as RCP-001 TEXT envelopes, interoperable with the PWA; a sender-side
//!   queue holds envelopes until the contact's data channel opens and verifies.
//! - **Calls** ([`call`]): 1:1 voice / video on their own connection, signalled inside the
//!   session; the client encodes and decodes (see [`CallMedia`]). A call follows a network
//!   change by ICE restart, gains or loses video by renegotiation
//!   ([`AppHandle::set_call_video`]), tells the encoder what the path carries
//!   ([`MediaEvent::TargetBitrate`]) and reports its quality ([`AppEvent::CallQuality`]).
//! - **Files** ([`transfer`], RCP-010): [`AppHandle::offer_file`], accept / decline /
//!   cancel, progress as [`AppEvent::Transfer`]. The offer travels in the session; the file
//!   flows as sealed 64 KiB records on a data channel of its own on the contact's direct
//!   connection, streamed from and to disk, and resumes after a lost connection or a
//!   restart of either app. Nothing of a file ever goes through a relay.
//!
//! The core runs as one tokio task (an actor): [`start`] returns an [`AppHandle`] for
//! commands and a channel of [`AppEvent`]s.

pub mod call;
mod engine;
mod group_call;
pub mod ice;
mod mailbox;
mod mls;
pub mod qr;
pub mod reconnect;
pub mod relay_socket;
mod signaling;
pub mod store;
pub mod transfer;
pub mod wire;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

pub use call::{
    CallEnd, CallInfo, CallMedia, CallQuality, CallState, FrameSink, MediaEvent, VideoChange,
    Weakness, video_bitrate_for,
};
pub use reconnect::ReconnectConfig;
/// A pairing code in the form to show for copying as text (the QR code shows the code
/// itself): [`AppHandle::pair_with_code`] takes both.
pub use rtci_chat_core::bootstrap::qr_text_for_copying as pairing_code_text;
pub use rtci_chat_crypto::SessionKind;
pub use rtci_chat_crypto::pq_ratchet::PqSchedule;
pub use rtci_chat_crypto::pqxdh::PqPolicy;
pub use rtci_chat_protocol::device::link_code_for_copying;
pub use rtci_chat_protocol::envelope::validate_reaction_emoji;
pub use rtci_chat_protocol::ephemeral::{EphemeralPreset, validate_ttl_secs};
pub use rtci_chat_protocol::shaping::BandwidthMode;
pub use rtci_chat_rtc::{CandidateKind, ConnectionQuality, MediaKind};
pub use store::KeyStorage;
pub use transfer::{CancelReason, TransferInfo, TransferState};

/// The longest text a client sends, in UTF-8 bytes (RCP-001 §3.6, "Text messages"): the same
/// limit as the web client's `MAX_TEXT_BYTES`. A text of this length fits the 16384-byte
/// bucket in either envelope form, with a RCP-015 key or ciphertext moved to a carrier when
/// one is due (RCP-015 §5.7). Longer texts are refused at [`AppHandle::send_text`].
pub const MAX_TEXT_BYTES: usize = 15_000;

/// The one sentence the link-a-device screen of a linking device shows (RCP-014-MUST-030).
pub const LINK_DEVICE_WARNING: &str =
    "The device you link will read this account's messages: link only a device you hold.";

/// Errors surfaced to the client.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// A text longer than [`MAX_TEXT_BYTES`]: refused when it is sent, nothing is queued.
    #[error("that message is too long to send in one piece ({len} bytes; at most {max})")]
    TextTooLong { len: usize, max: usize },
    #[error("storage: {0}")]
    Store(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid pairing code: {0}")]
    InvalidCode(String),
    #[error("that is your own code")]
    OwnCode,
    #[error("no secure session with {0}")]
    NoSession(String),
    #[error("unknown contact {0}")]
    UnknownContact(String),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error("no verified direct connection to {0} yet")]
    NotConnected(String),
    #[error("already in a call")]
    Busy,
    #[error("unknown call {0}")]
    UnknownCall(String),
    /// No such transfer, or it is not in a state the command applies to.
    #[error("unknown transfer {0}")]
    UnknownTransfer(String),
    #[error("file transfer: {0}")]
    Transfer(String),
    #[error("the contact's app cannot change a call that is under way")]
    CannotRenegotiate,
    #[error("no pairing with {0} is waiting for a SAS confirmation")]
    NoPairing(String),
    /// This device does not hold the account key (RCP-014-MUST-015): it cannot issue device
    /// lists or rotate the account.
    #[error("this device does not hold the account key")]
    NotLinkCapable,
    /// This device was removed from its account (RCP-014-MUST-049): it sends nothing any more.
    #[error("this device was removed from the account")]
    DeviceRemoved,
    /// The contact's app runs on one device and this device does not hold the account key
    /// (RCP-014-MUST-109): the contact is read-only here; messages to it go from a device of
    /// this account that can link.
    #[error("messages to {0} go from a device of this account that can link")]
    ReadOnlyViaSibling(String),
    /// Linking a device (RCP-014 §6) was refused or failed: the code, the account's room for
    /// another device, a link already under way, or this device's own state.
    #[error("device link: {0}")]
    Link(String),
    /// MLS group operation error (RCP-012).
    #[error("group: {0}")]
    Group(String),
    /// Unknown MLS group id.
    #[error("unknown group {0}")]
    UnknownGroup(String),
    #[error("the app core has stopped")]
    Stopped,
}

/// [`MAX_TEXT_BYTES`], checked where a text enters the app.
pub(crate) fn check_text_len(text: &str) -> Result<(), AppError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(AppError::TextTooLong {
            len: text.len(),
            max: MAX_TEXT_BYTES,
        });
    }
    Ok(())
}

/// How the app starts.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Where the encrypted store (identity key and state) lives.
    pub data_dir: PathBuf,
    /// Where the store's key is kept. [`AppConfig::new`] picks [`KeyStorage::File`] (headless
    /// peers, tests); a desktop app sets `KeyStorage::Keychain` (cargo feature `keychain`).
    /// A store keeps the kind it was created with: starting with another is an error.
    pub key_storage: KeyStorage,
    /// The home relay's WebSocket URL, e.g. `wss://rtci.chat/ws`.
    pub relay_url: String,
    /// Extra TLS trust anchors (DER certificates) for the relay's certificate, next to the
    /// public roots: a self-hosted relay behind a private CA, and tests. Empty by default.
    pub relay_trust_anchors: Vec<Vec<u8>>,
    /// STUN servers. `None` fetches them from the relay's `/turn-credentials`; `Some(vec![])`
    /// uses host candidates only (tests, one network).
    pub stun_servers: Option<Vec<String>>,
    /// The one interface address to use for host candidates (tests, a pinned interface).
    /// `None`: every usable address of every interface, IPv4 and IPv6, and the core watches
    /// the interfaces and restarts ICE when they change.
    pub bind_ip: Option<IpAddr>,
    /// How long a pairing code is shown and accepted (and offers from strangers are
    /// accepted): 10 minutes unless changed (RCP-003-SHOULD-001, -SHOULD-003). At most 30
    /// minutes: a scanner refuses older codes (RCP-003-MUST-011).
    pub pairing_window: Duration,
    /// Optional name to give contacts by default (`None`: the first 8 hex digits).
    pub default_contact_name: Option<String>,
    /// How contacts the relay called offline are re-probed.
    pub reconnect: ReconnectConfig,
    /// Ask for SAS verification in every pairing (RCP-003 §5.5): both peers then show a
    /// 6-digit code (and five emoji) that the users compare, and the contact is established
    /// only once both confirmed it. On unless turned off (RCP-003-SHOULD-004, -SHOULD-006):
    /// a peer without a user to compare codes (a bot, a test) turns it off, and still
    /// verifies the SAS when the contact's side asks for it.
    pub request_sas: bool,
    /// Relays to name in pairing codes, one per code in turn (RCP-003-SHOULD-008), as
    /// `hostname:port`. Empty: codes carry no relay hint.
    pub relay_hints: Vec<String>,
    /// Where received files go (and their parts while they arrive). `None`: `downloads`
    /// inside the data directory. A desktop app sets the user's downloads folder.
    pub downloads_dir: Option<PathBuf>,
    /// Offers above this size are declined without asking (RCP-010 §8; default 4 GiB).
    pub max_accept_size: u64,
    /// Take part in ICE restarts and call renegotiation (RCP-011 sections 7 and 8): list the
    /// features, send and answer `reoffer`s and restart offers. Off, this peer behaves as
    /// one that knows neither (the PWA, the web app today): a network change waits for the
    /// connection to fail and rebuilds it, and a call stays as it was set up.
    pub renegotiation: bool,
    /// Require a post-quantum key exchange of a call's DTLS when the caller listed `pq-dtls`
    /// (RCP-011 section 5.2: another native client; on by default): the callee's connection
    /// offers and accepts the hybrid groups of RFC 10024 alone, DTLS 1.3 only, so the call
    /// fails rather than key classically. A caller cannot know before its offer, and a call
    /// with a peer that does not list the feature (the web app, the PWA) keeps the classical
    /// fallback. Off: such a call is keyed as the engine negotiates (still the hybrid between
    /// two native clients, with no refusal of a downgrade).
    pub require_pq_calls: bool,
    /// What to do with a contact's device whose pre-key bundle carries no post-quantum keys
    /// (RCP-002 §11.7, MUST-060): `Required` (the default) establishes no session with it
    /// and reports it ([`AppEvent::NoPostQuantumKey`]); `Allowed` establishes a classical
    /// session, recorded and shown as such ([`ContactView::classical_session`]). A bundle
    /// that carries the keys is always PQXDH, and a device the contact's list marks `pq` is
    /// never accepted classical (RCP-002-MUST-061), whatever this says.
    pub pq_policy: PqPolicy,
    /// The epoch schedule of the RCP-015 ratchet in post-quantum sessions (RCP-015-MUST-008:
    /// an epoch per 50 messages or 24 hours); a shorter one is allowed (MAY-001), a longer
    /// one is clamped. Tests shorten it.
    pub pq_schedule: PqSchedule,
    /// How often this device's signed pre-keys (the SPK and the PQSPK signed with it) rotate
    /// (RCP-002 §6.4, §11.9; SHOULD-005: 7 to 30 days, default 7). The previous generation is
    /// answered for one more period and deleted after two. A longer period is clamped to 30
    /// days; tests shorten it.
    pub prekey_rotation: Duration,
}

impl AppConfig {
    pub fn new(data_dir: impl Into<PathBuf>, relay_url: impl Into<String>) -> AppConfig {
        AppConfig {
            data_dir: data_dir.into(),
            key_storage: KeyStorage::File,
            relay_url: relay_url.into(),
            relay_trust_anchors: Vec::new(),
            stun_servers: None,
            bind_ip: None,
            pairing_window: Duration::from_secs(10 * 60),
            default_contact_name: None,
            reconnect: ReconnectConfig::default(),
            request_sas: true,
            relay_hints: Vec::new(),
            downloads_dir: None,
            max_accept_size: transfer::DEFAULT_MAX_ACCEPT_SIZE,
            renegotiation: true,
            require_pq_calls: true,
            pq_policy: PqPolicy::Required,
            pq_schedule: PqSchedule::DEFAULT,
            prekey_rotation: Duration::from_secs(rtci_chat_core::device::SPK_ROTATION_SECS),
        }
    }
}

/// A paired contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub peer_id: String,
    pub name: String,
    /// The contact's Ed25519 identity key (hex) at pairing time: the trust anchor for
    /// identity rotation and safety numbers.
    pub identity_key: Option<String>,
    pub added_ms: u64,
    /// Both users confirmed the verification code (the SAS of RCP-003 §5.5) when they
    /// paired. Kept across later pairings with the same identity.
    #[serde(default)]
    pub sas_verified: bool,
    /// A pairing with the contact is under way. It does not survive a restart: a contact
    /// found with this mark at start is cleaned up (see `State::forget_unfinished_pairings`).
    #[serde(default)]
    pub pairing: Option<PairingMark>,
    /// A post-quantum bundle or session of this contact's was seen once. From then on a
    /// classical bundle of theirs is refused whatever `pq_policy` says (security review
    /// L-8): a relay that stored an old, genuinely signed classical bundle cannot serve it
    /// to make a session that is not post-quantum.
    #[serde(default)]
    pub pq_seen: bool,
}

/// What a pairing under way means for its contact if it does not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairingMark {
    /// The pairing added the contact: it goes again.
    New,
    /// The contact was there before: it stays, without a session.
    Again,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Sent,
    Received,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryState {
    /// Waiting on this device for the contact's data channel or for its next send slot.
    Queued,
    /// Handed to the contact's data channel.
    Sent,
    /// A message we received.
    Received,
    /// Dropped from the queue (limits) before it could be sent.
    Dropped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: u64,
    pub peer_id: String,
    pub direction: Direction,
    pub text: String,
    pub timestamp_ms: u64,
    pub state: DeliveryState,
    /// Logical 128-bit wire message ID (32 lowercase hex chars), used for replies & reactions.
    #[serde(default)]
    pub wire_id: Option<String>,
    /// Unix-millisecond expiry timestamp when disappearing messages were enabled.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    /// Logical 128-bit wire message ID (hex) that this message replies to.
    #[serde(default)]
    pub reply_to_id: Option<String>,
}

/// An emoji reaction on a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    pub message_id: String,
    pub sender_peer_id: String,
    pub emoji: String,
    pub timestamp_ms: u64,
}

/// One verified device leaf in an MLS group's ratchet tree (RCP-012 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberView {
    pub leaf_index: u32,
    pub peer_id: String,
    pub device_id: String,
    pub device_key: String,
}

/// Summary view of an active MLS group (RCP-012).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    pub group_id: String,
    pub name: String,
    pub epoch: u64,
    pub members: Vec<GroupMemberView>,
    pub fork_detected: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
}

/// One chat message inside an MLS group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMessage {
    pub id: u64,
    pub group_id: String,
    pub epoch: u64,
    pub sender_peer_id: String,
    pub sender_device_id: String,
    pub direction: Direction,
    pub text: String,
    pub timestamp_ms: u64,
    pub state: DeliveryState,
    #[serde(default)]
    pub wire_id: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub reply_to_id: Option<String>,
}

/// The direct path to a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathState {
    /// No presence information yet.
    Unknown,
    /// The relay says the contact is offline (or does not watch us back yet).
    Offline,
    /// Setting up the WebRTC connection.
    Connecting,
    /// The data channel is open.
    Direct,
    /// The contact is online but no path could be built: either side can add a TURN server
    /// of their own. Also the state when relay-only is on and the user's TURN server gives
    /// no relay candidate (unreachable, wrong credential): no direct attempt is made then.
    NoDirectPath,
    /// The last direct connection failed its end-to-end check (the DTLS fingerprints the
    /// contact saw differ from ours, RCP-001 §10.5.1): something on the signaling path may
    /// be interfering. Retried with backoff.
    BindingFailed,
}

/// How a verified direct path runs, from the connection's selected candidate pair
/// ([`ConnectionQuality::local_candidate`], [`ConnectionQuality::remote_candidate`]): between
/// the two devices, or through a TURN server. A relay on our side is the user's own server
/// (it hides this device's address from the contact); one on the contact's side is theirs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathRoute {
    /// No TURN server on the path: the devices talk to each other.
    Direct,
    /// Through this user's TURN server.
    OwnTurn,
    /// Through the contact's TURN server.
    PeerTurn,
}

impl PathRoute {
    /// The route a quality digest shows; `None` while the candidate kinds are not known.
    pub fn of(q: &ConnectionQuality) -> Option<PathRoute> {
        match (q.local_candidate?, q.remote_candidate?) {
            (CandidateKind::Relay, _) => Some(PathRoute::OwnTurn),
            (_, CandidateKind::Relay) => Some(PathRoute::PeerTurn),
            _ => Some(PathRoute::Direct),
        }
    }
}

/// A device of an account (RCP-014 §3.3), as a client shows it. `label` is text the
/// account's user chose and is untrusted (RCP-014-MUST-008).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub label: Option<String>,
    /// Unix seconds the device was added (for display only).
    pub added_secs: u64,
    /// The device holds the account key and can add or remove devices.
    pub link_capable: bool,
    /// This very device (own account only).
    pub this_device: bool,
    /// The account's list says the device publishes post-quantum pre-key bundles (RCP-014
    /// §3.3 `pq`, MUST-111): a classical bundle from it is refused (RCP-002-MUST-061).
    pub post_quantum: bool,
}

/// One session with a device of a contact (or of this account), as a client shows it
/// (RCP-002-SHOULD-015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionView {
    /// The remote device's id (hex); `None` for the one unnamed device of a contact of the
    /// single-device kind (RCP-014 §9.7).
    pub device_id: Option<String>,
    /// The session was established by PQXDH and runs the RCP-015 ratchet (RCP-002-MUST-060).
    pub post_quantum: bool,
    /// The current RCP-015 epoch of a post-quantum session.
    pub pq_epoch: Option<u32>,
    /// A classical session while the `pq_policy` in force is `Required`: it was established
    /// under `Allowed` and is kept, since a session's kind is fixed for its lifetime
    /// (RCP-002-MUST-060), but no new one like it would be made. Show it as such.
    pub below_policy: bool,
}

/// The home relay connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayState {
    Connecting,
    /// Registered; `profile` is `signaling-only` or `relay`.
    Registered {
        profile: String,
    },
    Disconnected {
        reason: String,
    },
}

/// What the core reports to the UI.
#[derive(Debug, Clone, PartialEq)]
pub enum AppEvent {
    Relay(RelayState),
    ContactAdded(Contact),
    ContactUpdated(Contact),
    /// The pairing code is no longer waiting for a contact (one bootstrapped with it, it
    /// expired or it was cancelled): take it and its QR code off the display.
    PairingCodeClosed,
    /// A contact was removed: the pairing that added it failed (RCP-003 §4, NO_CONTACT).
    ContactRemoved {
        peer_id: String,
    },
    /// A pairing reached SAS_PENDING (RCP-003 §5.5): show the user this Short Authentication
    /// String, as digits and as emoji, and ask them to compare it with what the contact's
    /// device shows, by voice or in person. Then [`AppHandle::confirm_sas`] or
    /// [`AppHandle::reject_sas`]. The pairing is dropped after 10 minutes without both
    /// confirmations.
    SasVerification {
        peer_id: String,
        /// The 6-digit SAS.
        digits: String,
        /// The same value as five emoji.
        emoji: String,
    },
    /// The pairing is complete: the RCP-002 session is established and the bootstrap secret
    /// is erased. `sas_verified`: both users confirmed the SAS.
    PairingComplete {
        peer_id: String,
        sas_verified: bool,
    },
    /// The pairing was aborted (a proof or SAS that did not verify, a rejection, a timeout,
    /// a lost connection): nothing of it is kept.
    PairingFailed {
        peer_id: String,
        reason: String,
    },
    /// A device link reached SAS_PENDING (RCP-014 §6.4): show this string, as digits and as
    /// emoji, and ask the user whether the other device shows the same
    /// ([`AppHandle::confirm_link_sas`], [`AppHandle::cancel_link`]). Both screens must be
    /// confirmed (RCP-014-MUST-038); 10 minutes without that end the attempt.
    LinkSas {
        /// The 6-digit SAS.
        digits: String,
        /// The same value as five emoji.
        emoji: String,
    },
    /// The device link failed or was cancelled: nothing of it is kept. On a new device the
    /// code is gone; [`AppHandle::start_device_link`] makes a new one.
    LinkFailed {
        reason: String,
    },
    /// This device was linked: it is now a device of the account `peer_id` (its PeerId
    /// changed to the account's; [`Snapshot::peer_id`] follows), with the contacts the
    /// linker sent. `link_capable`: it holds the account key.
    DeviceLinked {
        peer_id: String,
        device_id: String,
        link_capable: bool,
    },
    /// The device this device linked is on the account's list, which went to the contacts
    /// and the other devices (RCP-014-MUST-045). `confirmed` is false when the new device did
    /// not say it was installed within 10 minutes (the user is told: it is on the list all
    /// the same).
    LinkComplete {
        device_id: String,
        confirmed: bool,
    },
    /// The contact's app is a single-device client (RCP-014 §9.7) and this device does not
    /// hold the account key, which such a pairing needs: tell the user to pair from a device
    /// of the account that can link (a link-capable one). [`AppEvent::PairingFailed`] follows.
    PairingNeedsLinkCapableDevice {
        peer_id: String,
    },
    Path {
        peer_id: String,
        state: PathState,
    },
    /// How the contact's direct path runs, once a connection reports its selected candidate
    /// pair (shortly after [`AppEvent::Path`] says `Direct`); `None` when no verified
    /// connection has reported yet.
    PathRoute {
        peer_id: String,
        route: Option<PathRoute>,
    },
    Message(ChatMessage),
    MessageState {
        peer_id: String,
        id: u64,
        state: DeliveryState,
    },
    /// An emoji reaction was added or removed on a message in a conversation.
    ReactionUpdated {
        peer_id: String,
        message_id: String,
        sender_peer_id: String,
        emoji: String,
        remove: bool,
        timestamp_ms: u64,
    },
    /// The per-conversation disappearing-messages timer changed (locally or from the peer).
    EphemeralTimerChanged {
        peer_id: String,
        expires_in_secs: Option<u32>,
    },
    /// One or more disappearing messages expired and were securely purged from the store.
    MessagesExpired {
        peer_id: String,
        message_ids: Vec<u64>,
    },
    /// Something the user should know (a failed pairing, an unsupported message).
    Notice(String),
    /// A call started, changed state or ended, or its video changed.
    Call(CallInfo),
    /// Another device of this account holds a call, or no longer does (RCP-014 §10: its
    /// `startedElsewhere` or `answeredElsewhere`, then its `endedElsewhere`, or nothing heard
    /// from it for 2 minutes). While one is held the account is busy: a contact's call is
    /// declined as busy and [`AppHandle::start_call`] refuses with [`AppError::Busy`].
    /// `peer_id` is the contact of that call, when known.
    CallElsewhere {
        call_id: String,
        device_id: String,
        peer_id: Option<String>,
        held: bool,
    },
    /// A file transfer appeared, changed state or moved on (progress comes a few times a
    /// second while records flow).
    Transfer(TransferInfo),
    /// The quality of an active call's connection, about once a second.
    CallQuality {
        call_id: String,
        quality: CallQuality,
    },
    /// A contact's accepted device list names a device the one held did not
    /// (RCP-014-MUST-020): show it in the conversation with the contact, with the label (or
    /// "unnamed device") and when it was added. The same text goes out as a
    /// [`AppEvent::Notice`].
    ContactDeviceAdded {
        peer_id: String,
        device: DeviceView,
    },
    /// A contact's accepted list no longer names a device (RCP-014-MUST-020, the SHOULD).
    ContactDeviceRemoved {
        peer_id: String,
        device: DeviceView,
    },
    /// A contact's device list was accepted (the first one too): its devices now.
    ContactDevices {
        peer_id: String,
        version: u64,
        devices: Vec<DeviceView>,
    },
    /// A contact's device lists forked with no device in common (RCP-014-MUST-094): nothing
    /// new is sent to the contact until a merge arrives; what is sent waits.
    ContactDevicesInConflict {
        peer_id: String,
    },
    /// This account's device list changed (a list was accepted or issued): the devices now.
    OwnDevices {
        version: u64,
        devices: Vec<DeviceView>,
    },
    /// This account's lists forked (RCP-014 §5.6). With `needs_user` a link-capable device
    /// must have the user decide the merge (RCP-014-MUST-093, MUST-095); with
    /// `on_every_branch` false this device is absent from a branch and sends nothing new
    /// until a merge names it.
    OwnDevicesForked {
        on_every_branch: bool,
        needs_user: bool,
    },
    /// This device was removed from its account (RCP-014-MUST-019, MUST-049): every session,
    /// contact and message was erased and nothing is sent any more. The client tells the
    /// user, shuts the core down and calls [`delete_all_data`] to remove the keys from disk.
    OwnDeviceRemoved,
    /// The account key was rotated (RCP-002 §8, RCP-014 §13), here or on a sibling: this
    /// account's new PeerId.
    AccountRotated {
        peer_id: String,
    },
    /// A contact rotated its account key: its new PeerId, and the old one its history was
    /// kept under until now.
    ContactRotated {
        old_peer_id: String,
        new_peer_id: String,
    },
    /// A session with this device of the contact was established classical (X3DH, no
    /// RCP-015 ratchet) because its bundle carried no post-quantum keys and
    /// [`AppConfig::pq_policy`] is `Allowed` (RCP-002-MUST-060): show it on the contact's
    /// screen. `device_id` is `None` for a contact of the single-device kind.
    ClassicalSession {
        peer_id: String,
        device_id: Option<String>,
    },
    /// The contact's device offers no post-quantum key and [`AppConfig::pq_policy`] is
    /// `Required` (RCP-002-MUST-060), or the contact's list says the device is post-quantum
    /// and its bundle was classical (MUST-061): no session was established with it, and the
    /// user is to be told. A pairing that ran into this ends with [`AppEvent::PairingFailed`].
    NoPostQuantumKey {
        peer_id: String,
        device_id: Option<String>,
    },
    /// A new MLS group was created locally or joined via Welcome (RCP-012).
    GroupCreated(GroupView),
    /// An MLS group advanced epoch, changed members, or updated metadata.
    GroupUpdated(GroupView),
    /// This device left or was removed from an MLS group.
    GroupRemoved {
        group_id: String,
    },
    /// An encrypted MLS group message was sent or received.
    GroupMessage(GroupMessage),
    /// A conflicting Commit was detected for an already-committed epoch (RCP-012-MUST-015):
    /// further sends to this group are halted.
    GroupForkDetected {
        group_id: String,
        epoch: u64,
    },
    /// An SFrame + SFU group call started, advanced epoch, updated participants, or ended
    /// (RCP-013).
    GroupCall(GroupCallInfo),
    /// The SFU reported a dominant active speaker in a group call via cleartext RFC 6464
    /// `AudioLevelExtension` (RCP-013).
    GroupCallSpeaker {
        call_id: String,
        peer_id: String,
    },
}

/// Lifecycle state of an SFrame + SFU group call (RCP-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupCallState {
    Joining,
    Active,
    Ended,
}

/// Public view of an active or ended RCP-013 SFrame + SFU group call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCallInfo {
    /// 16-byte random call nonce (32 lowercase hex chars).
    pub call_id: String,
    /// 32-byte RCP-012 MLS `group_id` (64 lowercase hex chars).
    pub group_id: String,
    /// 32-byte zero-identifying SFU `room_id = derive_room_id(group_id, call_nonce)` (hex).
    pub room_id: String,
    /// Current MLS / SFrame encryption epoch.
    pub epoch: u64,
    /// Whether video (VP9 L3T3 SVC) is enabled for this call.
    pub video: bool,
    /// Current call lifecycle state.
    pub state: GroupCallState,
    /// Admitted SFU participant IDs (`hex(device_id)`).
    pub participants: Vec<String>,
}

/// A contact with its live state.
#[derive(Debug, Clone, PartialEq)]
pub struct ContactView {
    pub contact: Contact,
    /// The best path to any of the contact's devices.
    pub path: PathState,
    /// How that path runs when it is `Direct`: between the devices, or through a TURN server
    /// (the best of the verified connections: a direct one before a relayed one). `None`
    /// until a connection has reported its candidate pair.
    pub route: Option<PathRoute>,
    /// Messages waiting for the contact (each once, however many devices still owe a copy).
    pub queued: usize,
    /// ICE restarts completed on the contact's current connections (a diagnostic: the
    /// connections followed that many network changes without being rebuilt).
    pub ice_restarts: u32,
    /// The contact's devices, from the newest list held (RCP-014 §5.2); empty for a contact
    /// of the single-device kind (§9.7).
    pub devices: Vec<DeviceView>,
    /// The contact's app runs on one device and this device does not hold the account key
    /// (RCP-014-MUST-109): the conversation is read-only here, made of the copies the
    /// account's link-capable device sends (MUST-110); [`AppHandle::send_text`] refuses with
    /// [`AppError::ReadOnlyViaSibling`].
    pub read_only_via_sibling: bool,
    /// The sessions held with the contact's devices (RCP-002-SHOULD-015), by device.
    pub sessions: Vec<SessionView>,
    /// At least one session with the contact is classical (RCP-002-MUST-060): show that the
    /// conversation with that device is not post-quantum.
    pub classical_session: bool,
    /// At least one of those classical sessions is below the `pq_policy` now in force
    /// ([`SessionView::below_policy`]).
    pub below_policy: bool,
    /// The contact's devices (hex ids) with a verified data connection now: a call rings on
    /// these (RCP-014-MUST-075). Empty for a contact of the single-device kind, whose one
    /// connection is the contact's `path`.
    pub connected_devices: Vec<String>,
    /// Per-conversation disappearing-messages timer in seconds (`None` = off).
    pub ephemeral_secs: Option<u32>,
}

/// A consistent picture of the core's state.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// The account's PeerId (hex); changes with an account rotation.
    pub peer_id: String,
    /// This device's id (hex, RCP-014 §3.1).
    pub device_id: String,
    /// This account's devices (RCP-014 §3.3), from the newest list held.
    pub devices: Vec<DeviceView>,
    /// This account's other devices (hex ids) with a verified data connection now: they hear
    /// of this device's calls (RCP-014 §10).
    pub connected_siblings: Vec<String>,
    pub relay: RelayState,
    pub contacts: Vec<ContactView>,
    /// Active RFC 9420 MLS groups (RCP-012).
    pub groups: Vec<GroupView>,
    pub pairing_open: bool,
    /// The pairing code to display, while one is waiting for a contact: `None` as soon as a
    /// contact bootstrapped with it, it expired or it was cancelled (RCP-003-MUST-009,
    /// -MUST-048).
    pub pairing_code: Option<String>,
    /// When that code stops being shown (Unix milliseconds), for the expiry indicator
    /// (RCP-003-SHOULD-001).
    pub pairing_expires_ms: Option<u64>,
    /// The user configured their own TURN server (its credential is never in a snapshot).
    pub turn_configured: bool,
    /// Connections use that TURN server only.
    pub relay_only: bool,
    /// The traffic-shaping mode in force (RCP-006 §3).
    pub bandwidth_mode: BandwidthMode,
    /// What a classical bundle gets (RCP-002 §11.7): the user's choice
    /// ([`AppHandle::set_pq_policy`]), else [`AppConfig::pq_policy`].
    pub pq_policy: PqPolicy,
}

/// The user's own TURN server ("Relay through my own TURN server"). The only TURN server
/// the app ever uses: none is built in and none is taken from a relay.
///
/// The password is wiped when the value is dropped and never shown by `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSettings {
    /// `turn:host[:port]` (UDP; `?transport=udp` is accepted, TCP and `turns:` are not yet).
    pub uri: String,
    /// The long-term credential.
    pub username: String,
    pub password: String,
    /// Use the TURN server for every connection and nothing else: contacts see its address
    /// instead of this device's. Off: the relay candidate is one more option next to the
    /// direct ones, for pairs with no direct path.
    #[serde(default)]
    pub relay_only: bool,
}

impl TurnSettings {
    /// Trimmed and checked: a usable `turn:` URI, a username and a password.
    pub fn validated(mut self) -> Result<TurnSettings, AppError> {
        self.uri = self.uri.trim().to_owned();
        self.username = self.username.trim().to_owned();
        rtci_chat_rtc::parse_turn_uri(&self.uri).map_err(|e| AppError::Config(e.to_string()))?;
        if self.username.is_empty() {
            return Err(AppError::Config("the TURN server needs a username".into()));
        }
        if self.password.is_empty() {
            return Err(AppError::Config("the TURN server needs a password".into()));
        }
        Ok(self)
    }
}

impl std::fmt::Debug for TurnSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnSettings")
            .field("uri", &self.uri)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("relay_only", &self.relay_only)
            .finish()
    }
}

impl Drop for TurnSettings {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

pub(crate) enum Command {
    CreatePairingCode(oneshot::Sender<Result<String, AppError>>),
    PairWithCode(String, oneshot::Sender<Result<Contact, AppError>>),
    CancelPairingCode,
    ConfirmSas(String, oneshot::Sender<Result<(), AppError>>),
    RejectSas(String),
    SendMessage {
        peer_id: String,
        text: String,
        reply_to_id: Option<String>,
        reply: oneshot::Sender<Result<ChatMessage, AppError>>,
    },
    SendReaction {
        peer_id: String,
        target_message_id: String,
        emoji: String,
        remove: bool,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SetEphemeralTimer {
        peer_id: String,
        expires_in_secs: Option<u32>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    Messages(String, oneshot::Sender<Vec<ChatMessage>>),
    Reactions(String, oneshot::Sender<Vec<Reaction>>),
    Snapshot(oneshot::Sender<Snapshot>),
    RenameContact(String, String, oneshot::Sender<Result<Contact, AppError>>),
    Connect(String),
    Disconnect(String),
    StartCall(String, bool, oneshot::Sender<Result<CallInfo, AppError>>),
    AcceptCall(String, oneshot::Sender<Result<CallInfo, AppError>>),
    RejectCall(String),
    Hangup(String),
    TakeCallMedia(String, oneshot::Sender<Result<CallMedia, AppError>>),
    SetCallVideo(String, bool, oneshot::Sender<Result<VideoChange, AppError>>),
    NetworkChanged,
    TurnSettings(oneshot::Sender<Option<TurnSettings>>),
    SetTurnSettings(Option<TurnSettings>, oneshot::Sender<Result<(), AppError>>),
    SetBandwidthMode(BandwidthMode, oneshot::Sender<String>),
    SetPqPolicy(PqPolicy, oneshot::Sender<()>),
    OfferFile(
        String,
        PathBuf,
        oneshot::Sender<Result<TransferInfo, AppError>>,
    ),
    AcceptTransfer(String, oneshot::Sender<Result<TransferInfo, AppError>>),
    DeclineTransfer(String, oneshot::Sender<Result<TransferInfo, AppError>>),
    CancelTransfer(String, oneshot::Sender<Result<TransferInfo, AppError>>),
    Transfers(Option<String>, oneshot::Sender<Vec<TransferInfo>>),
    RotateAccount(oneshot::Sender<Result<String, AppError>>),
    StartDeviceLink(oneshot::Sender<Result<String, AppError>>),
    LinkDevice(String, oneshot::Sender<Result<(), AppError>>),
    ConfirmLinkSas(Option<String>, bool, oneshot::Sender<Result<(), AppError>>),
    CancelLink(String),
    RemoveDevice {
        device_id: String,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    MergeFork(oneshot::Sender<Result<(), AppError>>),
    CreateGroup {
        name: String,
        member_peer_ids: Vec<String>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    },
    AddGroupMember {
        group_id: String,
        peer_id: String,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    },
    RemoveGroupMember {
        group_id: String,
        peer_id: String,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    },
    LeaveGroup {
        group_id: String,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SendGroupMessage {
        group_id: String,
        text: String,
        reply: oneshot::Sender<Result<GroupMessage, AppError>>,
    },
    GroupMessages {
        group_id: String,
        reply: oneshot::Sender<Vec<GroupMessage>>,
    },
    Groups(oneshot::Sender<Vec<GroupView>>),
    RotateGroupKeys {
        group_id: String,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    },
    StartGroupCall {
        group_id: String,
        video: bool,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    },
    JoinGroupCall {
        group_id: String,
        call_id: String,
        video: bool,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    },
    LeaveGroupCall {
        call_id: String,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SendGroupCallFrame {
        call_id: String,
        video: bool,
        plaintext: Vec<u8>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    GroupCallStats {
        call_id: String,
        reply: oneshot::Sender<Option<(u64, u64, u64)>>,
    },
    PollSealedMailbox(oneshot::Sender<()>),
    HasSealedBundle {
        peer_id: String,
        reply: oneshot::Sender<bool>,
    },
    Shutdown(oneshot::Sender<()>),
}

/// The client's end of the core. Cheap to clone.
#[derive(Clone)]
pub struct AppHandle {
    tx: mpsc::UnboundedSender<engine::Input>,
    peer_id: String,
    public_key: String,
    device_id: String,
}

impl AppHandle {
    /// Our PeerId (hex) as the core started; [`Snapshot::peer_id`] follows a rotation.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Our Ed25519 account (identity) public key (hex) as the core started.
    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    /// This device's id (hex, RCP-014 §3.1).
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The safety number to compare with `peer_id` out of band (RCP-002 §10).
    pub fn safety_number(&self, peer_id: &str) -> Option<String> {
        safety_number(&self.peer_id, peer_id)
    }

    async fn ask<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, AppError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(engine::Input::Command(make(tx)))
            .map_err(|_| AppError::Stopped)?;
        rx.await.map_err(|_| AppError::Stopped)
    }

    /// Show this to a contact (as a QR code, error correction level M or higher, or as
    /// text). It stays valid for the pairing window and for one pairing; a new call replaces
    /// the previous code.
    pub async fn create_pairing_code(&self) -> Result<String, AppError> {
        self.ask(Command::CreatePairingCode).await?
    }

    /// Pair with a contact's code (the text of their QR code: base45 of the RCP-003 QR
    /// payload). Derives the Bootstrap Secret and starts connecting; the BootstrapHandshake
    /// goes out when the data channel opens. The contact is listed at once, and removed
    /// again if the pairing fails ([`AppEvent::PairingFailed`]).
    pub async fn pair_with_code(&self, code: &str) -> Result<Contact, AppError> {
        let code = code.to_owned();
        self.ask(|tx| Command::PairWithCode(code, tx)).await?
    }

    /// Stop waiting for a contact: the current pairing code is forgotten and must come off
    /// the display.
    pub fn cancel_pairing_code(&self) {
        let _ = self
            .tx
            .send(engine::Input::Command(Command::CancelPairingCode));
    }

    /// The user compared the SAS of [`AppEvent::SasVerification`] and it matches: send our
    /// confirmation (RCP-003-MUST-028). The pairing completes once the contact's
    /// confirmation has arrived and verified.
    pub async fn confirm_sas(&self, peer_id: &str) -> Result<(), AppError> {
        let p = peer_id.to_owned();
        self.ask(|tx| Command::ConfirmSas(p, tx)).await?
    }

    /// The SAS does not match (or the user will not compare it): abort the pairing and
    /// erase its state.
    pub fn reject_sas(&self, peer_id: &str) {
        let _ = self.tx.send(engine::Input::Command(Command::RejectSas(
            peer_id.to_owned(),
        )));
    }

    /// Send a text message. It is returned as `Queued`: every message waits for a send slot
    /// of the contact's data channel (RCP-006 §4.2; on an idle verified channel that is a
    /// jitter of at most 100 ms in NORMAL mode, after other messages one padding interval
    /// each) or, without a channel, on this device. `Sent` follows as
    /// [`AppEvent::MessageState`] once the contact's end has acknowledged the message; until
    /// then it stays in the encrypted store, and a connection that ends first does not
    /// lose it: the next one sends it again.
    /// Send a text. A text longer than [`MAX_TEXT_BYTES`] is refused at once with
    /// [`AppError::TextTooLong`], before anything is stored or queued.
    pub async fn send_text(&self, peer_id: &str, text: &str) -> Result<ChatMessage, AppError> {
        self.send_message(peer_id, text, None).await
    }

    /// Send a text message, optionally replying to an earlier message identified by its
    /// 32-char hex logical `reply_to_id`. Inherits the conversation's disappearing timer if
    /// one is active.
    pub async fn send_message(
        &self,
        peer_id: &str,
        text: &str,
        reply_to_id: Option<&str>,
    ) -> Result<ChatMessage, AppError> {
        check_text_len(text)?;
        let (peer_id, text, reply_to_id) = (
            peer_id.to_owned(),
            text.to_owned(),
            reply_to_id.map(str::to_owned),
        );
        self.ask(|reply| Command::SendMessage {
            peer_id,
            text,
            reply_to_id,
            reply,
        })
        .await?
    }

    /// Add or remove an emoji reaction on a message (identified by its 32-char hex logical
    /// `target_message_id`). The emoji must be 1..=32 UTF-8 bytes without control characters.
    pub async fn send_reaction(
        &self,
        peer_id: &str,
        target_message_id: &str,
        emoji: &str,
        remove: bool,
    ) -> Result<(), AppError> {
        validate_reaction_emoji(emoji).map_err(|e| AppError::Config(e.to_string()))?;
        let (peer_id, target_message_id, emoji) = (
            peer_id.to_owned(),
            target_message_id.to_owned(),
            emoji.to_owned(),
        );
        self.ask(|reply| Command::SendReaction {
            peer_id,
            target_message_id,
            emoji,
            remove,
            reply,
        })
        .await?
    }

    /// Set or disable the per-conversation disappearing-messages timer (`None` = off; otherwise
    /// 5 seconds to 30 days). Sends an encrypted timer-update control message to the peer.
    pub async fn set_ephemeral_timer(
        &self,
        peer_id: &str,
        expires_in_secs: Option<u32>,
    ) -> Result<(), AppError> {
        validate_ttl_secs(expires_in_secs).map_err(|e| AppError::Config(e.to_string()))?;
        let peer_id = peer_id.to_owned();
        self.ask(|reply| Command::SetEphemeralTimer {
            peer_id,
            expires_in_secs,
            reply,
        })
        .await?
    }

    pub async fn messages(&self, peer_id: &str) -> Result<Vec<ChatMessage>, AppError> {
        let p = peer_id.to_owned();
        self.ask(|tx| Command::Messages(p, tx)).await
    }

    /// Return all emoji reactions for messages in the conversation with `peer_id`.
    pub async fn reactions(&self, peer_id: &str) -> Result<Vec<Reaction>, AppError> {
        let p = peer_id.to_owned();
        self.ask(|tx| Command::Reactions(p, tx)).await
    }

    pub async fn snapshot(&self) -> Result<Snapshot, AppError> {
        self.ask(Command::Snapshot).await
    }

    pub async fn rename_contact(&self, peer_id: &str, name: &str) -> Result<Contact, AppError> {
        let (p, n) = (peer_id.to_owned(), name.to_owned());
        self.ask(|tx| Command::RenameContact(p, n, tx)).await?
    }

    /// The user opened a chat or pressed retry: try to connect now.
    pub fn connect(&self, peer_id: &str) {
        let _ = self
            .tx
            .send(engine::Input::Command(Command::Connect(peer_id.to_owned())));
    }

    /// Close the direct connection to a contact now. It is built again like after any lost
    /// connection (at once with [`AppHandle::connect`]); queued messages and file transfers
    /// continue on the new one.
    pub fn disconnect(&self, peer_id: &str) {
        let _ = self.tx.send(engine::Input::Command(Command::Disconnect(
            peer_id.to_owned(),
        )));
    }

    /// Call a contact over a verified direct connection: audio, plus video when `video`.
    pub async fn start_call(&self, peer_id: &str, video: bool) -> Result<CallInfo, AppError> {
        let p = peer_id.to_owned();
        self.ask(|tx| Command::StartCall(p, video, tx)).await?
    }

    /// Accept an incoming call (with video when the caller offered it).
    pub async fn accept_call(&self, call_id: &str) -> Result<CallInfo, AppError> {
        let c = call_id.to_owned();
        self.ask(|tx| Command::AcceptCall(c, tx)).await?
    }

    /// Decline an incoming call.
    pub fn reject_call(&self, call_id: &str) {
        let _ = self.tx.send(engine::Input::Command(Command::RejectCall(
            call_id.to_owned(),
        )));
    }

    /// End a call (outgoing, connecting or active).
    pub fn hangup(&self, call_id: &str) {
        let _ = self
            .tx
            .send(engine::Input::Command(Command::Hangup(call_id.to_owned())));
    }

    /// The call's media: where to send our encoded frames and the contact's RTP. Once per
    /// call; take it when the call starts (outgoing) or is accepted.
    pub async fn take_call_media(&self, call_id: &str) -> Result<CallMedia, AppError> {
        let c = call_id.to_owned();
        self.ask(|tx| Command::TakeCallMedia(c, tx)).await?
    }

    /// Turn our video on or off in a call that is set up. With a contact whose app
    /// renegotiates ([`CallInfo::renegotiable`]) the call is renegotiated: an audio call
    /// gains video, and a camera that is turned off stops its stream
    /// ([`VideoChange::Renegotiating`]). With any other contact a video call keeps its
    /// stream ([`VideoChange::Unchanged`]: send black for "off") and an audio call cannot
    /// gain video ([`AppError::CannotRenegotiate`]).
    pub async fn set_call_video(
        &self,
        call_id: &str,
        enabled: bool,
    ) -> Result<VideoChange, AppError> {
        let c = call_id.to_owned();
        self.ask(|tx| Command::SetCallVideo(c, enabled, tx)).await?
    }

    /// The machine's network changed (an interface came or went, another Wi-Fi): reconnect
    /// to the relay now and restart ICE on the connections and the call. The core calls this
    /// itself when it watches the interfaces ([`AppConfig::bind_ip`] is `None`); a client
    /// that learns of a change another way (the system woke up) may call it too.
    pub fn network_changed(&self) {
        let _ = self
            .tx
            .send(engine::Input::Command(Command::NetworkChanged));
    }

    /// The user's TURN server, if they configured one (for the settings view; snapshots
    /// only say whether one is set).
    pub async fn turn_settings(&self) -> Result<Option<TurnSettings>, AppError> {
        self.ask(Command::TurnSettings).await
    }

    /// Use the user's own TURN server from now on, and remember it. Refused when the URI is
    /// not `turn:host[:port]` over UDP or the credential is incomplete. New connections use
    /// it at once and existing data connections are rebuilt, without a restart.
    pub async fn set_turn_settings(&self, settings: TurnSettings) -> Result<(), AppError> {
        self.ask(|tx| Command::SetTurnSettings(Some(settings), tx))
            .await?
    }

    /// Forget the TURN server: connections are direct again.
    pub async fn clear_turn_settings(&self) -> Result<(), AppError> {
        self.ask(|tx| Command::SetTurnSettings(None, tx)).await?
    }

    /// The traffic-shaping mode in force (RCP-006 §3): NORMAL unless the user chose another.
    pub async fn bandwidth_mode(&self) -> Result<BandwidthMode, AppError> {
        Ok(self.snapshot().await?.bandwidth_mode)
    }

    /// Choose the traffic-shaping mode (RCP-006-MUST-002). It is stored, and every open
    /// connection follows it from its next send slot. Returns what the user must be told
    /// about the mode's bandwidth use (RCP-006-MUST-042, the text of
    /// [`BandwidthMode::bandwidth_warning`], which a settings screen can also show for
    /// each mode before the choice); the same text is emitted as an [`AppEvent::Notice`].
    /// `MediaCall` is not a user's choice and is refused.
    pub async fn set_bandwidth_mode(&self, mode: BandwidthMode) -> Result<String, AppError> {
        if !BandwidthMode::SELECTABLE.contains(&mode) {
            return Err(AppError::Config(format!(
                "{} is not a mode a user can choose",
                mode.name()
            )));
        }
        self.ask(|tx| Command::SetBandwidthMode(mode, tx)).await
    }

    /// Choose the `pq_policy` (RCP-002 §11.7, MUST-060): what a contact's device whose bundle
    /// carries no post-quantum keys gets from now on. It is stored and outlasts a restart,
    /// over [`AppConfig::pq_policy`]. A change to `Required` makes no new classical session
    /// and tears down none: a classical session that exists keeps its kind for its lifetime
    /// (MUST-060) and is marked ([`SessionView::below_policy`], [`ContactView::below_policy`],
    /// an [`AppEvent::Notice`]); it is replaced by a post-quantum one when the device's bundle
    /// turns post-quantum (SHOULD-014), and the user may pair again. RCP-002 does not say what
    /// a stricter policy does to existing sessions; this is the reading taken (RCP-002 v0.11
    /// §11.0).
    pub async fn set_pq_policy(&self, policy: PqPolicy) -> Result<(), AppError> {
        self.ask(|tx| Command::SetPqPolicy(policy, tx)).await
    }

    /// Offer a file to a contact (RCP-010). The file is read once for its SHA-256 before
    /// this returns, then on demand while it is sent; it must stay where it is, unchanged,
    /// until the transfer is over. The offer is delivered at once over a verified direct
    /// connection, else when one comes up.
    pub async fn offer_file(
        &self,
        peer_id: &str,
        path: impl Into<PathBuf>,
    ) -> Result<TransferInfo, AppError> {
        let (p, path) = (peer_id.to_owned(), path.into());
        self.ask(|tx| Command::OfferFile(p, path, tx)).await?
    }

    /// Accept a file a contact offered: it arrives in [`AppConfig::downloads_dir`] whenever
    /// a direct connection to the contact exists, and resumes where it stopped.
    pub async fn accept_transfer(&self, id: &str) -> Result<TransferInfo, AppError> {
        let id = id.to_owned();
        self.ask(|tx| Command::AcceptTransfer(id, tx)).await?
    }

    /// Decline a file a contact offered.
    pub async fn decline_transfer(&self, id: &str) -> Result<TransferInfo, AppError> {
        let id = id.to_owned();
        self.ask(|tx| Command::DeclineTransfer(id, tx)).await?
    }

    /// Stop a transfer for good, as sender or receiver. What was received of it is removed.
    pub async fn cancel_transfer(&self, id: &str) -> Result<TransferInfo, AppError> {
        let id = id.to_owned();
        self.ask(|tx| Command::CancelTransfer(id, tx)).await?
    }

    /// The transfers with one contact (or all), oldest first, finished ones included.
    pub async fn transfers(&self, peer_id: Option<&str>) -> Result<Vec<TransferInfo>, AppError> {
        let p = peer_id.map(str::to_owned);
        self.ask(|tx| Command::Transfers(p, tx)).await
    }

    /// Rotate the account key (RCP-002 §8 under RCP-014 §13): a new account key and PeerId,
    /// announced in every session, a certificate for every device of the account under the
    /// new key and a new version 1 device list. Only a link-capable device can
    /// ([`AppError::NotLinkCapable`]). Returns the new PeerId; [`AppEvent::AccountRotated`]
    /// follows.
    pub async fn rotate_account(&self) -> Result<String, AppError> {
        self.ask(Command::RotateAccount).await?
    }

    /// Start being linked to an account as a new device (RCP-014 §6.1, §6.2): a new device
    /// key and link secret, a registration under the provisional PeerId, and the link code
    /// to show (as a QR code and as text; [`link_code_for_copying`] gives the text to copy).
    /// The code is good for 30 minutes and works once. Refused while this device's own
    /// account has a contact or another device (§6.6: linking discards it) or another link is
    /// under way. [`AppEvent::LinkSas`] follows when a linker answers;
    /// [`AppEvent::DeviceLinked`] when the grant is installed.
    pub async fn start_device_link(&self) -> Result<String, AppError> {
        self.ask(Command::StartDeviceLink).await?
    }

    /// Link a new device to this account from its link code (RCP-014 §6.1), scanned or
    /// pasted: only a link-capable device can. The screen that asks for the code shows
    /// [`LINK_DEVICE_WARNING`] (RCP-014-MUST-030). A contact code is refused, as is a code
    /// older (or newer) than 30 minutes and one for an account that has 8 devices.
    /// [`AppEvent::LinkSas`] follows once the new device answers.
    pub async fn link_device(&self, code: &str) -> Result<(), AppError> {
        let code = code.to_owned();
        self.ask(|tx| Command::LinkDevice(code, tx)).await?
    }

    /// The user compared the link SAS of [`AppEvent::LinkSas`] and it matches. On the
    /// linking device, `label` (at most 64 bytes, shown to contacts) and `link_capable`
    /// (whether the new device gets the account key; the default is no) are the user's
    /// answers for the new device (RCP-014-MUST-041); the new device ignores them.
    pub async fn confirm_link_sas(
        &self,
        label: Option<String>,
        link_capable: bool,
    ) -> Result<(), AppError> {
        self.ask(|tx| Command::ConfirmLinkSas(label, link_capable, tx))
            .await?
    }

    /// The link SAS does not match, or the user stopped: abort the link and erase its
    /// secrets (RCP-014-MUST-040). On a new device the code stops working.
    pub fn cancel_link(&self) {
        let _ = self.tx.send(engine::Input::Command(Command::CancelLink(
            "cancelled on this device".into(),
        )));
    }

    /// Unlink (remotely remove) another device of this account (RCP-014 §7.1, MUST-047):
    /// issues a new device list without `device_id`, pushes it to every contact and sibling,
    /// sends `Unlink` to the removed device if a session exists, and sends a signed
    /// `device_revoke` to the home relay (§8.4). Refused if this device is not link-capable
    /// ([`AppError::NotLinkCapable`]), if `device_id` is this device itself, or if removing
    /// it would leave no link-capable device (RCP-014-MUST-048).
    pub async fn remove_device(&self, device_id: &str) -> Result<(), AppError> {
        let device_id = device_id.to_owned();
        self.ask(|reply| Command::RemoveDevice { device_id, reply })
            .await?
    }

    /// Resolve a fork in this account's device lists by issuing a merged list
    /// (RCP-014 §5.6, MUST-093, MUST-095, SHOULD-010). Only a link-capable device can.
    pub async fn merge_fork(&self) -> Result<(), AppError> {
        self.ask(Command::MergeFork).await?
    }

    /// Create a new MLS group (RCP-012) and optionally add initial member accounts by `PeerId`.
    pub async fn create_group(
        &self,
        name: &str,
        member_peer_ids: &[String],
    ) -> Result<GroupView, AppError> {
        let name = name.to_owned();
        let member_peer_ids = member_peer_ids.to_vec();
        self.ask(|reply| Command::CreateGroup {
            name,
            member_peer_ids,
            reply,
        })
        .await?
    }

    /// Fetch KeyPackages for `peer_id` from the Delivery Service and add all of its active
    /// devices to `group_id` via an atomic two-phase MLS Commit.
    pub async fn add_group_member(
        &self,
        group_id: &str,
        peer_id: &str,
    ) -> Result<GroupView, AppError> {
        let (group_id, peer_id) = (group_id.to_owned(), peer_id.to_owned());
        self.ask(|reply| Command::AddGroupMember {
            group_id,
            peer_id,
            reply,
        })
        .await?
    }

    /// Remove all leaves belonging to `peer_id` from `group_id` via a PCS-updating Commit.
    pub async fn remove_group_member(
        &self,
        group_id: &str,
        peer_id: &str,
    ) -> Result<GroupView, AppError> {
        let (group_id, peer_id) = (group_id.to_owned(), peer_id.to_owned());
        self.ask(|reply| Command::RemoveGroupMember {
            group_id,
            peer_id,
            reply,
        })
        .await?
    }

    /// Leave an MLS group, proposing removal of our own leaf and erasing local group state.
    pub async fn leave_group(&self, group_id: &str) -> Result<(), AppError> {
        let group_id = group_id.to_owned();
        self.ask(|reply| Command::LeaveGroup { group_id, reply })
            .await?
    }

    /// Encrypt and broadcast a text message to an MLS group (padded per RCP-012-MUST-020).
    pub async fn send_group_message(
        &self,
        group_id: &str,
        text: &str,
    ) -> Result<GroupMessage, AppError> {
        check_text_len(text)?;
        let (group_id, text) = (group_id.to_owned(), text.to_owned());
        self.ask(|reply| Command::SendGroupMessage {
            group_id,
            text,
            reply,
        })
        .await?
    }

    /// Fetch persisted message history for an MLS group.
    pub async fn group_messages(&self, group_id: &str) -> Result<Vec<GroupMessage>, AppError> {
        let group_id = group_id.to_owned();
        self.ask(|reply| Command::GroupMessages { group_id, reply })
            .await
    }

    /// List all active MLS groups.
    pub async fn groups(&self) -> Result<Vec<GroupView>, AppError> {
        self.ask(Command::Groups).await
    }

    /// Perform a PCS leaf self-update Commit on `group_id` (RCP-012-MUST-025).
    pub async fn rotate_group_keys(&self, group_id: &str) -> Result<GroupView, AppError> {
        let group_id = group_id.to_owned();
        self.ask(|reply| Command::RotateGroupKeys { group_id, reply })
            .await?
    }

    /// Start a new RCP-013 SFrame + SFU group call for `group_id`.
    pub async fn start_group_call(
        &self,
        group_id: &str,
        video: bool,
    ) -> Result<GroupCallInfo, AppError> {
        let group_id = group_id.to_owned();
        self.ask(|reply| Command::StartGroupCall {
            group_id,
            video,
            reply,
        })
        .await?
    }

    /// Join an existing RCP-013 SFrame + SFU group call identified by `call_id`.
    pub async fn join_group_call(
        &self,
        group_id: &str,
        call_id: &str,
        video: bool,
    ) -> Result<GroupCallInfo, AppError> {
        let group_id = group_id.to_owned();
        let call_id = call_id.to_owned();
        self.ask(|reply| Command::JoinGroupCall {
            group_id,
            call_id,
            video,
            reply,
        })
        .await?
    }

    /// Leave an active RCP-013 SFrame + SFU group call and wipe its SFrame cipher keys.
    pub async fn leave_group_call(&self, call_id: &str) -> Result<(), AppError> {
        let call_id = call_id.to_owned();
        self.ask(|reply| Command::LeaveGroupCall { call_id, reply })
            .await?
    }

    /// Encrypt and transmit a media frame through the active SFU group call's SFrame cipher.
    pub async fn send_group_call_frame(
        &self,
        call_id: &str,
        video: bool,
        plaintext: Vec<u8>,
    ) -> Result<(), AppError> {
        let call_id = call_id.to_owned();
        self.ask(|reply| Command::SendGroupCallFrame {
            call_id,
            video,
            plaintext,
            reply,
        })
        .await?
    }

    /// Inspect `(sframe_epoch, decrypted_frames, rejected_frames)` for an active group call.
    pub async fn group_call_stats(
        &self,
        call_id: &str,
    ) -> Result<Option<(u64, u64, u64)>, AppError> {
        let call_id = call_id.to_owned();
        self.ask(|reply| Command::GroupCallStats { call_id, reply })
            .await
    }

    /// Trigger an immediate poll of our blinded RCP-016 sealed mailbox on the relay-profile server.
    pub async fn poll_sealed_mailbox(&self) -> Result<(), AppError> {
        self.ask(Command::PollSealedMailbox).await
    }

    /// Check whether we have received and verified a contact's RCP-016 `DeliveryKeyBundle`.
    pub async fn has_sealed_bundle(&self, peer_id: &str) -> Result<bool, AppError> {
        let peer_id = peer_id.to_owned();
        self.ask(|reply| Command::HasSealedBundle { peer_id, reply })
            .await
    }

    /// Close every connection, save state and stop the core.
    pub async fn shutdown(&self) {
        let _ = self.ask(Command::Shutdown).await;
    }
}

/// Start the core: load or create the identity, open the store, connect to the relay. A
/// store without a device identity (a new install, or one written before RCP-014) makes one:
/// its identity becomes the account key, a device key and certificate are made and the
/// version 1 device list issued (RCP-014-MUST-016).
pub async fn start(
    config: AppConfig,
) -> Result<(AppHandle, mpsc::UnboundedReceiver<AppEvent>), AppError> {
    engine::start(config).await
}

/// "Delete all data on this device": remove the encrypted store in `config.data_dir` (the
/// identity, contacts, sessions, history, queue) and its key from `config.key_storage`.
/// Shut the core down first ([`AppHandle::shutdown`]); the next [`start`] makes a new
/// identity.
pub fn delete_all_data(config: &AppConfig) -> Result<(), AppError> {
    store::wipe(&config.data_dir, &config.key_storage)
}

/// The rustls provider of the app's own TLS (the relay's WebSocket, its HTTPS endpoints):
/// the realtime engine's ring provider (`rtci-dtls`'s `ring_crypto_provider`), whose key
/// exchange groups are `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`.
/// The hybrid post-quantum group X25519MLKEM768 (ML-KEM-768 from RustCrypto's `ml-kem` beside
/// ring's X25519) is offered first with its key share, and beside it an X25519 share (the
/// hybrid's X25519 half), so a server without the hybrid completes on X25519 with no
/// HelloRetryRequest. SecP384r1MLKEM1024 (RFC 10024) is listed without a share. X25519MLKEM768
/// stays first, not SecP384r1MLKEM1024 as in calls: the rtci.chat edge negotiates
/// X25519MLKEM768 and refuses SecP384r1MLKEM1024 (THREAT_MODEL §8). rustls's own ring provider
/// has no post-quantum group.
pub fn tls_crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rtci_chat_rtc::rtci::dtls::rustls_provider::ring_crypto_provider())
}

/// Install [`tls_crypto_provider`] as the process default once (the workspace builds rustls
/// without a default one; reqwest takes the process default).
pub(crate) fn install_crypto_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default(
        rtci_chat_rtc::rtci::dtls::rustls_provider::ring_crypto_provider(),
    );
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The 60-digit safety number of two peer ids (hex), as the PWA shows it (RCP-002 §10).
/// `None` when either is not a 64-character hex id.
pub fn safety_number(a: &str, b: &str) -> Option<String> {
    let a: [u8; 32] = hex::decode(a).ok()?.try_into().ok()?;
    let b: [u8; 32] = hex::decode(b).ok()?.try_into().ok()?;
    Some(rtci_chat_protocol::channel_binding::safety_number(&a, &b))
}

/// Short display form of a peer id.
pub fn short_id(peer_id: &str) -> String {
    peer_id.chars().take(8).collect()
}

/// Group contacts' path states (for UIs that only want the map).
pub fn paths(snapshot: &Snapshot) -> HashMap<String, PathState> {
    snapshot
        .contacts
        .iter()
        .map(|c| (c.contact.peer_id.clone(), c.path))
        .collect()
}

#[cfg(test)]
mod text_limit_tests {
    use super::*;

    #[test]
    fn a_text_longer_than_max_text_bytes_is_refused_with_its_length() {
        assert!(check_text_len(&"x".repeat(MAX_TEXT_BYTES)).is_ok());
        // Counted in UTF-8 bytes, as the web client counts: 7500 two-byte characters fit.
        assert!(check_text_len(&"é".repeat(MAX_TEXT_BYTES / 2)).is_ok());
        let err = check_text_len(&"é".repeat(MAX_TEXT_BYTES / 2 + 1)).unwrap_err();
        assert!(
            matches!(err, AppError::TextTooLong { len, max } if len == MAX_TEXT_BYTES + 2 && max == MAX_TEXT_BYTES),
            "{err}"
        );
        assert!(err.to_string().contains("too long"));
        assert_eq!(MAX_TEXT_BYTES, 15_000, "the web client's MAX_TEXT_BYTES");
    }
}
