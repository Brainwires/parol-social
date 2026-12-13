//! Wire formats the app shares with the PWA and the relay.
//!
//! - **Relay frames** (JSON over the relay's `/ws`, signaling-only profile, RCP-001 §10.5):
//!   `register` (challenge-response, per device: `device_id` and `cert`, RCP-014 §8.1),
//!   `watch`, `rtc_offer` / `rtc_answer` / `rtc_ice` (with `to_device`, RCP-014 §8.2),
//!   `ping`; the relay answers `challenge`, `registered`, `presence` (with `devices`, RCP-014
//!   §8.3), `rtc_*` (with `from_device`), `error`, `pong`.
//! - **SDP payloads**: the JSON of a browser `RTCSessionDescription` (`{"type","sdp"}`),
//!   non-trickle (candidates inside the SDP); late candidates as `RTCIceCandidateInit` JSON.
//! - **Data-channel frames** on the `rtci-chat` channel: JSON text, `{"type":"identity",
//!   "peerId","deviceId","bundle","list"}` once on open (RCP-014 §4.5, MUST-013; a peer whose
//!   frame has no `deviceId` is a client of an earlier revision, §9.7),
//!   `{"type":"device_list","list"}` for a list sent outside a session,
//!   `{"type":"handshake","payload":<hex CBOR>}` for the RCP-002 handshake that opens a
//!   session between two devices that have none yet (RCP-014 §9.2; see
//!   [`DcFrame::handshake`]), `{"type":"link","payload":<hex CBOR>}` for the messages of a
//!   link exchange (RCP-014 §4.5, MUST-033), and `{"type":"chat","payload":<envelope hex>}` for every
//!   RCP-001 envelope (chat, bootstrap, file and call signals, device lists in a session).
//!   This is what `pwa/src/webrtc.js` sends and accepts. Our identity frame also lists
//!   `"features"`: [`FEATURE_ICE_RESTART`] says that a later `rtc_offer` for this connection
//!   is applied to it (an ICE restart) instead of replacing it. A peer that lists nothing is
//!   never sent one.

use serde::{Deserialize, Serialize};

/// The data channel every contact connection opens (`pwa/src/webrtc.js`).
pub const DATA_CHANNEL_LABEL: &str = "rtci-chat";

/// RCP-001 §3.4 message types used by this slice.
pub mod msg_type {
    /// 0x01 TEXT: the plaintext is the UTF-8 chat text.
    pub const CHAT: u8 = 0x01;
    /// 0x03 CONTROL: an empty body is the first message of a new RCP-002 session.
    pub const SYSTEM: u8 = 0x03;
    /// 0x05 HANDSHAKE: RCP-003 BootstrapHandshake / SASVerify and RCP-002 handshake messages.
    /// The scanner's bootstrap envelope is one (its BOOTSTRAP_INIT).
    pub const HANDSHAKE: u8 = 0x05;
    /// 0x0B CALL_SIGNAL: call offer / answer / ice / hangup as JSON (the PWA's shapes).
    pub const CALL_SIGNAL: u8 = 0x0B;
    /// 0x13 IDENTITY_ROTATE: the rotation payload of RCP-002 §8 (under RCP-014 §13 the
    /// account key's), as JSON.
    pub const IDENTITY_ROTATE: u8 = 0x13;
    /// 0x14 CHANNEL_BINDING: the data channel's DTLS fingerprints (RCP-001 §10.5.1).
    pub const CHANNEL_BINDING: u8 = 0x14;
}

/// An ICE restart of a data connection gets this long to be answered and to connect again;
/// after it the connection is rebuilt (RCP-011 section 8.3).
pub const RESTART_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Whether a description belongs to the DTLS session `known` describes: the same
/// certificate fingerprints (what the channel binding of RCP-001 section 10.5.1 covers),
/// and at least one.
pub fn same_dtls_session(known: Option<&str>, sdp: &str) -> bool {
    use rtci_chat_protocol::channel_binding::sdp_fingerprints;
    let Some(known) = known else {
        return false;
    };
    let (mut a, mut b) = (sdp_fingerprints(known), sdp_fingerprints(sdp));
    a.sort();
    a.dedup();
    b.sort();
    b.dedup();
    !a.is_empty() && a == b
}

/// Whether ICE restarts may be exchanged with a peer on a data connection: both sides listed
/// [`FEATURE_ICE_RESTART`] in their identity frames (`ours` is whether we did).
pub fn restarts(ours: bool, peer_features: &[String]) -> bool {
    ours && peer_features.iter().any(|f| f == FEATURE_ICE_RESTART)
}

/// What to do with an `rtc_offer` from a peer we hold a connection to (RCP-011 section 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOffer {
    /// An ICE restart of the connection we have: apply it there and answer.
    Apply,
    /// It crossed a restart of ours and the peer is the designated initiator: drop ours,
    /// then apply it and answer.
    Yield,
    /// It crossed a restart of ours and we are the designated initiator: drop it.
    KeepOurs,
    /// Not a restart of the connection we have: an offer for a new connection, handled as
    /// before restarts existed.
    NewConnection,
}

/// Decide about an `rtc_offer` when a connection to its sender exists: `renegotiation` is
/// whether we take restarts at all, `verified` whether the connection's channel binding
/// verified, `same_session` whether the offer carries that connection's DTLS fingerprints
/// ([`same_dtls_session`]), `ours` whether a restart of ours is unanswered, `designated`
/// whether we are the pair's designated initiator ([`should_initiate`]).
pub fn on_restart_offer(
    renegotiation: bool,
    verified: bool,
    same_session: bool,
    ours: bool,
    designated: bool,
) -> RestartOffer {
    if !renegotiation || !verified || !same_session {
        RestartOffer::NewConnection
    } else if !ours {
        RestartOffer::Apply
    } else if designated {
        RestartOffer::KeepOurs
    } else {
        RestartOffer::Yield
    }
}

/// What to do when a restart's deadline ([`RESTART_TIMEOUT`]) passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartExpiry {
    /// Answered and connected: nothing to do.
    Done,
    /// The path works but the peer never answered: take the offer back and go on.
    TakeBack,
    /// No working path: rebuild the connection.
    Rebuild,
}

/// Decide at a restart's deadline.
pub fn on_restart_expiry(connected: bool, answered: bool) -> RestartExpiry {
    match (connected, answered) {
        (true, true) => RestartExpiry::Done,
        (true, false) => RestartExpiry::TakeBack,
        (false, _) => RestartExpiry::Rebuild,
    }
}

/// A device certificate in a `register` frame (RCP-014 §8.1): `alg`, `ak`, `dk_alg`,
/// `created`, `sig`; the device key is the frame's `pubkey`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CertJson {
    pub alg: u8,
    pub ak: String,
    pub dk_alg: u8,
    pub created: u64,
    pub sig: String,
}

impl From<&rtci_chat_crypto::DeviceCertificate> for CertJson {
    fn from(cert: &rtci_chat_crypto::DeviceCertificate) -> Self {
        Self {
            alg: cert.alg,
            ak: hex::encode(cert.ak),
            dk_alg: cert.dk_alg,
            created: cert.created,
            sig: hex::encode(cert.sig),
        }
    }
}

/// A frame the client sends to the relay.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Register {
        peer_id: String,
        /// The device this registration is for (RCP-014-MUST-053); the signature is the
        /// device key's.
        #[serde(skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        /// The algorithm identifier of `pubkey` (RCP-001 §10.7, RCP-002 §12); under the
        /// signature.
        #[serde(skip_serializing_if = "Option::is_none")]
        alg: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pubkey: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        /// The canonical name of the relay this client dialed (RCP-001
        /// §10.7); the signature covers it.
        #[serde(skip_serializing_if = "Option::is_none")]
        relay: Option<String>,
        /// The device's certificate (RCP-014 §8.1).
        #[serde(skip_serializing_if = "Option::is_none")]
        cert: Option<CertJson>,
    },
    Watch {
        peer_ids: Vec<String>,
    },
    RtcOffer {
        to: String,
        /// The one device of `to` the offer is for (RCP-014-MUST-060); none for a peer of
        /// the single-device kind (§9.7).
        #[serde(skip_serializing_if = "Option::is_none")]
        to_device: Option<String>,
        payload: String,
    },
    RtcAnswer {
        to: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_device: Option<String>,
        payload: String,
    },
    RtcIce {
        to: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_device: Option<String>,
        payload: String,
    },
    Ping {
        ts: u64,
    },
    /// Revoke a removed device at the relay (RCP-014 §8.4, MUST-047, MUST-062).
    DeviceRevoke {
        peer_id: String,
        device_id: String,
        signature: String,
    },
    /// Subscribe to opaque MLS group frames on the Delivery Service (RCP-012 §6.3).
    MlsSubscribe {
        group_ids: Vec<String>,
    },
    /// Submit an opaque MLS Commit (and optional Welcome) via WS.
    MlsCommit {
        group_id: String,
        epoch: u64,
        payload: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        welcome: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        welcome_targets: Vec<MlsWelcomeTarget>,
    },
    /// Broadcast an opaque MLS `PrivateMessage` application ciphertext.
    MlsApp {
        group_id: String,
        epoch: u64,
        payload: String,
    },
    /// Broadcast an opaque MLS `PrivateMessage` proposal.
    MlsProposal {
        group_id: String,
        epoch: u64,
        payload: String,
    },
    /// Upload opaque single-use RFC 9420 `KeyPackage`s over the existing WebSocket (RCP-012).
    MlsUploadKeyPackages {
        device_id: String,
        key_packages: Vec<String>,
    },
    /// Register `DeliveryAuthVerifier` digests for our blinded mailbox over existing WS (RCP-016).
    MailboxSetVerifiers {
        mailbox_id: String,
        verifiers: Vec<String>,
    },
    /// Fetch queued sealed envelopes from our blinded mailbox over existing WS (RCP-016).
    MailboxFetch {
        mailbox_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drain: Option<bool>,
    },
    /// Acknowledge and zeroize persisted sealed mailbox receipts over existing WS (RCP-016).
    MailboxAck {
        mailbox_id: String,
        receipt_ids: Vec<u64>,
    },
    /// Push a zero-secret MLS authorized roster to an opt-in SFU room (RCP-013).
    SfuRoster {
        room_id: String,
        group_id: String,
        epoch: u64,
        members: Vec<SfuMemberJson>,
    },
    /// Join an SFU room with a CBOR-encoded Ed25519-signed `RoomAdmissionToken`.
    SfuJoin {
        room_id: String,
        token: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tracks: Vec<SfuTrackJson>,
    },
    /// Leave an SFU room gracefully.
    SfuLeave {
        room_id: String,
        participant_id: String,
    },
    /// Send an SFrame-encrypted RTP packet to an SFU room.
    SfuRtp {
        room_id: String,
        track_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyframe_start: Option<bool>,
        payload: String,
    },
}

/// One queued sealed envelope returned over WS `mailbox_envelopes` (RCP-016).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailboxEnvelopeJson {
    pub id: u64,
    pub envelope_b64: String,
}

/// Public MLS member entry for zero-secret SFU roster updates (RCP-013).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SfuMemberJson {
    pub leaf_index: u32,
    pub peer_id: String,
    pub device_id: String,
    pub device_key: String,
}

/// SFrame-safe SFU track publication descriptor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SfuTrackJson {
    pub track_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dd_ext_id: Option<u8>,
}

/// Target recipient for an opaque MLS Welcome frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MlsWelcomeTarget {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

impl ClientFrame {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The signaling kinds a client exchanges through the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    Offer,
    Answer,
    Ice,
}

impl SignalKind {
    pub fn frame(self, to: String, to_device: Option<String>, payload: String) -> ClientFrame {
        match self {
            SignalKind::Offer => ClientFrame::RtcOffer {
                to,
                to_device,
                payload,
            },
            SignalKind::Answer => ClientFrame::RtcAnswer {
                to,
                to_device,
                payload,
            },
            SignalKind::Ice => ClientFrame::RtcIce {
                to,
                to_device,
                payload,
            },
        }
    }
}

/// A frame the relay sends. Unknown types and fields are tolerated.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerFrame {
    Challenge {
        nonce: String,
    },
    Registered {
        peer_id: String,
        profile: Option<String>,
    },
    Presence {
        peer_id: String,
        online: bool,
        /// The account's registered named devices (RCP-014-MUST-061). Empty with
        /// `online:true` when its only device is unnamed: a single-device client (§9.7).
        devices: Vec<String>,
    },
    Signal {
        kind: SignalKind,
        from: String,
        /// The sender's registered device (RCP-014-MUST-059); none from an unnamed device.
        from_device: Option<String>,
        payload: String,
    },
    Error {
        code: String,
        message: String,
        peer_id: Option<String>,
        /// The device a `peer_offline` names (RCP-014-MUST-057).
        device_id: Option<String>,
    },
    /// The relay accepted a `device_revoke` (RCP-014 §8.4).
    Revoked {
        peer_id: String,
        device_id: String,
    },
    MlsCommitAck {
        group_id: String,
        epoch: u64,
        commit_digest: Option<String>,
    },
    MlsCommitConflict {
        group_id: String,
        current_epoch: u64,
    },
    MlsCommit {
        group_id: String,
        epoch: u64,
        payload: String,
        commit_digest: Option<String>,
    },
    MlsWelcome {
        group_id: String,
        epoch: u64,
        payload: String,
    },
    MlsApp {
        group_id: String,
        epoch: u64,
        payload: String,
    },
    MlsProposal {
        group_id: String,
        epoch: u64,
        payload: String,
    },
    MlsKeyPackagesAck {
        count: usize,
    },
    MailboxEnvelopes {
        mailbox_id: String,
        envelopes: Vec<MailboxEnvelopeJson>,
    },
    MailboxAcked {
        mailbox_id: String,
        acked: usize,
    },
    MailboxVerifiersSet {
        mailbox_id: String,
        count: usize,
    },
    SfuJoined {
        room_id: String,
        participant_id: String,
        epoch: u64,
        participants: Vec<String>,
    },
    SfuRosterUpdated {
        room_id: String,
        epoch: u64,
        evicted: Vec<String>,
    },
    SfuEvicted {
        room_id: String,
        participant_id: String,
        epoch: u64,
    },
    SfuLeft {
        room_id: String,
        participant_id: String,
    },
    SfuSpeaker {
        room_id: String,
        speaker: String,
    },
    SfuRtp {
        room_id: String,
        track_id: String,
        payload: String,
    },
    Pong,
    Other(String),
}

#[derive(Deserialize)]
struct RawServerFrame {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    devices: Option<Vec<String>>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    from_device: Option<String>,
    #[serde(default)]
    payload: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default)]
    current_epoch: Option<u64>,
    #[serde(default)]
    commit_digest: Option<String>,
    #[serde(default)]
    count: Option<usize>,
    #[serde(default)]
    mailbox_id: Option<String>,
    #[serde(default)]
    envelopes: Option<Vec<MailboxEnvelopeJson>>,
    #[serde(default)]
    acked: Option<usize>,
    #[serde(default)]
    room_id: Option<String>,
    #[serde(default)]
    participant_id: Option<String>,
    #[serde(default)]
    participants: Option<Vec<String>>,
    #[serde(default)]
    evicted: Option<Vec<String>>,
    #[serde(default)]
    track_id: Option<String>,
    #[serde(default)]
    speaker: Option<String>,
}

impl ServerFrame {
    /// Parse a relay text frame. `None` for malformed JSON or a frame missing a required
    /// field.
    pub fn parse(text: &str) -> Option<ServerFrame> {
        let raw: RawServerFrame = serde_json::from_str(text).ok()?;
        let signal = |kind| {
            Some(ServerFrame::Signal {
                kind,
                from: raw.from.clone()?,
                from_device: raw.from_device.clone().filter(|d| is_peer_id(d)),
                payload: raw.payload.clone()?,
            })
        };
        match raw.msg_type.as_str() {
            "challenge" => Some(ServerFrame::Challenge { nonce: raw.nonce? }),
            "registered" => Some(ServerFrame::Registered {
                peer_id: raw.peer_id.unwrap_or_default(),
                profile: raw.profile,
            }),
            "presence" => Some(ServerFrame::Presence {
                peer_id: raw.peer_id?,
                online: raw.online.unwrap_or(false),
                devices: raw
                    .devices
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| is_peer_id(d))
                    .take(8)
                    .collect(),
            }),
            "rtc_offer" => signal(SignalKind::Offer),
            "rtc_answer" => signal(SignalKind::Answer),
            "rtc_ice" => signal(SignalKind::Ice),
            "error" => Some(ServerFrame::Error {
                code: raw.code.unwrap_or_default(),
                message: raw.message.unwrap_or_default(),
                peer_id: raw.peer_id,
                device_id: raw.device_id.filter(|d| is_peer_id(d)),
            }),
            "revoked" => Some(ServerFrame::Revoked {
                peer_id: raw.peer_id?,
                device_id: raw.device_id?,
            }),
            "mls_commit_ack" => Some(ServerFrame::MlsCommitAck {
                group_id: raw.group_id?,
                epoch: raw.epoch?,
                commit_digest: raw.commit_digest,
            }),
            "mls_commit_conflict" => Some(ServerFrame::MlsCommitConflict {
                group_id: raw.group_id?,
                current_epoch: raw.current_epoch.or(raw.epoch)?,
            }),
            "mls_commit" => Some(ServerFrame::MlsCommit {
                group_id: raw.group_id?,
                epoch: raw.epoch?,
                payload: raw.payload?,
                commit_digest: raw.commit_digest,
            }),
            "mls_welcome" => Some(ServerFrame::MlsWelcome {
                group_id: raw.group_id?,
                epoch: raw.epoch?,
                payload: raw.payload?,
            }),
            "mls_app" => Some(ServerFrame::MlsApp {
                group_id: raw.group_id?,
                epoch: raw.epoch?,
                payload: raw.payload?,
            }),
            "mls_proposal" => Some(ServerFrame::MlsProposal {
                group_id: raw.group_id?,
                epoch: raw.epoch?,
                payload: raw.payload?,
            }),
            "mls_key_packages_ack" => Some(ServerFrame::MlsKeyPackagesAck {
                count: raw.count.unwrap_or(0),
            }),
            "mailbox_envelopes" => Some(ServerFrame::MailboxEnvelopes {
                mailbox_id: raw.mailbox_id?,
                envelopes: raw.envelopes.unwrap_or_default(),
            }),
            "mailbox_acked" => Some(ServerFrame::MailboxAcked {
                mailbox_id: raw.mailbox_id?,
                acked: raw.acked.unwrap_or(0),
            }),
            "mailbox_verifiers_set" => Some(ServerFrame::MailboxVerifiersSet {
                mailbox_id: raw.mailbox_id?,
                count: raw.count.unwrap_or(0),
            }),
            "sfu_joined" => Some(ServerFrame::SfuJoined {
                room_id: raw.room_id?,
                participant_id: raw.participant_id?,
                epoch: raw.epoch.unwrap_or(0),
                participants: raw.participants.unwrap_or_default(),
            }),
            "sfu_roster_updated" => Some(ServerFrame::SfuRosterUpdated {
                room_id: raw.room_id?,
                epoch: raw.epoch.unwrap_or(0),
                evicted: raw.evicted.unwrap_or_default(),
            }),
            "sfu_evicted" => Some(ServerFrame::SfuEvicted {
                room_id: raw.room_id?,
                participant_id: raw.participant_id?,
                epoch: raw.epoch.unwrap_or(0),
            }),
            "sfu_left" => Some(ServerFrame::SfuLeft {
                room_id: raw.room_id?,
                participant_id: raw.participant_id?,
            }),
            "sfu_speaker" => Some(ServerFrame::SfuSpeaker {
                room_id: raw.room_id?,
                speaker: raw.speaker?,
            }),
            "sfu_rtp" => Some(ServerFrame::SfuRtp {
                room_id: raw.room_id?,
                track_id: raw.track_id?,
                payload: raw.payload?,
            }),
            "pong" => Some(ServerFrame::Pong),
            other => Some(ServerFrame::Other(other.to_owned())),
        }
    }
}

/// A session description as browsers serialize it (`RTCSessionDescription.toJSON()`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdpJson {
    #[serde(rename = "type")]
    pub sdp_type: String,
    pub sdp: String,
}

/// What a device says of itself in its `identity` frame (RCP-014 §4.5, MUST-013): its id,
/// its current pre-key bundle and its account's newest device list, both as CBOR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub bundle: Vec<u8>,
    pub list: Vec<u8>,
}

/// A frame on the `rtci-chat` data channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DcFrame {
    /// Sent once by each side when the channel opens.
    Identity {
        peer_id: String,
        /// The sender's device id, bundle and list (RCP-014 §4.5). `None`: a client that
        /// does not implement RCP-014 (§9.7), or a frame that carries only some of them.
        device: Option<DeviceIdentity>,
        /// What the peer's app supports on this connection (empty from the PWA).
        features: Vec<String>,
    },
    /// A device list sent outside a session (RCP-014 §4.5), CBOR.
    DeviceList { list: Vec<u8> },
    /// A RCP-002 handshake message (CBOR) that opens a session between two devices
    /// (RCP-014 §9.2): the one kind of message that cannot ride an envelope, since no
    /// session exists yet.
    Handshake { payload: Vec<u8> },
    /// A message of a link exchange (RCP-014 §4.5, MUST-033): a LinkHandshake, a
    /// LinkSasConfirm or the RCP-002 handshake that opens the own-device session (MUST-112),
    /// CBOR, on the channel a linker opened to a new device's provisional PeerId.
    Link { payload: Vec<u8> },
    /// A hex-encoded RCP-001 envelope.
    Envelope { hex: String },
    /// Anything else (the PWA's mesh `gossip` frames, future types).
    Other,
}

#[derive(Deserialize)]
struct RawDcFrame {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default, rename = "peerId")]
    peer_id: Option<String>,
    #[serde(default, rename = "deviceId")]
    device_id: Option<String>,
    #[serde(default)]
    bundle: Option<String>,
    #[serde(default)]
    list: Option<String>,
    #[serde(default)]
    payload: Option<serde_json::Value>,
    #[serde(default)]
    features: Option<serde_json::Value>,
}

/// The identity-frame feature of a peer that takes an ICE restart of the data connection: a
/// second `rtc_offer` with the connection's DTLS fingerprint and new ICE credentials.
pub const FEATURE_ICE_RESTART: &str = "ice-restart";

/// Hex of at most this many bytes is taken for a bundle or a list in a frame: the largest
/// envelope bucket (RCP-001 §3.6). A list of 8 devices with 64-byte labels is under 2 KiB; a
/// device's post-quantum bundle (8 classical one-time pre-keys, an ML-KEM-1024 last-resort
/// key and 4 one-time ones, RCP-002 §11.1) is about 9 KiB, above the 8192 this was before
/// RCP-002 v0.12 moved the KEM from ML-KEM-768 to ML-KEM-1024.
const MAX_FRAME_CBOR: usize = 16384;

fn frame_cbor(hex_text: Option<&str>) -> Option<Vec<u8>> {
    let h = hex_text?;
    if h.len() > MAX_FRAME_CBOR * 2 {
        return None;
    }
    hex::decode(h).ok()
}

impl DcFrame {
    /// The identity frame; with `ice_restart` it lists that feature, and with `device` it
    /// carries this device's id, bundle and list (RCP-014-MUST-013). Without either it is
    /// exactly the PWA's.
    pub fn identity(peer_id: &str, ice_restart: bool, device: Option<&DeviceIdentity>) -> String {
        let mut frame = serde_json::json!({ "type": "identity", "peerId": peer_id });
        if ice_restart {
            frame["features"] = serde_json::json!([FEATURE_ICE_RESTART]);
        }
        if let Some(d) = device {
            frame["deviceId"] = serde_json::Value::String(d.device_id.clone());
            frame["bundle"] = serde_json::Value::String(hex::encode(&d.bundle));
            frame["list"] = serde_json::Value::String(hex::encode(&d.list));
        }
        frame.to_string()
    }

    /// A device list outside a session (RCP-014 §4.5).
    pub fn device_list(list_cbor: &[u8]) -> String {
        serde_json::json!({ "type": "device_list", "list": hex::encode(list_cbor) }).to_string()
    }

    /// A handshake message between devices (RCP-014 §9.2), before a session exists.
    pub fn handshake(payload_cbor: &[u8]) -> String {
        serde_json::json!({ "type": "handshake", "payload": hex::encode(payload_cbor) }).to_string()
    }

    /// A message of a link exchange (RCP-014 §4.5, MUST-033).
    pub fn link(payload_cbor: &[u8]) -> String {
        serde_json::json!({ "type": "link", "payload": hex::encode(payload_cbor) }).to_string()
    }

    pub fn chat(envelope_hex: &str) -> String {
        serde_json::json!({ "type": "chat", "payload": envelope_hex }).to_string()
    }

    /// Parse a data-channel message. Like the PWA, a message that is not JSON but is hex is
    /// taken as a bare envelope.
    pub fn parse(data: &[u8]) -> DcFrame {
        let Ok(text) = std::str::from_utf8(data) else {
            return DcFrame::Other;
        };
        match serde_json::from_str::<RawDcFrame>(text) {
            Ok(raw) => match raw.msg_type.as_str() {
                "identity" => match raw.peer_id {
                    Some(peer_id) => {
                        // RCP-014-MUST-013: all three or none; a frame with some of them is
                        // taken as one of an earlier revision.
                        let device = match (
                            raw.device_id.filter(|d| is_peer_id(d)),
                            frame_cbor(raw.bundle.as_deref()),
                            frame_cbor(raw.list.as_deref()),
                        ) {
                            (Some(device_id), Some(bundle), Some(list)) => Some(DeviceIdentity {
                                device_id,
                                bundle,
                                list,
                            }),
                            _ => None,
                        };
                        DcFrame::Identity {
                            peer_id,
                            device,
                            // A list of strings; anything else is no feature.
                            features: raw
                                .features
                                .as_ref()
                                .and_then(serde_json::Value::as_array)
                                .map(|list| {
                                    list.iter()
                                        .filter_map(serde_json::Value::as_str)
                                        .filter(|f| !f.is_empty() && f.len() <= 32)
                                        .take(16)
                                        .map(str::to_owned)
                                        .collect()
                                })
                                .unwrap_or_default(),
                        }
                    }
                    None => DcFrame::Other,
                },
                "device_list" => match frame_cbor(raw.list.as_deref()) {
                    Some(list) => DcFrame::DeviceList { list },
                    None => DcFrame::Other,
                },
                "handshake" => match raw.payload {
                    Some(serde_json::Value::String(h)) => match frame_cbor(Some(&h)) {
                        Some(payload) => DcFrame::Handshake { payload },
                        None => DcFrame::Other,
                    },
                    _ => DcFrame::Other,
                },
                "link" => match raw.payload {
                    Some(serde_json::Value::String(h)) => match frame_cbor(Some(&h)) {
                        Some(payload) => DcFrame::Link { payload },
                        None => DcFrame::Other,
                    },
                    _ => DcFrame::Other,
                },
                "chat" => match raw.payload {
                    Some(serde_json::Value::String(hex)) => DcFrame::Envelope { hex },
                    _ => DcFrame::Other,
                },
                _ => DcFrame::Other,
            },
            Err(_) => {
                let t = text.trim();
                if !t.is_empty() && t.len() % 2 == 0 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                    DcFrame::Envelope { hex: t.to_owned() }
                } else {
                    DcFrame::Other
                }
            }
        }
    }
}

/// The PWA's initiator tie-break (`shouldInitiate` in `pwa/src/relay-profile.js`): the
/// lexicographically smaller peer id offers.
pub fn should_initiate(me: &str, them: &str) -> bool {
    let (a, b) = (me.to_ascii_lowercase(), them.to_ascii_lowercase());
    a != b && a < b
}

/// The designated initiator between two devices (RCP-014-MUST-072): between devices of two
/// accounts the device of the account with the lower PeerId offers, between two devices of
/// one account the one with the lower device id.
pub fn device_should_initiate(
    me: &str,
    my_device: &str,
    them: &str,
    their_device: Option<&str>,
) -> bool {
    if me.eq_ignore_ascii_case(them) {
        match their_device {
            Some(d) => should_initiate(my_device, d),
            None => false,
        }
    } else {
        should_initiate(me, them)
    }
}

/// True for a 64-character hex peer id.
pub fn is_peer_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frames_match_the_relay_protocol() {
        let f = ClientFrame::Register {
            peer_id: "ab".into(),
            device_id: None,
            alg: None,
            pubkey: None,
            signature: None,
            nonce: None,
            relay: None,
            cert: None,
        };
        assert_eq!(f.to_json(), r#"{"type":"register","peer_id":"ab"}"#);
        let f = ClientFrame::Register {
            peer_id: "ab".into(),
            device_id: Some("dd".into()),
            alg: Some(1),
            pubkey: Some("cd".into()),
            signature: Some("ef".into()),
            nonce: Some("01".into()),
            relay: Some("relay.example:443".into()),
            cert: Some(CertJson {
                alg: 1,
                ak: "aa".into(),
                dk_alg: 1,
                created: 7,
                sig: "55".into(),
            }),
        };
        assert_eq!(
            f.to_json(),
            r#"{"type":"register","peer_id":"ab","device_id":"dd","alg":1,"pubkey":"cd","signature":"ef","nonce":"01","relay":"relay.example:443","cert":{"alg":1,"ak":"aa","dk_alg":1,"created":7,"sig":"55"}}"#
        );
        let f = ClientFrame::Watch {
            peer_ids: vec!["a".into()],
        };
        assert_eq!(f.to_json(), r#"{"type":"watch","peer_ids":["a"]}"#);
        let f = SignalKind::Offer.frame("t".into(), None, "p".into());
        assert_eq!(
            f.to_json(),
            r#"{"type":"rtc_offer","to":"t","payload":"p"}"#
        );
        // RCP-014-MUST-060: a frame to a device names it.
        let f = SignalKind::Offer.frame("t".into(), Some("d".into()), "p".into());
        assert_eq!(
            f.to_json(),
            r#"{"type":"rtc_offer","to":"t","to_device":"d","payload":"p"}"#
        );
        let f = SignalKind::Ice.frame("t".into(), None, "p".into());
        assert_eq!(f.to_json(), r#"{"type":"rtc_ice","to":"t","payload":"p"}"#);
        assert_eq!(
            ClientFrame::Ping { ts: 5 }.to_json(),
            r#"{"type":"ping","ts":5}"#
        );
        assert_eq!(
            ClientFrame::DeviceRevoke {
                peer_id: "aa".into(),
                device_id: "bb".into(),
                signature: "cc".into(),
            }
            .to_json(),
            r#"{"type":"device_revoke","peer_id":"aa","device_id":"bb","signature":"cc"}"#
        );
    }

    #[test]
    fn server_frames_parse() {
        assert_eq!(
            ServerFrame::parse(r#"{"type":"challenge","nonce":"00","peer_id":"x"}"#),
            Some(ServerFrame::Challenge { nonce: "00".into() })
        );
        assert_eq!(
            ServerFrame::parse(
                r#"{"type":"registered","peer_id":"x","online_peers":2,"profile":"signaling-only"}"#
            ),
            Some(ServerFrame::Registered {
                peer_id: "x".into(),
                profile: Some("signaling-only".into())
            })
        );
        assert_eq!(
            ServerFrame::parse(r#"{"type":"rtc_answer","from":"f","payload":"{}"}"#),
            Some(ServerFrame::Signal {
                kind: SignalKind::Answer,
                from: "f".into(),
                from_device: None,
                payload: "{}".into()
            })
        );
        // RCP-014-MUST-059: the relay names the sender's device.
        let d = "d".repeat(64);
        assert_eq!(
            ServerFrame::parse(&format!(
                r#"{{"type":"rtc_offer","from":"f","from_device":"{d}","payload":"{{}}"}}"#
            )),
            Some(ServerFrame::Signal {
                kind: SignalKind::Offer,
                from: "f".into(),
                from_device: Some(d.clone()),
                payload: "{}".into()
            })
        );
        assert_eq!(
            ServerFrame::parse(
                r#"{"type":"error","code":"peer_offline","message":"peer offline","peer_id":"p"}"#
            ),
            Some(ServerFrame::Error {
                code: "peer_offline".into(),
                message: "peer offline".into(),
                peer_id: Some("p".into()),
                device_id: None,
            })
        );
        assert_eq!(
            ServerFrame::parse(r#"{"type":"presence","peer_id":"p","online":true}"#),
            Some(ServerFrame::Presence {
                peer_id: "p".into(),
                online: true,
                devices: vec![],
            })
        );
        // RCP-014-MUST-061: the push lists the account's devices.
        assert_eq!(
            ServerFrame::parse(&format!(
                r#"{{"type":"presence","peer_id":"p","online":true,"devices":["{d}","x"]}}"#
            )),
            Some(ServerFrame::Presence {
                peer_id: "p".into(),
                online: true,
                devices: vec![d],
            })
        );
        assert_eq!(
            ServerFrame::parse(r#"{"type":"rtc_offer","from":"f"}"#),
            None
        );
        assert_eq!(ServerFrame::parse("not json"), None);
        assert_eq!(
            ServerFrame::parse(r#"{"type":"stats"}"#),
            Some(ServerFrame::Other("stats".into()))
        );
        assert_eq!(
            ServerFrame::parse(r#"{"type":"revoked","peer_id":"p","device_id":"d"}"#),
            Some(ServerFrame::Revoked {
                peer_id: "p".into(),
                device_id: "d".into(),
            })
        );
    }

    /// A device's real bundle (four ML-KEM-1024 one-time PQ pre-keys and eight classical ones,
    /// RCP-002 §11.1) and its list travel in the identity frame whole (RCP-014-MUST-013).
    #[test]
    fn the_identity_frame_carries_a_full_post_quantum_device_bundle() {
        use rtci_chat_core::device::OwnDevice;
        use rtci_chat_protocol::device::LinkBundle;
        let (own, list) = OwnDevice::create_account(1_700_000_000, None).unwrap();
        let bundle = LinkBundle::from(&own.bundle()).to_cbor().unwrap();
        assert!(bundle.len() > 8192, "{}", bundle.len());
        assert!(bundle.len() <= MAX_FRAME_CBOR, "{}", bundle.len());
        let device = DeviceIdentity {
            device_id: hex::encode(own.device_id()),
            bundle,
            list: list.to_cbor().unwrap(),
        };
        assert_eq!(
            DcFrame::parse(DcFrame::identity("abc", false, Some(&device)).as_bytes()),
            DcFrame::Identity {
                peer_id: "abc".into(),
                device: Some(device),
                features: vec![],
            }
        );
    }

    #[test]
    fn data_channel_frames_match_the_pwa() {
        assert_eq!(
            DcFrame::parse(DcFrame::identity("abc", true, None).as_bytes()),
            DcFrame::Identity {
                peer_id: "abc".into(),
                device: None,
                features: vec![FEATURE_ICE_RESTART.into()],
            }
        );
        assert_eq!(
            DcFrame::identity("abc", false, None),
            r#"{"peerId":"abc","type":"identity"}"#
        );
        // RCP-014-MUST-013: deviceId, bundle and list travel in the identity frame.
        let device = DeviceIdentity {
            device_id: "d".repeat(64),
            bundle: vec![0xa1, 0x00],
            list: vec![0xa2, 0x01, 0x02],
        };
        assert_eq!(
            DcFrame::parse(DcFrame::identity("abc", true, Some(&device)).as_bytes()),
            DcFrame::Identity {
                peer_id: "abc".into(),
                device: Some(device.clone()),
                features: vec![FEATURE_ICE_RESTART.into()],
            }
        );
        // Some of the three: a client of an earlier revision (§9.7).
        assert_eq!(
            DcFrame::parse(br#"{"type":"identity","peerId":"p","deviceId":"ab"}"#),
            DcFrame::Identity {
                peer_id: "p".into(),
                device: None,
                features: vec![],
            }
        );
        assert_eq!(
            DcFrame::parse(DcFrame::device_list(&device.list).as_bytes()),
            DcFrame::DeviceList {
                list: device.list.clone()
            }
        );
        assert_eq!(
            DcFrame::parse(DcFrame::link(&[4, 5]).as_bytes()),
            DcFrame::Link {
                payload: vec![4, 5]
            }
        );
        assert_eq!(
            DcFrame::parse(DcFrame::handshake(&[1, 2, 3]).as_bytes()),
            DcFrame::Handshake {
                payload: vec![1, 2, 3]
            }
        );
        assert_eq!(
            DcFrame::parse(DcFrame::chat("00ff").as_bytes()),
            DcFrame::Envelope { hex: "00ff".into() }
        );
        // The PWA sends exactly these shapes (webrtc.js).
        assert_eq!(
            DcFrame::parse(br#"{"type":"identity","peerId":"p"}"#),
            DcFrame::Identity {
                peer_id: "p".into(),
                device: None,
                features: vec![],
            }
        );
        // Features that are not a list of strings are no features.
        assert_eq!(
            DcFrame::parse(br#"{"type":"identity","peerId":"p","features":"ice-restart"}"#),
            DcFrame::Identity {
                peer_id: "p".into(),
                device: None,
                features: vec![],
            }
        );
        assert_eq!(
            DcFrame::parse(br#"{"type":"identity","peerId":"p","features":["x",1,"ice-restart"]}"#),
            DcFrame::Identity {
                peer_id: "p".into(),
                device: None,
                features: vec!["x".into(), "ice-restart".into()],
            }
        );
        assert_eq!(
            DcFrame::parse(br#"{"type":"chat","payload":"abcd"}"#),
            DcFrame::Envelope { hex: "abcd".into() }
        );
        assert_eq!(
            DcFrame::parse(b"abcd"),
            DcFrame::Envelope { hex: "abcd".into() }
        );
        assert_eq!(
            DcFrame::parse(br#"{"type":"gossip","msgId":"1","payload":"ab","ttl":2}"#),
            DcFrame::Other
        );
        assert_eq!(DcFrame::parse(b"\xff\xfe"), DcFrame::Other);
        assert_eq!(DcFrame::parse(b"xyz"), DcFrame::Other);
    }

    #[test]
    fn initiator_tie_break_matches_the_pwa() {
        assert!(should_initiate("aa", "bb"));
        assert!(!should_initiate("bb", "aa"));
        assert!(!should_initiate("aa", "AA"));
        assert!(should_initiate("AA", "bb"));
    }

    /// RCP-014-MUST-072: between accounts the lower PeerId's device offers, whatever the
    /// device ids; between siblings the lower device id does.
    #[test]
    fn device_initiator_follows_the_account_then_the_device() {
        assert!(device_should_initiate("aa", "ff", "bb", Some("00")));
        assert!(!device_should_initiate("bb", "00", "aa", Some("ff")));
        assert!(device_should_initiate("aa", "ff", "bb", None));
        assert!(device_should_initiate("aa", "01", "aa", Some("02")));
        assert!(!device_should_initiate("aa", "02", "aa", Some("01")));
        assert!(!device_should_initiate("aa", "01", "aa", None));
    }

    #[test]
    fn sdp_json_is_the_browser_shape() {
        let s = SdpJson {
            sdp_type: "offer".into(),
            sdp: "v=0".into(),
        };
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"type":"offer","sdp":"v=0"}"#
        );
    }
}
