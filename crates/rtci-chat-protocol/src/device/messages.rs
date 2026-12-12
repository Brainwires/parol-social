//! The message bodies of RCP-014 §4 (DEVICE_LIST, DEVICE_LINK, DEVICE_SYNC), the handshake
//! payloads of §6.3 and §6.4 (LINK_INIT, LINK_RESP, LINK_SAS_CONFIRM), the link payload and
//! the link code of §6.1.
//!
//! Encodings only: what a body means to a session, a store or a screen is decided elsewhere.

use super::list::{DeviceList, WireDeviceList};
use super::{WireDeviceCertificate, fixed, from_cbor, to_cbor};
use crate::ProtocolError;
use crate::base45::{self, Base45Error};
use crate::prekey::{WirePqFields, WirePqOpk, pq_fields};
use crate::relay_auth::RelayName;
use rtci_chat_crypto::device::{DeviceCertificate, DevicePreKeyBundle};
use rtci_chat_crypto::link::LinkSeed;
use rtci_chat_crypto::pqxdh::{DevicePreKeyBundleKind, PqDevicePreKeyBundle, PqPreKeys};
use rtci_chat_crypto::{IdentityKeyPair, OneTimePreKey};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The `v` of every RCP-014 body.
const BODY_VERSION: u8 = 1;
/// `State.data` is at most this many bytes (RCP-014 §4.3).
pub const MAX_STATE_DATA: usize = 16384;
/// The text prefix of a link code (RCP-014 §6.1).
pub const LINK_CODE_PREFIX: &str = "rclink:";
/// A link payload older than this, measured from its coarsened `ts` to the current coarsened
/// time, is rejected (RCP-014-MUST-029).
pub const LINK_PAYLOAD_MAX_AGE_SECS: u64 = 30 * 60;
/// The bucket `ts` is coarsened to (RCP-014 §6.1, as RCP-003 §3.1).
pub const LINK_PAYLOAD_TS_BUCKET_SECS: u64 = 300;
/// Longest link code text a decoder reads (the vector's is 178 characters).
pub const LINK_CODE_MAX_CHARS: usize = 1024;

fn bad(what: &str) -> ProtocolError {
    ProtocolError::CborDecode(what.to_owned())
}

#[derive(Deserialize)]
struct Head {
    v: u8,
    t: String,
}

fn head(bytes: &[u8]) -> Result<Head, ProtocolError> {
    let h: Head = from_cbor(bytes)?;
    if h.v != BODY_VERSION {
        return Err(ProtocolError::InvalidVersion {
            expected: BODY_VERSION,
            got: h.v,
        });
    }
    Ok(h)
}

// ── §4.2 DEVICE_LIST (0x16) ──────────────────────────────────────────────────

/// The body of a DEVICE_LIST envelope (RCP-014 §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceListMessage {
    /// `{ "v": 1, "t": "list", "list": DeviceList }`: the sender's account's list, or, in
    /// answer to a `request`, the newest list the sender holds of the receiver's account.
    List(DeviceList),
    /// `{ "v": 1, "t": "request", "of": bstr(32) }`: the PeerId whose list is wanted.
    Request { of: [u8; 32] },
}

#[derive(Serialize, Deserialize)]
struct WireListBody {
    v: u8,
    t: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    list: Option<WireDeviceList>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    of: Option<ByteBuf>,
}

impl DeviceListMessage {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        let body = match self {
            Self::List(list) => WireListBody {
                v: BODY_VERSION,
                t: "list".into(),
                list: Some(WireDeviceList::from(list)),
                of: None,
            },
            Self::Request { of } => WireListBody {
                v: BODY_VERSION,
                t: "request".into(),
                list: None,
                of: Some(ByteBuf::from(of.to_vec())),
            },
        };
        to_cbor(&body)
    }

    /// Decode a body. An error means the receiver ignores it (RCP-014-MUST-010); a `list`
    /// is returned unverified and MUST be verified under §3.3 before it is acted on.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let body: WireListBody = from_cbor(bytes)?;
        if body.v != BODY_VERSION {
            return Err(ProtocolError::InvalidVersion {
                expected: BODY_VERSION,
                got: body.v,
            });
        }
        match body.t.as_str() {
            "list" => Ok(Self::List(
                body.list
                    .ok_or_else(|| bad("list body without list"))?
                    .try_into()?,
            )),
            "request" => Ok(Self::Request {
                of: fixed::<32>(&body.of.ok_or_else(|| bad("request without of"))?, "of")?,
            }),
            other => Err(bad(&format!("unknown DEVICE_LIST body type {other:?}"))),
        }
    }
}

// ── §4.3 DEVICE_LINK (0x17) ──────────────────────────────────────────────────

/// The account's Ed25519 secret key as it crosses to a new link-capable device in a `Grant`
/// (RCP-014-MUST-042). The only time the key leaves a device; zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AccountKeySecret(pub [u8; 32]);

impl AccountKeySecret {
    /// The account key pair this secret is.
    pub fn to_identity(&self) -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&self.0)
    }
}

impl core::fmt::Debug for AccountKeySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountKeySecret([redacted])")
    }
}

/// The kinds of account state a `State` message carries (RCP-014 §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateKind {
    Contacts,
    Settings,
    History,
}

impl StateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contacts => "contacts",
            Self::Settings => "settings",
            Self::History => "history",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "contacts" => Some(Self::Contacts),
            "settings" => Some(Self::Settings),
            "history" => Some(Self::History),
            _ => None,
        }
    }
}

/// `Grant` (RCP-014 §4.3, §6.5): the new device's certificate, the list that names it, the
/// account key when and only when it is link-capable, and how many `State` messages follow.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DeviceLinkGrant {
    #[zeroize(skip)]
    pub cert: DeviceCertificate,
    #[zeroize(skip)]
    pub list: DeviceList,
    pub ak: Option<AccountKeySecret>,
    pub chunks: u64,
}

/// Why a `Grant` is refused by the new device (RCP-014-MUST-044).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("the certificate is not for this device's key")]
    NotOurCertificate,
    #[error("the certificate does not verify: {0}")]
    Certificate(String),
    #[error("the list does not verify: {0}")]
    List(#[from] super::list::DeviceListError),
    #[error("the list does not name this device")]
    NotOnList,
    #[error("the account key is present but this device is not link-capable, or the reverse")]
    LinkMismatch,
}

impl DeviceLinkGrant {
    /// The checks of RCP-014-MUST-044 and MUST-042 that need nothing but the grant and this
    /// device's key: the certificate is for `own_dk` and verifies under its own `ak` (the key
    /// this device trusts from then on); the list verifies under that `ak` and names this
    /// device; `ak` is present exactly when the entry's `link` is true.
    pub fn verify(&self, own_dk: &[u8; 32]) -> Result<(), GrantError> {
        if self.cert.dk != *own_dk {
            return Err(GrantError::NotOurCertificate);
        }
        self.cert
            .verify(&self.cert.peer_id())
            .map_err(|e| GrantError::Certificate(e.to_string()))?;
        self.list.verify(&self.cert.ak)?;
        let entry = self
            .list
            .entry(&self.cert.device_id())
            .ok_or(GrantError::NotOnList)?;
        if entry.link != self.ak.is_some() {
            return Err(GrantError::LinkMismatch);
        }
        Ok(())
    }
}

/// The body of a DEVICE_LINK envelope (RCP-014 §4.3), sent only between devices of one
/// account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceLinkMessage {
    Grant(DeviceLinkGrant),
    /// One chunk of the account state: `seq` (0-based, one sequence for all kinds), the
    /// kind, at most [`MAX_STATE_DATA`] bytes cut at arbitrary boundaries.
    State {
        seq: u64,
        kind: StateKind,
        data: Vec<u8>,
    },
    /// The new device is installed and registered.
    Done {
        device_id: [u8; 32],
    },
    /// The device `device_id` was removed; `list` is the list without it.
    Unlink {
        device_id: [u8; 32],
        list: DeviceList,
    },
    /// The device `device_id` leaves on its own.
    Leave {
        device_id: [u8; 32],
    },
    /// After an identity rotation (§13, RCP-014-MUST-100): the receiving sibling's certificate
    /// under the new account key, the version 1 list under it, and, when and only when the
    /// sibling is link-capable on that list, the new account key's secret (as a `Grant`
    /// carries it, MUST-042: zeroized, and only inside the own-device session).
    Recert {
        cert: DeviceCertificate,
        list: DeviceList,
        ak: Option<AccountKeySecret>,
    },
}

#[derive(Serialize, Deserialize)]
struct WireGrant {
    v: u8,
    t: String,
    cert: WireDeviceCertificate,
    list: WireDeviceList,
    ak: Option<ByteBuf>,
    chunks: u64,
}

#[derive(Serialize, Deserialize)]
struct WireState {
    v: u8,
    t: String,
    seq: u64,
    kind: String,
    data: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireDeviceOnly {
    v: u8,
    t: String,
    device_id: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireUnlink {
    v: u8,
    t: String,
    device_id: ByteBuf,
    list: WireDeviceList,
}

#[derive(Serialize, Deserialize)]
struct WireRecert {
    v: u8,
    t: String,
    cert: WireDeviceCertificate,
    list: WireDeviceList,
    #[serde(default)]
    ak: Option<ByteBuf>,
}

impl DeviceLinkMessage {
    /// Encode a body. A `Grant` with `ak` writes the account secret into the output: the
    /// caller encrypts it in the own-device session and zeroizes the buffer.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Grant(g) => {
                let mut w = WireGrant {
                    v: BODY_VERSION,
                    t: "grant".into(),
                    cert: WireDeviceCertificate::from(&g.cert),
                    list: WireDeviceList::from(&g.list),
                    ak: g.ak.as_ref().map(|k| ByteBuf::from(k.0.to_vec())),
                    chunks: g.chunks,
                };
                let out = to_cbor(&w);
                // The wire copy of the account secret is erased here; the caller erases the
                // encoded body once it is encrypted (review L-3).
                if let Some(ak) = w.ak.as_mut() {
                    ak.zeroize();
                }
                out
            }
            Self::State { seq, kind, data } => {
                if data.len() > MAX_STATE_DATA {
                    return Err(ProtocolError::MessageTooLarge {
                        size: data.len(),
                        max: MAX_STATE_DATA,
                    });
                }
                to_cbor(&WireState {
                    v: BODY_VERSION,
                    t: "state".into(),
                    seq: *seq,
                    kind: kind.as_str().into(),
                    data: ByteBuf::from(data.clone()),
                })
            }
            Self::Done { device_id } => to_cbor(&WireDeviceOnly {
                v: BODY_VERSION,
                t: "done".into(),
                device_id: ByteBuf::from(device_id.to_vec()),
            }),
            Self::Unlink { device_id, list } => to_cbor(&WireUnlink {
                v: BODY_VERSION,
                t: "unlink".into(),
                device_id: ByteBuf::from(device_id.to_vec()),
                list: WireDeviceList::from(list),
            }),
            Self::Leave { device_id } => to_cbor(&WireDeviceOnly {
                v: BODY_VERSION,
                t: "leave".into(),
                device_id: ByteBuf::from(device_id.to_vec()),
            }),
            Self::Recert { cert, list, ak } => {
                let mut w = WireRecert {
                    v: BODY_VERSION,
                    t: "recert".into(),
                    cert: WireDeviceCertificate::from(cert),
                    list: WireDeviceList::from(list),
                    ak: ak.as_ref().map(|k| ByteBuf::from(k.0.to_vec())),
                };
                let out = to_cbor(&w);
                if let Some(ak) = w.ak.as_mut() {
                    ak.zeroize();
                }
                out
            }
        }
    }

    /// Decode a body. An error means the receiver ignores it (RCP-014-MUST-011); any `list`
    /// or `cert` is returned unverified.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let h = head(bytes)?;
        match h.t.as_str() {
            "grant" => {
                let mut w: WireGrant = from_cbor(bytes)?;
                let ak = match w.ak.take() {
                    Some(mut buf) => {
                        let key = fixed::<32>(&buf, "ak");
                        buf.zeroize();
                        Some(AccountKeySecret(key?))
                    }
                    None => None,
                };
                Ok(Self::Grant(DeviceLinkGrant {
                    cert: w.cert.try_into()?,
                    list: w.list.try_into()?,
                    ak,
                    chunks: w.chunks,
                }))
            }
            "state" => {
                let w: WireState = from_cbor(bytes)?;
                if w.data.len() > MAX_STATE_DATA {
                    return Err(ProtocolError::MessageTooLarge {
                        size: w.data.len(),
                        max: MAX_STATE_DATA,
                    });
                }
                Ok(Self::State {
                    seq: w.seq,
                    kind: StateKind::parse(&w.kind)
                        .ok_or_else(|| bad(&format!("unknown state kind {:?}", w.kind)))?,
                    data: w.data.into_vec(),
                })
            }
            "done" => {
                let w: WireDeviceOnly = from_cbor(bytes)?;
                Ok(Self::Done {
                    device_id: fixed::<32>(&w.device_id, "device_id")?,
                })
            }
            "unlink" => {
                let w: WireUnlink = from_cbor(bytes)?;
                Ok(Self::Unlink {
                    device_id: fixed::<32>(&w.device_id, "device_id")?,
                    list: w.list.try_into()?,
                })
            }
            "leave" => {
                let w: WireDeviceOnly = from_cbor(bytes)?;
                Ok(Self::Leave {
                    device_id: fixed::<32>(&w.device_id, "device_id")?,
                })
            }
            "recert" => {
                let mut w: WireRecert = from_cbor(bytes)?;
                let ak = match w.ak.take() {
                    Some(mut buf) => {
                        let key = fixed::<32>(&buf, "ak");
                        buf.zeroize();
                        Some(AccountKeySecret(key?))
                    }
                    None => None,
                };
                Ok(Self::Recert {
                    cert: w.cert.try_into()?,
                    list: w.list.try_into()?,
                    ak,
                })
            }
            other => Err(bad(&format!("unknown DEVICE_LINK body type {other:?}"))),
        }
    }
}

// ── §4.4 DEVICE_SYNC (0x18) ──────────────────────────────────────────────────

/// `Sent` (RCP-014 §4.4): a copy, for the sender's own devices, of a message the sender
/// sent to `to`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSyncSent {
    /// The PeerId the original message went to.
    pub to: [u8; 32],
    /// The original message type.
    pub mt: u8,
    /// The original `message_id`.
    pub id: [u8; 16],
    /// The sender's wall-clock Unix seconds when it was sent (inside the encryption).
    pub ts: u64,
    /// The original plaintext `body`.
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireSent {
    v: u8,
    t: String,
    to: ByteBuf,
    mt: u8,
    id: ByteBuf,
    ts: u64,
    body: ByteBuf,
}

impl DeviceSyncSent {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireSent {
            v: BODY_VERSION,
            t: "sent".into(),
            to: ByteBuf::from(self.to.to_vec()),
            mt: self.mt,
            id: ByteBuf::from(self.id.to_vec()),
            ts: self.ts,
            body: ByteBuf::from(self.body.clone()),
        })
    }

    /// Decode a body. An error means the receiver ignores it (RCP-014-MUST-012).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let h = head(bytes)?;
        if h.t != "sent" {
            return Err(bad(&format!("unknown DEVICE_SYNC body type {:?}", h.t)));
        }
        let w: WireSent = from_cbor(bytes)?;
        Ok(Self {
            to: fixed::<32>(&w.to, "to")?,
            mt: w.mt,
            id: fixed::<16>(&w.id, "id")?,
            ts: w.ts,
            body: w.body.into_vec(),
        })
    }
}

/// `Received` (RCP-014-MUST-110): a copy, for the account's own devices, of a content
/// message the link-capable device received from a single-device contact `from` (§9.7),
/// whose session that device alone holds. `id` is the envelope's `message_id`, `ts` the
/// receipt time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSyncReceived {
    /// The PeerId the message came from.
    pub from: [u8; 32],
    pub mt: u8,
    pub id: [u8; 16],
    pub ts: u64,
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireReceived {
    v: u8,
    t: String,
    from: ByteBuf,
    mt: u8,
    id: ByteBuf,
    ts: u64,
    body: ByteBuf,
}

impl DeviceSyncReceived {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireReceived {
            v: BODY_VERSION,
            t: "received".into(),
            from: ByteBuf::from(self.from.to_vec()),
            mt: self.mt,
            id: ByteBuf::from(self.id.to_vec()),
            ts: self.ts,
            body: ByteBuf::from(self.body.clone()),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let h = head(bytes)?;
        if h.t != "received" {
            return Err(bad(&format!("unknown DEVICE_SYNC body type {:?}", h.t)));
        }
        let w: WireReceived = from_cbor(bytes)?;
        Ok(Self {
            from: fixed::<32>(&w.from, "from")?,
            mt: w.mt,
            id: fixed::<16>(&w.id, "id")?,
            ts: w.ts,
            body: w.body.into_vec(),
        })
    }
}

/// The body of a DEVICE_SYNC envelope (RCP-014 §4.4, MUST-110): either kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceSyncMessage {
    Sent(DeviceSyncSent),
    Received(DeviceSyncReceived),
}

impl DeviceSyncMessage {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Sent(s) => s.to_cbor(),
            Self::Received(r) => r.to_cbor(),
        }
    }

    /// Decode a body of either kind. An error means the receiver ignores it (MUST-012).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let h = head(bytes)?;
        match h.t.as_str() {
            "sent" => Ok(Self::Sent(DeviceSyncSent::from_cbor(bytes)?)),
            "received" => Ok(Self::Received(DeviceSyncReceived::from_cbor(bytes)?)),
            other => Err(bad(&format!("unknown DEVICE_SYNC body type {other:?}"))),
        }
    }
}

// ── §3.4 DevicePreKeyBundle and §6.3 LinkHandshake ───────────────────────────

/// The wire form of a device's pre-key bundle (RCP-014 §3.4): keys `dk`, `spk`, `spk_id`,
/// `spk_sig`, `opks`, in a post-quantum bundle `pqspk`, `pqspk_id`, `pqopks` (RCP-002 §11.1),
/// then `cert`. In a `LINK_RESP` the new device has no certificate yet and `cert` is null;
/// everywhere else it is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkBundle {
    pub dk: [u8; 32],
    pub spk: [u8; 32],
    pub spk_id: u32,
    /// Over `spk || spk_id` in a classical bundle, over `prekeys_v2_input` in a post-quantum
    /// one (RCP-002 §11.2).
    pub spk_sig: [u8; 64],
    pub opks: Vec<OneTimePreKey>,
    /// The post-quantum pre-keys; `None` in a classical bundle.
    pub pq: Option<PqPreKeys>,
    pub cert: Option<DeviceCertificate>,
}

#[derive(Serialize, Deserialize)]
struct WireOpk {
    id: u32,
    key: ByteBuf,
}

#[derive(Serialize, Deserialize)]
struct WireBundle {
    dk: ByteBuf,
    spk: ByteBuf,
    spk_id: u32,
    spk_sig: ByteBuf,
    opks: Vec<WireOpk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem_id: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqspk: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqspk_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqopks: Option<Vec<WirePqOpk>>,
    cert: Option<WireDeviceCertificate>,
}

impl From<&LinkBundle> for WireBundle {
    fn from(b: &LinkBundle) -> Self {
        let pq = b.pq.as_ref().map(WirePqFields::from);
        let (kem_id, pqspk, pqspk_id, pqopks) = match pq {
            Some(pq) => (
                Some(pq.kem_id),
                Some(pq.pqspk),
                Some(pq.pqspk_id),
                Some(pq.pqopks),
            ),
            None => (None, None, None, None),
        };
        Self {
            dk: ByteBuf::from(b.dk.to_vec()),
            spk: ByteBuf::from(b.spk.to_vec()),
            spk_id: b.spk_id,
            spk_sig: ByteBuf::from(b.spk_sig.to_vec()),
            opks: b
                .opks
                .iter()
                .map(|o| WireOpk {
                    id: o.id,
                    key: ByteBuf::from(o.key.to_vec()),
                })
                .collect(),
            kem_id,
            pqspk,
            pqspk_id,
            pqopks,
            cert: b.cert.as_ref().map(WireDeviceCertificate::from),
        }
    }
}

impl TryFrom<WireBundle> for LinkBundle {
    type Error = ProtocolError;
    fn try_from(w: WireBundle) -> Result<Self, ProtocolError> {
        Ok(Self {
            dk: fixed::<32>(&w.dk, "bundle.dk")?,
            spk: fixed::<32>(&w.spk, "bundle.spk")?,
            spk_id: w.spk_id,
            spk_sig: fixed::<64>(&w.spk_sig, "bundle.spk_sig")?,
            opks: w
                .opks
                .into_iter()
                .map(|o| {
                    Ok(OneTimePreKey {
                        id: o.id,
                        key: fixed::<32>(&o.key, "opk.key")?,
                    })
                })
                .collect::<Result<Vec<_>, ProtocolError>>()?,
            pq: pq_fields(w.kem_id, w.pqspk, w.pqspk_id, w.pqopks)?,
            cert: match w.cert {
                Some(c) => Some(c.try_into()?),
                None => None,
            },
        })
    }
}

impl From<&DevicePreKeyBundle> for LinkBundle {
    fn from(b: &DevicePreKeyBundle) -> Self {
        Self {
            dk: b.device_key,
            spk: b.signed_prekey,
            spk_id: b.signed_prekey_id,
            spk_sig: b.signed_prekey_sig,
            opks: b.one_time_prekeys.clone(),
            pq: None,
            cert: Some(b.cert.clone()),
        }
    }
}

impl From<&PqDevicePreKeyBundle> for LinkBundle {
    fn from(b: &PqDevicePreKeyBundle) -> Self {
        Self {
            dk: b.device_key,
            spk: b.signed_prekey,
            spk_id: b.signed_prekey_id,
            spk_sig: b.signed_prekey_sig,
            opks: b.one_time_prekeys.clone(),
            pq: Some(b.pq.clone()),
            cert: Some(b.cert.clone()),
        }
    }
}

impl From<&DevicePreKeyBundleKind> for LinkBundle {
    fn from(b: &DevicePreKeyBundleKind) -> Self {
        match b {
            DevicePreKeyBundleKind::Classical(b) => Self::from(b),
            DevicePreKeyBundleKind::PostQuantum(b) => Self::from(b),
        }
    }
}

/// A `LinkBundle` serializes as its CBOR map of RCP-014 §3.4 wherever it is a field of a larger
/// map (the `prekey_bundle` of a RCP-003 `BootstrapHandshake`, §9.6).
impl Serialize for LinkBundle {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireBundle::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LinkBundle {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        WireBundle::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

impl LinkBundle {
    /// Whether the bundle carries the post-quantum pre-keys (RCP-002 §11.1).
    pub fn is_post_quantum(&self) -> bool {
        self.pq.is_some()
    }

    /// The bundle as a verifiable [`DevicePreKeyBundle`] of the classical kind, if it carries a
    /// certificate. For a post-quantum bundle this is the classical view, whose `spk_sig`
    /// does not verify over `spk || spk_id` (RCP-002 §11.2); use [`Self::certified_kind`].
    pub fn certified(&self) -> Option<DevicePreKeyBundle> {
        Some(DevicePreKeyBundle {
            device_key: self.dk,
            signed_prekey: self.spk,
            signed_prekey_id: self.spk_id,
            signed_prekey_sig: self.spk_sig,
            one_time_prekeys: self.opks.clone(),
            cert: self.cert.clone()?,
        })
    }

    /// The bundle as a verifiable bundle of its kind (RCP-002 §11.1, §11.7), if it carries a
    /// certificate.
    pub fn certified_kind(&self) -> Option<DevicePreKeyBundleKind> {
        let cert = self.cert.clone()?;
        Some(match &self.pq {
            None => DevicePreKeyBundleKind::Classical(DevicePreKeyBundle {
                device_key: self.dk,
                signed_prekey: self.spk,
                signed_prekey_id: self.spk_id,
                signed_prekey_sig: self.spk_sig,
                one_time_prekeys: self.opks.clone(),
                cert,
            }),
            Some(pq) => DevicePreKeyBundleKind::PostQuantum(PqDevicePreKeyBundle {
                device_key: self.dk,
                signed_prekey: self.spk,
                signed_prekey_id: self.spk_id,
                signed_prekey_sig: self.spk_sig,
                one_time_prekeys: self.opks.clone(),
                pq: pq.clone(),
                cert,
            }),
        })
    }

    /// Encode as the CBOR map of RCP-014 §3.4.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireBundle::from(self))
    }

    /// Decode the CBOR map of RCP-014 §3.4; unverified.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_cbor::<WireBundle>(bytes)?.try_into()
    }
}

/// The `type` of a link handshake payload (RCP-014 §4.1, §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LinkHandshakeType {
    /// Linker → new device.
    LinkInit = 0x20,
    /// New device → linker.
    LinkResp = 0x21,
}

/// `LinkHandshake` (RCP-014 §6.3): the payload of a `LINK_INIT` or `LINK_RESP` HANDSHAKE
/// envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkHandshake {
    pub kind: LinkHandshakeType,
    /// The sender's device public key.
    pub dk: [u8; 32],
    /// The sender's ephemeral X25519 public key, new for this exchange.
    pub ek: [u8; 32],
    /// 128 random bits.
    pub nonce: [u8; 16],
    /// `HMAC-SHA-256(LS, "RCP-014-link-proof-v1" || role || dk || ek || nonce)`
    /// ([`rtci_chat_crypto::link::link_proof`]).
    pub proof: [u8; 32],
    /// The sender's bundle; in `LINK_RESP` its `cert` is null.
    pub bundle: LinkBundle,
}

#[derive(Serialize, Deserialize)]
struct WireLinkHandshake {
    #[serde(rename = "type")]
    kind: u8,
    dk: ByteBuf,
    ek: ByteBuf,
    nonce: ByteBuf,
    proof: ByteBuf,
    bundle: WireBundle,
}

impl LinkHandshake {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireLinkHandshake {
            kind: self.kind as u8,
            dk: ByteBuf::from(self.dk.to_vec()),
            ek: ByteBuf::from(self.ek.to_vec()),
            nonce: ByteBuf::from(self.nonce.to_vec()),
            proof: ByteBuf::from(self.proof.to_vec()),
            bundle: WireBundle::from(&self.bundle),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let w: WireLinkHandshake = from_cbor(bytes)?;
        let kind = match w.kind {
            0x20 => LinkHandshakeType::LinkInit,
            0x21 => LinkHandshakeType::LinkResp,
            other => return Err(ProtocolError::InvalidMessageType(other)),
        };
        Ok(Self {
            kind,
            dk: fixed::<32>(&w.dk, "dk")?,
            ek: fixed::<32>(&w.ek, "ek")?,
            nonce: fixed::<16>(&w.nonce, "nonce")?,
            proof: fixed::<32>(&w.proof, "proof")?,
            bundle: w.bundle.try_into()?,
        })
    }
}

/// `LINK_SAS_CONFIRM` (RCP-014 §6.4, `type` 0x22): `sas_mac` over the six digits with the
/// sender's role byte ([`rtci_chat_crypto::link::link_sas_confirm_mac`]) and a 16-byte nonce.
/// The specification names `sas_mac` and the nonce; the key names follow RCP-003 §3.4's
/// `SASVerify` (`type`, `sas_mac`, `nonce`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSasConfirm {
    pub sas_mac: [u8; 32],
    pub nonce: [u8; 16],
}

/// The `type` of a `LINK_SAS_CONFIRM`.
pub const LINK_SAS_CONFIRM_TYPE: u8 = 0x22;

#[derive(Serialize, Deserialize)]
struct WireSasConfirm {
    #[serde(rename = "type")]
    kind: u8,
    sas_mac: ByteBuf,
    nonce: ByteBuf,
}

impl LinkSasConfirm {
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireSasConfirm {
            kind: LINK_SAS_CONFIRM_TYPE,
            sas_mac: ByteBuf::from(self.sas_mac.to_vec()),
            nonce: ByteBuf::from(self.nonce.to_vec()),
        })
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let w: WireSasConfirm = from_cbor(bytes)?;
        if w.kind != LINK_SAS_CONFIRM_TYPE {
            return Err(ProtocolError::InvalidMessageType(w.kind));
        }
        Ok(Self {
            sas_mac: fixed::<32>(&w.sas_mac, "sas_mac")?,
            nonce: fixed::<16>(&w.nonce, "nonce")?,
        })
    }
}

// ── §6.1 LinkPayload and the link code ───────────────────────────────────────

/// `LinkPayload` (RCP-014 §6.1): what the new device shows, as a QR code and as text. Keys
/// `v`, `dk`, `ls`, `relay`, `ts`, `net`. Holds the link secret `ls`: zeroized on drop and
/// discarded when the device stops showing it (RCP-014-MUST-027).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LinkPayload {
    /// The new device's public key.
    pub dk: [u8; 32],
    /// The link secret: 32 bytes from a CSPRNG, new for every attempt.
    pub ls: LinkSeed,
    /// The relay the new device registered at (canonical name, RCP-001 §10.7), or none.
    pub relay: Option<String>,
    /// Coarsened Unix seconds (5-minute bucket) of generation.
    pub ts: u64,
    /// 0x01 internet relay, 0x02 LAN, 0x03 Bluetooth (as RCP-003).
    pub net: u8,
}

impl core::fmt::Debug for LinkPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkPayload")
            .field("dk", &self.dk)
            .field("ls", &self.ls)
            .field("relay", &self.relay)
            .field("ts", &self.ts)
            .field("net", &self.net)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct WireLinkPayload {
    v: u8,
    dk: ByteBuf,
    ls: ByteBuf,
    relay: Option<String>,
    ts: u64,
    net: u8,
}

/// Why a link code is refused (RCP-014-MUST-097, MUST-029).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkCodeError {
    /// The text does not begin with `rclink:`: it is not a link code (a contact code, say).
    #[error("not a link code: the text does not begin with `rclink:`")]
    MissingPrefix,
    /// Longer than any link code.
    #[error("the text is longer than a link code")]
    TooLong,
    /// The remainder is not base45.
    #[error("the code is not valid base45: {0}")]
    Base45(#[from] Base45Error),
    /// The bytes are not a LinkPayload.
    #[error("the code does not carry a link payload: {0}")]
    Payload(String),
    /// `ts` is more than 30 minutes before the current coarsened time (RCP-014-MUST-029).
    #[error("the link code has expired")]
    Expired,
}

impl LinkPayload {
    /// Coarsen a time to the payload's bucket.
    pub fn coarsen(unix_secs: u64) -> u64 {
        (unix_secs / LINK_PAYLOAD_TS_BUCKET_SECS) * LINK_PAYLOAD_TS_BUCKET_SECS
    }

    /// The payload the new device shows at `now_secs`: `ts` coarsened.
    pub fn new(dk: [u8; 32], ls: LinkSeed, relay: Option<String>, now_secs: u64, net: u8) -> Self {
        Self {
            dk,
            ls,
            relay,
            ts: Self::coarsen(now_secs),
            net,
        }
    }

    /// Encode as the CBOR map of §6.1.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireLinkPayload {
            v: BODY_VERSION,
            dk: ByteBuf::from(self.dk.to_vec()),
            ls: ByteBuf::from(self.ls.0.to_vec()),
            relay: self.relay.clone(),
            ts: self.ts,
            net: self.net,
        })
    }

    /// Decode the CBOR map of §6.1. A map without `dk` and `ls` (a RCP-003 QRPayload, which
    /// has `ik` and `seed`) is refused (RCP-014-MUST-028); `relay`, when present, must be a
    /// canonical relay name.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, LinkCodeError> {
        let mut w: WireLinkPayload =
            from_cbor(bytes).map_err(|e| LinkCodeError::Payload(e.to_string()))?;
        if w.v != BODY_VERSION {
            return Err(LinkCodeError::Payload(format!(
                "unsupported version {}",
                w.v
            )));
        }
        let dk = fixed::<32>(&w.dk, "dk").map_err(|e| LinkCodeError::Payload(e.to_string()))?;
        let ls = fixed::<32>(&w.ls, "ls");
        w.ls.zeroize();
        let ls = LinkSeed(ls.map_err(|e| LinkCodeError::Payload(e.to_string()))?);
        if !matches!(w.net, 0x01..=0x03) {
            return Err(LinkCodeError::Payload(format!("unknown net {}", w.net)));
        }
        if let Some(relay) = &w.relay {
            RelayName::parse(relay)
                .map_err(|e| LinkCodeError::Payload(format!("relay name: {e}")))?;
        }
        Ok(Self {
            dk,
            ls,
            relay: w.relay.take(),
            ts: w.ts,
            net: w.net,
        })
    }

    /// RCP-014-MUST-029: refuse a payload whose `ts` is more than 30 minutes before, or more
    /// than 30 minutes after, the current coarsened time (the bound of RCP-003-MUST-011).
    pub fn check_freshness(&self, now_secs: u64) -> Result<(), LinkCodeError> {
        let now = Self::coarsen(now_secs);
        if now.abs_diff(self.ts) > LINK_PAYLOAD_MAX_AGE_SECS {
            return Err(LinkCodeError::Expired);
        }
        Ok(())
    }
}

/// `link_code = "rclink:" || base45(CBOR(LinkPayload))` (RCP-014 §6.1): the one string used
/// for the QR code and for the text.
pub fn encode_link_code(payload: &LinkPayload) -> Result<String, ProtocolError> {
    let mut cbor = payload.to_cbor()?;
    let mut code = String::with_capacity(LINK_CODE_PREFIX.len() + cbor.len().div_ceil(2) * 3);
    code.push_str(LINK_CODE_PREFIX);
    code.push_str(&base45::encode(&cbor));
    cbor.zeroize();
    Ok(code)
}

/// The link code in the form to copy and share: every blank of the base45 text written as
/// `_`, which base45 does not use (RCP-014 §6.1, as RCP-003's pairing code).
pub fn link_code_for_copying(code: &str) -> String {
    code.replace(' ', "_")
}

/// The text of a scanned or pasted code with what copying adds removed: in the copy form
/// (with `_`) every white-space character and quote, and `_` back to a blank; otherwise line
/// breaks, tabs and quotes (blanks are base45 characters there). Leading white space goes in
/// both forms, since no code begins with a blank.
fn clean_code_text(text: &str) -> String {
    let text = text.trim_start();
    if text.contains('_') {
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .map(|c| if c == '_' { ' ' } else { c })
            .collect()
    } else {
        text.chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\t' | '"' | '\''))
            .collect()
    }
}

/// Whether pasted or scanned text is a link code, so that a RCP-003 contact flow refuses it
/// (RCP-014-MUST-097). True when the cleaned text begins with `rclink:`.
pub fn is_link_code(text: &str) -> bool {
    clean_code_text(text).starts_with(LINK_CODE_PREFIX)
}

/// Decode a link code from its camera or pasted text, in either form (RCP-014-MUST-097).
/// Refuses text that does not begin with `rclink:` (a RCP-003 contact code has no prefix) or
/// whose remainder is not the base45 of a LinkPayload. Freshness is
/// [`LinkPayload::check_freshness`].
pub fn decode_link_code(text: &str) -> Result<LinkPayload, LinkCodeError> {
    let mut clean = clean_code_text(text);
    if clean.len() > LINK_CODE_MAX_CHARS {
        clean.zeroize();
        return Err(LinkCodeError::TooLong);
    }
    let Some(rest) = clean.strip_prefix(LINK_CODE_PREFIX) else {
        clean.zeroize();
        return Err(LinkCodeError::MissingPrefix);
    };
    let decoded = base45::decode(rest);
    clean.zeroize();
    let mut cbor = decoded?;
    let payload = LinkPayload::from_cbor(&cbor);
    cbor.zeroize();
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::list::DeviceEntry;
    use rtci_chat_crypto::DeviceKeyPair;

    fn ak() -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&[1; 32])
    }

    fn list_with(ak: &IdentityKeyPair, seeds: &[(u8, bool)]) -> DeviceList {
        let devices = seeds
            .iter()
            .map(|(s, link)| {
                let dk = DeviceKeyPair::from_secret_bytes(&[*s; 32]);
                DeviceEntry::new(dk.public_key_bytes(), None, 1, *link)
            })
            .collect();
        DeviceList::issue(ak, 1, 1, None, None, devices).unwrap()
    }

    #[test]
    fn device_list_bodies_round_trip_and_unknown_is_refused() {
        let ak = ak();
        let list = list_with(&ak, &[(2, true)]);
        let m = DeviceListMessage::List(list.clone());
        let bytes = m.to_cbor().unwrap();
        assert_eq!(DeviceListMessage::from_cbor(&bytes).unwrap(), m);
        let r = DeviceListMessage::Request { of: [7; 32] };
        assert_eq!(
            DeviceListMessage::from_cbor(&r.to_cbor().unwrap()).unwrap(),
            r
        );
        // v != 1, an unknown t, not a map: each is an error the receiver ignores.
        let mut wrong_v = Vec::new();
        ciborium::into_writer(
            &WireListBody {
                v: 2,
                t: "list".into(),
                list: Some(WireDeviceList::from(&list)),
                of: None,
            },
            &mut wrong_v,
        )
        .unwrap();
        assert!(DeviceListMessage::from_cbor(&wrong_v).is_err());
        let mut unknown = Vec::new();
        ciborium::into_writer(
            &WireListBody {
                v: 1,
                t: "zap".into(),
                list: None,
                of: None,
            },
            &mut unknown,
        )
        .unwrap();
        assert!(DeviceListMessage::from_cbor(&unknown).is_err());
        assert!(DeviceListMessage::from_cbor(&[0x01]).is_err());
    }

    #[test]
    fn device_link_bodies_round_trip_and_the_grant_is_checked() {
        let ak = ak();
        let own = DeviceKeyPair::from_secret_bytes(&[3; 32]);
        let list = list_with(&ak, &[(2, true), (3, false)]);
        let cert = DeviceCertificate::sign(&ak, &own.public_key_bytes(), 1);
        let grant = DeviceLinkGrant {
            cert: cert.clone(),
            list: list.clone(),
            ak: None,
            chunks: 2,
        };
        let m = DeviceLinkMessage::Grant(grant.clone());
        assert_eq!(
            DeviceLinkMessage::from_cbor(&m.to_cbor().unwrap()).unwrap(),
            m
        );
        grant.verify(&own.public_key_bytes()).unwrap();
        // The account key is present exactly when the entry is link-capable (MUST-042).
        let with_key = DeviceLinkGrant {
            cert: cert.clone(),
            list: list.clone(),
            ak: Some(AccountKeySecret(*ak.secret_bytes())),
            chunks: 2,
        };
        assert_eq!(
            with_key.verify(&own.public_key_bytes()),
            Err(GrantError::LinkMismatch)
        );
        let m = DeviceLinkMessage::Grant(with_key.clone());
        let back = DeviceLinkMessage::from_cbor(&m.to_cbor().unwrap()).unwrap();
        assert_eq!(back, m);
        let other = DeviceKeyPair::from_secret_bytes(&[4; 32]);
        assert_eq!(
            grant.verify(&other.public_key_bytes()),
            Err(GrantError::NotOurCertificate)
        );
        let not_listed = DeviceLinkGrant {
            cert,
            list: list_with(&ak, &[(2, true)]),
            ak: None,
            chunks: 2,
        };
        assert_eq!(
            not_listed.verify(&own.public_key_bytes()),
            Err(GrantError::NotOnList)
        );
        assert_eq!(
            format!("{:?}", AccountKeySecret([1; 32])),
            "AccountKeySecret([redacted])"
        );

        for m in [
            DeviceLinkMessage::State {
                seq: 3,
                kind: StateKind::Contacts,
                data: vec![1, 2, 3],
            },
            DeviceLinkMessage::Done { device_id: [5; 32] },
            DeviceLinkMessage::Unlink {
                device_id: [6; 32],
                list: list.clone(),
            },
            DeviceLinkMessage::Leave { device_id: [7; 32] },
        ] {
            assert_eq!(
                DeviceLinkMessage::from_cbor(&m.to_cbor().unwrap()).unwrap(),
                m
            );
        }
        let too_big = DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::History,
            data: vec![0; MAX_STATE_DATA + 1],
        };
        assert!(too_big.to_cbor().is_err());
        let fits = DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::History,
            data: vec![0; MAX_STATE_DATA],
        };
        assert!(fits.to_cbor().is_ok());
    }

    #[test]
    fn device_sync_round_trip() {
        let m = DeviceSyncSent {
            to: [1; 32],
            mt: 0x01,
            id: [2; 16],
            ts: 1_796_342_400,
            body: b"hello".to_vec(),
        };
        let bytes = m.to_cbor().unwrap();
        assert_eq!(DeviceSyncSent::from_cbor(&bytes).unwrap(), m);
        let mut other_t = bytes.clone();
        // "sent" -> "senx"
        let pos = other_t.windows(4).position(|w| w == b"sent").unwrap();
        other_t[pos + 3] = b'x';
        assert!(DeviceSyncSent::from_cbor(&other_t).is_err());
    }

    #[test]
    fn link_handshake_and_confirmation_round_trip() {
        let ak = ak();
        let dk = DeviceKeyPair::from_secret_bytes(&[2; 32]);
        let bundle = LinkBundle {
            dk: dk.public_key_bytes(),
            spk: [3; 32],
            spk_id: 9,
            spk_sig: [4; 64],
            opks: vec![OneTimePreKey {
                id: 1,
                key: [5; 32],
            }],
            pq: None,
            cert: Some(DeviceCertificate::sign(&ak, &dk.public_key_bytes(), 1)),
        };
        assert!(bundle.certified().is_some());
        assert_eq!(
            LinkBundle::from_cbor(&bundle.to_cbor().unwrap()).unwrap(),
            bundle
        );
        let init = LinkHandshake {
            kind: LinkHandshakeType::LinkInit,
            dk: dk.public_key_bytes(),
            ek: [6; 32],
            nonce: [7; 16],
            proof: [8; 32],
            bundle: bundle.clone(),
        };
        assert_eq!(
            LinkHandshake::from_cbor(&init.to_cbor().unwrap()).unwrap(),
            init
        );
        let resp = LinkHandshake {
            kind: LinkHandshakeType::LinkResp,
            bundle: LinkBundle {
                cert: None,
                ..bundle
            },
            ..init
        };
        let bytes = resp.to_cbor().unwrap();
        assert_eq!(LinkHandshake::from_cbor(&bytes).unwrap(), resp);
        assert!(
            resp.bundle.certified().is_none(),
            "LINK_RESP has no certificate"
        );
        assert_eq!(bytes[..7], [0xa6, 0x64, b't', b'y', b'p', b'e', 0x18]);
        assert_eq!(bytes[7], 0x21);

        let c = LinkSasConfirm {
            sas_mac: [9; 32],
            nonce: [10; 16],
        };
        let bytes = c.to_cbor().unwrap();
        assert_eq!(LinkSasConfirm::from_cbor(&bytes).unwrap(), c);
        assert_eq!(bytes[7], 0x22);
        // A RCP-003 SAS_CONFIRM (type 0x12) is not a LINK_SAS_CONFIRM.
        let mut rcp003 = bytes.clone();
        rcp003[7] = 0x12;
        assert!(LinkSasConfirm::from_cbor(&rcp003).is_err());
    }

    #[test]
    fn link_code_forms_prefix_and_freshness() {
        let payload = LinkPayload::new(
            [2; 32],
            LinkSeed([0x4c; 32]),
            Some("rtci.chat:443".into()),
            1_796_342_401,
            1,
        );
        assert_eq!(payload.ts, 1_796_342_400);
        let code = encode_link_code(&payload).unwrap();
        assert!(code.starts_with("rclink:"));
        assert_eq!(decode_link_code(&code).unwrap(), payload);
        let copy = link_code_for_copying(&code);
        assert!(!copy.contains(' '));
        assert_eq!(decode_link_code(&copy).unwrap(), payload);
        // What copying adds: quotes, line breaks, a leading blank.
        let messy = format!(" \"{}\"\n", copy.replace('-', "-\n"));
        assert_eq!(decode_link_code(&messy).unwrap(), payload);
        assert!(is_link_code(&messy));
        assert!(!is_link_code("N1LE-EXJCUPDE"));

        // A contact code has no prefix; a prefixed contact payload has no dk / ls.
        assert_eq!(
            decode_link_code(&code["rclink:".len()..]),
            Err(LinkCodeError::MissingPrefix)
        );
        let qr_like = {
            #[derive(Serialize)]
            struct Qr {
                v: u8,
                ik: ByteBuf,
                seed: ByteBuf,
                relay: Option<String>,
                ts: u64,
                net: u8,
            }
            to_cbor(&Qr {
                v: 1,
                ik: ByteBuf::from(vec![1; 32]),
                seed: ByteBuf::from(vec![2; 32]),
                relay: None,
                ts: 0,
                net: 1,
            })
            .unwrap()
        };
        let prefixed = format!("rclink:{}", base45::encode(&qr_like));
        assert!(matches!(
            decode_link_code(&prefixed),
            Err(LinkCodeError::Payload(_))
        ));
        assert!(matches!(
            decode_link_code("rclink:abc"),
            Err(LinkCodeError::Base45(_))
        ));
        assert_eq!(
            decode_link_code(&format!("rclink:{}", "A".repeat(LINK_CODE_MAX_CHARS))),
            Err(LinkCodeError::TooLong)
        );
        // A non-canonical relay name and an unknown net are refused.
        let mut bad = payload.clone();
        bad.relay = Some("RTCI.Chat:443".into());
        assert!(matches!(
            LinkPayload::from_cbor(&bad.to_cbor().unwrap()),
            Err(LinkCodeError::Payload(_))
        ));
        let mut bad = payload.clone();
        bad.net = 4;
        assert!(matches!(
            LinkPayload::from_cbor(&bad.to_cbor().unwrap()),
            Err(LinkCodeError::Payload(_))
        ));

        // Freshness (MUST-029): within 30 minutes of the current coarsened time, either way.
        payload.check_freshness(payload.ts + 1800 + 299).unwrap();
        assert_eq!(
            payload.check_freshness(payload.ts + 1800 + 300),
            Err(LinkCodeError::Expired)
        );
        payload.check_freshness(payload.ts - 1800).unwrap();
        assert_eq!(
            payload.check_freshness(payload.ts - 1800 - 300),
            Err(LinkCodeError::Expired)
        );
        assert_eq!(
            payload.check_freshness(payload.ts - 5000),
            Err(LinkCodeError::Expired)
        );
    }
}
