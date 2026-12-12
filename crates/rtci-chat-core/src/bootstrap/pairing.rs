//! The authenticated first contact of a bootstrap (RCP-003 §3.3, §3.4, §4, §5.4, §5.5) and
//! its hand-over to the RCP-002 handshake.
//!
//! A [`Pairing`] is one bootstrap between two peers, from SECRET_SHARED on. It is sans-I/O:
//! the caller carries the messages it produces ([`PairingOutput::Send`]) to the other peer
//! (as the payload of a RCP-001 envelope with `msg_type = 0x05` where a session exists, or as
//! frames of a direct connection) and feeds what arrives to [`Pairing::on_message`].
//!
//! ```text
//! initiator (scanned the code)                 responder (showed the code)
//!   BOOTSTRAP_INIT  {ik, ek, proof, nonce, prekey_bundle} ───────────▶  verify proof
//!   verify proof  ◀─────────── BOOTSTRAP_RESP {ik, ek, proof, nonce, prekey_bundle}
//!                         AUTHENTICATED on both sides
//!   [SAS requested by either: both show the SAS, each user confirms]
//!   SAS_CONFIRM {sas_mac, nonce} ◀──────────────────────────────────▶  SAS_CONFIRM
//!                       CONTACT_ESTABLISHED on both sides
//!   RCP-002 HandshakeInit (PQXDH on the responder's bundle) ─────────▶
//!                 ◀────────── RCP-002 HandshakeResponse {ratchet_key}
//!   first Double Ratchet message ────────────────────────────────────▶
//!                 ESTABLISHED: seed and Bootstrap Secret are erased
//! ```
//!
//! Any failure aborts the pairing: its state becomes [`PairingState::Aborted`] and the
//! Bootstrap Secret and every key it held are erased (§4: "Abort, erase BS").
//!
//! **Post-quantum (RCP-002 §11, RCP-003 v0.4).** The bundle in a `BootstrapHandshake` carries
//! the ML-KEM-1024 pre-keys of RCP-002 §11.1 (the last-resort key signed with the SPK, one
//! one-time key: this bundle serves exactly one handshake, RCP-002-SHOULD-013), and the
//! handshake after the proof is PQXDH (§11.8): the session that results is a post-quantum
//! one ([`Ratchet::PostQuantum`]) and runs the ratchet of RCP-015. A peer whose bundle is
//! classical gets what `pq_policy` says (§11.7, [`PairingOptions::pq_policy`]): refused under
//! `Required` ([`PairingError::PostQuantumRequired`]), a classical session under `Allowed`,
//! which the caller records and shows as such ([`Pairing::session_kind`]). A classical
//! `HandshakeInit` against this side's post-quantum bundle is refused (RCP-002-MUST-058).
//!
//! **Under RCP-014 (§9.6)** a pairing runs between one *device* of each account: `ik`, the
//! Bootstrap Secret, the proofs and the SAS stay the account's, but `prekey_bundle` is the
//! device's `DevicePreKeyBundle` (pre-keys signed by the device key, the certificate
//! inside), the RCP-002 handshake runs X3DH on the device keys (`ik_a` / `ik_b` carry them,
//! RCP-014 §9.2) and the session is keyed by `(PeerId, device_id)`
//! ([`Pairing::peer_device_id`]). A pairing started with [`Pairing::initiate_as_device`] /
//! [`Pairing::respond_as_device`] is of that kind; one started with [`Pairing::initiate`] /
//! [`Pairing::respond`] is the single-device kind. **A device pairs with a single-device
//! client too** (RCP-014 §9.7): when the peer's bundle turns out to be RCP-002's, a device
//! that holds the account key ([`PairingDevice::with_account`]) falls back to the
//! single-device kind for this pairing (its bundle signed by the account key, X3DH on the
//! identity keys) and the contact is kept as an account with one unnamed device
//! (`peer_device_id` is `None`). A single-device client takes a device's bundle in a
//! BOOTSTRAP_INIT as it is: as the responder it never computes on the peer's bundle, and the
//! device answers with a bundle of the single-device kind. Only a device without the account
//! key cannot pair with a single-device client ([`PairingError::LegacyPeer`]).

use super::{compute_bootstrap_proof, sas_digits, sas_emoji, sas_material};
use crate::CoreError;
use crate::session::Ratchet;
use rand::RngCore as _;
use rtci_chat_crypto::aead::ChaCha20Poly1305Cipher;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::kdf::hkdf_sha256;
use rtci_chat_crypto::pq_ratchet::PqRatchetSession;
pub use rtci_chat_crypto::pqxdh::PqPolicy;
use rtci_chat_crypto::pqxdh::{
    AEAD_ALGO_CHACHA20_POLY1305, DevicePqxdhKeyAgreement, DevicePreKeyBundleKind,
    PqOneTimePreKeyPair, PqPreKeyBundle, PqPreKeyRef, PqPreKeys, PqSignedPreKey, PqxdhHeader,
    PqxdhKeyAgreement, PreKeyBundleKind, handshake_ad_classical, handshake_ad_init,
    handshake_ad_response, initiator_session_kind, responder_session_kind,
    verify_prekey_signatures,
};
use rtci_chat_crypto::x3dh::{DeviceX3dhKeyAgreement, X3dhKeyAgreement};
use rtci_chat_crypto::{
    Aead as _, CryptoError, IdentityKeyPair, KeyAgreement as _, MlKemDecapsulationKey,
    MlKemEncapsulationKey, OneTimePreKey, PreKeyBundle, SessionKind, X3dhHeader,
};
use rtci_chat_protocol::device::LinkBundle;
pub use rtci_chat_protocol::prekey::WireHandshakeInit as HandshakeInit;
use rtci_chat_protocol::prekey::WirePreKeyBundle;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// `type` of a BootstrapHandshake sent by the peer that scanned the code.
pub const BOOTSTRAP_INIT: u8 = 0x10;
/// `type` of the BootstrapHandshake that answers it.
pub const BOOTSTRAP_RESP: u8 = 0x11;
/// `type` of a SASVerify message.
pub const SAS_CONFIRM: u8 = 0x12;
/// `type` of a RCP-002 HandshakeInit.
pub const HANDSHAKE_INIT: u8 = 0x01;
/// `type` of a RCP-002 HandshakeResponse.
pub const HANDSHAKE_RESPONSE: u8 = 0x02;
/// RCP-001 `msg_type` of the envelope these messages travel in.
pub const MSG_TYPE_HANDSHAKE: u8 = 0x05;

/// SECRET_SHARED times out after 5 minutes (§4).
pub const SECRET_SHARED_TIMEOUT_MS: u64 = 5 * 60 * 1000;
/// SAS_PENDING times out after 10 minutes (§4).
pub const SAS_TIMEOUT_MS: u64 = 10 * 60 * 1000;
/// The RCP-002 handshake times out after 60 seconds (RCP-002 §4).
pub const HANDSHAKE_TIMEOUT_MS: u64 = 60 * 1000;

/// Why a pairing was aborted or a message refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PairingError {
    #[error("malformed bootstrap message")]
    Malformed,
    #[error("the bootstrap proof did not verify")]
    ProofFailed,
    #[error("the bootstrap handshake nonce was seen before")]
    Replay,
    #[error("the pre-key bundle is not signed by the peer's identity key")]
    BadPreKeyBundle,
    #[error("the SAS confirmation did not verify")]
    SasMismatch,
    #[error("the user rejected the SAS")]
    SasRejected,
    #[error("the pairing timed out")]
    Timeout,
    #[error("not expected in this state")]
    WrongState,
    #[error("the RCP-002 handshake failed: {0}")]
    Handshake(String),
    /// The peer is a single-device client (RCP-014 §9.7) and this device does not hold the
    /// account key: it cannot sign a bundle of the single-device kind, so the two cannot
    /// pair. A link-capable device falls back instead.
    #[error(
        "the contact's app is a single-device client, and this device does not hold the account key it would pair with"
    )]
    LegacyPeer,
    /// The peer's bundle offers no post-quantum key and the local `pq_policy` is `required`
    /// (RCP-002-MUST-060): no session is established.
    #[error("the contact's device offers no post-quantum key")]
    PostQuantumRequired,
    /// A classical `HandshakeInit` against this side's post-quantum bundle
    /// (RCP-002-MUST-058): a downgrade attempt or a peer of an earlier revision.
    #[error("classical handshake against a post-quantum pre-key bundle")]
    ClassicalInitRefused,
}

impl From<CoreError> for PairingError {
    fn from(e: CoreError) -> Self {
        PairingError::Handshake(e.to_string())
    }
}

impl From<rtci_chat_crypto::CryptoError> for PairingError {
    fn from(e: rtci_chat_crypto::CryptoError) -> Self {
        match e {
            CryptoError::PostQuantumRequired | CryptoError::DeviceListedPostQuantum => {
                PairingError::PostQuantumRequired
            }
            CryptoError::ClassicalInitAgainstPostQuantumBundle => {
                PairingError::ClassicalInitRefused
            }
            other => PairingError::Handshake(other.to_string()),
        }
    }
}

impl From<rtci_chat_protocol::ProtocolError> for PairingError {
    fn from(_: rtci_chat_protocol::ProtocolError) -> Self {
        PairingError::Malformed
    }
}

/// The pre-key bundle as it goes on the wire in a `BootstrapHandshake`: RCP-002 §3.1's
/// (`ik`, `spk`, `spk_id`, `spk_sig`, `opks`, and the post-quantum fields of §11.1) for a
/// single-device client, or RCP-014 §3.4's `DevicePreKeyBundle` (`dk`, ..., `cert`) for a
/// device of an account. The kind shows in which of `ik` and `dk` is present; each is the
/// CBOR map its specification gives.
///
/// The variants differ in size (a device bundle carries five 1568-byte PQ pre-keys); a
/// bundle is one transient value per handshake, never stored in numbers.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BootstrapBundle {
    /// A device's bundle (RCP-014 §3.4, §9.6), certificate inside.
    Device(LinkBundle),
    /// The bundle of RCP-002 §3.1 (a single-device client, RCP-014 §9.7).
    Single(WirePreKeyBundle),
}

impl BootstrapBundle {
    /// Whether this is a device's bundle (RCP-014 §3.4).
    pub fn is_device(&self) -> bool {
        matches!(self, BootstrapBundle::Device(_))
    }

    /// Whether the bundle carries the post-quantum pre-keys (RCP-002 §11.1).
    pub fn is_post_quantum(&self) -> bool {
        match self {
            BootstrapBundle::Device(b) => b.is_post_quantum(),
            BootstrapBundle::Single(b) => b.is_post_quantum(),
        }
    }

    /// The device key of a device bundle (`dk`).
    pub fn device_key(&self) -> Option<[u8; 32]> {
        match self {
            BootstrapBundle::Device(b) => Some(b.dk),
            BootstrapBundle::Single(_) => None,
        }
    }

    /// The identity key of a single-device bundle (`ik`), when it is 32 bytes.
    pub fn identity_key(&self) -> Option<[u8; 32]> {
        match self {
            BootstrapBundle::Device(_) => None,
            BootstrapBundle::Single(b) => b.ik.as_slice().try_into().ok(),
        }
    }

    /// The device bundle, verified under `account_key` (RCP-014-MUST-009, RCP-002-MUST-052);
    /// [`PairingError::BadPreKeyBundle`] for a single-device bundle or one that fails.
    pub fn verified_device(
        &self,
        account_key: &[u8; 32],
    ) -> Result<DevicePreKeyBundleKind, PairingError> {
        match self {
            BootstrapBundle::Device(b) => verified_device(b, account_key),
            BootstrapBundle::Single(_) => Err(PairingError::BadPreKeyBundle),
        }
    }

    /// The single-device bundle, verified under `sender_ik` (RCP-002-MUST-003, MUST-052).
    pub fn verified(&self, sender_ik: &[u8; 32]) -> Result<PreKeyBundleKind, PairingError> {
        match self {
            BootstrapBundle::Single(b) => verified_single(b, sender_ik),
            BootstrapBundle::Device(_) => Err(PairingError::BadPreKeyBundle),
        }
    }
}

/// A peer's verified bundle, of either kind.
#[allow(clippy::large_enum_variant)]
enum PeerBundle {
    Legacy(PreKeyBundleKind),
    Device(DevicePreKeyBundleKind),
}

impl PeerBundle {
    fn is_post_quantum(&self) -> bool {
        match self {
            PeerBundle::Legacy(b) => b.is_post_quantum(),
            PeerBundle::Device(b) => b.is_post_quantum(),
        }
    }
}

/// The most classical one-time pre-keys a bundle in a bootstrap carries.
const MAX_OPKS: usize = 8;

/// The device bundle, once its lengths are right, its certificate verifies under
/// `account_key` (the `ik` of the peer) and is for its `dk`, and its pre-keys are signed by
/// that device key with the input of its kind (RCP-014-MUST-009, RCP-002-MUST-052).
fn verified_device(
    wire: &LinkBundle,
    account_key: &[u8; 32],
) -> Result<DevicePreKeyBundleKind, PairingError> {
    let bad = || PairingError::BadPreKeyBundle;
    if wire.opks.len() > MAX_OPKS {
        return Err(bad());
    }
    let bundle = wire.certified_kind().ok_or_else(bad)?;
    match &bundle {
        DevicePreKeyBundleKind::Classical(b) => b.verify(account_key).map_err(|_| bad())?,
        DevicePreKeyBundleKind::PostQuantum(b) => {
            b.verify(account_key).map(|_| ()).map_err(|_| bad())?
        }
    }
    Ok(bundle)
}

/// The bundle, once its lengths are right, its identity key is `sender_ik` and its pre-keys
/// are signed by that key with the input of its kind (RCP-002-MUST-003, MUST-052).
fn verified_single(
    wire: &WirePreKeyBundle,
    sender_ik: &[u8; 32],
) -> Result<PreKeyBundleKind, PairingError> {
    let bad = || PairingError::BadPreKeyBundle;
    let bundle = wire.clone().into_kind().map_err(|_| bad())?;
    if bundle.identity_key() != sender_ik {
        return Err(bad());
    }
    match &bundle {
        PreKeyBundleKind::Classical(b) => {
            if b.one_time_prekeys.len() > MAX_OPKS {
                return Err(bad());
            }
            let ik = ed25519_dalek::VerifyingKey::from_bytes(&b.identity_key).map_err(|_| bad())?;
            let sig: [u8; 64] = b
                .signed_prekey_sig
                .as_slice()
                .try_into()
                .map_err(|_| bad())?;
            verify_prekey_signatures(&ik, &b.signed_prekey, b.signed_prekey_id, &sig, None)
                .map_err(|_| bad())?;
        }
        PreKeyBundleKind::PostQuantum(b) => {
            if b.one_time_prekeys.len() > MAX_OPKS {
                return Err(bad());
            }
            b.verify().map(|_| ()).map_err(|_| bad())?;
        }
    }
    Ok(bundle)
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// BootstrapHandshake (RCP-003 §3.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootstrapHandshake {
    /// [`BOOTSTRAP_INIT`] or [`BOOTSTRAP_RESP`].
    #[serde(rename = "type")]
    pub msg_type: u8,
    /// Sender's Ed25519 identity public key.
    #[serde(with = "serde_bytes")]
    pub ik: Vec<u8>,
    /// Ephemeral X25519 public key.
    #[serde(with = "serde_bytes")]
    pub ek: Vec<u8>,
    /// `HMAC-SHA-256(BS, ik || ek || nonce)`.
    #[serde(with = "serde_bytes")]
    pub proof: Vec<u8>,
    /// 128-bit random nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    /// Sender's pre-key bundle (RCP-002 §3.1 with §11.1, or RCP-014 §3.4).
    pub prekey_bundle: BootstrapBundle,
    /// The sender requests SAS verification (§5.5 step 1). Not one of §3.3's fields: the
    /// spec has no message that tells a peer the other one requested (or skipped) the SAS,
    /// and both must agree on it to reach CONTACT_ESTABLISHED together. A receiver that does
    /// not know the field ignores it; absent means "not requested".
    #[serde(default, skip_serializing_if = "is_false")]
    pub sas: bool,
}

/// SASVerify (RCP-003 §3.4).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SasVerify {
    /// [`SAS_CONFIRM`].
    #[serde(rename = "type")]
    pub msg_type: u8,
    /// `HMAC-SHA-256(session_key, sas_string || "confirm")`; the session key of a bootstrap
    /// is its Bootstrap Secret.
    #[serde(with = "serde_bytes")]
    pub sas_mac: Vec<u8>,
    /// 128-bit random nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
}

/// RCP-002 HandshakeResponse (§3.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeResponse {
    #[serde(rename = "type")]
    pub msg_type: u8,
    #[serde(with = "serde_bytes")]
    pub ik_b: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ek_b: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ratchet_key: Vec<u8>,
}

#[derive(Deserialize)]
struct TypeOnly {
    #[serde(rename = "type")]
    msg_type: u8,
}

/// The `type` field of a handshake payload, if it is a CBOR map with one.
pub fn message_type(payload: &[u8]) -> Option<u8> {
    ciborium::from_reader::<TypeOnly, _>(payload)
        .ok()
        .map(|t| t.msg_type)
}

fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, PairingError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|_| PairingError::Malformed)?;
    Ok(buf)
}

fn from_cbor<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, PairingError> {
    ciborium::from_reader(data).map_err(|_| PairingError::Malformed)
}

fn arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], PairingError> {
    bytes.try_into().map_err(|_| PairingError::Malformed)
}

/// What the Bootstrap Secret is derived from on the side that does not know the other
/// peer's identity key until its BootstrapHandshake arrives.
pub enum BootstrapKey<'a> {
    /// The seed of a QR payload (§5.1 step 7).
    Seed(&'a [u8; 32]),
    /// A stretched passphrase (§5.2 step 3).
    Passphrase(&'a super::passphrase::StretchedPassphrase),
}

impl BootstrapKey<'_> {
    fn bootstrap_secret(
        &self,
        our_ik: &[u8; 32],
        their_ik: &[u8; 32],
    ) -> Result<[u8; 32], CoreError> {
        match self {
            BootstrapKey::Seed(seed) => super::derive_bootstrap_secret(seed, our_ik, their_ik),
            BootstrapKey::Passphrase(p) => p.bootstrap_secret(our_ik, their_ik),
        }
    }
}

/// Which end of the bootstrap this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Scanned the code (or entered the passphrase): sends BOOTSTRAP_INIT.
    Initiator,
    /// Showed the code: answers with BOOTSTRAP_RESP. "Alice" of the SAS computation.
    Responder,
}

impl Role {
    /// The role byte of the SAS confirmation MAC (RCP-003 §3.4): `0x01` initiator, `0x02`
    /// responder.
    pub fn byte(self) -> u8 {
        match self {
            Role::Initiator => 0x01,
            Role::Responder => 0x02,
        }
    }

    /// The other peer's role.
    pub fn peer(self) -> Role {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }
}

/// Where a pairing stands (§4, then RCP-002 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingState {
    /// BS derived, BOOTSTRAP_INIT sent, the answer not verified yet.
    SecretShared,
    /// Proofs verified, SAS requested: waiting for both users to confirm it.
    SasPending,
    /// CONTACT_ESTABLISHED, RCP-002 handshake under way: the initiator sent its
    /// HandshakeInit (OFFERED), the responder waits for it.
    Handshaking,
    /// The responder answered the HandshakeInit and waits for the first Double Ratchet
    /// message (RCP-002 ACCEPTED).
    Accepted,
    /// The RCP-002 session is ESTABLISHED; seed and Bootstrap Secret are erased.
    Established,
    /// Aborted: back to NO_CONTACT, everything erased.
    Aborted,
}

/// The Short Authentication String of a pairing (§5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sas {
    /// The 6-digit decimal SAS.
    pub digits: String,
    /// The emoji SAS: 5 of 256 emoji.
    pub emoji: [char; 5],
}

/// What the caller has to do after a step.
pub enum PairingOutput {
    /// Send this handshake message to the peer.
    Send(Vec<u8>),
    /// SAS_PENDING: display this SAS to the user (RCP-003-MUST-026) and ask whether it
    /// matches what the other peer shows ([`Pairing::confirm_sas`], [`Pairing::reject_sas`]).
    ShowSas(Sas),
    /// The RCP-002 session: use it for the peer from now on, in place of any earlier one.
    /// For the initiator it comes with [`PairingOutput::Established`], and its first message
    /// must be sent now (RCP-002-MUST-021). Post-quantum when the handshake was PQXDH,
    /// classical otherwise ([`Pairing::session_kind`]; RCP-002-MUST-060).
    Session(Box<Ratchet>),
    /// The RCP-002 session is ESTABLISHED and the bootstrap is over.
    Established {
        /// Both users confirmed the SAS.
        sas_verified: bool,
    },
}

/// This device's RCP-014 identity for a pairing of the device kind (§9.6): the device key
/// signs the pre-keys and runs X3DH, and the certificate goes in the bundle. With the
/// account key ([`Self::with_account`], a link-capable device) the pairing can fall back to
/// the single-device kind for a peer of an earlier revision (§9.7).
pub struct PairingDevice {
    device: DeviceKeyPair,
    cert: DeviceCertificate,
    account: Option<IdentityKeyPair>,
}

impl PairingDevice {
    /// `cert` must be the certificate of `device` under the account that pairs.
    pub fn new(device: &DeviceKeyPair, cert: DeviceCertificate) -> Self {
        Self {
            device: clone_device(device),
            cert,
            account: None,
        }
    }

    /// As [`Self::new`], for a link-capable device: `account` is the account key, which
    /// signs the bundle of the single-device kind when the peer turns out to be one.
    pub fn with_account(
        device: &DeviceKeyPair,
        cert: DeviceCertificate,
        account: &IdentityKeyPair,
    ) -> Self {
        Self {
            device: clone_device(device),
            cert,
            account: Some(clone_identity(account)),
        }
    }
}

/// What a pairing is started with besides its keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PairingOptions {
    /// Request SAS verification (RCP-003 §5.5 step 1).
    pub request_sas: bool,
    /// What an initiator does with a classical bundle (RCP-002 §11.7, MUST-060). The default
    /// is `Required`.
    pub pq_policy: PqPolicy,
    /// Publish a classical bundle (no PQ pre-keys) and accept a classical `HandshakeInit`:
    /// what a peer of an earlier revision does. For interoperability tests; a client never
    /// sets it (RCP-002 §11.8).
    pub classical_bundle: bool,
}

impl PairingOptions {
    /// The defaults with `request_sas` as given.
    pub fn sas(request_sas: bool) -> Self {
        Self {
            request_sas,
            ..Self::default()
        }
    }
}

/// One bootstrap between two peers. See the module documentation.
pub struct Pairing {
    role: Role,
    state: PairingState,
    options: PairingOptions,
    /// The kind of session the handshake makes (RCP-002-MUST-060), once decided.
    session_kind: Option<SessionKind>,
    /// The last-resort PQ pre-key of our bundle, `None` with `classical_bundle`.
    pqspk: Option<PqSignedPreKey>,
    /// The one-time PQ pre-key of our bundle (RCP-002-SHOULD-013), used once.
    pqopk: Option<PqOneTimePreKeyPair>,
    /// `AD_init` of a post-quantum handshake (RCP-002 §11.5) while it is under way.
    pq_ad: Option<Vec<u8>>,
    /// The account key's secret: the single-device kind (it signs the pre-keys and runs
    /// X3DH). `None` for a device.
    identity: Option<IdentityKeyPair>,
    /// This device's key and certificate: the device kind. `None` for a single-device client.
    device: Option<DeviceKeyPair>,
    cert: Option<DeviceCertificate>,
    /// The account key a device holds: the fall-back to the single-device kind for a peer of
    /// an earlier revision (§9.7).
    account: Option<IdentityKeyPair>,
    our_ik: [u8; 32],
    their_ik: [u8; 32],
    bs: Option<Zeroizing<[u8; 32]>>,
    our_ek: [u8; 32],
    their_ek: Option<[u8; 32]>,
    spk: Option<SignedPreKey>,
    opk: Option<OneTimePreKeyPair>,
    peer_bundle: Option<PeerBundle>,
    /// The peer device's key and id, kept past the end: the session is keyed by the device.
    peer_dk: Option<[u8; 32]>,
    request_sas: bool,
    sas_in_play: bool,
    sas: Option<Sas>,
    local_confirmed: bool,
    peer_confirmed: bool,
    sk: Option<Zeroizing<[u8; 32]>>,
    deadline_ms: u64,
}

fn clone_identity(identity: &IdentityKeyPair) -> IdentityKeyPair {
    let mut secret = identity.secret_bytes();
    let copy = IdentityKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

fn clone_device(device: &DeviceKeyPair) -> DeviceKeyPair {
    let mut secret = device.secret_bytes();
    let copy = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn fresh_public_key() -> [u8; 32] {
    *PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng)).as_bytes()
}

fn verify_proof(
    bs: &[u8; 32],
    ik: &[u8; 32],
    ek: &[u8; 32],
    nonce: &[u8; 16],
    sas: bool,
    proof: &[u8],
) -> Result<(), PairingError> {
    let expected = compute_bootstrap_proof(bs, ik, ek, nonce, sas)?;
    if bool::from(expected.ct_eq(proof)) {
        Ok(())
    } else {
        Err(PairingError::ProofFailed)
    }
}

/// Domain-separation label of the SAS confirmation MAC (RCP-003 §3.4, v0.6).
pub const SAS_CONFIRM_LABEL: &[u8] = b"RCP-003-sas-confirm-v1";

/// `HMAC-SHA-256(BS, "RCP-003-sas-confirm-v1" || role || sas_string)` (§3.4, §5.5 step 6):
/// the confirmation of the peer in `role`. A receiver verifies with the *peer's* role
/// (RCP-003-MUST-053), so its own confirmation reflected back does not verify.
pub fn sas_mac(bs: &[u8; 32], role: Role, sas_digits: &str) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(bs).expect("HMAC-SHA-256 takes a key of any length");
    mac.update(SAS_CONFIRM_LABEL);
    mac.update(&[role.byte()]);
    mac.update(sas_digits.as_bytes());
    mac.finalize().into_bytes().into()
}

type SecretBytes = Zeroizing<Vec<u8>>;

/// `HKDF-SHA-256(salt = SK, ikm = label)`: the RCP-002 §5.2 step 3 key and IV.
fn handshake_key_iv(
    sk: &[u8; 32],
    key_label: &[u8],
    iv_label: &[u8],
) -> Result<(SecretBytes, SecretBytes), PairingError> {
    Ok((
        hkdf_sha256(sk, key_label, b"", 32)?,
        hkdf_sha256(sk, iv_label, b"", 12)?,
    ))
}

/// Whose key this pairing's pre-keys and X3DH use.
#[allow(clippy::large_enum_variant)]
enum Us<'a> {
    /// A single-device client: the identity key.
    Identity(&'a IdentityKeyPair),
    /// A device of a RCP-014 account: the device key; `account_public` is the account's.
    Device {
        account_public: [u8; 32],
        device: PairingDevice,
    },
}

/// The initiator's key agreement output: the classical header, or the post-quantum one with
/// the PQ pre-key encapsulated to (for the associated data). One value per handshake.
#[allow(clippy::large_enum_variant)]
enum Init {
    Classical(X3dhHeader),
    PostQuantum(PqxdhHeader, MlKemEncapsulationKey),
}

impl Pairing {
    fn new(
        role: Role,
        us: Us<'_>,
        bs: [u8; 32],
        their_ik: [u8; 32],
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<Pairing, PairingError> {
        let spk_id = u32::from_be_bytes(random());
        // RCP-002 §11.1, §11.8: the bundle carries a last-resort PQ pre-key, signed with the
        // SPK (MUST-050), and one one-time PQ pre-key (SHOULD-013).
        let pqspk = (!options.classical_bundle)
            .then(|| PqSignedPreKey::generate(u32::from_be_bytes(random())));
        let pqopk_id = u32::from_be_bytes(random());
        let (our_ik, identity, device, cert, account, spk, pqopk) = match us {
            Us::Identity(identity) => {
                let spk = match &pqspk {
                    Some(pqspk) => SignedPreKey::generate_with_pq(spk_id, identity, pqspk)?,
                    None => SignedPreKey::generate(spk_id, identity)?,
                };
                let pqopk = pqspk
                    .as_ref()
                    .map(|_| PqOneTimePreKeyPair::generate(pqopk_id, identity));
                (
                    identity.public_key_bytes(),
                    Some(clone_identity(identity)),
                    None,
                    None,
                    None,
                    spk,
                    pqopk,
                )
            }
            Us::Device {
                account_public,
                device,
            } => {
                let spk = match &pqspk {
                    Some(pqspk) => {
                        SignedPreKey::generate_with_pq_for_device(spk_id, &device.device, pqspk)?
                    }
                    None => SignedPreKey::generate_for_device(spk_id, &device.device)?,
                };
                let pqopk = pqspk
                    .as_ref()
                    .map(|_| PqOneTimePreKeyPair::generate_for_device(pqopk_id, &device.device));
                if device
                    .account
                    .as_ref()
                    .is_some_and(|a| a.public_key_bytes() != account_public)
                {
                    return Err(PairingError::WrongState);
                }
                (
                    account_public,
                    None,
                    Some(device.device),
                    Some(device.cert),
                    device.account,
                    spk,
                    pqopk,
                )
            }
        };
        let opk = OneTimePreKeyPair::generate(u32::from_be_bytes(random()));
        Ok(Pairing {
            role,
            state: PairingState::SecretShared,
            options,
            session_kind: None,
            pqspk,
            pqopk,
            pq_ad: None,
            our_ik,
            identity,
            device,
            cert,
            account,
            their_ik,
            bs: Some(Zeroizing::new(bs)),
            our_ek: fresh_public_key(),
            their_ek: None,
            spk: Some(spk),
            opk: Some(opk),
            peer_bundle: None,
            peer_dk: None,
            request_sas: options.request_sas,
            sas_in_play: false,
            sas: None,
            local_confirmed: false,
            peer_confirmed: false,
            sk: None,
            deadline_ms: now_ms + SECRET_SHARED_TIMEOUT_MS,
        })
    }

    /// Our BootstrapHandshake of `msg_type` (RCP-003-MUST-021: the proof).
    fn our_handshake(&self, msg_type: u8) -> Result<Vec<u8>, PairingError> {
        let (Some(bs), Some(spk), Some(opk)) = (&self.bs, &self.spk, &self.opk) else {
            return Err(PairingError::WrongState);
        };
        let nonce: [u8; 16] = random();
        let proof =
            compute_bootstrap_proof(bs, &self.our_ik, &self.our_ek, &nonce, self.request_sas)?;
        let one_time_prekeys = vec![OneTimePreKey {
            id: opk.id,
            key: *opk.public_key.as_bytes(),
        }];
        // RCP-002 §11.1: the three post-quantum fields, or none for a classical bundle.
        let pq = self.pqspk.as_ref().map(|pqspk| PqPreKeys {
            kem_id: rtci_chat_crypto::KEM_ID,
            pqspk: pqspk.public.clone(),
            pqspk_id: pqspk.id,
            pqopks: self.pqopk.iter().map(|o| o.published()).collect(),
        });
        // RCP-014 §9.6: a device's bundle is its DevicePreKeyBundle, certificate inside.
        let prekey_bundle = match (&self.device, &self.cert) {
            (Some(device), Some(cert)) => BootstrapBundle::Device(LinkBundle {
                dk: device.public_key_bytes(),
                spk: *spk.public_key.as_bytes(),
                spk_id: spk.id,
                spk_sig: spk.signature,
                opks: one_time_prekeys,
                pq,
                cert: Some(cert.clone()),
            }),
            _ => BootstrapBundle::Single(match pq {
                Some(pq) => WirePreKeyBundle::from_post_quantum(&PqPreKeyBundle {
                    identity_key: self.our_ik,
                    signed_prekey: *spk.public_key.as_bytes(),
                    signed_prekey_id: spk.id,
                    signed_prekey_sig: spk.signature,
                    one_time_prekeys,
                    pq,
                }),
                None => WirePreKeyBundle::from_classical(&PreKeyBundle {
                    identity_key: self.our_ik,
                    signed_prekey: *spk.public_key.as_bytes(),
                    signed_prekey_id: spk.id,
                    signed_prekey_sig: spk.signature.to_vec(),
                    one_time_prekeys,
                }),
            }),
        };
        to_cbor(&BootstrapHandshake {
            msg_type,
            ik: self.our_ik.to_vec(),
            ek: self.our_ek.to_vec(),
            proof: proof.to_vec(),
            nonce: nonce.to_vec(),
            prekey_bundle,
            sas: self.request_sas,
        })
    }

    /// The peer's bundle, verified under its identity (account) key. A device that meets a
    /// single-device client's bundle falls back to that kind when it holds the account key
    /// (RCP-014 §9.7), else cannot pair ([`PairingError::LegacyPeer`]); a single-device client
    /// keeps a device's bundle as it is (it computes nothing on it as the responder, and the
    /// device answers it with a bundle of its own kind). Remembers the peer's device key.
    fn take_peer_bundle(&mut self, wire: &BootstrapBundle) -> Result<(), PairingError> {
        let their_ik = self.their_ik;
        if self.device.is_some() && !wire.is_device() {
            self.fall_back_to_single_device()?;
        }
        match wire {
            BootstrapBundle::Device(wire) => {
                let bundle = verified_device(wire, &their_ik)?;
                self.peer_dk = Some(*bundle.device_key());
                self.peer_bundle = Some(PeerBundle::Device(bundle));
            }
            BootstrapBundle::Single(wire) => {
                self.peer_bundle = Some(PeerBundle::Legacy(verified_single(wire, &their_ik)?));
            }
        }
        Ok(())
    }

    /// The peer is a single-device client (RCP-014 §9.7): from here on this pairing is of
    /// the single-device kind, its bundle signed by the account key and its X3DH on the
    /// identity keys, so that the peer can verify and compute as RCP-002 says. Only a device
    /// that holds the account key can.
    fn fall_back_to_single_device(&mut self) -> Result<(), PairingError> {
        let Some(account) = self.account.take() else {
            return Err(PairingError::LegacyPeer);
        };
        // The pre-keys are signed by the account key now (RCP-002 §11.2 inputs as before).
        let spk_id = u32::from_be_bytes(random());
        self.spk = Some(match &self.pqspk {
            Some(pqspk) => SignedPreKey::generate_with_pq(spk_id, &account, pqspk)?,
            None => SignedPreKey::generate(spk_id, &account)?,
        });
        if let Some(old) = self.pqopk.take() {
            self.pqopk = Some(PqOneTimePreKeyPair::generate(old.id, &account));
        }
        self.device = None; // zeroized on drop
        self.cert = None;
        self.identity = Some(account);
        Ok(())
    }

    /// Start a bootstrap as the peer that knows both identity keys (it scanned the QR code
    /// or entered the passphrase) and so holds the Bootstrap Secret `bs`. Returns the pairing
    /// and the BOOTSTRAP_INIT to send (RCP-003-MUST-020). `bs` is erased from the caller's
    /// copy.
    pub fn initiate(
        identity: &IdentityKeyPair,
        bs: &mut [u8; 32],
        their_ik: [u8; 32],
        request_sas: bool,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<u8>), PairingError> {
        Self::initiate_with_options(
            identity,
            bs,
            their_ik,
            PairingOptions::sas(request_sas),
            now_ms,
        )
    }

    /// [`Pairing::initiate`] with every option (the `pq_policy` of RCP-002 §11.7 among them).
    pub fn initiate_with_options(
        identity: &IdentityKeyPair,
        bs: &mut [u8; 32],
        their_ik: [u8; 32],
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<u8>), PairingError> {
        Self::initiate_with(Us::Identity(identity), bs, their_ik, options, now_ms)
    }

    /// [`Pairing::initiate`] as a device of a RCP-014 account (§9.6): `account_public` is
    /// the account key (the `ik` of the code and the handshake), `device` this device's key
    /// and certificate. The bundle sent is the device's; the session that results is keyed by
    /// the peer's device ([`Pairing::peer_device_id`]).
    pub fn initiate_as_device(
        account_public: [u8; 32],
        device: PairingDevice,
        bs: &mut [u8; 32],
        their_ik: [u8; 32],
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<u8>), PairingError> {
        Self::initiate_with(
            Us::Device {
                account_public,
                device,
            },
            bs,
            their_ik,
            options,
            now_ms,
        )
    }

    fn initiate_with(
        us: Us<'_>,
        bs: &mut [u8; 32],
        their_ik: [u8; 32],
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<u8>), PairingError> {
        let pairing = Pairing::new(Role::Initiator, us, *bs, their_ik, options, now_ms);
        bs.zeroize();
        let pairing = pairing?;
        let init = pairing.our_handshake(BOOTSTRAP_INIT)?;
        Ok((pairing, init))
    }

    /// Answer a BOOTSTRAP_INIT as the peer that showed the code.
    ///
    /// Derives the Bootstrap Secret for the sender's identity key and verifies the proof
    /// (RCP-003-MUST-022); refuses a nonce seen in the last 60 minutes (RCP-003-MUST-043) and
    /// a pre-key bundle the sender's identity key did not sign. `expected_ik` is the
    /// identity key the message is known to come from, where the carrier tells (the
    /// `source_hint` of the envelope it arrived in). On any error nothing is kept: the
    /// candidate Bootstrap Secret is erased.
    ///
    /// On success the pairing is AUTHENTICATED and the outputs hold the BOOTSTRAP_RESP to
    /// send, and the SAS to show if either peer requested it.
    pub fn respond(
        identity: &IdentityKeyPair,
        key: &BootstrapKey<'_>,
        init: &[u8],
        expected_ik: Option<&[u8; 32]>,
        nonces: &mut super::NonceTracker,
        request_sas: bool,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<PairingOutput>), PairingError> {
        Self::respond_with(
            Us::Identity(identity),
            key,
            init,
            expected_ik,
            nonces,
            PairingOptions::sas(request_sas),
            now_ms,
        )
    }

    /// [`Pairing::respond`] with every option.
    #[allow(clippy::too_many_arguments)]
    pub fn respond_with_options(
        identity: &IdentityKeyPair,
        key: &BootstrapKey<'_>,
        init: &[u8],
        expected_ik: Option<&[u8; 32]>,
        nonces: &mut super::NonceTracker,
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<PairingOutput>), PairingError> {
        Self::respond_with(
            Us::Identity(identity),
            key,
            init,
            expected_ik,
            nonces,
            options,
            now_ms,
        )
    }

    /// [`Pairing::respond`] as a device of a RCP-014 account (§9.6); see
    /// [`Pairing::initiate_as_device`]. The sender's bundle must be a device's, verified
    /// under the sender's account key (RCP-014-MUST-009).
    #[allow(clippy::too_many_arguments)]
    pub fn respond_as_device(
        account_public: [u8; 32],
        device: PairingDevice,
        key: &BootstrapKey<'_>,
        init: &[u8],
        expected_ik: Option<&[u8; 32]>,
        nonces: &mut super::NonceTracker,
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<PairingOutput>), PairingError> {
        Self::respond_with(
            Us::Device {
                account_public,
                device,
            },
            key,
            init,
            expected_ik,
            nonces,
            options,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn respond_with(
        us: Us<'_>,
        key: &BootstrapKey<'_>,
        init: &[u8],
        expected_ik: Option<&[u8; 32]>,
        nonces: &mut super::NonceTracker,
        options: PairingOptions,
        now_ms: u64,
    ) -> Result<(Pairing, Vec<PairingOutput>), PairingError> {
        let msg: BootstrapHandshake = from_cbor(init)?;
        if msg.msg_type != BOOTSTRAP_INIT {
            return Err(PairingError::Malformed);
        }
        let their_ik: [u8; 32] = arr(&msg.ik)?;
        let their_ek: [u8; 32] = arr(&msg.ek)?;
        let nonce: [u8; 16] = arr(&msg.nonce)?;
        let our_ik = match &us {
            Us::Identity(identity) => identity.public_key_bytes(),
            Us::Device { account_public, .. } => *account_public,
        };
        if expected_ik.is_some_and(|ik| *ik != their_ik) || their_ik == our_ik {
            return Err(PairingError::Malformed);
        }
        let mut bs = key.bootstrap_secret(&our_ik, &their_ik)?;
        let checked = verify_proof(&bs, &their_ik, &their_ek, &nonce, msg.sas, &msg.proof)
            .and_then(|()| {
                if nonces.check_and_record(&nonce, now_ms / 1000) {
                    Ok(())
                } else {
                    Err(PairingError::Replay)
                }
            });
        if let Err(e) = checked {
            bs.zeroize();
            return Err(e);
        }
        let pairing = Pairing::new(Role::Responder, us, bs, their_ik, options, now_ms);
        bs.zeroize();
        let mut pairing = pairing?;
        // The bundle is checked once the proof is: a bundle of the wrong kind or signature
        // ends the bootstrap with nothing kept (the pairing is dropped here).
        pairing.take_peer_bundle(&msg.prekey_bundle)?;
        pairing.their_ek = Some(their_ek);
        let mut out = vec![PairingOutput::Send(pairing.our_handshake(BOOTSTRAP_RESP)?)];
        pairing.authenticated(msg.sas, now_ms, &mut out)?;
        Ok((pairing, out))
    }

    /// AUTHENTICATED: on to SAS_PENDING when either peer requested the SAS, else straight to
    /// CONTACT_ESTABLISHED ("SAS skipped by both peers").
    fn authenticated(
        &mut self,
        peer_requests_sas: bool,
        now_ms: u64,
        out: &mut Vec<PairingOutput>,
    ) -> Result<(), PairingError> {
        let (Some(bs), Some(their_ek)) = (&self.bs, self.their_ek) else {
            return Err(PairingError::WrongState);
        };
        // Alice presented the code, Bob scanned it (§5.1).
        let material = match self.role {
            Role::Responder => {
                sas_material(bs, &self.our_ik, &self.their_ik, &self.our_ek, &their_ek)?
            }
            Role::Initiator => {
                sas_material(bs, &self.their_ik, &self.our_ik, &their_ek, &self.our_ek)?
            }
        };
        let sas = Sas {
            digits: sas_digits(&material),
            emoji: sas_emoji(&material),
        };
        self.sas = Some(sas.clone());
        self.sas_in_play = self.request_sas || peer_requests_sas;
        if self.sas_in_play {
            self.state = PairingState::SasPending;
            self.deadline_ms = now_ms + SAS_TIMEOUT_MS;
            out.push(PairingOutput::ShowSas(sas));
            Ok(())
        } else {
            self.contact_established(now_ms, out)
        }
    }

    /// CONTACT_ESTABLISHED: the RCP-002 handshake starts (RCP-003-MUST-023). The initiator of
    /// the bootstrap is its Alice: it holds the responder's pre-key bundle.
    fn contact_established(
        &mut self,
        now_ms: u64,
        out: &mut Vec<PairingOutput>,
    ) -> Result<(), PairingError> {
        self.state = PairingState::Handshaking;
        self.deadline_ms = now_ms + HANDSHAKE_TIMEOUT_MS;
        if self.role == Role::Responder {
            return Ok(());
        }
        // RCP-002 §11.7: a post-quantum bundle gets PQXDH (MUST-059); a classical one what
        // `pq_policy` says (MUST-060). The device list's `pq` flag (MUST-061) is not known
        // here: a pairing adds the contact, whose list arrives with it.
        let Some(peer_bundle) = &self.peer_bundle else {
            return Err(PairingError::WrongState);
        };
        let kind =
            initiator_session_kind(peer_bundle.is_post_quantum(), self.options.pq_policy, None)?;
        // RCP-014 §9.2: between devices the device keys take the identity keys' place in
        // the key agreement and in `ik_a`.
        let (ik_a, ik_b) = self.handshake_keys();
        let (sk, init) = match (&self.identity, &self.device, peer_bundle) {
            (Some(identity), None, PeerBundle::Legacy(PreKeyBundleKind::Classical(bundle))) => {
                let agreement = X3dhKeyAgreement {
                    identity: clone_identity(identity),
                };
                let (sk, header) = agreement.initiate(bundle)?;
                (sk, Init::Classical(header))
            }
            (Some(identity), None, PeerBundle::Legacy(PreKeyBundleKind::PostQuantum(bundle))) => {
                let agreement = PqxdhKeyAgreement {
                    identity: clone_identity(identity),
                };
                let (sk, header) = agreement.initiate(bundle)?;
                let pqpk = bundle
                    .pq
                    .key_for(header.pq_prekey)
                    .ok_or(PairingError::WrongState)?
                    .clone();
                (sk, Init::PostQuantum(header, pqpk))
            }
            (None, Some(device), PeerBundle::Device(DevicePreKeyBundleKind::Classical(bundle))) => {
                let agreement = DeviceX3dhKeyAgreement {
                    device: clone_device(device),
                };
                let (sk, header) = agreement.initiate(bundle, &self.their_ik)?;
                (sk, Init::Classical(header))
            }
            (
                None,
                Some(device),
                PeerBundle::Device(DevicePreKeyBundleKind::PostQuantum(bundle)),
            ) => {
                let agreement = DevicePqxdhKeyAgreement {
                    device: clone_device(device),
                };
                let (sk, header) = agreement.initiate(bundle, &self.their_ik)?;
                let pqpk = bundle
                    .pq
                    .key_for(header.pq_prekey)
                    .ok_or(PairingError::WrongState)?
                    .clone();
                (sk, Init::PostQuantum(header, pqpk))
            }
            // A single-device client cannot run the key agreement on a device's bundle (the
            // device answers a single-device client with a bundle of its kind, so this is a
            // device that could not fall back).
            (Some(_), None, PeerBundle::Device(_)) => return Err(PairingError::LegacyPeer),
            _ => return Err(PairingError::WrongState),
        };
        debug_assert_eq!(
            matches!(init, Init::PostQuantum(..)),
            kind == SessionKind::PostQuantum
        );
        let (key, iv) = handshake_key_iv(&sk.0, b"RtciChat_init_key", b"RtciChat_init_iv")?;
        let nonce: [u8; 16] = random();
        let wire = match init {
            Init::Classical(header) => {
                let ciphertext = ChaCha20Poly1305Cipher::new(&key)?.encrypt(
                    &iv,
                    b"",
                    &self.handshake_aad(AEAD_ALGO_CHACHA20_POLY1305, &[]),
                )?;
                HandshakeInit::classical(&header, &nonce, &ciphertext, AEAD_ALGO_CHACHA20_POLY1305)
            }
            Init::PostQuantum(header, pqpk) => {
                // RCP-002-MUST-055: AD_init binds the KEM, the PQ pre-key encapsulated to,
                // the AEAD named and the ciphertext sent.
                let ad = handshake_ad_init(
                    &ik_a,
                    &ik_b,
                    header.kem_id,
                    &pqpk,
                    AEAD_ALGO_CHACHA20_POLY1305,
                    &header.pq_ciphertext,
                );
                let ciphertext = ChaCha20Poly1305Cipher::new(&key)?.encrypt(&iv, b"", &ad)?;
                self.pq_ad = Some(ad);
                HandshakeInit::post_quantum(
                    &header,
                    &nonce,
                    &ciphertext,
                    AEAD_ALGO_CHACHA20_POLY1305,
                )
            }
        };
        self.session_kind = Some(kind);
        self.sk = Some(Zeroizing::new(sk.0));
        out.push(PairingOutput::Send(wire.to_cbor()?));
        Ok(())
    }

    /// The keys the handshake is between: the identity keys, or between devices the device
    /// keys (RCP-014 §9.2; `ik_a` / `ik_b` on the wire).
    fn handshake_keys(&self) -> ([u8; 32], [u8; 32]) {
        match (&self.device, self.peer_dk) {
            (Some(device), Some(peer_dk)) => (device.public_key_bytes(), peer_dk),
            _ => (self.our_ik, self.their_ik),
        }
    }

    /// AAD of the classical handshake ciphertexts (RCP-002 §11.5): `IK_a || IK_b ||
    /// aead_algo` (`DK_a || DK_b || aead_algo` between devices), then `extra`.
    fn handshake_aad(&self, aead_algo: u8, extra: &[u8]) -> Vec<u8> {
        let (ours, theirs) = self.handshake_keys();
        let (a, b) = match self.role {
            Role::Initiator => (&ours, &theirs),
            Role::Responder => (&theirs, &ours),
        };
        let mut aad = handshake_ad_classical(a, b, aead_algo).to_vec();
        aad.extend_from_slice(extra);
        aad
    }

    /// Process a handshake message from the peer.
    ///
    /// `Ok` holds what to do next (nothing, for a message that does not belong to this
    /// state). `Err` means the pairing is aborted and erased: a proof or SAS confirmation
    /// that did not verify (RCP-003-MUST-022, -MUST-029), a replayed nonce, a broken RCP-002
    /// handshake.
    pub fn on_message(
        &mut self,
        payload: &[u8],
        nonces: &mut super::NonceTracker,
        now_ms: u64,
    ) -> Result<Vec<PairingOutput>, PairingError> {
        let result = self.step(payload, nonces, now_ms);
        if result.is_err() {
            self.abort();
        }
        result
    }

    fn step(
        &mut self,
        payload: &[u8],
        nonces: &mut super::NonceTracker,
        now_ms: u64,
    ) -> Result<Vec<PairingOutput>, PairingError> {
        if matches!(
            self.state,
            PairingState::Aborted | PairingState::Established
        ) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        match (message_type(payload), self.role, self.state) {
            (Some(BOOTSTRAP_RESP), Role::Initiator, PairingState::SecretShared) => {
                let msg: BootstrapHandshake = from_cbor(payload)?;
                let ik: [u8; 32] = arr(&msg.ik)?;
                let ek: [u8; 32] = arr(&msg.ek)?;
                let nonce: [u8; 16] = arr(&msg.nonce)?;
                let Some(bs) = &self.bs else {
                    return Err(PairingError::WrongState);
                };
                if ik != self.their_ik {
                    return Err(PairingError::ProofFailed);
                }
                verify_proof(bs, &ik, &ek, &nonce, msg.sas, &msg.proof)?;
                if !nonces.check_and_record(&nonce, now_ms / 1000) {
                    return Err(PairingError::Replay);
                }
                self.take_peer_bundle(&msg.prekey_bundle)?;
                self.their_ek = Some(ek);
                self.authenticated(msg.sas, now_ms, &mut out)?;
            }
            (Some(SAS_CONFIRM), _, PairingState::SasPending) => {
                let msg: SasVerify = from_cbor(payload)?;
                let (Some(bs), Some(sas)) = (&self.bs, &self.sas) else {
                    return Err(PairingError::WrongState);
                };
                let nonce: [u8; 16] = arr(&msg.nonce)?;
                // RCP-003-MUST-053: the peer's role byte, never ours, so that our own
                // confirmation reflected back to us does not verify.
                if !bool::from(sas_mac(bs, self.role.peer(), &sas.digits).ct_eq(&msg.sas_mac)) {
                    return Err(PairingError::SasMismatch);
                }
                if !nonces.check_and_record(&nonce, now_ms / 1000) {
                    return Err(PairingError::Replay);
                }
                self.peer_confirmed = true;
                if self.local_confirmed {
                    self.contact_established(now_ms, &mut out)?;
                }
            }
            (Some(HANDSHAKE_INIT), Role::Responder, PairingState::Handshaking) => {
                self.on_handshake_init(payload, now_ms, &mut out)?;
            }
            (Some(HANDSHAKE_RESPONSE), Role::Initiator, PairingState::Handshaking) => {
                self.on_handshake_response(payload, &mut out)?;
            }
            // A RCP-002 message while the SAS is still open: the peer went ahead without the
            // confirmation both sides owe each other.
            (Some(HANDSHAKE_INIT | HANDSHAKE_RESPONSE), _, PairingState::SasPending) => {
                return Err(PairingError::WrongState);
            }
            _ => {}
        }
        Ok(out)
    }

    /// RCP-002 §5.3, as Bob (§11.6 for a post-quantum init).
    fn on_handshake_init(
        &mut self,
        payload: &[u8],
        now_ms: u64,
        out: &mut Vec<PairingOutput>,
    ) -> Result<(), PairingError> {
        let msg = HandshakeInit::from_cbor(payload)?;
        if msg.msg_type != HANDSHAKE_INIT {
            return Err(PairingError::Malformed);
        }
        let x3dh = msg.x3dh_header()?;
        arr::<16>(&msg.nonce)?;
        let bad = |what: &str| PairingError::Handshake(what.into());
        let (our_key, their_key) = self.handshake_keys();
        if x3dh.identity_key != their_key {
            return Err(bad("HandshakeInit from another identity"));
        }
        // 0x00 / absent and 0x01 are ChaCha20-Poly1305, the one cipher this client speaks.
        if msg.aead_algo > 0x01 {
            return Err(bad("unsupported AEAD"));
        }
        let Some(spk) = &self.spk else {
            return Err(PairingError::WrongState);
        };
        if x3dh.signed_prekey_id != spk.id {
            return Err(bad("unknown signed pre-key"));
        }
        // RCP-002-MUST-058: a classical init against our post-quantum bundle is refused;
        // a post-quantum init against a classical one names keys we never published.
        let pq = msg.pq()?;
        let kind = responder_session_kind(pq.is_some(), self.pqspk.is_some())?;
        // The one-time pre-key is used for this handshake and deleted with it, once the init
        // has verified (RCP-002-MUST-063): looked up here, taken out below.
        let opk_secret = match (x3dh.one_time_prekey_id, &self.opk) {
            (None, _) => None,
            (Some(id), Some(opk)) if opk.id == id => Some(&opk.private_key),
            _ => return Err(bad("unknown one-time pre-key")),
        };
        // RCP-002-MUST-057: the PQ pre-key the init names is ours, a one-time one unused.
        let pq_secret = match pq {
            None => None,
            Some((_, PqPreKeyRef::OneTime(id), _)) => {
                // Used once, deleted with the handshake (RCP-002-MUST-062) once it verified.
                let opk = self
                    .pqopk
                    .as_ref()
                    .filter(|o| o.id == id)
                    .ok_or_else(|| bad("unknown one-time PQ pre-key"))?;
                Some((
                    MlKemDecapsulationKey::from_seed(opk.secret.seed()),
                    opk.public.clone(),
                ))
            }
            Some((_, PqPreKeyRef::LastResort(id), _)) => {
                let pqspk = self
                    .pqspk
                    .as_ref()
                    .filter(|k| k.id == id)
                    .ok_or_else(|| bad("unknown last-resort PQ pre-key"))?;
                Some((
                    MlKemDecapsulationKey::from_seed(pqspk.secret.seed()),
                    pqspk.public.clone(),
                ))
            }
        };
        let header = pq.map(|(kem_id, pq_prekey, pq_ciphertext)| PqxdhHeader {
            x3dh: x3dh.clone(),
            kem_id,
            pq_prekey,
            pq_ciphertext,
        });
        let sk = match (&self.identity, &self.device, &header, &pq_secret) {
            (Some(identity), None, None, None) => {
                let agreement = X3dhKeyAgreement {
                    identity: clone_identity(identity),
                };
                agreement.respond(&x3dh, &spk.private_key, opk_secret)?
            }
            (Some(identity), None, Some(header), Some((dk, _))) => {
                let agreement = PqxdhKeyAgreement {
                    identity: clone_identity(identity),
                };
                agreement.respond(header, &spk.private_key, opk_secret, dk)?
            }
            (None, Some(device), None, None) => {
                let agreement = DeviceX3dhKeyAgreement {
                    device: clone_device(device),
                };
                agreement.respond(&x3dh, &spk.private_key, opk_secret)?
            }
            (None, Some(device), Some(header), Some((dk, _))) => {
                let agreement = DevicePqxdhKeyAgreement {
                    device: clone_device(device),
                };
                agreement.respond(header, &spk.private_key, opk_secret, dk)?
            }
            _ => return Err(PairingError::WrongState),
        };
        // RCP-002-MUST-055: the associated data binds what the init says about itself (the
        // AEAD, the KEM, the PQ pre-key, the ciphertext) with the keys; built from the init
        // as received, so an init a party on the path changed does not verify.
        let ad_init = match (&pq_secret, &header) {
            (Some((_, pqpk)), Some(h)) => handshake_ad_init(
                &their_key,
                &our_key,
                h.kem_id,
                pqpk,
                msg.aead_algo,
                &h.pq_ciphertext,
            ),
            _ => self.handshake_aad(msg.aead_algo, &[]),
        };
        let (key, iv) = handshake_key_iv(&sk.0, b"RtciChat_init_key", b"RtciChat_init_iv")?;
        ChaCha20Poly1305Cipher::new(&key)?
            .decrypt(&iv, &msg.ciphertext, &ad_init)
            .map_err(|_| bad("HandshakeInit does not verify"))?;
        // Verified: the one-time pre-keys this init used are spent now (RCP-002-MUST-013,
        // MUST-057, MUST-063); a failing init above left them in place.
        self.opk = None;
        self.pqopk = None;

        let ratchet_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let ratchet_key = *PublicKey::from(&ratchet_secret).as_bytes();
        let ad_response = match (&pq_secret, &header) {
            (Some((_, pqpk)), Some(h)) => handshake_ad_response(
                &their_key,
                &our_key,
                h.kem_id,
                pqpk,
                msg.aead_algo,
                &h.pq_ciphertext,
                &ratchet_key,
            ),
            _ => self.handshake_aad(msg.aead_algo, &ratchet_key),
        };
        let (key, iv) = handshake_key_iv(&sk.0, b"RtciChat_resp_key", b"RtciChat_resp_iv")?;
        let ciphertext = ChaCha20Poly1305Cipher::new(&key)?.encrypt(&iv, b"", &ad_response)?;
        let session = match kind {
            SessionKind::Classical => Ratchet::Classical(
                DoubleRatchetSession::initialize_responder(sk.0, ratchet_secret)?,
            ),
            // RCP-015-MUST-020: epoch 0 from SK; the responder holds the even epochs.
            SessionKind::PostQuantum => Ratchet::PostQuantum(
                PqRatchetSession::initialize_responder(&sk, ratchet_secret, now_ms / 1000)?,
            ),
        };
        out.push(PairingOutput::Send(to_cbor(&HandshakeResponse {
            msg_type: HANDSHAKE_RESPONSE,
            ik_b: our_key.to_vec(),
            ek_b: fresh_public_key().to_vec(),
            nonce: random::<16>().to_vec(),
            ciphertext,
            ratchet_key: ratchet_key.to_vec(),
        })?));
        out.push(PairingOutput::Session(Box::new(session)));
        self.session_kind = Some(kind);
        self.spk = None;
        self.pqspk = None;
        self.pqopk = None;
        self.state = PairingState::Accepted;
        self.deadline_ms = now_ms + HANDSHAKE_TIMEOUT_MS;
        Ok(())
    }

    /// RCP-002 §5.4, as Alice.
    fn on_handshake_response(
        &mut self,
        payload: &[u8],
        out: &mut Vec<PairingOutput>,
    ) -> Result<(), PairingError> {
        let msg: HandshakeResponse = from_cbor(payload)?;
        let ik_b: [u8; 32] = arr(&msg.ik_b)?;
        let ratchet_key: [u8; 32] = arr(&msg.ratchet_key)?;
        arr::<32>(&msg.ek_b)?;
        arr::<16>(&msg.nonce)?;
        let bad = |what: &str| PairingError::Handshake(what.into());
        let (_, their_key) = self.handshake_keys();
        if ik_b != their_key {
            return Err(bad("HandshakeResponse from another identity"));
        }
        let Some(sk) = self.sk.take() else {
            return Err(PairingError::WrongState);
        };
        // RCP-002-MUST-055: AD_response = AD_init || ratchet_key in a post-quantum handshake.
        let ad = match self.pq_ad.take() {
            Some(mut ad) => {
                ad.extend_from_slice(&ratchet_key);
                ad
            }
            None => self.handshake_aad(AEAD_ALGO_CHACHA20_POLY1305, &ratchet_key),
        };
        let (key, iv) = handshake_key_iv(&sk, b"RtciChat_resp_key", b"RtciChat_resp_iv")?;
        ChaCha20Poly1305Cipher::new(&key)?
            .decrypt(&iv, &msg.ciphertext, &ad)
            .map_err(|_| bad("HandshakeResponse does not verify"))?;
        let session = match self.session_kind {
            Some(SessionKind::PostQuantum) => {
                // RCP-015-MUST-020: epoch 0 from SK; the initiator holds the odd epochs.
                let sk = rtci_chat_crypto::SharedSecret(*sk);
                Ratchet::PostQuantum(PqRatchetSession::initialize_initiator(
                    &sk,
                    &ratchet_key,
                    self.deadline_ms.saturating_sub(HANDSHAKE_TIMEOUT_MS) / 1000,
                )?)
            }
            _ => Ratchet::Classical(DoubleRatchetSession::initialize_initiator(
                *sk,
                &ratchet_key,
            )?),
        };
        out.push(PairingOutput::Session(Box::new(session)));
        self.established(out);
        Ok(())
    }

    /// The responder's ACCEPTED → ESTABLISHED: the first Double Ratchet message of the
    /// RCP-002 session arrived and decrypted.
    pub fn on_first_message(&mut self) -> Vec<PairingOutput> {
        let mut out = Vec::new();
        if self.role == Role::Responder && self.state == PairingState::Accepted {
            self.established(&mut out);
        }
        out
    }

    /// ESTABLISHED: the Bootstrap Secret and every bootstrap key are erased
    /// (RCP-003-MUST-024, -MUST-044, -MUST-050).
    fn established(&mut self, out: &mut Vec<PairingOutput>) {
        let sas_verified = self.sas_in_play && self.local_confirmed && self.peer_confirmed;
        self.erase();
        self.state = PairingState::Established;
        out.push(PairingOutput::Established { sas_verified });
    }

    /// The user confirms that the SAS matches: returns the SASVerify to send
    /// (RCP-003-MUST-028), and what follows if the peer's confirmation is already in.
    pub fn confirm_sas(&mut self, now_ms: u64) -> Result<Vec<PairingOutput>, PairingError> {
        if self.state != PairingState::SasPending || self.local_confirmed {
            return Err(PairingError::WrongState);
        }
        let (Some(bs), Some(sas)) = (&self.bs, &self.sas) else {
            return Err(PairingError::WrongState);
        };
        let mut out = vec![PairingOutput::Send(to_cbor(&SasVerify {
            msg_type: SAS_CONFIRM,
            sas_mac: sas_mac(bs, self.role, &sas.digits).to_vec(),
            nonce: random::<16>().to_vec(),
        })?)];
        self.local_confirmed = true;
        if self.peer_confirmed
            && let Err(e) = self.contact_established(now_ms, &mut out)
        {
            self.abort();
            return Err(e);
        }
        Ok(out)
    }

    /// The user says the SAS does not match (or refuses to compare): abort and erase
    /// everything (§4: "SAS mismatch / rejection").
    pub fn reject_sas(&mut self) {
        self.abort();
    }

    /// Enforce the timeouts of §4 (SECRET_SHARED 5 minutes, SAS_PENDING 10 minutes) and of
    /// the RCP-002 handshake (60 seconds). `Err(Timeout)` when the pairing just timed out:
    /// it is aborted and erased.
    pub fn check_timeout(&mut self, now_ms: u64) -> Result<(), PairingError> {
        let open = !matches!(
            self.state,
            PairingState::Aborted | PairingState::Established
        );
        if open && now_ms >= self.deadline_ms {
            self.abort();
            return Err(PairingError::Timeout);
        }
        Ok(())
    }

    /// Abort: NO_CONTACT, all state erased.
    pub fn abort(&mut self) {
        self.erase();
        self.state = PairingState::Aborted;
    }

    fn erase(&mut self) {
        self.bs = None; // Zeroizing wipes it
        self.sk = None;
        self.spk = None;
        self.opk = None;
        self.pqspk = None; // zeroized on drop (RCP-002-MUST-062)
        self.pqopk = None;
        self.pq_ad = None;
        self.identity = None;
        self.device = None; // zeroized on drop
        self.cert = None;
        self.account = None;
        self.peer_bundle = None;
    }

    pub fn state(&self) -> PairingState {
        self.state
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// The other peer's Ed25519 identity public key (its account key under RCP-014).
    pub fn peer_identity_key(&self) -> [u8; 32] {
        self.their_ik
    }

    /// The other peer's device id (RCP-014 §3.1), once its bundle has arrived: what the
    /// session is keyed by (RCP-014-MUST-066). `None` for a single-device peer. Kept after
    /// the pairing ends.
    pub fn peer_device_id(&self) -> Option<[u8; 32]> {
        self.peer_dk
            .map(|dk| rtci_chat_crypto::device::device_id(&dk))
    }

    /// Whether this pairing is of the device kind (RCP-014 §9.6).
    pub fn is_device_pairing(&self) -> bool {
        self.device.is_some() || self.cert.is_some()
    }

    /// The kind of the session this pairing makes (RCP-002-MUST-060): decided when the
    /// handshake starts, `None` before. A classical session is to be recorded and shown as
    /// such.
    pub fn session_kind(&self) -> Option<SessionKind> {
        self.session_kind
    }

    /// The options this pairing was started with.
    pub fn options(&self) -> PairingOptions {
        self.options
    }

    /// The SAS, from AUTHENTICATED on.
    pub fn sas(&self) -> Option<&Sas> {
        self.sas.as_ref()
    }

    /// Whether the SAS was requested by either peer.
    pub fn sas_requested(&self) -> bool {
        self.sas_in_play
    }

    /// The local user confirmed the SAS and the peer's confirmation is still awaited.
    pub fn awaiting_peer_confirmation(&self) -> bool {
        self.state == PairingState::SasPending && self.local_confirmed && !self.peer_confirmed
    }

    /// Whether the Bootstrap Secret is still held. False once the pairing is ESTABLISHED or
    /// aborted.
    pub fn holds_bootstrap_secret(&self) -> bool {
        self.bs.is_some()
    }

    /// Whether this pairing still holds the pre-keys of its bundle (RCP-003 §3.3: the SPK, the
    /// one-time pre-keys and the PQ pre-keys made for this pairing alone). False once they were
    /// used or the pairing ended: they never outlive it (RCP-002-MUST-031, MUST-062).
    pub fn holds_prekeys(&self) -> bool {
        self.spk.is_some() || self.opk.is_some() || self.pqspk.is_some() || self.pqopk.is_some()
    }

    /// The `bs_hint` of this bootstrap (§3.5), while the Bootstrap Secret is held.
    pub fn bs_hint(&self) -> Option<[u8; 4]> {
        self.bs.as_ref().map(|bs| super::discovery::bs_hint(bs))
    }
}
