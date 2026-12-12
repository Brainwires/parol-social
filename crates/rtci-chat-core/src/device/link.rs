//! Linking a device to an account (RCP-014 §6), sans-I/O.
//!
//! Two state machines, one per role:
//!
//! - [`NewDeviceLink`]: the device being added (`N`). It makes a new device key and link
//!   secret, shows the link code, answers the linker's `LINK_INIT`, shows the SAS, opens the
//!   own-device session on the linker's certified bundle once both confirmations have
//!   verified (RCP-014-MUST-112), and verifies the `Grant` and the account state that come in
//!   that session (MUST-044). It ends with this device's [`OwnDevice`] under the account.
//! - [`Linker`]: the link-capable device adding it (`L`). It decodes and checks the code
//!   (MUST-028, MUST-029, MUST-046, MUST-097), sends `LINK_INIT`, checks `LINK_RESP`
//!   (MUST-034 to MUST-036), shows the SAS, answers the new device's HandshakeInit, and —
//!   only after the channel binding has verified in that session — makes the certificate and
//!   the grant (MUST-041 to MUST-043).
//!
//! ```text
//! new device (shows the code)                         linker (scanned / pasted it)
//!         ◀──────────────── LINK_INIT {dk, ek, nonce, proof, bundle+cert}
//!   LINK_RESP {dk, ek, nonce, proof, bundle} ───────────────▶
//!                     SAS_PENDING on both: the user compares
//!   LINK_SAS_CONFIRM ◀──────────────────────────────────────▶ LINK_SAS_CONFIRM
//!   HandshakeInit (PQXDH on L's bundle) ────────────────────▶          (MUST-112)
//!         ◀──────────────── HandshakeResponse
//!   CHANNEL_BINDING (in the session) ───────────────────────▶ verified
//!         ◀──────────────── Grant, State × chunks (DEVICE_LINK, in the session)
//!   Done ───────────────────────────────────────────────────▶ push the list (MUST-045)
//! ```
//!
//! Every message before the session travels as a `link` frame of the direct channel
//! (RCP-014-MUST-033); the caller carries them ([`LinkOutput::Send`]), installs the session
//! ([`LinkOutput::Session`] on the new device, [`Linker::on_handshake_init`] on the linker),
//! sends the binding and the DEVICE_LINK bodies in it, and keeps the replay window
//! ([`NonceTracker`], MUST-036) shared with pairing. Any failure aborts the attempt and
//! erases its secrets (MUST-034, MUST-037, MUST-040).

use rand::RngCore;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair, device_id};
use rtci_chat_crypto::link::{
    LinkRole, LinkSecret, LinkSeed, derive_link_secret, link_proof, link_sas_confirm_mac,
    link_sas_digits, link_sas_material, verify_link_proof, verify_link_sas_confirm_mac,
};
use rtci_chat_crypto::pqxdh::{DevicePreKeyBundleKind, PqPolicy, verify_prekey_signatures};
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::{
    AccountKeySecret, DeviceEntry, DeviceLinkGrant, DeviceLinkMessage, DeviceList, LinkBundle,
    LinkCodeError, LinkHandshake, LinkHandshakeType, LinkPayload, LinkSasConfirm, MAX_DEVICES,
    MAX_STATE_DATA, StateKind, decode_link_code, encode_link_code,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::handshake::{
    PendingDeviceHandshake, complete, initiate_with_key, initiator_device, respond,
};
use super::own::OwnDevice;
use crate::bootstrap::NonceTracker;
use crate::bootstrap::pairing::{HANDSHAKE_INIT, HANDSHAKE_RESPONSE, message_type};
use crate::session::{DeviceId, Ratchet, SessionKey};

/// `type` of a `LINK_INIT` (RCP-014 §4.1).
pub const LINK_INIT: u8 = 0x20;
/// `type` of a `LINK_RESP`.
pub const LINK_RESP: u8 = 0x21;
/// `type` of a `LINK_SAS_CONFIRM`.
pub const LINK_SAS_CONFIRM: u8 = 0x22;

/// The linker abandons an exchange that has not reached SAS_PENDING this long after the
/// code was scanned (RCP-014-MUST-037).
pub const LINK_TO_SAS_MS: u64 = 5 * 60 * 1000;
/// SAS_PENDING times out after this long (RCP-014-MUST-040).
pub const LINK_SAS_MS: u64 = 10 * 60 * 1000;
/// The session and the grant (the new device's OPENING and AWAITING_GRANT, the linker's
/// wait for `Done`) each time out after this long (RCP-014 §6.7, MUST-045).
pub const LINK_GRANT_MS: u64 = 10 * 60 * 1000;
/// A code is shown for at most this long: the 30 minutes a linker accepts it for
/// (RCP-014-MUST-029, MUST-098).
pub const LINK_CODE_MS: u64 = 30 * 60 * 1000;
/// The most `State` chunks a new device takes in one grant (512 MiB would be absurd; this is
/// 32 MiB of account state).
pub const MAX_STATE_CHUNKS: u64 = 2048;
/// Network hint of a code whose new device is reached through an internet relay (§6.1).
pub const NET_INTERNET_RELAY: u8 = 0x01;

/// Why a link attempt failed or a message was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The code is not a link code, or not a valid or fresh one (MUST-028, MUST-029, MUST-097).
    #[error("{0}")]
    Code(#[from] LinkCodeError),
    /// The code is the one this device shows.
    #[error("this is this device's own link code")]
    OwnCode,
    /// Only a link-capable device links (RCP-014-MUST-015).
    #[error("this device does not hold the account key, so it cannot link a device")]
    NotLinkCapable,
    /// The newest list already has 8 devices (RCP-014-MUST-046).
    #[error("the account already has the most devices it can have")]
    ListFull,
    /// The code's device key is already on the account's list (a device key is never used
    /// twice, RCP-014-MUST-002).
    #[error("the device in the code is already a device of this account")]
    AlreadyListed,
    /// Not a well-formed link message.
    #[error("malformed link message")]
    Malformed,
    /// A message that does not belong in the current state.
    #[error("not expected in this state")]
    WrongState,
    /// The peer's proof did not verify (RCP-014-MUST-034).
    #[error("the link proof did not verify")]
    ProofFailed,
    /// The nonce was seen in the last 60 minutes (RCP-014-MUST-036).
    #[error("the link message's nonce was seen before")]
    Replay,
    /// The `LINK_RESP` is from another device key than the code's (RCP-014-MUST-035), or the
    /// HandshakeInit from another device than the one that answered (MUST-112).
    #[error("the answer is from another device than the code's")]
    WrongDevice,
    /// A second `LINK_RESP` for one code (RCP-014-MUST-035).
    #[error("the code was already answered")]
    AlreadyAnswered,
    /// A bundle that does not verify (RCP-014-MUST-009, MUST-112).
    #[error("the peer's pre-key bundle does not verify")]
    BadBundle,
    /// The peer's SAS confirmation did not verify (RCP-014-MUST-039).
    #[error("the SAS confirmation did not verify")]
    SasMismatch,
    /// The user reported that the codes on the two screens differ (RCP-014-MUST-040).
    #[error("the codes on the two screens do not match")]
    SasRejected,
    /// A timeout of §6.3, §6.4 or §6.7.
    #[error("the link attempt timed out")]
    Timeout,
    /// The own-device session could not be opened (MUST-112).
    #[error("the session with the other device could not be opened: {0}")]
    Handshake(String),
    /// The grant or the account state was refused (RCP-014-MUST-044).
    #[error("the grant was refused: {0}")]
    Grant(String),
}

impl LinkError {
    /// Whether the error leaves the attempt running: a message that is simply not taken
    /// (out of state, or a second answer to a code that was answered).
    pub fn is_ignorable(&self) -> bool {
        matches!(self, LinkError::WrongState | LinkError::AlreadyAnswered)
    }
}

/// The short authentication string of a link exchange (RCP-014 §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSas {
    /// The six decimal digits.
    pub digits: String,
    /// The five emoji of RCP-003-MUST-027's table.
    pub emoji: [char; 5],
}

/// What the caller does after a step.
pub enum LinkOutput {
    /// Send this payload to the other device as a `link` frame (RCP-014-MUST-033).
    Send(Vec<u8>),
    /// SAS_PENDING: show the SAS on this screen and ask the user whether it matches the
    /// other screen (RCP-014-MUST-038).
    ShowSas(LinkSas),
    /// The new device: the own-device session with the linker is open (MUST-112). Keep it
    /// under `key` and send its first message (the CHANNEL_BINDING) now.
    Session {
        key: SessionKey,
        ratchet: Box<Ratchet>,
    },
}

/// What a verified grant installs on the new device (RCP-014 §6.5, §6.6).
pub struct Granted {
    /// This device under the account: its device key, the certificate, the account key when
    /// it is link-capable, fresh pre-keys.
    pub own: OwnDevice,
    /// The account's list that names this device.
    pub list: DeviceList,
    /// The `contacts` state (§6.5): the CBOR array of contact records.
    pub contacts: Vec<u8>,
    /// The `settings` state.
    pub settings: Vec<u8>,
    /// The `history` state, when the user chose to send it.
    pub history: Option<Vec<u8>>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// A new X25519 ephemeral public key for this exchange; the secret is not needed (the
/// exchange makes no DH: the SAS and the proofs bind the public key).
fn ephemeral_public() -> [u8; 32] {
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    PublicKey::from(&secret).to_bytes()
}

fn clone_device(device: &DeviceKeyPair) -> DeviceKeyPair {
    let mut secret = device.secret_bytes();
    let copy = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

/// The SAS of an exchange: digits and emoji from the same five bytes (§6.4).
fn sas_of(
    ls: &LinkSecret,
    dk_new: &[u8; 32],
    dk_linker: &[u8; 32],
    ek_new: &[u8; 32],
    ek_linker: &[u8; 32],
) -> Result<LinkSas, LinkError> {
    let material = link_sas_material(ls, dk_new, dk_linker, ek_new, ek_linker)
        .map_err(|_| LinkError::Malformed)?;
    Ok(LinkSas {
        digits: link_sas_digits(&material),
        emoji: crate::bootstrap::sas_emoji(&material),
    })
}

/// A `LINK_SAS_CONFIRM` with the sender's role byte (RCP-014-MUST-039).
fn sas_confirm(ls: &LinkSecret, role: LinkRole, digits: &str) -> Result<Vec<u8>, LinkError> {
    LinkSasConfirm {
        sas_mac: link_sas_confirm_mac(ls, role, digits).map_err(|_| LinkError::Malformed)?,
        nonce: random(),
    }
    .to_cbor()
    .map_err(|_| LinkError::Malformed)
}

/// Check a peer's `LINK_SAS_CONFIRM`: its nonce is new (MUST-036) and its MAC verifies with
/// the peer's role byte (MUST-039).
fn check_sas_confirm(
    payload: &[u8],
    ls: &LinkSecret,
    peer: LinkRole,
    digits: &str,
    nonces: &mut NonceTracker,
    now_secs: u64,
) -> Result<(), LinkError> {
    let confirm = LinkSasConfirm::from_cbor(payload).map_err(|_| LinkError::Malformed)?;
    if !nonces.check_and_record(&confirm.nonce, now_secs) {
        return Err(LinkError::Replay);
    }
    if !verify_link_sas_confirm_mac(ls, peer, digits, &confirm.sas_mac) {
        return Err(LinkError::SasMismatch);
    }
    Ok(())
}

/// The pre-keys of an uncertified bundle (a `LINK_RESP`'s) are signed by its own `dk`
/// (RCP-014 §3.4).
fn verify_uncertified(bundle: &LinkBundle) -> Result<(), LinkError> {
    let dk =
        ed25519_dalek::VerifyingKey::from_bytes(&bundle.dk).map_err(|_| LinkError::BadBundle)?;
    verify_prekey_signatures(
        &dk,
        &bundle.spk,
        bundle.spk_id,
        &bundle.spk_sig,
        bundle.pq.as_ref(),
    )
    .map_err(|_| LinkError::BadBundle)
}

/// The linker's bundle from a `LINK_INIT`: certified, for the `dk` the message names, and
/// verifying under the account key its certificate carries (RCP-014-MUST-112, MUST-004,
/// MUST-009). Returns the bundle and that account key.
fn verify_linker_bundle(
    bundle: &LinkBundle,
    dk: &[u8; 32],
) -> Result<(DevicePreKeyBundleKind, [u8; 32]), LinkError> {
    let cert = bundle.cert.as_ref().ok_or(LinkError::BadBundle)?;
    if bundle.dk != *dk || cert.dk != *dk {
        return Err(LinkError::BadBundle);
    }
    let account = cert.ak;
    let kind = bundle.certified_kind().ok_or(LinkError::BadBundle)?;
    match &kind {
        DevicePreKeyBundleKind::Classical(b) => {
            b.verify(&account).map_err(|_| LinkError::BadBundle)?
        }
        DevicePreKeyBundleKind::PostQuantum(b) => b
            .verify(&account)
            .map(|_| ())
            .map_err(|_| LinkError::BadBundle)?,
    }
    Ok((kind, account))
}

/// A bundle for `device` without a certificate, as a `LINK_RESP` carries it (§6.3: `cert` is
/// null, N has none yet). Its pre-keys are signed by the device key like any device's
/// (RCP-014 §3.4); they serve MUST-111 (whether N publishes post-quantum pre-keys) and are
/// never used for a session (MUST-112), so their secrets are not kept.
fn uncertified_bundle(device: &DeviceKeyPair) -> Result<LinkBundle, LinkError> {
    // A throwaway key certifies the device only so that the pre-keys can be made the way
    // every bundle is; the certificate is dropped and the key with it.
    let throwaway = IdentityKeyPair::generate();
    let cert = DeviceCertificate::sign(&throwaway, &device.public_key_bytes(), 0);
    let own = OwnDevice::from_grant(clone_device(device), cert, None)
        .map_err(|e| LinkError::Handshake(e.to_string()))?;
    let mut bundle = LinkBundle::from(&own.bundle());
    bundle.cert = None;
    bundle.opks.clear();
    if let Some(pq) = bundle.pq.as_mut() {
        pq.pqopks.clear();
    }
    Ok(bundle)
}

// ── The new device ───────────────────────────────────────────────────────────

/// The new device's states (RCP-014 §6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewDeviceState {
    /// The code is shown and no LINK_INIT has authenticated.
    Showing,
    /// LINK_RESP sent, the SAS shown; waiting for both confirmations.
    SasPending,
    /// Both confirmations verified; the HandshakeInit is sent (MUST-112).
    Opening,
    /// The session is open; waiting for the grant and the account state.
    AwaitingGrant,
    /// The grant was verified and handed over ([`Granted`]).
    Linked,
    /// Aborted: everything erased.
    Aborted,
}

/// One link attempt on the device being added. See the module documentation.
pub struct NewDeviceLink {
    /// The new device key (RCP-014-MUST-002: made for this attempt).
    device: DeviceKeyPair,
    /// `ls`: shown in the code, discarded once a LINK_INIT used it or the attempt ends
    /// (MUST-027, MUST-098).
    seed: Option<LinkSeed>,
    relay: Option<String>,
    net: u8,
    started_secs: u64,
    state: NewDeviceState,
    since_ms: u64,
    policy: PqPolicy,
    ls: Option<LinkSecret>,
    ek: [u8; 32],
    nonce: [u8; 16],
    own_bundle: LinkBundle,
    linker_dk: Option<[u8; 32]>,
    linker_bundle: Option<DevicePreKeyBundleKind>,
    /// The account key the linker's certificate carries: the account N joins.
    account: Option<[u8; 32]>,
    sas: Option<LinkSas>,
    user_confirmed: bool,
    peer_confirmed: bool,
    pending: Option<PendingDeviceHandshake>,
    session: Option<SessionKey>,
    grant: Option<DeviceLinkGrant>,
    chunks: Vec<(StateKind, Vec<u8>)>,
}

impl NewDeviceLink {
    /// Start an attempt: a new device key (RCP-014-MUST-002) and a new `ls` from the CSPRNG
    /// (MUST-027). `relay` is the canonical name of the relay the device registers at under
    /// its provisional PeerId (MUST-031), `policy` the device's `pq_policy` for the session.
    pub fn start(
        relay: Option<String>,
        net: u8,
        policy: PqPolicy,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Self, LinkError> {
        let device = DeviceKeyPair::generate();
        let own_bundle = uncertified_bundle(&device)?;
        Ok(Self {
            device,
            seed: Some(LinkSeed::generate()),
            relay,
            net,
            started_secs: now_secs,
            state: NewDeviceState::Showing,
            since_ms: now_ms,
            policy,
            ls: None,
            ek: ephemeral_public(),
            nonce: random(),
            own_bundle,
            linker_dk: None,
            linker_bundle: None,
            account: None,
            sas: None,
            user_confirmed: false,
            peer_confirmed: false,
            pending: None,
            session: None,
            grant: None,
            chunks: Vec::new(),
        })
    }

    /// The link code to show, as the QR's content and as text (RCP-014-MUST-097): only while
    /// the attempt is showing it (MUST-027, MUST-098).
    pub fn code(&self) -> Result<String, LinkError> {
        let seed = match (&self.seed, self.state) {
            (Some(seed), NewDeviceState::Showing) => seed.clone(),
            _ => return Err(LinkError::WrongState),
        };
        let payload = LinkPayload::new(
            self.device.public_key_bytes(),
            seed,
            self.relay.clone(),
            self.started_secs,
            self.net,
        );
        encode_link_code(&payload).map_err(|_| LinkError::Malformed)
    }

    /// The new device's public key (`dk` of the code).
    pub fn device_public(&self) -> [u8; 32] {
        self.device.public_key_bytes()
    }

    /// The new device's key (to register under the provisional PeerId, MUST-031).
    pub fn device_key(&self) -> &DeviceKeyPair {
        &self.device
    }

    /// The provisional PeerId `SHA-256(dk)` the device is reached by (RCP-014 §6.2).
    pub fn provisional_peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.device.public_key_bytes())
    }

    pub fn state(&self) -> NewDeviceState {
        self.state
    }

    /// The SAS, once shown.
    pub fn sas(&self) -> Option<&LinkSas> {
        self.sas.as_ref()
    }

    /// The account being joined, once a LINK_INIT authenticated.
    pub fn account(&self) -> Option<PeerId> {
        self.account.map(|ak| PeerId::from_public_key(&ak))
    }

    /// The linker's device id, once a LINK_INIT authenticated.
    pub fn linker_device(&self) -> Option<DeviceId> {
        self.linker_dk.as_ref().map(device_id)
    }

    /// The own-device session's key, once open.
    pub fn session_key(&self) -> Option<SessionKey> {
        self.session
    }

    /// When the code was made (Unix seconds).
    pub fn started_secs(&self) -> u64 {
        self.started_secs
    }

    /// A `link` frame's payload from the linker.
    pub fn on_message(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        let result = match (message_type(payload), self.state) {
            (Some(LINK_INIT), NewDeviceState::Showing) => {
                self.on_link_init(payload, nonces, now_secs, now_ms)
            }
            (Some(LINK_SAS_CONFIRM), NewDeviceState::SasPending) => {
                self.on_sas_confirm(payload, nonces, now_secs, now_ms)
            }
            (Some(HANDSHAKE_RESPONSE), NewDeviceState::Opening) => {
                self.on_handshake_response(payload, now_ms)
            }
            (None, _) => Err(LinkError::Malformed),
            _ => Err(LinkError::WrongState),
        };
        self.fail_on(result)
    }

    fn fail_on<T>(&mut self, result: Result<T, LinkError>) -> Result<T, LinkError> {
        if let Err(e) = &result
            && !e.is_ignorable()
        {
            self.abort();
        }
        result
    }

    fn on_link_init(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        let init = LinkHandshake::from_cbor(payload).map_err(|_| LinkError::Malformed)?;
        if init.kind != LinkHandshakeType::LinkInit {
            return Err(LinkError::Malformed);
        }
        let my_dk = self.device.public_key_bytes();
        let seed = self.seed.as_ref().ok_or(LinkError::WrongState)?;
        let ls = derive_link_secret(seed, &my_dk, &init.dk).map_err(|_| LinkError::Malformed)?;
        // RCP-014-MUST-034: the linker's proof, with its role byte, before anything else.
        // The proof is checked before the nonce is recorded (security review L-10): a copy of
        // the genuine LINK_INIT with a corrupted proof, delivered first, would otherwise
        // record the nonce and make the genuine one fail as a replay.
        if !verify_link_proof(
            &ls,
            LinkRole::Linker,
            &init.dk,
            &init.ek,
            &init.nonce,
            &init.proof,
        ) {
            return Err(LinkError::ProofFailed);
        }
        if !nonces.check_and_record(&init.nonce, now_secs) {
            return Err(LinkError::Replay);
        }
        // MUST-098: one authenticating LINK_INIT per `ls`; the code is spent.
        self.seed = None;
        let (bundle, account) = verify_linker_bundle(&init.bundle, &init.dk)?;
        let proof = link_proof(&ls, LinkRole::NewDevice, &my_dk, &self.ek, &self.nonce)
            .map_err(|_| LinkError::Malformed)?;
        let resp = LinkHandshake {
            kind: LinkHandshakeType::LinkResp,
            dk: my_dk,
            ek: self.ek,
            nonce: self.nonce,
            proof,
            bundle: self.own_bundle.clone(),
        }
        .to_cbor()
        .map_err(|_| LinkError::Malformed)?;
        let sas = sas_of(&ls, &my_dk, &init.dk, &self.ek, &init.ek)?;
        self.ls = Some(ls);
        self.linker_dk = Some(init.dk);
        self.linker_bundle = Some(bundle);
        self.account = Some(account);
        self.sas = Some(sas.clone());
        self.state = NewDeviceState::SasPending;
        self.since_ms = now_ms;
        Ok(vec![LinkOutput::Send(resp), LinkOutput::ShowSas(sas)])
    }

    fn on_sas_confirm(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        if self.peer_confirmed {
            return Err(LinkError::WrongState);
        }
        let (Some(ls), Some(sas)) = (&self.ls, &self.sas) else {
            return Err(LinkError::WrongState);
        };
        check_sas_confirm(payload, ls, LinkRole::Linker, &sas.digits, nonces, now_secs)?;
        self.peer_confirmed = true;
        if self.user_confirmed {
            return self.open(now_secs, now_ms);
        }
        Ok(Vec::new())
    }

    /// The user confirmed that the SAS matches the other screen (RCP-014-MUST-038): send
    /// `LINK_SAS_CONFIRM` (MUST-039), and open the session once the linker's has verified.
    pub fn confirm_sas(
        &mut self,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        if self.state != NewDeviceState::SasPending || self.user_confirmed {
            return Err(LinkError::WrongState);
        }
        let result = (|| {
            let (Some(ls), Some(sas)) = (&self.ls, &self.sas) else {
                return Err(LinkError::WrongState);
            };
            let confirm = sas_confirm(ls, LinkRole::NewDevice, &sas.digits)?;
            self.user_confirmed = true;
            let mut out = vec![LinkOutput::Send(confirm)];
            if self.peer_confirmed {
                out.extend(self.open(now_secs, now_ms)?);
            }
            Ok(out)
        })();
        self.fail_on(result)
    }

    /// The user reported that the SAS differs (RCP-014-MUST-040): abort, erase everything.
    pub fn reject_sas(&mut self) {
        self.abort();
    }

    /// Both confirmations verified: open the own-device session as the initiator of the
    /// §9.2 handshake on the linker's certified bundle (RCP-014-MUST-112). LS has done its
    /// work and is erased.
    fn open(&mut self, now_secs: u64, now_ms: u64) -> Result<Vec<LinkOutput>, LinkError> {
        let (Some(bundle), Some(account), Some(linker)) =
            (&self.linker_bundle, self.account, self.linker_dk)
        else {
            return Err(LinkError::WrongState);
        };
        let key = SessionKey::device(PeerId::from_public_key(&account), device_id(&linker));
        let (pending, init) = initiate_with_key(
            &self.device,
            key,
            bundle,
            &account,
            self.policy,
            None,
            now_secs,
        )
        .map_err(|e| LinkError::Handshake(e.to_string()))?;
        self.pending = Some(pending);
        self.ls = None;
        self.state = NewDeviceState::Opening;
        self.since_ms = now_ms;
        Ok(vec![LinkOutput::Send(init)])
    }

    fn on_handshake_response(
        &mut self,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        let pending = self.pending.take().ok_or(LinkError::WrongState)?;
        let expected = pending.to();
        let (key, ratchet) =
            complete(pending, payload).map_err(|e| LinkError::Handshake(e.to_string()))?;
        if key != expected {
            return Err(LinkError::WrongDevice);
        }
        self.session = Some(key);
        self.state = NewDeviceState::AwaitingGrant;
        self.since_ms = now_ms;
        Ok(vec![LinkOutput::Session {
            key,
            ratchet: Box::new(ratchet),
        }])
    }

    /// A DEVICE_LINK body that arrived in the own-device session (RCP-014 §6.5): the
    /// `Grant`, then its `State` chunks. Returns what to install once the last chunk is in and
    /// everything verified (MUST-044); any failure discards everything (and aborts).
    pub fn on_link_message(
        &mut self,
        message: DeviceLinkMessage,
    ) -> Result<Option<Granted>, LinkError> {
        if self.state != NewDeviceState::AwaitingGrant {
            return Err(LinkError::WrongState);
        }
        let result = self.take_link_message(message);
        self.fail_on(result)
    }

    fn take_link_message(
        &mut self,
        message: DeviceLinkMessage,
    ) -> Result<Option<Granted>, LinkError> {
        match message {
            DeviceLinkMessage::Grant(grant) => {
                if self.grant.is_some() {
                    return Err(LinkError::Grant("a second grant".into()));
                }
                // MUST-044: the certificate is for this device's key, under the account this
                // device was shown in the SAS-confirmed exchange; the list verifies under it,
                // names this device and the linker, and `ak` matches the entry's `link`.
                grant
                    .verify(&self.device.public_key_bytes())
                    .map_err(|e| LinkError::Grant(e.to_string()))?;
                if Some(grant.cert.ak) != self.account {
                    return Err(LinkError::Grant(
                        "the certificate is for another account than the linker's".into(),
                    ));
                }
                if !self
                    .linker_device()
                    .is_some_and(|linker| grant.list.names(&linker))
                {
                    return Err(LinkError::Grant(
                        "the list does not name the linking device".into(),
                    ));
                }
                if grant.chunks > MAX_STATE_CHUNKS {
                    return Err(LinkError::Grant("too many state chunks".into()));
                }
                let done = grant.chunks == 0;
                self.grant = Some(grant);
                if done {
                    self.finish().map(Some)
                } else {
                    Ok(None)
                }
            }
            DeviceLinkMessage::State { seq, kind, data } => {
                let Some(grant) = &self.grant else {
                    return Err(LinkError::Grant("account state before the grant".into()));
                };
                if seq != self.chunks.len() as u64 || seq >= grant.chunks {
                    return Err(LinkError::Grant("account state out of order".into()));
                }
                if data.len() > MAX_STATE_DATA {
                    return Err(LinkError::Grant(
                        "an account state chunk is too long".into(),
                    ));
                }
                self.chunks.push((kind, data));
                if self.chunks.len() as u64 == grant.chunks {
                    self.finish().map(Some)
                } else {
                    Ok(None)
                }
            }
            _ => Err(LinkError::WrongState),
        }
    }

    /// Reassemble the state (§6.5: one sequence for all kinds; each kind's chunks joined in
    /// order), require `contacts` and `settings` (MUST-043), and make this device under the
    /// account.
    fn finish(&mut self) -> Result<Granted, LinkError> {
        let grant = self.grant.take().ok_or(LinkError::WrongState)?;
        let mut contacts: Option<Vec<u8>> = None;
        let mut settings: Option<Vec<u8>> = None;
        let mut history: Option<Vec<u8>> = None;
        for (kind, data) in std::mem::take(&mut self.chunks) {
            let slot = match kind {
                StateKind::Contacts => &mut contacts,
                StateKind::Settings => &mut settings,
                StateKind::History => &mut history,
            };
            slot.get_or_insert_with(Vec::new).extend_from_slice(&data);
        }
        let (Some(contacts), Some(settings)) = (contacts, settings) else {
            return Err(LinkError::Grant(
                "the account state lacks its contacts or settings".into(),
            ));
        };
        let own = OwnDevice::from_grant(
            clone_device(&self.device),
            grant.cert.clone(),
            grant.ak.as_ref().map(|k| &k.0),
        )
        .map_err(|e| LinkError::Grant(e.to_string()))?;
        let list = grant.list.clone();
        drop(grant); // the account secret, if any, is zeroized with it
        self.state = NewDeviceState::Linked;
        Ok(Granted {
            own,
            list,
            contacts,
            settings,
            history,
        })
    }

    /// The `Done` body to send in the session once the grant is installed (§6.6).
    pub fn done_message(&self) -> Result<Vec<u8>, LinkError> {
        if self.state != NewDeviceState::Linked {
            return Err(LinkError::WrongState);
        }
        DeviceLinkMessage::Done {
            device_id: device_id(&self.device.public_key_bytes()),
        }
        .to_cbor()
        .map_err(|_| LinkError::Malformed)
    }

    /// The timeouts of §6.7: the code's 30 minutes (MUST-098), SAS_PENDING's 10 (MUST-040),
    /// and 10 for each of the session and the grant. A timeout aborts.
    pub fn check_timeout(&mut self, now_ms: u64) -> Result<(), LinkError> {
        let limit = match self.state {
            NewDeviceState::Showing => LINK_CODE_MS,
            NewDeviceState::SasPending => LINK_SAS_MS,
            NewDeviceState::Opening | NewDeviceState::AwaitingGrant => LINK_GRANT_MS,
            NewDeviceState::Linked | NewDeviceState::Aborted => return Ok(()),
        };
        if now_ms.saturating_sub(self.since_ms) > limit {
            self.abort();
            return Err(LinkError::Timeout);
        }
        Ok(())
    }

    /// Abort: back to IDLE, `ls`, LS and every pending secret erased (RCP-014 §6.7).
    pub fn abort(&mut self) {
        self.seed = None;
        self.ls = None;
        self.pending = None;
        self.grant = None;
        self.chunks.clear();
        self.linker_bundle = None;
        self.state = NewDeviceState::Aborted;
    }
}

// ── The linker ───────────────────────────────────────────────────────────────

/// The linker's states (RCP-014 §6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerState {
    /// LINK_INIT made; waiting for LINK_RESP.
    InitSent,
    /// The SAS is shown; waiting for both confirmations.
    SasPending,
    /// Both confirmations verified; waiting for the new device's HandshakeInit.
    Confirmed,
    /// The session is open; the grant waits for the new device's channel binding.
    Session,
    /// Grant and state sent; waiting for `Done`.
    Granting,
    /// `Done` arrived, or its 10 minutes passed (MUST-045).
    Done,
    /// Aborted: everything erased.
    Aborted,
}

/// What a linker's timeout check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerTimeout {
    /// `Done` did not arrive within 10 minutes of the grant: push the list anyway and tell
    /// the user (RCP-014-MUST-045).
    DoneMissing,
}

/// One link attempt on the link-capable device. See the module documentation.
pub struct Linker {
    new_dk: [u8; 32],
    own_dk: [u8; 32],
    account: PeerId,
    ls: Option<LinkSecret>,
    ek: [u8; 32],
    state: LinkerState,
    scanned_ms: u64,
    since_ms: u64,
    answered: bool,
    new_bundle_pq: bool,
    sas: Option<LinkSas>,
    user_confirmed: bool,
    peer_confirmed: bool,
    session: Option<SessionKey>,
    binding_verified: bool,
}

impl Linker {
    /// Take a scanned or pasted link code (RCP-014-MUST-097: `rclink:` and a LinkPayload,
    /// MUST-028: a contact code is refused) at most 30 minutes from its time either way
    /// (MUST-029), on a link-capable device whose newest list has room (MUST-046). Returns
    /// the attempt and the `LINK_INIT` to send once the channel to the new device's
    /// provisional PeerId is open.
    pub fn scan(
        code: &str,
        own: &OwnDevice,
        newest: &DeviceList,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<(Self, Vec<u8>), LinkError> {
        let payload = decode_link_code(code)?;
        payload.check_freshness(now_secs)?;
        if own.account_key().is_none() {
            return Err(LinkError::NotLinkCapable);
        }
        let own_dk = own.device_key().public_key_bytes();
        if payload.dk == own_dk {
            return Err(LinkError::OwnCode);
        }
        if newest.devices.len() >= MAX_DEVICES {
            return Err(LinkError::ListFull);
        }
        if newest.names(&device_id(&payload.dk)) {
            return Err(LinkError::AlreadyListed);
        }
        let new_dk = payload.dk;
        let ls = derive_link_secret(&payload.ls, &payload.dk, &own_dk)
            .map_err(|_| LinkError::Malformed)?;
        drop(payload); // its `ls` is zeroized
        let ek = ephemeral_public();
        let nonce: [u8; 16] = random();
        let proof = link_proof(&ls, LinkRole::Linker, &own_dk, &ek, &nonce)
            .map_err(|_| LinkError::Malformed)?;
        let init = LinkHandshake {
            kind: LinkHandshakeType::LinkInit,
            dk: own_dk,
            ek,
            nonce,
            proof,
            bundle: LinkBundle::from(&own.bundle()),
        }
        .to_cbor()
        .map_err(|_| LinkError::Malformed)?;
        Ok((
            Self {
                new_dk,
                own_dk,
                account: own.peer_id(),
                ls: Some(ls),
                ek,
                state: LinkerState::InitSent,
                scanned_ms: now_ms,
                since_ms: now_ms,
                answered: false,
                new_bundle_pq: false,
                sas: None,
                user_confirmed: false,
                peer_confirmed: false,
                session: None,
                binding_verified: false,
            },
            init,
        ))
    }

    /// The new device's provisional PeerId `SHA-256(dk)` (RCP-014 §6.2): where to connect.
    pub fn provisional_peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.new_dk)
    }

    /// The new device's key, from the code.
    pub fn new_device_key(&self) -> [u8; 32] {
        self.new_dk
    }

    /// The new device's id.
    pub fn new_device_id(&self) -> DeviceId {
        device_id(&self.new_dk)
    }

    pub fn state(&self) -> LinkerState {
        self.state
    }

    /// The SAS, once shown.
    pub fn sas(&self) -> Option<&LinkSas> {
        self.sas.as_ref()
    }

    /// The own-device session's key, once open.
    pub fn session_key(&self) -> Option<SessionKey> {
        self.session
    }

    /// A `link` frame's payload from the new device: `LINK_RESP` or `LINK_SAS_CONFIRM`.
    /// (Its HandshakeInit goes to [`Self::on_handshake_init`].)
    pub fn on_message(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        let result = match (message_type(payload), self.state) {
            // RCP-014-MUST-035: at most one LINK_RESP per `ls`.
            (Some(LINK_RESP), _) if self.answered => Err(LinkError::AlreadyAnswered),
            (Some(LINK_RESP), LinkerState::InitSent) => {
                self.on_link_resp(payload, nonces, now_secs, now_ms)
            }
            (Some(LINK_SAS_CONFIRM), LinkerState::SasPending) => {
                self.on_sas_confirm(payload, nonces, now_secs, now_ms)
            }
            (None, _) => Err(LinkError::Malformed),
            _ => Err(LinkError::WrongState),
        };
        self.fail_on(result)
    }

    fn fail_on<T>(&mut self, result: Result<T, LinkError>) -> Result<T, LinkError> {
        if let Err(e) = &result
            && !e.is_ignorable()
        {
            self.abort();
        }
        result
    }

    fn on_link_resp(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        // MUST-037: SAS_PENDING within 5 minutes of the scan, or nothing.
        if now_ms.saturating_sub(self.scanned_ms) > LINK_TO_SAS_MS {
            return Err(LinkError::Timeout);
        }
        let resp = LinkHandshake::from_cbor(payload).map_err(|_| LinkError::Malformed)?;
        if resp.kind != LinkHandshakeType::LinkResp {
            return Err(LinkError::Malformed);
        }
        // MUST-035: the device key it answers with is the one in the code.
        if resp.dk != self.new_dk {
            return Err(LinkError::WrongDevice);
        }
        if !nonces.check_and_record(&resp.nonce, now_secs) {
            return Err(LinkError::Replay);
        }
        let ls = self.ls.as_ref().ok_or(LinkError::WrongState)?;
        // MUST-034: the new device's proof, with its role byte.
        if !verify_link_proof(
            ls,
            LinkRole::NewDevice,
            &resp.dk,
            &resp.ek,
            &resp.nonce,
            &resp.proof,
        ) {
            return Err(LinkError::ProofFailed);
        }
        if resp.bundle.dk != resp.dk || resp.bundle.cert.is_some() {
            return Err(LinkError::BadBundle);
        }
        verify_uncertified(&resp.bundle)?;
        self.answered = true;
        self.new_bundle_pq = resp.bundle.is_post_quantum();
        let sas = sas_of(ls, &resp.dk, &self.own_dk, &resp.ek, &self.ek)?;
        self.sas = Some(sas.clone());
        self.state = LinkerState::SasPending;
        self.since_ms = now_ms;
        Ok(vec![LinkOutput::ShowSas(sas)])
    }

    fn on_sas_confirm(
        &mut self,
        payload: &[u8],
        nonces: &mut NonceTracker,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<Vec<LinkOutput>, LinkError> {
        if self.peer_confirmed {
            return Err(LinkError::WrongState);
        }
        let (Some(ls), Some(sas)) = (&self.ls, &self.sas) else {
            return Err(LinkError::WrongState);
        };
        check_sas_confirm(
            payload,
            ls,
            LinkRole::NewDevice,
            &sas.digits,
            nonces,
            now_secs,
        )?;
        self.peer_confirmed = true;
        if self.user_confirmed {
            self.confirmed(now_ms);
        }
        Ok(Vec::new())
    }

    fn confirmed(&mut self, now_ms: u64) {
        self.ls = None;
        self.state = LinkerState::Confirmed;
        self.since_ms = now_ms;
    }

    /// The user confirmed that the SAS matches the other screen (RCP-014-MUST-038): send
    /// `LINK_SAS_CONFIRM` (MUST-039).
    pub fn confirm_sas(&mut self, now_ms: u64) -> Result<Vec<LinkOutput>, LinkError> {
        if self.state != LinkerState::SasPending || self.user_confirmed {
            return Err(LinkError::WrongState);
        }
        let (Some(ls), Some(sas)) = (&self.ls, &self.sas) else {
            return Err(LinkError::WrongState);
        };
        let confirm = sas_confirm(ls, LinkRole::Linker, &sas.digits);
        let confirm = self.fail_on(confirm)?;
        self.user_confirmed = true;
        if self.peer_confirmed {
            self.confirmed(now_ms);
        }
        Ok(vec![LinkOutput::Send(confirm)])
    }

    /// The user reported that the SAS differs (RCP-014-MUST-040): abort, erase everything.
    pub fn reject_sas(&mut self) {
        self.abort();
    }

    /// The new device's HandshakeInit (a `link` frame): accepted only after both
    /// confirmations and only from the device key in the code (RCP-014-MUST-112). Returns
    /// the session, keyed by the new device under this account, and the HandshakeResponse
    /// to send back in a `link` frame. A one-time pre-key of `own` may have been used: the
    /// caller stores `own` again.
    pub fn on_handshake_init(
        &mut self,
        own: &mut OwnDevice,
        init: &[u8],
        now_secs: u64,
        now_ms: u64,
    ) -> Result<(SessionKey, Ratchet, Vec<u8>), LinkError> {
        let result = (|| {
            if message_type(init) != Some(HANDSHAKE_INIT) {
                return Err(LinkError::Malformed);
            }
            if self.state != LinkerState::Confirmed {
                return Err(LinkError::WrongState);
            }
            let (dk, _) = initiator_device(init).map_err(|_| LinkError::Malformed)?;
            if dk != self.new_dk {
                return Err(LinkError::WrongDevice);
            }
            let key = SessionKey::device(self.account, self.new_device_id());
            let (ratchet, response) = respond(own, key, init, now_secs)
                .map_err(|e| LinkError::Handshake(e.to_string()))?;
            self.session = Some(key);
            self.state = LinkerState::Session;
            self.since_ms = now_ms;
            Ok((key, ratchet, response))
        })();
        self.fail_on(result)
    }

    /// The new device's CHANNEL_BINDING verified in the session (RCP-001 §10.5.1): the grant
    /// may go out now (RCP-014-MUST-112).
    pub fn binding_verified(&mut self) {
        if self.state == LinkerState::Session {
            self.binding_verified = true;
        }
    }

    /// Whether the grant may be made: the session is open and the new device's binding has
    /// verified in it (RCP-014-MUST-112).
    pub fn ready_to_grant(&self) -> bool {
        self.state == LinkerState::Session && self.binding_verified
    }

    /// The new device's list entry as the user chose it (RCP-014-MUST-041), with `pq` as
    /// its bundle in LINK_RESP said (MUST-111).
    pub fn entry(&self, label: Option<String>, link_capable: bool, now_secs: u64) -> DeviceEntry {
        DeviceEntry::new(self.new_dk, label, now_secs, link_capable).with_pq(self.new_bundle_pq)
    }

    /// Sign the new device's certificate (§3.2, MUST-041). Only once the grant may be made.
    pub fn certify(&self, own: &OwnDevice, now_secs: u64) -> Result<DeviceCertificate, LinkError> {
        if !self.ready_to_grant() {
            return Err(LinkError::WrongState);
        }
        let ak = own.account_key().ok_or(LinkError::NotLinkCapable)?;
        Ok(DeviceCertificate::sign(ak, &self.new_dk, now_secs))
    }

    /// The DEVICE_LINK bodies to send in the session, in order: `Grant` (with the account
    /// secret exactly when `list` makes the new device link-capable, MUST-042) and the
    /// `State` chunks of `contacts`, `settings` and, when the user chose it, `history`
    /// (MUST-043), each cut at [`MAX_STATE_DATA`] bytes, one sequence for all kinds.
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        own: &OwnDevice,
        cert: DeviceCertificate,
        list: &DeviceList,
        contacts: &[u8],
        settings: &[u8],
        history: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, LinkError> {
        if !self.ready_to_grant() {
            return Err(LinkError::WrongState);
        }
        let ak = own.account_key().ok_or(LinkError::NotLinkCapable)?;
        let entry = list
            .entry(&self.new_device_id())
            .ok_or_else(|| LinkError::Grant("the list does not name the new device".into()))?;
        if cert.dk != self.new_dk || cert.ak != ak.public_key_bytes() {
            return Err(LinkError::Grant(
                "the certificate is not the new device's".into(),
            ));
        }
        let mut states: Vec<(StateKind, &[u8])> = vec![
            (StateKind::Contacts, contacts),
            (StateKind::Settings, settings),
        ];
        if let Some(h) = history {
            states.push((StateKind::History, h));
        }
        let mut chunks: Vec<(StateKind, Vec<u8>)> = Vec::new();
        for (kind, data) in states {
            if data.is_empty() {
                chunks.push((kind, Vec::new()));
            }
            for part in data.chunks(MAX_STATE_DATA) {
                chunks.push((kind, part.to_vec()));
            }
        }
        let mut secret = ak.secret_bytes();
        let grant = DeviceLinkGrant {
            cert,
            list: list.clone(),
            ak: entry.link.then(|| AccountKeySecret(*secret)),
            chunks: chunks.len() as u64,
        };
        secret.zeroize();
        let mut bodies = vec![
            DeviceLinkMessage::Grant(grant)
                .to_cbor()
                .map_err(|_| LinkError::Malformed)?,
        ];
        for (seq, (kind, data)) in chunks.into_iter().enumerate() {
            bodies.push(
                DeviceLinkMessage::State {
                    seq: seq as u64,
                    kind,
                    data,
                }
                .to_cbor()
                .map_err(|_| LinkError::Malformed)?,
            );
        }
        self.state = LinkerState::Granting;
        self.since_ms = now_ms;
        Ok(bodies)
    }

    /// A `Done` from the new device, in the session (§6.6): the list goes out now (MUST-045).
    pub fn on_done(&mut self, device: &DeviceId) -> Result<(), LinkError> {
        if self.state != LinkerState::Granting {
            return Err(LinkError::WrongState);
        }
        if *device != self.new_device_id() {
            return Err(LinkError::WrongDevice);
        }
        self.state = LinkerState::Done;
        Ok(())
    }

    /// The timeouts of §6.3, §6.4 and §6.7: 5 minutes from the scan to SAS_PENDING
    /// (MUST-037), 10 in SAS_PENDING (MUST-040), 10 for the session; each aborts. In
    /// GRANTING, 10 minutes without `Done` end the attempt as done and say so
    /// ([`LinkerTimeout::DoneMissing`], MUST-045: the list stands and is pushed anyway).
    pub fn check_timeout(&mut self, now_ms: u64) -> Result<Option<LinkerTimeout>, LinkError> {
        let (since, limit) = match self.state {
            LinkerState::InitSent => (self.scanned_ms, LINK_TO_SAS_MS),
            LinkerState::SasPending => (self.since_ms, LINK_SAS_MS),
            LinkerState::Confirmed | LinkerState::Session => (self.since_ms, LINK_GRANT_MS),
            LinkerState::Granting => {
                if now_ms.saturating_sub(self.since_ms) > LINK_GRANT_MS {
                    self.state = LinkerState::Done;
                    return Ok(Some(LinkerTimeout::DoneMissing));
                }
                return Ok(None);
            }
            LinkerState::Done | LinkerState::Aborted => return Ok(None),
        };
        if now_ms.saturating_sub(since) > limit {
            self.abort();
            return Err(LinkError::Timeout);
        }
        Ok(None)
    }

    /// Abort: LS erased (RCP-014 §6.7; a list already issued stands).
    pub fn abort(&mut self) {
        self.ls = None;
        self.state = LinkerState::Aborted;
    }
}
