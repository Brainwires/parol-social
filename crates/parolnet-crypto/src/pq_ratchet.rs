//! The post-quantum ratchet (PNP-015): a sparse ML-KEM-1024 ratchet beside the Double Ratchet
//! of a session that PQXDH (PNP-002 §11) established.
//!
//! The session advances through numbered **epochs**. Each epoch `e` has a key `K_e`: `K_0` from
//! the handshake's `SK`, `K_e` from `K_{e-1}` and a fresh ML-KEM shared secret (§4.1). Every
//! message says its epoch in the header and is encrypted under `mk' = HKDF(mk || K_e)` (§4.2),
//! so reading it means breaking X25519 *and* ML-KEM. An epoch is one round trip (§5): the
//! **holder** of `e+1` (the responder for even epochs, the initiator for odd ones) sends an
//! encapsulation key in a header; the **encapsulator** encapsulates, derives `K_{e+1}`, moves to
//! `e+1` and sends the ciphertext in its next header; the holder decapsulates and follows. One
//! epoch is in flight at a time; a lost key or ciphertext is repeated at the start of the next
//! sending chain (§5.4); a message that arrives before its epoch key is held (§6.3).
//!
//! [`PqRatchetSession`] wraps an unchanged [`DoubleRatchetSession`]: the Double Ratchet derives
//! `mk` and binds the header; this layer chooses the epoch key, builds the three header
//! elements ([`PqHeader`]) and commits its state only with a message that authenticated
//! (§6.2). A classical session is [`DoubleRatchetSession`] alone and is byte for byte what it
//! was (PNP-015-MUST-021).

use crate::double_ratchet::DoubleRatchetSession;
use crate::kdf::hkdf_sha256_fixed;
use crate::mlkem::{
    KemSharedSecret, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, ML_KEM_1024_SEED_LEN, MlKemCiphertext,
    MlKemDecapsulationKey, MlKemEncapsulationKey, Secret32,
};
use crate::{CryptoError, RatchetHeader, SharedSecret};
use std::collections::VecDeque;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A holder starts a new epoch once this many messages were sent and received under the
/// current one (`PQ_EPOCH_MESSAGES`, PNP-015-MUST-008).
pub const PQ_EPOCH_MESSAGES: u32 = 50;
/// ... or once the current epoch is this old (`PQ_EPOCH_AGE`, 24 hours, PNP-015-MUST-008).
pub const PQ_EPOCH_AGE_SECS: u64 = 24 * 60 * 60;
/// Epoch keys kept besides the current one, for late messages (PNP-015-MUST-005).
pub const PQ_EPOCHS_KEPT: usize = 2;
/// Envelopes held per session while they wait for an epoch key (PNP-015-MUST-019).
pub const PQ_MAX_HELD: usize = 16;
/// After holding a message this long with nothing to send, a holder SHOULD nudge the peer
/// (PNP-015-SHOULD-001).
pub const PQ_HOLD_NUDGE_SECS: u64 = 5;
/// The largest epoch number (PNP-015-MUST-016).
pub const MAX_PQ_EPOCH: u32 = 1 << 24;
/// HKDF info prefix of the epoch keys (PNP-015 §4.1); the epoch number follows it.
pub const PQ_EPOCH_INFO: &[u8] = b"ParolNet_PQ_epoch_v1";
/// HKDF info of the hybrid message key (PNP-015 §4.2).
pub const PQ_MSG_KEY_INFO: &[u8] = b"ParolNet_PQ_msg_key_v1";
/// `pq_flags` bit 0: `pq_ek` present (PNP-015 §3.2).
pub const PQ_FLAG_EK: u8 = 0x01;
/// `pq_flags` bit 1: `pq_ct` present (PNP-015 §3.2).
pub const PQ_FLAG_CT: u8 = 0x02;

// ── Keys (§4) ─────────────────────────────────────────────────────────────────

fn epoch_info(epoch: u32) -> [u8; 24] {
    let mut info = [0u8; 24];
    info[..20].copy_from_slice(PQ_EPOCH_INFO);
    info[20..].copy_from_slice(&epoch.to_be_bytes());
    info
}

/// `K_0 = HKDF(salt 0^32, ikm SK, info "ParolNet_PQ_epoch_v1" || 0x00000000)` (PNP-015-MUST-003).
pub fn epoch0_key(sk: &SharedSecret) -> Result<Secret32, CryptoError> {
    Ok(Zeroizing::new(hkdf_sha256_fixed::<32>(
        &[0u8; 32],
        &sk.0,
        &epoch_info(0),
    )?))
}

/// `K_e = HKDF(salt K_{e-1}, ikm SS_e, info "ParolNet_PQ_epoch_v1" || e)` for `e >= 1`
/// (PNP-015-MUST-003).
pub fn next_epoch_key(
    previous: &[u8; 32],
    ss: &KemSharedSecret,
    epoch: u32,
) -> Result<Secret32, CryptoError> {
    Ok(Zeroizing::new(hkdf_sha256_fixed::<32>(
        previous,
        &ss.0,
        &epoch_info(epoch),
    )?))
}

/// `mk' = HKDF(salt 0^32, ikm mk || K_e, info "ParolNet_PQ_msg_key_v1")` (PNP-015-MUST-004):
/// the key the AEAD uses for a message under epoch `e`.
pub fn hybrid_message_key(mk: &[u8; 32], epoch_key: &[u8; 32]) -> Result<Secret32, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(mk);
    ikm[32..].copy_from_slice(epoch_key);
    Ok(Zeroizing::new(hkdf_sha256_fixed::<32>(
        &[0u8; 32],
        &ikm[..],
        PQ_MSG_KEY_INFO,
    )?))
}

// ── Wire header (§3) ──────────────────────────────────────────────────────────

/// The three elements a post-quantum session adds to the ratchet header (PNP-015 §3.1):
/// `[3] pq_epoch`, `[4] pq_ek / null`, `[5] pq_ct / null`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Zeroize)]
pub struct PqHeader {
    /// The epoch the message is under.
    pub epoch: u32,
    /// An encapsulation key for epoch `epoch + 1`, from its holder.
    pub ek: Option<MlKemEncapsulationKey>,
    /// The ciphertext of epoch `epoch`, from its encapsulator.
    pub ct: Option<MlKemCiphertext>,
}

impl PqHeader {
    /// `pq_flags`: bit 0 `pq_ek` present, bit 1 `pq_ct` present (PNP-015 §3.2).
    pub fn flags(&self) -> u8 {
        (if self.ek.is_some() { PQ_FLAG_EK } else { 0 })
            | (if self.ct.is_some() { PQ_FLAG_CT } else { 0 })
    }

    /// Length of [`Self::header_bytes`].
    pub fn header_bytes_len(&self) -> usize {
        4 + 1
            + self.ek.as_ref().map_or(0, |_| ML_KEM_1024_EK_LEN)
            + self.ct.as_ref().map_or(0, |_| ML_KEM_1024_CT_LEN)
    }

    /// `pq_header_bytes = pq_epoch (u32 BE) || pq_flags || [pq_ek] || [pq_ct]` (PNP-015 §3.2,
    /// MUST-002): what follows the 40-byte Double Ratchet header in the associated data.
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_bytes_len());
        self.write_header_bytes(&mut out);
        out
    }

    pub(crate) fn write_header_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(self.flags());
        if let Some(ek) = &self.ek {
            out.extend_from_slice(ek.as_bytes());
        }
        if let Some(ct) = &self.ct {
            out.extend_from_slice(ct.as_bytes());
        }
    }
}

// ── Session state (§5.1) ──────────────────────────────────────────────────────

/// Which side of the session this is (PNP-002 §3.2, §3.3). The responder holds the even
/// epochs (epoch 0's key was its PQ pre-key), the initiator the odd ones (PNP-015 §2, §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The side that sent the `HandshakeInit`.
    Initiator,
    /// The side whose bundle it used.
    Responder,
}

impl Role {
    /// Whether this side is the holder of `epoch` (PNP-015 §2).
    pub fn holds(self, epoch: u32) -> bool {
        match self {
            Role::Responder => epoch.is_multiple_of(2),
            Role::Initiator => !epoch.is_multiple_of(2),
        }
    }

    fn byte(self) -> u8 {
        match self {
            Role::Initiator => 1,
            Role::Responder => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Role::Initiator),
            2 => Some(Role::Responder),
            _ => None,
        }
    }
}

/// When a holder starts an epoch (PNP-015-MUST-008): with the next message once `messages`
/// were sent and received under the current epoch or it is `age_secs` old. The default is
/// the specification's (50 messages, 24 hours); an implementation MAY choose a shorter
/// schedule (PNP-015-MAY-001), never a longer one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSchedule {
    messages: u32,
    age_secs: u64,
}

impl PqSchedule {
    /// The specification's schedule.
    pub const DEFAULT: Self = Self {
        messages: PQ_EPOCH_MESSAGES,
        age_secs: PQ_EPOCH_AGE_SECS,
    };

    /// A shorter schedule (PNP-015-MAY-001); values above the specification's are clamped to
    /// it, and `messages` is at least 1.
    pub fn shorter(messages: u32, age_secs: u64) -> Self {
        Self {
            messages: messages.clamp(1, PQ_EPOCH_MESSAGES),
            age_secs: age_secs.min(PQ_EPOCH_AGE_SECS),
        }
    }

    /// Messages per epoch before this side starts the next one.
    pub fn messages(&self) -> u32 {
        self.messages
    }

    /// Seconds per epoch before this side starts the next one.
    pub fn age_secs(&self) -> u64 {
        self.age_secs
    }
}

impl Default for PqSchedule {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An envelope held until its epoch key exists (PNP-015 §6.3): unauthenticated data from the
/// path, kept as it arrived.
#[derive(Clone, Debug)]
pub struct HeldMessage {
    /// The message's ratchet header.
    pub header: RatchetHeader,
    /// Its ciphertext.
    pub ciphertext: Vec<u8>,
    /// The extra associated data it arrived with.
    pub extra_aad: Vec<u8>,
}

/// A held message that decrypted once its epoch key existed (PNP-015-MUST-019).
#[derive(Debug)]
pub struct Released {
    /// The message's ratchet header.
    pub header: RatchetHeader,
    /// The extra associated data it arrived with.
    pub extra_aad: Vec<u8>,
    /// Its plaintext.
    pub plaintext: Vec<u8>,
}

/// What [`PqRatchetSession::decrypt`] did with a message that was not rejected.
#[derive(Debug)]
pub enum PqReceive {
    /// The message authenticated. `released` holds the messages that were waiting for the
    /// epoch this one completed (in the order held; those that did not authenticate are
    /// dropped), empty when none was.
    Plaintext {
        /// This message's plaintext.
        plaintext: Vec<u8>,
        /// Held messages this one released.
        released: Vec<Released>,
    },
    /// The message is under the next epoch and this side cannot derive its key yet; it is held
    /// (PNP-015 §6.3) and nothing changed. A held message is processed when a later message
    /// completes the epoch.
    Held,
}

/// A post-quantum session: the Double Ratchet of PNP-002 §5 and the epoch protocol of
/// PNP-015 around it.
///
/// Time is the caller's (`now`, Unix seconds): it drives the schedule of §5.2 and the nudge of
/// §6.3 and nothing else; the layer is otherwise pure and compiles to WASM.
#[derive(Zeroize)]
pub struct PqRatchetSession {
    #[zeroize(skip)]
    dr: DoubleRatchetSession,
    #[zeroize(skip)]
    role: Role,
    /// The current epoch `e`.
    epoch: u32,
    /// `K[e]`, `K[e-1]`, `K[e-2]` (PNP-015 §4.3).
    keys: [Option<[u8; 32]>; PQ_EPOCHS_KEPT + 1],
    /// Holder of `e+1`: the decapsulation key while the encapsulation key is out.
    pending_dk: Option<MlKemDecapsulationKey>,
    /// Holder of `e+1`: the encapsulation key to repeat (§5.4).
    pending_ek: Option<MlKemEncapsulationKey>,
    /// Encapsulator of `e`: the ciphertext to repeat until the holder has shown it has it.
    pending_ct: Option<MlKemCiphertext>,
    /// The ciphertext goes in the next message: the first after encapsulating (MUST-014 (a))
    /// and the first after an authenticated message from the peer whose `pq_epoch` is below
    /// ours (MUST-014 (b): the peer shows it still lacks the ciphertext).
    ct_due: bool,
    /// The highest `pq_epoch` of a message from the peer that authenticated.
    peer_epoch: u32,
    /// Messages sent and received under `epoch`.
    count: u32,
    /// When `epoch` began (the caller's clock).
    epoch_started: u64,
    #[zeroize(skip)]
    schedule: PqSchedule,
    /// The layer above asked for an epoch at the next opportunity (PNP-015-MAY-001).
    #[zeroize(skip)]
    start_requested: bool,
    #[zeroize(skip)]
    held: VecDeque<HeldMessage>,
    /// When the oldest held message was held, for the nudge of SHOULD-001.
    #[zeroize(skip)]
    held_since: Option<u64>,
    #[zeroize(skip)]
    closed: bool,
}

impl Drop for PqRatchetSession {
    fn drop(&mut self) {
        self.zeroize();
        self.held.clear();
    }
}

impl ZeroizeOnDrop for PqRatchetSession {}

/// Version byte of [`PqRatchetSession::export_bytes`]: `0x02` since the ratchet's KEM is
/// ML-KEM-1024 (PNP-015 v0.4). `0x01` was the ML-KEM-768 session of PNP-015 v0.1 to v0.3; such
/// an export is refused with [`CryptoError::RetiredKemState`], never parsed: a pending key or
/// ciphertext in it has the old size, and the peer of that session speaks the old KEM.
const EXPORT_VERSION: u8 = 0x02;
/// Version byte of an ML-KEM-768 export (PNP-015 v0.1 to v0.3); refused.
const EXPORT_VERSION_ML_KEM_768: u8 = 0x01;

impl PqRatchetSession {
    /// The initiator's session after PQXDH (PNP-002-MUST-020, PNP-015-MUST-020): the Double
    /// Ratchet with `SK` as the root key and the responder's `ratchet_key`, epoch 0 with
    /// `K_0`, no pending state, an empty hold queue. The initiator holds epoch 1.
    pub fn initialize_initiator(
        shared_secret: &SharedSecret,
        remote_ratchet_key: &[u8; 32],
        now: u64,
    ) -> Result<Self, CryptoError> {
        let dr = DoubleRatchetSession::initialize_initiator(shared_secret.0, remote_ratchet_key)?;
        Self::new(dr, Role::Initiator, shared_secret, now)
    }

    /// The responder's session after PQXDH (see [`Self::initialize_initiator`]). The responder
    /// holds epoch 0 (its PQ pre-key was the key) and every even epoch.
    pub fn initialize_responder(
        shared_secret: &SharedSecret,
        our_ratchet_secret: StaticSecret,
        now: u64,
    ) -> Result<Self, CryptoError> {
        let dr = DoubleRatchetSession::initialize_responder(shared_secret.0, our_ratchet_secret)?;
        Self::new(dr, Role::Responder, shared_secret, now)
    }

    fn new(
        dr: DoubleRatchetSession,
        role: Role,
        shared_secret: &SharedSecret,
        now: u64,
    ) -> Result<Self, CryptoError> {
        let k0 = epoch0_key(shared_secret)?;
        Ok(Self {
            dr,
            role,
            epoch: 0,
            keys: [Some(*k0), None, None],
            pending_dk: None,
            pending_ek: None,
            pending_ct: None,
            ct_due: false,
            peer_epoch: 0,
            count: 0,
            epoch_started: now,
            schedule: PqSchedule::DEFAULT,
            start_requested: false,
            held: VecDeque::new(),
            held_since: None,
            closed: false,
        })
    }

    /// Use a shorter epoch schedule (PNP-015-MAY-001).
    pub fn with_schedule(mut self, schedule: PqSchedule) -> Self {
        self.schedule = schedule;
        self
    }

    /// Start an epoch with the next message this side sends, if it may (PNP-015-MAY-001; the
    /// rules of MUST-007 still apply). A no-op for the side that does not hold the next epoch.
    pub fn request_epoch(&mut self) {
        self.start_requested = true;
    }

    /// Which side this is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The current epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The highest epoch of a message from the peer that authenticated.
    pub fn peer_epoch(&self) -> u32 {
        self.peer_epoch
    }

    /// Whether an epoch this side holds is in flight (its encapsulation key is out).
    pub fn has_pending_decapsulation_key(&self) -> bool {
        self.pending_dk.is_some()
    }

    /// Whether this side has a ciphertext the peer has not yet shown it has.
    pub fn has_pending_ciphertext(&self) -> bool {
        self.pending_ct.is_some()
    }

    /// Whether the next message this side sends will carry the pending ciphertext (MUST-014
    /// (a) and (b)). An encapsulator with a repeat due and nothing queued SHOULD send an empty
    /// CONTROL message at once to carry it (PNP-015-SHOULD-001).
    pub fn repeat_due(&self) -> bool {
        self.pending_ct.is_some() && self.ct_due
    }

    /// The PNP-015 elements the next [`Self::encrypt`] at `now` would put in its header:
    /// `(pq_ek, pq_ct)` (rules 8 and 13: a key to start or repeat, the ciphertext when due).
    /// Changes nothing.
    pub fn elements_due(&self, now: u64) -> (bool, bool) {
        if self.closed {
            return (false, false);
        }
        let chain_start = self.dr.next_message_number() == 0;
        let ek = match &self.pending_ek {
            Some(_) => chain_start,
            None => self.may_start_epoch() && self.epoch_due(now),
        };
        let ct = self.pending_ct.is_some() && self.ct_due;
        (ek, ct)
    }

    /// The ratchet header the next [`Self::encrypt`] at `now` would produce, with the elements
    /// [`Self::elements_due`] names (`with_elements`) or without them, or `None` when the
    /// session cannot send. A key or ciphertext is stood in for by zero bytes of its fixed
    /// length: the header is for measuring, as the carrier rule of PNP-015 §5.7 does.
    pub fn preview_header(&self, now: u64, with_elements: bool) -> Option<RatchetHeader> {
        if self.closed {
            return None;
        }
        let (ek, ct) = self.elements_due(now);
        let pq = PqHeader {
            epoch: self.epoch,
            ek: (with_elements && ek).then_some(MlKemEncapsulationKey([0u8; ML_KEM_1024_EK_LEN])),
            ct: (with_elements && ct).then_some(MlKemCiphertext([0u8; ML_KEM_1024_CT_LEN])),
        };
        self.dr.next_send_header(Some(pq))
    }

    /// The Double Ratchet under the epoch state (read-only: its counters and whether it can
    /// send).
    pub fn double_ratchet(&self) -> &DoubleRatchetSession {
        &self.dr
    }

    /// Messages held while they wait for an epoch key.
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Whether this session can encrypt now (see [`DoubleRatchetSession::can_send`]).
    pub fn can_send(&self) -> bool {
        !self.closed && self.dr.can_send()
    }

    /// Our current ratchet public key.
    pub fn our_ratchet_public_key(&self) -> Option<[u8; 32]> {
        self.dr.our_ratchet_public_key()
    }

    /// Whether the session was closed ([`Self::close`], or PNP-015-MUST-011).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// A holder with a pending decapsulation key that has held a message for
    /// `PQ_HOLD_NUDGE` = 5 s SHOULD send an empty CONTROL message so that the peer starts a new
    /// sending chain and repeats its ciphertext (PNP-015-SHOULD-001). True when that is due.
    pub fn nudge_due(&self, now: u64) -> bool {
        self.pending_dk.is_some()
            && self
                .held_since
                .is_some_and(|since| now.saturating_sub(since) >= PQ_HOLD_NUDGE_SECS)
    }

    /// Erase every secret of the session and refuse everything after (PNP-015-MUST-006,
    /// PNP-002-MUST-028). Held messages are discarded (MUST-019).
    pub fn close(&mut self) {
        // The epoch keys, the pending KEM keys and ciphertext (derive-Zeroize fields)...
        self.zeroize();
        // ...and the Double Ratchet under them: root key, chain keys, DH secret, skipped
        // message keys (`#[zeroize(skip)]`, erased in place; security review L-2).
        self.dr.wipe();
        self.held.clear();
        self.held_since = None;
        self.closed = true;
    }

    fn ensure_open(&self) -> Result<(), CryptoError> {
        if self.closed {
            Err(CryptoError::SessionClosed)
        } else {
            Ok(())
        }
    }

    fn current_key(&self) -> Result<[u8; 32], CryptoError> {
        self.keys[0].ok_or(CryptoError::RatchetError {
            reason: "no epoch key".into(),
        })
    }

    /// Whether this side may start epoch `e+1` now (PNP-015-MUST-007, MUST-016): it holds
    /// `e+1`, has no epoch in flight in either role, and `e < MAX_PQ_EPOCH`.
    fn may_start_epoch(&self) -> bool {
        self.epoch < MAX_PQ_EPOCH
            && self.role.holds(self.epoch.wrapping_add(1))
            && self.pending_dk.is_none()
            && self.pending_ct.is_none()
    }

    /// Whether the schedule says to start now (PNP-015-MUST-008), or the layer above asked.
    fn epoch_due(&self, now: u64) -> bool {
        self.start_requested
            || self.count >= self.schedule.messages
            || now.saturating_sub(self.epoch_started) >= self.schedule.age_secs
    }

    /// Move to epoch `e+1` with its key: the oldest kept key is erased (PNP-015-MUST-005), the
    /// pending holder state goes, the counter and the clock restart.
    fn advance_epoch(&mut self, key: Secret32, now: u64) -> Result<(), CryptoError> {
        let next = self
            .epoch
            .checked_add(1)
            .filter(|e| *e <= MAX_PQ_EPOCH)
            .ok_or(CryptoError::PqEpochOutOfRange {
                epoch: self.epoch,
                current: self.epoch,
            })?;
        self.keys[2].zeroize();
        self.keys[2] = self.keys[1].take();
        self.keys[1] = self.keys[0].take();
        self.keys[0] = Some(*key);
        self.epoch = next;
        self.pending_dk = None;
        self.pending_ek = None;
        self.count = 0;
        self.epoch_started = now;
        self.start_requested = false;
        Ok(())
    }

    // ── Sending (§5.2, §5.4) ───────────────────────────────────────────────────

    /// Encrypt one message. The header carries the current epoch, the pending encapsulation
    /// key or ciphertext when it is due (PNP-015-MUST-014), and a fresh encapsulation key when
    /// this side starts an epoch (MUST-007, MUST-008); the AEAD key is the hybrid one
    /// (MUST-004). Nothing changes on `Err`.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        now: u64,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        self.ensure_open()?;
        let chain_start = self.dr.next_message_number() == 0;

        // The encapsulation key: a repeat at the start of a chain while one is pending, or a
        // fresh one to start an epoch.
        let mut started: Option<(MlKemDecapsulationKey, MlKemEncapsulationKey)> = None;
        let ek = match &self.pending_ek {
            Some(ek) if chain_start => Some(ek.clone()),
            Some(_) => None,
            None if self.may_start_epoch() && self.epoch_due(now) => {
                let dk = MlKemDecapsulationKey::generate();
                let ek = dk.encapsulation_key();
                started = Some((dk, ek.clone()));
                Some(ek)
            }
            None => None,
        };
        // The ciphertext: the first message after encapsulating, and the first after a message
        // from the peer showed it still lacks it (MUST-014 (a) and (b)); `ct_due` is both.
        let ct = match &self.pending_ct {
            Some(ct) if self.ct_due => Some(ct.clone()),
            _ => None,
        };
        let pq = PqHeader {
            epoch: self.epoch,
            ek,
            ct,
        };
        let ct_sent = pq.ct.is_some();
        let k_e = Zeroizing::new(self.current_key()?);
        let out = self
            .dr
            .encrypt_inner(plaintext, extra_aad, Some(pq), &|mk| {
                hybrid_message_key(mk, &k_e)
            })?;

        // Commit.
        if let Some((dk, ek)) = started {
            self.pending_dk = Some(dk);
            self.pending_ek = Some(ek);
        }
        if ct_sent {
            self.ct_due = false;
        }
        self.count = self.count.saturating_add(1);
        Ok(out)
    }

    /// Encrypt with a header of the caller's choosing, for tests that need a message an honest
    /// sender never produces (an invalid encapsulation key, an epoch out of range). The AEAD
    /// key is the hybrid one under the current epoch key whatever the header says.
    #[cfg(feature = "test-hooks")]
    pub fn encrypt_with_pq_header(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        pq: PqHeader,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        self.ensure_open()?;
        let k_e = Zeroizing::new(self.current_key()?);
        self.dr
            .encrypt_inner(plaintext, extra_aad, Some(pq), &|mk| {
                hybrid_message_key(mk, &k_e)
            })
    }

    // ── Receiving (§5.3, §5.4, §6) ─────────────────────────────────────────────

    /// Decrypt one message. The message is classified by its epoch first (PNP-015-MUST-016,
    /// MUST-017): rejected (no change of state), held (no change of state), or decrypted under
    /// the kept key of its epoch, or, for the holder of the next epoch, under the key its
    /// ciphertext gives (MUST-013). Everything this ratchet changes is committed with the
    /// Double Ratchet state of a message that authenticated and nothing for one that did not
    /// (MUST-018); an encapsulation key in an authenticated message is answered (MUST-010 to
    /// MUST-012), and one that fails the FIPS 203 check closes the session (MUST-011).
    ///
    /// **The repeat rule.** A pending ciphertext is repeated in the first message after an
    /// authenticated message from the peer whose `pq_epoch` is below ours (MUST-014 (b)):
    /// in the Double Ratchet a new sending chain starts only when the peer's ratchet key
    /// changed, and a holder that lacks the ciphertext never changes it, so "the start of the
    /// next sending chain" (v0.1) could never come after a lost first message of an epoch;
    /// the holder's nudge under its epoch (SHOULD-001) is what triggers the repeat, and
    /// [`Self::repeat_due`] tells the layer above to send it at once.
    pub fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        now: u64,
    ) -> Result<PqReceive, CryptoError> {
        self.ensure_open()?;
        let pq = header.pq.as_ref().ok_or(CryptoError::RatchetError {
            reason: "classical ratchet header in a post-quantum session".into(),
        })?;
        let e = self.epoch;
        let p = pq.epoch;
        let out_of_range = CryptoError::PqEpochOutOfRange {
            epoch: p,
            current: e,
        };
        if p > MAX_PQ_EPOCH {
            return Err(out_of_range);
        }
        let next = e.checked_add(1).ok_or(CryptoError::PqEpochOutOfRange {
            epoch: p,
            current: e,
        })?;
        if p > next || p.saturating_add(PQ_EPOCHS_KEPT as u32) < e {
            return Err(out_of_range);
        }

        if p == next {
            return match (&self.pending_dk, &pq.ct) {
                (Some(dk), Some(ct)) if self.role.holds(p) => {
                    // MUST-013: decapsulate, derive the candidate key, try.
                    let ss = dk.decapsulate(ct);
                    let candidate = next_epoch_key(&self.current_key()?, &ss, p)?;
                    drop(ss);
                    let plaintext =
                        self.dr
                            .decrypt_inner(header, ciphertext, extra_aad, &|mk| {
                                hybrid_message_key(mk, &candidate)
                            })?;
                    // Authenticated: commit the epoch with the message.
                    self.advance_epoch(candidate, now)?;
                    self.after_authenticated(pq, now)?;
                    let released = self.release_held(now);
                    Ok(PqReceive::Plaintext {
                        plaintext,
                        released,
                    })
                }
                _ => {
                    self.hold(header, ciphertext, extra_aad, now);
                    Ok(PqReceive::Held)
                }
            };
        }

        // e - 2 <= p <= e: under the kept key of epoch p.
        let k_p = Zeroizing::new(
            self.keys[(e - p) as usize].ok_or(CryptoError::RatchetError {
                reason: "epoch key erased".into(),
            })?,
        );
        let plaintext = self
            .dr
            .decrypt_inner(header, ciphertext, extra_aad, &|mk| {
                hybrid_message_key(mk, &k_p)
            })?;
        self.after_authenticated(pq, now)?;
        // Answering a key moved this side to e+1, which commits the epoch anything held was
        // waiting for: it is processed now (MUST-019). From an honest peer nothing is held
        // here, since the holder reaches e+1 only after us; a held forgery is tried and dropped.
        let released = if self.epoch != e {
            self.release_held(now)
        } else {
            Vec::new()
        };
        Ok(PqReceive::Plaintext {
            plaintext,
            released,
        })
    }

    /// The epoch state a message that authenticated changes (PNP-015-MUST-015, MUST-014,
    /// MUST-010 to MUST-012). The Double Ratchet has already committed the message.
    fn after_authenticated(&mut self, pq: &PqHeader, now: u64) -> Result<(), CryptoError> {
        let p = pq.epoch;
        self.peer_epoch = self.peer_epoch.max(p);
        if self.pending_ct.is_some() {
            if p >= self.epoch {
                // The holder has shown it reached the epoch we moved to: stop repeating.
                self.pending_ct.zeroize();
                self.pending_ct = None;
                self.ct_due = false;
            } else {
                // The holder sent something without the epoch: it lacks the ciphertext.
                // Repeat it with the next message (see `decrypt` on the extended rule).
                self.ct_due = true;
            }
        }
        if p == self.epoch {
            self.count = self.count.saturating_add(1);
        }
        // An encapsulation key is acted on only if it is for the epoch after ours, we are its
        // encapsulator (the peer holds e+1), and we have no ciphertext out (MUST-010); any
        // other is ignored.
        if let Some(ek) = &pq.ek
            && p == self.epoch
            && !self.role.holds(self.epoch.wrapping_add(1))
            && self.pending_ct.is_none()
            && self.epoch < MAX_PQ_EPOCH
        {
            // MUST-011: the FIPS 203 §7.2 check; failure is unrecoverable, the key came in an
            // authenticated message and an honest peer never sends one.
            if ek.check().is_err() {
                self.close();
                return Err(CryptoError::InvalidEncapsulationKey);
            }
            // MUST-012: encapsulate, derive K_{e+1}, move to e+1, keep the ciphertext.
            let (ct, ss) = ek.encapsulate()?;
            let key = next_epoch_key(&self.current_key()?, &ss, self.epoch.wrapping_add(1))?;
            drop(ss);
            self.advance_epoch(key, now)?;
            self.pending_ct = Some(ct);
            self.ct_due = true;
        }
        Ok(())
    }

    /// Hold a message under the next epoch (PNP-015-MUST-019): at most `PQ_MAX_HELD`, the
    /// oldest evicted.
    fn hold(&mut self, header: &RatchetHeader, ciphertext: &[u8], extra_aad: &[u8], now: u64) {
        while self.held.len() >= PQ_MAX_HELD {
            self.held.pop_front();
        }
        self.held.push_back(HeldMessage {
            header: header.clone(),
            ciphertext: ciphertext.to_vec(),
            extra_aad: extra_aad.to_vec(),
        });
        if self.held_since.is_none() {
            self.held_since = Some(now);
        }
    }

    /// Process every held message, in the order held, each as a newly arrived one
    /// (PNP-015-MUST-019). Those that authenticate are returned; the others are dropped.
    fn release_held(&mut self, now: u64) -> Vec<Released> {
        let held = std::mem::take(&mut self.held);
        self.held_since = None;
        let mut released = Vec::new();
        for m in held {
            match self.decrypt(&m.header, &m.ciphertext, &m.extra_aad, now) {
                Ok(PqReceive::Plaintext {
                    plaintext,
                    released: more,
                }) => {
                    released.push(Released {
                        header: m.header,
                        extra_aad: m.extra_aad,
                        plaintext,
                    });
                    released.extend(more);
                }
                // Held again (it is for an epoch still ahead), or rejected: dropped either
                // way, as a message whose key is gone is.
                Ok(PqReceive::Held) | Err(_) => {}
            }
        }
        released
    }

    // ── Persistence (§7.5) ─────────────────────────────────────────────────────

    /// Export the session for persistence (PNP-015-MUST-024: with the Double Ratchet state, in
    /// the same encrypted store and transaction). Held messages are not exported.
    ///
    /// Format (big-endian): `version(1) || role(1) || epoch(4) || peer_epoch(4) || count(4)
    /// || epoch_started(8) || schedule.messages(4) || schedule.age_secs(8) || ct_due(1)
    /// || 3 × (flag(1) [|| key(32)]) || dk_flag(1) [|| seed(64)] || ek_flag(1) [|| ek(1568)]
    /// || ct_flag(1) [|| ct(1568)] || dr_len(4) || dr_bytes`.
    pub fn export_bytes(&self) -> Zeroizing<Vec<u8>> {
        let dr = self.dr.export_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(
            64 + 3 * 33 + 65 + (1 + ML_KEM_1024_EK_LEN) + (1 + ML_KEM_1024_CT_LEN) + dr.len(),
        ));
        out.push(EXPORT_VERSION);
        out.push(self.role.byte());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.peer_epoch.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.epoch_started.to_be_bytes());
        out.extend_from_slice(&self.schedule.messages.to_be_bytes());
        out.extend_from_slice(&self.schedule.age_secs.to_be_bytes());
        out.push(u8::from(self.ct_due));
        for key in &self.keys {
            match key {
                Some(k) => {
                    out.push(1);
                    out.extend_from_slice(k);
                }
                None => out.push(0),
            }
        }
        match &self.pending_dk {
            Some(dk) => {
                out.push(1);
                out.extend_from_slice(dk.seed());
            }
            None => out.push(0),
        }
        match &self.pending_ek {
            Some(ek) => {
                out.push(1);
                out.extend_from_slice(ek.as_bytes());
            }
            None => out.push(0),
        }
        match &self.pending_ct {
            Some(ct) => {
                out.push(1);
                out.extend_from_slice(ct.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(dr.len() as u32).to_be_bytes());
        out.extend_from_slice(&dr);
        out
    }

    /// Restore a session from [`Self::export_bytes`]. An inconsistent state is refused
    /// (PNP-015-MUST-024): an epoch above `MAX_PQ_EPOCH`, a pending decapsulation key without
    /// its encapsulation key or the reverse, or both a pending decapsulation key and a pending
    /// ciphertext.
    pub fn import_bytes(data: &[u8]) -> Result<Self, CryptoError> {
        let err = || CryptoError::RatchetError {
            reason: "invalid post-quantum session export data".into(),
        };
        let mut pos = 0usize;
        let mut take = |n: usize| -> Result<&[u8], CryptoError> {
            let end = pos.checked_add(n).ok_or_else(err)?;
            let s = data.get(pos..end).ok_or_else(err)?;
            pos = end;
            Ok(s)
        };
        match take(1)?[0] {
            EXPORT_VERSION => {}
            EXPORT_VERSION_ML_KEM_768 => {
                return Err(CryptoError::RetiredKemState {
                    what: "post-quantum session (ML-KEM-768, PNP-015 v0.3 or earlier)",
                });
            }
            _ => return Err(err()),
        }
        let role = Role::from_byte(take(1)?[0]).ok_or_else(err)?;
        let u32_at = |s: &[u8]| u32::from_be_bytes(s.try_into().expect("4 bytes"));
        let u64_at = |s: &[u8]| u64::from_be_bytes(s.try_into().expect("8 bytes"));
        let epoch = u32_at(take(4)?);
        if epoch > MAX_PQ_EPOCH {
            return Err(CryptoError::PqEpochOutOfRange {
                epoch,
                current: epoch,
            });
        }
        let peer_epoch = u32_at(take(4)?);
        if peer_epoch > MAX_PQ_EPOCH {
            return Err(CryptoError::PqEpochOutOfRange {
                epoch: peer_epoch,
                current: epoch,
            });
        }
        let count = u32_at(take(4)?);
        let epoch_started = u64_at(take(8)?);
        let messages = u32_at(take(4)?);
        let age_secs = u64_at(take(8)?);
        let schedule = PqSchedule::shorter(messages, age_secs);
        let ct_due = match take(1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(err()),
        };
        let mut keys: [Option<[u8; 32]>; PQ_EPOCHS_KEPT + 1] = [None, None, None];
        for slot in keys.iter_mut() {
            *slot = match take(1)?[0] {
                0 => None,
                1 => Some(take(32)?.try_into().expect("32 bytes")),
                _ => return Err(err()),
            };
        }
        if keys[0].is_none() {
            return Err(err());
        }
        let pending_dk = match take(1)?[0] {
            0 => None,
            1 => {
                let seed: [u8; ML_KEM_1024_SEED_LEN] = take(64)?.try_into().expect("64 bytes");
                Some(MlKemDecapsulationKey::from_seed(&seed))
            }
            _ => return Err(err()),
        };
        let pending_ek = match take(1)?[0] {
            0 => None,
            1 => Some(MlKemEncapsulationKey::from_slice(take(
                ML_KEM_1024_EK_LEN,
            )?)?),
            _ => return Err(err()),
        };
        let pending_ct = match take(1)?[0] {
            0 => None,
            1 => Some(MlKemCiphertext::from_slice(take(ML_KEM_1024_CT_LEN)?)?),
            _ => return Err(err()),
        };
        if pending_dk.is_some() != pending_ek.is_some() {
            return Err(CryptoError::RatchetError {
                reason: "pending decapsulation key without its encapsulation key, or the reverse"
                    .into(),
            });
        }
        if pending_dk.is_some() && pending_ct.is_some() {
            return Err(CryptoError::RatchetError {
                reason: "both a pending decapsulation key and a pending ciphertext".into(),
            });
        }
        if pending_dk.is_some() && !role.holds(epoch.wrapping_add(1)) {
            return Err(CryptoError::RatchetError {
                reason: "pending decapsulation key for an epoch this side does not hold".into(),
            });
        }
        let dr_len = u32_at(take(4)?) as usize;
        let dr_bytes = take(dr_len)?;
        if pos != data.len() {
            return Err(err());
        }
        let dr = DoubleRatchetSession::import_bytes(dr_bytes)?;
        Ok(Self {
            dr,
            role,
            epoch,
            keys,
            pending_dk,
            pending_ek,
            pending_ct,
            ct_due,
            peer_epoch,
            count,
            epoch_started,
            schedule,
            start_requested: false,
            held: VecDeque::new(),
            held_since: None,
            closed: false,
        })
    }
}

#[cfg(test)]
mod tests {

    /// `close` erases the Double Ratchet under the epoch state too (PNP-015-MUST-006,
    /// PNP-002-MUST-028): root key, chain keys, DH secret, skipped keys.
    #[test]
    fn close_wipes_the_double_ratchet_as_well() {
        let bob_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_pub: [u8; 32] = *PublicKey::from(&bob_sk).as_bytes();
        let sk = SharedSecret([0x42u8; 32]);
        let mut a = PqRatchetSession::initialize_initiator(&sk, &bob_pub, 1_000).unwrap();
        let mut b = PqRatchetSession::initialize_responder(&sk, bob_sk, 1_000).unwrap();
        let (h, c) = a.encrypt(b"x", &[], 1_000).unwrap();
        assert!(matches!(
            b.decrypt(&h, &c, &[], 1_000).unwrap(),
            PqReceive::Plaintext { .. }
        ));
        assert!(!a.dr.is_wiped() && !b.dr.is_wiped());
        a.close();
        b.close();
        assert!(a.dr.is_wiped(), "the initiator's Double Ratchet is erased");
        assert!(b.dr.is_wiped(), "the responder's Double Ratchet is erased");
        assert!(a.is_closed() && b.is_closed());
        assert!(a.encrypt(b"y", &[], 1_001).is_err());
    }
    use super::*;
    use x25519_dalek::PublicKey;

    fn pair() -> (PqRatchetSession, PqRatchetSession) {
        let sk = SharedSecret([0x42u8; 32]);
        let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_pub = *PublicKey::from(&bob_ratchet).as_bytes();
        let alice = PqRatchetSession::initialize_initiator(&sk, &bob_pub, 1_000).unwrap();
        let bob = PqRatchetSession::initialize_responder(&sk, bob_ratchet, 1_000).unwrap();
        (alice, bob)
    }

    fn send(
        from: &mut PqRatchetSession,
        to: &mut PqRatchetSession,
        msg: &[u8],
        now: u64,
    ) -> RatchetHeader {
        let (h, ct) = from.encrypt(msg, b"aad", now).unwrap();
        match to.decrypt(&h, &ct, b"aad", now).unwrap() {
            PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, msg),
            PqReceive::Held => panic!("held"),
        }
        h
    }

    #[test]
    fn one_round_trip_per_epoch_in_the_order_of_section_5_5() {
        let (mut a, mut b) = pair();
        // Epoch 0: the initiator sends first.
        let h = send(&mut a, &mut b, b"hi", 1_000);
        assert_eq!(h.pq.as_ref().unwrap().epoch, 0);
        assert!(h.pq.as_ref().unwrap().ek.is_none());
        send(&mut b, &mut a, b"hello", 1_000);

        // A (initiator) holds epoch 1 and asks for it.
        a.request_epoch();
        let h = send(&mut a, &mut b, b"with ek", 1_001);
        assert!(h.pq.as_ref().unwrap().ek.is_some());
        assert_eq!(h.pq.as_ref().unwrap().epoch, 0);
        assert!(a.has_pending_decapsulation_key());
        // B encapsulated and moved to 1; its next message carries the ciphertext.
        assert_eq!(b.epoch(), 1);
        assert!(b.has_pending_ciphertext());
        let h = send(&mut b, &mut a, b"with ct", 1_002);
        let pq = h.pq.as_ref().unwrap();
        assert_eq!(pq.epoch, 1);
        assert!(pq.ct.is_some());
        // A decapsulated and moved to 1.
        assert_eq!(a.epoch(), 1);
        assert!(!a.has_pending_decapsulation_key());
        // A's next message shows B that A reached 1; B clears the ciphertext.
        let h = send(&mut a, &mut b, b"at 1", 1_003);
        assert_eq!(h.pq.as_ref().unwrap().epoch, 1);
        assert!(h.pq.as_ref().unwrap().ct.is_none());
        assert!(!b.has_pending_ciphertext());
        assert_eq!(b.peer_epoch(), 1);

        // Epoch 2 is B's (even). A cannot start it.
        a.request_epoch();
        let h = send(&mut a, &mut b, b"no ek from A", 1_004);
        assert!(h.pq.as_ref().unwrap().ek.is_none());
        b.request_epoch();
        let h = send(&mut b, &mut a, b"ek2", 1_005);
        assert!(h.pq.as_ref().unwrap().ek.is_some());
        assert_eq!(a.epoch(), 2);
        send(&mut a, &mut b, b"ct2", 1_006);
        assert_eq!(b.epoch(), 2);
    }

    #[test]
    fn the_schedule_starts_an_epoch_after_the_message_count() {
        let (a, b) = pair();
        let mut a = a.with_schedule(PqSchedule::shorter(3, 86_400));
        let mut b = b.with_schedule(PqSchedule::shorter(3, 86_400));
        send(&mut a, &mut b, b"1", 1_000); // a.count = 1
        send(&mut b, &mut a, b"2", 1_000); // a.count = 2
        let h = send(&mut a, &mut b, b"3", 1_000); // count 2 < 3: no key yet; after: 3
        assert!(h.pq.as_ref().unwrap().ek.is_none());
        let h = send(&mut a, &mut b, b"4", 1_000);
        assert!(h.pq.as_ref().unwrap().ek.is_some(), "count reached 3");
    }

    #[test]
    fn the_schedule_starts_an_epoch_after_the_age() {
        let (mut a, mut b) = pair();
        let h = send(&mut a, &mut b, b"1", 1_000);
        assert!(h.pq.as_ref().unwrap().ek.is_none());
        let h = send(&mut a, &mut b, b"2", 1_000 + PQ_EPOCH_AGE_SECS);
        assert!(h.pq.as_ref().unwrap().ek.is_some());
    }

    #[test]
    fn export_import_round_trip_mid_epoch() {
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"x", 1_000);
        a.request_epoch();
        send(&mut a, &mut b, b"ek", 1_001);
        // A has a pending dk; B a pending ct.
        let mut a2 = PqRatchetSession::import_bytes(&a.export_bytes()).unwrap();
        let mut b2 = PqRatchetSession::import_bytes(&b.export_bytes()).unwrap();
        assert!(a2.has_pending_decapsulation_key());
        assert!(b2.has_pending_ciphertext());
        send(&mut b2, &mut a2, b"ct", 1_002);
        assert_eq!(a2.epoch(), 1);
        send(&mut a2, &mut b2, b"ok", 1_003);
        assert!(!b2.has_pending_ciphertext());
    }

    #[test]
    fn import_refuses_inconsistent_state() {
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"x", 1_000);
        a.request_epoch();
        send(&mut a, &mut b, b"ek", 1_001);
        let bytes = a.export_bytes();
        // Layout: 1 version, 1 role, 4 epoch, 4 peer, 4 count, 8 started, 4 msgs, 8 age, 1 ct_due,
        // then 3 key slots (1 + 32 each, all present here? keys[1], keys[2] are None at epoch 0).
        let mut pos = 1 + 1 + 4 + 4 + 4 + 8 + 4 + 8 + 1;
        assert_eq!(bytes[pos], 1);
        pos += 33; // K[0]
        assert_eq!(bytes[pos], 0);
        pos += 1;
        assert_eq!(bytes[pos], 0);
        pos += 1;
        assert_eq!(bytes[pos], 1, "pending dk");
        // Drop the ek flag: dk without ek.
        let ek_flag = pos + 65;
        assert_eq!(bytes[ek_flag], 1);
        let mut bad = bytes.clone();
        bad[ek_flag] = 0;
        bad.drain(ek_flag + 1..ek_flag + 1 + ML_KEM_1024_EK_LEN);
        assert!(PqRatchetSession::import_bytes(&bad).is_err());
        // dk and ct both set.
        let ct_flag = ek_flag + 1 + ML_KEM_1024_EK_LEN;
        assert_eq!(bytes[ct_flag], 0);
        let mut bad = bytes.clone();
        bad[ct_flag] = 1;
        bad.splice(ct_flag + 1..ct_flag + 1, [0u8; ML_KEM_1024_CT_LEN]);
        assert!(PqRatchetSession::import_bytes(&bad).is_err());
        // Epoch above the limit.
        let mut bad = bytes.clone();
        bad[2..6].copy_from_slice(&(MAX_PQ_EPOCH + 1).to_be_bytes());
        assert!(matches!(
            PqRatchetSession::import_bytes(&bad),
            Err(CryptoError::PqEpochOutOfRange { .. })
        ));
        PqRatchetSession::import_bytes(&bytes).unwrap();
    }

    /// An export of the ML-KEM-768 ratchet (version byte 0x01, PNP-015 v0.3 and earlier) is
    /// refused by name, not parsed: its pending key would be 1184 bytes and its peer speaks the
    /// retired KEM. A pending 1184-byte key under the current version byte is malformed.
    #[test]
    fn import_refuses_an_ml_kem_768_export() {
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"x", 1_000);
        let mut old = a.export_bytes();
        assert_eq!(old[0], EXPORT_VERSION);
        old[0] = EXPORT_VERSION_ML_KEM_768;
        assert!(matches!(
            PqRatchetSession::import_bytes(&old),
            Err(CryptoError::RetiredKemState { .. })
        ));

        a.request_epoch();
        send(&mut a, &mut b, b"ek", 1_001);
        let bytes = a.export_bytes();
        let ek_flag = 1 + 1 + 4 + 4 + 4 + 8 + 4 + 8 + 1 + 33 + 1 + 1 + 65;
        assert_eq!(bytes[ek_flag], 1);
        let mut short = bytes.clone();
        short.drain(ek_flag + 1 + 1184..ek_flag + 1 + ML_KEM_1024_EK_LEN);
        assert!(PqRatchetSession::import_bytes(&short).is_err());
    }

    /// The preview is the header the next encrypt makes, element for element (PNP-015 §5.7
    /// measures with it), and asking for it changes nothing.
    #[test]
    fn the_preview_is_the_next_header() {
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"x", 1_000);
        assert_eq!(a.elements_due(1_000), (false, false));
        a.request_epoch();
        assert_eq!(a.elements_due(1_000), (true, false));
        let before = a.export_bytes();
        let with = a.preview_header(1_000, true).unwrap();
        let without = a.preview_header(1_000, false).unwrap();
        assert_eq!(a.export_bytes(), before, "a preview changes nothing");
        assert!(without.pq.as_ref().unwrap().ek.is_none());
        let (h, c) = a.encrypt(b"ek", b"aad", 1_000).unwrap();
        assert_eq!(h.ratchet_key, with.ratchet_key);
        assert_eq!(h.message_number, with.message_number);
        assert_eq!(h.previous_chain_length, with.previous_chain_length);
        let (hp, wp) = (h.pq.as_ref().unwrap(), with.pq.as_ref().unwrap());
        assert_eq!(hp.epoch, wp.epoch);
        assert_eq!(hp.ek.is_some(), wp.ek.is_some());
        assert_eq!(hp.ct.is_some(), wp.ct.is_some());
        // The encapsulator's ciphertext is due once the key has arrived.
        b.decrypt(&h, &c, b"aad", 1_000).unwrap();
        assert_eq!(b.elements_due(1_000), (false, true));
        assert!(
            b.preview_header(1_000, true)
                .unwrap()
                .pq
                .unwrap()
                .ct
                .is_some()
        );
    }

    #[test]
    fn closing_erases_and_refuses() {
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"x", 1_000);
        a.close();
        assert!(a.is_closed());
        assert!(matches!(
            a.encrypt(b"y", b"", 1_000),
            Err(CryptoError::SessionClosed)
        ));
        assert_eq!(a.keys, [None, None, None]);
    }
}
