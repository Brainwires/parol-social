//! Session management — wraps the ratchet sessions.
//!
//! A session is between two devices and is keyed by the remote device: `(PeerId, device_id)`
//! (RCP-014 §9.1, RCP-014-MUST-066). A contact of the single-device kind (a client that does
//! not implement RCP-014, §9.7) is "an account with a single unnamed device": its one session
//! is keyed by the PeerId with no device id ([`SessionKey::legacy`]), which is also how every
//! session made before RCP-014 is keyed. The PeerId-only methods of [`SessionManager`] are
//! that legacy path and nothing else; sessions with devices of a RCP-014 account go through the
//! `_keyed` methods.
//!
//! A session is of one of two kinds, decided when it is established and fixed for its
//! lifetime (RCP-002-MUST-060): a **classical** one is the Double Ratchet of RCP-002 §5 as it
//! stands; a **post-quantum** one, established by PQXDH (RCP-002 §11), also runs the ratchet
//! of RCP-015. [`Ratchet`] is a session of either kind; the kind is the mark of
//! RCP-002-MUST-060 and travels with the session's exported state.

use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::pq_ratchet::{PqReceive, PqSchedule, Released};
use rtci_chat_crypto::{CryptoError, PqRatchetSession, RatchetHeader, RatchetSession, SessionKind};
use rtci_chat_protocol::address::PeerId;
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// A device id (RCP-014 §3.1): `SHA-256("RCP-014-device-id-v1" || DK)`.
pub type DeviceId = [u8; 32];

/// What a session is keyed by (RCP-014-MUST-066): the remote account and the remote device,
/// or the account alone for the one unnamed device of a peer that does not implement RCP-014
/// (§9.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub peer_id: PeerId,
    /// `None`: the single unnamed device of a legacy peer (RCP-014 §9.7).
    pub device_id: Option<DeviceId>,
}

impl SessionKey {
    /// The session with device `device_id` of account `peer_id`.
    pub fn device(peer_id: PeerId, device_id: DeviceId) -> Self {
        Self {
            peer_id,
            device_id: Some(device_id),
        }
    }

    /// The one session with a peer of the single-device kind (RCP-014 §9.7).
    pub fn legacy(peer_id: PeerId) -> Self {
        Self {
            peer_id,
            device_id: None,
        }
    }

    /// Whether this is the §9.7 legacy session of an account.
    pub fn is_legacy(&self) -> bool {
        self.device_id.is_none()
    }
}

impl PartialOrd for SessionKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SessionKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.peer_id.0, self.device_id).cmp(&(other.peer_id.0, other.device_id))
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Short forms only: no full identifiers in logs.
        write!(f, "SessionKey({}", hex::encode(&self.peer_id.0[..4]))?;
        match &self.device_id {
            Some(d) => write!(f, "/{})", hex::encode(&d[..4])),
            None => f.write_str("/-)"),
        }
    }
}

// ── A session of either kind ─────────────────────────────────────────────────

/// What decrypting one message gave (see [`EnvelopeSession::decrypt_at`]).
#[derive(Debug)]
pub enum RatchetReceipt {
    /// The message authenticated. `released` holds the messages of a post-quantum session
    /// that waited for the epoch this one completed (RCP-015-MUST-019), in the order held;
    /// always empty for a classical session.
    Plaintext {
        plaintext: Vec<u8>,
        released: Vec<Released>,
    },
    /// The message is under the next post-quantum epoch and its key does not exist yet: it
    /// is held in the session (RCP-015 §6.3) and nothing changed. Never for a classical
    /// session.
    Held,
}

/// What the envelope layer needs of a session: encrypt and decrypt with the caller's clock
/// (Unix seconds), which only a post-quantum session uses (RCP-015 §5.2, §6.3).
pub trait EnvelopeSession {
    fn encrypt_at(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError>;

    fn decrypt_at(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<RatchetReceipt, CryptoError>;

    /// The ratchet header the next [`Self::encrypt_at`] at `now_secs` would produce (a
    /// RCP-015 key or ciphertext stood in for by zero bytes of its length), or `None` when the
    /// session cannot send. Changes nothing: the envelope layer measures a message with it
    /// before encrypting, so a message too large is refused with the session untouched
    /// (RCP-002-MUST-048).
    fn next_header(&self, now_secs: u64) -> Option<RatchetHeader>;

    /// Why [`Self::next_header`] is `None`: the error [`Self::encrypt_at`] would return,
    /// without touching the session (a chain at its limit, RCP-002-MUST-045, is reported as
    /// `SendChainExhausted`; a closed session as `SessionClosed`).
    fn cannot_send(&self, now_secs: u64) -> CryptoError;

    /// When the next [`Self::encrypt_at`] at `now_secs` would carry a RCP-015 key or
    /// ciphertext: the ratchet header it would produce with them and without them (RCP-015
    /// §5.7, the carrier rule measures both). `None` when it would carry neither, and always
    /// for a classical session.
    fn carrier_preview(&self, _now_secs: u64) -> Option<(RatchetHeader, RatchetHeader)> {
        None
    }
}

impl EnvelopeSession for DoubleRatchetSession {
    fn next_header(&self, _now_secs: u64) -> Option<RatchetHeader> {
        self.next_send_header(None)
    }

    fn cannot_send(&self, _now_secs: u64) -> CryptoError {
        self.send_refusal()
    }

    fn encrypt_at(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        _now_secs: u64,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        RatchetSession::encrypt(self, plaintext, extra_aad)
    }

    fn decrypt_at(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        _now_secs: u64,
    ) -> Result<RatchetReceipt, CryptoError> {
        if header.pq.is_some() {
            // RCP-015-MUST-021: a classical session carries no post-quantum header.
            return Err(CryptoError::RatchetError {
                reason: "post-quantum ratchet header in a classical session".into(),
            });
        }
        Ok(RatchetReceipt::Plaintext {
            plaintext: RatchetSession::decrypt(self, header, ciphertext, extra_aad)?,
            released: Vec::new(),
        })
    }
}

impl EnvelopeSession for PqRatchetSession {
    fn next_header(&self, now_secs: u64) -> Option<RatchetHeader> {
        // With the elements as `encrypt` will put them in (`elements_due`).
        self.preview_header(now_secs, true)
    }

    fn cannot_send(&self, _now_secs: u64) -> CryptoError {
        if self.is_closed() {
            CryptoError::SessionClosed
        } else {
            self.double_ratchet().send_refusal()
        }
    }

    fn carrier_preview(&self, now_secs: u64) -> Option<(RatchetHeader, RatchetHeader)> {
        let (ek, ct) = self.elements_due(now_secs);
        if !ek && !ct {
            return None;
        }
        Some((
            self.preview_header(now_secs, true)?,
            self.preview_header(now_secs, false)?,
        ))
    }

    fn encrypt_at(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        self.encrypt(plaintext, extra_aad, now_secs)
    }

    fn decrypt_at(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<RatchetReceipt, CryptoError> {
        Ok(
            match self.decrypt(header, ciphertext, extra_aad, now_secs)? {
                PqReceive::Plaintext {
                    plaintext,
                    released,
                } => RatchetReceipt::Plaintext {
                    plaintext,
                    released,
                },
                PqReceive::Held => RatchetReceipt::Held,
            },
        )
    }
}

/// First byte of [`Ratchet::export_bytes`]: a classical session's Double Ratchet state follows.
pub const RATCHET_TAG_CLASSICAL: u8 = 0xA0;
/// First byte of [`Ratchet::export_bytes`]: a post-quantum session's state follows
/// (RCP-015-MUST-024: the epoch state with the Double Ratchet state, as one value).
pub const RATCHET_TAG_POST_QUANTUM: u8 = 0xA1;

/// A session of either kind (RCP-002-MUST-060): the kind is decided by the handshake that
/// made it and never changes; a post-quantum session is never made out of a classical one in
/// place (RCP-015-MUST-021).
///
/// The variants differ in size (a post-quantum session holds its epoch keys and, while an
/// epoch is in flight, a KEM key); a session is one value per remote device, never many.
#[allow(clippy::large_enum_variant)]
pub enum Ratchet {
    /// X3DH and the Double Ratchet of RCP-002 §5.
    Classical(DoubleRatchetSession),
    /// PQXDH (RCP-002 §11) and the Double Ratchet with the RCP-015 ratchet beside it.
    PostQuantum(PqRatchetSession),
}

impl From<DoubleRatchetSession> for Ratchet {
    fn from(s: DoubleRatchetSession) -> Self {
        Ratchet::Classical(s)
    }
}

impl From<PqRatchetSession> for Ratchet {
    fn from(s: PqRatchetSession) -> Self {
        Ratchet::PostQuantum(s)
    }
}

impl Ratchet {
    /// Which kind of session this is (RCP-002-MUST-060).
    pub fn kind(&self) -> SessionKind {
        match self {
            Ratchet::Classical(_) => SessionKind::Classical,
            Ratchet::PostQuantum(_) => SessionKind::PostQuantum,
        }
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Ratchet::PostQuantum(_))
    }

    /// Whether this session can encrypt now ([`DoubleRatchetSession::can_send`]).
    pub fn can_send(&self) -> bool {
        match self {
            Ratchet::Classical(s) => s.can_send(),
            Ratchet::PostQuantum(s) => s.can_send(),
        }
    }

    /// The current RCP-015 epoch of a post-quantum session; `None` for a classical one.
    pub fn pq_epoch(&self) -> Option<u32> {
        match self {
            Ratchet::Classical(_) => None,
            Ratchet::PostQuantum(s) => Some(s.epoch()),
        }
    }

    /// Whether the next message this side sends is due to carry a pending RCP-015
    /// ciphertext (MUST-014 and its repeat rule); an empty CONTROL message carries it when
    /// nothing else is to be sent (the counterpart of RCP-015-SHOULD-001).
    pub fn pq_repeat_due(&self) -> bool {
        match self {
            Ratchet::Classical(_) => false,
            Ratchet::PostQuantum(s) => s.repeat_due(),
        }
    }

    /// Whether the nudge of RCP-015-SHOULD-001 is due: a message has waited for an epoch
    /// key for `PQ_HOLD_NUDGE` seconds and this side holds that epoch.
    pub fn pq_nudge_due(&self, now_secs: u64) -> bool {
        match self {
            Ratchet::Classical(_) => false,
            Ratchet::PostQuantum(s) => s.nudge_due(now_secs),
        }
    }

    /// Messages held while they wait for an epoch key (RCP-015 §6.3).
    pub fn pq_held_count(&self) -> usize {
        match self {
            Ratchet::Classical(_) => 0,
            Ratchet::PostQuantum(s) => s.held_count(),
        }
    }

    /// Use a shorter epoch schedule in a post-quantum session (RCP-015-MAY-001); a no-op for
    /// a classical one.
    pub fn with_pq_schedule(self, schedule: PqSchedule) -> Self {
        match self {
            Ratchet::PostQuantum(s) => Ratchet::PostQuantum(s.with_schedule(schedule)),
            other => other,
        }
    }

    /// Export the session for persistence: a kind tag, then the kind's own format. Secret key
    /// material. A post-quantum session's epoch state is in the same bytes as its Double
    /// Ratchet state (RCP-015-MUST-024).
    pub fn export_bytes(&self) -> Zeroizing<Vec<u8>> {
        let (tag, inner) = match self {
            Ratchet::Classical(s) => (RATCHET_TAG_CLASSICAL, s.export_bytes()),
            Ratchet::PostQuantum(s) => (RATCHET_TAG_POST_QUANTUM, s.export_bytes()),
        };
        let mut out = Zeroizing::new(Vec::with_capacity(1 + inner.len()));
        out.push(tag);
        out.extend_from_slice(&inner);
        out
    }

    /// Restore from [`Self::export_bytes`]. Bytes without a tag, as a store written before
    /// post-quantum sessions holds them, are a classical session's Double Ratchet state.
    pub fn import_bytes(data: &[u8]) -> Result<Self, CryptoError> {
        match data.first() {
            Some(&RATCHET_TAG_CLASSICAL) => {
                DoubleRatchetSession::import_bytes(&data[1..]).map(Ratchet::Classical)
            }
            Some(&RATCHET_TAG_POST_QUANTUM) => {
                PqRatchetSession::import_bytes(&data[1..]).map(Ratchet::PostQuantum)
            }
            // The Double Ratchet's own version byte: an untagged export of an earlier build.
            Some(0x01) => DoubleRatchetSession::import_bytes(data).map(Ratchet::Classical),
            _ => Err(CryptoError::RatchetError {
                reason: "invalid session export data".into(),
            }),
        }
    }
}

impl EnvelopeSession for Ratchet {
    fn next_header(&self, now_secs: u64) -> Option<RatchetHeader> {
        match self {
            Ratchet::Classical(s) => s.next_header(now_secs),
            Ratchet::PostQuantum(s) => s.next_header(now_secs),
        }
    }

    fn cannot_send(&self, now_secs: u64) -> CryptoError {
        match self {
            Ratchet::Classical(s) => s.cannot_send(now_secs),
            Ratchet::PostQuantum(s) => s.cannot_send(now_secs),
        }
    }

    fn carrier_preview(&self, now_secs: u64) -> Option<(RatchetHeader, RatchetHeader)> {
        match self {
            Ratchet::Classical(_) => None,
            Ratchet::PostQuantum(s) => s.carrier_preview(now_secs),
        }
    }

    fn encrypt_at(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        match self {
            Ratchet::Classical(s) => s.encrypt_at(plaintext, extra_aad, now_secs),
            Ratchet::PostQuantum(s) => s.encrypt_at(plaintext, extra_aad, now_secs),
        }
    }

    fn decrypt_at(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        now_secs: u64,
    ) -> Result<RatchetReceipt, CryptoError> {
        match self {
            Ratchet::Classical(s) => s.decrypt_at(header, ciphertext, extra_aad, now_secs),
            Ratchet::PostQuantum(s) => s.decrypt_at(header, ciphertext, extra_aad, now_secs),
        }
    }
}

/// What a client shows of one session (RCP-002-SHOULD-015): its kind and, for a post-quantum
/// one, its RCP-015 epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub key: SessionKey,
    pub kind: SessionKind,
    pub pq_epoch: Option<u32>,
}

/// Internal session state for a conversation with a remote device.
pub struct Session {
    pub key: SessionKey,
    pub ratchet: Ratchet,
}

/// Manages all active sessions.
pub struct SessionManager {
    sessions: Mutex<HashMap<SessionKey, Session>>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SessionKey, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ── Keyed by (PeerId, device_id): RCP-014 ─────────────────────────────

    /// Register a session with a remote device (or, with a legacy key, with a legacy peer),
    /// replacing any session held under the key.
    pub fn add_session_keyed(&self, key: SessionKey, ratchet: impl Into<Ratchet>) {
        self.lock().insert(
            key,
            Session {
                key,
                ratchet: ratchet.into(),
            },
        );
    }

    /// Get a mutable handle on the session under `key` via a closure, holding the internal
    /// lock exactly once per call.
    pub fn with_session_keyed_mut<T>(
        &self,
        key: &SessionKey,
        f: impl FnOnce(&mut Ratchet) -> Result<T, crate::CoreError>,
    ) -> Result<T, crate::CoreError> {
        let mut sessions = self.lock();
        let session = sessions.get_mut(key).ok_or(crate::CoreError::NoSession)?;
        f(&mut session.ratchet)
    }

    /// Whether a session is held under `key`.
    pub fn has_session_keyed(&self, key: &SessionKey) -> bool {
        self.lock().contains_key(key)
    }

    /// Whether the session under `key` can encrypt now: `None` without a session,
    /// `Some(false)` for a responder that has not received the initiator's first message yet
    /// ([`DoubleRatchetSession::can_send`]).
    pub fn can_send(&self, key: &SessionKey) -> Option<bool> {
        self.lock().get(key).map(|s| s.ratchet.can_send())
    }

    /// The kind of the session under `key` (RCP-002-MUST-060), `None` without one.
    pub fn session_kind(&self, key: &SessionKey) -> Option<SessionKind> {
        self.lock().get(key).map(|s| s.ratchet.kind())
    }

    /// What the client shows of the sessions with account `peer_id` (RCP-002-SHOULD-015),
    /// in key order.
    pub fn session_infos(&self, peer_id: &PeerId) -> Vec<SessionInfo> {
        let mut infos: Vec<SessionInfo> = self
            .lock()
            .values()
            .filter(|s| s.key.peer_id == *peer_id)
            .map(|s| SessionInfo {
                key: s.key,
                kind: s.ratchet.kind(),
                pq_epoch: s.ratchet.pq_epoch(),
            })
            .collect();
        infos.sort_by_key(|i| i.key);
        infos
    }

    /// The sessions a post-quantum repeat or nudge is due in (see [`Ratchet::pq_repeat_due`],
    /// [`Ratchet::pq_nudge_due`]) and that can send now, in key order.
    pub fn pq_due(&self, now_secs: u64) -> Vec<SessionKey> {
        let mut keys: Vec<SessionKey> = self
            .lock()
            .values()
            .filter(|s| {
                s.ratchet.can_send()
                    && (s.ratchet.pq_repeat_due() || s.ratchet.pq_nudge_due(now_secs))
            })
            .map(|s| s.key)
            .collect();
        keys.sort();
        keys
    }

    /// Whether any post-quantum session holds a message or has a repeat pending: the caller
    /// then runs [`Self::pq_due`] again after `PQ_HOLD_NUDGE` seconds.
    pub fn pq_attention_wanted(&self) -> bool {
        self.lock()
            .values()
            .any(|s| s.ratchet.pq_held_count() > 0 || s.ratchet.pq_repeat_due())
    }

    /// Remove the session under `key`; `true` when one was held. The dropped session zeroizes
    /// its key material.
    pub fn remove_session_keyed(&self, key: &SessionKey) -> bool {
        self.lock().remove(key).is_some()
    }

    /// Remove every session with any device of `peer_id` (the legacy one included). Returns
    /// how many were held.
    pub fn remove_sessions_with(&self, peer_id: &PeerId) -> usize {
        let mut sessions = self.lock();
        let before = sessions.len();
        sessions.retain(|k, _| k.peer_id != *peer_id);
        before - sessions.len()
    }

    /// Move the session under `from` to `to`, replacing any session held under `to`. `false`
    /// (and nothing changed) when none is held under `from`.
    ///
    /// Two uses: a bootstrap session committed under the scanner's PeerId (RCP-001 §5.3.1)
    /// is re-keyed to `(PeerId, device_id)` once the device id is read from the bundle in the
    /// handshake (RCP-014-MUST-066), and a session follows an identity rotation to the new
    /// PeerId (RCP-002 §8.5, "the identity is the device").
    pub fn rekey(&self, from: &SessionKey, to: SessionKey) -> bool {
        let mut sessions = self.lock();
        let Some(mut session) = sessions.remove(from) else {
            return false;
        };
        session.key = to;
        sessions.insert(to, session);
        true
    }

    /// Re-key every session with account `old` to account `new`, keeping the device ids
    /// (RCP-002 §8.5 under RCP-014 §9.1). Returns how many moved. The sessions' ratchets,
    /// epoch state included, are untouched (RCP-015 §7.2).
    pub fn move_peer(&self, old: &PeerId, new: PeerId) -> usize {
        let mut sessions = self.lock();
        let keys: Vec<SessionKey> = sessions
            .keys()
            .filter(|k| k.peer_id == *old)
            .copied()
            .collect();
        for from in &keys {
            if let Some(mut s) = sessions.remove(from) {
                let to = SessionKey {
                    peer_id: new,
                    device_id: from.device_id,
                };
                s.key = to;
                sessions.insert(to, s);
            }
        }
        keys.len()
    }

    /// Every session key held, in no particular order. Serializes no key material.
    pub fn session_keys(&self) -> Vec<SessionKey> {
        self.lock().keys().copied().collect()
    }

    /// The session keys held with account `peer_id` (legacy and device sessions alike).
    pub fn sessions_with(&self, peer_id: &PeerId) -> Vec<SessionKey> {
        self.lock()
            .keys()
            .filter(|k| k.peer_id == *peer_id)
            .copied()
            .collect()
    }

    /// Export every session as `(key, session_bytes)` ([`Ratchet::export_bytes`]). The bytes
    /// are secret key material.
    pub fn export_all_keyed(&self) -> Vec<(SessionKey, Zeroizing<Vec<u8>>)> {
        self.lock()
            .iter()
            .map(|(k, s)| (*k, s.ratchet.export_bytes()))
            .collect()
    }

    /// Export one session's state, `None` without a session under `key`. Secret key material.
    pub fn export_session_keyed(&self, key: &SessionKey) -> Option<Zeroizing<Vec<u8>>> {
        self.lock().get(key).map(|s| s.ratchet.export_bytes())
    }

    /// Import one session under `key`, replacing any held there. Nothing changes when the
    /// bytes do not parse (an inconsistent post-quantum state among them, RCP-015-MUST-024).
    pub fn import_session_keyed(
        &self,
        key: SessionKey,
        session_bytes: &[u8],
    ) -> Result<(), crate::CoreError> {
        let ratchet = Ratchet::import_bytes(session_bytes).map_err(crate::CoreError::Crypto)?;
        self.add_session_keyed(key, ratchet);
        Ok(())
    }

    /// Import sessions exported by [`Self::export_all_keyed`]. Returns the count.
    pub fn import_all_keyed(
        &self,
        data: Vec<(SessionKey, Vec<u8>)>,
    ) -> Result<usize, crate::CoreError> {
        let mut sessions = self.lock();
        let mut count = 0;
        for (key, session_bytes) in data {
            let ratchet =
                Ratchet::import_bytes(&session_bytes).map_err(crate::CoreError::Crypto)?;
            sessions.insert(key, Session { key, ratchet });
            count += 1;
        }
        Ok(count)
    }

    // ── Keyed by PeerId alone: the §9.7 legacy path ───────────────────────

    /// Register the one session with a legacy peer (RCP-014 §9.7).
    pub fn add_session(&self, peer_id: PeerId, ratchet: impl Into<Ratchet>) {
        self.add_session_keyed(SessionKey::legacy(peer_id), ratchet);
    }

    /// Encrypt a message for a legacy peer using its session.
    ///
    /// `extra_aad` is bound into the AEAD additional-authenticated-data after
    /// the ratchet header. Callers with no external context (e.g., simple
    /// session-layer encrypts that do not ride inside a RCP-001 envelope) pass
    /// an empty slice. The envelope helpers pass the serialized cleartext
    /// header bytes (RCP-001-MUST-007).
    pub fn encrypt(
        &self,
        peer_id: &PeerId,
        plaintext: &[u8],
        extra_aad: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), crate::CoreError> {
        let now = crate::time_compat::now_epoch_secs();
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), |ratchet| {
            ratchet
                .encrypt_at(plaintext, extra_aad, now)
                .map_err(crate::CoreError::Crypto)
        })
    }

    /// Decrypt a message from a legacy peer using its session. A message of a post-quantum
    /// session that is held for its epoch key is [`crate::CoreError::HeldForEpoch`]; the
    /// envelope layer ([`crate::envelope::receive_for_peer`]) reports it and what it
    /// releases.
    pub fn decrypt(
        &self,
        peer_id: &PeerId,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, crate::CoreError> {
        let now = crate::time_compat::now_epoch_secs();
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), |ratchet| {
            match ratchet
                .decrypt_at(header, ciphertext, extra_aad, now)
                .map_err(crate::CoreError::Crypto)?
            {
                RatchetReceipt::Plaintext { plaintext, .. } => Ok(plaintext),
                RatchetReceipt::Held => Err(crate::CoreError::HeldForEpoch),
            }
        })
    }

    /// Get a mutable handle on a legacy peer's session via a closure.
    ///
    /// Used by higher-level helpers that need to call session methods
    /// while holding the internal lock exactly once per call.
    pub fn with_session_mut<T>(
        &self,
        peer_id: &PeerId,
        f: impl FnOnce(&mut Ratchet) -> Result<T, crate::CoreError>,
    ) -> Result<T, crate::CoreError> {
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), f)
    }

    /// Whether the legacy session with `peer_id` is held. Sessions with the devices of a
    /// RCP-014 account are not counted: see [`Self::sessions_with`].
    pub fn has_session(&self, peer_id: &PeerId) -> bool {
        self.has_session_keyed(&SessionKey::legacy(*peer_id))
    }

    /// Remove the legacy session with `peer_id` (for panic wipe or session close).
    pub fn remove_session(&self, peer_id: &PeerId) {
        self.remove_session_keyed(&SessionKey::legacy(*peer_id));
    }

    /// Remove all sessions (panic wipe).
    ///
    /// Explicitly drops each session to trigger its `Drop`, which zeroizes all secret key
    /// material (root keys, chain keys, skipped message keys, DH keys, epoch keys) before
    /// releasing memory.
    pub fn wipe_all(&self) {
        let mut sessions = self.lock();
        for (_key, session) in sessions.drain() {
            drop(session);
        }
    }

    /// The peers a legacy session is held for, in no particular order.
    ///
    /// For callers that only need to know who the sessions are with: unlike
    /// [`Self::export_all`] it serializes no key material.
    pub fn peer_ids(&self) -> Vec<PeerId> {
        self.lock()
            .keys()
            .filter(|k| k.is_legacy())
            .map(|k| k.peer_id)
            .collect()
    }

    /// Export every legacy session as (peer_id_bytes, session_bytes) pairs. Device sessions
    /// are exported by [`Self::export_all_keyed`].
    ///
    /// The bytes are secret key material.
    pub fn export_all(&self) -> Vec<([u8; 32], Zeroizing<Vec<u8>>)> {
        self.lock()
            .iter()
            .filter(|(k, _)| k.is_legacy())
            .map(|(k, s)| (k.peer_id.0, s.ratchet.export_bytes()))
            .collect()
    }

    /// Export one legacy session's state for persistence, `None` without a session for the
    /// peer.
    ///
    /// The bytes are secret key material.
    pub fn export_session(&self, peer_id: &PeerId) -> Option<Zeroizing<Vec<u8>>> {
        self.export_session_keyed(&SessionKey::legacy(*peer_id))
    }

    /// Import one session exported by [`Self::export_session`] (or one entry of
    /// [`Self::export_all`]), replacing any session held for the peer. Nothing changes when
    /// the bytes do not parse.
    pub fn import_session(
        &self,
        peer_id: PeerId,
        session_bytes: &[u8],
    ) -> Result<(), crate::CoreError> {
        self.import_session_keyed(SessionKey::legacy(peer_id), session_bytes)
    }

    /// Import legacy sessions from exported pairs.
    pub fn import_all(&self, data: Vec<([u8; 32], Vec<u8>)>) -> Result<usize, crate::CoreError> {
        self.import_all_keyed(
            data.into_iter()
                .map(|(pid, bytes)| (SessionKey::legacy(PeerId(pid)), bytes))
                .collect(),
        )
    }

    /// Get the number of active sessions, legacy and device sessions together.
    pub fn session_count(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::SharedSecret;

    fn ratchet(n: u8) -> DoubleRatchetSession {
        DoubleRatchetSession::initialize_initiator([n; 32], &[0x09; 32]).unwrap()
    }

    #[test]
    fn peer_ids_lists_every_session_and_nothing_else() {
        let sessions = SessionManager::new();
        assert!(sessions.peer_ids().is_empty());
        for n in [3u8, 1, 2] {
            sessions.add_session(PeerId([n; 32]), ratchet(n));
        }
        let mut ids = sessions.peer_ids();
        ids.sort_by_key(|p| p.0);
        assert_eq!(ids, [PeerId([1; 32]), PeerId([2; 32]), PeerId([3; 32])]);

        sessions.remove_session(&PeerId([2; 32]));
        assert_eq!(sessions.peer_ids().len(), 2);
        assert!(!sessions.peer_ids().contains(&PeerId([2; 32])));
    }

    /// RCP-014-MUST-066: a session is found by (PeerId, device_id), never by the PeerId
    /// alone; the legacy session is a key of its own.
    #[test]
    fn device_sessions_are_keyed_by_peer_and_device() {
        let sessions = SessionManager::new();
        let peer = PeerId([0xAA; 32]);
        let d1 = SessionKey::device(peer, [1; 32]);
        let d2 = SessionKey::device(peer, [2; 32]);
        sessions.add_session_keyed(d1, ratchet(1));
        sessions.add_session_keyed(d2, ratchet(2));
        assert_eq!(sessions.session_count(), 2);
        // The PeerId-only lookup is the legacy device, which this account does not have.
        assert!(!sessions.has_session(&peer));
        assert!(sessions.peer_ids().is_empty());
        assert!(sessions.export_all().is_empty());
        assert!(sessions.has_session_keyed(&d1));
        assert!(!sessions.has_session_keyed(&SessionKey::device(peer, [3; 32])));
        let mut with = sessions.sessions_with(&peer);
        with.sort();
        assert_eq!(with, [d1, d2]);

        // The legacy session sits beside them.
        sessions.add_session(peer, ratchet(3));
        assert_eq!(sessions.session_count(), 3);
        assert_eq!(sessions.export_all().len(), 1);
        assert_eq!(sessions.export_all_keyed().len(), 3);

        assert!(sessions.remove_session_keyed(&d1));
        assert!(!sessions.remove_session_keyed(&d1));
        assert_eq!(sessions.remove_sessions_with(&peer), 2);
        assert_eq!(sessions.session_count(), 0);
    }

    #[test]
    fn rekey_and_move_peer_keep_the_ratchet_state() {
        let sessions = SessionManager::new();
        let old = PeerId([0x01; 32]);
        let new = PeerId([0x02; 32]);
        sessions.add_session(old, ratchet(1));
        let before = sessions.export_session(&old).unwrap();

        // A bootstrap session re-keyed to the device read from the handshake.
        let to = SessionKey::device(old, [7; 32]);
        assert!(sessions.rekey(&SessionKey::legacy(old), to));
        assert!(!sessions.rekey(&SessionKey::legacy(old), to));
        assert!(!sessions.has_session(&old));
        assert_eq!(sessions.export_session_keyed(&to).unwrap(), before);

        // The account rotates: the device id stays, the PeerId changes.
        sessions.add_session_keyed(SessionKey::device(old, [8; 32]), ratchet(2));
        assert_eq!(sessions.move_peer(&old, new), 2);
        assert!(sessions.sessions_with(&old).is_empty());
        let mut with = sessions.sessions_with(&new);
        with.sort();
        assert_eq!(
            with,
            [
                SessionKey::device(new, [7; 32]),
                SessionKey::device(new, [8; 32])
            ]
        );
        assert_eq!(
            sessions
                .export_session_keyed(&SessionKey::device(new, [7; 32]))
                .unwrap(),
            before
        );

        let exported = sessions.export_all_keyed();
        let restored = SessionManager::new();
        let exported = exported.into_iter().map(|(k, v)| (k, v.to_vec())).collect();
        assert_eq!(restored.import_all_keyed(exported).unwrap(), 2);
        assert_eq!(restored.session_count(), 2);
    }

    /// RCP-002-MUST-060, RCP-015-MUST-024: the kind travels with the exported state, a
    /// post-quantum session's epoch state in the same bytes as its Double Ratchet state, and
    /// an untagged export of an earlier build is a classical session.
    #[test]
    fn exports_are_tagged_by_kind_and_untagged_ones_are_classical() {
        let classical = Ratchet::Classical(ratchet(1));
        let bytes = classical.export_bytes();
        assert_eq!(bytes[0], RATCHET_TAG_CLASSICAL);
        let back = Ratchet::import_bytes(&bytes).unwrap();
        assert_eq!(back.kind(), SessionKind::Classical);
        assert_eq!(back.export_bytes(), bytes);
        // The Double Ratchet's own format, as stored before this build.
        let legacy = Ratchet::import_bytes(&bytes[1..]).unwrap();
        assert_eq!(legacy.kind(), SessionKind::Classical);
        assert_eq!(legacy.export_bytes(), bytes);

        let pq = Ratchet::PostQuantum(
            PqRatchetSession::initialize_initiator(&SharedSecret([7; 32]), &[0x09; 32], 1_000)
                .unwrap(),
        );
        let bytes = pq.export_bytes();
        assert_eq!(bytes[0], RATCHET_TAG_POST_QUANTUM);
        let back = Ratchet::import_bytes(&bytes).unwrap();
        assert_eq!(back.kind(), SessionKind::PostQuantum);
        assert_eq!(back.pq_epoch(), Some(0));
        assert_eq!(back.export_bytes(), bytes);

        assert!(Ratchet::import_bytes(&[]).is_err());
        assert!(Ratchet::import_bytes(&[0x55, 1, 2]).is_err());
        let mut torn = pq.export_bytes();
        torn.truncate(20);
        assert!(Ratchet::import_bytes(&torn).is_err());
    }
}
