//! Session management — wraps Double Ratchet sessions.
//!
//! A session is between two devices and is keyed by the remote device: `(PeerId, device_id)`
//! (PNP-014 §9.1, PNP-014-MUST-066). A contact of the single-device kind (a client that does
//! not implement PNP-014, §9.7) is "an account with a single unnamed device": its one session
//! is keyed by the PeerId with no device id ([`SessionKey::legacy`]), which is also how every
//! session made before PNP-014 is keyed. The PeerId-only methods of [`SessionManager`] are
//! that legacy path and nothing else; sessions with devices of a PNP-014 account go through the
//! `_keyed` methods.

use parolnet_crypto::double_ratchet::DoubleRatchetSession;
use parolnet_crypto::{RatchetHeader, RatchetSession};
use parolnet_protocol::address::PeerId;
use std::collections::HashMap;
use std::sync::Mutex;

/// A device id (PNP-014 §3.1): `SHA-256("PNP-014-device-id-v1" || DK)`.
pub type DeviceId = [u8; 32];

/// What a session is keyed by (PNP-014-MUST-066): the remote account and the remote device,
/// or the account alone for the one unnamed device of a peer that does not implement PNP-014
/// (§9.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub peer_id: PeerId,
    /// `None`: the single unnamed device of a legacy peer (PNP-014 §9.7).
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

    /// The one session with a peer of the single-device kind (PNP-014 §9.7).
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

/// Internal session state for a conversation with a remote device.
pub struct Session {
    pub key: SessionKey,
    pub ratchet: DoubleRatchetSession,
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

    // ── Keyed by (PeerId, device_id): PNP-014 ─────────────────────────────

    /// Register a session with a remote device (or, with a legacy key, with a legacy peer),
    /// replacing any session held under the key.
    pub fn add_session_keyed(&self, key: SessionKey, ratchet: DoubleRatchetSession) {
        self.lock().insert(key, Session { key, ratchet });
    }

    /// Get a mutable handle on the session under `key` via a closure, holding the internal
    /// lock exactly once per call.
    pub fn with_session_keyed_mut<T>(
        &self,
        key: &SessionKey,
        f: impl FnOnce(&mut DoubleRatchetSession) -> Result<T, crate::CoreError>,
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
    /// Two uses: a bootstrap session committed under the scanner's PeerId (PNP-001 §5.3.1)
    /// is re-keyed to `(PeerId, device_id)` once the device id is read from the bundle in the
    /// handshake (PNP-014-MUST-066), and a session follows an identity rotation to the new
    /// PeerId (PNP-002 §8.5, "the identity is the device").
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
    /// (PNP-002 §8.5 under PNP-014 §9.1). Returns how many moved.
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

    /// Export every session as `(key, session_bytes)`. The bytes are secret key material.
    pub fn export_all_keyed(&self) -> Vec<(SessionKey, Vec<u8>)> {
        self.lock()
            .iter()
            .map(|(k, s)| (*k, s.ratchet.export_bytes()))
            .collect()
    }

    /// Export one session's state, `None` without a session under `key`. Secret key material.
    pub fn export_session_keyed(&self, key: &SessionKey) -> Option<Vec<u8>> {
        self.lock().get(key).map(|s| s.ratchet.export_bytes())
    }

    /// Import one session under `key`, replacing any held there. Nothing changes when the
    /// bytes do not parse.
    pub fn import_session_keyed(
        &self,
        key: SessionKey,
        session_bytes: &[u8],
    ) -> Result<(), crate::CoreError> {
        let ratchet =
            DoubleRatchetSession::import_bytes(session_bytes).map_err(crate::CoreError::Crypto)?;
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
            let ratchet = DoubleRatchetSession::import_bytes(&session_bytes)
                .map_err(crate::CoreError::Crypto)?;
            sessions.insert(key, Session { key, ratchet });
            count += 1;
        }
        Ok(count)
    }

    // ── Keyed by PeerId alone: the §9.7 legacy path ───────────────────────

    /// Register the one session with a legacy peer (PNP-014 §9.7).
    pub fn add_session(&self, peer_id: PeerId, ratchet: DoubleRatchetSession) {
        self.add_session_keyed(SessionKey::legacy(peer_id), ratchet);
    }

    /// Encrypt a message for a legacy peer using its Double Ratchet session.
    ///
    /// `extra_aad` is bound into the AEAD additional-authenticated-data after
    /// the ratchet header. Callers with no external context (e.g., simple
    /// session-layer encrypts that do not ride inside a PNP-001 envelope) pass
    /// an empty slice. The envelope helpers pass the serialized cleartext
    /// header bytes (PNP-001-MUST-007).
    pub fn encrypt(
        &self,
        peer_id: &PeerId,
        plaintext: &[u8],
        extra_aad: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), crate::CoreError> {
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), |ratchet| {
            ratchet
                .encrypt(plaintext, extra_aad)
                .map_err(crate::CoreError::Crypto)
        })
    }

    /// Decrypt a message from a legacy peer using its Double Ratchet session.
    pub fn decrypt(
        &self,
        peer_id: &PeerId,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, crate::CoreError> {
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), |ratchet| {
            ratchet
                .decrypt(header, ciphertext, extra_aad)
                .map_err(crate::CoreError::Crypto)
        })
    }

    /// Get a mutable handle on a legacy peer's session via a closure.
    ///
    /// Used by higher-level helpers that need to call session methods
    /// while holding the internal lock exactly once per call.
    pub fn with_session_mut<T>(
        &self,
        peer_id: &PeerId,
        f: impl FnOnce(&mut DoubleRatchetSession) -> Result<T, crate::CoreError>,
    ) -> Result<T, crate::CoreError> {
        self.with_session_keyed_mut(&SessionKey::legacy(*peer_id), f)
    }

    /// Whether the legacy session with `peer_id` is held. Sessions with the devices of a
    /// PNP-014 account are not counted: see [`Self::sessions_with`].
    pub fn has_session(&self, peer_id: &PeerId) -> bool {
        self.has_session_keyed(&SessionKey::legacy(*peer_id))
    }

    /// Remove the legacy session with `peer_id` (for panic wipe or session close).
    pub fn remove_session(&self, peer_id: &PeerId) {
        self.remove_session_keyed(&SessionKey::legacy(*peer_id));
    }

    /// Remove all sessions (panic wipe).
    ///
    /// Explicitly drops each session to trigger `DoubleRatchetSession::Drop`,
    /// which zeroizes all secret key material (root keys, chain keys,
    /// skipped message keys, DH keys) before releasing memory.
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
    pub fn export_all(&self) -> Vec<([u8; 32], Vec<u8>)> {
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
    pub fn export_session(&self, peer_id: &PeerId) -> Option<Vec<u8>> {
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

    /// PNP-014-MUST-066: a session is found by (PeerId, device_id), never by the PeerId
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
        assert_eq!(restored.import_all_keyed(exported).unwrap(), 2);
        assert_eq!(restored.session_count(), 2);
    }
}
