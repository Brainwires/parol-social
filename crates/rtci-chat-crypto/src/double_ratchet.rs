//! Double Ratchet protocol implementation.
//!
//! Provides forward secrecy and future secrecy for ongoing message encryption.
//! Initialized from the shared secret produced by X3DH (RCP-002).
//!
//! Each message uses a unique key derived through the ratchet chain.

use crate::aead::ChaCha20Poly1305Cipher;
use crate::kdf::hkdf_sha256;
use crate::mlkem::Secret32;
use crate::{Aead, CryptoError, PqHeader, RatchetHeader, RatchetSession};
use std::collections::VecDeque;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum number of skipped message keys one received message may make the receiver derive
/// (RCP-002-MUST-043). It bounds the work a message costs before its AEAD tag is checked.
const MAX_SKIP: u32 = 1000;

/// Maximum number of skipped message keys a session stores (RCP-002-MUST-044). Storing one
/// more deletes the oldest, so the stored keys never make the session refuse a message.
const MAX_STORED_SKIPPED: usize = 2000;

/// Maximum number of messages in one chain (RCP-002-MUST-045): a sending chain carries the
/// message numbers `0 ..= MAX_CHAIN_LENGTH - 1` and then stops. A chain is replaced by a DH
/// ratchet step, which needs a new ratchet key from the peer, so the limit is set where no
/// honest conversation reaches it (2^24 messages in one direction without a single reply)
/// and still 256 times below the range of the `u32` wire fields: no counter of a session can
/// come near wrapping, whatever is added to it.
pub const MAX_CHAIN_LENGTH: u32 = 1 << 24;

/// Refuse a counter that is past its limit (`value > limit`).
fn check_counter(counter: &'static str, value: u32, limit: u32) -> Result<(), CryptoError> {
    if value > limit {
        return Err(CryptoError::CounterOutOfRange {
            counter,
            value: u64::from(value),
            limit: u64::from(limit),
        });
    }
    Ok(())
}

/// The counters of a ratchet header are within their limits (RCP-002-MUST-046): a message
/// number names one of the `MAX_CHAIN_LENGTH` messages of a chain, and a previous chain is
/// at most `MAX_CHAIN_LENGTH` long. Public header values only.
fn check_header_counters(header: &RatchetHeader) -> Result<(), CryptoError> {
    check_counter(
        "message_number",
        header.message_number,
        MAX_CHAIN_LENGTH - 1,
    )?;
    check_counter(
        "previous_chain_length",
        header.previous_chain_length,
        MAX_CHAIN_LENGTH,
    )
}

/// The key of a message that was skipped over, kept until that message arrives or the key is
/// evicted.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SkippedKey {
    /// Ratchet public key of the chain the message belongs to.
    ratchet_key: [u8; 32],
    message_number: u32,
    message_key: [u8; 32],
}

/// State for an active Double Ratchet session.
#[derive(Zeroize)]
pub struct DoubleRatchetSession {
    /// Root key — ratcheted on each DH ratchet step.
    root_key: [u8; 32],
    /// Current sending chain key.
    send_chain_key: Option<[u8; 32]>,
    /// Current receiving chain key.
    recv_chain_key: Option<[u8; 32]>,
    /// Our current DH ratchet private key.
    #[zeroize(skip)]
    dh_self: Option<StaticSecret>,
    /// Their current DH ratchet public key.
    #[zeroize(skip)]
    dh_remote: Option<PublicKey>,
    /// Message number in current sending chain.
    send_n: u32,
    /// Message number in current receiving chain.
    recv_n: u32,
    /// Number of messages in previous sending chain.
    previous_send_n: u32,
    /// Skipped message keys in the order they were stored, oldest first. At most
    /// `MAX_STORED_SKIPPED`; entries leave only through [`Self::erase_skipped`].
    #[zeroize(skip)]
    skipped_keys: VecDeque<SkippedKey>,
}

/// A ratchet DH output that is not all zeros (security review I-4): a peer whose ratchet key
/// is a low-order point would make the next root key depend on nothing of ours. Refused as a
/// ratchet error; the message that carried the key is then not decrypted and no state changes
/// (RCP-002-MUST-041).
fn ratchet_dh(
    dh_self: &StaticSecret,
    dh_remote: &PublicKey,
) -> Result<x25519_dalek::SharedSecret, CryptoError> {
    let shared = dh_self.diffie_hellman(dh_remote);
    if shared.was_contributory() {
        Ok(shared)
    } else {
        Err(CryptoError::RatchetError {
            reason: "ratchet key is a low-order point (X25519 output is all zeros)".into(),
        })
    }
}

impl DoubleRatchetSession {
    /// Initialize as the initiator (Alice) after X3DH.
    ///
    /// Alice sends the first message, so she:
    /// - Uses SK as the root key
    /// - Generates her first DH ratchet keypair
    /// - Performs a DH ratchet with Bob's ratchet public key
    pub fn initialize_initiator(
        shared_secret: [u8; 32],
        remote_ratchet_key: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let dh_self = crate::random_x25519_secret();
        let dh_remote = PublicKey::from(*remote_ratchet_key);

        // Perform initial DH ratchet
        let dh_output = ratchet_dh(&dh_self, &dh_remote)?;
        let kdf_out = hkdf_sha256(
            &shared_secret,
            dh_output.as_bytes(),
            b"RtciChat_ratchet_v1",
            64,
        )?;

        let mut root_key = [0u8; 32];
        let mut send_chain_key = [0u8; 32];
        root_key.copy_from_slice(&kdf_out[..32]);
        send_chain_key.copy_from_slice(&kdf_out[32..64]);

        Ok(Self {
            root_key,
            send_chain_key: Some(send_chain_key),
            recv_chain_key: None,
            dh_self: Some(dh_self),
            dh_remote: Some(dh_remote),
            send_n: 0,
            recv_n: 0,
            previous_send_n: 0,
            skipped_keys: VecDeque::new(),
        })
    }

    /// Initialize as the responder (Bob) after X3DH.
    ///
    /// Bob waits for Alice's first message, which will contain her ratchet key.
    pub fn initialize_responder(
        shared_secret: [u8; 32],
        our_ratchet_secret: StaticSecret,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            root_key: shared_secret,
            send_chain_key: None,
            recv_chain_key: None,
            dh_self: Some(our_ratchet_secret),
            dh_remote: None,
            send_n: 0,
            recv_n: 0,
            previous_send_n: 0,
            skipped_keys: VecDeque::new(),
        })
    }

    /// Whether this session can encrypt now. A responder has no sending chain until the
    /// initiator's first message arrives and the first DH ratchet step is done (RCP-002 §5.4:
    /// the initiator sends first); until then [`RatchetSession::encrypt`] fails.
    pub fn can_send(&self) -> bool {
        self.send_chain_key.is_some()
    }

    /// The `message_number` the next message this session encrypts will carry: 0 at the start
    /// of a sending chain (RCP-015 §5.4 repeats a pending key or ciphertext there).
    pub fn next_message_number(&self) -> u32 {
        self.send_n
    }

    /// The header the next [`RatchetSession::encrypt`] would put on its message, with `pq` as
    /// its post-quantum elements, or `None` when this session cannot send now. Changes
    /// nothing; for measuring a message before it is encrypted (RCP-015 §5.7).
    /// The error [`RatchetSession::encrypt`] returns while [`Self::next_send_header`] is
    /// `None`: the chain at its limit (RCP-002-MUST-045) or a session that cannot send yet.
    pub fn send_refusal(&self) -> CryptoError {
        if self.send_n >= MAX_CHAIN_LENGTH {
            CryptoError::SendChainExhausted {
                limit: MAX_CHAIN_LENGTH,
            }
        } else {
            CryptoError::RatchetError {
                reason: "session cannot send: no sending chain".into(),
            }
        }
    }

    /// The header the next [`crate::RatchetSession::encrypt`] would send, with `pq` as its
    /// post-quantum part, without advancing the chain; `None` when the session cannot send.
    pub fn next_send_header(&self, pq: Option<PqHeader>) -> Option<RatchetHeader> {
        if !self.can_send() || self.send_n >= MAX_CHAIN_LENGTH {
            return None;
        }
        Some(RatchetHeader {
            ratchet_key: self.our_ratchet_public_key()?,
            previous_chain_length: self.previous_send_n,
            message_number: self.send_n,
            pq,
        })
    }

    /// Get our current ratchet public key.
    pub fn our_ratchet_public_key(&self) -> Option<[u8; 32]> {
        self.dh_self
            .as_ref()
            .map(|s| *PublicKey::from(s).as_bytes())
    }

    /// Export session state as bytes for persistence.
    ///
    /// Format: version(1) || root_key(32) || send_ck_flag(1) [|| send_ck(32)]
    ///   || recv_ck_flag(1) [|| recv_ck(32)] || dh_self_flag(1) [|| dh_self(32)]
    ///   || dh_remote_flag(1) [|| dh_remote(32)] || send_n(4) || recv_n(4)
    ///   || previous_send_n(4) || skipped_count(4)
    ///   || [ratchet_key(32) || msg_num(4) || msg_key(32)]...
    ///
    /// The skipped keys are written oldest first: their order is the eviction order
    /// (RCP-002-MUST-044) and survives a round trip.
    pub fn export_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(200));
        out.push(0x01); // version
        out.extend_from_slice(&self.root_key);

        // Optional fields: flag byte then 32 bytes if present
        if let Some(ref ck) = self.send_chain_key {
            out.push(1);
            out.extend_from_slice(ck);
        } else {
            out.push(0);
        }

        if let Some(ref ck) = self.recv_chain_key {
            out.push(1);
            out.extend_from_slice(ck);
        } else {
            out.push(0);
        }

        if let Some(ref secret) = self.dh_self {
            out.push(1);
            out.extend_from_slice(&secret.to_bytes());
        } else {
            out.push(0);
        }

        if let Some(ref pk) = self.dh_remote {
            out.push(1);
            out.extend_from_slice(pk.as_bytes());
        } else {
            out.push(0);
        }

        out.extend_from_slice(&self.send_n.to_be_bytes());
        out.extend_from_slice(&self.recv_n.to_be_bytes());
        out.extend_from_slice(&self.previous_send_n.to_be_bytes());

        // At most `MAX_STORED_SKIPPED` (2000) keys are ever held, so the count fits; the
        // conversion is checked all the same, and exactly `count` keys follow it.
        let count = u32::try_from(self.skipped_keys.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for key in self.skipped_keys.iter().take(MAX_STORED_SKIPPED) {
            out.extend_from_slice(&key.ratchet_key);
            out.extend_from_slice(&key.message_number.to_be_bytes());
            out.extend_from_slice(&key.message_key);
        }

        out
    }

    /// Import session state from bytes produced by `export_bytes`.
    pub fn import_bytes(data: &[u8]) -> Result<Self, CryptoError> {
        let err = || CryptoError::RatchetError {
            reason: "invalid session export data".into(),
        };

        if data.is_empty() || data[0] != 0x01 {
            return Err(err());
        }

        let mut pos = 1;

        // Helper to read exactly 32 bytes
        let read_32 = |pos: &mut usize| -> Result<[u8; 32], CryptoError> {
            if *pos + 32 > data.len() {
                return Err(err());
            }
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&data[*pos..*pos + 32]);
            *pos += 32;
            Ok(buf)
        };

        let read_4 = |pos: &mut usize| -> Result<u32, CryptoError> {
            if *pos + 4 > data.len() {
                return Err(err());
            }
            let val = u32::from_be_bytes(data[*pos..*pos + 4].try_into().map_err(|_| err())?);
            *pos += 4;
            Ok(val)
        };

        let read_flag = |pos: &mut usize| -> Result<bool, CryptoError> {
            if *pos >= data.len() {
                return Err(err());
            }
            let flag = data[*pos] != 0;
            *pos += 1;
            Ok(flag)
        };

        let root_key = read_32(&mut pos)?;

        let send_chain_key = if read_flag(&mut pos)? {
            Some(read_32(&mut pos)?)
        } else {
            None
        };

        let recv_chain_key = if read_flag(&mut pos)? {
            Some(read_32(&mut pos)?)
        } else {
            None
        };

        let dh_self = if read_flag(&mut pos)? {
            Some(StaticSecret::from(read_32(&mut pos)?))
        } else {
            None
        };

        let dh_remote = if read_flag(&mut pos)? {
            Some(PublicKey::from(read_32(&mut pos)?))
        } else {
            None
        };

        // No stored counter may be past its limit (RCP-002-MUST-047): a state that says
        // otherwise was not written by this code, and is refused whole.
        let send_n = read_4(&mut pos)?;
        check_counter("send_n", send_n, MAX_CHAIN_LENGTH)?;
        let recv_n = read_4(&mut pos)?;
        check_counter("recv_n", recv_n, MAX_CHAIN_LENGTH)?;
        let previous_send_n = read_4(&mut pos)?;
        check_counter("previous_send_n", previous_send_n, MAX_CHAIN_LENGTH)?;

        let skip_count = usize::try_from(read_4(&mut pos)?).map_err(|_| err())?;
        if skip_count > MAX_STORED_SKIPPED {
            return Err(err());
        }

        let mut skipped_keys = VecDeque::with_capacity(skip_count);
        for _ in 0..skip_count {
            let ratchet_key = read_32(&mut pos)?;
            let message_number = read_4(&mut pos)?;
            check_counter(
                "skipped message_number",
                message_number,
                MAX_CHAIN_LENGTH - 1,
            )?;
            skipped_keys.push_back(SkippedKey {
                ratchet_key,
                message_number,
                message_key: read_32(&mut pos)?,
            });
        }

        Ok(Self {
            root_key,
            send_chain_key,
            recv_chain_key,
            dh_self,
            dh_remote,
            send_n,
            recv_n,
            previous_send_n,
            skipped_keys,
        })
    }

    /// Derive the next message key from a chain key (symmetric ratchet step).
    fn chain_ratchet(chain_key: &mut [u8; 32]) -> Result<[u8; 32], CryptoError> {
        // Message key = HMAC-SHA256(chain_key, 0x01)
        let mk_bytes = hkdf_sha256(chain_key, &[0x01], b"RtciChat_msg_key", 32)?;
        let mut message_key = [0u8; 32];
        message_key.copy_from_slice(&mk_bytes);

        // New chain key = HMAC-SHA256(chain_key, 0x02)
        let ck_bytes = hkdf_sha256(chain_key, &[0x02], b"RtciChat_chain_key", 32)?;
        chain_key.copy_from_slice(&ck_bytes);

        Ok(message_key)
    }

    /// Construct a 12-byte nonce from the ratchet public key and message_number.
    ///
    /// Uses 8 bytes from the ratchet key (unique per chain) plus the message
    /// number to guarantee nonce uniqueness: different chains have different
    /// ratchet keys, and within a chain the message number is monotonic.
    fn build_nonce(ratchet_key: &[u8; 32], message_number: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&ratchet_key[..8]);
        nonce[8..12].copy_from_slice(&message_number.to_be_bytes());
        nonce
    }

    /// Delete the stored skipped key at `index` (0 is the oldest), keeping the order of the
    /// others.
    ///
    /// The key is zeroized where it lies and then moved to the front with swaps before it is
    /// popped, so no copy of it, or of a neighbour shifted over it, stays behind in the
    /// buffer.
    fn erase_skipped(&mut self, index: usize) {
        let Some(key) = self.skipped_keys.get_mut(index) else {
            return;
        };
        key.zeroize();
        for i in (1..=index).rev() {
            self.skipped_keys.swap(i, i - 1);
        }
        self.skipped_keys.pop_front();
    }

    /// Store a skipped key as the newest, evicting the oldest ones while the session is at
    /// `MAX_STORED_SKIPPED` (RCP-002-MUST-044).
    fn store_skipped(&mut self, key: SkippedKey) {
        while self.skipped_keys.len() >= MAX_STORED_SKIPPED {
            self.erase_skipped(0);
        }
        self.skipped_keys.push_back(key);
    }
}

/// The state one received message may change, worked on apart from the session.
///
/// `decrypt` runs the DH ratchet step, the skipped-key derivation and the chain step on this
/// copy and writes it back with [`ReceiveAttempt::commit`] only once the AEAD tag has
/// verified (RCP-002-MUST-041). A message that does not authenticate drops the attempt, which
/// zeroizes every key in it, and the session keeps the state it had. The session's stored
/// skipped keys are never copied, and none is evicted before the commit: the keys this
/// message makes the receiver skip wait in `new_skipped`, and the session's own DH secret is
/// only read.
struct ReceiveAttempt {
    root_key: [u8; 32],
    send_chain_key: Option<[u8; 32]>,
    recv_chain_key: Option<[u8; 32]>,
    /// The sending ratchet key generated by a DH ratchet step; `None` without one.
    new_dh_self: Option<StaticSecret>,
    /// Public.
    dh_remote: Option<PublicKey>,
    send_n: u32,
    recv_n: u32,
    previous_send_n: u32,
    /// Skipped keys derived for this message, in derivation order. At most `MAX_SKIP`.
    new_skipped: Vec<SkippedKey>,
}

impl Zeroize for ReceiveAttempt {
    fn zeroize(&mut self) {
        self.root_key.zeroize();
        self.send_chain_key.zeroize();
        self.recv_chain_key.zeroize();
        // Dropping any `Some(StaticSecret)` runs x25519-dalek's `Drop` impl, which zeroizes the scalar.
        self.new_dh_self = None;
        self.send_n.zeroize();
        self.recv_n.zeroize();
        self.previous_send_n.zeroize();
        self.new_skipped.zeroize();
    }
}

impl Drop for ReceiveAttempt {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ReceiveAttempt {}

impl ReceiveAttempt {
    fn begin(session: &DoubleRatchetSession) -> Self {
        Self {
            root_key: session.root_key,
            send_chain_key: session.send_chain_key,
            recv_chain_key: session.recv_chain_key,
            new_dh_self: None,
            dh_remote: session.dh_remote,
            send_n: session.send_n,
            recv_n: session.recv_n,
            previous_send_n: session.previous_send_n,
            new_skipped: Vec::new(),
        }
    }

    /// Perform a DH ratchet step when receiving a new ratchet public key.
    ///
    /// `dh_self` is the session's current ratchet secret.
    fn dh_ratchet(
        &mut self,
        dh_self: Option<&StaticSecret>,
        new_remote_key: &[u8; 32],
    ) -> Result<(), CryptoError> {
        let dh_remote = PublicKey::from(*new_remote_key);

        // Derive receiving chain key from current DH
        if let Some(dh_self) = dh_self {
            let dh_output = ratchet_dh(dh_self, &dh_remote)?;
            let kdf_out = hkdf_sha256(
                &self.root_key,
                dh_output.as_bytes(),
                b"RtciChat_ratchet_v1",
                64,
            )?;
            self.root_key.copy_from_slice(&kdf_out[..32]);
            let mut recv_ck = [0u8; 32];
            recv_ck.copy_from_slice(&kdf_out[32..64]);
            self.recv_chain_key = Some(recv_ck);
            recv_ck.zeroize();
        }

        self.dh_remote = Some(dh_remote);

        // Generate new DH keypair for sending
        let new_dh_self = crate::random_x25519_secret();
        let dh_output = ratchet_dh(&new_dh_self, &dh_remote)?;
        let kdf_out = hkdf_sha256(
            &self.root_key,
            dh_output.as_bytes(),
            b"RtciChat_ratchet_v1",
            64,
        )?;
        self.root_key.copy_from_slice(&kdf_out[..32]);
        let mut send_ck = [0u8; 32];
        send_ck.copy_from_slice(&kdf_out[32..64]);
        self.send_chain_key = Some(send_ck);
        send_ck.zeroize();
        self.new_dh_self = Some(new_dh_self);
        self.previous_send_n = self.send_n;
        self.send_n = 0;
        self.recv_n = 0;

        Ok(())
    }

    /// Skip message keys for out-of-order delivery.
    ///
    /// One message may skip at most `MAX_SKIP` keys, the previous chain's and the new chain's
    /// together (RCP-002-MUST-043). How many keys the session already stores plays no part.
    fn skip_message_keys(&mut self, remote_key: &[u8; 32], until: u32) -> Result<(), CryptoError> {
        if let Some(ref mut ck) = self.recv_chain_key {
            while self.recv_n < until {
                if self.new_skipped.len() >= MAX_SKIP as usize {
                    return Err(CryptoError::RatchetError {
                        reason: "too many skipped message keys".into(),
                    });
                }
                let mut mk = DoubleRatchetSession::chain_ratchet(ck)?;
                self.new_skipped.push(SkippedKey {
                    ratchet_key: *remote_key,
                    message_number: self.recv_n,
                    message_key: mk,
                });
                mk.zeroize();
                self.recv_n = self
                    .recv_n
                    .checked_add(1)
                    .ok_or(CryptoError::CounterOutOfRange {
                        counter: "recv_n",
                        value: u64::from(self.recv_n),
                        limit: u64::from(MAX_CHAIN_LENGTH),
                    })?;
            }
        }
        Ok(())
    }

    /// Write the attempt back to the session. Called only after the AEAD tag verified.
    ///
    /// Dropping `self` afterwards zeroizes this copy (the whole buffer the skipped keys were
    /// moved out of included); the session's previous ratchet secret zeroizes itself when it
    /// is replaced.
    fn commit(mut self, session: &mut DoubleRatchetSession) {
        session.root_key = self.root_key;
        session.send_chain_key = self.send_chain_key;
        session.recv_chain_key = self.recv_chain_key;
        if let Some(new_dh_self) = self.new_dh_self.take() {
            session.dh_self = Some(new_dh_self);
        }
        session.dh_remote = self.dh_remote;
        session.send_n = self.send_n;
        session.recv_n = self.recv_n;
        session.previous_send_n = self.previous_send_n;
        for key in self.new_skipped.drain(..) {
            session.store_skipped(key);
        }
    }
}

impl DoubleRatchetSession {
    /// Erase every secret of the session in place (RCP-002-MUST-028): the root and chain
    /// keys, the DH ratchet private key (`StaticSecret` zeroizes on drop) and every skipped
    /// message key. The session cannot encrypt or decrypt afterwards. `dh_remote` is a public
    /// key and needs no erasing. Called by `Drop`, and by [`crate::pq_ratchet::PqRatchetSession::close`]
    /// (RCP-015-MUST-006), which keeps the value around after closing it.
    pub fn wipe(&mut self) {
        // The derive-Zeroize fields (root_key, chain keys, counters).
        self.zeroize();
        // The DH ratchet private key: dropped, so zeroized by `StaticSecret`.
        self.dh_self = None;
        // Every skipped message key, in place (the queue is #[zeroize(skip)]).
        for key in self.skipped_keys.iter_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
    }

    /// Whether [`Self::wipe`] has run: no key material left.
    #[cfg(test)]
    pub(crate) fn is_wiped(&self) -> bool {
        self.root_key == [0u8; 32]
            && self.send_chain_key.is_none()
            && self.recv_chain_key.is_none()
            && self.dh_self.is_none()
            && self.skipped_keys.is_empty()
    }
}

/// Manual `Drop`: [`DoubleRatchetSession::wipe`], for the key material that
/// `#[zeroize(skip)]` excludes (the skipped message keys; `dh_self` zeroizes itself).
impl Drop for DoubleRatchetSession {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Length of the encoded classical ratchet header that starts the associated data.
#[cfg(test)]
const HEADER_AAD_LEN: usize = 32 + 4 + 4;

/// Build the AEAD additional-authenticated-data for the Double Ratchet
/// session AEAD (RCP-002-MUST-042, RCP-001-MUST-007):
///
/// ```text
/// ratchet_key (32) || previous_chain_length (u32 BE) || message_number (u32 BE) || extra_aad
/// ```
///
/// The whole ratchet header is bound, so no field of it can be changed in transit: the
/// receiver acts on all three before it can check the tag. The optional `extra_aad`
/// (typically the serialized cleartext envelope header) follows, so wire-level header
/// tampering is detected by the AEAD tag as well. Concatenation is unambiguous because the
/// header prefix is always exactly 40 bytes. In a post-quantum session `pq_header_bytes`
/// (RCP-015 §3.2, MUST-002) sits between the two, every part of it of a length its flags fix.
fn build_aad(header: &RatchetHeader, extra_aad: &[u8]) -> Vec<u8> {
    let mut aad = header.aad_prefix();
    aad.extend_from_slice(extra_aad);
    aad
}

/// The message key as the AEAD uses it: the Double Ratchet's `mk` itself in a classical
/// session, `HKDF(mk || K_e)` in a post-quantum one (RCP-015 §4.2).
type KeyDerivation<'a> = &'a dyn Fn(&[u8; 32]) -> Result<Secret32, CryptoError>;

fn classical_key(mk: &[u8; 32]) -> Result<Secret32, CryptoError> {
    Ok(Zeroizing::new(*mk))
}

impl DoubleRatchetSession {
    /// Encrypt one message with `pq` in its header and the AEAD key `derive(mk)`; the
    /// classical [`RatchetSession::encrypt`] is this with no `pq` and the identity. The chain
    /// step and the counter are committed together, and only once the message exists
    /// (RCP-002-MUST-048); on `Err` the session is unchanged.
    pub(crate) fn encrypt_inner(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
        pq: Option<PqHeader>,
        derive: KeyDerivation<'_>,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        // A chain carries `MAX_CHAIN_LENGTH` messages and no more (RCP-002-MUST-045). The
        // chain is used up until the peer's next ratchet key starts a new one; nothing wraps
        // and nothing is reused. Checked before anything is derived.
        if self.send_n >= MAX_CHAIN_LENGTH {
            return Err(CryptoError::SendChainExhausted {
                limit: MAX_CHAIN_LENGTH,
            });
        }
        let next_send_n = self
            .send_n
            .checked_add(1)
            .ok_or(CryptoError::SendChainExhausted {
                limit: MAX_CHAIN_LENGTH,
            })?;

        let ratchet_pub = self
            .our_ratchet_public_key()
            .ok_or(CryptoError::RatchetError {
                reason: "no DH ratchet key".into(),
            })?;

        // The chain steps on a copy: the session takes the new chain key and the new message
        // number together, and only once the message exists (RCP-002-MUST-048). A message
        // key is never left behind a counter that did not move, or the other way round.
        let mut next_chain_key =
            Zeroizing::new(self.send_chain_key.ok_or(CryptoError::RatchetError {
                reason: "no sending chain key established".into(),
            })?);
        let message_key = Zeroizing::new(Self::chain_ratchet(&mut next_chain_key)?);
        let aead_key = derive(&message_key)?;

        let header = RatchetHeader {
            ratchet_key: ratchet_pub,
            previous_chain_length: self.previous_send_n,
            message_number: self.send_n,
            pq,
        };

        // Encrypt with ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305Cipher::new(&aead_key[..])?;
        let nonce = Self::build_nonce(&ratchet_pub, self.send_n);
        let aad = build_aad(&header, extra_aad);
        let ciphertext = cipher.encrypt(&nonce, plaintext, &aad)?;

        // Commit.
        if let Some(chain_key) = self.send_chain_key.as_mut() {
            chain_key.copy_from_slice(&next_chain_key[..]);
        }
        self.send_n = next_send_n;

        Ok((header, ciphertext))
    }

    /// Decrypt one message with the AEAD key `derive(mk)` (see [`Self::encrypt_inner`]).
    /// All-or-nothing (RCP-002-MUST-041): when this returns `Err` the session, skipped keys
    /// included, is exactly what it was before the call. The header's `pq`, if any, is bound
    /// into the associated data and otherwise not interpreted here: the post-quantum layer
    /// classifies the message first (RCP-015 §6.1) and chooses `derive` from its epoch.
    pub(crate) fn decrypt_inner(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
        derive: KeyDerivation<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        // Counters past their limits are refused before anything else is done with the
        // message (RCP-002-MUST-046). The header is not authenticated yet, and no honest
        // sender produces such a header (`encrypt` stops at the limit).
        check_header_counters(header)?;

        let nonce = Self::build_nonce(&header.ratchet_key, header.message_number);
        let aad = build_aad(header, extra_aad);

        // Check for skipped message key. It is consumed only by a message that authenticates.
        // (The lookup compares public header values; at most `MAX_STORED_SKIPPED` entries.)
        if let Some(index) = self.skipped_keys.iter().position(|k| {
            k.ratchet_key == header.ratchet_key && k.message_number == header.message_number
        }) {
            let aead_key = derive(&self.skipped_keys[index].message_key)?;
            let plaintext =
                ChaCha20Poly1305Cipher::new(&aead_key[..])?.decrypt(&nonce, ciphertext, &aad)?;
            self.erase_skipped(index);
            return Ok(plaintext);
        }

        // At most `MAX_CHAIN_LENGTH` after the check above; the addition is checked anyway.
        let next_recv_n =
            header
                .message_number
                .checked_add(1)
                .ok_or(CryptoError::CounterOutOfRange {
                    counter: "message_number",
                    value: u64::from(header.message_number),
                    limit: u64::from(MAX_CHAIN_LENGTH - 1),
                })?;

        // Everything below runs on a copy; `self` changes only in `commit`.
        let mut attempt = ReceiveAttempt::begin(self);

        // Check if we need a DH ratchet step
        let need_dh_ratchet = self
            .dh_remote
            .as_ref()
            .map(|r| *r.as_bytes() != header.ratchet_key)
            .unwrap_or(true);

        if need_dh_ratchet {
            // Skip any remaining messages in the current receiving chain
            if let Some(remote) = self.dh_remote.as_ref()
                && self.recv_chain_key.is_some()
            {
                attempt.skip_message_keys(remote.as_bytes(), header.previous_chain_length)?;
            }
            attempt.dh_ratchet(self.dh_self.as_ref(), &header.ratchet_key)?;
        }

        // Skip to the correct message number
        attempt.skip_message_keys(&header.ratchet_key, header.message_number)?;

        // Derive the message key
        let recv_ck = attempt
            .recv_chain_key
            .as_mut()
            .ok_or(CryptoError::RatchetError {
                reason: "no receiving chain key".into(),
            })?;
        let message_key = Zeroizing::new(Self::chain_ratchet(recv_ck)?);
        let aead_key = derive(&message_key)?;
        attempt.recv_n = next_recv_n;

        // Decrypt, and only then commit
        let plaintext =
            ChaCha20Poly1305Cipher::new(&aead_key[..])?.decrypt(&nonce, ciphertext, &aad)?;
        attempt.commit(self);
        Ok(plaintext)
    }
}

impl RatchetSession for DoubleRatchetSession {
    /// Encrypt one message of a classical session: a three-element header, `mk` as the AEAD
    /// key (RCP-015-MUST-021).
    fn encrypt(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        self.encrypt_inner(plaintext, extra_aad, None, &classical_key)
    }

    /// Decrypt one message of a classical session. All-or-nothing (RCP-002-MUST-041): when
    /// this returns `Err` the session, skipped keys included, is exactly what it was before
    /// the call. A header with post-quantum elements is refused (RCP-015-MUST-001).
    fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if header.pq.is_some() {
            return Err(CryptoError::RatchetError {
                reason: "post-quantum ratchet header in a classical session".into(),
            });
        }
        self.decrypt_inner(header, ciphertext, extra_aad, &classical_key)
    }
}

#[cfg(test)]
mod tests {

    /// `wipe` erases every secret in place: the root and chain keys, the DH private key and
    /// the skipped message keys; the session is unusable afterwards (RCP-002-MUST-028).
    #[test]
    fn wipe_erases_every_secret_in_place() {
        let bob_sk = crate::random_x25519_secret();
        let bob_pub: [u8; 32] = *PublicKey::from(&bob_sk).as_bytes();
        let mut alice = DoubleRatchetSession::initialize_initiator([0x42u8; 32], &bob_pub).unwrap();
        let mut bob = DoubleRatchetSession::initialize_responder([0x42u8; 32], bob_sk).unwrap();
        // A skipped key on Bob's side: Alice's second message arrives first.
        let (h1, c1) = alice.encrypt(b"one", &[]).unwrap();
        let (h2, c2) = alice.encrypt(b"two", &[]).unwrap();
        bob.decrypt(&h2, &c2, &[]).unwrap();
        assert!(!bob.is_wiped());
        assert!(!alice.is_wiped());
        bob.wipe();
        assert!(bob.is_wiped());
        assert!(
            bob.decrypt(&h1, &c1, &[]).is_err(),
            "nothing decrypts after a wipe"
        );
        alice.wipe();
        assert!(alice.is_wiped());
        assert!(
            alice.encrypt(b"three", &[]).is_err(),
            "nothing encrypts after a wipe"
        );
    }
    use super::*;

    fn setup_session_pair() -> (DoubleRatchetSession, DoubleRatchetSession) {
        let shared_secret = [0x42u8; 32];

        // Bob generates his initial ratchet keypair
        let bob_ratchet = crate::random_x25519_secret();
        let bob_ratchet_pub = *PublicKey::from(&bob_ratchet).as_bytes();

        let alice =
            DoubleRatchetSession::initialize_initiator(shared_secret, &bob_ratchet_pub).unwrap();
        let bob = DoubleRatchetSession::initialize_responder(shared_secret, bob_ratchet).unwrap();

        (alice, bob)
    }

    #[test]
    fn test_alice_sends_bob_decrypts() {
        let (mut alice, mut bob) = setup_session_pair();

        let (header, ct) = alice.encrypt(b"hello bob", &[]).unwrap();
        let pt = bob.decrypt(&header, &ct, &[]).unwrap();
        assert_eq!(pt, b"hello bob");
    }

    #[test]
    fn test_bidirectional() {
        let (mut alice, mut bob) = setup_session_pair();

        // Alice -> Bob
        let (h1, ct1) = alice.encrypt(b"hello", &[]).unwrap();
        let pt1 = bob.decrypt(&h1, &ct1, &[]).unwrap();
        assert_eq!(pt1, b"hello");

        // Bob -> Alice
        let (h2, ct2) = bob.encrypt(b"hi alice", &[]).unwrap();
        let pt2 = alice.decrypt(&h2, &ct2, &[]).unwrap();
        assert_eq!(pt2, b"hi alice");

        // Alice -> Bob again (new ratchet step)
        let (h3, ct3) = alice.encrypt(b"how are you?", &[]).unwrap();
        let pt3 = bob.decrypt(&h3, &ct3, &[]).unwrap();
        assert_eq!(pt3, b"how are you?");
    }

    #[test]
    fn test_multiple_messages_same_direction() {
        let (mut alice, mut bob) = setup_session_pair();

        let (h1, ct1) = alice.encrypt(b"msg1", &[]).unwrap();
        let (h2, ct2) = alice.encrypt(b"msg2", &[]).unwrap();
        let (h3, ct3) = alice.encrypt(b"msg3", &[]).unwrap();

        // Decrypt in order
        assert_eq!(bob.decrypt(&h1, &ct1, &[]).unwrap(), b"msg1");
        assert_eq!(bob.decrypt(&h2, &ct2, &[]).unwrap(), b"msg2");
        assert_eq!(bob.decrypt(&h3, &ct3, &[]).unwrap(), b"msg3");
    }

    #[test]
    fn test_out_of_order_delivery() {
        let (mut alice, mut bob) = setup_session_pair();

        let (h1, ct1) = alice.encrypt(b"msg1", &[]).unwrap();
        let (h2, ct2) = alice.encrypt(b"msg2", &[]).unwrap();
        let (h3, ct3) = alice.encrypt(b"msg3", &[]).unwrap();

        // Deliver out of order: 3, 1, 2
        assert_eq!(bob.decrypt(&h3, &ct3, &[]).unwrap(), b"msg3");
        assert_eq!(bob.decrypt(&h1, &ct1, &[]).unwrap(), b"msg1");
        assert_eq!(bob.decrypt(&h2, &ct2, &[]).unwrap(), b"msg2");
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let (mut alice, mut bob) = setup_session_pair();

        let (header, mut ct) = alice.encrypt(b"secret", &[]).unwrap();
        ct[0] ^= 0xFF; // tamper
        assert!(bob.decrypt(&header, &ct, &[]).is_err());
    }

    #[test]
    fn test_different_keys_produce_different_ciphertexts() {
        let (mut alice1, _) = setup_session_pair();
        let (mut alice2, _) = setup_session_pair();

        let (_, ct1) = alice1.encrypt(b"same message", &[]).unwrap();
        let (_, ct2) = alice2.encrypt(b"same message", &[]).unwrap();
        assert_ne!(ct1, ct2); // different session keys
    }

    #[test]
    fn test_export_import_roundtrip() {
        let (mut alice, mut bob) = setup_session_pair();

        // Exchange some messages to advance ratchet state
        let (h1, ct1) = alice.encrypt(b"hello", &[]).unwrap();
        bob.decrypt(&h1, &ct1, &[]).unwrap();
        let (h2, ct2) = bob.encrypt(b"world", &[]).unwrap();
        alice.decrypt(&h2, &ct2, &[]).unwrap();

        // Export Alice's session
        let exported = alice.export_bytes();

        // Import into new session
        let mut alice2 = DoubleRatchetSession::import_bytes(&exported).unwrap();

        // Alice2 should be able to send and Bob should decrypt
        let (h3, ct3) = alice2.encrypt(b"after restore", &[]).unwrap();
        let pt3 = bob.decrypt(&h3, &ct3, &[]).unwrap();
        assert_eq!(pt3, b"after restore");
    }

    #[test]
    fn test_export_import_with_skipped_keys() {
        let (mut alice, mut bob) = setup_session_pair();

        // Alice sends 3 messages
        let (h1, ct1) = alice.encrypt(b"msg1", &[]).unwrap();
        let (h2, ct2) = alice.encrypt(b"msg2", &[]).unwrap();
        let (h3, ct3) = alice.encrypt(b"msg3", &[]).unwrap();

        // Bob receives msg3 first (skips 1 and 2)
        bob.decrypt(&h3, &ct3, &[]).unwrap();

        // Export Bob with skipped keys
        let exported = bob.export_bytes();
        let mut bob2 = DoubleRatchetSession::import_bytes(&exported).unwrap();

        // Bob2 should still decrypt skipped messages
        assert_eq!(bob2.decrypt(&h1, &ct1, &[]).unwrap(), b"msg1");
        assert_eq!(bob2.decrypt(&h2, &ct2, &[]).unwrap(), b"msg2");
    }

    #[test]
    fn test_import_invalid_data() {
        assert!(DoubleRatchetSession::import_bytes(&[]).is_err());
        assert!(DoubleRatchetSession::import_bytes(&[0x02]).is_err()); // wrong version
        assert!(DoubleRatchetSession::import_bytes(&[0x01]).is_err()); // truncated
    }

    // ── Atomic decrypt (RCP-002-MUST-041) ──────────────────────────────
    //
    // A decrypt that fails leaves the session exactly as it was.

    /// Every field of the session, skipped keys in their stored order.
    fn snapshot(s: &DoubleRatchetSession) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&s.root_key);
        for ck in [&s.send_chain_key, &s.recv_chain_key] {
            out.push(ck.is_some() as u8);
            out.extend_from_slice(&ck.unwrap_or_default());
        }
        out.push(s.dh_self.is_some() as u8);
        out.extend_from_slice(&s.dh_self.as_ref().map(|k| k.to_bytes()).unwrap_or_default());
        out.push(s.dh_remote.is_some() as u8);
        out.extend_from_slice(&s.dh_remote.map(|k| *k.as_bytes()).unwrap_or_default());
        for n in [s.send_n, s.recv_n, s.previous_send_n] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        for key in &s.skipped_keys {
            out.extend_from_slice(&key.ratchet_key);
            out.extend_from_slice(&key.message_number.to_be_bytes());
            out.extend_from_slice(&key.message_key);
        }
        out
    }

    /// Feed a message that must not decrypt and check nothing moved.
    fn assert_rejected_unchanged(
        s: &mut DoubleRatchetSession,
        header: &RatchetHeader,
        ct: &[u8],
        aad: &[u8],
    ) {
        let before = snapshot(s);
        let exported = s.export_bytes();
        assert!(s.decrypt(header, ct, aad).is_err());
        assert!(
            snapshot(s) == before,
            "a failed decrypt changed the session (header {header:?})"
        );
        assert_eq!(s.export_bytes(), exported);
    }

    /// Both directions still work, including across a DH ratchet step each way.
    fn assert_conversation_continues(
        alice: &mut DoubleRatchetSession,
        bob: &mut DoubleRatchetSession,
    ) {
        for round in 0..3u8 {
            let (h, ct) = alice.encrypt(&[b'a', round], b"aad").unwrap();
            assert_eq!(bob.decrypt(&h, &ct, b"aad").unwrap(), [b'a', round]);
            let (h, ct) = bob.encrypt(&[b'b', round], b"aad").unwrap();
            assert_eq!(alice.decrypt(&h, &ct, b"aad").unwrap(), [b'b', round]);
        }
    }

    /// A pair that has talked in both directions (so both have every chain).
    fn established_pair() -> (DoubleRatchetSession, DoubleRatchetSession) {
        let (mut alice, mut bob) = setup_session_pair();
        assert_conversation_continues(&mut alice, &mut bob);
        (alice, bob)
    }

    #[test]
    fn failed_decrypt_random_ciphertext_under_current_header() {
        let (mut alice, mut bob) = established_pair();
        let (h, ct) = alice.encrypt(b"genuine", b"aad").unwrap();
        let (h2, ct2) = alice.encrypt(b"genuine 2", b"aad").unwrap();

        let garbage = vec![0xA5u8; ct.len()];
        assert_rejected_unchanged(&mut bob, &h, &garbage, b"aad");
        // The genuine ciphertext under other associated data (an envelope of another session).
        assert_rejected_unchanged(&mut bob, &h, &ct, b"other");
        // Too short to carry a tag.
        assert_rejected_unchanged(&mut bob, &h, &[1, 2, 3], b"aad");

        assert_eq!(bob.decrypt(&h, &ct, b"aad").unwrap(), b"genuine");
        assert_eq!(bob.decrypt(&h2, &ct2, b"aad").unwrap(), b"genuine 2");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_fresh_responder_session() {
        // Bob has received nothing yet: no remote key, no chains.
        let (mut alice, mut bob) = setup_session_pair();
        let (h, ct) = alice.encrypt(b"first", &[]).unwrap();

        let mut forged = h.clone();
        forged.ratchet_key = [0x77; 32];
        assert_rejected_unchanged(&mut bob, &forged, &ct, &[]);
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        assert_rejected_unchanged(&mut bob, &h, &tampered, &[]);

        assert_eq!(bob.decrypt(&h, &ct, &[]).unwrap(), b"first");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_new_random_ratchet_key() {
        let (mut alice, mut bob) = established_pair();
        let (h, ct) = alice.encrypt(b"genuine", b"aad").unwrap();

        for (key, pn, n) in [
            ([0x99u8; 32], 0u32, 0u32),
            ([0x5Au8; 32], 2, 0),
            ([0x01u8; 32], 700, 3),
            ([0x02u8; 32], 5000, 0),
            ([0x03u8; 32], 0, 5000),
            ([0x04u8; 32], u32::MAX, u32::MAX),
        ] {
            let forged = RatchetHeader {
                ratchet_key: key,
                previous_chain_length: pn,
                message_number: n,
                pq: None,
            };
            assert_rejected_unchanged(&mut bob, &forged, &ct, b"aad");
            assert_rejected_unchanged(&mut alice, &forged, &ct, b"aad");
        }

        assert_eq!(bob.decrypt(&h, &ct, b"aad").unwrap(), b"genuine");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_huge_message_number() {
        let (mut alice, mut bob) = established_pair();
        let (h, ct) = alice.encrypt(b"genuine", b"aad").unwrap();
        let skipped_before = bob.skipped_keys.len();

        // Within the skip limit (repeated, so the limit would be passed if any were stored),
        // at it, and beyond it.
        for n in [
            h.message_number + 1,
            h.message_number + 600,
            h.message_number + 600,
            h.message_number + MAX_SKIP - 1,
            h.message_number + MAX_SKIP,
            h.message_number + MAX_SKIP + 1,
            5000,
            u32::MAX,
        ] {
            let mut forged = h.clone();
            forged.message_number = n;
            assert_rejected_unchanged(&mut bob, &forged, &ct, b"aad");
            assert_eq!(bob.skipped_keys.len(), skipped_before);
        }

        assert_eq!(bob.decrypt(&h, &ct, b"aad").unwrap(), b"genuine");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_replay_of_consumed_message() {
        let (mut alice, mut bob) = established_pair();
        let (h1, ct1) = alice.encrypt(b"one", b"aad").unwrap();
        let (h2, ct2) = alice.encrypt(b"two", b"aad").unwrap();
        let (h3, ct3) = alice.encrypt(b"three", b"aad").unwrap();

        assert_eq!(bob.decrypt(&h1, &ct1, b"aad").unwrap(), b"one");
        assert_rejected_unchanged(&mut bob, &h1, &ct1, b"aad");
        assert_rejected_unchanged(&mut bob, &h1, &ct1, b"aad");

        // Out of order, then replays of both the skipped-key message and the in-order one.
        assert_eq!(bob.decrypt(&h3, &ct3, b"aad").unwrap(), b"three");
        assert_rejected_unchanged(&mut bob, &h3, &ct3, b"aad");
        assert_eq!(bob.decrypt(&h2, &ct2, b"aad").unwrap(), b"two");
        assert_rejected_unchanged(&mut bob, &h2, &ct2, b"aad");

        // A replay from the previous receiving chain, after a DH ratchet step.
        assert_conversation_continues(&mut alice, &mut bob);
        assert_rejected_unchanged(&mut bob, &h1, &ct1, b"aad");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_keeps_the_skipped_key() {
        let (mut alice, mut bob) = established_pair();
        let (h1, ct1) = alice.encrypt(b"one", b"aad").unwrap();
        let (h2, ct2) = alice.encrypt(b"two", b"aad").unwrap();
        let (h3, ct3) = alice.encrypt(b"three", b"aad").unwrap();

        // Bob gets the third first: the keys of the first two are stored as skipped.
        assert_eq!(bob.decrypt(&h3, &ct3, b"aad").unwrap(), b"three");
        assert_eq!(bob.skipped_keys.len(), 2);

        let mut tampered = ct1.clone();
        *tampered.last_mut().unwrap() ^= 0x80;
        assert_rejected_unchanged(&mut bob, &h1, &tampered, b"aad");
        assert_rejected_unchanged(&mut bob, &h2, &ct2, b"wrong aad");
        assert_eq!(bob.skipped_keys.len(), 2);

        assert_eq!(bob.decrypt(&h1, &ct1, b"aad").unwrap(), b"one");
        assert_eq!(bob.decrypt(&h2, &ct2, b"aad").unwrap(), b"two");
        // Used once, then gone.
        assert!(bob.skipped_keys.is_empty());
        assert_rejected_unchanged(&mut bob, &h1, &ct1, b"aad");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn failed_decrypt_keeps_skipped_keys_of_the_previous_chain() {
        let (mut alice, mut bob) = established_pair();
        let (h, ct) = alice.encrypt(b"a", b"aad").unwrap();
        bob.decrypt(&h, &ct, b"aad").unwrap();
        let (h_old, ct_old) = alice.encrypt(b"late", b"aad").unwrap();
        let (_, _) = alice.encrypt(b"never delivered", b"aad").unwrap();
        // A full round trip moves Alice to a new sending chain.
        let (h, ct) = bob.encrypt(b"b", b"aad").unwrap();
        alice.decrypt(&h, &ct, b"aad").unwrap();
        let (h_new, ct_new) = alice.encrypt(b"new chain", b"aad").unwrap();
        assert_ne!(h_new.ratchet_key, h_old.ratchet_key);

        // Forgeries against the new-chain header: Bob must not step his DH ratchet for them.
        let mut tampered = ct_new.clone();
        tampered[0] ^= 1;
        assert_rejected_unchanged(&mut bob, &h_new, &tampered, b"aad");
        let mut forged = h_new.clone();
        forged.previous_chain_length = 900;
        assert_rejected_unchanged(&mut bob, &forged, &tampered, b"aad");

        assert_eq!(bob.decrypt(&h_new, &ct_new, b"aad").unwrap(), b"new chain");
        // The late message of the previous chain is now behind a skipped key.
        let mut tampered = ct_old.clone();
        tampered[0] ^= 1;
        assert_rejected_unchanged(&mut bob, &h_old, &tampered, b"aad");
        assert_eq!(bob.decrypt(&h_old, &ct_old, b"aad").unwrap(), b"late");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn skip_limit_still_enforced() {
        let (mut alice, mut bob) = established_pair();
        let mut last = None;
        for _ in 0..=MAX_SKIP + 1 {
            last = Some(alice.encrypt(b"x", &[]).unwrap());
        }
        let (h, ct) = last.unwrap();
        // A genuine message more than MAX_SKIP ahead is refused, and stores nothing.
        assert_rejected_unchanged(&mut bob, &h, &ct, &[]);
        assert!(bob.skipped_keys.is_empty());
    }

    /// Garbage and genuine messages interleaved, both directions, any delivery order.
    #[test]
    fn interleaved_garbage_never_disturbs_genuine_traffic() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};

        struct Flight {
            header: RatchetHeader,
            ct: Vec<u8>,
            pt: Vec<u8>,
        }

        fn garbage(rng: &mut StdRng, known: &[&Flight]) -> (RatchetHeader, Vec<u8>, Vec<u8>) {
            // Mostly small counters (cheap to reject), now and then far past the skip limit.
            let counter = |rng: &mut StdRng| {
                if rng.gen_ratio(1, 12) {
                    rng.r#gen::<u32>()
                } else {
                    rng.gen_range(0..40)
                }
            };
            let random_header = |rng: &mut StdRng| RatchetHeader {
                ratchet_key: rng.r#gen(),
                previous_chain_length: counter(rng),
                message_number: counter(rng),
                pq: None,
            };
            let mut random_ct = vec![0u8; rng.gen_range(0..80)];
            rng.fill(&mut random_ct[..]);
            if known.is_empty() {
                return (random_header(rng), random_ct, b"aad".to_vec());
            }
            let base = known[rng.gen_range(0..known.len())];
            let mut header = base.header.clone();
            let mut ct = base.ct.clone();
            let mut aad = b"aad".to_vec();
            match rng.gen_range(0..6) {
                0 => return (random_header(rng), random_ct, aad),
                1 => {
                    let i = rng.gen_range(0..ct.len());
                    ct[i] ^= 1 << rng.gen_range(0..8);
                }
                2 => {
                    header.message_number =
                        header.message_number.wrapping_add(1 + counter(rng) / 2);
                }
                3 => header.ratchet_key = rng.r#gen(),
                4 => {
                    header.ratchet_key = rng.r#gen();
                    header.previous_chain_length = counter(rng);
                }
                _ => aad = b"other".to_vec(),
            }
            (header, ct, aad)
        }

        for seed in 0..8u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let (mut alice, mut bob) = setup_session_pair();
            // In flight to Bob / to Alice, and what each has already consumed.
            let mut flights: [Vec<Flight>; 2] = [Vec::new(), Vec::new()];
            let mut consumed: [Vec<Flight>; 2] = [Vec::new(), Vec::new()];
            let mut counter = 0u32;

            for step in 0..500 {
                let draining = step >= 420;
                let to_bob = rng.gen_bool(0.5);
                let dir = if to_bob { 0 } else { 1 };
                let (sender, receiver) = if to_bob {
                    (&mut alice, &mut bob)
                } else {
                    (&mut bob, &mut alice)
                };
                match rng.gen_range(0..10) {
                    0..=3 if !draining => {
                        counter += 1;
                        let pt = counter.to_be_bytes().to_vec();
                        // Bob cannot send before he has received anything.
                        if let Ok((header, ct)) = sender.encrypt(&pt, b"aad") {
                            flights[dir].push(Flight { header, ct, pt });
                        }
                    }
                    4..=6 => {
                        let known: Vec<&Flight> =
                            flights[dir].iter().chain(consumed[dir].iter()).collect();
                        let (header, ct, aad) = garbage(&mut rng, &known);
                        assert_rejected_unchanged(receiver, &header, &ct, &aad);
                    }
                    _ => {
                        if flights[dir].is_empty() {
                            continue;
                        }
                        // Any in-flight message: out-of-order delivery included.
                        let i = rng.gen_range(0..flights[dir].len());
                        let f = flights[dir].swap_remove(i);
                        assert_eq!(
                            receiver.decrypt(&f.header, &f.ct, b"aad").unwrap(),
                            f.pt,
                            "seed {seed} step {step}"
                        );
                        // And a replay of it right away.
                        assert_rejected_unchanged(receiver, &f.header, &f.ct, b"aad");
                        consumed[dir].push(f);
                    }
                }
            }
            for (dir, receiver) in [(0, &mut bob), (1, &mut alice)] {
                while let Some(f) = flights[dir].pop() {
                    assert_eq!(receiver.decrypt(&f.header, &f.ct, b"aad").unwrap(), f.pt);
                }
            }
            assert_conversation_continues(&mut alice, &mut bob);
        }
    }

    // ── The whole ratchet header is authenticated (RCP-002-MUST-042) ───

    #[test]
    fn aad_is_the_encoded_header_then_the_extra_aad() {
        let header = RatchetHeader {
            ratchet_key: [0xAB; 32],
            previous_chain_length: 0x0102_0304,
            message_number: 0x0A0B_0C0D,
            pq: None,
        };
        let aad = build_aad(&header, b"extra");
        assert_eq!(aad.len(), HEADER_AAD_LEN + 5);
        assert_eq!(aad[..32], [0xAB; 32]);
        assert_eq!(aad[32..36], [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(aad[36..40], [0x0A, 0x0B, 0x0C, 0x0D]);
        assert_eq!(&aad[40..], b"extra");
        assert_eq!(build_aad(&header, &[]).len(), HEADER_AAD_LEN);
    }

    /// Alice's first message of a new sending chain, with a late message of her previous
    /// chain still in flight: `(late, first_of_new_chain)`. The new header's
    /// `previous_chain_length` is 3 and Bob has received one message of that chain.
    #[allow(clippy::type_complexity)]
    fn new_chain_with_a_late_message(
        alice: &mut DoubleRatchetSession,
        bob: &mut DoubleRatchetSession,
    ) -> ((RatchetHeader, Vec<u8>), (RatchetHeader, Vec<u8>)) {
        let (h, ct) = alice.encrypt(b"a0", b"aad").unwrap();
        bob.decrypt(&h, &ct, b"aad").unwrap();
        let _lost = alice.encrypt(b"a1", b"aad").unwrap();
        let late = alice.encrypt(b"late", b"aad").unwrap();
        let (h, ct) = bob.encrypt(b"b", b"aad").unwrap();
        alice.decrypt(&h, &ct, b"aad").unwrap();
        let first = alice.encrypt(b"new chain", b"aad").unwrap();
        assert_ne!(first.0.ratchet_key, late.0.ratchet_key);
        assert_eq!(first.0.previous_chain_length, 3);
        assert_eq!(first.0.message_number, 0);
        (late, first)
    }

    #[test]
    fn altered_previous_chain_length_is_rejected() {
        let (mut alice, mut bob) = established_pair();
        let ((h_late, ct_late), (h_new, ct_new)) =
            new_chain_with_a_late_message(&mut alice, &mut bob);

        // Raised: Bob would derive and store keys for messages that do not exist. Lowered:
        // he would close the previous chain early and lose the late message.
        for pn in [4, 5, 900, MAX_SKIP, u32::MAX, 2, 1, 0] {
            let mut altered = h_new.clone();
            altered.previous_chain_length = pn;
            assert_rejected_unchanged(&mut bob, &altered, &ct_new, b"aad");
        }
        assert!(bob.skipped_keys.is_empty());

        assert_eq!(bob.decrypt(&h_new, &ct_new, b"aad").unwrap(), b"new chain");
        // Exactly the two messages of the previous chain Bob has not seen.
        assert_eq!(bob.skipped_keys.len(), 2);
        assert_eq!(bob.decrypt(&h_late, &ct_late, b"aad").unwrap(), b"late");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn altered_message_number_or_ratchet_key_is_rejected() {
        let (mut alice, mut bob) = established_pair();
        let (_, (h_new, ct_new)) = new_chain_with_a_late_message(&mut alice, &mut bob);

        for n in [1, 2, 700, u32::MAX] {
            let mut altered = h_new.clone();
            altered.message_number = n;
            assert_rejected_unchanged(&mut bob, &altered, &ct_new, b"aad");
        }
        for byte in [0, 7, 8, 31] {
            let mut altered = h_new.clone();
            altered.ratchet_key[byte] ^= 0x01;
            assert_rejected_unchanged(&mut bob, &altered, &ct_new, b"aad");
        }

        assert_eq!(bob.decrypt(&h_new, &ct_new, b"aad").unwrap(), b"new chain");
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn altered_header_of_a_skipped_message_is_rejected() {
        let (mut alice, mut bob) = established_pair();
        let (h1, ct1) = alice.encrypt(b"one", b"aad").unwrap();
        let (h2, ct2) = alice.encrypt(b"two", b"aad").unwrap();
        assert_eq!(bob.decrypt(&h2, &ct2, b"aad").unwrap(), b"two");
        assert_eq!(bob.skipped_keys.len(), 1);

        // The stored key is found by (ratchet key, message number) alone; the previous chain
        // length must still be the sender's.
        for pn in [
            h1.previous_chain_length + 1,
            h1.previous_chain_length.wrapping_sub(1),
            u32::MAX,
        ] {
            let mut altered = h1.clone();
            altered.previous_chain_length = pn;
            assert_rejected_unchanged(&mut bob, &altered, &ct1, b"aad");
        }
        assert_eq!(bob.skipped_keys.len(), 1);

        assert_eq!(bob.decrypt(&h1, &ct1, b"aad").unwrap(), b"one");
        assert!(bob.skipped_keys.is_empty());
        assert_conversation_continues(&mut alice, &mut bob);
    }

    // ── Skipped message keys: bounded, oldest evicted (RCP-002-MUST-043, -044) ──

    /// Alice sends `gap` messages that never arrive and one that does, so Bob stores `gap`
    /// skipped keys. Returns the lost messages.
    fn lose(
        alice: &mut DoubleRatchetSession,
        bob: &mut DoubleRatchetSession,
        gap: u32,
    ) -> Vec<(RatchetHeader, Vec<u8>)> {
        let lost: Vec<_> = (0..gap)
            .map(|_| alice.encrypt(b"lost", &[]).unwrap())
            .collect();
        let (h, ct) = alice.encrypt(b"arrives", &[]).unwrap();
        assert_eq!(bob.decrypt(&h, &ct, &[]).unwrap(), b"arrives");
        lost
    }

    #[test]
    fn stored_skipped_keys_never_make_the_session_refuse_a_message() {
        let (mut alice, mut bob) = established_pair();
        let first = lose(&mut alice, &mut bob, MAX_SKIP);
        assert_eq!(bob.skipped_keys.len(), MAX_SKIP as usize);

        // A full MAX_SKIP gap again, with MAX_SKIP keys already stored.
        let second = lose(&mut alice, &mut bob, MAX_SKIP);
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED);

        // At the cap: every further skipped key evicts the oldest one.
        let third = lose(&mut alice, &mut bob, 3);
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED);
        for (h, ct) in &first[..3] {
            assert_rejected_unchanged(&mut bob, h, ct, &[]);
        }
        let (h, ct) = &first[3];
        assert_eq!(bob.decrypt(h, ct, &[]).unwrap(), b"lost");
        for (h, ct) in [&first[999], &second[0], &second[999], &third[0], &third[2]] {
            assert_eq!(bob.decrypt(h, ct, &[]).unwrap(), b"lost");
        }
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED - 6);
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn eviction_takes_the_oldest_key_first_across_chains() {
        let (mut alice, mut bob) = established_pair();
        let old_chain = lose(&mut alice, &mut bob, 600);
        // A round trip: Alice moves to a new sending chain.
        let (h, ct) = bob.encrypt(b"b", &[]).unwrap();
        alice.decrypt(&h, &ct, &[]).unwrap();
        let mid_chain = lose(&mut alice, &mut bob, 900);
        assert_ne!(mid_chain[0].0.ratchet_key, old_chain[0].0.ratchet_key);
        let (h, ct) = bob.encrypt(b"b", &[]).unwrap();
        alice.decrypt(&h, &ct, &[]).unwrap();
        let new_chain = lose(&mut alice, &mut bob, 900);

        // 2400 keys were skipped: the 400 oldest, all of the oldest chain, are gone.
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED);
        let stored: Vec<_> = bob
            .skipped_keys
            .iter()
            .map(|k| (k.ratchet_key, k.message_number))
            .collect();
        let expected: Vec<_> = old_chain[400..]
            .iter()
            .chain(&mid_chain)
            .chain(&new_chain)
            .map(|(h, _)| (h.ratchet_key, h.message_number))
            .collect();
        assert!(stored == expected, "stored keys are not oldest-first");

        let (h, ct) = &old_chain[399];
        assert_rejected_unchanged(&mut bob, h, ct, &[]);
        for (h, ct) in [&old_chain[400], &mid_chain[0], &new_chain[899]] {
            assert_eq!(bob.decrypt(h, ct, &[]).unwrap(), b"lost");
        }
        assert_conversation_continues(&mut alice, &mut bob);
    }

    #[test]
    fn export_import_keeps_the_eviction_order() {
        let (mut alice, mut bob) = established_pair();
        let first = lose(&mut alice, &mut bob, MAX_SKIP);
        let (h, ct) = bob.encrypt(b"b", &[]).unwrap();
        alice.decrypt(&h, &ct, &[]).unwrap();
        let second = lose(&mut alice, &mut bob, MAX_SKIP);
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED);

        let exported = bob.export_bytes();
        let mut restored = DoubleRatchetSession::import_bytes(&exported).unwrap();
        assert!(snapshot(&restored) == snapshot(&bob));
        assert_eq!(restored.export_bytes(), exported);

        // The restored session evicts the same key the original would: the oldest.
        let third = lose(&mut alice, &mut restored, 1);
        assert_eq!(restored.skipped_keys.len(), MAX_STORED_SKIPPED);
        let (h, ct) = &first[0];
        assert_rejected_unchanged(&mut restored, h, ct, &[]);
        for (h, ct) in [&first[1], &second[999], &third[0]] {
            assert_eq!(restored.decrypt(h, ct, &[]).unwrap(), b"lost");
        }
        assert_conversation_continues(&mut alice, &mut restored);
    }

    #[test]
    fn import_refuses_more_skipped_keys_than_the_cap() {
        let (mut alice, mut bob) = established_pair();
        lose(&mut alice, &mut bob, MAX_SKIP);
        lose(&mut alice, &mut bob, MAX_SKIP);
        let exported = bob.export_bytes();
        const ENTRY: usize = 32 + 4 + 32;
        let count_at = exported.len() - MAX_STORED_SKIPPED * ENTRY - 4;
        assert_eq!(
            exported[count_at..count_at + 4],
            (MAX_STORED_SKIPPED as u32).to_be_bytes()
        );

        // One well-formed entry too many.
        let mut over = exported.clone();
        over.extend_from_slice(&[0x55; ENTRY]);
        over[count_at..count_at + 4]
            .copy_from_slice(&(MAX_STORED_SKIPPED as u32 + 1).to_be_bytes());
        assert!(DoubleRatchetSession::import_bytes(&over).is_err());
        assert!(DoubleRatchetSession::import_bytes(&exported).is_ok());
    }

    fn skipped(n: u32) -> SkippedKey {
        SkippedKey {
            ratchet_key: [n as u8; 32],
            message_number: n,
            message_key: [0xC0 | n as u8; 32],
        }
    }

    fn stored_numbers(s: &DoubleRatchetSession) -> Vec<u32> {
        s.skipped_keys.iter().map(|k| k.message_number).collect()
    }

    #[test]
    fn erase_skipped_keeps_the_order_of_the_others() {
        let (_, mut bob) = setup_session_pair();
        for n in 1..=6 {
            bob.store_skipped(skipped(n));
        }
        bob.erase_skipped(2);
        assert_eq!(stored_numbers(&bob), [1, 2, 4, 5, 6]);
        bob.erase_skipped(4);
        assert_eq!(stored_numbers(&bob), [1, 2, 4, 5]);
        bob.erase_skipped(0);
        assert_eq!(stored_numbers(&bob), [2, 4, 5]);
        bob.erase_skipped(3); // out of range: nothing to erase
        assert_eq!(stored_numbers(&bob), [2, 4, 5]);
        // The survivors still carry their own keys.
        for key in &bob.skipped_keys {
            let n = key.message_number;
            assert_eq!(key.ratchet_key, [n as u8; 32]);
            assert_eq!(key.message_key, [0xC0 | n as u8; 32]);
        }
    }

    #[test]
    fn store_skipped_evicts_the_oldest_at_the_cap() {
        let (_, mut bob) = setup_session_pair();
        for n in 0..MAX_STORED_SKIPPED as u32 + 5 {
            bob.store_skipped(skipped(n));
        }
        assert_eq!(bob.skipped_keys.len(), MAX_STORED_SKIPPED);
        assert_eq!(bob.skipped_keys.front().unwrap().message_number, 5);
        assert_eq!(
            bob.skipped_keys.back().unwrap().message_number,
            MAX_STORED_SKIPPED as u32 + 4
        );
    }

    #[test]
    fn erased_skipped_key_is_zeroized_in_place() {
        let mut key = skipped(9);
        key.zeroize();
        assert_eq!(key.ratchet_key, [0; 32]);
        assert_eq!(key.message_number, 0);
        assert_eq!(key.message_key, [0; 32]);

        // The slot an evicted key occupied holds zeros afterwards, not the key.
        const SIZE: usize = std::mem::size_of::<SkippedKey>();
        let (_, mut bob) = setup_session_pair();
        for n in 1..=4 {
            bob.store_skipped(skipped(n));
        }
        let slot = bob.skipped_keys.front().unwrap() as *const SkippedKey as *const [u8; SIZE];
        // SAFETY: the slot stays inside the queue's allocation (erasing never reallocates)
        // and any byte pattern is a valid `[u8; SIZE]`.
        assert_ne!(unsafe { std::ptr::read_volatile(slot) }, [0u8; SIZE]);
        bob.erase_skipped(0);
        assert_eq!(unsafe { std::ptr::read_volatile(slot) }, [0u8; SIZE]);
        assert_eq!(stored_numbers(&bob), [2, 3, 4]);
    }

    // ── Counter limits ──────────────────────────────────────────────────
    //
    // A chain carries `MAX_CHAIN_LENGTH` messages (RCP-002-MUST-045 to MUST-048). At the
    // limit the session refuses to send and to receive; no counter comes near the end of
    // its `u32`.

    /// A pair whose Alice-to-Bob chain is established and has one message number left.
    fn pair_near_the_counter_limit() -> (DoubleRatchetSession, DoubleRatchetSession) {
        let (mut alice, mut bob) = setup_session_pair();
        let (h, c) = alice.encrypt(b"first", &[]).unwrap();
        assert_eq!(bob.decrypt(&h, &c, &[]).unwrap(), b"first");
        alice.send_n = MAX_CHAIN_LENGTH - 1;
        bob.recv_n = MAX_CHAIN_LENGTH - 1;
        (alice, bob)
    }

    #[test]
    fn encrypt_refuses_at_the_send_counter_limit() {
        let (mut alice, mut bob) = pair_near_the_counter_limit();

        // The last message number a chain may use.
        let (header, ct) = alice.encrypt(b"last", &[]).unwrap();
        assert_eq!(header.message_number, MAX_CHAIN_LENGTH - 1);
        assert_eq!(alice.send_n, MAX_CHAIN_LENGTH);

        // At the limit: an error, and the session is exactly what it was.
        let before = snapshot(&alice);
        assert!(alice.encrypt(b"one too many", &[]).is_err());
        assert!(alice.encrypt(b"still", &[]).is_err());
        assert_eq!(snapshot(&alice), before);

        // The last message decrypts, and a reply (a DH ratchet step, which starts a new
        // sending chain at 0) puts the sender back in business.
        assert_eq!(bob.decrypt(&header, &ct, &[]).unwrap(), b"last");
        assert_eq!(bob.recv_n, MAX_CHAIN_LENGTH);
        let (h, c) = bob.encrypt(b"reply", &[]).unwrap();
        assert_eq!(alice.decrypt(&h, &c, &[]).unwrap(), b"reply");
        assert_eq!(alice.previous_send_n, MAX_CHAIN_LENGTH);
        let (h, c) = alice.encrypt(b"again", &[]).unwrap();
        assert_eq!(h.message_number, 0);
        assert_eq!(bob.decrypt(&h, &c, &[]).unwrap(), b"again");
    }

    #[test]
    fn decrypt_refuses_a_message_number_at_the_limit() {
        let (mut alice, mut bob) = pair_near_the_counter_limit();
        let (last, last_ct) = alice.encrypt(b"last", &[]).unwrap();

        // What a sender that ignores the limit would emit next: message number
        // `MAX_CHAIN_LENGTH` under the next key of the same chain.
        let ratchet_pub = alice.our_ratchet_public_key().unwrap();
        let message_key =
            DoubleRatchetSession::chain_ratchet(alice.send_chain_key.as_mut().unwrap()).unwrap();
        let header = RatchetHeader {
            ratchet_key: ratchet_pub,
            previous_chain_length: 0,
            message_number: MAX_CHAIN_LENGTH,
            pq: None,
        };
        let ct = ChaCha20Poly1305Cipher::new(&message_key)
            .unwrap()
            .encrypt(
                &DoubleRatchetSession::build_nonce(&ratchet_pub, MAX_CHAIN_LENGTH),
                b"wrapped",
                &build_aad(&header, &[]),
            )
            .unwrap();

        let before = snapshot(&bob);
        assert!(bob.decrypt(&header, &ct, &[]).is_err());
        assert_eq!(snapshot(&bob), before);
        assert_eq!(bob.decrypt(&last, &last_ct, &[]).unwrap(), b"last");
    }

    #[test]
    fn decrypt_refuses_a_previous_chain_length_past_the_limit() {
        let (mut alice, mut bob) = established_pair();
        let (h, ct) = alice.encrypt(b"genuine", b"aad").unwrap();
        for pn in [MAX_CHAIN_LENGTH + 1, u32::MAX] {
            let mut forged = h.clone();
            forged.previous_chain_length = pn;
            let before = snapshot(&bob);
            assert!(matches!(
                bob.decrypt(&forged, &ct, b"aad"),
                Err(CryptoError::CounterOutOfRange { .. })
            ));
            assert_eq!(snapshot(&bob), before);
        }
        assert_eq!(bob.decrypt(&h, &ct, b"aad").unwrap(), b"genuine");
    }

    #[test]
    fn import_refuses_counters_past_the_limit() {
        let (alice, _bob) = established_pair();
        let good = alice.export_bytes();
        assert!(DoubleRatchetSession::import_bytes(&good).is_ok());
        // All four optional fields are present: the three counters start at a fixed offset.
        let counters = 1 + 32 + 4 * 33;
        for field in 0..3 {
            let at = counters + field * 4;
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&(MAX_CHAIN_LENGTH + 1).to_be_bytes());
            assert!(matches!(
                DoubleRatchetSession::import_bytes(&bad),
                Err(CryptoError::CounterOutOfRange { .. })
            ));
            let mut edge = good.clone();
            edge[at..at + 4].copy_from_slice(&MAX_CHAIN_LENGTH.to_be_bytes());
            assert!(DoubleRatchetSession::import_bytes(&edge).is_ok());
        }
    }
}

#[cfg(test)]
mod contributory_tests {
    use super::*;

    /// Security review I-4: a ratchet key of low order (an all-zero DH output) is refused at
    /// initialisation and at a DH ratchet step, and the step changes nothing (RCP-002-MUST-041).
    #[test]
    fn a_low_order_ratchet_key_is_refused() {
        let zero = [0u8; 32];
        assert!(matches!(
            DoubleRatchetSession::initialize_initiator([7u8; 32], &zero),
            Err(CryptoError::RatchetError { .. })
        ));
        // A message whose header names a low-order ratchet key: the DH step is refused
        // before the AEAD is tried, and the receiving session is as it was.
        let bob_secret = crate::random_x25519_secret();
        let bob_pub = *PublicKey::from(&bob_secret).as_bytes();
        let mut alice = DoubleRatchetSession::initialize_initiator([7u8; 32], &bob_pub).unwrap();
        let mut bob = DoubleRatchetSession::initialize_responder([7u8; 32], bob_secret).unwrap();
        let (h, c) = alice.encrypt(b"hello", &[]).unwrap();
        bob.decrypt(&h, &c, &[]).unwrap();
        let (mut h2, c2) = bob.encrypt(b"back", &[]).unwrap();
        h2.ratchet_key = zero;
        let before = alice.export_bytes();
        assert!(matches!(
            alice.decrypt(&h2, &c2, &[]),
            Err(CryptoError::RatchetError { .. })
        ));
        assert_eq!(
            &*alice.export_bytes(),
            &*before,
            "a refused step leaves the session as it was"
        );
    }
}
