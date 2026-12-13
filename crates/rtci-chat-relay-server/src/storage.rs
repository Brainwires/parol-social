//! Store-and-forward buffer for relay messages destined to offline peers.
//!
//! Pulled out of `main.rs` as part of the #58 refactor: per-peer bounded
//! buffer with count, size, and TTL eviction.
//!
//! The buffer is per **account** (RCP-014-MUST-065): every frame queued for any
//! device of a PeerId shares that PeerId's budget. A frame may be queued for
//! one device (`to_device`, RCP-014-MUST-057) or for the account (no
//! `to_device`, MUST-058); a device that registers drains the account's frames
//! and its own, and leaves those of its siblings.

use rand::RngCore;
use rand::rngs::OsRng;
use rtci_chat_crypto::Aead;
use rtci_chat_crypto::aead::ChaCha20Poly1305Cipher;
use rtci_chat_crypto::sealed_sender::{
    DeliveryAuthToken, DeliveryAuthVerifier, MAX_DELIVERY_AUTH_VERIFIERS, SealedEnvelope,
};
use rtci_chat_protocol::address::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of buffered messages per offline peer.
pub const MAX_STORED_MESSAGES_PER_PEER: usize = 256;
/// Maximum total size of buffered messages per peer (4 MB).
pub const MAX_STORED_BUFFER_SIZE: usize = 4 * 1024 * 1024;
/// Time-to-live for buffered messages (24 hours).
pub const MESSAGE_TTL: Duration = Duration::from_secs(86400);
/// Maximum number of distinct recipients with buffered messages. The
/// recipient id is never checked to exist, so without this bound a client
/// could open unlimited fake mailboxes.
pub const MAX_STORED_RECIPIENTS: usize = 4096;
/// Maximum bytes buffered across all recipients (64 MB).
pub const MAX_STORED_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Outcome of [`RelayMessageStore::store`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOutcome {
    /// Buffered for the recipient.
    Stored,
    /// Refused: the frame alone exceeds the per-recipient size cap.
    TooLarge,
    /// Refused: the store is at its recipient or total-bytes ceiling.
    Full,
}

/// A JSON message buffered for an offline peer, with metadata for TTL / eviction.
struct BufferedRelayMessage {
    json: String,
    /// The device the frame is for; `None` for any device of the account.
    device: Option<[u8; 32]>,
    stored_at: std::time::Instant,
    size: usize,
}

/// Store-and-forward buffer keyed by `PeerId`; payloads are stored as JSON
/// strings so they can be forwarded verbatim to browser WebSocket clients.
pub struct RelayMessageStore {
    buffers: HashMap<PeerId, Vec<BufferedRelayMessage>>,
    total_bytes: usize,
    max_recipients: usize,
    max_total_bytes: usize,
}

impl Default for RelayMessageStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayMessageStore {
    pub fn new() -> Self {
        Self::with_limits(MAX_STORED_RECIPIENTS, MAX_STORED_TOTAL_BYTES)
    }

    /// A store with explicit global ceilings (tests use small ones).
    pub fn with_limits(max_recipients: usize, max_total_bytes: usize) -> Self {
        Self {
            buffers: HashMap::new(),
            total_bytes: 0,
            max_recipients,
            max_total_bytes,
        }
    }

    /// Bytes buffered across all recipients.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Number of recipients with buffered messages.
    pub fn recipients(&self) -> usize {
        self.buffers.len()
    }

    /// Buffer a JSON message for `peer`. Evicts oldest messages when the
    /// per-peer count or size limit is exceeded. Refuses a frame larger than
    /// the per-peer size cap, a new recipient once [`MAX_STORED_RECIPIENTS`]
    /// mailboxes exist, and any frame that would push the store past
    /// [`MAX_STORED_TOTAL_BYTES`].
    pub fn store(&mut self, peer: PeerId, msg: String) -> StoreOutcome {
        self.store_for(peer, None, msg)
    }

    /// [`Self::store`] for one device of `peer` (`Some`) or for whichever of
    /// its devices registers first (`None`). The budget is the account's
    /// either way (RCP-014-MUST-065).
    pub fn store_for(
        &mut self,
        peer: PeerId,
        device: Option<[u8; 32]>,
        msg: String,
    ) -> StoreOutcome {
        let size = msg.len();
        if size > MAX_STORED_BUFFER_SIZE {
            return StoreOutcome::TooLarge;
        }
        if !self.buffers.contains_key(&peer) && self.buffers.len() >= self.max_recipients {
            return StoreOutcome::Full;
        }
        if self.total_bytes + size > self.max_total_bytes {
            return StoreOutcome::Full;
        }
        let buffer = self.buffers.entry(peer).or_default();
        let mut freed = 0usize;

        let mut evicted_count = 0usize;
        while buffer.len() >= MAX_STORED_MESSAGES_PER_PEER {
            freed += buffer.remove(0).size;
            evicted_count += 1;
        }
        if evicted_count > 0 {
            tracing::debug!(
                peer = ?peer,
                evicted = evicted_count,
                "evicted oldest messages — per-peer count cap"
            );
        }

        let mut total_size: usize = buffer.iter().map(|m| m.size).sum();
        let mut evicted_size = 0usize;
        while total_size + size > MAX_STORED_BUFFER_SIZE && !buffer.is_empty() {
            let m = buffer.remove(0);
            total_size -= m.size;
            freed += m.size;
            evicted_size += 1;
        }
        if evicted_size > 0 {
            tracing::debug!(
                peer = ?peer,
                evicted = evicted_size,
                "evicted oldest messages — per-peer size cap"
            );
        }

        buffer.push(BufferedRelayMessage {
            json: msg,
            device,
            stored_at: std::time::Instant::now(),
            size,
        });
        self.total_bytes = self.total_bytes - freed + size;
        StoreOutcome::Stored
    }

    /// Retrieve and drain the messages buffered for `peer` as an account
    /// (none queued for a particular device).
    pub fn retrieve(&mut self, peer: &PeerId) -> Vec<String> {
        self.retrieve_for(peer, None)
    }

    /// Retrieve and drain what a device of `peer` receives on registering:
    /// the frames queued for the account and those queued for `device`
    /// (`None`: the unnamed device of RCP-014-MUST-056, which has no frames of
    /// its own). Frames queued for the account's other devices stay.
    pub fn retrieve_for(&mut self, peer: &PeerId, device: Option<&[u8; 32]>) -> Vec<String> {
        let Some(buffer) = self.buffers.get_mut(peer) else {
            return Vec::new();
        };
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(buffer)
            .into_iter()
            .partition(|m| m.device.is_none() || m.device.as_ref() == device);
        if rest.is_empty() {
            self.buffers.remove(peer);
        } else {
            *buffer = rest;
        }
        self.total_bytes -= mine.iter().map(|m| m.size).sum::<usize>();
        mine.into_iter().map(|m| m.json).collect()
    }

    /// Remove messages older than [`MESSAGE_TTL`]. Returns the number of
    /// expired messages removed.
    pub fn expire(&mut self) -> usize {
        let now = std::time::Instant::now();
        let mut expired = 0;

        let mut freed = 0usize;
        for buffer in self.buffers.values_mut() {
            let before = buffer.len();
            buffer.retain(|m| {
                let keep = now.duration_since(m.stored_at) < MESSAGE_TTL;
                if !keep {
                    freed += m.size;
                }
                keep
            });
            expired += before - buffer.len();
        }
        self.total_bytes -= freed;

        self.buffers.retain(|_, v| !v.is_empty());

        expired
    }
}

// ── RCP-016 Hardened Store-and-Forward Sealed Mailbox ─────────────────────────

/// Maximum wire size of a single sealed envelope admitted by the hardened mailbox (RCP-016 §8.4).
/// Largest valid 16384-byte bucket `SealedEnvelope` is 18,042 bytes.
pub const MAX_SEALED_ENVELOPE_BYTES: usize = 18_432;
/// Maximum queued sealed envelopes per mailbox (oldest evicted on overflow; RCP-016 §8.4).
pub const MAX_SEALED_MESSAGES_PER_MAILBOX: usize = 256;
/// Maximum queued sealed envelope bytes per mailbox (4 MiB; RCP-016 §8.4).
pub const MAX_SEALED_BYTES_PER_MAILBOX: usize = 4 * 1024 * 1024;
/// Maximum distinct active sealed mailboxes globally (RCP-016 §8.4).
pub const MAX_SEALED_MAILBOXES: usize = 4_096;
/// Maximum queued sealed envelope bytes globally across all mailboxes (64 MiB; RCP-016 §8.4).
pub const MAX_SEALED_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Minimum clamped TTL for sealed mailbox entries: 1 minute in milliseconds (RCP-016 §8.4).
pub const MIN_SEALED_TTL_MS: u64 = 60_000;
/// Default TTL for sealed mailbox entries: 7 days in milliseconds (RCP-016 §8.4).
pub const DEFAULT_SEALED_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Maximum clamped TTL for sealed mailbox entries: 7 days in milliseconds (RCP-016 §8.4).
pub const MAX_SEALED_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Magic header for encrypted-at-rest durable mailbox snapshots (RCP-016 §8.6).
pub const SEALED_MAILBOX_FILE_MAGIC: &[u8; 8] = b"RCP16MBX";
/// Format version for encrypted-at-rest durable mailbox snapshots (RCP-016 §8.6).
pub const SEALED_MAILBOX_FILE_VERSION: u8 = 0x01;

static PERSIST_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Configuration bounds for [`SealedMailboxStore`] (RCP-016 §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedMailboxConfig {
    /// Max queued envelopes per mailbox before oldest eviction.
    pub max_messages_per_mailbox: usize,
    /// Max queued bytes per mailbox before oldest eviction.
    pub max_bytes_per_mailbox: usize,
    /// Max distinct active mailboxes globally.
    pub max_mailboxes: usize,
    /// Max total queued bytes across all mailboxes globally.
    pub max_total_bytes: usize,
    /// Default message TTL in milliseconds (clamped to `[MIN_SEALED_TTL_MS, MAX_SEALED_TTL_MS]`).
    pub default_ttl_ms: u64,
}

impl Default for SealedMailboxConfig {
    fn default() -> Self {
        Self {
            max_messages_per_mailbox: MAX_SEALED_MESSAGES_PER_MAILBOX,
            max_bytes_per_mailbox: MAX_SEALED_BYTES_PER_MAILBOX,
            max_mailboxes: MAX_SEALED_MAILBOXES,
            max_total_bytes: MAX_SEALED_TOTAL_BYTES,
            default_ttl_ms: DEFAULT_SEALED_TTL_MS,
        }
    }
}

/// Outcome of [`SealedMailboxStore::submit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedStoreOutcome {
    /// Envelope validated and queued for `mailbox_target`.
    Stored,
    /// Refused: mailbox requires a [`DeliveryAuthToken`] matching a registered verifier
    /// (RCP-016-MUST-019).
    Unauthorized,
    /// Refused: outer `SealedEnvelope` wire framing failed validation (RCP-016-MUST-018).
    InvalidEnvelope,
    /// Refused: envelope exceeds [`MAX_SEALED_ENVELOPE_BYTES`] or per-mailbox byte limit.
    TooLarge,
    /// Refused: store is at its global mailbox count or total-bytes cap (RCP-016-MUST-020).
    Full,
}

/// Aggregate operational statistics for [`SealedMailboxStore`] (RCP-016-SHOULD-003).
///
/// Intentionally omits per-`mailbox_target` or sender-identifying telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedMailboxStats {
    /// Number of mailboxes currently holding at least one queued envelope.
    pub active_mailboxes: usize,
    /// Total queued sealed envelopes across all mailboxes.
    pub total_messages: usize,
    /// Total queued envelope bytes across all mailboxes.
    pub total_bytes: usize,
    /// Number of mailboxes with `DeliveryAuthToken` verifier protection configured.
    pub protected_mailboxes: usize,
}

/// Errors produced by [`SealedMailboxStore`] operations (verifier limits or durable storage I/O).
#[derive(Debug)]
pub enum SealedStorageError {
    /// More than [`MAX_DELIVERY_AUTH_VERIFIERS`] registered for a single mailbox.
    TooManyVerifiers { max: usize, got: usize },
    /// On-disk durable snapshot magic/version/CBOR structure is invalid.
    CorruptSnapshot(String),
    /// On-disk durable snapshot failed ChaCha20-Poly1305 authentication (tampered or wrong key).
    AuthenticationFailed,
    /// Underlying filesystem error while reading or atomically writing persistent state.
    Io(std::io::Error),
}

impl std::fmt::Display for SealedStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyVerifiers { max, got } => {
                write!(f, "too many delivery auth verifiers: max {max}, got {got}")
            }
            Self::CorruptSnapshot(reason) => write!(f, "corrupt sealed mailbox snapshot: {reason}"),
            Self::AuthenticationFailed => {
                write!(
                    f,
                    "sealed mailbox snapshot authentication failed (tampered or wrong key)"
                )
            }
            Self::Io(err) => write!(f, "sealed mailbox persistence I/O error: {err}"),
        }
    }
}

impl std::error::Error for SealedStorageError {}

impl From<std::io::Error> for SealedStorageError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// One queued opaque sealed envelope in memory.
///
/// Stores ZERO sender identity, `source_hint`, or `msg_type` (RCP-016-MUST-017) and zeroizes its
/// byte buffer automatically on drop (zero-on-pop / zero-on-expire / zero-on-evict;
/// RCP-016-MUST-021).
struct StoredSealedEnvelope {
    receipt_id: u64,
    envelope_bytes: Vec<u8>,
    stored_at_ms: u64,
    expires_at_ms: u64,
}

impl Drop for StoredSealedEnvelope {
    fn drop(&mut self) {
        self.envelope_bytes.zeroize();
    }
}

struct PersistentBacking {
    path: PathBuf,
    storage_key: Zeroizing<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct DurableMailboxSnapshot {
    version: u8,
    mailboxes: Vec<DurableMailboxRecord>,
    verifiers: Vec<DurableVerifierRecord>,
}

#[derive(Serialize, Deserialize)]
struct DurableMailboxRecord {
    #[serde(with = "serde_bytes")]
    mailbox_target: Vec<u8>,
    entries: Vec<DurableEnvelopeEntry>,
}

#[derive(Serialize, Deserialize)]
struct DurableEnvelopeEntry {
    #[serde(default)]
    receipt_id: u64,
    #[serde(with = "serde_bytes")]
    envelope_bytes: Vec<u8>,
    stored_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct DurableVerifierRecord {
    #[serde(with = "serde_bytes")]
    mailbox_target: Vec<u8>,
    verifiers: Vec<DeliveryAuthVerifier>,
}

/// Hardened opaque store-and-forward mailbox for RCP-016 `SealedEnvelope`s.
///
/// Enforces:
/// - Opaque storage only: `(mailbox_target, envelope_bytes, expires_at_ms)` with zero
///   `source_hint`, `sender_peer_id`, or `msg_type` stored or logged (RCP-016-MUST-017);
/// - Stateless outer wire-framing validation on submit (RCP-016-MUST-018);
/// - Optional per-mailbox [`DeliveryAuthToken`] verification in constant time against registered
///   `SHA-256` verifier digests (RCP-016-MUST-019);
/// - Per-mailbox and global quotas + clamped TTL expiry (RCP-016-MUST-020);
/// - Zero-on-pop and zero-on-expire memory hygiene (RCP-016-MUST-021);
/// - Optional ChaCha20-Poly1305 encrypted-at-rest atomic persistence across restarts
///   (RCP-016-MUST-022).
pub struct SealedMailboxStore {
    mailboxes: HashMap<[u8; 32], Vec<StoredSealedEnvelope>>,
    auth_verifiers: HashMap<[u8; 32], Vec<DeliveryAuthVerifier>>,
    total_bytes: usize,
    next_receipt_id: u64,
    config: SealedMailboxConfig,
    persistence: Option<PersistentBacking>,
}

impl Default for SealedMailboxStore {
    fn default() -> Self {
        Self::new()
    }
}

/// One peeked sealed envelope entry paired with its two-phase receipt ID.
pub type PeekedSealedEnvelope = (u64, Zeroizing<Vec<u8>>);

impl SealedMailboxStore {
    /// Create an in-memory hardened mailbox store with default RCP-016 §8.4 limits.
    pub fn new() -> Self {
        Self::with_config(SealedMailboxConfig::default())
    }

    /// Create an in-memory hardened mailbox store with custom resource limits.
    pub fn with_config(config: SealedMailboxConfig) -> Self {
        Self {
            mailboxes: HashMap::new(),
            auth_verifiers: HashMap::new(),
            total_bytes: 0,
            next_receipt_id: 1,
            config,
            persistence: None,
        }
    }

    /// Open or initialize an encrypted-at-rest persistent mailbox backed by `path`
    /// (RCP-016-MUST-022).
    ///
    /// If `path` already exists, authenticates and decrypts the snapshot with `storage_key`
    /// (rejecting tampering or wrong keys), loads registered verifier digests and non-expired
    /// envelopes, and immediately purges + zeroizes any messages that expired while offline.
    pub fn open_persistent(
        path: impl AsRef<Path>,
        mut storage_key: [u8; 32],
        config: SealedMailboxConfig,
        now_ms: u64,
    ) -> Result<Self, SealedStorageError> {
        let path = path.as_ref().to_path_buf();
        let key_wrap = Zeroizing::new(storage_key);
        storage_key.zeroize();

        let mut store = Self {
            mailboxes: HashMap::new(),
            auth_verifiers: HashMap::new(),
            total_bytes: 0,
            next_receipt_id: 1,
            config,
            persistence: Some(PersistentBacking {
                path: path.clone(),
                storage_key: key_wrap,
            }),
        };

        if path.exists() {
            let expired_on_load = store.load_snapshot(&path, now_ms)?;
            if expired_on_load > 0 {
                store.flush_if_persistent()?;
            }
        } else if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        Ok(store)
    }

    /// Register or replace the active [`DeliveryAuthVerifier`] digests for `mailbox_target`
    /// (up to [`MAX_DELIVERY_AUTH_VERIFIERS`]). Passing an empty vector removes token protection
    /// (open mailbox per RCP-016-MAY-002).
    pub fn set_auth_verifiers(
        &mut self,
        mailbox_target: [u8; 32],
        verifiers: Vec<DeliveryAuthVerifier>,
    ) -> Result<(), SealedStorageError> {
        if verifiers.len() > MAX_DELIVERY_AUTH_VERIFIERS {
            return Err(SealedStorageError::TooManyVerifiers {
                max: MAX_DELIVERY_AUTH_VERIFIERS,
                got: verifiers.len(),
            });
        }
        if verifiers.is_empty() {
            self.auth_verifiers.remove(&mailbox_target);
        } else {
            self.auth_verifiers.insert(mailbox_target, verifiers);
        }
        self.flush_if_persistent()?;
        Ok(())
    }

    /// Inspect registered verifier digests for `mailbox_target`, if protected.
    pub fn auth_verifiers(&self, mailbox_target: &[u8; 32]) -> Option<&[DeliveryAuthVerifier]> {
        self.auth_verifiers.get(mailbox_target).map(Vec::as_slice)
    }

    /// Return aggregate mailbox statistics (no per-mailbox or sender-identifying metadata;
    /// RCP-016-SHOULD-003).
    pub fn stats(&self) -> SealedMailboxStats {
        let total_messages = self.mailboxes.values().map(Vec::len).sum();
        SealedMailboxStats {
            active_mailboxes: self.mailboxes.len(),
            total_messages,
            total_bytes: self.total_bytes,
            protected_mailboxes: self.auth_verifiers.len(),
        }
    }

    /// Submit an opaque serialized `SealedEnvelope` to `mailbox_target` (RCP-016-MUST-017 through
    /// MUST-020).
    ///
    /// Takes ZERO sender identity, `source_hint`, or `msg_type`.
    pub fn submit(
        &mut self,
        mailbox_target: [u8; 32],
        mut envelope_bytes: Vec<u8>,
        auth_token: Option<&DeliveryAuthToken>,
        ttl_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<SealedStoreOutcome, SealedStorageError> {
        let size = envelope_bytes.len();
        if size > MAX_SEALED_ENVELOPE_BYTES || size > self.config.max_bytes_per_mailbox {
            envelope_bytes.zeroize();
            return Ok(SealedStoreOutcome::TooLarge);
        }

        // Stateless outer wire framing check (RCP-016-MUST-018).
        if SealedEnvelope::validate_outer_wire(&envelope_bytes, &mailbox_target).is_err() {
            envelope_bytes.zeroize();
            return Ok(SealedStoreOutcome::InvalidEnvelope);
        }

        // Per-mailbox DeliveryAuthToken check in constant time (RCP-016-MUST-019).
        if let Some(verifiers) = self.auth_verifiers.get(&mailbox_target) {
            let authorized = auth_token.is_some_and(|tok| tok.verify_against_any(verifiers));
            if !authorized {
                envelope_bytes.zeroize();
                return Ok(SealedStoreOutcome::Unauthorized);
            }
        }

        // Lazily purge expired entries before checking global bounds so stale entries never
        // falsely block fresh submissions.
        let expired = self.expire_in_memory(now_ms);

        let existing_mailbox = self.mailboxes.contains_key(&mailbox_target);
        if !existing_mailbox && self.mailboxes.len() >= self.config.max_mailboxes {
            envelope_bytes.zeroize();
            if expired > 0 {
                self.flush_if_persistent()?;
            }
            return Ok(SealedStoreOutcome::Full);
        }

        // Calculate bytes that would be freed by per-mailbox eviction so we do not mutate state
        // when even after eviction the global total-bytes cap would be exceeded.
        let planned_evictions = self.plan_per_mailbox_evictions(&mailbox_target, size);
        let projected_total = self.total_bytes - planned_evictions.freed_bytes + size;
        if projected_total > self.config.max_total_bytes {
            envelope_bytes.zeroize();
            if expired > 0 {
                self.flush_if_persistent()?;
            }
            return Ok(SealedStoreOutcome::Full);
        }

        let clamped_ttl = ttl_ms
            .unwrap_or(self.config.default_ttl_ms)
            .clamp(MIN_SEALED_TTL_MS, MAX_SEALED_TTL_MS);
        let expires_at_ms = now_ms.saturating_add(clamped_ttl);

        let receipt_id = self.next_receipt_id;
        self.next_receipt_id = self.next_receipt_id.wrapping_add(1).max(1);
        let queue = self.mailboxes.entry(mailbox_target).or_default();
        let mut freed = 0usize;
        for _ in 0..planned_evictions.count {
            let evicted = queue.remove(0);
            freed += evicted.envelope_bytes.len();
            // `evicted` drops here and zeroizes its buffer (RCP-016-MUST-021).
        }
        queue.push(StoredSealedEnvelope {
            receipt_id,
            envelope_bytes,
            stored_at_ms: now_ms,
            expires_at_ms,
        });
        self.total_bytes = self.total_bytes - freed + size;

        self.flush_if_persistent()?;

        tracing::debug!(
            active_mailboxes = self.mailboxes.len(),
            total_bytes = self.total_bytes,
            "sealed envelope queued"
        );
        Ok(SealedStoreOutcome::Stored)
    }

    /// Fetch and pop all non-expired opaque sealed envelopes queued for `mailbox_target`
    /// (RCP-016-MUST-020, MUST-021).
    ///
    /// Expired entries are purged and zeroized without being returned; returned entries are moved
    /// into [`Zeroizing<Vec<u8>>`] so the relay retains zero copies in memory or on disk.
    pub fn fetch(
        &mut self,
        mailbox_target: &[u8; 32],
        now_ms: u64,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, SealedStorageError> {
        let Some(mut entries) = self.mailboxes.remove(mailbox_target) else {
            return Ok(Vec::new());
        };
        let removed_bytes: usize = entries.iter().map(|e| e.envelope_bytes.len()).sum();
        self.total_bytes -= removed_bytes;

        let mut delivered = Vec::with_capacity(entries.len());
        for mut entry in entries.drain(..) {
            if now_ms < entry.expires_at_ms {
                let bytes = std::mem::take(&mut entry.envelope_bytes);
                delivered.push(Zeroizing::new(bytes));
            }
            // Any remaining (expired) entry drops here and zeroizes its buffer.
        }

        self.flush_if_persistent()?;

        tracing::debug!(
            active_mailboxes = self.mailboxes.len(),
            total_bytes = self.total_bytes,
            delivered = delivered.len(),
            "sealed mailbox drained"
        );
        Ok(delivered)
    }

    /// Two-phase receive (step 1): return `(receipt_id, envelope_bytes)` for all non-expired
    /// sealed envelopes queued for `mailbox_target` WITHOUT deleting them yet.
    ///
    /// Expired envelopes are purged and zeroized immediately (RCP-016-MUST-020, MUST-021).
    /// Call [`ack`](Self::ack) once the client has persisted the decrypted messages to delete
    /// and zeroize the delivered receipts.
    pub fn peek_with_ids(
        &mut self,
        mailbox_target: &[u8; 32],
        now_ms: u64,
    ) -> Result<Vec<PeekedSealedEnvelope>, SealedStorageError> {
        let mut expired = 0usize;
        let mut freed = 0usize;
        let mut out = Vec::new();
        let mut remove_empty = false;

        if let Some(queue) = self.mailboxes.get_mut(mailbox_target) {
            let before = queue.len();
            queue.retain(|entry| {
                let keep = now_ms < entry.expires_at_ms;
                if !keep {
                    freed += entry.envelope_bytes.len();
                }
                keep
            });
            expired = before - queue.len();
            for entry in queue.iter() {
                out.push((
                    entry.receipt_id,
                    Zeroizing::new(entry.envelope_bytes.clone()),
                ));
            }
            remove_empty = queue.is_empty();
        }
        if remove_empty {
            self.mailboxes.remove(mailbox_target);
        }
        self.total_bytes -= freed;
        if expired > 0 {
            self.flush_if_persistent()?;
        }
        Ok(out)
    }

    /// Two-phase receive (step 2): delete and zeroize the queued envelopes in `mailbox_target`
    /// whose receipt IDs are listed in `ids` (RCP-016-MUST-021).
    ///
    /// Returns the number of envelopes removed and zeroized.
    pub fn ack(
        &mut self,
        mailbox_target: &[u8; 32],
        ids: &[u64],
    ) -> Result<usize, SealedStorageError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let Some(queue) = self.mailboxes.get_mut(mailbox_target) else {
            return Ok(0);
        };
        let mut removed = 0usize;
        let mut freed = 0usize;
        queue.retain(|entry| {
            let acked = ids.contains(&entry.receipt_id);
            if acked {
                removed += 1;
                freed += entry.envelope_bytes.len();
            }
            // Dropped entries run `StoredSealedEnvelope::drop` and zeroize `envelope_bytes`.
            !acked
        });
        let empty = queue.is_empty();
        if empty {
            self.mailboxes.remove(mailbox_target);
        }
        self.total_bytes -= freed;
        if removed > 0 {
            self.flush_if_persistent()?;
            tracing::debug!(
                active_mailboxes = self.mailboxes.len(),
                total_bytes = self.total_bytes,
                acked = removed,
                "sealed mailbox receipts acknowledged and zeroized"
            );
        }
        Ok(removed)
    }

    /// Purge and zeroize all expired sealed envelopes across all mailboxes (`now_ms >= expires_at_ms`)
    /// and persist the cleaned snapshot if durable mode is active (RCP-016-MUST-020, MUST-021).
    pub fn expire(&mut self, now_ms: u64) -> Result<usize, SealedStorageError> {
        let expired = self.expire_in_memory(now_ms);
        if expired > 0 {
            self.flush_if_persistent()?;
            tracing::debug!(
                expired,
                active_mailboxes = self.mailboxes.len(),
                total_bytes = self.total_bytes,
                "expired sealed envelopes purged"
            );
        }
        Ok(expired)
    }

    fn expire_in_memory(&mut self, now_ms: u64) -> usize {
        let mut expired = 0usize;
        let mut freed = 0usize;
        for queue in self.mailboxes.values_mut() {
            let before = queue.len();
            queue.retain(|entry| {
                let keep = now_ms < entry.expires_at_ms;
                if !keep {
                    freed += entry.envelope_bytes.len();
                }
                keep
            });
            expired += before - queue.len();
        }
        self.total_bytes -= freed;
        self.mailboxes.retain(|_, q| !q.is_empty());
        expired
    }

    fn plan_per_mailbox_evictions(
        &self,
        mailbox_target: &[u8; 32],
        incoming_size: usize,
    ) -> PlannedEvictions {
        let Some(queue) = self.mailboxes.get(mailbox_target) else {
            return PlannedEvictions {
                count: 0,
                freed_bytes: 0,
            };
        };
        let mut count = 0usize;
        let mut freed_bytes = 0usize;
        let mut remaining_len = queue.len();
        let mut remaining_bytes: usize = queue.iter().map(|e| e.envelope_bytes.len()).sum();

        for entry in queue {
            let over_count = remaining_len >= self.config.max_messages_per_mailbox;
            let over_bytes = remaining_bytes + incoming_size > self.config.max_bytes_per_mailbox;
            if !over_count && !over_bytes {
                break;
            }
            let sz = entry.envelope_bytes.len();
            count += 1;
            freed_bytes += sz;
            remaining_len -= 1;
            remaining_bytes -= sz;
        }

        PlannedEvictions { count, freed_bytes }
    }

    fn flush_if_persistent(&self) -> Result<(), SealedStorageError> {
        let Some(ref backing) = self.persistence else {
            return Ok(());
        };

        let mut mailboxes_vec = Vec::with_capacity(self.mailboxes.len());
        for (target, queue) in &self.mailboxes {
            let entries = queue
                .iter()
                .map(|e| DurableEnvelopeEntry {
                    receipt_id: e.receipt_id,
                    envelope_bytes: e.envelope_bytes.clone(),
                    stored_at_ms: e.stored_at_ms,
                    expires_at_ms: e.expires_at_ms,
                })
                .collect();
            mailboxes_vec.push(DurableMailboxRecord {
                mailbox_target: target.to_vec(),
                entries,
            });
        }
        let mut verifiers_vec = Vec::with_capacity(self.auth_verifiers.len());
        for (target, verifiers) in &self.auth_verifiers {
            verifiers_vec.push(DurableVerifierRecord {
                mailbox_target: target.to_vec(),
                verifiers: verifiers.clone(),
            });
        }

        let snapshot = DurableMailboxSnapshot {
            version: SEALED_MAILBOX_FILE_VERSION,
            mailboxes: mailboxes_vec,
            verifiers: verifiers_vec,
        };
        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&snapshot, &mut *plaintext)
            .map_err(|e| SealedStorageError::CorruptSnapshot(format!("CBOR encode failed: {e}")))?;

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = snapshot_aad();
        let cipher = ChaCha20Poly1305Cipher::new(&*backing.storage_key)
            .map_err(|_| SealedStorageError::AuthenticationFailed)?;
        let ciphertext = cipher
            .encrypt(&nonce, &plaintext, &aad)
            .map_err(|_| SealedStorageError::AuthenticationFailed)?;

        let mut file_bytes = Vec::with_capacity(aad.len() + nonce.len() + ciphertext.len());
        file_bytes.extend_from_slice(&aad);
        file_bytes.extend_from_slice(&nonce);
        file_bytes.extend_from_slice(&ciphertext);

        if let Some(parent) = backing.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let seq = PERSIST_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let mut tmp_name = backing.path.as_os_str().to_os_string();
        tmp_name.push(format!(".tmp.{pid}.{seq}"));
        let tmp_path = PathBuf::from(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        {
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&file_bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, &backing.path)?;
        Ok(())
    }

    fn load_snapshot(&mut self, path: &Path, now_ms: u64) -> Result<usize, SealedStorageError> {
        let backing = self
            .persistence
            .as_ref()
            .expect("load_snapshot requires persistent backing");
        let raw = std::fs::read(path)?;
        let aad = snapshot_aad();
        let header_len = aad.len() + 12;
        if raw.len() < header_len + 16 {
            return Err(SealedStorageError::CorruptSnapshot(
                "file shorter than encrypted mailbox header".into(),
            ));
        }
        if &raw[..8] != SEALED_MAILBOX_FILE_MAGIC {
            return Err(SealedStorageError::CorruptSnapshot(
                "invalid sealed mailbox file magic".into(),
            ));
        }
        if raw[8] != SEALED_MAILBOX_FILE_VERSION {
            return Err(SealedStorageError::CorruptSnapshot(format!(
                "unsupported sealed mailbox file version {}",
                raw[8]
            )));
        }
        let nonce = &raw[9..21];
        let ciphertext = &raw[21..];
        let cipher = ChaCha20Poly1305Cipher::new(&*backing.storage_key)
            .map_err(|_| SealedStorageError::AuthenticationFailed)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, ciphertext, &aad)
                .map_err(|_| SealedStorageError::AuthenticationFailed)?,
        );

        let snapshot: DurableMailboxSnapshot = ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| SealedStorageError::CorruptSnapshot(format!("CBOR decode failed: {e}")))?;
        if snapshot.version != SEALED_MAILBOX_FILE_VERSION {
            return Err(SealedStorageError::CorruptSnapshot(format!(
                "unsupported snapshot payload version {}",
                snapshot.version
            )));
        }

        let mut expired_count = 0usize;
        for rec in snapshot.verifiers {
            let target: [u8; 32] = rec.mailbox_target.try_into().map_err(|_| {
                SealedStorageError::CorruptSnapshot("invalid verifier mailbox_target length".into())
            })?;
            if rec.verifiers.len() > MAX_DELIVERY_AUTH_VERIFIERS {
                return Err(SealedStorageError::CorruptSnapshot(
                    "persisted mailbox exceeds verifier cap".into(),
                ));
            }
            if !rec.verifiers.is_empty() {
                self.auth_verifiers.insert(target, rec.verifiers);
            }
        }

        for rec in snapshot.mailboxes {
            let target: [u8; 32] = rec.mailbox_target.try_into().map_err(|_| {
                SealedStorageError::CorruptSnapshot("invalid mailbox_target length".into())
            })?;
            let mut live_entries = Vec::new();
            for mut entry in rec.entries {
                if now_ms >= entry.expires_at_ms {
                    entry.envelope_bytes.zeroize();
                    expired_count += 1;
                    continue;
                }
                if SealedEnvelope::validate_outer_wire(&entry.envelope_bytes, &target).is_err() {
                    entry.envelope_bytes.zeroize();
                    return Err(SealedStorageError::CorruptSnapshot(
                        "persisted envelope failed outer wire validation".into(),
                    ));
                }
                let receipt_id = if entry.receipt_id == 0 {
                    let id = self.next_receipt_id;
                    self.next_receipt_id = self.next_receipt_id.wrapping_add(1).max(1);
                    id
                } else {
                    if entry.receipt_id >= self.next_receipt_id {
                        self.next_receipt_id = entry.receipt_id.wrapping_add(1).max(1);
                    }
                    entry.receipt_id
                };
                self.total_bytes += entry.envelope_bytes.len();
                live_entries.push(StoredSealedEnvelope {
                    receipt_id,
                    envelope_bytes: entry.envelope_bytes,
                    stored_at_ms: entry.stored_at_ms,
                    expires_at_ms: entry.expires_at_ms,
                });
            }
            if !live_entries.is_empty() {
                self.mailboxes.insert(target, live_entries);
            }
        }

        Ok(expired_count)
    }
}

struct PlannedEvictions {
    count: usize,
    freed_bytes: usize,
}

fn snapshot_aad() -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[..8].copy_from_slice(SEALED_MAILBOX_FILE_MAGIC);
    aad[8] = SEALED_MAILBOX_FILE_VERSION;
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u32) -> PeerId {
        let mut a = [0u8; 32];
        a[..4].copy_from_slice(&n.to_be_bytes());
        PeerId(a)
    }

    #[test]
    fn oversize_frame_is_refused_not_stored() {
        let mut s = RelayMessageStore::new();
        let big = "x".repeat(MAX_STORED_BUFFER_SIZE + 1);
        assert_eq!(s.store(pid(1), big), StoreOutcome::TooLarge);
        assert_eq!(s.recipients(), 0);
        assert_eq!(s.total_bytes(), 0);
    }

    #[test]
    fn fake_recipients_are_bounded() {
        let mut s = RelayMessageStore::with_limits(10, usize::MAX);
        for i in 0..10 {
            assert_eq!(s.store(pid(i), "m".into()), StoreOutcome::Stored);
        }
        assert_eq!(s.store(pid(99), "m".into()), StoreOutcome::Full);
        // Existing mailboxes still accept.
        assert_eq!(s.store(pid(3), "m".into()), StoreOutcome::Stored);
        assert_eq!(s.recipients(), 10);
    }

    #[test]
    fn total_bytes_are_bounded_and_tracked() {
        let mut s = RelayMessageStore::with_limits(usize::MAX, 1000);
        for i in 0..10 {
            assert_eq!(s.store(pid(i), "x".repeat(100)), StoreOutcome::Stored);
        }
        assert_eq!(s.total_bytes(), 1000);
        assert_eq!(s.store(pid(11), "x".into()), StoreOutcome::Full);
        let drained = s.retrieve(&pid(0));
        assert_eq!(drained.len(), 1);
        assert_eq!(s.total_bytes(), 900);
        assert_eq!(s.store(pid(11), "x".repeat(100)), StoreOutcome::Stored);
    }

    #[test]
    fn per_peer_eviction_keeps_total_in_sync() {
        let mut s = RelayMessageStore::new();
        let chunk = "y".repeat(1024 * 1024);
        for _ in 0..6 {
            assert_eq!(s.store(pid(1), chunk.clone()), StoreOutcome::Stored);
        }
        // 4 MiB per peer: the oldest were evicted.
        assert!(s.total_bytes() <= MAX_STORED_BUFFER_SIZE);
        let n = s.retrieve(&pid(1)).len();
        assert!(n <= 4);
        assert_eq!(s.total_bytes(), 0);
    }

    #[test]
    fn device_frames_share_the_account_budget_and_wait_for_their_device() {
        let mut s = RelayMessageStore::new();
        let (d1, d2) = ([1u8; 32], [2u8; 32]);
        for n in 0..MAX_STORED_MESSAGES_PER_PEER {
            let device = [None, Some(d1), Some(d2)][n % 3];
            assert_eq!(
                s.store_for(pid(5), device, format!("{n}")),
                StoreOutcome::Stored
            );
        }
        // One more evicts the account's oldest: the budget is shared.
        s.store_for(pid(5), Some(d1), "last".into());
        assert_eq!(s.recipients(), 1);
        let got = s.retrieve_for(&pid(5), Some(&d1));
        assert!(
            got.iter()
                .all(|m| m == "last" || m.parse::<usize>().unwrap() % 3 != 2)
        );
        assert!(got.contains(&"last".to_string()));
        // d2's frames are still there, and only d2 takes them.
        assert!(s.retrieve(&pid(5)).is_empty());
        let d2s = s.retrieve_for(&pid(5), Some(&d2));
        assert!(!d2s.is_empty());
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.recipients(), 0);
    }

    #[test]
    fn count_eviction_keeps_total_in_sync() {
        let mut s = RelayMessageStore::new();
        for _ in 0..(MAX_STORED_MESSAGES_PER_PEER + 10) {
            s.store(pid(2), "z".repeat(10));
        }
        assert_eq!(s.total_bytes(), MAX_STORED_MESSAGES_PER_PEER * 10);
    }

    fn make_sealed_wire(target: [u8; 32], inner: &[u8]) -> Vec<u8> {
        use rtci_chat_crypto::IdentityKeyPair;
        use rtci_chat_crypto::device::DeviceKeyPair;
        use rtci_chat_crypto::sealed_sender::{DeliveryKeyPair, SenderCertificate};

        let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let cert = SenderCertificate::sign(
            &ak,
            &dk.public_key_bytes(),
            1,
            1_796_342_400_000,
            1_796_947_200_000,
            None,
        )
        .unwrap();
        let recip = DeliveryKeyPair::generate(1);
        SealedEnvelope::seal(&recip.public_key(), target, &cert, inner)
            .unwrap()
            .to_bytes()
    }

    #[test]
    fn sealed_mailbox_auth_gate_quotas_ttl_and_zero_on_pop() {
        use rtci_chat_crypto::sealed_sender::DeliveryAuthKey;

        let target = [0x42; 32];
        let now = 1_796_342_400_000u64;
        let auth_key = DeliveryAuthKey::from_bytes([0x99; 32]);
        let tok = auth_key.derive_token(&target, 1);
        let wrong_tok = DeliveryAuthToken::from_bytes([0xFF; 32]);

        let cfg = SealedMailboxConfig {
            max_messages_per_mailbox: 2,
            max_bytes_per_mailbox: 100_000,
            max_mailboxes: 2,
            max_total_bytes: 100_000,
            default_ttl_ms: 120_000,
        };
        let mut store = SealedMailboxStore::with_config(cfg);
        store
            .set_auth_verifiers(target, vec![tok.verifier()])
            .unwrap();

        let env1 = make_sealed_wire(target, b"m1");
        // Missing / wrong token rejected before mutating state.
        assert_eq!(
            store.submit(target, env1.clone(), None, None, now).unwrap(),
            SealedStoreOutcome::Unauthorized
        );
        assert_eq!(
            store
                .submit(target, env1.clone(), Some(&wrong_tok), None, now)
                .unwrap(),
            SealedStoreOutcome::Unauthorized
        );
        assert_eq!(store.stats().total_messages, 0);

        // Wrong mailbox target in outer header rejected.
        let wrong_target_env = make_sealed_wire([0x77; 32], b"m1");
        assert_eq!(
            store
                .submit(target, wrong_target_env, Some(&tok), None, now)
                .unwrap(),
            SealedStoreOutcome::InvalidEnvelope
        );

        // Authorized submits respect per-mailbox count cap (evicts oldest).
        let env2 = make_sealed_wire(target, b"m2");
        let env3 = make_sealed_wire(target, b"m3");
        assert_eq!(
            store
                .submit(target, env1, Some(&tok), Some(60_000), now)
                .unwrap(),
            SealedStoreOutcome::Stored
        );
        assert_eq!(
            store
                .submit(target, env2.clone(), Some(&tok), Some(60_000), now)
                .unwrap(),
            SealedStoreOutcome::Stored
        );
        assert_eq!(
            store
                .submit(target, env3.clone(), Some(&tok), Some(300_000), now)
                .unwrap(),
            SealedStoreOutcome::Stored
        );
        assert_eq!(store.stats().total_messages, 2);

        // Advance time past env2 TTL (60s) but before env3 TTL (300s).
        let fetched = store.fetch(&target, now + 120_000).unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(&*fetched[0], &env3);
        assert_eq!(store.stats().total_messages, 0);
        assert_eq!(store.stats().total_bytes, 0);
    }

    #[test]
    fn sealed_mailbox_encrypted_persistence_survives_restart_and_rejects_tamper() {
        use rtci_chat_crypto::sealed_sender::DeliveryAuthKey;

        let dir = std::env::temp_dir().join(format!(
            "rcp016-storage-test-{}-{}",
            std::process::id(),
            PERSIST_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join("mailbox.rcp16");
        let key = [0x5A; 32];
        let target = [0x12; 32];
        let now = 1_796_342_400_000u64;
        let auth_key = DeliveryAuthKey::from_bytes([0x33; 32]);
        let tok = auth_key.derive_token(&target, 7);

        let wire_keep = make_sealed_wire(target, b"persist-keep");
        let wire_expire = make_sealed_wire(target, b"persist-expire");

        {
            let mut store = SealedMailboxStore::open_persistent(
                &path,
                key,
                SealedMailboxConfig::default(),
                now,
            )
            .unwrap();
            store
                .set_auth_verifiers(target, vec![tok.verifier()])
                .unwrap();
            assert_eq!(
                store
                    .submit(target, wire_expire, Some(&tok), Some(60_000), now)
                    .unwrap(),
                SealedStoreOutcome::Stored
            );
            assert_eq!(
                store
                    .submit(target, wire_keep.clone(), Some(&tok), Some(600_000), now)
                    .unwrap(),
                SealedStoreOutcome::Stored
            );
        }

        // Wrong storage key is rejected.
        assert!(matches!(
            SealedMailboxStore::open_persistent(
                &path,
                [0x00; 32],
                SealedMailboxConfig::default(),
                now + 10_000
            ),
            Err(SealedStorageError::AuthenticationFailed)
        ));

        // Reload after wire_expire expired: only wire_keep survives, verifier persists!
        {
            let mut reopened = SealedMailboxStore::open_persistent(
                &path,
                key,
                SealedMailboxConfig::default(),
                now + 120_000,
            )
            .unwrap();
            assert_eq!(
                reopened.auth_verifiers(&target),
                Some(&[tok.verifier()][..])
            );
            let msgs = reopened.fetch(&target, now + 120_000).unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(&*msgs[0], &wire_keep);
        }

        // Tamper one byte on disk -> rejected cleanly.
        let mut raw = std::fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        std::fs::write(&path, raw).unwrap();
        assert!(matches!(
            SealedMailboxStore::open_persistent(
                &path,
                key,
                SealedMailboxConfig::default(),
                now + 120_000
            ),
            Err(SealedStorageError::AuthenticationFailed)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
