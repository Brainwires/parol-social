//! High-level RCP-013 SFrame group media cipher bound to RCP-012 MLS epochs.

use std::collections::VecDeque;

use rtci_chat_mls::MlsGroup;
use rtci_sframe::{
    CipherSuite, Header, MlsContext, MlsKeyIdLayout, SFrameConfig, SFrameStats, derive_ssrc_key,
};
use zeroize::Zeroizing;

use crate::error::SFrameError;
use crate::provider::RtciChatSFrameCryptoProvider;

/// Canonical `E` (epoch bits) of RTCI Chat's RFC 9605 §5.2 `MlsKeyIdLayout` (RCP-013-MUST-005).
pub const SFRAME_EPOCH_BITS: u32 = 4;

/// Canonical `S` (sender leaf index bits) of RTCI Chat's `MlsKeyIdLayout` (RCP-013-MUST-005).
/// Accommodates all `MAX_GROUP_MEMBERS = 256` MLS leaves (RCP-012-MUST-013).
pub const SFRAME_SENDER_BITS: u32 = 8;

/// Exclusive upper bound on sender leaf indices fitting `S = 8` bits (`256`).
pub const MAX_SFRAME_SENDER_INDEX: u32 = 1 << SFRAME_SENDER_BITS;

/// Maximum `context_id` fitting the upper `64 - S - E = 52` bits of a canonical KID.
pub const MAX_SFRAME_CONTEXT_ID: u64 = (1u64 << (64 - SFRAME_SENDER_BITS - SFRAME_EPOCH_BITS)) - 1;

/// Maximum simultaneous MLS epochs retained for in-flight RTP grace window
/// (current epoch + at most immediate predecessor, RCP-013-MUST-012, MUST-021).
pub const MAX_RETAINED_SFRAME_EPOCHS: usize = 2;

/// Maximum plaintext encoded media frame length in bytes (1 MiB, RCP-013-MUST-003, MUST-021).
pub const MAX_SFRAME_FRAME_BYTES: usize = 1_048_576;

/// Default per-KID SFrame anti-replay sliding window in frames (RCP-013-MUST-010, MUST-021).
pub const DEFAULT_SFRAME_REPLAY_WINDOW: usize = 128;

/// Recommended context ID for the primary audio track.
pub const AUDIO_CONTEXT_ID: u64 = 0;

/// Recommended context ID for the primary camera video track.
pub const VIDEO_CONTEXT_ID: u64 = 1;

/// Recommended context ID for a screen-share video track.
pub const SCREEN_CONTEXT_ID: u64 = 2;

/// Supported RTCI Chat SFrame cipher suites (RCP-013-MUST-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum SFrameSuite {
    /// `AES_128_GCM_SHA256_128` (`0x0004`, `Nk = 16`, `Nn = 12`, `Nt = 16`) — MTI default.
    #[default]
    Aes128GcmSha256_128 = 0x0004,
    /// `AES_256_GCM_SHA512_128` (`0x0005`, `Nk = 32`, `Nn = 12`, `Nt = 16`) — 256-bit option.
    Aes256GcmSha512_128 = 0x0005,
}

impl SFrameSuite {
    /// Parse an IANA RFC 9605 16-bit cipher suite code, rejecting unknown or unsupported suites
    /// before any cryptographic operation (RCP-013-MUST-001, RCP-002-MUST-064).
    pub const fn from_id(id: u16) -> Result<Self, SFrameError> {
        match id {
            0x0004 => Ok(Self::Aes128GcmSha256_128),
            0x0005 => Ok(Self::Aes256GcmSha512_128),
            other => Err(SFrameError::UnsupportedCipherSuite(other)),
        }
    }

    /// IANA 16-bit cipher suite identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Required MLS exported base key length `AEAD.Nk` in bytes (`16` or `32`).
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256_128 => 16,
            Self::Aes256GcmSha512_128 => 32,
        }
    }

    /// Authentication tag length `AEAD.Nt` in bytes (`16`).
    #[must_use]
    pub const fn tag_len(self) -> usize {
        16
    }

    /// Underlying HKDF hash output length `Hash.Nh` in bytes (`32` or `64`).
    #[must_use]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256_128 => 32,
            Self::Aes256GcmSha512_128 => 64,
        }
    }

    /// Convert to the underlying `rtci_sframe::CipherSuite`.
    #[must_use]
    pub const fn to_rtci_suite(self) -> CipherSuite {
        match self {
            Self::Aes128GcmSha256_128 => CipherSuite::Aes128GcmSha256_128,
            Self::Aes256GcmSha512_128 => CipherSuite::Aes256GcmSha512_128,
        }
    }
}

/// Returns the canonical RTCI Chat `MlsKeyIdLayout` (`E = 4` epoch bits, `S = 8` sender leaf
/// bits, RCP-013-MUST-005).
#[must_use]
pub fn canonical_mls_layout() -> MlsKeyIdLayout {
    MlsKeyIdLayout::new(SFRAME_EPOCH_BITS, SFRAME_SENDER_BITS)
        .expect("E=4 + S=8 <= 64 is always valid")
}

/// Derive a per-SSRC base key (`draft-ietf-avtcore-rtp-sframe` §7, RCP-013-MUST-007):
///
/// ```text
/// ssrc_key = HKDF-Expand(HKDF-Extract(ssrc_be32, base_key), "SFrame 1.0 RTP Stream", Nh)
/// ```
///
/// Returned wrapped in [`Zeroizing`] so the derived key is wiped on drop (Invariant 2).
pub fn derive_per_ssrc_key(
    suite: SFrameSuite,
    base_key: &[u8],
    ssrc: u32,
) -> Result<Zeroizing<Vec<u8>>, SFrameError> {
    if base_key.len() != suite.key_len() {
        return Err(SFrameError::InvalidBaseKeyLength {
            expected: suite.key_len(),
            actual: base_key.len(),
        });
    }
    let provider = RtciChatSFrameCryptoProvider::shared();
    let secret = derive_ssrc_key(provider.crypto(), suite.to_rtci_suite(), base_key, ssrc)?;
    Ok(Zeroizing::new(secret.as_ref().to_vec()))
}

/// A decrypted SFrame media frame and its authenticated header metadata.
///
/// `plaintext` is wrapped in [`Zeroizing`] and wiped on drop (CLAUDE.md Invariant 2).
#[derive(Debug)]
pub struct DecryptedFrame {
    /// Authenticated RFC 9605 header (`kid`, `ctr`).
    pub header: Header,
    /// Low `E = 4` bits of the MLS epoch extracted from `header.kid`.
    pub epoch_slot: u64,
    /// Sender's MLS leaf index (`0..256`) extracted from `header.kid`.
    pub sender_leaf_index: u32,
    /// Application context ID (track discriminator) extracted from `header.kid`.
    pub context_id: u64,
    /// Decrypted encoded media frame bytes, zeroized on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// End-to-end SFrame group media cipher keyed from RCP-012 [`MlsGroup`] epochs (RCP-013).
///
/// Enforces:
/// - Pure-Rust `RtciChatSFrameCryptoProvider` (zero C deps, WASM-compatible, MUST-002);
/// - Canonical `MlsKeyIdLayout(E=4, S=8)` (MUST-005);
/// - Own-leaf reflection refusal (`KeyRoleConflict`, MUST-006);
/// - Minimal SFrame header validation (MUST-008) and AAD authentication (MUST-009);
/// - Monotonic send counters and `DEFAULT_SFRAME_REPLAY_WINDOW = 128` anti-replay (MUST-010);
/// - Bounded `MAX_RETAINED_SFRAME_EPOCHS = 2` retention with automatic purge & stale-epoch
///   refusal (MUST-012).
pub struct GroupMediaCipher {
    inner: MlsContext,
    suite: SFrameSuite,
    sender_leaf_index: u32,
    active_epoch: Option<u64>,
    retained_epochs: VecDeque<u64>,
}

impl GroupMediaCipher {
    /// Create a [`GroupMediaCipher`] directly from an active RCP-012 [`MlsGroup`], exporting
    /// its current epoch's SFrame base key via `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`
    /// (RCP-013-MUST-004).
    pub fn from_mls_group(group: &MlsGroup, suite: SFrameSuite) -> Result<Self, SFrameError> {
        let base_key = group.export_sframe_base_key(suite.key_len())?;
        Self::new_with_base_key(suite, group.own_leaf_index(), group.epoch(), &base_key)
    }

    /// Create a [`GroupMediaCipher`] initialized with an explicit `(epoch, base_key)` pair.
    ///
    /// Useful for deterministic tests, KAT verification, or per-SSRC derived base keys.
    pub fn new_with_base_key(
        suite: SFrameSuite,
        sender_leaf_index: u32,
        epoch: u64,
        base_key: &[u8],
    ) -> Result<Self, SFrameError> {
        let mut cipher = Self::new_unkeyed(suite, sender_leaf_index)?;
        cipher.advance_epoch(epoch, base_key)?;
        Ok(cipher)
    }

    /// Create an unkeyed [`GroupMediaCipher`] for `sender_leaf_index` (`< 256`).
    /// An epoch must be installed via [`advance_epoch`](Self::advance_epoch) or
    /// [`advance_epoch_from_mls`](Self::advance_epoch_from_mls) before encrypting or decrypting.
    pub fn new_unkeyed(suite: SFrameSuite, sender_leaf_index: u32) -> Result<Self, SFrameError> {
        if sender_leaf_index >= MAX_SFRAME_SENDER_INDEX {
            return Err(SFrameError::InvalidSenderIndex {
                sender_index: sender_leaf_index,
                max_exclusive: MAX_SFRAME_SENDER_INDEX,
            });
        }
        let mut cfg = SFrameConfig::default();
        cfg.replay_window = Some(DEFAULT_SFRAME_REPLAY_WINDOW);
        cfg.allow_non_minimal_headers = false;
        let inner = MlsContext::with_config(
            suite.to_rtci_suite(),
            RtciChatSFrameCryptoProvider::shared(),
            canonical_mls_layout(),
            u64::from(sender_leaf_index),
            cfg,
        )?;
        Ok(Self {
            inner,
            suite,
            sender_leaf_index,
            active_epoch: None,
            retained_epochs: VecDeque::new(),
        })
    }

    /// Active SFrame cipher suite.
    #[must_use]
    pub const fn suite(&self) -> SFrameSuite {
        self.suite
    }

    /// This device's MLS sender leaf index (`0..256`).
    #[must_use]
    pub const fn sender_leaf_index(&self) -> u32 {
        self.sender_leaf_index
    }

    /// Currently active outbound encryption epoch, if installed.
    #[must_use]
    pub const fn active_epoch(&self) -> Option<u64> {
        self.active_epoch
    }

    /// Whether `epoch` is currently retained for decryption (or active encryption).
    #[must_use]
    pub fn has_epoch(&self, epoch: u64) -> bool {
        self.inner.has_epoch(epoch)
    }

    /// Number of epochs currently retained (always `<= MAX_RETAINED_SFRAME_EPOCHS`).
    #[must_use]
    pub fn retained_epoch_count(&self) -> usize {
        self.retained_epochs.len()
    }

    /// Compute this sender's canonical RFC 9605 §5.2 KID for `(epoch, context_id)`.
    pub fn key_id(&self, epoch: u64, context_id: u64) -> Result<u64, SFrameError> {
        if context_id > MAX_SFRAME_CONTEXT_ID {
            return Err(SFrameError::InvalidContextId(context_id));
        }
        Ok(self.inner.key_id(epoch, context_id)?)
    }

    /// Underlying SFrame operational counters (encrypted, decrypted, auth failures, replays).
    #[must_use]
    pub fn stats(&self) -> SFrameStats {
        self.inner.context().stats()
    }

    /// Export the current epoch's SFrame base key from `group` and advance this cipher to
    /// `group.epoch()` (RCP-013-MUST-004, MUST-011).
    pub fn advance_epoch_from_mls(&mut self, group: &MlsGroup) -> Result<u64, SFrameError> {
        let epoch = group.epoch();
        let base_key = group.export_sframe_base_key(self.suite.key_len())?;
        self.advance_epoch(epoch, &base_key)?;
        Ok(epoch)
    }

    /// Install a strictly newer MLS `epoch` and its exported `base_key`, switching outbound
    /// encryption to `epoch` and purging any retained epochs beyond `MAX_RETAINED_SFRAME_EPOCHS`
    /// (RCP-013-MUST-011, MUST-012).
    pub fn advance_epoch(&mut self, epoch: u64, base_key: &[u8]) -> Result<(), SFrameError> {
        if base_key.len() != self.suite.key_len() {
            return Err(SFrameError::InvalidBaseKeyLength {
                expected: self.suite.key_len(),
                actual: base_key.len(),
            });
        }
        if let Some(current) = self.active_epoch
            && epoch <= current
        {
            return Err(SFrameError::StaleEpoch(epoch));
        }

        self.inner.add_epoch(epoch, base_key)?;
        self.active_epoch = Some(epoch);
        self.retained_epochs.push_back(epoch);
        while self.retained_epochs.len() > MAX_RETAINED_SFRAME_EPOCHS {
            if let Some(old) = self.retained_epochs.pop_front() {
                self.inner.remove_epoch(old);
            }
        }
        Ok(())
    }

    /// Explicitly retire and zeroize a previously retained epoch (for immediate post-removal
    /// retirement per RCP-013-SHOULD-001).
    pub fn retire_epoch(&mut self, epoch: u64) -> bool {
        let removed = self.inner.remove_epoch(epoch);
        self.retained_epochs.retain(|&e| e != epoch);
        if self.active_epoch == Some(epoch) {
            self.active_epoch = self.retained_epochs.back().copied();
        }
        removed
    }

    /// Immediately retire and zeroize all epochs strictly older than the active epoch
    /// (recommended right after a member-removal Commit, RCP-013-SHOULD-001).
    pub fn retire_prior_epochs(&mut self) {
        let Some(active) = self.active_epoch else {
            return;
        };
        let to_remove: Vec<u64> = self
            .retained_epochs
            .iter()
            .copied()
            .filter(|&e| e < active)
            .collect();
        for old in to_remove {
            self.inner.remove_epoch(old);
        }
        self.retained_epochs.retain(|&e| e == active);
    }

    /// Encrypt a whole encoded media frame under the active epoch and `context_id`,
    /// authenticating `metadata` as AAD without applying message bucket padding
    /// (RCP-013-MUST-003, MUST-008, MUST-009, MUST-010).
    pub fn encrypt_frame(
        &mut self,
        context_id: u64,
        metadata: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SFrameError> {
        if plaintext.len() > MAX_SFRAME_FRAME_BYTES {
            return Err(SFrameError::FrameTooLarge {
                actual: plaintext.len(),
                max: MAX_SFRAME_FRAME_BYTES,
            });
        }
        if context_id > MAX_SFRAME_CONTEXT_ID {
            return Err(SFrameError::InvalidContextId(context_id));
        }
        let epoch = self.active_epoch.ok_or(SFrameError::UnknownEpoch(0))?;
        Ok(self.inner.encrypt(epoch, context_id, metadata, plaintext)?)
    }

    /// Decrypt and authenticate an SFrame media frame from another group member, returning its
    /// plaintext wrapped in [`Zeroizing`] (RCP-013-MUST-002, MUST-006, MUST-008, MUST-009,
    /// MUST-010).
    pub fn decrypt_frame(
        &mut self,
        metadata: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptedFrame, SFrameError> {
        let (_, header_len) = Header::decode(ciphertext)?;
        if ciphertext.len() < header_len + self.suite.tag_len() {
            return Err(SFrameError::InvalidHeader("truncated SFrame ciphertext"));
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        let header = self
            .inner
            .decrypt_into(metadata, ciphertext, &mut plaintext)?;
        let parts = canonical_mls_layout().split(header.kid);
        Ok(DecryptedFrame {
            header,
            epoch_slot: parts.epoch,
            sender_leaf_index: parts.sender_index as u32,
            context_id: parts.context,
            plaintext,
        })
    }
}

impl std::fmt::Debug for GroupMediaCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupMediaCipher")
            .field("suite", &self.suite)
            .field("sender_leaf_index", &self.sender_leaf_index)
            .field("active_epoch", &self.active_epoch)
            .field("retained_epochs", &self.retained_epochs.len())
            .finish_non_exhaustive()
    }
}
