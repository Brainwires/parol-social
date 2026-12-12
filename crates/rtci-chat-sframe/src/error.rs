//! Error types for `rtci-chat-sframe` (RCP-013).
//!
//! No error variant ever carries key material, plaintext, nonces, or authentication tags.

use rtci_chat_mls::MlsError;
use thiserror::Error;

/// Errors returned by RTCI Chat SFrame operations (RCP-013).
#[derive(Debug, Error)]
pub enum SFrameError {
    /// Unknown or unsupported RFC 9605 cipher suite identifier (RCP-013-MUST-001).
    #[error("unsupported SFrame cipher suite 0x{0:04x}")]
    UnsupportedCipherSuite(u16),

    /// Base key length did not match the cipher suite's required `Nk` (RCP-013-MUST-004).
    #[error("invalid SFrame base key length: expected {expected} bytes, got {actual}")]
    InvalidBaseKeyLength {
        /// Expected key length in bytes (`suite.key_len()`).
        expected: usize,
        /// Actual supplied key length in bytes.
        actual: usize,
    },

    /// Sender leaf index does not fit the canonical `S = 8` bit field (`0..256`, RCP-013-MUST-005).
    #[error("sender leaf index {sender_index} exceeds canonical S=8 limit (< {max_exclusive})")]
    InvalidSenderIndex {
        /// Out-of-range sender leaf index.
        sender_index: u32,
        /// Exclusive upper bound (`256`).
        max_exclusive: u32,
    },

    /// Context ID does not fit the remaining 52 bits of the canonical KID (RCP-013-MUST-005).
    #[error("context id {0} exceeds 52-bit canonical KID field")]
    InvalidContextId(u64),

    /// Encoded media frame exceeds `MAX_SFRAME_FRAME_BYTES` (RCP-013-MUST-003, MUST-021).
    #[error("media frame length {actual} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual frame byte length.
        actual: usize,
        /// Maximum allowed length (`1_048_576`).
        max: usize,
    },

    /// No active epoch is installed or the requested epoch is unavailable (RCP-013-MUST-011).
    #[error("no active SFrame epoch {0}")]
    UnknownEpoch(u64),

    /// Attempted to install a non-increasing or stale MLS epoch (RCP-013-MUST-012).
    #[error("stale or non-monotonic SFrame epoch {0}")]
    StaleEpoch(u64),

    /// Attempted to decrypt a ciphertext carrying this member's own sender leaf index
    /// (reflection prevention, RCP-013-MUST-006).
    #[error("key role conflict for KID {0}: cannot decrypt own sender index")]
    KeyRoleConflict(u64),

    /// Replayed or below-window SFrame frame counter (RCP-013-MUST-010).
    #[error("replayed SFrame frame (kid={kid}, ctr={ctr})")]
    Replayed {
        /// Key identifier.
        kid: u64,
        /// Replayed frame counter.
        ctr: u64,
    },

    /// AEAD tag verification failed (tampered header, metadata, ciphertext, or wrong key;
    /// RCP-013-MUST-009, MUST-013).
    #[error("SFrame AEAD authentication failed")]
    AuthenticationFailed,

    /// SFrame header or ciphertext framing is invalid (truncated or non-minimal, RCP-013-MUST-008).
    #[error("invalid SFrame framing: {0}")]
    InvalidHeader(&'static str),

    /// No decryption key exists for the header's KID (unseen or purged epoch).
    #[error("unknown SFrame KID {0}")]
    UnknownKeyId(u64),

    /// Underlying RCP-012 MLS error (e.g., SFrame base key export failure).
    #[error("MLS error: {0}")]
    Mls(#[from] MlsError),

    /// Other underlying `rtci-sframe` engine error.
    #[error("SFrame engine error: {0}")]
    Engine(rtci_sframe::Error),
}

impl From<rtci_sframe::Error> for SFrameError {
    fn from(err: rtci_sframe::Error) -> Self {
        match err {
            rtci_sframe::Error::TruncatedHeader => Self::InvalidHeader("truncated SFrame header"),
            rtci_sframe::Error::NonMinimalHeader => {
                Self::InvalidHeader("non-minimal SFrame header")
            }
            rtci_sframe::Error::TruncatedCiphertext => {
                Self::InvalidHeader("truncated SFrame ciphertext")
            }
            rtci_sframe::Error::UnknownKeyId(kid) => Self::UnknownKeyId(kid),
            rtci_sframe::Error::KeyRoleConflict(kid) => Self::KeyRoleConflict(kid),
            rtci_sframe::Error::AuthenticationFailed => Self::AuthenticationFailed,
            rtci_sframe::Error::Replayed { kid, ctr } => Self::Replayed { kid, ctr },
            rtci_sframe::Error::StaleEpoch(epoch) => Self::StaleEpoch(epoch),
            rtci_sframe::Error::UnknownEpoch(epoch) => Self::UnknownEpoch(epoch),
            other => Self::Engine(other),
        }
    }
}
