//! Error types for `rtci-chat-mls` (RCP-012).

use mls_rs_core::error::IntoAnyError;
use thiserror::Error;

/// Errors returned by `rtci-chat-mls` operations.
#[derive(Debug, Error)]
pub enum MlsError {
    /// An unknown or unsupported MLS ciphersuite was encountered (RCP-012-MUST-001).
    #[error("unsupported MLS ciphersuite: 0x{0:04x}")]
    UnsupportedCipherSuite(u16),

    /// An unknown or unsupported MLS protocol version was encountered (RCP-012-MUST-001).
    #[error("unsupported MLS protocol version: {0}")]
    UnsupportedProtocolVersion(u16),

    /// A non-PrivateMessage framing was received where PrivateMessage is mandatory (RCP-012-MUST-003).
    #[error("expected MLS PrivateMessage framing, got {0}")]
    NonPrivateMessage(&'static str),

    /// A group ID was not exactly 32 bytes (RCP-012-MUST-010).
    #[error("invalid group_id length: expected 32 bytes, got {0}")]
    InvalidGroupIdLength(usize),

    /// The message's group ID did not match this group (RCP-012-MUST-018).
    #[error("group_id mismatch")]
    GroupIdMismatch,

    /// An MLS leaf credential failed structural or CBOR validation (RCP-012-MUST-005, MUST-007).
    #[error("invalid MLS device credential: {0}")]
    InvalidCredential(String),

    /// The embedded RCP-014 `DeviceCertificate` failed verification (RCP-012-MUST-007).
    #[error("invalid RCP-014 device certificate: {0}")]
    InvalidDeviceCertificate(String),

    /// The leaf signing key did not match the certified device key `cert.dk` (RCP-012-MUST-006).
    #[error("MLS leaf signature key does not match certified device key")]
    SignatureKeyMismatch,

    /// The certificate's account key did not match the trusted account key for this PeerId (RCP-012-MUST-008).
    #[error("certificate account key does not match trusted account key for PeerId")]
    UntrustedAccountKey,

    /// The device is absent from the contact's accepted RCP-014 `DeviceList` (RCP-012-MUST-008).
    #[error("device is not present on the account's accepted RCP-014 DeviceList")]
    DeviceNotInDeviceList,

    /// The device has been revoked (RCP-012-MUST-008).
    #[error("device has been revoked")]
    DeviceRevoked,

    /// A KeyPackage lifetime is expired, not yet valid, or exceeds the 30-day maximum (RCP-012-MUST-011).
    #[error(
        "invalid KeyPackage lifetime: not_before={not_before}, not_after={not_after}, now={now}"
    )]
    InvalidKeyPackageLifetime {
        not_before: u64,
        not_after: u64,
        now: u64,
    },

    /// A resource limit from RCP-012 §5.4 was exceeded (RCP-012-MUST-013).
    #[error("resource limit exceeded for {what}: {actual} > max {max}")]
    ResourceLimitExceeded {
        what: &'static str,
        actual: usize,
        max: usize,
    },

    /// An incoming Commit or Application message had an unexpected epoch (RCP-012-MUST-014, MUST-024).
    #[error("epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },

    /// A conflicting Commit was observed for an already-committed epoch (RCP-012-MUST-015).
    #[error("fork detected at epoch {epoch}: conflicting commit digest")]
    ForkDetected { epoch: u64 },

    /// A Delivery Service rejected a Commit because the epoch had already advanced (RCP-012-MUST-016).
    #[error("commit conflict at epoch {epoch}: DS is at epoch {current_epoch}")]
    SequencerConflict { epoch: u64, current_epoch: u64 },

    /// A wire body failed CBOR validation or outer/inner metadata cross-check (RCP-012-MUST-018).
    #[error("invalid MLS wire body: {0}")]
    InvalidWireBody(String),

    /// Application payload padding validation failed (RCP-012-MUST-020, MUST-021).
    #[error("MLS application padding error: {0}")]
    PaddingError(String),

    /// Requested SFrame base key length `Nk` is outside `16..=64` bytes (RCP-012-MUST-022).
    #[error("invalid SFrame key length {0}: must be between 16 and 64 bytes")]
    InvalidSFrameKeyLength(usize),

    /// The requested member leaf or PeerId was not found in the group.
    #[error("member not found in group")]
    MemberNotFound,

    /// A pending commit was expected or unexpectedly already present.
    #[error("invalid pending commit state: {0}")]
    PendingCommitState(String),

    /// A persisted MLS group state blob was malformed or had an unsupported version (RCP-012-MUST-026).
    #[error("invalid persisted MLS state: {0}")]
    InvalidPersistedState(String),

    /// Underlying `rtci-chat-protocol` error.
    #[error("protocol error: {0}")]
    Protocol(#[from] rtci_chat_protocol::ProtocolError),

    /// Underlying `rtci-chat-crypto` error.
    #[error("crypto error: {0}")]
    Crypto(#[from] rtci_chat_crypto::CryptoError),

    /// Underlying `mls-rs` engine error.
    #[error("MLS engine error: {0}")]
    Engine(String),
}

impl IntoAnyError for MlsError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

impl From<mls_rs::error::MlsError> for MlsError {
    fn from(err: mls_rs::error::MlsError) -> Self {
        Self::Engine(err.to_string())
    }
}

impl From<mls_rs_codec::Error> for MlsError {
    fn from(err: mls_rs_codec::Error) -> Self {
        Self::Engine(err.to_string())
    }
}
