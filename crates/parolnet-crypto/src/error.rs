use thiserror::Error;

/// Errors that can occur during cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD decryption failed: invalid ciphertext or authentication tag")]
    DecryptionFailed,

    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },

    #[error("invalid nonce length: expected {expected}, got {got}")]
    InvalidNonceLength { expected: usize, got: usize },

    #[error("key derivation failed")]
    KdfFailed,

    #[error("signature verification failed")]
    SignatureVerificationFailed,

    #[error("invalid pre-key bundle: {reason}")]
    InvalidPreKeyBundle { reason: String },

    /// An algorithm identifier (`alg`, `kem_id`; PNP-002 §12) this version does not define.
    /// Refused before any cryptographic operation (PNP-002-MUST-064).
    #[error("unknown algorithm identifier {id:#04x} in {what}")]
    UnknownAlgorithm { what: &'static str, id: u8 },

    /// A device certificate (PNP-014 §3.2) did not verify, or is not from the account the
    /// verifier expected (PNP-014-MUST-004).
    #[error("invalid device certificate: {reason}")]
    InvalidDeviceCertificate { reason: String },

    #[error("X3DH key agreement failed: {reason}")]
    KeyAgreementFailed { reason: String },

    #[error("Double Ratchet error: {reason}")]
    RatchetError { reason: String },

    #[error("message from unknown ratchet chain")]
    UnknownChain,

    #[error("message key exhausted or already used")]
    MessageKeyExhausted,

    #[error("sender key error: {reason}")]
    SenderKeyError { reason: String },

    /// The Double Ratchet sending chain has produced its last message
    /// (PNP-002-MUST-045). Nothing was encrypted and the session is unchanged. The chain is
    /// replaced when a message with a new ratchet key arrives from the peer; until then the
    /// session cannot send, and a new handshake is the only other way on.
    #[error(
        "sending chain exhausted: {limit} messages sent without a new ratchet key from the peer"
    )]
    SendChainExhausted { limit: u32 },

    /// The sender key chain has produced its last message (PNP-009-MUST-078). Nothing was
    /// encrypted and the state is unchanged: rotate the sender key and distribute the new one.
    #[error("sender key chain exhausted after {limit} messages: rotate the sender key")]
    SenderKeyChainExhausted { limit: u32 },

    /// A counter received from a peer, or read from stored state, is past the limit its
    /// specification sets (PNP-002-MUST-046, PNP-009-MUST-079 / MUST-080). Nothing was changed.
    #[error("{counter} {value} is past the limit of {limit}")]
    CounterOutOfRange {
        counter: &'static str,
        value: u64,
        limit: u64,
    },

    /// An ML-KEM-1024 encapsulation key failed the check of FIPS 203 §7.2 (type or modulus
    /// check). In a bundle the bundle is rejected (PNP-002-MUST-054); in a ratchet header it
    /// is an unrecoverable error of the session (PNP-015-MUST-011).
    #[error("invalid ML-KEM-1024 encapsulation key (FIPS 203 §7.2 check failed)")]
    InvalidEncapsulationKey,

    /// Stored state written under the retired ML-KEM-768 parameter set (PNP-002 v0.11 and
    /// earlier, PNP-015 v0.3 and earlier). Refused, never reinterpreted: a 64-byte seed `d || z`
    /// is the same length for both parameter sets and would give an unrelated ML-KEM-1024 key.
    #[error("stored {what} was written for ML-KEM-768, which this build no longer uses")]
    RetiredKemState { what: &'static str },

    /// The local policy `pq_policy` is `required` and the peer's bundle is classical
    /// (PNP-002-MUST-060): no session, and the user is told the contact's device offers no
    /// post-quantum key.
    #[error("the contact's device offers no post-quantum key (pq_policy = required)")]
    PostQuantumRequired,

    /// The account's device list says the device publishes post-quantum bundles and the bundle
    /// in hand is classical (PNP-002-MUST-061): a stripped bundle, refused whatever the policy.
    #[error("classical bundle from a device the account lists as post-quantum")]
    DeviceListedPostQuantum,

    /// A classical `HandshakeInit` names a signed pre-key that was published with post-quantum
    /// pre-keys (PNP-002-MUST-058): a downgrade attempt or a bug, refused either way.
    #[error("classical handshake against a post-quantum pre-key bundle")]
    ClassicalInitAgainstPostQuantumBundle,

    /// A ratchet header's `pq_epoch` is above `MAX_PQ_EPOCH`, more than one ahead of this
    /// side's epoch or more than `PQ_EPOCHS_KEPT` behind it (PNP-015-MUST-016, MUST-017).
    /// Nothing was changed.
    #[error("pq_epoch {epoch} is out of range at epoch {current}")]
    PqEpochOutOfRange { epoch: u32, current: u32 },

    /// The session was closed by an unrecoverable error (PNP-015-MUST-011) or by the layer
    /// above; its keys are erased and it neither encrypts nor decrypts.
    #[error("session closed")]
    SessionClosed,

    #[error("not implemented: {feature}")]
    NotImplemented { feature: String },
}
