use thiserror::Error;

/// Errors that can occur during cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// The AEAD refused to encrypt (a plaintext too long for it).
    #[error("AEAD encryption failed")]
    EncryptionFailed,

    /// The ciphertext or its tag did not authenticate.
    #[error("AEAD decryption failed: invalid ciphertext or authentication tag")]
    DecryptionFailed,

    #[error("invalid key length: expected {expected}, got {got}")]
    /// A key of the wrong length.
    InvalidKeyLength {
        /// The length the algorithm takes.
        expected: usize,
        /// The length given.
        got: usize,
    },

    #[error("invalid nonce length: expected {expected}, got {got}")]
    /// A nonce of the wrong length.
    InvalidNonceLength {
        /// The length the algorithm takes.
        expected: usize,
        /// The length given.
        got: usize,
    },

    /// HKDF refused the requested output length.
    #[error("key derivation failed")]
    KdfFailed,

    /// An Ed25519 signature did not verify.
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// A pre-key bundle that is malformed or whose signatures do not verify (RCP-002 §3).
    #[error("invalid pre-key bundle: {reason}")]
    InvalidPreKeyBundle {
        /// What is wrong with it.
        reason: String,
    },

    /// An algorithm identifier (`alg`, `kem_id`; RCP-002 §12) this version does not define.
    /// Refused before any cryptographic operation (RCP-002-MUST-064).
    #[error("unknown algorithm identifier {id:#04x} in {what}")]
    UnknownAlgorithm {
        /// The field that carried it.
        what: &'static str,
        /// The identifier.
        id: u8,
    },

    /// A device certificate (RCP-014 §3.2) did not verify, or is not from the account the
    /// verifier expected (RCP-014-MUST-004).
    #[error("invalid device certificate: {reason}")]
    InvalidDeviceCertificate {
        /// What is wrong with it.
        reason: String,
    },

    /// A sealed-sender `SenderCertificate` (RCP-016 §5) did not verify, is expired/not yet
    /// valid, exceeds the 7-day lifetime limit, or does not match the trusted contact/device.
    #[error("invalid sender certificate: {reason}")]
    InvalidSenderCertificate {
        /// What is wrong with it.
        reason: String,
    },

    /// A sealed-sender outer envelope or delivery key operation failed (RCP-016).
    #[error("sealed sender error: {reason}")]
    SealedSenderError {
        /// What failed.
        reason: String,
    },

    /// The handshake's key agreement failed: a low-order point, a missing pre-key, a bad
    /// encapsulation (RCP-002 §6).
    #[error("X3DH key agreement failed: {reason}")]
    KeyAgreementFailed {
        /// What failed.
        reason: String,
    },

    /// The Double Ratchet refused a step (RCP-002 §5); the session is unchanged.
    #[error("Double Ratchet error: {reason}")]
    RatchetError {
        /// What failed.
        reason: String,
    },

    /// A message for a chain this session does not have.
    #[error("message from unknown ratchet chain")]
    UnknownChain,

    /// A message whose key was already used or skipped past the limit.
    #[error("message key exhausted or already used")]
    MessageKeyExhausted,

    /// A group sender key operation failed (RCP-009).
    #[error("sender key error: {reason}")]
    SenderKeyError {
        /// What failed.
        reason: String,
    },

    /// The Double Ratchet sending chain has produced its last message
    /// (RCP-002-MUST-045). Nothing was encrypted and the session is unchanged. The chain is
    /// replaced when a message with a new ratchet key arrives from the peer; until then the
    /// session cannot send, and a new handshake is the only other way on.
    #[error(
        "sending chain exhausted: {limit} messages sent without a new ratchet key from the peer"
    )]
    SendChainExhausted {
        /// The chain's message limit.
        limit: u32,
    },

    /// The sender key chain has produced its last message (RCP-009-MUST-078). Nothing was
    /// encrypted and the state is unchanged: rotate the sender key and distribute the new one.
    #[error("sender key chain exhausted after {limit} messages: rotate the sender key")]
    SenderKeyChainExhausted {
        /// The chain's message limit.
        limit: u32,
    },

    /// A counter received from a peer, or read from stored state, is past the limit its
    /// specification sets (RCP-002-MUST-046, RCP-009-MUST-079 / MUST-080). Nothing was changed.
    #[error("{counter} {value} is past the limit of {limit}")]
    CounterOutOfRange {
        /// The counter's name.
        counter: &'static str,
        /// Its value.
        value: u64,
        /// The limit it is past.
        limit: u64,
    },

    /// An ML-KEM-1024 encapsulation key failed the check of FIPS 203 §7.2 (type or modulus
    /// check). In a bundle the bundle is rejected (RCP-002-MUST-054); in a ratchet header it
    /// is an unrecoverable error of the session (RCP-015-MUST-011).
    #[error("invalid ML-KEM-1024 encapsulation key (FIPS 203 §7.2 check failed)")]
    InvalidEncapsulationKey,

    /// Stored state written under the retired ML-KEM-768 parameter set (RCP-002 v0.11 and
    /// earlier, RCP-015 v0.3 and earlier). Refused, never reinterpreted: a 64-byte seed `d || z`
    /// is the same length for both parameter sets and would give an unrelated ML-KEM-1024 key.
    #[error("stored {what} was written for ML-KEM-768, which this build no longer uses")]
    RetiredKemState {
        /// What kind of stored state.
        what: &'static str,
    },

    /// The local policy `pq_policy` is `required` and the peer's bundle is classical
    /// (RCP-002-MUST-060): no session, and the user is told the contact's device offers no
    /// post-quantum key.
    #[error("the contact's device offers no post-quantum key (pq_policy = required)")]
    PostQuantumRequired,

    /// The account's device list says the device publishes post-quantum bundles and the bundle
    /// in hand is classical (RCP-002-MUST-061): a stripped bundle, refused whatever the policy.
    #[error("classical bundle from a device the account lists as post-quantum")]
    DeviceListedPostQuantum,

    /// A classical `HandshakeInit` names a signed pre-key that was published with post-quantum
    /// pre-keys (RCP-002-MUST-058): a downgrade attempt or a bug, refused either way.
    #[error("classical handshake against a post-quantum pre-key bundle")]
    ClassicalInitAgainstPostQuantumBundle,

    /// A ratchet header's `pq_epoch` is above `MAX_PQ_EPOCH`, more than one ahead of this
    /// side's epoch or more than `PQ_EPOCHS_KEPT` behind it (RCP-015-MUST-016, MUST-017).
    /// Nothing was changed.
    #[error("pq_epoch {epoch} is out of range at epoch {current}")]
    PqEpochOutOfRange {
        /// The header's epoch.
        epoch: u32,
        /// This side's epoch.
        current: u32,
    },

    /// The session was closed by an unrecoverable error (RCP-015-MUST-011) or by the layer
    /// above; its keys are erased and it neither encrypts nor decrypts.
    #[error("session closed")]
    SessionClosed,

    /// A feature this build does not have.
    #[error("not implemented: {feature}")]
    NotImplemented {
        /// Which.
        feature: String,
    },
}
