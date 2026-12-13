//! # rtci-chat-crypto
//!
//! Cryptographic primitives for the RTCI Chat protocol suite.
//!
//! This crate provides:
//! - AEAD encryption (ChaCha20-Poly1305 and AES-256-GCM)
//! - X3DH key agreement for decentralized session establishment
//! - Double Ratchet for forward-secret message encryption
//! - Identity key management (Ed25519 + X25519)
//! - Key derivation (HKDF-SHA-256), and Argon2id for keys from a passphrase
//! - Deniable authentication primitives
//! - Device keys, device certificates and the link-exchange cryptography of multi-device
//!   accounts (RCP-014)
//! - ML-KEM-1024 (FIPS 203), PQXDH (RCP-002 §11) and the post-quantum ratchet (RCP-015), all
//!   pure Rust
//! - Secure memory wiping utilities
//!
//! All types holding secret key material implement `Zeroize` and `ZeroizeOnDrop`.
//! This crate has no async runtime dependency and compiles to WASM.

#![warn(missing_docs)]
// The end-to-end layer has no `unsafe` (CLAUDE.md invariant 6 keeps C out; this keeps
// layout assumptions out). Tests read erased slots with `read_volatile`.
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod aead;
pub mod alg;
pub mod deniable;
pub mod device;
pub mod double_ratchet;
/// The errors of this crate.
pub mod error;
pub mod identity;
pub mod kdf;
pub mod link;
pub mod mlkem;
#[cfg(test)]
mod mlkem_acvp_kat;
pub mod pq_ratchet;
pub mod pqxdh;
pub mod sealed_sender;
pub mod sender_key;
pub mod wipe;
pub mod x3dh;

pub use alg::ED25519;
pub use device::{DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle};
pub use error::CryptoError;
pub use mlkem::KEM_ID;
pub use mlkem::{KemSharedSecret, MlKemCiphertext, MlKemDecapsulationKey, MlKemEncapsulationKey};
pub use pq_ratchet::{PqHeader, PqRatchetSession};
pub use pqxdh::{PqPreKeyBundle, PqPreKeys, PqxdhHeader, SessionKind};
pub use sealed_sender::{
    DeliveryAuthKey, DeliveryAuthToken, DeliveryAuthVerifier, DeliveryKeyBundle, DeliveryKeyPair,
    DeliveryPublicKey, MailboxKey, SealedEnvelope, SenderCertificate, SenderTrustPolicy,
    UnsealedMessage,
};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Generate a fresh X25519 [`x25519_dalek::StaticSecret`] from OS entropy,
/// wiping the temporary seed buffer on drop.
pub fn random_x25519_secret() -> x25519_dalek::StaticSecret {
    use rand_core::{OsRng, RngCore};
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    x25519_dalek::StaticSecret::from(*bytes)
}

// ── Core AEAD abstraction ──────────────────────────────────────────

/// Authenticated encryption with associated data.
///
/// Allows swapping ChaCha20-Poly1305 (internal, constant-time without AES-NI)
/// vs AES-256-GCM (transport disguise, matches TLS cipher) without changing
/// protocol code.
pub trait Aead: Send + Sync {
    /// Seal `plaintext` under `nonce`, authenticating `aad`; returns ciphertext and tag.
    fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Open `ciphertext` (with its tag) under `nonce` and `aad`.
    fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// The key length in bytes.
    fn key_len(&self) -> usize;
    /// The nonce length in bytes.
    fn nonce_len(&self) -> usize;
}

// ── Key Derivation Chain ───────────────────────────────────────────

/// A key derivation function chain for the Double Ratchet.
///
/// Each ratchet step produces a new chain key and a message key.
/// Implements `Zeroize` to ensure chain keys are wiped from memory.
pub trait KdfChain: Zeroize + Send {
    /// One step: the next chain key and this step's message key.
    fn ratchet(&mut self) -> (ChainKey, MessageKey);
}

// ── Double Ratchet Session ─────────────────────────────────────────

/// Manages a Double Ratchet session between two peers.
///
/// Provides forward secrecy and future secrecy: compromise of current
/// keys does not reveal past or future message content.
///
/// The `extra_aad` parameter on `encrypt`/`decrypt` allows higher layers to
/// bind additional context (e.g., a serialized cleartext envelope header)
/// into the AEAD authentication tag. Callers that have no external context
/// to bind pass an empty slice. The internal AAD becomes
/// `ratchet_key || previous_chain_length (u32 BE) || message_number (u32 BE) || extra_aad`
/// so the complete ratchet header (RCP-002-MUST-042) and the external context are
/// authenticated by the same tag.
pub trait RatchetSession: Send {
    /// Encrypt the next message; returns its header and the ciphertext.
    fn encrypt(
        &mut self,
        plaintext: &[u8],
        extra_aad: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError>;

    /// Decrypt a message with its header, stepping the ratchet as the header requires.
    fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
}

// ── X3DH Key Agreement ────────────────────────────────────────────

/// X3DH handshake: produces a shared secret from identity + ephemeral keys.
///
/// Adapted for decentralized use — no central key server required.
/// Pre-key bundles are distributed via relay network or direct exchange.
pub trait KeyAgreement {
    /// The initiator's side: the shared secret and the header to send, from the
    /// recipient's bundle.
    fn initiate(
        &self,
        recipient_bundle: &PreKeyBundle,
    ) -> Result<(SharedSecret, X3dhHeader), CryptoError>;

    /// The responder's side: the shared secret from the initiator's header and the
    /// pre-key secrets it names.
    fn respond(
        &self,
        header: &X3dhHeader,
        spk_secret: &x25519_dalek::StaticSecret,
        opk_secret: Option<&x25519_dalek::StaticSecret>,
    ) -> Result<SharedSecret, CryptoError>;
}

// ── Key material types ─────────────────────────────────────────────
// All types holding secret material derive Zeroize and ZeroizeOnDrop.

/// A 32-byte chain key used in the Double Ratchet KDF chain.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ChainKey(pub [u8; 32]);

/// A 32-byte message key derived from a chain key, used for one message.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey(pub [u8; 32]);

/// A 32-byte shared secret produced by X3DH key agreement.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub [u8; 32]);

/// Header sent with each Double Ratchet message.
///
/// In a post-quantum session (RCP-002 §11.7) the header has three more elements, `pq`
/// (RCP-015 §3.1: `pq_epoch`, `pq_ek`, `pq_ct`); in a classical session it has none, and
/// `pq` is `None`. A session is one or the other for its lifetime (RCP-015-MUST-001): a
/// classical session rejects a header with `pq`, a post-quantum one a header without.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RatchetHeader {
    /// The sender's current ratchet public key (X25519).
    pub ratchet_key: [u8; 32],
    /// Number of messages in the previous sending chain.
    pub previous_chain_length: u32,
    /// Message number in the current sending chain.
    pub message_number: u32,
    /// The post-quantum ratchet's elements (RCP-015 §3.1); `None` in a classical session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq: Option<PqHeader>,
}

impl RatchetHeader {
    /// The part of the AEAD associated data this header is (RCP-002-MUST-042, RCP-015-MUST-002):
    /// `ratchet_key (32) || previous_chain_length (u32 BE) || message_number (u32 BE)`, followed
    /// in a post-quantum session by `pq_header_bytes` (RCP-015 §3.2). The upper layer's own
    /// associated data (the cleartext envelope header, RCP-001-MUST-007) follows it.
    pub fn aad_prefix(&self) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(40 + self.pq.as_ref().map_or(0, PqHeader::header_bytes_len));
        aad.extend_from_slice(&self.ratchet_key);
        aad.extend_from_slice(&self.previous_chain_length.to_be_bytes());
        aad.extend_from_slice(&self.message_number.to_be_bytes());
        if let Some(pq) = &self.pq {
            pq.write_header_bytes(&mut aad);
        }
        aad
    }
}

/// Header sent during X3DH initiation (Alice -> Bob).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct X3dhHeader {
    /// Alice's Ed25519 identity public key.
    pub identity_key: [u8; 32],
    /// Alice's ephemeral X25519 public key.
    pub ephemeral_key: [u8; 32],
    /// ID of Bob's signed pre-key that Alice used.
    pub signed_prekey_id: u32,
    /// ID of Bob's one-time pre-key that Alice used (if any).
    pub one_time_prekey_id: Option<u32>,
}

/// A pre-key bundle published by a peer for X3DH handshakes.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct PreKeyBundle {
    /// Ed25519 identity public key.
    pub identity_key: [u8; 32],
    /// X25519 signed pre-key public key.
    pub signed_prekey: [u8; 32],
    /// Signed pre-key identifier.
    pub signed_prekey_id: u32,
    /// Ed25519 signature over (signed_prekey || signed_prekey_id). 64 bytes.
    pub signed_prekey_sig: Vec<u8>,
    /// One-time pre-keys (may be empty if exhausted).
    pub one_time_prekeys: Vec<OneTimePreKey>,
}

/// A single one-time pre-key in a pre-key bundle.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OneTimePreKey {
    /// The key's id.
    pub id: u32,
    /// The X25519 public key.
    pub key: [u8; 32],
}

/// An Ed25519 identity keypair with its derived X25519 key.
///
/// The identity key is long-lived and its SHA-256 hash forms the PeerId.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    /// Ed25519 signing key (secret).
    #[zeroize(skip)] // ed25519_dalek handles its own zeroization
    pub signing_key: ed25519_dalek::SigningKey,
}

impl IdentityKeyPair {
    /// Generate a new random identity keypair.
    pub fn generate() -> Self {
        use rand::rngs::OsRng;
        let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Get the Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Get the public key bytes.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    /// Restore an identity keypair from a saved 32-byte secret key.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(secret);
        Self { signing_key }
    }

    /// Export the secret key bytes for persistence, in a buffer that erases itself when
    /// dropped (review L-3). SECURITY: These bytes must be stored encrypted.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Compute the PeerId: SHA-256 of the Ed25519 public key.
    pub fn peer_id(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(self.public_key_bytes());
        hasher.finalize().into()
    }
}
