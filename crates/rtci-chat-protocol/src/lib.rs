//! # rtci-chat-protocol
//!
//! Wire protocol types and traits for RTCI Chat (RCP-001).
//!
//! This crate defines:
//! - `PeerId` — peer identity derived from SHA-256 of Ed25519 public key
//! - `Envelope` — the wire-level message unit with cleartext header + encrypted payload + MAC
//! - `MessageType` — TEXT, FILE, CONTROL, DECOY, HANDSHAKE, RELAY_CONTROL
//! - `PaddingStrategy` — pad all messages to fixed bucket sizes
//! - `ProtocolCodec` — CBOR serialization for all wire types
//! - Handshake state machine types (RCP-002), and the pre-key bundle and `HandshakeInit`
//!   maps with their post-quantum fields (RCP-002 §11)
//! - Ephemeral message metadata
//!
//! This crate has no async runtime dependency and compiles to WASM.

pub mod address;
pub mod base45;
pub mod channel_binding;
pub mod codec;
pub mod det_cbor;
pub mod device;
pub mod envelope;
pub mod ephemeral;
pub mod error;
pub mod federation;
pub mod file;
pub mod gossip;
pub mod group;
pub mod handshake;
pub mod identity_rotation;
pub mod media;
pub mod message;
pub mod padding;
pub mod prekey;
pub mod relay_auth;
pub mod shaping;

pub use address::{BridgeAddress, PeerId};
pub use error::ProtocolError;

/// Bucket sizes for message padding (RCP-001 Section 3.6).
/// All envelopes MUST be padded to one of these sizes.
pub const BUCKET_SIZES: [usize; 4] = [256, 1024, 4096, 16384];

/// CBOR codec for encoding/decoding wire protocol types.
pub trait ProtocolCodec: Send + Sync {
    fn encode(&self, envelope: &envelope::Envelope) -> Result<Vec<u8>, ProtocolError>;
    fn decode(&self, bytes: &[u8]) -> Result<envelope::Envelope, ProtocolError>;
}

/// Message padding strategy (RCP-001 Section 3.6).
///
/// Every plaintext is framed and padded before encryption, inside the AEAD, so that the
/// envelope lands exactly on a bucket and the ciphertext length tells a relay nothing but
/// the bucket (RCP-001-MUST-090). [`padding::BucketPadding::pad_to`] frames to the length
/// the envelope requires ([`padding::envelope_payload_length`]); `pad` here frames to the
/// next bucket of [`BUCKET_SIZES`] on its own.
pub trait PaddingStrategy: Send + Sync {
    /// Pad plaintext to the next bucket size.
    /// Returns an error if the plaintext exceeds the maximum bucket size.
    fn pad(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError>;
    /// Remove padding, returning the original plaintext (RCP-001-MUST-091).
    fn unpad(&self, padded: &[u8]) -> Result<Vec<u8>, ProtocolError>;
}
