//! Hybrid post-quantum Sealed Sender Envelopes and blind mailbox primitives (RCP-016).
//!
//! This module implements the cryptographic layer of RCP-016 in pure Rust (zero C dependencies,
//! WASM-compatible, all secret material zeroized on drop):
//!
//! - [`DeliveryKeyPair`] / [`DeliveryPublicKey`] / [`DeliveryKeyBundle`]: recipient hybrid
//!   `X25519` + `ML-KEM-1024` (`kem_id = 0x02`) delivery keys.
//! - [`SenderCertificate`]: short-lived (`<= 7d`), decentralized, account-signed sender
//!   certificate (zero central CA, zero phone numbers or usernames; CLAUDE.md Invariant 1),
//!   optionally carrying an RCP-014 §3.2 [`DeviceCertificate`].
//! - [`SealedEnvelope`]: hybrid `X25519` + `ML-KEM-1024` + `HKDF-SHA256`
//!   (`info = "rtci-chat-sealed-sender-v1"`) + `ChaCha20-Poly1305` outer envelope encrypting a
//!   bucket-padded (`[256, 1024, 4096, 16384]` bytes; Invariants 3 & 4) inner payload.
//! - [`MailboxKey`] / [`derive_blinded_mailbox_id`] and [`DeliveryAuthKey`] /
//!   [`DeliveryAuthToken`] / [`DeliveryAuthVerifier`]: blinded mailbox routing and
//!   sender-anonymous spam gating via constant-time `SHA-256` verifier commitments.

use crate::aead::ChaCha20Poly1305Cipher;
use crate::alg::{ED25519, check_sig_alg};
use crate::device::{DeviceCertificate, device_id};
use crate::kdf::hkdf_sha256_fixed;
use crate::mlkem::{
    KEM_ID, KemSharedSecret, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, ML_KEM_1024_SEED_LEN,
    MlKemCiphertext, MlKemDecapsulationKey, MlKemEncapsulationKey, check_kem_id,
};
use crate::{Aead, CryptoError, IdentityKeyPair};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Wire format version for RCP-016 v0.1 (`0x01`).
pub const SEALED_ENVELOPE_VERSION: u8 = 0x01;
/// Inner `SealedPayload` framing version (`0x01`).
pub const SEALED_PAYLOAD_VERSION: u8 = 0x01;
/// HKDF-SHA256 `info` string for outer envelope key/nonce derivation (RCP-016 §6.2).
pub const SEALED_SENDER_INFO: &[u8] = b"rtci-chat-sealed-sender-v1";
/// Domain-separation prefix for the outer HKDF transcript salt (RCP-016 §6.2).
pub const SEALED_SENDER_SALT_PREFIX: &[u8] = b"rtci-chat-sealed-sender-salt-v1";
/// Domain-separation prefix for the outer ChaCha20-Poly1305 AAD (RCP-016 §6.3).
pub const SEALED_SENDER_AAD_PREFIX: &[u8] = b"RCP-016-sealed-aad-v1";
/// Domain-separation label for `DeliveryKeyBundle` signatures (RCP-016 §4.2).
pub const DELIVERY_KEY_BUNDLE_LABEL: &[u8; 23] = b"RCP-016-delivery-key-v1";
/// Domain-separation label for `SenderCertificate` signatures (RCP-016 §5.3).
pub const SENDER_CERT_LABEL: &[u8; 22] = b"RCP-016-sender-cert-v1";
/// Exact length of `SenderCertificate::signing_input`: 172 bytes (RCP-016 §5.3).
pub const SENDER_CERT_SIGNING_INPUT_LEN: usize = 22 + 1 + 1 + 32 + 32 + 32 + 32 + 4 + 8 + 8;
/// Fixed binary core length of `SenderCertificate` (before the optional `device_cert` flag).
pub const SENDER_CERT_CORE_LEN: usize = 1 + 1 + 32 + 32 + 32 + 32 + 4 + 8 + 8 + 64;
/// Binary length of an encoded RCP-014 `DeviceCertificate` inside `SenderCertificate`.
pub const DEVICE_CERT_WIRE_LEN: usize = 1 + 32 + 1 + 32 + 8 + 64;
/// Exact canonical binary length of [`DeliveryPublicKey`]: 1,605 bytes (RCP-016 §4.1).
pub const DELIVERY_PUBLIC_KEY_LEN: usize = 4 + 1 + 32 + ML_KEM_1024_EK_LEN;
/// Exact cleartext header length of [`SealedEnvelope`]: 1,638 bytes (RCP-016 §6.1).
pub const SEALED_ENVELOPE_HEADER_LEN: usize = 1 + 1 + 4 + 32 + 32 + ML_KEM_1024_CT_LEN;
/// ChaCha20-Poly1305 authentication tag length in bytes.
pub const SEALED_AEAD_TAG_LEN: usize = 16;
/// Length prefix size for bucket padding inside the outer AEAD (RCP-001 §3.6, RCP-016 §6.4).
pub const SEALED_PADDING_LEN_PREFIX: usize = 4;
/// Standard bucket sizes enforced inside every sealed outer AEAD (RCP-001 §3.6, RCP-016 §6.4).
pub const SEALED_BUCKET_SIZES: [usize; 4] = [256, 1024, 4096, 16384];
/// Maximum serialized `SealedPayload` bytes that fit inside the largest bucket (`16384 - 4`).
pub const MAX_SEALED_PAYLOAD_LEN: usize = 16384 - SEALED_PADDING_LEN_PREFIX;
/// Maximum `SenderCertificate` validity duration: 7 days in milliseconds (RCP-016 §5.2).
pub const MAX_SENDER_CERT_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Domain-separation label for blinded mailbox ID derivation (RCP-016 §7.1).
pub const MAILBOX_ID_LABEL: &[u8; 21] = b"RCP-016-mailbox-id-v1";
/// Domain-separation label for `DeliveryAuthToken` derivation (RCP-016 §7.2).
pub const DELIVERY_TOKEN_LABEL: &[u8; 25] = b"RCP-016-delivery-token-v1";
/// Domain-separation label for `DeliveryAuthVerifier` derivation (RCP-016 §7.2).
pub const DELIVERY_VERIFIER_LABEL: &[u8; 28] = b"RCP-016-delivery-verifier-v1";
/// Maximum active `DeliveryAuthVerifier` digests per mailbox during key rotation (RCP-016 §7.2).
pub const MAX_DELIVERY_AUTH_VERIFIERS: usize = 4;

// ── Serde helpers for 64-byte signatures ──────────────────────────────────────

mod serde_sig64 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("64-byte Ed25519 signature")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<[u8; 64], E> {
                self.visit_bytes(&v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<[u8; 64], A::Error> {
                let mut v = Vec::with_capacity(64);
                while let Some(b) = seq.next_element::<u8>()? {
                    if v.len() == 64 {
                        return Err(serde::de::Error::invalid_length(65, &self));
                    }
                    v.push(b);
                }
                self.visit_bytes(&v)
            }
        }
        d.deserialize_bytes(V)
    }
}

// ── §4 Delivery Keys ──────────────────────────────────────────────────────────

/// Recipient hybrid `X25519` + `ML-KEM-1024` keypair for unsealing RCP-016 envelopes.
///
/// Both private keys are zeroized automatically on drop (RCP-016-MUST-001, MUST-003).
pub struct DeliveryKeyPair {
    /// Caller-assigned rotation identifier for this delivery keypair.
    delivery_key_id: u32,
    /// Static X25519 secret key (zeroized by `x25519-dalek` on drop).
    x25519_secret: StaticSecret,
    /// ML-KEM-1024 decapsulation key seed (64 bytes, zeroized on drop).
    ml_kem_dk: MlKemDecapsulationKey,
}

impl Zeroize for DeliveryKeyPair {
    fn zeroize(&mut self) {
        // Replacing `x25519_secret` drops the previous `StaticSecret`, which runs
        // `x25519-dalek`'s `Drop` impl and zeroizes its 32-byte scalar.
        self.x25519_secret = StaticSecret::from([0u8; 32]);
        self.ml_kem_dk.zeroize();
    }
}

impl Drop for DeliveryKeyPair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DeliveryKeyPair {}

impl core::fmt::Debug for DeliveryKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeliveryKeyPair")
            .field("delivery_key_id", &self.delivery_key_id)
            .field("x25519_secret", &"[REDACTED]")
            .field("ml_kem_dk", &"[REDACTED]")
            .finish()
    }
}

impl DeliveryKeyPair {
    /// Generate a fresh random hybrid `X25519` + `ML-KEM-1024` delivery keypair from OS randomness.
    pub fn generate(delivery_key_id: u32) -> Self {
        let x25519_secret = crate::random_x25519_secret();
        let ml_kem_dk = MlKemDecapsulationKey::generate();
        Self {
            delivery_key_id,
            x25519_secret,
            ml_kem_dk,
        }
    }

    /// Reconstruct a delivery keypair from persisted secret bytes.
    ///
    /// SECURITY: `x25519_secret` and `ml_kem_seed` must be stored encrypted at rest.
    pub fn from_secrets(
        delivery_key_id: u32,
        mut x25519_secret: [u8; 32],
        mut ml_kem_seed: [u8; ML_KEM_1024_SEED_LEN],
    ) -> Self {
        let sk = StaticSecret::from(x25519_secret);
        let dk = MlKemDecapsulationKey::from_seed(&ml_kem_seed);
        x25519_secret.zeroize();
        ml_kem_seed.zeroize();
        Self {
            delivery_key_id,
            x25519_secret: sk,
            ml_kem_dk: dk,
        }
    }

    /// Return this delivery keypair's identifier.
    pub fn delivery_key_id(&self) -> u32 {
        self.delivery_key_id
    }

    /// Export the X25519 secret bytes in a zeroizing wrapper for encrypted persistence.
    pub fn x25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.x25519_secret.to_bytes())
    }

    /// Access the 64-byte ML-KEM-1024 seed for encrypted persistence.
    pub fn ml_kem_seed(&self) -> &[u8; ML_KEM_1024_SEED_LEN] {
        self.ml_kem_dk.seed()
    }

    /// Derive the public half ([`DeliveryPublicKey`]) to publish to senders.
    pub fn public_key(&self) -> DeliveryPublicKey {
        let x25519_pub = X25519Public::from(&self.x25519_secret).to_bytes();
        let ml_kem_ek = self.ml_kem_dk.encapsulation_key();
        DeliveryPublicKey {
            delivery_key_id: self.delivery_key_id,
            kem_id: KEM_ID,
            x25519_pub,
            ml_kem_ek,
        }
    }

    /// Sign a [`DeliveryKeyBundle`] binding this delivery public key to `account_key` until
    /// `not_after_ms` (Unix epoch milliseconds).
    pub fn sign_bundle(
        &self,
        account_key: &IdentityKeyPair,
        not_after_ms: u64,
    ) -> DeliveryKeyBundle {
        let public_key = self.public_key();
        let ak_pub = account_key.public_key_bytes();
        let peer_id = account_key.peer_id();
        let input = delivery_key_bundle_signing_input(ED25519, &peer_id, &public_key, not_after_ms);
        let signature = account_key.signing_key.sign(&input).to_bytes();
        DeliveryKeyBundle {
            sig_alg: ED25519,
            ak_pub,
            public_key,
            not_after_ms,
            signature,
        }
    }
}

/// Recipient hybrid `X25519` + `ML-KEM-1024` delivery public key (RCP-016 §4.1).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveryPublicKey {
    /// Rotation identifier matching the recipient's [`DeliveryKeyPair`].
    pub delivery_key_id: u32,
    /// KEM algorithm identifier (`0x02` = ML-KEM-1024).
    pub kem_id: u8,
    /// Recipient X25519 public key (32 bytes).
    pub x25519_pub: [u8; 32],
    /// Recipient ML-KEM-1024 encapsulation key (1,568 bytes).
    pub ml_kem_ek: MlKemEncapsulationKey,
}

impl DeliveryPublicKey {
    /// Validate algorithm identifier (`kem_id == 0x02`) and FIPS 203 §7.2 encapsulation key
    /// modulus check (RCP-016-MUST-002, MUST-004).
    pub fn check(&self) -> Result<(), CryptoError> {
        check_kem_id(self.kem_id, "delivery public key kem_id")?;
        self.ml_kem_ek.check()
    }

    /// Deterministic 1,605-byte binary serialization (RCP-016-MUST-003):
    /// `delivery_key_id (u32 BE) || kem_id (u8) || x25519_pub (32B) || ml_kem_ek (1568B)`.
    pub fn to_bytes(&self) -> [u8; DELIVERY_PUBLIC_KEY_LEN] {
        let mut out = [0u8; DELIVERY_PUBLIC_KEY_LEN];
        out[0..4].copy_from_slice(&self.delivery_key_id.to_be_bytes());
        out[4] = self.kem_id;
        out[5..37].copy_from_slice(&self.x25519_pub);
        out[37..].copy_from_slice(self.ml_kem_ek.as_bytes());
        out
    }

    /// Deserialize from the canonical 1,605-byte encoding and validate `kem_id` + FIPS 203 §7.2
    /// encapsulation key modulus check (RCP-016-MUST-003, MUST-004).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != DELIVERY_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: DELIVERY_PUBLIC_KEY_LEN,
                got: bytes.len(),
            });
        }
        let delivery_key_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let kem_id = bytes[4];
        check_kem_id(kem_id, "delivery public key kem_id")?;
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&bytes[5..37]);
        let ml_kem_ek = MlKemEncapsulationKey::from_slice(&bytes[37..])?;
        ml_kem_ek.check()?;
        Ok(Self {
            delivery_key_id,
            kem_id,
            x25519_pub,
            ml_kem_ek,
        })
    }
}

/// Build the 1,669-byte signing input for [`DeliveryKeyBundle`] (RCP-016 §4.2).
pub fn delivery_key_bundle_signing_input(
    sig_alg: u8,
    peer_id: &[u8; 32],
    public_key: &DeliveryPublicKey,
    not_after_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(23 + 1 + 32 + DELIVERY_PUBLIC_KEY_LEN + 8);
    out.extend_from_slice(DELIVERY_KEY_BUNDLE_LABEL);
    out.push(sig_alg);
    out.extend_from_slice(peer_id);
    out.extend_from_slice(&public_key.to_bytes());
    out.extend_from_slice(&not_after_ms.to_be_bytes());
    out
}

/// Account-authenticated [`DeliveryPublicKey`] published by a recipient (RCP-016 §4.2).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveryKeyBundle {
    /// Signature algorithm identifier (`0x01` = Ed25519).
    pub sig_alg: u8,
    /// Recipient Ed25519 account public key (`PeerId = SHA-256(ak_pub)`).
    pub ak_pub: [u8; 32],
    /// The signed hybrid delivery public key.
    pub public_key: DeliveryPublicKey,
    /// Expiry timestamp (Unix epoch milliseconds).
    pub not_after_ms: u64,
    /// Ed25519 signature by `ak_pub` over [`delivery_key_bundle_signing_input`].
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
}

impl DeliveryKeyBundle {
    /// Derived `PeerId = SHA-256(ak_pub)`.
    pub fn peer_id(&self) -> [u8; 32] {
        Sha256::digest(self.ak_pub).into()
    }

    /// Verify algorithm IDs, recipient `PeerId`, expiry, FIPS 203 key validity, and Ed25519
    /// signature (RCP-016-MUST-002, MUST-004).
    pub fn verify(&self, expected_peer_id: &[u8; 32], now_ms: u64) -> Result<(), CryptoError> {
        check_sig_alg(self.sig_alg, "delivery key bundle sig_alg")?;
        self.public_key.check()?;
        let derived_peer_id = self.peer_id();
        if !bool::from(derived_peer_id.ct_eq(expected_peer_id)) {
            return Err(CryptoError::SealedSenderError {
                reason: "delivery key bundle account key does not match expected PeerId".into(),
            });
        }
        if now_ms > self.not_after_ms {
            return Err(CryptoError::SealedSenderError {
                reason: "delivery key bundle has expired".into(),
            });
        }
        let vk =
            VerifyingKey::from_bytes(&self.ak_pub).map_err(|_| CryptoError::SealedSenderError {
                reason: "invalid Ed25519 account public key in delivery key bundle".into(),
            })?;
        let input = delivery_key_bundle_signing_input(
            self.sig_alg,
            &derived_peer_id,
            &self.public_key,
            self.not_after_ms,
        );
        let sig = Signature::from_bytes(&self.signature);
        vk.verify(&input, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

// ── §5 Decentralized SenderCertificate ────────────────────────────────────────

/// Build the 172-byte signing input covered by [`SenderCertificate::ak_signature`] (RCP-016 §5.3).
#[allow(clippy::too_many_arguments)]
pub fn sender_certificate_signing_input(
    version: u8,
    sig_alg: u8,
    sender_peer_id: &[u8; 32],
    sender_device_id: &[u8; 32],
    sender_ak_pub: &[u8; 32],
    sender_dk_pub: &[u8; 32],
    delivery_key_id: u32,
    not_before_ms: u64,
    not_after_ms: u64,
) -> [u8; SENDER_CERT_SIGNING_INPUT_LEN] {
    let mut out = [0u8; SENDER_CERT_SIGNING_INPUT_LEN];
    let mut pos = 0;
    out[pos..pos + 22].copy_from_slice(SENDER_CERT_LABEL);
    pos += 22;
    out[pos] = version;
    pos += 1;
    out[pos] = sig_alg;
    pos += 1;
    out[pos..pos + 32].copy_from_slice(sender_peer_id);
    pos += 32;
    out[pos..pos + 32].copy_from_slice(sender_device_id);
    pos += 32;
    out[pos..pos + 32].copy_from_slice(sender_ak_pub);
    pos += 32;
    out[pos..pos + 32].copy_from_slice(sender_dk_pub);
    pos += 32;
    out[pos..pos + 4].copy_from_slice(&delivery_key_id.to_be_bytes());
    pos += 4;
    out[pos..pos + 8].copy_from_slice(&not_before_ms.to_be_bytes());
    pos += 8;
    out[pos..pos + 8].copy_from_slice(&not_after_ms.to_be_bytes());
    out
}

/// Decentralized, account-signed sender certificate carried inside a [`SealedEnvelope`]
/// (RCP-016 §5).
///
/// Contains only cryptographic identifiers (`PeerId`, `DeviceId`, `AK`, `DK`) and a bounded
/// validity window (`<= 7d`); zero phone numbers, emails, usernames, or central CA signatures
/// (CLAUDE.md Invariant 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderCertificate {
    /// Format version (`0x01`).
    pub version: u8,
    /// Signature algorithm of `sender_ak_pub` / `ak_signature` (`0x01` = Ed25519).
    pub sig_alg: u8,
    /// Sender's account `PeerId = SHA-256(sender_ak_pub)`.
    pub sender_peer_id: [u8; 32],
    /// Sender's device ID `SHA-256("RCP-014-device-id-v1" || sender_dk_pub)`.
    pub sender_device_id: [u8; 32],
    /// Sender's Ed25519 Account Key public key (`AK_pub`).
    pub sender_ak_pub: [u8; 32],
    /// Sender's Ed25519 Device Key public key (`DK_pub`).
    pub sender_dk_pub: [u8; 32],
    /// Bound delivery/certificate generation identifier.
    pub delivery_key_id: u32,
    /// Start of validity window (Unix epoch milliseconds).
    pub not_before_ms: u64,
    /// End of validity window (Unix epoch milliseconds; `not_after_ms - not_before_ms <= 7d`).
    pub not_after_ms: u64,
    /// Ed25519 signature by `sender_ak_pub` over [`Self::signing_input`].
    pub ak_signature: [u8; 64],
    /// Optional RCP-014 §3.2 [`DeviceCertificate`] binding `sender_ak_pub -> sender_dk_pub`.
    pub device_cert: Option<DeviceCertificate>,
}

impl Zeroize for SenderCertificate {
    fn zeroize(&mut self) {
        self.version.zeroize();
        self.sig_alg.zeroize();
        self.sender_peer_id.zeroize();
        self.sender_device_id.zeroize();
        self.sender_ak_pub.zeroize();
        self.sender_dk_pub.zeroize();
        self.delivery_key_id.zeroize();
        self.not_before_ms.zeroize();
        self.not_after_ms.zeroize();
        self.ak_signature.zeroize();
        if let Some(dc) = &mut self.device_cert {
            dc.alg.zeroize();
            dc.ak.zeroize();
            dc.dk_alg.zeroize();
            dc.dk.zeroize();
            dc.created.zeroize();
            dc.sig.zeroize();
        }
        self.device_cert = None;
    }
}

impl SenderCertificate {
    /// Sign a short-lived `SenderCertificate` using the sender's Account Key (`AK`)
    /// (RCP-016-MUST-005, MUST-006).
    ///
    /// Rejects inverted timestamps, lifetimes exceeding [`MAX_SENDER_CERT_LIFETIME_MS`] (7 days),
    /// or an attached `device_cert` that does not verify for `(account_key, sender_dk_pub)`.
    pub fn sign(
        account_key: &IdentityKeyPair,
        sender_dk_pub: &[u8; 32],
        delivery_key_id: u32,
        not_before_ms: u64,
        not_after_ms: u64,
        device_cert: Option<DeviceCertificate>,
    ) -> Result<Self, CryptoError> {
        check_cert_window(not_before_ms, not_after_ms)?;
        let sender_ak_pub = account_key.public_key_bytes();
        let sender_peer_id = account_key.peer_id();
        let sender_device_id = device_id(sender_dk_pub);

        if let Some(ref dc) = device_cert {
            dc.verify_under_account_key(&sender_ak_pub)?;
            if !bool::from(dc.dk.ct_eq(sender_dk_pub)) {
                return Err(CryptoError::InvalidSenderCertificate {
                    reason: "attached DeviceCertificate dk does not match sender_dk_pub".into(),
                });
            }
        }

        let input = sender_certificate_signing_input(
            SEALED_ENVELOPE_VERSION,
            ED25519,
            &sender_peer_id,
            &sender_device_id,
            &sender_ak_pub,
            sender_dk_pub,
            delivery_key_id,
            not_before_ms,
            not_after_ms,
        );
        let ak_signature = account_key.signing_key.sign(&input).to_bytes();

        Ok(Self {
            version: SEALED_ENVELOPE_VERSION,
            sig_alg: ED25519,
            sender_peer_id,
            sender_device_id,
            sender_ak_pub,
            sender_dk_pub: *sender_dk_pub,
            delivery_key_id,
            not_before_ms,
            not_after_ms,
            ak_signature,
            device_cert,
        })
    }

    /// Reconstruct the exact 172-byte signing input covered by `ak_signature` (RCP-016 §5.3).
    pub fn signing_input(&self) -> [u8; SENDER_CERT_SIGNING_INPUT_LEN] {
        sender_certificate_signing_input(
            self.version,
            self.sig_alg,
            &self.sender_peer_id,
            &self.sender_device_id,
            &self.sender_ak_pub,
            &self.sender_dk_pub,
            self.delivery_key_id,
            self.not_before_ms,
            self.not_after_ms,
        )
    }

    /// Cryptographically verify the certificate and its freshness at `now_ms`
    /// (RCP-016-MUST-002, MUST-006, MUST-007).
    pub fn verify(&self, now_ms: u64) -> Result<(), CryptoError> {
        if self.version != SEALED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                what: "sender certificate version",
                id: self.version,
            });
        }
        check_sig_alg(self.sig_alg, "sender certificate sig_alg")?;
        check_cert_window(self.not_before_ms, self.not_after_ms)?;

        if now_ms < self.not_before_ms {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "sender certificate is not yet valid".into(),
            });
        }
        if now_ms > self.not_after_ms {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "sender certificate has expired".into(),
            });
        }

        let expected_peer_id: [u8; 32] = Sha256::digest(self.sender_ak_pub).into();
        if !bool::from(expected_peer_id.ct_eq(&self.sender_peer_id)) {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "sender_ak_pub does not hash to sender_peer_id".into(),
            });
        }

        let expected_device_id = device_id(&self.sender_dk_pub);
        if !bool::from(expected_device_id.ct_eq(&self.sender_device_id)) {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "sender_dk_pub does not hash to sender_device_id".into(),
            });
        }

        let ak_vk = VerifyingKey::from_bytes(&self.sender_ak_pub).map_err(|_| {
            CryptoError::InvalidSenderCertificate {
                reason: "sender_ak_pub is not a valid Ed25519 public key".into(),
            }
        })?;
        // Ensure sender_dk_pub is also a valid Ed25519 public key encoding.
        let _ = VerifyingKey::from_bytes(&self.sender_dk_pub).map_err(|_| {
            CryptoError::InvalidSenderCertificate {
                reason: "sender_dk_pub is not a valid Ed25519 public key".into(),
            }
        })?;

        let sig = Signature::from_bytes(&self.ak_signature);
        ak_vk.verify(&self.signing_input(), &sig).map_err(|_| {
            CryptoError::InvalidSenderCertificate {
                reason: "sender certificate signature verification failed".into(),
            }
        })?;

        if let Some(ref dc) = self.device_cert {
            dc.verify_under_account_key(&self.sender_ak_pub)?;
            if !bool::from(dc.dk.ct_eq(&self.sender_dk_pub)) {
                return Err(CryptoError::InvalidSenderCertificate {
                    reason: "device certificate dk does not match sender_dk_pub".into(),
                });
            }
        }

        Ok(())
    }

    /// Verify the certificate and bind it to an expected contact `PeerId` (RCP-016-MUST-008).
    pub fn verify_for_peer(
        &self,
        expected_peer_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<(), CryptoError> {
        self.verify(now_ms)?;
        if !bool::from(self.sender_peer_id.ct_eq(expected_peer_id)) {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "sender_peer_id does not match expected contact PeerId".into(),
            });
        }
        Ok(())
    }

    /// Verify the certificate against an expected contact `PeerId` and optional allowed
    /// `DeviceId` list (from an accepted RCP-014 `DeviceList`) (RCP-016-MUST-008).
    pub fn verify_for_contact(
        &self,
        expected_peer_id: &[u8; 32],
        allowed_devices: Option<&[[u8; 32]]>,
        now_ms: u64,
    ) -> Result<(), CryptoError> {
        self.verify_for_peer(expected_peer_id, now_ms)?;
        if let Some(devices) = allowed_devices {
            let mut matched = subtle::Choice::from(0u8);
            for dev in devices {
                matched |= self.sender_device_id.ct_eq(dev);
            }
            if !bool::from(matched) {
                return Err(CryptoError::InvalidSenderCertificate {
                    reason: "sender_device_id is not present on the contact's accepted device list"
                        .into(),
                });
            }
        }
        Ok(())
    }

    /// Canonical binary encoding of `SenderCertificate` (215 bytes without `device_cert`,
    /// 353 bytes with `device_cert`; RCP-016 §5.1).
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = SENDER_CERT_CORE_LEN
            + 1
            + if self.device_cert.is_some() {
                DEVICE_CERT_WIRE_LEN
            } else {
                0
            };
        let mut out = Vec::with_capacity(cap);
        out.push(self.version);
        out.push(self.sig_alg);
        out.extend_from_slice(&self.sender_peer_id);
        out.extend_from_slice(&self.sender_device_id);
        out.extend_from_slice(&self.sender_ak_pub);
        out.extend_from_slice(&self.sender_dk_pub);
        out.extend_from_slice(&self.delivery_key_id.to_be_bytes());
        out.extend_from_slice(&self.not_before_ms.to_be_bytes());
        out.extend_from_slice(&self.not_after_ms.to_be_bytes());
        out.extend_from_slice(&self.ak_signature);
        match &self.device_cert {
            None => out.push(0x00),
            Some(dc) => {
                out.push(0x01);
                out.push(dc.alg);
                out.extend_from_slice(&dc.ak);
                out.push(dc.dk_alg);
                out.extend_from_slice(&dc.dk);
                out.extend_from_slice(&dc.created.to_be_bytes());
                out.extend_from_slice(&dc.sig);
            }
        }
        out
    }

    /// Decode a `SenderCertificate` from the start of `bytes`, returning `(cert, bytes_consumed)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), CryptoError> {
        if bytes.len() < SENDER_CERT_CORE_LEN + 1 {
            return Err(CryptoError::InvalidSenderCertificate {
                reason: "truncated sender certificate".into(),
            });
        }
        let mut pos = 0;
        let version = bytes[pos];
        pos += 1;
        let sig_alg = bytes[pos];
        pos += 1;
        let mut sender_peer_id = [0u8; 32];
        sender_peer_id.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let mut sender_device_id = [0u8; 32];
        sender_device_id.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let mut sender_ak_pub = [0u8; 32];
        sender_ak_pub.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let mut sender_dk_pub = [0u8; 32];
        sender_dk_pub.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let delivery_key_id =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;
        let not_before_ms = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let not_after_ms = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let mut ak_signature = [0u8; 64];
        ak_signature.copy_from_slice(&bytes[pos..pos + 64]);
        pos += 64;

        let has_dc = bytes[pos];
        pos += 1;
        let device_cert = match has_dc {
            0x00 => None,
            0x01 => {
                if bytes.len() < pos + DEVICE_CERT_WIRE_LEN {
                    return Err(CryptoError::InvalidSenderCertificate {
                        reason: "truncated device certificate inside sender certificate".into(),
                    });
                }
                let alg = bytes[pos];
                pos += 1;
                let mut ak = [0u8; 32];
                ak.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
                let dk_alg = bytes[pos];
                pos += 1;
                let mut dk = [0u8; 32];
                dk.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
                let created = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&bytes[pos..pos + 64]);
                pos += 64;
                Some(DeviceCertificate {
                    alg,
                    ak,
                    dk_alg,
                    dk,
                    created,
                    sig,
                })
            }
            other => {
                return Err(CryptoError::InvalidSenderCertificate {
                    reason: format!("invalid device_cert presence flag {other:#04x}"),
                });
            }
        };

        Ok((
            Self {
                version,
                sig_alg,
                sender_peer_id,
                sender_device_id,
                sender_ak_pub,
                sender_dk_pub,
                delivery_key_id,
                not_before_ms,
                not_after_ms,
                ak_signature,
                device_cert,
            },
            pos,
        ))
    }
}

fn check_cert_window(not_before_ms: u64, not_after_ms: u64) -> Result<(), CryptoError> {
    if not_after_ms < not_before_ms {
        return Err(CryptoError::InvalidSenderCertificate {
            reason: "not_after_ms precedes not_before_ms".into(),
        });
    }
    if not_after_ms - not_before_ms > MAX_SENDER_CERT_LIFETIME_MS {
        return Err(CryptoError::InvalidSenderCertificate {
            reason: format!(
                "sender certificate validity window exceeds maximum of {MAX_SENDER_CERT_LIFETIME_MS} ms (7 days)"
            ),
        });
    }
    Ok(())
}

// ── §6 Hybrid Post-Quantum Sealed Outer Envelope ──────────────────────────────

/// Policy governing sender verification inside [`SealedEnvelope::unseal`] (RCP-016-MUST-008).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderTrustPolicy {
    /// Accept any cryptographically valid, fresh `SenderCertificate` (caller matches against its
    /// contact table afterward, e.g., for contact lookup by `sender_peer_id`).
    AnyValidCertificate,
    /// Require the unsealed `SenderCertificate` to belong to `peer_id` and, when
    /// `allowed_devices` is `Some`, require `sender_device_id` to be in the accepted device set.
    ExpectedPeer {
        /// Trusted contact `PeerId = SHA-256(AK_pub)`.
        peer_id: [u8; 32],
        /// Optional accepted `DeviceId`s from the contact's RCP-014 `DeviceList`.
        allowed_devices: Option<Vec<[u8; 32]>>,
    },
}

/// Decrypted result of [`SealedEnvelope::unseal`], zeroized on drop (RCP-016-MUST-014).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UnsealedMessage {
    /// Verified sender certificate extracted from inside the outer AEAD.
    pub sender_cert: SenderCertificate,
    /// Inner envelope bytes (e.g., Double Ratchet / PQXDH / MLS payload).
    pub inner_envelope_bytes: Vec<u8>,
    /// Destination `mailbox_target` authenticated in the outer AAD.
    pub mailbox_target: [u8; 32],
    /// Recipient `delivery_key_id` authenticated in the outer AAD.
    pub delivery_key_id: u32,
}

impl core::fmt::Debug for UnsealedMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnsealedMessage")
            .field("sender_peer_id", &self.sender_cert.sender_peer_id)
            .field("sender_device_id", &self.sender_cert.sender_device_id)
            .field("delivery_key_id", &self.delivery_key_id)
            .field("inner_len", &self.inner_envelope_bytes.len())
            .finish()
    }
}

/// Diagnostic KDF transcript returned by deterministic test-hook sealing for spec vectors.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct SealedKdfTranscript {
    /// X25519 Diffie-Hellman shared secret (32 bytes).
    pub dh_ss: [u8; 32],
    /// ML-KEM-1024 shared secret (32 bytes).
    pub kem_ss: [u8; 32],
    /// 32-byte domain-separated HKDF transcript salt.
    pub salt: [u8; 32],
    /// Derived 32-byte ChaCha20-Poly1305 key.
    pub aead_key: [u8; 32],
    /// Derived 12-byte ChaCha20-Poly1305 nonce.
    pub aead_nonce: [u8; 12],
    /// Bucket size selected for the padded inner payload.
    pub bucket_size: usize,
}

/// Hybrid post-quantum Sealed Sender outer envelope (`v = 1`, RCP-016 §6).
///
/// Cleartext fields visible to a relay are strictly limited to `version`, `kem_id`,
/// `delivery_key_id`, `mailbox_target`, `ephemeral_x25519_pub`, `ml_kem_ciphertext`, and
/// `ciphertext` (ZERO `source_hint`, ZERO `sender_peer_id`, ZERO `msg_type`, ZERO unpadded
/// length; RCP-016-MUST-011).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedEnvelope {
    /// Format version (`0x01`).
    pub version: u8,
    /// KEM identifier (`0x02` = ML-KEM-1024).
    pub kem_id: u8,
    /// Recipient delivery key rotation ID.
    pub delivery_key_id: u32,
    /// Destination `PeerId` or blinded mailbox routing token (32 bytes).
    pub mailbox_target: [u8; 32],
    /// Fresh per-envelope ephemeral X25519 public key (32 bytes).
    pub ephemeral_x25519_pub: [u8; 32],
    /// ML-KEM-1024 encapsulation ciphertext (1,568 bytes).
    pub ml_kem_ciphertext: MlKemCiphertext,
    /// ChaCha20-Poly1305 ciphertext + 16-byte tag over the bucket-padded `SealedPayload`.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Seal `(sender_cert, inner_envelope_bytes)` to `recipient` for `mailbox_target` using
    /// hybrid `X25519` + `ML-KEM-1024`, mandatory bucket padding (`[256, 1024, 4096, 16384]`),
    /// and `ChaCha20-Poly1305` (RCP-016-MUST-009 through MUST-012).
    pub fn seal(
        recipient: &DeliveryPublicKey,
        mailbox_target: [u8; 32],
        sender_cert: &SenderCertificate,
        inner_envelope_bytes: &[u8],
    ) -> Result<Self, CryptoError> {
        recipient.check()?;
        let payload = Zeroizing::new(encode_sealed_payload(sender_cert, inner_envelope_bytes)?);
        let padded = Zeroizing::new(pad_sealed_payload(&payload, None)?);

        let eph_sk = crate::random_x25519_secret();
        let ephemeral_x25519_pub = X25519Public::from(&eph_sk).to_bytes();
        let recipient_x25519 = X25519Public::from(recipient.x25519_pub);
        let dh_shared = eph_sk.diffie_hellman(&recipient_x25519);
        if !dh_shared.was_contributory() {
            return Err(CryptoError::KeyAgreementFailed {
                reason: "low-order recipient X25519 delivery public key".into(),
            });
        }
        let dh_ss = Zeroizing::new(*dh_shared.as_bytes());
        let (ml_kem_ciphertext, kem_ss) = recipient.ml_kem_ek.encapsulate()?;

        let keys = derive_outer_aead_key_nonce(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &recipient.x25519_pub,
            &ephemeral_x25519_pub,
            &recipient.ml_kem_ek,
            &ml_kem_ciphertext,
            &dh_ss,
            &kem_ss,
        )?;

        let header = build_header_bytes(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &ephemeral_x25519_pub,
            &ml_kem_ciphertext,
        );
        let aad = build_aad(&header);
        let cipher = ChaCha20Poly1305Cipher::new(&keys.aead_key)?;
        let ciphertext = cipher.encrypt(&keys.aead_nonce, &padded, &aad)?;

        Ok(Self {
            version: SEALED_ENVELOPE_VERSION,
            kem_id: recipient.kem_id,
            delivery_key_id: recipient.delivery_key_id,
            mailbox_target,
            ephemeral_x25519_pub,
            ml_kem_ciphertext,
            ciphertext,
        })
    }

    /// Deterministic sealing hook for reproducing `specs/vectors/RCP-016/` KATs.
    /// Never enable `test-hooks` in production builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn seal_deterministic(
        recipient: &DeliveryPublicKey,
        mailbox_target: [u8; 32],
        sender_cert: &SenderCertificate,
        inner_envelope_bytes: &[u8],
        ephemeral_x25519_secret: [u8; 32],
        ml_kem_m: [u8; 32],
        pad_byte: u8,
    ) -> Result<(Self, SealedKdfTranscript), CryptoError> {
        recipient.check()?;
        let payload = Zeroizing::new(encode_sealed_payload(sender_cert, inner_envelope_bytes)?);
        let padded = Zeroizing::new(pad_sealed_payload(&payload, Some(pad_byte))?);
        let bucket_size = padded.len();

        let eph_sk = StaticSecret::from(ephemeral_x25519_secret);
        let ephemeral_x25519_pub = X25519Public::from(&eph_sk).to_bytes();
        let recipient_x25519 = X25519Public::from(recipient.x25519_pub);
        let dh_shared = eph_sk.diffie_hellman(&recipient_x25519);
        if !dh_shared.was_contributory() {
            return Err(CryptoError::KeyAgreementFailed {
                reason: "low-order recipient X25519 delivery public key".into(),
            });
        }
        let dh_ss = Zeroizing::new(*dh_shared.as_bytes());
        let (ml_kem_ciphertext, kem_ss) = recipient.ml_kem_ek.encapsulate_with_m(&ml_kem_m)?;

        let keys = derive_outer_aead_key_nonce(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &recipient.x25519_pub,
            &ephemeral_x25519_pub,
            &recipient.ml_kem_ek,
            &ml_kem_ciphertext,
            &dh_ss,
            &kem_ss,
        )?;

        let header = build_header_bytes(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &ephemeral_x25519_pub,
            &ml_kem_ciphertext,
        );
        let aad = build_aad(&header);
        let cipher = ChaCha20Poly1305Cipher::new(&keys.aead_key)?;
        let ciphertext = cipher.encrypt(&keys.aead_nonce, &padded, &aad)?;

        let transcript = SealedKdfTranscript {
            dh_ss: *dh_ss,
            kem_ss: kem_ss.0,
            salt: keys.salt,
            aead_key: keys.aead_key,
            aead_nonce: keys.aead_nonce,
            bucket_size,
        };

        Ok((
            Self {
                version: SEALED_ENVELOPE_VERSION,
                kem_id: recipient.kem_id,
                delivery_key_id: recipient.delivery_key_id,
                mailbox_target,
                ephemeral_x25519_pub,
                ml_kem_ciphertext,
                ciphertext,
            },
            transcript,
        ))
    }

    /// Test-only helper that produces a valid outer AEAD whose inner plaintext is intentionally
    /// NOT padded to a standard bucket size, for verifying `unseal` rejects unpadded payloads.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn seal_raw_unpadded_for_test(
        recipient: &DeliveryPublicKey,
        mailbox_target: [u8; 32],
        raw_inner_plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        recipient.check()?;
        let eph_sk = crate::random_x25519_secret();
        let ephemeral_x25519_pub = X25519Public::from(&eph_sk).to_bytes();
        let recipient_x25519 = X25519Public::from(recipient.x25519_pub);
        let dh_shared = eph_sk.diffie_hellman(&recipient_x25519);
        if !dh_shared.was_contributory() {
            return Err(CryptoError::KeyAgreementFailed {
                reason: "low-order recipient X25519 delivery public key".into(),
            });
        }
        let dh_ss = Zeroizing::new(*dh_shared.as_bytes());
        let (ml_kem_ciphertext, kem_ss) = recipient.ml_kem_ek.encapsulate()?;
        let keys = derive_outer_aead_key_nonce(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &recipient.x25519_pub,
            &ephemeral_x25519_pub,
            &recipient.ml_kem_ek,
            &ml_kem_ciphertext,
            &dh_ss,
            &kem_ss,
        )?;
        let header = build_header_bytes(
            SEALED_ENVELOPE_VERSION,
            recipient.kem_id,
            recipient.delivery_key_id,
            &mailbox_target,
            &ephemeral_x25519_pub,
            &ml_kem_ciphertext,
        );
        let aad = build_aad(&header);
        let cipher = ChaCha20Poly1305Cipher::new(&keys.aead_key)?;
        let ciphertext = cipher.encrypt(&keys.aead_nonce, raw_inner_plaintext, &aad)?;
        Ok(Self {
            version: SEALED_ENVELOPE_VERSION,
            kem_id: recipient.kem_id,
            delivery_key_id: recipient.delivery_key_id,
            mailbox_target,
            ephemeral_x25519_pub,
            ml_kem_ciphertext,
            ciphertext,
        })
    }

    /// Unseal this envelope with `recipient`, verify bucket padding and `SenderCertificate`
    /// under `trust` at `now_ms`, and return [`Zeroizing<UnsealedMessage>`]
    /// (RCP-016-MUST-002, MUST-007, MUST-008, MUST-010, MUST-012, MUST-013, MUST-014).
    pub fn unseal(
        &self,
        recipient: &DeliveryKeyPair,
        now_ms: u64,
        trust: &SenderTrustPolicy,
    ) -> Result<Zeroizing<UnsealedMessage>, CryptoError> {
        if self.version != SEALED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                what: "sealed envelope version",
                id: self.version,
            });
        }
        check_kem_id(self.kem_id, "sealed envelope kem_id")?;
        if self.delivery_key_id != recipient.delivery_key_id {
            return Err(CryptoError::DecryptionFailed);
        }
        if self.ciphertext.len() < SEALED_AEAD_TAG_LEN {
            return Err(CryptoError::DecryptionFailed);
        }

        let eph_pub = X25519Public::from(self.ephemeral_x25519_pub);
        let dh_shared = recipient.x25519_secret.diffie_hellman(&eph_pub);
        if !dh_shared.was_contributory() {
            return Err(CryptoError::KeyAgreementFailed {
                reason: "low-order ephemeral X25519 public key in sealed envelope".into(),
            });
        }
        let dh_ss = Zeroizing::new(*dh_shared.as_bytes());
        let kem_ss = recipient.ml_kem_dk.decapsulate(&self.ml_kem_ciphertext);

        let recipient_pub = recipient.public_key();
        let keys = derive_outer_aead_key_nonce(
            self.version,
            self.kem_id,
            self.delivery_key_id,
            &self.mailbox_target,
            &recipient_pub.x25519_pub,
            &self.ephemeral_x25519_pub,
            &recipient_pub.ml_kem_ek,
            &self.ml_kem_ciphertext,
            &dh_ss,
            &kem_ss,
        )?;

        let aad = self.aad();
        let cipher = ChaCha20Poly1305Cipher::new(&keys.aead_key)?;
        let padded = Zeroizing::new(cipher.decrypt(&keys.aead_nonce, &self.ciphertext, &aad)?);

        // Mandatory bucket validation inside the outer AEAD (RCP-016-MUST-012).
        let unpadded = Zeroizing::new(unpad_sealed_payload(&padded)?);
        let (sender_cert, inner_envelope_bytes) = decode_sealed_payload(&unpadded)?;

        // Verify SenderCertificate freshness, signature, optional DeviceCertificate, and trust
        // anchor (RCP-016-MUST-007, MUST-008).
        match trust {
            SenderTrustPolicy::AnyValidCertificate => sender_cert.verify(now_ms)?,
            SenderTrustPolicy::ExpectedPeer {
                peer_id,
                allowed_devices,
            } => sender_cert.verify_for_contact(peer_id, allowed_devices.as_deref(), now_ms)?,
        }

        Ok(Zeroizing::new(UnsealedMessage {
            sender_cert,
            inner_envelope_bytes,
            mailbox_target: self.mailbox_target,
            delivery_key_id: self.delivery_key_id,
        }))
    }

    /// Exact 1,638-byte cleartext header authenticated as part of AAD (RCP-016 §6.1).
    pub fn header_bytes(&self) -> Vec<u8> {
        build_header_bytes(
            self.version,
            self.kem_id,
            self.delivery_key_id,
            &self.mailbox_target,
            &self.ephemeral_x25519_pub,
            &self.ml_kem_ciphertext,
        )
    }

    /// Exact 1,659-byte outer ChaCha20-Poly1305 AAD (`"RCP-016-sealed-aad-v1" || header_bytes`,
    /// RCP-016 §6.3).
    pub fn aad(&self) -> Vec<u8> {
        build_aad(&self.header_bytes())
    }

    /// Canonical binary wire encoding of `SealedEnvelope` (RCP-016 §6.1).
    pub fn to_bytes(&self) -> Vec<u8> {
        let header = self.header_bytes();
        let ct_len = u32::try_from(self.ciphertext.len()).expect("ciphertext fits u32");
        let mut out = Vec::with_capacity(header.len() + 4 + self.ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode a `SealedEnvelope` from its canonical binary wire encoding, validating outer
    /// version, `kem_id`, exact byte length, and standard bucket ciphertext length
    /// (RCP-016-MUST-002, MUST-012, MUST-018).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < SEALED_ENVELOPE_HEADER_LEN + 4 + SEALED_AEAD_TAG_LEN {
            return Err(CryptoError::SealedSenderError {
                reason: "sealed envelope shorter than minimum wire frame".into(),
            });
        }
        let version = bytes[0];
        if version != SEALED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                what: "sealed envelope version",
                id: version,
            });
        }
        let kem_id = bytes[1];
        check_kem_id(kem_id, "sealed envelope kem_id")?;
        let delivery_key_id = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let mut mailbox_target = [0u8; 32];
        mailbox_target.copy_from_slice(&bytes[6..38]);
        let mut ephemeral_x25519_pub = [0u8; 32];
        ephemeral_x25519_pub.copy_from_slice(&bytes[38..70]);
        let ml_kem_ciphertext =
            MlKemCiphertext::from_slice(&bytes[70..SEALED_ENVELOPE_HEADER_LEN])?;

        let ct_len = u32::from_be_bytes([
            bytes[SEALED_ENVELOPE_HEADER_LEN],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 1],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 2],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 3],
        ]) as usize;
        let expected_total = SEALED_ENVELOPE_HEADER_LEN
            .checked_add(4)
            .and_then(|n| n.checked_add(ct_len))
            .ok_or_else(|| CryptoError::SealedSenderError {
                reason: "sealed envelope length overflow".into(),
            })?;
        if bytes.len() != expected_total {
            return Err(CryptoError::SealedSenderError {
                reason: format!(
                    "sealed envelope length mismatch: declared {expected_total}, got {}",
                    bytes.len()
                ),
            });
        }
        let bucket = ct_len.checked_sub(SEALED_AEAD_TAG_LEN).ok_or_else(|| {
            CryptoError::SealedSenderError {
                reason: "ciphertext shorter than AEAD tag".into(),
            }
        })?;
        if !SEALED_BUCKET_SIZES.contains(&bucket) {
            return Err(CryptoError::SealedSenderError {
                reason: format!("ciphertext bucket size {bucket} is not a valid RCP-016 bucket"),
            });
        }

        let ciphertext = bytes[SEALED_ENVELOPE_HEADER_LEN + 4..].to_vec();
        Ok(Self {
            version,
            kem_id,
            delivery_key_id,
            mailbox_target,
            ephemeral_x25519_pub,
            ml_kem_ciphertext,
            ciphertext,
        })
    }

    /// Stateless outer wire-framing validator for relays (RCP-016-MUST-018).
    ///
    /// Checks version, `kem_id`, exact wire framing, valid bucket size, and constant-time
    /// equality between the header's `mailbox_target` and `expected_mailbox_target` without
    /// touching any encrypted payload. Returns the validated bucket size in bytes.
    pub fn validate_outer_wire(
        bytes: &[u8],
        expected_mailbox_target: &[u8; 32],
    ) -> Result<usize, CryptoError> {
        if bytes.len() < SEALED_ENVELOPE_HEADER_LEN + 4 + SEALED_AEAD_TAG_LEN {
            return Err(CryptoError::SealedSenderError {
                reason: "sealed envelope shorter than minimum wire frame".into(),
            });
        }
        let version = bytes[0];
        if version != SEALED_ENVELOPE_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                what: "sealed envelope version",
                id: version,
            });
        }
        check_kem_id(bytes[1], "sealed envelope kem_id")?;

        if !bool::from(bytes[6..38].ct_eq(expected_mailbox_target)) {
            return Err(CryptoError::SealedSenderError {
                reason: "sealed envelope mailbox_target does not match submitted mailbox".into(),
            });
        }

        let ct_len = u32::from_be_bytes([
            bytes[SEALED_ENVELOPE_HEADER_LEN],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 1],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 2],
            bytes[SEALED_ENVELOPE_HEADER_LEN + 3],
        ]) as usize;
        let expected_total = SEALED_ENVELOPE_HEADER_LEN
            .checked_add(4)
            .and_then(|n| n.checked_add(ct_len))
            .ok_or_else(|| CryptoError::SealedSenderError {
                reason: "sealed envelope length overflow".into(),
            })?;
        if bytes.len() != expected_total {
            return Err(CryptoError::SealedSenderError {
                reason: format!(
                    "sealed envelope wire length mismatch: expected {expected_total}, got {}",
                    bytes.len()
                ),
            });
        }
        let bucket = ct_len.checked_sub(SEALED_AEAD_TAG_LEN).ok_or_else(|| {
            CryptoError::SealedSenderError {
                reason: "sealed envelope ciphertext shorter than AEAD tag".into(),
            }
        })?;
        if !SEALED_BUCKET_SIZES.contains(&bucket) {
            return Err(CryptoError::SealedSenderError {
                reason: format!("sealed envelope bucket size {bucket} is not allowed"),
            });
        }
        Ok(bucket)
    }
}

fn build_header_bytes(
    version: u8,
    kem_id: u8,
    delivery_key_id: u32,
    mailbox_target: &[u8; 32],
    ephemeral_x25519_pub: &[u8; 32],
    ml_kem_ciphertext: &MlKemCiphertext,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEALED_ENVELOPE_HEADER_LEN);
    out.push(version);
    out.push(kem_id);
    out.extend_from_slice(&delivery_key_id.to_be_bytes());
    out.extend_from_slice(mailbox_target);
    out.extend_from_slice(ephemeral_x25519_pub);
    out.extend_from_slice(ml_kem_ciphertext.as_bytes());
    debug_assert_eq!(out.len(), SEALED_ENVELOPE_HEADER_LEN);
    out
}

fn build_aad(header_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SEALED_SENDER_AAD_PREFIX.len() + header_bytes.len());
    aad.extend_from_slice(SEALED_SENDER_AAD_PREFIX);
    aad.extend_from_slice(header_bytes);
    aad
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct OuterKeyMaterial {
    aead_key: [u8; 32],
    aead_nonce: [u8; 12],
    #[cfg_attr(not(any(test, feature = "test-hooks")), allow(dead_code))]
    salt: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn derive_outer_aead_key_nonce(
    version: u8,
    kem_id: u8,
    delivery_key_id: u32,
    mailbox_target: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
    ephemeral_x25519_pub: &[u8; 32],
    recipient_ml_kem_ek: &MlKemEncapsulationKey,
    ml_kem_ciphertext: &MlKemCiphertext,
    dh_ss: &[u8; 32],
    kem_ss: &KemSharedSecret,
) -> Result<OuterKeyMaterial, CryptoError> {
    let ek_hash: [u8; 32] = Sha256::digest(recipient_ml_kem_ek.as_bytes()).into();
    let ct_hash: [u8; 32] = Sha256::digest(ml_kem_ciphertext.as_bytes()).into();

    let mut salt_hasher = Sha256::new();
    salt_hasher.update(SEALED_SENDER_SALT_PREFIX);
    salt_hasher.update([version, kem_id]);
    salt_hasher.update(delivery_key_id.to_be_bytes());
    salt_hasher.update(mailbox_target);
    salt_hasher.update(recipient_x25519_pub);
    salt_hasher.update(ephemeral_x25519_pub);
    salt_hasher.update(ek_hash);
    salt_hasher.update(ct_hash);
    let salt: [u8; 32] = salt_hasher.finalize().into();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh_ss);
    ikm[32..].copy_from_slice(&kem_ss.0);

    let okm = Zeroizing::new(hkdf_sha256_fixed::<44>(
        &salt,
        &ikm[..],
        SEALED_SENDER_INFO,
    )?);
    let mut aead_key = [0u8; 32];
    let mut aead_nonce = [0u8; 12];
    aead_key.copy_from_slice(&okm[..32]);
    aead_nonce.copy_from_slice(&okm[32..44]);
    Ok(OuterKeyMaterial {
        aead_key,
        aead_nonce,
        salt,
    })
}

fn encode_sealed_payload(
    sender_cert: &SenderCertificate,
    inner_envelope_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cert_bytes = sender_cert.to_bytes();
    let inner_len =
        u32::try_from(inner_envelope_bytes.len()).map_err(|_| CryptoError::SealedSenderError {
            reason: "inner envelope exceeds u32 length".into(),
        })?;
    let total = 1usize
        .checked_add(cert_bytes.len())
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(inner_envelope_bytes.len()))
        .ok_or_else(|| CryptoError::SealedSenderError {
            reason: "sealed payload length overflow".into(),
        })?;
    if total > MAX_SEALED_PAYLOAD_LEN {
        return Err(CryptoError::SealedSenderError {
            reason: format!(
                "sealed payload ({total} bytes) exceeds maximum bucket payload ({MAX_SEALED_PAYLOAD_LEN} bytes)"
            ),
        });
    }
    let mut out = Vec::with_capacity(total);
    out.push(SEALED_PAYLOAD_VERSION);
    out.extend_from_slice(&cert_bytes);
    out.extend_from_slice(&inner_len.to_be_bytes());
    out.extend_from_slice(inner_envelope_bytes);
    Ok(out)
}

fn decode_sealed_payload(bytes: &[u8]) -> Result<(SenderCertificate, Vec<u8>), CryptoError> {
    if bytes.is_empty() {
        return Err(CryptoError::SealedSenderError {
            reason: "empty sealed payload".into(),
        });
    }
    if bytes[0] != SEALED_PAYLOAD_VERSION {
        return Err(CryptoError::UnknownAlgorithm {
            what: "sealed payload version",
            id: bytes[0],
        });
    }
    let (cert, consumed) = SenderCertificate::from_bytes(&bytes[1..])?;
    let len_offset = 1 + consumed;
    if bytes.len() < len_offset + 4 {
        return Err(CryptoError::SealedSenderError {
            reason: "truncated inner_envelope_len in sealed payload".into(),
        });
    }
    let inner_len = u32::from_be_bytes([
        bytes[len_offset],
        bytes[len_offset + 1],
        bytes[len_offset + 2],
        bytes[len_offset + 3],
    ]) as usize;
    let body_start = len_offset + 4;
    let body_end =
        body_start
            .checked_add(inner_len)
            .ok_or_else(|| CryptoError::SealedSenderError {
                reason: "inner_envelope_len overflow".into(),
            })?;
    if body_end != bytes.len() {
        return Err(CryptoError::SealedSenderError {
            reason: format!(
                "sealed payload framing mismatch: declared end {body_end}, actual {}",
                bytes.len()
            ),
        });
    }
    Ok((cert, bytes[body_start..body_end].to_vec()))
}

/// Frame `payload` with mandatory RCP-001 §3.6 / RCP-016 §6.4 bucket padding
/// (`uint32_be(len) || payload || random_bytes`) into `[256, 1024, 4096, 16384]`.
fn pad_sealed_payload(payload: &[u8], fixed_pad_byte: Option<u8>) -> Result<Vec<u8>, CryptoError> {
    let needed = payload
        .len()
        .checked_add(SEALED_PADDING_LEN_PREFIX)
        .ok_or_else(|| CryptoError::SealedSenderError {
            reason: "payload length overflow".into(),
        })?;
    let bucket = SEALED_BUCKET_SIZES
        .iter()
        .copied()
        .find(|&b| b >= needed)
        .ok_or_else(|| CryptoError::SealedSenderError {
            reason: format!(
                "sealed payload ({} bytes) exceeds largest bucket ({} bytes)",
                payload.len(),
                MAX_SEALED_PAYLOAD_LEN
            ),
        })?;
    let len = u32::try_from(payload.len()).map_err(|_| CryptoError::SealedSenderError {
        reason: "payload exceeds u32 length".into(),
    })?;
    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(&len.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    let pad_start = 4 + payload.len();
    if pad_start < bucket {
        match fixed_pad_byte {
            Some(b) => out[pad_start..].fill(b),
            None => OsRng.fill_bytes(&mut out[pad_start..]),
        }
    }
    Ok(out)
}

/// Validate and remove RCP-016 §6.4 bucket padding after outer AEAD authentication.
fn unpad_sealed_payload(padded: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if !SEALED_BUCKET_SIZES.contains(&padded.len()) {
        return Err(CryptoError::SealedSenderError {
            reason: format!(
                "inner sealed payload length {} is not a valid bucket size",
                padded.len()
            ),
        });
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = SEALED_PADDING_LEN_PREFIX.checked_add(len).ok_or_else(|| {
        CryptoError::SealedSenderError {
            reason: "sealed padding length prefix overflow".into(),
        }
    })?;
    if end > padded.len() {
        return Err(CryptoError::SealedSenderError {
            reason: format!(
                "sealed padding length prefix {len} exceeds bucket size {}",
                padded.len()
            ),
        });
    }
    Ok(padded[SEALED_PADDING_LEN_PREFIX..end].to_vec())
}

// ── §7 Blinded Mailbox Routing & DeliveryAuthToken ────────────────────────────

/// Derive a 32-byte blinded mailbox routing ID from `mailbox_key` and `dest_peer_id`
/// (RCP-016-MUST-015): `HMAC-SHA256(mailbox_key, "RCP-016-mailbox-id-v1" || dest_peer_id)`.
pub fn derive_blinded_mailbox_id(mailbox_key: &[u8; 32], dest_peer_id: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mailbox_key)
        .expect("HMAC-SHA256 accepts 32-byte keys");
    mac.update(MAILBOX_ID_LABEL);
    mac.update(dest_peer_id);
    mac.finalize().into_bytes().into()
}

/// Secret 32-byte key used to derive blinded mailbox routing identifiers (RCP-016 §7.1).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MailboxKey([u8; 32]);

impl core::fmt::Debug for MailboxKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MailboxKey([REDACTED])")
    }
}

impl MailboxKey {
    /// Generate a fresh random 32-byte mailbox key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Construct from an existing 32-byte key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the blinded 32-byte mailbox routing ID for `dest_peer_id` (RCP-016-MUST-015).
    pub fn derive_mailbox_id(&self, dest_peer_id: &[u8; 32]) -> [u8; 32] {
        derive_blinded_mailbox_id(&self.0, dest_peer_id)
    }
}

/// Recipient's per-mailbox secret key for deriving rotatable [`DeliveryAuthToken`]s
/// (RCP-016 §7.2). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeliveryAuthKey([u8; 32]);

impl core::fmt::Debug for DeliveryAuthKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeliveryAuthKey([REDACTED])")
    }
}

impl DeliveryAuthKey {
    /// Generate a fresh random 32-byte delivery authentication key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Construct from an existing 32-byte key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw key bytes for encrypted persistence.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the [`DeliveryAuthToken`] for `(mailbox_target, token_epoch)` (RCP-016-MUST-016):
    /// `HMAC-SHA256(delivery_auth_key, "RCP-016-delivery-token-v1" || mailbox_target || token_epoch_be64)`.
    pub fn derive_token(&self, mailbox_target: &[u8; 32], token_epoch: u64) -> DeliveryAuthToken {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.0)
            .expect("HMAC-SHA256 accepts 32-byte keys");
        mac.update(DELIVERY_TOKEN_LABEL);
        mac.update(mailbox_target);
        mac.update(&token_epoch.to_be_bytes());
        let token: [u8; 32] = mac.finalize().into_bytes().into();
        DeliveryAuthToken(token)
    }
}

/// Opaque 32-byte bearer token presented by a sender to submit a [`SealedEnvelope`] to a
/// protected mailbox without revealing the sender's identity (RCP-016 §7.2). Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeliveryAuthToken([u8; 32]);

impl core::fmt::Debug for DeliveryAuthToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeliveryAuthToken([REDACTED])")
    }
}

impl DeliveryAuthToken {
    /// Construct a token from 32 raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the 32-byte token for wire transmission.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compute the relay verifier commitment (RCP-016-MUST-016):
    /// `SHA-256("RCP-016-delivery-verifier-v1" || token)`.
    pub fn verifier(&self) -> DeliveryAuthVerifier {
        let mut h = Sha256::new();
        h.update(DELIVERY_VERIFIER_LABEL);
        h.update(self.0);
        DeliveryAuthVerifier(h.finalize().into())
    }

    /// Constant-time check against a single registered verifier (RCP-016-MUST-016).
    pub fn verify_against(&self, verifier: &DeliveryAuthVerifier) -> bool {
        let computed = self.verifier();
        bool::from(computed.0.ct_eq(&verifier.0))
    }

    /// Constant-time check against a slice of active verifiers without early exit
    /// (RCP-016-MUST-016).
    pub fn verify_against_any(&self, verifiers: &[DeliveryAuthVerifier]) -> bool {
        let computed = self.verifier();
        let mut matched = subtle::Choice::from(0u8);
        for v in verifiers {
            matched |= computed.0.ct_eq(&v.0);
        }
        bool::from(matched)
    }
}

/// Non-secret 32-byte `SHA-256` verifier commitment stored by the relay per mailbox
/// (RCP-016 §7.2).
///
/// A passive dump of relay storage yields only this hash, never the bearer token or
/// `DeliveryAuthKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct DeliveryAuthVerifier(pub [u8; 32]);

impl DeliveryAuthVerifier {
    /// Construct from 32 raw digest bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the 32-byte verifier digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Verify a presented [`DeliveryAuthToken`] in constant time (RCP-016-MUST-016).
    pub fn verify_token(&self, token: &DeliveryAuthToken) -> bool {
        token.verify_against(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceKeyPair;

    const T0: u64 = 1_796_342_400_000; // 2026-12-04T00:00:00Z in ms

    #[test]
    fn seal_unseal_roundtrip_and_device_cert_binding() {
        let sender_ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
        let sender_dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let device_cert =
            DeviceCertificate::sign(&sender_ak, &sender_dk.public_key_bytes(), T0 / 1000);

        let recip_ak = IdentityKeyPair::from_secret_bytes(&[0x09; 32]);
        let recip_dkp = DeliveryKeyPair::generate(7);
        let bundle = recip_dkp.sign_bundle(&recip_ak, T0 + MAX_SENDER_CERT_LIFETIME_MS);
        bundle.verify(&recip_ak.peer_id(), T0).unwrap();

        let cert = SenderCertificate::sign(
            &sender_ak,
            &sender_dk.public_key_bytes(),
            7,
            T0,
            T0 + MAX_SENDER_CERT_LIFETIME_MS,
            Some(device_cert),
        )
        .unwrap();

        let mailbox_target = recip_ak.peer_id();
        let inner = b"inner-double-ratchet-envelope-bytes";
        let env = SealedEnvelope::seal(&bundle.public_key, mailbox_target, &cert, inner).unwrap();
        let wire = env.to_bytes();
        assert_eq!(
            SealedEnvelope::validate_outer_wire(&wire, &mailbox_target).unwrap(),
            1024
        );

        let parsed = SealedEnvelope::from_bytes(&wire).unwrap();
        assert_eq!(parsed, env);

        let unsealed = parsed
            .unseal(
                &recip_dkp,
                T0 + 1_000,
                &SenderTrustPolicy::ExpectedPeer {
                    peer_id: sender_ak.peer_id(),
                    allowed_devices: Some(vec![sender_dk.device_id()]),
                },
            )
            .unwrap();
        assert_eq!(unsealed.inner_envelope_bytes, inner);
        assert_eq!(unsealed.sender_cert, cert);
        assert_eq!(unsealed.mailbox_target, mailbox_target);
    }

    #[test]
    fn rejects_unpadded_inner_payload_and_tampered_header() {
        let recip_dkp = DeliveryKeyPair::generate(1);
        let recip_pub = recip_dkp.public_key();
        let target = [0xAA; 32];

        let unpadded =
            SealedEnvelope::seal_raw_unpadded_for_test(&recip_pub, target, b"not-a-bucket")
                .unwrap();
        assert!(matches!(
            unpadded.unseal(&recip_dkp, T0, &SenderTrustPolicy::AnyValidCertificate),
            Err(CryptoError::SealedSenderError { .. })
        ));

        let sender_ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
        let sender_dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let cert = SenderCertificate::sign(
            &sender_ak,
            &sender_dk.public_key_bytes(),
            1,
            T0,
            T0 + 60_000,
            None,
        )
        .unwrap();
        let env = SealedEnvelope::seal(&recip_pub, target, &cert, b"hi").unwrap();
        // Flip a byte in mailbox_target -> AAD + KDF salt mismatch.
        let mut tampered = env.clone();
        tampered.mailbox_target[0] ^= 0x01;
        assert!(matches!(
            tampered.unseal(&recip_dkp, T0, &SenderTrustPolicy::AnyValidCertificate),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn delivery_auth_token_and_blinded_mailbox() {
        let mk = MailboxKey::from_bytes([0xAA; 32]);
        let dest = [0x01; 32];
        let blinded = mk.derive_mailbox_id(&dest);
        assert_ne!(blinded, dest);

        let dak = DeliveryAuthKey::from_bytes([0xBB; 32]);
        let tok0 = dak.derive_token(&blinded, 42);
        let tok1 = dak.derive_token(&blinded, 43);
        let v0 = tok0.verifier();
        let v1 = tok1.verifier();
        assert!(tok0.verify_against(&v0));
        assert!(!tok0.verify_against(&v1));
        assert!(tok1.verify_against_any(&[v0, v1]));
        let wrong = DeliveryAuthToken::from_bytes([0xFF; 32]);
        assert!(!wrong.verify_against_any(&[v0, v1]));
    }

    #[test]
    fn deterministic_kat_matches_spec_vectors() {
        let sender_ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
        let sender_dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let delivery_key_id: u32 = 7;
        let not_before_ms: u64 = 1_796_342_400_000;
        let not_after_ms: u64 = 1_796_947_200_000;

        let cert = SenderCertificate::sign(
            &sender_ak,
            &sender_dk.public_key_bytes(),
            delivery_key_id,
            not_before_ms,
            not_after_ms,
            None,
        )
        .unwrap();
        assert_eq!(cert.signing_input().len(), SENDER_CERT_SIGNING_INPUT_LEN);
        assert_eq!(cert.to_bytes().len(), 215);
        assert_eq!(
            hex::encode(cert.ak_signature),
            "18988c30881854102a0e116a6aac96158848f54e6abc4176d95a0693ff2479c2f02c2ddb7d8f811e5f3e0b83f90e23f8d6670631f85f2fe7c5183a2363c7570c"
        );

        let recip_dkp = DeliveryKeyPair::from_secrets(delivery_key_id, [0x11; 32], [0x22; 64]);
        let recip_pub = recip_dkp.public_key();
        let mailbox_target = [0x33; 32];
        let (env, tr) = SealedEnvelope::seal_deterministic(
            &recip_pub,
            mailbox_target,
            &cert,
            b"sealed-sender-kat-v1",
            [0x44; 32],
            [0x55; 32],
            0xA5,
        )
        .unwrap();
        assert_eq!(tr.bucket_size, 256);
        assert_eq!(
            hex::encode(tr.aead_key),
            "27fdb728e4e8a7519ea1bee7a4ba393e1f6ade6cfec2308fa009b224a782577e"
        );
        assert_eq!(hex::encode(tr.aead_nonce), "25e3b4fbce906b303c48dd2f");
        assert_eq!(env.to_bytes().len(), 1914);
        assert_eq!(
            hex::encode(Sha256::digest(env.to_bytes())),
            "da141f9f6fc5d67552882cc682c72fb64faedef8f7953648c41d81493db6767d"
        );
    }
}
