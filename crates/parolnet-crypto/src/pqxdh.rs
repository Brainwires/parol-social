//! PQXDH: post-quantum key agreement (PNP-002 §11).
//!
//! X3DH ([`crate::x3dh`]) with one ML-KEM-1024 key encapsulation added, after Signal's PQXDH:
//! the responder's bundle carries a last-resort PQ pre-key (`pqspk`) and signed one-time PQ
//! pre-keys (`pqopks`); the initiator encapsulates to one of them, and the KEM's shared secret
//! goes into the KDF with the DH values (§11.4). This module holds:
//!
//! - the PQ pre-keys a peer publishes ([`PqSignedPreKey`], [`PqOneTimePreKeyPair`]) and the
//!   signature inputs of §11.2 (`prekeys_v2_input`, `pqopk_signature_input`);
//! - the post-quantum bundles ([`PqPreKeyBundle`], and [`PqDevicePreKeyBundle`] under PNP-014)
//!   with their verification (§11.2, PNP-002-MUST-050 to MUST-052), and [`PreKeyBundleKind`] /
//!   [`DevicePreKeyBundleKind`] for a bundle that may be either;
//! - the handshake computation ([`PqxdhKeyAgreement`], [`DevicePqxdhKeyAgreement`]): `SK`
//!   (§11.4, MUST-053), the associated data (§11.5, MUST-055), `init_key` / `init_iv`;
//! - the downgrade rules as pure decisions ([`initiator_session_kind`],
//!   [`responder_session_kind`]; §11.6, §11.7).
//!
//! The classical path ([`crate::x3dh`]) is unchanged: a classical bundle, init and session are
//! byte for byte what they were. What this module adds is only ever used for a bundle that
//! carries the three post-quantum fields.

use crate::device::verify_device_certificate;
use crate::kdf::hkdf_sha256_fixed;
use crate::mlkem::{
    KEM_ID, KemSharedSecret, ML_KEM_1024_EK_LEN, MlKemCiphertext, MlKemDecapsulationKey,
    check_kem_id,
};
use crate::x3dh::{initiator_dh_ikm, pick_one_time_prekey, responder_dh_ikm};
use crate::{
    CryptoError, DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle, IdentityKeyPair,
    MlKemEncapsulationKey, OneTimePreKey, PreKeyBundle, SharedSecret, X3dhHeader,
    identity::SignedPreKey,
};
use ed25519_dalek::{Signer, Verifier};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Label of `prekeys_v2_input` (PNP-002 §11.2): 19 ASCII bytes.
pub const PREKEYS_V2_LABEL: &[u8; 19] = b"ParolNet-PreKeys-v2";
/// Label of `pqopk_signature_input` (PNP-002 §11.2): 17 ASCII bytes.
pub const PQOPK_LABEL: &[u8; 17] = b"ParolNet-PQOPK-v1";
/// HKDF info of the PQXDH shared secret (PNP-002 §11.4).
pub const PQXDH_INFO: &[u8] = b"ParolNet_PQXDH_v1";
/// Length of `prekeys_v2_input`: label, spk, spk_id, kem_id, pqspk_id, pqspk.
pub const PREKEYS_V2_INPUT_LEN: usize = 19 + 32 + 4 + 1 + 4 + ML_KEM_1024_EK_LEN;
/// Length of `pqopk_signature_input`: label, kem_id, id, key.
pub const PQOPK_INPUT_LEN: usize = 17 + 1 + 4 + ML_KEM_1024_EK_LEN;
/// The most one-time PQ pre-keys a bundle carries (PNP-002-MUST-049).
pub const MAX_PQOPKS_PER_BUNDLE: usize = 4;
/// Length of a post-quantum `AD_init` (PNP-002 §11.5):
/// `IK_a || IK_b || kem_id || PQPK_b || aead_algo || SHA-256(pq_ct)`.
pub const PQ_HANDSHAKE_AD_LEN: usize = 32 + 32 + 1 + ML_KEM_1024_EK_LEN + 1 + 32;
/// Length of a classical `AD_init` (PNP-002 §11.5): `IK_a || IK_b || aead_algo`.
pub const CLASSICAL_HANDSHAKE_AD_LEN: usize = 32 + 32 + 1;
/// `aead_algo` of ChaCha20-Poly1305 (PNP-002 §3.2), the value every `HandshakeInit` this
/// version sends; `0x00` (absent) means the same cipher and is accepted. The byte is under
/// the handshake's associated data (§11.5).
pub const AEAD_ALGO_CHACHA20_POLY1305: u8 = 0x01;

// ── Signature inputs (§11.2) ───────────────────────────────────────────────────

/// `prekeys_v2_input = "ParolNet-PreKeys-v2" || spk || spk_id || kem_id || pqspk_id || pqspk`
/// (PNP-002 §11.2): what `spk_sig` covers in a post-quantum bundle. `kem_id` is the bundle's
/// (PNP-002-MUST-052: the verifier builds the input from the value as received).
pub fn prekeys_v2_input(
    spk: &[u8; 32],
    spk_id: u32,
    kem_id: u8,
    pqspk_id: u32,
    pqspk: &MlKemEncapsulationKey,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(PREKEYS_V2_INPUT_LEN);
    v.extend_from_slice(PREKEYS_V2_LABEL);
    v.extend_from_slice(spk);
    v.extend_from_slice(&spk_id.to_be_bytes());
    v.push(kem_id);
    v.extend_from_slice(&pqspk_id.to_be_bytes());
    v.extend_from_slice(pqspk.as_bytes());
    v
}

/// `spk || spk_id` (PNP-002 §3.1): what `spk_sig` covers in a classical bundle.
pub fn prekeys_v1_input(spk: &[u8; 32], spk_id: u32) -> [u8; 36] {
    let mut v = [0u8; 36];
    v[..32].copy_from_slice(spk);
    v[32..].copy_from_slice(&spk_id.to_be_bytes());
    v
}

/// `pqopk_signature_input = "ParolNet-PQOPK-v1" || kem_id || id || key` (PNP-002 §11.2), with
/// the bundle's `kem_id`.
pub fn pqopk_signature_input(kem_id: u8, id: u32, key: &MlKemEncapsulationKey) -> Vec<u8> {
    let mut v = Vec::with_capacity(PQOPK_INPUT_LEN);
    v.extend_from_slice(PQOPK_LABEL);
    v.push(kem_id);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(key.as_bytes());
    v
}

/// Verify a bundle's pre-key signatures under `signer` (IK, or DK in a device bundle):
/// `spk_sig` over `prekeys_v2_input` when the bundle carries the post-quantum fields and over
/// `spk || spk_id` when it carries none, and every `pqopks[i].sig` over its
/// `pqopk_signature_input` (PNP-002-MUST-052; MUST-003 for the classical input), both inputs
/// built with the bundle's `kem_id`, which is refused first when it is not one this version
/// defines (PNP-002-MUST-049, MUST-064). Also the shape rules of PNP-002-MUST-049 (at most
/// [`MAX_PQOPKS_PER_BUNDLE`] one-time PQ pre-keys; the key lengths are the types').
///
/// A bundle whose PQ fields were stripped in transit carries a v2 signature and no PQ fields,
/// so it fails the v1 check here; one with PQ fields and a v1 signature fails the v2 check;
/// one whose `kem_id` was changed fails both the id check and, were the id known, the
/// signatures.
pub fn verify_prekey_signatures(
    signer: &ed25519_dalek::VerifyingKey,
    spk: &[u8; 32],
    spk_id: u32,
    spk_sig: &[u8; 64],
    pq: Option<&PqPreKeys>,
) -> Result<(), CryptoError> {
    let sig = ed25519_dalek::Signature::from_bytes(spk_sig);
    match pq {
        None => signer
            .verify(&prekeys_v1_input(spk, spk_id), &sig)
            .map_err(|_| CryptoError::InvalidPreKeyBundle {
                reason: "SPK signature verification failed".into(),
            }),
        Some(pq) => {
            check_kem_id(pq.kem_id, "bundle kem_id")?;
            if pq.pqopks.len() > MAX_PQOPKS_PER_BUNDLE {
                return Err(CryptoError::InvalidPreKeyBundle {
                    reason: format!(
                        "{} one-time PQ pre-keys; at most {MAX_PQOPKS_PER_BUNDLE}",
                        pq.pqopks.len()
                    ),
                });
            }
            signer
                .verify(
                    &prekeys_v2_input(spk, spk_id, pq.kem_id, pq.pqspk_id, &pq.pqspk),
                    &sig,
                )
                .map_err(|_| CryptoError::InvalidPreKeyBundle {
                    reason: "SPK signature (prekeys_v2_input) verification failed".into(),
                })?;
            for opk in &pq.pqopks {
                let opk_sig = ed25519_dalek::Signature::from_bytes(&opk.sig);
                signer
                    .verify(
                        &pqopk_signature_input(pq.kem_id, opk.id, &opk.key),
                        &opk_sig,
                    )
                    .map_err(|_| CryptoError::InvalidPreKeyBundle {
                        reason: format!("PQOPK {} signature verification failed", opk.id),
                    })?;
            }
            Ok(())
        }
    }
}

// ── Published PQ pre-keys ──────────────────────────────────────────────────────

/// A one-time PQ pre-key as a bundle publishes it (PNP-002 §11.1): the key, its id and the
/// signature by IK (or DK) over [`pqopk_signature_input`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqOneTimePreKey {
    /// The key's id.
    pub id: u32,
    /// The ML-KEM-1024 encapsulation key.
    pub key: MlKemEncapsulationKey,
    /// The signature over [`pqopk_signature_input`].
    pub sig: [u8; 64],
}

/// The four post-quantum fields of a bundle (PNP-002 §11.1): the KEM identifier, the
/// last-resort PQ pre-key, its id, and the one-time PQ pre-keys (possibly none, at most
/// [`MAX_PQOPKS_PER_BUNDLE`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPreKeys {
    /// `kem_id` (PNP-002 §12) as the bundle carries it: [`KEM_ID`] for every bundle this
    /// version makes; verification refuses any other value before looking at the keys.
    pub kem_id: u8,
    /// The last-resort PQ pre-key (PQSPK).
    pub pqspk: MlKemEncapsulationKey,
    /// Its id.
    pub pqspk_id: u32,
    /// The one-time PQ pre-keys.
    pub pqopks: Vec<PqOneTimePreKey>,
}

impl PqPreKeys {
    /// The pre-key an initiator encapsulates to (PNP-002 §11.4): a one-time key if there is
    /// one, chosen at random among those the bundle offers (security review I-5: two
    /// initiators holding the same bundle snapshot would otherwise both name the first), else
    /// the last-resort key.
    pub fn choose(&self) -> (PqPreKeyRef, &MlKemEncapsulationKey) {
        use rand::Rng as _;
        if self.pqopks.is_empty() {
            return (PqPreKeyRef::LastResort(self.pqspk_id), &self.pqspk);
        }
        let opk = &self.pqopks[rand::rngs::OsRng.gen_range(0..self.pqopks.len())];
        (PqPreKeyRef::OneTime(opk.id), &opk.key)
    }

    /// [`Self::choose`] with the first one-time key: the choice the specification's vectors
    /// were made with.
    pub fn choose_first(&self) -> (PqPreKeyRef, &MlKemEncapsulationKey) {
        match self.pqopks.first() {
            Some(opk) => (PqPreKeyRef::OneTime(opk.id), &opk.key),
            None => (PqPreKeyRef::LastResort(self.pqspk_id), &self.pqspk),
        }
    }

    /// The encapsulation key a reference names, if the bundle has it.
    pub fn key_for(&self, which: PqPreKeyRef) -> Option<&MlKemEncapsulationKey> {
        match which {
            PqPreKeyRef::LastResort(id) if id == self.pqspk_id => Some(&self.pqspk),
            PqPreKeyRef::LastResort(_) => None,
            PqPreKeyRef::OneTime(id) => self.pqopks.iter().find(|o| o.id == id).map(|o| &o.key),
        }
    }
}

/// Which PQ pre-key of the responder a `HandshakeInit` encapsulated to (PNP-002 §11.3): exactly
/// one of `pqspk_id_b` and `pqopk_id_b` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqPreKeyRef {
    /// `pqspk_id_b`: the last-resort key.
    LastResort(u32),
    /// `pqopk_id_b`: a one-time key, used once (PNP-002-MUST-057).
    OneTime(u32),
}

impl PqPreKeyRef {
    /// `pqspk_id_b` of the init.
    pub fn pqspk_id_b(self) -> Option<u32> {
        match self {
            Self::LastResort(id) => Some(id),
            Self::OneTime(_) => None,
        }
    }

    /// `pqopk_id_b` of the init.
    pub fn pqopk_id_b(self) -> Option<u32> {
        match self {
            Self::OneTime(id) => Some(id),
            Self::LastResort(_) => None,
        }
    }

    /// From the two wire fields; `None` when both are null, an error when both are set
    /// (PNP-002-MUST-056).
    pub fn from_ids(
        pqspk_id_b: Option<u32>,
        pqopk_id_b: Option<u32>,
    ) -> Result<Option<Self>, CryptoError> {
        match (pqspk_id_b, pqopk_id_b) {
            (None, None) => Ok(None),
            (Some(id), None) => Ok(Some(Self::LastResort(id))),
            (None, Some(id)) => Ok(Some(Self::OneTime(id))),
            (Some(_), Some(_)) => Err(CryptoError::KeyAgreementFailed {
                reason: "HandshakeInit names both a last-resort and a one-time PQ pre-key".into(),
            }),
        }
    }
}

// ── The responder's secret PQ pre-keys ────────────────────────────────────────

/// The last-resort PQ pre-key (PQSPK, PNP-002 §11.1): an ML-KEM-1024 key pair that rotates with
/// the SPK (§11.9), with which it is signed ([`SignedPreKey::generate_with_pq`]).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSignedPreKey {
    /// The key's id.
    pub id: u32,
    /// The ML-KEM-1024 decapsulation key (secret).
    pub secret: MlKemDecapsulationKey,
    /// The ML-KEM-1024 encapsulation key the bundle publishes.
    pub public: MlKemEncapsulationKey,
}

impl PqSignedPreKey {
    /// A fresh key (`ML-KEM.KeyGen`, PNP-002-MUST-062).
    pub fn generate(id: u32) -> Self {
        Self::from_secret(id, MlKemDecapsulationKey::generate())
    }

    /// The key of a stored seed `d || z`.
    pub fn from_seed(id: u32, seed: &[u8; 64]) -> Self {
        Self::from_secret(id, MlKemDecapsulationKey::from_seed(seed))
    }

    fn from_secret(id: u32, secret: MlKemDecapsulationKey) -> Self {
        let public = secret.encapsulation_key();
        Self { id, secret, public }
    }
}

/// A one-time PQ pre-key (PQOPK, PNP-002 §11.1): an ML-KEM-1024 key pair used exactly once
/// (PNP-002-MUST-057, MUST-062), signed by IK (or DK) over [`pqopk_signature_input`]
/// (MUST-051).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqOneTimePreKeyPair {
    /// The key's id.
    pub id: u32,
    /// The ML-KEM-1024 decapsulation key (secret).
    pub secret: MlKemDecapsulationKey,
    /// The ML-KEM-1024 encapsulation key the bundle publishes.
    pub public: MlKemEncapsulationKey,
    /// The signature over [`pqopk_signature_input`].
    pub signature: [u8; 64],
}

impl PqOneTimePreKeyPair {
    /// A fresh key signed by the identity key.
    pub fn generate(id: u32, identity: &IdentityKeyPair) -> Self {
        Self::with_secret(id, MlKemDecapsulationKey::generate(), &identity.signing_key)
    }

    /// A fresh key signed by the device key (PNP-014 §3.4: the account key signs no pre-key).
    pub fn generate_for_device(id: u32, device: &DeviceKeyPair) -> Self {
        Self::with_secret(id, MlKemDecapsulationKey::generate(), &device.signing_key)
    }

    /// The key of a stored seed, signed by the identity key.
    pub fn from_seed(id: u32, seed: &[u8; 64], identity: &IdentityKeyPair) -> Self {
        Self::with_secret(
            id,
            MlKemDecapsulationKey::from_seed(seed),
            &identity.signing_key,
        )
    }

    /// The key of a stored seed, signed by the device key.
    pub fn from_seed_for_device(id: u32, seed: &[u8; 64], device: &DeviceKeyPair) -> Self {
        Self::with_secret(
            id,
            MlKemDecapsulationKey::from_seed(seed),
            &device.signing_key,
        )
    }

    fn with_secret(
        id: u32,
        secret: MlKemDecapsulationKey,
        signer: &ed25519_dalek::SigningKey,
    ) -> Self {
        let public = secret.encapsulation_key();
        let signature = signer
            .sign(&pqopk_signature_input(KEM_ID, id, &public))
            .to_bytes();
        Self {
            id,
            secret,
            public,
            signature,
        }
    }

    /// The key as the bundle publishes it.
    pub fn published(&self) -> PqOneTimePreKey {
        PqOneTimePreKey {
            id: self.id,
            key: self.public.clone(),
            sig: self.signature,
        }
    }
}

/// The signature a post-quantum bundle's `spk_sig` is (PNP-002-MUST-050): by `signer` over
/// [`prekeys_v2_input`] of this SPK and PQSPK.
pub fn sign_prekeys_v2(
    signer: &ed25519_dalek::SigningKey,
    spk: &[u8; 32],
    spk_id: u32,
    pqspk: &PqSignedPreKey,
) -> [u8; 64] {
    signer
        .sign(&prekeys_v2_input(
            spk,
            spk_id,
            KEM_ID,
            pqspk.id,
            &pqspk.public,
        ))
        .to_bytes()
}

impl SignedPreKey {
    /// A new signed pre-key whose signature covers the last-resort PQ pre-key too
    /// (PNP-002 §11.2, MUST-050): the SPK of a post-quantum bundle. Signed by the identity key.
    pub fn generate_with_pq(
        id: u32,
        identity: &IdentityKeyPair,
        pqspk: &PqSignedPreKey,
    ) -> Result<Self, CryptoError> {
        Self::generate_v2_with(id, &identity.signing_key, pqspk)
    }

    /// As [`Self::generate_with_pq`], signed by the device key (PNP-014 §3.4, PNP-002 §11.8).
    pub fn generate_with_pq_for_device(
        id: u32,
        device: &DeviceKeyPair,
        pqspk: &PqSignedPreKey,
    ) -> Result<Self, CryptoError> {
        Self::generate_v2_with(id, &device.signing_key, pqspk)
    }

    fn generate_v2_with(
        id: u32,
        signer: &ed25519_dalek::SigningKey,
        pqspk: &PqSignedPreKey,
    ) -> Result<Self, CryptoError> {
        let private_key = StaticSecret::random_from_rng(OsRng);
        let public_key = x25519_dalek::PublicKey::from(&private_key);
        let signature = sign_prekeys_v2(signer, public_key.as_bytes(), id, pqspk);
        Ok(Self {
            id,
            private_key,
            public_key,
            signature,
        })
    }
}

// ── Bundles ───────────────────────────────────────────────────────────────────

/// A post-quantum pre-key bundle (PNP-002 §3.1 with the fields of §11.1): a classical bundle's
/// fields, `spk_sig` over [`prekeys_v2_input`], and the PQ pre-keys.
#[derive(Clone, Debug)]
pub struct PqPreKeyBundle {
    /// Ed25519 identity public key.
    pub identity_key: [u8; 32],
    /// X25519 signed pre-key public key.
    pub signed_prekey: [u8; 32],
    /// The signed pre-key's id.
    pub signed_prekey_id: u32,
    /// Ed25519 signature by IK over `prekeys_v2_input` (PNP-002-MUST-050).
    pub signed_prekey_sig: [u8; 64],
    /// Classical one-time pre-keys (may be empty).
    pub one_time_prekeys: Vec<OneTimePreKey>,
    /// The post-quantum pre-keys.
    pub pq: PqPreKeys,
}

impl PqPreKeyBundle {
    /// Verify the bundle (PNP-002-MUST-052): `spk_sig` over `prekeys_v2_input` and every
    /// `pqopks[i].sig` under `ik`, and the shape rules of MUST-049.
    pub fn verify(&self) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
        let ik = ed25519_dalek::VerifyingKey::from_bytes(&self.identity_key).map_err(|_| {
            CryptoError::InvalidPreKeyBundle {
                reason: "invalid identity key".into(),
            }
        })?;
        verify_prekey_signatures(
            &ik,
            &self.signed_prekey,
            self.signed_prekey_id,
            &self.signed_prekey_sig,
            Some(&self.pq),
        )?;
        Ok(ik)
    }
}

/// A post-quantum device pre-key bundle (PNP-014 §3.4 with the fields of PNP-002 §11.1), signed
/// by the device key where [`PqPreKeyBundle`] is signed by IK (PNP-002-MUST-049, §11.8).
#[derive(Clone, Debug)]
pub struct PqDevicePreKeyBundle {
    /// The device's Ed25519 public key (`dk`).
    pub device_key: [u8; 32],
    /// X25519 signed pre-key public key.
    pub signed_prekey: [u8; 32],
    /// The signed pre-key's id.
    pub signed_prekey_id: u32,
    /// Ed25519 signature BY THE DEVICE KEY over `prekeys_v2_input`.
    pub signed_prekey_sig: [u8; 64],
    /// Classical one-time pre-keys (may be empty).
    pub one_time_prekeys: Vec<OneTimePreKey>,
    /// The post-quantum pre-keys.
    pub pq: PqPreKeys,
    /// The device's certificate; its `dk` MUST equal `device_key`.
    pub cert: DeviceCertificate,
}

impl PqDevicePreKeyBundle {
    /// The bundle's device id (PNP-014 §3.1).
    pub fn device_id(&self) -> [u8; 32] {
        crate::device::device_id(&self.device_key)
    }

    /// Verify the chain *account key → certificate → device key → pre-keys* (PNP-014-MUST-009,
    /// MUST-004) with the post-quantum signature inputs (PNP-002-MUST-052).
    pub fn verify(
        &self,
        account_key: &[u8; 32],
    ) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
        let dk = verify_device_certificate(&self.cert, &self.device_key, account_key)?;
        verify_prekey_signatures(
            &dk,
            &self.signed_prekey,
            self.signed_prekey_id,
            &self.signed_prekey_sig,
            Some(&self.pq),
        )?;
        Ok(dk)
    }
}

/// A pre-key bundle of either kind, as decoded from the wire: one with the three post-quantum
/// fields or one without (PNP-002 §11.1). Which one it is decides the handshake (§11.7).
///
/// The variants differ in size (a PQ pre-key is 1568 bytes); the value is a transient decode
/// result, never stored in numbers, so it is not boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum PreKeyBundleKind {
    /// A bundle without post-quantum pre-keys.
    Classical(PreKeyBundle),
    /// A bundle with them (PNP-002 §11.1).
    PostQuantum(PqPreKeyBundle),
}

impl PreKeyBundleKind {
    /// The bundle carries post-quantum pre-keys.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum(_))
    }

    /// The bundle's identity key.
    pub fn identity_key(&self) -> &[u8; 32] {
        match self {
            Self::Classical(b) => &b.identity_key,
            Self::PostQuantum(b) => &b.identity_key,
        }
    }
}

/// A device pre-key bundle of either kind (PNP-014 §3.4). See [`PreKeyBundleKind`] on size.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum DevicePreKeyBundleKind {
    /// A device bundle without post-quantum pre-keys.
    Classical(DevicePreKeyBundle),
    /// A device bundle with them.
    PostQuantum(PqDevicePreKeyBundle),
}

impl DevicePreKeyBundleKind {
    /// The bundle carries post-quantum pre-keys.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum(_))
    }

    /// The bundle's device key.
    pub fn device_key(&self) -> &[u8; 32] {
        match self {
            Self::Classical(b) => &b.device_key,
            Self::PostQuantum(b) => &b.device_key,
        }
    }
}

// ── Policy (§11.6, §11.7) ─────────────────────────────────────────────────────

/// The local setting `pq_policy` (PNP-002-MUST-060).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PqPolicy {
    /// No session with a device that offers no post-quantum key. The RECOMMENDED default.
    #[default]
    Required,
    /// A classical bundle MAY yield a classical session, recorded and shown as such.
    Allowed,
}

/// What kind of session a handshake establishes; decided at establishment, fixed for the
/// session's lifetime (PNP-002-MUST-060).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// X3DH and the Double Ratchet of PNP-002 §5 as they stand.
    Classical,
    /// PQXDH, and the ratchet of PNP-015 beside the Double Ratchet.
    PostQuantum,
}

/// The initiator's decision for a **verified** bundle (PNP-002 §11.7):
///
/// - a post-quantum bundle: PQXDH, always (MUST-059);
/// - a classical bundle from a device the account's list marks `pq` (`listed_pq`, PNP-014
///   §3.3): refused whatever the policy (MUST-061); `None` when there is no list entry to
///   consult (a single-device peer, or a device not yet listed);
/// - a classical bundle otherwise: refused under `Required`, a classical session under
///   `Allowed`, which the caller MUST record and show as classical (MUST-060).
pub fn initiator_session_kind(
    bundle_is_post_quantum: bool,
    policy: PqPolicy,
    listed_pq: Option<bool>,
) -> Result<SessionKind, CryptoError> {
    if bundle_is_post_quantum {
        return Ok(SessionKind::PostQuantum);
    }
    if listed_pq == Some(true) {
        return Err(CryptoError::DeviceListedPostQuantum);
    }
    match policy {
        PqPolicy::Required => Err(CryptoError::PostQuantumRequired),
        PqPolicy::Allowed => Ok(SessionKind::Classical),
    }
}

/// The responder's decision for a `HandshakeInit` (PNP-002 §11.6): `init_is_post_quantum` says
/// whether it carries the three fields of §11.3, `spk_is_post_quantum` whether the SPK it names
/// was published in a post-quantum bundle (signed under `prekeys_v2_input`).
///
/// A classical init against a post-quantum SPK is refused (MUST-058). A post-quantum init
/// against a classical SPK names a PQ pre-key the responder never published for that
/// generation (MUST-057) and is refused as well.
pub fn responder_session_kind(
    init_is_post_quantum: bool,
    spk_is_post_quantum: bool,
) -> Result<SessionKind, CryptoError> {
    match (init_is_post_quantum, spk_is_post_quantum) {
        (true, true) => Ok(SessionKind::PostQuantum),
        (false, false) => Ok(SessionKind::Classical),
        (false, true) => Err(CryptoError::ClassicalInitAgainstPostQuantumBundle),
        (true, false) => Err(CryptoError::KeyAgreementFailed {
            reason:
                "post-quantum HandshakeInit names a signed pre-key published without PQ pre-keys"
                    .into(),
        }),
    }
}

// ── The handshake (§11.3 to §11.5) ────────────────────────────────────────────

/// What a post-quantum `HandshakeInit` carries beyond the classical header (PNP-002 §11.3):
/// which PQ pre-key of the responder was encapsulated to and the ciphertext.
#[derive(Clone, Debug)]
pub struct PqxdhHeader {
    /// The classical part of the header (keys and pre-key ids).
    pub x3dh: X3dhHeader,
    /// `kem_id` (PNP-002 §11.3, §12): the bundle's, as the init carries it.
    pub kem_id: u8,
    /// `pqspk_id_b` / `pqopk_id_b`: exactly one is set (PNP-002-MUST-056).
    pub pq_prekey: PqPreKeyRef,
    /// `pq_ct`.
    pub pq_ciphertext: MlKemCiphertext,
}

/// `AD_init = IK_a || IK_b || kem_id || PQPK_b || aead_algo || SHA-256(pq_ct)` (PNP-002
/// §11.5, MUST-055): the associated data of a post-quantum handshake's initial payload.
/// `kem_id` and `aead_algo` are the bytes the `HandshakeInit` carries, `pq_ct` its
/// ciphertext: everything the init says about how it is to be read is under the AEAD, so a
/// party on the path that changes any of it makes the payload fail to authenticate. Under
/// PNP-014 the keys are the device keys.
pub fn handshake_ad_init(
    ik_a: &[u8; 32],
    ik_b: &[u8; 32],
    kem_id: u8,
    pqpk_b: &MlKemEncapsulationKey,
    aead_algo: u8,
    pq_ct: &MlKemCiphertext,
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(PQ_HANDSHAKE_AD_LEN);
    ad.extend_from_slice(ik_a);
    ad.extend_from_slice(ik_b);
    ad.push(kem_id);
    ad.extend_from_slice(pqpk_b.as_bytes());
    ad.push(aead_algo);
    ad.extend_from_slice(&Sha256::digest(pq_ct.as_bytes()));
    ad
}

/// `AD_response = AD_init || ratchet_key` of a post-quantum handshake (PNP-002 §11.5,
/// MUST-055).
pub fn handshake_ad_response(
    ik_a: &[u8; 32],
    ik_b: &[u8; 32],
    kem_id: u8,
    pqpk_b: &MlKemEncapsulationKey,
    aead_algo: u8,
    pq_ct: &MlKemCiphertext,
    ratchet_key: &[u8; 32],
) -> Vec<u8> {
    let mut ad = handshake_ad_init(ik_a, ik_b, kem_id, pqpk_b, aead_algo, pq_ct);
    ad.extend_from_slice(ratchet_key);
    ad
}

/// `AD_init = IK_a || IK_b || aead_algo` of a classical handshake (PNP-002 §11.5, MUST-055),
/// `aead_algo` the byte the `HandshakeInit` carries (0x00 when absent). Under PNP-014 the
/// keys are the device keys.
pub fn handshake_ad_classical(
    ik_a: &[u8; 32],
    ik_b: &[u8; 32],
    aead_algo: u8,
) -> [u8; CLASSICAL_HANDSHAKE_AD_LEN] {
    let mut ad = [0u8; CLASSICAL_HANDSHAKE_AD_LEN];
    ad[..32].copy_from_slice(ik_a);
    ad[32..64].copy_from_slice(ik_b);
    ad[64] = aead_algo;
    ad
}

/// `AD_response = AD_init || ratchet_key` of a classical handshake (PNP-002 §11.5).
pub fn handshake_ad_classical_response(
    ik_a: &[u8; 32],
    ik_b: &[u8; 32],
    aead_algo: u8,
    ratchet_key: &[u8; 32],
) -> Vec<u8> {
    let mut ad = handshake_ad_classical(ik_a, ik_b, aead_algo).to_vec();
    ad.extend_from_slice(ratchet_key);
    ad
}

/// `init_key` and `init_iv` of PNP-002 §5.2 step 3 (MUST-007), from a handshake's `SK`:
/// `HKDF(salt = SK, ikm = "ParolNet_init_key")` (32) and `HKDF(salt = SK, ikm =
/// "ParolNet_init_iv")` (12), both with empty info. The same for X3DH and PQXDH.
pub fn init_key_iv(sk: &SharedSecret) -> Result<([u8; 32], [u8; 12]), CryptoError> {
    let key = hkdf_sha256_fixed::<32>(&sk.0, b"ParolNet_init_key", b"")?;
    let iv = hkdf_sha256_fixed::<12>(&sk.0, b"ParolNet_init_iv", b"")?;
    Ok((key, iv))
}

/// `SK = HKDF(salt 0^32, ikm = dh_ikm || SS, info "ParolNet_PQXDH_v1")` (PNP-002 §11.4,
/// MUST-053). `dh_ikm` is `0xFF*32 || DH1 || DH2 || DH3 [|| DH4]`; the shared secret is erased
/// here (MUST-054).
fn pqxdh_secret(
    mut dh_ikm: zeroize::Zeroizing<Vec<u8>>,
    ss: KemSharedSecret,
) -> Result<SharedSecret, CryptoError> {
    dh_ikm.extend_from_slice(&ss.0);
    drop(ss);
    let sk = hkdf_sha256_fixed::<32>(&[0u8; 32], &dh_ikm, PQXDH_INFO)?;
    Ok(SharedSecret(sk))
}

/// The initiator's PQXDH computation once the bundle has been verified: DH1 to DH4 as X3DH,
/// `(CT, SS) = Encaps(PQPK_b)` on the chosen pre-key (after the FIPS 203 §7.2 check,
/// MUST-054), and `SK` (MUST-053). `encapsulate` is Algorithm 20 in production and the
/// deterministic Algorithm 17 for the vectors; `pq_choice` picks the PQ pre-key
/// ([`PqPreKeys::choose`] in production, [`PqPreKeys::choose_first`] for the vectors).
#[allow(clippy::too_many_arguments)]
fn initiate_pq_core(
    our_key: &ed25519_dalek::SigningKey,
    their_key: &ed25519_dalek::VerifyingKey,
    signed_prekey: &[u8; 32],
    signed_prekey_id: u32,
    one_time_prekey: Option<&OneTimePreKey>,
    pq: &PqPreKeys,
    pq_choice: for<'a> fn(&'a PqPreKeys) -> (PqPreKeyRef, &'a MlKemEncapsulationKey),
    ek_a: StaticSecret,
    encapsulate: impl FnOnce(
        &MlKemEncapsulationKey,
    ) -> Result<(MlKemCiphertext, KemSharedSecret), CryptoError>,
) -> Result<(SharedSecret, PqxdhHeader), CryptoError> {
    check_kem_id(pq.kem_id, "bundle kem_id")?;
    let (which, pqpk) = pq_choice(pq);
    let (ct, ss) = encapsulate(pqpk)?;
    let (dh_ikm, x3dh) = initiator_dh_ikm(
        our_key,
        their_key,
        signed_prekey,
        signed_prekey_id,
        one_time_prekey,
        ek_a,
    )?;
    let sk = pqxdh_secret(dh_ikm, ss)?;
    Ok((
        sk,
        PqxdhHeader {
            x3dh,
            kem_id: pq.kem_id,
            pq_prekey: which,
            pq_ciphertext: ct,
        },
    ))
}

/// The responder's PQXDH computation: the DH values as X3DH, `SS = Decaps(dk, pq_ct)` with the
/// decapsulation key of the pre-key the init names (the caller looked it up and checks it is
/// unused or current, MUST-057), and `SK` (MUST-053).
fn respond_pq_core(
    our_key: &ed25519_dalek::SigningKey,
    header: &PqxdhHeader,
    spk_secret: &StaticSecret,
    opk_secret: Option<&StaticSecret>,
    pq_secret: &MlKemDecapsulationKey,
) -> Result<SharedSecret, CryptoError> {
    check_kem_id(header.kem_id, "HandshakeInit kem_id")?;
    let dh_ikm = responder_dh_ikm(our_key, &header.x3dh, spk_secret, opk_secret)?;
    let ss = pq_secret.decapsulate(&header.pq_ciphertext);
    pqxdh_secret(dh_ikm, ss)
}

/// PQXDH between identity keys (PNP-002 §11; the single-device path of §5.1 with the KEM).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqxdhKeyAgreement {
    /// This side's identity key pair.
    pub identity: IdentityKeyPair,
}

impl PqxdhKeyAgreement {
    /// Open a session with the owner of a post-quantum bundle. Verifies the bundle
    /// (PNP-002-MUST-052), then runs PQXDH (MUST-053 to MUST-055). The associated data of the
    /// initial payload is [`handshake_ad_init`] with `bundle.pq.key_for(header.pq_prekey)`.
    pub fn initiate(
        &self,
        bundle: &PqPreKeyBundle,
    ) -> Result<(SharedSecret, PqxdhHeader), CryptoError> {
        let bob_ik = bundle.verify()?;
        initiate_pq_core(
            &self.identity.signing_key,
            &bob_ik,
            &bundle.signed_prekey,
            bundle.signed_prekey_id,
            pick_one_time_prekey(&bundle.one_time_prekeys),
            &bundle.pq,
            PqPreKeys::choose,
            StaticSecret::random_from_rng(OsRng),
            MlKemEncapsulationKey::encapsulate,
        )
    }

    /// [`Self::initiate`] with a given ephemeral secret and encapsulation randomness `m`, for
    /// reproducing the specification's vectors.
    #[cfg(feature = "test-hooks")]
    pub fn initiate_deterministic(
        &self,
        bundle: &PqPreKeyBundle,
        ek_a_secret: [u8; 32],
        m: [u8; 32],
    ) -> Result<(SharedSecret, PqxdhHeader), CryptoError> {
        let bob_ik = bundle.verify()?;
        initiate_pq_core(
            &self.identity.signing_key,
            &bob_ik,
            &bundle.signed_prekey,
            bundle.signed_prekey_id,
            bundle.one_time_prekeys.first(),
            &bundle.pq,
            PqPreKeys::choose_first,
            StaticSecret::from(ek_a_secret),
            |ek| ek.encapsulate_with_m(&m),
        )
    }

    /// Accept a post-quantum handshake. `pq_secret` is the decapsulation key of the pre-key
    /// `header.pq_prekey` names; whether that id is one of ours, unused if one-time, is the
    /// caller's check (PNP-002-MUST-057), as the SPK and OPK ids are (§5.3).
    pub fn respond(
        &self,
        header: &PqxdhHeader,
        spk_secret: &StaticSecret,
        opk_secret: Option<&StaticSecret>,
        pq_secret: &MlKemDecapsulationKey,
    ) -> Result<SharedSecret, CryptoError> {
        respond_pq_core(
            &self.identity.signing_key,
            header,
            spk_secret,
            opk_secret,
            pq_secret,
        )
    }
}

/// PQXDH between two devices (PNP-002 §11.8, PNP-014 §9.2): the device key in the identity
/// key's place, the bundle verified through its certificate first.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DevicePqxdhKeyAgreement {
    /// This device's key pair.
    pub device: DeviceKeyPair,
}

impl DevicePqxdhKeyAgreement {
    /// Open a session with the device whose post-quantum bundle this is. `account_key` is the
    /// account key this device holds for the bundle's account. Whether the bundle's device is
    /// on the account's newest list, and what that list's `pq` flag says, is the caller's
    /// check ([`initiator_session_kind`]).
    pub fn initiate(
        &self,
        bundle: &PqDevicePreKeyBundle,
        account_key: &[u8; 32],
    ) -> Result<(SharedSecret, PqxdhHeader), CryptoError> {
        let their_dk = bundle.verify(account_key)?;
        initiate_pq_core(
            &self.device.signing_key,
            &their_dk,
            &bundle.signed_prekey,
            bundle.signed_prekey_id,
            pick_one_time_prekey(&bundle.one_time_prekeys),
            &bundle.pq,
            PqPreKeys::choose,
            StaticSecret::random_from_rng(OsRng),
            MlKemEncapsulationKey::encapsulate,
        )
    }

    /// [`Self::initiate`] with fixed randomness, for the vectors.
    #[cfg(feature = "test-hooks")]
    pub fn initiate_deterministic(
        &self,
        bundle: &PqDevicePreKeyBundle,
        account_key: &[u8; 32],
        ek_a_secret: [u8; 32],
        m: [u8; 32],
    ) -> Result<(SharedSecret, PqxdhHeader), CryptoError> {
        let their_dk = bundle.verify(account_key)?;
        initiate_pq_core(
            &self.device.signing_key,
            &their_dk,
            &bundle.signed_prekey,
            bundle.signed_prekey_id,
            bundle.one_time_prekeys.first(),
            &bundle.pq,
            PqPreKeys::choose_first,
            StaticSecret::from(ek_a_secret),
            |ek| ek.encapsulate_with_m(&m),
        )
    }

    /// Accept a session opened with this device's post-quantum bundle (see
    /// [`PqxdhKeyAgreement::respond`]).
    pub fn respond(
        &self,
        header: &PqxdhHeader,
        spk_secret: &StaticSecret,
        opk_secret: Option<&StaticSecret>,
        pq_secret: &MlKemDecapsulationKey,
    ) -> Result<SharedSecret, CryptoError> {
        respond_pq_core(
            &self.device.signing_key,
            header,
            spk_secret,
            opk_secret,
            pq_secret,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::OneTimePreKeyPair;
    use crate::x3dh::{DeviceX3dhKeyAgreement, X3dhKeyAgreement};
    use crate::{KeyAgreement, PreKeyBundle};

    struct Bob {
        identity: IdentityKeyPair,
        spk: SignedPreKey,
        opk: Option<OneTimePreKeyPair>,
        pqspk: PqSignedPreKey,
        pqopk: Option<PqOneTimePreKeyPair>,
    }

    fn bob(with_opk: bool, with_pqopk: bool) -> (Bob, PqPreKeyBundle) {
        let identity = IdentityKeyPair::generate();
        let pqspk = PqSignedPreKey::generate(3);
        let spk = SignedPreKey::generate_with_pq(7, &identity, &pqspk).unwrap();
        let opk = with_opk.then(|| OneTimePreKeyPair::generate(9));
        let pqopk = with_pqopk.then(|| PqOneTimePreKeyPair::generate(11, &identity));
        let bundle = PqPreKeyBundle {
            identity_key: identity.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature,
            one_time_prekeys: opk
                .iter()
                .map(|o| OneTimePreKey {
                    id: o.id,
                    key: *o.public_key.as_bytes(),
                })
                .collect(),
            pq: PqPreKeys {
                kem_id: KEM_ID,
                pqspk: pqspk.public.clone(),
                pqspk_id: pqspk.id,
                pqopks: pqopk.iter().map(|o| o.published()).collect(),
            },
        };
        (
            Bob {
                identity,
                spk,
                opk,
                pqspk,
                pqopk,
            },
            bundle,
        )
    }

    #[test]
    fn both_sides_agree_in_all_four_cases() {
        for (with_opk, with_pqopk) in [(true, true), (false, true), (true, false), (false, false)] {
            let (bob, bundle) = bob(with_opk, with_pqopk);
            let alice = PqxdhKeyAgreement {
                identity: IdentityKeyPair::generate(),
            };
            let (sk_a, header) = alice.initiate(&bundle).unwrap();
            assert_eq!(header.x3dh.one_time_prekey_id, with_opk.then_some(9));
            let expected = if with_pqopk {
                PqPreKeyRef::OneTime(11)
            } else {
                PqPreKeyRef::LastResort(3)
            };
            assert_eq!(header.pq_prekey, expected);

            let pq_secret = if with_pqopk {
                &bob.pqopk.as_ref().unwrap().secret
            } else {
                &bob.pqspk.secret
            };
            let responder = PqxdhKeyAgreement {
                identity: bob.identity,
            };
            let sk_b = responder
                .respond(
                    &header,
                    &bob.spk.private_key,
                    bob.opk.as_ref().map(|o| &o.private_key),
                    pq_secret,
                )
                .unwrap();
            assert_eq!(sk_a.0, sk_b.0);
        }
    }

    #[test]
    fn the_wrong_decapsulation_key_gives_another_secret_not_an_error() {
        let (bob, bundle) = bob(true, true);
        let alice = PqxdhKeyAgreement {
            identity: IdentityKeyPair::generate(),
        };
        let (sk_a, header) = alice.initiate(&bundle).unwrap();
        let responder = PqxdhKeyAgreement {
            identity: bob.identity,
        };
        // The last-resort key where the one-time one was used: implicit rejection.
        let sk_b = responder
            .respond(
                &header,
                &bob.spk.private_key,
                bob.opk.as_ref().map(|o| &o.private_key),
                &bob.pqspk.secret,
            )
            .unwrap();
        assert_ne!(sk_a.0, sk_b.0);
    }

    #[test]
    fn a_stripped_bundle_fails_as_a_classical_one() {
        let (_bob, bundle) = bob(true, true);
        bundle.verify().unwrap();
        // What a relay that removes the PQ fields produces: the v2 signature over spk||spk_id.
        let stripped = PreKeyBundle {
            identity_key: bundle.identity_key,
            signed_prekey: bundle.signed_prekey,
            signed_prekey_id: bundle.signed_prekey_id,
            signed_prekey_sig: bundle.signed_prekey_sig.to_vec(),
            one_time_prekeys: bundle.one_time_prekeys.clone(),
        };
        let alice = X3dhKeyAgreement {
            identity: IdentityKeyPair::generate(),
        };
        assert!(alice.initiate(&stripped).is_err());
        // And the reverse: PQ fields glued onto a classical signature.
        let classical_spk =
            SignedPreKey::generate(7, &IdentityKeyPair::from_secret_bytes(&[1; 32])).unwrap();
        let mut glued = bundle.clone();
        glued.identity_key = IdentityKeyPair::from_secret_bytes(&[1; 32]).public_key_bytes();
        glued.signed_prekey = *classical_spk.public_key.as_bytes();
        glued.signed_prekey_sig = classical_spk.signature;
        assert!(glued.verify().is_err());
    }

    #[test]
    fn bad_pqopk_signature_and_too_many_pqopks_are_rejected() {
        let (_bob, mut bundle) = bob(false, true);
        bundle.pq.pqopks[0].sig[3] ^= 1;
        assert!(bundle.verify().is_err());
        let (bob, mut bundle) = bob(false, true);
        for id in 12..16 {
            bundle
                .pq
                .pqopks
                .push(PqOneTimePreKeyPair::generate(id, &bob.identity).published());
        }
        assert_eq!(bundle.pq.pqopks.len(), 5);
        assert!(bundle.verify().is_err());
        bundle.pq.pqopks.pop();
        bundle.verify().unwrap();
    }

    #[test]
    fn signature_inputs_have_the_fixed_layout() {
        let pqspk = PqSignedPreKey::from_seed(3, &[0x46; 64]);
        let v2 = prekeys_v2_input(&[0xaa; 32], 7, KEM_ID, 3, &pqspk.public);
        assert_eq!(v2.len(), PREKEYS_V2_INPUT_LEN);
        assert_eq!(&v2[..19], b"ParolNet-PreKeys-v2");
        // kem_id 0x02: ML-KEM-1024 (PNP-002 v0.12).
        assert_eq!(&v2[51..60], &[0, 0, 0, 7, 2, 0, 0, 0, 3]);
        assert_eq!(v2.len(), 19 + 32 + 4 + 1 + 4 + 1568);
        let o = pqopk_signature_input(KEM_ID, 11, &pqspk.public);
        assert_eq!(o.len(), PQOPK_INPUT_LEN);
        assert_eq!(o.len(), 17 + 1 + 4 + 1568);
        assert_eq!(&o[..22], b"ParolNet-PQOPK-v1\x02\0\0\0\x0b");
    }

    #[test]
    fn policy_decisions() {
        use CryptoError as E;
        assert_eq!(
            initiator_session_kind(true, PqPolicy::Required, Some(false)).unwrap(),
            SessionKind::PostQuantum
        );
        assert_eq!(
            initiator_session_kind(true, PqPolicy::Allowed, None).unwrap(),
            SessionKind::PostQuantum
        );
        assert!(matches!(
            initiator_session_kind(false, PqPolicy::Required, None),
            Err(E::PostQuantumRequired)
        ));
        assert_eq!(
            initiator_session_kind(false, PqPolicy::Allowed, None).unwrap(),
            SessionKind::Classical
        );
        assert!(matches!(
            initiator_session_kind(false, PqPolicy::Allowed, Some(true)),
            Err(E::DeviceListedPostQuantum)
        ));
        assert!(matches!(
            responder_session_kind(false, true),
            Err(E::ClassicalInitAgainstPostQuantumBundle)
        ));
        assert_eq!(
            responder_session_kind(true, true).unwrap(),
            SessionKind::PostQuantum
        );
        assert_eq!(
            responder_session_kind(false, false).unwrap(),
            SessionKind::Classical
        );
        assert!(responder_session_kind(true, false).is_err());
    }

    #[test]
    fn devices_agree_and_a_stripped_device_bundle_fails() {
        let account = IdentityKeyPair::generate();
        let a = DeviceKeyPair::generate();
        let b = DeviceKeyPair::generate();
        let pqspk = PqSignedPreKey::generate(3);
        let spk = SignedPreKey::generate_with_pq_for_device(7, &b, &pqspk).unwrap();
        let pqopk = PqOneTimePreKeyPair::generate_for_device(11, &b);
        let bundle = PqDevicePreKeyBundle {
            device_key: b.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature,
            one_time_prekeys: vec![],
            pq: PqPreKeys {
                kem_id: KEM_ID,
                pqspk: pqspk.public.clone(),
                pqspk_id: 3,
                pqopks: vec![pqopk.published()],
            },
            cert: DeviceCertificate::sign(&account, &b.public_key_bytes(), 1),
        };
        let alice = DevicePqxdhKeyAgreement { device: a };
        let (sk_a, header) = alice
            .initiate(&bundle, &account.public_key_bytes())
            .unwrap();
        let stripped = DevicePreKeyBundle {
            device_key: bundle.device_key,
            signed_prekey: bundle.signed_prekey,
            signed_prekey_id: bundle.signed_prekey_id,
            signed_prekey_sig: bundle.signed_prekey_sig,
            one_time_prekeys: vec![],
            cert: bundle.cert.clone(),
        };
        let x3dh = DeviceX3dhKeyAgreement {
            device: DeviceKeyPair::generate(),
        };
        assert!(
            x3dh.initiate(&stripped, &account.public_key_bytes())
                .is_err()
        );
        let bob = DevicePqxdhKeyAgreement { device: b };
        let sk_b = bob
            .respond(&header, &spk.private_key, None, &pqopk.secret)
            .unwrap();
        assert_eq!(sk_a.0, sk_b.0);
        // Another account's key: the certificate chain fails before anything is computed.
        let impostor = IdentityKeyPair::generate();
        assert!(
            alice
                .initiate(&bundle, &impostor.public_key_bytes())
                .is_err()
        );
    }

    /// Security review I-5: several one-time PQ pre-keys on offer, not always the first.
    #[test]
    fn the_one_time_pq_prekey_is_chosen_at_random() {
        let ik = IdentityKeyPair::generate();
        let pqspk = PqSignedPreKey::generate(1);
        let pq = PqPreKeys {
            kem_id: KEM_ID,
            pqspk: pqspk.public.clone(),
            pqspk_id: 1,
            pqopks: (10..14u32)
                .map(|id| PqOneTimePreKeyPair::generate(id, &ik).published())
                .collect(),
        };
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            match pq.choose().0 {
                PqPreKeyRef::OneTime(id) => seen.insert(id),
                PqPreKeyRef::LastResort(_) => panic!("a one-time key was on offer"),
            };
        }
        assert!(seen.len() > 1, "always the same key: {seen:?}");
        assert_eq!(pq.choose_first().0, PqPreKeyRef::OneTime(10));
        let none = PqPreKeys {
            pqopks: vec![],
            ..pq
        };
        assert_eq!(none.choose().0, PqPreKeyRef::LastResort(1));
    }
}
