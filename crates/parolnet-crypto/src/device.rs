//! Device keys, device ids, device certificates and the per-device pre-key bundle
//! (PNP-014 §3.1, §3.2, §3.4).
//!
//! Under PNP-014 the Ed25519 identity key of PNP-002 is the **account key** (AK); its PeerId
//! and everything derived from it are unchanged. Each device holds an Ed25519 **device key**
//! (DK) of its own, identified by a domain-separated hash, and the account key certifies the
//! device key once in a [`DeviceCertificate`]. The device key takes the identity key's place
//! in the handshake ([`crate::x3dh::DeviceX3dhKeyAgreement`]) and signs the device's pre-keys.

use crate::alg::{ED25519, check_sig_alg};
use crate::{CryptoError, IdentityKeyPair, OneTimePreKey};
use ed25519_dalek::{Signer, Verifier};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Label of the device-id hash (PNP-014 §3.1): 20 ASCII bytes.
pub const DEVICE_ID_LABEL: &[u8; 20] = b"PNP-014-device-id-v1";
/// Label of the device-certificate signing input (PNP-014 §3.2, v0.7): 22 ASCII bytes.
pub const DEVICE_CERT_LABEL: &[u8; 22] = b"PNP-014-device-cert-v2";
/// Length of [`device_certificate_input`]: label, alg, dk_alg, peer_id, device_id, dk,
/// created.
pub const DEVICE_CERT_INPUT_LEN: usize = 22 + 1 + 1 + 32 + 32 + 32 + 8;

/// `device_id = SHA-256("PNP-014-device-id-v1" || DK_public)` (PNP-014-MUST-002).
///
/// Domain-separated from the PeerId hash so that no byte string is both a PeerId and a
/// device id.
pub fn device_id(dk_public: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DEVICE_ID_LABEL);
    h.update(dk_public);
    h.finalize().into()
}

/// The provisional PeerId of a device that is not yet certified: the plain `SHA-256(DK)`
/// (PNP-014 §2, §6.2). It is a PeerId, not a device id.
pub fn provisional_peer_id(dk_public: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(dk_public).into()
}

/// An Ed25519 device key (PNP-014 §3.1).
///
/// Generated on one device and never leaving it (PNP-014-MUST-003). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceKeyPair {
    /// Ed25519 signing key (secret).
    #[zeroize(skip)] // ed25519_dalek zeroizes the SigningKey itself
    pub signing_key: ed25519_dalek::SigningKey,
}

impl DeviceKeyPair {
    /// Generate a new random device key. A device generates a new one each time it is set up
    /// or linked (PNP-014-MUST-002).
    pub fn generate() -> Self {
        Self {
            signing_key: ed25519_dalek::SigningKey::generate(&mut OsRng),
        }
    }

    /// Restore a device key from its 32-byte secret.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: ed25519_dalek::SigningKey::from_bytes(secret),
        }
    }

    /// Export the secret key bytes for persistence.
    /// SECURITY: These bytes must be stored encrypted.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// The Ed25519 verifying (public) key.
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// The public key bytes (`dk` on the wire).
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    /// This device's id (PNP-014 §3.1).
    pub fn device_id(&self) -> [u8; 32] {
        device_id(&self.public_key_bytes())
    }

    /// The provisional PeerId this device registers under while linking (PNP-014 §6.2).
    pub fn provisional_peer_id(&self) -> [u8; 32] {
        provisional_peer_id(&self.public_key_bytes())
    }

    /// Sign `message` with the device key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

/// The bytes a device certificate signs (PNP-014 §3.2):
///
/// ```text
/// label      22  "PNP-014-device-cert-v2"
/// alg         1  algorithm of ak, and so of sig (PNP-002 §12): 0x01 = Ed25519
/// dk_alg      1  algorithm of dk (PNP-002 §12): 0x01 = Ed25519
/// peer_id    32  SHA-256(AK public key)
/// device_id  32  SHA-256("PNP-014-device-id-v1" || dk)
/// dk         32  the device's public key
/// created     8  Unix seconds at signing, big-endian
/// ```
///
/// The two algorithm bytes are under the signature so that the same key bytes cannot be
/// presented as a key of another algorithm (PNP-002-MUST-064).
pub fn device_certificate_input(
    alg: u8,
    dk_alg: u8,
    peer_id: &[u8; 32],
    device_id: &[u8; 32],
    dk: &[u8; 32],
    created: u64,
) -> [u8; DEVICE_CERT_INPUT_LEN] {
    let mut out = [0u8; DEVICE_CERT_INPUT_LEN];
    out[..22].copy_from_slice(DEVICE_CERT_LABEL);
    out[22] = alg;
    out[23] = dk_alg;
    out[24..56].copy_from_slice(peer_id);
    out[56..88].copy_from_slice(device_id);
    out[88..120].copy_from_slice(dk);
    out[120..].copy_from_slice(&created.to_be_bytes());
    out
}

/// A device certificate (PNP-014 §3.2): the account key's statement that it authorised a
/// device key at `created`. `peer_id` and `device_id` are derived, not carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    /// `alg` (PNP-002 §12) of `ak`, and so of `sig`: [`ED25519`] in every certificate this
    /// version makes.
    pub alg: u8,
    /// The account's public key.
    pub ak: [u8; 32],
    /// `alg` (PNP-002 §12) of `dk`: [`ED25519`] in every certificate this version makes.
    pub dk_alg: u8,
    /// The device's public key.
    pub dk: [u8; 32],
    /// Unix seconds at signing.
    pub created: u64,
    /// Signature by `ak` over [`device_certificate_input`].
    pub sig: [u8; 64],
}

impl DeviceCertificate {
    /// Sign a certificate for `dk` with the account key (PNP-014-MUST-004).
    pub fn sign(account_key: &IdentityKeyPair, dk: &[u8; 32], created: u64) -> Self {
        let ak = account_key.public_key_bytes();
        let input = device_certificate_input(
            ED25519,
            ED25519,
            &account_key.peer_id(),
            &device_id(dk),
            dk,
            created,
        );
        Self {
            alg: ED25519,
            ak,
            dk_alg: ED25519,
            dk: *dk,
            created,
            sig: account_key.signing_key.sign(&input).to_bytes(),
        }
    }

    /// `SHA-256(ak)`: the PeerId this certificate is from.
    pub fn peer_id(&self) -> [u8; 32] {
        Sha256::digest(self.ak).into()
    }

    /// The certified device's id.
    pub fn device_id(&self) -> [u8; 32] {
        device_id(&self.dk)
    }

    /// The bytes the signature covers, rebuilt from the carried fields (the algorithm bytes
    /// as received, PNP-014-MUST-004).
    pub fn signing_input(&self) -> [u8; DEVICE_CERT_INPUT_LEN] {
        device_certificate_input(
            self.alg,
            self.dk_alg,
            &self.peer_id(),
            &self.device_id(),
            &self.dk,
            self.created,
        )
    }

    /// Refuse a certificate whose `alg` or `dk_alg` this version does not define, before
    /// anything is computed on it (PNP-002-MUST-064).
    pub fn check_algorithms(&self) -> Result<(), CryptoError> {
        check_sig_alg(self.alg, "device certificate alg")?;
        check_sig_alg(self.dk_alg, "device certificate dk_alg")
    }

    /// Verify the certificate for the account the verifier expected (PNP-014-MUST-004):
    /// `ak` must hash to `expected_peer_id` and `sig` must verify under `ak` over the
    /// rebuilt input.
    pub fn verify(&self, expected_peer_id: &[u8; 32]) -> Result<(), CryptoError> {
        self.check_algorithms()?;
        if !bool::from(self.peer_id().ct_eq(expected_peer_id)) {
            return Err(CryptoError::InvalidDeviceCertificate {
                reason: "account key does not hash to the expected PeerId".into(),
            });
        }
        self.verify_signature()
    }

    /// Verify the certificate against the account key the verifier holds (the form a
    /// contact's device uses: it holds the AK from pairing, PNP-014-MUST-009).
    pub fn verify_under_account_key(&self, account_key: &[u8; 32]) -> Result<(), CryptoError> {
        self.check_algorithms()?;
        if !bool::from(self.ak.ct_eq(account_key)) {
            return Err(CryptoError::InvalidDeviceCertificate {
                reason: "certificate is not from the expected account key".into(),
            });
        }
        self.verify_signature()
    }

    fn verify_signature(&self) -> Result<(), CryptoError> {
        let ak = ed25519_dalek::VerifyingKey::from_bytes(&self.ak).map_err(|_| {
            CryptoError::InvalidDeviceCertificate {
                reason: "account key is not a valid Ed25519 public key".into(),
            }
        })?;
        let sig = ed25519_dalek::Signature::from_bytes(&self.sig);
        ak.verify(&self.signing_input(), &sig)
            .map_err(|_| CryptoError::InvalidDeviceCertificate {
                reason: "signature does not verify under the account key".into(),
            })
    }
}

/// The per-device pre-key bundle (PNP-014 §3.4): PNP-002's bundle with the device key in
/// the place of the identity key, the pre-keys signed by the device key, and the device's
/// certificate.
#[derive(Clone, Debug)]
pub struct DevicePreKeyBundle {
    /// The device's Ed25519 public key (`dk`).
    pub device_key: [u8; 32],
    /// X25519 signed pre-key public key.
    pub signed_prekey: [u8; 32],
    /// Signed pre-key identifier.
    pub signed_prekey_id: u32,
    /// Ed25519 signature BY THE DEVICE KEY over (signed_prekey || signed_prekey_id).
    pub signed_prekey_sig: [u8; 64],
    /// One-time pre-keys (may be empty if exhausted).
    pub one_time_prekeys: Vec<OneTimePreKey>,
    /// The device's certificate; its `dk` MUST equal `device_key`.
    pub cert: DeviceCertificate,
}

impl DevicePreKeyBundle {
    /// The bundle's device id.
    pub fn device_id(&self) -> [u8; 32] {
        device_id(&self.device_key)
    }

    /// Verify the bundle against the account key the verifier holds for the contact
    /// (PNP-014-MUST-009): the certificate's `dk` is this bundle's, the certificate verifies
    /// under `account_key` (MUST-004), and `signed_prekey_sig` verifies under `dk` over
    /// `spk || spk_id`. A device bundle whose post-quantum fields were stripped carries a
    /// signature over `prekeys_v2_input` and fails the last step (PNP-002 §11.2).
    pub fn verify(&self, account_key: &[u8; 32]) -> Result<(), CryptoError> {
        let dk = verify_device_certificate(&self.cert, &self.device_key, account_key)?;
        crate::pqxdh::verify_prekey_signatures(
            &dk,
            &self.signed_prekey,
            self.signed_prekey_id,
            &self.signed_prekey_sig,
            None,
        )
    }
}

/// The certificate part of a device bundle's verification (PNP-014-MUST-009): `cert.dk` is the
/// bundle's device key, the certificate verifies under `account_key` (MUST-004), and the device
/// key parses. Returns the device key to verify the pre-key signatures under.
pub(crate) fn verify_device_certificate(
    cert: &DeviceCertificate,
    device_key: &[u8; 32],
    account_key: &[u8; 32],
) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    if !bool::from(cert.dk.ct_eq(device_key)) {
        return Err(CryptoError::InvalidPreKeyBundle {
            reason: "certificate is for another device key".into(),
        });
    }
    cert.verify_under_account_key(account_key)?;
    ed25519_dalek::VerifyingKey::from_bytes(device_key).map_err(|_| {
        CryptoError::InvalidPreKeyBundle {
            reason: "invalid device key".into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::SignedPreKey;

    fn account() -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&[0x01; 32])
    }

    #[test]
    fn device_id_is_domain_separated_from_the_peer_id() {
        let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let pk = dk.public_key_bytes();
        assert_ne!(dk.device_id(), dk.provisional_peer_id());
        assert_eq!(
            dk.provisional_peer_id(),
            <[u8; 32]>::from(Sha256::digest(pk))
        );
        let mut h = Sha256::new();
        h.update(b"PNP-014-device-id-v1");
        h.update(pk);
        assert_eq!(dk.device_id(), <[u8; 32]>::from(h.finalize()));
    }

    #[test]
    fn certificate_round_trip_and_rejections() {
        let ak = account();
        let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), 1_796_342_400);
        assert_eq!(cert.signing_input().len(), DEVICE_CERT_INPUT_LEN);
        cert.verify(&ak.peer_id()).unwrap();
        cert.verify_under_account_key(&ak.public_key_bytes())
            .unwrap();

        // Another account's PeerId.
        let other = IdentityKeyPair::from_secret_bytes(&[0x09; 32]);
        assert!(cert.verify(&other.peer_id()).is_err());
        assert!(
            cert.verify_under_account_key(&other.public_key_bytes())
                .is_err()
        );

        // A tampered field changes the rebuilt input.
        let mut bad = cert.clone();
        bad.created += 1;
        assert!(bad.verify(&ak.peer_id()).is_err());
        let mut bad = cert.clone();
        bad.sig[0] ^= 1;
        assert!(bad.verify(&ak.peer_id()).is_err());
        let mut bad = cert.clone();
        bad.dk[0] ^= 1;
        assert!(bad.verify(&ak.peer_id()).is_err());
    }

    #[test]
    fn bundle_verifies_the_chain_account_key_certificate_device_key() {
        let ak = account();
        let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
        let spk = SignedPreKey::generate_for_device(7, &dk).unwrap();
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), 1);
        let mut bundle = DevicePreKeyBundle {
            device_key: dk.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature,
            one_time_prekeys: vec![],
            cert,
        };
        bundle.verify(&ak.public_key_bytes()).unwrap();

        // The account key never signs a pre-key: a SPK signed by the AK is refused.
        let ak_signed = SignedPreKey::generate(7, &ak).unwrap();
        let mut wrong_signer = bundle.clone();
        wrong_signer.signed_prekey = *ak_signed.public_key.as_bytes();
        wrong_signer.signed_prekey_sig = ak_signed.signature;
        assert!(wrong_signer.verify(&ak.public_key_bytes()).is_err());

        // A certificate for another device key.
        let other_dk = DeviceKeyPair::from_secret_bytes(&[0x03; 32]);
        bundle.cert = DeviceCertificate::sign(&ak, &other_dk.public_key_bytes(), 1);
        assert!(bundle.verify(&ak.public_key_bytes()).is_err());
    }
}
