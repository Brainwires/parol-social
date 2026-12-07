//! X3DH (Extended Triple Diffie-Hellman) key agreement.
//!
//! Adapted for decentralized use — no central key server required.
//! Pre-key bundles are distributed via the relay network, direct exchange,
//! or the bootstrap protocol (PNP-003).
//!
//! See PNP-002 Section 5.1 for the full specification. Under PNP-014 §9.2 each side's
//! **device key** stands in for the identity key ([`DeviceX3dhKeyAgreement`]), and the
//! responder's bundle is verified through its device certificate first; the computation is
//! otherwise unchanged, so the single-device path ([`X3dhKeyAgreement`]) stays as it was.

use crate::{
    CryptoError, DeviceKeyPair, DevicePreKeyBundle, IdentityKeyPair, KeyAgreement, OneTimePreKey,
    PreKeyBundle, SharedSecret, X3dhHeader, kdf::hkdf_sha256_fixed,
};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// X3DH key agreement implementation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct X3dhKeyAgreement {
    /// This side's identity key pair.
    pub identity: IdentityKeyPair,
}

/// Convert an Ed25519 signing key to an X25519 static secret.
///
/// Uses the clamped scalar from the Ed25519 secret key as the X25519 private key.
/// This is the standard birational map (RFC 8032 Section 5.1.5).
fn ed25519_signing_to_x25519(signing_key: &ed25519_dalek::SigningKey) -> StaticSecret {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::digest(signing_key.as_bytes());
    // Clamp per X25519 spec
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&h[..32]);
    h.zeroize();
    let secret = StaticSecret::from(key_bytes);
    key_bytes.zeroize();
    secret
}

/// Convert an Ed25519 verifying key to an X25519 public key.
pub(crate) fn ed25519_verify_to_x25519(
    verify_key: &ed25519_dalek::VerifyingKey,
) -> Result<X25519Public, CryptoError> {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let compressed = CompressedEdwardsY(verify_key.to_bytes());
    let edwards = compressed
        .decompress()
        .ok_or(CryptoError::InvalidPreKeyBundle {
            reason: "failed to decompress Ed25519 public key to Edwards point".into(),
        })?;
    let montgomery = edwards.to_montgomery();
    Ok(X25519Public::from(montgomery.to_bytes()))
}

/// The initiator's X3DH computation (PNP-002 §5.1), once the responder's bundle has been
/// verified. `our_key` is the identity key, or under PNP-014 the device key.
///
/// - DH1 = X25519(our_key_x25519, SPK_b)
/// - DH2 = X25519(EK_a, their_key_x25519)
/// - DH3 = X25519(EK_a, SPK_b)
/// - DH4 = X25519(EK_a, OPK_b) — if OPK available
fn initiate_core(
    our_key: &ed25519_dalek::SigningKey,
    their_key: &ed25519_dalek::VerifyingKey,
    signed_prekey: &[u8; 32],
    signed_prekey_id: u32,
    one_time_prekey: Option<&OneTimePreKey>,
) -> Result<(SharedSecret, X3dhHeader), CryptoError> {
    // Generate ephemeral key
    let ek_a = StaticSecret::random_from_rng(OsRng);
    let (ikm, header) = initiator_dh_ikm(
        our_key,
        their_key,
        signed_prekey,
        signed_prekey_id,
        one_time_prekey,
        ek_a,
    )?;

    // Derive shared secret via HKDF
    let sk = hkdf_sha256_fixed::<32>(&[0u8; 32], &ikm, b"ParolNet_X3DH_v1")?;

    Ok((SharedSecret(sk), header))
}

/// The DH part of the initiator's computation with the ephemeral key `ek_a` the caller made:
/// `0xFF * 32 || DH1 || DH2 || DH3 [|| DH4]`, zeroized when dropped, and the X3DH header.
/// X3DH (§5.1) derives `SK` from it under `ParolNet_X3DH_v1`; PQXDH (§11.4) appends the
/// ML-KEM shared secret first and uses `ParolNet_PQXDH_v1` (PNP-002-MUST-053).
/// The one-time pre-key an initiator takes from a bundle that offers several: one at random
/// (security review I-5). Two initiators that hold the same bundle snapshot (the `identity`
/// frame a device sent both, a bundle published through a relay) would otherwise both name the
/// first key, and the second handshake would fail at the responder as "unknown one-time
/// pre-key". Which key is used does not matter to the protocol; that it is used once does.
pub(crate) fn pick_one_time_prekey(opks: &[OneTimePreKey]) -> Option<&OneTimePreKey> {
    use rand::Rng as _;
    if opks.is_empty() {
        return None;
    }
    opks.get(rand::rngs::OsRng.gen_range(0..opks.len()))
}

/// An X25519 output that is not all zeros (security review I-4): a peer that presents a
/// low-order point (the identity, or one of the other seven small-order points) makes every
/// scalar multiplication give zero, and so a shared secret it did not have to contribute to.
/// No exploit follows in X3DH (the AEAD under the resulting key still has to verify, and the
/// peer only learns a key it chose), but the check is the standard one and costs nothing.
pub(crate) fn contributory(
    shared: x25519_dalek::SharedSecret,
) -> Result<x25519_dalek::SharedSecret, CryptoError> {
    if shared.was_contributory() {
        Ok(shared)
    } else {
        Err(CryptoError::KeyAgreementFailed {
            reason: "X25519 output is all zeros: the peer's point is of low order".into(),
        })
    }
}

pub(crate) fn initiator_dh_ikm(
    our_key: &ed25519_dalek::SigningKey,
    their_key: &ed25519_dalek::VerifyingKey,
    signed_prekey: &[u8; 32],
    signed_prekey_id: u32,
    one_time_prekey: Option<&OneTimePreKey>,
    ek_a: StaticSecret,
) -> Result<(Zeroizing<Vec<u8>>, X3dhHeader), CryptoError> {
    // Convert both long-term keys to X25519
    let ours_x25519 = ed25519_signing_to_x25519(our_key);
    let theirs_x25519 = ed25519_verify_to_x25519(their_key)?;
    let spk_b = X25519Public::from(*signed_prekey);
    let ek_a_public = X25519Public::from(&ek_a);

    // Compute DH values
    let dh1 = contributory(ours_x25519.diffie_hellman(&spk_b))?;
    let dh2 = contributory(ek_a.diffie_hellman(&theirs_x25519))?;
    let dh3 = contributory(ek_a.diffie_hellman(&spk_b))?;

    // Build IKM: 0xFF * 32 || DH1 || DH2 || DH3 [|| DH4]
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + 32 * 5));
    ikm.extend_from_slice(&[0xFF; 32]); // domain separator
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    ikm.extend_from_slice(dh3.as_bytes());

    let mut opk_id_used = None;

    if let Some(opk) = one_time_prekey {
        let opk_pub = X25519Public::from(opk.key);
        let dh4 = contributory(ek_a.diffie_hellman(&opk_pub))?;
        ikm.extend_from_slice(dh4.as_bytes());
        opk_id_used = Some(opk.id);
    }

    let header = X3dhHeader {
        identity_key: our_key.verifying_key().to_bytes(),
        ephemeral_key: *ek_a_public.as_bytes(),
        signed_prekey_id,
        one_time_prekey_id: opk_id_used,
    };

    Ok((ikm, header))
}

/// The responder's X3DH computation (PNP-002 §5.1, Bob's side), symmetric to
/// [`initiate_core`]. `our_key` is the identity key, or under PNP-014 the device key; the
/// header's `identity_key` is the initiator's key of the same kind.
///
/// - DH1 = X25519(SPK_b, their_key_x25519)
/// - DH2 = X25519(our_key_x25519, EK_a)
/// - DH3 = X25519(SPK_b, EK_a)
/// - DH4 = X25519(OPK_b, EK_a) — if OPK was used
fn respond_core(
    our_key: &ed25519_dalek::SigningKey,
    header: &X3dhHeader,
    spk_secret: &StaticSecret,
    opk_secret: Option<&StaticSecret>,
) -> Result<SharedSecret, CryptoError> {
    let ikm = responder_dh_ikm(our_key, header, spk_secret, opk_secret)?;

    // Derive shared secret via HKDF
    let sk = hkdf_sha256_fixed::<32>(&[0u8; 32], &ikm, b"ParolNet_X3DH_v1")?;

    Ok(SharedSecret(sk))
}

/// The DH part of the responder's computation (see [`initiator_dh_ikm`]).
pub(crate) fn responder_dh_ikm(
    our_key: &ed25519_dalek::SigningKey,
    header: &X3dhHeader,
    spk_secret: &StaticSecret,
    opk_secret: Option<&StaticSecret>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    // Convert the initiator's key (Ed25519) to X25519 public
    let their_ed = ed25519_dalek::VerifyingKey::from_bytes(&header.identity_key).map_err(|_| {
        CryptoError::InvalidPreKeyBundle {
            reason: "invalid identity key in X3DH header".into(),
        }
    })?;
    let theirs_x25519 = ed25519_verify_to_x25519(&their_ed)?;

    // The initiator's ephemeral key is already X25519
    let ek_a = X25519Public::from(header.ephemeral_key);

    // Convert our own key to X25519 secret
    let ours_x25519 = ed25519_signing_to_x25519(our_key);

    // Compute DH values (symmetric to the initiator's computation)
    let dh1 = contributory(spk_secret.diffie_hellman(&theirs_x25519))?;
    let dh2 = contributory(ours_x25519.diffie_hellman(&ek_a))?;
    let dh3 = contributory(spk_secret.diffie_hellman(&ek_a))?;

    // Build IKM: 0xFF * 32 || DH1 || DH2 || DH3 [|| DH4]
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + 32 * 5));
    ikm.extend_from_slice(&[0xFF; 32]); // domain separator
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    ikm.extend_from_slice(dh3.as_bytes());

    if let Some(opk) = opk_secret {
        let dh4 = contributory(opk.diffie_hellman(&ek_a))?;
        ikm.extend_from_slice(dh4.as_bytes());
    }

    Ok(ikm)
}

impl KeyAgreement for X3dhKeyAgreement {
    /// Initiate a handshake with a recipient using their pre-key bundle.
    ///
    /// Verifies the SPK signature under the recipient's identity key (PNP-002-MUST-003), then
    /// computes per PNP-002 Section 5.1 with the identity keys in DH1 and DH2.
    fn initiate(
        &self,
        recipient_bundle: &PreKeyBundle,
    ) -> Result<(SharedSecret, X3dhHeader), CryptoError> {
        // Verify the signed pre-key signature (PNP-002-MUST-003). A classical bundle's
        // `spk_sig` is over `spk || spk_id`; a bundle whose post-quantum fields were stripped
        // carries a signature over `prekeys_v2_input` instead and fails here (PNP-002 §11.2).
        let bob_ik = ed25519_dalek::VerifyingKey::from_bytes(&recipient_bundle.identity_key)
            .map_err(|_| CryptoError::InvalidPreKeyBundle {
                reason: "invalid identity key".into(),
            })?;

        if recipient_bundle.signed_prekey_sig.len() != 64 {
            return Err(CryptoError::InvalidPreKeyBundle {
                reason: "signature must be 64 bytes".into(),
            });
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&recipient_bundle.signed_prekey_sig);
        crate::pqxdh::verify_prekey_signatures(
            &bob_ik,
            &recipient_bundle.signed_prekey,
            recipient_bundle.signed_prekey_id,
            &sig_bytes,
            None,
        )?;

        initiate_core(
            &self.identity.signing_key,
            &bob_ik,
            &recipient_bundle.signed_prekey,
            recipient_bundle.signed_prekey_id,
            pick_one_time_prekey(&recipient_bundle.one_time_prekeys),
        )
    }

    /// Respond to an incoming X3DH handshake.
    ///
    /// Bob performs the symmetric DH computation using his private keys
    /// (PNP-002 Section 5.1, Bob's side).
    fn respond(
        &self,
        header: &X3dhHeader,
        spk_secret: &StaticSecret,
        opk_secret: Option<&StaticSecret>,
    ) -> Result<SharedSecret, CryptoError> {
        respond_core(&self.identity.signing_key, header, spk_secret, opk_secret)
    }
}

/// X3DH between two devices (PNP-014 §9.2): the device key stands in for the identity key,
/// and what authenticates the session is the chain *account key → certificate → device key →
/// pre-keys* instead of the bare identity key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceX3dhKeyAgreement {
    /// This device's key pair.
    pub device: DeviceKeyPair,
}

impl DeviceX3dhKeyAgreement {
    /// Open a session with the device whose bundle this is.
    ///
    /// `account_key` is the account key this device holds for the bundle's account (from
    /// pairing, or its own account's key for a sibling). The bundle's certificate is verified
    /// against it and its `spk_sig` under the bundle's device key before anything is computed
    /// (PNP-014-MUST-009, MUST-067); then DH1 = X25519(DK_A, SPK_B), DH2 = X25519(EK_A, DK_B),
    /// DH3 and DH4 as PNP-002 §5.1, with the same HKDF. The header carries this device's key
    /// in `identity_key` (`ik_a` of the HandshakeInit).
    ///
    /// Whether the bundle's device id is on the account's newest device list (MUST-067) is
    /// the caller's check: this layer holds no lists.
    pub fn initiate(
        &self,
        bundle: &DevicePreKeyBundle,
        account_key: &[u8; 32],
    ) -> Result<(SharedSecret, X3dhHeader), CryptoError> {
        bundle.verify(account_key)?;
        let their_dk =
            ed25519_dalek::VerifyingKey::from_bytes(&bundle.device_key).map_err(|_| {
                CryptoError::InvalidPreKeyBundle {
                    reason: "invalid device key".into(),
                }
            })?;
        initiate_core(
            &self.device.signing_key,
            &their_dk,
            &bundle.signed_prekey,
            bundle.signed_prekey_id,
            pick_one_time_prekey(&bundle.one_time_prekeys),
        )
    }

    /// Accept a session opened with this device's bundle. `header.identity_key` is the
    /// initiator's device key; whether that device is certified and listed is the caller's
    /// check (PNP-014 §5.5, §9.2).
    pub fn respond(
        &self,
        header: &X3dhHeader,
        spk_secret: &StaticSecret,
        opk_secret: Option<&StaticSecret>,
    ) -> Result<SharedSecret, CryptoError> {
        respond_core(&self.device.signing_key, header, spk_secret, opk_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::SignedPreKey;
    use crate::{DeviceCertificate, IdentityKeyPair, OneTimePreKey, PreKeyBundle};

    /// Helper to build Bob's pre-key bundle for testing.
    fn make_bob_bundle(
        bob: &IdentityKeyPair,
    ) -> (
        PreKeyBundle,
        SignedPreKey,
        crate::identity::OneTimePreKeyPair,
    ) {
        let spk = SignedPreKey::generate(1, bob).unwrap();
        let opk = crate::identity::OneTimePreKeyPair::generate(100);

        let bundle = PreKeyBundle {
            identity_key: bob.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature.to_vec(),
            one_time_prekeys: vec![OneTimePreKey {
                id: opk.id,
                key: *opk.public_key.as_bytes(),
            }],
        };
        (bundle, spk, opk)
    }

    #[test]
    fn test_x3dh_initiate_produces_shared_secret() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let (bundle, _spk, _opk) = make_bob_bundle(&bob);

        let agreement = X3dhKeyAgreement { identity: alice };
        let (secret, header) = agreement.initiate(&bundle).unwrap();

        assert_eq!(secret.0.len(), 32);
        assert_ne!(secret.0, [0u8; 32]); // should not be all zeros
        assert_eq!(header.signed_prekey_id, 1);
        assert_eq!(header.one_time_prekey_id, Some(100));
    }

    #[test]
    fn test_x3dh_without_opk() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &bob).unwrap();

        let bundle = PreKeyBundle {
            identity_key: bob.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature.to_vec(),
            one_time_prekeys: vec![], // no OPKs
        };

        let agreement = X3dhKeyAgreement { identity: alice };
        let (secret, header) = agreement.initiate(&bundle).unwrap();

        assert_eq!(secret.0.len(), 32);
        assert_eq!(header.one_time_prekey_id, None);
    }

    #[test]
    fn test_x3dh_initiate_respond_shared_secret_match() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let (bundle, spk, opk) = make_bob_bundle(&bob);

        let alice_agreement = X3dhKeyAgreement { identity: alice };
        let (alice_secret, header) = alice_agreement.initiate(&bundle).unwrap();

        let bob_agreement = X3dhKeyAgreement { identity: bob };
        let bob_secret = bob_agreement
            .respond(&header, &spk.private_key, Some(&opk.private_key))
            .unwrap();

        assert_eq!(
            alice_secret.0, bob_secret.0,
            "Alice and Bob must derive identical shared secret"
        );
    }

    #[test]
    fn test_x3dh_initiate_respond_no_opk() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &bob).unwrap();

        let bundle = PreKeyBundle {
            identity_key: bob.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature.to_vec(),
            one_time_prekeys: vec![],
        };

        let alice_agreement = X3dhKeyAgreement { identity: alice };
        let (alice_secret, header) = alice_agreement.initiate(&bundle).unwrap();

        let bob_agreement = X3dhKeyAgreement { identity: bob };
        let bob_secret = bob_agreement
            .respond(&header, &spk.private_key, None)
            .unwrap();

        assert_eq!(
            alice_secret.0, bob_secret.0,
            "Alice and Bob must derive identical shared secret without OPK"
        );
    }

    #[test]
    fn test_x3dh_rejects_invalid_spk_signature() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let (mut bundle, _spk, _opk) = make_bob_bundle(&bob);

        // Corrupt the signature
        bundle.signed_prekey_sig[0] ^= 0xFF;

        let agreement = X3dhKeyAgreement { identity: alice };
        assert!(agreement.initiate(&bundle).is_err());
    }

    // ── PNP-014 §9.2: the device key in the place of the identity key ─────────────

    fn device_bundle(
        account: &IdentityKeyPair,
        device: &DeviceKeyPair,
        with_opk: bool,
    ) -> (
        DevicePreKeyBundle,
        SignedPreKey,
        Option<crate::identity::OneTimePreKeyPair>,
    ) {
        let spk = SignedPreKey::generate_for_device(3, device).unwrap();
        let opk = with_opk.then(|| crate::identity::OneTimePreKeyPair::generate(200));
        let bundle = DevicePreKeyBundle {
            device_key: device.public_key_bytes(),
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
            cert: DeviceCertificate::sign(account, &device.public_key_bytes(), 1_796_342_400),
        };
        (bundle, spk, opk)
    }

    #[test]
    fn devices_of_two_accounts_agree_through_the_certificate_chain() {
        let account_p = IdentityKeyPair::generate();
        let account_q = IdentityKeyPair::generate();
        let a = DeviceKeyPair::generate();
        let b = DeviceKeyPair::generate();
        let (bundle_b, spk_b, opk_b) = device_bundle(&account_q, &b, true);

        let alice = DeviceX3dhKeyAgreement { device: a };
        let (sk_a, header) = alice
            .initiate(&bundle_b, &account_q.public_key_bytes())
            .unwrap();
        assert_eq!(header.identity_key, alice.device.public_key_bytes());
        assert_eq!(header.one_time_prekey_id, Some(200));

        let bob = DeviceX3dhKeyAgreement { device: b };
        let sk_b = bob
            .respond(
                &header,
                &spk_b.private_key,
                Some(&opk_b.as_ref().unwrap().private_key),
            )
            .unwrap();
        assert_eq!(sk_a.0, sk_b.0);
        let _ = account_p;
    }

    #[test]
    fn devices_agree_without_an_opk() {
        let account = IdentityKeyPair::generate();
        let a = DeviceKeyPair::generate();
        let b = DeviceKeyPair::generate();
        let (bundle_b, spk_b, _) = device_bundle(&account, &b, false);
        let alice = DeviceX3dhKeyAgreement { device: a };
        let (sk_a, header) = alice
            .initiate(&bundle_b, &account.public_key_bytes())
            .unwrap();
        let bob = DeviceX3dhKeyAgreement { device: b };
        let sk_b = bob.respond(&header, &spk_b.private_key, None).unwrap();
        assert_eq!(sk_a.0, sk_b.0);
        assert_eq!(header.one_time_prekey_id, None);
    }

    #[test]
    fn the_certificate_is_checked_before_anything_is_computed() {
        let account = IdentityKeyPair::generate();
        let impostor = IdentityKeyPair::generate();
        let a = DeviceKeyPair::generate();
        let b = DeviceKeyPair::generate();
        let (mut bundle_b, _, _) = device_bundle(&account, &b, true);
        let alice = DeviceX3dhKeyAgreement { device: a };

        // The verifier holds another account's key: the certificate is not from it.
        assert!(
            alice
                .initiate(&bundle_b, &impostor.public_key_bytes())
                .is_err()
        );
        // A certificate signed by an impostor for the same device key.
        bundle_b.cert = DeviceCertificate::sign(&impostor, &b.public_key_bytes(), 1);
        assert!(
            alice
                .initiate(&bundle_b, &account.public_key_bytes())
                .is_err()
        );
        // A good certificate, a bad SPK signature.
        let (mut bundle_b, _, _) = device_bundle(&account, &b, true);
        bundle_b.signed_prekey_sig[5] ^= 0x01;
        assert!(
            alice
                .initiate(&bundle_b, &account.public_key_bytes())
                .is_err()
        );
    }

    #[test]
    fn the_single_device_path_and_the_device_path_use_the_same_computation() {
        // An identity key used as a device key gives the same secret both ways, so the
        // legacy path (PNP-014 §9.7) is the device path with the account key as the device.
        let bob_id = IdentityKeyPair::generate();
        let alice_id = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &bob_id).unwrap();
        let legacy_bundle = PreKeyBundle {
            identity_key: bob_id.public_key_bytes(),
            signed_prekey: *spk.public_key.as_bytes(),
            signed_prekey_id: spk.id,
            signed_prekey_sig: spk.signature.to_vec(),
            one_time_prekeys: vec![],
        };
        let legacy = X3dhKeyAgreement {
            identity: IdentityKeyPair::from_secret_bytes(&alice_id.secret_bytes()),
        };
        let (sk_legacy, header) = legacy.initiate(&legacy_bundle).unwrap();

        // Bob responds with his identity key as a device key.
        let bob_dev = DeviceX3dhKeyAgreement {
            device: DeviceKeyPair::from_secret_bytes(&bob_id.secret_bytes()),
        };
        let sk_dev = bob_dev.respond(&header, &spk.private_key, None).unwrap();
        assert_eq!(sk_legacy.0, sk_dev.0);
    }

    /// Security review I-4: an X25519 output of all zeros (the peer's point is of low order)
    /// is refused, on both sides. The SPK here is the identity point, signed by Bob as a
    /// bundle of his own would be.
    #[test]
    fn a_low_order_prekey_is_refused_before_any_key_is_derived() {
        use ed25519_dalek::Signer as _;
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let zero = [0u8; 32];
        let sig = bob
            .signing_key
            .sign(&crate::pqxdh::prekeys_v1_input(&zero, 1))
            .to_bytes()
            .to_vec();
        let bundle = PreKeyBundle {
            identity_key: bob.public_key_bytes(),
            signed_prekey: zero,
            signed_prekey_id: 1,
            signed_prekey_sig: sig,
            one_time_prekeys: vec![],
        };
        let agreement = X3dhKeyAgreement { identity: alice };
        assert!(matches!(
            agreement.initiate(&bundle),
            Err(CryptoError::KeyAgreementFailed { .. })
        ));
        // The responder's side: an ephemeral key of low order.
        let (good_bundle, spk, _opk) = make_bob_bundle(&bob);
        let alice2 = X3dhKeyAgreement {
            identity: IdentityKeyPair::generate(),
        };
        let (_, mut header) = alice2.initiate(&good_bundle).unwrap();
        header.ephemeral_key = zero;
        let bob_agreement = X3dhKeyAgreement { identity: bob };
        assert!(matches!(
            bob_agreement.respond(&header, &spk.private_key, None),
            Err(CryptoError::KeyAgreementFailed { .. })
        ));
    }

    /// Security review I-5: with several one-time pre-keys on offer, the initiator does not
    /// always take the first (64 draws among 4 keys all landing on one key has probability
    /// 4^-63).
    #[test]
    fn the_one_time_prekey_is_chosen_at_random() {
        let opks: Vec<OneTimePreKey> = (0..4u32)
            .map(|id| OneTimePreKey {
                id,
                key: [id as u8 + 1; 32],
            })
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            seen.insert(pick_one_time_prekey(&opks).unwrap().id);
        }
        assert!(seen.len() > 1, "always the same key: {seen:?}");
        assert!(pick_one_time_prekey(&[]).is_none());
    }
}
