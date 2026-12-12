//! `BootstrapBundle` — the signed descriptor delivery format shared by every
//! §8 channel (RCP-008 §8.3 `bootstrap-bundle`).
//!
//! ## Verification order (normative)
//!
//! RCP-008-MUST-071, MUST-043, MUST-072 and MUST-115 together pin an exact
//! ordering of validation steps:
//!
//! 1. **Version gate** (MUST-071): reject if `version != 0x01` **before**
//!    any signature work happens.
//! 2. **Signature verification** (MUST-043, MUST-046, MUST-049): the
//!    `authority_pubkey` is a compiled-in authority key, `alg` is known
//!    (MUST-113), and the signature verifies over
//!    `"RCP-008-bootstrap-bundle-v1" || det_cbor(map without "signature")`.
//! 3. **Freshness check** (MUST-072): reject if `now − issued_at > 7 × 86400`.
//!    This follows the signature check — a stale-but-signed bundle must not
//!    leak its freshness window to unauthenticated callers.
//! 4. **Descriptor validation** (MUST-115): only after the three gates above,
//!    every entry goes through RCP-008-MUST-027 with its own endorsements; an
//!    entry that fails is not used and does not reject the bundle.
//!
//! Steps 1 to 3 are [`BootstrapBundle::verify_and_validate`]; step 4 is
//! [`BootstrapBundle::accepted_descriptors`], which runs all four.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::federation::{BOOTSTRAP_BUNDLE_SIGNING_LABEL, signing_input};
use serde::{Deserialize, Serialize};

use crate::authority::EndorsedDescriptor;

/// Wire version for `BootstrapBundle` — RCP-008-MUST-071.
pub const BUNDLE_VERSION: u8 = 0x01;

/// Maximum bundle age in seconds — RCP-008-MUST-072 (7 days).
pub const BUNDLE_MAX_AGE_SECS: u64 = 7 * 86_400;

mod sig64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        v.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("signature must be 64 bytes, got {}", v.len()))
        })
    }
}

/// RCP-008 §8.3 / §8.4 / §8.5 bootstrap bundle. Decoding refuses an unknown or
/// a missing key (RCP-008-MUST-112) and an entry whose descriptor bytes are
/// not deterministic (MUST-109).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapBundle {
    /// RCP-008-MUST-071 — MUST be [`BUNDLE_VERSION`] == 0x01.
    pub version: u8,
    /// Descriptors carried by this bundle, each with its endorsements — each
    /// must pass §6.3 before use (RCP-008-MUST-115).
    pub descriptors: Vec<EndorsedDescriptor>,
    /// Seconds since UNIX epoch at issuance. Drives MUST-072 freshness.
    pub issued_at: u64,
    /// The authority key's algorithm (RCP-002 §12, RCP-008-MUST-113).
    pub alg: u8,
    /// The compiled-in authority key that signed the bundle.
    #[serde(with = "serde_bytes")]
    pub authority_pubkey: [u8; 32],
    /// Signature by that authority over [`Self::signable_bytes`] (MUST-043).
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// Errors from `BootstrapBundle` verification. Ordering of returning these
/// variants is normative — callers relying on the error kind for policy
/// (e.g. rate limiting a channel after repeated bad signatures) need the
/// spec-mandated priority preserved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    #[error("MUST-071: BootstrapBundle version {0:#x} != 0x01")]
    WrongVersion(u8),
    #[error("MUST-043/046/049: signature verification failed")]
    SignatureInvalid,
    #[error("MUST-043: the bundle's authority is not a compiled-in authority key")]
    UntrustedAuthority,
    #[error("MUST-113: unknown algorithm identifier {0:#04x} in the bundle")]
    UnknownAlgorithm(u8),
    #[error("MUST-072: bundle stale — {age} s > {max} s")]
    Stale { age: u64, max: u64 },
    #[error("CBOR decode failed: {0}")]
    CborDecode(String),
    #[error("CBOR encode failed: {0}")]
    CborEncode(String),
    #[error("no trusted authority accepted the bundle signature")]
    NoTrustedAuthority,
}

impl BootstrapBundle {
    /// Build a new bundle and sign it with an authority's Ed25519 key. Used by
    /// tooling and tests; production seed-list generation lives in
    /// `rtci-chat-authority-cli`.
    pub fn signed(
        descriptors: Vec<EndorsedDescriptor>,
        issued_at: u64,
        signing_key: &SigningKey,
    ) -> Self {
        let mut b = Self {
            version: BUNDLE_VERSION,
            descriptors,
            issued_at,
            alg: ED25519,
            authority_pubkey: signing_key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        b.signature = signing_key.sign(&b.signable_bytes()).to_bytes();
        b
    }

    /// Bytes signed by the authority (RCP-008 §8.3): the label
    /// `RCP-008-bootstrap-bundle-v1`, then the deterministic CBOR of this map
    /// without `signature` — `version`, `issued_at`, `alg`, `authority_pubkey`
    /// and every entry, each descriptor's bytes and endorsements, are under it.
    pub fn signable_bytes(&self) -> Vec<u8> {
        signing_input(BOOTSTRAP_BUNDLE_SIGNING_LABEL, self)
            .expect("a bootstrap bundle always encodes as CBOR")
    }

    /// Perform the §8 verification chain in spec order:
    /// version → authority and signature → freshness → the entries, as yet
    /// unchecked ([`Self::accepted_descriptors`] checks them, MUST-115).
    ///
    /// `authority_pubkeys` is the list of compiled-in authority keys
    /// (typically [`crate::trust_roots::AUTHORITY_PUBKEYS`]).
    pub fn verify_and_validate(
        &self,
        authority_pubkeys: &[[u8; 32]],
        now_secs: u64,
    ) -> Result<&[EndorsedDescriptor], BundleError> {
        // MUST-071 — version gate BEFORE any signature math.
        if self.version != BUNDLE_VERSION {
            return Err(BundleError::WrongVersion(self.version));
        }
        // MUST-043 / MUST-046 / MUST-049 — a compiled-in authority, a known
        // algorithm (MUST-113), then the signature.
        if authority_pubkeys.is_empty() {
            return Err(BundleError::NoTrustedAuthority);
        }
        if !authority_pubkeys.contains(&self.authority_pubkey) {
            return Err(BundleError::UntrustedAuthority);
        }
        if check_sig_alg(self.alg, "bootstrap bundle alg").is_err() {
            return Err(BundleError::UnknownAlgorithm(self.alg));
        }
        let vk = VerifyingKey::from_bytes(&self.authority_pubkey)
            .map_err(|_| BundleError::UntrustedAuthority)?;
        if vk
            .verify(
                &self.signable_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .is_err()
        {
            return Err(BundleError::SignatureInvalid);
        }
        // MUST-072 — freshness.
        let age = now_secs.saturating_sub(self.issued_at);
        if age > BUNDLE_MAX_AGE_SECS {
            return Err(BundleError::Stale {
                age,
                max: BUNDLE_MAX_AGE_SECS,
            });
        }
        Ok(&self.descriptors)
    }

    /// The whole chain, MUST-115 included: [`Self::verify_and_validate`], then
    /// every entry through RCP-008-MUST-027 with its own endorsements against
    /// `authority_pubkeys` and `threshold` as of `now_secs`. The entries that
    /// pass are returned with the endorsements that verified; an entry that
    /// fails is left out (MUST-038, MUST-049) and does not fail the bundle.
    pub fn accepted_descriptors(
        &self,
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now_secs: u64,
    ) -> Result<Vec<EndorsedDescriptor>, BundleError> {
        let entries = self.verify_and_validate(authority_pubkeys, now_secs)?;
        Ok(entries
            .iter()
            .filter(|e| {
                e.verify_threshold_at(authority_pubkeys, threshold, now_secs)
                    .unwrap_or(false)
            })
            .map(|e| EndorsedDescriptor {
                descriptor: e.descriptor.clone(),
                endorsements: e.valid_endorsements(authority_pubkeys),
            })
            .collect())
    }

    /// Deterministic CBOR encode (RCP-008-MUST-042, MUST-048).
    pub fn to_cbor(&self) -> Result<Vec<u8>, BundleError> {
        rtci_chat_protocol::det_cbor::to_deterministic_cbor(self)
            .map_err(|e| BundleError::CborEncode(format!("{e}")))
    }

    /// CBOR decode — caller still needs to run [`Self::verify_and_validate`]
    /// or [`Self::accepted_descriptors`].
    pub fn from_cbor(data: &[u8]) -> Result<Self, BundleError> {
        ciborium::from_reader(data).map_err(|e| BundleError::CborDecode(format!("{e}")))
    }

    /// All distinct `PeerId` values carried by this bundle.
    pub fn peer_ids(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.descriptors.iter().map(|d| d.descriptor.peer_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::AuthorityEndorsement;
    use crate::directory::{RelayDescriptor, RelayDirectory};

    fn sk(seed: u8) -> SigningKey {
        let mut s = [0u8; 32];
        s[0] = seed;
        SigningKey::from_bytes(&s)
    }

    /// A descriptor signed by the relay key with seed `seed`, as of `ts`.
    fn test_descriptor(seed: u8, ts: u64) -> RelayDescriptor {
        let relay = sk(seed);
        let identity_key = relay.verifying_key().to_bytes();
        RelayDirectory::create_descriptor(
            PeerId::from_public_key(&identity_key),
            identity_key,
            [seed; 32],
            format!("{seed}.{seed}.0.1:9001").parse().unwrap(),
            1,
            0,
            ts,
            &relay,
        )
    }

    /// `test_descriptor` endorsed by the authorities with seeds `authorities`.
    fn endorsed(seed: u8, ts: u64, authorities: &[u8]) -> EndorsedDescriptor {
        let descriptor = test_descriptor(seed, ts);
        EndorsedDescriptor {
            endorsements: authorities
                .iter()
                .map(|a| AuthorityEndorsement::sign(&descriptor, &sk(*a)))
                .collect(),
            descriptor,
        }
    }

    #[test]
    fn new_bundle_has_version_one() {
        let b = BootstrapBundle::signed(vec![], 1_000, &sk(1));
        assert_eq!(b.version, BUNDLE_VERSION);
        assert_eq!(b.version, 0x01);
        assert_eq!(b.alg, ED25519);
        assert_eq!(b.authority_pubkey, sk(1).verifying_key().to_bytes());
    }

    #[test]
    fn signed_bundle_verifies() {
        let signer = sk(1);
        let pk = signer.verifying_key().to_bytes();
        let b = BootstrapBundle::signed(vec![endorsed(7, 500, &[1])], 1_000, &signer);
        let descriptors = b.verify_and_validate(&[pk], 1_100).unwrap();
        assert_eq!(descriptors.len(), 1);
    }

    /// RCP-008 §8.3: label, then the deterministic CBOR of the map without
    /// `signature`, built here by hand for an empty bundle.
    #[test]
    fn signing_input_is_label_then_map_without_signature() {
        let signer = sk(1);
        let pk = signer.verifying_key().to_bytes();
        let b = BootstrapBundle::signed(vec![], 1_000, &signer);
        let mut expect = BOOTSTRAP_BUNDLE_SIGNING_LABEL.to_vec();
        assert_eq!(BOOTSTRAP_BUNDLE_SIGNING_LABEL.len(), 27);
        expect.push(0xA5);
        expect.extend_from_slice(&[0x63, b'a', b'l', b'g', 0x01]);
        expect.extend_from_slice(&[0x67]);
        expect.extend_from_slice(b"version");
        expect.push(0x01);
        expect.extend_from_slice(&[0x69]);
        expect.extend_from_slice(b"issued_at");
        expect.extend_from_slice(&[0x19, 0x03, 0xE8]);
        expect.extend_from_slice(&[0x6B]);
        expect.extend_from_slice(b"descriptors");
        expect.push(0x80);
        expect.extend_from_slice(&[0x70]);
        expect.extend_from_slice(b"authority_pubkey");
        expect.extend_from_slice(&[0x58, 32]);
        expect.extend_from_slice(&pk);
        assert_eq!(b.signable_bytes(), expect);
        assert!(
            signer
                .verifying_key()
                .verify(&expect, &Signature::from_bytes(&b.signature))
                .is_ok()
        );
    }

    #[test]
    fn wrong_version_rejected_before_signature_check() {
        // Even if the signature would verify, a wrong version byte MUST
        // error out. We deliberately DO NOT re-sign after bumping the byte.
        let signer = sk(1);
        let pk = signer.verifying_key().to_bytes();
        let mut b = BootstrapBundle::signed(vec![], 1_000, &signer);
        b.version = 0x02;
        let err = b.verify_and_validate(&[pk], 1_100).unwrap_err();
        assert_eq!(err, BundleError::WrongVersion(0x02));
    }

    #[test]
    fn version_zero_rejected() {
        let mut b = BootstrapBundle::signed(vec![], 1_000, &sk(1));
        b.version = 0x00;
        assert!(matches!(
            b.verify_and_validate(&[sk(1).verifying_key().to_bytes()], 1_100),
            Err(BundleError::WrongVersion(0x00))
        ));
    }

    #[test]
    fn stale_bundle_rejected() {
        let signer = sk(2);
        let pk = signer.verifying_key().to_bytes();
        let b = BootstrapBundle::signed(vec![], 1_000, &signer);
        let now = 1_000 + BUNDLE_MAX_AGE_SECS + 1;
        let err = b.verify_and_validate(&[pk], now).unwrap_err();
        assert!(matches!(err, BundleError::Stale { .. }));
    }

    #[test]
    fn exactly_at_max_age_accepted() {
        let signer = sk(3);
        let pk = signer.verifying_key().to_bytes();
        let b = BootstrapBundle::signed(vec![], 1_000, &signer);
        let now = 1_000 + BUNDLE_MAX_AGE_SECS;
        assert!(b.verify_and_validate(&[pk], now).is_ok());
    }

    #[test]
    fn untrusted_authority_rejected() {
        let signer = sk(1);
        let wrong_pk = sk(2).verifying_key().to_bytes();
        let b = BootstrapBundle::signed(vec![], 1_000, &signer);
        let err = b.verify_and_validate(&[wrong_pk], 1_100).unwrap_err();
        assert_eq!(err, BundleError::UntrustedAuthority);
    }

    /// RCP-008-MUST-113: an unknown `alg` is refused after the authority check
    /// and before the signature; the field is signed, so it cannot be changed.
    #[test]
    fn unknown_alg_rejected_before_signature_check() {
        let signer = sk(1);
        let pk = signer.verifying_key().to_bytes();
        let mut b = BootstrapBundle::signed(vec![], 1_000, &signer);
        b.alg = 0x02;
        assert_eq!(
            b.verify_and_validate(&[pk], 1_100).unwrap_err(),
            BundleError::UnknownAlgorithm(0x02)
        );
        // Re-signed with the unknown value in the map: still refused.
        b.signature = signer.sign(&b.signable_bytes()).to_bytes();
        assert_eq!(
            b.verify_and_validate(&[pk], 1_100).unwrap_err(),
            BundleError::UnknownAlgorithm(0x02)
        );
    }

    #[test]
    fn tampering_with_descriptor_invalidates_signature() {
        let signer = sk(4);
        let pk = signer.verifying_key().to_bytes();
        let mut b = BootstrapBundle::signed(vec![endorsed(1, 100, &[4])], 1_000, &signer);
        b.descriptors[0].descriptor.bandwidth_estimate = 9_999;
        let err = b.verify_and_validate(&[pk], 1_100).unwrap_err();
        assert_eq!(err, BundleError::SignatureInvalid);
        // So does changing an entry's endorsements, or the authority key.
        let mut b = BootstrapBundle::signed(vec![endorsed(1, 100, &[4])], 1_000, &signer);
        b.descriptors[0].endorsements.clear();
        assert_eq!(
            b.verify_and_validate(&[pk], 1_100).unwrap_err(),
            BundleError::SignatureInvalid
        );
        let mut b = BootstrapBundle::signed(vec![], 1_000, &signer);
        b.authority_pubkey = sk(5).verifying_key().to_bytes();
        assert_eq!(
            b.verify_and_validate(&[pk, b.authority_pubkey], 1_100)
                .unwrap_err(),
            BundleError::SignatureInvalid
        );
    }

    #[test]
    fn cbor_roundtrip_preserves_signature() {
        let signer = sk(5);
        let pk = signer.verifying_key().to_bytes();
        let b = BootstrapBundle::signed(
            vec![endorsed(1, 100, &[5]), endorsed(2, 200, &[5])],
            1_000,
            &signer,
        );
        let bytes = b.to_cbor().unwrap();
        let back = BootstrapBundle::from_cbor(&bytes).unwrap();
        assert!(back.verify_and_validate(&[pk], 1_100).is_ok());
        assert_eq!(back.to_cbor().unwrap(), bytes);
    }

    /// RCP-008-MUST-115: entries are checked one by one with their own
    /// endorsements; one without a valid endorsement is left out and the
    /// bundle stands.
    #[test]
    fn entries_without_valid_endorsements_are_left_out() {
        let authority = sk(1);
        let pk = authority.verifying_key().to_bytes();
        let good = endorsed(7, 500, &[1]);
        let unendorsed = endorsed(8, 500, &[]);
        let other_authority = endorsed(9, 500, &[2]);
        let mut wrong_descriptor = endorsed(10, 500, &[1]);
        wrong_descriptor.descriptor.timestamp = 400; // the endorsement is for ts 500
        let b = BootstrapBundle::signed(
            vec![good.clone(), unendorsed, other_authority, wrong_descriptor],
            1_000,
            &authority,
        );
        let accepted = b.accepted_descriptors(&[pk], 1, 1_100).unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].descriptor.peer_id, good.descriptor.peer_id);
        assert_eq!(accepted[0].endorsements, good.endorsements);
        // The bundle's own signature does not stand in for the endorsements.
        assert!(b.accepted_descriptors(&[pk], 2, 1_100).unwrap().is_empty());
        // And a bundle whose signature fails yields nothing at all.
        let mut tampered = b.clone();
        tampered.issued_at += 1;
        assert_eq!(
            tampered.accepted_descriptors(&[pk], 1, 1_100).unwrap_err(),
            BundleError::SignatureInvalid
        );
    }

    #[test]
    fn verify_order_version_before_signature() {
        // Empty authority list → signature check cannot succeed. But if
        // version is wrong, we should see WrongVersion, not
        // NoTrustedAuthority. This pins the ordering.
        let mut b = BootstrapBundle::signed(vec![], 1_000, &sk(1));
        b.version = 0xFF;
        let err = b.verify_and_validate(&[], 1_100).unwrap_err();
        assert_eq!(err, BundleError::WrongVersion(0xFF));
        let b = BootstrapBundle::signed(vec![], 1_000, &sk(1));
        assert_eq!(
            b.verify_and_validate(&[], 1_100).unwrap_err(),
            BundleError::NoTrustedAuthority
        );
    }

    #[test]
    fn verify_order_signature_before_freshness() {
        // Stale AND wrong-sig bundle → sig error reported, not freshness.
        let signer = sk(1);
        let pk = signer.verifying_key().to_bytes();
        let mut b = BootstrapBundle::signed(vec![], 1_000, &signer);
        b.issued_at = 999;
        let far_future = 1_000 + BUNDLE_MAX_AGE_SECS + 100_000;
        let err = b.verify_and_validate(&[pk], far_future).unwrap_err();
        assert_eq!(err, BundleError::SignatureInvalid);
    }
}
