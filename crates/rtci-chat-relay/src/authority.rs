//! Authority trust model for federated relay networks (RCP-004, RCP-008 §3, §6.6).
//!
//! Provides threshold-based relay endorsement where authority Ed25519 keypairs
//! control which relays are trusted. Only public keys are hardcoded in the app;
//! anyone with authority private keys can endorse relays, but state actors
//! cannot inject malicious relays without the authority signatures.
//!
//! Every signed map here carries `alg`, the RCP-002 §12 identifier of its key's
//! algorithm, under its signature (RCP-008-MUST-113); a value this version does
//! not know is refused before anything is verified.

use crate::RelayError;
use crate::directory::RelayDescriptor;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use rtci_chat_protocol::federation::{
    Endorsement, ResponseDescriptor, SIGNED_DIRECTORY_SIGNING_LABEL, signing_input,
};
use serde::{Deserialize, Serialize};

/// Serde helper for `[u8; 64]` arrays (signatures).
mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = serde_bytes::ByteBuf::deserialize(deserializer)?.into_vec();
        v.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected 64 bytes, got {}", v.len()))
        })
    }
}

/// A single authority's endorsement of one relay descriptor (RCP-008 §3
/// `endorsement`).
///
/// The signature is over [`rtci_chat_protocol::federation::endorsement_signing_input`]:
/// the endorsement's own `alg` and key beside the whole descriptor's
/// deterministic CBOR (RCP-008-MUST-002), its keys, its address, its timestamp
/// and the relay's own signature. It therefore stands for exactly that
/// descriptor and for as long as that descriptor is valid (seven days,
/// RCP-008-MUST-027 item 3); a relay that publishes a new descriptor needs new
/// endorsements for it. Nothing else is carried: a field outside the signed
/// bytes could be rewritten by whoever passes the endorsement on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityEndorsement {
    /// The authority key's algorithm (RCP-002 §12, RCP-008-MUST-113).
    pub alg: u8,
    /// Authority's public key (`bstr32`, RCP-008 §3).
    #[serde(with = "serde_bytes")]
    pub authority_pubkey: [u8; 32],
    /// Signature over the endorsement signing input.
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

/// A relay descriptor with authority endorsements (RCP-008 §3
/// `endorsed-descriptor`).
///
/// On the wire it is the map `{ "descriptor": bstr, "endorsements": [...] }`
/// of a `FederationSync`'s `response_descriptors` entry, a signed directory's
/// and a bootstrap bundle's entries: the descriptor's deterministic CBOR as a
/// byte string beside its endorsements. Decoding refuses an entry whose bytes
/// are not the deterministic CBOR of the descriptor they decode to
/// (RCP-008-MUST-109); it does not run RCP-008-MUST-027, which is
/// [`Self::verify_threshold_at`]'s.
#[derive(Clone, Debug)]
pub struct EndorsedDescriptor {
    /// The relay's self-signed descriptor.
    pub descriptor: RelayDescriptor,
    /// Authority endorsements (need threshold to be considered trusted).
    pub endorsements: Vec<AuthorityEndorsement>,
}

impl Serialize for EndorsedDescriptor {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_response_entry().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EndorsedDescriptor {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let entry = ResponseDescriptor::deserialize(deserializer)?;
        Self::decode_entry(&entry).map_err(serde::de::Error::custom)
    }
}

/// A complete signed directory snapshot from an authority (RCP-008 §6.6
/// `signed-directory`). Decoding refuses an unknown or a missing key
/// (RCP-008-MUST-112).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDirectory {
    /// All endorsed descriptors in this directory.
    pub descriptors: Vec<EndorsedDescriptor>,
    /// Unix timestamp of this directory snapshot.
    pub timestamp: u64,
    /// The authority key's algorithm (RCP-002 §12, RCP-008-MUST-113).
    pub alg: u8,
    /// Authority public key that signed this directory.
    #[serde(with = "serde_bytes")]
    pub authority_pubkey: [u8; 32],
    /// Signature over [`Self::signable_bytes`] (RCP-008-MUST-114).
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl From<Endorsement> for AuthorityEndorsement {
    fn from(e: Endorsement) -> Self {
        Self {
            alg: e.alg,
            authority_pubkey: e.authority_pubkey,
            signature: e.signature,
        }
    }
}

impl From<&AuthorityEndorsement> for Endorsement {
    fn from(e: &AuthorityEndorsement) -> Self {
        Self {
            alg: e.alg,
            authority_pubkey: e.authority_pubkey,
            signature: e.signature,
        }
    }
}

impl AuthorityEndorsement {
    /// Endorse `descriptor` with an authority's Ed25519 key (RCP-008-MUST-002).
    pub fn sign(descriptor: &RelayDescriptor, authority_key: &SigningKey) -> Self {
        Endorsement::sign(&descriptor.descriptor_cbor(), authority_key).into()
    }

    /// Whether this is `authority_pubkey`'s signature over `descriptor`
    /// (RCP-008-MUST-002). Any change to the descriptor, its relay signature
    /// included, makes it false; so does an `alg` this version does not know,
    /// which is refused before anything is verified (RCP-008-MUST-113).
    pub fn verify(&self, descriptor: &RelayDescriptor) -> Result<bool, RelayError> {
        if check_sig_alg(self.alg, "endorsement alg").is_err() {
            return Ok(false);
        }
        VerifyingKey::from_bytes(&self.authority_pubkey)
            .map_err(|e| RelayError::KeyExchangeFailed(format!("invalid authority pubkey: {e}")))?;
        Endorsement::from(self)
            .verify(&descriptor.descriptor_cbor())
            .map_err(|e| RelayError::KeyExchangeFailed(e.to_string()))
    }
}

/// RCP-008-MUST-027 item 3: a descriptor older than this is rejected.
pub const MAX_ENDORSED_DESCRIPTOR_AGE_SECS: u64 = 7 * 86400;

impl EndorsedDescriptor {
    /// Validate the descriptor (RCP-008-MUST-027) and check that at least
    /// `threshold` distinct authorities of the trusted set endorsed it.
    ///
    /// The descriptor has to be its relay's own statement (PeerId the hash of
    /// its identity key, signed by that key) and no older than seven days.
    /// Each endorsement is then checked over this very descriptor
    /// (RCP-008-MUST-002), so one made for another descriptor of the same
    /// relay, or of any other, does not count.
    pub fn verify_threshold(
        &self,
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
    ) -> Result<bool, RelayError> {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.verify_threshold_at(authority_pubkeys, threshold, now_secs)
    }

    /// [`Self::verify_threshold`] as of `now_secs` (Unix seconds).
    pub fn verify_threshold_at(
        &self,
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now_secs: u64,
    ) -> Result<bool, RelayError> {
        if now_secs.saturating_sub(self.descriptor.timestamp) >= MAX_ENDORSED_DESCRIPTOR_AGE_SECS {
            return Ok(false);
        }
        if !self.descriptor.verify_self_signature() {
            return Ok(false);
        }

        let mut valid_authorities: Vec<[u8; 32]> = Vec::new();

        for endorsement in &self.endorsements {
            // Must be from a trusted authority
            if !authority_pubkeys.contains(&endorsement.authority_pubkey) {
                continue;
            }
            // Must be a signature over this descriptor
            if !endorsement.verify(&self.descriptor)? {
                continue;
            }
            // Count each distinct authority only once
            if !valid_authorities.contains(&endorsement.authority_pubkey) {
                valid_authorities.push(endorsement.authority_pubkey);
            }
        }

        Ok(valid_authorities.len() >= threshold)
    }

    /// The endorsements among `self.endorsements` that are a trusted
    /// authority's signature over this descriptor, one per authority.
    pub fn valid_endorsements(&self, authority_pubkeys: &[[u8; 32]]) -> Vec<AuthorityEndorsement> {
        let mut out: Vec<AuthorityEndorsement> = Vec::new();
        for e in &self.endorsements {
            if authority_pubkeys.contains(&e.authority_pubkey)
                && e.verify(&self.descriptor).unwrap_or(false)
                && !out.iter().any(|o| o.authority_pubkey == e.authority_pubkey)
            {
                out.push(e.clone());
            }
        }
        out
    }
}

/// Why a `FederationSync.response_descriptors` entry was refused
/// (RCP-008-MUST-109). Each is a failed validation in the sense of
/// RCP-008-MUST-028 and RCP-008-MUST-029.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResponseEntryError {
    /// `descriptor` is not a relay descriptor (bad CBOR, a wrong field type,
    /// an unknown or a missing key: RCP-008-MUST-112).
    #[error("response descriptor does not decode: {0}")]
    Undecodable(String),
    /// `descriptor` decodes, but its bytes are not the deterministic CBOR of
    /// what they decode to.
    #[error("response descriptor is not in deterministic CBOR")]
    NotDeterministic,
    /// RCP-008-MUST-027 failed: the relay's signature, the endorsements
    /// carried with it, or the descriptor's age.
    #[error("response descriptor failed RCP-008-MUST-027 validation")]
    Invalid,
}

impl EndorsedDescriptor {
    /// This descriptor and its endorsements as an `endorsed-descriptor` map
    /// (RCP-008 §3; a `response_descriptors` entry, RCP-008-MUST-108).
    pub fn to_response_entry(&self) -> ResponseDescriptor {
        ResponseDescriptor {
            descriptor: self.descriptor.descriptor_cbor(),
            endorsements: self.endorsements.iter().map(Into::into).collect(),
        }
    }

    /// Decode an `endorsed-descriptor` map's descriptor and require that its
    /// bytes are the descriptor's deterministic CBOR (RCP-008-MUST-109); the
    /// RCP-008-MUST-027 checks are [`Self::verify_threshold_at`]'s.
    pub fn decode_entry(entry: &ResponseDescriptor) -> Result<Self, ResponseEntryError> {
        let descriptor: RelayDescriptor = ciborium::from_reader(entry.descriptor.as_slice())
            .map_err(|e| ResponseEntryError::Undecodable(e.to_string()))?;
        if descriptor.descriptor_cbor() != entry.descriptor {
            return Err(ResponseEntryError::NotDeterministic);
        }
        Ok(Self {
            descriptor,
            endorsements: entry.endorsements.iter().cloned().map(Into::into).collect(),
        })
    }

    /// Validate a received `response_descriptors` entry (RCP-008-MUST-109):
    /// decode its descriptor, require that the bytes are the descriptor's
    /// deterministic CBOR, then run RCP-008-MUST-027 (the relay's signature,
    /// at least `threshold` distinct trusted authorities among the entry's
    /// endorsements, the age) as of `now_secs`.
    pub fn from_response_entry(
        entry: &ResponseDescriptor,
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now_secs: u64,
    ) -> Result<Self, ResponseEntryError> {
        let endorsed = Self::decode_entry(entry)?;
        match endorsed.verify_threshold_at(authority_pubkeys, threshold, now_secs) {
            Ok(true) => Ok(endorsed),
            _ => Err(ResponseEntryError::Invalid),
        }
    }
}

/// Why a [`SignedDirectory`] was refused (RCP-008-MUST-114).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryError {
    /// `authority_pubkey` is not a compiled-in authority key.
    #[error("the signed directory's authority is not trusted")]
    UntrustedAuthority,
    /// `alg` is a value this version does not know (RCP-008-MUST-113).
    #[error("unknown algorithm identifier {0:#04x} in the signed directory")]
    UnknownAlgorithm(u8),
    /// The signature does not verify.
    #[error("the signed directory's signature does not verify")]
    SignatureInvalid,
}

impl SignedDirectory {
    /// An unsigned snapshot of `descriptors` as of `timestamp`, to be signed
    /// with [`Self::sign`].
    pub fn unsigned(descriptors: Vec<EndorsedDescriptor>, timestamp: u64) -> Self {
        Self {
            descriptors,
            timestamp,
            alg: ED25519,
            authority_pubkey: [0u8; 32],
            signature: [0u8; 64],
        }
    }

    /// The signing input (RCP-008 §6.6): `RCP-008-signed-directory-v1`, then
    /// the deterministic CBOR of this map without `signature`.
    pub fn signable_bytes(&self) -> Vec<u8> {
        signing_input(SIGNED_DIRECTORY_SIGNING_LABEL, self)
            .expect("a signed directory always encodes as CBOR")
    }

    /// Sign in place with an authority's Ed25519 key: `alg`,
    /// `authority_pubkey` and `signature` are written.
    pub fn sign(&mut self, authority_key: &SigningKey) {
        self.alg = ED25519;
        self.authority_pubkey = authority_key.verifying_key().to_bytes();
        self.signature = authority_key.sign(&self.signable_bytes()).to_bytes();
    }

    /// Verify the signing authority is in the trusted set, `alg` is known and
    /// the signature is valid (RCP-008-MUST-114). `Ok(false)` for an untrusted
    /// authority or a bad signature, as before; [`Self::check`] says which.
    pub fn verify(&self, authority_pubkeys: &[[u8; 32]]) -> Result<bool, RelayError> {
        match self.check(authority_pubkeys) {
            Ok(()) => Ok(true),
            Err(DirectoryError::UntrustedAuthority | DirectoryError::SignatureInvalid) => Ok(false),
            Err(DirectoryError::UnknownAlgorithm(_)) => Ok(false),
        }
    }

    /// RCP-008-MUST-114's checks in order: the authority is trusted, `alg` is
    /// known, the signature verifies over the input rebuilt from the fields.
    pub fn check(&self, authority_pubkeys: &[[u8; 32]]) -> Result<(), DirectoryError> {
        if !authority_pubkeys.contains(&self.authority_pubkey) {
            return Err(DirectoryError::UntrustedAuthority);
        }
        if check_sig_alg(self.alg, "signed directory alg").is_err() {
            return Err(DirectoryError::UnknownAlgorithm(self.alg));
        }
        let verifying_key = VerifyingKey::from_bytes(&self.authority_pubkey)
            .map_err(|_| DirectoryError::UntrustedAuthority)?;
        verifying_key
            .verify(
                &self.signable_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| DirectoryError::SignatureInvalid)
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1).
    pub fn to_cbor(&self) -> Result<Vec<u8>, RelayError> {
        rtci_chat_protocol::det_cbor::to_deterministic_cbor(self)
            .map_err(|e| RelayError::CellError(e.to_string()))
    }

    /// CBOR decode; an unknown or missing key, or an entry whose descriptor
    /// bytes are not deterministic, fails.
    pub fn from_cbor(data: &[u8]) -> Result<Self, RelayError> {
        ciborium::from_reader(data).map_err(|e| RelayError::CellError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_protocol::address::PeerId;

    fn make_signing_key(seed: u8) -> SigningKey {
        let mut secret = [0u8; 32];
        secret[0] = seed;
        SigningKey::from_bytes(&secret)
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A descriptor signed by `relay_key`, for the PeerId that key hashes to.
    fn make_descriptor(relay_key: &SigningKey, addr: &str, timestamp: u64) -> RelayDescriptor {
        let identity_key = relay_key.verifying_key().to_bytes();
        crate::directory::RelayDirectory::create_descriptor(
            PeerId::from_public_key(&identity_key),
            identity_key,
            [0xBB; 32],
            addr.parse().unwrap(),
            1,
            3600,
            timestamp,
            relay_key,
        )
    }

    #[test]
    fn test_authority_endorsement_sign_verify() {
        let sk = make_signing_key(1);
        let descriptor = make_descriptor(&make_signing_key(7), "127.0.0.1:9000", now_secs());
        let endorsement = AuthorityEndorsement::sign(&descriptor, &sk);
        assert_eq!(endorsement.alg, ED25519);
        assert!(endorsement.verify(&descriptor).unwrap());
    }

    /// RCP-008-MUST-002: the endorsement is over the descriptor, its relay
    /// signature included. Changing any of it voids the endorsement.
    #[test]
    fn test_authority_endorsement_covers_the_whole_descriptor() {
        let sk = make_signing_key(1);
        let relay = make_signing_key(7);
        let descriptor = make_descriptor(&relay, "127.0.0.1:9000", now_secs());
        let endorsement = AuthorityEndorsement::sign(&descriptor, &sk);

        let mutations: [fn(&mut RelayDescriptor); 10] = [
            |d| d.peer_id = PeerId([0x99; 32]),
            |d| d.alg = 0x02,
            |d| d.identity_key[0] ^= 1,
            |d| d.x25519_key[0] ^= 1,
            |d| d.addr = "127.0.0.1:9001".parse().unwrap(),
            |d| d.bandwidth_class += 1,
            |d| d.uptime_secs += 1,
            |d| d.timestamp += 1,
            |d| d.bandwidth_estimate += 1,
            |d| d.next_pubkey = Some([1; 32]),
        ];
        for mutate in mutations {
            let mut altered = descriptor.clone();
            mutate(&mut altered);
            assert!(!endorsement.verify(&altered).unwrap());
            // Also when the relay itself signed the altered descriptor.
            altered.signature = relay.sign(&altered.signable_bytes()).to_bytes();
            assert!(!endorsement.verify(&altered).unwrap());
        }
        let mut resigned = descriptor.clone();
        resigned.signature[0] ^= 1;
        assert!(!endorsement.verify(&resigned).unwrap());

        // Another authority key does not verify it.
        let mut other = endorsement.clone();
        other.authority_pubkey = make_signing_key(2).verifying_key().to_bytes();
        assert!(!other.verify(&descriptor).unwrap());

        // RCP-008-MUST-113: an unknown `alg` is refused; the field is under the
        // signature, so it cannot be changed to another value either.
        let mut unknown = endorsement.clone();
        unknown.alg = 0x02;
        assert!(!unknown.verify(&descriptor).unwrap());
    }

    #[test]
    fn test_endorsed_descriptor_threshold() {
        let sk1 = make_signing_key(1);
        let sk2 = make_signing_key(2);
        let relay = make_signing_key(7);
        let now = now_secs();
        let descriptor = make_descriptor(&relay, "127.0.0.1:9000", now);

        let authority_pubkeys = [
            sk1.verifying_key().to_bytes(),
            sk2.verifying_key().to_bytes(),
        ];

        // Two valid endorsements -> threshold 2 passes
        let desc = EndorsedDescriptor {
            descriptor: descriptor.clone(),
            endorsements: vec![
                AuthorityEndorsement::sign(&descriptor, &sk1),
                AuthorityEndorsement::sign(&descriptor, &sk2),
            ],
        };
        assert!(desc.verify_threshold(&authority_pubkeys, 2).unwrap());

        // Only one endorsement -> threshold 2 fails
        let desc_one = EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&descriptor, &sk1)],
            descriptor,
        };
        assert!(!desc_one.verify_threshold(&authority_pubkeys, 2).unwrap());
    }

    /// An endorsement must not carry over to a descriptor that claims the same
    /// PeerId with other keys or another address (RCP-008-MUST-002, MUST-027),
    /// nor to a later descriptor the relay itself signed.
    #[test]
    fn test_endorsement_does_not_carry_to_another_descriptor() {
        let authority = make_signing_key(1);
        let authority_pubkeys = [authority.verifying_key().to_bytes()];
        let relay = make_signing_key(7);
        let attacker = make_signing_key(66);
        let now = now_secs();

        let genuine = make_descriptor(&relay, "198.51.100.7:443", now);
        let endorsements = vec![AuthorityEndorsement::sign(&genuine, &authority)];
        let endorsed = |descriptor: RelayDescriptor| EndorsedDescriptor {
            descriptor,
            endorsements: endorsements.clone(),
        };
        assert!(
            endorsed(genuine.clone())
                .verify_threshold(&authority_pubkeys, 1)
                .unwrap()
        );

        // The attacker's keys and address under the endorsed PeerId, signed by the attacker.
        let mut forged = make_descriptor(&attacker, "203.0.113.66:443", now + 1);
        forged.peer_id = genuine.peer_id;
        forged.signature = attacker.sign(&forged.signable_bytes()).to_bytes();
        assert!(
            !endorsed(forged)
                .verify_threshold(&authority_pubkeys, 1)
                .unwrap()
        );

        // The genuine descriptor with the address or the onion key changed.
        let mut moved = genuine.clone();
        moved.addr = "203.0.113.66:443".parse().unwrap();
        assert!(
            !endorsed(moved)
                .verify_threshold(&authority_pubkeys, 1)
                .unwrap()
        );
        let mut rekeyed = genuine.clone();
        rekeyed.x25519_key = [0xEE; 32];
        assert!(
            !endorsed(rekeyed)
                .verify_threshold(&authority_pubkeys, 1)
                .unwrap()
        );

        // A new descriptor of the same relay, validly signed by the relay at
        // another address: the old endorsement is not for it.
        let relocated = make_descriptor(&relay, "203.0.113.66:443", now);
        assert!(relocated.verify_self_signature());
        assert!(
            !endorsed(relocated)
                .verify_threshold(&authority_pubkeys, 1)
                .unwrap()
        );

        // Item 3 of MUST-027: older than seven days, even when endorsed as such.
        let stale = make_descriptor(&relay, "198.51.100.7:443", now - 7 * 86400 - 1);
        let stale = EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&stale, &authority)],
            descriptor: stale,
        };
        assert!(!stale.verify_threshold(&authority_pubkeys, 1).unwrap());
    }

    /// The `endorsed-descriptor` wire shape: the descriptor's deterministic
    /// CBOR as a byte string beside its endorsements; a non-deterministic
    /// descriptor byte string does not decode.
    #[test]
    fn endorsed_descriptor_wire_shape_is_the_response_entry() {
        let authority = make_signing_key(1);
        let relay = make_signing_key(7);
        let descriptor = make_descriptor(&relay, "198.51.100.7:443", now_secs());
        let endorsed = EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&descriptor, &authority)],
            descriptor: descriptor.clone(),
        };
        let bytes = rtci_chat_protocol::det_cbor::to_deterministic_cbor(&endorsed).unwrap();
        let entry: ResponseDescriptor = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(entry, endorsed.to_response_entry());
        assert_eq!(entry.descriptor, descriptor.descriptor_cbor());
        let back: EndorsedDescriptor = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(
            back.descriptor.descriptor_cbor(),
            descriptor.descriptor_cbor()
        );
        assert_eq!(back.endorsements, endorsed.endorsements);

        // The same descriptor in declaration order (not canonical) is refused.
        let mut noncanonical = Vec::new();
        ciborium::into_writer(&descriptor, &mut noncanonical).unwrap();
        assert_ne!(noncanonical, descriptor.descriptor_cbor());
        let entry = ResponseDescriptor {
            descriptor: noncanonical,
            endorsements: Vec::new(),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&entry, &mut bytes).unwrap();
        let err = ciborium::from_reader::<EndorsedDescriptor, _>(bytes.as_slice()).unwrap_err();
        assert!(err.to_string().contains("deterministic"), "{err}");
    }

    #[test]
    fn test_signed_directory_verify() {
        let sk = make_signing_key(1);
        let authority_pubkeys = [sk.verifying_key().to_bytes()];

        let mut dir = SignedDirectory::unsigned(Vec::new(), 12345);
        dir.sign(&sk);
        assert_eq!(dir.alg, ED25519);
        assert!(dir.verify(&authority_pubkeys).unwrap());
        assert_eq!(dir.check(&authority_pubkeys), Ok(()));

        // RCP-008 §6.6: label, then the deterministic CBOR of the map without
        // `signature`, built here by hand.
        let mut expect = SIGNED_DIRECTORY_SIGNING_LABEL.to_vec();
        assert_eq!(SIGNED_DIRECTORY_SIGNING_LABEL.len(), 27);
        expect.push(0xA4);
        expect.extend_from_slice(&[0x63, b'a', b'l', b'g', 0x01]);
        expect.extend_from_slice(&[0x69]);
        expect.extend_from_slice(b"timestamp");
        expect.extend_from_slice(&[0x19, 0x30, 0x39]);
        expect.extend_from_slice(&[0x6B]);
        expect.extend_from_slice(b"descriptors");
        expect.push(0x80);
        expect.extend_from_slice(&[0x70]);
        expect.extend_from_slice(b"authority_pubkey");
        expect.extend_from_slice(&[0x58, 32]);
        expect.extend_from_slice(&authority_pubkeys[0]);
        assert_eq!(dir.signable_bytes(), expect);

        // Every field is signed; an unknown `alg` and an untrusted key are refused.
        let mut moved = dir.clone();
        moved.timestamp += 1;
        assert_eq!(
            moved.check(&authority_pubkeys),
            Err(DirectoryError::SignatureInvalid)
        );
        let mut unknown = dir.clone();
        unknown.alg = 0x02;
        assert_eq!(
            unknown.check(&authority_pubkeys),
            Err(DirectoryError::UnknownAlgorithm(0x02))
        );
        assert!(!unknown.verify(&authority_pubkeys).unwrap());
        assert_eq!(
            dir.check(&[[0x42; 32]]),
            Err(DirectoryError::UntrustedAuthority)
        );

        // Round trip through deterministic CBOR.
        let back = SignedDirectory::from_cbor(&dir.to_cbor().unwrap()).unwrap();
        assert_eq!(back.check(&authority_pubkeys), Ok(()));
        assert_eq!(back.to_cbor().unwrap(), dir.to_cbor().unwrap());
    }

    #[test]
    fn test_network_id_deterministic() {
        use crate::trust_roots::network_id;
        let id1 = network_id();
        let id2 = network_id();
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_is_trusted_authority() {
        use crate::trust_roots::is_trusted_authority;
        assert!(is_trusted_authority(&[0x01; 32]));
        assert!(is_trusted_authority(&[0x02; 32]));
        assert!(is_trusted_authority(&[0x03; 32]));
        assert!(!is_trusted_authority(&[0xFF; 32]));
    }
}
