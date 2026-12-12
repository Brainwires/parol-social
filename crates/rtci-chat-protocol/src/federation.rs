//! Federation wire-type registry and payload structs (RCP-008 §4).
//!
//! Codes `0x06 FederationSync`, `0x07 FederationHeartbeat`, and
//! `0x08 BridgeAnnouncement` are confined to federation links (§5) or
//! out-of-band bridge channels (§9). Per **RCP-008-MUST-004** they MUST NOT
//! be emitted on the public gossip mesh defined in RCP-005 — for that reason
//! these codes live in a distinct enum from [`crate::gossip::GossipPayloadType`].
//!
//! ## Descriptor opacity
//!
//! `RelayDescriptor` is defined in `rtci-chat-relay`, which depends on this
//! crate. To keep the layering acyclic, `FederationSync::response_descriptors`
//! carries each descriptor as a CBOR byte string inside a [`ResponseDescriptor`],
//! beside the authority endorsements its sender holds for it
//! (RCP-008-MUST-108); the receiver decodes the byte string and runs the
//! RCP-008-MUST-027 checks with those endorsements (RCP-008-MUST-109, in
//! `rtci-chat-relay`). The digest of RCP-008-MUST-106 is over the byte string.
//!
//! ## Encoding and signatures (RCP-008 §4.1.1, §4.1.2)
//!
//! `to_cbor` writes the deterministic CBOR of RFC 8949 §4.2.1
//! ([`crate::det_cbor`]). A message's signature is Ed25519 over its signing
//! input: an ASCII label, then the deterministic CBOR of the message's map
//! without the `signature` entry, so every other field, `timestamp` included,
//! is covered (RCP-008-MUST-007, MUST-107). A relay descriptor
//! (RCP-008-MUST-001) and the bridge structures of §4.3.1
//! (RCP-008-MUST-110, MUST-111) are signed the same way, each with its own
//! label ([`signing_input`]).
//!
//! ## Unknown keys (RCP-008-MUST-112)
//!
//! Every map here is decoded with `deny_unknown_fields` and every key is
//! required: a map with a key its definition does not give, or without one it
//! gives, does not decode. The one open map is a pluggable transport's `args`.
//!
//! ## Algorithm identifiers (RCP-008-MUST-113)
//!
//! Every map that carries a signing key or a signature carries `alg`, the
//! RCP-002 §12 identifier of its algorithm ([`rtci_chat_crypto::ED25519`] is
//! the only value), under its signature. A verifier refuses a value it does
//! not know ([`ProtocolError::UnknownAlgorithm`]) before any cryptographic
//! operation; `sign` writes the value of the key it signs with.
//!
//! All values here are spec-normative constants, not implementation choices.

use crate::ProtocolError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Label that begins an authority endorsement's signing input (RCP-008 §3,
/// RCP-008-MUST-002).
pub const ENDORSEMENT_SIGNING_LABEL: &[u8] = b"RCP-008-endorsement-v1";

/// Label that begins a signed directory snapshot's signing input (RCP-008
/// §6.6, RCP-008-MUST-114).
pub const SIGNED_DIRECTORY_SIGNING_LABEL: &[u8] = b"RCP-008-signed-directory-v1";

/// Label that begins a bootstrap bundle's signing input (RCP-008 §8.3,
/// RCP-008-MUST-043).
pub const BOOTSTRAP_BUNDLE_SIGNING_LABEL: &[u8] = b"RCP-008-bootstrap-bundle-v1";

/// Label that begins a `FederationSync`'s signing input (RCP-008 §4.1.2,
/// RCP-008-MUST-007).
pub const FEDERATION_SYNC_SIGNING_LABEL: &[u8] = b"RCP-008-federation-sync-v1";

/// Label that begins a `FederationHeartbeat`'s signing input (RCP-008 §4.1.2,
/// RCP-008-MUST-107).
pub const FEDERATION_HEARTBEAT_SIGNING_LABEL: &[u8] = b"RCP-008-federation-heartbeat-v1";

/// Label of the descriptor digest (RCP-008 §4.1.1, RCP-008-MUST-106).
pub const DESCRIPTOR_DIGEST_LABEL: &[u8] = b"RCP-008-descriptor-digest-v1";

/// Label that begins a relay descriptor's signing input (RCP-008 §3,
/// RCP-008-MUST-001).
pub const RELAY_DESCRIPTOR_SIGNING_LABEL: &[u8] = b"RCP-008-relay-descriptor-v1";

/// Label that begins a `BridgeDescriptor`'s signing input (RCP-008 §4.3.1,
/// RCP-008-MUST-110).
pub const BRIDGE_DESCRIPTOR_SIGNING_LABEL: &[u8] = b"RCP-008-bridge-descriptor-v1";

/// Label that begins a `BridgeAnnouncement`'s signing input (RCP-008 §4.3.1,
/// RCP-008-MUST-111).
pub const BRIDGE_ANNOUNCEMENT_SIGNING_LABEL: &[u8] = b"RCP-008-bridge-announcement-v1";

/// The digest of a relay descriptor, as `requested_digests` and the IBLT carry
/// it (RCP-008-MUST-106): `SHA-256(DESCRIPTOR_DIGEST_LABEL || descriptor_cbor)`,
/// where `descriptor_cbor` is the descriptor's deterministic CBOR, the relay's
/// own signature included and no endorsement (the bytes RCP-008-MUST-002
/// endorses and a `response_descriptors` entry carries).
pub fn descriptor_digest(descriptor_cbor: &[u8]) -> [u8; DESCRIPTOR_DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(DESCRIPTOR_DIGEST_LABEL);
    h.update(descriptor_cbor);
    h.finalize().into()
}

/// `label || det_cbor(map without its "signature" entry)`: the signing input
/// of every signed RCP-008 map (the federation messages of §4.1.2, a relay
/// descriptor for RCP-008-MUST-001, the bridge structures of §4.3.1).
pub fn signing_input<T: Serialize>(label: &[u8], message: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut value = ciborium::Value::serialized(message)
        .map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    let ciborium::Value::Map(entries) = &mut value else {
        return Err(ProtocolError::CborEncode(
            "a signed RCP-008 structure is not a CBOR map".into(),
        ));
    };
    entries.retain(|(k, _)| k.as_text() != Some("signature"));
    let mut out = label.to_vec();
    out.extend_from_slice(&crate::det_cbor::to_deterministic_cbor(&value)?);
    Ok(out)
}

/// Refuse a signature algorithm identifier this version does not define
/// (RCP-008-MUST-113, RCP-002-MUST-064); `what` names the field.
pub fn check_alg(alg: u8, what: &'static str) -> Result<(), ProtocolError> {
    check_sig_alg(alg, what).map_err(|_| ProtocolError::UnknownAlgorithm { what, id: alg })
}

/// The signing input of an authority endorsement (RCP-008 §3,
/// RCP-008-MUST-002): [`ENDORSEMENT_SIGNING_LABEL`], then the deterministic
/// CBOR of `{ "alg": alg, "authority_pubkey": authority_pubkey, "descriptor":
/// descriptor_cbor }`, where `descriptor_cbor` is the descriptor's
/// deterministic CBOR, the relay's own signature included and no endorsement
/// (the bytes a `response_descriptors` entry carries and the digest is over).
pub fn endorsement_signing_input(
    alg: u8,
    authority_pubkey: &[u8; 32],
    descriptor_cbor: &[u8],
) -> Vec<u8> {
    use ciborium::Value;
    let map = Value::Map(vec![
        (Value::Text("alg".into()), Value::Integer(alg.into())),
        (
            Value::Text("authority_pubkey".into()),
            Value::Bytes(authority_pubkey.to_vec()),
        ),
        (
            Value::Text("descriptor".into()),
            Value::Bytes(descriptor_cbor.to_vec()),
        ),
    ]);
    let mut out = ENDORSEMENT_SIGNING_LABEL.to_vec();
    out.extend_from_slice(
        &crate::det_cbor::to_deterministic_cbor(&map)
            .expect("a map of an integer and two byte strings always encodes"),
    );
    out
}

/// Federation payload types (RCP-008 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FederationPayloadType {
    /// IBLT-encoded descriptor-set summary + delta request (RCP-008 §4.1).
    FederationSync = 0x06,
    /// Liveness probe with monotonic counter (RCP-008 §4.2).
    FederationHeartbeat = 0x07,
    /// Out-of-band bridge descriptor delivery; never gossiped (RCP-008 §4.3).
    BridgeAnnouncement = 0x08,
}

impl FederationPayloadType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x06 => Some(Self::FederationSync),
            0x07 => Some(Self::FederationHeartbeat),
            0x08 => Some(Self::BridgeAnnouncement),
            _ => None,
        }
    }

    /// Whether this payload type is permitted on a standalone federation link
    /// (RCP-008 §5) vs. an out-of-band bridge channel (§9).
    pub fn is_federation_link_ok(self) -> bool {
        matches!(self, Self::FederationSync | Self::FederationHeartbeat)
    }
}

/// Heartbeat minimum emit cadence (RCP-008-MUST-011).
pub const HEARTBEAT_MIN_INTERVAL_SECS: u64 = 60;

/// Receiver silence threshold before peer is considered unreachable
/// (RCP-008-MUST-011).
pub const HEARTBEAT_UNREACHABLE_SECS: u64 = 180;

/// Per-peer cap on descriptor deliveries per minute (RCP-008-MUST-022).
pub const RATE_LIMIT_DESCRIPTORS_PER_MIN: u32 = 100;

/// Per-peer cap on FederationSync initiations per hour (RCP-008-MUST-022).
pub const RATE_LIMIT_SYNC_INITS_PER_HOUR: u32 = 10;

/// Replay-protection window on sync_id (RCP-008-MUST-006).
pub const SYNC_ID_REPLAY_WINDOW_SECS: u64 = 300;

/// Max clock skew accepted on federation messages (RCP-008-MUST-008).
pub const FEDERATION_MAX_CLOCK_SKEW_SECS: i64 = 300;

/// BridgeAnnouncement maximum validity window (RCP-008-MUST-013).
pub const BRIDGE_ANNOUNCEMENT_MAX_VALIDITY_SECS: u64 = 7 * 86400;

/// Length of one descriptor digest in `FederationSync::requested_digests`
/// (`bstr .size 32`, RCP-008-MUST-104).
pub const DESCRIPTOR_DIGEST_LEN: usize = 32;

/// Most digests one `FederationSync` may request (RCP-008-MUST-104).
pub const MAX_REQUESTED_DIGESTS: usize = 500;

/// Scope of a `FederationSync` (RCP-008 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SyncScope {
    /// Sync only relay descriptors (the default; RCP-008 §4.1).
    DescriptorsOnly = 0x00,
    /// Sync descriptors plus recent gossip IDs. Reserved for partition-healing
    /// replay-suppression per RCP-008 §6.3 / §10.3.
    DescriptorsAndGossipIds = 0x01,
}

impl SyncScope {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::DescriptorsOnly),
            0x01 => Some(Self::DescriptorsAndGossipIds),
            _ => None,
        }
    }
}

/// Bitflags in `FederationHeartbeat::flags` (RCP-008 §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HeartbeatFlags(pub u32);

impl HeartbeatFlags {
    /// Peer advertises bridge capability.
    pub const BRIDGE_CAPABLE: Self = Self(1 << 0);
    /// Peer is currently accepting circuit extensions.
    pub const ACCEPTING_CIRCUITS: Self = Self(1 << 1);
    /// Peer is in read-only mode (directory sync allowed, no new circuits).
    pub const READ_ONLY: Self = Self(1 << 2);

    pub const fn empty() -> Self {
        Self(0)
    }
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

/// Advertised load from a federation peer (RCP-008 §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadHint {
    /// Number of active circuits on the sender.
    pub circuits: u32,
    /// Averaged bandwidth in bytes/sec over the last 60 s (SHOULD-002).
    pub bandwidth_bps: u64,
}

/// One authority endorsement of a relay descriptor, as a `response_descriptors`
/// entry carries it (RCP-008 §3 `endorsement`, RCP-008-MUST-002). The same map
/// as `rtci_chat_relay::authority::AuthorityEndorsement`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endorsement {
    /// The authority key's algorithm (RCP-002 §12, RCP-008-MUST-113).
    pub alg: u8,
    /// The authority's public key.
    #[serde(with = "bytes32")]
    pub authority_pubkey: [u8; 32],
    /// Its signature over [`endorsement_signing_input`].
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

impl Endorsement {
    /// Endorse the descriptor whose deterministic CBOR is `descriptor_cbor`
    /// with an authority's Ed25519 key (RCP-008-MUST-002).
    pub fn sign(descriptor_cbor: &[u8], authority_key: &SigningKey) -> Self {
        let authority_pubkey = authority_key.verifying_key().to_bytes();
        let signature = authority_key
            .sign(&endorsement_signing_input(
                ED25519,
                &authority_pubkey,
                descriptor_cbor,
            ))
            .to_bytes();
        Self {
            alg: ED25519,
            authority_pubkey,
            signature,
        }
    }

    /// Whether this is `authority_pubkey`'s signature over the descriptor
    /// whose deterministic CBOR is `descriptor_cbor` (RCP-008-MUST-002). An
    /// `alg` this version does not know is refused before anything is
    /// verified (RCP-008-MUST-113).
    pub fn verify(&self, descriptor_cbor: &[u8]) -> Result<bool, ProtocolError> {
        check_alg(self.alg, "endorsement alg")?;
        let Ok(vk) = VerifyingKey::from_bytes(&self.authority_pubkey) else {
            return Ok(false);
        };
        let input = endorsement_signing_input(self.alg, &self.authority_pubkey, descriptor_cbor);
        Ok(vk
            .verify(&input, &Signature::from_bytes(&self.signature))
            .is_ok())
    }
}

/// One entry of `FederationSync::response_descriptors` (RCP-008 §4.1.1
/// `response-descriptor`, RCP-008-MUST-108): a descriptor's deterministic CBOR
/// and the endorsements its sender holds for it. The digest of
/// RCP-008-MUST-106 is over `descriptor` as received; the endorsements are
/// outside it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseDescriptor {
    /// The relay descriptor's deterministic CBOR (`bstr`, RCP-008-MUST-103).
    #[serde(
        serialize_with = "serde_bytes::serialize",
        deserialize_with = "strict_bstr::vec"
    )]
    pub descriptor: Vec<u8>,
    /// Authority endorsements of that descriptor.
    pub endorsements: Vec<Endorsement>,
}

impl ResponseDescriptor {
    /// The digest of this entry's descriptor (RCP-008-MUST-106), over the
    /// `descriptor` bytes as they are.
    pub fn digest(&self) -> [u8; DESCRIPTOR_DIGEST_LEN] {
        descriptor_digest(&self.descriptor)
    }
}

/// `FederationSync` payload (RCP-008 §4.1).
///
/// `response_descriptors` carries each relay descriptor as a CBOR byte string
/// with its endorsements (see module docs). Receivers decode each one
/// independently and run it through §6.3 validation before storing
/// (RCP-008-MUST-109).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationSync {
    /// 128-bit cryptographically random request correlation ID
    /// (RCP-008-MUST-006).
    #[serde(with = "serde_bytes_array_16")]
    pub sync_id: [u8; 16],
    /// Only descriptors with `timestamp >= since_timestamp` are summarized.
    pub since_timestamp: u64,
    /// Serialized IBLT of locally known descriptor digests
    /// (RCP-008 §6.2 / [`crate::BUCKET_SIZES`] does not apply here).
    #[serde(
        serialize_with = "serde_bytes::serialize",
        deserialize_with = "strict_bstr::vec"
    )]
    pub iblt: Vec<u8>,
    /// Scope of this sync.
    pub scope: SyncScope,
    /// Explicit digest fetch list after IBLT decode (RCP-008-MUST-009).
    ///
    /// On the wire `[* bstr .size 32] / null`, at most
    /// [`MAX_REQUESTED_DIGESTS`] entries, no two equal (RCP-008-MUST-104).
    /// Encoding a list that breaks this fails; decoding one fails too, so a
    /// receiver never answers part of it (RCP-008-MUST-105).
    #[serde(with = "digest_list")]
    pub requested_digests: Option<Vec<[u8; 32]>>,
    /// Descriptors returned in response to `requested_digests`, each with its
    /// endorsements (RCP-008-MUST-108). The key is required, its value may be
    /// null (RCP-008-MUST-112).
    #[serde(deserialize_with = "required_option")]
    pub response_descriptors: Option<Vec<ResponseDescriptor>>,
    /// Emission timestamp (Unix seconds). Must satisfy RCP-008-MUST-008.
    pub timestamp: u64,
    /// The sender's relay identity key's algorithm (RCP-002 §12,
    /// RCP-008-MUST-113); [`Self::sign`] writes it.
    pub alg: u8,
    /// Signature by the sender's relay identity key, under `alg`, over
    /// [`Self::signable_bytes`], which covers every other field.
    /// RCP-008-MUST-007.
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// `FederationHeartbeat` payload (RCP-008 §4.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationHeartbeat {
    /// Monotonically increasing counter per sender (RCP-008-MUST-010).
    pub counter: u64,
    /// Averaged load hint (SHOULD-002).
    pub load_hint: LoadHint,
    /// Capability bits.
    pub flags: HeartbeatFlags,
    /// Emission timestamp (Unix seconds). Must satisfy RCP-008-MUST-008.
    pub timestamp: u64,
    /// The sender's relay identity key's algorithm (RCP-002 §12,
    /// RCP-008-MUST-113); [`Self::sign`] writes it.
    pub alg: u8,
    /// Signature by the sender's relay identity key, under `alg`, over
    /// [`Self::signable_bytes`], which covers every other field.
    /// RCP-008-MUST-107.
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// Byte fields that accept a CBOR byte string (major type 2) and nothing else
/// (RCP-008-MUST-103).
///
/// `serde_bytes` and serde's `[u8; N]` both also take an array of integers
/// (ciborium hands it to the visitor's `visit_seq`), and ciborium gives a byte
/// string to an array visitor too; the visitor here has no `visit_seq`, so an
/// array is refused.
mod strict_bstr {
    use serde::de::{self, Deserialize, Deserializer, Visitor};
    use std::fmt;

    struct BstrVisitor;

    impl<'de> Visitor<'de> for BstrVisitor {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a CBOR byte string")
        }
        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
    }

    /// One strict byte string, as an element type.
    pub(super) struct Bstr(pub(super) Vec<u8>);

    impl<'de> Deserialize<'de> for Bstr {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_byte_buf(BstrVisitor).map(Bstr)
        }
    }

    pub fn vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        d.deserialize_byte_buf(BstrVisitor)
    }

    /// A byte string of exactly `N` bytes; `what` names the field in errors.
    pub fn array<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
        what: &str,
    ) -> Result<[u8; N], D::Error> {
        let v = vec(d)?;
        v.try_into().map_err(|v: Vec<u8>| {
            de::Error::custom(format!("{what} must be {N} bytes, got {}", v.len()))
        })
    }
}

/// `FederationSync::requested_digests`: `[* bstr .size 32] / null`, at most
/// [`MAX_REQUESTED_DIGESTS`] entries, no two equal (RCP-008-MUST-103,
/// MUST-104, MUST-105).
mod digest_list {
    use super::strict_bstr::Bstr;
    use super::{DESCRIPTOR_DIGEST_LEN, MAX_REQUESTED_DIGESTS};
    use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
    use serde::ser::{self, Serializer};
    use std::collections::HashSet;
    use std::fmt;

    /// Count and duplicate rule (MUST-104); `None` when the list keeps it.
    fn violation(list: &[[u8; DESCRIPTOR_DIGEST_LEN]]) -> Option<String> {
        if list.len() > MAX_REQUESTED_DIGESTS {
            return Some(format!(
                "requested_digests has {} entries, at most {MAX_REQUESTED_DIGESTS} allowed",
                list.len()
            ));
        }
        let mut seen = HashSet::with_capacity(list.len());
        if list.iter().any(|d| !seen.insert(d)) {
            return Some("requested_digests lists a digest twice".into());
        }
        None
    }

    pub fn serialize<S: Serializer>(
        v: &Option<Vec<[u8; DESCRIPTOR_DIGEST_LEN]>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(list) => {
                if let Some(e) = violation(list) {
                    return Err(ser::Error::custom(e));
                }
                let items: Vec<&serde_bytes::Bytes> =
                    list.iter().map(|d| serde_bytes::Bytes::new(d)).collect();
                s.serialize_some(&items)
            }
        }
    }

    struct ListVisitor;

    impl<'de> Visitor<'de> for ListVisitor {
        type Value = Vec<[u8; DESCRIPTOR_DIGEST_LEN]>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(
                f,
                "an array of at most {MAX_REQUESTED_DIGESTS} distinct {DESCRIPTOR_DIGEST_LEN}-byte CBOR byte strings"
            )
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(n) = seq.size_hint()
                && n > MAX_REQUESTED_DIGESTS
            {
                return Err(de::Error::invalid_length(n, &self));
            }
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(Bstr(b)) = seq.next_element()? {
                if out.len() == MAX_REQUESTED_DIGESTS {
                    return Err(de::Error::invalid_length(out.len() + 1, &self));
                }
                let d: [u8; DESCRIPTOR_DIGEST_LEN] = b.try_into().map_err(|b: Vec<u8>| {
                    de::Error::custom(format!(
                        "requested_digests entry must be {DESCRIPTOR_DIGEST_LEN} bytes, got {}",
                        b.len()
                    ))
                })?;
                out.push(d);
            }
            match violation(&out) {
                Some(e) => Err(de::Error::custom(e)),
                None => Ok(out),
            }
        }
    }

    struct List(Vec<[u8; DESCRIPTOR_DIGEST_LEN]>);

    impl<'de> Deserialize<'de> for List {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_seq(ListVisitor).map(List)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<[u8; DESCRIPTOR_DIGEST_LEN]>>, D::Error> {
        Ok(Option::<List>::deserialize(d)?.map(|l| l.0))
    }
}

mod serde_bytes_array_16 {
    use serde::{Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        super::strict_bstr::array(d, "sync_id")
    }
}

/// An `Option` whose map key must be present (its value may be null).
///
/// serde treats a missing `Option` field as `None` unless the field has a
/// `deserialize_with`; this one makes the key required (RCP-008-MUST-112).
fn required_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

mod bytes32 {
    use serde::{Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        super::strict_bstr::array(d, "a 32-byte field")
    }
}

mod sig64 {
    use serde::{Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        super::strict_bstr::array(d, "signature")
    }
}

impl FederationSync {
    /// The signing input (RCP-008 §4.1.2): [`FEDERATION_SYNC_SIGNING_LABEL`],
    /// then the deterministic CBOR of this message's map without its
    /// `signature` entry. Every other field, `timestamp` included, is covered
    /// (RCP-008-MUST-007). Fails when the message cannot be encoded (a
    /// `requested_digests` that breaks RCP-008-MUST-104).
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(FEDERATION_SYNC_SIGNING_LABEL, self)
    }

    /// Sign this payload in place with `signing_key`, an Ed25519 key: `alg`
    /// becomes [`ED25519`] (RCP-008-MUST-113).
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.alg = ED25519;
        self.signature = signing_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    /// Verify the signature against `public_key`, an Ed25519 key. A message
    /// whose `alg` is not Ed25519's is refused before anything is verified
    /// (RCP-008-MUST-113, [`ProtocolError::UnknownAlgorithm`]).
    pub fn verify(&self, public_key: &[u8; 32]) -> Result<bool, ProtocolError> {
        check_alg(self.alg, "FederationSync alg")?;
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|e| ProtocolError::CborDecode(format!("bad pubkey: {e}")))?;
        let sig = Signature::from_bytes(&self.signature);
        Ok(vk.verify(&self.signable_bytes()?, &sig).is_ok())
    }

    /// RCP-008-MUST-008: within ±`FEDERATION_MAX_CLOCK_SKEW_SECS` of `now`.
    pub fn timestamp_fresh(&self, now: u64) -> bool {
        let skew = FEDERATION_MAX_CLOCK_SKEW_SECS as u64;
        self.timestamp.abs_diff(now) <= skew
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1; RCP-008-MUST-078).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::det_cbor::to_deterministic_cbor(self)
    }

    /// CBOR decode.
    pub fn from_cbor(data: &[u8]) -> Result<Self, ProtocolError> {
        ciborium::from_reader(data).map_err(|e| ProtocolError::CborDecode(format!("{e}")))
    }
}

impl FederationHeartbeat {
    /// The signing input (RCP-008 §4.1.2):
    /// [`FEDERATION_HEARTBEAT_SIGNING_LABEL`], then the deterministic CBOR of
    /// this message's map without its `signature` entry (RCP-008-MUST-107).
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(FEDERATION_HEARTBEAT_SIGNING_LABEL, self)
    }

    /// Sign in place with an Ed25519 key; `alg` becomes [`ED25519`].
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.alg = ED25519;
        self.signature = signing_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    /// Verify against an Ed25519 key; an `alg` that is not Ed25519's is
    /// refused first (RCP-008-MUST-113).
    pub fn verify(&self, public_key: &[u8; 32]) -> Result<bool, ProtocolError> {
        check_alg(self.alg, "FederationHeartbeat alg")?;
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|e| ProtocolError::CborDecode(format!("bad pubkey: {e}")))?;
        let sig = Signature::from_bytes(&self.signature);
        Ok(vk.verify(&self.signable_bytes()?, &sig).is_ok())
    }

    pub fn timestamp_fresh(&self, now: u64) -> bool {
        let skew = FEDERATION_MAX_CLOCK_SKEW_SECS as u64;
        self.timestamp.abs_diff(now) <= skew
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1; RCP-008-MUST-078).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::det_cbor::to_deterministic_cbor(self)
    }

    pub fn from_cbor(data: &[u8]) -> Result<Self, ProtocolError> {
        ciborium::from_reader(data).map_err(|e| ProtocolError::CborDecode(format!("{e}")))
    }
}

// -- Bridge structures (RCP-008 §4.3.1, §9.1) ----------------------------------

/// Longest pluggable-transport identifier (RCP-008-MUST-093).
pub const TRANSPORT_ID_MAX_LEN: usize = 32;

/// Whether `id` is a pluggable-transport identifier: ASCII `[a-z0-9_-]{1,32}`
/// (RCP-008-MUST-093).
pub fn is_transport_id(id: &str) -> bool {
    (1..=TRANSPORT_ID_MAX_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// One pluggable transport a bridge offers (RCP-008 §4.3.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluggableTransport {
    /// Registry identifier (RCP-008-MUST-093), e.g. `direct_tls`.
    pub id: String,
    /// The transport's parameters (endpoint, front domain, ...). An open map:
    /// its keys belong to the transport, not to the descriptor, so
    /// RCP-008-MUST-112 does not apply to them.
    pub args: std::collections::BTreeMap<String, String>,
}

/// A bridge's RCP-002 identity keys (RCP-008 §4.3.1 `PublicKeyBundle`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyBundle {
    /// The identity key's algorithm (RCP-002 §12, RCP-008-MUST-113); the
    /// descriptor's and the announcement's signatures are under it.
    pub alg: u8,
    /// Identity key of algorithm `alg`; signs the descriptor and the
    /// announcement.
    #[serde(with = "bytes32")]
    pub identity_key: [u8; 32],
    /// X25519 key.
    #[serde(with = "bytes32")]
    pub x25519_key: [u8; 32],
}

/// A bridge descriptor (RCP-008 §9.1). Not authority-endorsed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeDescriptor {
    /// `SHA-256(public_keys.identity_key)` (RCP-008-MUST-110).
    #[serde(with = "bytes32")]
    pub peer_id: [u8; 32],
    /// At least one transport (RCP-008-MUST-110).
    pub transports: Vec<PluggableTransport>,
    /// The bridge's identity keys.
    pub public_keys: PublicKeyBundle,
    /// Capability bits.
    pub capabilities: u32,
    /// Issue time (Unix seconds).
    pub issued_at: u64,
    /// Ed25519 by `public_keys.identity_key` over [`Self::signable_bytes`]
    /// (RCP-008-MUST-110).
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// `BridgeAnnouncement` payload, type `0x08` (RCP-008 §4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeAnnouncement {
    /// The bridge disclosed.
    pub bridge_descriptor: BridgeDescriptor,
    /// Issue time (Unix seconds).
    pub issued_at: u64,
    /// Expiry (Unix seconds); at most seven days after `issued_at`
    /// (RCP-008-MUST-013).
    pub expires_at: u64,
    /// Identifies this disclosure; private to the recipient (RCP-008-MUST-014).
    #[serde(with = "bytes32")]
    pub distribution_token: [u8; 32],
    /// Ed25519 by `bridge_descriptor.public_keys.identity_key` over
    /// [`Self::signable_bytes`] (RCP-008-MUST-111).
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

fn ed25519_verifies(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    vk.verify(message, &Signature::from_bytes(signature))
        .is_ok()
}

impl BridgeDescriptor {
    /// The signing input (RCP-008 §4.3.1): [`BRIDGE_DESCRIPTOR_SIGNING_LABEL`],
    /// then the deterministic CBOR of the map without `signature`.
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(BRIDGE_DESCRIPTOR_SIGNING_LABEL, self)
    }

    /// Sign in place with the bridge's identity key (the secret half of
    /// `public_keys.identity_key`).
    pub fn sign(&mut self, identity_key: &SigningKey) -> Result<(), ProtocolError> {
        self.signature = identity_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    /// RCP-008-MUST-110: `public_keys.alg` is known (RCP-008-MUST-113),
    /// `peer_id` is the hash of the identity key, there is at least one
    /// transport and every `id` is a registry identifier, and `signature` is
    /// the identity key's over [`Self::signable_bytes`].
    pub fn verify(&self) -> bool {
        if check_alg(self.public_keys.alg, "PublicKeyBundle alg").is_err() {
            return false;
        }
        let peer_id: [u8; 32] = Sha256::digest(self.public_keys.identity_key).into();
        if peer_id != self.peer_id {
            return false;
        }
        if self.transports.is_empty() || !self.transports.iter().all(|t| is_transport_id(&t.id)) {
            return false;
        }
        let Ok(input) = self.signable_bytes() else {
            return false;
        };
        ed25519_verifies(&self.public_keys.identity_key, &input, &self.signature)
    }
}

impl BridgeAnnouncement {
    /// The signing input (RCP-008 §4.3.1):
    /// [`BRIDGE_ANNOUNCEMENT_SIGNING_LABEL`], then the deterministic CBOR of
    /// the map without `signature` (the whole `bridge_descriptor` included).
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(BRIDGE_ANNOUNCEMENT_SIGNING_LABEL, self)
    }

    /// Sign in place with the bridge's identity key.
    pub fn sign(&mut self, identity_key: &SigningKey) -> Result<(), ProtocolError> {
        self.signature = identity_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    /// RCP-008-MUST-111: the descriptor verifies (RCP-008-MUST-110) and
    /// `signature` is the descriptor's identity key's over
    /// [`Self::signable_bytes`].
    pub fn verify(&self) -> bool {
        if !self.bridge_descriptor.verify() {
            return false;
        }
        let Ok(input) = self.signable_bytes() else {
            return false;
        };
        ed25519_verifies(
            &self.bridge_descriptor.public_keys.identity_key,
            &input,
            &self.signature,
        )
    }

    /// RCP-008-MUST-013: not expired at `now`, and valid for at most
    /// [`BRIDGE_ANNOUNCEMENT_MAX_VALIDITY_SECS`].
    pub fn validity_ok(&self, now: u64) -> bool {
        now <= self.expires_at
            && self.expires_at >= self.issued_at
            && self.expires_at - self.issued_at <= BRIDGE_ANNOUNCEMENT_MAX_VALIDITY_SECS
    }

    /// Whether a recipient may use this announcement at `now`: both signatures
    /// (RCP-008-MUST-111) and the lifetime (RCP-008-MUST-013).
    pub fn accept(&self, now: u64) -> bool {
        self.verify() && self.validity_ok(now)
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::det_cbor::to_deterministic_cbor(self)
    }

    /// CBOR decode; a map with an unknown or missing key fails
    /// (RCP-008-MUST-112).
    pub fn from_cbor(data: &[u8]) -> Result<Self, ProtocolError> {
        ciborium::from_reader(data).map_err(|e| ProtocolError::CborDecode(format!("{e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_spec_table() {
        // RCP-008 §4 table — these codes are on-the-wire normative.
        assert_eq!(FederationPayloadType::FederationSync as u8, 0x06);
        assert_eq!(FederationPayloadType::FederationHeartbeat as u8, 0x07);
        assert_eq!(FederationPayloadType::BridgeAnnouncement as u8, 0x08);
    }

    #[test]
    fn roundtrip_from_u8() {
        for t in [
            FederationPayloadType::FederationSync,
            FederationPayloadType::FederationHeartbeat,
            FederationPayloadType::BridgeAnnouncement,
        ] {
            assert_eq!(FederationPayloadType::from_u8(t as u8), Some(t));
        }
        // Gossip codes from RCP-005 must not round-trip as federation codes.
        assert_eq!(FederationPayloadType::from_u8(0x01), None);
        assert_eq!(FederationPayloadType::from_u8(0x05), None);
        assert_eq!(FederationPayloadType::from_u8(0x09), None);
    }

    #[test]
    fn federation_codes_disjoint_from_gossip() {
        // RCP-008-MUST-004: 0x06..=0x08 must not be emitted on the RCP-005
        // gossip mesh. Ensure the gossip registry does not overlap.
        for code in [0x06u8, 0x07, 0x08] {
            assert!(
                crate::gossip::GossipPayloadType::from_u8(code).is_none(),
                "gossip registry must not accept federation code 0x{:02x}",
                code
            );
        }
    }

    #[test]
    fn bridge_announcement_not_allowed_on_federation_link() {
        // BridgeAnnouncement is distributed out-of-band per §9 — not inside a
        // FederationSync/Heartbeat session.
        assert!(FederationPayloadType::FederationSync.is_federation_link_ok());
        assert!(FederationPayloadType::FederationHeartbeat.is_federation_link_ok());
        assert!(!FederationPayloadType::BridgeAnnouncement.is_federation_link_ok());
    }

    // -- FederationSync / FederationHeartbeat wire types --------------------

    fn sk(seed: u8) -> SigningKey {
        let mut s = [0u8; 32];
        s[0] = seed;
        SigningKey::from_bytes(&s)
    }

    /// A `response_descriptors` entry with one endorsement.
    fn entry(descriptor: Vec<u8>) -> ResponseDescriptor {
        ResponseDescriptor {
            descriptor,
            endorsements: vec![Endorsement {
                alg: ED25519,
                authority_pubkey: [0xA1; 32],
                signature: [0xA2; 64],
            }],
        }
    }

    fn sample_sync() -> FederationSync {
        FederationSync {
            sync_id: [0xAA; 16],
            since_timestamp: 1_700_000_000,
            iblt: vec![0u8; 64],
            scope: SyncScope::DescriptorsOnly,
            requested_digests: Some(vec![[1u8; 32], [2u8; 32]]),
            response_descriptors: None,
            timestamp: 1_700_000_100,
            alg: ED25519,
            signature: [0u8; 64],
        }
    }

    /// RCP-008-MUST-113: `alg` is under every signature of the module, and a
    /// value this version does not know is refused before any verification.
    #[test]
    fn alg_is_signed_and_an_unknown_one_is_refused_first() {
        let signer = sk(11);
        let pubkey = signer.verifying_key().to_bytes();

        // The signing inputs carry the `alg` entry (sorted first: the shortest key).
        let mut s = sample_sync();
        s.sign(&signer).unwrap();
        assert_eq!(s.alg, ED25519);
        let body = &s.signable_bytes().unwrap()[FEDERATION_SYNC_SIGNING_LABEL.len()..];
        assert!(
            body.starts_with(&[0xA8, 0x63, b'a', b'l', b'g', 0x01]),
            "{body:02x?}"
        );
        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        let body = &h.signable_bytes().unwrap()[FEDERATION_HEARTBEAT_SIGNING_LABEL.len()..];
        assert!(
            body.starts_with(&[0xA5, 0x63, b'a', b'l', b'g', 0x01]),
            "{body:02x?}"
        );

        // Changing `alg` changes the input; the only other values are unknown ones,
        // which are refused without a verification.
        for bad in [0x00u8, 0x02, 0x7f, 0xff] {
            let mut m = s.clone();
            m.alg = bad;
            assert_ne!(m.signable_bytes().unwrap(), s.signable_bytes().unwrap());
            assert!(matches!(
                m.verify(&pubkey),
                Err(ProtocolError::UnknownAlgorithm { id, .. }) if id == bad
            ));
            let mut m = h.clone();
            m.alg = bad;
            assert!(matches!(
                m.verify(&pubkey),
                Err(ProtocolError::UnknownAlgorithm { id, .. }) if id == bad
            ));
            // A bridge whose key bundle names an unknown algorithm, even re-signed.
            let mut a = sample_announcement();
            a.bridge_descriptor.public_keys.alg = bad;
            a.bridge_descriptor.sign(&sk(9)).unwrap();
            a.sign(&sk(9)).unwrap();
            assert!(!a.bridge_descriptor.verify());
            assert!(!a.verify());
            // An endorsement with an unknown `alg`.
            let mut e = Endorsement::sign(b"descriptor bytes", &signer);
            e.alg = bad;
            assert!(matches!(
                e.verify(b"descriptor bytes"),
                Err(ProtocolError::UnknownAlgorithm { id, .. }) if id == bad
            ));
        }
        // The values round-trip through CBOR.
        let back = FederationSync::from_cbor(&s.to_cbor().unwrap()).unwrap();
        assert_eq!(back.alg, ED25519);
        assert!(back.verify(&pubkey).unwrap());
        let back = FederationHeartbeat::from_cbor(&h.to_cbor().unwrap()).unwrap();
        assert_eq!(back.alg, ED25519);
        assert!(back.verify(&pubkey).unwrap());
    }

    /// RCP-008-MUST-002: the endorsement's input is the label, then the
    /// deterministic CBOR of `{alg, authority_pubkey, descriptor}`, built here
    /// by hand; the endorsement covers its own key and algorithm.
    #[test]
    fn endorsement_signing_input_layout() {
        let authority = sk(12);
        let pk = authority.verifying_key().to_bytes();
        let descriptor = vec![0xD0u8; 70];
        let e = Endorsement::sign(&descriptor, &authority);
        assert_eq!(e.alg, ED25519);
        assert_eq!(e.authority_pubkey, pk);
        assert!(e.verify(&descriptor).unwrap());
        assert!(!e.verify(&descriptor[1..]).unwrap());

        let mut expect = ENDORSEMENT_SIGNING_LABEL.to_vec();
        assert_eq!(ENDORSEMENT_SIGNING_LABEL.len(), 22);
        expect.push(0xA3); // map(3)
        expect.extend_from_slice(&[0x63, b'a', b'l', b'g', 0x01]);
        expect.extend_from_slice(&[0x6A]);
        expect.extend_from_slice(b"descriptor");
        expect.extend_from_slice(&[0x58, 70]);
        expect.extend_from_slice(&descriptor);
        expect.extend_from_slice(&[0x70]);
        expect.extend_from_slice(b"authority_pubkey");
        expect.extend_from_slice(&[0x58, 32]);
        expect.extend_from_slice(&pk);
        assert_eq!(endorsement_signing_input(ED25519, &pk, &descriptor), expect);
        assert!(
            authority
                .verifying_key()
                .verify(&expect, &Signature::from_bytes(&e.signature))
                .is_ok()
        );

        // Another authority's key under the same signature does not verify.
        let mut other = e.clone();
        other.authority_pubkey = sk(13).verifying_key().to_bytes();
        assert!(!other.verify(&descriptor).unwrap());
    }

    #[test]
    fn sync_id_is_128_bits_on_the_wire() {
        let s = sample_sync();
        assert_eq!(s.sync_id.len(), 16);
    }

    #[test]
    fn federation_sync_signable_is_deterministic() {
        let s = sample_sync();
        assert_eq!(s.signable_bytes().unwrap(), s.signable_bytes().unwrap());
    }

    /// §4.1.2: the label, then the deterministic CBOR of the map without
    /// `signature`; the signature itself is not in it, every other field is.
    #[test]
    fn signing_input_is_label_then_message_without_signature() {
        let mut s = sample_sync();
        s.signature = [0x5A; 64];
        let input = s.signable_bytes().unwrap();
        assert!(input.starts_with(FEDERATION_SYNC_SIGNING_LABEL));
        let body = &input[FEDERATION_SYNC_SIGNING_LABEL.len()..];
        let ciborium::Value::Map(entries) = ciborium::from_reader(body).unwrap() else {
            panic!("not a map")
        };
        let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        assert_eq!(
            keys,
            [
                "alg",
                "iblt",
                "scope",
                "sync_id",
                "timestamp",
                "since_timestamp",
                "requested_digests",
                "response_descriptors",
            ]
        );
        // The message's own encoding minus the signature entry, byte for byte.
        let mut full: ciborium::Value = ciborium::from_reader(&s.to_cbor().unwrap()[..]).unwrap();
        let ciborium::Value::Map(e) = &mut full else {
            panic!("not a map")
        };
        e.retain(|(k, _)| k.as_text() != Some("signature"));
        let mut expect = Vec::new();
        ciborium::into_writer(&full, &mut expect).unwrap();
        assert_eq!(body, expect.as_slice());

        // Changing the signature does not change the input.
        s.signature = [0xA5; 64];
        assert_eq!(s.signable_bytes().unwrap(), input);

        let h = sample_heartbeat();
        let hin = h.signable_bytes().unwrap();
        assert!(hin.starts_with(FEDERATION_HEARTBEAT_SIGNING_LABEL));
        let ciborium::Value::Map(entries) =
            ciborium::from_reader(&hin[FEDERATION_HEARTBEAT_SIGNING_LABEL.len()..]).unwrap()
        else {
            panic!("not a map")
        };
        let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        assert_eq!(keys, ["alg", "flags", "counter", "load_hint", "timestamp"]);
    }

    /// MUST-007 / MUST-107: `timestamp` is signed. A message whose timestamp
    /// is moved after signing does not verify.
    #[test]
    fn altering_timestamp_breaks_the_signature() {
        let signer = sk(5);
        let pubkey = signer.verifying_key().to_bytes();
        let mut s = sample_sync();
        s.sign(&signer).unwrap();
        assert!(s.verify(&pubkey).unwrap());
        let mut moved = s.clone();
        moved.timestamp += 1;
        assert!(!moved.verify(&pubkey).unwrap());

        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        assert!(h.verify(&pubkey).unwrap());
        let mut moved = h.clone();
        moved.timestamp += 1;
        assert!(!moved.verify(&pubkey).unwrap());
    }

    #[test]
    fn every_field_is_signed() {
        let signer = sk(6);
        let pubkey = signer.verifying_key().to_bytes();
        let mut s = sample_sync();
        s.sign(&signer).unwrap();
        let sync_mutations: [fn(&mut FederationSync); 8] = [
            |m| m.sync_id[0] ^= 1,
            |m| m.since_timestamp += 1,
            |m| m.iblt.push(0),
            |m| m.scope = SyncScope::DescriptorsAndGossipIds,
            |m| m.requested_digests = None,
            |m| m.requested_digests = Some(vec![[1u8; 32]]),
            |m| m.response_descriptors = Some(vec![]),
            |m| m.timestamp ^= 1,
        ];
        for (i, f) in sync_mutations.iter().enumerate() {
            let mut m = s.clone();
            f(&mut m);
            assert!(!m.verify(&pubkey).unwrap(), "sync mutation {i}");
        }
        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        let hb_mutations: [fn(&mut FederationHeartbeat); 5] = [
            |m| m.counter += 1,
            |m| m.load_hint.circuits += 1,
            |m| m.load_hint.bandwidth_bps += 1,
            |m| m.flags = HeartbeatFlags::READ_ONLY,
            |m| m.timestamp ^= 1,
        ];
        for (i, f) in hb_mutations.iter().enumerate() {
            let mut m = h.clone();
            f(&mut m);
            assert!(!m.verify(&pubkey).unwrap(), "heartbeat mutation {i}");
        }
    }

    /// The encoded keys of a map, in the order they appear.
    fn encoded_keys(bytes: &[u8]) -> Vec<Vec<u8>> {
        let ciborium::Value::Map(entries) = ciborium::from_reader(bytes).unwrap() else {
            panic!("not a map")
        };
        entries
            .iter()
            .map(|(k, _)| {
                let mut b = Vec::new();
                ciborium::into_writer(k, &mut b).unwrap();
                b
            })
            .collect()
    }

    /// MUST-078: the encoder writes deterministic CBOR. Keys are in bytewise
    /// order of their encodings, and decoding then encoding again gives the
    /// same bytes.
    #[test]
    fn encoding_is_deterministic_and_reencodes_identically() {
        let signer = sk(8);
        let mut s = sample_sync();
        s.response_descriptors = Some(vec![entry(vec![7u8; 40])]);
        s.sign(&signer).unwrap();
        let bytes = s.to_cbor().unwrap();
        let keys = encoded_keys(&bytes);
        assert_eq!(keys.len(), 9);
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:02x?}");
        let again = FederationSync::from_cbor(&bytes)
            .unwrap()
            .to_cbor()
            .unwrap();
        assert_eq!(again, bytes);

        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        let bytes = h.to_cbor().unwrap();
        let keys = encoded_keys(&bytes);
        assert_eq!(keys.len(), 6);
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "{keys:02x?}");
        let ciborium::Value::Map(entries) = ciborium::from_reader(&bytes[..]).unwrap() else {
            panic!("not a map")
        };
        let load_hint = &entries
            .iter()
            .find(|(k, _)| k.as_text() == Some("load_hint"))
            .unwrap()
            .1;
        let mut lh = Vec::new();
        ciborium::into_writer(load_hint, &mut lh).unwrap();
        let inner = encoded_keys(&lh);
        assert!(inner.windows(2).all(|w| w[0] < w[1]), "{inner:02x?}");
        let again = FederationHeartbeat::from_cbor(&bytes)
            .unwrap()
            .to_cbor()
            .unwrap();
        assert_eq!(again, bytes);
    }

    #[test]
    fn descriptor_digest_is_labelled_sha256() {
        let blob = [0x42u8; 50];
        let mut h = Sha256::new();
        h.update(b"RCP-008-descriptor-digest-v1");
        h.update(blob);
        let expect: [u8; 32] = h.finalize().into();
        assert_eq!(descriptor_digest(&blob), expect);
        // Not the bare hash: the label separates it from other 32-byte hashes.
        let bare: [u8; 32] = Sha256::digest(blob).into();
        assert_ne!(descriptor_digest(&blob), bare);
    }

    #[test]
    fn federation_sync_sign_verify_roundtrip() {
        let signer = sk(1);
        let pubkey = signer.verifying_key().to_bytes();
        let mut s = sample_sync();
        s.sign(&signer).unwrap();
        assert!(s.verify(&pubkey).unwrap());

        // Tamper with sync_id → signature MUST fail.
        let mut tampered = s.clone();
        tampered.sync_id[0] ^= 0xFF;
        assert!(!tampered.verify(&pubkey).unwrap());
    }

    #[test]
    fn federation_sync_cbor_roundtrip_with_response_blob() {
        let signer = sk(2);
        let pubkey = signer.verifying_key().to_bytes();
        let mut s = sample_sync();
        s.response_descriptors = Some(vec![entry(vec![7u8; 120])]);
        s.sign(&signer).unwrap();
        let bytes = s.to_cbor().unwrap();
        let back = FederationSync::from_cbor(&bytes).unwrap();
        assert_eq!(back.sync_id, s.sync_id);
        assert_eq!(back.iblt, s.iblt);
        assert_eq!(back.response_descriptors, s.response_descriptors);
        assert_eq!(back.signature, s.signature);
        assert!(back.verify(&pubkey).unwrap());
    }

    #[test]
    fn federation_sync_timestamp_window_is_300_seconds() {
        let mut s = sample_sync();
        s.timestamp = 10_000;
        assert!(s.timestamp_fresh(10_000));
        assert!(s.timestamp_fresh(10_000 + 299));
        assert!(s.timestamp_fresh(10_000 - 299));
        assert!(!s.timestamp_fresh(10_000 + 301));
        assert!(!s.timestamp_fresh(10_000 - 301));
    }

    fn sample_heartbeat() -> FederationHeartbeat {
        FederationHeartbeat {
            counter: 42,
            load_hint: LoadHint {
                circuits: 10,
                bandwidth_bps: 1_000_000,
            },
            flags: HeartbeatFlags::ACCEPTING_CIRCUITS,
            timestamp: 1_700_000_000,
            alg: ED25519,
            signature: [0u8; 64],
        }
    }

    #[test]
    fn heartbeat_sign_verify_roundtrip() {
        let signer = sk(3);
        let pubkey = signer.verifying_key().to_bytes();
        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        assert!(h.verify(&pubkey).unwrap());

        // Change the counter → signature must not re-verify.
        let mut tampered = h.clone();
        tampered.counter += 1;
        assert!(!tampered.verify(&pubkey).unwrap());
    }

    #[test]
    fn heartbeat_cbor_roundtrip() {
        let signer = sk(4);
        let mut h = sample_heartbeat();
        h.sign(&signer).unwrap();
        let bytes = h.to_cbor().unwrap();
        let back = FederationHeartbeat::from_cbor(&bytes).unwrap();
        assert_eq!(back.counter, h.counter);
        assert_eq!(back.load_hint, h.load_hint);
        assert_eq!(back.flags, h.flags);
        assert_eq!(back.signature, h.signature);
    }

    #[test]
    fn heartbeat_flags_bit_ops() {
        let mut f = HeartbeatFlags::empty();
        f.insert(HeartbeatFlags::BRIDGE_CAPABLE);
        f.insert(HeartbeatFlags::ACCEPTING_CIRCUITS);
        assert!(f.contains(HeartbeatFlags::BRIDGE_CAPABLE));
        assert!(f.contains(HeartbeatFlags::ACCEPTING_CIRCUITS));
        f.remove(HeartbeatFlags::BRIDGE_CAPABLE);
        assert!(!f.contains(HeartbeatFlags::BRIDGE_CAPABLE));
        assert!(f.contains(HeartbeatFlags::ACCEPTING_CIRCUITS));
    }

    // -- requested_digests encoding (RCP-008 §4.1.1, MUST-103..105) ---------

    /// `text(17) "requested_digests"`, the map key the vector's value follows.
    const REQUESTED_DIGESTS_KEY: &[u8] = b"\x71requested_digests";

    /// The §4.1.1 known-answer value for the digests `01` x 32 and `02` x 32.
    fn kat_value() -> Vec<u8> {
        let mut v = vec![0x82];
        for b in [0x01u8, 0x02] {
            v.extend_from_slice(&[0x58, 0x20]);
            v.extend_from_slice(&[b; 32]);
        }
        v
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// `sample_sync` encoded with its `requested_digests` value replaced by `v`.
    fn sync_with_digests_value(v: ciborium::Value) -> Vec<u8> {
        let mut s = sample_sync();
        s.requested_digests = None;
        let mut value: ciborium::Value =
            ciborium::from_reader(s.to_cbor().unwrap().as_slice()).unwrap();
        let ciborium::Value::Map(entries) = &mut value else {
            panic!("FederationSync is not a map")
        };
        let slot = entries
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("requested_digests"))
            .expect("requested_digests key");
        slot.1 = v;
        let mut out = Vec::new();
        ciborium::into_writer(&value, &mut out).unwrap();
        out
    }

    fn bstr_list(items: impl IntoIterator<Item = Vec<u8>>) -> ciborium::Value {
        ciborium::Value::Array(items.into_iter().map(ciborium::Value::Bytes).collect())
    }

    fn distinct_digest(i: usize) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&(i as u64).to_be_bytes());
        d
    }

    #[test]
    fn requested_digests_roundtrip() {
        for list in [
            None,
            Some(vec![]),
            Some(vec![[1u8; 32], [2u8; 32], [3u8; 32]]),
            Some((0..MAX_REQUESTED_DIGESTS).map(distinct_digest).collect()),
        ] {
            let mut s = sample_sync();
            s.requested_digests = list.clone();
            let back = FederationSync::from_cbor(&s.to_cbor().unwrap()).unwrap();
            assert_eq!(back.requested_digests, list);
        }
    }

    #[test]
    fn requested_digests_known_answer() {
        // RCP-008 §4.1.1 vector: key, then array(2) of two bstr(32).
        let mut s = sample_sync();
        s.requested_digests = Some(vec![[1u8; 32], [2u8; 32]]);
        let bytes = s.to_cbor().unwrap();
        let mut entry = REQUESTED_DIGESTS_KEY.to_vec();
        entry.extend_from_slice(&kat_value());
        assert_eq!(entry.len(), 87);
        assert!(contains(&bytes, &entry), "KAT entry not in {bytes:02x?}");

        s.requested_digests = None;
        let mut null = REQUESTED_DIGESTS_KEY.to_vec();
        null.push(0xf6);
        assert!(contains(&s.to_cbor().unwrap(), &null));

        s.requested_digests = Some(vec![]);
        let mut empty = REQUESTED_DIGESTS_KEY.to_vec();
        empty.push(0x80);
        assert!(contains(&s.to_cbor().unwrap(), &empty));
    }

    #[test]
    fn requested_digests_reject_non_bstr_element() {
        // MUST-103 / MUST-105: the pre-v0.10 form (each digest an array of 32
        // integers) is refused; the same digests as byte strings are taken.
        let as_ints = ciborium::Value::Array(vec![ciborium::Value::Array(
            (0..32)
                .map(|_| ciborium::Value::Integer(1u8.into()))
                .collect(),
        )]);
        assert!(FederationSync::from_cbor(&sync_with_digests_value(as_ints)).is_err());
        let as_text = ciborium::Value::Array(vec![ciborium::Value::Text("x".repeat(32))]);
        assert!(FederationSync::from_cbor(&sync_with_digests_value(as_text)).is_err());
        let not_array = ciborium::Value::Bytes(vec![1u8; 32]);
        assert!(FederationSync::from_cbor(&sync_with_digests_value(not_array)).is_err());

        let ok = FederationSync::from_cbor(&sync_with_digests_value(bstr_list([vec![1u8; 32]])))
            .unwrap();
        assert_eq!(ok.requested_digests, Some(vec![[1u8; 32]]));
    }

    #[test]
    fn requested_digests_reject_wrong_length() {
        for len in [0usize, 16, 31, 33, 64] {
            let bytes = sync_with_digests_value(bstr_list([vec![1u8; 32], vec![2u8; len]]));
            assert!(
                FederationSync::from_cbor(&bytes).is_err(),
                "a {len}-byte digest must be refused"
            );
        }
        let bytes = sync_with_digests_value(bstr_list([vec![1u8; 32], vec![2u8; 32]]));
        assert_eq!(
            FederationSync::from_cbor(&bytes).unwrap().requested_digests,
            Some(vec![[1u8; 32], [2u8; 32]])
        );
    }

    #[test]
    fn requested_digests_reject_over_limit() {
        // MUST-104: at most 500. A sender cannot encode 501 ...
        let mut s = sample_sync();
        s.requested_digests = Some((0..=MAX_REQUESTED_DIGESTS).map(distinct_digest).collect());
        assert!(s.to_cbor().is_err());
        // ... and a receiver refuses 501 rather than answering the first 500.
        let over = sync_with_digests_value(bstr_list(
            (0..=MAX_REQUESTED_DIGESTS).map(|i| distinct_digest(i).to_vec()),
        ));
        assert!(FederationSync::from_cbor(&over).is_err());
        let at = sync_with_digests_value(bstr_list(
            (0..MAX_REQUESTED_DIGESTS).map(|i| distinct_digest(i).to_vec()),
        ));
        assert_eq!(
            FederationSync::from_cbor(&at)
                .unwrap()
                .requested_digests
                .map(|l| l.len()),
            Some(MAX_REQUESTED_DIGESTS)
        );
    }

    #[test]
    fn requested_digests_reject_duplicate() {
        let mut s = sample_sync();
        s.requested_digests = Some(vec![[1u8; 32], [2u8; 32], [1u8; 32]]);
        assert!(s.to_cbor().is_err());
        let dup = sync_with_digests_value(bstr_list([vec![1u8; 32], vec![2u8; 32], vec![1u8; 32]]));
        assert!(FederationSync::from_cbor(&dup).is_err());
        let distinct =
            sync_with_digests_value(bstr_list([vec![1u8; 32], vec![2u8; 32], vec![3u8; 32]]));
        assert!(FederationSync::from_cbor(&distinct).is_ok());
    }

    #[test]
    fn byte_fields_reject_integer_arrays() {
        // MUST-103 for the other byte fields: each is a bstr on the wire, and
        // the same bytes as an array of integers are refused.
        let mut s = sample_sync();
        s.response_descriptors = Some(vec![entry(vec![7u8; 4])]);
        let mut h = sample_heartbeat();
        h.signature = [9u8; 64];
        let ints = |b: &[u8]| {
            ciborium::Value::Array(
                b.iter()
                    .map(|x| ciborium::Value::Integer((*x).into()))
                    .collect(),
            )
        };
        let replaced = |bytes: Vec<u8>, key: &str, v: ciborium::Value| {
            let mut value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
            let ciborium::Value::Map(entries) = &mut value else {
                panic!("not a map")
            };
            let slot = entries
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some(key))
                .unwrap();
            assert!(slot.1.is_bytes() || slot.1.is_array(), "{key}");
            slot.1 = v;
            let mut out = Vec::new();
            ciborium::into_writer(&value, &mut out).unwrap();
            out
        };
        let sync_bytes = s.to_cbor().unwrap();
        for (key, v) in [
            ("sync_id", ints(&s.sync_id)),
            ("iblt", ints(&s.iblt)),
            ("signature", ints(&s.signature)),
            (
                "response_descriptors",
                ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                    (ciborium::Value::Text("descriptor".into()), ints(&[7u8; 4])),
                    (
                        ciborium::Value::Text("endorsements".into()),
                        ciborium::Value::Array(vec![]),
                    ),
                ])]),
            ),
            (
                "response_descriptors",
                ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("descriptor".into()),
                        ciborium::Value::Bytes(vec![7u8; 4]),
                    ),
                    (
                        ciborium::Value::Text("endorsements".into()),
                        ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                            (
                                ciborium::Value::Text("authority_pubkey".into()),
                                ints(&[0xA1; 32]),
                            ),
                            (
                                ciborium::Value::Text("signature".into()),
                                ciborium::Value::Bytes(vec![0xA2; 64]),
                            ),
                        ])]),
                    ),
                ])]),
            ),
            // MUST-108: an entry is the map, not the bare descriptor bytes.
            (
                "response_descriptors",
                ciborium::Value::Array(vec![ciborium::Value::Bytes(vec![7u8; 4])]),
            ),
        ] {
            let bytes = replaced(sync_bytes.clone(), key, v);
            assert!(FederationSync::from_cbor(&bytes).is_err(), "{key}");
        }
        let hb = replaced(h.to_cbor().unwrap(), "signature", ints(&h.signature));
        assert!(FederationHeartbeat::from_cbor(&hb).is_err());

        // And the encoder writes them as byte strings.
        let back = FederationSync::from_cbor(&sync_bytes).unwrap();
        assert_eq!(back.response_descriptors, s.response_descriptors);
        assert_eq!(
            FederationHeartbeat::from_cbor(&h.to_cbor().unwrap())
                .unwrap()
                .signature,
            h.signature
        );
    }

    /// `bytes` (a CBOR map) with `edit` applied to its entries.
    fn edited(
        bytes: &[u8],
        edit: impl FnOnce(&mut Vec<(ciborium::Value, ciborium::Value)>),
    ) -> Vec<u8> {
        let mut value: ciborium::Value = ciborium::from_reader(bytes).unwrap();
        let ciborium::Value::Map(entries) = &mut value else {
            panic!("not a map")
        };
        edit(entries);
        let mut out = Vec::new();
        ciborium::into_writer(&value, &mut out).unwrap();
        out
    }

    fn extra_key(entries: &mut Vec<(ciborium::Value, ciborium::Value)>) {
        entries.push((ciborium::Value::Text("zz_extension".into()), 0u8.into()));
    }

    /// MUST-112: an unknown key, at the top or in a nested map, is refused,
    /// and so is a missing one (a null value is not a missing key).
    #[test]
    fn unknown_and_missing_keys_are_refused() {
        let mut s = sample_sync();
        s.response_descriptors = Some(vec![entry(vec![7u8; 4])]);
        let sync = s.to_cbor().unwrap();
        assert!(FederationSync::from_cbor(&sync).is_ok());
        assert!(FederationSync::from_cbor(&edited(&sync, extra_key)).is_err());
        for key in [
            "requested_digests",
            "response_descriptors",
            "timestamp",
            "alg",
        ] {
            let without = edited(&sync, |e| e.retain(|(k, _)| k.as_text() != Some(key)));
            assert!(FederationSync::from_cbor(&without).is_err(), "{key}");
        }
        // An extra key inside a response entry or inside an endorsement.
        let nested = edited(&sync, |e| {
            let (_, v) = e
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("response_descriptors"))
                .unwrap();
            let ciborium::Value::Array(items) = v else {
                panic!("not an array")
            };
            let ciborium::Value::Map(entry) = &mut items[0] else {
                panic!("not a map")
            };
            extra_key(entry);
        });
        assert!(FederationSync::from_cbor(&nested).is_err());
        let in_endorsement = edited(&sync, |e| {
            let (_, v) = e
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("response_descriptors"))
                .unwrap();
            let ciborium::Value::Array(items) = v else {
                panic!("not an array")
            };
            let ciborium::Value::Map(entry) = &mut items[0] else {
                panic!("not a map")
            };
            let (_, ends) = entry
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("endorsements"))
                .unwrap();
            let ciborium::Value::Array(ends) = ends else {
                panic!("not an array")
            };
            let ciborium::Value::Map(end) = &mut ends[0] else {
                panic!("not a map")
            };
            extra_key(end);
        });
        assert!(FederationSync::from_cbor(&in_endorsement).is_err());

        let hb = sample_heartbeat().to_cbor().unwrap();
        assert!(FederationHeartbeat::from_cbor(&hb).is_ok());
        assert!(FederationHeartbeat::from_cbor(&edited(&hb, extra_key)).is_err());
        let in_load_hint = edited(&hb, |e| {
            let (_, v) = e
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("load_hint"))
                .unwrap();
            let ciborium::Value::Map(lh) = v else {
                panic!("not a map")
            };
            extra_key(lh);
        });
        assert!(FederationHeartbeat::from_cbor(&in_load_hint).is_err());

        let ann = sample_announcement().to_cbor().unwrap();
        assert!(BridgeAnnouncement::from_cbor(&ann).is_ok());
        assert!(BridgeAnnouncement::from_cbor(&edited(&ann, extra_key)).is_err());
        let in_descriptor = edited(&ann, |e| {
            let (_, v) = e
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("bridge_descriptor"))
                .unwrap();
            let ciborium::Value::Map(d) = v else {
                panic!("not a map")
            };
            extra_key(d);
        });
        assert!(BridgeAnnouncement::from_cbor(&in_descriptor).is_err());
    }

    fn sample_announcement() -> BridgeAnnouncement {
        let key = sk(9);
        let identity_key = key.verifying_key().to_bytes();
        let mut args = std::collections::BTreeMap::new();
        args.insert("addr".to_string(), "198.51.100.9:443".to_string());
        let mut d = BridgeDescriptor {
            peer_id: Sha256::digest(identity_key).into(),
            transports: vec![PluggableTransport {
                id: "direct_tls".into(),
                args,
            }],
            public_keys: PublicKeyBundle {
                alg: ED25519,
                identity_key,
                x25519_key: [0x55; 32],
            },
            capabilities: 1,
            issued_at: 1_800_000_000,
            signature: [0u8; 64],
        };
        d.sign(&key).unwrap();
        let mut a = BridgeAnnouncement {
            bridge_descriptor: d,
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_000 + 86_400,
            distribution_token: [0x66; 32],
            signature: [0u8; 64],
        };
        a.sign(&key).unwrap();
        a
    }

    /// MUST-110 / MUST-111: both signatures cover every other field, and the
    /// key is the one whose hash is `peer_id`.
    #[test]
    fn bridge_signatures_cover_every_field() {
        let a = sample_announcement();
        assert!(a.verify());
        assert!(a.accept(1_800_000_100));
        let back = BridgeAnnouncement::from_cbor(&a.to_cbor().unwrap()).unwrap();
        assert_eq!(back, a);
        assert!(back.verify());

        let mutations: [fn(&mut BridgeAnnouncement); 11] = [
            |a| a.issued_at += 1,
            |a| a.expires_at -= 1,
            |a| a.distribution_token[0] ^= 1,
            |a| a.bridge_descriptor.peer_id[0] ^= 1,
            |a| a.bridge_descriptor.transports[0].id = "obfs".into(),
            |a| {
                a.bridge_descriptor.transports[0]
                    .args
                    .insert("addr".into(), "203.0.113.1:443".into());
            },
            |a| a.bridge_descriptor.public_keys.x25519_key[0] ^= 1,
            |a| a.bridge_descriptor.capabilities ^= 1,
            |a| a.bridge_descriptor.issued_at += 1,
            |a| a.bridge_descriptor.signature[0] ^= 1,
            |a| a.signature[0] ^= 1,
        ];
        for (i, m) in mutations.iter().enumerate() {
            let mut x = a.clone();
            m(&mut x);
            assert!(!x.verify(), "mutation {i}");
        }

        // Re-signed by another key: peer_id no longer matches it.
        let other = sk(10);
        let mut x = a.clone();
        x.bridge_descriptor.public_keys.identity_key = other.verifying_key().to_bytes();
        x.bridge_descriptor.sign(&other).unwrap();
        x.sign(&other).unwrap();
        assert!(!x.verify());
        x.bridge_descriptor.peer_id = Sha256::digest(other.verifying_key().to_bytes()).into();
        x.bridge_descriptor.sign(&other).unwrap();
        x.sign(&other).unwrap();
        assert!(x.verify());

        // No transport, or one with an id outside the registry grammar.
        let key = sk(9);
        for bad in [None, Some("Direct-TLS"), Some(""), Some(&*"a".repeat(33))] {
            let mut x = a.clone();
            match bad {
                None => x.bridge_descriptor.transports.clear(),
                Some(id) => x.bridge_descriptor.transports[0].id = id.into(),
            }
            x.bridge_descriptor.sign(&key).unwrap();
            x.sign(&key).unwrap();
            assert!(!x.verify(), "{bad:?}");
        }
    }

    #[test]
    fn bridge_announcement_lifetime() {
        let a = sample_announcement();
        assert!(a.validity_ok(a.expires_at));
        assert!(!a.validity_ok(a.expires_at + 1));
        let key = sk(9);
        let mut long = a.clone();
        long.expires_at = long.issued_at + BRIDGE_ANNOUNCEMENT_MAX_VALIDITY_SECS + 1;
        long.sign(&key).unwrap();
        assert!(long.verify());
        assert!(!long.accept(long.issued_at));
    }

    #[test]
    fn sync_scope_roundtrip() {
        assert_eq!(
            SyncScope::from_u8(SyncScope::DescriptorsOnly as u8),
            Some(SyncScope::DescriptorsOnly)
        );
        assert_eq!(
            SyncScope::from_u8(SyncScope::DescriptorsAndGossipIds as u8),
            Some(SyncScope::DescriptorsAndGossipIds)
        );
        assert_eq!(SyncScope::from_u8(0x99), None);
    }
}
