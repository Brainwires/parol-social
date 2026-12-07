//! Federation wire-type registry and payload structs (PNP-008 §4).
//!
//! Codes `0x06 FederationSync`, `0x07 FederationHeartbeat`, and
//! `0x08 BridgeAnnouncement` are confined to federation links (§5) or
//! out-of-band bridge channels (§9). Per **PNP-008-MUST-004** they MUST NOT
//! be emitted on the public gossip mesh defined in PNP-005 — for that reason
//! these codes live in a distinct enum from [`crate::gossip::GossipPayloadType`].
//!
//! ## Descriptor opacity
//!
//! `RelayDescriptor` is defined in `parolnet-relay`, which depends on this
//! crate. To keep the layering acyclic, `FederationSync::response_descriptors`
//! carries each descriptor as a CBOR byte blob (`serde_bytes::ByteBuf`); the
//! receiver decodes each blob with `ciborium` before validating. The blobs are
//! included in the signing input verbatim so two valid encodings of the same
//! descriptor are never treated as equivalent under the outer signature
//! (deterministic-CBOR invariance is the descriptor's own responsibility per
//! PNP-008-MUST-001).
//!
//! ## Encoding and signatures (PNP-008 §4.1.1, §4.1.2)
//!
//! `to_cbor` writes the deterministic CBOR of RFC 8949 §4.2.1
//! ([`crate::det_cbor`]). A message's signature is Ed25519 over its signing
//! input: an ASCII label, then the deterministic CBOR of the message's map
//! without the `signature` entry, so every other field, `timestamp` included,
//! is covered (PNP-008-MUST-007, MUST-107).
//!
//! All values here are spec-normative constants, not implementation choices.

use crate::ProtocolError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Label that begins a `FederationSync`'s signing input (PNP-008 §4.1.2,
/// PNP-008-MUST-007).
pub const FEDERATION_SYNC_SIGNING_LABEL: &[u8] = b"PNP-008-federation-sync-v1";

/// Label that begins a `FederationHeartbeat`'s signing input (PNP-008 §4.1.2,
/// PNP-008-MUST-107).
pub const FEDERATION_HEARTBEAT_SIGNING_LABEL: &[u8] = b"PNP-008-federation-heartbeat-v1";

/// Label of the descriptor digest (PNP-008 §4.1.1, PNP-008-MUST-106).
pub const DESCRIPTOR_DIGEST_LABEL: &[u8] = b"PNP-008-descriptor-digest-v1";

/// The digest of a relay descriptor, as `requested_digests` and the IBLT carry
/// it (PNP-008-MUST-106): `SHA-256(DESCRIPTOR_DIGEST_LABEL || descriptor_cbor)`,
/// where `descriptor_cbor` is the descriptor's deterministic CBOR, the relay's
/// own signature included and no endorsement (the bytes PNP-008-MUST-002
/// endorses and a `response_descriptors` entry carries).
pub fn descriptor_digest(descriptor_cbor: &[u8]) -> [u8; DESCRIPTOR_DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(DESCRIPTOR_DIGEST_LABEL);
    h.update(descriptor_cbor);
    h.finalize().into()
}

/// `label || det_cbor(message without its "signature" entry)` (PNP-008 §4.1.2).
fn signing_input<T: Serialize>(label: &[u8], message: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut value = ciborium::Value::serialized(message)
        .map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    let ciborium::Value::Map(entries) = &mut value else {
        return Err(ProtocolError::CborEncode(
            "a federation message is not a CBOR map".into(),
        ));
    };
    entries.retain(|(k, _)| k.as_text() != Some("signature"));
    let mut out = label.to_vec();
    out.extend_from_slice(&crate::det_cbor::to_deterministic_cbor(&value)?);
    Ok(out)
}

/// Federation payload types (PNP-008 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FederationPayloadType {
    /// IBLT-encoded descriptor-set summary + delta request (PNP-008 §4.1).
    FederationSync = 0x06,
    /// Liveness probe with monotonic counter (PNP-008 §4.2).
    FederationHeartbeat = 0x07,
    /// Out-of-band bridge descriptor delivery; never gossiped (PNP-008 §4.3).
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
    /// (PNP-008 §5) vs. an out-of-band bridge channel (§9).
    pub fn is_federation_link_ok(self) -> bool {
        matches!(self, Self::FederationSync | Self::FederationHeartbeat)
    }
}

/// Heartbeat minimum emit cadence (PNP-008-MUST-011).
pub const HEARTBEAT_MIN_INTERVAL_SECS: u64 = 60;

/// Receiver silence threshold before peer is considered unreachable
/// (PNP-008-MUST-011).
pub const HEARTBEAT_UNREACHABLE_SECS: u64 = 180;

/// Per-peer cap on descriptor deliveries per minute (PNP-008-MUST-022).
pub const RATE_LIMIT_DESCRIPTORS_PER_MIN: u32 = 100;

/// Per-peer cap on FederationSync initiations per hour (PNP-008-MUST-022).
pub const RATE_LIMIT_SYNC_INITS_PER_HOUR: u32 = 10;

/// Replay-protection window on sync_id (PNP-008-MUST-006).
pub const SYNC_ID_REPLAY_WINDOW_SECS: u64 = 300;

/// Max clock skew accepted on federation messages (PNP-008-MUST-008).
pub const FEDERATION_MAX_CLOCK_SKEW_SECS: i64 = 300;

/// BridgeAnnouncement maximum validity window (PNP-008-MUST-013).
pub const BRIDGE_ANNOUNCEMENT_MAX_VALIDITY_SECS: u64 = 7 * 86400;

/// Length of one descriptor digest in `FederationSync::requested_digests`
/// (`bstr .size 32`, PNP-008-MUST-104).
pub const DESCRIPTOR_DIGEST_LEN: usize = 32;

/// Most digests one `FederationSync` may request (PNP-008-MUST-104).
pub const MAX_REQUESTED_DIGESTS: usize = 500;

/// Scope of a `FederationSync` (PNP-008 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SyncScope {
    /// Sync only relay descriptors (the default; PNP-008 §4.1).
    DescriptorsOnly = 0x00,
    /// Sync descriptors plus recent gossip IDs. Reserved for partition-healing
    /// replay-suppression per PNP-008 §6.3 / §10.3.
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

/// Bitflags in `FederationHeartbeat::flags` (PNP-008 §4.2).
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

/// Advertised load from a federation peer (PNP-008 §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadHint {
    /// Number of active circuits on the sender.
    pub circuits: u32,
    /// Averaged bandwidth in bytes/sec over the last 60 s (SHOULD-002).
    pub bandwidth_bps: u64,
}

/// `FederationSync` payload (PNP-008 §4.1).
///
/// `response_descriptors` carries each relay descriptor as a CBOR byte blob
/// (see module docs). Receivers decode each blob independently and run it
/// through §6.3 validation before storing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FederationSync {
    /// 128-bit cryptographically random request correlation ID
    /// (PNP-008-MUST-006).
    #[serde(with = "serde_bytes_array_16")]
    pub sync_id: [u8; 16],
    /// Only descriptors with `timestamp >= since_timestamp` are summarized.
    pub since_timestamp: u64,
    /// Serialized IBLT of locally known descriptor digests
    /// (PNP-008 §6.2 / [`crate::BUCKET_SIZES`] does not apply here).
    #[serde(
        serialize_with = "serde_bytes::serialize",
        deserialize_with = "strict_bstr::vec"
    )]
    pub iblt: Vec<u8>,
    /// Scope of this sync.
    pub scope: SyncScope,
    /// Explicit digest fetch list after IBLT decode (PNP-008-MUST-009).
    ///
    /// On the wire `[* bstr .size 32] / null`, at most
    /// [`MAX_REQUESTED_DIGESTS`] entries, no two equal (PNP-008-MUST-104).
    /// Encoding a list that breaks this fails; decoding one fails too, so a
    /// receiver never answers part of it (PNP-008-MUST-105).
    #[serde(default, with = "digest_list")]
    pub requested_digests: Option<Vec<[u8; 32]>>,
    /// Descriptors returned in response to `requested_digests`; each entry is
    /// a deterministic-CBOR-encoded RelayDescriptor.
    #[serde(default, deserialize_with = "strict_bstr::opt_vec_buf")]
    pub response_descriptors: Option<Vec<serde_bytes::ByteBuf>>,
    /// Emission timestamp (Unix seconds). Must satisfy PNP-008-MUST-008.
    pub timestamp: u64,
    /// Ed25519 signature by the sender's relay identity key over
    /// [`Self::signable_bytes`], which covers every other field.
    /// PNP-008-MUST-007.
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// `FederationHeartbeat` payload (PNP-008 §4.2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FederationHeartbeat {
    /// Monotonically increasing counter per sender (PNP-008-MUST-010).
    pub counter: u64,
    /// Averaged load hint (SHOULD-002).
    pub load_hint: LoadHint,
    /// Capability bits.
    pub flags: HeartbeatFlags,
    /// Emission timestamp (Unix seconds). Must satisfy PNP-008-MUST-008.
    pub timestamp: u64,
    /// Ed25519 signature by the sender's relay identity key over
    /// [`Self::signable_bytes`], which covers every other field.
    /// PNP-008-MUST-107.
    #[serde(with = "sig64")]
    pub signature: [u8; 64],
}

/// Byte fields that accept a CBOR byte string (major type 2) and nothing else
/// (PNP-008-MUST-103).
///
/// `serde_bytes` and serde's `[u8; N]` both also take an array of integers
/// (ciborium hands it to the visitor's `visit_seq`), and ciborium gives a byte
/// string to an array visitor too; the visitor here has no `visit_seq`, so an
/// array is refused.
mod strict_bstr {
    use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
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

    /// `[* bstr] / null`.
    pub fn opt_vec_buf<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<serde_bytes::ByteBuf>>, D::Error> {
        struct ListVisitor;
        impl<'de> Visitor<'de> for ListVisitor {
            type Value = Vec<serde_bytes::ByteBuf>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an array of CBOR byte strings")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(Bstr(b)) = seq.next_element()? {
                    out.push(serde_bytes::ByteBuf::from(b));
                }
                Ok(out)
            }
        }
        struct List(Vec<serde_bytes::ByteBuf>);
        impl<'de> Deserialize<'de> for List {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_seq(ListVisitor).map(List)
            }
        }
        Ok(Option::<List>::deserialize(d)?.map(|l| l.0))
    }
}

/// `FederationSync::requested_digests`: `[* bstr .size 32] / null`, at most
/// [`MAX_REQUESTED_DIGESTS`] entries, no two equal (PNP-008-MUST-103,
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
    /// The signing input (PNP-008 §4.1.2): [`FEDERATION_SYNC_SIGNING_LABEL`],
    /// then the deterministic CBOR of this message's map without its
    /// `signature` entry. Every other field, `timestamp` included, is covered
    /// (PNP-008-MUST-007). Fails when the message cannot be encoded (a
    /// `requested_digests` that breaks PNP-008-MUST-104).
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(FEDERATION_SYNC_SIGNING_LABEL, self)
    }

    /// Sign this payload in place with `signing_key`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.signature = signing_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    /// Verify the signature against `public_key`.
    pub fn verify(&self, public_key: &[u8; 32]) -> Result<bool, ProtocolError> {
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|e| ProtocolError::CborDecode(format!("bad pubkey: {e}")))?;
        let sig = Signature::from_bytes(&self.signature);
        Ok(vk.verify(&self.signable_bytes()?, &sig).is_ok())
    }

    /// PNP-008-MUST-008: within ±`FEDERATION_MAX_CLOCK_SKEW_SECS` of `now`.
    pub fn timestamp_fresh(&self, now: u64) -> bool {
        let skew = FEDERATION_MAX_CLOCK_SKEW_SECS as u64;
        self.timestamp.abs_diff(now) <= skew
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1; PNP-008-MUST-078).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::det_cbor::to_deterministic_cbor(self)
    }

    /// CBOR decode.
    pub fn from_cbor(data: &[u8]) -> Result<Self, ProtocolError> {
        ciborium::from_reader(data).map_err(|e| ProtocolError::CborDecode(format!("{e}")))
    }
}

impl FederationHeartbeat {
    /// The signing input (PNP-008 §4.1.2):
    /// [`FEDERATION_HEARTBEAT_SIGNING_LABEL`], then the deterministic CBOR of
    /// this message's map without its `signature` entry (PNP-008-MUST-107).
    pub fn signable_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        signing_input(FEDERATION_HEARTBEAT_SIGNING_LABEL, self)
    }

    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.signature = signing_key.sign(&self.signable_bytes()?).to_bytes();
        Ok(())
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<bool, ProtocolError> {
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|e| ProtocolError::CborDecode(format!("bad pubkey: {e}")))?;
        let sig = Signature::from_bytes(&self.signature);
        Ok(vk.verify(&self.signable_bytes()?, &sig).is_ok())
    }

    pub fn timestamp_fresh(&self, now: u64) -> bool {
        let skew = FEDERATION_MAX_CLOCK_SKEW_SECS as u64;
        self.timestamp.abs_diff(now) <= skew
    }

    /// Deterministic CBOR encode (RFC 8949 §4.2.1; PNP-008-MUST-078).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::det_cbor::to_deterministic_cbor(self)
    }

    pub fn from_cbor(data: &[u8]) -> Result<Self, ProtocolError> {
        ciborium::from_reader(data).map_err(|e| ProtocolError::CborDecode(format!("{e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_spec_table() {
        // PNP-008 §4 table — these codes are on-the-wire normative.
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
        // Gossip codes from PNP-005 must not round-trip as federation codes.
        assert_eq!(FederationPayloadType::from_u8(0x01), None);
        assert_eq!(FederationPayloadType::from_u8(0x05), None);
        assert_eq!(FederationPayloadType::from_u8(0x09), None);
    }

    #[test]
    fn federation_codes_disjoint_from_gossip() {
        // PNP-008-MUST-004: 0x06..=0x08 must not be emitted on the PNP-005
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

    fn sample_sync() -> FederationSync {
        FederationSync {
            sync_id: [0xAA; 16],
            since_timestamp: 1_700_000_000,
            iblt: vec![0u8; 64],
            scope: SyncScope::DescriptorsOnly,
            requested_digests: Some(vec![[1u8; 32], [2u8; 32]]),
            response_descriptors: None,
            timestamp: 1_700_000_100,
            signature: [0u8; 64],
        }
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
        assert_eq!(keys, ["flags", "counter", "load_hint", "timestamp"]);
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
        s.response_descriptors = Some(vec![serde_bytes::ByteBuf::from(vec![7u8; 40])]);
        s.sign(&signer).unwrap();
        let bytes = s.to_cbor().unwrap();
        let keys = encoded_keys(&bytes);
        assert_eq!(keys.len(), 8);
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
        assert_eq!(keys.len(), 5);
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
        h.update(b"PNP-008-descriptor-digest-v1");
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
        s.response_descriptors = Some(vec![serde_bytes::ByteBuf::from(vec![7u8; 120])]);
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

    // -- requested_digests encoding (PNP-008 §4.1.1, MUST-103..105) ---------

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
        // PNP-008 §4.1.1 vector: key, then array(2) of two bstr(32).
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
        s.response_descriptors = Some(vec![serde_bytes::ByteBuf::from(vec![7u8; 4])]);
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
                ciborium::Value::Array(vec![ints(&[7u8; 4])]),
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
