//! Property tests over the decoders that take peer- or relay-controlled bytes (testing audit
//! P1.1): arbitrary bytes never panic a decoder, and a value that decodes re-encodes to bytes
//! that decode to the same re-encoding (the decoder and the encoder agree on what the bytes
//! mean). The valid-value round trips start from structured values, since random bytes
//! almost never decode.

use proptest::prelude::*;
use rtci_chat_crypto::device::DeviceCertificate;
use rtci_chat_crypto::{DeviceKeyPair, IdentityKeyPair};
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::base45;
use rtci_chat_protocol::channel_binding::ChannelBinding;
use rtci_chat_protocol::codec::{decode_header, encode_header};
use rtci_chat_protocol::device::{
    DeviceEntry, DeviceList, LinkBundle, LinkPayload, decode_device_certificate, decode_link_code,
    encode_device_certificate, encode_link_code,
};
use rtci_chat_protocol::envelope::{CleartextHeader, decode_ratchet_header, encode_ratchet_header};
use rtci_chat_protocol::federation::{BridgeAnnouncement, FederationHeartbeat, FederationSync};
use rtci_chat_protocol::gossip::{GossipEnvelope, PeerAnnouncement, RelayDescriptorGossip};
use rtci_chat_protocol::prekey::{WireHandshakeInit, WirePreKeyBundle};
use rtci_chat_protocol::relay_auth::PeersAuthorization;
use rtci_chat_protocol::shaping::TrafficProfile;

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..512)
}

/// A CBOR-looking prefix in front of random bytes: a map or array header, so that the
/// decoders get past the first byte more often than with uniform noise.
fn cbor_ish() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![
            Just(vec![0xa0u8]),
            Just(vec![0xa5]),
            Just(vec![0xa8]),
            Just(vec![0x83]),
            Just(vec![0x88]),
            Just(vec![0xbf]),
            Just(vec![0x9f]),
            Just(vec![]),
        ],
        bytes(),
    )
        .prop_map(|(head, mut tail)| {
            let mut v = head;
            v.append(&mut tail);
            v
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// No decoder panics on arbitrary input.
    #[test]
    fn decoders_never_panic(b in cbor_ish()) {
        let _ = decode_header(&b);
        let _ = decode_ratchet_header(&b);
        let _ = WirePreKeyBundle::from_cbor(&b).and_then(|w| w.into_kind());
        let _ = WireHandshakeInit::from_cbor(&b).and_then(|w| w.pq().map(|_| ()));
        let _ = WireHandshakeInit::from_cbor(&b).map(|w| w.x3dh_header());
        let _ = decode_device_certificate(&b);
        let _ = DeviceList::from_cbor(&b);
        let _ = LinkBundle::from_cbor(&b);
        let _ = FederationSync::from_cbor(&b);
        let _ = FederationHeartbeat::from_cbor(&b);
        let _ = BridgeAnnouncement::from_cbor(&b);
        let _ = GossipEnvelope::from_cbor(&b);
        let _ = GossipEnvelope::decode_unvalidated(&b);
        let _ = RelayDescriptorGossip::from_cbor(&b);
        let _ = PeerAnnouncement::from_cbor(&b);
        let _ = ChannelBinding::decode(&b);
        let _ = TrafficProfile::from_cbor(&b);
        let text = String::from_utf8_lossy(&b).into_owned();
        let _ = base45::decode(&text);
        let _ = decode_link_code(&text);
        let _ = PeersAuthorization::parse_header(&text);
    }

    /// base45: every byte string round-trips, and the decoder refuses what the encoder
    /// never writes (a lower-case letter) rather than guessing.
    #[test]
    fn base45_round_trips(b in bytes()) {
        let text = base45::encode(&b);
        prop_assert_eq!(base45::decode(&text).unwrap(), b);
        if !text.is_empty() {
            let lower = text.to_ascii_lowercase();
            if lower != text {
                prop_assert!(base45::decode(&lower).is_err());
            }
        }
    }

    /// The cleartext header (RCP-001 §3.2) in both shapes (with and without
    /// `dest_device_id`): encode, decode, re-encode gives the same bytes. The version is 1:
    /// the decoder refuses every other (RCP-001-MUST-002), which `other_versions_are_refused`
    /// checks.
    #[test]
    fn cleartext_header_round_trips(
        version in Just(1u8), msg_type in any::<u8>(), dest in any::<[u8; 32]>(),
        id in any::<[u8; 16]>(), ts in any::<u64>(), ttl in any::<u16>(),
        hint in proptest::option::of(any::<[u8; 32]>()),
        device in proptest::option::of(any::<[u8; 32]>()),
    ) {
        let h = CleartextHeader {
            version,
            msg_type,
            dest_peer_id: PeerId(dest),
            message_id: id,
            timestamp: ts,
            ttl_and_hops: ttl,
            source_hint: hint.map(PeerId),
            dest_device_id: device,
        };
        let bytes = encode_header(&h).unwrap();
        let back = decode_header(&bytes).unwrap();
        prop_assert_eq!(encode_header(&back).unwrap(), bytes);
        prop_assert_eq!(back.dest_device_id, device);
        prop_assert_eq!(back.source_hint.map(|p| p.0), hint);
    }

    /// The ratchet header (RCP-002 §5.7, RCP-015 §5) without post-quantum fields.
    #[test]
    fn ratchet_header_round_trips(rk in any::<[u8; 32]>(), pn in 0u32..(1 << 24), n in 0u32..(1 << 24)) {
        let h = rtci_chat_crypto::RatchetHeader {
            ratchet_key: rk,
            previous_chain_length: pn,
            message_number: n,
            pq: None,
        };
        let bytes = encode_ratchet_header(&h).unwrap();
        let back = decode_ratchet_header(&bytes).unwrap();
        prop_assert_eq!(encode_ratchet_header(&back).unwrap(), bytes);
        prop_assert_eq!(back.ratchet_key, rk);
        prop_assert_eq!((back.previous_chain_length, back.message_number), (pn, n));
    }

    /// Device certificates and lists (RCP-014 §3.2, §3.3) from random keys and labels.
    #[test]
    fn device_certificate_and_list_round_trip(
        ak_seed in any::<[u8; 32]>(), dk_seeds in proptest::collection::vec(any::<[u8; 32]>(), 1..4),
        created in any::<u64>(), label in proptest::option::of("[a-zA-Z0-9 ]{1,64}"),
    ) {
        let ak = IdentityKeyPair::from_secret_bytes(&ak_seed);
        let mut entries = Vec::new();
        for (i, seed) in dk_seeds.iter().enumerate() {
            let dk = DeviceKeyPair::from_secret_bytes(seed);
            let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);
            let bytes = encode_device_certificate(&cert).unwrap();
            prop_assert_eq!(decode_device_certificate(&bytes).unwrap(), cert);
            entries.push(DeviceEntry::new(dk.public_key_bytes(), label.clone(), created, i == 0));
        }
        // Distinct keys only (a repeated seed gives a repeated id, which no list may have).
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        entries.dedup_by(|a, b| a.id == b.id);
        let list = DeviceList::issue(&ak, 1, created, None, None, entries).unwrap();
        let bytes = list.to_cbor().unwrap();
        let back = DeviceList::from_cbor(&bytes).unwrap();
        prop_assert_eq!(&back, &list);
        prop_assert_eq!(back.to_cbor().unwrap(), bytes);
        back.verify(&ak.public_key_bytes()).unwrap();
    }

    /// The link code (RCP-014 §6.1): payload, text, payload. `net` is one of the three the
    /// specification defines (0x01 internet relay, 0x02 LAN, 0x03 Bluetooth); the decoder
    /// refuses any other.
    #[test]
    fn link_code_round_trips(
        dk in any::<[u8; 32]>(), ls in any::<[u8; 32]>(), now in 0u64..(1u64 << 40), net in 1u8..=3,
        // Only canonical relay names (`RelayName`: dot-separated non-empty labels of
        // a-z 0-9 - _, a port 1..=65535 without leading zeros); others are refused.
        relay in proptest::option::of(
            ("[a-z0-9_-]{1,15}(\\.[a-z0-9_-]{1,15}){0,3}", 1u16..=65535)
                .prop_map(|(host, port)| format!("{host}:{port}")),
        ),
    ) {
        let payload = LinkPayload::new(dk, rtci_chat_crypto::link::LinkSeed(ls), relay, now, net);
        let text = encode_link_code(&payload).unwrap();
        let back = decode_link_code(&text).unwrap();
        prop_assert_eq!(back, payload);
    }

    /// The channel binding (RCP-001 §10.5.1): the decoder canonicalises (normalised,
    /// sorted, no duplicates), so a canonical binding round-trips as it is and any other
    /// decodes to its canonical form, which then round-trips.
    #[test]
    fn channel_binding_round_trips(
        local in proptest::collection::vec("sha-256 [0-9A-F]{2}(:[0-9A-F]{2}){31}", 1..3),
        remote in proptest::collection::vec("sha-256 [0-9A-F]{2}(:[0-9A-F]{2}){31}", 1..3),
    ) {
        let v = rtci_chat_protocol::channel_binding::CHANNEL_BINDING_VERSION;
        let canonical = |mut l: Vec<String>| { l.sort(); l.dedup(); l };
        let b = ChannelBinding { v, local: local.clone(), remote: remote.clone() };
        let back = ChannelBinding::decode(&b.encode()).unwrap();
        prop_assert_eq!(&back, &ChannelBinding { v, local: canonical(local), remote: canonical(remote) });
        prop_assert_eq!(ChannelBinding::decode(&back.encode()).unwrap(), back);
    }

    /// A cleartext header of another version is refused, whatever else it carries.
    #[test]
    fn other_versions_are_refused(version in 2u8..=255, msg_type in any::<u8>()) {
        let h = CleartextHeader {
            version,
            msg_type,
            dest_peer_id: PeerId([1; 32]),
            message_id: [2; 16],
            timestamp: 300,
            ttl_and_hops: 0,
            source_hint: None,
            dest_device_id: None,
        };
        prop_assert!(decode_header(&encode_header(&h).unwrap()).is_err());
    }
}

// ── Deterministic CBOR (RCP-008-MUST-002, testing audit P1.2) ──────────────────

/// A CBOR data item: integers, byte and text strings, booleans, null, arrays and maps with
/// distinct text keys, a few levels deep.
fn cbor_value() -> impl Strategy<Value = ciborium::Value> {
    use ciborium::Value;
    let leaf = prop_oneof![
        any::<i64>().prop_map(|i| Value::Integer(i.into())),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        "[a-zA-Z0-9 ]{0,24}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::btree_map("[a-z]{1,6}", inner, 0..6).prop_map(|m| Value::Map(
                m.into_iter().map(|(k, v)| (Value::Text(k), v)).collect()
            )),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The deterministic encoding of any value is a fixed point (decode, re-encode: the same
    /// bytes) and is the same whatever order the input's maps had.
    #[test]
    fn deterministic_cbor_is_a_fixed_point(v in cbor_value()) {
        use rtci_chat_protocol::det_cbor::to_deterministic_cbor;
        let canonical = to_deterministic_cbor(&v).unwrap();
        let back: ciborium::Value = ciborium::from_reader(&canonical[..]).unwrap();
        prop_assert_eq!(to_deterministic_cbor(&back).unwrap(), canonical.clone());
        // ciborium's own encoding (declaration order, but the same value) re-encodes to it.
        let mut plain = Vec::new();
        ciborium::into_writer(&v, &mut plain).unwrap();
        let from_plain: ciborium::Value = ciborium::from_reader(&plain[..]).unwrap();
        prop_assert_eq!(to_deterministic_cbor(&from_plain).unwrap(), canonical);
    }
}
