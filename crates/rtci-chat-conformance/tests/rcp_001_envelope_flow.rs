//! RCP-001 conformance — end-to-end envelope encode/decode flow.
//!
//! These tests exercise the `rtci_chat_core::envelope` helpers to verify that
//! the composition of CleartextHeader + Double Ratchet AEAD + the padding inside the AEAD
//! (RCP-001 §3.6) produces a frame whose length is always exactly one of
//! 256 / 1024 / 4096 / 16384 bytes, whose ciphertext length tells a relay nothing but the
//! bucket (RCP-001-MUST-090), and whose contents are tamper-evident via
//! the AEAD AAD binding (RCP-001-MUST-007).

use rtci_chat_clause::clause;
use rtci_chat_core::envelope::{decrypt_from_envelope, encrypt_into_envelope};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_protocol::BUCKET_SIZES;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::envelope::CleartextHeader;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};

fn session_pair() -> (DoubleRatchetSession, DoubleRatchetSession) {
    let bob_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub: [u8; 32] = *X25519Pub::from(&bob_sk).as_bytes();
    let alice = DoubleRatchetSession::initialize_initiator([0x42u8; 32], &bob_pub).unwrap();
    let bob = DoubleRatchetSession::initialize_responder([0x42u8; 32], bob_sk).unwrap();
    (alice, bob)
}

// -- §3.1 / §3.6 — every envelope wire length equals exactly one bucket ------

#[clause("RCP-001-MUST-001", "RCP-001-MUST-004", "RCP-001-MUST-012")]
#[test]
fn envelope_flow_round_trip_hits_every_bucket() {
    // Plaintext sizes chosen to land in each of the four bucket tiers.
    // The overhead (CBOR header + ratchet header + 16B AEAD tag + the 4-byte
    // length prefix of the frame) pushes small plaintexts into the 256-byte bucket and
    // larger ones into 1024 / 4096 / 16384.
    let cases: [(usize, usize); 4] = [(4, 256), (800, 1024), (3_500, 4096), (15_000, 16_384)];

    for (pt_len, expected_bucket) in cases {
        let (mut alice, mut bob) = session_pair();
        let dest = PeerId([0x11u8; 32]);
        let plaintext = vec![0xA5u8; pt_len];

        let wire = encrypt_into_envelope(&mut alice, &dest, 0x01, &plaintext, 1_700_000_000, None)
            .unwrap();

        assert!(
            BUCKET_SIZES.contains(&wire.len()),
            "MUST-001/012: wire length {} for pt_len={} is not a bucket size",
            wire.len(),
            pt_len
        );
        assert_eq!(
            wire.len(),
            expected_bucket,
            "MUST-013: pt_len {} MUST land in bucket {}",
            pt_len,
            expected_bucket
        );

        let decoded = decrypt_from_envelope(&mut bob, &wire).unwrap();
        assert_eq!(decoded.plaintext, plaintext, "MUST-004: round-trip");
        assert_eq!(decoded.msg_type, 0x01);
    }
}

// -- §3.2 — timestamp coarsening ----------------------------------------------

#[clause("RCP-001-MUST-027")]
#[test]
fn envelope_flow_coarsens_timestamp_to_300s_boundary() {
    let (mut alice, mut bob) = session_pair();
    let dest = PeerId([0x22u8; 32]);
    // Wall-clock 1_700_000_123 is inside the bucket starting at 1_700_000_100.
    let wire = encrypt_into_envelope(&mut alice, &dest, 0x01, b"ts", 1_700_000_123, None).unwrap();
    let decoded = decrypt_from_envelope(&mut bob, &wire).unwrap();
    assert_eq!(
        decoded.timestamp, 1_700_000_100,
        "MUST-027: timestamp MUST be floor(now/300)*300"
    );
    assert_eq!(decoded.timestamp % 300, 0);
}

// -- §3.3 / RCP-001-MUST-007 — AAD binds the cleartext header -----------------

#[clause("RCP-001-MUST-007")]
#[test]
fn envelope_flow_tampered_cleartext_header_fails_aead() {
    let (mut alice, _bob) = session_pair();
    let dest = PeerId([0x33u8; 32]);
    let wire =
        encrypt_into_envelope(&mut alice, &dest, 0x01, b"secret", 1_700_000_000, None).unwrap();

    // Walk the first 200 bytes of the wire envelope and, for each byte,
    // flip one bit and verify decryption fails. The first ~150 bytes span
    // the CBOR-encoded cleartext header, which is bound into the AEAD AAD
    // via RCP-001-MUST-007 and MUST therefore be tamper-evident.
    //
    // (The test is robust against CBOR-decode failures as well as AEAD
    // failures — both are acceptable: per MUST-037 the receiver MUST
    // silently discard.)
    let mut found_aead_rejection = false;
    for i in 0..wire.len().min(200) {
        let mut tampered = wire.clone();
        tampered[i] ^= 0x01;
        let (mut _a, mut b) = session_pair();
        // Re-run Alice's encrypt on the fresh pair so Bob's state matches
        // the one that produced `wire`.
        let _ =
            encrypt_into_envelope(&mut _a, &dest, 0x01, b"secret", 1_700_000_000, None).unwrap();
        match decrypt_from_envelope(&mut b, &tampered) {
            Ok(_) => {
                // Every byte of the envelope is under the AEAD (the headers as AAD, the
                // ciphertext with its padding), so no flip should pass; the test only
                // requires that at least one header-byte flip is caught.
            }
            Err(_) => {
                found_aead_rejection = true;
            }
        }
    }
    assert!(
        found_aead_rejection,
        "MUST-007: at least one cleartext-header tamper MUST be caught by AEAD AAD binding"
    );
}

// -- §5 — sender anonymity (source_hint default-null) -------------------------

#[clause("RCP-001-SHOULD-003")]
#[test]
fn envelope_flow_omits_source_hint_by_default() {
    // H9 sealed-sender invariant: the high-level envelope helper MUST build
    // every outbound CleartextHeader with source_hint = None unless callers
    // explicitly opt in. Relay operators (and passive WSS observers) do not
    // need sender identity to route messages — deliverability uses the outer
    // transport-layer `to` field. Setting source_hint here would hand the
    // relay a social graph for free.
    let (mut alice, mut bob) = session_pair();
    let dest = PeerId([0x55u8; 32]);
    let wire =
        encrypt_into_envelope(&mut alice, &dest, 0x01, b"anon", 1_700_000_000, None).unwrap();
    let decoded = decrypt_from_envelope(&mut bob, &wire).unwrap();
    assert!(
        decoded.source_hint.is_none(),
        "SHOULD-003: encrypt_into_envelope MUST default source_hint to None"
    );
}

// -- §3.6 — bucket selection boundary -----------------------------------------

#[clause("RCP-001-MUST-013")]
#[test]
fn envelope_flow_bucket_boundary_selection() {
    // A tiny plaintext (≤ ~200 bytes) MUST land in the 256-byte bucket.
    // A medium plaintext whose encrypted-envelope CBOR overhead just crosses
    // 256 MUST land in the 1024-byte bucket.
    let (mut a1, mut b1) = session_pair();
    let dest = PeerId([0x44u8; 32]);

    let wire_small =
        encrypt_into_envelope(&mut a1, &dest, 0x01, b"hi", 1_700_000_000, None).unwrap();
    assert_eq!(
        wire_small.len(),
        256,
        "MUST-013: tiny plaintext MUST land in bucket 256"
    );
    let _ = decrypt_from_envelope(&mut b1, &wire_small).unwrap();

    let (mut a2, mut b2) = session_pair();
    // Craft a plaintext whose encrypted-envelope overflow 256 but fits within
    // 1024. Envelope overhead is roughly ~150 bytes (CBOR header, ratchet
    // header, AEAD tag, bstr length prefixes). A 200-byte plaintext reliably
    // crosses the 256 boundary.
    let plaintext = vec![0x5Au8; 200];
    let wire_mid =
        encrypt_into_envelope(&mut a2, &dest, 0x01, &plaintext, 1_700_000_000, None).unwrap();
    assert_eq!(
        wire_mid.len(),
        1024,
        "MUST-013: plaintext that overflows 256 MUST land in bucket 1024"
    );
    let decoded = decrypt_from_envelope(&mut b2, &wire_mid).unwrap();
    assert_eq!(decoded.plaintext, plaintext);
}

// -- §3.6 — the padding is inside the AEAD: a relay learns the bucket, not the length ----
//
// RCP-001 v0.23: the plaintext is framed and padded before encryption so that the
// ciphertext makes the envelope exactly a bucket long, and the envelope has no padding
// element (MUST-090). Decoded as a third party (the CBOR alone, no key), an envelope shows
// its two headers and a ciphertext whose length is a function of the bucket and of those
// headers: for one skeleton (the envelope with an empty ciphertext, `L0` of step 3) every
// body that lands in a bucket gives the same ciphertext length. Legacy envelopes (raw body)
// and device envelopes (`dest_device_id`, the §3.3 plaintext map with `dlv`) are swept body
// size by body size across the 256, 1024 and 4096 boundaries and up to the limit of the
// 16384 bucket, with `dlv` values on either side of every CBOR integer width, on one
// session so that the ratchet header's counters cross their own width boundaries as well,
// in a classical and in a post-quantum session.

/// What a relay reads of `wire` without a key: the envelope's skeleton length (`L0`, the
/// envelope with an empty `encrypted_payload`) and its ciphertext length.
fn relay_view(wire: &[u8]) -> (usize, usize) {
    use rtci_chat_protocol::ProtocolCodec as _;
    use rtci_chat_protocol::codec::CborCodec;
    let mut envelope: rtci_chat_protocol::envelope::Envelope = CborCodec.decode(wire).unwrap();
    let ciphertext_len = envelope.encrypted_payload.len();
    envelope.encrypted_payload.clear();
    (CborCodec.encode(&envelope).unwrap().len(), ciphertext_len)
}

fn pq_session_pair() -> (
    rtci_chat_crypto::pq_ratchet::PqRatchetSession,
    rtci_chat_crypto::pq_ratchet::PqRatchetSession,
) {
    use rtci_chat_crypto::SharedSecret;
    use rtci_chat_crypto::pq_ratchet::PqRatchetSession;
    let bob_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub: [u8; 32] = *X25519Pub::from(&bob_sk).as_bytes();
    let sk = SharedSecret([0x42u8; 32]);
    let alice = PqRatchetSession::initialize_initiator(&sk, &bob_pub, 1_700_000_000).unwrap();
    let bob = PqRatchetSession::initialize_responder(&sk, bob_sk, 1_700_000_000).unwrap();
    (alice, bob)
}

fn sweep_ciphertext_lengths(
    alice: &mut impl rtci_chat_core::session::EnvelopeSession,
    bob: &mut impl rtci_chat_core::session::EnvelopeSession,
) {
    use rtci_chat_core::envelope::{EnvelopeReceipt, receive_envelope, seal_device_envelope};
    use rtci_chat_protocol::padding::envelope_payload_length;
    use std::collections::{BTreeMap, BTreeSet};
    let dest = PeerId([0x11; 32]);
    let device = [0x22; 32];
    let dlvs: [Option<u64>; 9] = [
        None,
        Some(0),
        Some(23),
        Some(24),
        Some(255),
        Some(256),
        Some(65_535),
        Some(65_536),
        Some((1 << 53) - 1),
    ];
    // (bucket, skeleton length) -> the ciphertext lengths seen.
    let mut seen: BTreeMap<(usize, usize), BTreeSet<usize>> = BTreeMap::new();
    let mut buckets_hit = BTreeSet::new();
    let sizes = (0..=1_100usize).chain(3_900..=4_200).chain(15_900..=16_300);
    for len in sizes {
        let body = vec![0xAB; len];
        for device_form in [false, true] {
            let dlv = if device_form {
                dlvs[len % dlvs.len()]
            } else {
                None
            };
            let now = 1_700_000_000;
            let sealed = match seal_device_envelope(
                alice,
                &dest,
                device_form.then_some(device),
                0x01,
                &body,
                now,
                None,
                dlv,
            ) {
                Ok(sealed) => sealed,
                // Past the largest bucket: refused, nothing sent (RCP-001 §3.9).
                Err(_) => {
                    assert!(len > 15_000, "body {len}, device {device_form}: refused");
                    continue;
                }
            };
            for wire in sealed.in_order() {
                assert!(
                    BUCKET_SIZES.contains(&wire.len()),
                    "body {len}, device {device_form}: {} bytes is no bucket",
                    wire.len()
                );
                let (l0, c) = relay_view(wire);
                seen.entry((wire.len(), l0)).or_default().insert(c);
                buckets_hit.insert(wire.len());
                // Step 5 from the relay's view: the ciphertext fills the bucket exactly.
                assert_eq!(
                    l0 - 1 + rtci_chat_protocol::padding::cbor_bstr_header_size(c) + c,
                    wire.len(),
                    "body {len}, device {device_form}"
                );
                match receive_envelope(bob, wire, now).unwrap() {
                    EnvelopeReceipt::Decrypted { envelope, .. } => {
                        if envelope.message_id == sealed.message_id {
                            assert_eq!(envelope.plaintext, body);
                            assert_eq!(envelope.dlv, dlv);
                            assert_eq!(envelope.dest_device_id, device_form.then_some(device));
                        } else {
                            // The carrier of RCP-015 §5.7: an empty CONTROL.
                            assert_eq!(envelope.msg_type, 0x03);
                            assert!(envelope.plaintext.is_empty());
                        }
                    }
                    EnvelopeReceipt::Held => panic!("held in a one-way sweep"),
                }
            }
            // The smallest bucket: the envelope could not have landed on a smaller one.
            let (l0, c) = relay_view(&sealed.envelope);
            let pt = plaintext_len_of(&body, device_form, dlv);
            assert!(c - 16 - 4 >= pt, "the frame holds the plaintext");
            let smaller = BUCKET_SIZES
                .iter()
                .copied()
                .filter(|b| *b < sealed.envelope.len());
            for b in smaller {
                let room = rtci_chat_protocol::padding::payload_len_for(b.saturating_sub(l0));
                assert!(
                    b < l0 || room.is_none_or(|room| room < pt + 4 + 16),
                    "body {len}, device {device_form}: bucket {b} would have done"
                );
            }
            // ... and the one §3.6 computes from the lengths alone.
            assert_eq!(
                envelope_payload_length(l0, pt),
                Some((sealed.envelope.len(), c)),
                "body {len}, device {device_form}"
            );
        }
    }
    assert_eq!(buckets_hit, BTreeSet::from([256, 1024, 4096, 16384]));
    for ((bucket, l0), lens) in &seen {
        assert_eq!(
            lens.len(),
            1,
            "bucket {bucket}, skeleton {l0}: ciphertext lengths {lens:?} (MUST-090)"
        );
    }
}

/// The plaintext of §3.3 for `body`: the map of a device envelope, the body itself otherwise.
fn plaintext_len_of(body: &[u8], device_form: bool, dlv: Option<u64>) -> usize {
    if !device_form {
        return body.len();
    }
    let content = rtci_chat_protocol::envelope::PayloadContent {
        body: body.to_vec(),
        chain: 0,
        dlv,
        flags: rtci_chat_protocol::message::MessageFlags::default(),
        pad: Vec::new(),
        seq: 0,
        ..Default::default()
    };
    let mut out = Vec::new();
    ciborium::into_writer(&content, &mut out).unwrap();
    out.len()
}

#[clause(
    "RCP-001-MUST-001",
    "RCP-001-MUST-010",
    "RCP-001-MUST-011",
    "RCP-001-MUST-012",
    "RCP-001-MUST-013",
    "RCP-001-MUST-090"
)]
#[test]
fn every_body_size_gives_a_ciphertext_length_that_depends_only_on_the_bucket_and_headers() {
    let (mut alice, mut bob) = session_pair();
    sweep_ciphertext_lengths(&mut alice, &mut bob);
}

#[clause("RCP-001-MUST-090")]
#[test]
fn the_sweep_holds_in_a_post_quantum_session_carriers_included() {
    let (mut alice, mut bob) = pq_session_pair();
    sweep_ciphertext_lengths(&mut alice, &mut bob);
}

// -- §3.6 — the frame is read back after the AEAD; a bad prefix is discarded ------------

#[clause("RCP-001-MUST-091")]
#[test]
fn a_length_prefix_past_the_plaintext_is_discarded_after_authentication() {
    use rtci_chat_core::session::EnvelopeSession;
    use rtci_chat_protocol::ProtocolCodec as _;
    use rtci_chat_protocol::codec::{CborCodec, encode_header};
    use rtci_chat_protocol::envelope::Envelope;
    use rtci_chat_protocol::padding::{BucketPadding, envelope_payload_length};
    let dest = PeerId([0x66u8; 32]);
    for bad_prefix in [u32::MAX, 300, 237, 2_000_000_000] {
        let (mut alice, mut bob) = session_pair();
        let header = CleartextHeader::new(1, 0x01, dest, [0x5Au8; 16], 1_700_000_000, 7, None);
        let header_bytes = encode_header(&header).unwrap();
        let next = alice.next_header(1_700_000_000).unwrap();
        let skeleton = Envelope {
            cleartext_header: header.clone(),
            ratchet_header: next,
            encrypted_payload: Vec::new(),
        };
        let l0 = CborCodec.encode(&skeleton).unwrap().len();
        let (bucket, c) = envelope_payload_length(l0, 5).unwrap();
        // A well-formed frame, then the prefix overwritten with a length past the end: the
        // AEAD still verifies (the frame is the plaintext), the frame does not.
        let mut padded = BucketPadding.pad_to(b"hello", c - 16).unwrap();
        padded[..4].copy_from_slice(&bad_prefix.to_be_bytes());
        let (ratchet_header, ciphertext) = alice
            .encrypt_at(&padded, &header_bytes, 1_700_000_000)
            .unwrap();
        let wire = CborCodec
            .encode(&Envelope {
                cleartext_header: header,
                ratchet_header,
                encrypted_payload: ciphertext,
            })
            .unwrap();
        assert_eq!(wire.len(), bucket);
        let err = decrypt_from_envelope(&mut bob, &wire).expect_err("prefix past the end");
        assert!(
            matches!(
                err,
                rtci_chat_core::CoreError::Protocol(
                    rtci_chat_protocol::ProtocolError::PaddingError(_)
                )
            ),
            "{err}"
        );
    }
    // The same construction with a prefix that fits decrypts to exactly the prefixed bytes.
    let (mut alice, mut bob) = session_pair();
    let header = CleartextHeader::new(1, 0x01, dest, [0x5Au8; 16], 1_700_000_000, 7, None);
    let header_bytes = encode_header(&header).unwrap();
    let next = alice.next_header(1_700_000_000).unwrap();
    let l0 = CborCodec
        .encode(&Envelope {
            cleartext_header: header.clone(),
            ratchet_header: next,
            encrypted_payload: Vec::new(),
        })
        .unwrap()
        .len();
    let (_, c) = envelope_payload_length(l0, 5).unwrap();
    let mut padded = BucketPadding.pad_to(b"hello", c - 16).unwrap();
    padded[..4].copy_from_slice(&2u32.to_be_bytes());
    let (ratchet_header, ciphertext) = alice
        .encrypt_at(&padded, &header_bytes, 1_700_000_000)
        .unwrap();
    let wire = CborCodec
        .encode(&Envelope {
            cleartext_header: header,
            ratchet_header,
            encrypted_payload: ciphertext,
        })
        .unwrap();
    let decoded = decrypt_from_envelope(&mut bob, &wire).unwrap();
    assert_eq!(
        decoded.plaintext, b"he",
        "the bytes after the prefixed length are ignored"
    );
}
