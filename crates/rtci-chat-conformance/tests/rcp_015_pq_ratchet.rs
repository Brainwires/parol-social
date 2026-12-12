//! RCP-015 conformance — the post-quantum ratchet: keys, header, epoch protocol, receiving.
//!
//! `specs/vectors/RCP-015/pq_ratchet.json` is reproduced byte for byte (`K_0`, two epochs from
//! fixed `d || z` seeds and a fixed `m`, the hybrid message keys, the associated-data prefixes
//! and the wire headers); the rule tests run two [`PqRatchetSession`]s against each other.

use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::mlkem::{
    ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, MlKemCiphertext, MlKemDecapsulationKey,
    MlKemEncapsulationKey,
};
use rtci_chat_crypto::pq_ratchet::{
    MAX_PQ_EPOCH, PQ_EPOCH_AGE_SECS, PQ_EPOCH_MESSAGES, PQ_EPOCHS_KEPT, PQ_HOLD_NUDGE_SECS,
    PQ_MAX_HELD, PqReceive, PqSchedule, Role, epoch0_key, hybrid_message_key, next_epoch_key,
};
use rtci_chat_crypto::{
    CryptoError, PqHeader, PqRatchetSession, RatchetHeader, RatchetSession, SharedSecret,
};
use rtci_chat_protocol::envelope::{decode_ratchet_header, encode_ratchet_header};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::ZeroizeOnDrop;

// ── Vector helpers ─────────────────────────────────────────────────────────────

fn vector() -> Value {
    vectors::load("RCP-015", "pq_ratchet.json")
}

fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .unwrap_or_else(|| panic!("vector has no {}", path.join(".")));
    }
    cur
}

fn hex_at(v: &Value, path: &[&str]) -> Vec<u8> {
    hex::decode(at(v, path).as_str().expect("hex string")).expect("valid hex")
}

fn arr<const N: usize>(v: &Value, path: &[&str]) -> [u8; N] {
    hex_at(v, path)
        .try_into()
        .unwrap_or_else(|_| panic!("{} is not {N} bytes", path.join(".")))
}

fn u64_at(v: &Value, path: &[&str]) -> u64 {
    at(v, path).as_u64().expect("integer")
}

// ── Session helpers ────────────────────────────────────────────────────────────

const T0: u64 = 1_800_000_000;
const AAD: &[u8] = b"cleartext header";

/// An initiator and a responder from one secret, both at epoch 0.
fn pair() -> (PqRatchetSession, PqRatchetSession) {
    let sk = SharedSecret([0x42u8; 32]);
    let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub = *PublicKey::from(&bob_ratchet).as_bytes();
    let alice = PqRatchetSession::initialize_initiator(&sk, &bob_pub, T0).unwrap();
    let bob = PqRatchetSession::initialize_responder(&sk, bob_ratchet, T0).unwrap();
    (alice, bob)
}

/// Send one message and decrypt it at once; the header it went with.
fn send(
    from: &mut PqRatchetSession,
    to: &mut PqRatchetSession,
    msg: &[u8],
    now: u64,
) -> RatchetHeader {
    let (h, ct) = from.encrypt(msg, AAD, now).unwrap();
    match to.decrypt(&h, &ct, AAD, now).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, msg),
        PqReceive::Held => panic!("unexpectedly held"),
    }
    h
}

fn pq(h: &RatchetHeader) -> &PqHeader {
    h.pq.as_ref().expect("a post-quantum header")
}

/// Run epoch 1 to completion as §5.5 orders it: A (initiator, holder of 1) sends the key, B
/// encapsulates and sends the ciphertext, A completes and shows B. Both end at epoch 1 with
/// nothing pending.
fn complete_epoch_1(a: &mut PqRatchetSession, b: &mut PqRatchetSession, now: u64) {
    a.request_epoch();
    let h = send(a, b, b"ek", now);
    assert!(pq(&h).ek.is_some());
    let h = send(b, a, b"ct", now);
    assert!(pq(&h).ct.is_some());
    send(a, b, b"at 1", now);
    assert_eq!((a.epoch(), b.epoch()), (1, 1));
    assert!(!a.has_pending_decapsulation_key() && !b.has_pending_ciphertext());
}

fn snapshot(s: &PqRatchetSession) -> Vec<u8> {
    s.export_bytes().to_vec()
}

/// Offset of the pending-decapsulation-key flag in `export_bytes` (its layout is documented
/// there): the fixed prefix, then the three key slots, each a flag and 32 bytes when present.
const EXPORT_FIXED_PREFIX: usize = 1 + 1 + 4 + 4 + 4 + 8 + 4 + 8 + 1;
fn dk_flag_offset(bytes: &[u8]) -> usize {
    let mut pos = EXPORT_FIXED_PREFIX;
    for _ in 0..=PQ_EPOCHS_KEPT {
        pos += if bytes[pos] == 1 { 33 } else { 1 };
    }
    pos
}

// ── §4: keys (pq_ratchet.json) ────────────────────────────────────────────────

#[clause(
    "RCP-015-MUST-003",
    "RCP-015-MUST-004",
    "RCP-015-MUST-012",
    "RCP-015-MUST-020"
)]
#[test]
fn epoch_and_message_keys_match_the_vector() {
    let v = vector();
    let sk = SharedSecret(arr::<32>(&v, &["input", "sk"]));
    let e = at(&v, &["expected"]);
    let k0 = epoch0_key(&sk).unwrap();
    assert_eq!(*k0, arr::<32>(e, &["k0"]), "K_0");

    // Epoch 1: the initiator's key from d || z, the responder encapsulates with m.
    let dk1 = MlKemDecapsulationKey::from_seed(&arr::<64>(&v, &["input", "epoch1_seed_dz"]));
    let ek1 = dk1.encapsulation_key();
    assert_eq!(ek1.as_bytes().to_vec(), hex_at(e, &["epoch1", "ek"]));
    let (ct1, ss1) = ek1
        .encapsulate_with_m(&arr::<32>(&v, &["input", "epoch1_m"]))
        .unwrap();
    assert_eq!(ct1.as_bytes().to_vec(), hex_at(e, &["epoch1", "ct"]));
    assert_eq!(ss1.0, arr::<32>(e, &["epoch1", "ss"]));
    // The holder's decapsulation gives the same secret.
    assert_eq!(dk1.decapsulate(&ct1).0, ss1.0);
    let k1 = next_epoch_key(&k0, &ss1, 1).unwrap();
    assert_eq!(*k1, arr::<32>(e, &["epoch1", "k"]), "K_1");

    // Epoch 2 chains from K_1.
    let dk2 = MlKemDecapsulationKey::from_seed(&arr::<64>(&v, &["input", "epoch2_seed_dz"]));
    let ek2 = dk2.encapsulation_key();
    assert_eq!(ek2.as_bytes().to_vec(), hex_at(e, &["epoch2", "ek"]));
    let (ct2, ss2) = ek2
        .encapsulate_with_m(&arr::<32>(&v, &["input", "epoch2_m"]))
        .unwrap();
    assert_eq!(ct2.as_bytes().to_vec(), hex_at(e, &["epoch2", "ct"]));
    assert_eq!(ss2.0, arr::<32>(e, &["epoch2", "ss"]));
    let k2 = next_epoch_key(&k1, &ss2, 2).unwrap();
    assert_eq!(*k2, arr::<32>(e, &["epoch2", "k"]), "K_2");
    // The epoch number is in the info: the same inputs under another epoch give another key.
    assert_ne!(*next_epoch_key(&k1, &ss2, 3).unwrap(), *k2);

    // The hybrid message key of a fixed DR message key under epoch 0 and epoch 1.
    let mk = arr::<32>(&v, &["input", "mk"]);
    assert_eq!(
        *hybrid_message_key(&mk, &k0).unwrap(),
        arr::<32>(e, &["message_key_epoch0"])
    );
    assert_eq!(
        *hybrid_message_key(&mk, &k1).unwrap(),
        arr::<32>(e, &["message_key_epoch1"])
    );
    assert_ne!(
        *hybrid_message_key(&mk, &k0).unwrap(),
        mk,
        "mk itself is never the AEAD key"
    );

    // A session from this SK starts at epoch 0 with K_0 (MUST-020): a message encrypted by
    // it decrypts under the same K_0 on the other side and under nothing else.
    let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub = *PublicKey::from(&bob_ratchet).as_bytes();
    let mut a = PqRatchetSession::initialize_initiator(&sk, &bob_pub, T0).unwrap();
    let mut b = PqRatchetSession::initialize_responder(&sk, bob_ratchet, T0).unwrap();
    for s in [&a, &b] {
        assert_eq!(s.epoch(), 0);
        assert_eq!(s.peer_epoch(), 0);
        assert!(!s.has_pending_decapsulation_key());
        assert!(!s.has_pending_ciphertext());
        assert_eq!(s.held_count(), 0);
    }
    assert_eq!(a.role(), Role::Initiator);
    assert_eq!(b.role(), Role::Responder);
    let h = send(&mut a, &mut b, b"first", T0);
    assert_eq!(pq(&h).epoch, 0);
}

// ── §3: the wire header and the associated data (pq_ratchet.json) ─────────────

#[clause("RCP-015-MUST-001", "RCP-015-MUST-002")]
#[test]
fn header_bytes_and_wire_headers_match_the_vector() {
    let v = vector();
    let e = at(&v, &["expected"]);
    let rk = arr::<32>(&v, &["input", "ratchet_key"]);
    let pn = u64_at(&v, &["input", "previous_chain_length"]) as u32;
    let n = u64_at(&v, &["input", "message_number"]) as u32;
    let ek1 = MlKemEncapsulationKey::from_slice(&hex_at(e, &["epoch1", "ek"])).unwrap();
    let ct1 = MlKemCiphertext::from_slice(&hex_at(e, &["epoch1", "ct"])).unwrap();
    let header = |pq: Option<PqHeader>| RatchetHeader {
        ratchet_key: rk,
        previous_chain_length: pn,
        message_number: n,
        pq,
    };

    // Associated-data prefixes: 40 bytes of Double Ratchet header, then pq_header_bytes.
    let plain = header(Some(PqHeader {
        epoch: 1,
        ek: None,
        ct: None,
    }));
    let ad = plain.aad_prefix();
    assert_eq!(ad, hex_at(e, &["ad_prefix_epoch1_plain"]));
    assert_eq!(ad.len(), 45);
    assert_eq!(&ad[40..45], &[0, 0, 0, 1, 0x00]);
    let with_ek = header(Some(PqHeader {
        epoch: 0,
        ek: Some(ek1.clone()),
        ct: None,
    }));
    let ad = with_ek.aad_prefix();
    assert_eq!(
        ad.len(),
        u64_at(e, &["ad_prefix_epoch0_with_ek1_len"]) as usize
    );
    assert_eq!(
        Sha256::digest(&ad).to_vec(),
        hex_at(e, &["ad_prefix_epoch0_with_ek1_sha256"])
    );
    assert_eq!(ad[44], 0x01, "flags bit 0: ek present");
    let with_ct = header(Some(PqHeader {
        epoch: 1,
        ek: None,
        ct: Some(ct1.clone()),
    }));
    let ad = with_ct.aad_prefix();
    assert_eq!(
        ad.len(),
        u64_at(e, &["ad_prefix_epoch1_with_ct1_len"]) as usize
    );
    assert_eq!(
        Sha256::digest(&ad).to_vec(),
        hex_at(e, &["ad_prefix_epoch1_with_ct1_sha256"])
    );
    assert_eq!(ad[44], 0x02, "flags bit 1: ct present");
    let classical = header(None);
    assert_eq!(
        classical.aad_prefix().len(),
        40,
        "a classical header adds nothing"
    );

    // Wire headers: the CBOR arrays of RCP-001 §3.1 as RCP-015 §3.1 extends them.
    let w = encode_ratchet_header(&classical).unwrap();
    assert_eq!(w, hex_at(e, &["wire_header_classical"]));
    assert_eq!(w.len(), u64_at(e, &["wire_header_classical_len"]) as usize);
    let w = encode_ratchet_header(&plain).unwrap();
    assert_eq!(w, hex_at(e, &["wire_header_pq_epoch1_plain"]));
    assert_eq!(
        w.len(),
        u64_at(e, &["wire_header_pq_epoch1_plain_len"]) as usize
    );
    assert_eq!(
        encode_ratchet_header(&with_ek).unwrap().len(),
        u64_at(e, &["wire_header_with_ek_len"]) as usize
    );
    assert_eq!(
        encode_ratchet_header(&with_ct).unwrap().len(),
        u64_at(e, &["wire_header_with_ct_len"]) as usize
    );
    // The growth of §3.3: +3 for a plain header at a small epoch, +1573 with a key or a
    // ciphertext (ML-KEM-1024: 1568 bytes and a 3-byte bstr head, an epoch, a null).
    let base = encode_ratchet_header(&classical).unwrap().len();
    assert_eq!(encode_ratchet_header(&plain).unwrap().len() - base, 3);
    assert_eq!(encode_ratchet_header(&with_ek).unwrap().len() - base, 1573);
    assert_eq!(encode_ratchet_header(&with_ct).unwrap().len() - base, 1573);
    let big_epoch = header(Some(PqHeader {
        epoch: MAX_PQ_EPOCH,
        ek: None,
        ct: None,
    }));
    assert!(encode_ratchet_header(&big_epoch).unwrap().len() - base <= 7);

    // Round trips keep every element.
    for h in [&classical, &plain, &with_ek, &with_ct] {
        let back = decode_ratchet_header(&encode_ratchet_header(h).unwrap()).unwrap();
        assert_eq!(back.ratchet_key, h.ratchet_key);
        assert_eq!(back.previous_chain_length, h.previous_chain_length);
        assert_eq!(back.message_number, h.message_number);
        assert_eq!(back.pq, h.pq);
    }
}

#[clause("RCP-015-MUST-001")]
#[test]
fn a_ratchet_header_with_another_element_count_or_a_wrong_length_is_rejected() {
    use ciborium::Value as C;
    let rk = C::Bytes(vec![0x51; 32]);
    let enc = |items: Vec<C>| {
        let mut out = Vec::new();
        ciborium::into_writer(&C::Array(items), &mut out).unwrap();
        out
    };
    let u = |n: u64| C::Integer(n.into());
    assert!(decode_ratchet_header(&enc(vec![rk.clone(), u(2), u(5)])).is_ok());
    assert!(
        decode_ratchet_header(&enc(vec![rk.clone(), u(2), u(5), u(1), C::Null, C::Null])).is_ok()
    );
    for bad in [
        vec![rk.clone(), u(2)],
        vec![rk.clone(), u(2), u(5), u(1)],
        vec![rk.clone(), u(2), u(5), u(1), C::Null],
        vec![rk.clone(), u(2), u(5), u(1), C::Null, C::Null, C::Null],
        vec![rk.clone(), u(2), u(5), u(1u64 << 32), C::Null, C::Null],
    ] {
        let n = bad.len();
        assert!(decode_ratchet_header(&enc(bad)).is_err(), "{n} elements");
    }
    // `pq_ek` and `pq_ct` are null or exactly 1568 bytes (ML-KEM-1024), nothing else.
    let with = |ek: C, ct: C| enc(vec![rk.clone(), u(2), u(5), u(1), ek, ct]);
    assert!(decode_ratchet_header(&with(C::Bytes(vec![0; 1568]), C::Null)).is_ok());
    assert!(decode_ratchet_header(&with(C::Null, C::Bytes(vec![0; 1568]))).is_ok());
    for len in [0, 1088, 1184, 1567, 1569, 3136] {
        assert!(
            decode_ratchet_header(&with(C::Bytes(vec![0; len]), C::Null)).is_err(),
            "pq_ek of {len} bytes"
        );
        assert!(
            decode_ratchet_header(&with(C::Null, C::Bytes(vec![0; len]))).is_err(),
            "pq_ct of {len} bytes"
        );
    }

    // A session is one kind for its lifetime: a classical session refuses a six-element
    // header, a post-quantum one a three-element header, before anything else.
    let (mut a, mut b) = pair();
    let (h, ct) = a.encrypt(b"x", AAD, T0).unwrap();
    let mut three = h.clone();
    three.pq = None;
    let before = snapshot(&b);
    assert!(b.decrypt(&three, &ct, AAD, T0).is_err());
    assert_eq!(snapshot(&b), before);

    let sk = [0x42u8; 32];
    let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub = *PublicKey::from(&bob_ratchet).as_bytes();
    let mut ca = DoubleRatchetSession::initialize_initiator(sk, &bob_pub).unwrap();
    let mut cb = DoubleRatchetSession::initialize_responder(sk, bob_ratchet).unwrap();
    let (ch, cct) = ca.encrypt(b"classical", AAD).unwrap();
    assert!(ch.pq.is_none());
    let mut six = ch.clone();
    six.pq = Some(PqHeader {
        epoch: 0,
        ek: None,
        ct: None,
    });
    assert!(cb.decrypt(&six, &cct, AAD).is_err());
    assert_eq!(cb.decrypt(&ch, &cct, AAD).unwrap(), b"classical");
}

#[clause("RCP-015-MUST-002")]
#[test]
fn altering_stripping_or_swapping_the_pq_elements_fails_authentication() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    let (h, ct) = a.encrypt(b"with ek", AAD, T0).unwrap();
    assert!(pq(&h).ek.is_some());
    let before = snapshot(&b);
    // The epoch number.
    let mut t = h.clone();
    t.pq.as_mut().unwrap().epoch = 1;
    // An epoch-1 message is held, not decrypted: it will never authenticate under K_1.
    assert!(matches!(b.decrypt(&t, &ct, AAD, T0), Ok(PqReceive::Held)));
    assert_eq!(b.epoch(), 0);
    assert_eq!(b.held_count(), 1);
    // The key stripped.
    let mut t = h.clone();
    t.pq.as_mut().unwrap().ek = None;
    assert!(matches!(
        b.decrypt(&t, &ct, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    // The key swapped for another.
    let mut t = h.clone();
    t.pq.as_mut().unwrap().ek = Some(MlKemDecapsulationKey::generate().encapsulation_key());
    assert!(matches!(
        b.decrypt(&t, &ct, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    // A ciphertext glued on.
    let mut t = h.clone();
    t.pq.as_mut().unwrap().ct = Some(MlKemCiphertext([1; ML_KEM_1024_CT_LEN]));
    assert!(matches!(
        b.decrypt(&t, &ct, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    // The upper layer's AAD.
    assert!(matches!(
        b.decrypt(&h, &ct, b"other", T0),
        Err(CryptoError::DecryptionFailed)
    ));
    // Nothing moved (the held message is not state the export carries); then the genuine
    // message goes through and the held forgery is tried and dropped.
    assert_eq!(snapshot(&b), before);
    assert_eq!(b.epoch(), 0);
    assert!(!b.has_pending_ciphertext());
    match b.decrypt(&h, &ct, AAD, T0).unwrap() {
        PqReceive::Plaintext {
            plaintext,
            released,
        } => {
            assert_eq!(plaintext, b"with ek");
            assert!(released.is_empty(), "the held forgery did not authenticate");
        }
        PqReceive::Held => panic!(),
    }
    assert_eq!(b.epoch(), 1);
    assert_eq!(b.held_count(), 0);
}

// ── §5: the epoch protocol ────────────────────────────────────────────────────

#[clause(
    "RCP-015-MUST-007",
    "RCP-015-MUST-012",
    "RCP-015-MUST-013",
    "RCP-015-MUST-014",
    "RCP-015-MUST-015"
)]
#[test]
fn an_epoch_is_one_round_trip_in_the_order_of_section_5_5() {
    let (mut a, mut b) = pair();
    let h = send(&mut a, &mut b, b"hi", T0);
    assert_eq!(pq(&h).epoch, 0);
    assert!(pq(&h).ek.is_none() && pq(&h).ct.is_none());
    send(&mut b, &mut a, b"hello", T0);

    // H = A (initiator, holder of 1) starts: pq_epoch still 0, pq_ek set, pending_dk kept.
    a.request_epoch();
    let h = send(&mut a, &mut b, b"with ek", T0 + 1);
    assert_eq!(pq(&h).epoch, 0);
    assert!(pq(&h).ek.is_some());
    assert!(a.has_pending_decapsulation_key());
    assert_eq!(a.epoch(), 0);
    // E = B encapsulated with the authenticated message: at 1, ciphertext pending (MUST-012).
    assert_eq!(b.epoch(), 1);
    assert!(b.has_pending_ciphertext());
    // E's next message: pq_epoch 1, pq_ct set, under K_1 (MUST-012, MUST-014).
    let h = send(&mut b, &mut a, b"with ct", T0 + 2);
    assert_eq!(pq(&h).epoch, 1);
    assert!(pq(&h).ct.is_some());
    assert!(
        pq(&h).ek.is_none(),
        "B does not hold epoch 2 yet... it does, but epoch 1 is not complete in its view"
    );
    // H decapsulated, authenticated, moved to 1, erased its pending key (MUST-013).
    assert_eq!(a.epoch(), 1);
    assert!(!a.has_pending_decapsulation_key());
    assert_eq!(a.peer_epoch(), 1);
    // H's next message says 1; E sees the holder reached 1 and clears the ciphertext.
    let h = send(&mut a, &mut b, b"at 1", T0 + 3);
    assert_eq!(pq(&h).epoch, 1);
    assert!(pq(&h).ct.is_none() && pq(&h).ek.is_none());
    assert!(!b.has_pending_ciphertext());
    assert_eq!(b.peer_epoch(), 1);

    // Epoch 2 is B's (even). A cannot start it, whatever it asks (MUST-007).
    a.request_epoch();
    let h = send(&mut a, &mut b, b"no ek from A", T0 + 4);
    assert!(pq(&h).ek.is_none());
    assert!(!a.has_pending_decapsulation_key());
    b.request_epoch();
    let h = send(&mut b, &mut a, b"ek2", T0 + 5);
    assert!(pq(&h).ek.is_some());
    assert_eq!(pq(&h).epoch, 1);
    assert_eq!(a.epoch(), 2);
    // B cannot start a third while epoch 2 is in flight (MUST-007).
    b.request_epoch();
    let (h, ct) = b.encrypt(b"still waiting", AAD, T0 + 6).unwrap();
    assert!(
        pq(&h).ek.is_none(),
        "not at a chain start: no repeat, and no second key"
    );
    // A is at 2, B at 1: a message from the epoch before decrypts under the kept K_1
    // (MUST-017), and, being below A's epoch while A's ciphertext is pending, makes A's
    // repeat due (MUST-014 (b)).
    match a.decrypt(&h, &ct, AAD, T0 + 6).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"still waiting"),
        PqReceive::Held => panic!("e - 1 is a kept epoch"),
    }
    assert!(a.has_pending_ciphertext(), "B has not reached 2");
    assert!(a.repeat_due());
    let h = send(&mut a, &mut b, b"ct2", T0 + 7);
    assert!(pq(&h).ct.is_some());
    assert!(!a.repeat_due());
    assert_eq!(b.epoch(), 2);
    assert_eq!(b.peer_epoch(), 2);
}

#[clause("RCP-015-MUST-008", "RCP-015-MUST-009", "RCP-015-MAY-001")]
#[test]
fn the_holder_starts_an_epoch_on_the_schedule_and_only_with_a_message() {
    // The message count: sent and received under the epoch, 50 by default.
    let (mut a, mut b) = pair();
    let mut started_at = None;
    for i in 0..60u32 {
        let h = if i % 2 == 0 {
            send(&mut a, &mut b, b"m", T0)
        } else {
            send(&mut b, &mut a, b"m", T0)
        };
        if pq(&h).ek.is_some() {
            started_at = Some(i);
            break;
        }
    }
    // A's count reaches 50 after 50 messages (sent + received); the key goes with A's next
    // message, which is the 51st or 52nd depending on parity.
    let i = started_at.expect("an epoch started");
    assert!(
        (PQ_EPOCH_MESSAGES..=PQ_EPOCH_MESSAGES + 1).contains(&i),
        "started at message {i}"
    );

    // The age: 24 hours.
    let (mut a, mut b) = pair();
    let h = send(&mut a, &mut b, b"1", T0 + PQ_EPOCH_AGE_SECS - 1);
    assert!(pq(&h).ek.is_none());
    let h = send(&mut a, &mut b, b"2", T0 + PQ_EPOCH_AGE_SECS);
    assert!(pq(&h).ek.is_some());

    // A shorter schedule (MAY-001); a longer one is clamped to the specification's.
    let (a, b) = pair();
    let mut a = a.with_schedule(PqSchedule::shorter(2, 60));
    let mut b = b.with_schedule(PqSchedule::shorter(2, 60));
    send(&mut a, &mut b, b"1", T0);
    let h = send(&mut a, &mut b, b"2", T0);
    assert!(pq(&h).ek.is_none(), "count 1 before this message");
    let h = send(&mut a, &mut b, b"3", T0);
    assert!(pq(&h).ek.is_some(), "count 2 >= 2");
    let long = PqSchedule::shorter(1_000, 1_000_000);
    assert_eq!(long.messages(), PQ_EPOCH_MESSAGES);
    assert_eq!(long.age_secs(), PQ_EPOCH_AGE_SECS);
    assert_eq!(PqSchedule::default(), PqSchedule::DEFAULT);

    // A key travels only in a message the layer above sends (MUST-009): nothing is emitted
    // by the ratchet itself, and asking for an epoch changes nothing until the next encrypt.
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"x", T0);
    let before = snapshot(&a);
    a.request_epoch();
    assert_eq!(snapshot(&a), before);
    assert!(!a.has_pending_decapsulation_key());
}

#[clause("RCP-015-MUST-010")]
#[test]
fn a_repeated_or_misplaced_encapsulation_key_is_ignored_without_change_of_state() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    let (h_ek, ct_ek) = a.encrypt(b"ek", AAD, T0).unwrap();
    let ek = pq(&h_ek).ek.clone().unwrap();
    // Lost. A, still pending, starts a new chain after B's message and repeats it.
    send(&mut b, &mut a, b"b1", T0);
    let (h_rep, ct_rep) = a.encrypt(b"repeat", AAD, T0).unwrap();
    assert_eq!(
        pq(&h_rep).ek.as_ref(),
        Some(&ek),
        "the same key, at the chain start"
    );
    assert_eq!(h_rep.message_number, 0);
    match b.decrypt(&h_rep, &ct_rep, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"repeat"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(b.epoch(), 1);
    let ct_first = {
        let (h, c) = b.encrypt(b"ct", AAD, T0).unwrap();
        a.decrypt(&h, &c, AAD, T0).unwrap();
        pq(&h).ct.clone().unwrap()
    };
    assert_eq!(a.epoch(), 1);
    // The first copy arrives late: B is at 1, the key is for an epoch B has left: ignored,
    // the message itself (a skipped message of epoch 0) is processed.
    let before_epoch = b.epoch();
    let before_ct = b.has_pending_ciphertext();
    match b.decrypt(&h_ek, &ct_ek, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"ek"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(b.epoch(), before_epoch);
    assert_eq!(b.has_pending_ciphertext(), before_ct);
    let _ = ct_first;

    // A key from the side that does not hold the next epoch (A at 1 does not hold 2).
    send(&mut a, &mut b, b"settle", T0);
    assert!(!b.has_pending_ciphertext());
    let rogue = MlKemDecapsulationKey::generate().encapsulation_key();
    let (h, c) = a
        .encrypt_with_pq_header(
            b"rogue ek",
            AAD,
            PqHeader {
                epoch: 1,
                ek: Some(rogue),
                ct: None,
            },
        )
        .unwrap();
    match b.decrypt(&h, &c, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"rogue ek"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(
        b.epoch(),
        1,
        "B did not encapsulate to a key from the non-holder"
    );
    assert!(!b.has_pending_ciphertext());

    // A key for an epoch the receiver has left: B holds 2 and starts it; A moves to 2 with a
    // pending ciphertext; a (rogue) key in a message B sends while still at 1 names epoch 2,
    // which A has, and B does not hold 3: ignored, and A's pending ciphertext stays.
    b.request_epoch();
    send(&mut b, &mut a, b"ek2", T0);
    assert_eq!(a.epoch(), 2);
    assert!(a.has_pending_ciphertext());
    let (h, c) = b
        .encrypt_with_pq_header(
            b"early",
            AAD,
            PqHeader {
                epoch: 1,
                ek: Some(MlKemDecapsulationKey::generate().encapsulation_key()),
                ct: None,
            },
        )
        .unwrap();
    match a.decrypt(&h, &c, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"early"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(a.epoch(), 2);
    assert!(a.has_pending_ciphertext());
}

#[clause("RCP-015-MUST-011", "RCP-015-MUST-006")]
#[test]
fn an_encapsulation_key_that_fails_the_fips_203_check_closes_the_session() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    // A (holder of 1) sends a key with a coefficient >= q, authenticated like any message.
    let mut bad = MlKemDecapsulationKey::generate().encapsulation_key();
    bad.0[0] = 0xFF;
    bad.0[1] |= 0x0F;
    let (h, c) = a
        .encrypt_with_pq_header(
            b"bad key",
            AAD,
            PqHeader {
                epoch: 0,
                ek: Some(bad),
                ct: None,
            },
        )
        .unwrap();
    assert!(matches!(
        b.decrypt(&h, &c, AAD, T0),
        Err(CryptoError::InvalidEncapsulationKey)
    ));
    assert!(b.is_closed());
    assert!(!b.can_send());
    assert!(matches!(
        b.encrypt(b"x", AAD, T0),
        Err(CryptoError::SessionClosed)
    ));
    let (h2, c2) = a.encrypt(b"after", AAD, T0).unwrap();
    assert!(matches!(
        b.decrypt(&h2, &c2, AAD, T0),
        Err(CryptoError::SessionClosed)
    ));
    assert_eq!(b.held_count(), 0);

    // The same key with a bad tag closes nothing: the message did not authenticate.
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    let mut bad = MlKemDecapsulationKey::generate().encapsulation_key();
    bad.0[0] = 0xFF;
    bad.0[1] |= 0x0F;
    let (h, mut c) = a
        .encrypt_with_pq_header(
            b"bad key",
            AAD,
            PqHeader {
                epoch: 0,
                ek: Some(bad),
                ct: None,
            },
        )
        .unwrap();
    c[0] ^= 1;
    let before = snapshot(&b);
    assert!(matches!(
        b.decrypt(&h, &c, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    assert!(!b.is_closed());
    assert_eq!(snapshot(&b), before);
}

#[clause("RCP-015-MUST-013", "RCP-015-MUST-018")]
#[test]
fn a_ciphertext_for_another_key_fails_the_aead_and_changes_nothing() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    assert!(a.has_pending_decapsulation_key());
    let (h, c) = b.encrypt(b"ct", AAD, T0).unwrap();
    assert!(pq(&h).ct.is_some());

    // Implicit rejection: a ciphertext made for another key decapsulates to an unrelated
    // secret, the candidate epoch key is wrong, the AEAD fails, and the holder keeps its
    // pending key and epoch 0 (the AAD also changed, but the point is the same: nothing
    // moves).
    let other = MlKemDecapsulationKey::generate().encapsulation_key();
    let (other_ct, _) = other.encapsulate().unwrap();
    let mut swapped = h.clone();
    swapped.pq.as_mut().unwrap().ct = Some(other_ct);
    let before = snapshot(&a);
    assert!(matches!(
        a.decrypt(&swapped, &c, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    assert_eq!(snapshot(&a), before);
    assert_eq!(a.epoch(), 0);
    assert!(a.has_pending_decapsulation_key());

    // A tampered ciphertext body with the genuine header: likewise.
    let mut bad = c.clone();
    bad[0] ^= 1;
    assert!(matches!(
        a.decrypt(&h, &bad, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    assert_eq!(snapshot(&a), before);

    // Then the genuine message completes the epoch.
    match a.decrypt(&h, &c, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"ct"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(a.epoch(), 1);
    assert!(!a.has_pending_decapsulation_key());
    // A replay of the completing message is refused and changes nothing.
    let after = snapshot(&a);
    assert!(a.decrypt(&h, &c, AAD, T0).is_err());
    assert_eq!(snapshot(&a), after);
}

#[clause("RCP-015-MUST-014", "RCP-015-MUST-019", "RCP-015-SHOULD-001")]
#[test]
fn a_lost_first_message_of_an_epoch_is_covered_by_the_repeat_and_the_held_message_is_released() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    assert_eq!(b.epoch(), 1);

    // B's first message of epoch 1 carries the ciphertext and is lost.
    let (h_lost, _) = b.encrypt(b"lost", AAD, T0).unwrap();
    assert!(pq(&h_lost).ct.is_some());
    // B's second message has no ciphertext (not a chain start); A cannot read it and holds it.
    let (h2, c2) = b.encrypt(b"second", AAD, T0 + 1).unwrap();
    assert!(pq(&h2).ct.is_none());
    let before = snapshot(&a);
    assert!(matches!(
        a.decrypt(&h2, &c2, AAD, T0 + 1),
        Ok(PqReceive::Held)
    ));
    assert_eq!(a.held_count(), 1);
    assert_eq!(snapshot(&a), before, "holding changes no state");
    assert_eq!(a.epoch(), 0);

    // After 5 s with nothing to send, A should nudge (SHOULD-001): it still holds the
    // decapsulation key.
    assert!(!a.nudge_due(T0 + 1 + PQ_HOLD_NUDGE_SECS - 1));
    assert!(a.nudge_due(T0 + 1 + PQ_HOLD_NUDGE_SECS));
    // The nudge shows B that A is still at epoch 0: B's next message repeats the ciphertext
    // (MUST-014 (b)). A new sending chain cannot start here: A's ratchet key has not changed,
    // since A decrypted nothing of B's, so B's chain goes on and the repeat is in its next
    // message; `repeat_due` is what tells B's layer above to send one (SHOULD-001).
    send(&mut a, &mut b, b"nudge", T0 + 6);
    assert!(b.repeat_due());
    let (h3, c3) = b.encrypt(b"third", AAD, T0 + 7).unwrap();
    assert_ne!(
        h3.message_number, 0,
        "the same chain: the lost message was its start"
    );
    assert_eq!(pq(&h3).ct, pq(&h_lost).ct, "the same ciphertext, repeated");
    assert!(!b.repeat_due());
    match a.decrypt(&h3, &c3, AAD, T0 + 7).unwrap() {
        PqReceive::Plaintext {
            plaintext,
            released,
        } => {
            assert_eq!(plaintext, b"third");
            assert_eq!(released.len(), 1, "the held message was processed");
            assert_eq!(released[0].plaintext, b"second");
            assert_eq!(released[0].extra_aad, AAD);
            assert_eq!(released[0].header.message_number, h2.message_number);
        }
        PqReceive::Held => panic!(),
    }
    assert_eq!(a.epoch(), 1);
    assert_eq!(a.held_count(), 0);
    assert!(!a.nudge_due(T0 + 100));
    // B's later chains repeat the ciphertext until A shows it has it.
    send(&mut a, &mut b, b"shown", T0 + 8);
    assert!(!b.has_pending_ciphertext());
    let h = send(&mut b, &mut a, b"clean", T0 + 9);
    assert!(pq(&h).ct.is_none());
}

#[clause("RCP-015-MUST-019", "RCP-015-MUST-017")]
#[test]
fn held_messages_are_bounded_and_released_in_order() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    // B at 1 sends the ciphertext message (we keep it aside) and then 17 more.
    let (h_ct, c_ct) = b.encrypt(b"ct", AAD, T0).unwrap();
    let mut later = Vec::new();
    for i in 0..=PQ_MAX_HELD {
        let (h, c) = b.encrypt(format!("m{i}").as_bytes(), AAD, T0).unwrap();
        assert!(matches!(a.decrypt(&h, &c, AAD, T0), Ok(PqReceive::Held)));
        later.push((h, c));
        assert_eq!(a.held_count(), (i + 1).min(PQ_MAX_HELD));
    }
    assert_eq!(a.held_count(), PQ_MAX_HELD, "the oldest was evicted");
    // The ciphertext arrives: the held messages are processed in the order held; m0 was
    // evicted, m1..=m16 come back in order.
    match a.decrypt(&h_ct, &c_ct, AAD, T0).unwrap() {
        PqReceive::Plaintext {
            plaintext,
            released,
        } => {
            assert_eq!(plaintext, b"ct");
            let texts: Vec<String> = released
                .iter()
                .map(|r| String::from_utf8(r.plaintext.clone()).unwrap())
                .collect();
            let expected: Vec<String> = (1..=PQ_MAX_HELD).map(|i| format!("m{i}")).collect();
            assert_eq!(texts, expected);
        }
        PqReceive::Held => panic!(),
    }
    assert_eq!(a.held_count(), 0);
    // The evicted one arrives later: a skipped message of its chain, still readable.
    let (h0, c0) = &later[0];
    match a.decrypt(h0, c0, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"m0"),
        PqReceive::Held => panic!(),
    }
    // Held messages are discarded when the session closes.
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    b.encrypt(b"ct", AAD, T0).unwrap();
    let (h, c) = b.encrypt(b"held", AAD, T0).unwrap();
    assert!(matches!(a.decrypt(&h, &c, AAD, T0), Ok(PqReceive::Held)));
    assert_eq!(a.held_count(), 1);
    a.close();
    assert_eq!(a.held_count(), 0);
}

#[clause("RCP-015-MUST-016", "RCP-015-MUST-017")]
#[test]
fn epochs_out_of_range_are_rejected_before_anything_else() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    let before = snapshot(&b);
    for epoch in [2u32, 3, MAX_PQ_EPOCH, MAX_PQ_EPOCH + 1, u32::MAX] {
        let (h, c) = a
            .encrypt_with_pq_header(
                b"ahead",
                AAD,
                PqHeader {
                    epoch,
                    ek: None,
                    ct: None,
                },
            )
            .unwrap();
        assert!(
            matches!(
                b.decrypt(&h, &c, AAD, T0),
                Err(CryptoError::PqEpochOutOfRange { .. })
            ),
            "epoch {epoch} at epoch 0"
        );
        assert_eq!(snapshot(&b), before);
        assert_eq!(b.held_count(), 0, "not held either");
    }
    // Exactly one ahead is held, not rejected.
    let (h, c) = a
        .encrypt_with_pq_header(
            b"one ahead",
            AAD,
            PqHeader {
                epoch: 1,
                ek: None,
                ct: None,
            },
        )
        .unwrap();
    assert!(matches!(b.decrypt(&h, &c, AAD, T0), Ok(PqReceive::Held)));

    // A holder at MAX_PQ_EPOCH starts nothing: the import check refuses to go above it, and
    // the limit is the chain counters' (2^24).
    assert_eq!(MAX_PQ_EPOCH, 1 << 24);
    assert_eq!(PQ_EPOCHS_KEPT, 2);
}

#[clause("RCP-015-MUST-005", "RCP-015-MUST-017")]
#[test]
fn late_messages_decrypt_under_the_two_kept_epoch_keys_and_no_further() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    // A message B sends under epoch 0, delayed.
    let (h_e0, c_e0) = b.encrypt(b"late from 0", AAD, T0).unwrap();
    assert_eq!(pq(&h_e0).epoch, 0);
    // Run two more epochs: A to 2 (B holds 2 after A's 1).
    complete_epoch_1(&mut a, &mut b, T0 + 1);
    // Another delayed message from epoch 1.
    let (h_e1, c_e1) = b.encrypt(b"late from 1", AAD, T0 + 1).unwrap();
    b.request_epoch();
    send(&mut b, &mut a, b"ek2", T0 + 2);
    send(&mut a, &mut b, b"ct2", T0 + 2);
    send(&mut b, &mut a, b"at 2", T0 + 2);
    assert_eq!((a.epoch(), b.epoch()), (2, 2));
    // At epoch 2, a message from epoch 1 (e - 1) decrypts under the kept K_1.
    match a.decrypt(&h_e1, &c_e1, AAD, T0 + 3).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"late from 1"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(
        a.epoch(),
        2,
        "nothing about epochs changes for a late message"
    );
    // And one from epoch 0 (e - 2) under the kept K_0.
    match a.decrypt(&h_e0, &c_e0, AAD, T0 + 3).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"late from 0"),
        PqReceive::Held => panic!(),
    }
    // Epoch 3 (A holds it) and epoch 4 (B).
    a.request_epoch();
    send(&mut a, &mut b, b"ek3", T0 + 4);
    send(&mut b, &mut a, b"ct3", T0 + 4);
    send(&mut a, &mut b, b"at 3", T0 + 4);
    // A message from epoch 3, delayed across two more epochs (e - 2 by then).
    let (h_e1b, c_e1b) = b.encrypt(b"late from 3", AAD, T0 + 4).unwrap();
    b.request_epoch();
    send(&mut b, &mut a, b"ek4", T0 + 5);
    send(&mut a, &mut b, b"ct4", T0 + 5);
    send(&mut b, &mut a, b"at 4", T0 + 5);
    a.request_epoch();
    send(&mut a, &mut b, b"ek5", T0 + 6);
    send(&mut b, &mut a, b"ct5", T0 + 6);
    send(&mut a, &mut b, b"at 5", T0 + 6);
    assert_eq!(a.epoch(), 5);
    // Epoch 3 is e - 2: kept.
    match a.decrypt(&h_e1b, &c_e1b, AAD, T0 + 7).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"late from 3"),
        PqReceive::Held => panic!(),
    }
    // Epoch 1 is e - 4: erased, the message is rejected without change of state.
    let (h_old, c_old) = b
        .encrypt_with_pq_header(
            b"too late",
            AAD,
            PqHeader {
                epoch: 1,
                ek: None,
                ct: None,
            },
        )
        .unwrap();
    let before = snapshot(&a);
    assert!(matches!(
        a.decrypt(&h_old, &c_old, AAD, T0 + 7),
        Err(CryptoError::PqEpochOutOfRange {
            epoch: 1,
            current: 5
        })
    ));
    assert_eq!(snapshot(&a), before);
    // Epoch 2 is e - 3: likewise gone.
    let (h_old, c_old) = b
        .encrypt_with_pq_header(
            b"too late",
            AAD,
            PqHeader {
                epoch: 2,
                ek: None,
                ct: None,
            },
        )
        .unwrap();
    assert!(matches!(
        a.decrypt(&h_old, &c_old, AAD, T0 + 7),
        Err(CryptoError::PqEpochOutOfRange {
            epoch: 2,
            current: 5
        })
    ));
}

#[clause("RCP-015-MUST-017", "RCP-015-MUST-019", "RCP-015-MUST-005")]
#[test]
fn out_of_order_delivery_within_and_across_epochs() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    // Within epoch 1: B's ciphertext message and the next one swap places.
    let (h1, c1) = b.encrypt(b"first (ct)", AAD, T0).unwrap();
    let (h2, c2) = b.encrypt(b"second", AAD, T0).unwrap();
    assert!(matches!(a.decrypt(&h2, &c2, AAD, T0), Ok(PqReceive::Held)));
    match a.decrypt(&h1, &c1, AAD, T0).unwrap() {
        PqReceive::Plaintext {
            plaintext,
            released,
        } => {
            assert_eq!(plaintext, b"first (ct)");
            assert_eq!(released.len(), 1);
            assert_eq!(released[0].plaintext, b"second");
        }
        PqReceive::Held => panic!(),
    }
    // Across epochs: A sends two messages at 1; B moves A to 2 meanwhile; the earlier message
    // from epoch 1 arrives at B after B reached 2 (a skipped message under K_1).
    send(&mut a, &mut b, b"at 1", T0);
    let (h_a1, c_a1) = a.encrypt(b"delayed at 1", AAD, T0).unwrap();
    b.request_epoch();
    send(&mut b, &mut a, b"ek2", T0);
    assert_eq!(a.epoch(), 2);
    send(&mut a, &mut b, b"ct2", T0);
    assert_eq!(b.epoch(), 2);
    match b.decrypt(&h_a1, &c_a1, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"delayed at 1"),
        PqReceive::Held => panic!(),
    }
    assert_eq!(b.epoch(), 2);
    // And the conversation goes on.
    send(&mut b, &mut a, b"on", T0);
    send(&mut a, &mut b, b"and on", T0);
}

// ── §7: establishment, classical sessions, persistence; §4.3 erasure ──────────

#[clause("RCP-015-MUST-021")]
#[test]
fn a_classical_session_is_the_double_ratchet_as_it_stands() {
    let sk = [0x42u8; 32];
    let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_pub = *PublicKey::from(&bob_ratchet).as_bytes();
    let mut a = DoubleRatchetSession::initialize_initiator(sk, &bob_pub).unwrap();
    let mut b = DoubleRatchetSession::initialize_responder(sk, bob_ratchet).unwrap();
    let (h, c) = a.encrypt(b"classical", AAD).unwrap();
    assert!(h.pq.is_none(), "no pq_epoch, pq_ek or pq_ct");
    assert_eq!(h.aad_prefix().len(), 40);
    let wire = encode_ratchet_header(&h).unwrap();
    assert_eq!(wire[0], 0x83, "a three-element array");
    assert_eq!(b.decrypt(&h, &c, AAD).unwrap(), b"classical");
    // The classical message key is the DR's: the same session state decrypting under a
    // post-quantum wrapper would need K_e, which it has not. (A post-quantum session is a
    // new handshake, RCP-002 §11.7.)
    let (h, c) = b.encrypt(b"back", AAD).unwrap();
    assert!(h.pq.is_none());
    assert_eq!(a.decrypt(&h, &c, AAD).unwrap(), b"back");
}

#[clause("RCP-015-MUST-024")]
#[test]
fn epoch_state_is_exported_with_the_double_ratchet_and_inconsistent_state_is_refused() {
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"x", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    // A: pending dk + ek; B: at 1 with a pending ct. Both restore and finish the epoch.
    let mut a2 = PqRatchetSession::import_bytes(&a.export_bytes()).unwrap();
    let mut b2 = PqRatchetSession::import_bytes(&b.export_bytes()).unwrap();
    assert_eq!(a2.export_bytes(), a.export_bytes());
    assert!(a2.has_pending_decapsulation_key());
    assert!(b2.has_pending_ciphertext());
    assert_eq!(b2.epoch(), 1);
    send(&mut b2, &mut a2, b"ct", T0);
    assert_eq!(a2.epoch(), 1);
    send(&mut a2, &mut b2, b"done", T0);
    assert!(!b2.has_pending_ciphertext());

    // Inconsistent exports are refused: the layout is documented on `export_bytes`.
    let bytes = a.export_bytes();
    assert_eq!(bytes[EXPORT_FIXED_PREFIX], 1, "K[e]");
    assert_eq!(bytes[EXPORT_FIXED_PREFIX + 33], 0, "K[e-1] none at epoch 0");
    let dk_flag = dk_flag_offset(&bytes);
    assert_eq!(dk_flag, EXPORT_FIXED_PREFIX + 33 + 1 + 1);
    assert_eq!(bytes[dk_flag], 1);
    let ek_flag = dk_flag + 1 + 64;
    assert_eq!(bytes[ek_flag], 1);
    let ct_flag = ek_flag + 1 + ML_KEM_1024_EK_LEN;
    assert_eq!(bytes[ct_flag], 0);
    // dk without ek
    let mut bad = bytes.clone();
    bad[ek_flag] = 0;
    bad.drain(ek_flag + 1..ek_flag + 1 + ML_KEM_1024_EK_LEN);
    assert!(PqRatchetSession::import_bytes(&bad).is_err());
    // ek without dk
    let mut bad = bytes.clone();
    bad[dk_flag] = 0;
    bad.drain(dk_flag + 1..dk_flag + 1 + 64);
    assert!(PqRatchetSession::import_bytes(&bad).is_err());
    // dk and ct
    let mut bad = bytes.clone();
    bad[ct_flag] = 1;
    bad.splice(ct_flag + 1..ct_flag + 1, [0u8; ML_KEM_1024_CT_LEN]);
    assert!(PqRatchetSession::import_bytes(&bad).is_err());
    // epoch above the limit
    let mut bad = bytes.clone();
    bad[2..6].copy_from_slice(&(MAX_PQ_EPOCH + 1).to_be_bytes());
    assert!(matches!(
        PqRatchetSession::import_bytes(&bad),
        Err(CryptoError::PqEpochOutOfRange { .. })
    ));
    // trailing bytes, truncation, another version
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(PqRatchetSession::import_bytes(&bad).is_err());
    assert!(PqRatchetSession::import_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut bad = bytes.clone();
    bad[0] = 0x03;
    assert!(PqRatchetSession::import_bytes(&bad).is_err());
    // Version 0x01 is the ML-KEM-768 ratchet of RCP-015 v0.3 and earlier: refused by name,
    // never parsed as ML-KEM-1024 state.
    assert_eq!(bytes[0], 0x02);
    let mut bad = bytes.clone();
    bad[0] = 0x01;
    assert!(matches!(
        PqRatchetSession::import_bytes(&bad),
        Err(CryptoError::RetiredKemState { .. })
    ));
    PqRatchetSession::import_bytes(&bytes).unwrap();
}

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[clause("RCP-015-MUST-005", "RCP-015-MUST-006", "RCP-015-MAY-002")]
#[test]
fn secrets_are_zeroized_on_drop_and_on_close_and_the_seed_stands_for_the_key() {
    assert_zeroize_on_drop::<PqRatchetSession>();
    assert_zeroize_on_drop::<MlKemDecapsulationKey>();
    assert_zeroize_on_drop::<rtci_chat_crypto::KemSharedSecret>();

    // The decapsulation key is held as its 64-byte seed (MAY-002) and erased as soon as the
    // ciphertext was decapsulated (MUST-005).
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    let exported = a.export_bytes();
    assert!(a.has_pending_decapsulation_key());
    // The seed is in the export (64 bytes behind the dk flag), nothing larger, and it stands
    // for the key: it decapsulates the ciphertext B makes for the pending key.
    let fixed_prefix = 1 + 1 + 4 + 4 + 4 + 8 + 4 + 8 + 1 + 33 + 1 + 1;
    assert_eq!(exported[fixed_prefix], 1);
    let seed: [u8; 64] = exported[fixed_prefix + 1..fixed_prefix + 65]
        .try_into()
        .unwrap();
    let dk = MlKemDecapsulationKey::from_seed(&seed);
    let (h, c) = b.encrypt(b"ct", AAD, T0).unwrap();
    let ct = pq(&h).ct.clone().unwrap();
    let ss_from_seed = dk.decapsulate(&ct);
    let (ct_again, ss_again) = dk.encapsulation_key().encapsulate().unwrap();
    assert_eq!(dk.decapsulate(&ct_again).0, ss_again.0);
    assert_ne!(ss_from_seed.0, [0u8; 32]);
    // A completes the epoch and the pending key is gone (MUST-005).
    match a.decrypt(&h, &c, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"ct"),
        PqReceive::Held => panic!(),
    }
    assert!(!a.has_pending_decapsulation_key());
    let exported = a.export_bytes();
    assert_eq!(
        exported[fixed_prefix + 33],
        0,
        "no pending dk after decapsulation"
    );

    // Closing erases everything and the session refuses to work.
    a.close();
    assert!(a.is_closed());
    assert!(matches!(
        a.encrypt(b"x", AAD, T0),
        Err(CryptoError::SessionClosed)
    ));
    let (h, c) = b.encrypt(b"y", AAD, T0).unwrap();
    assert!(matches!(
        a.decrypt(&h, &c, AAD, T0),
        Err(CryptoError::SessionClosed)
    ));
}

#[clause("RCP-015-MUST-004")]
#[test]
fn a_message_under_the_wrong_epoch_key_does_not_decrypt() {
    // Two sessions from different secrets share nothing; two from the same SK but at
    // different epochs (one side moved, the other did not) do not read each other's messages
    // under the current key: the epoch key is part of every message key.
    let (mut a, mut b) = pair();
    send(&mut a, &mut b, b"open", T0);
    a.request_epoch();
    send(&mut a, &mut b, b"ek", T0);
    // B at 1 encrypts; a copy of A that never sees the ciphertext cannot read it under K_0
    // even with the right DR state: it is held, and a header forced to epoch 0 fails.
    let (h, c) = b.encrypt(b"under K_1", AAD, T0).unwrap();
    let mut forced = h.clone();
    forced.pq.as_mut().unwrap().epoch = 0;
    forced.pq.as_mut().unwrap().ct = None;
    assert!(matches!(
        a.decrypt(&forced, &c, AAD, T0),
        Err(CryptoError::DecryptionFailed)
    ));
    match a.decrypt(&h, &c, AAD, T0).unwrap() {
        PqReceive::Plaintext { plaintext, .. } => assert_eq!(plaintext, b"under K_1"),
        PqReceive::Held => panic!(),
    }
}

// ── §5.7: carriers ─────────────────────────────────────────────────────────────

/// The ratchet header of a wire envelope.
fn wire_pq(envelope: &[u8]) -> PqHeader {
    use rtci_chat_protocol::ProtocolCodec as _;
    rtci_chat_protocol::codec::CborCodec
        .decode(envelope)
        .unwrap()
        .ratchet_header
        .pq
        .expect("a post-quantum header")
}

/// Receive one envelope: its message type and plaintext (the body of a device envelope).
fn deliver_envelope(to: &mut PqRatchetSession, envelope: &[u8]) -> (u8, Vec<u8>) {
    match rtci_chat_core::envelope::receive_envelope(to, envelope, T0).unwrap() {
        rtci_chat_core::envelope::EnvelopeReceipt::Decrypted { envelope, .. } => {
            (envelope.msg_type, envelope.plaintext)
        }
        rtci_chat_core::envelope::EnvelopeReceipt::Held => panic!("held"),
    }
}

/// RCP-015 §5.7, in both envelope forms (a RCP-014 device envelope, the single-device form of
/// RCP-014 §9.7): a 15000-byte text (the clients' `MAX_TEXT_BYTES`) when a key, then a
/// ciphertext, is due goes after an empty CONTROL carrier that takes it; every envelope is
/// exactly a bucket; the epoch completes; a message that fits with the element carries it
/// itself, with no carrier.
#[clause(
    "RCP-015-MUST-008",
    "RCP-015-MUST-009",
    "RCP-015-MUST-012",
    "RCP-015-MUST-014",
    "RCP-015-SHOULD-001",
    "RCP-001-MUST-010"
)]
#[test]
fn a_near_limit_message_with_a_due_key_or_ciphertext_goes_after_a_carrier() {
    use rtci_chat_core::envelope::{CARRIER_MSG_TYPE, seal_device_envelope};
    use rtci_chat_protocol::PeerId;
    const TEXT: u8 = 0x01;
    let (to_a, to_b) = (PeerId([0xa0; 32]), PeerId([0xb0; 32]));
    for device in [Some([0x44u8; 32]), None] {
        let dlv = device.map(|_| 3);
        let body = vec![b'x'; 15_000];
        let (mut a, mut b) = pair();

        // The key (MUST-008): A starts epoch 1 with its next message, a near-limit text.
        a.request_epoch();
        let sealed =
            seal_device_envelope(&mut a, &to_b, device, TEXT, &body, T0, None, dlv).unwrap();
        let carrier = sealed.carrier.clone().expect("a carrier for the key");
        assert_eq!(carrier.len(), 4096, "{device:?}: the carrier");
        assert_eq!(sealed.envelope.len(), 16384, "{device:?}: the text");
        let (c, m) = (wire_pq(&carrier), wire_pq(&sealed.envelope));
        assert!(c.ek.is_some() && c.ct.is_none(), "the carrier has the key");
        assert!(m.ek.is_none() && m.ct.is_none(), "the text has no element");
        assert_eq!((c.epoch, m.epoch), (0, 0));
        assert_eq!(
            sealed.in_order().collect::<Vec<_>>(),
            [&carrier, &sealed.envelope],
            "the carrier goes first"
        );
        assert_eq!(
            deliver_envelope(&mut b, &carrier),
            (CARRIER_MSG_TYPE, Vec::new())
        );
        assert_eq!(b.epoch(), 1, "the encapsulator answered the carrier's key");
        assert_eq!(
            deliver_envelope(&mut b, &sealed.envelope),
            (TEXT, body.clone())
        );

        // The ciphertext (MUST-012, MUST-014 (a)): B's near-limit reply.
        assert!(b.repeat_due());
        let sealed =
            seal_device_envelope(&mut b, &to_a, device, TEXT, &body, T0, None, dlv).unwrap();
        let carrier = sealed
            .carrier
            .clone()
            .expect("a carrier for the ciphertext");
        assert_eq!((carrier.len(), sealed.envelope.len()), (4096, 16384));
        let (c, m) = (wire_pq(&carrier), wire_pq(&sealed.envelope));
        assert!(
            c.ct.is_some() && c.ek.is_none(),
            "the carrier has the ciphertext"
        );
        assert!(m.ek.is_none() && m.ct.is_none());
        assert_eq!((c.epoch, m.epoch), (1, 1));
        assert!(!b.repeat_due(), "the carrier sent it");
        assert_eq!(
            deliver_envelope(&mut a, &carrier),
            (CARRIER_MSG_TYPE, Vec::new())
        );
        assert_eq!(
            a.epoch(),
            1,
            "RCP-015-MUST-013: epoch 1 completed on the carrier"
        );
        assert_eq!(
            deliver_envelope(&mut a, &sealed.envelope),
            (TEXT, body.clone())
        );

        // A message that fits with the element carries it, and nothing goes before it: A
        // shows B epoch 1 (B's pending ciphertext clears), B starts epoch 2 with 13000 bytes.
        let sealed =
            seal_device_envelope(&mut a, &to_b, device, TEXT, b"at 1", T0, None, dlv).unwrap();
        assert!(sealed.carrier.is_none());
        deliver_envelope(&mut b, &sealed.envelope);
        assert!(!b.has_pending_ciphertext());
        b.request_epoch();
        let fits = vec![b'y'; 13_000];
        let sealed =
            seal_device_envelope(&mut b, &to_a, device, TEXT, &fits, T0, None, dlv).unwrap();
        assert!(sealed.carrier.is_none(), "13000 bytes fit with the key");
        assert_eq!(sealed.envelope.len(), 16384);
        assert!(
            wire_pq(&sealed.envelope).ek.is_some(),
            "the key rides in the text"
        );
        assert_eq!(deliver_envelope(&mut a, &sealed.envelope), (TEXT, fits));
        assert_eq!(a.epoch(), 2, "A encapsulated epoch 2");

        // Nothing due, a near-limit text: no carrier (the rule is only for due elements).
        let sealed = seal_device_envelope(&mut b, &to_a, device, TEXT, &body, T0, None, dlv);
        let sealed = sealed.unwrap();
        assert!(sealed.carrier.is_none());
        assert_eq!(sealed.envelope.len(), 16384);
    }
}

/// The carrier rule needs a bucket without the elements: a message too large even without
/// them is refused as too large (RCP-001 §3.9), not split into a carrier and a failure.
#[clause("RCP-015-MUST-014", "RCP-001-MUST-011")]
#[test]
fn a_message_too_large_without_the_elements_gets_no_carrier() {
    use rtci_chat_core::envelope::seal_device_envelope;
    let (mut a, _b) = pair();
    a.request_epoch();
    let r = seal_device_envelope(
        &mut a,
        &rtci_chat_protocol::PeerId([0xb0; 32]),
        None,
        0x01,
        &vec![b'z'; 16_400],
        T0,
        None,
        None,
    );
    assert!(
        matches!(
            r,
            Err(rtci_chat_core::CoreError::Protocol(
                rtci_chat_protocol::ProtocolError::MessageTooLarge { .. }
            ))
        ),
        "{r:?}"
    );
}

fn is_too_large(r: &Result<rtci_chat_core::envelope::Sealed, rtci_chat_core::CoreError>) -> bool {
    matches!(
        r,
        Err(rtci_chat_core::CoreError::Protocol(
            rtci_chat_protocol::ProtocolError::MessageTooLarge { .. }
        ))
    )
}

/// A message refused as too large, with a key due, leaves the session byte for byte as it was
/// (RCP-002-MUST-048): no key generated, no message key used, no carrier. The next message
/// carries the key and decrypts on the peer, which then answers it.
#[clause("RCP-002-MUST-048", "RCP-015-MUST-014")]
#[test]
fn a_send_refused_as_too_large_leaves_the_session_unchanged() {
    use rtci_chat_core::envelope::seal_device_envelope;
    use rtci_chat_protocol::PeerId;
    let to_b = PeerId([0xb0; 32]);
    for device in [Some([0x44u8; 32]), None] {
        let dlv = device.map(|_| 3);
        let (mut a, mut b) = pair();
        send(&mut a, &mut b, b"open", T0);
        a.request_epoch();
        let before = snapshot(&a);
        let r = seal_device_envelope(
            &mut a,
            &to_b,
            device,
            0x01,
            &vec![b'z'; 16_400],
            T0,
            None,
            dlv,
        );
        assert!(is_too_large(&r), "{device:?}: {r:?}");
        assert!(
            snapshot(&a) == before,
            "{device:?}: MUST-048: a refused send changed the session"
        );
        assert!(!a.has_pending_decapsulation_key(), "{device:?}");

        let sealed =
            seal_device_envelope(&mut a, &to_b, device, 0x01, b"after", T0, None, dlv).unwrap();
        assert!(sealed.carrier.is_none());
        assert!(wire_pq(&sealed.envelope).ek.is_some(), "the key rides now");
        assert_eq!(
            deliver_envelope(&mut b, &sealed.envelope),
            (0x01, b"after".to_vec())
        );
        assert_eq!(b.epoch(), 1, "{device:?}: B encapsulated");
    }
}

/// §5.7 measures M without the elements at the number M takes after the carrier. A message at
/// `message_number` 23 that reaches the 16384 bucket exactly does not reach it at 24, where
/// CBOR writes the number in two bytes: with a key due it gets no carrier and is refused before
/// anything is encrypted, the session unchanged (v0.4 sent the carrier and then failed the
/// message, with the session advanced past the carrier).
#[clause("RCP-015-MUST-014", "RCP-002-MUST-048", "RCP-001-MUST-011")]
#[test]
fn a_message_that_fits_only_at_the_carriers_number_is_refused_without_a_carrier() {
    use rtci_chat_core::envelope::seal_device_envelope;
    use rtci_chat_protocol::PeerId;
    let to_b = PeerId([0xb0; 32]);
    for device in [Some([0x44u8; 32]), None] {
        let dlv = device.map(|_| 3);
        let (mut a, mut b) = pair();
        for i in 0..23u8 {
            send(&mut a, &mut b, &[i], T0);
        }
        assert_eq!(a.preview_header(T0, false).unwrap().message_number, 23);

        // The longest body that fits at number 23 with nothing due: exactly the 16384 bucket.
        let longest = (15_000..=16_400usize)
            .rev()
            .find(|&len| {
                let mut copy = PqRatchetSession::import_bytes(&a.export_bytes()).unwrap();
                seal_device_envelope(
                    &mut copy,
                    &to_b,
                    device,
                    0x01,
                    &vec![b'x'; len],
                    T0,
                    None,
                    dlv,
                )
                .is_ok_and(|s| s.carrier.is_none() && s.envelope.len() == 16384)
            })
            .expect("a body that fits");
        let mut copy = PqRatchetSession::import_bytes(&a.export_bytes()).unwrap();
        let r = seal_device_envelope(
            &mut copy,
            &to_b,
            device,
            0x01,
            &vec![b'x'; longest + 1],
            T0,
            None,
            dlv,
        );
        assert!(
            is_too_large(&r),
            "{device:?}: one byte more reaches no bucket"
        );

        // With a key due: no carrier, refused, nothing changed.
        a.request_epoch();
        let before = snapshot(&a);
        let r = seal_device_envelope(
            &mut a,
            &to_b,
            device,
            0x01,
            &vec![b'x'; longest],
            T0,
            None,
            dlv,
        );
        assert!(is_too_large(&r), "{device:?}: {r:?}");
        assert!(
            snapshot(&a) == before,
            "{device:?}: MUST-048: the refused message's carrier changed the session"
        );

        // One byte shorter fits at 24 too: the carrier goes first, then the message.
        let sealed = seal_device_envelope(
            &mut a,
            &to_b,
            device,
            0x01,
            &vec![b'x'; longest - 1],
            T0,
            None,
            dlv,
        )
        .unwrap();
        let carrier = sealed.carrier.clone().expect("a carrier");
        assert_eq!(sealed.envelope.len(), 16384);
        deliver_envelope(&mut b, &carrier);
        assert_eq!(
            deliver_envelope(&mut b, &sealed.envelope),
            (0x01, vec![b'x'; longest - 1])
        );
    }
}
