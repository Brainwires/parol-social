//! RCP-002 conformance — receiving Double Ratchet messages (§5.7) and skipped message
//! keys (§5.8).
//!
//! RCP-002-MUST-041: a receiver changes no session state for a message that fails
//! authentication. Session state is compared through the persistence export, which holds
//! every field of a session.
//!
//! RCP-002-MUST-042: the complete ratchet header is in the AEAD associated data.
//! RCP-002-MUST-043 / -044: one message skips at most 1000 keys; a session stores at most
//! 2000 and deletes the oldest first.

use rtci_chat_clause::clause;
use rtci_chat_core::envelope::{
    decrypt_for_peer, encrypt_for_peer, encrypt_into_envelope, try_bootstrap_and_decrypt,
};
use rtci_chat_core::session::SessionManager;
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::{RatchetHeader, RatchetSession};
use rtci_chat_protocol::address::PeerId;
use x25519_dalek::{PublicKey, StaticSecret};

const AAD: &[u8] = b"cleartext header";
const NOW: u64 = 1_700_000_000;

/// Initiator and responder over one shared secret.
fn session_pair() -> (DoubleRatchetSession, DoubleRatchetSession) {
    let shared_secret = [0x42u8; 32];
    let bob_ratchet = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bob_ratchet_pub = *PublicKey::from(&bob_ratchet).as_bytes();
    let alice =
        DoubleRatchetSession::initialize_initiator(shared_secret, &bob_ratchet_pub).unwrap();
    let bob = DoubleRatchetSession::initialize_responder(shared_secret, bob_ratchet).unwrap();
    (alice, bob)
}

/// Messages both ways, a DH ratchet step on each side per round.
fn converse(alice: &mut DoubleRatchetSession, bob: &mut DoubleRatchetSession) {
    for round in 0..3u8 {
        let (h, ct) = alice.encrypt(&[1, round], AAD).unwrap();
        assert_eq!(bob.decrypt(&h, &ct, AAD).unwrap(), [1, round]);
        let (h, ct) = bob.encrypt(&[2, round], AAD).unwrap();
        assert_eq!(alice.decrypt(&h, &ct, AAD).unwrap(), [2, round]);
    }
}

/// The message must be refused and the session must be what it was.
fn assert_refused_without_effect(
    session: &mut DoubleRatchetSession,
    header: &RatchetHeader,
    ciphertext: &[u8],
    aad: &[u8],
    what: &str,
) {
    let before = session.export_bytes();
    assert!(
        session.decrypt(header, ciphertext, aad).is_err(),
        "{what}: must not decrypt"
    );
    assert!(
        session.export_bytes() == before,
        "{what}: a message that failed authentication changed session state (RCP-002-MUST-041)"
    );
}

#[clause("RCP-002-MUST-041")]
#[test]
fn message_failing_authentication_changes_no_ratchet_state() {
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);
    let (header, ct) = alice.encrypt(b"genuine", AAD).unwrap();

    let mut tampered = ct.clone();
    tampered[0] ^= 0x01;
    assert_refused_without_effect(&mut bob, &header, &tampered, AAD, "tampered ciphertext");
    assert_refused_without_effect(&mut bob, &header, &ct, b"other", "other associated data");

    // A header announcing a new ratchet key asks for a DH ratchet step.
    let mut new_key = header.clone();
    new_key.ratchet_key = [0x77; 32];
    assert_refused_without_effect(&mut bob, &new_key, &ct, AAD, "unknown ratchet key");
    new_key.previous_chain_length = 400;
    assert_refused_without_effect(&mut bob, &new_key, &ct, AAD, "unknown key, long chain");

    // Message numbers ahead of the chain ask for skipped keys: inside the limit and past it.
    for ahead in [
        1,
        300,
        300,
        300,
        300,
        5_000,
        u32::MAX - header.message_number,
    ] {
        let mut skipping = header.clone();
        skipping.message_number += ahead;
        assert_refused_without_effect(&mut bob, &skipping, &ct, AAD, "message number ahead");
    }

    // The genuine message still decrypts, and so does everything after it.
    assert_eq!(bob.decrypt(&header, &ct, AAD).unwrap(), b"genuine");
    assert_refused_without_effect(&mut bob, &header, &ct, AAD, "replay");
    converse(&mut alice, &mut bob);
}

#[clause("RCP-002-MUST-041")]
#[test]
fn skipped_key_is_deleted_only_by_a_message_that_authenticates() {
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);
    let (h1, ct1) = alice.encrypt(b"one", AAD).unwrap();
    let (h2, ct2) = alice.encrypt(b"two", AAD).unwrap();
    // The second arrives first: the key of the first waits as a skipped key.
    assert_eq!(bob.decrypt(&h2, &ct2, AAD).unwrap(), b"two");

    let mut tampered = ct1.clone();
    *tampered.last_mut().unwrap() ^= 0x80;
    assert_refused_without_effect(&mut bob, &h1, &tampered, AAD, "tampered late message");
    assert_refused_without_effect(&mut bob, &h1, &[], AAD, "empty late message");

    assert_eq!(bob.decrypt(&h1, &ct1, AAD).unwrap(), b"one");
    assert_refused_without_effect(&mut bob, &h1, &ct1, AAD, "replayed late message");
    converse(&mut alice, &mut bob);
}

#[clause("RCP-002-MUST-041")]
#[test]
fn envelope_of_another_session_leaves_every_session_as_it_was() {
    let me = PeerId([0xEE; 32]);
    let sessions = SessionManager::new();
    let mut peers = Vec::new();
    for n in 1..=3u8 {
        let (theirs, ours) = session_pair();
        sessions.add_session(PeerId([n; 32]), ours);
        peers.push((PeerId([n; 32]), theirs));
    }
    let export = |sessions: &SessionManager| {
        let mut all: Vec<_> = sessions
            .export_all()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        all.sort();
        all
    };

    // A third identity's envelope, tried against each of our sessions.
    let (mut stranger, _) = session_pair();
    let before = export(&sessions);
    let foreign = encrypt_into_envelope(&mut stranger, &me, 0x01, b"?", NOW, None).unwrap();
    for (peer, _) in &peers {
        assert!(decrypt_for_peer(&sessions, peer, &foreign).is_err());
    }
    assert!(export(&sessions) == before);

    for (peer, theirs) in &mut peers {
        let env = encrypt_into_envelope(theirs, &me, 0x01, b"hello", NOW, None).unwrap();
        assert_eq!(
            decrypt_for_peer(&sessions, peer, &env).unwrap().plaintext,
            b"hello"
        );
        let reply = encrypt_for_peer(&sessions, peer, 0x01, b"hi", NOW, None).unwrap();
        let decoded = rtci_chat_core::envelope::decrypt_from_envelope(theirs, &reply).unwrap();
        assert_eq!(decoded.plaintext, b"hi");
    }
}

#[clause("RCP-002-MUST-041")]
#[test]
fn first_message_failing_authentication_replaces_no_session() {
    let our_ik = [0x0A; 32];
    let scanner_ik = [0x0B; 32];
    let scanner = PeerId::from_public_key(&scanner_ik);
    let me = PeerId::from_public_key(&our_ik);

    // A session we already hold with that identity.
    let sessions = SessionManager::new();
    let (mut theirs, ours) = session_pair();
    sessions.add_session(scanner, ours);
    let before = sessions.export_all();

    // A first message naming that identity, made without our pairing seed.
    let qr = rtci_chat_core::bootstrap::generate_qr_payload_with_ratchet(&our_ik, None).unwrap();
    let ratchet_pub = *PublicKey::from(&StaticSecret::from(qr.ratchet_secret)).as_bytes();
    let mut forger = DoubleRatchetSession::initialize_initiator([0x66; 32], &ratchet_pub).unwrap();
    let forged = encrypt_into_envelope(
        &mut forger,
        &me,
        0x01,
        b"forged",
        NOW,
        Some(PeerId(scanner_ik)),
    )
    .unwrap();
    assert!(
        try_bootstrap_and_decrypt(&sessions, &forged, &our_ik, &qr.seed, &qr.ratchet_secret)
            .is_err()
    );
    assert!(sessions.export_all() == before);

    let env = encrypt_into_envelope(&mut theirs, &me, 0x01, b"still here", NOW, None).unwrap();
    assert_eq!(
        decrypt_for_peer(&sessions, &scanner, &env)
            .unwrap()
            .plaintext,
        b"still here"
    );
}

// -- §5.7 rule 2 — the whole ratchet header is authenticated ------------------

#[clause("RCP-002-MUST-042")]
#[test]
fn ratchet_header_altered_in_transit_fails_authentication() {
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);

    // Alice's previous chain: three messages, of which Bob gets the first only for now.
    let (h, ct) = alice.encrypt(b"a0", AAD).unwrap();
    assert_eq!(bob.decrypt(&h, &ct, AAD).unwrap(), b"a0");
    let (h_skipped, ct_skipped) = alice.encrypt(b"a1", AAD).unwrap();
    let (h_late, ct_late) = alice.encrypt(b"a2", AAD).unwrap();
    // A message from Bob moves Alice to a new sending chain.
    let (h, ct) = bob.encrypt(b"b", AAD).unwrap();
    assert_eq!(alice.decrypt(&h, &ct, AAD).unwrap(), b"b");
    let (header, ct) = alice.encrypt(b"first of the new chain", AAD).unwrap();
    assert_ne!(header.ratchet_key, h_late.ratchet_key);
    assert_eq!(header.previous_chain_length, 3);

    // previous_chain_length raised (keys for messages never sent) and lowered (the previous
    // chain closed before its late messages).
    for pn in [4, 500, 1000, u32::MAX, 2, 1, 0] {
        let mut altered = header.clone();
        altered.previous_chain_length = pn;
        assert_refused_without_effect(&mut bob, &altered, &ct, AAD, "previous_chain_length");
    }
    for n in [1, 2, 999, u32::MAX] {
        let mut altered = header.clone();
        altered.message_number = n;
        assert_refused_without_effect(&mut bob, &altered, &ct, AAD, "message_number");
    }
    for byte in [0, 8, 31] {
        let mut altered = header.clone();
        altered.ratchet_key[byte] ^= 0x01;
        assert_refused_without_effect(&mut bob, &altered, &ct, AAD, "ratchet_key");
    }

    // The genuine message decrypts afterwards, and the previous chain's late messages too:
    // the first through the chain's skipped keys, with its own header checked the same way.
    assert_eq!(
        bob.decrypt(&header, &ct, AAD).unwrap(),
        b"first of the new chain"
    );
    let mut altered = h_skipped.clone();
    altered.previous_chain_length += 1;
    assert_refused_without_effect(
        &mut bob,
        &altered,
        &ct_skipped,
        AAD,
        "previous_chain_length of a skipped message",
    );
    assert_eq!(bob.decrypt(&h_skipped, &ct_skipped, AAD).unwrap(), b"a1");
    assert_eq!(bob.decrypt(&h_late, &ct_late, AAD).unwrap(), b"a2");
    converse(&mut alice, &mut bob);
}

// -- §5.8 — skipped message keys ----------------------------------------------

/// `gap` messages from Alice that never arrive, then one that does: `gap` skipped keys.
fn lose(
    alice: &mut DoubleRatchetSession,
    bob: &mut DoubleRatchetSession,
    gap: usize,
) -> Vec<(RatchetHeader, Vec<u8>)> {
    let lost: Vec<_> = (0..gap)
        .map(|_| alice.encrypt(b"lost", AAD).unwrap())
        .collect();
    let (h, ct) = alice.encrypt(b"arrives", AAD).unwrap();
    assert_eq!(bob.decrypt(&h, &ct, AAD).unwrap(), b"arrives");
    lost
}

#[clause("RCP-002-MUST-043")]
#[test]
fn one_message_skips_at_most_1000_keys() {
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);

    // 1001 messages missing before it: refused, nothing stored.
    let mut ahead: Vec<_> = (0..1002)
        .map(|_| alice.encrypt(b"x", AAD).unwrap())
        .collect();
    let (h, ct) = ahead.pop().unwrap();
    assert_refused_without_effect(&mut bob, &h, &ct, AAD, "1001 skipped keys");
    // 1000 missing: accepted, and each of the 1000 can still arrive.
    let (h, ct) = ahead.pop().unwrap();
    assert_eq!(bob.decrypt(&h, &ct, AAD).unwrap(), b"x");
    for (h, ct) in [&ahead[0], &ahead[999]] {
        assert_eq!(bob.decrypt(h, ct, AAD).unwrap(), b"x");
    }

    // The limit counts both chains of a message that starts a new one: 600 missing on the
    // previous chain and 401 on the new one is 1001.
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);
    let (h, ct) = alice.encrypt(b"a0", AAD).unwrap();
    bob.decrypt(&h, &ct, AAD).unwrap();
    for _ in 0..600 {
        alice.encrypt(b"lost", AAD).unwrap();
    }
    let (h, ct) = bob.encrypt(b"b", AAD).unwrap();
    alice.decrypt(&h, &ct, AAD).unwrap();
    let mut new_chain: Vec<_> = (0..402)
        .map(|_| alice.encrypt(b"y", AAD).unwrap())
        .collect();
    let (h, ct) = new_chain.pop().unwrap();
    assert_eq!((h.previous_chain_length, h.message_number), (601, 401));
    assert_refused_without_effect(&mut bob, &h, &ct, AAD, "600 + 401 skipped keys");
    let (h, ct) = new_chain.pop().unwrap();
    assert_eq!(bob.decrypt(&h, &ct, AAD).unwrap(), b"y");
}

#[clause("RCP-002-MUST-044")]
#[test]
fn full_skipped_key_store_evicts_the_oldest_and_refuses_nothing() {
    let (mut alice, mut bob) = session_pair();
    converse(&mut alice, &mut bob);

    // 2700 skipped keys in three gaps, the middle one on another chain: a store of 2000
    // keeps the newest 2000 and the session accepts every one of the three messages.
    let first = lose(&mut alice, &mut bob, 900);
    let (h, ct) = bob.encrypt(b"b", AAD).unwrap();
    alice.decrypt(&h, &ct, AAD).unwrap();
    let second = lose(&mut alice, &mut bob, 900);
    let third = lose(&mut alice, &mut bob, 900);

    // The 700 oldest are gone, oldest first.
    for (h, ct) in [&first[0], &first[350], &first[699]] {
        assert_refused_without_effect(&mut bob, h, ct, AAD, "evicted skipped key");
    }
    for (h, ct) in [
        &first[700],
        &first[899],
        &second[0],
        &second[899],
        &third[0],
        &third[899],
    ] {
        assert_eq!(bob.decrypt(h, ct, AAD).unwrap(), b"lost");
    }

    // The order survives the persistence export: the restored session evicts the key the
    // original would have evicted next.
    let mut restored = DoubleRatchetSession::import_bytes(&bob.export_bytes()).unwrap();
    assert!(restored.export_bytes() == bob.export_bytes());
    let fourth = lose(&mut alice, &mut restored, 7);
    assert_refused_without_effect(&mut restored, &first[701].0, &first[701].1, AAD, "evicted");
    assert_eq!(
        restored.decrypt(&first[702].0, &first[702].1, AAD).unwrap(),
        b"lost"
    );
    assert_eq!(
        restored.decrypt(&fourth[0].0, &fourth[0].1, AAD).unwrap(),
        b"lost"
    );
    converse(&mut alice, &mut restored);
}
