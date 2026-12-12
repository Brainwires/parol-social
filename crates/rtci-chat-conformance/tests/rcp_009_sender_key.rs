//! RCP-009 conformance — group sender-key chain.

use rtci_chat_clause::clause;
use rtci_chat_crypto::sender_key::{SenderKeyMessage, SenderKeyState};

// -- §6.1 Symmetric encryption + chain advance ---------------------------------

#[clause("RCP-009-MUST-003", "RCP-009-MUST-008")]
#[test]
fn sender_encrypts_and_receiver_decrypts() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    let msg = sender.encrypt(b"hello group").unwrap();
    let out = receiver.decrypt(&msg).unwrap();
    assert_eq!(out, b"hello group");
}

// -- §6.1 Chain advance — two encrypts produce distinct chain_index ------------

#[clause("RCP-009-MUST-007")]
#[test]
fn chain_index_advances_per_message() {
    let mut sender = SenderKeyState::new();
    let m1 = sender.encrypt(b"one").unwrap();
    let m2 = sender.encrypt(b"two").unwrap();
    let m3 = sender.encrypt(b"three").unwrap();
    assert_eq!(m1.chain_index, 0);
    assert_eq!(m2.chain_index, 1);
    assert_eq!(m3.chain_index, 2);
}

// -- §6.2 Out-of-order decrypt via stored skipped keys -------------------------

#[clause("RCP-009-MUST-012", "RCP-009-MUST-013", "RCP-009-MUST-015")]
#[test]
fn out_of_order_delivery_with_skipped_keys() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    let m1 = sender.encrypt(b"one").unwrap();
    let m2 = sender.encrypt(b"two").unwrap();
    let m3 = sender.encrypt(b"three").unwrap();

    // Deliver 3, then 1, then 2 — all MUST decrypt correctly.
    assert_eq!(receiver.decrypt(&m3).unwrap(), b"three");
    assert_eq!(receiver.decrypt(&m1).unwrap(), b"one");
    assert_eq!(receiver.decrypt(&m2).unwrap(), b"two");
}

// -- §6.2 Stored key deleted after use (MUST-016) ------------------------------
// Re-delivering the same ciphertext after consuming its stored key must fail.

#[clause("RCP-009-MUST-016", "RCP-009-MUST-018")]
#[test]
fn stored_skipped_key_deleted_after_use() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    let m1 = sender.encrypt(b"one").unwrap();
    let m2 = sender.encrypt(b"two").unwrap();

    receiver.decrypt(&m2).unwrap();
    receiver.decrypt(&m1).unwrap();

    // Re-delivery of m1 after its stored key was consumed MUST fail.
    receiver
        .decrypt(&m1)
        .expect_err("MUST-016 / MUST-018: replay after key deletion must be rejected");
}

// -- §6.2 MAX_SKIP = 1000 resource cap ----------------------------------------

#[clause("RCP-009-MUST-014")]
#[test]
fn skip_beyond_max_is_rejected() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    // Consume 1002 messages on the sender, then try to decrypt only the last
    // one on the receiver — skip count = 1001 > MAX_SKIP.
    let mut last: Option<SenderKeyMessage> = None;
    for _ in 0..1002 {
        last = Some(sender.encrypt(b"x").unwrap());
    }
    let last = last.unwrap();
    receiver
        .decrypt(&last)
        .expect_err("MUST-014: skip > MAX_SKIP (1000) MUST be rejected");
}

// -- §6.1 Signature verification on ciphertext --------------------------------

#[clause("RCP-009-MUST-010", "RCP-009-MUST-011")]
#[test]
fn tampered_ciphertext_is_rejected_via_signature_check() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    let mut m = sender.encrypt(b"payload").unwrap();
    m.ciphertext[0] ^= 0xFF;
    receiver
        .decrypt(&m)
        .expect_err("MUST-011: tampered ciphertext MUST fail signature verification");
}

#[clause("RCP-009-MUST-011")]
#[test]
fn tampered_signature_is_rejected() {
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();

    let mut m = sender.encrypt(b"payload").unwrap();
    m.signature[0] ^= 0xFF;
    receiver
        .decrypt(&m)
        .expect_err("MUST-011: tampered signature MUST fail verification");
}

// -- §7 Sender key rotation --------------------------------------------------

#[clause("RCP-009-MUST-028", "RCP-009-MUST-030")]
#[test]
fn rotate_resets_chain_and_discards_old_state() {
    let mut sender = SenderKeyState::new();
    // Emit a few messages to advance chain_index.
    sender.encrypt(b"a").unwrap();
    sender.encrypt(b"b").unwrap();
    sender.encrypt(b"c").unwrap();

    let pre = sender.create_distribution([0xAA; 32]);
    assert_eq!(pre.chain_index, 3);

    sender.rotate();

    let post = sender.create_distribution([0xAA; 32]);
    assert_eq!(
        post.chain_index, 0,
        "MUST-030: rotate MUST reset chain index to 0"
    );
    assert_ne!(
        pre.chain_key, post.chain_key,
        "MUST-028: rotate MUST generate a new chain key"
    );
}

// -- §6.1 Nonce construction — per RCP-001 §9 scheme N-SENDERKEY --------------
// The library derives nonce = SHA-256(signing_pubkey)[0..8] || chain_index.be.
// Two senders with different signing keys MUST therefore produce distinct
// ciphertext streams even with identical chain_index values.

#[clause("RCP-009-MUST-009")]
#[test]
fn two_senders_produce_distinct_nonces_and_ciphertexts() {
    let mut s1 = SenderKeyState::new();
    let mut s2 = SenderKeyState::new();
    let m1 = s1.encrypt(b"same plaintext").unwrap();
    let m2 = s2.encrypt(b"same plaintext").unwrap();
    assert_eq!(m1.chain_index, m2.chain_index);
    assert_ne!(
        m1.ciphertext, m2.ciphertext,
        "N-SENDERKEY nonce depends on signing pubkey — distinct senders MUST diverge"
    );
}

// -- §5.2, §5.5, §5.6 algorithm identifiers (v0.4) ----------------------------

/// MUST-084 / MUST-010: the distribution and every message carry `alg` (Ed25519,
/// 0x01); the message's signature is over `alg || chain_index || ciphertext`;
/// an unknown value is refused before anything is verified, on the
/// distribution (no state is kept) and on the message (the chain is unchanged).
#[clause("RCP-009-MUST-084", "RCP-009-MUST-010")]
#[test]
fn alg_is_carried_signed_and_refused_when_unknown() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use rtci_chat_crypto::{CryptoError, ED25519};
    let mut sender = SenderKeyState::new();
    let dist = sender.create_distribution([0xAA; 32]);
    assert_eq!(dist.alg, ED25519);
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();
    assert_eq!(receiver.alg(), ED25519);
    let msg = sender.encrypt(b"group text").unwrap();
    assert_eq!(msg.alg, ED25519);

    // The signed bytes, by hand: alg, then the index big-endian, then the ciphertext.
    let mut signed = vec![ED25519];
    signed.extend_from_slice(&msg.chain_index.to_be_bytes());
    signed.extend_from_slice(&msg.ciphertext);
    let vk = VerifyingKey::from_bytes(&dist.signing_public_key).unwrap();
    let sig = Signature::from_slice(&msg.signature).unwrap();
    assert!(vk.verify(&signed, &sig).is_ok());
    assert!(
        vk.verify(&signed[1..], &sig).is_err(),
        "the v0.3 input, without alg"
    );

    // Round trip through CBOR keeps the identifier.
    let mut bytes = Vec::new();
    ciborium::into_writer(&msg, &mut bytes).unwrap();
    let back: SenderKeyMessage = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(back.alg, ED25519);
    let mut bytes = Vec::new();
    ciborium::into_writer(&dist, &mut bytes).unwrap();
    let back_dist: rtci_chat_crypto::sender_key::SenderKeyDistribution =
        ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(back_dist.alg, ED25519);

    for bad in [0x00u8, 0x02, 0x7f, 0xff] {
        let mut d = dist.clone();
        d.alg = bad;
        assert!(matches!(
            SenderKeyState::from_distribution(&d),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == bad
        ));
        let mut m = msg.clone();
        m.alg = bad;
        assert!(matches!(
            receiver.decrypt(&m),
            Err(CryptoError::UnknownAlgorithm { id, .. }) if id == bad
        ));
    }
    // The genuine message still decrypts: the refusals changed nothing.
    assert_eq!(receiver.decrypt(&back).unwrap(), b"group text");
}

/// The known answers of `sender_key_signing.json`: the chain from fixed secrets
/// reproduces the distribution, both messages and their signatures.
#[clause("RCP-009-MUST-010", "RCP-009-MUST-084")]
#[test]
fn sender_key_signing_vector() {
    use rtci_chat_conformance::vectors;
    use serde_json::Value;
    let v: Value = vectors::load("RCP-009", "sender_key_signing.json");
    let hex_of = |x: &Value| hex::decode(x.as_str().unwrap()).unwrap();
    let arr32 = |x: &Value| -> [u8; 32] { hex_of(x).try_into().unwrap() };
    let input = &v["input"];
    let mut sender = SenderKeyState::from_secrets(
        arr32(&input["chain_key"]),
        &arr32(&input["signing_seed"]),
        input["chain_index"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let dist = sender.create_distribution(arr32(&input["sender_peer_id"]));
    let ed = &v["expected"]["distribution"];
    assert_eq!(dist.alg, ed["alg"].as_u64().unwrap() as u8);
    assert_eq!(dist.signing_public_key, arr32(&ed["signing_public_key"]));
    assert_eq!(dist.chain_key, arr32(&ed["chain_key"]));
    let mut receiver = SenderKeyState::from_distribution(&dist).unwrap();
    for m in v["expected"]["messages"].as_array().unwrap() {
        let plaintext = hex_of(&m["plaintext"]);
        let msg = sender.encrypt(&plaintext).unwrap();
        assert_eq!(msg.chain_index, m["chain_index"].as_u64().unwrap() as u32);
        assert_eq!(msg.alg, m["alg"].as_u64().unwrap() as u8);
        assert_eq!(msg.ciphertext, hex_of(&m["ciphertext"]));
        assert_eq!(msg.signature, hex_of(&m["signature"]));
        let mut signable = vec![msg.alg];
        signable.extend_from_slice(&msg.chain_index.to_be_bytes());
        signable.extend_from_slice(&msg.ciphertext);
        assert_eq!(signable, hex_of(&m["signable"]));
        assert_eq!(receiver.decrypt(&msg).unwrap(), plaintext);
    }
}
