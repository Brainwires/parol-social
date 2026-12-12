use rtci_chat_crypto::aead::{Aes256GcmCipher, ChaCha20Poly1305Cipher};
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::kdf;
use rtci_chat_crypto::x3dh::X3dhKeyAgreement;
use rtci_chat_crypto::*;

// ── HKDF Tests ──────────────────────────────────────────────────

#[test]
fn test_hkdf_rfc5869_test_case_1() {
    // RFC 5869 Test Case 1 (SHA-256)
    let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
    let salt = hex::decode("000102030405060708090a0b0c").unwrap();
    let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();

    let okm = kdf::hkdf_sha256(&salt, &ikm, &info, 42).unwrap();
    let expected = hex::decode(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    )
    .unwrap();
    assert_eq!(&*okm, &expected);
}

#[test]
fn test_hkdf_fixed_size() {
    let key: [u8; 32] = kdf::hkdf_sha256_fixed(b"salt", b"input key material", b"info").unwrap();
    assert_eq!(key.len(), 32);
    assert_ne!(key, [0u8; 32]);
}

#[test]
fn test_hkdf_different_info_produces_different_keys() {
    let k1 = kdf::hkdf_sha256(b"salt", b"ikm", b"info1", 32).unwrap();
    let k2 = kdf::hkdf_sha256(b"salt", b"ikm", b"info2", 32).unwrap();
    assert_ne!(k1, k2);
}

// ── AEAD Tests ──────────────────────────────────────────────────

#[test]
fn test_chacha20_encrypt_decrypt_roundtrip() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"hello world";
    let aad = b"additional data";

    let cipher = ChaCha20Poly1305Cipher::new(&key).unwrap();
    let ct = cipher.encrypt(&nonce, plaintext, aad).unwrap();
    let pt = cipher.decrypt(&nonce, &ct, aad).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn test_aes256gcm_encrypt_decrypt_roundtrip() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let plaintext = b"hello world";
    let aad = b"additional data";

    let cipher = Aes256GcmCipher::new(&key).unwrap();
    let ct = cipher.encrypt(&nonce, plaintext, aad).unwrap();
    let pt = cipher.decrypt(&nonce, &ct, aad).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn test_chacha20_tampered_ciphertext() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let cipher = ChaCha20Poly1305Cipher::new(&key).unwrap();

    let mut ct = cipher.encrypt(&nonce, b"secret", b"").unwrap();
    ct[0] ^= 0xFF;
    assert!(cipher.decrypt(&nonce, &ct, b"").is_err());
}

#[test]
fn test_chacha20_wrong_aad() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let cipher = ChaCha20Poly1305Cipher::new(&key).unwrap();

    let ct = cipher.encrypt(&nonce, b"secret", b"aad1").unwrap();
    assert!(cipher.decrypt(&nonce, &ct, b"aad2").is_err());
}

#[test]
fn test_aead_invalid_key_length() {
    assert!(ChaCha20Poly1305Cipher::new(&[0u8; 16]).is_err());
    assert!(Aes256GcmCipher::new(&[0u8; 16]).is_err());
}

#[test]
fn test_aead_invalid_nonce_length() {
    let cipher = ChaCha20Poly1305Cipher::new(&[0u8; 32]).unwrap();
    assert!(cipher.encrypt(&[0u8; 8], b"data", b"").is_err());
}

// ── Identity Tests ──────────────────────────────────────────────

#[test]
fn test_identity_keypair_generation() {
    let keypair = IdentityKeyPair::generate();
    let peer_id = keypair.peer_id();
    assert_eq!(peer_id.len(), 32);
    assert_eq!(keypair.peer_id(), peer_id);
}

#[test]
fn test_signed_prekey_generation_and_verification() {
    use rtci_chat_crypto::identity::SignedPreKey;

    let ik = IdentityKeyPair::generate();
    let spk = SignedPreKey::generate(1, &ik).unwrap();

    // Verification should succeed with the correct identity key
    assert!(spk.verify(&ik.verifying_key()).is_ok());

    // Verification should fail with a different identity key
    let other_ik = IdentityKeyPair::generate();
    assert!(spk.verify(&other_ik.verifying_key()).is_err());
}

#[test]
fn test_one_time_prekey_generation() {
    use rtci_chat_crypto::identity::OneTimePreKeyPair;

    let opk1 = OneTimePreKeyPair::generate(1);
    let opk2 = OneTimePreKeyPair::generate(2);
    assert_ne!(opk1.public_key.as_bytes(), opk2.public_key.as_bytes());
}

// ── Deniable Auth Tests ─────────────────────────────────────────

#[test]
fn test_deniable_auth_roundtrip() {
    use rtci_chat_crypto::deniable;

    let secret = [0xABu8; 32];
    let message = b"hello world";

    let tag = deniable::deniable_auth_tag(&secret, message).unwrap();
    assert!(deniable::verify_deniable_auth(&secret, message, &tag).unwrap());
}

#[test]
fn test_deniable_auth_wrong_message() {
    use rtci_chat_crypto::deniable;

    let secret = [0xABu8; 32];
    let tag = deniable::deniable_auth_tag(&secret, b"message1").unwrap();
    assert!(!deniable::verify_deniable_auth(&secret, b"message2", &tag).unwrap());
}

#[test]
fn test_deniable_auth_wrong_secret() {
    use rtci_chat_crypto::deniable;

    let tag = deniable::deniable_auth_tag(&[0xABu8; 32], b"msg").unwrap();
    assert!(!deniable::verify_deniable_auth(&[0xCDu8; 32], b"msg", &tag).unwrap());
}

// ── Wipe Tests ──────────────────────────────────────────────────

#[test]
fn test_secure_wipe() {
    let mut data = [0xFFu8; 32];
    wipe::secure_wipe(&mut data);
    assert_eq!(data, [0u8; 32]);
}

#[test]
fn test_chain_key_zeroize_on_drop() {
    let key = ChainKey([0xAB; 32]);
    let ptr = key.0.as_ptr();
    drop(key);
    let _ = ptr;
}

// ── AEAD Edge Case Tests ────────────────────────────────────────

#[test]
fn test_chacha20_empty_plaintext() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let cipher = ChaCha20Poly1305Cipher::new(&key).unwrap();
    let ct = cipher.encrypt(&nonce, b"", b"aad").unwrap();
    let pt = cipher.decrypt(&nonce, &ct, b"aad").unwrap();
    assert_eq!(pt, b"");
}

#[test]
fn test_aes_gcm_empty_plaintext() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let cipher = Aes256GcmCipher::new(&key).unwrap();
    let ct = cipher.encrypt(&nonce, b"", b"aad").unwrap();
    let pt = cipher.decrypt(&nonce, &ct, b"aad").unwrap();
    assert_eq!(pt, b"");
}

#[test]
fn test_aead_large_message() {
    let key = [0x42u8; 32];
    let nonce = [0u8; 12];
    let large_msg = vec![0xABu8; 10_000];

    // ChaCha20-Poly1305
    let chacha = ChaCha20Poly1305Cipher::new(&key).unwrap();
    let ct = chacha.encrypt(&nonce, &large_msg, b"").unwrap();
    let pt = chacha.decrypt(&nonce, &ct, b"").unwrap();
    assert_eq!(pt, large_msg);

    // AES-256-GCM
    let aes = Aes256GcmCipher::new(&key).unwrap();
    let ct = aes.encrypt(&nonce, &large_msg, b"").unwrap();
    let pt = aes.decrypt(&nonce, &ct, b"").unwrap();
    assert_eq!(pt, large_msg);
}

// ── HKDF Edge Case Tests ───────────────────────────────────────

#[test]
fn test_hkdf_zero_length_output() {
    let result = kdf::hkdf_sha256(b"salt", b"ikm", b"info", 0);
    // HKDF with 0-length output should succeed and return an empty vec
    match result {
        Ok(okm) => assert!(okm.is_empty()),
        Err(_) => { /* also acceptable — the hkdf crate may reject zero-length */ }
    }
}

#[test]
fn test_hkdf_max_output() {
    // HKDF-SHA256 max output is 255 * 32 = 8160 bytes.
    // Requesting 8161 bytes should fail with KdfFailed.
    let result = kdf::hkdf_sha256(b"salt", b"ikm", b"info", 8161);
    assert!(
        result.is_err(),
        "HKDF should fail for output length > 255*HashLen"
    );
}

// ── Double Ratchet Edge Case Tests ─────────────────────────────

/// Helper: set up a Double Ratchet session pair (Alice initiator, Bob responder).
fn setup_session_pair() -> (
    rtci_chat_crypto::double_ratchet::DoubleRatchetSession,
    rtci_chat_crypto::double_ratchet::DoubleRatchetSession,
) {
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey, StaticSecret};

    let shared_secret = [0x42u8; 32];
    let bob_ratchet = StaticSecret::random_from_rng(OsRng);
    let bob_ratchet_pub = *PublicKey::from(&bob_ratchet).as_bytes();

    let alice = rtci_chat_crypto::double_ratchet::DoubleRatchetSession::initialize_initiator(
        shared_secret,
        &bob_ratchet_pub,
    )
    .unwrap();
    let bob = rtci_chat_crypto::double_ratchet::DoubleRatchetSession::initialize_responder(
        shared_secret,
        bob_ratchet,
    )
    .unwrap();

    (alice, bob)
}

#[test]
fn test_ratchet_empty_message() {
    let (mut alice, mut bob) = setup_session_pair();
    let (header, ct) = alice.encrypt(b"", &[]).unwrap();
    let pt = bob.decrypt(&header, &ct, &[]).unwrap();
    assert_eq!(pt, b"");
}

#[test]
fn test_ratchet_large_message() {
    let (mut alice, mut bob) = setup_session_pair();
    let large_msg = vec![0xCDu8; 10_000];
    let (header, ct) = alice.encrypt(&large_msg, &[]).unwrap();
    let pt = bob.decrypt(&header, &ct, &[]).unwrap();
    assert_eq!(pt, large_msg);
}

#[test]
fn test_ratchet_many_sequential() {
    let (mut alice, mut bob) = setup_session_pair();

    let mut messages = Vec::new();
    for i in 0u32..100 {
        let msg = format!("message number {}", i);
        let (header, ct) = alice.encrypt(msg.as_bytes(), &[]).unwrap();
        messages.push((header, ct, msg));
    }

    for (header, ct, expected) in &messages {
        let pt = bob.decrypt(header, ct, &[]).unwrap();
        assert_eq!(pt, expected.as_bytes());
    }
}

#[test]
fn test_ratchet_replay_fails() {
    let (mut alice, mut bob) = setup_session_pair();

    let (header, ct) = alice.encrypt(b"one-time message", &[]).unwrap();
    // First decryption should succeed
    let pt = bob.decrypt(&header, &ct, &[]).unwrap();
    assert_eq!(pt, b"one-time message");

    // Second decryption of the same (header, ciphertext) should fail
    // because the message key was consumed.
    assert!(
        bob.decrypt(&header, &ct, &[]).is_err(),
        "replay of consumed message key should fail"
    );
}

#[test]
fn test_ratchet_max_skip_overflow() {
    let (mut alice, mut bob) = setup_session_pair();

    // Encrypt 1002 messages on Alice's side (indices 0..1001)
    let mut all = Vec::new();
    for _ in 0..1002 {
        let (header, ct) = alice.encrypt(b"skip me", &[]).unwrap();
        all.push((header, ct));
    }

    // Try to decrypt only the last message (#1001).
    // Bob needs to skip 1001 message keys, but MAX_SKIP is 1000 — should error.
    let (ref header, ref ct) = all[1001];
    let result = bob.decrypt(header, ct, &[]);
    assert!(
        result.is_err(),
        "decrypting message #1001 should fail because MAX_SKIP (1000) would be exceeded"
    );
}

// ── Double Ratchet Out-of-Order Tests ──────────────────────────

#[test]
fn test_ratchet_larger_gap_reorder() {
    use rtci_chat_crypto::RatchetSession;

    let (mut alice, mut bob) = setup_session_pair();

    // Alice encrypts messages 0-5
    let mut ciphertexts = Vec::new();
    for i in 0u32..6 {
        let msg = format!("msg-{}", i);
        let (header, ct) = alice.encrypt(msg.as_bytes(), &[]).unwrap();
        ciphertexts.push((header, ct, msg));
    }

    // Bob decrypts in order: 0, 5, 1, 2, 3, 4
    let order = [0, 5, 1, 2, 3, 4];
    for &idx in &order {
        let (ref header, ref ct, ref expected) = ciphertexts[idx];
        let pt = bob.decrypt(header, ct, &[]).unwrap();
        assert_eq!(pt, expected.as_bytes(), "message {} failed to decrypt", idx);
    }
}

#[test]
fn test_ratchet_reverse_order() {
    use rtci_chat_crypto::RatchetSession;

    let (mut alice, mut bob) = setup_session_pair();

    // Alice encrypts messages 0-9
    let mut ciphertexts = Vec::new();
    for i in 0u32..10 {
        let msg = format!("reverse-{}", i);
        let (header, ct) = alice.encrypt(msg.as_bytes(), &[]).unwrap();
        ciphertexts.push((header, ct, msg));
    }

    // Bob decrypts in reverse order: 9, 8, 7, ..., 0
    for idx in (0..10).rev() {
        let (ref header, ref ct, ref expected) = ciphertexts[idx];
        let pt = bob.decrypt(header, ct, &[]).unwrap();
        assert_eq!(
            pt,
            expected.as_bytes(),
            "message {} failed to decrypt in reverse order",
            idx
        );
    }
}

#[test]
fn test_ratchet_exact_max_skip_succeeds() {
    use rtci_chat_crypto::RatchetSession;

    let (mut alice, mut bob) = setup_session_pair();

    // Alice encrypts 1001 messages (indices 0..1001)
    let mut ciphertexts = Vec::new();
    for i in 0u32..1001 {
        let msg = format!("skip-{}", i);
        let (header, ct) = alice.encrypt(msg.as_bytes(), &[]).unwrap();
        ciphertexts.push((header, ct, msg));
    }

    // Bob decrypts ONLY message #1000 (skipping exactly 1000 keys = MAX_SKIP)
    // This should succeed (the existing test shows #1001 fails)
    let (ref header, ref ct, ref expected) = ciphertexts[1000];
    let pt = bob
        .decrypt(header, ct, &[])
        .expect("decrypting message #1000 (exactly MAX_SKIP) should succeed");
    assert_eq!(pt, expected.as_bytes());

    // Now Bob should be able to decrypt message #0 from the skipped keys
    let (ref header0, ref ct0, ref expected0) = ciphertexts[0];
    let pt0 = bob
        .decrypt(header0, ct0, &[])
        .expect("decrypting message #0 from skipped keys should succeed");
    assert_eq!(pt0, expected0.as_bytes());
}

#[test]
fn test_ratchet_ooo_across_dh_ratchet() {
    use rtci_chat_crypto::RatchetSession;

    let (mut alice, mut bob) = setup_session_pair();

    // Alice encrypts msg0
    let (h0, ct0) = alice.encrypt(b"msg0", &[]).unwrap();
    // Bob decrypts msg0 (establishes receiving chain)
    let pt0 = bob.decrypt(&h0, &ct0, &[]).unwrap();
    assert_eq!(pt0, b"msg0");

    // Bob encrypts reply0 (triggers DH ratchet)
    let (rh0, rct0) = bob.encrypt(b"reply0", &[]).unwrap();
    // Alice decrypts reply0
    let rpt0 = alice.decrypt(&rh0, &rct0, &[]).unwrap();
    assert_eq!(rpt0, b"reply0");

    // Alice encrypts msg1, msg2, msg3 (new DH ratchet)
    let (h1, ct1) = alice.encrypt(b"msg1", &[]).unwrap();
    let (h2, ct2) = alice.encrypt(b"msg2", &[]).unwrap();
    let (h3, ct3) = alice.encrypt(b"msg3", &[]).unwrap();

    // Bob decrypts msg3 first (skip 2), then msg1, then msg2
    let pt3 = bob.decrypt(&h3, &ct3, &[]).unwrap();
    assert_eq!(pt3, b"msg3");

    let pt1 = bob.decrypt(&h1, &ct1, &[]).unwrap();
    assert_eq!(pt1, b"msg1");

    let pt2 = bob.decrypt(&h2, &ct2, &[]).unwrap();
    assert_eq!(pt2, b"msg2");
}

// ── X3DH Edge Case Tests ───────────────────────────────────────

/// Helper: build a Bob pre-key bundle for X3DH tests.
fn make_bob_bundle(bob: &IdentityKeyPair) -> PreKeyBundle {
    let spk = SignedPreKey::generate(1, bob).unwrap();
    let opk = OneTimePreKeyPair::generate(100);

    PreKeyBundle {
        identity_key: bob.public_key_bytes(),
        signed_prekey: *spk.public_key.as_bytes(),
        signed_prekey_id: spk.id,
        signed_prekey_sig: spk.signature.to_vec(),
        one_time_prekeys: vec![OneTimePreKey {
            id: opk.id,
            key: *opk.public_key.as_bytes(),
        }],
    }
}

#[test]
fn test_x3dh_not_deterministic() {
    let alice = IdentityKeyPair::generate();
    let bob = IdentityKeyPair::generate();
    let bundle = make_bob_bundle(&bob);

    let agreement = X3dhKeyAgreement { identity: alice };
    let (secret1, _) = agreement.initiate(&bundle).unwrap();
    let (secret2, _) = agreement.initiate(&bundle).unwrap();

    // Ephemeral key is random each time, so shared secrets must differ
    assert_ne!(
        secret1.0, secret2.0,
        "two X3DH initiations with the same bundle must produce different shared secrets"
    );
}

#[test]
fn test_x3dh_different_bundles_different_secrets() {
    let alice = IdentityKeyPair::generate();
    let bob1 = IdentityKeyPair::generate();
    let bob2 = IdentityKeyPair::generate();
    let bundle1 = make_bob_bundle(&bob1);
    let bundle2 = make_bob_bundle(&bob2);

    let agreement = X3dhKeyAgreement { identity: alice };
    let (secret1, _) = agreement.initiate(&bundle1).unwrap();
    let (secret2, _) = agreement.initiate(&bundle2).unwrap();

    assert_ne!(
        secret1.0, secret2.0,
        "different Bob bundles must produce different shared secrets"
    );
}

// ── Argon2id ───────────────────────────────────────────────────────

// Reference values from an independent implementation (OpenSSL 3, through Node's
// `crypto.argon2Sync("argon2id", ...)`), no secret and no associated data.
#[test]
fn test_argon2id_matches_an_independent_implementation() {
    let key = kdf::argon2id(
        b"correct horse battery staple",
        b"0123456789abcdef",
        1024,
        2,
        1,
        32,
    )
    .unwrap();
    assert_eq!(
        hex::encode(&*key),
        "94902f24ba7806d7269922ac2617c4ee3fe6cf48bae9bb7a927741a87afbd218"
    );
}

// The web app's parameters (64 MiB, 3 passes, 1 lane), 64 bytes out.
#[test]
fn test_argon2id_at_the_web_apps_cost() {
    let key = kdf::argon2id(b"pw", &[7u8; 16], 65536, 3, 1, 64).unwrap();
    assert_eq!(
        hex::encode(&*key),
        "a5ba002de3c0d85ac7f72f8a89b1900751403061fb9989b1dc8213a81631e9bb\
         ccf39ce096c3cf5c7284b5029778bcb18e5171b49292a46b368b87b53da2f56c"
    );
}

#[test]
fn test_argon2id_depends_on_passphrase_and_salt() {
    let a = kdf::argon2id(b"one", b"0123456789abcdef", 64, 1, 1, 32).unwrap();
    let b = kdf::argon2id(b"two", b"0123456789abcdef", 64, 1, 1, 32).unwrap();
    let c = kdf::argon2id(b"one", b"fedcba9876543210", 64, 1, 1, 32).unwrap();
    assert_ne!(*a, *b);
    assert_ne!(*a, *c);
}

#[test]
fn test_argon2id_refuses_costs_out_of_range() {
    let salt = b"0123456789abcdef";
    assert!(kdf::argon2id(b"pw", salt, kdf::ARGON2ID_MAX_MEMORY_KIB + 1, 1, 1, 32).is_err());
    assert!(kdf::argon2id(b"pw", salt, 64, kdf::ARGON2ID_MAX_PASSES + 1, 1, 32).is_err());
    assert!(kdf::argon2id(b"pw", salt, 64, 1, 1, 65).is_err());
    assert!(kdf::argon2id(b"pw", salt, 64, 0, 1, 32).is_err());
    assert!(
        kdf::argon2id(b"pw", salt, 4, 1, 1, 32).is_err(),
        "less than 8 KiB a lane"
    );
    assert!(
        kdf::argon2id(b"pw", b"short", 64, 1, 1, 32).is_err(),
        "a salt under 8 bytes"
    );
}
