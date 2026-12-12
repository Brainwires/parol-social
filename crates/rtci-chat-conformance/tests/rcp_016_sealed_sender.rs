//! RCP-016 conformance — Sealed Sender Envelopes & Hardened Store-and-Forward Mailbox.
//!
//! Exercises every normative MUST, SHOULD, and MAY clause of `specs/RCP-016-sealed-sender.md`
//! against `rtci-chat-crypto::sealed_sender`, `rtci-chat-relay-server::storage::SealedMailboxStore`,
//! and the deterministic test vectors under `specs/vectors/RCP-016/`.

use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::mlkem::RETIRED_KEM_ID_ML_KEM_768;
use rtci_chat_crypto::sealed_sender::{
    DELIVERY_PUBLIC_KEY_LEN, DeliveryAuthKey, DeliveryAuthToken, DeliveryAuthVerifier,
    DeliveryKeyPair, DeliveryPublicKey, MAX_DELIVERY_AUTH_VERIFIERS, MAX_SEALED_PAYLOAD_LEN,
    MAX_SENDER_CERT_LIFETIME_MS, MailboxKey, SEALED_BUCKET_SIZES, SEALED_ENVELOPE_HEADER_LEN,
    SEALED_ENVELOPE_VERSION, SENDER_CERT_SIGNING_INPUT_LEN, SealedEnvelope, SenderCertificate,
    SenderTrustPolicy, derive_blinded_mailbox_id,
};
use rtci_chat_crypto::{CryptoError, IdentityKeyPair};
use rtci_chat_relay_server::storage::{
    MAX_SEALED_ENVELOPE_BYTES, MAX_SEALED_TTL_MS, MIN_SEALED_TTL_MS, SEALED_MAILBOX_FILE_MAGIC,
    SEALED_MAILBOX_FILE_VERSION, SealedMailboxConfig, SealedMailboxStore, SealedStorageError,
    SealedStoreOutcome,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

const T0_MS: u64 = 1_796_342_400_000; // 2026-12-04T00:00:00Z
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn hex_at(v: &serde_json::Value, path: &[&str]) -> Vec<u8> {
    let mut cur = v;
    for key in path {
        cur = cur
            .get(*key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"));
    }
    hex::decode(cur.as_str().expect("hex string")).expect("valid hex")
}

fn hex_arr<const N: usize>(v: &serde_json::Value, path: &[&str]) -> [u8; N] {
    hex_at(v, path)
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes at {path:?}"))
}

fn make_sender(
    ak_seed: u8,
    dk_seed: u8,
    delivery_key_id: u32,
    with_device_cert: bool,
) -> (IdentityKeyPair, DeviceKeyPair, SenderCertificate) {
    let ak = IdentityKeyPair::from_secret_bytes(&[ak_seed; 32]);
    let dk = DeviceKeyPair::from_secret_bytes(&[dk_seed; 32]);
    let dc = with_device_cert
        .then(|| DeviceCertificate::sign(&ak, &dk.public_key_bytes(), T0_MS / 1000));
    let cert = SenderCertificate::sign(
        &ak,
        &dk.public_key_bytes(),
        delivery_key_id,
        T0_MS,
        T0_MS + MAX_SENDER_CERT_LIFETIME_MS,
        dc,
    )
    .expect("valid sender cert");
    (ak, dk, cert)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn temp_mailbox_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "rcp016-conformance-{label}-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let file = dir.join("sealed_mailbox.rcp16");
    (dir, file)
}

// ── §3 Cryptographic Profile, Zeroization & Algorithm Agility ─────────────────

#[clause("RCP-016-MUST-001")]
#[test]
fn secrets_zeroize_and_debug_output_redacts_key_material() {
    let mut dkp = DeliveryKeyPair::from_secrets(7, [0x42; 32], [0x55; 64]);
    let dbg_dkp = format!("{dkp:?}");
    assert!(dbg_dkp.contains("REDACTED"));
    assert!(!dbg_dkp.contains("4242"));
    dkp.zeroize();
    assert_eq!(dkp.ml_kem_seed(), &[0u8; 64]);

    let mut mk = MailboxKey::from_bytes([0xAA; 32]);
    assert!(format!("{mk:?}").contains("REDACTED"));
    mk.zeroize();
    assert_eq!(mk.as_bytes(), &[0u8; 32]);

    let mut dak = DeliveryAuthKey::from_bytes([0xBB; 32]);
    let mut tok = dak.derive_token(&[0x11; 32], 1);
    assert!(format!("{dak:?}").contains("REDACTED"));
    assert!(format!("{tok:?}").contains("REDACTED"));
    dak.zeroize();
    tok.zeroize();
    assert_eq!(dak.as_bytes(), &[0u8; 32]);
    assert_eq!(tok.as_bytes(), &[0u8; 32]);
}

#[clause("RCP-016-MUST-002", "RCP-016-MAY-001")]
#[test]
fn rejects_unknown_version_retired_kem_id_and_unknown_sig_alg_before_crypto() {
    let (_, _, mut cert) = make_sender(0x01, 0x02, 7, false);
    let recip = DeliveryKeyPair::generate(7);
    let mut recip_pub = recip.public_key();
    let target = [0x33; 32];

    // Retired ML-KEM-768 (0x01) and unknown KEM IDs refused on DeliveryPublicKey.
    recip_pub.kem_id = RETIRED_KEM_ID_ML_KEM_768;
    assert!(matches!(
        recip_pub.check(),
        Err(CryptoError::UnknownAlgorithm { id: 0x01, .. })
    ));
    assert!(matches!(
        SealedEnvelope::seal(&recip_pub, target, &cert, b"hi"),
        Err(CryptoError::UnknownAlgorithm { id: 0x01, .. })
    ));
    let mut raw_dpk = recip.public_key().to_bytes();
    raw_dpk[4] = 0x99;
    assert!(matches!(
        DeliveryPublicKey::from_bytes(&raw_dpk),
        Err(CryptoError::UnknownAlgorithm { id: 0x99, .. })
    ));

    // Unknown SenderCertificate version or sig_alg rejected.
    cert.version = 0x02;
    assert!(matches!(
        cert.verify(T0_MS),
        Err(CryptoError::UnknownAlgorithm { id: 0x02, .. })
    ));
    cert.version = SEALED_ENVELOPE_VERSION;
    cert.sig_alg = 0x02;
    assert!(matches!(
        cert.verify(T0_MS),
        Err(CryptoError::UnknownAlgorithm { id: 0x02, .. })
    ));

    // Unknown SealedEnvelope version or kem_id rejected on wire parse and unseal.
    let (_, _, valid_cert) = make_sender(0x01, 0x02, 7, false);
    let env = SealedEnvelope::seal(&recip.public_key(), target, &valid_cert, b"hi").unwrap();
    let mut bad_ver = env.clone();
    bad_ver.version = 0x02;
    assert!(matches!(
        bad_ver.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::UnknownAlgorithm { id: 0x02, .. })
    ));
    assert!(matches!(
        SealedEnvelope::from_bytes(&bad_ver.to_bytes()),
        Err(CryptoError::UnknownAlgorithm { id: 0x02, .. })
    ));

    let mut bad_kem = env.clone();
    bad_kem.kem_id = RETIRED_KEM_ID_ML_KEM_768;
    assert!(matches!(
        bad_kem.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::UnknownAlgorithm { id: 0x01, .. })
    ));
}

// ── §4 Delivery Keys & Authenticated Bundles ──────────────────────────────────

#[clause("RCP-016-MUST-003")]
#[test]
fn delivery_public_key_deterministic_1605_byte_encoding_and_length_checks() {
    let kp = DeliveryKeyPair::from_secrets(42, [0x11; 32], [0x22; 64]);
    let pk = kp.public_key();
    let bytes = pk.to_bytes();
    assert_eq!(bytes.len(), DELIVERY_PUBLIC_KEY_LEN);
    assert_eq!(bytes.len(), 1605);
    assert_eq!(&bytes[0..4], &42u32.to_be_bytes());
    assert_eq!(bytes[4], 0x02);
    assert_eq!(DeliveryPublicKey::from_bytes(&bytes).unwrap(), pk);

    // Deterministic across re-instantiation from identical secrets.
    let kp2 = DeliveryKeyPair::from_secrets(42, [0x11; 32], [0x22; 64]);
    assert_eq!(kp2.public_key().to_bytes(), bytes);

    // Truncated / extended slices rejected.
    assert!(matches!(
        DeliveryPublicKey::from_bytes(&bytes[..1604]),
        Err(CryptoError::InvalidKeyLength {
            expected: 1605,
            got: 1604
        })
    ));
    let mut extended = bytes.to_vec();
    extended.push(0x00);
    assert!(matches!(
        DeliveryPublicKey::from_bytes(&extended),
        Err(CryptoError::InvalidKeyLength {
            expected: 1605,
            got: 1606
        })
    ));
}

#[clause("RCP-016-MUST-004")]
#[test]
fn validates_ml_kem_modulus_low_order_x25519_and_delivery_key_bundle() {
    let recip_ak = IdentityKeyPair::from_secret_bytes(&[0x09; 32]);
    let other_ak = IdentityKeyPair::from_secret_bytes(&[0x0A; 32]);
    let kp = DeliveryKeyPair::generate(11);
    let (_, _, cert) = make_sender(0x01, 0x02, 11, false);

    // FIPS 203 §7.2 modulus check failure (coefficient 0xFFF = 4095 >= q = 3329).
    let mut bad_ek_pub = kp.public_key();
    bad_ek_pub.ml_kem_ek.0[0] = 0xFF;
    bad_ek_pub.ml_kem_ek.0[1] |= 0x0F;
    assert!(matches!(
        bad_ek_pub.check(),
        Err(CryptoError::InvalidEncapsulationKey)
    ));
    assert!(matches!(
        SealedEnvelope::seal(&bad_ek_pub, recip_ak.peer_id(), &cert, b"x"),
        Err(CryptoError::InvalidEncapsulationKey)
    ));

    // Low-order X25519 recipient public key (all-zero point) rejected before KDF.
    let mut low_order_pub = kp.public_key();
    low_order_pub.x25519_pub = [0u8; 32];
    assert!(matches!(
        SealedEnvelope::seal(&low_order_pub, recip_ak.peer_id(), &cert, b"x"),
        Err(CryptoError::KeyAgreementFailed { .. })
    ));

    // Authenticated DeliveryKeyBundle checks.
    let bundle = kp.sign_bundle(&recip_ak, T0_MS + 3_600_000);
    bundle.verify(&recip_ak.peer_id(), T0_MS).unwrap();
    // Wrong expected PeerId rejected.
    assert!(bundle.verify(&other_ak.peer_id(), T0_MS).is_err());
    // Expired bundle rejected.
    assert!(
        bundle
            .verify(&recip_ak.peer_id(), T0_MS + 3_600_001)
            .is_err()
    );
    // Tampered signature rejected.
    let mut bad_sig = bundle.clone();
    bad_sig.signature[0] ^= 0x80;
    assert!(matches!(
        bad_sig.verify(&recip_ak.peer_id(), T0_MS),
        Err(CryptoError::SignatureVerificationFailed)
    ));
    // Tampered delivery_key_id invalidates signature.
    let mut bad_id = bundle.clone();
    bad_id.public_key.delivery_key_id = 999;
    assert!(matches!(
        bad_id.verify(&recip_ak.peer_id(), T0_MS),
        Err(CryptoError::SignatureVerificationFailed)
    ));
}

#[clause("RCP-016-SHOULD-001")]
#[test]
fn delivery_key_rotation_supports_grace_window_and_isolates_key_ids() {
    let (_, _, cert1) = make_sender(0x01, 0x02, 1, false);
    let (_, _, cert2) = make_sender(0x01, 0x02, 2, false);
    let old_kp = DeliveryKeyPair::generate(1);
    let new_kp = DeliveryKeyPair::generate(2);
    let target = [0x55; 32];

    let env_old = SealedEnvelope::seal(&old_kp.public_key(), target, &cert1, b"in-flight").unwrap();
    let env_new = SealedEnvelope::seal(&new_kp.public_key(), target, &cert2, b"fresh").unwrap();

    // During grace period, recipient dispatches by delivery_key_id.
    assert_eq!(env_old.delivery_key_id, 1);
    assert_eq!(env_new.delivery_key_id, 2);
    assert_eq!(
        env_old
            .unseal(&old_kp, T0_MS, &SenderTrustPolicy::AnyValidCertificate)
            .unwrap()
            .inner_envelope_bytes,
        b"in-flight"
    );
    assert_eq!(
        env_new
            .unseal(&new_kp, T0_MS, &SenderTrustPolicy::AnyValidCertificate)
            .unwrap()
            .inner_envelope_bytes,
        b"fresh"
    );
    // Cross-generation unseal fails cleanly.
    assert!(matches!(
        env_old.unseal(&new_kp, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));
}

// ── §5 Decentralized SenderCertificate ────────────────────────────────────────

#[clause("RCP-016-MUST-005", "RCP-016-MUST-006", "RCP-016-MUST-007")]
#[test]
fn sender_certificate_kat_lifetime_bounds_and_device_cert_verification() {
    let v: serde_json::Value = vectors::load("RCP-016", "sender_certificate.json");
    let ak = IdentityKeyPair::from_secret_bytes(&hex_arr::<32>(&v, &["input", "sender_ak_secret"]));
    let dk = DeviceKeyPair::from_secret_bytes(&hex_arr::<32>(&v, &["input", "sender_dk_secret"]));
    let delivery_key_id = v["input"]["delivery_key_id"].as_u64().unwrap() as u32;
    let not_before_ms = v["input"]["not_before_ms"].as_u64().unwrap();
    let not_after_ms = v["input"]["not_after_ms"].as_u64().unwrap();

    let cert = SenderCertificate::sign(
        &ak,
        &dk.public_key_bytes(),
        delivery_key_id,
        not_before_ms,
        not_after_ms,
        None,
    )
    .unwrap();

    assert_eq!(
        cert.sender_ak_pub.as_slice(),
        hex_at(&v, &["expected", "sender_ak_pub"]).as_slice()
    );
    assert_eq!(
        cert.sender_peer_id.as_slice(),
        hex_at(&v, &["expected", "sender_peer_id"]).as_slice()
    );
    assert_eq!(
        cert.sender_dk_pub.as_slice(),
        hex_at(&v, &["expected", "sender_dk_pub"]).as_slice()
    );
    assert_eq!(
        cert.sender_device_id.as_slice(),
        hex_at(&v, &["expected", "sender_device_id"]).as_slice()
    );
    assert_eq!(cert.signing_input().len(), SENDER_CERT_SIGNING_INPUT_LEN);
    assert_eq!(
        cert.signing_input().as_slice(),
        hex_at(&v, &["expected", "signing_input"]).as_slice()
    );
    assert_eq!(
        cert.ak_signature.as_slice(),
        hex_at(&v, &["expected", "ak_signature"]).as_slice()
    );
    let encoded = cert.to_bytes();
    assert_eq!(encoded.len(), 215);
    assert_eq!(
        encoded.as_slice(),
        hex_at(&v, &["expected", "encoded_without_device_cert"]).as_slice()
    );
    let (decoded, consumed) = SenderCertificate::from_bytes(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded, cert);

    // Freshness boundaries: valid at not_before and not_after, rejected outside.
    cert.verify(not_before_ms).unwrap();
    cert.verify(not_after_ms).unwrap();
    assert!(cert.verify(not_before_ms - 1).is_err());
    assert!(cert.verify(not_after_ms + 1).is_err());

    // Lifetime > 7d and inverted timestamps rejected on sign.
    assert!(
        SenderCertificate::sign(
            &ak,
            &dk.public_key_bytes(),
            7,
            not_before_ms,
            not_before_ms + MAX_SENDER_CERT_LIFETIME_MS + 1,
            None,
        )
        .is_err()
    );
    assert!(
        SenderCertificate::sign(
            &ak,
            &dk.public_key_bytes(),
            7,
            not_before_ms + 10,
            not_before_ms,
            None,
        )
        .is_err()
    );

    // Forged signature, mismatched PeerId, or mismatched DeviceCertificate rejected.
    let mut bad_sig = cert.clone();
    bad_sig.ak_signature[0] ^= 0x01;
    assert!(bad_sig.verify(not_before_ms).is_err());

    let mut bad_pid = cert.clone();
    bad_pid.sender_peer_id[0] ^= 0x01;
    assert!(bad_pid.verify(not_before_ms).is_err());

    let other_dk = DeviceKeyPair::from_secret_bytes(&[0x03; 32]);
    let wrong_dc = DeviceCertificate::sign(&ak, &other_dk.public_key_bytes(), not_before_ms / 1000);
    assert!(
        SenderCertificate::sign(
            &ak,
            &dk.public_key_bytes(),
            7,
            not_before_ms,
            not_after_ms,
            Some(wrong_dc.clone()),
        )
        .is_err()
    );

    let valid_dc = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), not_before_ms / 1000);
    let mut with_dc = SenderCertificate::sign(
        &ak,
        &dk.public_key_bytes(),
        7,
        not_before_ms,
        not_after_ms,
        Some(valid_dc),
    )
    .unwrap();
    with_dc.verify(not_before_ms).unwrap();
    with_dc.device_cert = Some(wrong_dc);
    assert!(with_dc.verify(not_before_ms).is_err());
}

#[clause("RCP-016-MUST-008")]
#[test]
fn unseal_enforces_contact_peer_id_device_list_and_freshness() {
    let (alice_ak, alice_dk, alice_cert) = make_sender(0x01, 0x02, 7, true);
    let mallory_ak = IdentityKeyPair::from_secret_bytes(&[0xEE; 32]);
    let recip = DeliveryKeyPair::generate(7);
    let target = [0x33; 32];

    let env = SealedEnvelope::seal(&recip.public_key(), target, &alice_cert, b"hello").unwrap();

    // Trusted contact + listed device succeeds.
    let ok = env
        .unseal(
            &recip,
            T0_MS + 1_000,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: alice_ak.peer_id(),
                allowed_devices: Some(vec![alice_dk.device_id()]),
            },
        )
        .unwrap();
    assert_eq!(ok.sender_cert.sender_peer_id, alice_ak.peer_id());

    // Wrong expected contact PeerId rejected.
    assert!(matches!(
        env.unseal(
            &recip,
            T0_MS + 1_000,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: mallory_ak.peer_id(),
                allowed_devices: None,
            },
        ),
        Err(CryptoError::InvalidSenderCertificate { .. })
    ));

    // Unlisted / revoked device rejected even when account PeerId matches.
    assert!(matches!(
        env.unseal(
            &recip,
            T0_MS + 1_000,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: alice_ak.peer_id(),
                allowed_devices: Some(vec![[0xFF; 32]]),
            },
        ),
        Err(CryptoError::InvalidSenderCertificate { .. })
    ));

    // Expired SenderCertificate rejected at unseal time.
    assert!(matches!(
        env.unseal(
            &recip,
            T0_MS + MAX_SENDER_CERT_LIFETIME_MS + 1,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: alice_ak.peer_id(),
                allowed_devices: Some(vec![alice_dk.device_id()]),
            },
        ),
        Err(CryptoError::InvalidSenderCertificate { .. })
    ));
}

// ── §6 Hybrid-PQ Outer Envelope, AAD, Metadata Minimization & Bucket Padding ─

#[clause("RCP-016-MUST-009")]
#[test]
fn hybrid_kdf_and_deterministic_envelope_match_spec_vector() {
    let v: serde_json::Value = vectors::load("RCP-016", "sealed_envelope_kdf.json");
    let delivery_key_id = v["input"]["delivery_key_id"].as_u64().unwrap() as u32;
    let recip_dkp = DeliveryKeyPair::from_secrets(
        delivery_key_id,
        hex_arr::<32>(&v, &["input", "recipient_x25519_secret"]),
        hex_arr::<64>(&v, &["input", "recipient_ml_kem_seed"]),
    );
    let recip_pub = recip_dkp.public_key();
    let sender_ak =
        IdentityKeyPair::from_secret_bytes(&hex_arr::<32>(&v, &["input", "sender_ak_secret"]));
    let sender_dk =
        DeviceKeyPair::from_secret_bytes(&hex_arr::<32>(&v, &["input", "sender_dk_secret"]));
    let cert = SenderCertificate::sign(
        &sender_ak,
        &sender_dk.public_key_bytes(),
        delivery_key_id,
        v["input"]["not_before_ms"].as_u64().unwrap(),
        v["input"]["not_after_ms"].as_u64().unwrap(),
        None,
    )
    .unwrap();

    let inner = hex_at(&v, &["input", "inner_envelope_hex"]);
    let pad_byte = hex_at(&v, &["input", "pad_byte"])[0];
    let (env, tr) = SealedEnvelope::seal_deterministic(
        &recip_pub,
        hex_arr::<32>(&v, &["input", "mailbox_target"]),
        &cert,
        &inner,
        hex_arr::<32>(&v, &["input", "ephemeral_x25519_secret"]),
        hex_arr::<32>(&v, &["input", "ml_kem_m"]),
        pad_byte,
    )
    .unwrap();

    assert_eq!(
        recip_pub.x25519_pub.as_slice(),
        hex_at(&v, &["expected", "recipient_x25519_pub"]).as_slice()
    );
    assert_eq!(
        Sha256::digest(recip_pub.ml_kem_ek.as_bytes()).as_slice(),
        hex_at(&v, &["expected", "recipient_ml_kem_ek_sha256"]).as_slice()
    );
    assert_eq!(
        env.ephemeral_x25519_pub.as_slice(),
        hex_at(&v, &["expected", "ephemeral_x25519_pub"]).as_slice()
    );
    assert_eq!(
        Sha256::digest(env.ml_kem_ciphertext.as_bytes()).as_slice(),
        hex_at(&v, &["expected", "ml_kem_ct_sha256"]).as_slice()
    );
    assert_eq!(
        tr.dh_ss.as_slice(),
        hex_at(&v, &["expected", "dh_ss"]).as_slice()
    );
    assert_eq!(
        tr.kem_ss.as_slice(),
        hex_at(&v, &["expected", "kem_ss"]).as_slice()
    );
    assert_eq!(
        tr.salt.as_slice(),
        hex_at(&v, &["expected", "salt"]).as_slice()
    );
    assert_eq!(
        tr.aead_key.as_slice(),
        hex_at(&v, &["expected", "aead_key"]).as_slice()
    );
    assert_eq!(
        tr.aead_nonce.as_slice(),
        hex_at(&v, &["expected", "aead_nonce"]).as_slice()
    );
    assert_eq!(
        Sha256::digest(env.aad()).as_slice(),
        hex_at(&v, &["expected", "aad_sha256"]).as_slice()
    );
    assert_eq!(
        tr.bucket_size as u64,
        v["expected"]["bucket_size"].as_u64().unwrap()
    );

    let wire = env.to_bytes();
    assert_eq!(
        wire.len() as u64,
        v["expected"]["wire_len"].as_u64().unwrap()
    );
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        hex_at(&v, &["expected", "wire_sha256"]).as_slice()
    );

    let unsealed = SealedEnvelope::from_bytes(&wire)
        .unwrap()
        .unseal(
            &recip_dkp,
            v["input"]["not_before_ms"].as_u64().unwrap(),
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: sender_ak.peer_id(),
                allowed_devices: Some(vec![sender_dk.device_id()]),
            },
        )
        .unwrap();
    assert_eq!(unsealed.inner_envelope_bytes, inner);
}

#[clause("RCP-016-MUST-010")]
#[test]
fn tamper_in_any_header_kem_or_ciphertext_field_causes_unseal_failure() {
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let recip = DeliveryKeyPair::generate(7);
    let env = SealedEnvelope::seal(&recip.public_key(), [0x33; 32], &cert, b"secret").unwrap();

    // Flip mailbox_target.
    let mut t1 = env.clone();
    t1.mailbox_target[15] ^= 0x01;
    assert!(matches!(
        t1.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));

    // Flip ephemeral_x25519_pub.
    let mut t2 = env.clone();
    t2.ephemeral_x25519_pub[0] ^= 0x01;
    assert!(matches!(
        t2.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));

    // Flip ML-KEM-1024 ciphertext byte (triggers implicit rejection + AAD mismatch).
    let mut t3 = env.clone();
    t3.ml_kem_ciphertext.0[500] ^= 0x01;
    assert!(matches!(
        t3.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));

    // Flip ChaCha20-Poly1305 ciphertext body byte.
    let mut t4 = env.clone();
    t4.ciphertext[0] ^= 0x01;
    assert!(matches!(
        t4.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));

    // Flip Poly1305 tag byte.
    let mut t5 = env.clone();
    let last = t5.ciphertext.len() - 1;
    t5.ciphertext[last] ^= 0x01;
    assert!(matches!(
        t5.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));

    // Flip delivery_key_id.
    let mut t6 = env.clone();
    t6.delivery_key_id = 8;
    assert!(matches!(
        t6.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[clause("RCP-016-MUST-011")]
#[test]
fn relay_adversary_sees_zero_sender_metadata_msg_type_or_unpadded_length() {
    let (alice_ak, alice_dk, alice_cert) = make_sender(0x01, 0x02, 7, false);
    let recip = DeliveryKeyPair::generate(7);
    let blinded_target = MailboxKey::from_bytes([0xAA; 32]).derive_mailbox_id(&[0x99; 32]);

    let marker_msg_type = b"MSG_TYPE_CALL_SIGNAL_0x07";
    let mut inner_short_a = Vec::new();
    inner_short_a.extend_from_slice(b"A");
    let mut inner_short_b = Vec::new();
    inner_short_b.extend_from_slice(b"TOP_SECRET_MSG_TYPE_0x01");
    let mut inner_med_a = Vec::from(&marker_msg_type[..]);
    inner_med_a.extend_from_slice(&[b'X'; 40]);
    let mut inner_med_b = Vec::from(&marker_msg_type[..]);
    inner_med_b.extend_from_slice(&[b'Y'; 500]);

    let wire_short_a = SealedEnvelope::seal(
        &recip.public_key(),
        blinded_target,
        &alice_cert,
        &inner_short_a,
    )
    .unwrap()
    .to_bytes();
    let wire_short_b = SealedEnvelope::seal(
        &recip.public_key(),
        blinded_target,
        &alice_cert,
        &inner_short_b,
    )
    .unwrap()
    .to_bytes();
    let wire_med_a = SealedEnvelope::seal(
        &recip.public_key(),
        blinded_target,
        &alice_cert,
        &inner_med_a,
    )
    .unwrap()
    .to_bytes();
    let wire_med_b = SealedEnvelope::seal(
        &recip.public_key(),
        blinded_target,
        &alice_cert,
        &inner_med_b,
    )
    .unwrap()
    .to_bytes();

    // Distinct short plaintexts produce IDENTICAL wire lengths (256B bucket -> 1914B).
    assert_eq!(
        wire_short_a.len(),
        SEALED_ENVELOPE_HEADER_LEN + 4 + 256 + 16
    );
    assert_eq!(wire_short_a.len(), wire_short_b.len());
    // Distinct medium plaintexts produce IDENTICAL wire lengths (1024B bucket -> 2682B).
    assert_eq!(wire_med_a.len(), SEALED_ENVELOPE_HEADER_LEN + 4 + 1024 + 16);
    assert_eq!(wire_med_a.len(), wire_med_b.len());

    // ZERO bytes of sender PeerId, DeviceId, AK, DK, msg_type marker, or plaintext appear on wire.
    for wire in [&wire_short_a, &wire_short_b, &wire_med_a, &wire_med_b] {
        assert!(!contains_subslice(wire, &alice_ak.peer_id()));
        assert!(!contains_subslice(wire, &alice_dk.device_id()));
        assert!(!contains_subslice(wire, &alice_ak.public_key_bytes()));
        assert!(!contains_subslice(wire, &alice_dk.public_key_bytes()));
        assert!(!contains_subslice(wire, marker_msg_type));
        assert!(!contains_subslice(wire, b"TOP_SECRET_MSG_TYPE_0x01"));
    }
}

#[clause("RCP-016-MUST-012")]
#[test]
fn mandatory_bucket_padding_no_compression_and_unpadded_rejection() {
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let recip = DeliveryKeyPair::generate(7);
    let target = [0x33; 32];

    // Verify all 4 bucket boundaries are reachable and exact.
    for (inner_len, expected_bucket) in [(10, 256), (400, 1024), (2000, 4096), (10_000, 16_384)] {
        let compressible = vec![0x00u8; inner_len];
        let incompressible: Vec<u8> = (0..inner_len)
            .map(|i| (i.wrapping_mul(37) ^ 0x5A) as u8)
            .collect();

        let env_comp =
            SealedEnvelope::seal(&recip.public_key(), target, &cert, &compressible).unwrap();
        let env_incomp =
            SealedEnvelope::seal(&recip.public_key(), target, &cert, &incompressible).unwrap();

        // No pre-encryption compression (Invariant 4): identical bucket for compressible vs random.
        assert_eq!(env_comp.ciphertext.len(), expected_bucket + 16);
        assert_eq!(env_incomp.ciphertext.len(), expected_bucket + 16);
        assert!(SEALED_BUCKET_SIZES.contains(&(env_comp.ciphertext.len() - 16)));
    }

    // Oversized payload (> MAX_SEALED_PAYLOAD_LEN) refused.
    let too_big = vec![0xAB; MAX_SEALED_PAYLOAD_LEN];
    assert!(matches!(
        SealedEnvelope::seal(&recip.public_key(), target, &cert, &too_big),
        Err(CryptoError::SealedSenderError { .. })
    ));

    // Unpadded inner plaintext (valid outer AEAD, non-bucket size) rejected on unseal.
    let unpadded =
        SealedEnvelope::seal_raw_unpadded_for_test(&recip.public_key(), target, b"unpadded-13b")
            .unwrap();
    assert!(matches!(
        unpadded.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::SealedSenderError { .. })
    ));

    // Bucket-sized inner plaintext with length prefix exceeding bucket rejected on unseal.
    let mut bad_prefix = vec![0u8; 256];
    bad_prefix[0..4].copy_from_slice(&300u32.to_be_bytes());
    let bad_len_env =
        SealedEnvelope::seal_raw_unpadded_for_test(&recip.public_key(), target, &bad_prefix)
            .unwrap();
    assert!(matches!(
        bad_len_env.unseal(&recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
        Err(CryptoError::SealedSenderError { .. })
    ));
}

#[clause("RCP-016-MUST-013", "RCP-016-MUST-014")]
#[test]
fn wrong_recipient_key_implicit_rejection_and_zeroizing_unsealed_output() {
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let real_recip = DeliveryKeyPair::from_secrets(7, [0x11; 32], [0x22; 64]);
    let wrong_x25519 = DeliveryKeyPair::from_secrets(7, [0x99; 32], [0x22; 64]);
    let wrong_mlkem = DeliveryKeyPair::from_secrets(7, [0x11; 32], [0x88; 64]);
    let wrong_both = DeliveryKeyPair::from_secrets(7, [0x77; 32], [0x66; 64]);

    let env = SealedEnvelope::seal(
        &real_recip.public_key(),
        [0x33; 32],
        &cert,
        b"hybrid-secret",
    )
    .unwrap();

    // Breaking/mismatching EITHER X25519 OR ML-KEM-1024 alone fails cleanly with DecryptionFailed!
    for wrong in [&wrong_x25519, &wrong_mlkem, &wrong_both] {
        assert!(matches!(
            env.unseal(wrong, T0_MS, &SenderTrustPolicy::AnyValidCertificate),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    // Legitimate unseal returns Zeroizing<UnsealedMessage> that wipes cleanly.
    let mut unsealed = env
        .unseal(&real_recip, T0_MS, &SenderTrustPolicy::AnyValidCertificate)
        .unwrap();
    assert_eq!(unsealed.inner_envelope_bytes, b"hybrid-secret");
    unsealed.zeroize();
    assert!(unsealed.inner_envelope_bytes.iter().all(|&b| b == 0));
}

// ── §7 Blinded Mailbox Routing & DeliveryAuthToken ────────────────────────────

#[clause("RCP-016-MUST-015", "RCP-016-MUST-016")]
#[test]
fn mailbox_routing_and_delivery_auth_token_match_spec_vector() {
    let v: serde_json::Value = vectors::load("RCP-016", "mailbox_routing.json");
    let dest_peer_id = hex_arr::<32>(&v, &["input", "dest_peer_id"]);
    let mailbox_key_bytes = hex_arr::<32>(&v, &["input", "mailbox_key"]);
    let auth_key_bytes = hex_arr::<32>(&v, &["input", "delivery_auth_key"]);
    let token_epoch = v["input"]["token_epoch"].as_u64().unwrap();

    let blinded = derive_blinded_mailbox_id(&mailbox_key_bytes, &dest_peer_id);
    assert_eq!(
        blinded.as_slice(),
        hex_at(&v, &["expected", "blinded_mailbox_id"]).as_slice()
    );
    assert_eq!(
        MailboxKey::from_bytes(mailbox_key_bytes).derive_mailbox_id(&dest_peer_id),
        blinded
    );
    // Different mailbox key produces unlinkable blinded ID.
    assert_ne!(
        derive_blinded_mailbox_id(&[0x01; 32], &dest_peer_id),
        blinded
    );

    let auth_key = DeliveryAuthKey::from_bytes(auth_key_bytes);
    let token = auth_key.derive_token(&blinded, token_epoch);
    assert_eq!(
        token.as_bytes().as_slice(),
        hex_at(&v, &["expected", "delivery_auth_token"]).as_slice()
    );
    let verifier = token.verifier();
    assert_eq!(
        verifier.as_bytes().as_slice(),
        hex_at(&v, &["expected", "token_verifier"]).as_slice()
    );
    assert!(verifier.verify_token(&token));
    assert!(!verifier.verify_token(&DeliveryAuthToken::from_bytes([0x00; 32])));
}

#[clause("RCP-016-SHOULD-002", "RCP-016-MAY-002")]
#[test]
fn delivery_auth_token_rotation_cap_and_open_mailbox_mode() {
    let target = [0x44; 32];
    let auth_key = DeliveryAuthKey::from_bytes([0xCC; 32]);
    let tokens: Vec<DeliveryAuthToken> =
        (0..5).map(|e| auth_key.derive_token(&target, e)).collect();
    let verifiers: Vec<DeliveryAuthVerifier> =
        tokens.iter().map(DeliveryAuthToken::verifier).collect();

    let mut store = SealedMailboxStore::new();
    // More than MAX_DELIVERY_AUTH_VERIFIERS (4) is refused.
    assert!(matches!(
        store.set_auth_verifiers(target, verifiers.clone()),
        Err(SealedStorageError::TooManyVerifiers {
            max: MAX_DELIVERY_AUTH_VERIFIERS,
            got: 5
        })
    ));

    // Up to 4 active epochs accepted simultaneously during rotation overlap.
    store
        .set_auth_verifiers(target, verifiers[0..4].to_vec())
        .unwrap();
    assert!(tokens[0].verify_against_any(&verifiers[0..4]));
    assert!(tokens[3].verify_against_any(&verifiers[0..4]));
    assert!(!tokens[4].verify_against_any(&verifiers[0..4]));

    // Rotate out epoch 0 -> epoch 0 token immediately unauthorized.
    store
        .set_auth_verifiers(target, verifiers[1..5].to_vec())
        .unwrap();
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let recip = DeliveryKeyPair::generate(7);
    let wire = SealedEnvelope::seal(&recip.public_key(), target, &cert, b"msg")
        .unwrap()
        .to_bytes();
    assert_eq!(
        store
            .submit(target, wire.clone(), Some(&tokens[0]), None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Unauthorized
    );
    assert_eq!(
        store
            .submit(target, wire.clone(), Some(&tokens[4]), None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );

    // Clearing verifiers restores open mailbox mode (RCP-016-MAY-002).
    store.set_auth_verifiers(target, vec![]).unwrap();
    assert_eq!(
        store.submit(target, wire, None, None, T0_MS).unwrap(),
        SealedStoreOutcome::Stored
    );
}

// ── §8 Hardened Store-and-Forward Mailbox ─────────────────────────────────────

#[clause("RCP-016-MUST-017", "RCP-016-MUST-018")]
#[test]
fn relay_mailbox_opaque_storage_and_outer_framing_validation() {
    let (alice_ak, alice_dk, alice_cert) = make_sender(0x01, 0x02, 7, true);
    let recip = DeliveryKeyPair::generate(7);
    let target = [0x55; 32];
    let env =
        SealedEnvelope::seal(&recip.public_key(), target, &alice_cert, b"opaque-body").unwrap();
    let wire = env.to_bytes();

    let mut store = SealedMailboxStore::new();

    // Oversized blob rejected.
    assert_eq!(
        store
            .submit(
                target,
                vec![0u8; MAX_SEALED_ENVELOPE_BYTES + 1],
                None,
                None,
                T0_MS
            )
            .unwrap(),
        SealedStoreOutcome::TooLarge
    );
    // Truncated blob rejected.
    assert_eq!(
        store
            .submit(target, vec![1, 2, 3], None, None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::InvalidEnvelope
    );
    // Bad version rejected.
    let mut bad_ver = wire.clone();
    bad_ver[0] = 0x09;
    assert_eq!(
        store.submit(target, bad_ver, None, None, T0_MS).unwrap(),
        SealedStoreOutcome::InvalidEnvelope
    );
    // Retired kem_id rejected.
    let mut bad_kem = wire.clone();
    bad_kem[1] = RETIRED_KEM_ID_ML_KEM_768;
    assert_eq!(
        store.submit(target, bad_kem, None, None, T0_MS).unwrap(),
        SealedStoreOutcome::InvalidEnvelope
    );
    // Mismatched mailbox_target in header rejected.
    assert_eq!(
        store
            .submit([0x66; 32], wire.clone(), None, None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::InvalidEnvelope
    );
    // Non-bucket ciphertext length rejected.
    let mut bad_bucket = wire.clone();
    bad_bucket.push(0x00);
    let new_ct_len = (env.ciphertext.len() + 1) as u32;
    bad_bucket[SEALED_ENVELOPE_HEADER_LEN..SEALED_ENVELOPE_HEADER_LEN + 4]
        .copy_from_slice(&new_ct_len.to_be_bytes());
    assert_eq!(
        store.submit(target, bad_bucket, None, None, T0_MS).unwrap(),
        SealedStoreOutcome::InvalidEnvelope
    );
    assert_eq!(store.stats().total_messages, 0);

    // Valid opaque envelope stored and retrieved verbatim without any sender metadata on submit.
    assert_eq!(
        store
            .submit(target, wire.clone(), None, None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    let popped = store.fetch(&target, T0_MS + 1000).unwrap();
    assert_eq!(popped.len(), 1);
    let unsealed = SealedEnvelope::from_bytes(&popped[0])
        .unwrap()
        .unseal(
            &recip,
            T0_MS + 1000,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: alice_ak.peer_id(),
                allowed_devices: Some(vec![alice_dk.device_id()]),
            },
        )
        .unwrap();
    assert_eq!(unsealed.inner_envelope_bytes, b"opaque-body");
}

#[clause("RCP-016-MUST-019")]
#[test]
fn delivery_auth_token_blocks_spam_anonymously_without_mutating_mailbox() {
    let target = [0x71; 32];
    let recip = DeliveryKeyPair::generate(7);
    let (_, _, alice_cert) = make_sender(0x01, 0x02, 7, false);
    let (_, _, bob_cert) = make_sender(0x03, 0x04, 7, false);

    let auth_key = DeliveryAuthKey::generate();
    let shared_tok = auth_key.derive_token(&target, 1);
    let spammer_tok = DeliveryAuthToken::from_bytes([0xDE; 32]);

    let mut store = SealedMailboxStore::new();
    store
        .set_auth_verifiers(target, vec![shared_tok.verifier()])
        .unwrap();

    let alice_wire = SealedEnvelope::seal(&recip.public_key(), target, &alice_cert, b"from-alice")
        .unwrap()
        .to_bytes();
    let bob_wire = SealedEnvelope::seal(&recip.public_key(), target, &bob_cert, b"from-bob")
        .unwrap()
        .to_bytes();

    // Unauthenticated and forged spammer submissions rejected.
    assert_eq!(
        store
            .submit(target, alice_wire.clone(), None, None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Unauthorized
    );
    assert_eq!(
        store
            .submit(target, alice_wire.clone(), Some(&spammer_tok), None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Unauthorized
    );
    assert_eq!(store.stats().total_messages, 0);

    // Two distinct authorized senders submit using the same opaque token (mutually
    // indistinguishable to the relay).
    assert_eq!(
        store
            .submit(target, alice_wire, Some(&shared_tok), None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    assert_eq!(
        store
            .submit(target, bob_wire, Some(&shared_tok), None, T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    assert_eq!(store.stats().total_messages, 2);
}

#[clause("RCP-016-MUST-020", "RCP-016-MUST-021", "RCP-016-SHOULD-003")]
#[test]
fn mailbox_enforces_quotas_ttl_clamping_expiry_sweep_and_zero_on_pop() {
    let recip = DeliveryKeyPair::generate(7);
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let t1 = [0x11; 32];
    let t2 = [0x22; 32];
    let t3 = [0x33; 32];
    let env_t1 = |msg: &[u8]| {
        SealedEnvelope::seal(&recip.public_key(), t1, &cert, msg)
            .unwrap()
            .to_bytes()
    };
    let single_size = env_t1(b"a").len();

    let cfg = SealedMailboxConfig {
        max_messages_per_mailbox: 2,
        max_bytes_per_mailbox: single_size * 2,
        max_mailboxes: 2,
        max_total_bytes: single_size * 3,
        default_ttl_ms: 120_000,
    };
    let mut store = SealedMailboxStore::with_config(cfg);

    // TTL below MIN_SEALED_TTL_MS (60s) is clamped up to 60s.
    let w1 = env_t1(b"m1");
    let w2 = env_t1(b"m2");
    let w3 = env_t1(b"m3");
    assert_eq!(
        store.submit(t1, w1, None, Some(1_000), T0_MS).unwrap(),
        SealedStoreOutcome::Stored
    );
    // TTL above MAX_SEALED_TTL_MS (7d) is clamped down to 7d.
    assert_eq!(
        store
            .submit(t1, w2.clone(), None, Some(MAX_SEALED_TTL_MS * 10), T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    // 3rd message for t1 evicts oldest (m1).
    assert_eq!(
        store
            .submit(t1, w3.clone(), None, Some(MIN_SEALED_TTL_MS), T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    assert_eq!(store.stats().total_messages, 2);
    assert_eq!(store.stats().total_bytes, single_size * 2);

    // 2nd mailbox fills global total_bytes (3 * single_size).
    let w_t2 = SealedEnvelope::seal(&recip.public_key(), t2, &cert, b"t2")
        .unwrap()
        .to_bytes();
    assert_eq!(
        store
            .submit(t2, w_t2, None, Some(MIN_SEALED_TTL_MS), T0_MS)
            .unwrap(),
        SealedStoreOutcome::Stored
    );
    // 3rd distinct mailbox hits max_mailboxes -> Full.
    let w_t3 = SealedEnvelope::seal(&recip.public_key(), t3, &cert, b"t3")
        .unwrap()
        .to_bytes();
    assert_eq!(
        store.submit(t3, w_t3, None, None, T0_MS).unwrap(),
        SealedStoreOutcome::Full
    );

    // Advance past 60s: w3 (60s) and w_t2 (60s) expire; w2 (clamped to 7d) remains!
    let expired = store.expire(T0_MS + MIN_SEALED_TTL_MS).unwrap();
    assert_eq!(expired, 2);
    assert_eq!(store.stats().active_mailboxes, 1);
    assert_eq!(store.stats().total_messages, 1);
    assert_eq!(store.stats().total_bytes, single_size);

    // Advance past MAX_SEALED_TTL_MS -> w2 is also expired and never returned on fetch!
    let popped_after_max = store.fetch(&t1, T0_MS + MAX_SEALED_TTL_MS).unwrap();
    assert!(popped_after_max.is_empty());
    assert_eq!(store.stats().total_messages, 0);
    assert_eq!(store.stats().total_bytes, 0);

    // Zero-on-pop: fetching once drains completely so second fetch is empty.
    let fresh = env_t1(b"pop-once");
    assert_eq!(
        store.submit(t1, fresh.clone(), None, None, T0_MS).unwrap(),
        SealedStoreOutcome::Stored
    );
    let first = store.fetch(&t1, T0_MS + 100).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(&*first[0], &fresh);
    assert!(store.fetch(&t1, T0_MS + 100).unwrap().is_empty());
    assert_eq!(store.stats().total_bytes, 0);
}

#[clause("RCP-016-MUST-022")]
#[test]
fn encrypted_at_rest_persistence_survives_restart_and_rejects_tamper() {
    let (dir, path) = temp_mailbox_path("persist");
    let storage_key = [0x4B; 32];
    let target = [0x88; 32];
    let recip = DeliveryKeyPair::generate(7);
    let (_, _, cert) = make_sender(0x01, 0x02, 7, false);
    let auth_key = DeliveryAuthKey::from_bytes([0x21; 32]);
    let tok = auth_key.derive_token(&target, 3);

    let keep_wire = SealedEnvelope::seal(&recip.public_key(), target, &cert, b"keep-across-reboot")
        .unwrap()
        .to_bytes();
    let short_wire = SealedEnvelope::seal(&recip.public_key(), target, &cert, b"expire-offline")
        .unwrap()
        .to_bytes();

    {
        let mut store = SealedMailboxStore::open_persistent(
            &path,
            storage_key,
            SealedMailboxConfig::default(),
            T0_MS,
        )
        .unwrap();
        store
            .set_auth_verifiers(target, vec![tok.verifier()])
            .unwrap();
        assert_eq!(
            store
                .submit(
                    target,
                    short_wire,
                    Some(&tok),
                    Some(MIN_SEALED_TTL_MS),
                    T0_MS
                )
                .unwrap(),
            SealedStoreOutcome::Stored
        );
        assert_eq!(
            store
                .submit(
                    target,
                    keep_wire.clone(),
                    Some(&tok),
                    Some(MIN_SEALED_TTL_MS * 10),
                    T0_MS
                )
                .unwrap(),
            SealedStoreOutcome::Stored
        );
    }

    // Verify encrypted-at-rest file header & absence of raw envelope bytes on disk.
    let on_disk = std::fs::read(&path).unwrap();
    assert_eq!(&on_disk[..8], SEALED_MAILBOX_FILE_MAGIC);
    assert_eq!(on_disk[8], SEALED_MAILBOX_FILE_VERSION);
    assert!(!contains_subslice(&on_disk, &keep_wire[..64]));
    assert!(!contains_subslice(&on_disk, &target));

    // Wrong storage key refused.
    assert!(matches!(
        SealedMailboxStore::open_persistent(
            &path,
            [0x00; 32],
            SealedMailboxConfig::default(),
            T0_MS + 10_000
        ),
        Err(SealedStorageError::AuthenticationFailed)
    ));

    // Simulated restart after short_wire expired: only keep_wire survives, verifier stays active!
    {
        let mut reopened = SealedMailboxStore::open_persistent(
            &path,
            storage_key,
            SealedMailboxConfig::default(),
            T0_MS + MIN_SEALED_TTL_MS + 1_000,
        )
        .unwrap();
        assert_eq!(reopened.stats().protected_mailboxes, 1);
        assert_eq!(reopened.stats().total_messages, 1);
        let popped = reopened
            .fetch(&target, T0_MS + MIN_SEALED_TTL_MS + 1_000)
            .unwrap();
        assert_eq!(popped.len(), 1);
        assert_eq!(&*popped[0], &keep_wire);
    }

    // Reopen again after fetch -> drained message stayed gone on disk (zero-on-pop durable).
    {
        let reopened2 = SealedMailboxStore::open_persistent(
            &path,
            storage_key,
            SealedMailboxConfig::default(),
            T0_MS + MIN_SEALED_TTL_MS + 2_000,
        )
        .unwrap();
        assert_eq!(reopened2.stats().total_messages, 0);
    }

    // Tamper 1 byte in persisted file -> authentication fails cleanly.
    let mut tampered = std::fs::read(&path).unwrap();
    let idx = tampered.len() - 1;
    tampered[idx] ^= 0xFF;
    std::fs::write(&path, tampered).unwrap();
    assert!(matches!(
        SealedMailboxStore::open_persistent(
            &path,
            storage_key,
            SealedMailboxConfig::default(),
            T0_MS + MIN_SEALED_TTL_MS + 3_000
        ),
        Err(SealedStorageError::AuthenticationFailed)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[clause("RCP-016-SHOULD-004")]
#[test]
fn end_to_end_sealed_delivery_over_blinded_protected_relay_mailbox() {
    // 1. Bob publishes a signed DeliveryKeyBundle, shares MailboxKey + DeliveryAuthToken with Alice.
    let bob_ak = IdentityKeyPair::from_secret_bytes(&[0xB0; 32]);
    let bob_dkp = DeliveryKeyPair::generate(12);
    let bob_bundle = bob_dkp.sign_bundle(&bob_ak, T0_MS + MAX_SENDER_CERT_LIFETIME_MS);
    let mailbox_key = MailboxKey::generate();
    let blinded_mailbox = mailbox_key.derive_mailbox_id(&bob_ak.peer_id());
    let auth_key = DeliveryAuthKey::generate();
    let delivery_token = auth_key.derive_token(&blinded_mailbox, 1);

    // 2. Bob registers ONLY the SHA-256 verifier on the untrusted relay.
    let mut relay = SealedMailboxStore::new();
    relay
        .set_auth_verifiers(blinded_mailbox, vec![delivery_token.verifier()])
        .unwrap();

    // 3. Alice verifies Bob's DeliveryKeyBundle, seals an inner payload, and submits anonymously.
    let (alice_ak, alice_dk, alice_cert) = make_sender(0xA0, 0xA1, 12, true);
    bob_bundle.verify(&bob_ak.peer_id(), T0_MS + 5_000).unwrap();
    let inner_payload = b"inner-e2ee-ratchet-ciphertext-payload";
    let sealed = SealedEnvelope::seal(
        &bob_bundle.public_key,
        blinded_mailbox,
        &alice_cert,
        inner_payload,
    )
    .unwrap();
    let wire = sealed.to_bytes();
    assert_eq!(
        relay
            .submit(
                blinded_mailbox,
                wire,
                Some(&delivery_token),
                None,
                T0_MS + 5_000
            )
            .unwrap(),
        SealedStoreOutcome::Stored
    );

    // 4. Bob comes online, fetches from blinded_mailbox, unseals, and authenticates Alice.
    let drained = relay.fetch(&blinded_mailbox, T0_MS + 60_000).unwrap();
    assert_eq!(drained.len(), 1);
    let unsealed = SealedEnvelope::from_bytes(&drained[0])
        .unwrap()
        .unseal(
            &bob_dkp,
            T0_MS + 60_000,
            &SenderTrustPolicy::ExpectedPeer {
                peer_id: alice_ak.peer_id(),
                allowed_devices: Some(vec![alice_dk.device_id()]),
            },
        )
        .unwrap();
    assert_eq!(unsealed.inner_envelope_bytes, inner_payload);
    assert_eq!(unsealed.sender_cert.sender_peer_id, alice_ak.peer_id());
    assert_eq!(unsealed.sender_cert.sender_device_id, alice_dk.device_id());
}
