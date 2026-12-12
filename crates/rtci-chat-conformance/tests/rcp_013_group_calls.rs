//! RCP-013 conformance — SFrame and SFU Group Calls for RTCI Chat.
//!
//! Exercises every normative MUST, SHOULD, and MAY clause of `specs/RCP-013-group-calls-sframe.md`
//! against `rtci-chat-sframe`, `rtci-chat-sfu`, `rtci-chat-mls`, and `rtci-chat-rtc` (`NetEq`),
//! together with the deterministic test vectors under `specs/vectors/RCP-013/`.

use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::rtp;
use rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::shared::marshal::Marshal;
use rtci_audio::FRAME_10MS;
use rtci_audio::FRAME_20MS;
use rtci_audio::neteq::{InsertStatus, PlayoutDecision};
use rtci_audio::opus::OpusEncoder;
use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_mls::{DeviceTrustStore, MlsDevice, MlsGroup, derive_group_id};
use rtci_chat_rtc::{NetEqAudioPlayout, NetEqJitterBuffer};
use rtci_chat_sframe::{
    AUDIO_CONTEXT_ID, CipherSuite, DEFAULT_SFRAME_REPLAY_WINDOW, GroupMediaCipher, Header,
    MAX_RETAINED_SFRAME_EPOCHS, MAX_SFRAME_CONTEXT_ID, MAX_SFRAME_FRAME_BYTES,
    MAX_SFRAME_SENDER_INDEX, RtciChatSFrameCryptoProvider, SCREEN_CONTEXT_ID, SFRAME_EPOCH_BITS,
    SFRAME_SENDER_BITS, SFrameContext, SFrameError, SFrameSuite, VIDEO_CONTEXT_ID,
    canonical_mls_layout, derive_per_ssrc_key,
};
use rtci_chat_sfu::{
    ADMISSION_TOKEN_VERSION, AuthorizedMember, AuthorizedRoster, CodecRewriter,
    DEFAULT_ADMISSION_TOKEN_TTL_SECS, Layer, LayerPolicy, MAX_ADMISSION_TOKEN_TTL_SECS,
    MAX_ROOM_PARTICIPANTS, MAX_TRACKS_PER_PARTICIPANT, PublishedTrack, RoomAdmissionToken,
    RoomConfig, RoomEvent, RtciChatSfuManager, SfuError, SvcLayer, SvcLayerRouter, SvcTarget,
    TrackPriority, derive_room_id, sframe_audio_track, sframe_video_track,
};

const BASE_TIME: u64 = 1_796_342_400; // 2026-12-04T00:00:00Z
const KP_LIFETIME: u64 = 86_400 * 7;

struct MemberFixture {
    ak: IdentityKeyPair,
    dk: DeviceKeyPair,
    cert: DeviceCertificate,
    dev: MlsDevice,
}

impl MemberFixture {
    fn new(ak_seed: u8, dk_seed: u8) -> Self {
        let ak = IdentityKeyPair::from_secret_bytes(&[ak_seed; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[dk_seed; 32]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), BASE_TIME);
        let dev = MlsDevice::new(&dk, &cert, DeviceTrustStore::new()).expect("valid MLS device");
        Self { ak, dk, cert, dev }
    }
}

fn setup_three_party_mls_group() -> (
    MemberFixture,
    MemberFixture,
    MemberFixture,
    MlsGroup,
    MlsGroup,
    MlsGroup,
) {
    let alice = MemberFixture::new(0x11, 0x12);
    let bob = MemberFixture::new(0x21, 0x22);
    let carol = MemberFixture::new(0x31, 0x32);

    let mut g_a = alice.dev.create_group(BASE_TIME).unwrap();
    let kp_b = bob
        .dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    let kp_c = carol
        .dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    let c1 = g_a.add_members(&[&kp_b, &kp_c], BASE_TIME + 1).unwrap();
    let welcome = c1.welcome_bytes.as_ref().unwrap();
    let g_b = bob.dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    let g_c = carol.dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    (alice, bob, carol, g_a, g_b, g_c)
}

fn hex_str(v: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().expect("hex string")).expect("valid hex")
}

// ── §3 SFrame Profile, Pure-Rust Provider, Whole-Frame Encryption ────────────

#[clause("RCP-013-MUST-001", "RCP-013-MAY-001")]
#[test]
fn supported_sframe_cipher_suites_and_unknown_rejection() {
    let v: serde_json::Value = vectors::load("RCP-013", "rfc9605_gcm_vectors.json");
    let provider = RtciChatSFrameCryptoProvider::shared();

    let kid = v["common"]["kid"].as_u64().unwrap();
    let base_key = hex_str(&v["common"], "base_key");
    let aad = hex_str(&v["common"], "metadata_hex");
    let pt = hex_str(&v["common"], "plaintext_hex");

    for case in v["cases"].as_array().unwrap() {
        let suite_id = case["suite_id"].as_u64().unwrap() as u16;
        let suite = SFrameSuite::from_id(suite_id).expect("supported GCM suite");
        assert_eq!(suite.id(), suite_id);
        assert_eq!(suite.key_len(), case["key_len"].as_u64().unwrap() as usize);
        assert_eq!(suite.tag_len(), case["tag_len"].as_u64().unwrap() as usize);

        let expected_ct = hex_str(case, "ciphertext");
        let mut rx = SFrameContext::new(suite.to_rtci_suite(), provider.clone());
        rx.add_recv_key(kid, &base_key).unwrap();
        let dec = rx.decrypt(&aad, &expected_ct).unwrap();
        assert_eq!(dec, pt);
    }

    // Reject unknown / unsupported cipher suite IDs before any crypto operation.
    for bad in v["unsupported_suite_ids"].as_array().unwrap() {
        let id = bad.as_u64().unwrap() as u16;
        assert!(matches!(
            SFrameSuite::from_id(id),
            Err(SFrameError::UnsupportedCipherSuite(got)) if got == id
        ));
    }

    // Suite agility domain separation (MAY-001): same inputs under 0x0004 vs 0x0005 produce
    // distinct ciphertexts because suite_id is authenticated into HKDF key/salt derivation.
    let mut tx128 =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[0x42; 16])
            .unwrap();
    let mut tx256 =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 0, 1, &[0x42; 32])
            .unwrap();
    let c128 = tx128.encrypt_frame(0, b"aad", b"same-frame").unwrap();
    let c256 = tx256.encrypt_frame(0, b"aad", b"same-frame").unwrap();
    assert_ne!(c128, c256);
}

#[clause("RCP-013-MUST-002")]
#[test]
fn pure_rust_provider_and_secret_zeroization() {
    use rtci_chat_sframe::rtci_sframe::crypto::{
        AeadAlgorithm, CryptoAlgorithm, CryptoError, HmacAlgorithm, RTCCryptoProvider,
        StreamCipherAlgorithm,
    };

    let provider = RtciChatSFrameCryptoProvider::new();
    assert_eq!(provider.name(), "rtci-chat-sframe-pure-rust");
    let c = provider.crypto();
    assert!(c.supports(CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Gcm)));
    assert!(c.supports(CryptoAlgorithm::Aead(AeadAlgorithm::Aes256Gcm)));
    assert!(c.supports(CryptoAlgorithm::Hmac(HmacAlgorithm::Sha256)));
    assert!(c.supports(CryptoAlgorithm::Hmac(HmacAlgorithm::Sha512)));
    assert!(!c.supports(CryptoAlgorithm::StreamCipher(
        StreamCipherAlgorithm::Aes128Ctr
    )));
    assert!(matches!(
        c.new_aead(AeadAlgorithm::Aes128Gcm, &[0u8; 8]),
        Err(CryptoError::InvalidKeyLength {
            expected: 16,
            actual: 8
        })
    ));

    // Randomness works cleanly via pure-Rust OsRng.
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    provider.random().fill(&mut r1).unwrap();
    provider.random().fill(&mut r2).unwrap();
    assert_ne!(r1, r2);

    // Exported per-SSRC keys and decrypted frame plaintexts are returned in Zeroizing<Vec<u8>>.
    let ssrc_key: zeroize::Zeroizing<Vec<u8>> =
        derive_per_ssrc_key(SFrameSuite::Aes128GcmSha256_128, &[0x11; 16], 0x0102_0304).unwrap();
    assert_eq!(ssrc_key.len(), 32);

    let mut tx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[0x22; 16])
            .unwrap();
    let mut rx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 1, 1, &[0x22; 16])
            .unwrap();
    let ct = tx.encrypt_frame(0, b"", b"zeroize-me").unwrap();
    let dec = rx.decrypt_frame(b"", &ct).unwrap();
    let pt: zeroize::Zeroizing<Vec<u8>> = dec.plaintext;
    assert_eq!(&*pt, b"zeroize-me");
}

#[clause("RCP-013-MUST-003")]
#[test]
fn whole_frame_encryption_unpadded_uncompressed_and_size_bounded() {
    let mut tx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[0x33; 16])
            .unwrap();

    // Media frames are NOT bucket-padded (Invariant 3) and NOT compressed before encryption
    // (Invariant 4): ciphertext len == header_len + plaintext.len() + 16.
    for len in [37usize, 500, 1500, 2048] {
        let compressible = vec![0xAAu8; len];
        let ct = tx
            .encrypt_frame(AUDIO_CONTEXT_ID, b"hdr", &compressible)
            .unwrap();
        let (_, header_len) = Header::decode(&ct).unwrap();
        assert_eq!(
            ct.len(),
            header_len + len + 16,
            "media frame of len {len} must be neither bucket-padded nor compressed"
        );
    }

    // Oversized frame (> 1 MiB) is rejected before encryption.
    let too_big = vec![0u8; MAX_SFRAME_FRAME_BYTES + 1];
    assert!(matches!(
        tx.encrypt_frame(VIDEO_CONTEXT_ID, b"", &too_big),
        Err(SFrameError::FrameTooLarge { actual, max })
            if actual == MAX_SFRAME_FRAME_BYTES + 1 && max == MAX_SFRAME_FRAME_BYTES
    ));
}

// ── §4 MLS Key Binding, Canonical KID Layout, Role Isolation, Per-SSRC KDF ───

#[clause("RCP-013-MUST-004")]
#[test]
fn mls_exporter_base_key_binding_and_length_checks() {
    let (_, _, _, g_a, g_b, _) = setup_three_party_mls_group();

    for suite in [
        SFrameSuite::Aes128GcmSha256_128,
        SFrameSuite::Aes256GcmSha512_128,
    ] {
        let k_a = g_a.export_sframe_base_key(suite.key_len()).unwrap();
        let k_b = g_b.export_sframe_base_key(suite.key_len()).unwrap();
        assert_eq!(k_a.len(), suite.key_len());
        assert_eq!(&*k_a, &*k_b);

        let mut c_a = GroupMediaCipher::from_mls_group(&g_a, suite).unwrap();
        let mut c_b = GroupMediaCipher::from_mls_group(&g_b, suite).unwrap();
        let ct = c_a.encrypt_frame(AUDIO_CONTEXT_ID, b"m", b"opus").unwrap();
        let dec = c_b.decrypt_frame(b"m", &ct).unwrap();
        assert_eq!(&*dec.plaintext, b"opus");
    }

    // Empty or wrong-length base keys are rejected.
    assert!(matches!(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[]),
        Err(SFrameError::InvalidBaseKeyLength {
            expected: 16,
            actual: 0
        })
    ));
    assert!(matches!(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 0, 1, &[0x11; 16]),
        Err(SFrameError::InvalidBaseKeyLength {
            expected: 32,
            actual: 16
        })
    ));
}

#[clause("RCP-013-MUST-005")]
#[test]
fn canonical_mls_kid_layout_vectors_and_bounds() {
    let v: serde_json::Value = vectors::load("RCP-013", "mls_kid_layout.json");
    let layout = canonical_mls_layout();
    assert_eq!(layout.epoch_bits(), SFRAME_EPOCH_BITS);
    assert_eq!(layout.sender_bits(), SFRAME_SENDER_BITS);
    assert_eq!(
        layout.epoch_bits(),
        v["layout"]["epoch_bits"].as_u64().unwrap() as u32
    );
    assert_eq!(
        layout.sender_bits(),
        v["layout"]["sender_bits"].as_u64().unwrap() as u32
    );

    for case in v["valid_cases"].as_array().unwrap() {
        let epoch = case["epoch"].as_u64().unwrap();
        let sender = case["sender_index"].as_u64().unwrap();
        let ctx = case["context_id"].as_u64().unwrap();
        let expected_kid = case["expected_kid"].as_u64().unwrap();
        let expected_slot = case["expected_epoch_slot"].as_u64().unwrap();

        let kid = layout.key_id(epoch, sender, ctx).unwrap();
        assert_eq!(kid, expected_kid);
        let split = layout.split(kid);
        assert_eq!(split.epoch, expected_slot);
        assert_eq!(split.sender_index, sender);
        assert_eq!(split.context, ctx);
    }

    // Out-of-range sender leaf indices (>= 256) and context IDs (>= 2^52) are rejected.
    for bad in v["invalid_sender_indices"].as_array().unwrap() {
        let idx = bad.as_u64().unwrap() as u32;
        assert!(matches!(
            GroupMediaCipher::new_unkeyed(SFrameSuite::Aes128GcmSha256_128, idx),
            Err(SFrameError::InvalidSenderIndex {
                sender_index,
                max_exclusive: MAX_SFRAME_SENDER_INDEX
            }) if sender_index == idx
        ));
    }
    let mut tx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[0x55; 16])
            .unwrap();
    assert!(matches!(
        tx.encrypt_frame(MAX_SFRAME_CONTEXT_ID + 1, b"", b"x"),
        Err(SFrameError::InvalidContextId(_))
    ));
}

#[clause("RCP-013-MUST-006")]
#[test]
fn own_leaf_reflection_rejected_as_key_role_conflict() {
    let mut alice =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 3, 1, &[0x66; 16])
            .unwrap();
    let ct = alice
        .encrypt_frame(AUDIO_CONTEXT_ID, b"ssrc=99", b"my-own-voice")
        .unwrap();
    assert!(matches!(
        alice.decrypt_frame(b"ssrc=99", &ct),
        Err(SFrameError::KeyRoleConflict(_))
    ));
}

#[clause("RCP-013-MUST-007")]
#[test]
fn per_ssrc_key_derivation_vectors_and_stream_isolation() {
    let v: serde_json::Value = vectors::load("RCP-013", "ssrc_key_derivation.json");
    let ssrc_a = v["input"]["ssrc_a"].as_u64().unwrap() as u32;
    let ssrc_b = v["input"]["ssrc_b"].as_u64().unwrap() as u32;

    let base_128 = hex_str(&v["input"], "base_key_16");
    let base_256 = hex_str(&v["input"], "base_key_32");

    let k128_a = derive_per_ssrc_key(SFrameSuite::Aes128GcmSha256_128, &base_128, ssrc_a).unwrap();
    let k128_b = derive_per_ssrc_key(SFrameSuite::Aes128GcmSha256_128, &base_128, ssrc_b).unwrap();
    assert_eq!(
        &*k128_a,
        hex_str(&v["expected"], "aes128_ssrc_a_key").as_slice()
    );
    assert_eq!(
        &*k128_b,
        hex_str(&v["expected"], "aes128_ssrc_b_key").as_slice()
    );
    assert_ne!(&*k128_a, &*k128_b);

    let k256_a = derive_per_ssrc_key(SFrameSuite::Aes256GcmSha512_128, &base_256, ssrc_a).unwrap();
    let k256_b = derive_per_ssrc_key(SFrameSuite::Aes256GcmSha512_128, &base_256, ssrc_b).unwrap();
    assert_eq!(
        &*k256_a,
        hex_str(&v["expected"], "aes256_ssrc_a_key").as_slice()
    );
    assert_eq!(
        &*k256_b,
        hex_str(&v["expected"], "aes256_ssrc_b_key").as_slice()
    );
    assert_ne!(&*k256_a, &*k256_b);

    // Distinct SSRCs produce independent ciphertexts even at identical KID and CTR=0.
    let provider = RtciChatSFrameCryptoProvider::shared();
    let mut tx_a = SFrameContext::new(CipherSuite::Aes128GcmSha256_128, provider.clone());
    let mut tx_b = SFrameContext::new(CipherSuite::Aes128GcmSha256_128, provider.clone());
    tx_a.add_send_key(1, &k128_a).unwrap();
    tx_b.add_send_key(1, &k128_b).unwrap();
    let ct_a = tx_a.encrypt(1, b"", b"identical-frame").unwrap();
    let ct_b = tx_b.encrypt(1, b"", b"identical-frame").unwrap();
    assert_ne!(ct_a, ct_b);
}

// ── §5 Minimal Headers, Authenticated Metadata (AAD), Anti-Replay ────────────

#[clause("RCP-013-MUST-008")]
#[test]
fn minimal_sframe_header_encoding_and_malformed_rejection() {
    let v: serde_json::Value = vectors::load("RCP-013", "rfc9605_gcm_vectors.json");
    let hdr = Header::new(
        v["common"]["kid"].as_u64().unwrap(),
        v["common"]["ctr"].as_u64().unwrap(),
    );
    let mut encoded = Vec::new();
    hdr.encode_to(&mut encoded);
    assert_eq!(encoded, hex_str(&v["common"], "header_hex"));

    let mut rx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 1, 1, &[0x77; 16])
            .unwrap();
    // Empty / truncated header rejected.
    assert!(matches!(
        rx.decrypt_frame(b"", &[]),
        Err(SFrameError::InvalidHeader(_))
    ));
    // Non-minimal header (X=1, K=0 => 1-byte extended KID=0x01, which should be inline) rejected.
    let non_minimal = [0x80u8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(
        rx.decrypt_frame(b"", &non_minimal),
        Err(SFrameError::InvalidHeader(_))
    ));
    // Truncated ciphertext shorter than 16-byte GCM tag rejected.
    let short_ct = [0x01u8, 0xde, 0xad, 0xbe, 0xef];
    assert!(matches!(
        rx.decrypt_frame(b"", &short_ct),
        Err(SFrameError::InvalidHeader(_))
    ));
}

#[clause("RCP-013-MUST-009")]
#[test]
fn authenticated_metadata_aad_and_tamper_rejection() {
    let mut tx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 0, 1, &[0x88; 32])
            .unwrap();
    let mut rx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 1, 1, &[0x88; 32])
            .unwrap();

    let aad = b"ssrc=1001;pt=111";
    let ct = tx
        .encrypt_frame(AUDIO_CONTEXT_ID, aad, b"secret-audio-frame")
        .unwrap();

    // 1. Modified metadata (AAD) fails authentication.
    assert!(matches!(
        rx.decrypt_frame(b"ssrc=1002;pt=111", &ct),
        Err(SFrameError::AuthenticationFailed)
    ));

    // 2. Modified ciphertext body fails authentication.
    let mut body_tampered = ct.clone();
    let (_, hlen) = Header::decode(&ct).unwrap();
    body_tampered[hlen] ^= 0x80;
    assert!(matches!(
        rx.decrypt_frame(aad, &body_tampered),
        Err(SFrameError::AuthenticationFailed)
    ));

    // 3. Modified authentication tag fails authentication.
    let mut tag_tampered = ct.clone();
    let last = tag_tampered.len() - 1;
    tag_tampered[last] ^= 0x01;
    assert!(matches!(
        rx.decrypt_frame(aad, &tag_tampered),
        Err(SFrameError::AuthenticationFailed)
    ));

    // 4. Unmodified ciphertext still decrypts cleanly (failed attempts did not advance replay).
    let dec = rx.decrypt_frame(aad, &ct).unwrap();
    assert_eq!(&*dec.plaintext, b"secret-audio-frame");
}

#[clause("RCP-013-MUST-010")]
#[test]
fn monotonic_counters_and_anti_replay_window() {
    let mut tx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 0, 1, &[0x99; 16])
            .unwrap();
    let mut rx =
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes128GcmSha256_128, 1, 1, &[0x99; 16])
            .unwrap();

    // Generate 140 frames (> DEFAULT_SFRAME_REPLAY_WINDOW = 128) and verify strictly monotonic CTR.
    let mut frames = Vec::new();
    for expected_ctr in 0u64..140 {
        let ct = tx
            .encrypt_frame(AUDIO_CONTEXT_ID, b"a", &expected_ctr.to_be_bytes())
            .unwrap();
        let (hdr, _) = Header::decode(&ct).unwrap();
        assert_eq!(hdr.ctr, expected_ctr);
        frames.push(ct);
    }

    // Deliver frame 0 and replay -> Replayed.
    assert_eq!(
        &*rx.decrypt_frame(b"a", &frames[0]).unwrap().plaintext,
        &0u64.to_be_bytes()
    );
    assert!(matches!(
        rx.decrypt_frame(b"a", &frames[0]),
        Err(SFrameError::Replayed { ctr: 0, .. })
    ));

    // Jump ahead to frame 135, then check out-of-order inside window (frame 100) succeeds once,
    // while frame 1 (134 frames behind > 128 window) is rejected as Replayed.
    rx.decrypt_frame(b"a", &frames[135]).unwrap();
    assert_eq!(
        &*rx.decrypt_frame(b"a", &frames[100]).unwrap().plaintext,
        &100u64.to_be_bytes()
    );
    assert!(matches!(
        rx.decrypt_frame(b"a", &frames[100]),
        Err(SFrameError::Replayed { ctr: 100, .. })
    ));
    assert!(matches!(
        rx.decrypt_frame(b"a", &frames[1]),
        Err(SFrameError::Replayed { ctr: 1, .. })
    ));
    assert_eq!(DEFAULT_SFRAME_REPLAY_WINDOW, 128);
}

// ── §6 Epoch Rotation, Grace Window, Purge & Member Removal PCS ──────────────

#[clause("RCP-013-MUST-011", "RCP-013-MUST-012")]
#[test]
fn epoch_rotation_grace_window_purge_and_stale_epoch_refusal() {
    let (_, _, _, mut g_a, mut g_b, _) = setup_three_party_mls_group();
    let mut c_a = GroupMediaCipher::from_mls_group(&g_a, SFrameSuite::Aes128GcmSha256_128).unwrap();
    let mut c_b = GroupMediaCipher::from_mls_group(&g_b, SFrameSuite::Aes128GcmSha256_128).unwrap();
    assert_eq!(c_a.active_epoch(), Some(1));

    // Encrypt an in-flight frame in epoch 1.
    let ep1_inflight = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"e1", b"in-flight-e1")
        .unwrap();

    // Advance MLS epoch 1 -> 2.
    let u2 = g_a.self_update().unwrap();
    g_b.process_commit(&u2.commit_bytes, BASE_TIME + 10)
        .unwrap();
    c_a.advance_epoch_from_mls(&g_a).unwrap();
    c_b.advance_epoch_from_mls(&g_b).unwrap();
    assert_eq!(c_b.active_epoch(), Some(2));
    assert_eq!(c_b.retained_epoch_count(), MAX_RETAINED_SFRAME_EPOCHS);

    // In-flight epoch 1 frame is still accepted within the 2-epoch grace window.
    assert_eq!(
        &*c_b.decrypt_frame(b"e1", &ep1_inflight).unwrap().plaintext,
        b"in-flight-e1"
    );

    // Encrypt another epoch-1-like frame? No, now Alice encrypts in epoch 2.
    let ep2_frame = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"e2", b"epoch-2-media")
        .unwrap();
    assert_eq!(
        &*c_b.decrypt_frame(b"e2", &ep2_frame).unwrap().plaintext,
        b"epoch-2-media"
    );

    // Advance MLS epoch 2 -> 3: epoch 1 MUST be purged (retained_epoch_count <= 2).
    let ep1_late = {
        let mut old_a = GroupMediaCipher::new_with_base_key(
            SFrameSuite::Aes128GcmSha256_128,
            0,
            1,
            &[0x11; 16],
        )
        .unwrap();
        old_a
            .encrypt_frame(AUDIO_CONTEXT_ID, b"e1", b"too-late")
            .unwrap()
    };
    let u3 = g_a.self_update().unwrap();
    g_b.process_commit(&u3.commit_bytes, BASE_TIME + 20)
        .unwrap();
    c_a.advance_epoch_from_mls(&g_a).unwrap();
    c_b.advance_epoch_from_mls(&g_b).unwrap();
    assert_eq!(c_b.retained_epoch_count(), MAX_RETAINED_SFRAME_EPOCHS);
    assert!(!c_b.has_epoch(1));
    assert!(c_b.has_epoch(2));
    assert!(c_b.has_epoch(3));
    assert!(c_b.decrypt_frame(b"e1", &ep1_late).is_err());

    // Re-introducing stale epoch 2 or 3 is rejected with StaleEpoch.
    assert!(matches!(
        c_b.advance_epoch(2, &[0xAA; 16]),
        Err(SFrameError::StaleEpoch(2))
    ));
    assert!(matches!(
        c_b.advance_epoch(3, &[0xBB; 16]),
        Err(SFrameError::StaleEpoch(3))
    ));
}

#[clause("RCP-013-MUST-013", "RCP-013-SHOULD-001")]
#[test]
fn member_removal_pcs_and_prompt_prior_epoch_retirement() {
    let (_, _, carol, mut g_a, mut g_b, g_c) = setup_three_party_mls_group();
    let mut c_a = GroupMediaCipher::from_mls_group(&g_a, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut c_b = GroupMediaCipher::from_mls_group(&g_b, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut c_c = GroupMediaCipher::from_mls_group(&g_c, SFrameSuite::Aes256GcmSha512_128).unwrap();

    // Epoch 1: Carol can decrypt Alice.
    let ep1 = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"a", b"before-removal")
        .unwrap();
    assert_eq!(
        &*c_c.decrypt_frame(b"a", &ep1).unwrap().plaintext,
        b"before-removal"
    );

    // Alice removes Carol (epoch 1 -> 2), remaining members advance & promptly retire epoch 1.
    let rm = g_a.remove_peer(&carol.ak.peer_id()).unwrap();
    g_b.process_commit(&rm.commit_bytes, BASE_TIME + 30)
        .unwrap();
    c_a.advance_epoch_from_mls(&g_a).unwrap();
    c_b.advance_epoch_from_mls(&g_b).unwrap();
    c_a.retire_prior_epochs();
    c_b.retire_prior_epochs();
    assert!(!c_a.has_epoch(1));
    assert!(!c_b.has_epoch(1));

    // Epoch 2 frame: Bob decrypts, removed Carol cannot decrypt!
    let ep2 = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"a", b"after-removal")
        .unwrap();
    assert_eq!(
        &*c_b.decrypt_frame(b"a", &ep2).unwrap().plaintext,
        b"after-removal"
    );
    assert!(c_c.decrypt_frame(b"a", &ep2).is_err());

    // Forged epoch-2 frame created by Carol with arbitrary key material fails AEAD at Bob!
    let mut forged_carol = GroupMediaCipher::new_with_base_key(
        SFrameSuite::Aes256GcmSha512_128,
        g_c.own_leaf_index(),
        2,
        &[0xDE; 32],
    )
    .unwrap();
    let forged_ct = forged_carol
        .encrypt_frame(AUDIO_CONTEXT_ID, b"a", b"forged-by-carol")
        .unwrap();
    assert!(matches!(
        c_b.decrypt_frame(b"a", &forged_ct),
        Err(SFrameError::AuthenticationFailed)
    ));

    // Stale epoch-1 frame sent by Carol is immediately rejected at Bob (SHOULD-001).
    let stale_carol = c_c
        .encrypt_frame(AUDIO_CONTEXT_ID, b"a", b"stale-epoch-1")
        .unwrap();
    assert!(c_b.decrypt_frame(b"a", &stale_carol).is_err());
}

// ── §7 Zero-Plaintext SFU, Clear Extensions, Continuous Rewriting, NetEq ─────

#[clause("RCP-013-MUST-014", "RCP-013-MUST-015", "RCP-013-MUST-016")]
#[test]
fn zero_plaintext_sfu_clear_extensions_and_continuous_rewriting() {
    let (alice, bob, _, g_a, g_b, _) = setup_three_party_mls_group();
    let mut c_a = GroupMediaCipher::from_mls_group(&g_a, SFrameSuite::Aes128GcmSha256_128).unwrap();
    let mut c_b = GroupMediaCipher::from_mls_group(&g_b, SFrameSuite::Aes128GcmSha256_128).unwrap();

    let room_id = derive_room_id(&g_a.group_id(), &[0x01; 16]);
    let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
    sfu.create_room(room_id, AuthorizedRoster::from_mls_group(&g_a).unwrap());

    let va = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_a,
                &alice.dk,
                &alice.cert,
                room_id,
                BASE_TIME + 5,
                DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();
    let vb = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_b,
                &bob.dk,
                &bob.cert,
                room_id,
                BASE_TIME + 5,
                DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();

    // Payload-mutating codec rewriters (Vp8, Vp9) are strictly forbidden on SFrame SFU tracks.
    assert!(matches!(
        sfu.publish_track(
            &room_id,
            PublishedTrack {
                track_id: "bad-vp8".into(),
                publisher_id: va.participant_id.clone(),
                kind: RtpCodecKind::Video,
                clock_rate: 90_000,
                codec_rewriter: CodecRewriter::Vp8,
                muted: false,
            }
        ),
        Err(SfuError::ForbiddenPayloadRewriter("Vp8"))
    ));
    assert!(matches!(
        sfu.publish_track(
            &room_id,
            PublishedTrack {
                track_id: "bad-vp9".into(),
                publisher_id: va.participant_id.clone(),
                kind: RtpCodecKind::Video,
                clock_rate: 90_000,
                codec_rewriter: CodecRewriter::Vp9,
                muted: false,
            }
        ),
        Err(SfuError::ForbiddenPayloadRewriter("Vp9"))
    ));

    // Publish SFrame-safe video (DependencyDescriptor ext_id=3) and audio (None).
    sfu.publish_track(
        &room_id,
        sframe_video_track("alice-vid", &va.participant_id, Some(3)),
    )
    .unwrap();
    sfu.set_track_layers(
        &room_id,
        "alice-vid",
        vec![
            Layer {
                rid: "q".into(),
                bitrate_bps: 150_000.0,
            },
            Layer {
                rid: "f".into(),
                bitrate_bps: 900_000.0,
            },
        ],
    );
    sfu.subscribe(
        &room_id,
        &vb.participant_id,
        "alice-vid",
        TrackPriority::Pinned,
    )
    .unwrap();

    // Simulate simulcast layer switch ("q" -> "f") with disjoint input SSRCs & seq numbers.
    let t0 = Instant::now();
    sfu.update_subscriber_bwe(&room_id, &vb.participant_id, t0, 250_000.0);

    let ct1 = c_a
        .encrypt_frame(VIDEO_CONTEXT_ID, b"v", b"layer-q-frame-1")
        .unwrap();
    let pkt1 = rtp::Packet {
        header: rtp::header::Header {
            ssrc: 1001,
            sequence_number: 500,
            timestamp: 90_000,
            ..Default::default()
        },
        payload: Bytes::from(ct1.clone()),
    };
    let (fwd1, _) = sfu.ingest_rtp(&room_id, t0, "alice-vid", "q", true, &pkt1);
    assert_eq!(fwd1.len(), 1);
    assert_eq!(fwd1[0].packet.payload.as_ref(), ct1.as_slice());
    let seq1 = fwd1[0].packet.header.sequence_number;

    // Raise BWE and satisfy upgrade hysteresis (`up_hold`) to switch to "f" (different SSRC & seq 9000).
    let t1 = t0 + Duration::from_secs(1);
    sfu.update_subscriber_bwe(&room_id, &vb.participant_id, t1, 2_000_000.0);
    let t2 = t1 + Duration::from_secs(5);
    sfu.update_subscriber_bwe(&room_id, &vb.participant_id, t2, 2_000_000.0);
    let ct2 = c_a
        .encrypt_frame(VIDEO_CONTEXT_ID, b"v", b"layer-f-keyframe")
        .unwrap();
    let pkt2 = rtp::Packet {
        header: rtp::header::Header {
            ssrc: 2002,
            sequence_number: 9000,
            timestamp: 540_000,
            ..Default::default()
        },
        payload: Bytes::from(ct2.clone()),
    };
    let (fwd2, _) = sfu.ingest_rtp(&room_id, t2, "alice-vid", "f", true, &pkt2);
    assert_eq!(fwd2.len(), 1);
    // Outgoing RTP sequence number continues cleanly (seq1 + 1) across layer switch!
    assert_eq!(fwd2[0].packet.header.sequence_number, seq1.wrapping_add(1));
    // SFrame payload bytes remain bit-for-bit untouched and decrypt cleanly at Bob!
    assert_eq!(fwd2[0].packet.payload.as_ref(), ct2.as_slice());
    assert_eq!(
        &*c_b
            .decrypt_frame(b"v", &fwd1[0].packet.payload)
            .unwrap()
            .plaintext,
        b"layer-q-frame-1"
    );
    assert_eq!(
        &*c_b
            .decrypt_frame(b"v", &fwd2[0].packet.payload)
            .unwrap()
            .plaintext,
        b"layer-f-keyframe"
    );

    // Also verify SvcLayerRouter operates purely on (spatial, temporal) metadata without payload.
    let mut svc = SvcLayerRouter::new();
    let svc_layers = vec![
        SvcLayer {
            target: SvcTarget {
                spatial: 0,
                temporal: 0,
            },
            bitrate_bps: 150_000.0,
        },
        SvcLayer {
            target: SvcTarget {
                spatial: 1,
                temporal: 1,
            },
            bitrate_bps: 900_000.0,
        },
    ];
    svc.update(t0, &svc_layers, Some(250_000.0), &LayerPolicy::default());
    assert_eq!(
        svc.target(),
        SvcTarget {
            spatial: 0,
            temporal: 0
        }
    );
}

#[clause("RCP-013-SHOULD-002")]
#[test]
fn active_speaker_priority_and_bwe_allocation() {
    let (alice, bob, carol, g_a, g_b, g_c) = setup_three_party_mls_group();
    let room_id = derive_room_id(&g_a.group_id(), &[0x02; 16]);
    let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
    sfu.create_room(room_id, AuthorizedRoster::from_mls_group(&g_a).unwrap());

    let va = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_a,
                &alice.dk,
                &alice.cert,
                room_id,
                BASE_TIME + 5,
                DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();
    let vb = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_b,
                &bob.dk,
                &bob.cert,
                room_id,
                BASE_TIME + 5,
                DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();
    let vc = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_c,
                &carol.dk,
                &carol.cert,
                room_id,
                BASE_TIME + 5,
                DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();

    sfu.publish_track(
        &room_id,
        sframe_video_track("alice-vid", &va.participant_id, None),
    )
    .unwrap();
    sfu.publish_track(
        &room_id,
        sframe_video_track("bob-vid", &vb.participant_id, None),
    )
    .unwrap();
    let layers = vec![
        Layer {
            rid: "q".into(),
            bitrate_bps: 180_000.0,
        },
        Layer {
            rid: "f".into(),
            bitrate_bps: 1_000_000.0,
        },
    ];
    sfu.set_track_layers(&room_id, "alice-vid", layers.clone());
    sfu.set_track_layers(&room_id, "bob-vid", layers);

    // Carol subscribes to both at Normal priority; Alice speaks loudly via RFC 6464 audio level.
    sfu.subscribe(
        &room_id,
        &vc.participant_id,
        "alice-vid",
        TrackPriority::Normal,
    )
    .unwrap();
    sfu.subscribe(
        &room_id,
        &vc.participant_id,
        "bob-vid",
        TrackPriority::Normal,
    )
    .unwrap();

    let t0 = Instant::now();
    sfu.observe_audio_level(
        &room_id,
        &va.participant_id,
        AudioLevelExtension {
            level: 10,
            voice: true,
        },
        t0,
    );
    let events = sfu.drain_events(&room_id);
    assert!(events.iter().any(|e| matches!(
        e,
        RoomEvent::ActiveSpeakerChanged { change, .. }
            if change.dominant.as_deref() == Some(va.participant_id.as_str())
    )));

    // Under tight bandwidth (250 kbps), active speaker Alice stays active while Bob is paused.
    let allocs = sfu.update_subscriber_bwe(&room_id, &vc.participant_id, t0, 250_000.0);
    let alice_a = allocs.iter().find(|a| a.track_id == "alice-vid").unwrap();
    let bob_a = allocs.iter().find(|a| a.track_id == "bob-vid").unwrap();
    assert!(!alice_a.paused);
    assert_eq!(alice_a.selected_rid.as_deref(), Some("q"));
    assert!(bob_a.paused);
}

#[clause("RCP-013-SHOULD-003")]
#[test]
fn neteq_adaptive_jitter_opus_plc_and_time_stretch() {
    // 1. Packet-level NetEqJitterBuffer adapts delay, reorders out-of-order audio, and rebases.
    let mut jb = NetEqJitterBuffer::new(48_000);
    let t0 = Instant::now();
    let pkt = |seq: u16, ts: u32, payload: Vec<u8>| rtp::Packet {
        header: rtp::header::Header {
            version: 2,
            payload_type: 111,
            sequence_number: seq,
            timestamp: ts,
            ssrc: 42,
            ..Default::default()
        },
        payload: Bytes::from(payload),
    };
    jb.push(t0 + Duration::from_millis(20), pkt(2, 1920, vec![2]));
    jb.push(t0 + Duration::from_millis(30), pkt(1, 960, vec![1]));
    jb.push(t0 + Duration::from_millis(120), pkt(3, 2880, vec![3]));
    assert_eq!(jb.reordered_packets(), 1);
    assert!(jb.target_delay() >= Duration::from_millis(20));
    let mut out_seqs = Vec::new();
    while let Some(p) = jb.pop(t0 + Duration::from_millis(500)) {
        out_seqs.push(p.header.sequence_number);
    }
    assert_eq!(out_seqs, vec![1, 2, 3]);
    jb.rebase();

    // 2. Full NetEqAudioPlayout with pure-Rust Opus decode, PLC Expand, and WSOLA stats.
    let mut enc = OpusEncoder::new().unwrap();
    let mut playout = NetEqAudioPlayout::with_default_config().unwrap();
    let tone = |idx: usize| -> Vec<f32> {
        (0..FRAME_20MS)
            .map(|i| {
                let s = idx * FRAME_20MS + i;
                (2.0 * std::f32::consts::PI * 440.0 * s as f32 / 48_000.0).sin() * 0.35
            })
            .collect()
    };

    for idx in [0usize, 1, 2, 4, 5] {
        let encoded = enc.encode(&tone(idx)).unwrap().to_vec();
        let p = pkt(idx as u16 + 1, (idx as u32) * 960, encoded);
        assert_eq!(
            playout.push_rtp(t0 + Duration::from_millis((idx as u64) * 20), &p),
            InsertStatus::Inserted
        );
    }

    let mut decisions = Vec::new();
    let mut buf = vec![0.0f32; FRAME_10MS];
    for step in 0..14u64 {
        decisions
            .push(playout.get_audio_10ms(t0 + Duration::from_millis(20 + step * 10), &mut buf));
    }
    assert!(decisions.contains(&PlayoutDecision::Normal));
    assert!(
        decisions
            .iter()
            .any(|d| matches!(d, PlayoutDecision::Expand | PlayoutDecision::Fec))
    );
    assert!(playout.stats().total_samples_received >= (12 * FRAME_10MS) as u64);
}

// ── §8 Room IDs, Signed Admission Tokens, Roster Eviction, Resource Bounds ──

#[clause(
    "RCP-013-MUST-017",
    "RCP-013-MUST-018",
    "RCP-013-MUST-019",
    "RCP-013-SHOULD-004"
)]
#[test]
fn room_id_derivation_and_signed_admission_token_verification() {
    let v: serde_json::Value = vectors::load("RCP-013", "room_admission_token.json");
    assert_eq!(DEFAULT_ADMISSION_TOKEN_TTL_SECS, 300);

    let ak =
        IdentityKeyPair::from_secret_bytes(&hex_str(&v["input"], "ak_secret").try_into().unwrap());
    let dk =
        DeviceKeyPair::from_secret_bytes(&hex_str(&v["input"], "dk_secret").try_into().unwrap());
    let created = v["input"]["created"].as_u64().unwrap();
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);

    let group_id: [u8; 32] = hex_str(&v["input"], "group_id").try_into().unwrap();
    let call_id: [u8; 16] = hex_str(&v["input"], "call_id").try_into().unwrap();
    let room_id = derive_room_id(&group_id, &call_id);
    assert_eq!(
        room_id.as_slice(),
        hex_str(&v["expected"], "room_id").as_slice()
    );

    let epoch = v["input"]["epoch"].as_u64().unwrap();
    let leaf_index = v["input"]["leaf_index"].as_u64().unwrap() as u32;
    let issued_at = v["input"]["issued_at"].as_u64().unwrap();
    let ttl_secs = v["input"]["ttl_secs"].as_u64().unwrap();
    let nonce: [u8; 16] = hex_str(&v["input"], "nonce").try_into().unwrap();

    let tok = RoomAdmissionToken::sign_with_nonce(
        room_id, group_id, epoch, leaf_index, &dk, &cert, issued_at, ttl_secs, nonce,
    )
    .unwrap();
    assert_eq!(tok.v, ADMISSION_TOKEN_VERSION);
    assert_eq!(
        tok.signing_input().unwrap(),
        hex_str(&v["expected"], "signing_input")
    );
    assert_eq!(
        tok.sig.as_slice(),
        hex_str(&v["expected"], "sig").as_slice()
    );
    let cbor = tok.to_cbor().unwrap();
    assert_eq!(cbor, hex_str(&v["expected"], "token_cbor"));

    let decoded = RoomAdmissionToken::from_cbor(&cbor).unwrap();
    assert_eq!(decoded, tok);

    let roster = AuthorizedRoster {
        group_id,
        epoch,
        members: vec![AuthorizedMember {
            leaf_index,
            peer_id: ak.peer_id(),
            device_id: dk.device_id(),
            device_key: dk.public_key_bytes(),
        }],
    };
    let verified = decoded
        .verify(&room_id, &group_id, Some(&roster), issued_at + 10)
        .unwrap();
    assert_eq!(verified.participant_id, hex::encode(dk.device_id()));

    // Negative cases (RCP-013-MUST-019):
    // 1. Unknown algorithm rejected before crypto (RCP-002-MUST-064).
    let mut bad_alg = tok.clone();
    bad_alg.alg = 0x7F;
    assert!(matches!(
        bad_alg.verify(&room_id, &group_id, Some(&roster), issued_at + 10),
        Err(SfuError::UnsupportedAlgorithm(0x7F))
    ));
    // 2. Tampered signature rejected.
    let mut bad_sig = tok.clone();
    bad_sig.sig[0] ^= 0xFF;
    assert!(matches!(
        bad_sig.verify(&room_id, &group_id, Some(&roster), issued_at + 10),
        Err(SfuError::InvalidSignature)
    ));
    // 3. Expired token rejected.
    assert!(matches!(
        tok.verify(&room_id, &group_id, Some(&roster), issued_at + ttl_secs + 1),
        Err(SfuError::TokenExpired { .. })
    ));
    // 4. Not-yet-valid token rejected.
    assert!(matches!(
        tok.verify(&room_id, &group_id, Some(&roster), issued_at - 1),
        Err(SfuError::TokenNotYetValid { .. })
    ));
    // 5. Wrong room_id / group_id rejected.
    assert!(matches!(
        tok.verify(&[0xFF; 32], &group_id, Some(&roster), issued_at + 10),
        Err(SfuError::RoomMismatch)
    ));
    assert!(matches!(
        tok.verify(&room_id, &[0xEE; 32], Some(&roster), issued_at + 10),
        Err(SfuError::GroupMismatch)
    ));
    // 6. Stale epoch rejected.
    let mut newer_roster = roster.clone();
    newer_roster.epoch = epoch + 1;
    assert!(matches!(
        tok.verify(&room_id, &group_id, Some(&newer_roster), issued_at + 10),
        Err(SfuError::StaleEpoch { .. })
    ));
    // 7. Unauthorized member rejected.
    let empty_roster = AuthorizedRoster {
        group_id,
        epoch,
        members: vec![],
    };
    assert!(matches!(
        tok.verify(&room_id, &group_id, Some(&empty_roster), issued_at + 10),
        Err(SfuError::UnauthorizedMember)
    ));
    // 8. Replayed nonce rejected by SFU manager.
    let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
    sfu.create_room(room_id, roster);
    sfu.admit_participant(&room_id, &tok, issued_at + 10)
        .unwrap();
    assert!(matches!(
        sfu.admit_participant(&room_id, &tok, issued_at + 11),
        Err(SfuError::ReplayedNonce)
    ));
}

#[clause("RCP-013-MUST-020")]
#[test]
fn epoch_bound_roster_eviction_on_member_removal() {
    let (alice, bob, carol, mut g_a, mut g_b, g_c) = setup_three_party_mls_group();
    let room_id = derive_room_id(&g_a.group_id(), &[0x03; 16]);
    let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
    sfu.create_room(room_id, AuthorizedRoster::from_mls_group(&g_a).unwrap());

    let va = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_a,
                &alice.dk,
                &alice.cert,
                room_id,
                BASE_TIME + 5,
                300,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();
    let vb = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_b,
                &bob.dk,
                &bob.cert,
                room_id,
                BASE_TIME + 5,
                300,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();
    let vc = sfu
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_c,
                &carol.dk,
                &carol.cert,
                room_id,
                BASE_TIME + 5,
                300,
            )
            .unwrap(),
            BASE_TIME + 6,
        )
        .unwrap();

    sfu.publish_track(
        &room_id,
        sframe_audio_track("alice-aud", &va.participant_id),
    )
    .unwrap();
    sfu.publish_track(
        &room_id,
        sframe_audio_track("carol-aud", &vc.participant_id),
    )
    .unwrap();
    sfu.subscribe(
        &room_id,
        &vb.participant_id,
        "alice-aud",
        TrackPriority::Normal,
    )
    .unwrap();
    sfu.subscribe(
        &room_id,
        &vc.participant_id,
        "alice-aud",
        TrackPriority::Normal,
    )
    .unwrap();

    // Remove Carol in MLS -> advance SFU roster to epoch 2.
    let rm = g_a.remove_peer(&carol.ak.peer_id()).unwrap();
    g_b.process_commit(&rm.commit_bytes, BASE_TIME + 20)
        .unwrap();
    let new_roster = AuthorizedRoster::from_mls_group(&g_a).unwrap();
    let evicted = sfu
        .update_roster(&room_id, new_roster, Instant::now())
        .unwrap();
    assert_eq!(evicted, vec![vc.participant_id.clone()]);
    assert!(
        !sfu.policy(&room_id)
            .unwrap()
            .is_admitted(&vc.participant_id)
    );

    // Subsequent audio from Alice goes ONLY to Bob, never to evicted Carol.
    let pkt = rtp::Packet {
        header: rtp::header::Header {
            ssrc: 77,
            sequence_number: 1,
            timestamp: 960,
            ..Default::default()
        },
        payload: Bytes::from_static(b"opaque-sframe-ciphertext"),
    };
    let (fwd, _) = sfu.ingest_rtp(&room_id, Instant::now(), "alice-aud", "", true, &pkt);
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].subscriber_id, vb.participant_id);

    // Carol cannot rejoin with an epoch-1 or forged epoch-2 token.
    let stale_tok = RoomAdmissionToken::sign_for_mls_group(
        &g_c,
        &carol.dk,
        &carol.cert,
        room_id,
        BASE_TIME + 25,
        300,
    )
    .unwrap();
    assert!(matches!(
        sfu.admit_participant(&room_id, &stale_tok, BASE_TIME + 26),
        Err(SfuError::StaleEpoch { .. })
    ));
    let forged_ep2_tok = RoomAdmissionToken::sign_with_nonce(
        room_id,
        g_a.group_id(),
        2,
        g_c.own_leaf_index(),
        &carol.dk,
        &carol.cert,
        BASE_TIME + 25,
        300,
        [0x99; 16],
    )
    .unwrap();
    assert!(matches!(
        sfu.admit_participant(&room_id, &forged_ep2_tok, BASE_TIME + 26),
        Err(SfuError::UnauthorizedMember)
    ));
}

#[clause("RCP-013-MUST-021")]
#[test]
fn sfu_and_sframe_resource_bounds_enforced() {
    assert_eq!(MAX_ROOM_PARTICIPANTS, 64);
    assert_eq!(MAX_TRACKS_PER_PARTICIPANT, 8);
    assert_eq!(MAX_ADMISSION_TOKEN_TTL_SECS, 3_600);
    assert_eq!(MAX_SFRAME_FRAME_BYTES, 1_048_576);
    assert_eq!(MAX_RETAINED_SFRAME_EPOCHS, 2);
    assert_eq!(DEFAULT_SFRAME_REPLAY_WINDOW, 128);

    // TTL > 3600 s refused.
    let m0 = MemberFixture::new(0x41, 0x42);
    let gid = derive_group_id(&[0xAA; 32]);
    let rid = derive_room_id(&gid, &[0xBB; 16]);
    assert!(matches!(
        RoomAdmissionToken::sign_with_nonce(
            rid,
            gid,
            1,
            0,
            &m0.dk,
            &m0.cert,
            BASE_TIME,
            MAX_ADMISSION_TOKEN_TTL_SECS + 1,
            [1; 16]
        ),
        Err(SfuError::TokenTtlExceeded { .. })
    ));

    // MAX_ROOM_PARTICIPANTS = 64 enforced.
    let mut members = Vec::new();
    let mut fixtures = Vec::new();
    for i in 0..(MAX_ROOM_PARTICIPANTS + 1) {
        let f = MemberFixture::new(100 + i as u8, 200 - i as u8);
        members.push(AuthorizedMember {
            leaf_index: i as u32,
            peer_id: f.ak.peer_id(),
            device_id: f.dk.device_id(),
            device_key: f.dk.public_key_bytes(),
        });
        fixtures.push(f);
    }
    let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
    sfu.create_room(
        rid,
        AuthorizedRoster {
            group_id: gid,
            epoch: 1,
            members,
        },
    );
    let mut first_pid = String::new();
    for (i, f) in fixtures.iter().enumerate().take(MAX_ROOM_PARTICIPANTS) {
        let tok = RoomAdmissionToken::sign_with_nonce(
            rid,
            gid,
            1,
            i as u32,
            &f.dk,
            &f.cert,
            BASE_TIME,
            300,
            [i as u8; 16],
        )
        .unwrap();
        let v = sfu.admit_participant(&rid, &tok, BASE_TIME + 1).unwrap();
        if i == 0 {
            first_pid = v.participant_id;
        }
    }
    let overflow_f = &fixtures[MAX_ROOM_PARTICIPANTS];
    let overflow_tok = RoomAdmissionToken::sign_with_nonce(
        rid,
        gid,
        1,
        MAX_ROOM_PARTICIPANTS as u32,
        &overflow_f.dk,
        &overflow_f.cert,
        BASE_TIME,
        300,
        [0xFE; 16],
    )
    .unwrap();
    assert!(matches!(
        sfu.admit_participant(&rid, &overflow_tok, BASE_TIME + 1),
        Err(SfuError::ResourceLimitExceeded {
            what: "room_participants",
            max: MAX_ROOM_PARTICIPANTS,
            ..
        })
    ));

    // MAX_TRACKS_PER_PARTICIPANT = 8 enforced.
    for t in 0..MAX_TRACKS_PER_PARTICIPANT {
        sfu.publish_track(&rid, sframe_audio_track(format!("t-{t}"), &first_pid))
            .unwrap();
    }
    assert!(matches!(
        sfu.publish_track(&rid, sframe_audio_track("t-overflow", &first_pid)),
        Err(SfuError::ResourceLimitExceeded {
            what: "tracks_per_participant",
            max: MAX_TRACKS_PER_PARTICIPANT,
            ..
        })
    ));
}

#[clause("RCP-013-MAY-002")]
#[test]
fn cascaded_sfu_preserves_sframe_opacity_and_ingress_admission() {
    let (alice, bob, _, g_a, g_b, _) = setup_three_party_mls_group();
    let mut c_a = GroupMediaCipher::from_mls_group(&g_a, SFrameSuite::Aes128GcmSha256_128).unwrap();
    let mut c_b = GroupMediaCipher::from_mls_group(&g_b, SFrameSuite::Aes128GcmSha256_128).unwrap();

    let room_id = derive_room_id(&g_a.group_id(), &[0xCC; 16]);
    let roster = AuthorizedRoster::from_mls_group(&g_a).unwrap();

    // Two distinct SFU nodes (Node A for Alice, Node B for Bob) cascaded via opaque RTP relay.
    let mut node_a = RtciChatSfuManager::new(RoomConfig::default());
    let mut node_b = RtciChatSfuManager::new(RoomConfig::default());
    node_a.create_room(room_id, roster.clone());
    node_b.create_room(room_id, roster);

    let va = node_a
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_a,
                &alice.dk,
                &alice.cert,
                room_id,
                BASE_TIME,
                300,
            )
            .unwrap(),
            BASE_TIME + 1,
        )
        .unwrap();
    let vb = node_b
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_b, &bob.dk, &bob.cert, room_id, BASE_TIME, 300,
            )
            .unwrap(),
            BASE_TIME + 1,
        )
        .unwrap();
    // Node B also admits Alice's cascaded upstream publisher identity with a fresh token.
    let va_on_b = node_b
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_a,
                &alice.dk,
                &alice.cert,
                room_id,
                BASE_TIME,
                300,
            )
            .unwrap(),
            BASE_TIME + 1,
        )
        .unwrap();
    let vb_on_a = node_a
        .admit_participant(
            &room_id,
            &RoomAdmissionToken::sign_for_mls_group(
                &g_b, &bob.dk, &bob.cert, room_id, BASE_TIME, 300,
            )
            .unwrap(),
            BASE_TIME + 1,
        )
        .unwrap();

    node_a
        .publish_track(&room_id, sframe_audio_track("a-screen", &va.participant_id))
        .unwrap();
    node_a
        .subscribe(
            &room_id,
            &vb_on_a.participant_id,
            "a-screen",
            TrackPriority::Pinned,
        )
        .unwrap();
    node_b
        .publish_track(
            &room_id,
            sframe_audio_track("a-screen", &va_on_b.participant_id),
        )
        .unwrap();
    node_b
        .subscribe(
            &room_id,
            &vb.participant_id,
            "a-screen",
            TrackPriority::Pinned,
        )
        .unwrap();

    let ct = c_a
        .encrypt_frame(SCREEN_CONTEXT_ID, b"cascade", b"cascaded-screen-frame")
        .unwrap();
    let pkt = rtp::Packet {
        header: rtp::header::Header {
            ssrc: 555,
            sequence_number: 10,
            timestamp: 90_000,
            ..Default::default()
        },
        payload: Bytes::from(ct.clone()),
    };
    let t0 = Instant::now();
    let (hop1, _) = node_a.ingest_rtp(&room_id, t0, "a-screen", "", true, &pkt);
    assert_eq!(hop1.len(), 1);
    let (hop2, _) = node_b.ingest_rtp(&room_id, t0, "a-screen", "", true, &hop1[0].packet);
    assert_eq!(hop2.len(), 1);
    assert_eq!(hop2[0].packet.payload.as_ref(), ct.as_slice());

    let dec = c_b
        .decrypt_frame(b"cascade", &hop2[0].packet.payload)
        .unwrap();
    assert_eq!(&*dec.plaintext, b"cascaded-screen-frame");
    assert_eq!(dec.context_id, SCREEN_CONTEXT_ID);
}

// ── §9 End-to-End Logging-SFU Zero-Plaintext Adversarial Proof ──────────────

#[clause("RCP-013-MUST-022")]
#[test]
fn end_to_end_3_party_mls_sframe_logging_sfu_zero_plaintext_proof() {
    let (alice, bob, carol, mut g_a, mut g_b, g_c) = setup_three_party_mls_group();
    let mut c_a = GroupMediaCipher::from_mls_group(&g_a, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut c_b = GroupMediaCipher::from_mls_group(&g_b, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut c_c = GroupMediaCipher::from_mls_group(&g_c, SFrameSuite::Aes256GcmSha512_128).unwrap();

    let room_id = derive_room_id(&g_a.group_id(), &[0xEE; 16]);
    let mut logging_sfu = RtciChatSfuManager::new(RoomConfig::default());
    logging_sfu.create_room(room_id, AuthorizedRoster::from_mls_group(&g_a).unwrap());

    let mut wire_log: Vec<u8> = Vec::new();
    let mut admit = |g: &MlsGroup, f: &MemberFixture| {
        let tok = RoomAdmissionToken::sign_for_mls_group(
            g,
            &f.dk,
            &f.cert,
            room_id,
            BASE_TIME + 5,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
        )
        .unwrap();
        wire_log.extend_from_slice(&tok.to_cbor().unwrap());
        logging_sfu
            .admit_participant(&room_id, &tok, BASE_TIME + 6)
            .unwrap()
    };
    let va = admit(&g_a, &alice);
    let vb = admit(&g_b, &bob);
    let vc = admit(&g_c, &carol);

    logging_sfu
        .publish_track(&room_id, sframe_audio_track("a-aud", &va.participant_id))
        .unwrap();
    logging_sfu
        .publish_track(
            &room_id,
            sframe_video_track("a-vid", &va.participant_id, Some(3)),
        )
        .unwrap();
    for sub in [&vb.participant_id, &vc.participant_id] {
        logging_sfu
            .subscribe(&room_id, sub, "a-aud", TrackPriority::Normal)
            .unwrap();
        logging_sfu
            .subscribe(&room_id, sub, "a-vid", TrackPriority::Pinned)
            .unwrap();
    }

    let audio_secret = b"CONFIDENTIAL_GROUP_CALL_AUDIO_FRAME_PLAINTEXT_9991";
    let video_secret = b"CONFIDENTIAL_GROUP_CALL_VIDEO_FRAME_PLAINTEXT_8882";

    let aud_ct = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"aud", audio_secret)
        .unwrap();
    let vid_ct = c_a
        .encrypt_frame(VIDEO_CONTEXT_ID, b"vid", video_secret)
        .unwrap();

    let mut aud_hdr = rtp::header::Header {
        ssrc: 100,
        sequence_number: 1,
        timestamp: 960,
        ..Default::default()
    };
    aud_hdr
        .set_extension(
            1,
            AudioLevelExtension {
                level: 8,
                voice: true,
            }
            .marshal()
            .unwrap()
            .freeze(),
        )
        .unwrap();

    let t0 = Instant::now();
    let (aud_fwd, _) = logging_sfu.ingest_rtp(
        &room_id,
        t0,
        "a-aud",
        "",
        true,
        &rtp::Packet {
            header: aud_hdr,
            payload: Bytes::from(aud_ct.clone()),
        },
    );
    let (vid_fwd, _) = logging_sfu.ingest_rtp(
        &room_id,
        t0,
        "a-vid",
        "",
        true,
        &rtp::Packet {
            header: rtp::header::Header {
                ssrc: 200,
                sequence_number: 1,
                timestamp: 3000,
                ..Default::default()
            },
            payload: Bytes::from(vid_ct.clone()),
        },
    );

    assert_eq!(aud_fwd.len(), 2);
    assert_eq!(vid_fwd.len(), 2);
    for f in &aud_fwd {
        assert_eq!(f.packet.payload.as_ref(), aud_ct.as_slice());
        wire_log.extend_from_slice(&f.packet.payload);
    }
    for f in &vid_fwd {
        assert_eq!(f.packet.payload.as_ref(), vid_ct.as_slice());
        wire_log.extend_from_slice(&f.packet.payload);
    }

    // 1. ZERO plaintext audio/video marker bytes or SFrame base keys in SFU capture!
    let base_key = g_a.export_sframe_base_key(32).unwrap();
    assert!(
        !wire_log
            .windows(audio_secret.len())
            .any(|w| w == audio_secret)
    );
    assert!(
        !wire_log
            .windows(video_secret.len())
            .any(|w| w == video_secret)
    );
    assert!(
        !wire_log
            .windows(base_key.len())
            .any(|w| w == base_key.as_slice())
    );

    // 2. Both subscribers decrypt cleanly.
    let bob_aud = aud_fwd
        .iter()
        .find(|f| f.subscriber_id == vb.participant_id)
        .unwrap();
    let carol_aud = aud_fwd
        .iter()
        .find(|f| f.subscriber_id == vc.participant_id)
        .unwrap();
    assert_eq!(
        &*c_b
            .decrypt_frame(b"aud", &bob_aud.packet.payload)
            .unwrap()
            .plaintext,
        audio_secret
    );
    assert_eq!(
        &*c_c
            .decrypt_frame(b"aud", &carol_aud.packet.payload)
            .unwrap()
            .plaintext,
        audio_secret
    );

    // 3. Logging SFU tampers 1 bit in a fresh packet -> fails authentication at every subscriber!
    let mut tampered = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"aud", b"tamper-check")
        .unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x04;
    assert!(matches!(
        c_b.decrypt_frame(b"aud", &tampered),
        Err(SFrameError::AuthenticationFailed)
    ));
    assert!(matches!(
        c_c.decrypt_frame(b"aud", &tampered),
        Err(SFrameError::AuthenticationFailed)
    ));

    // 4. Member removal PCS end-to-end across MLS + SFrame + SFU.
    let rm = g_a.remove_peer(&carol.ak.peer_id()).unwrap();
    g_b.process_commit(&rm.commit_bytes, BASE_TIME + 40)
        .unwrap();
    c_a.advance_epoch_from_mls(&g_a).unwrap();
    c_b.advance_epoch_from_mls(&g_b).unwrap();
    c_a.retire_prior_epochs();
    c_b.retire_prior_epochs();
    let evicted = logging_sfu
        .update_roster(
            &room_id,
            AuthorizedRoster::from_mls_group(&g_a).unwrap(),
            Instant::now(),
        )
        .unwrap();
    assert_eq!(evicted, vec![vc.participant_id]);

    let ep2_ct = c_a
        .encrypt_frame(AUDIO_CONTEXT_ID, b"aud", b"post-eviction-frame")
        .unwrap();
    assert_eq!(
        &*c_b.decrypt_frame(b"aud", &ep2_ct).unwrap().plaintext,
        b"post-eviction-frame"
    );
    assert!(c_c.decrypt_frame(b"aud", &ep2_ct).is_err());
}
