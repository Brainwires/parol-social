//! `rtci-chat-sframe`: Pure-Rust, WASM-compatible RFC 9605 SFrame end-to-end media encryption
//! keyed from RCP-012 MLS groups (RCP-013).
//!
//! Wraps `rtci-sframe` (`default-features = false`, zero C dependencies) with a pure-Rust
//! [`RtciChatSFrameCryptoProvider`] backed by `aes-gcm`, `hmac`, `sha2`, `subtle`, and `zeroize`.
//! Zero `ring`, zero `aws-lc-rs`, zero `openssl`, zero `tokio`, zero `web-time`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cipher;
pub mod error;
pub mod provider;

pub use cipher::{
    AUDIO_CONTEXT_ID, DEFAULT_SFRAME_REPLAY_WINDOW, DecryptedFrame, GroupMediaCipher,
    MAX_RETAINED_SFRAME_EPOCHS, MAX_SFRAME_CONTEXT_ID, MAX_SFRAME_FRAME_BYTES,
    MAX_SFRAME_SENDER_INDEX, SCREEN_CONTEXT_ID, SFRAME_EPOCH_BITS, SFRAME_SENDER_BITS, SFrameSuite,
    VIDEO_CONTEXT_ID, canonical_mls_layout, derive_per_ssrc_key,
};
pub use error::SFrameError;
pub use provider::RtciChatSFrameCryptoProvider;
pub use rtci_sframe;
pub use rtci_sframe::{CipherSuite, Header, MlsKeyId, MlsKeyIdLayout, SFrameContext, SFrameStats};

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::IdentityKeyPair;
    use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
    use rtci_chat_mls::{DeviceTrustStore, MlsDevice};
    use rtci_sframe::{CipherSuite, SFrameContext};

    const NOW: u64 = 1_796_342_400;

    #[test]
    fn rfc9605_appendix_c3_gcm_kats_match_pure_rust_provider() {
        let provider = RtciChatSFrameCryptoProvider::shared();
        let base_key = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let aad = b"IETF SFrame WG";
        let pt = b"draft-ietf-sframe-enc";

        let cases = [
            (
                CipherSuite::Aes128GcmSha256_128,
                "9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb",
            ),
            (
                CipherSuite::Aes256GcmSha512_128,
                "990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279",
            ),
        ];

        for (suite, expected_hex) in cases {
            let expected_ct = hex::decode(expected_hex).unwrap();
            let mut rx = SFrameContext::new(suite, provider.clone());
            rx.add_recv_key(0x123, &base_key).unwrap();
            let decrypted = rx.decrypt(aad, &expected_ct).unwrap();
            assert_eq!(decrypted, pt, "RFC 9605 C.3 KAT failed for {suite:?}");
        }
    }

    #[test]
    fn mls_bound_encrypt_decrypt_and_epoch_rotation() {
        let ak_a = IdentityKeyPair::from_secret_bytes(&[1; 32]);
        let dk_a = DeviceKeyPair::from_secret_bytes(&[2; 32]);
        let cert_a = DeviceCertificate::sign(&ak_a, &dk_a.public_key_bytes(), NOW);
        let dev_a = MlsDevice::new(&dk_a, &cert_a, DeviceTrustStore::new()).unwrap();

        let ak_b = IdentityKeyPair::from_secret_bytes(&[3; 32]);
        let dk_b = DeviceKeyPair::from_secret_bytes(&[4; 32]);
        let cert_b = DeviceCertificate::sign(&ak_b, &dk_b.public_key_bytes(), NOW);
        let dev_b = MlsDevice::new(&dk_b, &cert_b, DeviceTrustStore::new()).unwrap();

        let mut group_a = dev_a.create_group(NOW).unwrap();
        let kp_b = dev_b.generate_key_package(NOW, 86_400).unwrap();
        let commit = group_a.add_members(&[&kp_b], NOW + 1).unwrap();
        let mut group_b = dev_b
            .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), NOW + 2)
            .unwrap();

        let mut cipher_a =
            GroupMediaCipher::from_mls_group(&group_a, SFrameSuite::Aes128GcmSha256_128).unwrap();
        let mut cipher_b =
            GroupMediaCipher::from_mls_group(&group_b, SFrameSuite::Aes128GcmSha256_128).unwrap();

        let frame = b"encoded-opus-20ms-frame";
        let ct = cipher_a
            .encrypt_frame(AUDIO_CONTEXT_ID, b"ssrc=1001", frame)
            .unwrap();
        assert_ne!(&ct, frame);

        // Reflection check: Alice cannot decrypt her own frame.
        assert!(matches!(
            cipher_a.decrypt_frame(b"ssrc=1001", &ct),
            Err(SFrameError::KeyRoleConflict(_))
        ));

        // Bob decrypts cleanly.
        let dec = cipher_b.decrypt_frame(b"ssrc=1001", &ct).unwrap();
        assert_eq!(&*dec.plaintext, frame);
        assert_eq!(dec.sender_leaf_index, group_a.own_leaf_index());
        assert_eq!(dec.context_id, AUDIO_CONTEXT_ID);

        // Replay is rejected.
        assert!(matches!(
            cipher_b.decrypt_frame(b"ssrc=1001", &ct),
            Err(SFrameError::Replayed { .. })
        ));

        // Advance MLS epoch via self-update and verify both sides rotate smoothly.
        let upd = group_a.self_update().unwrap();
        group_b.process_commit(&upd.commit_bytes, NOW + 10).unwrap();
        cipher_a.advance_epoch_from_mls(&group_a).unwrap();
        cipher_b.advance_epoch_from_mls(&group_b).unwrap();

        let ct2 = cipher_a
            .encrypt_frame(VIDEO_CONTEXT_ID, b"ssrc=2002", b"vp9-keyframe")
            .unwrap();
        let dec2 = cipher_b.decrypt_frame(b"ssrc=2002", &ct2).unwrap();
        assert_eq!(&*dec2.plaintext, b"vp9-keyframe");
        assert_eq!(dec2.context_id, VIDEO_CONTEXT_ID);
    }
}
