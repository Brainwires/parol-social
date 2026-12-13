//! `rtci-chat-mls`: Pure-Rust, WASM-compatible RFC 9420 MLS groups for RTCI Chat (RCP-012).
//!
//! Built on `mls-rs` + `mls-rs-crypto-rustcrypto` (Apache-2.0 OR MIT, zero C dependencies,
//! zero `tokio`, zero `web-time`), pinned to ciphersuite `0x0003`
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`), with:
//!
//! - RCP-014 `DeviceCertificate` leaf credentials (`PeerId`, `DeviceId`, `DK`) verified on every
//!   KeyPackage, Welcome, Add, Update, and Commit;
//! - Mandatory RCP-001 §3.6 `BucketPadding` inside MLS application ciphertexts (Invariant 3);
//! - Strict immediate forward secrecy (0 prior-epoch retention) and PCS path commits;
//! - Client-side fork detection and refusal (`ForkDetected`) plus sans-I/O Delivery Service
//!   commit sequencer (`DeliveryServiceSequencer`);
//! - RFC 9605 §5.2 SFrame base key export (`MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`);
//! - Zeroize-on-drop key material and persisted state serialization for `rtci-chat-store`.

pub mod credential;
pub mod device;
pub mod error;
pub mod group;
pub mod rules;
pub mod sequencer;
pub mod wire;

pub use credential::{
    DeviceIdentity, DeviceTrustStore, MlsDeviceCredential, RtciChatIdentityProvider,
};
pub use device::MlsDevice;
pub use error::MlsError;
pub use group::{CommitResult, DecryptedMessage, GroupMember, MlsGroup, MlsGroupState};
pub use sequencer::{DeliveryServiceSequencer, SequencedCommit};
pub use wire::{
    DEFAULT_KEY_PACKAGE_POOL_SIZE, GROUP_ID_LABEL, GROUP_ID_LEN, MAX_GROUP_MEMBERS,
    MAX_KEY_PACKAGE_LIFETIME_SECS, MAX_KEY_PACKAGES_PER_DEVICE, MAX_MLS_MESSAGE_BYTES,
    MAX_PENDING_PROPOSALS, MAX_RETAINED_EPOCH_HASHES, MAX_SFRAME_KEY_LEN, MIN_SFRAME_KEY_LEN,
    MLS_CIPHER_SUITE_ID, MLS_PROTOCOL_VERSION, MlsGroupMessageBody, MlsKeyPackageBody,
    SFRAME_EXPORTER_LABEL, WIRE_VERSION, derive_group_id, generate_group_id,
};

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::IdentityKeyPair;
    use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};

    const NOW: u64 = 1_796_342_400;

    #[test]
    fn smoke_two_party_group_message_and_sframe_export() {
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

        assert_eq!(group_a.group_id(), group_b.group_id());
        assert_eq!(group_a.epoch(), 1);
        assert_eq!(group_b.epoch(), 1);

        let ct = group_a.encrypt_application_message(b"hello mls").unwrap();
        let dec = group_b.decrypt_application_message(&ct, NOW + 3).unwrap();
        assert_eq!(&*dec.plaintext, b"hello mls");
        assert_eq!(dec.sender.peer_id, ak_a.peer_id());
        assert_eq!(dec.sender.device_id, dk_a.device_id());

        assert_eq!(
            &*group_a.export_sframe_base_key(32).unwrap(),
            &*group_b.export_sframe_base_key(32).unwrap()
        );
    }

    #[test]
    fn group_id_is_32_bytes_and_deterministic() {
        let g1 = derive_group_id(&[0x01; 32]);
        let g2 = derive_group_id(&[0x02; 32]);
        assert_ne!(g1, g2);
        assert_eq!(
            hex::encode(g1),
            "4cf31f1c18bce3a54ca41d8021530c0c123dd035c7af05324e799c15f77def39"
        );
    }

    #[test]
    fn key_package_entry_export_and_import_survives_restart() {
        let ak_a = IdentityKeyPair::from_secret_bytes(&[11; 32]);
        let dk_a = DeviceKeyPair::from_secret_bytes(&[12; 32]);
        let cert_a = DeviceCertificate::sign(&ak_a, &dk_a.public_key_bytes(), NOW);
        let dev_a = MlsDevice::new(&dk_a, &cert_a, DeviceTrustStore::new()).unwrap();

        let ak_b = IdentityKeyPair::from_secret_bytes(&[13; 32]);
        let dk_b = DeviceKeyPair::from_secret_bytes(&[14; 32]);
        let cert_b = DeviceCertificate::sign(&ak_b, &dk_b.public_key_bytes(), NOW);
        let dev_b_before = MlsDevice::new(&dk_b, &cert_b, DeviceTrustStore::new()).unwrap();

        let kp_b = dev_b_before.generate_key_package(NOW, 86_400).unwrap();
        let kp_id = MlsDevice::key_package_id(&kp_b).unwrap();
        let secret_blob = dev_b_before
            .export_key_package_entry(&kp_id)
            .expect("key package secret must be exported");

        // Simulate client restart: fresh MlsDevice with empty KeyPackage storage.
        let dev_b_after = MlsDevice::new(&dk_b, &cert_b, DeviceTrustStore::new()).unwrap();
        assert_eq!(dev_b_after.active_key_package_count(), 0);
        dev_b_after
            .import_key_package_entry(kp_id.clone(), &secret_blob)
            .unwrap();
        assert_eq!(dev_b_after.active_key_package_count(), 1);
        assert_eq!(dev_b_after.active_key_package_ids(), vec![kp_id.clone()]);

        // Alice creates a group and adds Bob using his pre-restart KeyPackage.
        let mut group_a = dev_a.create_group(NOW).unwrap();
        let commit = group_a.add_members(&[&kp_b], NOW + 1).unwrap();
        let mut group_b = dev_b_after
            .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), NOW + 2)
            .unwrap();

        // Consuming the KeyPackage deletes it from local storage (RCP-012-MUST-011).
        assert_eq!(dev_b_after.active_key_package_count(), 0);
        assert!(dev_b_after.export_key_package_entry(&kp_id).is_none());

        let ct = group_a
            .encrypt_application_message(b"welcome after restart")
            .unwrap();
        let dec = group_b.decrypt_application_message(&ct, NOW + 3).unwrap();
        assert_eq!(&*dec.plaintext, b"welcome after restart");

        // Malformed secret blobs are rejected cleanly.
        assert!(matches!(
            dev_b_after.import_key_package_entry(vec![1, 2, 3], &[]),
            Err(MlsError::InvalidPersistedState(_))
        ));
        assert!(matches!(
            dev_b_after.import_key_package_entry(vec![1, 2, 3], &[99, 0, 1]),
            Err(MlsError::InvalidPersistedState(_))
        ));
    }
}
