//! RCP-012 conformance — RFC 9420 MLS Groups for RTCI Chat.
//!
//! Exercises every normative MUST, SHOULD, and MAY clause of `specs/RCP-012-mls-groups.md`
//! against the real `rtci-chat-mls` and `rtci-chat-protocol` implementations and the deterministic
//! test vectors under `specs/vectors/RCP-012/`.

use hkdf::Hkdf;
use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_mls::{
    DEFAULT_KEY_PACKAGE_POOL_SIZE, DeliveryServiceSequencer, DeviceTrustStore,
    MAX_KEY_PACKAGE_LIFETIME_SECS, MAX_KEY_PACKAGES_PER_DEVICE, MAX_MLS_MESSAGE_BYTES,
    MAX_PENDING_PROPOSALS, MAX_RETAINED_EPOCH_HASHES, MLS_CIPHER_SUITE_ID, MlsDevice,
    MlsDeviceCredential, MlsError, MlsGroupMessageBody, MlsKeyPackageBody,
    RtciChatIdentityProvider, SFRAME_EXPORTER_LABEL, derive_group_id,
};
use rtci_chat_protocol::device::{DeviceEntry, DeviceList, encode_device_certificate};
use rtci_chat_protocol::message::MessageType;
use sha2::{Digest, Sha256};

const BASE_TIME: u64 = 1_796_342_400; // 2026-12-04T00:00:00Z
const KP_LIFETIME: u64 = 86_400 * 7; // 7 days

struct TestAccount {
    ak: IdentityKeyPair,
}

impl TestAccount {
    fn from_seed(byte: u8) -> Self {
        Self {
            ak: IdentityKeyPair::from_secret_bytes(&[byte; 32]),
        }
    }

    fn peer_id(&self) -> [u8; 32] {
        self.ak.peer_id()
    }

    fn pub_bytes(&self) -> [u8; 32] {
        self.ak.public_key_bytes()
    }

    fn make_device(
        &self,
        dk_seed: u8,
        trust: DeviceTrustStore,
    ) -> (DeviceKeyPair, DeviceCertificate, MlsDevice) {
        let dk = DeviceKeyPair::from_secret_bytes(&[dk_seed; 32]);
        let cert = DeviceCertificate::sign(&self.ak, &dk.public_key_bytes(), BASE_TIME);
        let dev = MlsDevice::new(&dk, &cert, trust).expect("valid device");
        (dk, cert, dev)
    }

    fn make_device_list(&self, dks: &[&DeviceKeyPair]) -> DeviceList {
        let mut entries: Vec<DeviceEntry> = dks
            .iter()
            .enumerate()
            .map(|(i, dk)| DeviceEntry::new(dk.public_key_bytes(), None, BASE_TIME, i == 0))
            .collect();
        entries.sort_by_key(|e| e.id);
        let first = entries.remove(0);
        let mut list = DeviceList::first(&self.ak, BASE_TIME, first).expect("v1 list");
        for entry in entries {
            let mut next_devices = list.devices.clone();
            next_devices.push(entry);
            next_devices.sort_by_key(|e| e.id);
            list =
                DeviceList::next(&list, &self.ak, BASE_TIME + 60, next_devices).expect("next list");
        }
        list
    }
}

fn hex_at(v: &serde_json::Value, path: &[&str]) -> Vec<u8> {
    let mut cur = v;
    for key in path {
        cur = cur
            .get(*key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"));
    }
    hex::decode(cur.as_str().expect("hex string")).expect("valid hex")
}

// ── §3 MLS Profile, Ciphersuite, Zeroization & PrivateMessage Framing ──────────

#[clause("RCP-012-MUST-001", "RCP-012-MAY-001")]
#[test]
fn ciphersuite_pinned_to_0x0003_and_unknown_ciphersuites_rejected() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, alice_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, bob_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let kp = bob_dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    // MLSMessage(KeyPackage): [0..2]=version(0x0001), [2..4]=wire_format(0x0005),
    // [4..6]=kp.version(0x0001), [6..8]=kp.cipher_suite(0x0003).
    assert_eq!(u16::from_be_bytes([kp[6], kp[7]]), MLS_CIPHER_SUITE_ID);
    alice_dev.validate_key_package(&kp, BASE_TIME + 10).unwrap();

    // Mutate ciphersuite to 0x0001 (AES-128-GCM) and 0xFFFF (unrecognized/future PQ):
    // both MUST be rejected before cryptographic processing.
    for bad_cs in [0x0001u16, 0x0002, 0xFFFF] {
        let mut mutated = kp.clone();
        mutated[6..8].copy_from_slice(&bad_cs.to_be_bytes());
        let err = alice_dev
            .validate_key_package(&mutated, BASE_TIME + 10)
            .unwrap_err();
        assert!(
            matches!(err, MlsError::UnsupportedCipherSuite(cs) if cs == bad_cs),
            "expected UnsupportedCipherSuite(0x{bad_cs:04x}), got {err:?}"
        );
    }
}

#[clause("RCP-012-MUST-002")]
#[test]
fn secret_buffers_are_zeroizing_and_pure_rust() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, alice_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, bob_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut alice_group = alice_dev.create_group(BASE_TIME).unwrap();
    let bob_kp = bob_dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    let commit = alice_group.add_members(&[&bob_kp], BASE_TIME + 1).unwrap();
    let mut bob_group = bob_dev
        .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // All secret return values are Zeroizing<Vec<u8>>.
    let sframe_key: zeroize::Zeroizing<Vec<u8>> = alice_group.export_sframe_base_key(32).unwrap();
    assert_eq!(sframe_key.len(), 32);

    let persisted: zeroize::Zeroizing<Vec<u8>> = alice_group.serialize_state().unwrap();
    assert!(!persisted.is_empty());

    let ct = alice_group.encrypt_application_message(b"secret").unwrap();
    let dec = bob_group
        .decrypt_application_message(&ct, BASE_TIME + 3)
        .unwrap();
    let pt: zeroize::Zeroizing<Vec<u8>> = dec.plaintext;
    assert_eq!(&*pt, b"secret");
}

#[clause("RCP-012-MUST-003")]
#[test]
fn proposals_commits_and_app_messages_require_private_message_framing() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, alice_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, bob_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut alice_group = alice_dev.create_group(BASE_TIME).unwrap();
    let bob_kp = bob_dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    let add_commit = alice_group.add_members(&[&bob_kp], BASE_TIME + 1).unwrap();

    // RFC 9420 MLSMessage wire_format bytes [2..4] MUST be 0x0002 (PrivateMessage).
    assert_eq!(&add_commit.commit_bytes[2..4], &[0x00, 0x02]);

    let mut bob_group = bob_dev
        .join_from_welcome(add_commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    let prop = alice_group.propose_update().unwrap();
    assert_eq!(&prop[2..4], &[0x00, 0x02]);
    bob_group.process_proposal(&prop, BASE_TIME + 3).unwrap();

    let commit2 = alice_group.commit_pending().unwrap();
    assert_eq!(&commit2.commit_bytes[2..4], &[0x00, 0x02]);
    bob_group
        .process_commit(&commit2.commit_bytes, BASE_TIME + 4)
        .unwrap();

    let app = alice_group.encrypt_application_message(b"private").unwrap();
    assert_eq!(&app[2..4], &[0x00, 0x02]);

    // A non-PrivateMessage (e.g., Welcome wire format 0x0003) passed to process_commit /
    // decrypt_application_message MUST be rejected with NonPrivateMessage.
    let err = bob_group
        .process_commit(add_commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 5)
        .unwrap_err();
    assert!(matches!(err, MlsError::NonPrivateMessage("Welcome")));
    let err = bob_group
        .decrypt_application_message(add_commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 5)
        .unwrap_err();
    assert!(matches!(err, MlsError::NonPrivateMessage("Welcome")));
}

// ── §4 Leaf Credentials & Verification ───────────────────────────────────────

#[clause("RCP-012-MUST-004", "RCP-012-MUST-005", "RCP-012-MUST-006")]
#[test]
fn device_credential_matches_spec_vector_and_binds_device_key() {
    let vec_json: serde_json::Value = vectors::load("RCP-012", "device_credential.json");
    let ak_secret: [u8; 32] = hex_at(&vec_json, &["input", "ak_secret"])
        .try_into()
        .unwrap();
    let dk_secret: [u8; 32] = hex_at(&vec_json, &["input", "dk_secret"])
        .try_into()
        .unwrap();
    let created = vec_json["input"]["created"].as_u64().unwrap();

    let ak = IdentityKeyPair::from_secret_bytes(&ak_secret);
    let dk = DeviceKeyPair::from_secret_bytes(&dk_secret);
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);

    assert_eq!(
        ak.peer_id().as_slice(),
        hex_at(&vec_json, &["expected", "peer_id"])
    );
    assert_eq!(
        dk.device_id().as_slice(),
        hex_at(&vec_json, &["expected", "device_id"])
    );
    assert_eq!(
        encode_device_certificate(&cert).unwrap(),
        hex_at(&vec_json, &["expected", "cert_cbor"])
    );

    let cred = MlsDeviceCredential::from_certificate(&cert).unwrap();
    let cred_cbor = cred.to_cbor().unwrap();
    assert_eq!(
        cred_cbor,
        hex_at(&vec_json, &["expected", "credential_cbor"])
    );

    // Zero identifying registration: decoded CBOR map has ONLY the 4 cryptographic keys.
    let cbor_val: ciborium::Value = ciborium::from_reader(cred_cbor.as_slice()).unwrap();
    let map = cbor_val.as_map().expect("CBOR map");
    let keys: Vec<&str> = map.iter().map(|(k, _)| k.as_text().unwrap()).collect();
    assert_eq!(keys, vec!["v", "cert", "peer_id", "device_id"]);

    // Binding check succeeds for matching DK and fails for wrong signing key (MUST-006).
    let id = cred.verify_binding(&dk.public_key_bytes()).unwrap();
    assert_eq!(id.peer_id, ak.peer_id());
    assert_eq!(id.device_id, dk.device_id());

    let other_dk = DeviceKeyPair::from_secret_bytes(&[0x99; 32]);
    assert!(matches!(
        cred.verify_binding(&other_dk.public_key_bytes()),
        Err(MlsError::SignatureKeyMismatch)
    ));
    assert!(matches!(
        MlsDevice::new(&other_dk, &cert, DeviceTrustStore::new()),
        Err(MlsError::SignatureKeyMismatch)
    ));
}

#[clause("RCP-012-MUST-007")]
#[test]
fn forged_unsigned_or_wrong_peer_device_certificate_is_rejected() {
    let alice = TestAccount::from_seed(0x01);
    let mallory = TestAccount::from_seed(0x09);
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    let valid_cert = DeviceCertificate::sign(&alice.ak, &dk.public_key_bytes(), BASE_TIME);
    let valid_cred = MlsDeviceCredential::from_certificate(&valid_cert).unwrap();

    // 1. Forged signature on DeviceCertificate.
    let mut bad_sig_cert = valid_cert.clone();
    bad_sig_cert.sig[0] ^= 0xFF;
    let bad_cred = MlsDeviceCredential {
        v: 1,
        cert: encode_device_certificate(&bad_sig_cert).unwrap(),
        peer_id: alice.peer_id(),
        device_id: dk.device_id(),
    };
    assert!(matches!(
        bad_cred.verify_binding(&dk.public_key_bytes()),
        Err(MlsError::InvalidDeviceCertificate(_))
    ));

    // 2. Wrong PeerId (claims Alice's PeerId while cert is signed by Mallory's AK).
    let mallory_cert = DeviceCertificate::sign(&mallory.ak, &dk.public_key_bytes(), BASE_TIME);
    let wrong_peer = MlsDeviceCredential {
        v: 1,
        cert: encode_device_certificate(&mallory_cert).unwrap(),
        peer_id: alice.peer_id(),
        device_id: dk.device_id(),
    };
    assert!(matches!(
        wrong_peer.verify_binding(&dk.public_key_bytes()),
        Err(MlsError::InvalidDeviceCertificate(_))
    ));

    // 3. Wrong device_id in credential wrapper.
    let mut wrong_did = valid_cred.clone();
    wrong_did.device_id[0] ^= 1;
    assert!(matches!(
        wrong_did.verify_binding(&dk.public_key_bytes()),
        Err(MlsError::InvalidDeviceCertificate(_))
    ));

    // 4. Unsupported credential version (v = 2).
    let mut bad_ver = valid_cred.clone();
    bad_ver.v = 2;
    let bad_ver_cbor = bad_ver.to_cbor().unwrap();
    assert!(matches!(
        MlsDeviceCredential::from_cbor(&bad_ver_cbor),
        Err(MlsError::InvalidCredential(_))
    ));

    // 5. Unknown cert.alg (0x02) refused per RCP-002-MUST-064.
    let mut bad_alg_cbor = encode_device_certificate(&valid_cert).unwrap();
    // Byte 5 in deterministic WireDeviceCertificate CBOR is the value of "alg" (0x01).
    bad_alg_cbor[5] = 0x02;
    let bad_alg_cred = MlsDeviceCredential {
        v: 1,
        cert: bad_alg_cbor,
        peer_id: alice.peer_id(),
        device_id: dk.device_id(),
    };
    assert!(matches!(
        bad_alg_cred.verify_binding(&dk.public_key_bytes()),
        Err(MlsError::InvalidDeviceCertificate(_))
    ));

    // 6. Unsigned / arbitrary BasicCredential KeyPackage is rejected when adding to group.
    let (_, _, alice_dev) = alice.make_device(0x10, DeviceTrustStore::new());
    let mut group = alice_dev.create_group(BASE_TIME).unwrap();
    let epoch_before = group.epoch();
    // Build a KeyPackage with a raw non-RTCI Chat BasicCredential using mls-rs-style bytes:
    // corrupting the credential inside a valid KeyPackage also fails validation without mutating state.
    let bob = TestAccount::from_seed(0x03);
    let (_, _, bob_dev) = bob.make_device(0x04, DeviceTrustStore::new());
    let mut kp = bob_dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    // Flip a byte inside the embedded DeviceCertificate signature inside the KeyPackage.
    let cert_sig_marker = &encode_device_certificate(&DeviceCertificate::sign(
        &bob.ak,
        &DeviceKeyPair::from_secret_bytes(&[0x04; 32]).public_key_bytes(),
        BASE_TIME,
    ))
    .unwrap()[..16];
    let pos = kp
        .windows(cert_sig_marker.len())
        .position(|w| w == cert_sig_marker)
        .expect("cert inside KP");
    kp[pos + 50] ^= 0x01;
    assert!(group.add_members(&[&kp], BASE_TIME + 1).is_err());
    assert_eq!(group.epoch(), epoch_before);
    assert_eq!(group.members().unwrap().len(), 1);
}

#[clause("RCP-012-MUST-008", "RCP-012-SHOULD-002")]
#[test]
fn trust_store_enforces_contact_device_list_revocation_and_unlinked_removal() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let mallory = TestAccount::from_seed(0x33);

    let alice_trust = DeviceTrustStore::strict();
    let (alice_dk, _, alice_dev) = alice.make_device(0x12, alice_trust.clone());
    let (bob_dk1, _, bob_dev1) = bob.make_device(0x23, DeviceTrustStore::new());
    let (bob_dk2, _, bob_dev2) = bob.make_device(0x24, DeviceTrustStore::new());
    let (_, _, mallory_dev) = mallory.make_device(0x34, DeviceTrustStore::new());

    // Alice trusts her own list and Bob's list containing ONLY [bob_dk1] (not bob_dk2!).
    alice_trust
        .set_device_list(alice.pub_bytes(), alice.make_device_list(&[&alice_dk]))
        .unwrap();
    alice_trust
        .set_device_list(bob.pub_bytes(), bob.make_device_list(&[&bob_dk1]))
        .unwrap();

    let mut group = alice_dev.create_group(BASE_TIME).unwrap();

    // Mallory (unknown account in strict trust store) is rejected.
    let mallory_kp = mallory_dev
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    assert!(matches!(
        group.add_members(&[&mallory_kp], BASE_TIME + 1),
        Err(MlsError::UntrustedAccountKey)
    ));

    // Bob's unlisted device 2 (valid cert signed by Bob's AK, but NOT on Bob's DeviceList!) is rejected.
    let bob2_kp = bob_dev2
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    assert!(matches!(
        group.add_members(&[&bob2_kp], BASE_TIME + 1),
        Err(MlsError::DeviceNotInDeviceList)
    ));

    // Bob's listed device 1 succeeds.
    let bob1_kp = bob_dev1
        .generate_key_package(BASE_TIME, KP_LIFETIME)
        .unwrap();
    let commit = group.add_members(&[&bob1_kp], BASE_TIME + 1).unwrap();
    let mut bob1_group = bob_dev1
        .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Now Bob unlinks bob_dk1 (publishes a new list with only bob_dk2) and Alice revokes bob_dk1.
    alice_trust
        .set_device_list(bob.pub_bytes(), bob.make_device_list(&[&bob_dk2]))
        .unwrap();
    alice_trust.revoke_device(bob_dk1.device_id());

    // A fresh KeyPackage from revoked bob_dk1 is refused with DeviceRevoked.
    let bob1_kp2 = bob_dev1
        .generate_key_package(BASE_TIME + 10, KP_LIFETIME)
        .unwrap();
    assert!(matches!(
        alice_dev.validate_key_package(&bob1_kp2, BASE_TIME + 15),
        Err(MlsError::DeviceRevoked)
    ));

    // Alice promptly removes the unlinked device leaf from the group (SHOULD-002).
    let bob1_leaf = group
        .members()
        .unwrap()
        .into_iter()
        .find(|m| m.device_id == bob_dk1.device_id())
        .unwrap()
        .leaf_index;
    group.remove_members(&[bob1_leaf]).unwrap();
    let msg = group.encrypt_application_message(b"after unlink").unwrap();
    assert!(
        bob1_group
            .decrypt_application_message(&msg, BASE_TIME + 20)
            .is_err()
    );
}

#[clause("RCP-012-MUST-009")]
#[test]
fn leaf_update_continuity_requires_same_peer_and_device_id() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let dk1 = DeviceKeyPair::from_secret_bytes(&[0x12; 32]);
    let dk2 = DeviceKeyPair::from_secret_bytes(&[0x13; 32]);
    let bob_dk = DeviceKeyPair::from_secret_bytes(&[0x23; 32]);

    let mk = |ak: &IdentityKeyPair, dk: &DeviceKeyPair, ts: u64| {
        let cert = DeviceCertificate::sign(ak, &dk.public_key_bytes(), ts);
        let cred = MlsDeviceCredential::from_certificate(&cert).unwrap();
        (cred, dk.public_key_bytes())
    };

    let provider = RtciChatIdentityProvider::new(DeviceTrustStore::new());
    let (a_d1_old, a_d1_pk) = mk(&alice.ak, &dk1, BASE_TIME);
    let (a_d1_new, _) = mk(&alice.ak, &dk1, BASE_TIME + 100);
    let (a_d2, a_d2_pk) = mk(&alice.ak, &dk2, BASE_TIME);
    let (b_d1, b_d1_pk) = mk(&bob.ak, &bob_dk, BASE_TIME);

    // Same (PeerId, DeviceId) is a valid successor.
    assert!(
        provider
            .is_valid_successor(&a_d1_old, &a_d1_pk, &a_d1_new, &a_d1_pk)
            .unwrap()
    );
    // Changing DeviceId on the same account is rejected.
    assert!(
        !provider
            .is_valid_successor(&a_d1_old, &a_d1_pk, &a_d2, &a_d2_pk)
            .unwrap()
    );
    // Changing PeerId is rejected.
    assert!(
        !provider
            .is_valid_successor(&a_d1_old, &a_d1_pk, &b_d1, &b_d1_pk)
            .unwrap()
    );
}

// ── §5 Group ID, KeyPackages, Multi-Device & Resource Bounds ─────────────────

#[clause("RCP-012-MUST-010")]
#[test]
fn group_id_derivation_matches_vector_and_rejects_wrong_length() {
    let vec_json: serde_json::Value = vectors::load("RCP-012", "group_id_derivation.json");
    let e1: [u8; 32] = hex_at(&vec_json, &["input", "entropy_1"])
        .try_into()
        .unwrap();
    let e2: [u8; 32] = hex_at(&vec_json, &["input", "entropy_2"])
        .try_into()
        .unwrap();

    assert_eq!(
        derive_group_id(&e1).as_slice(),
        hex_at(&vec_json, &["expected", "group_id_1"])
    );
    assert_eq!(
        derive_group_id(&e2).as_slice(),
        hex_at(&vec_json, &["expected", "group_id_2"])
    );

    // Wrong group_id length (16 bytes) rejected in wire decoding.
    #[derive(serde::Serialize)]
    struct BadGid {
        v: u8,
        mls: serde_bytes::ByteBuf,
        epoch: u64,
        group_id: serde_bytes::ByteBuf,
    }
    let mut buf = Vec::new();
    ciborium::into_writer(
        &BadGid {
            v: 1,
            mls: serde_bytes::ByteBuf::from(vec![1, 2, 3]),
            epoch: 0,
            group_id: serde_bytes::ByteBuf::from(vec![0u8; 16]),
        },
        &mut buf,
    )
    .unwrap();
    assert!(matches!(
        MlsGroupMessageBody::from_cbor(&buf),
        Err(MlsError::InvalidGroupIdLength(16))
    ));
}

#[clause("RCP-012-MUST-011", "RCP-012-SHOULD-001")]
#[test]
fn key_package_single_use_lifetime_bounds_and_pool_rotation() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, alice_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, bob_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    // Zero lifetime and > 30 days lifetime are rejected at generation.
    assert!(matches!(
        bob_dev.generate_key_package(BASE_TIME, 0),
        Err(MlsError::InvalidKeyPackageLifetime { .. })
    ));
    assert!(matches!(
        bob_dev.generate_key_package(BASE_TIME, MAX_KEY_PACKAGE_LIFETIME_SECS + 1),
        Err(MlsError::InvalidKeyPackageLifetime { .. })
    ));

    // Pool generation & rotation (SHOULD-001).
    let pool = bob_dev
        .generate_key_package_pool(DEFAULT_KEY_PACKAGE_POOL_SIZE, BASE_TIME, KP_LIFETIME)
        .unwrap();
    assert_eq!(pool.len(), DEFAULT_KEY_PACKAGE_POOL_SIZE);
    assert_eq!(
        bob_dev.active_key_package_count(),
        DEFAULT_KEY_PACKAGE_POOL_SIZE
    );

    let rotated = bob_dev
        .rotate_key_packages(4, BASE_TIME + 100, 3600)
        .unwrap();
    assert_eq!(rotated.len(), 4);
    assert_eq!(bob_dev.active_key_package_count(), 4);

    let kp = &rotated[0];
    // Before not_before -> rejected.
    assert!(matches!(
        alice_dev.validate_key_package(kp, BASE_TIME + 50),
        Err(MlsError::InvalidKeyPackageLifetime { .. })
    ));
    // Within window -> accepted.
    alice_dev.validate_key_package(kp, BASE_TIME + 150).unwrap();
    // After not_after -> rejected.
    assert!(matches!(
        alice_dev.validate_key_package(kp, BASE_TIME + 100 + 3601),
        Err(MlsError::InvalidKeyPackageLifetime { .. })
    ));

    // Single-use: joining from Welcome consumes and deletes the KeyPackage.
    let mut alice_group = alice_dev.create_group(BASE_TIME + 100).unwrap();
    let commit = alice_group
        .add_members(&[kp.as_slice()], BASE_TIME + 150)
        .unwrap();
    let welcome = commit.welcome_bytes.as_ref().unwrap();
    let _bob_group = bob_dev.join_from_welcome(welcome, BASE_TIME + 151).unwrap();
    assert_eq!(bob_dev.active_key_package_count(), 3);

    // Reusing the same Welcome fails because the KeyPackage private key was deleted.
    assert!(bob_dev.join_from_welcome(welcome, BASE_TIME + 152).is_err());
}

#[clause("RCP-012-MUST-012")]
#[test]
fn three_party_and_multi_device_add_message_and_remove() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let carol = TestAccount::from_seed(0x33);

    let (a_dk1, _, a_dev1) = alice.make_device(0x12, DeviceTrustStore::new());
    let (a_dk2, _, a_dev2) = alice.make_device(0x13, DeviceTrustStore::new());
    let (b_dk1, _, b_dev1) = bob.make_device(0x23, DeviceTrustStore::new());
    let (b_dk2, _, b_dev2) = bob.make_device(0x24, DeviceTrustStore::new());
    let (c_dk1, _, c_dev1) = carol.make_device(0x34, DeviceTrustStore::new());

    let bob_list = bob.make_device_list(&[&b_dk1, &b_dk2]);

    // Alice device 1 creates group and adds Alice device 2.
    let mut a1_group = a_dev1.create_group(BASE_TIME).unwrap();
    let a2_kp = a_dev2.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c1 = a1_group.add_members(&[&a2_kp], BASE_TIME + 1).unwrap();
    let mut a2_group = a_dev2
        .join_from_welcome(c1.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Alice adds ALL of Bob's RCP-014 devices atomically via add_contact_devices.
    let b1_kp = b_dev1.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let b2_kp = b_dev2.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c2 = a1_group
        .add_contact_devices(bob.pub_bytes(), bob_list, &[&b1_kp, &b2_kp], BASE_TIME + 3)
        .unwrap();
    a2_group
        .process_commit(&c2.commit_bytes, BASE_TIME + 4)
        .unwrap();
    let mut b1_group = b_dev1
        .join_from_welcome(c2.welcome_bytes.as_ref().unwrap(), BASE_TIME + 4)
        .unwrap();
    let mut b2_group = b_dev2
        .join_from_welcome(c2.welcome_bytes.as_ref().unwrap(), BASE_TIME + 4)
        .unwrap();

    // Alice adds Carol.
    let c1_kp = c_dev1.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c3 = a1_group.add_members(&[&c1_kp], BASE_TIME + 5).unwrap();
    for g in [&mut a2_group, &mut b1_group, &mut b2_group] {
        g.process_commit(&c3.commit_bytes, BASE_TIME + 6).unwrap();
    }
    let mut c1_group = c_dev1
        .join_from_welcome(c3.welcome_bytes.as_ref().unwrap(), BASE_TIME + 6)
        .unwrap();

    // All 5 device leaves are present and match across all views.
    assert_eq!(a1_group.members().unwrap().len(), 5);
    assert_eq!(
        a1_group.members_for_peer(&alice.peer_id()).unwrap().len(),
        2
    );
    assert_eq!(a1_group.members_for_peer(&bob.peer_id()).unwrap().len(), 2);
    assert_eq!(
        a1_group.members_for_peer(&carol.peer_id()).unwrap().len(),
        1
    );
    assert_eq!(a1_group.members().unwrap(), c1_group.members().unwrap());

    // Bob's tablet (b_dev2) sends a message; Alice (both devices), Bob desktop, and Carol decrypt.
    let ct = b2_group
        .encrypt_application_message(b"hello from bob tablet")
        .unwrap();
    for g in [&mut a1_group, &mut a2_group, &mut b1_group, &mut c1_group] {
        let dec = g.decrypt_application_message(&ct, BASE_TIME + 7).unwrap();
        assert_eq!(&*dec.plaintext, b"hello from bob tablet");
        assert_eq!(dec.sender.peer_id, bob.peer_id());
        assert_eq!(dec.sender.device_id, b_dk2.device_id());
    }

    // Removing Bob's account removes BOTH of Bob's leaves atomically.
    let c4 = a1_group.remove_peer(&bob.peer_id()).unwrap();
    a2_group
        .process_commit(&c4.commit_bytes, BASE_TIME + 8)
        .unwrap();
    c1_group
        .process_commit(&c4.commit_bytes, BASE_TIME + 8)
        .unwrap();

    assert_eq!(a1_group.members().unwrap().len(), 3);
    assert!(
        a1_group
            .members_for_peer(&bob.peer_id())
            .unwrap()
            .is_empty()
    );

    // Post-removal message readable by Alice (both devices) and Carol, NOT by either Bob device.
    let post_ct = c1_group
        .encrypt_application_message(b"bob is gone")
        .unwrap();
    let d_a1 = a1_group
        .decrypt_application_message(&post_ct, BASE_TIME + 9)
        .unwrap();
    let d_a2 = a2_group
        .decrypt_application_message(&post_ct, BASE_TIME + 9)
        .unwrap();
    assert_eq!(&*d_a1.plaintext, b"bob is gone");
    assert_eq!(&*d_a2.plaintext, b"bob is gone");
    assert_eq!(d_a1.sender.device_id, c_dk1.device_id());
    assert_ne!(a_dk1.device_id(), a_dk2.device_id());
    assert!(
        b1_group
            .decrypt_application_message(&post_ct, BASE_TIME + 9)
            .is_err()
    );
    assert!(
        b2_group
            .decrypt_application_message(&post_ct, BASE_TIME + 9)
            .is_err()
    );
}

#[clause("RCP-012-MUST-013")]
#[test]
fn resource_bounds_are_enforced() {
    let alice = TestAccount::from_seed(0x11);
    let (_, _, alice_dev) = alice.make_device(0x12, DeviceTrustStore::new());

    // 1. MAX_KEY_PACKAGES_PER_DEVICE = 64.
    let kps = alice_dev
        .generate_key_package_pool(MAX_KEY_PACKAGES_PER_DEVICE, BASE_TIME, KP_LIFETIME)
        .unwrap();
    assert_eq!(kps.len(), MAX_KEY_PACKAGES_PER_DEVICE);
    assert!(matches!(
        alice_dev.generate_key_package(BASE_TIME, KP_LIFETIME),
        Err(MlsError::ResourceLimitExceeded {
            what: "key_packages_per_device",
            max: MAX_KEY_PACKAGES_PER_DEVICE,
            ..
        })
    ));

    // 2. MAX_MLS_MESSAGE_BYTES = 65_536.
    let oversized = vec![0u8; MAX_MLS_MESSAGE_BYTES + 1];
    assert!(matches!(
        MlsGroupMessageBody::new([0u8; 32], 0, oversized.clone()),
        Err(MlsError::ResourceLimitExceeded {
            what: "mls_message_bytes",
            ..
        })
    ));
    assert!(matches!(
        MlsKeyPackageBody::new(oversized.clone()),
        Err(MlsError::ResourceLimitExceeded {
            what: "key_package_bytes",
            ..
        })
    ));
    assert!(matches!(
        alice_dev.validate_key_package(&oversized, BASE_TIME),
        Err(MlsError::ResourceLimitExceeded { .. })
    ));
    assert!(matches!(
        alice_dev.join_from_welcome(&oversized, BASE_TIME),
        Err(MlsError::ResourceLimitExceeded { .. })
    ));

    // 3. MAX_PENDING_PROPOSALS = 64.
    let mut group = alice_dev.create_group(BASE_TIME).unwrap();
    for _ in 0..MAX_PENDING_PROPOSALS {
        group.propose_update().unwrap();
    }
    assert!(matches!(
        group.propose_update(),
        Err(MlsError::ResourceLimitExceeded {
            what: "pending_proposals",
            max: MAX_PENDING_PROPOSALS,
            ..
        })
    ));

    // 4. MAX_RETAINED_EPOCH_HASHES = 64.
    let mut hist_group = alice_dev.create_group(BASE_TIME).unwrap();
    for _ in 0..(MAX_RETAINED_EPOCH_HASHES + 5) {
        hist_group.self_update().unwrap();
    }
    assert_eq!(
        hist_group.accepted_commit_history().len(),
        MAX_RETAINED_EPOCH_HASHES
    );
}

// ── §6 Monotonic Epochs, Fork Refusal & DS Sequencer ─────────────────────────

#[clause("RCP-012-MUST-014", "RCP-012-MUST-015")]
#[test]
fn monotonic_epoch_enforced_and_conflicting_commit_fork_refused() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let carol = TestAccount::from_seed(0x33);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());
    let (_, _, c_dev) = carol.make_device(0x34, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c_kp = c_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let add = a_group.add_members(&[&b_kp, &c_kp], BASE_TIME + 1).unwrap();
    let welcome = add.welcome_bytes.as_ref().unwrap();
    let mut b_group = b_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    let mut c_group = c_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    assert_eq!(a_group.epoch(), 1);
    assert_eq!(b_group.epoch(), 1);
    assert_eq!(c_group.epoch(), 1);

    // Alice and Carol both build competing Commits for epoch 1 -> 2 (a fork!).
    let commit_a = a_group.self_update().unwrap(); // Alice advances 1 -> 2.
    let commit_c = c_group.self_update().unwrap(); // Carol advances 1 -> 2 with a DIFFERENT commit.
    assert_ne!(commit_a.commit_digest, commit_c.commit_digest);

    // Also advance Alice to epoch 2 -> 3 to get a future commit for epoch 2.
    let commit_future = a_group.self_update().unwrap();
    assert_eq!(commit_future.epoch_before, 2);

    // Bob is at epoch 1: future commit (epoch 2) MUST be rejected without mutating state (MUST-014).
    assert!(matches!(
        b_group.process_commit(&commit_future.commit_bytes, BASE_TIME + 3),
        Err(MlsError::EpochMismatch {
            expected: 1,
            actual: 2
        })
    ));
    assert_eq!(b_group.epoch(), 1);

    // Bob accepts Alice's canonical commit for epoch 1 -> 2.
    assert_eq!(
        b_group
            .process_commit(&commit_a.commit_bytes, BASE_TIME + 4)
            .unwrap(),
        2
    );

    // Replaying Alice's exact same commit_a fails with EpochMismatch (MUST-014).
    assert!(matches!(
        b_group.process_commit(&commit_a.commit_bytes, BASE_TIME + 5),
        Err(MlsError::EpochMismatch {
            expected: 2,
            actual: 1
        })
    ));

    // Delivering Carol's conflicting commit_c for epoch 1 triggers ForkDetected (MUST-015)!
    assert!(matches!(
        b_group.process_commit(&commit_c.commit_bytes, BASE_TIME + 6),
        Err(MlsError::ForkDetected { epoch: 1 })
    ));
    assert_eq!(b_group.epoch(), 2);

    // Bob's state was unharmed: Bob still processes Alice's epoch 2 -> 3 commit cleanly.
    assert_eq!(
        b_group
            .process_commit(&commit_future.commit_bytes, BASE_TIME + 7)
            .unwrap(),
        3
    );
}

#[clause("RCP-012-MUST-016", "RCP-012-SHOULD-003")]
#[test]
fn delivery_service_sequencer_atomic_cas_and_failover() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let gid = a_group.group_id();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();

    let mut primary_ds = DeliveryServiceSequencer::new();

    // Two-phase DS commit for epoch 0 -> 1.
    let staged_add = a_group.stage_add_members(&[&b_kp], BASE_TIME + 1).unwrap();
    let seq1 = primary_ds
        .submit_commit(
            gid,
            staged_add.epoch_before,
            staged_add.commit_bytes.clone(),
        )
        .unwrap();
    assert_eq!(seq1.epoch_after, 1);
    a_group.apply_pending_commit().unwrap();
    let mut b_group = b_dev
        .join_from_welcome(staged_add.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Concurrent race at epoch 1: both Alice and Bob stage commits.
    let a_race = a_group.stage_self_update().unwrap();
    let b_race = b_group.stage_self_update().unwrap();

    // First-writer-wins: Alice's commit is accepted; Bob's competing commit is rejected.
    let seq2 = primary_ds
        .submit_commit(gid, a_race.epoch_before, a_race.commit_bytes.clone())
        .unwrap();
    assert_eq!(seq2.epoch_after, 2);
    assert!(matches!(
        primary_ds.submit_commit(gid, b_race.epoch_before, b_race.commit_bytes.clone()),
        Err(MlsError::SequencerConflict {
            epoch: 1,
            current_epoch: 2
        })
    ));

    // Alice applies her winning commit; Bob discards his loser and applies DS's canonical commit.
    a_group.apply_pending_commit().unwrap();
    let canonical = primary_ds.commit_at(&gid, 1).unwrap().to_vec();
    assert_eq!(
        b_group.process_commit(&canonical, BASE_TIME + 3).unwrap(),
        2
    );

    // Failover to a fallback DS at epoch 2 (SHOULD-003).
    let mut fallback_ds = DeliveryServiceSequencer::new();
    fallback_ds.seed_failover(gid, 2).unwrap();
    // Regression attempt on fallback DS is refused.
    assert!(matches!(
        fallback_ds.seed_failover(gid, 1),
        Err(MlsError::EpochMismatch {
            expected: 2,
            actual: 1
        })
    ));

    let next_commit = b_group.stage_self_update().unwrap();
    let seq3 = fallback_ds
        .submit_commit(
            gid,
            next_commit.epoch_before,
            next_commit.commit_bytes.clone(),
        )
        .unwrap();
    assert_eq!(seq3.epoch_after, 3);
    b_group.apply_pending_commit().unwrap();
    assert_eq!(
        a_group
            .process_commit(&next_commit.commit_bytes, BASE_TIME + 4)
            .unwrap(),
        3
    );
}

// ── §7 Wire Message Types, Framing & Ratchet Tree ────────────────────────────

#[clause("RCP-012-MUST-017", "RCP-012-MUST-018")]
#[test]
fn wire_message_types_and_cbor_bodies_match_spec_vectors() {
    let vec_json: serde_json::Value = vectors::load("RCP-012", "wire_messages.json");
    assert_eq!(MessageType::from_u8(0x19), Some(MessageType::MlsWelcome));
    assert_eq!(MessageType::from_u8(0x1A), Some(MessageType::MlsCommit));
    assert_eq!(MessageType::from_u8(0x1B), Some(MessageType::MlsApp));
    assert_eq!(MessageType::from_u8(0x1C), Some(MessageType::MlsProposal));
    assert_eq!(MessageType::from_u8(0x1D), Some(MessageType::MlsKeyPackage));
    assert_eq!(MessageType::from_u8(0x1E), None);

    let gid: [u8; 32] = hex_at(&vec_json, &["input", "group_id"])
        .try_into()
        .unwrap();
    let epoch = vec_json["input"]["epoch"].as_u64().unwrap();
    let sample_mls = hex_at(&vec_json, &["input", "sample_mls_bytes"]);

    let body = MlsGroupMessageBody::new(gid, epoch, sample_mls.clone()).unwrap();
    let cbor = body.to_cbor().unwrap();
    assert_eq!(
        cbor,
        hex_at(&vec_json, &["expected", "group_message_body_cbor"])
    );
    assert_eq!(MlsGroupMessageBody::from_cbor(&cbor).unwrap(), body);

    let kp_body = MlsKeyPackageBody::new(sample_mls).unwrap();
    let kp_cbor = kp_body.to_cbor().unwrap();
    assert_eq!(
        kp_cbor,
        hex_at(&vec_json, &["expected", "key_package_body_cbor"])
    );
    assert_eq!(MlsKeyPackageBody::from_cbor(&kp_cbor).unwrap(), kp_body);

    // Version != 1 rejected.
    let mut bad_v = cbor.clone();
    bad_v[3] = 0x02; // value of "v"
    assert!(matches!(
        MlsGroupMessageBody::from_cbor(&bad_v),
        Err(MlsError::InvalidWireBody(_))
    ));
}

#[clause("RCP-012-MUST-019", "RCP-012-MAY-002")]
#[test]
fn welcome_embeds_ratchet_tree_and_export_tree_works() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let commit = a_group.add_members(&[&b_kp], BASE_TIME + 1).unwrap();

    // Welcome succeeds without any out-of-band ratchet tree (ratchet_tree_extension = true).
    let b_group = b_dev
        .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();
    assert_eq!(a_group.members().unwrap(), b_group.members().unwrap());

    // Optional out-of-band export_tree produces identical non-empty tree bytes on both members.
    let t_a = a_group.export_tree().unwrap();
    let t_b = b_group.export_tree().unwrap();
    assert!(!t_a.is_empty());
    assert_eq!(t_a, t_b);
}

// ── §8 Mandatory Application Payload Padding ─────────────────────────────────

#[clause("RCP-012-MUST-020", "RCP-012-MUST-021")]
#[test]
fn application_messages_enforce_rcp001_bucket_padding_inside_mls() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let commit = a_group.add_members(&[&b_kp], BASE_TIME + 1).unwrap();
    let mut b_group = b_dev
        .join_from_welcome(commit.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Two distinct plaintext sizes in the 256-byte bucket produce IDENTICAL ciphertext sizes!
    let ct_1b = a_group.encrypt_application_message(b"x").unwrap();
    let ct_200b = a_group.encrypt_application_message(&[0x42u8; 200]).unwrap();
    assert_eq!(
        ct_1b.len(),
        ct_200b.len(),
        "1-byte and 200-byte plaintexts must land in the same 256-byte bucket"
    );

    // Round-trip across all 4 bucket tiers (256, 1024, 4096, 16384).
    for (ct, expected) in [
        (ct_1b, b"x".to_vec()),
        (ct_200b, vec![0x42u8; 200]),
        (
            a_group.encrypt_application_message(&[0x11; 300]).unwrap(),
            vec![0x11; 300],
        ),
        (
            a_group.encrypt_application_message(&[0x22; 5000]).unwrap(),
            vec![0x22; 5000],
        ),
        (
            a_group
                .encrypt_application_message(&[0x33; 16_380])
                .unwrap(),
            vec![0x33; 16_380],
        ),
    ] {
        let dec = b_group
            .decrypt_application_message(&ct, BASE_TIME + 3)
            .unwrap();
        assert_eq!(&*dec.plaintext, expected.as_slice());
    }

    // Plaintext > 16380 bytes MUST be rejected (MUST-020).
    assert!(matches!(
        a_group.encrypt_application_message(&[0u8; 16_381]),
        Err(MlsError::PaddingError(_))
    ));

    // Unpadded MLS application payload MUST be rejected on decryption (MUST-021).
    let unpadded_ct = a_group
        .encrypt_unpadded_for_testing(b"unpadded plaintext")
        .unwrap();
    assert!(matches!(
        b_group.decrypt_application_message(&unpadded_ct, BASE_TIME + 4),
        Err(MlsError::PaddingError(_))
    ));

    // Bucket-sized (256B) payload with out-of-bounds length prefix MUST be rejected (MUST-021).
    let mut bad_prefix = vec![0u8; 256];
    bad_prefix[0..4].copy_from_slice(&500u32.to_be_bytes());
    let bad_prefix_ct = a_group.encrypt_unpadded_for_testing(&bad_prefix).unwrap();
    assert!(matches!(
        b_group.decrypt_application_message(&bad_prefix_ct, BASE_TIME + 5),
        Err(MlsError::PaddingError(_))
    ));
}

// ── §9 SFrame Media Key Export ───────────────────────────────────────────────

#[clause("RCP-012-MUST-022", "RCP-012-MUST-023")]
#[test]
fn sframe_exporter_matches_rfc9605_kat_and_synchronizes_across_members() {
    // 1. Verify RFC 9420 §8.5 + RFC 9605 §5.2 KAT vector.
    let vec_json: serde_json::Value = vectors::load("RCP-012", "sframe_exporter_params.json");
    assert_eq!(
        vec_json["input"]["label_ascii"].as_str().unwrap(),
        SFRAME_EXPORTER_LABEL
    );
    let exp_secret = hex_at(&vec_json, &["input", "exporter_secret"]);
    let expand_with_label = |secret: &[u8], label: &[u8], ctx: &[u8], len: usize| -> Vec<u8> {
        let full_label = [b"MLS 1.0 ".as_slice(), label].concat();
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label.len() as u8);
        info.extend_from_slice(&full_label);
        info.push(ctx.len() as u8);
        info.extend_from_slice(ctx);
        let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid PRK");
        let mut out = vec![0u8; len];
        hk.expand(&info, &mut out).expect("expand");
        out
    };
    let derived = expand_with_label(&exp_secret, SFRAME_EXPORTER_LABEL.as_bytes(), b"", 32);
    assert_eq!(derived, hex_at(&vec_json, &["expected", "derived_secret"]));
    let ctx_hash: [u8; 32] = Sha256::digest(b"").into();
    assert_eq!(
        ctx_hash.as_slice(),
        hex_at(&vec_json, &["expected", "context_sha256"])
    );
    let key16 = expand_with_label(&derived, b"exported", &ctx_hash, 16);
    let key32 = expand_with_label(&derived, b"exported", &ctx_hash, 32);
    assert_eq!(key16, hex_at(&vec_json, &["expected", "base_key_16"]));
    assert_eq!(key32, hex_at(&vec_json, &["expected", "base_key_32"]));

    // 2. Live 3-member group SFrame export determinism & epoch rotation.
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let carol = TestAccount::from_seed(0x33);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());
    let (_, _, c_dev) = carol.make_device(0x34, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    // Invalid Nk values rejected (MUST-022).
    for bad_len in [0usize, 15, 65] {
        assert!(matches!(
            a_group.export_sframe_base_key(bad_len),
            Err(MlsError::InvalidSFrameKeyLength(n)) if n == bad_len
        ));
    }

    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c_kp = c_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let add = a_group.add_members(&[&b_kp, &c_kp], BASE_TIME + 1).unwrap();
    let welcome = add.welcome_bytes.as_ref().unwrap();
    let mut b_group = b_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    let c_group = c_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();

    // All 3 members export identical 16-byte and 32-byte SFrame base keys at epoch 1.
    let e1_a16 = a_group.export_sframe_base_key(16).unwrap();
    let e1_b16 = b_group.export_sframe_base_key(16).unwrap();
    let e1_c16 = c_group.export_sframe_base_key(16).unwrap();
    assert_eq!(&*e1_a16, &*e1_b16);
    assert_eq!(&*e1_a16, &*e1_c16);

    let e1_a32 = a_group.export_sframe_base_key(32).unwrap();
    let e1_b32 = b_group.export_sframe_base_key(32).unwrap();
    let e1_c32 = c_group.export_sframe_base_key(32).unwrap();
    assert_eq!(&*e1_a32, &*e1_b32);
    assert_eq!(&*e1_a32, &*e1_c32);

    // Advancing epoch (removing Carol) yields a fresh identical key for Alice & Bob that differs from epoch 1.
    let rm = a_group.remove_peer(&carol.peer_id()).unwrap();
    b_group
        .process_commit(&rm.commit_bytes, BASE_TIME + 3)
        .unwrap();
    let e2_a32 = a_group.export_sframe_base_key(32).unwrap();
    let e2_b32 = b_group.export_sframe_base_key(32).unwrap();
    assert_eq!(&*e2_a32, &*e2_b32);
    assert_ne!(&*e1_a32, &*e2_a32);
}

// ── §10 Forward Secrecy, PCS & State Persistence ─────────────────────────────

#[clause("RCP-012-MUST-024")]
#[test]
fn forward_secrecy_rejects_old_epoch_replay_and_cannot_decrypt_new_epoch() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let add = a_group.add_members(&[&b_kp], BASE_TIME + 1).unwrap();
    let mut b_group = b_dev
        .join_from_welcome(add.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Freeze a copy of Bob's epoch-1 state before advancing.
    let b_epoch1_blob = b_group.serialize_state().unwrap();

    // Alice encrypts a message in epoch 1 (not delivered to Bob yet).
    let old_epoch_ct = a_group
        .encrypt_application_message(b"old epoch msg")
        .unwrap();

    // Advance both Alice and Bob to epoch 2.
    let upd = a_group.self_update().unwrap();
    b_group
        .process_commit(&upd.commit_bytes, BASE_TIME + 3)
        .unwrap();
    assert_eq!(b_group.epoch(), 2);

    // Replaying epoch-1 ciphertext to Bob at epoch 2 MUST be rejected (strict FS: old epoch secrets erased).
    assert!(matches!(
        b_group.decrypt_application_message(&old_epoch_ct, BASE_TIME + 4),
        Err(MlsError::EpochMismatch {
            expected: 2,
            actual: 1
        })
    ));

    // Frozen epoch-1 state CANNOT decrypt epoch-2 ciphertext.
    let new_epoch_ct = a_group
        .encrypt_application_message(b"new epoch msg")
        .unwrap();
    let mut b_frozen = b_dev.restore_group(&b_epoch1_blob).unwrap();
    assert_eq!(b_frozen.epoch(), 1);
    assert!(matches!(
        b_frozen.decrypt_application_message(&new_epoch_ct, BASE_TIME + 5),
        Err(MlsError::EpochMismatch {
            expected: 1,
            actual: 2
        })
    ));
}

#[clause("RCP-012-MUST-025", "RCP-012-SHOULD-004")]
#[test]
fn post_compromise_security_removal_and_self_update_healing() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let carol = TestAccount::from_seed(0x33);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());
    let (_, _, c_dev) = carol.make_device(0x34, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let c_kp = c_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let add = a_group.add_members(&[&b_kp, &c_kp], BASE_TIME + 1).unwrap();
    let welcome = add.welcome_bytes.as_ref().unwrap();
    let mut b_group = b_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();
    let mut c_group = c_dev.join_from_welcome(welcome, BASE_TIME + 2).unwrap();

    // 1. PCS on removal: Alice removes Carol; Carol cannot decrypt epoch 2 messages.
    let rm = a_group.remove_peer(&carol.peer_id()).unwrap();
    b_group
        .process_commit(&rm.commit_bytes, BASE_TIME + 3)
        .unwrap();
    let post_rm_ct = a_group
        .encrypt_application_message(b"after carol removed")
        .unwrap();
    assert_eq!(
        &*b_group
            .decrypt_application_message(&post_rm_ct, BASE_TIME + 4)
            .unwrap()
            .plaintext,
        b"after carol removed"
    );
    assert!(
        c_group
            .decrypt_application_message(&post_rm_ct, BASE_TIME + 4)
            .is_err()
    );

    // 2. PCS healing via self_update: attacker steals Bob's epoch-2 persisted state.
    let stolen_bob_state = b_group.serialize_state().unwrap();
    let mut attacker_bob = b_dev.restore_group(&stolen_bob_state).unwrap();

    // Bob performs a self_update (epoch 2 -> 3), rotating his leaf HPKE keypair and path secrets.
    let heal_commit = b_group.self_update().unwrap();
    a_group
        .process_commit(&heal_commit.commit_bytes, BASE_TIME + 5)
        .unwrap();

    // Even if the attacker observes heal_commit on the wire (which was encrypted under Bob's new
    // fresh randomness that only the real Bob generated), the attacker's pre-compromise clone
    // CANNOT process Bob's own self-update commit or decrypt Alice's post-heal message!
    assert!(
        attacker_bob
            .process_commit(&heal_commit.commit_bytes, BASE_TIME + 5)
            .is_err()
    );
    let post_heal_ct = a_group
        .encrypt_application_message(b"healed secret")
        .unwrap();
    assert_eq!(
        &*b_group
            .decrypt_application_message(&post_heal_ct, BASE_TIME + 6)
            .unwrap()
            .plaintext,
        b"healed secret"
    );
    assert!(
        attacker_bob
            .decrypt_application_message(&post_heal_ct, BASE_TIME + 6)
            .is_err()
    );
}

#[clause("RCP-012-MUST-026")]
#[test]
fn persisted_state_round_trips_with_fork_history_and_rejects_malformed() {
    let alice = TestAccount::from_seed(0x11);
    let bob = TestAccount::from_seed(0x22);
    let (_, _, a_dev) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev) = bob.make_device(0x23, DeviceTrustStore::new());

    let mut a_group = a_dev.create_group(BASE_TIME).unwrap();
    let b_kp = b_dev.generate_key_package(BASE_TIME, KP_LIFETIME).unwrap();
    let add = a_group.add_members(&[&b_kp], BASE_TIME + 1).unwrap();
    let mut b_group = b_dev
        .join_from_welcome(add.welcome_bytes.as_ref().unwrap(), BASE_TIME + 2)
        .unwrap();

    // Advance epoch 1 -> 2 so Bob records epoch 1 commit digest in history.
    let c2 = a_group.self_update().unwrap();
    b_group
        .process_commit(&c2.commit_bytes, BASE_TIME + 3)
        .unwrap();

    let sframe_before = b_group.export_sframe_base_key(32).unwrap();
    let a_blob = a_group.serialize_state().unwrap();
    let b_blob = b_group.serialize_state().unwrap();

    // Restore into brand-new MlsDevice instances (simulating app restart with rtci-chat-store).
    let (_, _, a_dev_restarted) = alice.make_device(0x12, DeviceTrustStore::new());
    let (_, _, b_dev_restarted) = bob.make_device(0x23, DeviceTrustStore::new());
    let mut a_restored = a_dev_restarted.restore_group(&a_blob).unwrap();
    let mut b_restored = b_dev_restarted.restore_group(&b_blob).unwrap();

    assert_eq!(a_restored.epoch(), 2);
    assert_eq!(b_restored.epoch(), 2);
    assert_eq!(
        &*b_restored.export_sframe_base_key(32).unwrap(),
        &*sframe_before
    );

    // Restored groups continue messaging seamlessly.
    let ct = a_restored
        .encrypt_application_message(b"after restart")
        .unwrap();
    assert_eq!(
        &*b_restored
            .decrypt_application_message(&ct, BASE_TIME + 4)
            .unwrap()
            .plaintext,
        b"after restart"
    );

    // Fork-detection history survived persistence: a mutated commit for epoch 1 triggers ForkDetected!
    let mut forged_c2 = c2.commit_bytes.clone();
    *forged_c2.last_mut().unwrap() ^= 0xFF;
    assert!(matches!(
        b_restored.process_commit(&forged_c2, BASE_TIME + 5),
        Err(MlsError::ForkDetected { epoch: 1 })
    ));

    // Corrupted / unknown-version persisted blobs are rejected cleanly.
    assert!(matches!(
        b_dev_restarted.restore_group(b"not valid cbor"),
        Err(MlsError::InvalidPersistedState(_))
    ));
    let mut wrong_ver = b_blob.to_vec();
    wrong_ver[3] = 0x09; // version byte
    assert!(matches!(
        b_dev_restarted.restore_group(&wrong_ver),
        Err(MlsError::InvalidPersistedState(_))
    ));
}
