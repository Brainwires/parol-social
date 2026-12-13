//! RCP-014 conformance: multi-device accounts, phase 1 (the pure layer).
//!
//! Device keys, ids and certificates (§3.1, §3.2), the device list (§3.3) and its acceptance
//! and fork rules (§5.2, §5.6), the per-device bundle and X3DH (§3.4, §9.2), the link
//! exchange cryptography and the link code (§6), the message bodies and header fields (§4),
//! and the per-device relay registration and revocation inputs (§8), each against the vectors
//! in `specs/vectors/RCP-014/` where one exists. Nothing here opens a session, sends a frame
//! or shows a screen: those rules are later phases'.

use ed25519_dalek::Signer;
use rtci_chat_clause::clause;
use rtci_chat_conformance::vectors;
use rtci_chat_crypto::device::{
    DEVICE_ID_LABEL, DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle,
    device_certificate_input, device_id, provisional_peer_id,
};
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::link::{
    LinkRole, LinkSecret, LinkSeed, derive_link_secret, link_proof, link_proof_input,
    link_sas_confirm_input, link_sas_confirm_mac, link_sas_digits, link_sas_material,
    verify_link_proof, verify_link_sas_confirm_mac,
};
use rtci_chat_crypto::x3dh::{DeviceX3dhKeyAgreement, X3dhKeyAgreement};
use rtci_chat_crypto::{ED25519, IdentityKeyPair, KeyAgreement, OneTimePreKey, PreKeyBundle};
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::codec::{decode_header, encode_header};
use rtci_chat_protocol::device::merge_entries;
use rtci_chat_protocol::device::{
    AccountKeySecret, AccountLists, DeviceEntry, DeviceLinkGrant, DeviceLinkMessage, DeviceList,
    DeviceListError, DeviceListMessage, DeviceSyncSent, GrantError, LinkCodeError, LinkPayload,
    MAX_DEVICES, MAX_LABEL_BYTES, MergeOutcome, Outcome, Refusal, StateKind,
    decode_device_certificate, decode_link_code, device_register_signable, device_revoke_signable,
    encode_device_certificate, encode_link_code, fork_intersection, is_link_code,
    link_code_for_copying, sign_device_register, sign_device_revoke, verify_device_register,
    verify_device_revoke,
};
use rtci_chat_protocol::envelope::{CleartextHeader, PayloadContent};
use rtci_chat_protocol::handshake::HandshakeType;
use rtci_chat_protocol::message::{MessageFlags, MessageType};
use rtci_chat_protocol::relay_auth::RelayName;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::Zeroize;

// ── Vector helpers ─────────────────────────────────────────────────────────────

fn vector(name: &str) -> Value {
    vectors::load("RCP-014", name)
}

fn hex_at(v: &Value, path: &[&str]) -> Vec<u8> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .unwrap_or_else(|| panic!("vector has no {}", path.join(".")));
    }
    hex::decode(cur.as_str().expect("hex string")).expect("valid hex")
}

fn arr<const N: usize>(v: &Value, path: &[&str]) -> [u8; N] {
    hex_at(v, path)
        .try_into()
        .unwrap_or_else(|_| panic!("{} is not {N} bytes", path.join(".")))
}

fn u64_at(v: &Value, path: &[&str]) -> u64 {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p).unwrap();
    }
    cur.as_u64().expect("u64")
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p).unwrap();
    }
    cur.as_str().expect("string")
}

fn ids_at(v: &Value, path: &[&str]) -> BTreeSet<[u8; 32]> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p).unwrap();
    }
    cur.as_array()
        .unwrap()
        .iter()
        .map(|s| {
            hex::decode(s.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect()
}

fn account(v: &Value) -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(&arr::<32>(v, &["input", "ak_secret"]))
}

fn device(v: &Value, key: &str) -> DeviceKeyPair {
    DeviceKeyPair::from_secret_bytes(&arr::<32>(v, &["input", key]))
}

/// The fixed device entries of the vectors: D1 (seed 0x02, "Studio desktop", link-capable,
/// added at `created_1`), D2 (seed 0x03, no label, not link-capable, added at `created_2`)
/// and D3 (seed 0x04, "Laptop", link-capable, added at `created_3`).
fn d1(created_1: u64) -> DeviceEntry {
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    DeviceEntry::new(
        dk.public_key_bytes(),
        Some("Studio desktop".into()),
        created_1,
        true,
    )
}

fn d2(created_2: u64) -> DeviceEntry {
    let dk = DeviceKeyPair::from_secret_bytes(&[0x03; 32]);
    DeviceEntry::new(dk.public_key_bytes(), None, created_2, false)
}

fn d3(added: u64) -> DeviceEntry {
    let dk = DeviceKeyPair::from_secret_bytes(&[0x04; 32]);
    DeviceEntry::new(dk.public_key_bytes(), Some("Laptop".into()), added, true)
}

/// Check a list against a vector object with `input` and, where the vector gives them,
/// `sig`, `cbor`, `hash` and `devices` (`device_list_merge_limit.json`'s `parent` has no
/// `sig`: it is version 2 of `device_list.json`, whose signature that file gives).
fn assert_list_matches(list: &DeviceList, expected: &Value, what: &str) {
    assert_eq!(
        hex::encode(list.signing_input().unwrap()),
        str_at(expected, &["input"]),
        "{what}: signing input"
    );
    if let Some(sig) = expected.get("sig") {
        assert_eq!(
            hex::encode(list.sig),
            sig.as_str().unwrap(),
            "{what}: signature"
        );
    }
    if let Some(cbor) = expected.get("cbor") {
        assert_eq!(
            hex::encode(list.to_cbor().unwrap()),
            cbor.as_str().unwrap(),
            "{what}: CBOR"
        );
        let decoded = DeviceList::from_cbor(&hex::decode(cbor.as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(&decoded, list, "{what}: CBOR decodes to the list");
    }
    if let Some(hash) = expected.get("hash") {
        assert_eq!(
            hex::encode(list.hash().unwrap()),
            hash.as_str().unwrap(),
            "{what}: hash"
        );
    }
    if let Some(devices) = expected.get("devices") {
        let expected_ids: Vec<[u8; 32]> = devices
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                hex::decode(s.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        let got: Vec<[u8; 32]> = list.devices.iter().map(|d| d.id).collect();
        assert_eq!(got, expected_ids, "{what}: devices in ascending order");
    }
}

// ── §3.1 device id (device_id.json) ───────────────────────────────────────────

#[clause("RCP-014-MUST-002")]
#[test]
fn device_ids_are_the_domain_separated_hash_of_the_device_key() {
    let v = vector("device_id.json");
    assert_eq!(
        hex::encode(DEVICE_ID_LABEL),
        str_at(&v, &["expected", "label"])
    );
    for (secret, pk, id) in [
        ("dk1_secret", "dk1_public", "device_id_1"),
        ("dk2_secret", "dk2_public", "device_id_2"),
    ] {
        let dk = device(&v, secret);
        assert_eq!(
            hex::encode(dk.public_key_bytes()),
            str_at(&v, &["expected", pk])
        );
        assert_eq!(hex::encode(dk.device_id()), str_at(&v, &["expected", id]));
        assert_eq!(device_id(&dk.public_key_bytes()), dk.device_id());
    }
    // The plain SHA-256 of the key is a PeerId (the provisional one), never a device id.
    let dk1 = device(&v, "dk1_secret");
    assert_eq!(
        hex::encode(dk1.provisional_peer_id()),
        str_at(&v, &["expected", "plain_sha256_dk1"])
    );
    assert_eq!(
        provisional_peer_id(&dk1.public_key_bytes()),
        PeerId::from_public_key(&dk1.public_key_bytes()).0
    );
    assert_ne!(dk1.device_id(), dk1.provisional_peer_id());
    // A new key each time a device is set up.
    assert_ne!(
        DeviceKeyPair::generate().public_key_bytes(),
        DeviceKeyPair::generate().public_key_bytes()
    );
}

// ── §3.2 device certificate (device_certificate.json) ─────────────────────────

#[clause("RCP-014-MUST-001", "RCP-014-MUST-004")]
#[test]
fn device_certificates_match_the_vector_and_verify_only_for_their_account() {
    let v = vector("device_certificate.json");
    let ak = account(&v);
    assert_eq!(
        hex::encode(ak.public_key_bytes()),
        str_at(&v, &["expected", "ak_public"])
    );
    // MUST-001: PeerId = SHA-256(AK public key), and nothing else identifies the account.
    assert_eq!(
        hex::encode(ak.peer_id()),
        str_at(&v, &["expected", "peer_id"])
    );
    assert_eq!(
        ak.peer_id(),
        <[u8; 32]>::from(Sha256::digest(ak.public_key_bytes()))
    );

    let other = IdentityKeyPair::from_secret_bytes(&[0x42; 32]);
    for (secret, created, dev) in [
        ("dk1_secret", "created_1", "device_1"),
        ("dk2_secret", "created_2", "device_2"),
    ] {
        let dk = device(&v, secret);
        let created = u64_at(&v, &["input", created]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);
        let e = &v["expected"][dev];
        assert_eq!(hex::encode(cert.dk), str_at(e, &["dk"]));
        assert_eq!(hex::encode(cert.device_id()), str_at(e, &["device_id"]));
        assert_eq!(hex::encode(cert.signing_input()), str_at(e, &["input"]));
        assert_eq!(
            hex::encode(device_certificate_input(
                ED25519,
                ED25519,
                &ak.peer_id(),
                &dk.device_id(),
                &dk.public_key_bytes(),
                created
            )),
            str_at(e, &["input"])
        );
        assert_eq!(hex::encode(cert.sig), str_at(e, &["sig"]));
        assert_eq!((cert.alg, cert.dk_alg), (ED25519, ED25519));
        assert_eq!(u64_at(e, &["alg"]), 1);
        assert_eq!(u64_at(e, &["dk_alg"]), 1);

        // A verifier derives peer_id and device_id, rebuilds the input and verifies.
        cert.verify(&ak.peer_id()).unwrap();
        cert.verify_under_account_key(&ak.public_key_bytes())
            .unwrap();
        // ... and rejects a certificate that does not verify or is another account's.
        assert!(cert.verify(&other.peer_id()).is_err());
        let mut bad = cert.clone();
        bad.sig[7] ^= 0x80;
        assert!(bad.verify(&ak.peer_id()).is_err());
        let mut bad = cert.clone();
        bad.created ^= 1;
        assert!(bad.verify(&ak.peer_id()).is_err());
        let forged = DeviceCertificate::sign(&other, &dk.public_key_bytes(), created);
        assert!(forged.verify(&ak.peer_id()).is_err());

        // The wire form carries alg, ak, dk_alg, dk, created, sig and nothing derived.
        let cbor = encode_device_certificate(&cert).unwrap();
        assert_eq!(hex::encode(&cbor), str_at(e, &["cbor"]));
        assert_eq!(decode_device_certificate(&cbor).unwrap(), cert);
    }
}

/// RCP-014-MUST-004 (v0.7), RCP-002-MUST-064: the certificate names the algorithm of each
/// key under the signature; a value this version does not define is refused before anything
/// is computed, and a known value the account did not sign for fails the signature.
#[clause("RCP-014-MUST-004", "RCP-002-MUST-064")]
#[test]
fn a_certificate_names_its_keys_algorithms_under_the_signature() {
    let v = vector("device_certificate.json");
    let ak = account(&v);
    let dk = device(&v, "dk1_secret");
    let created = u64_at(&v, &["input", "created_1"]);
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);
    cert.verify(&ak.peer_id()).unwrap();
    // The two bytes follow the label in the signing input (§3.2).
    let input = cert.signing_input();
    assert_eq!(&input[..22], b"RCP-014-device-cert-v2");
    assert_eq!((input[22], input[23]), (ED25519, ED25519));
    assert_eq!(input.len(), 22 + 1 + 1 + 32 + 32 + 32 + 8);
    type CertFlip = fn(&mut DeviceCertificate);
    let flips: [(&str, CertFlip); 2] = [("alg", |c| c.alg = 0x02), ("dk_alg", |c| c.dk_alg = 0x02)];
    for (what, flip) in flips {
        // Unknown: refused as such, by both verifiers and by the decoder.
        let mut unknown = cert.clone();
        flip(&mut unknown);
        assert!(
            matches!(
                unknown.verify(&ak.peer_id()),
                Err(rtci_chat_crypto::CryptoError::UnknownAlgorithm { .. })
            ),
            "{what}"
        );
        assert!(matches!(
            unknown.verify_under_account_key(&ak.public_key_bytes()),
            Err(rtci_chat_crypto::CryptoError::UnknownAlgorithm { .. })
        ));
        assert!(decode_device_certificate(&encode_device_certificate(&unknown).unwrap()).is_err());
        // And the byte is signed: the input with the other value is not what AK signed.
        assert_ne!(
            unknown.signing_input(),
            input,
            "{what} is in the signing input"
        );
        assert!(
            ak.verifying_key()
                .verify_strict(
                    &unknown.signing_input(),
                    &ed25519_dalek::Signature::from_bytes(&cert.sig)
                )
                .is_err(),
            "{what}: the signature does not cover another algorithm byte"
        );
    }
}

// ── §3.3 device list (device_list.json) ───────────────────────────────────────

#[clause(
    "RCP-014-MUST-005",
    "RCP-014-MUST-006",
    "RCP-014-MUST-007",
    "RCP-014-MUST-016"
)]
#[test]
fn device_lists_match_the_vector_byte_for_byte() {
    let v = vector("device_list.json");
    let ak = account(&v);
    let created_1 = u64_at(&v, &["input", "created_1"]);
    let created_2 = u64_at(&v, &["input", "created_2"]);
    assert_eq!(str_at(&v, &["input", "label_1"]), "Studio desktop");

    // Version 1: the first device alone, link-capable (MUST-016).
    let v1 = DeviceList::first(&ak, created_1, d1(created_1)).unwrap();
    assert_eq!(
        hex::encode(v1.peer_id),
        str_at(&v, &["expected", "peer_id"])
    );
    assert_list_matches(&v1, &v["expected"]["version_1"], "version 1");
    assert_eq!(
        hex::encode(v1.hash().unwrap()),
        str_at(&v, &["expected", "prev_hash_for_version_2"])
    );

    // Version 2 adds the second device; prev_hash chains to version 1 (MUST-006).
    let v2 = v1.adding(&ak, created_2, d2(created_2)).unwrap();
    assert_eq!(v2.version, 2);
    assert_list_matches(&v2, &v["expected"]["version_2"], "version 2");
    let order: Vec<String> = v2.devices.iter().map(|d| hex::encode(d.id)).collect();
    let expected_order: Vec<String> = v["expected"]["version_2"]["entry_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(order, expected_order, "entries ascending by id");

    // Both verify under the account key (MUST-007) ...
    v1.verify(&ak.public_key_bytes()).unwrap();
    v2.verify(&ak.public_key_bytes()).unwrap();
    // ... name their algorithms (v0.7: the list's and each entry's), under the signature ...
    assert_eq!(v2.alg, ED25519);
    assert!(v2.devices.iter().all(|d| d.alg == ED25519));
    let input = v2.signing_input().unwrap();
    assert_eq!(&input[..22], b"RCP-014-device-list-v2");
    assert_eq!(input[22], ED25519, "the list's alg follows the label");
    // entries start after label, alg, peer_id, version, created, prev_hash, count.
    let first_entry = 22 + 1 + 32 + 8 + 8 + 32 + 1;
    assert_eq!(
        input[first_entry + 32],
        ED25519,
        "an entry's alg follows its id"
    );
    type ListFlip = fn(&mut DeviceList);
    let flips: [(&str, ListFlip); 2] = [
        ("list alg", |l| l.alg = 0x02),
        ("entry alg", |l| l.devices[0].alg = 0x02),
    ];
    for (what, flip) in flips {
        let mut other = v2.clone();
        flip(&mut other);
        assert_ne!(other.signing_input().unwrap(), input, "{what}");
        assert_eq!(
            other.verify(&ak.public_key_bytes()),
            Err(DeviceListError::UnknownAlgorithm(0x02)),
            "{what}: refused before the signature is looked at"
        );
        assert!(
            ak.verifying_key()
                .verify_strict(
                    &other.signing_input().unwrap(),
                    &ed25519_dalek::Signature::from_bytes(&v2.sig)
                )
                .is_err(),
            "{what}: not what the account signed"
        );
        // An entry with the value is refused at issue time too (the list's own alg is always
        // the issuer's).
        if what == "entry alg" {
            assert!(matches!(
                DeviceList::issue(
                    &ak,
                    3,
                    created_2,
                    Some(v2.hash().unwrap()),
                    None,
                    other.devices
                ),
                Err(DeviceListError::UnknownAlgorithm(0x02))
            ));
        }
    }
    // `v` is 2; a list of the earlier format is refused at decode time.
    let mut cbor = v2.to_cbor().unwrap();
    assert_eq!(&cbor[..4], b"\xa8\x61v\x02");
    cbor[3] = 0x01;
    assert!(matches!(
        DeviceList::from_cbor(&cbor),
        Err(rtci_chat_protocol::ProtocolError::InvalidVersion {
            expected: 2,
            got: 1
        })
    ));
    // ... and a verifier sorts nothing: the same entries out of order are rejected.
    let mut unsorted = v2.clone();
    unsorted.devices.swap(0, 1);
    assert_eq!(
        unsorted.verify(&ak.public_key_bytes()),
        Err(DeviceListError::EntryOrder)
    );
    // Rule 1: id = hash of dk, distinct ids, at least one link-capable.
    let mut bad = v2.clone();
    bad.devices[1].dk[0] ^= 1;
    assert_eq!(bad.validate(), Err(DeviceListError::DeviceId));
    let mut bad = v2.clone();
    bad.devices[1] = bad.devices[0].clone();
    assert_eq!(bad.validate(), Err(DeviceListError::EntryOrder));
    let mut bad = v2.clone();
    for d in &mut bad.devices {
        d.link = false;
    }
    assert_eq!(bad.validate(), Err(DeviceListError::NoLinkCapable));
    // Rule 2: version bounds and prev_hash presence.
    let mut bad = v1.clone();
    bad.prev_hash = Some([0; 32]);
    assert_eq!(bad.validate(), Err(DeviceListError::PrevHash));
    let mut bad = v2.clone();
    bad.prev_hash = None;
    assert_eq!(bad.validate(), Err(DeviceListError::PrevHash));
    let mut bad = v2.clone();
    bad.version = 0;
    assert_eq!(bad.validate(), Err(DeviceListError::Version(0)));
    assert_eq!(
        rtci_chat_protocol::device::MAX_LIST_VERSION,
        (1u64 << 53) - 1
    );
    // A tampered signature.
    let mut bad = v2.clone();
    bad.sig[0] ^= 1;
    assert_eq!(
        bad.verify(&ak.public_key_bytes()),
        Err(DeviceListError::BadSignature)
    );
}

#[clause(
    "RCP-014-MUST-005",
    "RCP-014-MUST-015",
    "RCP-014-MUST-046",
    "RCP-014-MUST-048"
)]
#[test]
fn issuing_follows_the_newest_list_and_the_limits() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let v1 = DeviceList::first(&ak, 1, d1(1)).unwrap();
    let v2 = v1.adding(&ak, 2, d2(2)).unwrap();
    assert_eq!(v2.version, v1.version + 1);
    assert_eq!(v2.prev_hash, Some(v1.hash().unwrap()));

    // Up to eight devices; the ninth is refused (MUST-005, MUST-046).
    let mut list = v2;
    for seed in 5u8..11 {
        let dk = DeviceKeyPair::from_secret_bytes(&[seed; 32]);
        list = list
            .adding(
                &ak,
                u64::from(seed),
                DeviceEntry::new(dk.public_key_bytes(), None, 1, false),
            )
            .unwrap();
    }
    assert_eq!(list.devices.len(), MAX_DEVICES);
    let dk = DeviceKeyPair::from_secret_bytes(&[0x20; 32]);
    assert_eq!(
        list.adding(
            &ak,
            9,
            DeviceEntry::new(dk.public_key_bytes(), None, 1, false)
        )
        .unwrap_err(),
        DeviceListError::DeviceCount(9)
    );
    // The last link-capable device cannot be removed (MUST-048); any other can.
    let link_id = d1(1).id;
    assert_eq!(
        list.removing(&ak, 10, &link_id).unwrap_err(),
        DeviceListError::NoLinkCapable
    );
    let smaller = list.removing(&ak, 10, &d2(2).id).unwrap();
    assert_eq!(smaller.devices.len(), MAX_DEVICES - 1);
    assert!(!smaller.names(&d2(2).id));
    assert_eq!(smaller.prev_hash, Some(list.hash().unwrap()));
}

#[clause("RCP-014-MUST-008")]
#[test]
fn labels_are_one_to_sixty_four_bytes() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    let with = |label: String| {
        DeviceList::first(
            &ak,
            1,
            DeviceEntry::new(dk.public_key_bytes(), Some(label), 1, true),
        )
    };
    assert!(with("x".repeat(MAX_LABEL_BYTES)).is_ok());
    assert_eq!(with("x".repeat(65)).unwrap_err(), DeviceListError::Label);
    assert_eq!(with(String::new()).unwrap_err(), DeviceListError::Label);
    // Bytes, not characters: 22 three-byte characters are 66 bytes.
    assert_eq!(with("€".repeat(22)).unwrap_err(), DeviceListError::Label);
    // A received list with a long label is rejected by the verifier too.
    let mut list = with("ok".into()).unwrap();
    list.devices[0].label = Some("y".repeat(65));
    assert_eq!(
        list.verify(&ak.public_key_bytes()),
        Err(DeviceListError::Label)
    );
    assert_eq!(d2(1).display_label(), "unnamed device");
}

#[clause("RCP-014-MUST-091")]
#[test]
fn supersedes_is_two_to_eight_distinct_ascending_hashes_in_the_trailer() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let v1 = DeviceList::first(&ak, 1, d1(1)).unwrap();
    let issue = |sup: Vec<[u8; 32]>| {
        DeviceList::issue(
            &ak,
            2,
            2,
            Some(v1.hash().unwrap()),
            Some(sup),
            v1.devices.clone(),
        )
    };
    assert_eq!(issue(vec![]).unwrap_err(), DeviceListError::Supersedes);
    assert_eq!(
        issue(vec![[1; 32]]).unwrap_err(),
        DeviceListError::Supersedes
    );
    assert_eq!(
        issue(vec![[1; 32], [1; 32]]).unwrap_err(),
        DeviceListError::Supersedes
    );
    assert_eq!(
        issue((0..9u8).map(|i| [i; 32]).collect()).unwrap_err(),
        DeviceListError::Supersedes
    );
    let merge = issue(vec![[2; 32], [1; 32]]).unwrap();
    let input = merge.signing_input().unwrap();
    // The trailer: count 2, then the hashes ascending.
    let trailer = &input[input.len() - 65..];
    assert_eq!(trailer[0], 2);
    assert_eq!(&trailer[1..33], &[1; 32]);
    assert_eq!(&trailer[33..], &[2; 32]);
    // A list without the field ends with a count of 0 and nothing after it.
    let plain = v1.signing_input().unwrap();
    assert_eq!(plain[plain.len() - 1], 0);
    // A verifier rebuilds the trailer as received: unsorted, repeated and empty are refused,
    // and dropping the field changes the input so the signature fails.
    let mut bad = merge.clone();
    bad.supersedes = Some(vec![[2; 32], [1; 32]]);
    assert_eq!(
        bad.verify(&ak.public_key_bytes()),
        Err(DeviceListError::Supersedes)
    );
    let mut bad = merge.clone();
    bad.supersedes = Some(vec![]);
    assert_eq!(
        bad.verify(&ak.public_key_bytes()),
        Err(DeviceListError::Supersedes)
    );
    let mut bad = merge.clone();
    bad.supersedes = None;
    assert_eq!(
        bad.verify(&ak.public_key_bytes()),
        Err(DeviceListError::BadSignature)
    );
    // The CBOR has the key only on a merge, between prev_hash and devices (nine keys with it
    // under v0.7, eight without: v, alg, peer_id, version, created, prev_hash, devices, sig).
    let cbor = merge.to_cbor().unwrap();
    assert_eq!(cbor[0], 0xa9);
    assert!(cbor.windows(11).any(|w| w == b"\x6asupersedes"));
    assert_eq!(v1.to_cbor().unwrap()[0], 0xa8);
}

// ── §5.2 accepting ────────────────────────────────────────────────────────────

#[clause("RCP-014-MUST-017")]
#[test]
fn a_list_is_accepted_only_under_the_account_key_already_held() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let impostor = IdentityKeyPair::from_secret_bytes(&[0x33; 32]);
    let mut held = AccountLists::new(ak.public_key_bytes());
    // Signed by another key: the list's peer_id is not this account's.
    let theirs = DeviceList::first(&impostor, 1, d1(1)).unwrap();
    assert_eq!(
        held.receive(theirs),
        Outcome::Refused(Refusal::WrongAccount)
    );
    // Claims this account's peer_id, signed by another key.
    let mut forged = DeviceList::first(&impostor, 1, d1(1)).unwrap();
    forged.peer_id = ak.peer_id();
    assert_eq!(
        held.receive(forged),
        Outcome::Refused(Refusal::BadSignature)
    );
    assert_eq!(held.version(), None, "nothing was accepted");
    // The account's own list is.
    let ours = DeviceList::first(&ak, 1, d1(1)).unwrap();
    assert!(matches!(held.receive(ours), Outcome::Accepted(_)));
    assert_eq!(
        held.account_key(),
        &ak.public_key_bytes(),
        "the key never comes from a list"
    );
}

#[clause("RCP-014-MUST-018")]
#[test]
fn a_rolled_back_list_is_refused_however_validly_signed() {
    let v = vector("device_list.json");
    let ak = account(&v);
    let created_1 = u64_at(&v, &["input", "created_1"]);
    let created_2 = u64_at(&v, &["input", "created_2"]);
    let v1 = DeviceList::first(&ak, created_1, d1(created_1)).unwrap();
    let v2 = v1.adding(&ak, created_2, d2(created_2)).unwrap();
    let mut held = AccountLists::new(ak.public_key_bytes());
    assert!(matches!(held.receive(v2.clone()), Outcome::Accepted(_)));
    v1.verify(&ak.public_key_bytes()).unwrap();
    assert_eq!(
        held.receive(v1.clone()),
        Outcome::Refused(Refusal::Rollback {
            held: 2,
            offered: 1
        })
    );
    // The same version and the same signing input is nothing new.
    assert_eq!(
        held.receive(v2.clone()),
        Outcome::Refused(Refusal::AlreadyHeld)
    );
    assert_eq!(held.version(), Some(2));
    assert_eq!(held.branches(), &[v2]);
}

#[clause("RCP-014-MUST-019", "RCP-014-MUST-020", "RCP-014-MAY-001")]
#[test]
fn accepting_replaces_the_held_list_and_names_what_joined_and_left() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let v1 = DeviceList::first(&ak, 1, d1(1)).unwrap();
    let v2 = v1.adding(&ak, 2, d2(2)).unwrap();
    let v3 = v2.removing(&ak, 3, &d1(1).id).map(|_| ()).err();
    assert_eq!(v3, Some(DeviceListError::NoLinkCapable));
    let v3 = v2.adding(&ak, 3, d3(3)).unwrap();
    let v4 = v3.removing(&ak, 4, &d2(2).id).unwrap();

    let mut held = AccountLists::new(ak.public_key_bytes());
    let Outcome::Accepted(a) = held.receive(v2.clone()) else {
        panic!()
    };
    assert_eq!(
        a.added.len(),
        2,
        "every device is new to a holder of nothing"
    );
    assert!(a.removed.is_empty());
    assert!(!a.gap);

    // v4 arrives without v3: accepted all the same, the gap noted (MAY-001); D3 joined with
    // its label and time for the user (MUST-020), D2 left.
    let Outcome::Accepted(a) = held.receive(v4.clone()) else {
        panic!()
    };
    assert!(a.gap);
    assert_eq!(a.added.len(), 1);
    assert_eq!(a.added[0].display_label(), "Laptop");
    assert_eq!(a.added[0].added, 3);
    assert_eq!(
        a.removed.iter().map(|d| d.id).collect::<Vec<_>>(),
        [d2(2).id]
    );
    assert_eq!(held.branches(), std::slice::from_ref(&v4));
    assert_eq!(held.parent(), Some(&v2));
    // The sending set is the accepted list's devices.
    assert_eq!(held.sending_set(), Some(v4.device_ids()));
    // For the account's own device D2, its id is no longer on the list: it acts as removed.
    assert!(!held.names_on_every_branch(&d2(2).id));
    assert!(held.names_on_every_branch(&d1(1).id));
}

// ── §5.6 forks (device_list_merge.json) ───────────────────────────────────────

#[clause(
    "RCP-014-MUST-089",
    "RCP-014-MUST-090",
    "RCP-014-MUST-091",
    "RCP-014-MUST-092"
)]
#[test]
fn a_fork_is_held_by_intersection_and_merged_with_removal_winning() {
    let v = vector("device_list_merge.json");
    let ak = account(&v);
    let created: Vec<u64> = (1..=4)
        .map(|i| u64_at(&v, &["input", &format!("created_{i}")]))
        .collect();
    assert_eq!(
        hex::encode(device(&v, "dk3_secret").public_key_bytes()),
        str_at(&v, &["expected", "dk3_public"])
    );
    assert_eq!(
        hex::encode(d3(0).id),
        str_at(&v, &["expected", "device_id_3"])
    );

    // The parent: version 2 of device_list.json.
    let v1 = DeviceList::first(&ak, created[0], d1(created[0])).unwrap();
    let parent = v1.adding(&ak, created[1], d2(created[1])).unwrap();
    assert_eq!(
        hex::encode(parent.hash().unwrap()),
        str_at(&v, &["expected", "parent_hash"])
    );
    assert_eq!(
        parent.device_ids(),
        ids_at(&v, &["expected", "parent_devices"])
    );

    // Branch A removes D2; branch B, issued concurrently, adds D3 and still lists D2.
    let a = parent.removing(&ak, created[2], &d2(0).id).unwrap();
    assert_list_matches(&a, &v["expected"]["branch_a"], "branch A");
    let b = parent.adding(&ak, created[2], d3(created[2])).unwrap();
    assert_list_matches(&b, &v["expected"]["branch_b"], "branch B");
    assert_eq!(a.version, b.version);
    assert_ne!(a.hash().unwrap(), b.hash().unwrap());

    // MUST-089: a receiver holding both sends only to the devices on every branch.
    assert_eq!(
        fork_intersection(&[a.clone(), b.clone()]),
        ids_at(&v, &["expected", "fork_intersection"])
    );
    let mut on_a = AccountLists::new(ak.public_key_bytes());
    assert!(matches!(on_a.receive(parent.clone()), Outcome::Accepted(_)));
    assert!(matches!(on_a.receive(a.clone()), Outcome::Accepted(_)));
    let Outcome::ForkRecorded(fork) = on_a.receive(b.clone()) else {
        panic!("a second branch of version 3 is a fork, not a rollback and not accepted")
    };
    assert_eq!(fork.branches, 2);
    assert_eq!(
        fork.intersection,
        ids_at(&v, &["expected", "fork_intersection"])
    );
    assert_eq!(on_a.sending_set().unwrap(), fork.intersection);
    assert!(on_a.is_forked());
    assert_eq!(
        on_a.branches().len(),
        2,
        "every branch is kept and forwarded"
    );
    assert!(
        !on_a.names_on_every_branch(&d2(0).id),
        "removed on A: removed for sending"
    );
    assert!(
        !on_a.names_on_every_branch(&d3(0).id),
        "added on B: waits for the merge"
    );

    // MUST-090: the device that held A issues version 4 = (c ∩ A ∩ B) ∪ (A ∖ c) ∪ (B ∖ c).
    let MergeOutcome::Ready(plan) = on_a.plan_merge(&d1(0).id).unwrap() else {
        panic!("an ordinary fork merges without the user")
    };
    let merge = plan.issue(&ak, created[3]).unwrap();
    let e = &v["expected"]["merge"];
    assert_list_matches(&merge, e, "merge");
    assert_eq!(
        hex::encode(merge.prev_hash.unwrap()),
        str_at(e, &["prev_hash"])
    );
    let sup: Vec<String> = merge
        .supersedes
        .as_ref()
        .unwrap()
        .iter()
        .map(hex::encode)
        .collect();
    let expected_sup: Vec<String> = e["supersedes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(sup, expected_sup, "supersedes ascending (MUST-091)");
    assert!(!merge.names(&d2(0).id), "D2 stays removed");
    assert!(merge.names(&d3(0).id), "D3 is kept");
    assert_eq!(
        merge.entry(&d3(0).id).unwrap().label.as_deref(),
        Some("Laptop"),
        "as the branch that holds it has it"
    );

    // MUST-092: a holder of the parent and both branches computes the set itself and refuses
    // a merge that resurrects D2 ...
    let resurrecting = DeviceList::issue(
        &ak,
        4,
        created[3],
        Some(a.hash().unwrap()),
        merge.supersedes.clone(),
        vec![d1(created[0]), d2(created[1]), d3(created[2])],
    )
    .unwrap();
    resurrecting.verify(&ak.public_key_bytes()).unwrap();
    let Outcome::Refused(Refusal::MergeMismatch { expected, got }) =
        on_a.receive(resurrecting.clone())
    else {
        panic!("a resurrecting merge MUST be refused by a holder that can check it")
    };
    assert_eq!(expected, merge.device_ids());
    assert_eq!(got, resurrecting.device_ids());
    assert!(on_a.is_forked(), "the fork stands");
    // ... and accepts the right one, forgetting the branches.
    let Outcome::Accepted(acc) = on_a.receive(merge.clone()) else {
        panic!()
    };
    assert!(acc.resolved_fork);
    assert_eq!(
        acc.removed.iter().map(|d| d.id).collect::<Vec<_>>(),
        [d2(0).id]
    );
    assert!(!on_a.is_forked());
    assert_eq!(on_a.version(), Some(4));
    assert_eq!(on_a.sending_set(), Some(merge.device_ids()));

    // A holder of B alone (never saw A) accepts the merge by version, whichever branch its
    // prev_hash names; a holder without the parent accepts even a resurrecting one as signed.
    let mut on_b = AccountLists::new(ak.public_key_bytes());
    on_b.receive(b.clone());
    assert!(matches!(on_b.receive(merge.clone()), Outcome::Accepted(_)));
    let mut no_parent = AccountLists::new(ak.public_key_bytes());
    no_parent.receive(a.clone());
    no_parent.receive(b.clone());
    assert!(no_parent.parent().is_none());
    assert!(matches!(
        no_parent.receive(resurrecting),
        Outcome::Accepted(_)
    ));
}

#[clause("RCP-014-MUST-089", "RCP-014-MUST-093", "RCP-014-MUST-094")]
#[test]
fn mutual_removal_leaves_an_empty_intersection_and_needs_the_user() {
    let v = vector("device_list_mutual_removal.json");
    let ak = account(&v);
    let created: Vec<u64> = (1..=4)
        .map(|i| u64_at(&v, &["input", &format!("created_{i}")]))
        .collect();

    // The parent holds two link-capable devices, D1 and D3.
    let v1 = DeviceList::first(&ak, created[0], d1(created[0])).unwrap();
    let parent = v1.adding(&ak, created[1], d3(created[1])).unwrap();
    assert_list_matches(&parent, &v["expected"]["parent"], "parent");

    // D1 removes D3 (A); D3 concurrently removes D1 (B).
    let a = parent.removing(&ak, created[2], &d3(0).id).unwrap();
    assert_list_matches(&a, &v["expected"]["branch_a"], "branch A");
    let b = parent.removing(&ak, created[2], &d1(0).id).unwrap();
    assert_list_matches(&b, &v["expected"]["branch_b"], "branch B");

    // MUST-094: the intersection is empty; a receiver sends nothing new.
    assert_eq!(fork_intersection(&[a.clone(), b.clone()]), BTreeSet::new());
    assert_eq!(
        ids_at(&v, &["expected", "fork_intersection"]),
        BTreeSet::new()
    );
    let mut contact = AccountLists::new(ak.public_key_bytes());
    contact.receive(parent.clone());
    contact.receive(a.clone());
    let Outcome::ForkRecorded(fork) = contact.receive(b.clone()) else {
        panic!()
    };
    assert!(fork.intersection.is_empty());
    assert_eq!(
        contact.sending_set(),
        Some(BTreeSet::new()),
        "send nothing new"
    );
    assert_eq!(
        fork.now_absent.iter().map(|d| d.id).collect::<Vec<_>>(),
        [d1(0).id]
    );
    // Each device of the account, on no common set, acts as removed (MUST-089 rule 1).
    assert!(!contact.names_on_every_branch(&d1(0).id));
    assert!(!contact.names_on_every_branch(&d3(0).id));

    // MUST-093: the automatic merge would be {} (no link-capable device): not issued.
    let mut on_d1 = AccountLists::new(ak.public_key_bytes());
    on_d1.receive(parent.clone());
    on_d1.receive(a.clone());
    on_d1.receive(b.clone());
    let MergeOutcome::NeedsUserConfirmation {
        automatic,
        confirmed,
    } = on_d1.plan_merge(&d1(0).id).unwrap()
    else {
        panic!("mutual removal MUST NOT merge automatically")
    };
    assert!(automatic.is_empty());
    assert_eq!(
        ids_at(&v, &["expected", "automatic_merge"]),
        BTreeSet::new()
    );
    assert!(!v["expected"]["automatic_merge_issued"].as_bool().unwrap());

    // After the user confirms keeping D1: {D1}, prev_hash = A, supersedes = both.
    let merge = confirmed.issue(&ak, created[3]).unwrap();
    let e = &v["expected"]["confirmed_merge_on_d1"];
    assert_list_matches(&merge, e, "confirmed merge on D1");
    assert_eq!(
        hex::encode(merge.prev_hash.unwrap()),
        str_at(e, &["prev_hash"])
    );
    let sup: Vec<String> = merge
        .supersedes
        .as_ref()
        .unwrap()
        .iter()
        .map(hex::encode)
        .collect();
    let expected_sup: Vec<String> = e["supersedes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(sup, expected_sup);
    assert_eq!(
        merge.entry(&d1(0).id).unwrap().label.as_deref(),
        Some("Studio desktop"),
        "D1's entry as branch A has it"
    );
    // The issuer installs it, and so does a checking receiver (MUST-092 allowance (a): the
    // one device added back is link-capable on the branch prev_hash names).
    assert_eq!(str_at(e, &["checking_receiver"]), "accepted");
    assert!(matches!(on_d1.receive(merge.clone()), Outcome::Accepted(_)));
    let Outcome::Accepted(acc) = contact.receive(merge.clone()) else {
        panic!("the confirmed merge is a merge; a checker accepts the issuer added back")
    };
    assert!(acc.resolved_fork);
    assert_eq!(contact.sending_set(), Some(BTreeSet::from([d1(0).id])));

    // What the user did not confirm is refused by a checking receiver although validly
    // signed: a merge that keeps D3 (not on branch A), or both devices (two added back).
    for (key, devices) in [
        ("refused_merge_adding_d3", vec![d3(created[1])]),
        ("refused_merge_both", vec![d1(created[0]), d3(created[1])]),
    ] {
        let e = &v["expected"][key];
        assert_eq!(str_at(e, &["checking_receiver"]), "refused");
        let refused = DeviceList::issue(
            &ak,
            4,
            created[3],
            Some(a.hash().unwrap()),
            merge.supersedes.clone(),
            devices,
        )
        .unwrap();
        assert_list_matches(&refused, e, key);
        assert_eq!(
            hex::encode(refused.prev_hash.unwrap()),
            str_at(e, &["prev_hash"])
        );
        refused.verify(&ak.public_key_bytes()).unwrap();
        let mut checker = AccountLists::new(ak.public_key_bytes());
        checker.receive(parent.clone());
        checker.receive(a.clone());
        checker.receive(b.clone());
        assert!(
            matches!(
                checker.receive(refused.clone()),
                Outcome::Refused(Refusal::MergeMismatch { .. })
            ),
            "{key}: {}",
            str_at(e, &["why"])
        );
        assert!(checker.is_forked(), "{key}: the fork stands");
        // A receiver that cannot check (no parent) accepts it as signed.
        let mut blind = AccountLists::new(ak.public_key_bytes());
        blind.receive(a.clone());
        blind.receive(b.clone());
        assert!(matches!(blind.receive(refused), Outcome::Accepted(_)));
    }
}

#[clause("RCP-014-MUST-095")]
#[test]
fn a_merge_over_the_limit_keeps_the_common_devices_and_asks_the_user() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let entry = |seed: u8, link: bool| {
        let dk = DeviceKeyPair::from_secret_bytes(&[seed; 32]);
        DeviceEntry::new(dk.public_key_bytes(), None, u64::from(seed), link)
    };
    // Six devices; A adds two, B adds two: the rule-2 set has ten.
    let base: Vec<DeviceEntry> = (2..8).map(|s| entry(s, s == 2)).collect();
    let parent = DeviceList::issue(&ak, 1, 1, None, None, base.clone()).unwrap();
    let mut a_devs = base.clone();
    a_devs.extend([entry(20, false), entry(21, false)]);
    let a = parent.next(&ak, 2, a_devs).unwrap();
    let mut b_devs = base.clone();
    b_devs.extend([entry(30, false), entry(31, false)]);
    let b = parent.next(&ak, 2, b_devs).unwrap();

    let mut held = AccountLists::new(ak.public_key_bytes());
    held.receive(parent.clone());
    held.receive(a.clone());
    held.receive(b.clone());
    let MergeOutcome::OverLimit {
        kept,
        additions,
        unattended,
    } = held.plan_merge(&entry(2, true).id).unwrap()
    else {
        panic!("ten devices MUST NOT be issued")
    };
    assert_eq!(kept.len(), 6, "every device of c ∩ A ∩ B is kept");
    assert_eq!(additions.len(), 2);
    // "In that branch's order" (MUST-095) is the order the branch lists its entries in,
    // which §3.3 fixes as ascending by device id; the seeds' order means nothing.
    let in_branch_order = |ids: [[u8; 32]; 2]| {
        let mut v = ids.to_vec();
        v.sort_unstable();
        v
    };
    assert_eq!(
        additions[0].iter().map(|d| d.id).collect::<Vec<_>>(),
        in_branch_order([entry(20, false).id, entry(21, false).id]),
        "the held branch's additions first, in that branch's (ascending id) order"
    );
    assert_eq!(
        additions[1].iter().map(|d| d.id).collect::<Vec<_>>(),
        in_branch_order([entry(30, false).id, entry(31, false).id])
    );
    assert_eq!(
        additions[0].iter().map(|d| d.id).collect::<Vec<_>>(),
        a.devices
            .iter()
            .filter(|d| !parent.names(&d.id))
            .map(|d| d.id)
            .collect::<Vec<_>>(),
        "exactly the branch's own order"
    );
    // Unattended: the held branch's additions up to the limit, the others' dropped.
    assert_eq!(unattended.devices.len(), MAX_DEVICES);
    let ids = unattended
        .devices
        .iter()
        .map(|d| d.id)
        .collect::<BTreeSet<_>>();
    assert!(ids.is_superset(&kept.iter().map(|d| d.id).collect()));
    assert!(ids.contains(&entry(20, false).id) && ids.contains(&entry(21, false).id));
    assert!(!ids.contains(&entry(30, false).id) && !ids.contains(&entry(31, false).id));
    let issued = unattended.issue(&ak, 3).unwrap();
    assert_eq!(issued.devices.len(), MAX_DEVICES);
    // The user's choice: the common devices plus any of the additions, within the limit.
    let mut chosen = kept.clone();
    chosen.extend([entry(21, false), entry(30, false)]);
    let merge = unattended.with_devices(chosen).issue(&ak, 3).unwrap();
    assert!(matches!(held.clone().receive(merge), Outcome::Accepted(_)));
    assert!(matches!(held.clone().receive(issued), Outcome::Accepted(_)));
}

#[clause("RCP-014-MUST-092", "RCP-014-MUST-095")]
#[test]
fn the_over_limit_merge_vector_is_reproduced_and_checked() {
    let v = vector("device_list_merge_limit.json");
    let ak = account(&v);
    let created: Vec<u64> = (1..=4)
        .map(|i| u64_at(&v, &["input", &format!("created_{i}")]))
        .collect();
    let additions = |key: &str, prefix: char| -> Vec<DeviceEntry> {
        v["input"][key]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let secret: [u8; 32] = hex::decode(s.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let dk = DeviceKeyPair::from_secret_bytes(&secret);
                DeviceEntry::new(
                    dk.public_key_bytes(),
                    Some(format!("{prefix}{}", i + 1)),
                    created[2],
                    false,
                )
            })
            .collect()
    };

    // The parent is version 2 of device_list.json: {D1 link, D2}.
    let v1 = DeviceList::first(&ak, created[0], d1(created[0])).unwrap();
    let parent = v1.adding(&ak, created[1], d2(created[1])).unwrap();
    assert_list_matches(&parent, &v["expected"]["parent"], "parent");
    // Branch A adds X1..X4; branch B adds Y1..Y4.
    let mut a_devices = parent.devices.clone();
    a_devices.extend(additions("x_secrets", 'X'));
    let a = parent.next(&ak, created[2], a_devices).unwrap();
    assert_list_matches(&a, &v["expected"]["branch_a"], "branch A");
    let mut b_devices = parent.devices.clone();
    b_devices.extend(additions("y_secrets", 'Y'));
    let b = parent.next(&ak, created[2], b_devices).unwrap();
    assert_list_matches(&b, &v["expected"]["branch_b"], "branch B");

    // The rule-2 set has 10 devices.
    let rule_set: BTreeSet<[u8; 32]> = merge_entries(Some(&parent), &a, &[&b])
        .iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(rule_set, ids_at(&v, &["expected", "rule_set"]));
    assert_eq!(
        rule_set.len() as u64,
        u64_at(&v, &["expected", "rule_set_size"])
    );

    // The holder of A with no user issues the parent's devices and A's additions.
    let mut on_a = AccountLists::new(ak.public_key_bytes());
    on_a.receive(parent.clone());
    on_a.receive(a.clone());
    assert!(matches!(on_a.receive(b.clone()), Outcome::ForkRecorded(_)));
    let MergeOutcome::OverLimit {
        kept, unattended, ..
    } = on_a.plan_merge(&d1(0).id).unwrap()
    else {
        panic!("ten devices MUST NOT be issued")
    };
    assert_eq!(
        kept.iter().map(|d| d.id).collect::<BTreeSet<_>>(),
        parent.device_ids()
    );
    let merge = unattended.issue(&ak, created[3]).unwrap();
    let e = &v["expected"]["unattended_merge_by_a_holder"];
    assert_list_matches(&merge, e, "unattended merge");
    assert_eq!(
        hex::encode(merge.prev_hash.unwrap()),
        str_at(e, &["prev_hash"])
    );
    assert_eq!(
        merge
            .supersedes
            .as_ref()
            .unwrap()
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>(),
        e["supersedes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    );
    // A checking receiver accepts it under allowance (b) ...
    assert_eq!(str_at(e, &["checking_receiver"]), "accepted");
    let checker = || {
        let mut c = AccountLists::new(ak.public_key_bytes());
        c.receive(parent.clone());
        c.receive(a.clone());
        c.receive(b.clone());
        c
    };
    assert!(matches!(
        checker().receive(merge.clone()),
        Outcome::Accepted(_)
    ));
    assert!(matches!(on_a.receive(merge.clone()), Outcome::Accepted(_)));

    // ... refuses one that drops D2 (in c ∩ A ∩ B) ...
    let e = &v["expected"]["refused_drops_d2"];
    assert_eq!(str_at(e, &["checking_receiver"]), "refused");
    let mut without_d2 = merge.devices.clone();
    without_d2.retain(|d| d.id != d2(0).id);
    let drops_d2 = unattended
        .with_devices(without_d2)
        .issue(&ak, created[3])
        .unwrap();
    assert_list_matches(&drops_d2, e, "refused_drops_d2");
    assert!(
        matches!(
            checker().receive(drops_d2),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ),
        "{}",
        str_at(e, &["why"])
    );

    // ... and one of nine devices, which no list may have (MUST-005). It cannot be issued
    // here, so the vector's bytes are rebuilt and signed directly.
    let e = &v["expected"]["refused_nine"];
    assert_eq!(str_at(e, &["checking_receiver"]), "refused");
    let nine_ids = ids_at(e, &["devices"]);
    assert_eq!(nine_ids.len(), 9);
    let mut nine: Vec<DeviceEntry> = a
        .devices
        .iter()
        .chain(b.devices.iter())
        .filter(|d| nine_ids.contains(&d.id))
        .cloned()
        .collect();
    nine.sort_by(|x, y| x.id.cmp(&y.id));
    nine.dedup_by(|x, y| x.id == y.id);
    assert_eq!(nine.len(), 9);
    let mut refused_nine = DeviceList {
        alg: ED25519,
        peer_id: ak.peer_id(),
        version: 4,
        created: created[3],
        prev_hash: Some(a.hash().unwrap()),
        supersedes: merge.supersedes.clone(),
        devices: nine,
        sig: [0; 64],
    };
    assert_eq!(
        hex::encode(refused_nine.signing_input().unwrap()),
        str_at(e, &["input"])
    );
    refused_nine.sig = ak
        .signing_key
        .sign(&refused_nine.signing_input().unwrap())
        .to_bytes();
    assert_eq!(hex::encode(refused_nine.sig), str_at(e, &["sig"]));
    assert_eq!(
        refused_nine.validate(),
        Err(DeviceListError::DeviceCount(9)),
        "{}",
        str_at(e, &["why"])
    );
    assert_eq!(
        checker().receive(refused_nine),
        Outcome::Refused(Refusal::Invalid(DeviceListError::DeviceCount(9)))
    );
}

#[clause("RCP-014-SHOULD-010")]
#[test]
fn branches_with_the_same_devices_need_no_merge() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let v1 = DeviceList::first(&ak, 1, d1(1)).unwrap();
    let a = v1.next(&ak, 2, v1.devices.clone()).unwrap();
    let b = v1.next(&ak, 3, v1.devices.clone()).unwrap();
    assert_ne!(
        a.hash().unwrap(),
        b.hash().unwrap(),
        "they differ only in created"
    );
    let mut held = AccountLists::new(ak.public_key_bytes());
    held.receive(v1);
    held.receive(a);
    assert!(matches!(held.receive(b), Outcome::ForkRecorded(_)));
    assert_eq!(held.plan_merge(&d1(0).id).unwrap(), MergeOutcome::NotNeeded);
    // The intersection is the set itself: nothing changes for sending.
    assert_eq!(held.sending_set(), Some(BTreeSet::from([d1(0).id])));
}

// ── §3.4, §9.2 the device bundle and X3DH ─────────────────────────────────────

fn device_bundle(
    ak: &IdentityKeyPair,
    dk: &DeviceKeyPair,
) -> (DevicePreKeyBundle, SignedPreKey, OneTimePreKeyPair) {
    let spk = SignedPreKey::generate_for_device(1, dk).unwrap();
    let opk = OneTimePreKeyPair::generate(100);
    let bundle = DevicePreKeyBundle {
        device_key: dk.public_key_bytes(),
        signed_prekey: *spk.public_key.as_bytes(),
        signed_prekey_id: spk.id,
        signed_prekey_sig: spk.signature,
        one_time_prekeys: vec![OneTimePreKey {
            id: opk.id,
            key: *opk.public_key.as_bytes(),
        }],
        cert: DeviceCertificate::sign(ak, &dk.public_key_bytes(), 1_796_342_400),
    };
    (bundle, spk, opk)
}

#[clause("RCP-014-MUST-009")]
#[test]
fn a_device_bundle_is_signed_by_the_device_key_and_carries_its_certificate() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    let (bundle, _, _) = device_bundle(&ak, &dk);
    bundle.verify(&ak.public_key_bytes()).unwrap();
    assert_eq!(bundle.device_id(), dk.device_id());

    // The account key never signs a pre-key: a SPK signed by the AK is refused.
    let ak_spk = SignedPreKey::generate(1, &ak).unwrap();
    let mut wrong_signer = bundle.clone();
    wrong_signer.signed_prekey = *ak_spk.public_key.as_bytes();
    wrong_signer.signed_prekey_sig = ak_spk.signature;
    assert!(wrong_signer.verify(&ak.public_key_bytes()).is_err());
    // A certificate for another device key, or from another account, or missing (the wire
    // form with cert null is not a verifiable bundle).
    let other_dk = DeviceKeyPair::from_secret_bytes(&[0x03; 32]);
    let mut other_cert = bundle.clone();
    other_cert.cert = DeviceCertificate::sign(&ak, &other_dk.public_key_bytes(), 1);
    assert!(other_cert.verify(&ak.public_key_bytes()).is_err());
    let impostor = IdentityKeyPair::from_secret_bytes(&[0x33; 32]);
    let mut impostor_cert = bundle.clone();
    impostor_cert.cert = DeviceCertificate::sign(&impostor, &dk.public_key_bytes(), 1);
    assert!(impostor_cert.verify(&ak.public_key_bytes()).is_err());
    let wire = rtci_chat_protocol::device::LinkBundle::from(&bundle);
    assert!(wire.certified().is_some());
    let uncertified = rtci_chat_protocol::device::LinkBundle { cert: None, ..wire };
    assert!(uncertified.certified().is_none());
    // The bundle's CBOR (§3.4): dk, spk, spk_id, spk_sig, opks, cert.
    let cbor = rtci_chat_protocol::device::LinkBundle::from(&bundle)
        .to_cbor()
        .unwrap();
    assert_eq!(cbor[0], 0xa6);
    assert_eq!(&cbor[1..4], b"\x62dk");
    let back = rtci_chat_protocol::device::LinkBundle::from_cbor(&cbor).unwrap();
    back.certified()
        .unwrap()
        .verify(&ak.public_key_bytes())
        .unwrap();
}

#[clause("RCP-014-MUST-067")]
#[test]
fn x3dh_runs_on_device_keys_authenticated_by_the_certificate_chain() {
    let account_p = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let account_q = IdentityKeyPair::from_secret_bytes(&[0x11; 32]);
    let a = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    let b = DeviceKeyPair::from_secret_bytes(&[0x12; 32]);
    let (bundle_b, spk_b, opk_b) = device_bundle(&account_q, &b);

    // A (of P) holds Q's account key from pairing and opens a session with B.
    let alice = DeviceX3dhKeyAgreement { device: a };
    let (sk_a, header) = alice
        .initiate(&bundle_b, &account_q.public_key_bytes())
        .unwrap();
    assert_eq!(
        header.identity_key,
        alice.device.public_key_bytes(),
        "ik_a carries the device key"
    );
    let bob = DeviceX3dhKeyAgreement { device: b };
    let sk_b = bob
        .respond(&header, &spk_b.private_key, Some(&opk_b.private_key))
        .unwrap();
    assert_eq!(sk_a.0, sk_b.0);

    // The certificate is verified before anything is computed: a bundle whose certificate is
    // not from Q's key, or whose spk_sig fails, opens nothing.
    assert!(
        alice
            .initiate(&bundle_b, &account_p.public_key_bytes())
            .is_err()
    );
    let mut bad = bundle_b.clone();
    bad.cert = DeviceCertificate::sign(&account_p, &bad.device_key, 1);
    assert!(alice.initiate(&bad, &account_q.public_key_bytes()).is_err());
    let mut bad = bundle_b.clone();
    bad.signed_prekey_sig[0] ^= 1;
    assert!(alice.initiate(&bad, &account_q.public_key_bytes()).is_err());
    // The single-device path of RCP-002 is unchanged (§9.7): the identity key as the device.
    let legacy_bob = IdentityKeyPair::from_secret_bytes(&[0x21; 32]);
    let spk = SignedPreKey::generate(1, &legacy_bob).unwrap();
    let legacy_bundle = PreKeyBundle {
        identity_key: legacy_bob.public_key_bytes(),
        signed_prekey: *spk.public_key.as_bytes(),
        signed_prekey_id: spk.id,
        signed_prekey_sig: spk.signature.to_vec(),
        one_time_prekeys: vec![],
    };
    let legacy_alice = X3dhKeyAgreement {
        identity: IdentityKeyPair::from_secret_bytes(&[0x22; 32]),
    };
    let (sk1, h) = legacy_alice.initiate(&legacy_bundle).unwrap();
    let sk2 = X3dhKeyAgreement {
        identity: legacy_bob,
    }
    .respond(&h, &spk.private_key, None)
    .unwrap();
    assert_eq!(sk1.0, sk2.0);
}

// ── §6 the link exchange (link_exchange.json) ─────────────────────────────────

fn ek_public(scalar: [u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(scalar);
    *x25519_dalek::PublicKey::from(&secret).as_bytes()
}

#[clause("RCP-014-MUST-027")]
#[test]
fn the_link_payload_carries_a_fresh_secret_and_matches_the_vector_cbor() {
    let v = vector("link_exchange.json");
    let dk_new = device(&v, "dk_new_secret");
    assert_eq!(
        hex::encode(dk_new.public_key_bytes()),
        str_at(&v, &["expected", "dk_new"])
    );
    let payload = LinkPayload::new(
        dk_new.public_key_bytes(),
        LinkSeed(arr::<32>(&v, &["input", "link_secret"])),
        Some(str_at(&v, &["input", "relay"]).to_owned()),
        u64_at(&v, &["input", "ts"]),
        u64_at(&v, &["input", "net"]) as u8,
    );
    assert_eq!(
        hex::encode(payload.to_cbor().unwrap()),
        str_at(&v, &["expected", "qr_cbor"])
    );
    let decoded = LinkPayload::from_cbor(&hex_at(&v, &["expected", "qr_cbor"])).unwrap();
    assert_eq!(decoded, payload);
    // A new secret from the CSPRNG for every attempt, erased when the attempt ends.
    let s1 = LinkSeed::generate();
    let s2 = LinkSeed::generate();
    assert_ne!(s1, s2);
    let mut p = payload.clone();
    p.zeroize();
    assert_eq!(p.ls.0, [0; 32]);
    assert_eq!(p.dk, [0; 32]);
    assert!(p.relay.is_none());
}

#[clause("RCP-014-MUST-034")]
#[test]
fn link_secret_and_proofs_match_the_vector_and_carry_the_role() {
    let v = vector("link_exchange.json");
    let dk_new = device(&v, "dk_new_secret").public_key_bytes();
    let dk_linker = device(&v, "dk_linker_secret").public_key_bytes();
    assert_eq!(
        hex::encode(dk_linker),
        str_at(&v, &["expected", "dk_linker"])
    );
    let ek_new = ek_public(arr::<32>(&v, &["input", "ek_new_secret"]));
    let ek_linker = ek_public(arr::<32>(&v, &["input", "ek_linker_secret"]));
    assert_eq!(hex::encode(ek_new), str_at(&v, &["expected", "ek_new"]));
    assert_eq!(
        hex::encode(ek_linker),
        str_at(&v, &["expected", "ek_linker"])
    );

    let seed = LinkSeed(arr::<32>(&v, &["input", "link_secret"]));
    let ls = derive_link_secret(&seed, &dk_new, &dk_linker).unwrap();
    assert_eq!(hex::encode(ls.0), str_at(&v, &["expected", "ls"]));
    // Fixed role order, not sorted.
    assert_ne!(derive_link_secret(&seed, &dk_linker, &dk_new).unwrap(), ls);

    let nonce_linker = arr::<16>(&v, &["input", "nonce_linker"]);
    let nonce_new = arr::<16>(&v, &["input", "nonce_new"]);
    // LINK_INIT: the linker's proof, role 0x02.
    let init = &v["expected"]["link_init_proof"];
    assert_eq!(
        hex::encode(link_proof_input(
            LinkRole::Linker,
            &dk_linker,
            &ek_linker,
            &nonce_linker
        )),
        str_at(init, &["message"])
    );
    let init_proof =
        link_proof(&ls, LinkRole::Linker, &dk_linker, &ek_linker, &nonce_linker).unwrap();
    assert_eq!(hex::encode(init_proof), str_at(init, &["proof"]));
    // LINK_RESP: the new device's proof, role 0x01.
    let resp = &v["expected"]["link_resp_proof"];
    assert_eq!(
        hex::encode(link_proof_input(
            LinkRole::NewDevice,
            &dk_new,
            &ek_new,
            &nonce_new
        )),
        str_at(resp, &["message"])
    );
    let resp_proof = link_proof(&ls, LinkRole::NewDevice, &dk_new, &ek_new, &nonce_new).unwrap();
    assert_eq!(hex::encode(resp_proof), str_at(resp, &["proof"]));

    // Each side verifies the peer's proof with the peer's role byte.
    assert!(verify_link_proof(
        &ls,
        LinkRole::Linker,
        &dk_linker,
        &ek_linker,
        &nonce_linker,
        &init_proof
    ));
    assert!(verify_link_proof(
        &ls,
        LinkRole::NewDevice,
        &dk_new,
        &ek_new,
        &nonce_new,
        &resp_proof
    ));
    // A LINK_INIT reflected to its sender as a LINK_RESP fails (the role byte differs), as
    // does a proof under another secret or over other keys.
    assert!(!verify_link_proof(
        &ls,
        LinkRole::NewDevice,
        &dk_linker,
        &ek_linker,
        &nonce_linker,
        &init_proof
    ));
    let other = LinkSecret([0x55; 32]);
    assert!(!verify_link_proof(
        &other,
        LinkRole::Linker,
        &dk_linker,
        &ek_linker,
        &nonce_linker,
        &init_proof
    ));
    assert!(!verify_link_proof(
        &ls,
        LinkRole::Linker,
        &dk_linker,
        &ek_new,
        &nonce_linker,
        &init_proof
    ));
}

#[clause("RCP-014-MUST-038", "RCP-014-MUST-039")]
#[test]
fn the_sas_and_its_confirmations_match_the_vector() {
    let v = vector("link_exchange.json");
    let dk_new = device(&v, "dk_new_secret").public_key_bytes();
    let dk_linker = device(&v, "dk_linker_secret").public_key_bytes();
    let ek_new = ek_public(arr::<32>(&v, &["input", "ek_new_secret"]));
    let ek_linker = ek_public(arr::<32>(&v, &["input", "ek_linker_secret"]));
    let ls = LinkSecret(arr::<32>(&v, &["expected", "ls"]));

    let material = link_sas_material(&ls, &dk_new, &dk_linker, &ek_new, &ek_linker).unwrap();
    assert_eq!(
        hex::encode(material),
        str_at(&v, &["expected", "sas_material"])
    );
    let digits = link_sas_digits(&material);
    assert_eq!(digits, str_at(&v, &["expected", "sas_digits"]));
    assert_eq!(digits.len(), 6);
    let emoji: Vec<u64> = v["expected"]["sas_emoji_indices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_u64().unwrap())
        .collect();
    assert_eq!(
        material.iter().map(|b| u64::from(*b)).collect::<Vec<_>>(),
        emoji,
        "the five bytes are the emoji indices"
    );

    for (role, key) in [
        (LinkRole::Linker, "sas_confirm_linker"),
        (LinkRole::NewDevice, "sas_confirm_new"),
    ] {
        let e = &v["expected"][key];
        assert_eq!(
            hex::encode(link_sas_confirm_input(role, &digits)),
            str_at(e, &["message"])
        );
        let mac = link_sas_confirm_mac(&ls, role, &digits).unwrap();
        assert_eq!(hex::encode(mac), str_at(e, &["sas_mac"]));
        assert!(verify_link_sas_confirm_mac(&ls, role, &digits, &mac));
        // The peer's role byte, not one's own; the right digits.
        assert!(!verify_link_sas_confirm_mac(
            &ls,
            role.peer(),
            &digits,
            &mac
        ));
        assert!(!verify_link_sas_confirm_mac(&ls, role, "000000", &mac));
    }
}

// ── §6.1 the link code (link_code_text.json) ──────────────────────────────────

#[clause("RCP-014-MUST-097", "RCP-014-MUST-028")]
#[test]
fn the_link_code_is_the_prefix_and_base45_and_each_decoder_refuses_the_other_kind() {
    let v = vector("link_code_text.json");
    let cbor = hex_at(&v, &["input", "link_payload_cbor"]);
    let payload = LinkPayload::from_cbor(&cbor).unwrap();
    let text = encode_link_code(&payload).unwrap();
    assert_eq!(text, str_at(&v, &["expected", "text"]));
    assert_eq!(text.len() as u64, u64_at(&v, &["expected", "length"]));
    assert_eq!(
        rtci_chat_protocol::device::LINK_CODE_PREFIX,
        str_at(&v, &["expected", "prefix"])
    );
    assert_eq!(
        &text[rtci_chat_protocol::device::LINK_CODE_PREFIX.len()..],
        str_at(&v, &["expected", "base45"])
    );
    assert_eq!(
        rtci_chat_protocol::base45::encode(&cbor),
        str_at(&v, &["expected", "base45"])
    );
    // The copy form writes blanks as underscores; a decoder takes both, with what copying adds.
    let copy = link_code_for_copying(&text);
    assert_eq!(copy, str_at(&v, &["expected", "copy_form"]));
    assert_eq!(decode_link_code(&text).unwrap(), payload);
    assert_eq!(decode_link_code(&copy).unwrap(), payload);
    assert_eq!(
        decode_link_code(&format!("  \"{copy}\"\r\n")).unwrap(),
        payload
    );
    assert_eq!(
        decode_link_code(&format!("'{}'\n", copy.replace("T92", "T92\n"))).unwrap(),
        payload
    );

    // The same bytes as a bare contact code are refused by the link decoder (no prefix) ...
    let bare = str_at(&v, &["expected", "contact_code_text_would_be"]);
    assert_eq!(decode_link_code(bare), Err(LinkCodeError::MissingPrefix));
    assert!(!is_link_code(bare));
    // ... and a link code is refused by the RCP-003 contact-code decoder at its first
    // character, which also says what it saw (MUST-028).
    assert!(is_link_code(&text) && is_link_code(&copy));
    let err = rtci_chat_core::bootstrap::decode_qr_text(&text).unwrap_err();
    assert!(format!("{err}").contains("link code"), "{err}");
    assert!(rtci_chat_core::bootstrap::decode_qr_text(&copy).is_err());
    assert!(rtci_chat_core::bootstrap::parse_qr_text_at(&text, payload.ts).is_err());
    assert!(
        rtci_chat_protocol::base45::decode(&text).is_err(),
        "`p` is not base45"
    );
    // A RCP-003 QR payload under the link prefix carries no dk / ls and is refused; a RCP-003
    // scanner refuses the link payload's CBOR (it has no ik / seed).
    let qr = rtci_chat_core::bootstrap::QrPayload {
        v: 1,
        ik: vec![0x11; 32],
        seed: vec![0x22; 32],
        rk: vec![],
        relay: None,
        ts: payload.ts,
        net: 1,
    };
    let mut qr_cbor = Vec::new();
    ciborium::into_writer(&qr, &mut qr_cbor).unwrap();
    let prefixed = format!("rclink:{}", rtci_chat_protocol::base45::encode(&qr_cbor));
    assert!(matches!(
        decode_link_code(&prefixed),
        Err(LinkCodeError::Payload(_))
    ));
    assert!(rtci_chat_core::bootstrap::parse_qr_payload_at(&cbor, payload.ts).is_err());
    // Not base45 after the prefix.
    assert!(matches!(
        decode_link_code("rclink:abc"),
        Err(LinkCodeError::Base45(_))
    ));
}

#[clause("RCP-014-MUST-098", "RCP-014-MUST-029")]
#[test]
fn the_text_form_is_the_same_code_with_the_same_secret_and_lifetime() {
    let code = vector("link_code_text.json");
    let exchange = vector("link_exchange.json");
    // The text decodes to the payload of link_exchange.json: same dk, same ls, same ts.
    let payload = decode_link_code(str_at(&code, &["expected", "text"])).unwrap();
    assert_eq!(
        hex::encode(payload.dk),
        str_at(&exchange, &["expected", "dk_new"])
    );
    assert_eq!(
        payload.ls.0,
        arr::<32>(&exchange, &["input", "link_secret"])
    );
    assert_eq!(payload.ts, u64_at(&exchange, &["input", "ts"]));
    assert_eq!(
        payload.relay.as_deref(),
        Some(str_at(&exchange, &["input", "relay"]))
    );
    // Good for the same 30 minutes (MUST-029): accepted while the current coarsened time is
    // within 30 minutes of ts either way, refused once it is more than 30 minutes past ts,
    // and refused when ts is more than 30 minutes in the future (RCP-003-MUST-011's bound).
    payload.check_freshness(payload.ts).unwrap();
    payload.check_freshness(payload.ts + 30 * 60 + 299).unwrap();
    assert_eq!(
        payload.check_freshness(payload.ts + 30 * 60 + 300),
        Err(LinkCodeError::Expired)
    );
    payload.check_freshness(payload.ts - 30 * 60).unwrap();
    assert_eq!(
        payload.check_freshness(payload.ts - 30 * 60 - 300),
        Err(LinkCodeError::Expired)
    );
    // The QR string and the text string are one string.
    assert_eq!(
        encode_link_code(&payload).unwrap(),
        str_at(&code, &["expected", "text"])
    );
}

// ── §4 message bodies, handshake types, header fields ─────────────────────────

#[test]
fn the_codes_of_section_4_1_are_allocated() {
    assert_eq!(MessageType::from_u8(0x16), Some(MessageType::DeviceList));
    assert_eq!(MessageType::from_u8(0x17), Some(MessageType::DeviceLink));
    assert_eq!(MessageType::from_u8(0x18), Some(MessageType::DeviceSync));
    assert_eq!(MessageType::from_u8(0x1E), None);
    assert_eq!(HandshakeType::LinkInit as u8, 0x20);
    assert_eq!(HandshakeType::LinkResp as u8, 0x21);
    assert_eq!(HandshakeType::LinkSasConfirm as u8, 0x22);
}

#[clause("RCP-014-MUST-010", "RCP-014-MUST-011", "RCP-014-MUST-012")]
#[test]
fn bodies_decode_only_when_well_formed_and_ignore_unknown_keys() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let list = DeviceList::first(&ak, 1, d1(1)).unwrap();

    // DEVICE_LIST (MUST-010).
    let body = DeviceListMessage::List(list.clone()).to_cbor().unwrap();
    assert_eq!(
        DeviceListMessage::from_cbor(&body).unwrap(),
        DeviceListMessage::List(list.clone())
    );
    let req = DeviceListMessage::Request { of: ak.peer_id() };
    assert_eq!(
        DeviceListMessage::from_cbor(&req.to_cbor().unwrap()).unwrap(),
        req
    );
    let with_unknown_key = {
        let mut v: ciborium::Value = ciborium::from_reader(&body[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut v {
            m.push((
                ciborium::Value::Text("x".into()),
                ciborium::Value::Bool(true),
            ));
        }
        let mut out = Vec::new();
        ciborium::into_writer(&v, &mut out).unwrap();
        out
    };
    assert!(DeviceListMessage::from_cbor(&with_unknown_key).is_ok());
    let with_other_v = {
        let mut v: ciborium::Value = ciborium::from_reader(&body[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut v {
            m[0].1 = ciborium::Value::Integer(2.into());
        }
        let mut out = Vec::new();
        ciborium::into_writer(&v, &mut out).unwrap();
        out
    };
    assert!(DeviceListMessage::from_cbor(&with_other_v).is_err());
    assert!(
        DeviceListMessage::from_cbor(b"\x82\x01\x02").is_err(),
        "not a map"
    );
    assert!(DeviceListMessage::from_cbor(&[]).is_err());

    // DEVICE_LINK (MUST-011): every form round-trips; data is bounded; kinds are known.
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    let grant = DeviceLinkMessage::Grant(DeviceLinkGrant {
        cert: DeviceCertificate::sign(&ak, &dk.public_key_bytes(), 1),
        list: list.clone(),
        ak: Some(AccountKeySecret(*ak.secret_bytes())),
        chunks: 1,
    });
    for m in [
        grant,
        DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::Settings,
            data: vec![9; 16],
        },
        DeviceLinkMessage::Done {
            device_id: dk.device_id(),
        },
        DeviceLinkMessage::Unlink {
            device_id: dk.device_id(),
            list: list.clone(),
        },
        DeviceLinkMessage::Leave {
            device_id: dk.device_id(),
        },
    ] {
        assert_eq!(
            DeviceLinkMessage::from_cbor(&m.to_cbor().unwrap()).unwrap(),
            m
        );
    }
    assert!(
        DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::History,
            data: vec![0; rtci_chat_protocol::device::MAX_STATE_DATA + 1],
        }
        .to_cbor()
        .is_err()
    );
    assert!(
        DeviceLinkMessage::from_cbor(&body).is_err(),
        "a DEVICE_LIST body is not one"
    );

    // DEVICE_SYNC (MUST-012).
    let sent = DeviceSyncSent {
        to: ak.peer_id(),
        mt: MessageType::Text as u8,
        id: [3; 16],
        ts: 1_796_342_400,
        body: b"hi".to_vec(),
    };
    assert_eq!(
        DeviceSyncSent::from_cbor(&sent.to_cbor().unwrap()).unwrap(),
        sent
    );
    assert!(DeviceSyncSent::from_cbor(&body).is_err());
}

#[clause("RCP-014-MUST-042", "RCP-014-MUST-044")]
#[test]
fn a_grant_carries_the_account_key_exactly_for_a_link_capable_device() {
    let ak = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let new = DeviceKeyPair::from_secret_bytes(&[0x03; 32]);
    let v1 = DeviceList::first(&ak, 1, d1(1)).unwrap();
    let as_plain = v1.adding(&ak, 2, d2(2)).unwrap(); // D2 not link-capable
    let mut link_entry = d2(2);
    link_entry.link = true;
    let as_link = v1.adding(&ak, 2, link_entry).unwrap();
    let cert = DeviceCertificate::sign(&ak, &new.public_key_bytes(), 2);

    let plain = DeviceLinkGrant {
        cert: cert.clone(),
        list: as_plain.clone(),
        ak: None,
        chunks: 0,
    };
    plain.verify(&new.public_key_bytes()).unwrap();
    let link = DeviceLinkGrant {
        cert: cert.clone(),
        list: as_link.clone(),
        ak: Some(AccountKeySecret(*ak.secret_bytes())),
        chunks: 0,
    };
    link.verify(&new.public_key_bytes()).unwrap();
    assert_eq!(
        link.ak.as_ref().unwrap().to_identity().peer_id(),
        ak.peer_id()
    );
    // The key with a non-link entry, or no key with a link entry: refused.
    let mismatch = DeviceLinkGrant {
        cert: cert.clone(),
        list: as_plain.clone(),
        ak: Some(AccountKeySecret(*ak.secret_bytes())),
        chunks: 0,
    };
    assert_eq!(
        mismatch.verify(&new.public_key_bytes()),
        Err(GrantError::LinkMismatch)
    );
    let mismatch = DeviceLinkGrant {
        cert: cert.clone(),
        list: as_link,
        ak: None,
        chunks: 0,
    };
    assert_eq!(
        mismatch.verify(&new.public_key_bytes()),
        Err(GrantError::LinkMismatch)
    );
    // A certificate for another device, a list that does not name us, a list another key
    // signed: each fails (MUST-044).
    let other = DeviceKeyPair::from_secret_bytes(&[0x04; 32]);
    assert_eq!(
        plain.verify(&other.public_key_bytes()),
        Err(GrantError::NotOurCertificate)
    );
    let not_named = DeviceLinkGrant {
        cert: cert.clone(),
        list: v1.clone(),
        ak: None,
        chunks: 0,
    };
    assert_eq!(
        not_named.verify(&new.public_key_bytes()),
        Err(GrantError::NotOnList)
    );
    let impostor = IdentityKeyPair::from_secret_bytes(&[0x33; 32]);
    let impostor_list = DeviceList::first(&impostor, 1, d1(1)).unwrap();
    let wrong_key = DeviceLinkGrant {
        cert,
        list: impostor_list,
        ak: None,
        chunks: 0,
    };
    assert!(matches!(
        wrong_key.verify(&new.public_key_bytes()),
        Err(GrantError::List(_))
    ));
}

#[clause("RCP-014-MUST-014")]
#[test]
fn dest_device_id_is_the_optional_eighth_header_element_inside_the_aad() {
    let base = CleartextHeader::new(
        1,
        0x01,
        PeerId([0xAB; 32]),
        [0xCD; 16],
        1_796_342_400,
        7,
        None,
    );
    let legacy = encode_header(&base).unwrap();
    assert_eq!(
        legacy[0], 0x87,
        "seven elements without the field: unchanged encoding"
    );
    let decoded = decode_header(&legacy).unwrap();
    assert_eq!(decoded.dest_device_id, None);

    let to_device = base.clone().with_dest_device([0x42; 32]);
    let bytes = encode_header(&to_device).unwrap();
    assert_eq!(bytes[0], 0x88, "eight elements with the field");
    assert_eq!(
        &bytes[legacy.len()..],
        [&[0x58, 0x20][..], &[0x42; 32]].concat()
    );
    let decoded = decode_header(&bytes).unwrap();
    assert_eq!(decoded.dest_device_id, Some([0x42; 32]));
    assert_eq!(decoded.dest_peer_id, PeerId([0xAB; 32]));
    // The header bytes are the AAD (RCP-001-MUST-007): moving the envelope to a sibling
    // changes them, so the tag fails before any trial decryption.
    let sibling = encode_header(&base.clone().with_dest_device([0x43; 32])).unwrap();
    assert_ne!(bytes, sibling);
    assert_ne!(bytes, legacy);
    // A receiver compares the field with its own id and discards what is not for it.
    let own = [0x43; 32];
    let for_me = |h: &CleartextHeader| h.dest_device_id.is_none_or(|d| d == own);
    assert!(!for_me(&decoded));
    assert!(for_me(&decode_header(&sibling).unwrap()));
    assert!(for_me(&decode_header(&legacy).unwrap()));
    // An explicit null eighth element decodes as absent; a wrong length is refused.
    let mut with_null = legacy.clone();
    with_null[0] = 0x88;
    with_null.push(0xf6);
    assert_eq!(decode_header(&with_null).unwrap().dest_device_id, None);
    let mut short = legacy.clone();
    short[0] = 0x88;
    short.extend([0x58, 0x1f]);
    short.extend([0x42; 31]);
    assert!(decode_header(&short).is_err());
}

#[clause("RCP-014-SHOULD-001")]
#[test]
fn dlv_sits_between_chain_and_flags_and_is_absent_when_unset() {
    let without = PayloadContent {
        body: vec![1],
        chain: 0,
        dlv: None,
        flags: MessageFlags(0),
        pad: vec![],
        seq: 1,
        ..PayloadContent::default()
    };
    let with = PayloadContent {
        dlv: Some(4),
        ..without.clone()
    };
    let keys = |p: &PayloadContent| {
        let mut buf = Vec::new();
        ciborium::into_writer(p, &mut buf).unwrap();
        let v: ciborium::Value = ciborium::from_reader(&buf[..]).unwrap();
        v.as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    // RCP-001 §3.3: the plaintext map carries no `pad` key (the padding is the §3.6 frame).
    assert_eq!(keys(&without), ["body", "chain", "flags", "seq"]);
    assert_eq!(keys(&with), ["body", "chain", "dlv", "flags", "seq"]);
    let mut buf = Vec::new();
    ciborium::into_writer(&with, &mut buf).unwrap();
    let back: PayloadContent = ciborium::from_reader(&buf[..]).unwrap();
    assert_eq!(back.dlv, Some(4));
    // A receiver whose list is newer answers with its list; the comparison is a plain one.
    let own_version = 5u64;
    assert!(back.dlv.is_some_and(|dlv| dlv < own_version));
}

// ── §8 per-device registration and revocation (device_register.json) ──────────

#[clause("RCP-014-MUST-053", "RCP-014-MUST-054")]
#[test]
fn the_device_register_message_and_signature_match_the_vector() {
    let v = vector("device_register.json");
    let ak = account(&v);
    let dk = device(&v, "dk2_secret");
    assert_eq!(
        hex::encode(dk.public_key_bytes()),
        str_at(&v, &["expected", "dk"])
    );
    assert_eq!(
        hex::encode(dk.device_id()),
        str_at(&v, &["expected", "device_id"])
    );
    assert_eq!(
        hex::encode(ak.peer_id()),
        str_at(&v, &["expected", "peer_id"])
    );
    let relay = RelayName::from_url(str_at(&v, &["input", "relay_url"])).unwrap();
    assert_eq!(relay.as_str(), str_at(&v, &["expected", "relay_name"]));
    let nonce = arr::<32>(&v, &["input", "nonce"]);
    let relay_key = arr::<32>(&v, &["input", "relay_key"]);

    let message = device_register_signable(
        ED25519,
        &ak.peer_id(),
        &dk.device_id(),
        &nonce,
        &relay,
        None,
    );
    assert_eq!(hex::encode(&message), str_at(&v, &["expected", "message"]));
    assert_eq!(&message[..26], b"RCP-014-device-register-v2");
    assert_eq!(
        message[26], ED25519,
        "the device key's alg follows the label"
    );
    let sig = sign_device_register(&dk, &ak.peer_id(), &nonce, &relay, None);
    assert_eq!(hex::encode(sig), str_at(&v, &["expected", "signature"]));
    let pinned = device_register_signable(
        ED25519,
        &ak.peer_id(),
        &dk.device_id(),
        &nonce,
        &relay,
        Some(&relay_key),
    );
    assert_eq!(
        hex::encode(&pinned),
        str_at(&v, &["expected", "pinned", "message"])
    );
    let pinned_sig = sign_device_register(&dk, &ak.peer_id(), &nonce, &relay, Some(&relay_key));
    assert_eq!(
        hex::encode(pinned_sig),
        str_at(&v, &["expected", "pinned", "signature"])
    );
    // The certificate sent with it.
    let cert = DeviceCertificate::sign(
        &ak,
        &dk.public_key_bytes(),
        u64_at(&v, &["input", "cert_created"]),
    );
    assert_eq!(
        hex::encode(cert.ak),
        str_at(&v, &["expected", "cert", "ak"])
    );
    assert_eq!(cert.created, u64_at(&v, &["expected", "cert", "created"]));
    assert_eq!(
        hex::encode(cert.sig),
        str_at(&v, &["expected", "cert", "sig"])
    );

    // What the relay checks (MUST-054): peer_id = SHA-256(cert.ak), device_id = hash of
    // pubkey, the certificate over the input built from its own view, and the signature over
    // its own nonce and name.
    assert_eq!(cert.peer_id(), ak.peer_id());
    cert.verify(&ak.peer_id()).unwrap();
    assert_eq!(
        hex::encode(cert.sig),
        str_at(&v, &["expected", "cert", "sig"])
    );
    assert_eq!(u64_at(&v, &["expected", "cert", "alg"]), 1);
    assert_eq!(u64_at(&v, &["expected", "cert", "dk_alg"]), 1);
    // RCP-014-MUST-054 (v0.7): an unknown alg is refused first; a known one the device did
    // not sign for fails the signature (the byte is in the message).
    assert_eq!(
        verify_device_register(
            0x02,
            &dk.public_key_bytes(),
            &ak.peer_id(),
            &dk.device_id(),
            &nonce,
            &relay,
            None,
            &sig,
        ),
        Err(rtci_chat_protocol::device::RegisterError::UnknownAlgorithm(
            0x02
        ))
    );
    assert_ne!(
        device_register_signable(0x02, &ak.peer_id(), &dk.device_id(), &nonce, &relay, None),
        message
    );
    verify_device_register(
        ED25519,
        &dk.public_key_bytes(),
        &ak.peer_id(),
        &dk.device_id(),
        &nonce,
        &relay,
        None,
        &sig,
    )
    .unwrap();
    verify_device_register(
        ED25519,
        &dk.public_key_bytes(),
        &ak.peer_id(),
        &dk.device_id(),
        &nonce,
        &relay,
        Some(&relay_key),
        &pinned_sig,
    )
    .unwrap();
    // Refused: a claimed device id that is not the key's hash; another relay's name; a
    // pinned key the signer did not pin; the unpinned signature for the pinned message.
    let other_relay = RelayName::parse("other.example:443").unwrap();
    let check =
        |device_id: [u8; 32], relay: &RelayName, pinned: Option<&[u8; 32]>, sig: &[u8; 64]| {
            verify_device_register(
                ED25519,
                &dk.public_key_bytes(),
                &ak.peer_id(),
                &device_id,
                &nonce,
                relay,
                pinned,
                sig,
            )
        };
    assert!(check(dk.provisional_peer_id(), &relay, None, &sig).is_err());
    assert!(check(dk.device_id(), &other_relay, None, &sig).is_err());
    assert!(check(dk.device_id(), &relay, Some(&relay_key), &sig).is_err());
    assert!(check(dk.device_id(), &relay, None, &pinned_sig).is_err());
    // A certificate from another account does not hash to peer_id.
    let impostor = IdentityKeyPair::from_secret_bytes(&[0x33; 32]);
    let forged = DeviceCertificate::sign(&impostor, &dk.public_key_bytes(), 1);
    assert!(forged.verify(&ak.peer_id()).is_err());
}

#[clause("RCP-014-MUST-062")]
#[test]
fn the_revocation_message_and_signature_match_the_vector() {
    let v = vector("device_register.json");
    let ak = account(&v);
    let dk = device(&v, "dk2_secret");
    let message = device_revoke_signable(&ak.peer_id(), &dk.device_id());
    assert_eq!(
        hex::encode(message),
        str_at(&v, &["expected", "revoke", "message"])
    );
    let sig = sign_device_revoke(&ak, &dk.device_id());
    assert_eq!(
        hex::encode(sig),
        str_at(&v, &["expected", "revoke", "signature"])
    );
    // The relay verifies under the account key of the socket's registration.
    verify_device_revoke(&ak.public_key_bytes(), &ak.peer_id(), &dk.device_id(), &sig).unwrap();
    // Only the account key can revoke: the device's own key, or another account's, cannot.
    let dk_sig = dk.sign(&message);
    assert!(
        verify_device_revoke(
            &ak.public_key_bytes(),
            &ak.peer_id(),
            &dk.device_id(),
            &dk_sig
        )
        .is_err()
    );
    let impostor = IdentityKeyPair::from_secret_bytes(&[0x33; 32]);
    let impostor_sig = sign_device_revoke(&impostor, &dk.device_id());
    assert!(
        verify_device_revoke(
            &ak.public_key_bytes(),
            &ak.peer_id(),
            &dk.device_id(),
            &impostor_sig
        )
        .is_err()
    );
    assert!(
        verify_device_revoke(
            &impostor.public_key_bytes(),
            &ak.peer_id(),
            &dk.device_id(),
            &impostor_sig
        )
        .is_err()
    );
    // The message carries no time: it is the same bytes whenever it is made.
    assert_eq!(message.len(), 24 + 32 + 32);
}

// ── §3.1 secret material is zeroized ──────────────────────────────────────────

#[clause("RCP-014-MUST-003")]
#[test]
fn every_secret_holding_type_is_zeroized_on_drop() {
    fn zeroizes<T: zeroize::Zeroize>() {}
    fn zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroizes::<DeviceKeyPair>();
    zeroizes_on_drop::<DeviceKeyPair>();
    zeroizes_on_drop::<DeviceX3dhKeyAgreement>();
    zeroizes_on_drop::<LinkSeed>();
    zeroizes_on_drop::<LinkSecret>();
    zeroizes_on_drop::<LinkPayload>();
    zeroizes_on_drop::<AccountKeySecret>();
    zeroizes_on_drop::<DeviceLinkGrant>();

    // In place: the bytes are gone after zeroize.
    let mut seed = LinkSeed([0x4c; 32]);
    seed.zeroize();
    assert_eq!(seed.0, [0; 32]);
    let mut ls = LinkSecret([0x4c; 32]);
    ls.zeroize();
    assert_eq!(ls.0, [0; 32]);
    let mut ak = AccountKeySecret([0x01; 32]);
    ak.zeroize();
    assert_eq!(ak.0, [0; 32]);
    let account = IdentityKeyPair::from_secret_bytes(&[0x01; 32]);
    let mut grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&account, &[0x02; 32], 1),
        list: DeviceList::first(&account, 1, d1(1)).unwrap(),
        ak: Some(AccountKeySecret(*account.secret_bytes())),
        chunks: 3,
    };
    grant.zeroize();
    assert_eq!(grant.ak, None);
    assert_eq!(grant.chunks, 0);
    // The secret-holding wire types never print their secret.
    assert_eq!(format!("{:?}", LinkSeed([1; 32])), "LinkSeed([redacted])");
    assert_eq!(
        format!("{:?}", LinkSecret([1; 32])),
        "LinkSecret([redacted])"
    );
    assert!(format!("{:?}", AccountKeySecret([1; 32])).contains("redacted"));
    // A device key restored from its secret is the same key.
    let dk = DeviceKeyPair::from_secret_bytes(&[0x02; 32]);
    assert_eq!(
        DeviceKeyPair::from_secret_bytes(&dk.secret_bytes()).device_id(),
        dk.device_id()
    );
}
