//! `spec-vectors`: regenerate the PNP-014 certificate, list and register vectors
//! (`specs/vectors/PNP-014/{device_certificate,device_list,device_list_merge,
//! device_list_mutual_removal,device_list_merge_limit,device_register}.json`), PNP-001's
//! register vector (`specs/vectors/PNP-001/relay_register.json`) and PNP-009's sender-key
//! and group-operation vectors (`specs/vectors/PNP-009/{sender_key_signing,
//! group_operation_signing}.json`).
//!
//! Every signing input is built here byte by byte from the layouts of PNP-014 §3.2, §3.3,
//! §8.1, §8.4, PNP-001 §10.7 and PNP-009 §5.5, §6.3 and signed with ed25519-dalek; the
//! implementation's objects (`DeviceCertificate`, `DeviceList`, `register_signable`,
//! `SenderKeyState`, `GroupOperation`, ...) are then asserted to reproduce the same bytes,
//! so a drift between the specification's layout and the code stops this command instead
//! of being written into the vectors. The inputs (seeds, times, labels) are those of
//! PNP-014 v0.1. The conformance tests (`crates/parolnet-conformance/tests/
//! pnp_014_multi_device.rs`, `pnp_001_registration.rs`, `pnp_009_sender_key.rs`,
//! `pnp_009_groups.rs`) reproduce every value from the inputs; this command is how the
//! files are made.
//!
//! ```text
//! cargo run --manifest-path xtask/Cargo.toml --features spec-vectors -- spec-vectors
//! ```

use anyhow::{Context, Result, ensure};
use ed25519_dalek::Signer as _;
use parolnet_crypto::device::{DeviceCertificate, DeviceKeyPair, device_id};
use parolnet_crypto::sender_key::SenderKeyState;
use parolnet_crypto::{ED25519, IdentityKeyPair};
use parolnet_protocol::address::PeerId;
use parolnet_protocol::device::{
    AccountLists, DeviceEntry, DeviceList, MergeOutcome, Outcome, Refusal,
    device_register_signable, device_revoke_signable, encode_device_certificate, fork_intersection,
    merge_entries, sign_device_register, sign_device_revoke,
};
use parolnet_protocol::group::{GroupId, GroupOpType, GroupOperation};
use parolnet_protocol::relay_auth::{RelayName, register_signable};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

const AK_SEED: [u8; 32] = [0x01; 32];
const DK1_SEED: [u8; 32] = [0x02; 32];
const DK2_SEED: [u8; 32] = [0x03; 32];
const DK3_SEED: [u8; 32] = [0x04; 32];
const CREATED: [u64; 4] = [1_796_342_400, 1_796_346_000, 1_796_349_600, 1_796_353_200];
const LABEL_1: &str = "Studio desktop";
const LABEL_3: &str = "Laptop";
const NONCE: [u8; 32] = [0x5a; 32];
const RELAY_KEY: [u8; 32] = [0x11; 32];
const RELAY_URL: &str = "wss://Parol.Social/ws";
const REGISTER_SECRET: [u8; 32] = [0x07; 32];

fn h(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}

fn ids(set: impl IntoIterator<Item = [u8; 32]>) -> Value {
    Value::Array(set.into_iter().map(|id| h(&id)).collect())
}

fn write(root: &Path, rel: &str, v: &Value) -> Result<()> {
    let path = root.join(rel);
    let mut text = serde_json::to_string_pretty(v)?;
    text.push('\n');
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {rel}");
    Ok(())
}

fn ak() -> IdentityKeyPair {
    IdentityKeyPair::from_secret_bytes(&AK_SEED)
}

fn dk(seed: &[u8; 32]) -> DeviceKeyPair {
    DeviceKeyPair::from_secret_bytes(seed)
}

/// D1: seed 0x02, "Studio desktop", link-capable.
fn d1() -> DeviceEntry {
    DeviceEntry::new(
        dk(&DK1_SEED).public_key_bytes(),
        Some(LABEL_1.into()),
        CREATED[0],
        true,
    )
}

/// D2: seed 0x03, no label, not link-capable.
fn d2() -> DeviceEntry {
    DeviceEntry::new(dk(&DK2_SEED).public_key_bytes(), None, CREATED[1], false)
}

/// D3: seed 0x04, "Laptop", link-capable, added at `added`.
fn d3(added: u64) -> DeviceEntry {
    DeviceEntry::new(
        dk(&DK3_SEED).public_key_bytes(),
        Some(LABEL_3.into()),
        added,
        true,
    )
}

// ── The layouts, written out (PNP-014 §3.2, §3.3, §8.1, §8.4; PNP-001 §10.7) ─────────────

/// `device_certificate_input` of §3.2, by hand.
fn cert_input_by_hand(peer_id: &[u8; 32], dk_pub: &[u8; 32], created: u64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"PNP-014-device-cert-v2");
    v.push(ED25519); // alg
    v.push(ED25519); // dk_alg
    v.extend_from_slice(peer_id);
    v.extend_from_slice(&device_id(dk_pub));
    v.extend_from_slice(dk_pub);
    v.extend_from_slice(&created.to_be_bytes());
    v
}

/// `device_list_signing_input` of §3.3, by hand, from the list's fields.
fn list_input_by_hand(list: &DeviceList) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"PNP-014-device-list-v2");
    v.push(list.alg);
    v.extend_from_slice(&list.peer_id);
    v.extend_from_slice(&list.version.to_be_bytes());
    v.extend_from_slice(&list.created.to_be_bytes());
    v.extend_from_slice(&list.prev_hash.unwrap_or([0u8; 32]));
    v.push(list.devices.len() as u8);
    for d in &list.devices {
        v.extend_from_slice(&d.id);
        v.push(d.alg);
        v.extend_from_slice(&d.dk);
        v.extend_from_slice(&d.added.to_be_bytes());
        v.push(u8::from(d.link) | (u8::from(d.pq) << 1));
        match &d.label {
            Some(l) => {
                v.push(l.len() as u8);
                v.extend_from_slice(l.as_bytes());
            }
            None => v.push(0),
        }
    }
    let sup = list.supersedes.as_deref().unwrap_or(&[]);
    v.push(sup.len() as u8);
    for s in sup {
        v.extend_from_slice(s);
    }
    v
}

fn push_name(v: &mut Vec<u8>, name: &str) {
    v.extend_from_slice(&(name.len() as u16).to_be_bytes());
    v.extend_from_slice(name.as_bytes());
}

/// `register_message` of PNP-001 §10.7, by hand.
fn register_by_hand(nonce: &[u8; 32], pinned: Option<&[u8; 32]>, name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"PNP-001-relay-register-v2");
    v.push(ED25519);
    v.extend_from_slice(nonce);
    v.push(u8::from(pinned.is_some()));
    v.extend_from_slice(pinned.unwrap_or(&[0u8; 32]));
    push_name(&mut v, name);
    v
}

/// `device_register_message` of §8.1, by hand.
fn device_register_by_hand(
    peer_id: &[u8; 32],
    device_id: &[u8; 32],
    nonce: &[u8; 32],
    pinned: Option<&[u8; 32]>,
    name: &str,
) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"PNP-014-device-register-v2");
    v.push(ED25519);
    v.extend_from_slice(peer_id);
    v.extend_from_slice(device_id);
    v.extend_from_slice(nonce);
    v.push(u8::from(pinned.is_some()));
    v.extend_from_slice(pinned.unwrap_or(&[0u8; 32]));
    push_name(&mut v, name);
    v
}

/// The signing input, signature, hash, devices and CBOR of a list, after checking that the
/// implementation's input is the layout's and that the list verifies.
fn list_object(ak: &IdentityKeyPair, list: &DeviceList, with_cbor: bool) -> Result<Value> {
    let input = list_input_by_hand(list);
    ensure!(
        input == list.signing_input()?,
        "the implementation's list signing input is not the layout of §3.3"
    );
    ensure!(
        list.sig == ak.signing_key.sign(&input).to_bytes(),
        "the list's signature is not the account key's over the layout's bytes"
    );
    list.verify(&ak.public_key_bytes())?;
    let mut o = json!({
        "input": h(&input),
        "sig": h(&list.sig),
        "hash": h(&Sha256::digest(&input)),
        "devices": ids(list.devices.iter().map(|d| d.id)),
    });
    if with_cbor {
        let cbor = list.to_cbor()?;
        ensure!(DeviceList::from_cbor(&cbor)? == *list);
        o["cbor"] = h(&cbor);
    }
    if let Some(p) = list.prev_hash {
        o["prev_hash"] = h(&p);
    }
    if let Some(s) = &list.supersedes {
        o["supersedes"] = ids(s.iter().copied());
    }
    Ok(o)
}

fn without<const N: usize>(mut o: Value, keys: [&str; N]) -> Value {
    for k in keys {
        o.as_object_mut().unwrap().remove(k);
    }
    o
}

fn common_list_input() -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("ak_secret".into(), h(&AK_SEED));
    m.insert("created_1".into(), json!(CREATED[0]));
    m.insert("created_2".into(), json!(CREATED[1]));
    m.insert("dk1_secret".into(), h(&DK1_SEED));
    m.insert("dk2_secret".into(), h(&DK2_SEED));
    m.insert("label_1".into(), json!(LABEL_1));
    m
}

pub fn run(root: &Path) -> Result<()> {
    device_certificate(root)?;
    device_list(root)?;
    device_list_merge(root)?;
    device_list_mutual_removal(root)?;
    device_list_merge_limit(root)?;
    device_register(root)?;
    relay_register(root)?;
    sender_key_signing(root)?;
    group_operation_signing(root)?;
    Ok(())
}

const SENDER_CHAIN_KEY: [u8; 32] = [0x21; 32];
const SENDER_SIGNING_SEED: [u8; 32] = [0x22; 32];
const SENDER_PEER_ID: [u8; 32] = [0x23; 32];
const GROUP_ADMIN_SEED: [u8; 32] = [0x31; 32];
const GROUP_ID: [u8; 32] = [0x32; 32];
const GROUP_MEMBER: [u8; 32] = [0x33; 32];

/// PNP-009 §5.5 / §5.6 (v0.4): two messages of one sender key chain, their signature
/// input `alg || chain_index_be || ciphertext` built by hand, and the distribution that
/// opens the chain (§5.2).
fn sender_key_signing(root: &Path) -> Result<()> {
    let mut sender = SenderKeyState::from_secrets(SENDER_CHAIN_KEY, &SENDER_SIGNING_SEED, 0)?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&SENDER_SIGNING_SEED);
    let public = signing_key.verifying_key().to_bytes();
    let dist = sender.create_distribution(SENDER_PEER_ID);
    ensure!(dist.alg == ED25519 && dist.signing_public_key == public);
    ensure!(dist.chain_index == 0 && dist.chain_key == SENDER_CHAIN_KEY);
    let plaintexts: [&[u8]; 2] = [b"hello group", b""];
    let mut messages = Vec::new();
    for (i, plaintext) in plaintexts.iter().enumerate() {
        let msg = sender.encrypt(plaintext)?;
        ensure!(msg.chain_index == i as u32 && msg.alg == ED25519);
        let mut by_hand = vec![ED25519];
        by_hand.extend_from_slice(&msg.chain_index.to_be_bytes());
        by_hand.extend_from_slice(&msg.ciphertext);
        ensure!(
            by_hand == SenderKeyState::message_signable(msg.alg, msg.chain_index, &msg.ciphertext)
        );
        let signature = signing_key.sign(&by_hand).to_bytes().to_vec();
        ensure!(signature == msg.signature);
        // Nonce: SHA-256(signing_public_key)[0..8] || chain_index_be (§5.4).
        let mut nonce = Sha256::digest(public)[..8].to_vec();
        nonce.extend_from_slice(&msg.chain_index.to_be_bytes());
        messages.push(json!({
            "plaintext": h(plaintext),
            "chain_index": msg.chain_index,
            "nonce": h(&nonce),
            "ciphertext": h(&msg.ciphertext),
            "alg": msg.alg,
            "signable": h(&by_hand),
            "signature": h(&signature),
        }));
    }
    // A receiver built from the distribution reads both.
    let mut receiver = SenderKeyState::from_distribution(&dist)?;
    let mut again = SenderKeyState::from_secrets(SENDER_CHAIN_KEY, &SENDER_SIGNING_SEED, 0)?;
    for plaintext in plaintexts {
        let msg = again.encrypt(plaintext)?;
        ensure!(receiver.decrypt(&msg)? == plaintext);
    }
    let v = json!({
        "clauses": ["PNP-009-MUST-010", "PNP-009-MUST-084"],
        "description": "Sender key chain (PNP-009 §5, v0.4). The sender holds the chain key `chain_key` and the Ed25519 signing key with seed `signing_seed`, at chain index 0; `distribution` is what it sends each member (§5.2, with `alg` 1 before the key). Each message is encrypted with ChaCha20-Poly1305 under the message key of its index and the nonce of §5.4, and signed over `signable` = alg || chain_index (4 bytes, big-endian) || ciphertext (§5.5, MUST-010; alg 0x01 = Ed25519, PNP-002 §12, MUST-084). Generated by `cargo xtask spec-vectors`.",
        "input": {
            "chain_key": h(&SENDER_CHAIN_KEY),
            "signing_seed": h(&SENDER_SIGNING_SEED),
            "sender_peer_id": h(&SENDER_PEER_ID),
            "chain_index": 0,
        },
        "expected": {
            "distribution": {
                "sender_peer_id": h(&dist.sender_peer_id),
                "chain_key": h(&dist.chain_key),
                "chain_index": dist.chain_index,
                "alg": dist.alg,
                "signing_public_key": h(&dist.signing_public_key),
            },
            "messages": messages,
        },
    });
    write(root, "specs/vectors/PNP-009/sender_key_signing.json", &v)
}

/// PNP-009 §6.2 / §6.3 (v0.4): a `remove_member` operation, its signed map built by hand
/// (`alg` before `admin_id`, `signature` empty) and the admin's signature.
fn group_operation_signing(root: &Path) -> Result<()> {
    let admin_key = ed25519_dalek::SigningKey::from_bytes(&GROUP_ADMIN_SEED);
    let admin_pub = admin_key.verifying_key().to_bytes();
    let admin = PeerId::from_public_key(&admin_pub);
    let mut op = GroupOperation {
        group_id: GroupId(GROUP_ID),
        version: 7,
        op: GroupOpType::RemoveMember {
            peer_id: PeerId(GROUP_MEMBER),
        },
        alg: ED25519,
        admin_peer_id: admin,
        signature: Vec::new(),
        timestamp: 0,
    };
    let mut by_hand = vec![0xA7];
    by_hand.extend_from_slice(b"\x68group_id\x58\x20");
    by_hand.extend_from_slice(&GROUP_ID);
    by_hand.extend_from_slice(b"\x67version\x07");
    by_hand.extend_from_slice(b"\x67op_type\x6dremove_member");
    by_hand.extend_from_slice(b"\x67payload\xa1\x67peer_id\x58\x20");
    by_hand.extend_from_slice(&GROUP_MEMBER);
    by_hand.extend_from_slice(b"\x63alg\x01");
    by_hand.extend_from_slice(b"\x68admin_id\x58\x20");
    by_hand.extend_from_slice(&admin.0);
    by_hand.extend_from_slice(b"\x69signature\x40");
    ensure!(op.signable_bytes() == by_hand);
    op.sign(&admin_key);
    ensure!(op.alg == ED25519);
    ensure!(op.signature == admin_key.sign(&by_hand).to_bytes().to_vec());
    op.verify_signature(&admin_pub)?;
    let v = json!({
        "clauses": ["PNP-009-MUST-020", "PNP-009-MUST-084"],
        "description": "Group operation (PNP-009 §6.2, §6.3, v0.4). The admin with Ed25519 seed `admin_seed` removes `member` from group `group_id` at version 7. `signable` is the CBOR of the §6.2 map (group_id, version, op_type, payload, alg, admin_id, signature) with `signature` a zero-length byte string (MUST-020); `alg` 0x01 = Ed25519 (PNP-002 §12, MUST-084) is under the signature. Generated by `cargo xtask spec-vectors`.",
        "input": {
            "admin_seed": h(&GROUP_ADMIN_SEED),
            "group_id": h(&GROUP_ID),
            "version": 7,
            "op_type": "remove_member",
            "member": h(&GROUP_MEMBER),
        },
        "expected": {
            "admin_public_key": h(&admin_pub),
            "admin_id": h(&admin.0),
            "alg": op.alg,
            "signable": h(&by_hand),
            "signature": h(&op.signature),
        },
    });
    write(
        root,
        "specs/vectors/PNP-009/group_operation_signing.json",
        &v,
    )
}

fn device_certificate(root: &Path) -> Result<()> {
    let ak = ak();
    let mut expected = json!({
        "ak_public": h(&ak.public_key_bytes()),
        "peer_id": h(&ak.peer_id()),
    });
    for (name, seed, created) in [
        ("device_1", DK1_SEED, CREATED[0]),
        ("device_2", DK2_SEED, CREATED[1]),
    ] {
        let dk = dk(&seed);
        let input = cert_input_by_hand(&ak.peer_id(), &dk.public_key_bytes(), created);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), created);
        ensure!(
            cert.signing_input().to_vec() == input,
            "{name}: certificate input"
        );
        ensure!(cert.sig == ak.signing_key.sign(&input).to_bytes());
        cert.verify(&ak.peer_id())?;
        expected[name] = json!({
            "alg": cert.alg,
            "dk_alg": cert.dk_alg,
            "dk": h(&dk.public_key_bytes()),
            "device_id": h(&dk.device_id()),
            "input": h(&input),
            "sig": h(&cert.sig),
            "cbor": h(&encode_device_certificate(&cert)?),
        });
    }
    let v = json!({
        "clause": "PNP-014-MUST-004",
        "description": "Device certificates (PNP-014 §3.2, v0.7). The account key AK (Ed25519 seed 0x01*32) signs label || alg || dk_alg || peer_id || device_id || dk || created (u64 big-endian) for the first device (created 2026-12-04T00:00:00Z) and for a second device certified an hour later; alg and dk_alg are 0x01 (Ed25519, PNP-002 §12). `cbor` is the certificate's wire form (keys alg, ak, dk_alg, dk, created, sig). Generated by `cargo xtask spec-vectors`.",
        "input": {
            "ak_secret": h(&AK_SEED),
            "created_1": CREATED[0],
            "created_2": CREATED[1],
            "dk1_secret": h(&DK1_SEED),
            "dk2_secret": h(&DK2_SEED),
        },
        "expected": expected,
    });
    write(root, "specs/vectors/PNP-014/device_certificate.json", &v)
}

fn device_list(root: &Path) -> Result<()> {
    let ak = ak();
    let v1 = DeviceList::first(&ak, CREATED[0], d1())?;
    let v2 = v1.adding(&ak, CREATED[1], d2())?;
    let mut version_2 = without(list_object(&ak, &v2, true)?, ["hash", "devices"]);
    version_2["entry_order"] = ids(v2.devices.iter().map(|d| d.id));
    let v = json!({
        "clauses": ["PNP-014-MUST-005", "PNP-014-MUST-006", "PNP-014-MUST-007"],
        "description": "Device lists (PNP-014 §3.3, v0.7). Version 1 holds the first device alone (link-capable, label \"Studio desktop\"); version 2 adds the second device (not link-capable, no label) and carries prev_hash = SHA-256 of version 1's signing input. `input` is the signing input (label || alg || peer_id || version || created || prev_hash || count || entries in ascending device_id order, each id || alg || dk || added || flags || label_len || label; then the supersedes count), `sig` the AK signature over it, `cbor` the DeviceList map with keys in the order shown in §3.3 (v 2, alg 1, each entry's alg 1). Neither list is a merge, so the signing input ends with a supersedes count of 0 and the CBOR has no `supersedes` key. `entry_order` is the ascending device_id order of version 2's entries. Generated by `cargo xtask spec-vectors`.",
        "input": Value::Object(common_list_input()),
        "expected": {
            "peer_id": h(&ak.peer_id()),
            "prev_hash_for_version_2": h(&v1.hash()?),
            "version_1": without(list_object(&ak, &v1, true)?, ["hash", "devices"]),
            "version_2": version_2,
        },
    });
    write(root, "specs/vectors/PNP-014/device_list.json", &v)
}

/// The parent of the fork vectors: version 2 of `device_list.json`.
fn parent_d1_d2(ak: &IdentityKeyPair) -> Result<DeviceList> {
    let v1 = DeviceList::first(ak, CREATED[0], d1())?;
    Ok(v1.adding(ak, CREATED[1], d2())?)
}

fn holder(ak: &IdentityKeyPair, lists: &[&DeviceList]) -> AccountLists {
    let mut held = AccountLists::new(ak.public_key_bytes());
    for l in lists {
        held.receive((*l).clone());
    }
    held
}

fn checking_receiver(
    ak: &IdentityKeyPair,
    held: &[&DeviceList],
    merge: &DeviceList,
) -> &'static str {
    match holder(ak, held).receive(merge.clone()) {
        Outcome::Accepted(_) => "accepted",
        Outcome::Refused(Refusal::MergeMismatch { .. }) | Outcome::Refused(Refusal::Invalid(_)) => {
            "refused"
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

fn device_list_merge(root: &Path) -> Result<()> {
    let ak = ak();
    let parent = parent_d1_d2(&ak)?;
    let a = parent.removing(&ak, CREATED[2], &d2().id)?;
    let b = parent.adding(&ak, CREATED[2], d3(CREATED[2]))?;
    let mut on_a = holder(&ak, &[&parent, &a]);
    let Outcome::ForkRecorded(fork) = on_a.receive(b.clone()) else {
        anyhow::bail!("branch B is a fork")
    };
    ensure!(fork.intersection == fork_intersection(&[a.clone(), b.clone()]));
    let MergeOutcome::Ready(plan) = on_a.plan_merge(&d1().id)? else {
        anyhow::bail!("an ordinary fork merges without the user")
    };
    let merge = plan.issue(&ak, CREATED[3])?;
    ensure!(checking_receiver(&ak, &[&parent, &a, &b], &merge) == "accepted");
    let mut input = common_list_input();
    input.insert("created_3".into(), json!(CREATED[2]));
    input.insert("created_4".into(), json!(CREATED[3]));
    input.insert("dk3_secret".into(), h(&DK3_SEED));
    input.insert("label_3".into(), json!(LABEL_3));
    let v = json!({
        "clauses": ["PNP-014-MUST-089", "PNP-014-MUST-090", "PNP-014-MUST-091", "PNP-014-MUST-092"],
        "description": "A fork and its merge (PNP-014 §5.6; lists in the v0.7 form with alg). The parent is version 2 of device_list.json ({D1, D2}; its signing-input hash is `parent_hash`). Branch A (version 3) removes D2; branch B (version 3, issued concurrently) adds D3 (seed 0x04*32, link-capable, label \"Laptop\") and still lists D2. `fork_intersection` is the set a receiver encrypts to while it holds both. The merge (version 4) is issued by the device that held branch A: devices = (parent ∩ A ∩ B) ∪ (A \\ parent) ∪ (B \\ parent) = {D1, D3} (D2 stays removed), prev_hash = hash of branch A, supersedes = the hashes of both branches in ascending order; its signing input ends with the supersedes count 2 and the two hashes. Generated by `cargo xtask spec-vectors`.",
        "input": Value::Object(input),
        "expected": {
            "peer_id": h(&ak.peer_id()),
            "parent_hash": h(&parent.hash()?),
            "parent_devices": ids(parent.device_ids()),
            "dk3_public": h(&dk(&DK3_SEED).public_key_bytes()),
            "device_id_3": h(&d3(0).id),
            "branch_a": list_object(&ak, &a, true)?,
            "branch_b": list_object(&ak, &b, true)?,
            "fork_intersection": ids(fork.intersection),
            "merge": without(list_object(&ak, &merge, true)?, ["hash"]),
        },
    });
    write(root, "specs/vectors/PNP-014/device_list_merge.json", &v)
}

fn device_list_mutual_removal(root: &Path) -> Result<()> {
    let ak = ak();
    let v1 = DeviceList::first(&ak, CREATED[0], d1())?;
    let parent = v1.adding(&ak, CREATED[1], d3(CREATED[1]))?;
    let a = parent.removing(&ak, CREATED[2], &d3(0).id)?;
    let b = parent.removing(&ak, CREATED[2], &d1().id)?;
    ensure!(fork_intersection(&[a.clone(), b.clone()]).is_empty());
    let on_d1 = holder(&ak, &[&parent, &a, &b]);
    let MergeOutcome::NeedsUserConfirmation {
        automatic,
        confirmed,
    } = on_d1.plan_merge(&d1().id)?
    else {
        anyhow::bail!("mutual removal needs the user")
    };
    ensure!(automatic.is_empty());
    let confirmed = confirmed.issue(&ak, CREATED[3])?;
    let refused = |devices: Vec<DeviceEntry>| -> Result<DeviceList> {
        Ok(DeviceList::issue(
            &ak,
            4,
            CREATED[3],
            Some(a.hash()?),
            confirmed.supersedes.clone(),
            devices,
        )?)
    };
    let adding_d3 = refused(vec![d3(CREATED[1])])?;
    let both = refused(vec![d1(), d3(CREATED[1])])?;
    let held = [&parent, &a, &b];
    let obj = |l: &DeviceList, with_cbor: bool, why: Option<&str>| -> Result<Value> {
        let mut o = without(list_object(&ak, l, with_cbor)?, ["hash"]);
        o["checking_receiver"] = json!(checking_receiver(&ak, &held, l));
        if let Some(w) = why {
            o["why"] = json!(w);
        }
        Ok(o)
    };
    let confirmed_o = obj(&confirmed, true, None)?;
    ensure!(confirmed_o["checking_receiver"] == "accepted");
    let adding_d3_o = obj(
        &adding_d3,
        false,
        Some("D3 is not on the branch prev_hash names"),
    )?;
    let both_o = obj(
        &both,
        false,
        Some("two devices added to the rule set; allowance (a) permits exactly one"),
    )?;
    ensure!(
        adding_d3_o["checking_receiver"] == "refused" && both_o["checking_receiver"] == "refused"
    );
    let mut input = serde_json::Map::new();
    input.insert("ak_secret".into(), h(&AK_SEED));
    for (i, c) in CREATED.iter().enumerate() {
        input.insert(format!("created_{}", i + 1), json!(c));
    }
    input.insert("dk1_secret".into(), h(&DK1_SEED));
    input.insert("dk3_secret".into(), h(&DK3_SEED));
    input.insert("label_1".into(), json!(LABEL_1));
    input.insert("label_3".into(), json!(LABEL_3));
    let v = json!({
        "clauses": ["PNP-014-MUST-089", "PNP-014-MUST-092", "PNP-014-MUST-093", "PNP-014-MUST-094"],
        "description": "Mutual removal (PNP-014 §5.6; lists in the v0.7 form with alg). The parent (version 2, prev_hash = hash of version 1 of device_list.json) holds two link-capable devices, D1 (\"Studio desktop\") and D3 (\"Laptop\", seed 0x04*32). D1 issues version 3 removing D3 (branch A); D3 concurrently issues version 3 removing D1 (branch B). `fork_intersection` is empty: a receiver holding both branches sends nothing new to the account and tells its user. `automatic_merge` is the set the rule of MUST-090 yields, (c ∩ A ∩ B) ∪ (A \\ c) ∪ (B \\ c) = {}, which has no link-capable device: `automatic_merge_issued` is false (MUST-093). `confirmed_merge_on_d1` is the version 4 list D1 issues after its user confirms keeping D1: {D1}, prev_hash = hash of branch A, supersedes = both branches ascending; a receiver that holds the parent and both branches accepts it under allowance (a) of MUST-092 (the rule set plus exactly one device that is link-capable on the prev_hash branch). `refused_merge_adding_d3` is a version 4 list from the same device with the same prev_hash whose devices are {D3}: D3 is not on branch A (the branch prev_hash names), so a checking receiver refuses it although the signature is valid. `refused_merge_both` ({D1, D3}) adds two devices and is refused too. Generated by `cargo xtask spec-vectors`.",
        "input": Value::Object(input),
        "expected": {
            "peer_id": h(&ak.peer_id()),
            "parent": without(list_object(&ak, &parent, false)?, []),
            "branch_a": list_object(&ak, &a, false)?,
            "branch_b": list_object(&ak, &b, false)?,
            "fork_intersection": ids([]),
            "automatic_merge": ids([]),
            "automatic_merge_issued": false,
            "confirmed_merge_on_d1": confirmed_o,
            "refused_merge_adding_d3": adding_d3_o,
            "refused_merge_both": both_o,
        },
    });
    write(
        root,
        "specs/vectors/PNP-014/device_list_mutual_removal.json",
        &v,
    )
}

fn device_list_merge_limit(root: &Path) -> Result<()> {
    let ak = ak();
    let parent = parent_d1_d2(&ak)?;
    let x_seeds: Vec<[u8; 32]> = (0x10u8..=0x13).map(|s| [s; 32]).collect();
    let y_seeds: Vec<[u8; 32]> = (0x20u8..=0x23).map(|s| [s; 32]).collect();
    let additions = |seeds: &[[u8; 32]], prefix: char| -> Vec<DeviceEntry> {
        seeds
            .iter()
            .enumerate()
            .map(|(i, s)| {
                DeviceEntry::new(
                    dk(s).public_key_bytes(),
                    Some(format!("{prefix}{}", i + 1)),
                    CREATED[2],
                    false,
                )
            })
            .collect()
    };
    let mut a_devices = parent.devices.clone();
    a_devices.extend(additions(&x_seeds, 'X'));
    let a = parent.next(&ak, CREATED[2], a_devices)?;
    let mut b_devices = parent.devices.clone();
    b_devices.extend(additions(&y_seeds, 'Y'));
    let b = parent.next(&ak, CREATED[2], b_devices)?;
    let rule_set: BTreeSet<[u8; 32]> = merge_entries(Some(&parent), &a, &[&b])
        .iter()
        .map(|d| d.id)
        .collect();
    ensure!(rule_set.len() == 10);
    let on_a = holder(&ak, &[&parent, &a, &b]);
    let MergeOutcome::OverLimit {
        kept, unattended, ..
    } = on_a.plan_merge(&d1().id)?
    else {
        anyhow::bail!("ten devices are over the limit")
    };
    ensure!(kept.iter().map(|d| d.id).collect::<BTreeSet<_>>() == parent.device_ids());
    let merge = unattended.issue(&ak, CREATED[3])?;
    let held = [&parent, &a, &b];
    ensure!(checking_receiver(&ak, &held, &merge) == "accepted");
    let mut without_d2 = merge.devices.clone();
    without_d2.retain(|d| d.id != d2().id);
    let drops_d2 = unattended.with_devices(without_d2).issue(&ak, CREATED[3])?;
    ensure!(checking_receiver(&ak, &held, &drops_d2) == "refused");
    // Nine devices: the rule set without its last id. No list may hold nine (MUST-005), so
    // it cannot be issued; its bytes are built and signed directly.
    let dropped = *rule_set.iter().next_back().unwrap();
    let mut nine: Vec<DeviceEntry> = a
        .devices
        .iter()
        .chain(b.devices.iter())
        .filter(|d| rule_set.contains(&d.id) && d.id != dropped)
        .cloned()
        .collect();
    nine.sort_by(|x, y| x.id.cmp(&y.id));
    nine.dedup_by(|x, y| x.id == y.id);
    ensure!(nine.len() == 9);
    let mut refused_nine = DeviceList {
        alg: ED25519,
        peer_id: ak.peer_id(),
        version: 4,
        created: CREATED[3],
        prev_hash: Some(a.hash()?),
        supersedes: merge.supersedes.clone(),
        devices: nine,
        sig: [0; 64],
    };
    let nine_input = list_input_by_hand(&refused_nine);
    ensure!(nine_input == refused_nine.signing_input()?);
    refused_nine.sig = ak.signing_key.sign(&nine_input).to_bytes();
    ensure!(refused_nine.validate().is_err());
    ensure!(checking_receiver(&ak, &held, &refused_nine) == "refused");

    let mut unattended_o = without(list_object(&ak, &merge, true)?, ["hash"]);
    unattended_o["checking_receiver"] = json!("accepted");
    let mut drops_o = without(
        list_object(&ak, &drops_d2, false)?,
        ["hash", "prev_hash", "supersedes"],
    );
    drops_o["checking_receiver"] = json!("refused");
    drops_o["why"] = json!("D2 is in c ∩ A ∩ B and must be kept");
    let nine_o = json!({
        "checking_receiver": "refused",
        "devices": ids(refused_nine.devices.iter().map(|d| d.id)),
        "input": h(&nine_input),
        "sig": h(&refused_nine.sig),
        "why": "more than 8 devices",
    });
    let mut input = common_list_input();
    input.remove("label_1");
    input.insert("created_3".into(), json!(CREATED[2]));
    input.insert("created_4".into(), json!(CREATED[3]));
    input.insert("x_secrets".into(), ids(x_seeds.iter().copied()));
    input.insert("y_secrets".into(), ids(y_seeds.iter().copied()));
    let v = json!({
        "clauses": ["PNP-014-MUST-092", "PNP-014-MUST-095"],
        "description": "A merge over the device limit (PNP-014 §5.6 rule 7; lists in the v0.7 form with alg). The parent (version 2, prev_hash = hash of version 1 of device_list.json) is {D1 link, D2}. Branch A (version 3, by D1) adds X1..X4 (seeds 0x10..0x13); branch B (version 3) adds Y1..Y4 (seeds 0x20..0x23); the rule-2 set (`rule_set`) has 10 devices. `unattended_merge_by_a_holder` is what the holder of branch A issues with no user: the parent's devices and A's additions (6 devices), B's additions dropped; a receiver holding the parent and both branches accepts it under allowance (b) of MUST-092 (at most 8, a subset of the rule set, every device of c ∩ A ∩ B kept). `refused_drops_d2` omits D2, which is in c ∩ A ∩ B: refused. `refused_nine` has 9 devices (the rule set without its last id): refused (MUST-005 already). Generated by `cargo xtask spec-vectors`.",
        "input": Value::Object(input),
        "expected": {
            "peer_id": h(&ak.peer_id()),
            "parent": without(list_object(&ak, &parent, false)?, ["sig"]),
            "branch_a": list_object(&ak, &a, false)?,
            "branch_b": list_object(&ak, &b, false)?,
            "rule_set": ids(rule_set.iter().copied()),
            "rule_set_size": rule_set.len(),
            "unattended_merge_by_a_holder": unattended_o,
            "refused_drops_d2": drops_o,
            "refused_nine": nine_o,
        },
    });
    write(
        root,
        "specs/vectors/PNP-014/device_list_merge_limit.json",
        &v,
    )
}

fn device_register(root: &Path) -> Result<()> {
    let ak = ak();
    let dk2 = dk(&DK2_SEED);
    let relay = RelayName::from_url(RELAY_URL)?;
    let peer_id = ak.peer_id();
    let device_id = dk2.device_id();
    let message = device_register_by_hand(&peer_id, &device_id, &NONCE, None, relay.as_str());
    ensure!(
        message == device_register_signable(ED25519, &peer_id, &device_id, &NONCE, &relay, None)
    );
    let signature = sign_device_register(&dk2, &peer_id, &NONCE, &relay, None);
    ensure!(signature == dk2.sign(&message));
    let pinned = device_register_by_hand(
        &peer_id,
        &device_id,
        &NONCE,
        Some(&RELAY_KEY),
        relay.as_str(),
    );
    ensure!(
        pinned
            == device_register_signable(
                ED25519,
                &peer_id,
                &device_id,
                &NONCE,
                &relay,
                Some(&RELAY_KEY)
            )
    );
    let pinned_sig = sign_device_register(&dk2, &peer_id, &NONCE, &relay, Some(&RELAY_KEY));
    let cert = DeviceCertificate::sign(&ak, &dk2.public_key_bytes(), CREATED[1]);
    ensure!(
        cert.signing_input().to_vec()
            == cert_input_by_hand(&peer_id, &dk2.public_key_bytes(), CREATED[1])
    );
    let mut revoke = Vec::new();
    revoke.extend_from_slice(b"PNP-014-device-revoke-v1");
    revoke.extend_from_slice(&peer_id);
    revoke.extend_from_slice(&device_id);
    ensure!(revoke == device_revoke_signable(&peer_id, &device_id));
    let revoke_sig = sign_device_revoke(&ak, &device_id);
    ensure!(revoke_sig == ak.signing_key.sign(&revoke).to_bytes());
    let v = json!({
        "clauses": ["PNP-014-MUST-053", "PNP-014-MUST-054", "PNP-014-MUST-062"],
        "description": "Per-device relay registration (PNP-014 §8.1, v0.7) and revocation (§8.4). The second device (DK2, seed 0x03*32) of the account AK (seed 0x01*32) answers the challenge `nonce` at `wss://Parol.Social/ws` (canonical name parol.social:443). `message` is the device register message (label || alg || peer_id || device_id || nonce || pin || relay_key || name_len || name; alg 0x01 = Ed25519, PNP-002 §12) and `signature` its DK2 signature; `pinned` is the same with the relay key 0x11*32 pinned. `cert` is what the client sends with it (§3.2: alg, ak, dk_alg, created, sig; dk is the frame's pubkey). `revoke` is the revocation of that device: label || peer_id || device_id, signed by AK (unchanged in v0.7). Generated by `cargo xtask spec-vectors`.",
        "input": {
            "ak_secret": h(&AK_SEED),
            "cert_created": CREATED[1],
            "dk2_secret": h(&DK2_SEED),
            "nonce": h(&NONCE),
            "relay_key": h(&RELAY_KEY),
            "relay_url": RELAY_URL,
        },
        "expected": {
            "peer_id": h(&peer_id),
            "device_id": h(&device_id),
            "dk": h(&dk2.public_key_bytes()),
            "relay_name": relay.as_str(),
            "message": h(&message),
            "signature": h(&signature),
            "pinned": { "message": h(&pinned), "signature": h(&pinned_sig) },
            "cert": {
                "alg": cert.alg,
                "ak": h(&cert.ak),
                "dk_alg": cert.dk_alg,
                "created": cert.created,
                "sig": h(&cert.sig),
            },
            "revoke": { "message": h(&revoke), "signature": h(&revoke_sig) },
        },
    });
    write(root, "specs/vectors/PNP-014/device_register.json", &v)
}

fn relay_register(root: &Path) -> Result<()> {
    let key = ed25519_dalek::SigningKey::from_bytes(&REGISTER_SECRET);
    let relay = RelayName::from_url(RELAY_URL)?;
    let message = register_by_hand(&NONCE, None, relay.as_str());
    ensure!(message == register_signable(ED25519, &NONCE, &relay, None));
    let pinned = register_by_hand(&NONCE, Some(&RELAY_KEY), relay.as_str());
    ensure!(pinned == register_signable(ED25519, &NONCE, &relay, Some(&RELAY_KEY)));
    let v = json!({
        "clauses": ["PNP-001-MUST-084", "PNP-001-MUST-085", "PNP-001-MUST-087"],
        "description": "Register answer (PNP-001 §10.7, v0.25). The client holds the Ed25519 secret key `secret_key`, opened its socket to `relay_url` and was sent the challenge `nonce`. `message` is the register message it signs (label || alg || nonce || pin || relay_key || name_len || name; alg 0x01 = Ed25519, PNP-002 §12) and `signature` its Ed25519 signature over it. `pinned` is the same answer from a client that pins the relay identity key `relay_key`. Generated by `cargo xtask spec-vectors`.",
        "input": {
            "secret_key": h(&REGISTER_SECRET),
            "nonce": h(&NONCE),
            "relay_url": RELAY_URL,
            "relay_key": h(&RELAY_KEY),
        },
        "expected": {
            "public_key": h(&key.verifying_key().to_bytes()),
            "relay_name": relay.as_str(),
            "message": h(&message),
            "signature": h(&key.sign(&message).to_bytes()),
            "pinned": {
                "message": h(&pinned),
                "signature": h(&key.sign(&pinned).to_bytes()),
            },
        },
    });
    write(root, "specs/vectors/PNP-001/relay_register.json", &v)
}
