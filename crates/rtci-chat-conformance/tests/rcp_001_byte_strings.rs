//! Byte fields on the wire are CBOR byte strings (major type 2), never arrays of integers.
//!
//! Every specification writes them `bstr` (RCP-001 §3.3 `body`; RCP-005 §3 `src`; RCP-007 §4
//! and §7 `call_id`, `file_id`, `sha256`; RCP-009 §5 to §9 `group_id`, `peer_id`,
//! `sender_peer_id`, `chain_key`, `signing_public_key`, `ciphertext`, `signature`; RCP-002 §8
//! the rotation payload; RCP-001 §10.2 the token's `epoch_id`; RCP-008 §4.1.1 the federation
//! messages' `sync_id`, `iblt`, `requested_digests`, `response_descriptors`, `signature`). serde writes a `Vec<u8>` or
//! a `[u8; N]` as an array unless the field says otherwise, which doubled the size of a text
//! in a RCP-014 device envelope (each byte of 24 or more is two bytes as an array element). Each wire struct is encoded here and
//! every named byte field checked; a walk over the whole value also refuses any array that
//! looks like bytes, so a byte field added later without `serde_bytes` fails too.

use ciborium::Value;
use rtci_chat_core::group_file::GroupFileChunk;
use rtci_chat_crypto::sender_key::{SenderKeyDistribution, SenderKeyMessage};
use rtci_chat_protocol::address::{BridgeAddress, PeerId};
use rtci_chat_protocol::envelope::PayloadContent;
use rtci_chat_protocol::federation::{
    Endorsement, FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint, ResponseDescriptor,
    SyncScope,
};
use rtci_chat_protocol::file::{FileAction, FileChunkHeader, FileControl, FileOffer};
use rtci_chat_protocol::gossip::{PeerAnnouncement, SenderBinding};
use rtci_chat_protocol::group::{
    GroupCallSignal, GroupCallSignalType, GroupId, GroupMember, GroupMetadataPayload, GroupOpType,
    GroupOperation, GroupRole,
};
use rtci_chat_protocol::identity_rotation::IdentityRotationPayload;
use rtci_chat_protocol::media::{CallSignalMessage, VideoConfig};
use rtci_chat_protocol::message::MessageFlags;
use rtci_chat_relay::tokens::Token;
use serde::Serialize;

fn cbor<T: Serialize>(v: &T) -> Value {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    ciborium::from_reader(out.as_slice()).unwrap()
}

/// No array of eight or more small integers anywhere in `v`: that is a byte field written as
/// an array.
fn no_byte_arrays(v: &Value, path: &str) {
    match v {
        Value::Array(items) => {
            let bytes_like = items.len() >= 8
                && items.iter().all(|i| {
                    matches!(i, Value::Integer(n) if i128::from(*n) >= 0 && i128::from(*n) <= 255)
                });
            assert!(!bytes_like, "{path}: a byte field encoded as an array");
            for (n, i) in items.iter().enumerate() {
                no_byte_arrays(i, &format!("{path}[{n}]"));
            }
        }
        Value::Map(entries) => {
            for (k, val) in entries {
                let key = k.as_text().map_or_else(|| format!("{k:?}"), str::to_owned);
                no_byte_arrays(val, &format!("{path}.{key}"));
            }
        }
        Value::Tag(_, inner) => no_byte_arrays(inner, path),
        _ => {}
    }
}

/// The field at `path` (map keys, through externally tagged enum maps) is a byte string of
/// `len` bytes.
fn bytes_at(v: &Value, path: &[&str], len: usize) {
    let mut cur = v;
    for key in path {
        let Value::Map(entries) = cur else {
            panic!("{path:?}: not a map at {key}")
        };
        cur = entries
            .iter()
            .find(|(k, _)| k.as_text() == Some(*key))
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("{path:?}: no {key}"));
    }
    match cur {
        Value::Bytes(b) => assert_eq!(b.len(), len, "{path:?}"),
        other => panic!("{path:?}: major type 2 expected, got {other:?}"),
    }
}

fn check<T: Serialize>(what: &str, v: &T, fields: &[(&[&str], usize)]) {
    let value = cbor(v);
    no_byte_arrays(&value, what);
    for (path, len) in fields {
        bytes_at(&value, path, *len);
    }
}

#[test]
fn every_byte_field_of_the_wire_structs_is_a_cbor_byte_string() {
    let peer = PeerId([0x31; 32]);
    let group = GroupId([0x32; 32]);

    // RCP-001 §3.3: the plaintext map of a device envelope (RCP-014 §4.6).
    check(
        "PayloadContent",
        &PayloadContent {
            body: b"a text of thirty-one bytes, ok!".to_vec(),
            chain: 0,
            dlv: Some(3),
            flags: MessageFlags::default(),
            pad: Vec::new(),
            seq: 1,
            ..PayloadContent::default()
        },
        &[(&["body"], 31)],
    );

    // RCP-005.
    check(
        "PeerAnnouncement",
        &PeerAnnouncement {
            peer_id: peer,
            addrs: vec!["127.0.0.1:1".into()],
        },
        &[(&["peer_id"], 32)],
    );
    check(
        "SenderBinding",
        &SenderBinding {
            sender: peer,
            sender_pubkey: vec![1; 32],
            body: vec![2; 40],
        },
        &[(&["sender"], 32), (&["sender_pubkey"], 32), (&["body"], 40)],
    );

    // RCP-007: call signals and file transfer.
    check(
        "CallSignalMessage::Offer",
        &CallSignalMessage::Offer {
            call_id: [0x41; 16],
            sdp: "v=0".into(),
        },
        &[(&["Offer", "call_id"], 16)],
    );
    check(
        "CallSignalMessage::ScreenShareStart",
        &CallSignalMessage::ScreenShareStart {
            call_id: [0x42; 16],
            config: VideoConfig::default(),
        },
        &[(&["ScreenShareStart", "call_id"], 16)],
    );
    check(
        "CallSignalMessage::Hangup",
        &CallSignalMessage::Hangup {
            call_id: [0x43; 16],
        },
        &[(&["Hangup", "call_id"], 16)],
    );
    check(
        "FileOffer",
        &FileOffer {
            file_id: [0x51; 16],
            file_name: "a.txt".into(),
            file_size: 10,
            chunk_size: 4096,
            sha256: [0x52; 32],
            mime_type: None,
        },
        &[(&["file_id"], 16), (&["sha256"], 32)],
    );
    check(
        "FileChunkHeader",
        &FileChunkHeader {
            file_id: [0x53; 16],
            chunk_index: 0,
            chunk_size: 10,
            is_last: true,
        },
        &[(&["file_id"], 16)],
    );
    check(
        "FileControl",
        &FileControl {
            file_id: [0x54; 16],
            action: FileAction::Accept,
            resume_from: None,
        },
        &[(&["file_id"], 16)],
    );

    // RCP-009: groups, sender keys, group calls and files.
    check(
        "GroupOperation",
        &GroupOperation {
            group_id: group,
            version: 1,
            op: GroupOpType::AddMember { peer_id: peer },
            alg: rtci_chat_crypto::ED25519,
            admin_peer_id: peer,
            signature: vec![0x61; 64],
            timestamp: 0,
        },
        &[
            (&["group_id"], 32),
            (&["admin_peer_id"], 32),
            (&["signature"], 64),
            (&["op", "AddMember", "peer_id"], 32),
        ],
    );
    check(
        "GroupMetadataPayload",
        &GroupMetadataPayload {
            group_id: group,
            version: 1,
            name: "g".into(),
            members: vec![GroupMember {
                peer_id: peer,
                role: GroupRole::Admin,
                joined_at: 0,
            }],
            created_by: peer,
            created_at: 0,
            max_members: 8,
        },
        &[(&["group_id"], 32), (&["created_by"], 32)],
    );
    check(
        "GroupCallSignal",
        &GroupCallSignal {
            group_id: group,
            call_id: [0x62; 16],
            signal: GroupCallSignalType::Invite { sdp: "v=0".into() },
        },
        &[(&["group_id"], 32), (&["call_id"], 16)],
    );
    check(
        "GroupFileChunk",
        &GroupFileChunk {
            file_id: [0x63; 16],
            chunk_index: 0,
            data: vec![0x64; 100],
        },
        &[(&["file_id"], 16), (&["data"], 100)],
    );
    check(
        "SenderKeyDistribution",
        &SenderKeyDistribution {
            sender_peer_id: [0x71; 32],
            chain_key: [0x72; 32],
            chain_index: 0,
            alg: rtci_chat_crypto::ED25519,
            signing_public_key: [0x73; 32],
        },
        &[
            (&["sender_peer_id"], 32),
            (&["chain_key"], 32),
            (&["signing_public_key"], 32),
        ],
    );
    check(
        "SenderKeyMessage",
        &SenderKeyMessage {
            chain_index: 0,
            ciphertext: vec![0x74; 50],
            alg: rtci_chat_crypto::ED25519,
            signature: vec![0x75; 64],
        },
        &[(&["ciphertext"], 50), (&["signature"], 64)],
    );

    // RCP-002 §8: the identity rotation payload.
    check(
        "IdentityRotationPayload",
        &IdentityRotationPayload {
            alg: 1,
            old_peer_id: [0x81; 32],
            new_peer_id: [0x82; 32],
            new_ed25519_pub: [0x83; 32],
            rotated_at: 1,
            grace_expires_at: 2,
            signature: vec![0x84; 64],
        },
        &[
            (&["old_peer_id"], 32),
            (&["new_peer_id"], 32),
            (&["new_ed25519_pub"], 32),
            (&["signature"], 64),
        ],
    );

    // A bridge line's pinned fingerprint.
    let mut bridge = BridgeAddress::new("example.org".into(), 443);
    bridge.fingerprint = Some([0x91; 32]);
    check("BridgeAddress", &bridge, &[(&["fingerprint"], 32)]);

    // RCP-001 §10.2: the Privacy Pass token of an outer relay frame. `epoch_id` is `bstr(4)`,
    // too short for the array walk above to notice: named here.
    let token = Token {
        epoch_id: [0x0e, 0x90, 0x00, 0x01],
        nonce: vec![0x4e; 32],
        evaluation: vec![0xe7; 32],
    };
    check(
        "Token",
        &token,
        &[(&["epoch_id"], 4), (&["nonce"], 32), (&["evaluation"], 32)],
    );
    let mut out = Vec::new();
    ciborium::into_writer(&token, &mut out).unwrap();
    let back: Token = ciborium::from_reader(out.as_slice()).unwrap();
    assert_eq!(back.epoch_id, token.epoch_id);

    // RCP-008 §4.1.1: the federation messages. Each requested digest is `bstr .size 32`.
    let sync = FederationSync {
        sync_id: [0x51; 16],
        since_timestamp: 1_700_000_000,
        iblt: vec![0x52; 64],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: Some(vec![[0x53; 32], [0x54; 32]]),
        response_descriptors: Some(vec![ResponseDescriptor {
            descriptor: vec![0x55; 40],
            endorsements: vec![Endorsement {
                alg: rtci_chat_crypto::ED25519,
                authority_pubkey: [0x58; 32],
                signature: [0x59; 64],
            }],
        }]),
        timestamp: 1_700_000_100,
        alg: rtci_chat_crypto::ED25519,
        signature: [0x56; 64],
    };
    check(
        "FederationSync",
        &sync,
        &[(&["sync_id"], 16), (&["iblt"], 64), (&["signature"], 64)],
    );
    let Value::Map(entries) = cbor(&sync) else {
        panic!("FederationSync is not a map")
    };
    let list = |key: &str| {
        let (_, list) = entries
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .unwrap_or_else(|| panic!("no {key}"));
        let Value::Array(items) = list else {
            panic!("{key}: array expected, got {list:?}")
        };
        items.clone()
    };
    for item in list("requested_digests") {
        match item {
            Value::Bytes(b) => assert_eq!(b.len(), 32, "requested_digests"),
            other => panic!("requested_digests: major type 2 expected, got {other:?}"),
        }
    }
    // RCP-008-MUST-108: each response entry is a map; its descriptor and the
    // endorsements' fields are byte strings (RCP-008-MUST-103).
    for item in list("response_descriptors") {
        bytes_at(&item, &["descriptor"], 40);
        let Value::Map(fields) = &item else {
            panic!("response_descriptors entry: map expected, got {item:?}")
        };
        let (_, ends) = fields
            .iter()
            .find(|(k, _)| k.as_text() == Some("endorsements"))
            .expect("endorsements");
        let Value::Array(ends) = ends else {
            panic!("endorsements: array expected")
        };
        for e in ends {
            bytes_at(e, &["authority_pubkey"], 32);
            bytes_at(e, &["signature"], 64);
        }
    }
    check(
        "FederationHeartbeat",
        &FederationHeartbeat {
            counter: 1,
            load_hint: LoadHint::default(),
            flags: HeartbeatFlags::empty(),
            timestamp: 1_700_000_000,
            alg: rtci_chat_crypto::ED25519,
            signature: [0x57; 64],
        },
        &[(&["signature"], 64)],
    );
}

/// The doubling this fixes: a device envelope's plaintext map grows by one byte per byte of
/// body (plus the fixed head), whatever the bytes are.
#[test]
fn a_text_body_costs_one_byte_per_byte_in_the_plaintext_map() {
    let map = |body: &[u8]| {
        let mut out = Vec::new();
        ciborium::into_writer(
            &PayloadContent {
                body: body.to_vec(),
                chain: 0,
                dlv: Some(3),
                flags: MessageFlags::default(),
                pad: Vec::new(),
                seq: 0,
                ..PayloadContent::default()
            },
            &mut out,
        )
        .unwrap();
        out.len()
    };
    assert_eq!(map(&[b'a'; 1300]) - map(&[b'a'; 300]), 1000);
    assert_eq!(map(&[0xff; 1300]), map(&[b'a'; 1300]));
    // Round trip.
    let mut out = Vec::new();
    let pc = PayloadContent {
        body: "héllo".as_bytes().to_vec(),
        chain: 7,
        dlv: None,
        flags: MessageFlags::default(),
        pad: Vec::new(),
        seq: 9,
        ..PayloadContent::default()
    };
    ciborium::into_writer(&pc, &mut out).unwrap();
    let back: PayloadContent = ciborium::from_reader(out.as_slice()).unwrap();
    assert_eq!(back.body, pc.body);
}
