//! RCP-008 conformance — the federation link end to end, in process: two
//! relays' receivers (`rtci_chat_relay_server::federation::FederationEndpoint`,
//! what the relay binary runs behind `/federation/v1`) exchange the frames
//! they would send each other over the WebSocket, and the directory rules of
//! §6 are checked on what each stores. The relay binary itself is exercised on
//! loopback by `crates/rtci-chat-relay-server/tests/federation_link.rs`.

use ed25519_dalek::SigningKey;
use rtci_chat_clause::clause;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::federation::{
    FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint,
};
use rtci_chat_relay::PeerState;
use rtci_chat_relay::authority::{AuthorityEndorsement, EndorsedDescriptor};
use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory, Resolution};
use rtci_chat_relay::federation_codec::{
    CLOSE_DUP_PEER, CLOSE_NORMAL, CLOSE_RATE_LIMIT, FederationFrame, decode_frame, encode_frame,
};
use rtci_chat_relay_server::federation::FederationEndpoint;

const NOW: u64 = 1_800_000_000;

fn sk(seed: u8) -> SigningKey {
    let mut s = [0u8; 32];
    s[0] = seed;
    SigningKey::from_bytes(&s)
}

fn pk(seed: u8) -> [u8; 32] {
    sk(seed).verifying_key().to_bytes()
}

fn descriptor(relay_seed: u8, addr: &str, ts: u64) -> RelayDescriptor {
    let relay = sk(relay_seed);
    let identity_key = relay.verifying_key().to_bytes();
    RelayDirectory::create_descriptor(
        PeerId::from_public_key(&identity_key),
        identity_key,
        [relay_seed; 32],
        addr.parse().unwrap(),
        1,
        3600,
        ts,
        &relay,
    )
}

fn endorsed(relay_seed: u8, addr: &str, authorities: &[u8]) -> EndorsedDescriptor {
    let d = descriptor(relay_seed, addr, NOW - 60);
    EndorsedDescriptor {
        endorsements: authorities
            .iter()
            .map(|a| AuthorityEndorsement::sign(&d, &sk(*a)))
            .collect(),
        descriptor: d,
    }
}

/// Relays A (key 1) and B (key 2), each with the other configured as a
/// federation peer and authority 9 trusted at threshold 1.
fn pair() -> (FederationEndpoint, FederationEndpoint) {
    let mut seq_a = 0u8;
    let mut seq_b = 100u8;
    let a = FederationEndpoint::new(sk(1), vec![pk(2)], vec![pk(9)], 1).with_sync_id_source(
        move || {
            seq_a += 1;
            [seq_a; 16]
        },
    );
    let b = FederationEndpoint::new(sk(2), vec![pk(1)], vec![pk(9)], 1).with_sync_id_source(
        move || {
            seq_b += 1;
            [seq_b; 16]
        },
    );
    (a, b)
}

fn sync_of(bytes: &[u8]) -> FederationSync {
    match decode_frame(bytes).unwrap() {
        FederationFrame::Sync(s) => s,
        other => panic!("not a sync: {other:?}"),
    }
}

/// MUST-081: the initiator's first frame is a `FederationSync`; the responder
/// answers with its own before either side is ACTIVE, and after the exchange
/// both are. MUST-009 / MUST-108: a relay returns, for the digests asked, the
/// descriptors it holds with their endorsements and nothing it holds without a
/// valid endorsement. MUST-109: the receiver stores a returned descriptor with
/// its endorsements only after MUST-027 passes. MUST-007 / MUST-113: every
/// frame is signed under `alg` Ed25519 by the sender's relay key.
#[clause(
    "RCP-008-MUST-081",
    "RCP-008-MUST-009",
    "RCP-008-MUST-108",
    "RCP-008-MUST-109",
    "RCP-008-MUST-007",
    "RCP-008-MUST-113",
    "RCP-008-MUST-023"
)]
#[test]
fn two_relays_reconcile_over_a_federation_link() {
    let (mut a, mut b) = pair();
    let mut dir_a = RelayDirectory::new();
    let mut dir_b = RelayDirectory::new();
    let only_a = endorsed(11, "198.51.100.11:443", &[9]);
    let only_b = endorsed(12, "198.51.100.12:443", &[9]);
    let both = endorsed(13, "198.51.100.13:443", &[9]);
    let unendorsed = endorsed(14, "198.51.100.14:443", &[]);
    for e in [&only_a, &both, &unendorsed] {
        assert!(dir_a.insert_resolved(e.clone()).stored());
    }
    for e in [&only_b, &both] {
        assert!(dir_b.insert_resolved(e.clone()).stored());
    }

    let link_ab = a.open_link();
    let link_ba = b.open_link();
    let first = a.initial_sync(link_ab, &dir_a, NOW);
    let s = sync_of(&first);
    assert_eq!(s.alg, rtci_chat_crypto::ED25519);
    assert!(s.verify(&pk(1)).unwrap());
    assert!(
        rtci_chat_mesh::sync::Iblt::from_bytes(&s.iblt).is_ok(),
        "MUST-023"
    );

    // B answers before it is ACTIVE; after answering it is (MUST-081).
    let h = b.handle_frame(link_ba, &mut dir_b, &first, NOW);
    assert_eq!(h.peer, Some(a.our_peer_id()));
    assert!(h.close.is_none(), "{h:?}");
    assert_eq!(h.replies.len(), 1);
    let reply = sync_of(&h.replies[0]);
    assert!(reply.verify(&pk(2)).unwrap());
    let mut asked = reply.requested_digests.clone().unwrap();
    asked.sort();
    let mut expect = vec![only_a.descriptor.digest(), unendorsed.descriptor.digest()];
    expect.sort();
    assert_eq!(asked, expect, "what A has and B lacks, from the IBLTs");
    assert_eq!(
        b.manager().peer(&a.our_peer_id()).unwrap().state,
        PeerState::Active
    );

    // A returns the endorsed one, not the unendorsed one (MUST-108), and asks for only_b.
    let h = a.handle_frame(link_ab, &mut dir_a, &h.replies[0], NOW);
    assert!(h.close.is_none(), "{h:?}");
    let reply = sync_of(&h.replies[0]);
    let responses = reply.response_descriptors.clone().unwrap();
    assert_eq!(
        responses.len(),
        1,
        "MUST-009: nothing fabricated, nothing unendorsed"
    );
    assert_eq!(responses[0].digest(), only_a.descriptor.digest());
    assert_eq!(responses[0].endorsements.len(), 1);
    assert_eq!(
        reply.requested_digests,
        Some(vec![only_b.descriptor.digest()])
    );
    assert_eq!(
        a.manager().peer(&b.our_peer_id()).unwrap().state,
        PeerState::Active
    );

    // B stores only_a with its endorsement (MUST-109) and returns only_b.
    let h = b.handle_frame(link_ba, &mut dir_b, &h.replies[0], NOW);
    assert!(h.close.is_none(), "{h:?}");
    let ingest = h.ingest.as_ref().unwrap();
    assert_eq!((ingest.stored, ingest.refused.len()), (1, 0));
    assert_eq!(
        dir_b
            .endorsed(&only_a.descriptor.peer_id)
            .unwrap()
            .endorsements,
        only_a.endorsements
    );
    let reply = sync_of(&h.replies[0]);
    assert_eq!(
        reply.response_descriptors.as_ref().unwrap()[0].digest(),
        only_b.descriptor.digest()
    );

    // A stores only_b; the exchange ends.
    let h = a.handle_frame(link_ab, &mut dir_a, &h.replies[0], NOW);
    assert!(h.close.is_none(), "{h:?}");
    assert_eq!(h.ingest.as_ref().unwrap().stored, 1);
    assert!(h.replies.is_empty());
    assert_eq!(
        dir_a
            .endorsed(&only_b.descriptor.peer_id)
            .unwrap()
            .endorsements,
        only_b.endorsements
    );
    assert!(dir_b.lookup_addr(&unendorsed.descriptor.peer_id).is_none());
}

/// MUST-109 / MUST-028 / MUST-029: a returned descriptor whose endorsement is
/// not a trusted authority's, or is for another descriptor, is dropped and
/// counted against the peer that returned it; the others in the same message
/// are stored.
#[clause("RCP-008-MUST-109", "RCP-008-MUST-028", "RCP-008-MUST-029")]
#[test]
fn a_returned_descriptor_without_a_valid_endorsement_is_dropped_and_counted() {
    let (mut a, mut b) = pair();
    let mut dir_a = RelayDirectory::new();
    let mut dir_b = RelayDirectory::new();
    let good = endorsed(11, "198.51.100.11:443", &[9]);
    let foreign = endorsed(12, "198.51.100.12:443", &[8]);
    let mut wrong = endorsed(13, "198.51.100.13:443", &[9]);
    wrong.endorsements = endorsed(14, "198.51.100.14:443", &[9]).endorsements;
    // A holds them with their endorsements as given (a relay that misbehaves).
    dir_a.insert_resolved(good.clone());
    dir_a.insert_resolved(foreign.clone());
    dir_a.insert_resolved(wrong.clone());
    let link_ab = a.open_link();
    let link_ba = b.open_link();
    let first = a.initial_sync(link_ab, &dir_a, NOW);
    let h = b.handle_frame(link_ba, &mut dir_b, &first, NOW);
    let asked = sync_of(&h.replies[0]).requested_digests.unwrap();
    assert_eq!(asked.len(), 3);
    // A's answer: `response_entries` already keeps the bad ones out (MUST-108), so
    // craft what a misbehaving A would send: all three entries.
    let reply = sync_of(&h.replies[0]);
    let entries: Vec<_> = [&good, &foreign, &wrong]
        .iter()
        .map(|e| e.to_response_entry())
        .collect();
    let mut answer = FederationSync {
        sync_id: [0x77; 16],
        since_timestamp: 0,
        iblt: reply.iblt.clone(),
        scope: reply.scope,
        requested_digests: Some(Vec::new()),
        response_descriptors: Some(entries),
        timestamp: NOW,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    answer.sign(&sk(1)).unwrap();
    let bytes = encode_frame(&FederationFrame::Sync(answer)).unwrap();
    let score_before = dir_b.reputation(&a.our_peer_id()).unwrap().score;
    let h = b.handle_frame(link_ba, &mut dir_b, &bytes, NOW + 1);
    assert!(h.close.is_none(), "{h:?}");
    let ingest = h.ingest.as_ref().unwrap();
    assert_eq!(ingest.valid, vec![good.descriptor.digest()]);
    assert_eq!(ingest.stored, 1);
    assert_eq!(ingest.refused.len(), 2);
    assert!(dir_b.lookup_addr(&good.descriptor.peer_id).is_some());
    assert!(dir_b.lookup_addr(&foreign.descriptor.peer_id).is_none());
    assert!(dir_b.lookup_addr(&wrong.descriptor.peer_id).is_none());
    // Two invalid against one valid: the peer's score went down (MUST-029).
    assert!(dir_b.reputation(&a.our_peer_id()).unwrap().score < score_before);
}

/// MUST-007 / MUST-113: a sync not signed by a configured peer's key, or
/// with an unknown `alg` even under that key, closes the link before anything
/// is processed. MUST-006 / MUST-008: a replayed `sync_id` or a timestamp
/// outside ±300 s drops the message and counts a replay observation.
#[clause(
    "RCP-008-MUST-007",
    "RCP-008-MUST-113",
    "RCP-008-MUST-006",
    "RCP-008-MUST-008"
)]
#[test]
fn signature_alg_replay_and_window_checks() {
    let (mut a, mut b) = pair();
    let dir_a = RelayDirectory::new();
    let mut dir_b = RelayDirectory::new();
    let la = a.open_link();
    let frame = a.initial_sync(la, &dir_a, NOW);

    // A stranger's signature.
    let mut stranger = FederationEndpoint::new(sk(7), vec![pk(2)], vec![pk(9)], 1);
    let ls = stranger.open_link();
    let foreign = stranger.initial_sync(ls, &RelayDirectory::new(), NOW);
    let lb = b.open_link();
    let h = b.handle_frame(lb, &mut dir_b, &foreign, NOW);
    assert_eq!(h.close.map(|c| c.0), Some(CLOSE_NORMAL));
    assert!(h.peer.is_none() && h.replies.is_empty());
    assert_eq!(b.manager().known_peer_count(), 0);

    // The configured key with an unknown alg, re-signed under it.
    let mut s = sync_of(&frame);
    s.alg = 0x02;
    s.signature = ed25519_dalek::Signer::sign(&sk(1), &s.signable_bytes().unwrap()).to_bytes();
    let lb = b.open_link();
    let h = b.handle_frame(
        lb,
        &mut dir_b,
        &encode_frame(&FederationFrame::Sync(s)).unwrap(),
        NOW,
    );
    assert_eq!(
        h.close,
        Some((CLOSE_NORMAL, "unknown algorithm identifier"))
    );
    assert!(h.peer.is_none());

    // Outside the window: dropped, counted, the link open.
    let lb = b.open_link();
    let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 301);
    assert!(h.close.is_none() && h.replies.is_empty());
    assert!(h.dropped.is_some());
    assert!(dir_b.reputation(&a.our_peer_id()).unwrap().score < 0.5);
    // In the window: answered. The same sync_id again: dropped as a replay.
    let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 1);
    assert_eq!(h.replies.len(), 1);
    let before = dir_b.reputation(&a.our_peer_id()).unwrap().score;
    let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 2);
    assert!(h.close.is_none() && h.replies.is_empty());
    assert!(h.dropped.is_some());
    assert!(dir_b.reputation(&a.our_peer_id()).unwrap().score < before);
}

/// MUST-083 / MUST-084: one link per peer; the newer is closed with 4000; a
/// close moves the peer to IDLE, after which it links again. MUST-022: the
/// eleventh sync initiation within an hour closes with 4001.
#[clause("RCP-008-MUST-083", "RCP-008-MUST-084", "RCP-008-MUST-022")]
#[test]
fn one_link_per_peer_and_the_initiation_budget() {
    let (mut a, mut b) = pair();
    let dir_a = RelayDirectory::new();
    let mut dir_b = RelayDirectory::new();
    let la = a.open_link();
    let lb1 = b.open_link();
    assert!(
        b.handle_frame(lb1, &mut dir_b, &a.initial_sync(la, &dir_a, NOW), NOW)
            .close
            .is_none()
    );
    let la2 = a.open_link();
    let lb2 = b.open_link();
    let h = b.handle_frame(lb2, &mut dir_b, &a.initial_sync(la2, &dir_a, NOW), NOW);
    assert_eq!(h.close.map(|c| c.0), Some(CLOSE_DUP_PEER));
    assert_eq!(CLOSE_DUP_PEER, 4000);
    b.link_closed(lb2, NOW);
    assert_eq!(
        b.manager().peer(&a.our_peer_id()).unwrap().state,
        PeerState::Active,
        "the older link is untouched"
    );
    b.link_closed(lb1, NOW + 1);
    assert_eq!(
        b.manager().peer(&a.our_peer_id()).unwrap().state,
        PeerState::Idle,
        "MUST-084"
    );
    // The second link never charged the budget (it was refused before). Initiations 2
    // to 10 pass; the eleventh in the hour is refused with 4001.
    for i in 2..=10u64 {
        let la = a.open_link();
        let lb = b.open_link();
        let h = b.handle_frame(
            lb,
            &mut dir_b,
            &a.initial_sync(la, &dir_a, NOW + i),
            NOW + i,
        );
        assert!(h.close.is_none(), "initiation {i}: {h:?}");
        b.link_closed(lb, NOW + i);
    }
    let la = a.open_link();
    let lb = b.open_link();
    let h = b.handle_frame(
        lb,
        &mut dir_b,
        &a.initial_sync(la, &dir_a, NOW + 11),
        NOW + 11,
    );
    assert_eq!(h.close.map(|c| c.0), Some(CLOSE_RATE_LIMIT));
    assert_eq!(CLOSE_RATE_LIMIT, 4001);
}

/// MUST-107 / MUST-010 / MUST-082: a heartbeat verifies under the peer's key
/// and `alg`, its counter strictly increases, and it does not move a peer out
/// of SYNC or stand in for the first sync.
#[clause("RCP-008-MUST-107", "RCP-008-MUST-010", "RCP-008-MUST-082")]
#[test]
fn heartbeats_on_the_link() {
    let (mut a, mut b) = pair();
    let dir_a = RelayDirectory::new();
    let mut dir_b = RelayDirectory::new();
    let hb = |key: &SigningKey, counter: u64, ts: u64| {
        let mut h = FederationHeartbeat {
            counter,
            load_hint: LoadHint::default(),
            flags: HeartbeatFlags::empty(),
            timestamp: ts,
            alg: rtci_chat_crypto::ED25519,
            signature: [0u8; 64],
        };
        h.sign(key).unwrap();
        encode_frame(&FederationFrame::Heartbeat(h)).unwrap()
    };
    let lb = b.open_link();
    let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 1, NOW), NOW);
    assert!(
        h.close.is_none() && h.dropped.is_some(),
        "before any sync: {h:?}"
    );
    assert!(b.manager().peer(&a.our_peer_id()).is_none());
    let la = a.open_link();
    assert!(
        b.handle_frame(lb, &mut dir_b, &a.initial_sync(la, &dir_a, NOW), NOW)
            .close
            .is_none()
    );
    let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 5, NOW + 1), NOW + 1);
    assert!(h.close.is_none() && h.dropped.is_none(), "{h:?}");
    assert_eq!(
        b.manager()
            .peer(&a.our_peer_id())
            .unwrap()
            .last_heartbeat_counter,
        Some(5)
    );
    let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 5, NOW + 2), NOW + 2);
    assert!(h.dropped.is_some(), "MUST-010");
    let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 4, NOW + 2), NOW + 2);
    assert!(h.dropped.is_some(), "MUST-010");
    let lb2 = b.open_link();
    let h = b.handle_frame(lb2, &mut dir_b, &hb(&sk(7), 1, NOW), NOW);
    assert_eq!(h.close.map(|c| c.0), Some(CLOSE_NORMAL), "MUST-107");
}

/// MUST-030: a newer descriptor of a relay replaces the one held; with equal
/// timestamps the lexicographically smaller `descriptor_cbor` is retained
/// whichever arrived first; an older one is discarded; the same descriptor
/// adds the endorsements it brings; endorsements go with their descriptor.
#[clause("RCP-008-MUST-030")]
#[test]
fn equal_timestamp_conflicts_keep_the_smaller_encoding() {
    let relay = sk(21);
    let ts = NOW;
    let make = |addr: &str, ts: u64, authority: u8| {
        let identity_key = relay.verifying_key().to_bytes();
        let d = RelayDirectory::create_descriptor(
            PeerId::from_public_key(&identity_key),
            identity_key,
            [0x21; 32],
            addr.parse().unwrap(),
            1,
            3600,
            ts,
            &relay,
        );
        EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&d, &sk(authority))],
            descriptor: d,
        }
    };
    let x = make("203.0.113.1:443", ts, 9);
    let y = make("203.0.113.2:443", ts, 9);
    let (small, large) = if x.descriptor.descriptor_cbor() < y.descriptor.descriptor_cbor() {
        (x, y)
    } else {
        (y, x)
    };
    for order in [[&small, &large], [&large, &small]] {
        let mut dir = RelayDirectory::new();
        assert_eq!(dir.insert_resolved(order[0].clone()), Resolution::New);
        let second = dir.insert_resolved(order[1].clone());
        assert_eq!(
            second,
            if order[1].descriptor.addr == small.descriptor.addr {
                Resolution::Replaced
            } else {
                Resolution::Discarded
            }
        );
        let held = dir.endorsed(&small.descriptor.peer_id).unwrap();
        assert_eq!(
            held.descriptor.descriptor_cbor(),
            small.descriptor.descriptor_cbor()
        );
        assert_eq!(held.endorsements, small.endorsements);
    }
    // Newer replaces, older is discarded, same merges endorsements.
    let mut dir = RelayDirectory::new();
    assert_eq!(dir.insert_resolved(small.clone()), Resolution::New);
    let newer = make(&small.descriptor.addr.to_string(), ts + 1, 9);
    assert_eq!(dir.insert_resolved(newer.clone()), Resolution::Replaced);
    assert_eq!(dir.insert_resolved(small.clone()), Resolution::Discarded);
    let other_authority = make(&small.descriptor.addr.to_string(), ts + 1, 8);
    assert_eq!(
        dir.insert_resolved(other_authority.clone()),
        Resolution::Same
    );
    let held = dir.endorsed(&small.descriptor.peer_id).unwrap();
    assert_eq!(held.descriptor.timestamp, ts + 1);
    assert_eq!(held.endorsements.len(), 2);
    assert!(held.endorsements.contains(&newer.endorsements[0]));
    assert!(held.endorsements.contains(&other_authority.endorsements[0]));
    // The ingest path applies the same rules: an older endorsed descriptor from a peer
    // is valid (MUST-027) but not stored.
    let got = dir.ingest_endorsed(std::slice::from_ref(&small), &[pk(9)], 1, NOW);
    assert_eq!((got.valid.len(), got.stored), (1, 0));
    assert_eq!(
        dir.endorsed(&small.descriptor.peer_id)
            .unwrap()
            .descriptor
            .timestamp,
        ts + 1
    );
}
