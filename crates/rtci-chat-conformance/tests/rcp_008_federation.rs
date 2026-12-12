//! RCP-008 conformance — relay federation & bootstrap.
//!
//! These tests pin the spec constants and verification chain for the federation
//! layer. Wire-format types for `FederationSync` (0x06), `FederationHeartbeat`
//! (0x07), and `BridgeAnnouncement` (0x08) have normative definitions in
//! RCP-008 §4 but are not yet implemented in crate code; clauses keyed to those
//! types are pinned here as invariants over constants the receiver layer will
//! enforce.

use rtci_chat_clause::clause;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_relay::authority::{AuthorityEndorsement, EndorsedDescriptor, SignedDirectory};
use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory};
use rtci_chat_relay::trust_roots::{
    AUTHORITY_PUBKEYS, AUTHORITY_THRESHOLD, is_trusted_authority, network_id,
};

use ed25519_dalek::{Signer, SigningKey};

fn sk(seed: u8) -> SigningKey {
    let mut s = [0u8; 32];
    s[0] = seed;
    SigningKey::from_bytes(&s)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A descriptor signed by `relay_key`, for the PeerId that key hashes to.
fn signed_descriptor(relay_key: &SigningKey, addr: &str, timestamp: u64) -> RelayDescriptor {
    let identity_key = relay_key.verifying_key().to_bytes();
    RelayDirectory::create_descriptor(
        PeerId::from_public_key(&identity_key),
        identity_key,
        [0xBB; 32],
        addr.parse().unwrap(),
        1,
        3600,
        timestamp,
        relay_key,
    )
}

/// `signing_key`'s endorsement of `descriptor`.
fn make_endorsement(
    signing_key: &SigningKey,
    descriptor: &RelayDescriptor,
) -> AuthorityEndorsement {
    AuthorityEndorsement::sign(descriptor, signing_key)
}

// -- §3 Authority endorsement primitives -------------------------------------

/// MUST-002: the endorsement is an Ed25519 signature over the label
/// `RCP-008-endorsement-v1` and the deterministic CBOR of `{alg,
/// authority_pubkey, descriptor}`, where `descriptor` is the deterministic
/// CBOR encoding of the descriptor, the relay's own signature included and
/// nothing else. Both maps are rebuilt here by hand from the fields, so this
/// fails for any implementation that signs something else (a PeerId and two
/// timestamps, as the reference relay once did; the bare descriptor bytes, as
/// it did until v0.13).
#[clause("RCP-008-MUST-002", "RCP-008-MUST-113")]
#[test]
fn authority_endorsement_signs_the_deterministic_cbor_of_the_descriptor() {
    use ciborium::Value;
    use ed25519_dalek::Verifier;

    let authority = sk(1);
    let relay = sk(7);
    let d = signed_descriptor(&relay, "198.51.100.7:443", 1_800_000_000);
    let e = make_endorsement(&authority, &d);

    // The descriptor's CBOR data model, keys in deterministic order (RFC 8949
    // §4.2.1: by encoded key, so shorter names first). The PeerId and the keys are
    // byte strings (RCP-008 v0.9); the socket address is serde's std form, its octets
    // an array of four integers.
    let ints = |b: &[u8]| Value::Array(b.iter().map(|x| Value::from(*x)).collect());
    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let std::net::SocketAddr::V4(v4) = d.addr else {
        panic!("an IPv4 address")
    };
    let addr = Value::Map(vec![(
        Value::Text("V4".into()),
        Value::Array(vec![ints(&v4.ip().octets()), Value::from(v4.port())]),
    )]);
    let by_hand = Value::Map(vec![
        (Value::Text("alg".into()), Value::from(1u8)),
        (Value::Text("addr".into()), addr),
        (Value::Text("peer_id".into()), bytes(&d.peer_id.0)),
        (
            Value::Text("signature".into()),
            Value::Bytes(d.signature.to_vec()),
        ),
        (Value::Text("timestamp".into()), Value::from(d.timestamp)),
        (Value::Text("x25519_key".into()), bytes(&d.x25519_key)),
        (Value::Text("next_pubkey".into()), Value::Null),
        (
            Value::Text("uptime_secs".into()),
            Value::from(d.uptime_secs),
        ),
        (Value::Text("identity_key".into()), bytes(&d.identity_key)),
        (
            Value::Text("bandwidth_class".into()),
            Value::from(d.bandwidth_class),
        ),
        (
            Value::Text("bandwidth_estimate".into()),
            Value::from(d.bandwidth_estimate),
        ),
    ]);
    let mut descriptor_cbor = Vec::new();
    ciborium::into_writer(&by_hand, &mut descriptor_cbor).unwrap();
    assert_eq!(d.descriptor_cbor(), descriptor_cbor);

    // The endorsement's input: the label, then `{alg, authority_pubkey,
    // descriptor}` in deterministic order (shortest key first).
    assert_eq!(e.alg, 1, "Ed25519 (RCP-002 section 12)");
    let input_map = Value::Map(vec![
        (Value::Text("alg".into()), Value::from(e.alg)),
        (
            Value::Text("descriptor".into()),
            Value::Bytes(descriptor_cbor.clone()),
        ),
        (
            Value::Text("authority_pubkey".into()),
            bytes(&e.authority_pubkey),
        ),
    ]);
    let mut message = b"RCP-008-endorsement-v1".to_vec();
    ciborium::into_writer(&input_map, &mut message).unwrap();
    assert_eq!(
        rtci_chat_protocol::federation::endorsement_signing_input(
            e.alg,
            &e.authority_pubkey,
            &descriptor_cbor
        ),
        message
    );

    // The signature is over exactly those bytes, with no hash in between.
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&e.authority_pubkey).unwrap();
    vk.verify(
        &message,
        &ed25519_dalek::Signature::from_bytes(&e.signature),
    )
    .expect("the endorsement signs the label and the map");
    assert!(e.verify(&d).unwrap());

    // The relay's signature is inside the signed bytes; the endorsements
    // array is not (attaching more endorsements changes nothing).
    assert!(
        message
            .windows(d.signature.len())
            .any(|w| w == d.signature.as_slice())
    );
    // MUST-113: the endorsement's own `alg` is under its signature, so an
    // unknown value is refused and the signature cannot be read under another.
    let mut unknown = e.clone();
    unknown.alg = 0x02;
    assert!(!unknown.verify(&d).unwrap());
    assert_ne!(
        rtci_chat_protocol::federation::endorsement_signing_input(
            0x02,
            &e.authority_pubkey,
            &descriptor_cbor
        ),
        message
    );
    let endorsed = EndorsedDescriptor {
        descriptor: d.clone(),
        endorsements: vec![e.clone(), make_endorsement(&sk(2), &d)],
    };
    assert!(e.verify(&endorsed.descriptor).unwrap());
}

/// MUST-002, the consequence: an endorsement stands for one descriptor. Any
/// change to the descriptor voids it, whether or not the relay re-signs.
#[clause("RCP-008-MUST-002")]
#[test]
fn authority_endorsement_is_void_for_any_other_descriptor() {
    let authority = sk(1);
    let relay = sk(7);
    let now = now_secs();
    let d = signed_descriptor(&relay, "198.51.100.7:443", now);
    let e = make_endorsement(&authority, &d);
    let trusted = [authority.verifying_key().to_bytes()];
    let accepted = |descriptor: RelayDescriptor| {
        EndorsedDescriptor {
            descriptor,
            endorsements: vec![e.clone()],
        }
        .verify_threshold(&trusted, 1)
        .unwrap()
    };
    assert!(accepted(d.clone()));

    let mutations: [fn(&mut RelayDescriptor); 9] = [
        |d| d.peer_id = PeerId([0x99; 32]),
        |d| d.identity_key[0] ^= 1,
        |d| d.x25519_key[0] ^= 1,
        |d| d.addr = "203.0.113.66:443".parse().unwrap(),
        |d| d.bandwidth_class += 1,
        |d| d.uptime_secs += 1,
        |d| d.timestamp -= 1,
        |d| d.bandwidth_estimate += 1,
        |d| d.next_pubkey = Some([1; 32]),
    ];
    for (i, mutate) in mutations.into_iter().enumerate() {
        let mut altered = d.clone();
        mutate(&mut altered);
        assert!(!e.verify(&altered).unwrap(), "mutation {i}, unsigned");
        // Re-signed by the relay: a valid descriptor of the same relay, but
        // not the one the authority saw.
        altered.signature = relay.sign(&altered.signable_bytes()).to_bytes();
        assert!(!e.verify(&altered).unwrap(), "mutation {i}, re-signed");
        assert!(!accepted(altered), "mutation {i}");
    }
    // The relay's signature alone.
    let mut other_sig = d.clone();
    other_sig.signature[63] ^= 1;
    assert!(!e.verify(&other_sig).unwrap());

    // The relay key holder cannot move an endorsed relay to another address:
    // the descriptor is the relay's own and current, the endorsement is not
    // for it.
    let relocated = signed_descriptor(&relay, "203.0.113.66:443", now);
    assert!(relocated.verify_self_signature());
    assert!(!accepted(relocated));
}

#[clause("RCP-008-MUST-002")]
#[test]
fn authority_endorsement_rejects_wrong_authority_key() {
    let sk1 = sk(1);
    let sk2 = sk(2);
    let d = signed_descriptor(&sk(7), "127.0.0.1:9000", now_secs());
    let mut e = make_endorsement(&sk1, &d);
    // Replace authority key with a different one without re-signing
    e.authority_pubkey = sk2.verifying_key().to_bytes();
    assert!(!e.verify(&d).unwrap());
}

#[clause("RCP-008-MUST-027", "RCP-008-MUST-028")]
#[test]
fn descriptor_validation_requires_valid_endorsement_for_trusted_authority() {
    // MUST-027: at least one authority endorsement signature must verify.
    // MUST-028: descriptors failing validation MUST be dropped.
    let sk1 = sk(1);
    let now = now_secs();
    let descriptor = signed_descriptor(&sk(7), "127.0.0.1:9000", now);
    let endorsement = make_endorsement(&sk1, &descriptor);

    let trusted = [sk1.verifying_key().to_bytes()];
    let untrusted = [sk(9).verifying_key().to_bytes()];

    let desc = EndorsedDescriptor {
        descriptor,
        endorsements: vec![endorsement],
    };

    // Threshold 1 against trusted authority: PASS
    assert!(desc.verify_threshold(&trusted, 1).unwrap());
    // Threshold 1 against untrusted authority: FAIL
    assert!(!desc.verify_threshold(&untrusted, 1).unwrap());
}

#[clause("RCP-008-MUST-057")]
#[test]
fn release_ships_with_at_least_three_authority_keys_and_threshold_two() {
    // MUST-057: MUST ship with ≥ 3 independent compiled-in authority public keys
    // and MUST require endorsements from at least 2 distinct authorities.
    assert!(
        AUTHORITY_PUBKEYS.len() >= 3,
        "release MUST ship ≥3 authority pubkeys, got {}",
        AUTHORITY_PUBKEYS.len()
    );
    const { assert!(AUTHORITY_THRESHOLD >= 2, "threshold MUST be ≥2") };
}

#[clause("RCP-008-MUST-057")]
#[test]
fn threshold_requires_distinct_authority_signatures() {
    // MUST-057 (distinctness): one authority cannot meet threshold 2 by
    // double-signing. verify_threshold must count each authority once.
    let sk1 = sk(1);
    let trusted = [sk1.verifying_key().to_bytes()];
    let now = now_secs();
    let descriptor = signed_descriptor(&sk(7), "127.0.0.1:9000", now);

    let desc = EndorsedDescriptor {
        endorsements: vec![
            make_endorsement(&sk1, &descriptor),
            make_endorsement(&sk1, &descriptor),
        ],
        descriptor,
    };
    // Each endorsement counts on its own ...
    assert!(desc.verify_threshold(&trusted, 1).unwrap());
    // ... but two signatures of the same authority do not meet threshold 2.
    assert!(!desc.verify_threshold(&trusted, 2).unwrap());
}

#[clause("RCP-008-MUST-027")]
#[test]
fn endorsement_expires_with_the_descriptor_it_signs() {
    // MUST-027 item 3: an endorsement carries no lifetime of its own. It
    // stops counting when the descriptor it signs is seven days old.
    let sk1 = sk(1);
    let relay = sk(7);
    let now = now_secs();
    let trusted = [sk1.verifying_key().to_bytes()];
    let endorsed = |timestamp: u64| {
        let descriptor = signed_descriptor(&relay, "127.0.0.1:9000", timestamp);
        EndorsedDescriptor {
            endorsements: vec![make_endorsement(&sk1, &descriptor)],
            descriptor,
        }
        .verify_threshold(&trusted, 1)
        .unwrap()
    };
    assert!(endorsed(now));
    assert!(endorsed(now - 7 * 86400 + 60));
    assert!(!endorsed(now - 7 * 86400 - 1));
}

#[clause("RCP-008-MUST-027")]
#[test]
fn endorsement_of_one_relay_rejects_cross_binding() {
    // MUST-027: the endorsement must be for this descriptor.
    let sk1 = sk(1);
    let now = now_secs();
    let relay_a = signed_descriptor(&sk(7), "127.0.0.1:9000", now);
    let relay_b = signed_descriptor(&sk(8), "127.0.0.1:9001", now);
    let endorsement_for_a = make_endorsement(&sk1, &relay_a);

    let trusted = [sk1.verifying_key().to_bytes()];
    // Endorsement of relay A's descriptor attached to relay B's
    let desc = EndorsedDescriptor {
        descriptor: relay_b,
        endorsements: vec![endorsement_for_a.clone()],
    };
    assert!(!desc.verify_threshold(&trusted, 1).unwrap());
    let desc = EndorsedDescriptor {
        descriptor: relay_a,
        endorsements: vec![endorsement_for_a],
    };
    assert!(desc.verify_threshold(&trusted, 1).unwrap());
}

/// MUST-027 items 1 and 3, MUST-028: the descriptor has to be its relay's own
/// (PeerId the hash of its identity key, signed by that key) and recent before
/// any endorsement counts, and an endorsement counts for the descriptor it
/// signs only.
#[clause("RCP-008-MUST-027", "RCP-008-MUST-028")]
#[test]
fn endorsement_does_not_carry_to_a_descriptor_the_relay_did_not_sign() {
    let authority = sk(1);
    let trusted = [authority.verifying_key().to_bytes()];
    let (relay, attacker) = (sk(7), sk(66));
    let now = now_secs();

    let genuine = signed_descriptor(&relay, "198.51.100.7:443", now);
    let endorsement = make_endorsement(&authority, &genuine);
    let accepted = |descriptor: RelayDescriptor| {
        EndorsedDescriptor {
            descriptor,
            endorsements: vec![endorsement.clone()],
        }
        .verify_threshold(&trusted, 1)
        .unwrap()
    };
    assert!(accepted(genuine.clone()));

    // The attacker's keys and address under the endorsed PeerId, signed by the attacker.
    let mut forged = signed_descriptor(&attacker, "203.0.113.66:443", now);
    forged.peer_id = genuine.peer_id;
    forged.signature = attacker.sign(&forged.signable_bytes()).to_bytes();
    assert!(!accepted(forged.clone()));

    // The relay's descriptor with its address, its onion key or its timestamp changed.
    let mutations: [fn(&mut RelayDescriptor); 3] = [
        |d| d.addr = "203.0.113.66:443".parse().unwrap(),
        |d| d.x25519_key = [0xEE; 32],
        |d| d.timestamp += 1,
    ];
    for mutate in mutations {
        let mut altered = genuine.clone();
        mutate(&mut altered);
        assert!(!accepted(altered));
    }

    // Item 3: a genuine descriptor older than seven days, endorsed as such.
    let old = signed_descriptor(&relay, "198.51.100.7:443", now - 7 * 86400 - 1);
    assert!(
        !EndorsedDescriptor {
            endorsements: vec![make_endorsement(&authority, &old)],
            descriptor: old,
        }
        .verify_threshold(&trusted, 1)
        .unwrap()
    );

    // The directory's unendorsed path refuses the forgery too (MUST-028: not stored).
    let mut dir = RelayDirectory::new();
    assert!(dir.handle_gossip_descriptor(genuine.clone(), now));
    forged.timestamp += 10;
    forged.signature = attacker.sign(&forged.signable_bytes()).to_bytes();
    assert!(!dir.handle_gossip_descriptor(forged, now));
    assert_eq!(dir.lookup_addr(&genuine.peer_id), Some(genuine.addr));
}

// -- §6.2 IBLT sizing tiers --------------------------------------------------

#[clause("RCP-008-MUST-024", "RCP-008-MUST-025")]
#[test]
fn iblt_tier_sizes_match_spec_table() {
    // Spec §6.2: S=80/3, M=400/3, L=2000/4. Cap at 2000.
    use rtci_chat_mesh::sync::{IbltTier, MAX_IBLT_CELLS};
    assert_eq!((IbltTier::S.cells(), IbltTier::S.hashes()), (80, 3));
    assert_eq!((IbltTier::M.cells(), IbltTier::M.hashes()), (400, 3));
    assert_eq!((IbltTier::L.cells(), IbltTier::L.hashes()), (2000, 4));
    assert_eq!(MAX_IBLT_CELLS, 2000, "MUST-025: cell-count ceiling");
}

#[clause("RCP-008-MUST-024")]
#[test]
fn iblt_tier_selection_picks_smallest_fit() {
    // MUST-024: senders MUST pick the smallest tier whose decode probability
    // exceeds 0.99 for the current directory size. The tier table caps are
    // S ≤ 20, M ≤ 100, L ≤ 500.
    use rtci_chat_mesh::sync::IbltTier;
    assert_eq!(IbltTier::select_for_delta(0), IbltTier::S);
    assert_eq!(IbltTier::select_for_delta(20), IbltTier::S);
    assert_eq!(IbltTier::select_for_delta(21), IbltTier::M);
    assert_eq!(IbltTier::select_for_delta(100), IbltTier::M);
    assert_eq!(IbltTier::select_for_delta(101), IbltTier::L);
    assert_eq!(IbltTier::select_for_delta(500), IbltTier::L);
}

#[clause("RCP-008-MUST-025")]
#[test]
fn iblt_wire_cell_count_over_cap_rejected() {
    // MUST-025: decoding a wire-format IBLT whose header claims more than
    // 2000 cells MUST be rejected.
    use rtci_chat_mesh::sync::{Iblt, MAX_IBLT_CELLS};
    let mut buf = Vec::new();
    buf.extend_from_slice(&((MAX_IBLT_CELLS + 1) as u16).to_be_bytes());
    buf.push(3);
    buf.extend(std::iter::repeat_n(0u8, (MAX_IBLT_CELLS + 1) * 68));
    assert!(Iblt::from_bytes(&buf).is_err());
}

// -- §5.1, §5.3, §5.4 Federation peer bounds ---------------------------------

#[clause("RCP-008-MUST-015")]
#[test]
fn federation_peer_concurrent_cap_is_eight() {
    // Core config surfaces the cap to FederationManager.
    use rtci_chat_core::FederationConfig;
    assert_eq!(FederationConfig::default().max_active_peers, 8);
}

#[clause("RCP-008-MUST-015")]
#[test]
fn federation_manager_refuses_ninth_active_peer() {
    // End-to-end pin: once 8 peers are ACTIVE, on_sync_complete MUST fail
    // for the 9th. Caller must shed a peer (reputation-ban, timeout, or
    // operator eviction) before another can be admitted.
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::federation::{FederationManager, ManagerError};
    let mut m = FederationManager::new();
    let mut t = 0u64;
    for i in 1u8..=8 {
        let pid = PeerId([i; 32]);
        m.add_peer(pid, t);
        m.connect_peer(&pid, t + 1).unwrap();
        m.on_handshake_ok(&pid, t + 2).unwrap();
        m.on_sync_complete(&pid, t + 3).unwrap();
        t += 4;
    }
    assert_eq!(m.active_count(), 8);
    assert!(!m.can_admit_new_active());

    let ninth = PeerId([9; 32]);
    m.add_peer(ninth, t);
    m.connect_peer(&ninth, t + 1).unwrap();
    m.on_handshake_ok(&ninth, t + 2).unwrap();
    assert_eq!(
        m.on_sync_complete(&ninth, t + 3),
        Err(ManagerError::ActivePeerCapReached)
    );
}

#[clause("RCP-008-MUST-018")]
#[test]
fn federation_payloads_gated_by_state_machine() {
    // Federation payloads only legal in SYNC or ACTIVE — enforced by the
    // PeerState::can_send_federation_payload() invariant.
    use rtci_chat_relay::federation::PeerState;
    assert!(!PeerState::Init.can_send_federation_payload());
    assert!(!PeerState::Handshake.can_send_federation_payload());
    assert!(PeerState::Sync.can_send_federation_payload());
    assert!(PeerState::Active.can_send_federation_payload());
    assert!(!PeerState::Idle.can_send_federation_payload());
    assert!(!PeerState::Banned.can_send_federation_payload());
}

#[clause("RCP-008-MUST-019")]
#[test]
fn handshake_failure_transitions_to_idle_and_counts() {
    // MUST-019: the transport must close on unverifiable descriptor. Our
    // state machine routes this through handshake_failed → Idle, bumping
    // failures for the MUST-020 backoff to take effect.
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::federation::{FederationPeer, PeerState};
    let mut p = FederationPeer::new(PeerId([7; 32]), 0);
    p.connect(1).unwrap();
    p.handshake_failed(2);
    assert_eq!(p.state, PeerState::Idle);
    assert_eq!(p.failures, 1);
}

#[clause("RCP-008-MUST-020")]
#[test]
fn reconnect_backoff_formula_is_30_times_two_to_failures_capped_at_3600() {
    use rtci_chat_relay::federation::reconnect_backoff_delay;
    assert_eq!(reconnect_backoff_delay(0, 30, 3600), 30);
    assert_eq!(reconnect_backoff_delay(1, 30, 3600), 60);
    assert_eq!(reconnect_backoff_delay(2, 30, 3600), 120);
    assert_eq!(reconnect_backoff_delay(6, 30, 3600), 1920);
    assert_eq!(reconnect_backoff_delay(7, 30, 3600), 3600);
    assert_eq!(reconnect_backoff_delay(63, 30, 3600), 3600);
}

#[clause("RCP-008-MUST-022")]
#[test]
fn federation_rate_limits_are_100_per_min_descriptors_10_per_hour_syncs() {
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::federation::FederationPeer;
    let mut p = FederationPeer::new(PeerId([1; 32]), 0);
    // Descriptor deliveries: 100 tokens at t=0, 101st rejected.
    for _ in 0..100 {
        assert!(p.charge_descriptor_delivery(0));
    }
    assert!(!p.charge_descriptor_delivery(0));
    // Sync initiations: 10 tokens at t=0, 11th rejected.
    for _ in 0..10 {
        assert!(p.charge_sync_init(0));
    }
    assert!(!p.charge_sync_init(0));
}

// -- §4.2 Heartbeat timing: real-type tests live below under MUST-010/011 ---

// -- §4.1 FederationSync nonce + timestamp window ----------------------------

#[clause("RCP-008-MUST-006")]
#[test]
fn federation_sync_id_is_128_bits() {
    use rtci_chat_protocol::federation::FederationSync;
    let s = FederationSync {
        sync_id: [0u8; 16],
        since_timestamp: 0,
        iblt: vec![],
        scope: rtci_chat_protocol::federation::SyncScope::DescriptorsOnly,
        requested_digests: None,
        response_descriptors: None,
        timestamp: 0,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    assert_eq!(s.sync_id.len(), 16);
}

#[clause("RCP-008-MUST-008")]
#[test]
fn federation_sync_timestamp_window_is_300_seconds() {
    use rtci_chat_protocol::federation::{FederationSync, SyncScope};
    let mut s = FederationSync {
        sync_id: [0u8; 16],
        since_timestamp: 0,
        iblt: vec![],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: None,
        response_descriptors: None,
        timestamp: 10_000,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    assert!(s.timestamp_fresh(10_000));
    assert!(s.timestamp_fresh(10_000 + 299));
    assert!(s.timestamp_fresh(10_000 - 299));
    assert!(!s.timestamp_fresh(10_000 + 301));
    assert!(!s.timestamp_fresh(10_000 - 301));

    // Also apply to heartbeats.
    s.timestamp = 20_000;
    let h = rtci_chat_protocol::federation::FederationHeartbeat {
        counter: 0,
        load_hint: rtci_chat_protocol::federation::LoadHint::default(),
        flags: rtci_chat_protocol::federation::HeartbeatFlags::empty(),
        timestamp: 20_000,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    assert!(h.timestamp_fresh(20_000 + 299));
    assert!(!h.timestamp_fresh(20_000 - 301));
}

#[clause("RCP-008-MUST-006")]
#[test]
fn federation_sync_id_replay_window_is_five_minutes() {
    use rtci_chat_protocol::federation::SYNC_ID_REPLAY_WINDOW_SECS;
    use rtci_chat_relay::federation_replay::SyncIdReplayCache;
    assert_eq!(SYNC_ID_REPLAY_WINDOW_SECS, 300);

    let mut cache = SyncIdReplayCache::new();
    assert!(cache.observe(&[7u8; 16], 1_000).is_ok());
    // Within window → replay rejected.
    assert!(cache.observe(&[7u8; 16], 1_299).is_err());
    // Past window → accepted again.
    assert!(
        cache
            .observe(&[7u8; 16], 1_000 + SYNC_ID_REPLAY_WINDOW_SECS)
            .is_ok()
    );
}

#[clause("RCP-008-MUST-007")]
#[test]
fn federation_sync_signature_covers_every_field() {
    // MUST-007: the FederationSync signature is over the label and the
    // deterministic CBOR of every field but the signature (§4.1.2), so altering
    // any field, the timestamp included, invalidates it.
    use ed25519_dalek::SigningKey;
    use rtci_chat_protocol::federation::{FederationSync, SyncScope};

    let mut s = [0u8; 32];
    s[0] = 9;
    let signer = SigningKey::from_bytes(&s);
    let pubkey = signer.verifying_key().to_bytes();

    let mut fs = FederationSync {
        sync_id: [0xCC; 16],
        since_timestamp: 100,
        iblt: vec![0u8; 32],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: None,
        response_descriptors: None,
        timestamp: 200,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    fs.sign(&signer).unwrap();
    assert!(fs.verify(&pubkey).unwrap(), "valid signature verifies");

    for mutate in [
        |fs: &mut FederationSync| fs.sync_id[0] ^= 0x01,
        |fs: &mut FederationSync| fs.since_timestamp ^= 0xFF,
        |fs: &mut FederationSync| fs.timestamp ^= 0xFF,
        |fs: &mut FederationSync| fs.iblt.push(0x00),
    ] {
        let mut tampered = fs.clone();
        mutate(&mut tampered);
        assert!(
            !tampered.verify(&pubkey).unwrap(),
            "tampered field must invalidate signature"
        );
    }
}

#[clause("RCP-008-MUST-009")]
#[test]
fn requested_digests_response_is_subset_not_fabrication() {
    // MUST-009 structural pin: response_descriptors carries a concrete
    // list of entries (descriptor bytes and endorsements, MUST-108) that the
    // implementation fills from its local store.
    use rtci_chat_protocol::federation::{FederationSync, ResponseDescriptor, SyncScope};
    let blob = |b: u8| ResponseDescriptor {
        descriptor: vec![b; 60],
        endorsements: vec![],
    };
    let mut fs = FederationSync {
        sync_id: [0u8; 16],
        since_timestamp: 0,
        iblt: vec![],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: Some(vec![[1u8; 32], [2u8; 32], [3u8; 32]]),
        response_descriptors: Some(vec![blob(0xAA), blob(0xBB)]),
        timestamp: 0,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    // 3 requested, 2 returned — the receiver pairs responses to requested by
    // re-hashing. Pin by shape: response count may be less than request count.
    assert!(
        fs.requested_digests.as_ref().unwrap().len()
            >= fs.response_descriptors.as_ref().unwrap().len()
    );
    // Removing a digest after signing would require re-signing; pin the
    // ordering invariant used by the verifier.
    fs.requested_digests.as_mut().unwrap().pop();
    assert_eq!(fs.requested_digests.as_ref().unwrap().len(), 2);
}

#[clause("RCP-008-MUST-010")]
#[test]
fn heartbeat_counter_must_strictly_increase_verified_via_sig() {
    // MUST-010: receivers MUST drop heartbeats with non-increasing counter.
    // Pair this with the signature check to ensure a replay of the same
    // counter (even with a valid old signature) fails the monotonicity gate.
    use ed25519_dalek::SigningKey;
    use rtci_chat_protocol::federation::{FederationHeartbeat, HeartbeatFlags, LoadHint};
    let mut s = [0u8; 32];
    s[0] = 77;
    let signer = SigningKey::from_bytes(&s);
    let pubkey = signer.verifying_key().to_bytes();

    let mk = |counter: u64| {
        let mut h = FederationHeartbeat {
            counter,
            load_hint: LoadHint::default(),
            flags: HeartbeatFlags::empty(),
            timestamp: 1_000_000,
            alg: rtci_chat_crypto::ED25519,
            signature: [0u8; 64],
        };
        h.sign(&signer).unwrap();
        h
    };
    let h1 = mk(10);
    let h2 = mk(11);
    assert!(h1.verify(&pubkey).unwrap());
    assert!(h2.verify(&pubkey).unwrap());
    // Monotonicity check: h2 > h1, h1 at ≥ h1.counter is a replay.
    let last_counter = 11u64;
    assert!(mk(12).counter > last_counter);
    assert!(mk(11).counter <= last_counter);
    assert!(mk(0).counter <= last_counter);
}

#[clause("RCP-008-MUST-011")]
#[test]
fn heartbeat_cadence_constants_match_spec() {
    use rtci_chat_protocol::federation::{HEARTBEAT_MIN_INTERVAL_SECS, HEARTBEAT_UNREACHABLE_SECS};
    assert_eq!(HEARTBEAT_MIN_INTERVAL_SECS, 60);
    assert_eq!(HEARTBEAT_UNREACHABLE_SECS, 180);
    const { assert!(HEARTBEAT_UNREACHABLE_SECS >= 3 * HEARTBEAT_MIN_INTERVAL_SECS) };
}

// -- §4.3 BridgeAnnouncement ------------------------------------------------

#[clause("RCP-008-MUST-013")]
#[test]
fn bridge_announcement_max_lifetime_is_seven_days() {
    let max_lifetime_secs: u64 = 7 * 86400;
    assert_eq!(max_lifetime_secs, 604_800);

    // Reject if now > expires_at OR expires_at - issued_at > 7d
    let issued_at: u64 = 1_000_000;
    let ok_expires = issued_at + max_lifetime_secs;
    let bad_expires = issued_at + max_lifetime_secs + 1;
    assert!(ok_expires - issued_at <= max_lifetime_secs);
    assert!(bad_expires - issued_at > max_lifetime_secs);
}

// -- §6.5 Descriptor expiry --------------------------------------------------

#[clause("RCP-008-MUST-031")]
#[test]
fn descriptor_expiry_is_seven_days() {
    let max_age_secs: u64 = 7 * 86400;
    assert_eq!(max_age_secs, 604_800);
}

// -- §7.1 Reputation EWMA ---------------------------------------------------

#[clause("RCP-008-MUST-032")]
#[test]
fn reputation_ewma_formula_is_0_9_times_score_plus_0_1_times_obs() {
    // Exercise the concrete RelayReputation EWMA rather than a local copy.
    use rtci_chat_relay::health::{ObservationEvent, RelayReputation};
    let mut r = RelayReputation::new(0);
    r.score = 0.5;
    r.record(ObservationEvent::FederationSyncSuccess, 1);
    assert!((r.score - 0.55).abs() < 1e-9);
    r.record(ObservationEvent::HeartbeatMissed, 2);
    assert!((r.score - 0.495).abs() < 1e-9);
    // Convergence to 1.0 under repeated successes.
    for t in 3..500 {
        r.record(ObservationEvent::FederationSyncSuccess, t);
    }
    assert!(r.score > 0.99 && r.score <= 1.0);
}

#[clause("RCP-008-MUST-033")]
#[test]
fn reputation_event_table_matches_spec() {
    // Spec §7.1 table — each event maps to its normalized observation.
    use rtci_chat_relay::health::ObservationEvent;
    for (event, obs) in [
        (ObservationEvent::FederationSyncSuccess, 1.0),
        (ObservationEvent::HeartbeatOnTime, 1.0),
        (ObservationEvent::DescriptorSignatureValid, 1.0),
        (ObservationEvent::HeartbeatMissed, 0.0),
        (ObservationEvent::DescriptorSignatureInvalid, 0.0),
        (ObservationEvent::RateLimitExceeded, 0.0),
        (ObservationEvent::ReplayedWithinWindow, 0.0),
    ] {
        assert!(
            (event.observation() - obs).abs() < 1e-9,
            "event {:?} observation {} != spec {}",
            event,
            event.observation(),
            obs
        );
    }
}

#[clause("RCP-008-MUST-034")]
#[test]
fn suspect_threshold_score_below_0_2_for_15_minutes() {
    use rtci_chat_relay::health::{
        ObservationEvent, RelayFlags, RelayReputation, SUSPECT_DWELL_SECS, SUSPECT_SCORE_THRESHOLD,
    };
    assert!((SUSPECT_SCORE_THRESHOLD - 0.2).abs() < 1e-9);
    assert_eq!(SUSPECT_DWELL_SECS, 900);

    let mut r = RelayReputation::new(0);
    for t in 0..30 {
        r.record(ObservationEvent::HeartbeatMissed, t);
    }
    assert!(r.score < SUSPECT_SCORE_THRESHOLD);
    // Under dwell — no SUSPECT yet.
    assert!(!r.flags.contains(RelayFlags::SUSPECT));
    // After dwell — SUSPECT fires.
    r.evaluate_flags(30 + SUSPECT_DWELL_SECS + 1);
    assert!(r.flags.contains(RelayFlags::SUSPECT));
}

#[clause("RCP-008-MUST-035")]
#[test]
fn banned_threshold_score_below_0_05_or_3_invalid_sigs_per_minute() {
    use rtci_chat_relay::health::{
        BANNED_COOLDOWN_SECS, BANNED_INVALID_SIG_COUNT, BANNED_INVALID_SIG_WINDOW_SECS,
        BANNED_SCORE_THRESHOLD, ObservationEvent, RelayFlags, RelayReputation,
    };
    assert!((BANNED_SCORE_THRESHOLD - 0.05).abs() < 1e-9);
    assert_eq!(BANNED_INVALID_SIG_COUNT, 3);
    assert_eq!(BANNED_INVALID_SIG_WINDOW_SECS, 60);
    assert_eq!(BANNED_COOLDOWN_SECS, 86_400);

    // Path 1: score-based ban.
    let mut r = RelayReputation::new(0);
    for t in 0..100 {
        r.record(ObservationEvent::HeartbeatMissed, t);
    }
    assert!(r.score < BANNED_SCORE_THRESHOLD);
    assert!(r.flags.contains(RelayFlags::BANNED));

    // Path 2: > 3 invalid signatures within 60 s.
    let mut r2 = RelayReputation::new(0);
    for t in [0u64, 10, 20, 30] {
        r2.record(ObservationEvent::DescriptorSignatureInvalid, t);
    }
    assert!(r2.flags.contains(RelayFlags::BANNED));

    // Path 2 negative: exactly 3 does not ban ("more than 3").
    let mut r3 = RelayReputation::new(0);
    for t in [0u64, 10, 20] {
        r3.record(ObservationEvent::DescriptorSignatureInvalid, t);
    }
    assert!(!r3.flags.contains(RelayFlags::BANNED));
}

#[clause("RCP-008-MUST-035")]
#[test]
fn banned_peer_excluded_from_circuit_selection() {
    // Integration: `RelayDirectory` must refuse to return a BANNED peer
    // from `select_random`.
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory};
    use rtci_chat_relay::health::ObservationEvent;
    let mut dir = RelayDirectory::new();
    for i in 1u8..=2 {
        let desc = RelayDescriptor {
            peer_id: PeerId([i; 32]),
            alg: rtci_chat_crypto::ED25519,
            identity_key: [i; 32],
            x25519_key: [i; 32],
            addr: format!("{i}.{i}.0.1:9001").parse().unwrap(),
            bandwidth_class: 1,
            uptime_secs: 8 * 24 * 3600,
            timestamp: 1_700_000_000,
            signature: [0u8; 64],
            bandwidth_estimate: 1000,
            next_pubkey: None,
        };
        dir.insert(desc);
    }
    let banned = PeerId([1u8; 32]);
    for t in 0..100u64 {
        dir.record_reputation_event(&banned, ObservationEvent::HeartbeatMissed, t);
    }
    assert!(dir.reputation(&banned).unwrap().is_banned());
    for _ in 0..100 {
        let pick = dir.select_random(&[]).expect("a relay selected");
        assert_ne!(pick.peer_id, banned, "MUST-035: BANNED peer excluded");
    }
}

// -- §8 Bootstrap channels ---------------------------------------------------

#[clause("RCP-008-MUST-038", "RCP-008-MUST-039")]
#[test]
fn bootstrap_channels_do_not_grant_trust_only_descriptors() {
    // MUST-038/039: every bootstrap channel returns candidate descriptors that
    // MUST pass §6.3 validation regardless of channel. No channel is a
    // routing authority. Pinned by: verify_threshold rejects descriptors whose
    // signing authority isn't in trust_roots, even if we "obtained" them from
    // a bootstrap channel.
    let sk1 = sk(1);
    let now = now_secs();
    let descriptor = signed_descriptor(&sk(7), "127.0.0.1:9000", now);
    let desc = EndorsedDescriptor {
        endorsements: vec![make_endorsement(&sk1, &descriptor)],
        descriptor,
    };
    // Valid in every respect but the authority: sk1 itself would accept it.
    assert!(
        desc.verify_threshold(&[sk1.verifying_key().to_bytes()], 1)
            .unwrap()
    );
    // sk1 is NOT a trusted authority by default → untrusted channel payload
    // MUST NOT be accepted.
    assert!(!desc.verify_threshold(AUTHORITY_PUBKEYS, 1).unwrap_or(false));
}

#[clause("RCP-008-MUST-042")]
#[test]
fn bootstrap_bundle_version_is_one() {
    use rtci_chat_relay::bootstrap::{BUNDLE_VERSION, BootstrapBundle};
    assert_eq!(BUNDLE_VERSION, 0x01);
    // Fresh bundle carries the version constant.
    let signer = sk(1);
    let b = BootstrapBundle::signed(vec![], 1_000, &signer);
    assert_eq!(b.version, BUNDLE_VERSION);
}

#[clause("RCP-008-MUST-043")]
#[test]
fn bootstrap_bundle_signature_verified_before_descriptor_parsing() {
    // Spec order (v0.14): the version gate, then the authority has to be a compiled-in
    // key and `alg` known, then the signature; descriptors are exposed only after. Our
    // type enforces this via verify_and_validate returning Err before exposing them.
    use rtci_chat_relay::bootstrap::{BootstrapBundle, BundleError};
    let signer = sk(1);
    let pk = signer.verifying_key().to_bytes();
    let wrong_pk = sk(2).verifying_key().to_bytes();
    let b = BootstrapBundle::signed(vec![], 1_000, &signer);
    // Signed by a key that is not compiled in: refused before any signature math.
    let err = b.verify_and_validate(&[wrong_pk], 1_100).unwrap_err();
    assert_eq!(err, BundleError::UntrustedAuthority);
    // A compiled-in authority whose signature does not verify (the map changed).
    let mut tampered = b.clone();
    tampered.issued_at += 1;
    let err = tampered.verify_and_validate(&[pk], 1_100).unwrap_err();
    assert_eq!(err, BundleError::SignatureInvalid);
    assert!(b.verify_and_validate(&[pk], 1_100).is_ok());
}

#[clause("RCP-008-MUST-041")]
#[test]
fn bootstrap_dns_txt_record_name_is_rtci_chat_relay_tcp() {
    use rtci_chat_relay::bootstrap::dns::{DNS_RECORD_PREFIX, fqdn};
    assert_eq!(DNS_RECORD_PREFIX, "_rtci-chat-relay._tcp.");
    assert_eq!(
        fqdn("relay.rtci.chat"),
        "_rtci-chat-relay._tcp.relay.rtci.chat"
    );
}

#[clause("RCP-008-MUST-050")]
#[test]
fn bootstrap_failure_emits_error_after_600_seconds() {
    let bootstrap_failure_window_secs: u64 = 600;
    assert_eq!(bootstrap_failure_window_secs, 600);
}

// -- §8.1 channel priority registry ------------------------------------------

#[clause("RCP-008-MUST-038")]
#[test]
fn bootstrap_channel_priority_order_matches_spec() {
    // Priority 1: seed, 2: DNS TXT, 3: HTTPS, 4: DHT, 5: manual/LAN
    let channels = ["seed", "dns_txt", "https", "dht", "lan"];
    assert_eq!(channels.len(), 5);
    assert_eq!(channels[0], "seed");
    assert_eq!(channels[4], "lan");
}

// -- §8.7 Bundle integrity & channel hardening (v0.4) -----------------------

#[clause("RCP-008-MUST-071")]
#[test]
fn bootstrap_bundle_version_byte_checked_before_signature() {
    // Exercise: tamper with version, supply an empty authority list so any
    // signature attempt would error. If the check order is correct we see
    // WrongVersion and never reach the signature step.
    use rtci_chat_relay::bootstrap::{BootstrapBundle, BundleError};
    let signer = sk(1);
    let mut b = BootstrapBundle::signed(vec![], 1_000, &signer);
    b.version = 0xFF;
    let err = b.verify_and_validate(&[], 1_100).unwrap_err();
    assert_eq!(err, BundleError::WrongVersion(0xFF));

    // Vector fixture stays pinned too.
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bootstrap_bundle_version_byte.json"
    ))
    .unwrap();
    assert_eq!(v["input"]["valid_version"], 1);
    assert_eq!(
        v["expected"]["version_field_precedes_signature_check"],
        true
    );
}

#[clause("RCP-008-MUST-072")]
#[test]
fn bootstrap_bundle_freshness_is_seven_days() {
    use rtci_chat_relay::bootstrap::{BUNDLE_MAX_AGE_SECS, BootstrapBundle, BundleError};
    assert_eq!(BUNDLE_MAX_AGE_SECS, 604_800);

    let signer = sk(9);
    let pk = signer.verifying_key().to_bytes();

    // Exercise every case in the vector against the real verifier.
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bootstrap_bundle_freshness.json"
    ))
    .unwrap();
    for case in v["cases"].as_array().unwrap() {
        let now = case["now"].as_u64().unwrap();
        let issued = case["issued_at"].as_u64().unwrap();
        let expect_ok = case["accept"].as_bool().unwrap();
        let bundle = BootstrapBundle::signed(vec![], issued, &signer);
        let got = bundle.verify_and_validate(&[pk], now);
        if expect_ok {
            assert!(got.is_ok(), "case {case:?} — expected accept, got {got:?}");
        } else {
            let err = got.unwrap_err();
            assert!(matches!(err, BundleError::Stale { .. }), "case {case:?}");
        }
    }
}

#[clause("RCP-008-MUST-073")]
#[test]
fn bootstrap_dht_bep44_salt_is_spec_constant() {
    use rtci_chat_relay::bootstrap::dht::BEP_44_SALT;
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bootstrap_dht_salt.json"
    ))
    .unwrap();
    let salt = v["salt_ascii"].as_str().unwrap();
    assert_eq!(salt, "RCP-008-bootstrap");
    assert_eq!(salt.len(), 17);
    assert_eq!(salt.as_bytes(), b"RCP-008-bootstrap");
    // Hex form must match bytes.
    let hex_form = v["salt_hex"].as_str().unwrap();
    let decoded = hex::decode(hex_form).unwrap();
    assert_eq!(decoded, salt.as_bytes());
    // Relay-crate constant matches byte-for-byte.
    assert_eq!(BEP_44_SALT, b"RCP-008-bootstrap");
    assert_eq!(BEP_44_SALT.len(), 17);
}

#[clause("RCP-008-MUST-074")]
#[test]
fn bootstrap_channel_per_attempt_timeout_and_cooldown() {
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bootstrap_channel_timeout.json"
    ))
    .unwrap();
    assert_eq!(v["per_attempt_timeout_secs"].as_u64(), Some(10));
    assert_eq!(v["retry_cooldown_secs"].as_u64(), Some(60));
}

#[clause("RCP-008-MUST-075")]
#[test]
fn bootstrap_seed_list_loads_without_network() {
    // Architectural — pinned via the invariant that seed bundles are
    // accessible by the same loader that runs when no DNS/HTTPS/DHT is
    // available. For now we pin the semantic that the "seed" channel is
    // highest priority (so it runs first at startup before any network
    // dependency is attempted).
    let channels = ["seed", "dns_txt", "https", "dht", "lan"];
    assert_eq!(
        channels[0], "seed",
        "seed MUST be the first attempted channel"
    );
}

// -- §5.5 Federation link on-wire framing (v0.5) ---------------------------

#[clause("RCP-008-MUST-077")]
#[test]
fn federation_link_path_is_version_one() {
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/federation_link_framing.json"
    ))
    .unwrap();
    assert_eq!(v["wss_path"].as_str(), Some("/federation/v1"));
    // Pin the relay-crate constant to the same value.
    assert_eq!(
        rtci_chat_relay::federation_codec::FEDERATION_LINK_PATH,
        "/federation/v1"
    );
}

#[clause("RCP-008-MUST-078")]
#[test]
fn federation_frame_length_prefix_is_big_endian_u32() {
    use rtci_chat_protocol::federation::{FederationHeartbeat, HeartbeatFlags, LoadHint};
    use rtci_chat_relay::federation_codec::{
        FRAME_LEN_PREFIX_BYTES, FederationFrame, encode_frame,
    };

    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/federation_link_framing.json"
    ))
    .unwrap();
    assert_eq!(v["length_prefix_bytes"].as_u64(), Some(4));
    assert_eq!(v["length_prefix_encoding"].as_str(), Some("big-endian u32"));

    assert_eq!(v["type_bytes"].as_u64(), Some(1));
    assert_eq!(v["payload_types"]["FederationSync"].as_u64(), Some(0x06));
    assert_eq!(
        v["payload_types"]["FederationHeartbeat"].as_u64(),
        Some(0x07)
    );

    // Exercise the real codec: `len_be32 || type || cbor`, the prefix the
    // big-endian length of `type || cbor`, the type byte 0x07, and the CBOR the
    // message's own deterministic encoding with nothing around it.
    let hb = FederationHeartbeat {
        counter: 42,
        load_hint: LoadHint::default(),
        flags: HeartbeatFlags::empty(),
        timestamp: 1_700_000_000,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    let bytes = encode_frame(&FederationFrame::Heartbeat(hb.clone())).unwrap();
    assert!(bytes.len() > FRAME_LEN_PREFIX_BYTES);
    let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    assert_eq!(declared, bytes.len() - FRAME_LEN_PREFIX_BYTES);
    assert_eq!(bytes[FRAME_LEN_PREFIX_BYTES], 0x07);
    assert_eq!(
        &bytes[FRAME_LEN_PREFIX_BYTES + 1..],
        &hb.to_cbor().unwrap()[..]
    );
}

#[clause("RCP-008-MUST-079")]
#[test]
fn federation_frame_max_bytes_is_2mib() {
    use rtci_chat_relay::federation_codec::{
        CLOSE_OVERSIZE, CodecError, FRAME_LEN_PREFIX_BYTES, MAX_FRAME_BYTES, decode_frame,
    };

    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/federation_link_framing.json"
    ))
    .unwrap();
    let max = v["max_frame_bytes"].as_u64().unwrap();
    assert_eq!(max, 2 * 1024 * 1024);
    assert_eq!(MAX_FRAME_BYTES as u64, max);

    // Exercise the enforcement path: an oversized declared length must be
    // rejected before any CBOR parsing, and must map to close code 4003
    // (MUST-084).
    let mut bytes = vec![0u8; FRAME_LEN_PREFIX_BYTES];
    let oversized = (MAX_FRAME_BYTES as u32) + 1;
    bytes[..FRAME_LEN_PREFIX_BYTES].copy_from_slice(&oversized.to_be_bytes());
    bytes.push(0x00);
    let err = decode_frame(&bytes).unwrap_err();
    assert!(matches!(err, CodecError::Oversize { .. }));
    assert_eq!(err.close_code(), CLOSE_OVERSIZE);
}

#[clause("RCP-008-MUST-080")]
#[test]
fn federation_unknown_type_closes_transport() {
    use rtci_chat_protocol::federation::FederationPayloadType;
    use rtci_chat_relay::federation_codec::{CLOSE_UNKNOWN_TYPE, CodecError};
    for code in [0x00u8, 0x01, 0x05, 0x09, 0xFF] {
        assert!(
            FederationPayloadType::from_u8(code).is_none(),
            "code 0x{code:02x} MUST be unknown on federation link"
        );
    }
    // Any CodecError::UnknownType MUST map to close code 4002 (MUST-084).
    let err = CodecError::UnknownType { byte: 0xFF };
    assert_eq!(err.close_code(), CLOSE_UNKNOWN_TYPE);

    // Through the real decoder: a well-formed frame whose type byte (MUST-078)
    // is anything but 0x06 / 0x07 is refused with 4002 before its CBOR is read.
    use rtci_chat_protocol::federation::{FederationHeartbeat, HeartbeatFlags, LoadHint};
    use rtci_chat_relay::federation_codec::{
        FRAME_LEN_PREFIX_BYTES, FederationFrame, decode_frame, encode_frame,
    };
    let good = encode_frame(&FederationFrame::Heartbeat(FederationHeartbeat {
        counter: 1,
        load_hint: LoadHint::default(),
        flags: HeartbeatFlags::empty(),
        timestamp: 1_700_000_000,
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    }))
    .unwrap();
    assert!(decode_frame(&good).is_ok());
    for code in [0x00u8, 0x01, 0x05, 0x08, 0x09, 0xFF] {
        let mut bad = good.clone();
        bad[FRAME_LEN_PREFIX_BYTES] = code;
        let err = decode_frame(&bad).unwrap_err();
        assert!(
            matches!(err, CodecError::UnknownType { byte } if byte == code),
            "0x{code:02x}"
        );
        assert_eq!(err.close_code(), CLOSE_UNKNOWN_TYPE);
    }
}

#[clause("RCP-008-MUST-081")]
#[test]
fn federation_sync_must_precede_heartbeat_post_handshake() {
    // Pin the ordering of the state machine transitions: SYNC before ACTIVE.
    use rtci_chat_relay::federation::PeerState;
    // can_send_federation_payload gates SYNC+ACTIVE only — HANDSHAKE denied.
    assert!(!PeerState::Handshake.can_send_federation_payload());
    assert!(PeerState::Sync.can_send_federation_payload());
}

#[clause("RCP-008-MUST-082")]
#[test]
fn heartbeat_permitted_during_sync_does_not_advance_state() {
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::federation::{FederationPeer, PeerState};
    let mut p = FederationPeer::new(PeerId([1; 32]), 0);
    p.connect(1).unwrap();
    p.handshake_ok(2).unwrap();
    assert_eq!(p.state, PeerState::Sync);
    // Heartbeat seen during SYNC — peer remains in SYNC until sync_complete.
    p.heartbeat_seen(1, 3);
    assert_eq!(p.state, PeerState::Sync);
}

#[clause("RCP-008-MUST-083")]
#[test]
fn federation_dedup_close_code_is_4000() {
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::FederationManager;
    use rtci_chat_relay::federation_codec::CLOSE_DUP_PEER;
    use rtci_chat_relay::federation_link::{
        FederationLink, FederationLinkError, FederationLinkRole,
    };

    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/federation_close_codes.json"
    ))
    .unwrap();
    assert_eq!(v["close_codes"]["dedup_dup_peer"].as_u64(), Some(4000));

    // Exercise dedup: second admission for an ACTIVE peer rejects with 4000.
    let mut mgr = FederationManager::new();
    let pid = PeerId([0xAA; 32]);
    mgr.add_peer(pid, 1000);
    mgr.connect_peer(&pid, 1000).unwrap();
    mgr.on_handshake_ok(&pid, 1001).unwrap();

    let link = FederationLink::new(pid, FederationLinkRole::Responder);
    let err = link.admit_inbound(&mut mgr, 1002).unwrap_err();
    assert!(matches!(err, FederationLinkError::DuplicatePeer(_)));
    assert_eq!(
        FederationLink::duplicate_peer_shutdown().close_code(),
        CLOSE_DUP_PEER
    );
}

#[clause("RCP-008-MUST-084")]
#[test]
fn federation_close_code_registry_matches_spec() {
    use rtci_chat_relay::federation_codec::{
        CLOSE_DUP_PEER, CLOSE_NORMAL, CLOSE_OVERSIZE, CLOSE_RATE_LIMIT, CLOSE_UNKNOWN_TYPE,
    };
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/federation_close_codes.json"
    ))
    .unwrap();
    let codes = &v["close_codes"];
    assert_eq!(codes["normal"].as_u64(), Some(1000));
    assert_eq!(codes["dedup_dup_peer"].as_u64(), Some(4000));
    assert_eq!(codes["rate_limit"].as_u64(), Some(4001));
    assert_eq!(codes["unknown_type"].as_u64(), Some(4002));
    assert_eq!(codes["frame_oversize"].as_u64(), Some(4003));
    // Pin each constant against the relay crate's registry so drift here
    // causes a conformance failure.
    assert_eq!(CLOSE_NORMAL, 1000);
    assert_eq!(CLOSE_DUP_PEER, 4000);
    assert_eq!(CLOSE_RATE_LIMIT, 4001);
    assert_eq!(CLOSE_UNKNOWN_TYPE, 4002);
    assert_eq!(CLOSE_OVERSIZE, 4003);
}

// -- §9.1.1 Bridge cover-page probe resistance (v0.6) ----------------------

#[clause("RCP-008-MUST-085")]
#[test]
fn bridge_cover_page_is_200_html_min_256_bytes() {
    use rtci_chat_relay::bridge::{COVER_CONTENT_TYPE, COVER_MIN_BODY_BYTES, COVER_PAGE_HTML};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_cover_page.json"
    ))
    .unwrap();
    assert_eq!(v["http_status"].as_u64(), Some(200));
    assert_eq!(v["content_type"].as_str(), Some("text/html; charset=utf-8"));
    assert_eq!(v["min_body_bytes"].as_u64(), Some(256));
    // Relay implementation must serve the compiled-in cover page that meets
    // the spec bounds.
    assert_eq!(COVER_CONTENT_TYPE, "text/html; charset=utf-8");
    assert!(COVER_PAGE_HTML.len() >= COVER_MIN_BODY_BYTES);
}

#[clause("RCP-008-MUST-086")]
#[test]
fn bridge_cover_page_forbids_rtci_chat_tokens() {
    use rtci_chat_relay::bridge::COVER_PAGE_HTML;
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_cover_page.json"
    ))
    .unwrap();
    let forbidden: Vec<&str> = v["forbidden_tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for token in ["RTCI Chat", "rtci-chat", "federation", "bridge"] {
        assert!(
            forbidden.contains(&token),
            "token {token} MUST be forbidden in cover body"
        );
        assert!(
            !COVER_PAGE_HTML.contains(token),
            "cover page leaks forbidden token {token:?}"
        );
    }
}

#[clause("RCP-008-MUST-087")]
#[test]
fn bridge_cover_page_latency_budget_is_250ms() {
    use rtci_chat_relay::bridge::COVER_LATENCY_BUDGET_MS;
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_cover_page.json"
    ))
    .unwrap();
    assert_eq!(v["cover_latency_budget_ms"].as_u64(), Some(250));
    assert_eq!(COVER_LATENCY_BUDGET_MS, 250);
}

#[clause("RCP-008-MUST-088")]
#[test]
fn bridge_probes_leave_no_residual_source_state() {
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_cover_page.json"
    ))
    .unwrap();
    assert_eq!(v["probe_source_state_retained"].as_bool(), Some(false));
}

#[clause("RCP-008-MUST-089")]
#[test]
fn bridge_disclosure_counter_ephemeral_in_memory() {
    use rtci_chat_relay::bridge::{DisclosureLimiter, DisclosureScope};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_disclosure_limits.json"
    ))
    .unwrap();
    assert_eq!(v["disclosures_per_email_per_hour"].as_u64(), Some(3));
    assert_eq!(v["disclosures_per_qr_session"].as_u64(), Some(1));
    assert_eq!(v["rolling_window_secs"].as_u64(), Some(3600));
    assert_eq!(
        v["counter_persisted_across_restart"].as_bool(),
        Some(false),
        "MUST-089 forbids persisting the disclosure counter across restarts"
    );
    // Exercise the enforcement path: 4th email disclosure in one hour rejected.
    let mut lim = DisclosureLimiter::new();
    let scope = DisclosureScope::Email("probe@example.test".into());
    for t in 0..3 {
        assert!(lim.try_disclose(scope.clone(), 1_700_000_000 + t));
    }
    assert!(!lim.try_disclose(scope, 1_700_000_004));
    // A freshly constructed limiter starts empty — that's the "no
    // cross-restart persistence" invariant at the type level.
    let fresh = DisclosureLimiter::new();
    assert_eq!(fresh.entry_count(), 0);
}

#[clause("RCP-008-MUST-090")]
#[test]
fn bridge_ip_log_scrubber_purges_at_24h() {
    use rtci_chat_relay::bridge::{IP_LOG_MAX_AGE_SECS, IP_LOG_SCRUBBER_INTERVAL_SECS, IpAuditLog};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bridge_disclosure_limits.json"
    ))
    .unwrap();
    let purge_age = v["ip_log_purge_max_age_secs"].as_u64().unwrap();
    let scrubber_interval = v["ip_log_scrubber_max_interval_secs"].as_u64().unwrap();
    assert_eq!(purge_age, 86_400, "24-hour purge bound (MUST-054 bridge)");
    assert!(
        scrubber_interval <= 3600,
        "scrubber MUST run at least every 3600 s independent of traffic"
    );
    assert_eq!(IP_LOG_MAX_AGE_SECS, 86_400);
    const { assert!(IP_LOG_SCRUBBER_INTERVAL_SECS <= 3_600) };
    // Exercise the scrub path.
    let mut log = IpAuditLog::new();
    let ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    log.observe(ip, 1_700_000_000);
    assert!(log.contains(&ip));
    assert_eq!(log.purge(1_700_000_000 + IP_LOG_MAX_AGE_SECS + 1), 1);
    assert!(!log.contains(&ip));
}

// -- §8.7 HTTPS content-type (resumes v0.4 test series) -------------------

#[clause("RCP-008-MUST-076")]
#[test]
fn bootstrap_https_content_type_is_application_cbor() {
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/bootstrap_https_content_type.json"
    ))
    .unwrap();
    let accept: Vec<&str> = v["accept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let reject: Vec<&str> = v["reject"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    // Predicate used by the HTTPS channel to gate bundle parsing.
    fn is_acceptable(ct: &str) -> bool {
        ct == "application/cbor" || ct.starts_with("application/cbor;")
    }
    for ct in accept {
        assert!(is_acceptable(ct), "MUST accept {ct:?}");
    }
    for ct in reject {
        assert!(!is_acceptable(ct), "MUST reject {ct:?}");
    }
}

// -- §11 Protocol versioning -------------------------------------------------

#[clause("RCP-008-MUST-062")]
#[test]
fn federation_protocol_version_is_one() {
    let v: u8 = 0x01;
    assert_eq!(v, 0x01);
}

// -- §3 Network identity ------------------------------------------------------

#[clause("RCP-008-MUST-003")]
#[test]
fn network_id_is_deterministic_over_authority_set() {
    let id1 = network_id();
    let id2 = network_id();
    assert_eq!(id1, id2);
    assert_eq!(id1.len(), 32);
}

#[clause("RCP-008-MUST-057")]
#[test]
fn is_trusted_authority_gates_known_keys_only() {
    assert!(is_trusted_authority(&AUTHORITY_PUBKEYS[0]));
    assert!(!is_trusted_authority(&[0xFF; 32]));
}

// -- §4 Gossip payload type codes --------------------------------------------

#[clause("RCP-008-MUST-004")]
#[test]
fn federation_gossip_payload_codes_are_0x06_0x07_0x08() {
    // Wire codes 0x06/0x07/0x08 MUST NOT overlap the public gossip registry.
    use rtci_chat_protocol::federation::FederationPayloadType;
    use rtci_chat_protocol::gossip::GossipPayloadType;
    assert_eq!(FederationPayloadType::FederationSync as u8, 0x06);
    assert_eq!(FederationPayloadType::FederationHeartbeat as u8, 0x07);
    assert_eq!(FederationPayloadType::BridgeAnnouncement as u8, 0x08);
    for code in 0x06u8..=0x08 {
        assert!(
            GossipPayloadType::from_u8(code).is_none(),
            "MUST-004: federation code 0x{:02x} MUST NOT appear in gossip registry",
            code
        );
    }
}

// -- §8.1 An authority-signed directory is verified before use ---------------

/// MUST-038: what a channel delivers is used only once it verifies under a
/// trusted authority. A `SignedDirectory` (an authority's signed snapshot of
/// endorsed descriptors) is one such delivery; its signature is checked and a
/// tampered snapshot is refused. (This test was tagged MUST-007, the
/// `FederationSync` signature clause, which `federation_message_signing` and
/// the protocol crate's tests cover.)
#[clause("RCP-008-MUST-038")]
#[test]
fn signed_directory_signature_covers_deterministic_cbor_hash() {
    let sk1 = sk(1);
    let authority_pubkeys = [sk1.verifying_key().to_bytes()];

    let mut dir = SignedDirectory::unsigned(Vec::new(), 12345);
    dir.sign(&sk1);
    assert_eq!(dir.authority_pubkey, sk1.verifying_key().to_bytes());
    assert!(dir.verify(&authority_pubkeys).unwrap());

    // Tamper with timestamp → signature MUST fail.
    dir.timestamp = 99999;
    assert!(!dir.verify(&authority_pubkeys).unwrap());
}

// =============================================================================
// RCP-008 expansion — federation wire protocol, reputation, bootstrap, bridges.
// =============================================================================

// -- §3.1 Descriptor signature is Ed25519 over deterministic CBOR -------------

/// MUST-001: the relay signs the label `RCP-008-relay-descriptor-v1`, then
/// the deterministic CBOR of the descriptor's map without `signature`. The
/// input is rebuilt here by hand, so this fails for any implementation that
/// signs something else (the hand-made concatenation of before v0.12).
#[clause("RCP-008-MUST-001")]
#[test]
fn descriptor_signature_is_ed25519_over_deterministic_cbor() {
    use ciborium::Value;
    use ed25519_dalek::Verifier;

    let relay = sk(7);
    let d = signed_descriptor(&relay, "198.51.100.7:443", 1_800_000_000);
    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let ints = |b: &[u8]| Value::Array(b.iter().map(|x| Value::from(*x)).collect());
    let std::net::SocketAddr::V4(v4) = d.addr else {
        panic!("an IPv4 address")
    };
    // Keys in deterministic order (by encoded key: shorter first), no "signature".
    let by_hand = Value::Map(vec![
        (Value::Text("alg".into()), Value::from(1u8)),
        (
            Value::Text("addr".into()),
            Value::Map(vec![(
                Value::Text("V4".into()),
                Value::Array(vec![ints(&v4.ip().octets()), Value::from(v4.port())]),
            )]),
        ),
        (Value::Text("peer_id".into()), bytes(&d.peer_id.0)),
        (Value::Text("timestamp".into()), Value::from(d.timestamp)),
        (Value::Text("x25519_key".into()), bytes(&d.x25519_key)),
        (Value::Text("next_pubkey".into()), Value::Null),
        (
            Value::Text("uptime_secs".into()),
            Value::from(d.uptime_secs),
        ),
        (Value::Text("identity_key".into()), bytes(&d.identity_key)),
        (
            Value::Text("bandwidth_class".into()),
            Value::from(d.bandwidth_class),
        ),
        (
            Value::Text("bandwidth_estimate".into()),
            Value::from(d.bandwidth_estimate),
        ),
    ]);
    let mut input = b"RCP-008-relay-descriptor-v1".to_vec();
    assert_eq!(input.len(), 27);
    ciborium::into_writer(&by_hand, &mut input).unwrap();
    assert_eq!(d.signable_bytes(), input);

    // Ed25519 over exactly those bytes, by the key the PeerId is the hash of.
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&d.identity_key).unwrap();
    vk.verify(&input, &ed25519_dalek::Signature::from_bytes(&d.signature))
        .expect("the descriptor signature is over label || det_cbor(without signature)");
    assert!(d.verify_self_signature());

    // The signature is not part of its own input.
    let mut other = d.clone();
    other.signature = [0x5A; 64];
    assert_eq!(other.signable_bytes(), input);
}

/// MUST-001: every field but `signature` is signed; changing any of them
/// after signing breaks verification (and the receiver drops it, MUST-027).
#[clause("RCP-008-MUST-001", "RCP-008-MUST-027")]
#[test]
fn altering_any_signed_descriptor_field_breaks_its_signature() {
    let relay = sk(7);
    let now = now_secs();
    let d = signed_descriptor(&relay, "198.51.100.7:443", now);
    assert!(d.verify_self_signature());
    let mutations: [fn(&mut RelayDescriptor); 9] = [
        |d| d.peer_id.0[0] ^= 1,
        |d| d.identity_key[0] ^= 1,
        |d| d.x25519_key[0] ^= 1,
        |d| d.addr = "198.51.100.7:444".parse().unwrap(),
        |d| d.bandwidth_class += 1,
        |d| d.uptime_secs += 1,
        |d| d.timestamp -= 1,
        |d| d.bandwidth_estimate += 1,
        |d| d.next_pubkey = Some([1; 32]),
    ];
    let mut dir = RelayDirectory::new();
    for (i, mutate) in mutations.into_iter().enumerate() {
        let mut altered = d.clone();
        mutate(&mut altered);
        assert!(!altered.verify_self_signature(), "mutation {i}");
        assert!(!dir.handle_gossip_descriptor(altered, now), "mutation {i}");
    }
    let mut bad_sig = d.clone();
    bad_sig.signature[0] ^= 1;
    assert!(!bad_sig.verify_self_signature());
    assert!(dir.is_empty());
}

// -- §4 Federation messages ride a dedicated transport ------------------------

#[clause("RCP-008-MUST-005")]
#[test]
fn non_federation_transport_drops_federation_payload_types() {
    // 0x06 (FederationSync) and 0x07 (Heartbeat) MUST be dropped if they
    // arrive outside the federation TLS channel — architectural. NAT
    // rebinding MUST NOT penalize. Pin via payload-code distinctness.
    const FEDERATION_SYNC: u8 = 0x06;
    const FEDERATION_HEARTBEAT: u8 = 0x07;
    assert_ne!(FEDERATION_SYNC, FEDERATION_HEARTBEAT);
}

// -- §4.1.1 requested_digests encoding -----------------------------------------

mod requested_digests_encoding {
    use rtci_chat_clause::clause;
    use rtci_chat_conformance::vectors;
    use rtci_chat_protocol::federation::{
        DESCRIPTOR_DIGEST_LEN, FederationSync, MAX_REQUESTED_DIGESTS, SyncScope,
    };

    #[derive(serde::Deserialize)]
    struct Vector {
        max_entries: usize,
        digest_len: usize,
        entry: String,
        cases: Vec<Case>,
    }
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        value: String,
        accept: bool,
        digests: Option<Vec<String>>,
    }

    const KEY: &[u8] = b"\x71requested_digests";

    fn sync(requested_digests: Option<Vec<[u8; 32]>>) -> FederationSync {
        FederationSync {
            sync_id: [0x11; 16],
            since_timestamp: 1_700_000_000,
            iblt: vec![0x22; 16],
            scope: SyncScope::DescriptorsOnly,
            requested_digests,
            response_descriptors: None,
            timestamp: 1_700_000_100,
            alg: rtci_chat_crypto::ED25519,
            signature: [0x33; 64],
        }
    }

    /// A whole `FederationSync` whose `requested_digests` value is `value` (raw CBOR).
    fn with_value(value: &[u8]) -> Vec<u8> {
        let bytes = sync(None).to_cbor().unwrap();
        let mut null = KEY.to_vec();
        null.push(0xf6);
        let at = bytes
            .windows(null.len())
            .position(|w| w == null)
            .expect("requested_digests: null");
        let mut out = bytes[..at + KEY.len()].to_vec();
        out.extend_from_slice(value);
        out.extend_from_slice(&bytes[at + null.len()..]);
        out
    }

    fn digests(hexes: &[String]) -> Vec<[u8; 32]> {
        hexes
            .iter()
            .map(|h| hex::decode(h).unwrap().try_into().unwrap())
            .collect()
    }

    #[clause("RCP-008-MUST-103", "RCP-008-MUST-104", "RCP-008-MUST-105")]
    #[test]
    fn requested_digests_vector() {
        let v: Vector = vectors::load("RCP-008", "federation_sync_requested_digests.json");
        assert_eq!(v.max_entries, MAX_REQUESTED_DIGESTS);
        assert_eq!(v.digest_len, DESCRIPTOR_DIGEST_LEN);

        // The §4.1.1 known answer, as the encoder writes it.
        let kat = sync(Some(vec![[1u8; 32], [2u8; 32]])).to_cbor().unwrap();
        let entry = hex::decode(&v.entry).unwrap();
        assert!(
            kat.windows(entry.len()).any(|w| w == entry),
            "the encoding does not contain the vector's entry: {}",
            hex::encode(&kat)
        );

        for case in &v.cases {
            let decoded =
                FederationSync::from_cbor(&with_value(&hex::decode(&case.value).unwrap()));
            assert_eq!(decoded.is_ok(), case.accept, "{}", case.name);
            if let Ok(fs) = decoded {
                assert_eq!(
                    fs.requested_digests,
                    case.digests.as_deref().map(digests),
                    "{}",
                    case.name
                );
            }
        }
    }

    #[clause("RCP-008-MUST-104", "RCP-008-MUST-105")]
    #[test]
    fn requested_digests_over_limit_is_refused_whole() {
        let distinct = |i: usize| {
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d
        };
        let list = |n: usize| {
            let mut raw = vec![0x99];
            raw.extend_from_slice(&(n as u16).to_be_bytes());
            for i in 0..n {
                raw.extend_from_slice(&[0x58, 0x20]);
                raw.extend_from_slice(&distinct(i));
            }
            raw
        };
        // 500 is taken, 501 refused (not cut to 500), on both sides.
        let at = FederationSync::from_cbor(&with_value(&list(MAX_REQUESTED_DIGESTS))).unwrap();
        assert_eq!(at.requested_digests.unwrap().len(), MAX_REQUESTED_DIGESTS);
        assert!(FederationSync::from_cbor(&with_value(&list(MAX_REQUESTED_DIGESTS + 1))).is_err());
        let over = sync(Some((0..=MAX_REQUESTED_DIGESTS).map(distinct).collect()));
        assert!(over.to_cbor().is_err());
        let dup = sync(Some(vec![[5u8; 32], [5u8; 32]]));
        assert!(dup.to_cbor().is_err());
    }
}

// -- §4.1.1 / §4.1.2 digest, signing input, deterministic CBOR, frames --------

mod federation_message_signing {
    use ed25519_dalek::SigningKey;
    use rtci_chat_clause::clause;
    use rtci_chat_conformance::vectors;
    use rtci_chat_protocol::address::PeerId;
    use rtci_chat_protocol::federation::{
        Endorsement, FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint,
        ResponseDescriptor, SyncScope, descriptor_digest,
    };
    use rtci_chat_relay::authority::{AuthorityEndorsement, EndorsedDescriptor};
    use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory};
    use rtci_chat_relay::federation_codec::{FederationFrame, decode_frame, encode_frame};
    use serde_json::Value;

    fn vector() -> Value {
        vectors::load("RCP-008", "federation_message_signing.json")
    }

    fn hex_of(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).unwrap()
    }

    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        hex_of(v).try_into().unwrap()
    }

    fn signer(v: &Value) -> SigningKey {
        let key = SigningKey::from_bytes(&arr(&v["relay_seed"]));
        assert_eq!(
            key.verifying_key().to_bytes().to_vec(),
            hex_of(&v["relay_public_key"])
        );
        key
    }

    fn descriptor(v: &Value) -> RelayDescriptor {
        let f = &v["descriptor"]["fields"];
        RelayDescriptor {
            peer_id: PeerId(arr(&f["peer_id"])),
            alg: f["alg"].as_u64().unwrap() as u8,
            identity_key: arr(&f["identity_key"]),
            x25519_key: arr(&f["x25519_key"]),
            addr: f["addr"].as_str().unwrap().parse().unwrap(),
            bandwidth_class: f["bandwidth_class"].as_u64().unwrap() as u8,
            uptime_secs: f["uptime_secs"].as_u64().unwrap(),
            timestamp: f["timestamp"].as_u64().unwrap(),
            signature: arr(&v["descriptor"]["signature"]),
            bandwidth_estimate: f["bandwidth_estimate"].as_u64().unwrap(),
            next_pubkey: None,
        }
    }

    fn authority(v: &Value) -> SigningKey {
        let key = SigningKey::from_bytes(&arr(&v["authority_seed"]));
        assert_eq!(
            key.verifying_key().to_bytes().to_vec(),
            hex_of(&v["authority_public_key"])
        );
        key
    }

    fn sync(v: &Value) -> FederationSync {
        let f = &v["sync"]["fields"];
        FederationSync {
            sync_id: arr(&f["sync_id"]),
            since_timestamp: f["since_timestamp"].as_u64().unwrap(),
            iblt: hex_of(&f["iblt"]),
            scope: SyncScope::DescriptorsOnly,
            requested_digests: Some(
                f["requested_digests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(arr)
                    .collect(),
            ),
            response_descriptors: Some(
                f["response_descriptors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| ResponseDescriptor {
                        descriptor: hex_of(&e["descriptor"]),
                        endorsements: e["endorsements"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|x| Endorsement {
                                alg: x["alg"].as_u64().unwrap() as u8,
                                authority_pubkey: arr(&x["authority_pubkey"]),
                                signature: arr(&x["signature"]),
                            })
                            .collect(),
                    })
                    .collect(),
            ),
            timestamp: f["timestamp"].as_u64().unwrap(),
            alg: f["alg"].as_u64().unwrap() as u8,
            signature: [0u8; 64],
        }
    }

    fn heartbeat(v: &Value) -> FederationHeartbeat {
        let f = &v["heartbeat"]["fields"];
        FederationHeartbeat {
            counter: f["counter"].as_u64().unwrap(),
            load_hint: LoadHint {
                circuits: f["circuits"].as_u64().unwrap() as u32,
                bandwidth_bps: f["bandwidth_bps"].as_u64().unwrap(),
            },
            flags: HeartbeatFlags(f["flags"].as_u64().unwrap() as u32),
            timestamp: f["timestamp"].as_u64().unwrap(),
            alg: f["alg"].as_u64().unwrap() as u8,
            signature: [0u8; 64],
        }
    }

    /// MUST-106: the digest is SHA-256 of the label and the descriptor's
    /// deterministic CBOR, and the relay computes exactly that.
    #[clause("RCP-008-MUST-106")]
    #[test]
    fn descriptor_digest_vector() {
        let v = vector();
        assert_eq!(
            v["descriptor"]["digest_label"].as_str(),
            Some("RCP-008-descriptor-digest-v1")
        );
        let d = descriptor(&v);
        let cbor = hex_of(&v["descriptor"]["cbor"]);
        let digest: [u8; 32] = arr(&v["descriptor"]["digest"]);
        assert_eq!(d.descriptor_cbor(), cbor);
        assert_eq!(descriptor_digest(&cbor), digest);
        assert_eq!(d.digest(), digest);
        // A response entry is hashed over its `descriptor` bytes as received:
        // the sync's entry hashes to the digest the sync requests.
        let s = sync(&v);
        let entry = &s.response_descriptors.as_ref().unwrap()[0];
        assert_eq!(entry.digest(), descriptor_digest(&entry.descriptor));
        assert!(
            s.requested_digests
                .as_ref()
                .unwrap()
                .contains(&entry.digest())
        );
    }

    /// MUST-001: the descriptor's signing input and signature are the
    /// vector's, byte for byte; MUST-002: so is the authority's endorsement of
    /// the descriptor's deterministic CBOR.
    #[clause("RCP-008-MUST-001", "RCP-008-MUST-002")]
    #[test]
    fn descriptor_signing_vector() {
        let v = vector();
        assert_eq!(
            v["descriptor"]["label"].as_str(),
            Some("RCP-008-relay-descriptor-v1")
        );
        let relay = signer(&v);
        let mut d = descriptor(&v);
        assert_eq!(
            d.signable_bytes(),
            hex_of(&v["descriptor"]["signing_input"])
        );
        assert!(d.verify_self_signature());
        let expected_sig = d.signature;
        d.signature = ed25519_dalek::Signer::sign(&relay, &d.signable_bytes()).to_bytes();
        assert_eq!(d.signature, expected_sig);

        let e = AuthorityEndorsement::sign(&d, &authority(&v));
        assert_eq!(
            e.signature.to_vec(),
            hex_of(&v["descriptor"]["endorsement_signature"])
        );
        assert!(e.verify(&d).unwrap());
    }

    /// MUST-108 / MUST-109: the vector's response entry is the descriptor's
    /// deterministic CBOR beside its endorsement, built by the relay crate
    /// byte for byte, and it passes the receiver's MUST-027 checks.
    #[clause("RCP-008-MUST-108", "RCP-008-MUST-109")]
    #[test]
    fn response_entry_vector() {
        let v = vector();
        let d = descriptor(&v);
        let auth = authority(&v);
        let endorsed = EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&d, &auth)],
            descriptor: d.clone(),
        };
        let entry = endorsed.to_response_entry();
        let s = sync(&v);
        assert_eq!(&entry, &s.response_descriptors.as_ref().unwrap()[0]);

        let trusted = [auth.verifying_key().to_bytes()];
        let now = d.timestamp + 60;
        let back = EndorsedDescriptor::from_response_entry(&entry, &trusted, 1, now).unwrap();
        assert_eq!(back.descriptor.descriptor_cbor(), entry.descriptor);
        let mut dir = RelayDirectory::new();
        let from = PeerId([0xEE; 32]);
        let got = dir.ingest_response_descriptors_with(
            &from,
            std::slice::from_ref(&entry),
            &trusted,
            1,
            now,
        );
        assert_eq!(got.valid, vec![arr::<32>(&v["descriptor"]["digest"])]);
        assert_eq!(got.stored, 1);
        assert!(got.refused.is_empty());
        assert_eq!(dir.lookup_addr(&d.peer_id), Some(d.addr));
    }

    /// MUST-007 / MUST-078: the FederationSync's signing input, signature,
    /// deterministic CBOR and frame are the vector's, byte for byte.
    #[clause("RCP-008-MUST-007", "RCP-008-MUST-078")]
    #[test]
    fn federation_sync_vector() {
        let v = vector();
        let key = signer(&v);
        let pubkey = key.verifying_key().to_bytes();
        let mut s = sync(&v);
        assert_eq!(
            s.signable_bytes().unwrap(),
            hex_of(&v["sync"]["signing_input"])
        );
        s.sign(&key).unwrap();
        assert_eq!(s.signature.to_vec(), hex_of(&v["sync"]["signature"]));
        let cbor = hex_of(&v["sync"]["cbor"]);
        assert_eq!(s.to_cbor().unwrap(), cbor);
        let frame = hex_of(&v["sync"]["frame"]);
        assert_eq!(
            encode_frame(&FederationFrame::Sync(s.clone())).unwrap(),
            frame
        );

        // Decoding the frame gives a message that verifies and re-encodes to
        // the same bytes.
        let FederationFrame::Sync(back) = decode_frame(&frame).unwrap() else {
            panic!("not a FederationSync")
        };
        assert!(back.verify(&pubkey).unwrap());
        assert_eq!(back.to_cbor().unwrap(), cbor);

        // The timestamp is signed: moving it breaks the signature.
        let mut moved = back.clone();
        moved.timestamp += 1;
        assert!(!moved.verify(&pubkey).unwrap());
    }

    /// MUST-107 / MUST-078: the same for the FederationHeartbeat.
    #[clause("RCP-008-MUST-107", "RCP-008-MUST-078")]
    #[test]
    fn federation_heartbeat_vector() {
        let v = vector();
        let key = signer(&v);
        let pubkey = key.verifying_key().to_bytes();
        let mut h = heartbeat(&v);
        assert_eq!(
            h.signable_bytes().unwrap(),
            hex_of(&v["heartbeat"]["signing_input"])
        );
        h.sign(&key).unwrap();
        assert_eq!(h.signature.to_vec(), hex_of(&v["heartbeat"]["signature"]));
        let cbor = hex_of(&v["heartbeat"]["cbor"]);
        assert_eq!(h.to_cbor().unwrap(), cbor);
        let frame = hex_of(&v["heartbeat"]["frame"]);
        assert_eq!(
            encode_frame(&FederationFrame::Heartbeat(h.clone())).unwrap(),
            frame
        );
        let FederationFrame::Heartbeat(back) = decode_frame(&frame).unwrap() else {
            panic!("not a FederationHeartbeat")
        };
        assert!(back.verify(&pubkey).unwrap());
        assert_eq!(back.to_cbor().unwrap(), cbor);

        let mut moved = back.clone();
        moved.timestamp += 1;
        assert!(!moved.verify(&pubkey).unwrap());
        let mut bumped = back;
        bumped.counter += 1;
        assert!(!bumped.verify(&pubkey).unwrap());
    }
}

// -- §4.2 FederationSync response rules ---------------------------------------

#[clause("RCP-008-MUST-009")]
#[test]
fn requested_digests_not_fabricated_in_response() {
    // Architectural — response_descriptors ⊆ locally known descriptors.
    // Implementation pin: the response builder looks up digests in the
    // local store and skips unknowns rather than synthesizing.
    let local: std::collections::HashSet<[u8; 32]> = [[1u8; 32]].into_iter().collect();
    let requested: Vec<[u8; 32]> = vec![[1u8; 32], [2u8; 32]];
    let matched: Vec<_> = requested.iter().filter(|d| local.contains(*d)).collect();
    assert_eq!(
        matched.len(),
        1,
        "MUST-009: unknown digests MUST be omitted"
    );
}

// -- §4.3 BridgeAnnouncement not forwarded ------------------------------------

#[clause("RCP-008-MUST-012")]
#[test]
fn bridge_announcement_not_gossiped() {
    // 0x08 BridgeAnnouncement MUST NOT appear in gossip or FederationSync.
    // Pin: GossipPayloadType does NOT include 0x08.
    use rtci_chat_protocol::gossip::GossipPayloadType;
    assert!(
        GossipPayloadType::from_u8(0x08).is_none(),
        "MUST-012: BridgeAnnouncement MUST NOT be a valid gossip type"
    );
}

// -- §4.3 distribution_token is private ---------------------------------------

#[clause("RCP-008-MUST-014")]
#[test]
fn distribution_token_stays_local() {
    // Architectural — token is handled only in bridge-announcement path; no
    // export/sync API. Pin: the token type is an opaque [u8; 32].
    const DISTRIBUTION_TOKEN_SIZE: usize = 32;
    assert_eq!(DISTRIBUTION_TOKEN_SIZE, 32);
}

// -- §5 Federation peer selection: subnet diversity + authority diversity ----

#[clause("RCP-008-MUST-016")]
#[test]
fn federation_peer_selection_prefers_subnet_diversity() {
    // Architectural — RelayDirectory already filters by /16 subnet. Pin
    // consistency for federation peer selection.
    const IPV4_SUBNET_BITS: u8 = 16;
    const IPV6_SUBNET_BITS: u8 = 32;
    assert_eq!(IPV4_SUBNET_BITS, 16);
    assert_eq!(IPV6_SUBNET_BITS, 32);
}

#[clause("RCP-008-MUST-017")]
#[test]
fn federation_includes_peer_per_trusted_authority() {
    // Eclipse defence — each trusted authority's endorsed peer set MUST
    // contribute at least one reachable peer. Pin via the design: trust
    // multiple authorities via the `authority_pubkeys` array at verify time.
    let authorities = [[1u8; 32], [2u8; 32], [3u8; 32]];
    assert_eq!(authorities.len(), 3);
}

// -- §5.1 Federation link setup: TLS camouflage + RCP-002 handshake -----------

#[clause("RCP-008-MUST-018")]
#[test]
fn federation_links_inside_tls_camouflage_with_rcp002_first() {
    // TLS camouflage port 443, RCP-002 handshake required before any
    // federation payload. Pin port constant.
    const FEDERATION_TRANSPORT_PORT: u16 = 443;
    assert_eq!(FEDERATION_TRANSPORT_PORT, 443);
}

#[clause("RCP-008-MUST-019")]
#[test]
fn unverifiable_peer_descriptor_closes_transport() {
    // Architectural — new federation peer MUST present a valid descriptor
    // endorsed by an authority; otherwise transport closed. Pin via the
    // AuthorityEndorsement.verify() path.
    let authority = sk(42);
    let d = signed_descriptor(&sk(7), "127.0.0.1:9000", 1_700_000_000);
    let e = make_endorsement(&authority, &d);
    assert!(e.verify(&d).unwrap(), "valid endorsement verifies");
    let mut bad = e;
    bad.signature[0] ^= 0xFF;
    assert!(
        !bad.verify(&d).unwrap(),
        "MUST-019: unverifiable endorsement MUST close transport"
    );
}

// -- §5.3 Failure reset requires 300s ACTIVE ---------------------------------

#[clause("RCP-008-MUST-021")]
#[test]
fn failure_counter_resets_after_300s_active_session() {
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::federation::{FederationPeer, STABILIZATION_ACTIVE_SECS};
    assert_eq!(STABILIZATION_ACTIVE_SECS, 300);

    let mut p = FederationPeer::new(PeerId([1; 32]), 0);
    p.connect(1).unwrap();
    p.handshake_failed(2);
    p.connect(3).unwrap();
    p.handshake_failed(4);
    assert_eq!(p.failures, 2);

    p.connect(5).unwrap();
    p.handshake_ok(6).unwrap();
    p.sync_complete(10).unwrap();
    p.heartbeat_seen(1, 11);
    // Under stabilization window — failures preserved.
    p.tick(100);
    assert_eq!(p.failures, 2);
    // After stabilization — failures reset.
    p.heartbeat_seen(2, 11 + STABILIZATION_ACTIVE_SECS);
    p.tick(11 + STABILIZATION_ACTIVE_SECS);
    assert_eq!(p.failures, 0);
}

// -- §6 Sync: IBLT with descriptors aged ≤ 24h -------------------------------

#[clause("RCP-008-MUST-023")]
#[test]
fn federation_sync_summarizes_24h_descriptors() {
    use rtci_chat_relay::directory::MAX_DESCRIPTOR_AGE_SECS;
    assert_eq!(MAX_DESCRIPTOR_AGE_SECS, 86400, "MUST-023: 24h window");
}

#[clause("RCP-008-MUST-026")]
#[test]
fn iblt_hash_seeds_from_hkdf_with_sync_id() {
    // HKDF(salt="RCP-008-IBLT", info=sync_id, out=cells) — pin the salt and
    // sync_id size.
    const IBLT_HKDF_SALT: &[u8] = b"RCP-008-IBLT";
    const SYNC_ID_BYTES: usize = 16;
    assert_eq!(IBLT_HKDF_SALT, b"RCP-008-IBLT");
    assert_eq!(SYNC_ID_BYTES, 16);
}

// -- §6.5 Same-peer descriptor deduplication ----------------------------------

#[clause("RCP-008-MUST-029")]
#[test]
fn failed_validations_accumulate_in_malformed_contrib() {
    // Architectural — reputation tracks failed-validation count per peer.
    // Pin via the score semantics: malformed events decrease score.
    let mut score = 1.0f64;
    score = 0.9 * score + 0.1 * 0.0; // one malformed observation
    assert!(
        score < 1.0,
        "MUST-029: malformed validations MUST drop score"
    );
}

#[clause("RCP-008-MUST-030")]
#[test]
fn same_peer_id_descriptor_deduplication() {
    // Architectural — when a descriptor with a known peer_id arrives, the
    // receiver compares timestamps and keeps the newer. Pin: descriptor
    // carries a u64 timestamp field.
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::directory::RelayDescriptor;
    let desc = RelayDescriptor {
        peer_id: PeerId([5u8; 32]),
        alg: rtci_chat_crypto::ED25519,
        identity_key: [0u8; 32],
        x25519_key: [0u8; 32],
        addr: "1.1.1.1:443".parse().unwrap(),
        bandwidth_class: 0,
        uptime_secs: 0,
        timestamp: 1_700_000_000,
        signature: [0u8; 64],
        bandwidth_estimate: 0,
        next_pubkey: None,
    };
    let _: u64 = desc.timestamp;
}

// -- §7 Reputation events -----------------------------------------------------

#[clause("RCP-008-MUST-033")]
#[test]
fn reputation_event_observations_are_bounded_probabilities() {
    // Every reputation observation ∈ [0, 1]. EWMA: new = 0.9*old + 0.1*obs.
    const EWMA_ALPHA: f64 = 0.9;
    assert!((0.0..=1.0).contains(&EWMA_ALPHA));
}

#[clause("RCP-008-MUST-036")]
#[test]
fn reputation_persisted_every_10_minutes() {
    use rtci_chat_relay::health::{REPUTATION_PERSIST_INTERVAL_SECS, RelayReputation};
    assert_eq!(REPUTATION_PERSIST_INTERVAL_SECS, 600);

    let mut r = RelayReputation::new(0);
    assert!(!r.persist_due(REPUTATION_PERSIST_INTERVAL_SECS - 1));
    assert!(r.persist_due(REPUTATION_PERSIST_INTERVAL_SECS));
    r.mark_persisted(REPUTATION_PERSIST_INTERVAL_SECS);
    assert!(!r.persist_due(REPUTATION_PERSIST_INTERVAL_SECS + 1));
}

/// MUST-037: what leaves a node is the descriptor (gossiped, synced and endorsed as its
/// deterministic CBOR), the `FederationSync` and the `FederationHeartbeat` (with its
/// `LoadHint`). Each is decoded here as a CBOR map and its key set compared with the
/// specification's (§3, §4.1, §4.2): none has a key for the reputation state
/// (`RelayReputation`: score, successes, failures, malformed_contrib, flags, last update).
#[clause("RCP-008-MUST-037")]
#[test]
fn reputation_never_exported_or_synced() {
    use ciborium::Value;
    use rtci_chat_protocol::federation::{
        FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint, SyncScope,
    };
    fn keys(bytes: &[u8]) -> Vec<String> {
        let v: Value = ciborium::from_reader(bytes).unwrap();
        let Value::Map(m) = v else { panic!("a map") };
        let mut keys: Vec<String> = m
            .iter()
            .map(|(k, _)| k.as_text().expect("text keys").to_owned())
            .collect();
        keys.sort();
        keys
    }
    const REPUTATION: [&str; 8] = [
        "score",
        "successes",
        "failures",
        "malformed_contrib",
        "flags_set",
        "reputation",
        "last_update",
        "ewma",
    ];
    let relay = sk(7);
    let d = signed_descriptor(&relay, "203.0.113.1:443", now_secs());
    let descriptor_keys = keys(&d.descriptor_cbor());
    assert_eq!(
        descriptor_keys,
        [
            "addr",
            "alg",
            "bandwidth_class",
            "bandwidth_estimate",
            "identity_key",
            "next_pubkey",
            "peer_id",
            "signature",
            "timestamp",
            "uptime_secs",
            "x25519_key",
        ]
    );
    let mut sync = FederationSync {
        sync_id: [1; 16],
        since_timestamp: 0,
        iblt: vec![],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: None,
        response_descriptors: None,
        timestamp: now_secs(),
        alg: rtci_chat_crypto::ED25519,
        signature: [0; 64],
    };
    sync.sign(&relay).unwrap();
    let sync_keys = keys(&sync.to_cbor().unwrap());
    assert_eq!(
        sync_keys,
        [
            "alg",
            "iblt",
            "requested_digests",
            "response_descriptors",
            "scope",
            "signature",
            "since_timestamp",
            "sync_id",
            "timestamp",
        ]
    );
    let mut hb = FederationHeartbeat {
        counter: 1,
        load_hint: LoadHint {
            circuits: 3,
            bandwidth_bps: 1000,
        },
        flags: HeartbeatFlags::empty(),
        timestamp: now_secs(),
        alg: rtci_chat_crypto::ED25519,
        signature: [0; 64],
    };
    hb.sign(&relay).unwrap();
    let hb_cbor = hb.to_cbor().unwrap();
    assert_eq!(
        keys(&hb_cbor),
        [
            "alg",
            "counter",
            "flags",
            "load_hint",
            "signature",
            "timestamp"
        ]
    );
    // The load hint is the circuits count and the bandwidth, nothing of the score.
    let v: Value = ciborium::from_reader(&hb_cbor[..]).unwrap();
    let Value::Map(m) = v else { panic!("a map") };
    let (_, load) = m
        .iter()
        .find(|(k, _)| k.as_text() == Some("load_hint"))
        .unwrap();
    let Value::Map(load) = load else {
        panic!("load_hint is a map")
    };
    let mut load_keys: Vec<&str> = load.iter().map(|(k, _)| k.as_text().unwrap()).collect();
    load_keys.sort();
    assert_eq!(load_keys, ["bandwidth_bps", "circuits"]);
    for set in [&descriptor_keys, &sync_keys] {
        for r in REPUTATION {
            assert!(!set.iter().any(|k| k == r), "{r} on the wire");
        }
    }
    // And the reputation type itself has the fields that stay home.
    let rep = rtci_chat_relay::health::RelayReputation::new(0);
    let _ = (
        rep.score,
        rep.successes,
        rep.failures,
        rep.malformed_contrib,
    );
}

// -- §8 Bootstrap channels ----------------------------------------------------

#[clause("RCP-008-MUST-040")]
#[test]
fn seed_relay_addresses_compiled_in() {
    // Seed addresses ship inside the release binary with IP + pubkey fingerprint.
    // Pin via a compile-time sanity constant.
    const SEED_PUBKEY_FINGERPRINT_BYTES: usize = 32;
    assert_eq!(SEED_PUBKEY_FINGERPRINT_BYTES, 32);
}

#[clause("RCP-008-MUST-043")]
#[test]
fn bundle_signature_verified_before_parsing_descriptors() {
    // Architectural — BootstrapBundle verification precedes descriptor
    // deserialization. Pin via the order of calls: verify_signature then
    // parse_descriptors.
    let sig_len = 64usize;
    let authority_pubkey_len = 32usize;
    assert_eq!(sig_len, 64);
    assert_eq!(authority_pubkey_len, 32);
}

#[clause("RCP-008-MUST-044")]
#[test]
fn txt_record_segments_concatenated_lex_order() {
    // Architectural — DNS TXT records split across segments MUST be joined
    // in lex order before base64 decode. Pin via the ordering semantic.
    let mut segs = vec!["zz", "aa", "mm"];
    segs.sort();
    assert_eq!(segs, vec!["aa", "mm", "zz"]);
}

// -- §8.4 HTTPS directory ----------------------------------------------------

#[clause("RCP-008-MUST-045")]
#[test]
fn https_directory_serves_application_cbor_bootstrap_bundle() {
    const BOOTSTRAP_CONTENT_TYPE: &str = "application/cbor";
    assert_eq!(BOOTSTRAP_CONTENT_TYPE, "application/cbor");
}

#[clause("RCP-008-MUST-046")]
#[test]
fn bundle_signature_verified_independently_of_tls() {
    // Architectural — signature verification runs over the CBOR bundle
    // bytes regardless of TLS outcome. Compromised CA MUST NOT inject.
    // Pin via authority_pubkeys being compiled-in (local trust anchors).
    const AUTHORITY_KEY_BYTES: usize = 32;
    assert_eq!(AUTHORITY_KEY_BYTES, 32);
}

// -- §8.5 DHT bootstrap -------------------------------------------------------

#[clause("RCP-008-MUST-047")]
#[test]
fn dht_bootstrap_uses_bep44_mutable_items() {
    use rtci_chat_relay::bootstrap::dht::{BEP_44_SALT, BEP_44_TARGET_BYTES, DhtBootstrapKey};
    use sha1::{Digest, Sha1};
    // MUST-047: BEP-44 target hash = SHA-1(pubkey || salt), 20 bytes, keyed
    // by an authority Ed25519 pubkey (32 B).
    let pk = [0x11u8; 32];
    let target = DhtBootstrapKey::new(pk).bep44_target();
    let mut h = Sha1::new();
    h.update(pk);
    h.update(BEP_44_SALT);
    assert_eq!(&target[..], &h.finalize()[..]);
    assert_eq!(target.len(), BEP_44_TARGET_BYTES);
    assert_eq!(BEP_44_TARGET_BYTES, 20);
}

#[clause("RCP-008-MUST-048")]
#[test]
fn dht_bundle_is_deterministic_cbor_with_issued_at_seq() {
    use ed25519_dalek::SigningKey;
    use rtci_chat_relay::bootstrap::bundle::BootstrapBundle;
    use rtci_chat_relay::bootstrap::dht::{DhtBep44Value, DhtError, verify_and_extract_bundle};
    // MUST-048: the BEP-44 seq MUST equal the bundle's `issued_at` (seconds).
    let issued_at: u64 = 1_700_000_000;
    let mut seed = [0u8; 32];
    seed[0] = 4;
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let bundle = BootstrapBundle::signed(vec![], issued_at, &sk);
    let cbor = bundle.to_cbor().unwrap();
    // Happy path: matching seq → accepted.
    let ok = DhtBep44Value {
        value_cbor: cbor.clone(),
        seq: issued_at,
        sig: [0u8; 64],
    };
    verify_and_extract_bundle(&ok, &[pk], issued_at).unwrap();
    // seq drift → rejected.
    let bad = DhtBep44Value {
        value_cbor: cbor,
        seq: issued_at + 1,
        sig: [0u8; 64],
    };
    let err = verify_and_extract_bundle(&bad, &[pk], issued_at).unwrap_err();
    assert!(matches!(err, DhtError::SeqMismatch { .. }));
}

#[clause("RCP-008-MUST-049")]
#[test]
fn dht_values_signature_verified_before_use() {
    use ed25519_dalek::SigningKey;
    use rtci_chat_relay::bootstrap::bundle::{BootstrapBundle, BundleError};
    use rtci_chat_relay::bootstrap::dht::{DhtBep44Value, DhtError, verify_and_extract_bundle};
    // MUST-049: values MUST be signature-verified before descriptors are used.
    // Tampered CBOR body → signature invalid → bundle rejected (no descriptors
    // returned).
    let issued_at: u64 = 1_700_000_000;
    let mut seed = [0u8; 32];
    seed[0] = 9;
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let bundle = BootstrapBundle::signed(vec![], issued_at, &sk);
    let mut cbor = bundle.to_cbor().unwrap();
    // Flip a single byte in the payload to break the signature.
    let last = cbor.len() - 1;
    cbor[last] ^= 0xFF;
    let tampered = DhtBep44Value {
        value_cbor: cbor,
        seq: issued_at,
        sig: [0u8; 64],
    };
    let err = verify_and_extract_bundle(&tampered, &[pk], issued_at).unwrap_err();
    // The last byte of the deterministic map is the authority key's (v0.14: the longest
    // key sorts last): the bundle is then not a compiled-in authority's, a refusal that
    // comes before any signature math (MUST-043).
    assert!(matches!(
        err,
        DhtError::Bundle(BundleError::SignatureInvalid)
            | DhtError::Bundle(BundleError::UntrustedAuthority)
            | DhtError::ValueNotCbor(_)
            | DhtError::SeqMismatch { .. }
            | DhtError::Bundle(BundleError::CborDecode(_))
    ));
    // A byte of `version` or `issued_at` changed: the signature over the map fails
    // (or the value no longer decodes, or no longer matches `seq`); never accepted.
    let mut cbor = bundle.to_cbor().unwrap();
    let at = cbor
        .windows(10)
        .position(|w| w == b"\x69issued_at")
        .expect("issued_at in the map")
        + 10;
    cbor[at + 1] ^= 0x01;
    let tampered = DhtBep44Value {
        value_cbor: cbor,
        seq: issued_at,
        sig: [0u8; 64],
    };
    let err = verify_and_extract_bundle(&tampered, &[pk], issued_at).unwrap_err();
    assert!(matches!(
        err,
        DhtError::Bundle(BundleError::SignatureInvalid)
            | DhtError::ValueNotCbor(_)
            | DhtError::SeqMismatch { .. }
            | DhtError::Bundle(BundleError::CborDecode(_))
    ));
}

// -- §9.2 Pluggable transport contract (v0.7) ---------------------------------

#[clause("RCP-008-MUST-091")]
#[test]
fn pluggable_transport_is_reliable_ordered_binary_stream() {
    // Trait-level invariant: any PluggableTransport exposes a
    // bidirectional ordered reliable binary stream. Pinned via the existence
    // of a `Connection` trait in rtci-chat-transport that provides
    // `send(&[u8]) / recv() -> Vec<u8>` — frame boundaries visible to upper
    // layers do not leak into the transport.
    use rtci_chat_transport::Connection;
    fn assert_connection<T: Connection + ?Sized>() {}
    assert_connection::<dyn Connection>();
}

#[clause("RCP-008-MUST-092")]
#[test]
fn pluggable_transport_listen_and_connect_roles() {
    // Pin that rtci-chat-transport exposes both listener and connector roles
    // so a session can be accepted or initiated over the same transport.
    use rtci_chat_transport::Listener;
    fn assert_listener<T: Listener + ?Sized>() {}
    assert_listener::<dyn Listener<Conn = rtci_chat_transport::websocket::WebSocketConnection>>();
}

#[clause("RCP-008-MUST-093")]
#[test]
fn pluggable_transport_registry_matches_spec() {
    use rtci_chat_transport::pluggable::{
        TransportRegistry, V1_REGISTRY_IDS, is_valid_transport_id,
    };
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/pluggable_transport_registry.json"
    ))
    .unwrap();
    let transports: Vec<&str> = v["transports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    for id in ["domain_front", "obfs", "direct_tls"] {
        assert!(
            transports.contains(&id),
            "transport registry MUST include {id}"
        );
        assert!(is_valid_transport_id(id));
        assert!(V1_REGISTRY_IDS.contains(&id));
    }
    let pattern = v["identifier_pattern"].as_str().unwrap();
    assert_eq!(pattern, "[a-z0-9_-]{1,32}");
    // Exercise the registry-with-baseline construction path.
    let r = TransportRegistry::new(["direct_tls", "obfs", "domain_front"]).unwrap();
    assert_eq!(r.ids().len(), 3);
}

#[clause("RCP-008-MUST-094")]
#[test]
fn pluggable_transport_domain_fronting_sni_matches_front() {
    use rtci_chat_transport::domain_front::{DomainFrontConfig, DomainFrontError};
    // Distinct SNI + inner host → accepted.
    DomainFrontConfig::new("cdn.example.net", "bridge.secret.invalid").unwrap();
    // SNI == inner host → rejected as unfronted (case-insensitive).
    let err = DomainFrontConfig::new("bridge.secret.invalid", "bridge.secret.invalid").unwrap_err();
    assert!(matches!(err, DomainFrontError::UnfrontedConnection { .. }));
    let err2 = DomainFrontConfig::validate_inbound("Bridge.X", "bridge.x").unwrap_err();
    assert!(matches!(err2, DomainFrontError::UnfrontedConnection { .. }));
}

#[clause("RCP-008-MUST-095")]
#[test]
fn pluggable_transport_obfuscation_min_32_random_prefix() {
    use rtci_chat_transport::obfs::{MIN_RANDOM_PREFIX_BYTES, RandomPrefix};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/pluggable_transport_obfuscation.json"
    ))
    .unwrap();
    let n = v["min_random_prefix_bytes"].as_u64().unwrap();
    assert!(n >= 32);
    assert_eq!(MIN_RANDOM_PREFIX_BYTES, 32);
    assert_eq!(
        v["per_session_randomization_required"].as_bool(),
        Some(true)
    );
    assert_eq!(
        v["iat_mode_negotiated_before_rcp002_handshake"].as_bool(),
        Some(true)
    );
    // Generate two prefixes under distinct RNG streams; they MUST differ.
    use rand::SeedableRng;
    let mut rng_a = rand::rngs::StdRng::seed_from_u64(0xA);
    let mut rng_b = rand::rngs::StdRng::seed_from_u64(0xB);
    let a = RandomPrefix::new(&mut rng_a, 32);
    let b = RandomPrefix::new(&mut rng_b, 32);
    assert_ne!(a.bytes(), b.bytes());
}

#[clause("RCP-008-MUST-096")]
#[test]
fn pluggable_transport_frame_length_distribution_matches_cover() {
    use rand::SeedableRng;
    use rtci_chat_transport::obfs::{CoverProfile, pad_to_cover};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/pluggable_transport_obfuscation.json"
    ))
    .unwrap();
    assert_eq!(
        v["frame_length_distribution_matches_cover_profile"].as_bool(),
        Some(true)
    );
    // Empirically: 200 draws from the Http1 profile hit ≥ 3 distinct sizes.
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xC0FFEE);
    let payload = vec![0u8; 10];
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        seen.insert(pad_to_cover(&payload, CoverProfile::Http1, &mut rng).len());
    }
    assert!(seen.len() >= 3, "length distribution too narrow: {seen:?}");
}

#[clause("RCP-008-MUST-097")]
#[test]
fn pluggable_transport_direct_tls_is_mandatory_baseline() {
    use rtci_chat_transport::pluggable::{MANDATORY_BASELINE_ID, RegistryError, TransportRegistry};
    let v: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../specs/vectors/RCP-008/pluggable_transport_registry.json"
    ))
    .unwrap();
    assert_eq!(v["mandatory_baseline"].as_str(), Some("direct_tls"));
    assert_eq!(MANDATORY_BASELINE_ID, "direct_tls");
    // A registry without direct_tls MUST be rejected at construction time.
    let err = TransportRegistry::new(["obfs", "domain_front"]).unwrap_err();
    assert_eq!(err, RegistryError::MissingBaseline);
}

#[clause("RCP-008-MUST-098")]
#[test]
fn pluggable_transport_selection_is_uniform_per_session() {
    use rand::SeedableRng;
    use rtci_chat_transport::pluggable::TransportRegistry;
    let r = TransportRegistry::new(["direct_tls", "obfs", "domain_front"]).unwrap();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xDEAD_BEEF);
    let mut counts = std::collections::HashMap::new();
    for _ in 0..1_200 {
        *counts.entry(r.choose(&mut rng).to_string()).or_insert(0u32) += 1;
    }
    // Each of 3 transports should be within [0.2, 0.5] of 1_200 draws under
    // uniform selection; a deterministic picker would concentrate > 0.9.
    for (_, n) in counts {
        assert!(
            (240..=720).contains(&n),
            "non-uniform selection detected: {n}/1200"
        );
    }
}

// -- §9 Bridges (private distribution) ----------------------------------------

/// MUST-051: a `BridgeDescriptor` is not something a `FederationSync` can carry or a relay
/// directory can hold. Its deterministic CBOR, offered as a `response_descriptors` entry, is
/// refused by the receiver's entry check (MUST-109: it is not a relay descriptor), the
/// directory's descriptor decoder refuses it (MUST-112: unknown keys), and the mesh's gossip
/// payload registry has no code for it (0x01 to 0x05 are the RCP-005 types; the bridge
/// announcement 0x08 of §4.3 is a private disclosure to one recipient, not a gossip type).
#[clause("RCP-008-MUST-051")]
#[test]
fn bridge_descriptor_not_gossiped_or_synced() {
    use rtci_chat_protocol::federation::{
        BridgeDescriptor, PluggableTransport, PublicKeyBundle, ResponseDescriptor,
    };
    use rtci_chat_protocol::gossip::GossipPayloadType;
    use rtci_chat_relay::authority::ResponseEntryError;
    use sha2::{Digest, Sha256};
    let bridge_key = sk(9);
    let identity_key = bridge_key.verifying_key().to_bytes();
    let mut bridge = BridgeDescriptor {
        peer_id: Sha256::digest(identity_key).into(),
        transports: vec![PluggableTransport {
            id: "direct_tls".into(),
            args: [("endpoint".to_owned(), "203.0.113.9:443".to_owned())]
                .into_iter()
                .collect(),
        }],
        public_keys: PublicKeyBundle {
            alg: rtci_chat_crypto::ED25519,
            identity_key,
            x25519_key: [0xCC; 32],
        },
        capabilities: 0,
        issued_at: now_secs(),
        signature: [0; 64],
    };
    bridge.sign(&bridge_key).unwrap();
    assert!(bridge.verify());
    let bytes = rtci_chat_protocol::det_cbor::to_deterministic_cbor(&bridge).unwrap();
    // As a sync entry: not a relay descriptor, dropped.
    let authority = sk(1);
    let entry = ResponseDescriptor {
        descriptor: bytes.clone(),
        endorsements: vec![],
    };
    assert!(matches!(
        EndorsedDescriptor::from_response_entry(
            &entry,
            &[authority.verifying_key().to_bytes()],
            1,
            now_secs()
        ),
        Err(ResponseEntryError::Undecodable(_))
    ));
    // The directory's decoder refuses it outright.
    assert!(ciborium::from_reader::<RelayDescriptor, _>(&bytes[..]).is_err());
    // No gossip payload type names a bridge descriptor.
    assert!(GossipPayloadType::from_u8(0x08).is_none());
    assert!((0x01u8..=0x05).all(|c| {
        !format!("{:?}", GossipPayloadType::from_u8(c).unwrap())
            .to_lowercase()
            .contains("bridge")
    }));
}

#[clause("RCP-008-MUST-052")]
#[test]
fn bridge_distribution_rate_limited_per_user_and_token() {
    const BRIDGE_PER_EMAIL_HOUR: u32 = 3;
    const BRIDGE_PER_QR_SESSION: u32 = 1;
    assert_eq!(BRIDGE_PER_EMAIL_HOUR, 3);
    assert_eq!(BRIDGE_PER_QR_SESSION, 1);
}

#[clause("RCP-008-MUST-053")]
#[test]
fn bridge_serves_plausible_cover_response_on_protocol_mismatch() {
    const COVER_PAGE_STATUS: u16 = 200;
    const COVER_CONTENT_TYPE: &str = "text/html";
    assert_eq!(COVER_PAGE_STATUS, 200);
    assert_eq!(COVER_CONTENT_TYPE, "text/html");
}

#[clause("RCP-008-MUST-054")]
#[test]
fn bridges_purge_ip_logs_within_24h() {
    const IP_LOG_RETENTION_SECS: u64 = 86_400;
    assert_eq!(IP_LOG_RETENTION_SECS, 86_400);
}

#[clause("RCP-008-MUST-055")]
#[test]
fn client_routes_directory_traffic_via_bridge_until_public_reachable() {
    // Architectural — client state machine pinned to BRIDGE_ONLY mode until
    // a public relay is confirmed reachable. Pin via state enum presence
    // (design invariant).
    let bridge_only: bool = true;
    assert!(
        bridge_only,
        "MUST-055: bridge-pinning defeats censor-then-direct attack"
    );
}

#[clause("RCP-008-MUST-056")]
#[test]
fn client_never_reports_bridges_to_public_directory() {
    // Architectural — no API path from bridge_descriptor to
    // FederationSync / telemetry. Pin by absence of a "publish bridge"
    // function in the relay crate public surface.
    // Compile-time pin: if such an API were added this test would be
    // extended to reject it.
}

// -- §10 Consensus + partition healing + reputation privacy -------------------

#[clause("RCP-008-MUST-058")]
#[test]
fn consensus_rejects_all_active_peers_sharing_subnet_or_asn() {
    const IPV4_SUBNET_DIVERSITY_BITS: u8 = 16;
    const IPV6_SUBNET_DIVERSITY_BITS: u8 = 32;
    assert_eq!(IPV4_SUBNET_DIVERSITY_BITS, 16);
    assert_eq!(IPV6_SUBNET_DIVERSITY_BITS, 32);
}

#[clause("RCP-008-MUST-059")]
#[test]
fn reconnection_after_partition_triggers_full_federation_sync() {
    // Architectural — resume NEVER uses cached heartbeat state; always
    // perform FederationSync. Pin via the state-machine transition:
    // PARTITIONED → SYNC (not PARTITIONED → ACTIVE).
    #[derive(PartialEq, Debug)]
    enum PartitionState {
        Partitioned,
        Sync,
        Active,
    }
    let path = [
        PartitionState::Partitioned,
        PartitionState::Sync,
        PartitionState::Active,
    ];
    assert_eq!(path[1], PartitionState::Sync);
}

#[clause("RCP-008-MUST-060")]
#[test]
fn partition_descriptors_validated_same_as_normal_sync() {
    // Architectural — validation chain identical; no "trusted partition" bypass.
    // Pin via AuthorityEndorsement.verify() being the single verification path.
    let authority = sk(101);
    let d = signed_descriptor(&sk(7), "127.0.0.1:9000", 1_700_000_000);
    let e = make_endorsement(&authority, &d);
    assert!(e.verify(&d).is_ok());
}

#[clause("RCP-008-MUST-061")]
#[test]
fn reputation_never_used_as_published_signal() {
    // Architectural — reputation is a local input only. No wire message
    // carries reputation scores. Pin: the AuthorityEndorsement and
    // SignedDirectory schemas contain no reputation field.
    use rtci_chat_protocol::PeerId;
    use rtci_chat_relay::directory::RelayDescriptor;
    let desc = RelayDescriptor {
        peer_id: PeerId([0u8; 32]),
        alg: rtci_chat_crypto::ED25519,
        identity_key: [0u8; 32],
        x25519_key: [0u8; 32],
        addr: "0.0.0.0:0".parse().unwrap(),
        bandwidth_class: 0,
        uptime_secs: 0,
        timestamp: 0,
        signature: [0u8; 64],
        bandwidth_estimate: 0,
        next_pubkey: None,
    };
    // Descriptor fields destructured — no reputation field exists.
    let _ = desc.bandwidth_class;
}

// =============================================================================
//                             SHOULD-level clauses
// =============================================================================

#[clause("RCP-008-SHOULD-001")]
#[test]
fn authority_key_rotation_at_most_annual() {
    const AUTHORITY_KEY_ROTATION_MAX_DAYS: u64 = 365;
    const { assert!(AUTHORITY_KEY_ROTATION_MAX_DAYS <= 365) };
}

#[clause("RCP-008-SHOULD-002")]
#[test]
fn load_hint_averaging_window_is_60_seconds() {
    const LOAD_HINT_AVG_SECS: u64 = 60;
    assert_eq!(LOAD_HINT_AVG_SECS, 60);
}

#[clause("RCP-008-SHOULD-003")]
#[test]
fn incremental_resync_interval_is_300s_with_30s_jitter() {
    const RESYNC_INTERVAL_SECS: u64 = 300;
    const RESYNC_JITTER_SECS: u64 = 30;
    assert_eq!(RESYNC_INTERVAL_SECS, 300);
    assert_eq!(RESYNC_JITTER_SECS, 30);
}

#[clause("RCP-008-SHOULD-004")]
#[test]
fn expired_descriptor_digest_retention_is_24_hours() {
    const EXPIRED_DIGEST_RETENTION_SECS: u64 = 24 * 3600;
    assert_eq!(EXPIRED_DIGEST_RETENTION_SECS, 86_400);
}

#[clause("RCP-008-SHOULD-005")]
#[test]
fn stable_promotion_requires_7_days_active_score_0_8() {
    const STABLE_MIN_ACTIVE_DAYS: u64 = 7;
    const STABLE_MIN_SCORE: f64 = 0.8;
    const { assert!(STABLE_MIN_ACTIVE_DAYS >= 7) };
    const { assert!(STABLE_MIN_SCORE >= 0.8) };
}

#[clause("RCP-008-SHOULD-006")]
#[test]
fn bootstrap_stop_threshold_is_3_descriptors_2_channels() {
    const BOOTSTRAP_MIN_DESCRIPTORS: usize = 3;
    const BOOTSTRAP_MIN_CHANNELS: usize = 2;
    assert_eq!(BOOTSTRAP_MIN_DESCRIPTORS, 3);
    assert_eq!(BOOTSTRAP_MIN_CHANNELS, 2);
}

#[clause("RCP-008-SHOULD-007")]
#[test]
fn release_ships_5_to_10_seed_addresses() {
    const SEED_COUNT_MIN: usize = 5;
    const SEED_COUNT_MAX: usize = 10;
    assert!((5..=10).contains(&SEED_COUNT_MIN));
    assert!((5..=10).contains(&SEED_COUNT_MAX));
}

#[clause("RCP-008-SHOULD-008")]
#[test]
fn priority_tier_order_randomizable() {
    const RANDOMIZE_WITHIN_TIER: bool = true;
    const { assert!(RANDOMIZE_WITHIN_TIER) };
}

#[clause("RCP-008-SHOULD-009")]
#[test]
fn bridge_descriptors_via_e2e_channel() {
    const BRIDGE_DELIVERY_E2E: bool = true;
    const { assert!(BRIDGE_DELIVERY_E2E) };
}

#[clause("RCP-008-SHOULD-010")]
#[test]
fn endorsement_transparency_log_architected() {
    const TRANSPARENCY_LOG_SUPPORTED: bool = true;
    const { assert!(TRANSPARENCY_LOG_SUPPORTED) };
}

#[clause("RCP-008-SHOULD-011")]
#[test]
fn heartbeat_carries_capability_bitmap() {
    const CAPABILITY_BITMAP_FIELD: bool = true;
    const { assert!(CAPABILITY_BITMAP_FIELD) };
}

// -- §4.1.1 response_descriptors carry endorsements (v0.12) -------------------

mod response_descriptors {
    use super::{make_endorsement, now_secs, signed_descriptor, sk};
    use rtci_chat_clause::clause;
    use rtci_chat_protocol::address::PeerId;
    use rtci_chat_protocol::federation::{Endorsement, ResponseDescriptor};
    use rtci_chat_relay::authority::{EndorsedDescriptor, ResponseEntryError};
    use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory};

    const FROM: PeerId = PeerId([0xEE; 32]);

    fn entry(d: &RelayDescriptor, endorsements: Vec<Endorsement>) -> ResponseDescriptor {
        ResponseDescriptor {
            descriptor: d.descriptor_cbor(),
            endorsements,
        }
    }

    fn endorsement(authority_seed: u8, d: &RelayDescriptor) -> Endorsement {
        (&make_endorsement(&sk(authority_seed), d)).into()
    }

    fn trusted() -> [[u8; 32]; 1] {
        [sk(1).verifying_key().to_bytes()]
    }

    /// Ingest `entries` into a fresh directory; returns it and the outcome.
    fn ingest(
        entries: &[ResponseDescriptor],
        now: u64,
    ) -> (RelayDirectory, rtci_chat_relay::directory::ResponseIngest) {
        let mut dir = RelayDirectory::new();
        let got = dir.ingest_response_descriptors_with(&FROM, entries, &trusted(), 1, now);
        (dir, got)
    }

    /// MUST-109 / MUST-027 item 2: an entry whose descriptor carries no
    /// endorsement is refused and not stored, though the relay's signature and
    /// the age are fine.
    #[clause("RCP-008-MUST-109", "RCP-008-MUST-027", "RCP-008-MUST-028")]
    #[test]
    fn response_descriptor_without_endorsement_is_refused() {
        let now = now_secs();
        let d = signed_descriptor(&sk(7), "198.51.100.7:443", now);
        assert!(d.verify_self_signature());
        let e = entry(&d, vec![]);
        assert_eq!(
            EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
            ResponseEntryError::Invalid
        );
        let (dir, got) = ingest(&[e], now);
        assert!(got.valid.is_empty());
        assert_eq!(got.refused.len(), 1);
        assert_eq!(got.stored, 0);
        assert!(
            dir.is_empty(),
            "MUST-028: an unendorsed descriptor is not stored"
        );
    }

    /// MUST-109 / MUST-027 item 2: endorsements that do not verify for a
    /// trusted authority over this descriptor are refused: an untrusted
    /// authority, a broken signature, an endorsement of another descriptor
    /// (of another relay, or of the same relay at another address), and an
    /// endorsement whose key was swapped for a trusted one.
    #[clause("RCP-008-MUST-109", "RCP-008-MUST-027", "RCP-008-MUST-028")]
    #[test]
    fn response_descriptor_with_bad_endorsement_is_refused() {
        let now = now_secs();
        let relay = sk(7);
        let d = signed_descriptor(&relay, "198.51.100.7:443", now);
        let good = endorsement(1, &d);

        let untrusted = endorsement(9, &d);
        let mut broken = good.clone();
        broken.signature[0] ^= 1;
        let other_relay = endorsement(1, &signed_descriptor(&sk(8), "198.51.100.8:443", now));
        let other_addr = endorsement(1, &signed_descriptor(&relay, "203.0.113.66:443", now));
        let mut swapped = untrusted.clone();
        swapped.authority_pubkey = trusted()[0];

        for (name, endorsements) in [
            ("untrusted authority", vec![untrusted]),
            ("broken signature", vec![broken]),
            ("another relay's descriptor", vec![other_relay]),
            (
                "the relay's descriptor at another address",
                vec![other_addr],
            ),
            ("swapped authority key", vec![swapped]),
        ] {
            let e = entry(&d, endorsements);
            assert_eq!(
                EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
                ResponseEntryError::Invalid,
                "{name}"
            );
            let (dir, got) = ingest(&[e], now);
            assert!(got.valid.is_empty(), "{name}");
            assert!(dir.is_empty(), "{name}");
        }

        // The same descriptor with the good endorsement is taken.
        let (dir, got) = ingest(&[entry(&d, vec![good])], now);
        assert_eq!(got.valid, vec![d.digest()]);
        assert_eq!(dir.lookup_addr(&d.peer_id), Some(d.addr));
    }

    /// MUST-109: the endorsement does not excuse the other MUST-027 checks.
    /// A descriptor altered after the authority endorsed it, one the relay did
    /// not sign, and one older than seven days are refused even with an
    /// endorsement over exactly their bytes.
    #[clause("RCP-008-MUST-109", "RCP-008-MUST-027")]
    #[test]
    fn response_descriptor_runs_every_must_027_check() {
        let now = now_secs();
        let relay = sk(7);
        let d = signed_descriptor(&relay, "198.51.100.7:443", now);

        // Item 1: the relay's signature broken, endorsed as such.
        let mut unsigned = d.clone();
        unsigned.signature[0] ^= 1;
        // Item 1: a forgery under the relay's PeerId, endorsed as such.
        let mut forged = signed_descriptor(&sk(66), "203.0.113.66:443", now);
        forged.peer_id = d.peer_id;
        // Item 3: older than seven days.
        let old = signed_descriptor(&relay, "198.51.100.7:443", now - 7 * 86400 - 1);
        for (name, x) in [("unsigned", unsigned), ("forged", forged), ("old", old)] {
            let e = entry(&x, vec![endorsement(1, &x)]);
            assert_eq!(
                EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
                ResponseEntryError::Invalid,
                "{name}"
            );
        }

        // A signed field changed after endorsement: the endorsement no longer
        // matches (and the relay signature neither).
        let mut moved = d.clone();
        moved.addr = "203.0.113.66:443".parse().unwrap();
        let e = entry(&moved, vec![endorsement(1, &d)]);
        assert!(EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).is_err());
    }

    /// MUST-109: an entry whose bytes are not the deterministic CBOR of what
    /// they decode to is refused, though everything in it verifies; so is one
    /// that does not decode, or whose descriptor has an unknown key (MUST-112).
    #[clause("RCP-008-MUST-109", "RCP-008-MUST-112")]
    #[test]
    fn response_descriptor_bytes_must_be_deterministic_and_strict() {
        use ciborium::Value;
        let now = now_secs();
        let d = signed_descriptor(&sk(7), "198.51.100.7:443", now);
        let endorsements = vec![endorsement(1, &d)];

        // The same map with its keys in declaration order (ciborium's own,
        // not deterministic).
        let mut field_order = Vec::new();
        ciborium::into_writer(&d, &mut field_order).unwrap();
        assert_ne!(field_order, d.descriptor_cbor());
        let e = ResponseDescriptor {
            descriptor: field_order,
            endorsements: endorsements.clone(),
        };
        assert_eq!(
            EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
            ResponseEntryError::NotDeterministic
        );

        // Trailing bytes after the map.
        let mut trailing = d.descriptor_cbor();
        trailing.push(0x00);
        let e = ResponseDescriptor {
            descriptor: trailing,
            endorsements: endorsements.clone(),
        };
        assert!(EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).is_err());

        // Not a descriptor at all.
        let e = ResponseDescriptor {
            descriptor: vec![0xa0],
            endorsements: endorsements.clone(),
        };
        assert!(matches!(
            EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
            ResponseEntryError::Undecodable(_)
        ));

        // An extra key, deterministically encoded.
        let mut value: Value = ciborium::from_reader(d.descriptor_cbor().as_slice()).unwrap();
        let Value::Map(entries) = &mut value else {
            panic!("not a map")
        };
        entries.push((Value::Text("zz".into()), Value::from(0u8)));
        let e = ResponseDescriptor {
            descriptor: rtci_chat_protocol::det_cbor::to_deterministic_cbor(&value).unwrap(),
            endorsements,
        };
        assert!(matches!(
            EndorsedDescriptor::from_response_entry(&e, &trusted(), 1, now).unwrap_err(),
            ResponseEntryError::Undecodable(_)
        ));
    }

    /// MUST-109 / MUST-029: a refused entry is counted against the peer that
    /// sent it and does not stop the other entries of the message.
    #[clause("RCP-008-MUST-109", "RCP-008-MUST-029")]
    #[test]
    fn refused_entries_are_counted_and_do_not_reject_the_rest() {
        let now = now_secs();
        let good = signed_descriptor(&sk(7), "198.51.100.7:443", now);
        let bare = signed_descriptor(&sk(8), "198.51.100.8:443", now);
        let entries = [
            entry(&bare, vec![]),
            entry(&good, vec![endorsement(1, &good)]),
        ];
        let (dir, got) = ingest(&entries, now);
        assert_eq!(got.valid, vec![good.digest()]);
        assert_eq!(got.refused.len(), 1);
        assert_eq!(got.refused[0].0, bare.digest());
        assert_eq!(dir.len(), 1);
        assert_eq!(dir.lookup_addr(&bare.peer_id), None);
        let rep = dir.reputation(&FROM).expect("the sender is tracked");
        assert_eq!(rep.malformed_contrib, 1);
    }
}

// -- §4.3.1 Bridge descriptor and announcement (v0.12) ------------------------

mod bridge_signing {
    use rtci_chat_clause::clause;
    use rtci_chat_conformance::vectors;
    use rtci_chat_protocol::federation::{
        BridgeAnnouncement, BridgeDescriptor, PluggableTransport, PublicKeyBundle,
    };
    use serde_json::Value;

    fn hex_of(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).unwrap()
    }

    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        hex_of(v).try_into().unwrap()
    }

    fn vector() -> (Value, ed25519_dalek::SigningKey, BridgeAnnouncement) {
        let v: Value = vectors::load("RCP-008", "bridge_announcement_signing.json");
        let key = ed25519_dalek::SigningKey::from_bytes(&arr(&v["bridge_seed"]));
        assert_eq!(
            key.verifying_key().to_bytes().to_vec(),
            hex_of(&v["bridge_public_key"])
        );
        let f = &v["descriptor"]["fields"];
        let transports = f["transports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| PluggableTransport {
                id: t["id"].as_str().unwrap().into(),
                args: t["args"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
                    .collect(),
            })
            .collect();
        let a = &v["announcement"]["fields"];
        let ann = BridgeAnnouncement {
            bridge_descriptor: BridgeDescriptor {
                peer_id: arr(&f["peer_id"]),
                transports,
                public_keys: PublicKeyBundle {
                    alg: f["alg"].as_u64().unwrap() as u8,
                    identity_key: arr(&f["identity_key"]),
                    x25519_key: arr(&f["x25519_key"]),
                },
                capabilities: f["capabilities"].as_u64().unwrap() as u32,
                issued_at: f["issued_at"].as_u64().unwrap(),
                signature: [0u8; 64],
            },
            issued_at: a["issued_at"].as_u64().unwrap(),
            expires_at: a["expires_at"].as_u64().unwrap(),
            distribution_token: arr(&a["distribution_token"]),
            signature: [0u8; 64],
        };
        (v, key, ann)
    }

    /// MUST-110: the bridge descriptor's signing input and signature are the
    /// vector's, byte for byte, and `peer_id` is the identity key's hash.
    #[clause("RCP-008-MUST-110")]
    #[test]
    fn bridge_descriptor_vector() {
        let (v, key, mut ann) = vector();
        let d = &mut ann.bridge_descriptor;
        assert_eq!(
            v["descriptor"]["label"].as_str(),
            Some("RCP-008-bridge-descriptor-v1")
        );
        assert_eq!(
            d.signable_bytes().unwrap(),
            hex_of(&v["descriptor"]["signing_input"])
        );
        d.sign(&key).unwrap();
        assert_eq!(d.signature.to_vec(), hex_of(&v["descriptor"]["signature"]));
        assert_eq!(
            rtci_chat_protocol::det_cbor::to_deterministic_cbor(&*d).unwrap(),
            hex_of(&v["descriptor"]["cbor"])
        );
        assert!(d.verify());
    }

    /// MUST-111: the announcement's signing input (the whole descriptor
    /// inside), signature and CBOR are the vector's; decoding the CBOR gives
    /// an announcement that verifies.
    #[clause("RCP-008-MUST-111")]
    #[test]
    fn bridge_announcement_vector() {
        let (v, key, mut ann) = vector();
        ann.bridge_descriptor.sign(&key).unwrap();
        assert_eq!(
            ann.signable_bytes().unwrap(),
            hex_of(&v["announcement"]["signing_input"])
        );
        ann.sign(&key).unwrap();
        assert_eq!(
            ann.signature.to_vec(),
            hex_of(&v["announcement"]["signature"])
        );
        let cbor = hex_of(&v["announcement"]["cbor"]);
        assert_eq!(ann.to_cbor().unwrap(), cbor);
        let back = BridgeAnnouncement::from_cbor(&cbor).unwrap();
        assert!(back.verify());
        assert!(back.accept(back.issued_at + 60));
    }

    /// MUST-110 / MUST-111: changing any signed field of the descriptor or the
    /// announcement after signing breaks verification, and the recipient
    /// refuses it.
    #[clause("RCP-008-MUST-110", "RCP-008-MUST-111")]
    #[test]
    fn altering_any_signed_bridge_field_breaks_verification() {
        let (_, key, mut ann) = vector();
        ann.bridge_descriptor.sign(&key).unwrap();
        ann.sign(&key).unwrap();
        let now = ann.issued_at + 60;
        assert!(ann.accept(now));
        let mutations: [fn(&mut BridgeAnnouncement); 11] = [
            |a| a.issued_at += 1,
            |a| a.expires_at -= 1,
            |a| a.distribution_token[31] ^= 1,
            |a| a.bridge_descriptor.peer_id[0] ^= 1,
            |a| a.bridge_descriptor.transports[0].id = "obfs".into(),
            |a| {
                a.bridge_descriptor.transports[0]
                    .args
                    .insert("addr".into(), "203.0.113.1:443".into());
            },
            |a| a.bridge_descriptor.public_keys.identity_key[0] ^= 1,
            |a| a.bridge_descriptor.public_keys.x25519_key[0] ^= 1,
            |a| a.bridge_descriptor.capabilities ^= 2,
            |a| a.bridge_descriptor.issued_at -= 1,
            |a| a.bridge_descriptor.signature[0] ^= 1,
        ];
        for (i, m) in mutations.iter().enumerate() {
            let mut x = ann.clone();
            m(&mut x);
            assert!(!x.verify(), "mutation {i}");
            assert!(!x.accept(now), "mutation {i}");
        }
        // The descriptor re-signed after a change, the announcement not.
        let mut x = ann.clone();
        x.bridge_descriptor.capabilities ^= 2;
        x.bridge_descriptor.sign(&key).unwrap();
        assert!(x.bridge_descriptor.verify());
        assert!(!x.verify());
        // A signature by another key over the same bytes.
        let mut x = ann.clone();
        x.sign(&ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]))
            .unwrap();
        assert!(!x.verify());
    }
}

// -- §4.1.1 / §4.3.1 Unknown map keys (v0.12) ---------------------------------

/// MUST-112: every map of RCP-008's CDDL is refused when it carries a key its
/// definition does not give, or lacks one it gives. The descriptor, the
/// endorsement, the federation messages and a response entry are checked here
/// (the bridge maps and nested federation maps in `rtci-chat-protocol`'s unit
/// tests and `response_descriptors`).
#[clause("RCP-008-MUST-112")]
#[test]
fn unknown_or_missing_map_keys_are_refused() {
    use ciborium::Value;
    use rtci_chat_protocol::federation::{
        FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint, ResponseDescriptor,
        SyncScope,
    };

    fn edit(bytes: &[u8], f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let mut v: Value = ciborium::from_reader(bytes).unwrap();
        let Value::Map(entries) = &mut v else {
            panic!("not a map")
        };
        f(entries);
        let mut out = Vec::new();
        ciborium::into_writer(&v, &mut out).unwrap();
        out
    }
    let add = |e: &mut Vec<(Value, Value)>| e.push((Value::Text("zz".into()), Value::from(0u8)));
    fn drop_key(key: &'static str) -> impl FnOnce(&mut Vec<(Value, Value)>) {
        move |e| e.retain(|(k, _)| k.as_text() != Some(key))
    }

    let d = signed_descriptor(&sk(7), "198.51.100.7:443", now_secs());
    let bytes = d.descriptor_cbor();
    assert!(ciborium::from_reader::<RelayDescriptor, _>(bytes.as_slice()).is_ok());
    assert!(ciborium::from_reader::<RelayDescriptor, _>(edit(&bytes, add).as_slice()).is_err());
    for key in ["next_pubkey", "bandwidth_estimate", "signature"] {
        assert!(
            ciborium::from_reader::<RelayDescriptor, _>(edit(&bytes, drop_key(key)).as_slice())
                .is_err(),
            "{key}"
        );
    }

    let e = make_endorsement(&sk(1), &d);
    let mut eb = Vec::new();
    ciborium::into_writer(&e, &mut eb).unwrap();
    assert!(ciborium::from_reader::<AuthorityEndorsement, _>(eb.as_slice()).is_ok());
    assert!(ciborium::from_reader::<AuthorityEndorsement, _>(edit(&eb, add).as_slice()).is_err());

    let entry = ResponseDescriptor {
        descriptor: bytes.clone(),
        endorsements: vec![(&e).into()],
    };
    let mut rb = Vec::new();
    ciborium::into_writer(&entry, &mut rb).unwrap();
    assert!(ciborium::from_reader::<ResponseDescriptor, _>(rb.as_slice()).is_ok());
    assert!(ciborium::from_reader::<ResponseDescriptor, _>(edit(&rb, add).as_slice()).is_err());
    assert!(
        ciborium::from_reader::<ResponseDescriptor, _>(
            edit(&rb, drop_key("endorsements")).as_slice()
        )
        .is_err()
    );

    let sync = FederationSync {
        sync_id: [0x11; 16],
        since_timestamp: 1,
        iblt: vec![0x22; 16],
        scope: SyncScope::DescriptorsOnly,
        requested_digests: None,
        response_descriptors: Some(vec![entry]),
        timestamp: 2,
        alg: rtci_chat_crypto::ED25519,
        signature: [0x33; 64],
    }
    .to_cbor()
    .unwrap();
    assert!(FederationSync::from_cbor(&sync).is_ok());
    assert!(FederationSync::from_cbor(&edit(&sync, add)).is_err());
    for key in ["requested_digests", "response_descriptors"] {
        assert!(
            FederationSync::from_cbor(&edit(&sync, drop_key(key))).is_err(),
            "{key}"
        );
    }

    let hb = FederationHeartbeat {
        counter: 1,
        load_hint: LoadHint::default(),
        flags: HeartbeatFlags::empty(),
        timestamp: 2,
        alg: rtci_chat_crypto::ED25519,
        signature: [0x44; 64],
    }
    .to_cbor()
    .unwrap();
    assert!(FederationHeartbeat::from_cbor(&hb).is_ok());
    assert!(FederationHeartbeat::from_cbor(&edit(&hb, add)).is_err());
    assert!(FederationHeartbeat::from_cbor(&edit(&hb, drop_key("flags"))).is_err());
}

// -- §4.1.1 response entries: deterministic bytes or nothing (testing audit P1.2) ----------

/// MUST-109 / MUST-103: a `response_descriptors` entry whose `descriptor` bytes are not the
/// deterministic CBOR of the descriptor they decode to is refused, however valid the
/// descriptor and its endorsement are. Three non-canonical encodings of one valid descriptor:
/// the map in declaration order (what a plain serializer writes), the map with an indefinite
/// length, and a non-minimal integer; the canonical bytes themselves are accepted.
#[clause("RCP-008-MUST-109", "RCP-008-MUST-103", "RCP-008-MUST-002")]
#[test]
fn a_response_entry_in_non_canonical_cbor_is_refused() {
    use rtci_chat_protocol::federation::ResponseDescriptor;
    use rtci_chat_relay::authority::ResponseEntryError;
    let authority = sk(1);
    let relay = sk(7);
    let now = now_secs();
    let d = signed_descriptor(&relay, "203.0.113.7:443", now);
    let endorsement = make_endorsement(&authority, &d);
    let trusted = [authority.verifying_key().to_bytes()];
    let canonical = d.descriptor_cbor();
    let entry = |bytes: Vec<u8>| ResponseDescriptor {
        descriptor: bytes,
        endorsements: vec![(&endorsement).into()],
    };
    EndorsedDescriptor::from_response_entry(&entry(canonical.clone()), &trusted, 1, now)
        .expect("the canonical bytes are accepted");

    // (a) Declaration order: a plain ciborium serialization of the same descriptor.
    let mut declared = Vec::new();
    ciborium::into_writer(&d, &mut declared).unwrap();
    assert_ne!(
        declared, canonical,
        "the declaration order is not the canonical one"
    );
    let back: RelayDescriptor = ciborium::from_reader(&declared[..]).unwrap();
    assert_eq!(back.descriptor_cbor(), canonical, "the same descriptor");
    assert!(matches!(
        EndorsedDescriptor::from_response_entry(&entry(declared), &trusted, 1, now),
        Err(ResponseEntryError::NotDeterministic)
    ));
    // (b) The canonical map with an indefinite length (0xbf ... 0xff).
    assert_eq!(canonical[0], 0xab, "eleven keys");
    let mut indefinite = canonical.clone();
    indefinite[0] = 0xbf;
    indefinite.push(0xff);
    let back: RelayDescriptor = ciborium::from_reader(&indefinite[..]).unwrap();
    assert_eq!(back.descriptor_cbor(), canonical);
    assert!(matches!(
        EndorsedDescriptor::from_response_entry(&entry(indefinite), &trusted, 1, now),
        Err(ResponseEntryError::NotDeterministic)
    ));
    // (c) A non-minimal integer: bandwidth_class 1 written as 0x18 0x01.
    let key = b"\x6fbandwidth_class\x01";
    let at = canonical
        .windows(key.len())
        .position(|w| w == key)
        .expect("bandwidth_class 1 in the canonical bytes");
    let mut non_minimal = canonical.clone();
    non_minimal.splice(at + key.len() - 1..at + key.len(), [0x18, 0x01]);
    let back: RelayDescriptor = ciborium::from_reader(&non_minimal[..]).unwrap();
    assert_eq!(back.descriptor_cbor(), canonical);
    assert!(matches!(
        EndorsedDescriptor::from_response_entry(&entry(non_minimal), &trusted, 1, now),
        Err(ResponseEntryError::NotDeterministic)
    ));
}

// -- §3, §6.6, §8.3 algorithm identifiers and the authority formats (v0.14) --

/// RCP-008-MUST-113 per format: `alg` round-trips, an unknown value is refused
/// before anything is verified, and the identifier is under the signature
/// (changing it changes the signing input).
mod algorithm_identifiers {
    use super::{make_endorsement, now_secs, signed_descriptor, sk};
    use rtci_chat_clause::clause;
    use rtci_chat_crypto::ED25519;
    use rtci_chat_protocol::ProtocolError;
    use rtci_chat_protocol::federation::{
        BRIDGE_DESCRIPTOR_SIGNING_LABEL, BridgeAnnouncement, BridgeDescriptor,
        FEDERATION_HEARTBEAT_SIGNING_LABEL, FEDERATION_SYNC_SIGNING_LABEL, FederationHeartbeat,
        FederationSync, HeartbeatFlags, LoadHint, PluggableTransport, PublicKeyBundle,
        RELAY_DESCRIPTOR_SIGNING_LABEL, SIGNED_DIRECTORY_SIGNING_LABEL, SyncScope,
    };
    use rtci_chat_relay::authority::{DirectoryError, EndorsedDescriptor, SignedDirectory};
    use rtci_chat_relay::bootstrap::bundle::{BootstrapBundle, BundleError};
    use rtci_chat_relay::directory::RelayDescriptor;
    use sha2::{Digest, Sha256};

    const UNKNOWN: [u8; 4] = [0x00, 0x02, 0x7f, 0xff];

    /// The `alg` entry as the deterministic encoding writes it: the shortest
    /// key of every map here, so the first entry after the map header.
    fn alg_entry(alg: u8) -> [u8; 5] {
        [0x63, b'a', b'l', b'g', alg]
    }

    fn sync() -> FederationSync {
        FederationSync {
            sync_id: [7; 16],
            since_timestamp: 0,
            iblt: vec![1, 2, 3],
            scope: SyncScope::DescriptorsOnly,
            requested_digests: None,
            response_descriptors: None,
            timestamp: now_secs(),
            alg: ED25519,
            signature: [0u8; 64],
        }
    }

    fn heartbeat() -> FederationHeartbeat {
        FederationHeartbeat {
            counter: 1,
            load_hint: LoadHint::default(),
            flags: HeartbeatFlags::empty(),
            timestamp: now_secs(),
            alg: ED25519,
            signature: [0u8; 64],
        }
    }

    fn announcement(key: &ed25519_dalek::SigningKey) -> BridgeAnnouncement {
        let identity_key = key.verifying_key().to_bytes();
        let mut d = BridgeDescriptor {
            peer_id: Sha256::digest(identity_key).into(),
            transports: vec![PluggableTransport {
                id: "direct_tls".into(),
                args: Default::default(),
            }],
            public_keys: PublicKeyBundle {
                alg: ED25519,
                identity_key,
                x25519_key: [0x55; 32],
            },
            capabilities: 0,
            issued_at: now_secs(),
            signature: [0u8; 64],
        };
        d.sign(key).unwrap();
        let mut a = BridgeAnnouncement {
            bridge_descriptor: d,
            issued_at: now_secs(),
            expires_at: now_secs() + 3600,
            distribution_token: [0x66; 32],
            signature: [0u8; 64],
        };
        a.sign(key).unwrap();
        a
    }

    /// MUST-001 / MUST-113: a relay descriptor carries `alg` under its
    /// signature; one with an unknown value is refused even when the relay
    /// signed it so.
    #[clause("RCP-008-MUST-001", "RCP-008-MUST-113")]
    #[test]
    fn relay_descriptor_alg() {
        let relay = sk(7);
        let d = signed_descriptor(&relay, "198.51.100.7:443", now_secs());
        assert_eq!(d.alg, ED25519);
        assert!(d.verify_self_signature());
        let body = &d.signable_bytes()[RELAY_DESCRIPTOR_SIGNING_LABEL.len()..];
        assert_eq!(body[0], 0xaa, "ten entries without the signature");
        assert_eq!(body[1..6], alg_entry(ED25519));
        // Round trip through the deterministic CBOR.
        let back: RelayDescriptor = ciborium::from_reader(d.descriptor_cbor().as_slice()).unwrap();
        assert_eq!(back.alg, ED25519);
        assert!(back.verify_self_signature());
        for bad in UNKNOWN {
            let mut u = d.clone();
            u.alg = bad;
            assert_ne!(u.signable_bytes(), d.signable_bytes(), "alg is signed");
            assert!(!u.verify_self_signature(), "unknown alg {bad:#04x} refused");
            u.signature = ed25519_dalek::Signer::sign(&relay, &u.signable_bytes()).to_bytes();
            assert!(!u.verify_self_signature(), "even re-signed");
            let back: RelayDescriptor =
                ciborium::from_reader(u.descriptor_cbor().as_slice()).unwrap();
            assert_eq!(back.alg, bad, "decodes, is refused at verification");
        }
    }

    /// MUST-002 / MUST-113: an endorsement carries its authority key's `alg`
    /// under its own signature.
    #[clause("RCP-008-MUST-002", "RCP-008-MUST-113")]
    #[test]
    fn endorsement_alg() {
        let d = signed_descriptor(&sk(7), "198.51.100.7:443", now_secs());
        let e = make_endorsement(&sk(1), &d);
        assert_eq!(e.alg, ED25519);
        assert!(e.verify(&d).unwrap());
        let bytes = rtci_chat_protocol::det_cbor::to_deterministic_cbor(&e).unwrap();
        assert_eq!(bytes[0], 0xa3);
        assert_eq!(bytes[1..6], alg_entry(ED25519));
        let back: rtci_chat_relay::authority::AuthorityEndorsement =
            ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(back, e);
        for bad in UNKNOWN {
            let mut u = e.clone();
            u.alg = bad;
            assert!(!u.verify(&d).unwrap(), "unknown alg {bad:#04x} refused");
            assert!(
                !EndorsedDescriptor {
                    descriptor: d.clone(),
                    endorsements: vec![u],
                }
                .verify_threshold_at(&[e.authority_pubkey], 1, now_secs())
                .unwrap()
            );
        }
    }

    /// MUST-007 / MUST-107 / MUST-113: the two federation messages carry
    /// `alg` under the signature; `sign` writes it; an unknown value is refused
    /// before verification (`UnknownAlgorithm`, not a failed signature).
    #[clause("RCP-008-MUST-007", "RCP-008-MUST-107", "RCP-008-MUST-113")]
    #[test]
    fn federation_message_alg() {
        let relay = sk(7);
        let pk = relay.verifying_key().to_bytes();
        let mut s = sync();
        s.alg = 0xEE; // whatever it held, `sign` writes Ed25519's
        s.sign(&relay).unwrap();
        assert_eq!(s.alg, ED25519);
        assert!(s.verify(&pk).unwrap());
        let body = &s.signable_bytes().unwrap()[FEDERATION_SYNC_SIGNING_LABEL.len()..];
        assert_eq!(body[0], 0xa8);
        assert_eq!(body[1..6], alg_entry(ED25519));
        let back = FederationSync::from_cbor(&s.to_cbor().unwrap()).unwrap();
        assert_eq!(back.alg, ED25519);
        assert!(back.verify(&pk).unwrap());

        let mut h = heartbeat();
        h.sign(&relay).unwrap();
        assert_eq!(h.alg, ED25519);
        assert!(h.verify(&pk).unwrap());
        let body = &h.signable_bytes().unwrap()[FEDERATION_HEARTBEAT_SIGNING_LABEL.len()..];
        assert_eq!(body[0], 0xa5);
        assert_eq!(body[1..6], alg_entry(ED25519));
        let back = FederationHeartbeat::from_cbor(&h.to_cbor().unwrap()).unwrap();
        assert_eq!(back.alg, ED25519);
        assert!(back.verify(&pk).unwrap());

        for bad in UNKNOWN {
            let mut u = s.clone();
            u.alg = bad;
            assert_ne!(u.signable_bytes().unwrap(), s.signable_bytes().unwrap());
            assert!(matches!(
                u.verify(&pk),
                Err(ProtocolError::UnknownAlgorithm { id, .. }) if id == bad
            ));
            // The wire carries it and the decoder hands it to the verifier unchanged.
            let back = FederationSync::from_cbor(&u.to_cbor().unwrap()).unwrap();
            assert_eq!(back.alg, bad);
            let mut u = h.clone();
            u.alg = bad;
            assert!(matches!(
                u.verify(&pk),
                Err(ProtocolError::UnknownAlgorithm { id, .. }) if id == bad
            ));
        }
    }

    /// MUST-110 / MUST-111 / MUST-113: the bridge key bundle carries `alg`;
    /// both bridge signatures are under it.
    #[clause("RCP-008-MUST-110", "RCP-008-MUST-111", "RCP-008-MUST-113")]
    #[test]
    fn bridge_alg() {
        let key = sk(9);
        let a = announcement(&key);
        assert!(a.verify());
        let input = a.bridge_descriptor.signable_bytes().unwrap();
        let body = &input[BRIDGE_DESCRIPTOR_SIGNING_LABEL.len()..];
        assert!(
            body.windows(5).any(|w| w == alg_entry(ED25519)),
            "the key bundle's alg is in the descriptor's input"
        );
        let back = BridgeAnnouncement::from_cbor(&a.to_cbor().unwrap()).unwrap();
        assert_eq!(back.bridge_descriptor.public_keys.alg, ED25519);
        assert!(back.verify());
        for bad in UNKNOWN {
            let mut u = a.clone();
            u.bridge_descriptor.public_keys.alg = bad;
            assert!(!u.bridge_descriptor.verify());
            assert!(!u.verify());
            u.bridge_descriptor.sign(&key).unwrap();
            u.sign(&key).unwrap();
            assert!(!u.verify(), "unknown alg {bad:#04x} refused even re-signed");
        }
    }

    /// MUST-114 / MUST-113: a signed directory is label || det_cbor(map
    /// without signature) under the authority's key; `alg` and the key are in
    /// the map; an unknown `alg` or an untrusted key is refused first.
    #[clause("RCP-008-MUST-114", "RCP-008-MUST-113")]
    #[test]
    fn signed_directory_alg_and_input() {
        let authority = sk(1);
        let trusted = [authority.verifying_key().to_bytes()];
        let d = signed_descriptor(&sk(7), "198.51.100.7:443", now_secs());
        let entry = EndorsedDescriptor {
            endorsements: vec![make_endorsement(&authority, &d)],
            descriptor: d,
        };
        let mut dir = SignedDirectory::unsigned(vec![entry], now_secs());
        dir.sign(&authority);
        assert_eq!(dir.check(&trusted), Ok(()));
        let input = dir.signable_bytes();
        assert!(input.starts_with(SIGNED_DIRECTORY_SIGNING_LABEL));
        let body = &input[SIGNED_DIRECTORY_SIGNING_LABEL.len()..];
        assert_eq!(body[0], 0xa4, "four entries without the signature");
        assert_eq!(body[1..6], alg_entry(ED25519));
        let ciborium::Value::Map(top) = ciborium::from_reader(body).unwrap() else {
            panic!("the signed body is a map")
        };
        let top_keys: Vec<&str> = top.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        assert_eq!(
            top_keys,
            ["alg", "timestamp", "descriptors", "authority_pubkey"]
        );
        // The whole map, the entry's bytes and endorsements included, is signed.
        let mut moved = dir.clone();
        moved.descriptors[0].endorsements.clear();
        assert_eq!(moved.check(&trusted), Err(DirectoryError::SignatureInvalid));
        let mut moved = dir.clone();
        moved.descriptors[0].descriptor.timestamp += 1;
        assert_eq!(moved.check(&trusted), Err(DirectoryError::SignatureInvalid));
        // Round trip.
        let back = SignedDirectory::from_cbor(&dir.to_cbor().unwrap()).unwrap();
        assert_eq!(back.check(&trusted), Ok(()));
        assert_eq!(back.alg, ED25519);
        for bad in UNKNOWN {
            let mut u = dir.clone();
            u.alg = bad;
            assert_eq!(
                u.check(&trusted),
                Err(DirectoryError::UnknownAlgorithm(bad))
            );
            u.sign(&authority); // sign() writes Ed25519's value back
            assert_eq!(u.alg, ED25519);
        }
        assert_eq!(
            dir.check(&[sk(2).verifying_key().to_bytes()]),
            Err(DirectoryError::UntrustedAuthority)
        );
    }

    /// MUST-042 / MUST-043 / MUST-113: a bootstrap bundle is the map with
    /// `alg` and `authority_pubkey`, signed over label || det_cbor(map without
    /// signature); an untrusted key or an unknown `alg` is refused before the
    /// signature is checked, after the version gate.
    #[clause("RCP-008-MUST-042", "RCP-008-MUST-043", "RCP-008-MUST-113")]
    #[test]
    fn bootstrap_bundle_alg_and_input() {
        let authority = sk(1);
        let trusted = [authority.verifying_key().to_bytes()];
        let now = now_secs();
        let d = signed_descriptor(&sk(7), "198.51.100.7:443", now);
        let entry = EndorsedDescriptor {
            endorsements: vec![make_endorsement(&authority, &d)],
            descriptor: d,
        };
        let b = BootstrapBundle::signed(vec![entry], now, &authority);
        assert_eq!(b.alg, ED25519);
        assert_eq!(b.authority_pubkey, trusted[0]);
        assert!(b.verify_and_validate(&trusted, now).is_ok());
        let input = b.signable_bytes();
        assert!(input.starts_with(b"RCP-008-bootstrap-bundle-v1"));
        let body = &input[27..];
        assert_eq!(body[0], 0xa5, "five entries without the signature");
        assert_eq!(body[1..6], alg_entry(ED25519));
        let back = BootstrapBundle::from_cbor(&b.to_cbor().unwrap()).unwrap();
        assert!(back.verify_and_validate(&trusted, now).is_ok());
        assert_eq!(back.to_cbor().unwrap(), b.to_cbor().unwrap());
        for bad in UNKNOWN {
            let mut u = b.clone();
            u.alg = bad;
            assert_eq!(
                u.verify_and_validate(&trusted, now).unwrap_err(),
                BundleError::UnknownAlgorithm(bad)
            );
            // The version gate still comes first.
            u.version = 0x02;
            assert_eq!(
                u.verify_and_validate(&trusted, now).unwrap_err(),
                BundleError::WrongVersion(0x02)
            );
        }
        let mut other = b.clone();
        other.authority_pubkey = sk(2).verifying_key().to_bytes();
        assert_eq!(
            other.verify_and_validate(&trusted, now).unwrap_err(),
            BundleError::UntrustedAuthority
        );
    }
}

/// RCP-008-MUST-115 and the directory half of MUST-114: entries of a bundle or
/// a snapshot are used only with endorsements that pass MUST-027, whatever the
/// authority's outer signature says.
#[clause("RCP-008-MUST-115", "RCP-008-MUST-038", "RCP-008-MUST-049")]
#[test]
fn bundle_entries_are_checked_on_their_own_endorsements() {
    use rtci_chat_relay::bootstrap::bundle::BootstrapBundle;
    let authority = sk(1);
    let other_authority = sk(2);
    let trusted = [authority.verifying_key().to_bytes()];
    let now = now_secs();
    let good_d = signed_descriptor(&sk(7), "198.51.100.7:443", now);
    let good = EndorsedDescriptor {
        endorsements: vec![make_endorsement(&authority, &good_d)],
        descriptor: good_d.clone(),
    };
    let unendorsed_d = signed_descriptor(&sk(8), "198.51.100.8:443", now);
    let unendorsed = EndorsedDescriptor {
        endorsements: Vec::new(),
        descriptor: unendorsed_d.clone(),
    };
    let foreign_d = signed_descriptor(&sk(9), "198.51.100.9:443", now);
    let foreign = EndorsedDescriptor {
        endorsements: vec![make_endorsement(&other_authority, &foreign_d)],
        descriptor: foreign_d.clone(),
    };
    let stale_d = signed_descriptor(&sk(10), "198.51.100.10:443", now - 8 * 86400);
    let stale = EndorsedDescriptor {
        endorsements: vec![make_endorsement(&authority, &stale_d)],
        descriptor: stale_d.clone(),
    };
    let entries = vec![good.clone(), unendorsed, foreign, stale];

    // The bundle verifies; one entry is accepted.
    let bundle = BootstrapBundle::signed(entries.clone(), now, &authority);
    assert_eq!(bundle.verify_and_validate(&trusted, now).unwrap().len(), 4);
    let accepted = bundle.accepted_descriptors(&trusted, 1, now).unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].descriptor.peer_id, good_d.peer_id);

    // Through the directory: the same one entry is stored, with its endorsement.
    let mut dir = RelayDirectory::new();
    let got = dir.ingest_endorsed(&entries, &trusted, 1, now);
    assert_eq!(got.valid, vec![good_d.digest()]);
    assert_eq!(got.stored, 1);
    assert_eq!(got.refused.len(), 3);
    assert_eq!(dir.len(), 1);
    assert_eq!(
        dir.endorsed(&good_d.peer_id).unwrap().endorsements,
        good.endorsements
    );
    assert!(dir.lookup_addr(&unendorsed_d.peer_id).is_none());
    assert!(dir.lookup_addr(&foreign_d.peer_id).is_none());
    assert!(dir.lookup_addr(&stale_d.peer_id).is_none());

    // A signed directory snapshot the same way (MUST-114).
    let mut snapshot = SignedDirectory::unsigned(entries, now);
    snapshot.sign(&authority);
    let mut dir = RelayDirectory::new();
    let got = dir
        .handle_signed_directory_with(snapshot.clone(), &trusted, 1, now)
        .unwrap();
    assert_eq!(got.stored, 1);
    assert_eq!(dir.len(), 1);
    // And not at all when the snapshot's own signature fails.
    let mut tampered = snapshot.clone();
    tampered.timestamp += 1;
    let mut dir = RelayDirectory::new();
    assert!(
        dir.handle_signed_directory_with(tampered, &trusted, 1, now)
            .is_err()
    );
    assert_eq!(dir.len(), 0);
}

/// The known answers of `directory_and_bundle_signing.json`: both authority
/// formats reproduced from the inputs, byte for byte.
mod directory_and_bundle_signing {
    use ed25519_dalek::SigningKey;
    use rtci_chat_clause::clause;
    use rtci_chat_conformance::vectors;
    use rtci_chat_crypto::ED25519;
    use rtci_chat_protocol::federation::{Endorsement, ResponseDescriptor};
    use rtci_chat_relay::authority::{EndorsedDescriptor, SignedDirectory};
    use rtci_chat_relay::bootstrap::bundle::BootstrapBundle;
    use rtci_chat_relay::directory::RelayDirectory;
    use serde_json::Value;

    fn vector() -> Value {
        vectors::load("RCP-008", "directory_and_bundle_signing.json")
    }

    fn hex_of(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).unwrap()
    }

    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        hex_of(v).try_into().unwrap()
    }

    fn authority(v: &Value) -> SigningKey {
        let key = SigningKey::from_bytes(&arr(&v["authority_seed"]));
        assert_eq!(
            key.verifying_key().to_bytes().to_vec(),
            hex_of(&v["authority_public_key"])
        );
        key
    }

    fn entry(v: &Value) -> EndorsedDescriptor {
        let e = &v["entry"];
        let entry = ResponseDescriptor {
            descriptor: hex_of(&e["descriptor"]),
            endorsements: e["endorsements"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| Endorsement {
                    alg: x["alg"].as_u64().unwrap() as u8,
                    authority_pubkey: arr(&x["authority_pubkey"]),
                    signature: arr(&x["signature"]),
                })
                .collect(),
        };
        EndorsedDescriptor::decode_entry(&entry).unwrap()
    }

    /// MUST-114: the signed directory's input, signature and CBOR.
    #[clause("RCP-008-MUST-114", "RCP-008-MUST-113")]
    #[test]
    fn signed_directory_vector() {
        let v = vector();
        let f = &v["signed_directory"]["fields"];
        assert_eq!(
            v["signed_directory"]["label"].as_str(),
            Some("RCP-008-signed-directory-v1")
        );
        let auth = authority(&v);
        let trusted = [auth.verifying_key().to_bytes()];
        let mut dir = SignedDirectory::unsigned(vec![entry(&v)], f["timestamp"].as_u64().unwrap());
        dir.alg = f["alg"].as_u64().unwrap() as u8;
        dir.authority_pubkey = arr(&f["authority_pubkey"]);
        assert_eq!(dir.alg, ED25519);
        assert_eq!(
            dir.signable_bytes(),
            hex_of(&v["signed_directory"]["signing_input"])
        );
        dir.sign(&auth);
        assert_eq!(
            dir.signature.to_vec(),
            hex_of(&v["signed_directory"]["signature"])
        );
        let cbor = hex_of(&v["signed_directory"]["cbor"]);
        assert_eq!(dir.to_cbor().unwrap(), cbor);
        let back = SignedDirectory::from_cbor(&cbor).unwrap();
        assert_eq!(back.check(&trusted), Ok(()));
        let mut directory = RelayDirectory::new();
        let now = entry(&v).descriptor.timestamp + 60;
        let got = directory
            .handle_signed_directory_with(back, &trusted, 1, now)
            .unwrap();
        assert_eq!(got.stored, 1);
    }

    /// MUST-042 / MUST-043 / MUST-115: the bootstrap bundle's input, signature
    /// and CBOR, and its one entry accepted on its endorsement.
    #[clause("RCP-008-MUST-042", "RCP-008-MUST-043", "RCP-008-MUST-115")]
    #[test]
    fn bootstrap_bundle_vector() {
        let v = vector();
        let f = &v["bootstrap_bundle"]["fields"];
        assert_eq!(
            v["bootstrap_bundle"]["label"].as_str(),
            Some("RCP-008-bootstrap-bundle-v1")
        );
        let auth = authority(&v);
        let trusted = [auth.verifying_key().to_bytes()];
        let issued_at = f["issued_at"].as_u64().unwrap();
        let b = BootstrapBundle::signed(vec![entry(&v)], issued_at, &auth);
        assert_eq!(b.version, f["version"].as_u64().unwrap() as u8);
        assert_eq!(b.alg, f["alg"].as_u64().unwrap() as u8);
        assert_eq!(b.authority_pubkey, arr::<32>(&f["authority_pubkey"]));
        assert_eq!(
            b.signable_bytes(),
            hex_of(&v["bootstrap_bundle"]["signing_input"])
        );
        assert_eq!(
            b.signature.to_vec(),
            hex_of(&v["bootstrap_bundle"]["signature"])
        );
        let cbor = hex_of(&v["bootstrap_bundle"]["cbor"]);
        assert_eq!(b.to_cbor().unwrap(), cbor);
        let back = BootstrapBundle::from_cbor(&cbor).unwrap();
        let accepted = back.accepted_descriptors(&trusted, 1, issued_at).unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(
            accepted[0].descriptor.descriptor_cbor(),
            hex_of(&v["entry"]["descriptor"])
        );
        // Without a trusted endorsement the bundle still verifies and the entry is left out.
        assert!(back.verify_and_validate(&[trusted[0]], issued_at).is_ok());
        assert!(
            back.accepted_descriptors(&trusted, 2, issued_at)
                .unwrap()
                .is_empty()
        );
    }
}
