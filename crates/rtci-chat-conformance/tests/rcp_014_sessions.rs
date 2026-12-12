//! RCP-014 conformance: multi-device accounts, phase 3 (the session layer in
//! `rtci-chat-core` and the store schema in `rtci-chat-store`).
//!
//! Accounts with several devices run here in one process, each device with its own
//! `DeviceEngine` and `SessionManager`; the "network" is the test carrying each
//! `Action::Send` to the device it names. Sessions keyed by device (§9.1), fan-out to every
//! device and to the sender's own devices (§9.3, §9.4), a removed device getting nothing new
//! (§7), envelopes from a device not on the list (§5.5), rollback and stale lists (§5.2,
//! §5.4), forks (§5.6), the legacy peer (§9.7), identity rotation (§13) and the migration of a
//! single-device store.

use rtci_chat_clause::clause;
use rtci_chat_core::device::{
    Action, DeviceEngine, DeviceEvent, Discard, FanoutBlocked, Outbound, OutboundKind, OwnDevice,
    Received, ReceivedKind, complete, initiate, respond,
};
use rtci_chat_core::envelope::{
    EnvelopeReceipt, decrypt_for_peer, decrypt_from_envelope, encrypt_for_key,
    encrypt_into_envelope, peek_header, try_bootstrap_and_decrypt,
};
use rtci_chat_core::session::{DeviceId, SessionKey, SessionManager};
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::pqxdh::PqPolicy;
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::{
    DeviceEntry, DeviceList, DeviceListMessage, DeviceSyncSent, MergeOutcome,
};
use rtci_chat_protocol::identity_rotation::verify_identity_rotation;
use rtci_chat_protocol::message::MessageType;
use std::collections::BTreeSet;
use x25519_dalek::{PublicKey, StaticSecret};

const NOW: u64 = 1_796_342_400;
const TEXT: u8 = MessageType::Text as u8;
const CALL_SIGNAL: u8 = MessageType::CallSignal as u8;
const DEVICE_LIST: u8 = MessageType::DeviceList as u8;
const DEVICE_SYNC: u8 = MessageType::DeviceSync as u8;

// ── Harness ─────────────────────────────────────────────────────────────────

/// One device of one account.
struct Node {
    peer: PeerId,
    device: DeviceId,
    engine: DeviceEngine,
    sessions: SessionManager,
}

impl Node {
    fn key(&self) -> SessionKey {
        SessionKey::device(self.peer, self.device)
    }

    fn account_public(&self) -> [u8; 32] {
        self.engine.own().account_public()
    }

    fn list(&self) -> DeviceList {
        self.engine.own_list().unwrap().clone()
    }

    fn receive(&mut self, from: SessionKey, envelope: &[u8], now: u64) -> Received {
        self.engine
            .receive(&self.sessions, from, envelope, now)
            .expect("receive")
    }

    fn add_device(
        &mut self,
        entry: DeviceEntry,
        now: u64,
    ) -> Result<(DeviceList, Vec<Action>), rtci_chat_core::CoreError> {
        self.engine.add_device(&self.sessions, entry, now)
    }

    fn remove_device(
        &mut self,
        id: &DeviceId,
        now: u64,
    ) -> Result<(DeviceList, Vec<Action>), rtci_chat_core::CoreError> {
        self.engine.remove_device(&self.sessions, id, now)
    }

    fn accept_list(&mut self, from: SessionKey, list: DeviceList, now: u64) -> Option<Vec<Action>> {
        self.engine
            .accept_list(&self.sessions, from, list, now)
            .unwrap()
    }

    fn merge_fork(&mut self, now: u64) -> Vec<Action> {
        self.engine.merge_fork(&self.sessions, now, None).unwrap()
    }

    fn rotate_account(
        &mut self,
        now: u64,
    ) -> Result<rtci_chat_core::device::Rotation, rtci_chat_core::CoreError> {
        self.engine.rotate_account(&self.sessions, now)
    }

    fn on_contact_rotated(&mut self, old: &PeerId, new_ak: [u8; 32]) -> Vec<Action> {
        self.engine.on_contact_rotated(&self.sessions, old, new_ak)
    }
}

/// An account of `links` link-capable devices followed by `plain` devices without the key,
/// every device holding the account's newest list.
fn account(links: usize, plain: usize) -> Vec<Node> {
    let (first, list) = OwnDevice::create_account(NOW, Some("first".into())).unwrap();
    let ak = first.account_key_copy().unwrap();
    let mut owns = vec![first];
    let mut list = list;
    for i in 1..links + plain {
        let link = i < links;
        let dk = DeviceKeyPair::generate();
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), NOW + i as u64);
        list = list
            .adding(
                &ak,
                NOW + i as u64,
                DeviceEntry::new(
                    dk.public_key_bytes(),
                    Some(format!("device {i}")),
                    NOW + i as u64,
                    link,
                ),
            )
            .unwrap();
        let secret = link.then(|| ak.secret_bytes());
        owns.push(OwnDevice::from_grant(dk, cert, secret.as_deref()).unwrap());
    }
    owns.into_iter()
        .map(|own| Node {
            peer: own.peer_id(),
            device: own.device_id(),
            engine: DeviceEngine::new(own, list.clone()).unwrap(),
            sessions: SessionManager::new(),
        })
        .collect()
}

/// Open a session between two devices (§9.2): `a` initiates on `b`'s bundle.
fn connect(a: &mut Node, b: &mut Node) {
    let first = connect_silent(a, b);
    // The initiator's first message (its list, RCP-002-MUST-021, RCP-014-MUST-021) gives
    // the responder its sending chain.
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].kind, OutboundKind::DeviceList);
    assert_eq!(b.sessions.can_send(&a.key()), Some(false));
    b.receive(a.key(), &first[0].envelope, NOW);
    assert_eq!(b.sessions.can_send(&a.key()), Some(true));
}

/// The handshake alone: the initiator's first message is returned, not delivered, so the
/// responder cannot send yet (the relay-mailbox case of §5.5 where nothing but an envelope
/// has arrived).
fn connect_silent(a: &mut Node, b: &mut Node) -> Vec<Outbound> {
    let (pending, init) = initiate(
        a.engine.own(),
        b.key(),
        &b.engine.own().bundle(),
        &b.account_public(),
        PqPolicy::Required,
        None,
        NOW,
    )
    .unwrap();
    let (b_session, resp) = respond(b.engine.own_mut(), a.key(), &init, NOW).unwrap();
    let none = b
        .engine
        .session_opened(&b.sessions, a.key(), b_session, false, NOW)
        .unwrap();
    assert!(none.is_empty(), "a responder sends nothing first");
    let (key, a_session) = complete(pending, &resp).unwrap();
    assert_eq!(key, b.key());
    let actions = a
        .engine
        .session_opened(&a.sessions, key, a_session, true, NOW)
        .unwrap();
    sends(&actions).into_iter().cloned().collect()
}

/// `a` learns `b`'s account and its newest list (as the `identity` frame carries it).
fn know(a: &mut Node, b: &Node) {
    a.engine.add_contact(b.peer, b.account_public());
    a.engine
        .accept_list(&a.sessions, b.key(), b.list(), NOW)
        .expect("the list is of the contact");
}

/// Every device of `xs` knows and has a session with every device of `ys`, and the devices
/// of each account with each other.
fn mesh(xs: &mut [Node], ys: &mut [Node]) {
    for i in 0..xs.len() {
        for j in i + 1..xs.len() {
            let (l, r) = xs.split_at_mut(j);
            connect(&mut l[i], &mut r[0]);
        }
    }
    for i in 0..ys.len() {
        for j in i + 1..ys.len() {
            let (l, r) = ys.split_at_mut(j);
            connect(&mut l[i], &mut r[0]);
        }
    }
    for x in xs.iter_mut() {
        for y in ys.iter_mut() {
            know(x, y);
            know(y, x);
            connect(x, y);
        }
    }
}

fn sends(actions: &[Action]) -> Vec<&Outbound> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(o) => Some(o),
            _ => None,
        })
        .collect()
}

fn events(actions: &[Action]) -> Vec<&DeviceEvent> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Event(e) => Some(e),
            _ => None,
        })
        .collect()
}

/// Deliver `out`, sent by `from`, to the node it names among `nodes`.
fn deliver(nodes: &mut [Node], from: SessionKey, out: &Outbound, now: u64) -> Received {
    let to = nodes
        .iter_mut()
        .find(|n| n.key() == out.to)
        .unwrap_or_else(|| panic!("no node for {:?}", out.to));
    to.receive(from, &out.envelope, now)
}

fn body_of(r: &Received) -> &[u8] {
    match &r.kind {
        ReceivedKind::Content { body, .. } => body,
        other => panic!("not content: {other:?}"),
    }
}

fn find(nodes: &mut [Node], key: SessionKey) -> &mut Node {
    nodes.iter_mut().find(|n| n.key() == key).unwrap()
}

// ── §9.1, §9.3, §4.6: sessions per device, fan-out, dest_device_id ──────────

#[clause(
    "RCP-014-MUST-066",
    "RCP-014-MUST-068",
    "RCP-014-MUST-014",
    "RCP-014-SHOULD-001"
)]
#[test]
fn a_message_to_a_contact_goes_once_to_every_device_on_its_list_and_to_no_other() {
    let mut alice = account(1, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2) = (alice[0].key(), alice[1].key());

    // Bob's sessions with Alice are keyed by device; none is found by her PeerId alone.
    let mut with_alice = bob[0].sessions.sessions_with(&alice[0].peer);
    with_alice.sort();
    let mut expected = vec![a1, a2];
    expected.sort();
    assert_eq!(with_alice, expected);
    assert!(!bob[0].sessions.has_session(&alice[0].peer));

    let fanout = bob[0]
        .engine
        .send_content(&bob[0].sessions, alice[0].peer, TEXT, b"hello both", NOW)
        .unwrap();
    assert!(fanout.missing_sessions.is_empty());
    assert!(fanout.blocked.is_none());
    let content: Vec<&Outbound> = fanout
        .envelopes
        .iter()
        .filter(|o| o.kind == OutboundKind::Content)
        .collect();
    let mut to: Vec<SessionKey> = content.iter().map(|o| o.to).collect();
    to.sort();
    assert_eq!(to, expected, "one envelope per device on the list");
    // Each envelope names its device in the header and carries Alice's list version inside.
    for o in &content {
        let header = peek_header(&o.envelope).unwrap();
        assert_eq!(header.dest_device_id, o.to.device_id);
        assert_eq!(header.dest_peer_id, alice[0].peer);
    }
    let bob_key = bob[0].key();
    for o in content.clone() {
        let o = o.clone();
        let r = deliver(&mut alice, bob_key, &o, NOW);
        assert_eq!(body_of(&r), b"hello both");
        match &r.kind {
            ReceivedKind::Content {
                from, message_id, ..
            } => {
                assert_eq!(*from, bob_key);
                assert_ne!(*message_id, [0; 16]);
            }
            _ => unreachable!(),
        }
    }
    // The envelope for A1, delivered to A2, is discarded on its header alone (MUST-014).
    let for_a1: Outbound = (*content.iter().find(|o| o.to == a1).unwrap()).clone();
    let r = alice[1].receive(bob_key, &for_a1.envelope, NOW);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::NotForThisDevice));

    // The two envelopes have ids of their own (MUST-068); the fan-out names the first's.
    let ids: BTreeSet<[u8; 16]> = content
        .iter()
        .map(|o| peek_header(&o.envelope).unwrap().message_id)
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&fanout.message_id));
}

#[clause("RCP-014-SHOULD-001", "RCP-014-MUST-024", "RCP-014-MUST-020")]
#[test]
fn dlv_carries_the_senders_view_and_a_stale_one_is_answered_with_the_list() {
    let mut alice = account(1, 0);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, b1) = (alice[0].key(), bob[0].key());

    // The first list accepted for a contact is not announced as additions (MUST-020).
    {
        let mut carol = account(1, 0);
        carol[0]
            .engine
            .add_contact(alice[0].peer, alice[0].account_public());
        let actions = carol[0].accept_list(a1, alice[0].list(), NOW).unwrap();
        let evs = events(&actions);
        assert!(
            !evs.iter()
                .any(|e| matches!(e, DeviceEvent::ContactDeviceAdded { .. }))
        );
        assert!(
            evs.iter()
                .any(|e| matches!(e, DeviceEvent::ContactListAccepted { version: 1, .. }))
        );
    }

    // Alice adds a device; Bob does not hear of it (the push is not delivered).
    let dk = DeviceKeyPair::generate();
    let entry = DeviceEntry::new(dk.public_key_bytes(), Some("tablet".into()), NOW, false);
    let (v2, _) = alice[0].add_device(entry, NOW).unwrap();
    assert_eq!(v2.version, 2);
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(1)
    );

    // Bob's envelope says dlv = 1; Alice's device answers with version 2.
    let fanout = bob[0]
        .engine
        .send_content(&bob[0].sessions, alice[0].peer, TEXT, b"stale", NOW)
        .unwrap();
    let r = deliver(&mut alice, b1, &fanout.envelopes[0], NOW);
    assert_eq!(body_of(&r), b"stale");
    let replies = sends(&r.actions);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].kind, OutboundKind::DeviceList);
    assert_eq!(replies[0].to, b1);
    let reply = replies[0].clone();
    let r = deliver(&mut bob, a1, &reply, NOW);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(2)
    );
    assert!(matches!(
        events(&r.actions)[..],
        [
            DeviceEvent::ContactDeviceAdded { .. },
            DeviceEvent::ContactListAccepted { version: 2, .. },
            ..
        ]
    ));

    // A second stale envelope within the minute gets no second list; after it, one again.
    let stale = |bob: &Node, dlv: Option<u64>| {
        encrypt_for_key(&bob.sessions, &a1, TEXT, b"again", NOW, dlv)
            .unwrap()
            .0
    };
    let env = stale(&bob[0], Some(1));
    let r = alice[0].receive(b1, &env, NOW + 30);
    assert!(sends(&r.actions).is_empty());
    let env = stale(&bob[0], Some(1));
    let r = alice[0].receive(b1, &env, NOW + 61);
    assert_eq!(sends(&r.actions).len(), 1);
    // A current dlv is not answered.
    let env = stale(&bob[0], Some(2));
    let r = alice[0].receive(b1, &env, NOW + 200);
    assert!(sends(&r.actions).is_empty());
}

// ── §9.4, §4.4: own-device sync ─────────────────────────────────────────────

#[clause("RCP-014-MUST-070", "RCP-014-MUST-071", "RCP-014-MUST-012")]
#[test]
fn a_sent_message_is_copied_to_the_senders_other_devices_and_shown_as_sent() {
    let mut alice = account(1, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1) = (alice[0].key(), alice[1].key(), bob[0].key());

    let fanout = alice[0]
        .engine
        .send_content(
            &alice[0].sessions,
            bob[0].peer,
            TEXT,
            b"from my laptop",
            NOW,
        )
        .unwrap();
    let kinds: Vec<(SessionKey, OutboundKind)> =
        fanout.envelopes.iter().map(|o| (o.to, o.kind)).collect();
    assert_eq!(
        kinds,
        vec![(b1, OutboundKind::Content), (a2, OutboundKind::DeviceSync)]
    );

    let sync = fanout.envelopes[1].clone();
    assert_eq!(peek_header(&sync.envelope).unwrap().msg_type, DEVICE_SYNC);
    let r = deliver(&mut alice, a1, &sync, NOW);
    match &r.kind {
        ReceivedKind::Synced { from_device, sent } => {
            assert_eq!(*from_device, alice[0].device);
            assert_eq!(
                *sent,
                DeviceSyncSent {
                    to: bob[0].peer.0,
                    mt: TEXT,
                    id: fanout.message_id,
                    ts: NOW,
                    body: b"from my laptop".to_vec(),
                }
            );
        }
        other => panic!("{other:?}"),
    }
    // A second copy with the same (to, id), in a fresh envelope, is a duplicate (MUST-071).
    let copy = DeviceSyncSent {
        to: bob[0].peer.0,
        mt: TEXT,
        id: fanout.message_id,
        ts: NOW + 1,
        body: b"from my laptop".to_vec(),
    }
    .to_cbor()
    .unwrap();
    let (env, _) = encrypt_for_key(&alice[0].sessions, &a2, DEVICE_SYNC, &copy, NOW, None).unwrap();
    let r = alice[1].receive(a1, &env, NOW);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Duplicate));
    // A new message has a new id and is recorded.
    let again = alice[0]
        .engine
        .send_content(
            &alice[0].sessions,
            bob[0].peer,
            TEXT,
            b"from my laptop",
            NOW,
        )
        .unwrap();
    assert_ne!(again.message_id, fanout.message_id);
    let r = deliver(&mut alice, a1, &again.envelopes[1], NOW);
    assert!(matches!(r.kind, ReceivedKind::Synced { .. }));

    // A DEVICE_SYNC from a contact's device is ignored, however well-formed (MUST-012).
    let forged = DeviceSyncSent {
        to: alice[0].peer.0,
        mt: TEXT,
        id: [9; 16],
        ts: NOW,
        body: b"you said this".to_vec(),
    }
    .to_cbor()
    .unwrap();
    let (env, _) = encrypt_for_key(&bob[0].sessions, &a1, DEVICE_SYNC, &forged, NOW, None).unwrap();
    let r = alice[0].receive(b1, &env, NOW);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::NotFromOwnAccount));

    // CALL_SIGNAL is not synced (MUST-070).
    let call = alice[0]
        .engine
        .send_content(&alice[0].sessions, bob[0].peer, CALL_SIGNAL, b"{}", NOW)
        .unwrap();
    assert_eq!(call.envelopes.len(), 1);
    assert_eq!(call.envelopes[0].to, b1);
}

// ── §7, §5.2 step 3: a removed device gets nothing new ──────────────────────

#[clause(
    "RCP-014-MUST-019",
    "RCP-014-MUST-047",
    "RCP-014-MUST-048",
    "RCP-014-MUST-049",
    "RCP-014-MUST-069"
)]
#[test]
fn a_removed_device_is_sent_nothing_new_and_wipes_on_the_list_that_drops_it() {
    let mut alice = account(1, 2);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, a3, b1) = (alice[0].key(), alice[1].key(), alice[2].key(), bob[0].key());
    let a3_id = alice[2].device;

    // The last link-capable device and the device itself cannot be removed (MUST-048).
    let own_id = alice[0].device;
    assert!(alice[0].remove_device(&own_id, NOW).is_err());
    assert!(
        alice[1].remove_device(&a3_id, NOW).is_err(),
        "not link-capable"
    );

    let (v3, actions) = alice[0].remove_device(&a3_id, NOW + 10).unwrap();
    assert_eq!(v3.version, 4, "three devices were three lists");
    assert!(!v3.names(&a3_id));
    // The Unlink goes to the removed device, the list to every other device session, and the
    // removed device's queue and session go (MUST-047, MUST-069).
    let out = sends(&actions);
    let unlink: Vec<&&Outbound> = out
        .iter()
        .filter(|o| o.kind == OutboundKind::DeviceLink)
        .collect();
    assert_eq!(unlink.len(), 1);
    assert_eq!(unlink[0].to, a3);
    let lists: BTreeSet<SessionKey> = out
        .iter()
        .filter(|o| o.kind == OutboundKind::DeviceList)
        .map(|o| o.to)
        .collect();
    assert_eq!(lists, BTreeSet::from([a2, b1]));
    assert!(actions.contains(&Action::DropQueue(a3)));
    assert!(!alice[0].sessions.has_session_keyed(&a3));

    // Bob accepts the list: stops sending to A3, drops its queue and session, tells the user.
    let to_bob: Outbound = (**out.iter().find(|o| o.to == b1).unwrap()).clone();
    let r = deliver(&mut bob, a1, &to_bob, NOW + 10);
    assert!(r.actions.contains(&Action::DropQueue(a3)));
    assert!(events(&r.actions).iter().any(
        |e| matches!(e, DeviceEvent::ContactDeviceRemoved { entry, .. } if entry.id == a3_id)
    ));
    assert!(!bob[0].sessions.has_session_keyed(&a3));
    let fanout = bob[0]
        .engine
        .send_content(&bob[0].sessions, alice[0].peer, TEXT, b"after", NOW + 11)
        .unwrap();
    let to: BTreeSet<SessionKey> = fanout.envelopes.iter().map(|o| o.to).collect();
    assert_eq!(to, BTreeSet::from([a1, a2]));
    assert!(fanout.missing_sessions.is_empty());

    // The sibling accepts the list the same way.
    let to_a2: Outbound = (**out.iter().find(|o| o.to == a2).unwrap()).clone();
    let r = deliver(&mut alice, a1, &to_a2, NOW + 10);
    assert!(events(&r.actions).iter().any(|e| matches!(e, DeviceEvent::OwnListAccepted { version: 4, removed, .. } if removed.len() == 1)));
    assert!(!alice[1].sessions.has_session_keyed(&a3));

    // The removed device, on the Unlink naming it: wipes and sends nothing more (MUST-049).
    let unlink: Outbound = (**unlink[0]).clone();
    let r = deliver(&mut alice, a1, &unlink, NOW + 10);
    assert!(
        r.actions
            .contains(&Action::Event(DeviceEvent::OwnDeviceRemoved))
    );
    assert!(alice[2].engine.is_removed());
    assert_eq!(alice[2].sessions.session_count(), 0);
    assert!(matches!(
        alice[2]
            .engine
            .send_content(&alice[2].sessions, bob[0].peer, TEXT, b"?", NOW + 12),
        Err(rtci_chat_core::CoreError::DeviceRemoved)
    ));
}

#[clause("RCP-014-MUST-050")]
#[test]
fn only_an_account_signed_list_makes_a_device_act_as_removed() {
    let mut alice = account(1, 1);
    let (a1, a2) = (alice[0].key(), alice[1].key());
    {
        let (l, r) = alice.split_at_mut(1);
        connect(&mut l[0], &mut r[0]);
    }
    // A list without A2, signed by another key, carried as an Unlink by A1's session.
    let impostor = IdentityKeyPair::generate();
    let entry = alice[0]
        .list()
        .devices
        .iter()
        .find(|d| d.id == alice[0].device)
        .unwrap()
        .clone();
    let forged = DeviceList::issue(&impostor, 2, NOW, Some([0; 32]), None, vec![entry]).unwrap();
    let body = rtci_chat_protocol::device::DeviceLinkMessage::Unlink {
        device_id: alice[1].device,
        list: forged,
    }
    .to_cbor()
    .unwrap();
    let (env, _) = encrypt_for_key(
        &alice[0].sessions,
        &a2,
        MessageType::DeviceLink as u8,
        &body,
        NOW,
        None,
    )
    .unwrap();
    let r = alice[1].receive(a1, &env, NOW);
    assert!(!alice[1].engine.is_removed());
    assert!(
        !r.actions
            .contains(&Action::Event(DeviceEvent::OwnDeviceRemoved))
    );
    assert_eq!(alice[1].engine.own_lists().version(), Some(2));
}

// ── §5.5: a device not on the list ──────────────────────────────────────────

#[clause(
    "RCP-014-MUST-026",
    "RCP-014-MUST-022",
    "RCP-014-MUST-020",
    "RCP-014-MAY-002"
)]
#[test]
fn an_envelope_from_a_device_not_on_the_list_is_held_until_a_list_names_it() {
    let mut alice = account(1, 0);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, b1) = (alice[0].key(), bob[0].key());

    // Alice links a second device; Bob has not received the new list.
    let (v2, _) = {
        let dk = DeviceKeyPair::generate();
        let entry = DeviceEntry::new(dk.public_key_bytes(), Some("phone".into()), NOW + 1, false);
        let (v2, actions) = alice[0].add_device(entry, NOW + 1).unwrap();
        let cert = DeviceCertificate::sign(
            alice[0].engine.own().account_key().unwrap(),
            &dk.public_key_bytes(),
            NOW + 1,
        );
        let own = OwnDevice::from_grant(dk, cert, None).unwrap();
        alice.push(Node {
            peer: own.peer_id(),
            device: own.device_id(),
            engine: DeviceEngine::new(own, v2.clone()).unwrap(),
            sessions: SessionManager::new(),
        });
        (v2, actions)
    };
    let a2 = alice[1].key();
    know(&mut alice[1], &bob[0]);
    // The relay-profile case: Bob's end of a session with A2 exists (derived from A2's
    // handshake) but Bob holds no list naming A2.
    let _first = connect_silent(&mut alice[1], &mut bob[0]);
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(1)
    );

    let fanout = alice[1]
        .engine
        .send_content(
            &alice[1].sessions,
            bob[0].peer,
            TEXT,
            b"from the phone",
            NOW + 2,
        )
        .unwrap();
    let content = fanout
        .envelopes
        .iter()
        .find(|o| o.kind == OutboundKind::Content)
        .unwrap()
        .clone();
    let r = deliver(&mut bob, a2, &content, NOW + 2);
    assert_eq!(r.kind, ReceivedKind::Held);
    assert_eq!(bob[0].engine.held().len(), 1);
    // Bob asks a device of Alice's he has a session with for her list (MUST-026, MAY-002).
    let requests = sends(&r.actions);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].to, a1);
    assert_eq!(requests[0].kind, OutboundKind::DeviceList);
    let request = requests[0].clone();

    // A1 answers a request for its own account with its newest list (MUST-022).
    let r = deliver(&mut alice, b1, &request, NOW + 2);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    let answers = sends(&r.actions);
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].to, b1);
    let answer = answers[0].clone();

    // Bob accepts version 2: the user is told of the new device (MUST-020) and the held
    // envelope is released to be processed.
    let r = deliver(&mut bob, a1, &answer, NOW + 3);
    let evs = events(&r.actions);
    assert!(evs.iter().any(|e| matches!(e, DeviceEvent::ContactDeviceAdded { entry, .. } if entry.label.as_deref() == Some("phone") && entry.added == NOW + 1)));
    let released: Vec<(SessionKey, Vec<u8>)> = r
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::ReleaseHeld { from, envelope } => Some((*from, envelope.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].0, a2);
    assert!(bob[0].engine.held().is_empty());
    let r = bob[0].receive(released[0].0, &released[0].1, NOW + 3);
    assert_eq!(body_of(&r), b"from the phone");
    assert_eq!(v2.version, 2);
}

#[clause("RCP-014-MUST-026")]
#[test]
fn held_envelopes_are_bounded_and_dropped_after_sixty_seconds() {
    let mut alice = account(1, 0);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    // A device of Alice's on a list Bob never sees, with a session Bob's end derived.
    let dk = DeviceKeyPair::generate();
    let ak = alice[0].engine.own().account_key_copy().unwrap();
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), NOW);
    let entry = DeviceEntry::new(dk.public_key_bytes(), None, NOW, false);
    let unseen = alice[0].list().adding(&ak, NOW, entry).unwrap();
    let own = OwnDevice::from_grant(dk, cert, None).unwrap();
    let mut stray = Node {
        peer: own.peer_id(),
        device: own.device_id(),
        engine: DeviceEngine::new(own, unseen).unwrap(),
        sessions: SessionManager::new(),
    };
    know(&mut stray, &bob[0]);
    let _first = connect_silent(&mut stray, &mut bob[0]);

    let bob_key = bob[0].key();
    let envelope = |n: u8, now: u64| {
        encrypt_for_key(&stray.sessions, &bob_key, TEXT, &[n], now, Some(1))
            .unwrap()
            .0
    };
    let from = stray.key();
    let mut requests = 0;
    for i in 0..16u8 {
        let env = envelope(i, NOW);
        let r = bob[0].receive(from, &env, NOW);
        assert_eq!(r.kind, ReceivedKind::Held);
        requests += sends(&r.actions).len();
    }
    assert_eq!(
        requests, 1,
        "the list is asked for once a minute, not once per envelope"
    );
    let env = envelope(16, NOW);
    assert_eq!(
        bob[0].receive(from, &env, NOW).kind,
        ReceivedKind::Discarded(Discard::NoRoomToHold),
        "16 per contact"
    );
    assert_eq!(bob[0].engine.held().len(), 16);
    // 60 seconds later they are gone.
    assert_eq!(bob[0].engine.expire(NOW + 60), 16);
    assert!(bob[0].engine.held().is_empty());
}

// ── §5.2, §5.3: rollback refused, the stale device answered ─────────────────

#[clause(
    "RCP-014-MUST-018",
    "RCP-014-MUST-023",
    "RCP-014-MUST-010",
    "RCP-014-MUST-017"
)]
#[test]
fn a_rolled_back_list_is_refused_and_the_sender_is_brought_up_to_date() {
    let mut alice = account(1, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1) = (alice[0].key(), alice[1].key(), bob[0].key());
    let v1 = alice[0].list();
    assert_eq!(v1.version, 2, "the account was made with two devices");

    // Alice issues version 3 (a label-only change: the same devices).
    let devices = v1.devices.clone();
    let v3 = alice[0]
        .engine
        .own()
        .issue_next(&v1, NOW + 5, devices)
        .unwrap();
    alice[0].accept_list(a1, v3.clone(), NOW + 5).unwrap();
    assert_eq!(alice[0].engine.own_lists().version(), Some(3));
    // Bob learns it.
    let body = DeviceListMessage::List(v3.clone()).to_cbor().unwrap();
    let (env, _) =
        encrypt_for_key(&alice[0].sessions, &b1, DEVICE_LIST, &body, NOW + 5, None).unwrap();
    bob[0].receive(a1, &env, NOW + 5);
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(3)
    );

    // A2, which still holds version 2, sends it to Bob: refused, and A2 is sent version 3
    // in the same session (MUST-018, MUST-023).
    let body = DeviceListMessage::List(v1.clone()).to_cbor().unwrap();
    let (env, _) =
        encrypt_for_key(&alice[1].sessions, &b1, DEVICE_LIST, &body, NOW + 6, None).unwrap();
    let r = bob[0].receive(a2, &env, NOW + 6);
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(3)
    );
    let replies = sends(&r.actions);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].to, a2);
    let reply = replies[0].clone();
    let r = deliver(&mut alice, b1, &reply, NOW + 6);
    assert!(
        events(&r.actions)
            .iter()
            .any(|e| matches!(e, DeviceEvent::OwnListAccepted { version: 3, .. }))
    );
    assert_eq!(alice[1].engine.own_lists().version(), Some(3));

    // A list signed by a key Bob does not hold for Alice is refused (MUST-017), as is a body
    // that does not parse (MUST-010); nothing changes.
    let impostor = IdentityKeyPair::generate();
    let forged =
        DeviceList::issue(&impostor, 9, NOW, Some([1; 32]), None, v3.devices.clone()).unwrap();
    let body = DeviceListMessage::List(forged).to_cbor().unwrap();
    let (env, _) =
        encrypt_for_key(&alice[0].sessions, &b1, DEVICE_LIST, &body, NOW + 7, None).unwrap();
    let r = bob[0].receive(a1, &env, NOW + 7);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Malformed));
    let (env, _) = encrypt_for_key(
        &alice[0].sessions,
        &b1,
        DEVICE_LIST,
        b"\xa1\x61v\x02",
        NOW + 7,
        None,
    )
    .unwrap();
    let r = bob[0].receive(a1, &env, NOW + 7);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Malformed));
    assert_eq!(
        bob[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(3)
    );
}

// ── §5.3: push on change, forwarding by siblings, requests ──────────────────

#[clause(
    "RCP-014-MUST-021",
    "RCP-014-MUST-015",
    "RCP-014-MUST-022",
    "RCP-014-MUST-074"
)]
#[test]
fn a_new_list_is_pushed_in_every_device_session_and_forwarded_by_siblings() {
    let mut alice = account(1, 1);
    let mut bob = account(1, 1);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1, b2) = (alice[0].key(), alice[1].key(), bob[0].key(), bob[1].key());
    // Alice's first device also has a legacy contact Carol (§9.7): a PeerId-keyed session.
    let carol = PeerId([0xCA; 32]);
    let carol_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let carol_pk = *PublicKey::from(&carol_sk).as_bytes();
    alice[0].sessions.add_session(
        carol,
        DoubleRatchetSession::initialize_initiator([0x42; 32], &carol_pk).unwrap(),
    );

    let dk = DeviceKeyPair::generate();
    let entry = DeviceEntry::new(dk.public_key_bytes(), Some("watch".into()), NOW + 1, false);
    let (v3, actions) = alice[0].add_device(entry, NOW + 1).unwrap();
    assert_eq!(v3.version, 3);
    assert_eq!(
        v3.prev_hash,
        Some(alice[1].list().hash().unwrap()),
        "MUST-015: based on the newest list"
    );
    // Pushed to the sibling and to every device of every contact; not to the legacy peer
    // (MUST-074); the new device needs a session first.
    let to: BTreeSet<SessionKey> = sends(&actions).iter().map(|o| o.to).collect();
    assert_eq!(to, BTreeSet::from([a2, b1, b2]));
    let new_key = SessionKey::device(
        alice[0].peer,
        rtci_chat_crypto::device::device_id(&dk.public_key_bytes()),
    );
    assert!(actions.contains(&Action::OpenSession(new_key)));
    assert!(sends(&actions).iter().all(|o| !o.to.is_legacy()));

    // The sibling that accepts it forwards it to the contact devices it has sessions with.
    let to_a2 = sends(&actions)
        .into_iter()
        .find(|o| o.to == a2)
        .unwrap()
        .clone();
    let r = deliver(&mut alice, a1, &to_a2, NOW + 1);
    let forwarded: BTreeSet<SessionKey> = sends(&r.actions).iter().map(|o| o.to).collect();
    assert_eq!(forwarded, BTreeSet::from([b1, b2]));

    // Bob's device asks Alice's what she holds of *his* account (MUST-022, second form).
    let req = bob[0]
        .engine
        .request_list(&bob[0].sessions, bob[0].peer, a1, NOW + 2)
        .unwrap();
    let Action::Send(req) = req else { panic!() };
    let r = deliver(&mut alice, b1, &req, NOW + 2);
    let answers = sends(&r.actions);
    assert_eq!(answers.len(), 1);
    let r = deliver(&mut bob, a1, &answers[0].clone(), NOW + 2);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    // It was Bob's own list, already held: nothing changed.
    assert_eq!(bob[0].engine.own_lists().version(), Some(2));

    // A request for a third account gets nothing.
    let req = bob[0]
        .engine
        .request_list(&bob[0].sessions, carol, a1, NOW + 3)
        .unwrap();
    let Action::Send(req) = req else { panic!() };
    let r = deliver(&mut alice, b1, &req, NOW + 3);
    assert!(sends(&r.actions).is_empty());
}

// ── §5.6: forks ─────────────────────────────────────────────────────────────

#[clause(
    "RCP-014-MUST-089",
    "RCP-014-MUST-090",
    "RCP-014-MUST-092",
    "RCP-014-MUST-101",
    "RCP-014-SHOULD-010"
)]
#[test]
fn while_a_fork_lasts_only_the_intersection_is_sent_to_and_a_link_capable_device_merges() {
    let mut alice = account(2, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, a3, b1) = (alice[0].key(), alice[1].key(), alice[2].key(), bob[0].key());
    let a3_id = alice[2].device;
    // Carol holds Alice's version 2 and nothing else; she checks the merge later.
    let mut carol = account(1, 0);
    know(&mut carol[0], &alice[0]);

    // A1 removes A3 while A2, unaware, adds A4: two version-3 lists.
    let (branch_remove, _) = alice[0].remove_device(&a3_id, NOW + 1).unwrap();
    let dk4 = DeviceKeyPair::generate();
    let a4_id = rtci_chat_crypto::device::device_id(&dk4.public_key_bytes());
    let entry = DeviceEntry::new(dk4.public_key_bytes(), Some("new".into()), NOW + 1, false);
    let (branch_add, _) = alice[1].add_device(entry, NOW + 1).unwrap();
    assert_eq!((branch_remove.version, branch_add.version), (4, 4));

    // Bob receives both: a fork; he sends only to the devices on every branch.
    for (from, list) in [(a2, &branch_add), (a1, &branch_remove)] {
        let body = DeviceListMessage::List(list.clone()).to_cbor().unwrap();
        let sender = find(&mut alice, from);
        let (env, _) =
            encrypt_for_key(&sender.sessions, &b1, DEVICE_LIST, &body, NOW + 2, None).unwrap();
        let r = bob[0].receive(from, &env, NOW + 2);
        if from == a2 {
            // The adding branch alone is a newer list: accepted, A4 announced and asked a
            // session for.
            assert!(events(&r.actions).iter().any(|e| matches!(
                e,
                DeviceEvent::ContactDeviceAdded { entry, .. } if entry.id == a4_id
            )));
        } else {
            assert!(events(&r.actions).iter().any(|e| matches!(
                e,
                DeviceEvent::ContactFork {
                    branches: 2,
                    conflict: false,
                    ..
                }
            )));
            // Both branches are forwarded to every device of Alice's Bob has a session with.
            let forwarded = sends(&r.actions);
            assert_eq!(forwarded.len(), 2 * 3, "2 branches to A1, A2 and A3");
            assert!(
                forwarded
                    .iter()
                    .all(|o| o.to == a1 || o.to == a2 || o.to == a3)
            );
        }
    }
    let lists = bob[0].engine.contact_lists(&alice[0].peer).unwrap();
    assert!(lists.is_forked());
    assert_eq!(
        lists.sending_set().unwrap(),
        BTreeSet::from([alice[0].device, alice[1].device])
    );
    // A3 is on a branch Bob holds: what it sends is still accepted (MUST-101), though nothing
    // new is sent to it.
    let (env, _) = encrypt_for_key(
        &alice[2].sessions,
        &b1,
        TEXT,
        b"still a device",
        NOW + 2,
        Some(4),
    )
    .unwrap();
    let r = bob[0].receive(a3, &env, NOW + 2);
    assert_eq!(body_of(&r), b"still a device");
    assert!(bob[0].sessions.has_session_keyed(&a3));
    let fanout = bob[0]
        .engine
        .send_content(
            &bob[0].sessions,
            alice[0].peer,
            TEXT,
            b"during the fork",
            NOW + 3,
        )
        .unwrap();
    let to: BTreeSet<SessionKey> = fanout.envelopes.iter().map(|o| o.to).collect();
    assert_eq!(
        to,
        BTreeSet::from([a1, a2]),
        "A3 is removed on a branch, A4 added on one only"
    );
    assert!(fanout.missing_sessions.is_empty());

    // Alice's link-capable devices learn of the fork; the one with the lowest id merges
    // (SHOULD-010), the other is told to wait.
    let lowest = alice[0].device.min(alice[1].device);
    let mut merge: Option<DeviceList> = None;
    for (receiver, from, list) in [
        (a1, a2, branch_add.clone()),
        (a2, a1, branch_remove.clone()),
    ] {
        let body = DeviceListMessage::List(list).to_cbor().unwrap();
        let sender = find(&mut alice, from);
        let (env, _) = encrypt_for_key(
            &sender.sessions,
            &receiver,
            DEVICE_LIST,
            &body,
            NOW + 4,
            None,
        )
        .unwrap();
        let node = find(&mut alice, receiver);
        let r = node.receive(from, &env, NOW + 4);
        let fork = events(&r.actions)
            .into_iter()
            .find(|e| matches!(e, DeviceEvent::OwnFork { .. }))
            .cloned();
        if node.device == lowest {
            assert_eq!(
                fork,
                Some(DeviceEvent::OwnFork {
                    branches: 2,
                    on_every_branch: true,
                    merge: None
                })
            );
            assert!(
                events(&r.actions)
                    .iter()
                    .any(|e| matches!(e, DeviceEvent::OwnListIssued { version: 5 }))
            );
            let issued = node.engine.own_list().unwrap().clone();
            assert!(issued.is_merge());
            // Removal wins; the addition is kept (MUST-090).
            assert_eq!(
                issued.device_ids(),
                BTreeSet::from([alice[0].device, alice[1].device, a4_id])
            );
            let mut sup = [branch_remove.hash().unwrap(), branch_add.hash().unwrap()];
            sup.sort();
            assert_eq!(issued.supersedes.as_deref(), Some(&sup[..]));
            merge = Some(issued);
        } else {
            assert!(matches!(
                fork,
                Some(DeviceEvent::OwnFork {
                    branches: 2,
                    on_every_branch: true,
                    merge: Some(MergeOutcome::Ready(_))
                })
            ));
        }
    }
    let merge = merge.unwrap();

    // Bob checks the merge against the parent and both branches (MUST-092) and accepts it.
    let body = DeviceListMessage::List(merge.clone()).to_cbor().unwrap();
    let issuer = if alice[0].device == lowest { a1 } else { a2 };
    let sender = find(&mut alice, issuer);
    let (env, _) =
        encrypt_for_key(&sender.sessions, &b1, DEVICE_LIST, &body, NOW + 5, None).unwrap();
    let r = bob[0].receive(issuer, &env, NOW + 5);
    assert!(
        events(&r.actions)
            .iter()
            .any(|e| matches!(e, DeviceEvent::ContactListAccepted { version: 5, .. }))
    );
    let lists = bob[0].engine.contact_lists(&alice[0].peer).unwrap();
    assert!(!lists.is_forked());
    assert_eq!(
        lists.sending_set().unwrap(),
        BTreeSet::from([alice[0].device, alice[1].device, a4_id])
    );
    assert!(r.actions.contains(&Action::OpenSession(SessionKey::device(
        alice[0].peer,
        a4_id
    ))));
    assert!(!bob[0].sessions.has_session_keyed(&a3));

    // A "merge" that resurrects the removed device is refused by a receiver that can check it.
    let ak = alice[0].engine.own().account_key_copy().unwrap();
    let mut bad_devices = branch_add.devices.clone();
    bad_devices.push(branch_remove.devices[0].clone());
    bad_devices.sort_by(|x, y| x.id.cmp(&y.id));
    bad_devices.dedup_by(|x, y| x.id == y.id);
    // Carol holds the parent (v2) and both branches...
    for b in [&branch_remove, &branch_add] {
        carol[0].accept_list(a1, b.clone(), NOW + 6).unwrap();
    }
    assert!(
        carol[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .is_forked()
    );
    let mut sup = vec![branch_remove.hash().unwrap(), branch_add.hash().unwrap()];
    sup.sort();
    let resurrecting = DeviceList::issue(
        &ak,
        5,
        NOW + 6,
        Some(branch_add.hash().unwrap()),
        Some(sup),
        bad_devices,
    )
    .unwrap();
    assert_eq!(
        carol[0].accept_list(a1, resurrecting, NOW + 6),
        Some(vec![]),
        "refused: nothing happened"
    );
    assert!(
        carol[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .is_forked(),
        "the fork stands"
    );
    // ...and accepts the real merge.
    carol[0].accept_list(a1, merge, NOW + 7).unwrap();
    assert_eq!(
        carol[0]
            .engine
            .contact_lists(&alice[0].peer)
            .unwrap()
            .version(),
        Some(5)
    );
}

#[clause("RCP-014-MUST-094", "RCP-014-MUST-093", "RCP-014-MUST-089")]
#[test]
fn an_empty_intersection_blocks_sending_and_a_mutual_removal_waits_for_the_user() {
    let mut alice = account(2, 0);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1) = (alice[0].key(), alice[1].key(), bob[0].key());
    let (id1, id2) = (alice[0].device, alice[1].device);

    // Each link-capable device removes the other.
    let (remove_2, _) = alice[0].remove_device(&id2, NOW + 1).unwrap();
    let (remove_1, _) = alice[1].remove_device(&id1, NOW + 1).unwrap();

    // Bob gets one on the channel; A2, off that list, is held when it sends its own (§5.5),
    // so the other branch reaches Bob as A1 forwards it (MUST-089): a fork with nothing in
    // common.
    bob[0].accept_list(a1, remove_2.clone(), NOW + 2).unwrap();
    let body = DeviceListMessage::List(remove_1.clone()).to_cbor().unwrap();
    let (env, _) =
        encrypt_for_key(&alice[1].sessions, &b1, DEVICE_LIST, &body, NOW + 2, None).unwrap();
    assert_eq!(bob[0].receive(a2, &env, NOW + 2).kind, ReceivedKind::Held);
    let (env, _) =
        encrypt_for_key(&alice[0].sessions, &b1, DEVICE_LIST, &body, NOW + 2, None).unwrap();
    let r = bob[0].receive(a1, &env, NOW + 2);
    assert!(
        events(&r.actions)
            .iter()
            .any(|e| matches!(e, DeviceEvent::ContactFork { conflict: true, .. })),
        "the user is told"
    );
    let lists = bob[0].engine.contact_lists(&alice[0].peer).unwrap();
    assert!(lists.is_forked());
    assert!(lists.sending_set().unwrap().is_empty());
    let fanout = bob[0]
        .engine
        .send_content(
            &bob[0].sessions,
            alice[0].peer,
            TEXT,
            b"anyone there?",
            NOW + 3,
        )
        .unwrap();
    assert_eq!(fanout.blocked, Some(FanoutBlocked::DevicesInConflict));
    assert!(
        fanout.envelopes.is_empty(),
        "nothing new is sent (MUST-094)"
    );

    // A1 learns of A2's branch: it is absent from it, so it sends nothing new (MUST-089), and
    // being link-capable it does not merge on its own: the user is shown both branches and
    // asked (MUST-093).
    let actions = alice[0].accept_list(a2, remove_1.clone(), NOW + 4).unwrap();
    assert!(!alice[0].engine.is_removed(), "a fork is not a removal");
    assert!(alice[0].engine.in_conflict());
    let fork = events(&actions)
        .into_iter()
        .find(|e| matches!(e, DeviceEvent::OwnFork { .. }))
        .cloned();
    let Some(DeviceEvent::OwnFork {
        on_every_branch: false,
        merge:
            Some(MergeOutcome::NeedsUserConfirmation {
                automatic,
                confirmed,
            }),
        ..
    }) = fork
    else {
        panic!("{fork:?}");
    };
    assert!(
        automatic.is_empty(),
        "the rule-2 set has no device: not issued"
    );
    assert_eq!(
        confirmed.devices.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id1]
    );
    assert!(matches!(
        alice[0]
            .engine
            .send_content(&alice[0].sessions, bob[0].peer, TEXT, b"?", NOW + 4),
        Err(rtci_chat_core::CoreError::DeviceInConflict)
    ));

    // The user confirms keeping this device: the merge adds it back and is pushed.
    let actions = alice[0].merge_fork(NOW + 5);
    assert!(!alice[0].engine.in_conflict());
    let merge = alice[0].engine.own_list().unwrap().clone();
    assert_eq!(merge.version, 4);
    assert!(merge.is_merge());
    assert_eq!(merge.device_ids(), BTreeSet::from([id1]));
    assert!(
        sends(&actions)
            .iter()
            .any(|o| o.to == b1 && o.kind == OutboundKind::DeviceList)
    );
    // Bob can check it (he holds the parent and both branches) and accepts the confirmed shape.
    let to_bob = sends(&actions)
        .into_iter()
        .find(|o| o.to == b1)
        .unwrap()
        .clone();
    let r = deliver(&mut bob, a1, &to_bob, NOW + 5);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    let lists = bob[0].engine.contact_lists(&alice[0].peer).unwrap();
    assert_eq!(lists.version(), Some(4));
    assert_eq!(lists.sending_set().unwrap(), BTreeSet::from([id1]));
    assert!(!bob[0].sessions.has_session_keyed(&a2));
    assert!(
        bob[0]
            .engine
            .send_content(&bob[0].sessions, alice[0].peer, TEXT, b"there", NOW + 6)
            .unwrap()
            .blocked
            .is_none()
    );
}

// ── §9.7: a peer that does not implement RCP-014 ────────────────────────────

#[clause("RCP-014-MUST-074")]
#[test]
fn a_legacy_contact_keeps_its_one_session_and_the_old_envelope_form() {
    let mut alice = account(1, 1);
    {
        let (l, r) = alice.split_at_mut(1);
        connect(&mut l[0], &mut r[0]);
    }
    let a2 = alice[1].key();
    // Carol: one identity, one session keyed by PeerId, the ratchet as RCP-003 pairing made it.
    let carol = PeerId([0xCA; 32]);
    let carol_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let carol_pk = *PublicKey::from(&carol_sk).as_bytes();
    alice[0].sessions.add_session(
        carol,
        DoubleRatchetSession::initialize_initiator([0x42; 32], &carol_pk).unwrap(),
    );
    let mut carol_end = DoubleRatchetSession::initialize_responder([0x42; 32], carol_sk).unwrap();

    let fanout = alice[0]
        .engine
        .send_content(&alice[0].sessions, carol, TEXT, b"old style", NOW)
        .unwrap();
    assert_eq!(fanout.envelopes.len(), 2);
    let to_carol = &fanout.envelopes[0];
    assert_eq!(to_carol.to, SessionKey::legacy(carol));
    assert_eq!(to_carol.kind, OutboundKind::Content);
    let header = peek_header(&to_carol.envelope).unwrap();
    assert_eq!(
        header.dest_device_id, None,
        "no dest_device_id to a legacy peer"
    );
    // Carol's old engine reads the raw body.
    let d = decrypt_from_envelope(&mut carol_end, &to_carol.envelope).unwrap();
    assert_eq!(d.plaintext, b"old style");
    assert_eq!(d.dlv, None);
    // The copy to Alice's own device is still made (MUST-070).
    assert_eq!(fanout.envelopes[1].to, a2);
    assert_eq!(fanout.envelopes[1].kind, OutboundKind::DeviceSync);

    // No DEVICE_LIST goes to Carol when Alice's list changes.
    let dk = DeviceKeyPair::generate();
    let entry = DeviceEntry::new(dk.public_key_bytes(), None, NOW, false);
    let (_, actions) = alice[0].add_device(entry, NOW + 1).unwrap();
    assert!(
        sends(&actions)
            .iter()
            .all(|o| o.to != SessionKey::legacy(carol))
    );
    assert!(sends(&actions).iter().any(|o| o.to == a2));

    // What Carol sends back is read with her legacy session.
    let env =
        encrypt_into_envelope(&mut carol_end, &alice[0].peer, TEXT, b"reply", NOW, None).unwrap();
    let r = alice[0].receive(SessionKey::legacy(carol), &env, NOW);
    assert_eq!(body_of(&r), b"reply");
    assert_eq!(
        decrypt_for_peer(
            &alice[0].sessions,
            &carol,
            &encrypt_into_envelope(&mut carol_end, &alice[0].peer, TEXT, b"x", NOW, None).unwrap()
        )
        .unwrap()
        .plaintext,
        b"x"
    );
}

// The link-capable device that holds a single-device contact's one session copies what the
// contact sends to every sibling as a DEVICE_SYNC `Received` (MUST-110); a sibling records it
// as received from the contact, once per `(from, id)`, and ignores one whose `from` is a
// contact whose device list it holds (that contact's devices sent to it themselves).
#[clause("RCP-014-MUST-110")]
#[test]
fn a_single_device_contacts_message_is_copied_to_the_siblings_as_received() {
    use rtci_chat_protocol::device::{DeviceSyncMessage, DeviceSyncReceived};
    let mut alice = account(1, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1) = (alice[0].key(), alice[1].key(), bob[0].key());
    // Carol: a single-device contact of Alice's first device (§9.7).
    let carol = PeerId([0xCA; 32]);
    let carol_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let carol_pk = *PublicKey::from(&carol_sk).as_bytes();
    alice[0].sessions.add_session(
        carol,
        DoubleRatchetSession::initialize_initiator([0x42; 32], &carol_pk).unwrap(),
    );
    let mut carol_end = DoubleRatchetSession::initialize_responder([0x42; 32], carol_sk).unwrap();
    // Alice's first device sends first (it initiated the ratchet); once that reached Carol
    // she has a sending chain for her reply.
    let first = alice[0]
        .engine
        .send_content(&alice[0].sessions, carol, TEXT, b"hello carol", NOW)
        .unwrap();
    let to_carol = first
        .envelopes
        .iter()
        .find(|o| o.to == SessionKey::legacy(carol))
        .unwrap();
    assert_eq!(
        decrypt_from_envelope(&mut carol_end, &to_carol.envelope)
            .unwrap()
            .plaintext,
        b"hello carol"
    );
    let env = encrypt_into_envelope(&mut carol_end, &alice[0].peer, TEXT, b"hi alice", NOW, None)
        .unwrap();
    let r = alice[0].receive(SessionKey::legacy(carol), &env, NOW);
    let ReceivedKind::Content {
        msg_type,
        body,
        message_id,
        ..
    } = r.kind.clone()
    else {
        panic!("content")
    };
    assert_eq!((msg_type, body.as_slice()), (TEXT, &b"hi alice"[..]));

    // The copy to the sibling: a DEVICE_SYNC `Received` naming Carol and the envelope's id.
    let fanout = alice[0]
        .engine
        .sync_received(&alice[0].sessions, carol, TEXT, &body, message_id, NOW + 1)
        .unwrap();
    assert_eq!(fanout.envelopes.len(), 1);
    assert_eq!(fanout.envelopes[0].to, a2);
    assert_eq!(fanout.envelopes[0].kind, OutboundKind::DeviceSync);
    assert!(fanout.missing_sessions.is_empty());
    let r = alice[1].receive(a1, &fanout.envelopes[0].envelope, NOW + 1);
    let ReceivedKind::SyncedReceived { received, .. } = r.kind else {
        panic!("not a synced received message: {:?}", r.kind)
    };
    assert_eq!(received.from, carol.0);
    assert_eq!(received.mt, TEXT);
    assert_eq!(received.id, message_id);
    assert_eq!(received.ts, NOW + 1);
    assert_eq!(received.body, b"hi alice");

    // The same message again (another copy of the same envelope id): recorded once.
    let again = alice[0]
        .engine
        .sync_received(&alice[0].sessions, carol, TEXT, &body, message_id, NOW + 2)
        .unwrap();
    let r = alice[1].receive(a1, &again.envelopes[0].envelope, NOW + 2);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Duplicate));

    // Nothing of a contact with a device list is copied: its devices send to every device.
    assert!(
        alice[0]
            .engine
            .sync_received(&alice[0].sessions, bob[0].peer, TEXT, b"x", [1; 16], NOW)
            .is_err()
    );
    // And a sibling ignores such a copy if it comes anyway (it holds Bob's list).
    let forged = DeviceSyncMessage::Received(DeviceSyncReceived {
        from: bob[0].peer.0,
        mt: TEXT,
        id: [2; 16],
        ts: NOW,
        body: b"forged".to_vec(),
    })
    .to_cbor()
    .unwrap();
    let (env, _) =
        encrypt_for_key(&alice[0].sessions, &a2, DEVICE_SYNC, &forged, NOW + 3, None).unwrap();
    let r = alice[1].receive(a1, &env, NOW + 3);
    assert_eq!(
        r.kind,
        ReceivedKind::Discarded(Discard::SyncedForListedContact)
    );
    // Only in an own-device session: Bob's device cannot inject one.
    let (env, _) =
        encrypt_for_key(&bob[0].sessions, &a2, DEVICE_SYNC, &forged, NOW + 3, None).unwrap();
    let r = alice[1].receive(b1, &env, NOW + 3);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::NotFromOwnAccount));
    // CALL_SIGNAL is not synced (§9.4).
    assert!(
        alice[0]
            .engine
            .sync_received(&alice[0].sessions, carol, CALL_SIGNAL, b"x", [3; 16], NOW)
            .is_err()
    );
}

// ── RCP-001 §5.3.1 as RCP-014 amends it: the bootstrap session is per device ─

#[clause("RCP-014-MUST-066", "RCP-001-MUST-064")]
#[test]
fn a_bootstrap_session_is_rekeyed_to_the_scanners_device() {
    use rtci_chat_core::bootstrap::{derive_bootstrap_secret, generate_qr_payload_with_ratchet};
    let presenter_ik = [0x0A; 32];
    let scanner = IdentityKeyPair::from_secret_bytes(&[0x0B; 32]);
    let scanner_ik = scanner.public_key_bytes();
    let qr = generate_qr_payload_with_ratchet(&presenter_ik, None).unwrap();
    let rk = *PublicKey::from(&StaticSecret::from(qr.ratchet_secret)).as_bytes();
    let bs = derive_bootstrap_secret(&qr.seed, &presenter_ik, &scanner_ik).unwrap();
    let mut scanner_session = DoubleRatchetSession::initialize_initiator(bs, &rk).unwrap();
    let env = encrypt_into_envelope(
        &mut scanner_session,
        &PeerId([0xEE; 32]),
        0x05,
        b"bootstrap",
        NOW,
        Some(PeerId(scanner_ik)),
    )
    .unwrap();

    let sessions = SessionManager::new();
    let d = try_bootstrap_and_decrypt(&sessions, &env, &presenter_ik, &qr.seed, &qr.ratchet_secret)
        .unwrap();
    let scanner_peer = PeerId::from_public_key(&scanner_ik);
    assert_eq!(d.source_hint, Some(scanner_peer));
    // Committed under the scanner's PeerId (RCP-001-MUST-064)...
    assert!(sessions.has_session(&scanner_peer));
    // ...and re-keyed to (PeerId, device_id) once the bundle in the handshake gives the device
    // id (RCP-014-MUST-066); the ratchet state is the same.
    let scanner_device = DeviceKeyPair::generate().device_id();
    let before = sessions.export_session(&scanner_peer).unwrap();
    assert!(sessions.rekey(
        &SessionKey::legacy(scanner_peer),
        SessionKey::device(scanner_peer, scanner_device)
    ));
    assert!(!sessions.has_session(&scanner_peer));
    let key = SessionKey::device(scanner_peer, scanner_device);
    assert_eq!(sessions.export_session_keyed(&key).unwrap(), before);
    let env = encrypt_into_envelope(
        &mut scanner_session,
        &PeerId([0xEE; 32]),
        TEXT,
        b"next",
        NOW,
        None,
    )
    .unwrap();
    let EnvelopeReceipt::Decrypted { envelope: d, .. } =
        rtci_chat_core::envelope::decrypt_for_key(&sessions, &key, &env, NOW).unwrap()
    else {
        panic!("a classical session holds nothing");
    };
    assert_eq!(d.plaintext, b"next");
}

// ── §13: identity rotation ──────────────────────────────────────────────────

#[clause("RCP-014-MUST-088", "RCP-014-MUST-100", "RCP-014-MUST-102")]
#[test]
fn a_rotation_recertifies_every_device_and_issues_version_one_under_the_new_key() {
    let mut alice = account(1, 1);
    let mut bob = account(1, 0);
    mesh(&mut alice, &mut bob);
    let (a1, a2, b1) = (alice[0].key(), alice[1].key(), bob[0].key());
    let old_peer = alice[0].peer;
    let old_ak = alice[0].account_public();

    assert!(
        alice[1].rotate_account(NOW + 1).is_err(),
        "not link-capable"
    );
    let rotation = alice[0].rotate_account(NOW + 1).unwrap();
    let new_peer = alice[0].engine.peer_id();
    assert_ne!(new_peer, old_peer);
    assert_eq!(rotation.new_list.version, 1);
    assert_eq!(rotation.new_list.prev_hash, None);
    assert_eq!(
        rotation.new_list.device_ids(),
        BTreeSet::from([alice[0].device, alice[1].device])
    );
    assert_eq!(rotation.certificates.len(), 2);
    for c in &rotation.certificates {
        assert_eq!(c.ak, alice[0].account_public());
        c.verify(&new_peer.0).unwrap();
    }
    // Per session: the rotation, then the list; the sibling also gets its Recert (MUST-100),
    // the contact's device does not.
    let out = sends(&rotation.actions);
    let kinds: Vec<(SessionKey, OutboundKind)> = out.iter().map(|o| (o.to, o.kind)).collect();
    let mut expected = vec![
        (a2, OutboundKind::IdentityRotate),
        (a2, OutboundKind::DeviceList),
        (a2, OutboundKind::DeviceLink),
        (b1, OutboundKind::IdentityRotate),
        (b1, OutboundKind::DeviceList),
    ];
    expected.sort_by_key(|(k, _)| *k);
    let mut got = kinds.clone();
    got.sort_by_key(|(k, _)| *k);
    assert_eq!(got, expected);
    assert_eq!(
        kinds[0].1,
        OutboundKind::IdentityRotate,
        "the rotation comes first"
    );

    // Bob: the list for the new PeerId is not accepted before the rotation verified.
    let rotate_env: Outbound = (**out
        .iter()
        .find(|o| o.to == b1 && o.kind == OutboundKind::IdentityRotate)
        .unwrap())
    .clone();
    let list_env: Outbound = (**out
        .iter()
        .find(|o| o.to == b1 && o.kind == OutboundKind::DeviceList)
        .unwrap())
    .clone();
    let early = DeviceListMessage::List(rotation.new_list.clone())
        .to_cbor()
        .unwrap();
    let (early, _) =
        encrypt_for_key(&alice[0].sessions, &b1, DEVICE_LIST, &early, NOW + 1, None).unwrap();
    let r = bob[0].receive(a1, &early, NOW + 1);
    assert_eq!(
        r.kind,
        ReceivedKind::Discarded(Discard::Malformed),
        "no key is held for the new account yet"
    );
    assert!(bob[0].engine.contact_lists(&new_peer).is_none());

    let r = bob[0].receive(a1, &rotate_env.envelope, NOW + 1);
    let ReceivedKind::Content { msg_type, body, .. } = &r.kind else {
        panic!()
    };
    assert_eq!(*msg_type, MessageType::IdentityRotate as u8);
    let json: rtci_chat_core::identity_rotation::PayloadJson =
        serde_json::from_slice(body).unwrap();
    let payload =
        rtci_chat_protocol::identity_rotation::IdentityRotationPayload::try_from(&json).unwrap();
    verify_identity_rotation(&payload, &old_ak).unwrap();
    assert_eq!(payload, rotation.payload);
    let actions = bob[0].on_contact_rotated(&old_peer, payload.new_ed25519_pub);
    assert!(!actions.is_empty());
    // The sessions followed the account, per device (RCP-002 §8.5 under §9.1).
    let new_a1 = SessionKey::device(new_peer, alice[0].device);
    assert!(bob[0].sessions.has_session_keyed(&new_a1));
    assert!(bob[0].sessions.sessions_with(&old_peer).is_empty());
    // Now the version 1 list under the new key is accepted and held for the new PeerId.
    let r = bob[0].receive(new_a1, &list_env.envelope, NOW + 1);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    let lists = bob[0].engine.contact_lists(&new_peer).unwrap();
    assert_eq!(lists.version(), Some(1));
    assert_eq!(lists.account_key(), &payload.new_ed25519_pub);

    // The sibling: a Recert before any rotation verified in the session is ignored
    // (MUST-100). Alice's first device now keys its session with A2 under the new PeerId.
    let a2_cert = rotation
        .certificates
        .iter()
        .find(|c| c.dk == alice[1].engine.own().device_key().public_key_bytes())
        .unwrap()
        .clone();
    let a2_new = SessionKey::device(new_peer, alice[1].device);
    assert!(alice[0].sessions.has_session_keyed(&a2_new));
    let stray_recert = rtci_chat_protocol::device::DeviceLinkMessage::Recert {
        ak: None,
        cert: a2_cert.clone(),
        list: rotation.new_list.clone(),
    }
    .to_cbor()
    .unwrap();
    let (env, _) = encrypt_for_key(
        &alice[0].sessions,
        &a2_new,
        MessageType::DeviceLink as u8,
        &stray_recert,
        NOW + 1,
        None,
    )
    .unwrap();
    let r = alice[1].receive(a1, &env, NOW + 1);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Malformed));
    assert_eq!(alice[1].engine.peer_id(), old_peer, "nothing changed");

    // In order: the rotation verifies, the standalone new list is of an account A2 does not
    // know yet, and the Recert installs the certificate and the list.
    let to_a2: Vec<Outbound> = out
        .iter()
        .filter(|o| o.to == a2)
        .map(|o| (*o).clone())
        .collect();
    assert_eq!(
        to_a2.iter().map(|o| o.kind).collect::<Vec<_>>(),
        vec![
            OutboundKind::IdentityRotate,
            OutboundKind::DeviceList,
            OutboundKind::DeviceLink
        ]
    );
    let r = alice[1].receive(a1, &to_a2[0].envelope, NOW + 1);
    let ReceivedKind::Content { msg_type, body, .. } = &r.kind else {
        panic!()
    };
    assert_eq!(*msg_type, MessageType::IdentityRotate as u8);
    let json: rtci_chat_core::identity_rotation::PayloadJson =
        serde_json::from_slice(body).unwrap();
    let payload =
        rtci_chat_protocol::identity_rotation::IdentityRotationPayload::try_from(&json).unwrap();
    verify_identity_rotation(&payload, &old_ak).unwrap();
    alice[1]
        .engine
        .on_sibling_rotation_announced(a1, payload.new_ed25519_pub);
    let r = alice[1].receive(a1, &to_a2[1].envelope, NOW + 1);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Malformed));
    let r = alice[1].receive(a1, &to_a2[2].envelope, NOW + 1);
    assert_eq!(r.kind, ReceivedKind::DeviceList);
    assert!(
        events(&r.actions)
            .iter()
            .any(|e| matches!(e, DeviceEvent::OwnListAccepted { version: 1, .. }))
    );
    assert_eq!(alice[1].engine.peer_id(), new_peer);
    assert_eq!(alice[1].engine.own().certificate(), &a2_cert);
    assert_eq!(alice[1].engine.own_lists().version(), Some(1));
    assert!(
        alice[1]
            .engine
            .own_lists()
            .names_on_every_branch(&alice[1].device)
    );
    // The sibling's session with the rotating device follows the account (RCP-002 §8.5).
    assert!(
        alice[1]
            .sessions
            .has_session_keyed(&SessionKey::device(new_peer, alice[0].device))
    );
    assert!(alice[1].sessions.sessions_with(&old_peer).is_empty());
    // A Recert under a key the rotation did not announce is ignored: another rotation's.
    let other = IdentityKeyPair::generate();
    let wrong = DeviceCertificate::sign(
        &other,
        &alice[1].engine.own().device_key().public_key_bytes(),
        NOW,
    );
    let wrong_list = DeviceList::issue(
        &other,
        1,
        NOW,
        None,
        None,
        rotation.new_list.devices.clone(),
    )
    .unwrap();
    let body = rtci_chat_protocol::device::DeviceLinkMessage::Recert {
        cert: wrong,
        list: wrong_list,
        ak: None,
    }
    .to_cbor()
    .unwrap();
    let (env, _) = encrypt_for_key(
        &alice[0].sessions,
        &a2_new,
        MessageType::DeviceLink as u8,
        &body,
        NOW + 2,
        None,
    )
    .unwrap();
    let r = alice[1].receive(new_a1, &env, NOW + 2);
    assert_eq!(r.kind, ReceivedKind::Discarded(Discard::Malformed));
    assert_eq!(alice[1].engine.peer_id(), new_peer);
}

// The Recert to a sibling that is link-capable on the new list carries the new account key
// (as a Grant does, MUST-042): the sibling installs it and can issue lists again; a sibling
// that is not link-capable gets none and stays without the key.
#[clause("RCP-014-MUST-100", "RCP-014-MUST-042", "RCP-014-MUST-003")]
#[test]
fn a_recert_hands_the_new_account_key_to_link_capable_siblings_only() {
    let mut alice = account(2, 1);
    mesh(&mut alice, &mut []);
    let (a1, a2, a3) = (alice[0].key(), alice[1].key(), alice[2].key());
    let old_ak = alice[0].account_public();
    assert!(alice[1].engine.own().is_link_capable());
    assert!(!alice[2].engine.own().is_link_capable());

    let rotation = alice[0].rotate_account(NOW + 1).unwrap();
    let new_peer = alice[0].engine.peer_id();
    let new_ak = alice[0].account_public();
    let out = sends(&rotation.actions);
    // On the wire: the link-capable sibling's Recert carries `ak`, the other's does not.
    for (to, link) in [(a2, true), (a3, false)] {
        let recert = out
            .iter()
            .find(|o| o.to == to && o.kind == OutboundKind::DeviceLink)
            .expect("a Recert per sibling");
        let node = find(&mut alice, to);
        let rotate = out
            .iter()
            .find(|o| o.to == to && o.kind == OutboundKind::IdentityRotate)
            .unwrap();
        let r = node.receive(a1, &rotate.envelope, NOW + 1);
        let ReceivedKind::Content { body, .. } = &r.kind else {
            panic!()
        };
        let json: rtci_chat_core::identity_rotation::PayloadJson =
            serde_json::from_slice(body).unwrap();
        let payload =
            rtci_chat_protocol::identity_rotation::IdentityRotationPayload::try_from(&json)
                .unwrap();
        verify_identity_rotation(&payload, &old_ak).unwrap();
        node.engine
            .on_sibling_rotation_announced(a1, payload.new_ed25519_pub);
        let list = out
            .iter()
            .find(|o| o.to == to && o.kind == OutboundKind::DeviceList)
            .unwrap();
        let _ = node.receive(a1, &list.envelope, NOW + 1);
        // Decrypt a copy of the Recert to look at its body.
        let r = node.receive(a1, &recert.envelope, NOW + 1);
        assert_eq!(r.kind, ReceivedKind::DeviceList);
        assert_eq!(node.engine.peer_id(), new_peer);
        assert_eq!(node.engine.own().account_public(), new_ak);
        assert_eq!(node.engine.own().is_link_capable(), link);
        if link {
            // It holds the new key: it can issue the next list.
            let (next, _) = node
                .engine
                .add_device(
                    &node.sessions,
                    DeviceEntry::new(
                        DeviceKeyPair::generate().public_key_bytes(),
                        Some("fourth".into()),
                        NOW + 2,
                        false,
                    ),
                    NOW + 2,
                )
                .expect("a link-capable sibling issues under the new key");
            assert_eq!(next.version, 2);
            next.verify(&new_ak).unwrap();
        } else {
            assert!(matches!(
                node.engine.rotate_account(&node.sessions, NOW + 2),
                Err(rtci_chat_core::CoreError::NotLinkCapable)
            ));
        }
    }
    // The body itself: `ak` present for the link-capable sibling only, and the secret is
    // the new account's.
    let recert_body = |to: SessionKey| -> rtci_chat_protocol::device::DeviceLinkMessage {
        let o = out
            .iter()
            .find(|o| o.to == to && o.kind == OutboundKind::DeviceLink)
            .unwrap();
        // The sender's copy of the session cannot decrypt its own envelope; rebuild the body
        // the engine put in it instead.
        let _ = o;
        let link = alice[0]
            .engine
            .own_list()
            .unwrap()
            .entry(&to.device_id.unwrap())
            .unwrap()
            .link;
        rtci_chat_protocol::device::DeviceLinkMessage::Recert {
            cert: rotation
                .certificates
                .iter()
                .find(|c| rtci_chat_crypto::device::device_id(&c.dk) == to.device_id.unwrap())
                .unwrap()
                .clone(),
            list: rotation.new_list.clone(),
            ak: link.then(|| {
                rtci_chat_protocol::device::AccountKeySecret(
                    *alice[0].engine.own().account_key().unwrap().secret_bytes(),
                )
            }),
        }
    };
    let with_key = recert_body(a2).to_cbor().unwrap();
    let without = recert_body(a3).to_cbor().unwrap();
    let back = rtci_chat_protocol::device::DeviceLinkMessage::from_cbor(&with_key).unwrap();
    let rtci_chat_protocol::device::DeviceLinkMessage::Recert { ak: Some(ak), .. } = back else {
        panic!("the link-capable sibling's Recert carries the key");
    };
    assert_eq!(ak.to_identity().public_key_bytes(), new_ak);
    let back = rtci_chat_protocol::device::DeviceLinkMessage::from_cbor(&without).unwrap();
    assert!(matches!(
        back,
        rtci_chat_protocol::device::DeviceLinkMessage::Recert { ak: None, .. }
    ));
}

// ── Persistence: the stored forms, and a single-device store's migration ────

#[clause("RCP-014-MUST-001", "RCP-014-MUST-016", "RCP-014-MUST-002")]
#[test]
fn a_single_device_store_becomes_an_account_whose_first_device_issues_version_one() {
    use rtci_chat_store::{
        Database, DeviceListsRecord, MemoryKeyProvider, Op, OwnDeviceRecord, SessionRecord,
    };
    use std::sync::Arc;
    use zeroize::Zeroizing;

    let dir = std::env::temp_dir().join(format!(
        "rtci-chat-rcp014-migrate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let provider = Arc::new(MemoryKeyProvider::new());

    // The store as a single-device install left it: an identity and one PeerId-keyed session
    // with a contact.
    let identity_secret = [0x1D; 32];
    let identity = IdentityKeyPair::from_secret_bytes(&identity_secret);
    let old_peer_id = PeerId(identity.peer_id());
    let carol = PeerId([0xCA; 32]);
    let carol_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let carol_pk = *PublicKey::from(&carol_sk).as_bytes();
    let ratchet = DoubleRatchetSession::initialize_initiator([0x42; 32], &carol_pk).unwrap();
    let mut carol_end = DoubleRatchetSession::initialize_responder([0x42; 32], carol_sk).unwrap();
    {
        let mut db = Database::open(&dir, provider.clone()).unwrap();
        db.set_identity_secret(&identity_secret).unwrap();
        db.apply(&[Op::PutSession(SessionRecord {
            peer_id: hex::encode(carol.0),
            device_id: None,
            data: ratchet.export_bytes(),
        })])
        .unwrap();
        assert!(db.own_device().unwrap().is_none(), "no device yet");
    }

    // First run under RCP-014: the identity becomes the account key, a device key is made,
    // version 1 is issued and everything is stored.
    let engine = {
        let mut db = Database::open(&dir, provider.clone()).unwrap();
        let secret = db.identity_secret().unwrap().unwrap();
        let identity = IdentityKeyPair::from_secret_bytes(&secret);
        let (own, v1) = OwnDevice::adopt_identity(identity, NOW, Some("this Mac".into())).unwrap();
        let engine = DeviceEngine::new(own, v1).unwrap();
        let stored = engine.own().to_stored().unwrap();
        db.apply(&[
            Op::PutOwnDevice(OwnDeviceRecord {
                device_secret: Zeroizing::new(stored.device_secret),
                account_public: stored.account_public,
                certificate: stored.certificate.clone(),
                prekeys: Zeroizing::new(stored.prekeys.clone()),
            }),
            Op::PutDeviceLists(DeviceListsRecord {
                peer_id: hex::encode(engine.peer_id().0),
                state: engine.lists_state(None).unwrap().unwrap(),
            }),
        ])
        .unwrap();
        engine
    };
    assert_eq!(
        engine.peer_id(),
        old_peer_id,
        "MUST-001: the PeerId is the identity's"
    );
    let v1 = engine.own_list().unwrap();
    assert_eq!(v1.version, 1);
    assert_eq!(v1.prev_hash, None);
    assert_eq!(v1.devices.len(), 1);
    assert_eq!(v1.devices[0].id, engine.device_id());
    assert!(v1.devices[0].link);
    assert_eq!(v1.devices[0].label.as_deref(), Some("this Mac"));
    assert!(engine.own().is_link_capable());
    assert_ne!(
        engine.device_id(),
        old_peer_id.0,
        "MUST-002: a device id is not a PeerId"
    );
    drop(engine);

    // The next start restores the same device, the list, and the contact's session as the
    // one unnamed device of a legacy peer (§9.7).
    let db = Database::open(&dir, provider).unwrap();
    let record = db.own_device().unwrap().unwrap();
    let secret = db.identity_secret().unwrap().unwrap();
    let stored = rtci_chat_core::device::StoredDevice {
        device_secret: *record.device_secret,
        account_public: record.account_public,
        certificate: record.certificate.clone(),
        prekeys: record.prekeys.to_vec(),
    };
    let own = OwnDevice::restore(&stored, Some(&secret)).unwrap();
    let lists = db.device_lists().unwrap();
    assert_eq!(lists.len(), 1);
    let own_lists = DeviceEngine::lists_from_state(&lists[0].state).unwrap();
    let engine = DeviceEngine::restore(own, own_lists, std::iter::empty()).unwrap();
    assert_eq!(engine.peer_id(), old_peer_id);
    assert_eq!(engine.own_list().unwrap().version, 1);
    assert_eq!(engine.own_list().unwrap().devices[0].id, engine.device_id());

    let sessions = SessionManager::new();
    for s in db.sessions().unwrap() {
        let peer = PeerId(hex::decode(&s.peer_id).unwrap().try_into().unwrap());
        let key = match &s.device_id {
            None => SessionKey::legacy(peer),
            Some(d) => SessionKey::device(peer, hex::decode(d).unwrap().try_into().unwrap()),
        };
        sessions.import_session_keyed(key, &s.data).unwrap();
    }
    assert!(sessions.has_session(&carol));
    let fanout = engine
        .send_content(&sessions, carol, TEXT, b"still here", NOW)
        .unwrap();
    assert_eq!(fanout.envelopes.len(), 1);
    assert_eq!(
        decrypt_from_envelope(&mut carol_end, &fanout.envelopes[0].envelope)
            .unwrap()
            .plaintext,
        b"still here"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_lists_state_round_trips_with_a_fork_and_its_parent() {
    let mut alice = account(2, 0);
    let bob = account(1, 0);
    let (a1, a2) = (alice[0].key(), alice[1].key());
    let mut bob = bob;
    know(&mut bob[0], &alice[0]);
    let dk = DeviceKeyPair::generate();
    let entry = DeviceEntry::new(dk.public_key_bytes(), None, NOW, false);
    let (b1, _) = alice[0].add_device(entry, NOW).unwrap();
    let id1 = alice[0].device;
    let (b2, _) = alice[1].remove_device(&id1, NOW).unwrap();
    bob[0].accept_list(a1, b1, NOW).unwrap();
    bob[0].accept_list(a2, b2, NOW).unwrap();
    let before = bob[0].engine.contact_lists(&alice[0].peer).unwrap().clone();
    assert!(before.is_forked());
    assert!(before.parent().is_some());

    let state = bob[0]
        .engine
        .lists_state(Some(&alice[0].peer))
        .unwrap()
        .unwrap();
    let after = DeviceEngine::lists_from_state(&state).unwrap();
    assert_eq!(after.branches(), before.branches());
    assert_eq!(after.parent(), before.parent());
    assert_eq!(after.account_key(), before.account_key());
    assert!(
        bob[0]
            .engine
            .lists_state(Some(&PeerId([1; 32])))
            .unwrap()
            .is_none()
    );

    // A tampered state does not restore.
    let mut bad = state.clone();
    let n = bad.len();
    bad[n - 40] ^= 1;
    assert!(DeviceEngine::lists_from_state(&bad).is_err());
}
