//! RCP-014 conformance: the device layer in the native client (`rtci-chat-app`), end to end
//! on the real relay (phase 4a).
//!
//! An account of two devices runs as two clients on two stores seeded for it (the second
//! device issued directly through the core's APIs), or, since phase 4b, as an account's
//! device and a fresh client it links for real (`a_new_device_is_linked_...`); a contact is
//! a third client, or a scripted device ([`RawPeer`]). What is checked is what the
//! clients show their users: a contact's message on both devices, a message sent from one
//! device shown as sent on the other, the relay's registration per device, and a store
//! written before RCP-014 going on as the first device of its account with a client of an
//! earlier revision.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{App, Identity, RawPeer, Relay, unique_dir, ws_recv_type, ws_send};
use rtci_chat_app::store::KeyStorage;
use rtci_chat_app::{AppEvent, DeliveryState, Direction, PathState, RelayState};
use rtci_chat_clause::clause;
use rtci_chat_core::device::{DeviceEngine, OwnDevice};
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_protocol::device::DeviceEntry;
use rtci_chat_store::{
    ContactRecord, Database, DeviceListsRecord, MemoryKeyProvider, Op, OwnDeviceRecord,
    SessionRecord,
};
use serde_json::json;
use zeroize::Zeroizing;

const TEXT: u8 = 0x01;
const CHANNEL_BINDING: u8 = 0x14;

/// A seeded data directory and the key of its store.
struct Seed {
    dir: PathBuf,
    provider: Arc<MemoryKeyProvider>,
}

impl Seed {
    fn new(tag: &str) -> Seed {
        Seed {
            dir: unique_dir(tag).join("data"),
            provider: Arc::new(MemoryKeyProvider::new()),
        }
    }

    fn open(&self) -> Database {
        Database::open(&self.dir, self.provider.clone()).expect("open the seeded store")
    }

    async fn start(&self, relay: &Relay) -> App {
        let (dir, provider) = (self.dir.clone(), self.provider.clone());
        App::start_with(relay, move |cfg| {
            cfg.data_dir = dir;
            cfg.key_storage = KeyStorage::Provider(provider);
        })
        .await
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        if let Some(parent) = self.dir.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

/// Write `own` (a device of the account whose key is `ak`) and the account's newest list
/// into the store at `seed`, as a client of this account would hold them; the account
/// secret only for a link-capable device.
fn seed_device(seed: &Seed, ak: Option<&IdentityKeyPair>, engine: &DeviceEngine) {
    let mut db = seed.open();
    if let Some(ak) = ak {
        db.set_identity_secret(&ak.secret_bytes()).unwrap();
    }
    let stored = engine.own().to_stored().unwrap();
    let lists = engine.lists_state(None).unwrap().expect("the own list");
    db.apply(&[
        Op::PutOwnDevice(OwnDeviceRecord {
            device_secret: Zeroizing::new(stored.device_secret),
            account_public: stored.account_public,
            certificate: stored.certificate.clone(),
            prekeys: Zeroizing::new(stored.prekeys.clone()),
        }),
        Op::PutDeviceLists(DeviceListsRecord {
            peer_id: hex::encode(engine.peer_id().0),
            state: lists,
        }),
    ])
    .unwrap();
}

/// An account of two devices, the first link-capable and the second as `second_link` says,
/// each with a seeded store: `(peer id hex, [(seed, device id hex); 2])`.
fn two_device_account(second_link: bool) -> (String, Vec<(Seed, String)>) {
    let now = common::now_secs();
    let (first, list) = OwnDevice::create_account(now, Some("one".into())).unwrap();
    let ak = first.account_key_copy().unwrap();
    let dk2 = DeviceKeyPair::generate();
    let cert2 = DeviceCertificate::sign(&ak, &dk2.public_key_bytes(), now);
    let list = list
        .adding(
            &ak,
            now,
            DeviceEntry::new(dk2.public_key_bytes(), Some("two".into()), now, second_link),
        )
        .unwrap();
    let secret = ak.secret_bytes();
    let second = OwnDevice::from_grant(dk2, cert2, second_link.then_some(&secret)).unwrap();
    let peer = hex::encode(first.peer_id().0);
    let mut out = Vec::new();
    for (i, own) in [first, second].into_iter().enumerate() {
        let device = hex::encode(own.device_id());
        let link = own.is_link_capable();
        let engine = DeviceEngine::new(own, list.clone()).unwrap();
        let seed = Seed::new(&format!("device{i}"));
        seed_device(&seed, link.then_some(&ak), &engine);
        out.push((seed, device));
    }
    (peer, out)
}

fn is_text(ev: &AppEvent, text: &str) -> bool {
    matches!(ev, AppEvent::Message(m) if m.text == text)
}

// Two devices of one account and a contact paired with one of them after both devices
// exist: the contact learns the account's list at pairing and fans every message out to
// both devices; a message sent from one device shows on the other as sent, never as
// received; the sibling learns the contact from the device that paired.
#[clause(
    "RCP-014-MUST-013",
    "RCP-014-MUST-021",
    "RCP-014-MUST-066",
    "RCP-014-MUST-068",
    "RCP-014-MUST-070",
    "RCP-014-MUST-071",
    "RCP-014-MUST-073",
    "RCP-014-MUST-012"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contacts_message_reaches_both_devices_and_a_sent_one_shows_on_the_sibling() {
    let relay = Relay::start(&[]).await;
    let (account, seeds) = two_device_account(true);
    let mut one = seeds[0].0.start(&relay).await;
    let mut two = seeds[1].0.start(&relay).await;
    assert_eq!(one.handle.peer_id(), account);
    assert_eq!(two.handle.peer_id(), account);
    assert_eq!(one.handle.device_id(), seeds[0].1);
    assert_eq!(two.handle.device_id(), seeds[1].1);
    let snap = one.handle.snapshot().await.unwrap();
    assert_eq!(
        snap.devices.len(),
        2,
        "the account's list names both devices"
    );
    assert!(
        snap.devices
            .iter()
            .any(|d| d.this_device && d.device_id == seeds[0].1)
    );
    assert!(snap.devices.iter().all(|d| d.link_capable));

    // The contact pairs with device one.
    let mut contact = App::start(&relay).await;
    let contact_id = contact.handle.peer_id().to_owned();
    let code = one.handle.create_pairing_code().await.unwrap();
    contact.handle.pair_with_code(&code).await.unwrap();
    one.wait("the pairing on device one", 30, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    contact
        .wait("the pairing on the contact", 30, |e| {
            matches!(e, AppEvent::PairingComplete { .. })
        })
        .await;
    // MUST-073: the lists were exchanged in the session; the contact holds the account's
    // list of two devices, device one the contact's of one.
    let contact_snap = contact.handle.snapshot().await.unwrap();
    assert_eq!(contact_snap.contacts.len(), 1);
    assert_eq!(
        contact_snap.contacts[0].devices.len(),
        2,
        "the contact holds the account's list"
    );
    assert_eq!(
        one.handle.snapshot().await.unwrap().contacts[0]
            .devices
            .len(),
        1
    );

    // MUST-068: the contact's message reaches both devices.
    let m = contact.handle.send_text(&account, "to both").await.unwrap();
    assert_eq!(m.state, DeliveryState::Queued);
    one.wait("the message on device one", 60, |e| is_text(e, "to both"))
        .await;
    two.wait("the message on device two", 120, |e| is_text(e, "to both"))
        .await;
    let two_snap = two.handle.snapshot().await.unwrap();
    assert_eq!(
        two_snap.contacts.len(),
        1,
        "the sibling learned the contact from the device that paired"
    );
    assert_eq!(two_snap.contacts[0].contact.peer_id, contact_id);
    assert!(
        two_snap.contacts[0].contact.identity_key.is_some(),
        "with the contact's account key"
    );
    assert_eq!(two_snap.contacts[0].devices.len(), 1);
    contact
        .wait("the message shown as sent", 60, |e| {
            matches!(e, AppEvent::MessageState { id, state: DeliveryState::Sent, .. } if *id == m.id)
        })
        .await;

    // MUST-070 / MUST-071 / MUST-012: a message sent from device one is shown on device two as
    // one this account sent, and reaches the contact.
    one.handle.send_text(&contact_id, "from one").await.unwrap();
    let ev = two
        .wait("the synced message on device two", 60, |e| {
            is_text(e, "from one")
        })
        .await;
    let AppEvent::Message(synced) = ev else {
        unreachable!()
    };
    assert_eq!(synced.direction, Direction::Sent);
    assert_eq!(synced.state, DeliveryState::Sent);
    assert_eq!(synced.peer_id, contact_id);
    contact
        .wait("the message on the contact", 60, |e| is_text(e, "from one"))
        .await;
    // And the other way round once more: device two's own message reaches the contact and
    // shows as sent on device one.
    two.handle.send_text(&contact_id, "from two").await.unwrap();
    contact
        .wait("device two's message", 60, |e| is_text(e, "from two"))
        .await;
    let ev = one
        .wait("the synced message on device one", 60, |e| {
            is_text(e, "from two")
        })
        .await;
    assert!(matches!(ev, AppEvent::Message(m) if m.direction == Direction::Sent));
    one.handle.shutdown().await;
    two.handle.shutdown().await;
    contact.handle.shutdown().await;
}

// The client registers at the relay as a device: with its device id and certificate, so the
// relay lists it in the presence it pushes to a mutual watcher. The scripted device's list
// from its identity frame is accepted and the pairing's session is the device's; the
// account's own list goes to the contact in the new session.
#[clause(
    "RCP-014-MUST-053",
    "RCP-014-MUST-061",
    "RCP-014-MUST-013",
    "RCP-014-MUST-025",
    "RCP-014-MUST-073"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_registers_per_device_and_pairs_as_a_device() {
    let relay = Relay::start(&[]).await;
    let mut app = App::start(&relay).await;
    let app_hex = app.handle.peer_id().to_owned();
    let code = app.handle.create_pairing_code().await.unwrap();
    let mut peer = RawPeer::connect(&relay, &code).await;
    peer.send_bootstrap();
    peer.receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    app.wait("the pairing to complete", 20, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    app.wait("a direct path", 20, |e| {
        matches!(
            e,
            AppEvent::Path {
                state: PathState::Direct,
                ..
            }
        )
    })
    .await;

    // MUST-013 / MUST-025: the device the scripted peer's identity frame named, with the list
    // it carried, is the contact's device now.
    let snap = app.handle.snapshot().await.unwrap();
    assert_eq!(snap.contacts.len(), 1);
    assert_eq!(
        snap.contacts[0]
            .devices
            .iter()
            .map(|d| d.device_id.as_str())
            .collect::<Vec<_>>(),
        [peer.device.as_ref().unwrap().device_id_hex().as_str()]
    );
    assert_eq!(snap.devices.len(), 1);
    assert_eq!(snap.devices[0].device_id, app.handle.device_id());

    // Content flows, and the app's own list came in the session (MUST-073) naming its device.
    peer.send(TEXT, b"hello device");
    app.wait("the text", 20, |e| is_text(e, "hello device"))
        .await;
    app.handle
        .send_text(&peer.id.peer_id, "hello back")
        .await
        .unwrap();
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(got.last().unwrap().plaintext, b"hello back");
    let app_device: [u8; 32] = hex::decode(app.handle.device_id())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(
        peer.lists.iter().any(|l| l.names(&app_device)),
        "the app pushed its list in the session"
    );

    // MUST-053 / MUST-061: the app registered as (peer_id, device_id); a mutual watcher is
    // told which devices are online.
    ws_send(
        &mut peer.ws,
        json!({"type": "watch", "peer_ids": [app_hex]}),
    )
    .await;
    let presence = ws_recv_type(&mut peer.ws, "presence", Duration::from_secs(10))
        .await
        .expect("a presence push for the app");
    assert_eq!(presence["peer_id"], app_hex);
    assert_eq!(presence["online"], true);
    let devices: Vec<String> = presence["devices"]
        .as_array()
        .expect("the push lists the account's devices")
        .iter()
        .map(|d| d.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(devices, [app.handle.device_id().to_owned()]);
    app.handle.shutdown().await;
}

// A device pairs with a client of an earlier revision (RCP-014 §9.7), whichever side shows
// the code: the device falls back to RCP-002's bundle, signed by the account key it holds,
// the session is the contact's one unnamed device's, and content flows both ways with no
// device list sent to it. (The web client pairs this way: it is a single-device client.)
#[clause("RCP-014-MUST-074", "RCP-003-MUST-023")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_pairs_with_a_single_device_client_both_ways() {
    let relay = Relay::start(&[]).await;

    // The single-device client scans the device's code.
    let mut app = App::start(&relay).await;
    let code = app.handle.create_pairing_code().await.unwrap();
    let mut peer = RawPeer::connect_legacy(&relay, &code).await;
    peer.send_bootstrap();
    peer.receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    app.wait("the pairing to complete", 20, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    assert_eq!(peer.sas_verified, Some(false), "the pairing ran to the end");
    let snap = app.handle.snapshot().await.unwrap();
    assert_eq!(snap.contacts.len(), 1);
    assert!(
        snap.contacts[0].devices.is_empty(),
        "a contact of the single-device kind has no device list"
    );
    peer.send(TEXT, b"from the old client");
    app.wait("the text", 20, |e| is_text(e, "from the old client"))
        .await;
    app.handle
        .send_text(&peer.id.peer_id, "to the old client")
        .await
        .unwrap();
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(got.last().unwrap().plaintext, b"to the old client");
    assert!(
        peer.lists.is_empty(),
        "no DEVICE_LIST to a single-device client"
    );
    app.handle.shutdown().await;

    // The device scans the single-device client's code.
    let mut app = App::start(&relay).await;
    let (mut peer, seed, first) = RawPeer::presented_legacy(&relay, &app).await;
    let init: rtci_chat_core::bootstrap::pairing::BootstrapHandshake =
        ciborium::from_reader(first.plaintext.as_slice()).unwrap();
    assert!(
        init.prekey_bundle.is_device(),
        "the device offers its own bundle first"
    );
    peer.respond(&seed, &first.plaintext, false);
    // The device saw RCP-002's bundle in the answer and fell back: its HandshakeInit is on
    // the identity keys, which the single-device client's pairing takes.
    peer.receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    assert_eq!(peer.sas_verified, Some(false), "the pairing ran to the end");
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    app.wait("the pairing to complete", 20, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    app.handle
        .send_text(&peer.id.peer_id, "hello old client")
        .await
        .unwrap();
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(got.last().unwrap().plaintext, b"hello old client");
    peer.send(TEXT, b"hello device");
    app.wait("the text", 20, |e| is_text(e, "hello device"))
        .await;
    assert!(
        peer.lists.is_empty(),
        "no DEVICE_LIST to a single-device client"
    );
    assert!(
        app.handle.snapshot().await.unwrap().contacts[0]
            .devices
            .is_empty()
    );
    app.handle.shutdown().await;
}

// A device without the account key is read-only for a single-device contact (RCP-014
// MUST-109): it makes no connection or handshake to the contact, shows it as reachable
// through the account's link-capable device, refuses to send to it, and reads the
// conversation from the copies the link-capable device sends: what the contact sent as
// DEVICE_SYNC `Received` (MUST-110), what the account sent as `Sent` (MUST-070).
#[clause("RCP-014-MUST-109", "RCP-014-MUST-110", "RCP-014-MUST-074")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_without_the_account_key_reads_a_single_device_contact_through_its_sibling() {
    let relay = Relay::start(&[]).await;
    let (account, seeds) = two_device_account(false);
    let mut one = seeds[0].0.start(&relay).await;
    let mut two = seeds[1].0.start(&relay).await;
    assert_eq!(two.handle.peer_id(), account);
    let snap = two.handle.snapshot().await.unwrap();
    assert!(
        !snap
            .devices
            .iter()
            .find(|d| d.this_device)
            .unwrap()
            .link_capable,
        "device two does not hold the account key"
    );

    // A single-device client pairs with device one.
    let code = one.handle.create_pairing_code().await.unwrap();
    let mut peer = RawPeer::connect_legacy(&relay, &code).await;
    let peer_id = peer.id.peer_id.clone();
    peer.send_bootstrap();
    peer.receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    one.wait("the pairing on device one", 30, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;

    // Device two learns the contact from its sibling (a record with no list: a
    // single-device contact) and shows it as read-only.
    two.wait(
        "the contact on device two",
        120,
        |e| matches!(e, AppEvent::ContactAdded(c) if c.peer_id == peer_id),
    )
    .await;
    let view = two
        .handle
        .snapshot()
        .await
        .unwrap()
        .contacts
        .into_iter()
        .find(|c| c.contact.peer_id == peer_id)
        .unwrap();
    assert!(view.read_only_via_sibling, "MUST-109: read-only here");
    assert!(view.devices.is_empty());
    assert!(matches!(
        two.handle.send_text(&peer_id, "not from here").await,
        Err(rtci_chat_app::AppError::ReadOnlyViaSibling(p)) if p == peer_id
    ));

    // MUST-110: what the contact sends to device one is shown on device two as received
    // from the contact.
    peer.send(TEXT, b"to the account");
    one.wait("the text on device one", 30, |e| {
        is_text(e, "to the account")
    })
    .await;
    let ev = two
        .wait("the copy on device two", 60, |e| {
            is_text(e, "to the account")
        })
        .await;
    let AppEvent::Message(m) = ev else {
        unreachable!()
    };
    assert_eq!(m.direction, Direction::Received);
    assert_eq!(m.peer_id, peer_id);
    // And what device one sends shows on device two as sent (MUST-070).
    one.handle.send_text(&peer_id, "from one").await.unwrap();
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(got.last().unwrap().plaintext, b"from one");
    let ev = two
        .wait("the sent copy on device two", 60, |e| {
            is_text(e, "from one")
        })
        .await;
    assert!(matches!(ev, AppEvent::Message(m) if m.direction == Direction::Sent));
    // MUST-074 / MUST-109: the single-device client was never offered a connection by device
    // two, nor sent a device list by anyone.
    assert!(peer.lists.is_empty());
    one.handle.shutdown().await;
    two.handle.shutdown().await;
}

// A store written before RCP-014 holds an identity, a contact and a session keyed by the
// contact's PeerId. The client starts as the first device of an account whose key is that
// identity (the PeerId does not change), issues version 1 naming itself, and goes on with the
// contact, a client of an earlier revision, under the session it had: nothing of RCP-014 is
// sent to it.
#[clause(
    "RCP-014-MUST-001",
    "RCP-014-MUST-002",
    "RCP-014-MUST-016",
    "RCP-014-MUST-074"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_device_store_becomes_the_first_device_and_keeps_its_legacy_contact() {
    let relay = Relay::start(&[]).await;
    let seed = Seed::new("upgrade");
    let identity = IdentityKeyPair::generate();
    let legacy = Identity::new();
    // The session the two held before: the app initiated it.
    let sk = {
        let mut sk = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut sk);
        sk
    };
    let rk_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let rk_public = x25519_dalek::PublicKey::from(&rk_secret);
    let app_session = DoubleRatchetSession::initialize_initiator(sk, rk_public.as_bytes()).unwrap();
    let peer_session = DoubleRatchetSession::initialize_responder(sk, rk_secret).unwrap();
    {
        let mut db = seed.open();
        db.set_identity_secret(&identity.secret_bytes()).unwrap();
        db.apply(&[
            Op::PutContact(ContactRecord {
                peer_id: legacy.peer_id.clone(),
                name: "Legacy".into(),
                identity_key: Some(hex::encode(legacy.public)),
                added_ms: 1,
                sas_verified: false,
                pairing: 0,
                pq_seen: false,
            }),
            Op::PutSession(SessionRecord {
                peer_id: legacy.peer_id.clone(),
                device_id: None,
                data: app_session.export_bytes(),
            }),
        ])
        .unwrap();
    }

    let mut app = seed.start(&relay).await;
    // MUST-001 / MUST-016: the identity is the account key, the PeerId unchanged, and this
    // device the one entry of version 1, link-capable.
    assert_eq!(app.handle.peer_id(), hex::encode(identity.peer_id()));
    let snap = app.handle.snapshot().await.unwrap();
    assert_eq!(snap.devices.len(), 1);
    assert!(snap.devices[0].this_device);
    assert!(snap.devices[0].link_capable);
    assert_eq!(snap.devices[0].device_id, app.handle.device_id());
    // MUST-002: the device id is a new key's, not the account's PeerId.
    assert_ne!(app.handle.device_id(), app.handle.peer_id());
    assert_eq!(snap.contacts.len(), 1);
    assert!(
        snap.contacts[0].devices.is_empty(),
        "a contact of the single-device kind"
    );

    // The contact of the earlier revision connects, under the session they had.
    let mut peer = RawPeer::legacy(&relay, legacy, identity.public_key_bytes(), peer_session).await;
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    assert!(got.iter().any(|d| d.msg_type == CHANNEL_BINDING));
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    app.wait("a direct path", 20, |e| {
        matches!(
            e,
            AppEvent::Path {
                state: PathState::Direct,
                ..
            }
        )
    })
    .await;
    app.handle
        .send_text(&peer.id.peer_id, "still here")
        .await
        .unwrap();
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(got.last().unwrap().plaintext, b"still here");
    peer.send(TEXT, b"hello from before");
    app.wait("the legacy contact's text", 20, |e| {
        is_text(e, "hello from before")
    })
    .await;
    // MUST-074: a peer that does not implement RCP-014 is sent no DEVICE_LIST (the harness
    // keeps every list the app sends; none came).
    peer.receive(Duration::from_secs(2), |_| false).await;
    assert!(peer.lists.is_empty(), "no device list to a legacy peer");
    app.handle.shutdown().await;

    // Restarted, the client is the same device of the same account.
    let app = seed.start(&relay).await;
    let again = app.handle.snapshot().await.unwrap();
    assert_eq!(again.peer_id, snap.peer_id);
    assert_eq!(again.device_id, snap.device_id);
    assert_eq!(again.devices, snap.devices);
    app.handle.shutdown().await;
}

// Phase 4b: an account's device links a new device for real (no seeded store). A fresh
// client shows its link code; the account's first device, already paired with a contact,
// takes it; both users compare the SAS; the grant and the account state travel in the
// own-device session the new device opened on the linker's certified bundle. The new device
// then is a device of the account, knows the contact, and talks with it both ways; the
// contact is told of the new device and holds the account's list of two.
#[clause(
    "RCP-014-MUST-020",
    "RCP-014-MUST-025",
    "RCP-014-MUST-031",
    "RCP-014-MUST-033",
    "RCP-014-MUST-038",
    "RCP-014-MUST-041",
    "RCP-014-MUST-044",
    "RCP-014-MUST-045",
    "RCP-014-MUST-112"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_device_is_linked_and_talks_with_the_accounts_contact() {
    let relay = Relay::start(&[]).await;
    let mut one = App::start(&relay).await;
    let account = one.handle.peer_id().to_owned();
    let mut contact = App::start(&relay).await;
    let contact_id = contact.handle.peer_id().to_owned();
    let code = one.handle.create_pairing_code().await.unwrap();
    contact.handle.pair_with_code(&code).await.unwrap();
    one.wait("the pairing on device one", 30, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    contact
        .wait("the pairing on the contact", 30, |e| {
            matches!(e, AppEvent::PairingComplete { .. })
        })
        .await;

    // A fresh install shows a link code: `rclink:` and base45, its own provisional
    // registration at the relay (MUST-031).
    let mut two = App::start(&relay).await;
    let throwaway = two.handle.peer_id().to_owned();
    let link_code = two.handle.start_device_link().await.unwrap();
    assert!(link_code.starts_with("rclink:"));
    two.wait("the provisional registration", 20, |e| {
        matches!(e, AppEvent::Relay(RelayState::Registered { .. }))
    })
    .await;
    // A contact flow refuses it, and a link flow refuses a contact code (MUST-028).
    assert!(contact.handle.pair_with_code(&link_code).await.is_err());
    let contact_code = contact.handle.create_pairing_code().await.unwrap();
    assert!(one.handle.link_device(&contact_code).await.is_err());
    contact.handle.cancel_pairing_code();
    // Only one link at a time on the new device (MUST-046).
    assert!(two.handle.start_device_link().await.is_err());

    one.handle.link_device(&link_code).await.unwrap();
    let ev = one
        .wait("the SAS on the linker", 60, |e| {
            matches!(e, AppEvent::LinkSas { .. })
        })
        .await;
    let AppEvent::LinkSas { digits: on_one, .. } = ev else {
        unreachable!()
    };
    let ev = two
        .wait("the SAS on the new device", 60, |e| {
            matches!(e, AppEvent::LinkSas { .. })
        })
        .await;
    let AppEvent::LinkSas { digits: on_two, .. } = ev else {
        unreachable!()
    };
    // MUST-038: the same string on both screens; the user confirms on both.
    assert_eq!(on_one, on_two);
    two.handle.confirm_link_sas(None, false).await.unwrap();
    one.handle
        .confirm_link_sas(Some("two".into()), false)
        .await
        .unwrap();

    // MUST-044 / §6.6: the grant verified and installed; the new device is the account's.
    let ev = two
        .wait("the new device linked", 60, |e| {
            matches!(e, AppEvent::DeviceLinked { .. })
        })
        .await;
    let AppEvent::DeviceLinked {
        peer_id,
        device_id: two_device,
        link_capable,
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(peer_id, account);
    assert!(!link_capable);
    // MUST-045: Done reached the linker, which pushed the list.
    one.wait("the link complete on the linker", 60, |e| {
        matches!(e, AppEvent::LinkComplete { confirmed: true, device_id } if *device_id == two_device)
    })
    .await;
    let snap = two.handle.snapshot().await.unwrap();
    assert_eq!(snap.peer_id, account);
    assert_ne!(
        snap.peer_id, throwaway,
        "the account made at first start is gone"
    );
    assert_eq!(snap.device_id, two_device);
    assert_eq!(snap.devices.len(), 2);
    assert!(
        snap.devices
            .iter()
            .any(|d| d.this_device && d.label.as_deref() == Some("two") && !d.link_capable)
    );
    assert_eq!(snap.contacts.len(), 1, "the contact came with the grant");
    assert_eq!(snap.contacts[0].contact.peer_id, contact_id);
    assert_eq!(one.handle.snapshot().await.unwrap().devices.len(), 2);

    // MUST-020: the contact is told, in its conversation with the account, of the new device.
    contact
        .wait("the new device announced to the contact", 120, |e| {
            matches!(e, AppEvent::ContactDeviceAdded { peer_id, device }
                if *peer_id == account && device.device_id == two_device)
        })
        .await;
    let csnap = contact.handle.snapshot().await.unwrap();
    assert_eq!(csnap.contacts[0].devices.len(), 2);

    // The contact's message reaches the new device (and the first).
    contact
        .handle
        .send_text(&account, "to the new one too")
        .await
        .unwrap();
    two.wait("the contact's message on the new device", 120, |e| {
        is_text(e, "to the new one too")
    })
    .await;
    one.wait("the contact's message on device one", 60, |e| {
        is_text(e, "to the new one too")
    })
    .await;
    // The new device writes to the contact (MUST-025 on the contact's side: the device is on
    // the list it accepted), and device one shows it as sent.
    two.handle
        .send_text(&contact_id, "from the new device")
        .await
        .unwrap();
    contact
        .wait("the new device's message", 120, |e| {
            is_text(e, "from the new device")
        })
        .await;
    let ev = one
        .wait("the synced message on device one", 60, |e| {
            is_text(e, "from the new device")
        })
        .await;
    assert!(matches!(ev, AppEvent::Message(m) if m.direction == Direction::Sent));
    one.handle.shutdown().await;
    two.handle.shutdown().await;
    contact.handle.shutdown().await;
}

// §6.6: a client whose account already has a contact is not linked (installing a grant would
// discard it), and a device without the account key cannot link one (MUST-015).
#[clause("RCP-014-MUST-046")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_in_use_is_not_linked_and_a_plain_device_does_not_link() {
    let relay = Relay::start(&[]).await;
    let (_, seeds) = two_device_account(false);
    let first = seeds[0].0.start(&relay).await;
    let plain = seeds[1].0.start(&relay).await;
    let mut fresh = App::start(&relay).await;
    let code = fresh.handle.start_device_link().await.unwrap();
    assert!(matches!(
        plain.handle.link_device(&code).await,
        Err(rtci_chat_app::AppError::NotLinkCapable)
    ));
    // The account's first device has a sibling: it is not linked anywhere.
    assert!(matches!(
        first.handle.start_device_link().await,
        Err(rtci_chat_app::AppError::Link(_))
    ));
    fresh.handle.cancel_link();
    fresh
        .wait("the link cancelled", 20, |e| {
            matches!(e, AppEvent::LinkFailed { .. })
        })
        .await;
    first.handle.shutdown().await;
    plain.handle.shutdown().await;
    fresh.handle.shutdown().await;
}

// ── Calls on several devices (RCP-014 §10, phase 4c) ──────────────────────────────────

/// A two-device account (both link-capable) and a contact paired with device one, with a
/// verified data connection from the contact to both devices and between the two devices:
/// `(account, device ids, one, two, contact)`.
async fn connected_account_and_contact(relay: &Relay) -> (String, [String; 2], App, App, App) {
    let (account, seeds) = two_device_account(true);
    let mut one = seeds[0].0.start(relay).await;
    let mut two = seeds[1].0.start(relay).await;
    let ids = [seeds[0].1.clone(), seeds[1].1.clone()];
    let mut contact = App::start(relay).await;
    let code = one.handle.create_pairing_code().await.unwrap();
    contact.handle.pair_with_code(&code).await.unwrap();
    one.wait("the pairing on device one", 30, |e| {
        matches!(e, AppEvent::PairingComplete { .. })
    })
    .await;
    contact
        .wait("the pairing on the contact", 30, |e| {
            matches!(e, AppEvent::PairingComplete { .. })
        })
        .await;
    // A message fanned out to both devices opens the contact's connection to each.
    contact.handle.send_text(&account, "hello").await.unwrap();
    one.wait("the message on device one", 60, |e| is_text(e, "hello"))
        .await;
    two.wait("the message on device two", 120, |e| is_text(e, "hello"))
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        let c = contact.handle.snapshot().await.unwrap();
        let s1 = one.handle.snapshot().await.unwrap();
        let s2 = two.handle.snapshot().await.unwrap();
        let mut to_account = c.contacts[0].connected_devices.clone();
        to_account.sort();
        let mut want = ids.to_vec();
        want.sort();
        if to_account == want
            && s1.connected_siblings == [ids[1].clone()]
            && s2.connected_siblings == [ids[0].clone()]
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no verified connections to both devices and between them: contact {to_account:?}, \
             one {:?}, two {:?}",
            s1.connected_siblings,
            s2.connected_siblings
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    (account, ids, one, two, contact)
}

fn is_call(ev: &AppEvent, call_id: &str, pred: impl Fn(&rtci_chat_app::CallInfo) -> bool) -> bool {
    matches!(ev, AppEvent::Call(c) if c.call_id == call_id && pred(c))
}

fn call_of(ev: AppEvent) -> rtci_chat_app::CallInfo {
    match ev {
        AppEvent::Call(c) => c,
        other => panic!("not a call event: {other:?}"),
    }
}

/// Feed opaque Opus frames into a call and count the RTP the other side sends, until `want`
/// packets or 30 s.
async fn audio_received(media: rtci_chat_app::CallMedia, want: usize) -> usize {
    use rtci_chat_app::{MediaEvent, MediaKind};
    let rtci_chat_app::CallMedia { frames, mut events } = media;
    let feeder = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tick.tick().await;
            if !frames.send(MediaKind::Audio, vec![0xf8; 60], 960) {
                break;
            }
        }
    });
    let mut audio = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while audio < want {
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Some(MediaEvent::Rtp {
                kind: MediaKind::Audio,
                ..
            })) => audio += 1,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    feeder.abort();
    audio
}

// A contact calls a two-device account: the offer rings both devices (MUST-075); device two
// answers and the call goes on with it alone (MUST-076): the contact's call is with device
// two, media flows between them, and device one stops ringing with the call recorded as
// answered on device two (MUST-077), never reaching a call connection of its own. While
// device two holds the call the account is busy on device one too (MUST-078); the end of the
// call is announced to it.
#[clause(
    "RCP-014-MUST-075",
    "RCP-014-MUST-076",
    "RCP-014-MUST-077",
    "RCP-014-MUST-078"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_rings_every_device_and_the_first_answer_takes_it() {
    let relay = Relay::start(&[]).await;
    let (account, ids, mut one, mut two, mut contact) = connected_account_and_contact(&relay).await;
    let contact_id = contact.handle.peer_id().to_owned();

    let call = contact.handle.start_call(&account, false).await.unwrap();
    let caller_media = contact.handle.take_call_media(&call.call_id).await.unwrap();
    let id = call.call_id.clone();
    for (dev, name) in [(&mut one, "device one"), (&mut two, "device two")] {
        let ring = call_of(
            dev.wait(&format!("the call ringing on {name}"), 30, |e| {
                is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Incoming)
            })
            .await,
        );
        assert_eq!(ring.peer_id, contact_id);
        assert!(ring.incoming);
    }

    two.handle.accept_call(&id).await.unwrap();
    let callee_media = two.handle.take_call_media(&id).await.unwrap();

    // Device one stops ringing: answered on device two, not missed, and it never set up a
    // call connection.
    let mut one_states = Vec::new();
    let mut held_seen = false;
    let is_held = |e: &AppEvent| {
        matches!(e, AppEvent::CallElsewhere { call_id, device_id, held: true, .. }
            if *call_id == id && *device_id == ids[1])
    };
    let ended = call_of(
        one.wait_seeing(
            "device one told the call was answered elsewhere",
            30,
            |e| is_call(e, &id, |c| c.is_over()),
            |e| {
                if let AppEvent::Call(c) = e {
                    one_states.push(c.state.clone());
                }
                held_seen |= is_held(e);
            },
        )
        .await,
    );
    assert_eq!(
        ended.state,
        rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::AnsweredElsewhere {
            device_id: ids[1].clone()
        })
    );
    assert!(
        !one_states.iter().any(|s| matches!(
            s,
            rtci_chat_app::CallState::Connecting | rtci_chat_app::CallState::Active
        )),
        "device one never took the call: {one_states:?}"
    );

    // The caller goes on with device two alone.
    let active = call_of(
        contact
            .wait("the caller's call active", 45, |e| {
                is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Active)
            })
            .await,
    );
    assert_eq!(active.remote_device.as_deref(), Some(ids[1].as_str()));
    two.wait("device two's call active", 45, |e| {
        is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Active)
    })
    .await;
    let (to_two, to_contact) = tokio::join!(
        audio_received(callee_media, 25),
        audio_received(caller_media, 25)
    );
    assert!(to_two >= 25, "device two received {to_two} audio packets");
    assert!(
        to_contact >= 25,
        "the contact received {to_contact} audio packets"
    );

    // MUST-078: device one counts the account busy while device two holds the call.
    if !held_seen {
        one.wait("device two's call held", 30, is_held).await;
    }
    assert!(matches!(
        one.handle.start_call(&contact_id, false).await,
        Err(rtci_chat_app::AppError::Busy)
    ));

    contact.handle.hangup(&id);
    two.wait("device two's call over", 30, |e| {
        is_call(e, &id, |c| {
            c.state == rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::RemoteHungUp)
        })
    })
    .await;
    one.wait(
        "device two's call no longer held",
        30,
        |e| matches!(e, AppEvent::CallElsewhere { call_id, held: false, .. } if *call_id == id),
    )
    .await;
    one.handle.shutdown().await;
    two.handle.shutdown().await;
    contact.handle.shutdown().await;
}

// A decline on one device is the account's answer: the caller ends the call as declined and
// the other device stops ringing (MUST-113). A caller that hangs up before any answer stops
// every device ringing (MUST-113).
#[clause("RCP-014-MUST-113", "RCP-014-MUST-075")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decline_or_the_callers_hangup_stops_every_device() {
    let relay = Relay::start(&[]).await;
    let (account, _ids, mut one, mut two, mut contact) =
        connected_account_and_contact(&relay).await;

    let call = contact.handle.start_call(&account, false).await.unwrap();
    let id = call.call_id.clone();
    for dev in [&mut one, &mut two] {
        dev.wait("the call ringing", 30, |e| {
            is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Incoming)
        })
        .await;
    }
    one.handle.reject_call(&id);
    contact
        .wait("the call declined", 30, |e| {
            is_call(e, &id, |c| {
                c.state == rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::Rejected)
            })
        })
        .await;
    let stopped = call_of(
        two.wait("device two stops ringing", 30, |e| {
            is_call(e, &id, |c| c.is_over())
        })
        .await,
    );
    assert_eq!(
        stopped.state,
        rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::RemoteHungUp)
    );

    let call = contact.handle.start_call(&account, true).await.unwrap();
    let id = call.call_id.clone();
    for dev in [&mut one, &mut two] {
        dev.wait("the second call ringing", 30, |e| {
            is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Incoming)
        })
        .await;
    }
    contact.handle.hangup(&id);
    for dev in [&mut one, &mut two] {
        dev.wait("the caller hung up", 30, |e| {
            is_call(e, &id, |c| {
                c.state == rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::RemoteHungUp)
            })
        })
        .await;
    }
    one.handle.shutdown().await;
    two.handle.shutdown().await;
    contact.handle.shutdown().await;
}

// Nobody answers: after 60 s the caller reports no answer and both devices stop ringing,
// each with one missed call for the call id (RCP-011-MUST-010 under RCP-014 §10 item 5).
#[clause("RCP-014-SHOULD-008")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_call_stops_ringing_on_every_device() {
    let relay = Relay::start(&[]).await;
    let (account, _ids, mut one, mut two, mut contact) =
        connected_account_and_contact(&relay).await;
    let call = contact.handle.start_call(&account, false).await.unwrap();
    let id = call.call_id.clone();
    for dev in [&mut one, &mut two] {
        dev.wait("the call ringing", 30, |e| {
            is_call(e, &id, |c| c.state == rtci_chat_app::CallState::Incoming)
        })
        .await;
    }
    contact
        .wait("no answer", 75, |e| {
            is_call(e, &id, |c| {
                c.state == rtci_chat_app::CallState::Ended(rtci_chat_app::CallEnd::NoAnswer)
            })
        })
        .await;
    for dev in [&mut one, &mut two] {
        let missed = call_of(
            dev.wait("the call over", 20, |e| is_call(e, &id, |c| c.is_over()))
                .await,
        );
        // The caller's hangup or the device's own timer, whichever comes first: a missed
        // call either way, and only one.
        assert!(matches!(
            missed.state,
            rtci_chat_app::CallState::Ended(
                rtci_chat_app::CallEnd::RemoteHungUp | rtci_chat_app::CallEnd::NoAnswer
            )
        ));
        let again = dev.drain(Duration::from_secs(2)).await;
        assert!(
            !again.iter().any(|e| is_call(e, &id, |_| true)),
            "one missed call per call id"
        );
    }
    one.handle.shutdown().await;
    two.handle.shutdown().await;
    contact.handle.shutdown().await;
}
