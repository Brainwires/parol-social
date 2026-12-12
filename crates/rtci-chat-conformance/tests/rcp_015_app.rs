//! Post-quantum conformance in the native client (`rtci-chat-app`), end to end on the real
//! relay: PQXDH at pairing (RCP-002 §11, RCP-003 v0.4), the RCP-015 ratchet in the sessions
//! that follow, the `pq_policy` of RCP-002 §11.7 against a peer that publishes classical
//! bundles, and the `pq` flag of the device list (RCP-014 §3.3).
//!
//! A scripted peer ([`RawPeer`]) runs the core's own `Pairing` and `Ratchet`, as the web
//! client does (single device, sessions keyed by PeerId), so what it sees of the epochs is
//! checked directly; two real clients are checked through what they show their users.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{App, RawPeer, Relay, unique_dir};
use rtci_chat_app::store::KeyStorage;
use rtci_chat_app::{AppEvent, Direction, PqPolicy, PqSchedule};
use rtci_chat_clause::clause;
use rtci_chat_core::device::{DeviceEngine, OwnDevice};
use rtci_chat_core::envelope::EnvelopeReceipt;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_protocol::BUCKET_SIZES;
use rtci_chat_protocol::device::DeviceEntry;
use rtci_chat_store::{Database, DeviceListsRecord, MemoryKeyProvider, Op, OwnDeviceRecord};
use zeroize::Zeroizing;

const TEXT: u8 = 0x01;
const CONTROL: u8 = 0x03;
const CHANNEL_BINDING: u8 = 0x14;

fn is_text(ev: &AppEvent, text: &str) -> bool {
    matches!(ev, AppEvent::Message(m) if m.text == text)
}

fn is_complete(ev: &AppEvent) -> bool {
    matches!(ev, AppEvent::PairingComplete { .. })
}

/// The envelope sizes of RCP-001 §3.6: every envelope is exactly one bucket (MUST-013).
fn assert_bucket(bytes: &[u8], at_least: usize, what: &str) {
    assert!(
        BUCKET_SIZES.contains(&bytes.len()),
        "{what}: {} bytes is not a bucket size (RCP-001-MUST-010)",
        bytes.len()
    );
    assert!(
        bytes.len() >= at_least,
        "{what}: {} bytes, expected the {at_least} bucket or above",
        bytes.len()
    );
}

/// A peer that showed its code to `app` and carried the pairing through; the two hold a
/// verified channel and a RCP-002 session. `classical`: the peer publishes a classical bundle
/// (a client of an earlier revision).
async fn paired_single_device_peer(
    relay: &Relay,
    app: &mut App,
    classical: bool,
) -> (RawPeer, Vec<u8>) {
    let (mut peer, seed, first) = RawPeer::presented_legacy(relay, app).await;
    assert!(
        first.msg_type == rtci_chat_core::bootstrap::pairing::MSG_TYPE_HANDSHAKE,
        "the app's first envelope is its BootstrapHandshake"
    );
    peer.pairing_options.classical_bundle = classical;
    peer.respond(&seed, &first.plaintext, false);
    // The app's HandshakeInit, raw first: its size says what it carries. Its channel
    // binding may come before it (RCP-001 §10.5.1: the binding follows the
    // bootstrap-completing envelope, under the bootstrap session): kept for later.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let (init_bytes, d) = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let raw = peer.next_raw(left).await.expect("the app's HandshakeInit");
        let d = match rtci_chat_core::envelope::receive_envelope(
            &mut peer.session,
            &raw,
            common::now_secs(),
        )
        .expect("decrypts under the bootstrap session")
        {
            EnvelopeReceipt::Decrypted { envelope, .. } => envelope,
            EnvelopeReceipt::Held => panic!("the bootstrap session is classical"),
        };
        if d.msg_type == rtci_chat_core::bootstrap::pairing::MSG_TYPE_HANDSHAKE {
            break (raw, d);
        }
        assert_eq!(
            d.msg_type, CHANNEL_BINDING,
            "only the binding may come before the HandshakeInit"
        );
        peer.backlog.push_back(d);
    };
    peer.on_handshake(&d.plaintext);
    let got = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == CHANNEL_BINDING)
        .await;
    assert!(
        got.iter().any(|d| d.msg_type == CHANNEL_BINDING),
        "the app sends its channel binding"
    );
    let ours = peer.binding().encode();
    peer.send(CHANNEL_BINDING, &ours);
    (peer, init_bytes)
}

/// The app's contact view of `peer`.
async fn contact_view(app: &App, peer: &str) -> rtci_chat_app::ContactView {
    app.handle
        .snapshot()
        .await
        .unwrap()
        .contacts
        .into_iter()
        .find(|c| c.contact.peer_id == peer)
        .expect("the contact")
}

// A native client and a single-device peer (the web client's path, RCP-014 §9.7) pair over
// PQXDH: the bundle in the BootstrapHandshake carries the PQ pre-keys, the HandshakeInit the
// ciphertext (one 4096-byte envelope), the session is post-quantum on both sides and shown
// so. Then the RCP-015 ratchet: epochs advance on the client's short schedule and on the
// peer's request; a lost first message of an epoch is repaired by the repeat the peer's next
// message provokes, carried by an empty CONTROL when nothing else is queued; a message that
// arrives before its epoch key is held, nudged for with an empty CONTROL after
// `PQ_HOLD_NUDGE`, and released when the key arrives.
#[clause(
    "RCP-002-MUST-049",
    "RCP-002-MUST-053",
    "RCP-002-MUST-055",
    "RCP-002-MUST-056",
    "RCP-002-MUST-059",
    "RCP-002-SHOULD-013",
    "RCP-002-SHOULD-015",
    "RCP-014-MUST-107",
    "RCP-015-MUST-008",
    "RCP-015-MUST-012",
    "RCP-015-MUST-013",
    "RCP-015-MUST-014",
    "RCP-015-MUST-015",
    "RCP-015-MUST-019",
    "RCP-015-MUST-020",
    "RCP-015-MUST-024",
    "RCP-015-SHOULD-001",
    "RCP-015-MAY-001",
    "RCP-001-MUST-010",
    "RCP-001-MUST-013"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_native_client_and_a_single_device_peer_run_pqxdh_and_the_pq_ratchet() {
    let relay = Relay::start(&[]).await;
    // RCP-015-MAY-001: an epoch every two messages, so that several pass in one test.
    let mut app = App::start_with(&relay, |cfg| {
        cfg.pq_schedule = PqSchedule::shorter(2, 24 * 60 * 60);
    })
    .await;
    let (mut peer, init_bytes) = paired_single_device_peer(&relay, &mut app, false).await;
    let peer_hex = peer.id.peer_id.clone();
    // RCP-002-MUST-056: the post-quantum init is 1601 bytes above the classical one, in the
    // 4096 bucket (RCP-001-MUST-010, MUST-013).
    assert_bucket(&init_bytes, 4096, "the HandshakeInit");
    app.wait("the pairing to complete", 30, is_complete).await;

    // RCP-002 §11.8, RCP-015-MUST-020: both sides are post-quantum at epoch 0.
    assert_eq!(
        peer.pq_epoch(),
        Some(0),
        "the peer's session is post-quantum"
    );
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(view.sessions.len(), 1);
    assert!(
        view.sessions[0].post_quantum,
        "RCP-002-SHOULD-015: shown post-quantum"
    );
    assert_eq!(view.sessions[0].pq_epoch, Some(0));
    assert!(!view.classical_session);
    assert_eq!(
        view.sessions[0].device_id, None,
        "a single-device peer (RCP-014 §9.7)"
    );

    // The app initiated, so it holds epoch 1 (MUST-020). On its schedule the third message
    // carries the encapsulation key (MUST-008); the peer encapsulates, moves to 1 and puts the
    // ciphertext in its next message (MUST-012); the app decapsulates (MUST-013).
    for n in 1..=3 {
        app.handle
            .send_text(&peer_hex, &format!("m{n}"))
            .await
            .unwrap();
    }
    let mut ek_seen = false;
    let mut got = Vec::new();
    while got.len() < 3 {
        let bytes = peer
            .next_raw(Duration::from_secs(20))
            .await
            .expect("a text");
        let before = peer.pq_epoch();
        match rtci_chat_core::envelope::receive_envelope(
            &mut peer.session,
            &bytes,
            common::now_secs(),
        )
        .expect("decrypts")
        {
            EnvelopeReceipt::Decrypted { envelope, .. } if envelope.msg_type == TEXT => {
                if peer.pq_epoch() != before {
                    // The message that carried the encapsulation key: a 1568-byte key fits
                    // the 4096 bucket.
                    assert_bucket(&bytes, 4096, "the envelope with pq_ek");
                    ek_seen = true;
                }
                got.push(String::from_utf8(envelope.plaintext).unwrap());
            }
            EnvelopeReceipt::Decrypted { .. } => {}
            EnvelopeReceipt::Held => panic!("nothing is ahead of the peer here"),
        }
    }
    assert_eq!(got, ["m1", "m2", "m3"]);
    assert!(ek_seen, "RCP-015-MUST-008: the schedule started an epoch");
    assert_eq!(
        peer.pq_epoch(),
        Some(1),
        "RCP-015-MUST-012: the encapsulator moved to 1"
    );
    assert!(
        peer.pq_repeat_due(),
        "the ciphertext goes in the peer's next message"
    );
    peer.send(TEXT, b"p1");
    app.wait("p1", 20, |e| is_text(e, "p1")).await;
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(
        view.sessions[0].pq_epoch,
        Some(1),
        "RCP-015-MUST-013: the holder completed epoch 1"
    );

    // RCP-015-MUST-024: the client persisted the epoch state with the session: a message
    // sent after the epoch moved decrypts on the peer under epoch 1's key (the state the
    // app saved is the one it keeps using; a mismatch would fail authentication).
    app.handle
        .send_text(&peer_hex, "under epoch 1")
        .await
        .unwrap();
    let d = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(d.last().unwrap().plaintext, b"under epoch 1");

    // The peer holds epoch 2 (MUST-020: even epochs). It starts it with its next message
    // (MAY-001); the app encapsulates, moves to 2, and puts pq_ct in the first message it
    // sends after that (MUST-012, MUST-014 (a)): with nothing queued, an empty CONTROL at
    // once (SHOULD-001). That message is lost. The peer's next message, still at epoch 1,
    // shows the app the peer lacks the ciphertext (MUST-014 (b)); the app repeats it, again
    // in an empty CONTROL, and the peer completes epoch 2 (MUST-013).
    peer.request_pq_epoch();
    peer.send(TEXT, b"p2 with ek");
    app.wait("p2", 20, |e| is_text(e, "p2 with ek")).await;
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(
        view.sessions[0].pq_epoch,
        Some(2),
        "RCP-015-MUST-012: the app moved to 2"
    );
    let lost = peer
        .next_raw(Duration::from_secs(20))
        .await
        .expect("the first message of epoch 2, with pq_ct");
    assert_bucket(&lost, 4096, "the envelope with pq_ct");
    drop(lost); // never processed: the first message of the epoch is lost
    assert_eq!(peer.pq_epoch(), Some(1));
    peer.send(TEXT, b"p3 still at 1");
    app.wait("p3", 20, |e| is_text(e, "p3 still at 1")).await;
    let repeat = peer
        .next_receipt(Duration::from_secs(20))
        .await
        .expect("the app repeats the ciphertext");
    match repeat {
        EnvelopeReceipt::Decrypted { envelope, .. } => {
            assert_eq!(
                envelope.msg_type, CONTROL,
                "the repeat rides an empty CONTROL when nothing else is queued"
            );
            assert!(envelope.plaintext.is_empty());
        }
        EnvelopeReceipt::Held => panic!("the repeated ciphertext completes the epoch"),
    }
    assert_eq!(
        peer.pq_epoch(),
        Some(2),
        "RCP-015-MUST-013, MUST-014: epoch 2 completed"
    );

    // The app holds epoch 3, but it may not start it yet: it is still the encapsulator of
    // epoch 2 with `pending_ct` set until it sees the peer reach 2 (MUST-007; MUST-014: the
    // repeat stops when the holder shows the epoch). The peer's next message, its first
    // under epoch 2, shows that. Then the app's count under epoch 2 is past the schedule's
    // two (the lost message, the repeat, the peer's message), so its next message carries
    // the key (MUST-008); the peer encapsulates and moves to 3. The peer then sends two messages under 3 and only the second reaches the app: it is held
    // (MUST-019, no state change), and after PQ_HOLD_NUDGE the app, holder of 3 with the key
    // pending, sends an empty CONTROL (SHOULD-001). The peer's reply starts a new sending
    // chain and repeats the ciphertext (MUST-014 (a)); the app completes the epoch and
    // releases the held message after it.
    peer.send(TEXT, b"p3b at 2");
    app.wait("p3b", 20, |e| is_text(e, "p3b at 2")).await;
    app.handle.send_text(&peer_hex, "m4 with ek").await.unwrap();
    let d = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(d.last().unwrap().plaintext, b"m4 with ek");
    assert_eq!(peer.pq_epoch(), Some(3), "the peer encapsulated epoch 3");
    let dropped = peer.seal(TEXT, b"p4 lost", None);
    assert_bucket(&dropped, 4096, "the first message of epoch 3");
    drop(dropped);
    peer.send(TEXT, b"p5 held");
    let nudge = peer
        .next_receipt(Duration::from_secs(30))
        .await
        .expect("RCP-015-SHOULD-001: the holder nudges after PQ_HOLD_NUDGE");
    match nudge {
        EnvelopeReceipt::Decrypted { envelope, .. } => {
            assert_eq!(envelope.msg_type, CONTROL, "an empty CONTROL message");
            assert!(envelope.plaintext.is_empty());
        }
        EnvelopeReceipt::Held => panic!("the nudge is under epoch 2, which the peer has"),
    }
    assert!(
        peer.pq_repeat_due(),
        "the nudge started a chain: the ciphertext goes again"
    );
    peer.send(TEXT, b"p6 with ct");
    // The held message is released with the one that completed the epoch, in that order. Only
    // received messages count (the app also reports its own "m4" as its delivery state moves),
    // and `wait_seeing` shows the matching event to `seen` too.
    let mut texts = Vec::new();
    app.wait_seeing(
        "the held message released",
        20,
        |e| is_text(e, "p5 held"),
        |e| {
            if let AppEvent::Message(m) = e
                && m.direction == Direction::Received
            {
                texts.push(m.text.clone());
            }
        },
    )
    .await;
    assert_eq!(texts, ["p6 with ct", "p5 held"]);
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(view.sessions[0].pq_epoch, Some(3));
}

// RCP-015 §5.7 in the native client: texts of `MAX_TEXT_BYTES` (15000 bytes, the web
// client's limit too) to a single-device peer while the client's epoch schedule falls due.
// The key cannot ride in such a text (it would not fit the 16384 bucket), so it goes in an
// empty CONTROL envelope of 4096 bytes immediately before the text, which carries no
// element; every envelope is exactly a bucket; the peer encapsulates on the carrier, and its
// reply completes the epoch. A text one byte longer is refused at once (AppError).
#[clause(
    "RCP-015-MUST-008",
    "RCP-015-MUST-009",
    "RCP-015-MUST-014",
    "RCP-001-MUST-010"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_native_near_limit_text_with_the_key_due_goes_after_a_carrier() {
    use rtci_chat_app::{AppError, MAX_TEXT_BYTES};
    use rtci_chat_protocol::ProtocolCodec as _;
    let relay = Relay::start(&[]).await;
    let mut app = App::start_with(&relay, |cfg| {
        cfg.pq_schedule = PqSchedule::shorter(2, 24 * 60 * 60);
    })
    .await;
    let (mut peer, _) = paired_single_device_peer(&relay, &mut app, false).await;
    app.wait("the pairing to complete", 30, is_complete).await;
    let peer_hex = peer.id.peer_id.clone();

    let too_long = app
        .handle
        .send_text(&peer_hex, &"x".repeat(MAX_TEXT_BYTES + 1))
        .await
        .unwrap_err();
    assert!(
        matches!(too_long, AppError::TextTooLong { len, max } if len == MAX_TEXT_BYTES + 1 && max == MAX_TEXT_BYTES),
        "{too_long}"
    );

    // Only near-limit texts: the app holds epoch 1 (it initiated, MUST-020) and its schedule
    // (two messages) falls due within them.
    let mut carrier_seen = false;
    for n in 0..4u8 {
        let text = char::from(b'a' + n).to_string().repeat(MAX_TEXT_BYTES);
        app.handle
            .send_text(&peer_hex, &text)
            .await
            .expect("a near-limit text is sent whatever is due");
        loop {
            let raw = peer
                .next_raw(Duration::from_secs(20))
                .await
                .expect("the text");
            assert_bucket(&raw, 256, "every envelope");
            let pq = rtci_chat_protocol::codec::CborCodec
                .decode(&raw)
                .unwrap()
                .ratchet_header
                .pq
                .expect("a post-quantum session");
            let d = match rtci_chat_core::envelope::receive_envelope(
                &mut peer.session,
                &raw,
                common::now_secs(),
            )
            .expect("decrypts")
            {
                EnvelopeReceipt::Decrypted { envelope, .. } => envelope,
                EnvelopeReceipt::Held => panic!("nothing is ahead of the peer"),
            };
            if d.msg_type == TEXT {
                assert_eq!(d.plaintext, text.as_bytes(), "the text arrived whole");
                assert_eq!(raw.len(), 16384);
                assert!(
                    pq.ek.is_none() && pq.ct.is_none(),
                    "a near-limit text carries no RCP-015 element"
                );
                break;
            }
            if pq.ek.is_some() {
                assert_eq!(d.msg_type, CONTROL, "the key rides an empty CONTROL");
                assert!(d.plaintext.is_empty());
                assert_eq!(raw.len(), 4096, "the carrier");
                carrier_seen = true;
            }
        }
    }
    assert!(
        carrier_seen,
        "RCP-015-MUST-008: the schedule started an epoch"
    );
    assert_eq!(
        peer.pq_epoch(),
        Some(1),
        "the peer encapsulated on the carrier's key"
    );
    // The peer's reply carries the ciphertext; the app completes epoch 1 (MUST-013).
    peer.send(TEXT, b"ct back");
    app.wait("the reply", 20, |e| is_text(e, "ct back")).await;
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(view.sessions[0].pq_epoch, Some(1));
}

// `pq_policy` `required` (the default): a peer whose bundle carries no post-quantum key gets
// no session; the pairing fails, the user is told, no contact is kept (RCP-002-MUST-060).
#[clause("RCP-002-MUST-060")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_required_refuses_a_peer_without_a_post_quantum_key() {
    let relay = Relay::start(&[]).await;
    let mut app = App::start(&relay).await;
    assert_eq!(
        app.handle.snapshot().await.unwrap().pq_policy,
        PqPolicy::Required,
        "the RECOMMENDED default"
    );
    let (mut peer, seed, first) = RawPeer::presented_legacy(&relay, &app).await;
    peer.pairing_options.classical_bundle = true;
    peer.respond(&seed, &first.plaintext, false);
    let peer_hex = peer.id.peer_id.clone();
    let mut told = false;
    let failed = app
        .wait_seeing(
            "the pairing to fail",
            30,
            |e| matches!(e, AppEvent::PairingFailed { .. }),
            |e| {
                if matches!(e, AppEvent::NoPostQuantumKey { peer_id, device_id: None } if *peer_id == peer_hex) {
                    told = true;
                }
            },
        )
        .await;
    let AppEvent::PairingFailed { peer_id, reason } = failed else {
        unreachable!()
    };
    assert_eq!(peer_id, peer_hex);
    assert!(
        reason.contains("post-quantum"),
        "the user is told why: {reason}"
    );
    assert!(told, "AppEvent::NoPostQuantumKey names the contact");
    assert!(
        app.handle.snapshot().await.unwrap().contacts.is_empty(),
        "no contact is kept"
    );
    // Nothing of the RCP-002 handshake reached the peer: whatever arrives (the app's
    // channel binding under the bootstrap session, RCP-001 §10.5.1) is no HandshakeInit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(raw) = peer.next_raw(left).await else {
            break;
        };
        let Ok(EnvelopeReceipt::Decrypted { envelope, .. }) =
            rtci_chat_core::envelope::receive_envelope(&mut peer.session, &raw, common::now_secs())
        else {
            continue;
        };
        assert!(
            !(envelope.msg_type == rtci_chat_core::bootstrap::pairing::MSG_TYPE_HANDSHAKE
                && rtci_chat_core::bootstrap::pairing::HandshakeInit::from_cbor(
                    &envelope.plaintext
                )
                .is_ok()),
            "no HandshakeInit (msg_type {:#04x})",
            envelope.msg_type
        );
    }
}

// `pq_policy` `allowed`: the same peer gets a classical session (X3DH, no RCP-015 ratchet),
// recorded and shown as classical on the contact's screen (RCP-002-MUST-060, SHOULD-015), and
// messages flow under it.
#[clause("RCP-002-MUST-060", "RCP-002-SHOULD-015", "RCP-015-MUST-021")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_allowed_makes_a_classical_session_and_shows_it() {
    let relay = Relay::start(&[]).await;
    let mut app = App::start_with(&relay, |cfg| cfg.pq_policy = PqPolicy::Allowed).await;
    let (mut peer, init_bytes) = paired_single_device_peer(&relay, &mut app, true).await;
    let peer_hex = peer.id.peer_id.clone();
    // A classical HandshakeInit is a small envelope.
    assert_eq!(
        init_bytes.len(),
        1024,
        "the classical init stays in the 1024 bucket"
    );
    let mut marked = false;
    app.wait_seeing(
        "the pairing to complete",
        30,
        is_complete,
        |e| {
            if matches!(e, AppEvent::ClassicalSession { peer_id, device_id: None } if *peer_id == peer_hex) {
                marked = true;
            }
        },
    )
    .await;
    assert!(marked, "AppEvent::ClassicalSession for the contact");
    assert_eq!(
        peer.pq_epoch(),
        None,
        "RCP-015-MUST-021: no epochs in a classical session"
    );
    let view = contact_view(&app, &peer_hex).await;
    assert!(view.classical_session, "shown as classical (MUST-060)");
    assert_eq!(view.sessions.len(), 1);
    assert!(!view.sessions[0].post_quantum);
    assert_eq!(view.sessions[0].pq_epoch, None);

    app.handle.send_text(&peer_hex, "classical").await.unwrap();
    let d = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(d.last().unwrap().plaintext, b"classical");
    peer.send(TEXT, b"and back");
    app.wait("and back", 20, |e| is_text(e, "and back")).await;
    assert!(
        contact_view(&app, &peer_hex).await.classical_session,
        "the kind never changes (MUST-060)"
    );
}

// ── Two native devices and the device list's `pq` flag ─────────────────────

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
        self.start_with(relay, |_| {}).await
    }

    /// [`Seed::start`] with the configuration adjusted by `configure`.
    async fn start_with(
        &self,
        relay: &Relay,
        configure: impl FnOnce(&mut rtci_chat_app::AppConfig),
    ) -> App {
        let (dir, provider) = (self.dir.clone(), self.provider.clone());
        App::start_with(relay, move |cfg| {
            cfg.data_dir = dir;
            cfg.key_storage = KeyStorage::Provider(provider);
            cfg.pq_schedule = PqSchedule::shorter(2, 24 * 60 * 60);
            configure(cfg);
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

/// An account of two link-capable devices with seeded stores: `(peer id hex, [(seed, device
/// id hex); 2])`. With `second_listed_pq` the second device's list entry says what it
/// publishes (RCP-014-MUST-111, as a link does); without, the entry says `pq` false although
/// the device publishes post-quantum bundles (what a list issued before the device went
/// post-quantum says).
fn two_device_account(second_listed_pq: bool) -> (String, Vec<(Seed, String)>) {
    let (first, list) = OwnDevice::create_account(common::now_secs(), Some("one".into())).unwrap();
    two_device_account_of(first, list, second_listed_pq, false)
}

/// [`two_device_account`] for an account whose first device is `first` (with its version 1
/// list); with `second_classical` the second device publishes a classical bundle, as a
/// device of an earlier revision does, until its next rotation.
fn two_device_account_of(
    first: OwnDevice,
    list: rtci_chat_protocol::device::DeviceList,
    second_listed_pq: bool,
    second_classical: bool,
) -> (String, Vec<(Seed, String)>) {
    let now = common::now_secs();
    let ak = first.account_key_copy().unwrap();
    let dk2 = DeviceKeyPair::generate();
    let cert2 = DeviceCertificate::sign(&ak, &dk2.public_key_bytes(), now);
    let secret = ak.secret_bytes();
    let mut second = OwnDevice::from_grant(dk2, cert2, Some(&secret)).unwrap();
    if second_classical {
        second.use_classical_prekeys_for_interop_tests(now).unwrap();
    }
    assert_eq!(second.publishes_post_quantum(), !second_classical);
    let entry = if second_listed_pq {
        // RCP-014-MUST-111: the issuer sets `pq` from what the device publishes.
        second.entry(Some("two".into()), now, true)
    } else {
        DeviceEntry::new(
            second.device_key().public_key_bytes(),
            Some("two".into()),
            now,
            true,
        )
    };
    assert_eq!(entry.pq, second_listed_pq);
    let list = list.adding(&ak, now, entry).unwrap();
    // The list's entries are in device-id order (RCP-014 §3.3), not in the order added.
    let first_id = first.device_id();
    assert!(
        list.devices.iter().find(|d| d.id == first_id).unwrap().pq,
        "the first device's entry says pq (MUST-111)"
    );
    let peer = hex::encode(first.peer_id().0);
    let mut out = Vec::new();
    for (i, own) in [first, second].into_iter().enumerate() {
        let device = hex::encode(own.device_id());
        let engine = DeviceEngine::new(own, list.clone()).unwrap();
        let seed = Seed::new(&format!("pqdevice{i}"));
        seed_device(&seed, Some(&ak), &engine);
        out.push((seed, device));
    }
    (peer, out)
}

// Two native devices of one account, both post-quantum on the list (the second as a link
// grants it, with PQ pre-keys of its own), and a contact that pairs with device one over
// PQXDH: the contact's view of the account marks both devices `pq`, its message is fanned
// out under two post-quantum sessions, each with its own epoch state (RCP-015-MUST-022), and
// the sibling session that carries the copy is post-quantum too; several epochs pass on the
// short schedule.
#[clause(
    "RCP-014-MUST-111",
    "RCP-015-MUST-022",
    "RCP-002-MUST-049",
    "RCP-002-MUST-059",
    "RCP-015-MUST-008",
    "RCP-015-MUST-020"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_and_a_contact_run_post_quantum_sessions_per_device() {
    let relay = Relay::start(&[]).await;
    let (account, seeds) = two_device_account(true);
    let mut one = seeds[0].0.start(&relay).await;
    let mut two = seeds[1].0.start(&relay).await;
    let snap = one.handle.snapshot().await.unwrap();
    assert_eq!(snap.devices.len(), 2);
    assert!(
        snap.devices.iter().all(|d| d.post_quantum),
        "RCP-014-MUST-111: both entries say pq"
    );

    let mut contact = App::start_with(&relay, |cfg| {
        cfg.pq_schedule = PqSchedule::shorter(2, 24 * 60 * 60);
    })
    .await;
    let contact_id = contact.handle.peer_id().to_owned();
    let code = one.handle.create_pairing_code().await.unwrap();
    contact.handle.pair_with_code(&code).await.unwrap();
    one.wait("the pairing on device one", 30, is_complete).await;
    contact
        .wait("the pairing on the contact", 30, is_complete)
        .await;
    let view = contact_view(&contact, &account).await;
    assert_eq!(
        view.devices.len(),
        2,
        "the contact holds the account's list"
    );
    assert!(view.devices.iter().all(|d| d.post_quantum));
    assert!(!view.classical_session);
    assert!(
        view.sessions.iter().all(|s| s.post_quantum),
        "every session with the account is post-quantum (PQXDH on device bundles)"
    );

    // The contact's messages reach both devices: a session per device, each post-quantum.
    for n in 1..=4 {
        contact
            .handle
            .send_text(&account, &format!("to both {n}"))
            .await
            .unwrap();
    }
    one.wait("the fourth message on device one", 60, |e| {
        is_text(e, "to both 4")
    })
    .await;
    two.wait("the fourth message on device two", 120, |e| {
        is_text(e, "to both 4")
    })
    .await;
    let view = contact_view(&contact, &account).await;
    assert_eq!(
        view.sessions.len(),
        2,
        "one session per device of the account"
    );
    assert!(view.sessions.iter().all(|s| s.post_quantum));
    let devices: Vec<Option<String>> = view.sessions.iter().map(|s| s.device_id.clone()).collect();
    assert!(devices.contains(&Some(seeds[0].1.clone())));
    assert!(devices.contains(&Some(seeds[1].1.clone())));

    // Back from device two: its session with the contact is its own ratchet.
    two.handle.send_text(&contact_id, "from two").await.unwrap();
    contact
        .wait("the message from device two", 60, |e| {
            is_text(e, "from two")
        })
        .await;
    // The copy to the sibling travels in the own-device session, post-quantum as well.
    one.wait("the synced copy on device one", 60, |e| {
        is_text(e, "from two")
    })
    .await;
    for (dev, app) in [(&seeds[0].1, &one), (&seeds[1].1, &two)] {
        let view = contact_view(app, &contact_id).await;
        assert_eq!(
            view.sessions.len(),
            1,
            "device {dev}: one session with the contact"
        );
        assert!(view.sessions[0].post_quantum);
    }
    // Several messages each way on a two-message schedule: the epochs moved on at least one
    // of the sessions (MUST-008), independently per session (MUST-022: they need not agree).
    for n in 1..=4 {
        one.handle
            .send_text(&contact_id, &format!("from one {n}"))
            .await
            .unwrap();
        contact
            .wait("from one", 60, |e| is_text(e, &format!("from one {n}")))
            .await;
    }
    let view = contact_view(&contact, &account).await;
    assert!(
        view.sessions.iter().any(|s| s.pq_epoch.unwrap_or(0) >= 1),
        "an epoch passed: {:?}",
        view.sessions
    );
}

// A list issued before a device went post-quantum says `pq` false of it; when its sibling's
// identity frame shows a post-quantum bundle, the link-capable device issues a new list with
// the flag set (RCP-014-SHOULD-013, MUST-111), and both devices show it.
#[clause("RCP-014-SHOULD-013", "RCP-014-MUST-111")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_that_turns_out_post_quantum_gets_a_new_list() {
    let relay = Relay::start(&[]).await;
    let (_account, seeds) = two_device_account(false);
    let mut one = seeds[0].0.start(&relay).await;
    let before = one.handle.snapshot().await.unwrap();
    assert_eq!(before.devices.len(), 2);
    assert!(
        before.devices.iter().any(|d| !d.post_quantum),
        "the seeded list says device two is not pq"
    );
    let mut two = seeds[1].0.start(&relay).await;
    let all_pq = |e: &AppEvent| {
        matches!(e, AppEvent::OwnDevices { version, devices }
            if *version >= 2 && devices.len() == 2 && devices.iter().all(|d| d.post_quantum))
    };
    one.wait("the list with pq set on both devices", 60, all_pq)
        .await;
    two.wait("the new list on device two", 60, all_pq).await;
}

// ── A bundle that turns post-quantum, and the policy as a setting ───────────

// RCP-002-SHOULD-014: a contact holds a classical session with a device whose bundle was
// classical (under `pq_policy` `allowed`, the device listed without `pq`); the device's next
// rotation makes its bundle post-quantum, and at the next connection the contact closes the
// classical session, establishes a post-quantum one by PQXDH, tells the user, and the
// classical mark is gone. Messages flow under the new session.
#[clause(
    "RCP-002-SHOULD-014",
    "RCP-002-MUST-059",
    "RCP-002-MUST-060",
    "RCP-015-MUST-021"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_whose_bundle_turns_post_quantum_gets_a_new_post_quantum_session() {
    let relay = Relay::start(&[]).await;
    let now = common::now_secs();
    // The contact's account must have the lower PeerId: its device is the designated
    // initiator (RCP-014 §9.5) and so the one that runs the handshake on the bundle.
    let (b_first, b_list) = OwnDevice::create_account(now, Some("one".into())).unwrap();
    let contact_seed = Seed::new("pqcontact");
    let contact_engine = loop {
        let (own, list) = OwnDevice::create_account(now, None).unwrap();
        if own.peer_id().0 < b_first.peer_id().0 {
            break DeviceEngine::new(own, list).unwrap();
        }
    };
    let ak = contact_engine.own().account_key_copy().unwrap();
    seed_device(&contact_seed, Some(&ak), &contact_engine);
    drop(contact_engine);
    let (account, seeds) = two_device_account_of(b_first, b_list, false, true);
    let two_id = seeds[1].1.clone();

    let mut contact = contact_seed
        .start_with(&relay, |cfg| cfg.pq_policy = PqPolicy::Allowed)
        .await;
    // Device one runs `allowed` too: between siblings MUST-060 / MUST-061 apply as to any
    // device, and device two publishes a classical bundle and is listed without `pq`, so
    // under `required` the own-device session that carries the contact to device two
    // (DEVICE_LINK `State{contacts}`) could not be made when one is its initiator.
    let mut one = seeds[0]
        .0
        .start_with(&relay, |cfg| cfg.pq_policy = PqPolicy::Allowed)
        .await;
    let two = seeds[1]
        .0
        .start_with(&relay, |cfg| cfg.pq_policy = PqPolicy::Allowed)
        .await;
    let code = one.handle.create_pairing_code().await.unwrap();
    contact.handle.pair_with_code(&code).await.unwrap();
    one.wait("the pairing on device one", 30, is_complete).await;
    contact
        .wait("the pairing on the contact", 30, is_complete)
        .await;
    // The contact reaches device two on its classical bundle: a classical session, marked.
    contact.handle.send_text(&account, "to both").await.unwrap();
    contact
        .wait("the classical session with device two", 120, |e| {
            matches!(e, AppEvent::ClassicalSession { peer_id, device_id: Some(d) }
                if *peer_id == account && *d == two_id)
        })
        .await;
    let view = contact_view(&contact, &account).await;
    assert!(view.classical_session, "shown as classical (MUST-060)");
    assert!(
        view.sessions
            .iter()
            .any(|s| s.device_id.as_deref() == Some(two_id.as_str()) && !s.post_quantum)
    );
    assert!(!view.below_policy, "allowed: not below the policy");

    // Device two restarts; its signed pre-keys come due (a short period) and rotate to a
    // post-quantum generation.
    two.handle.shutdown().await;
    drop(two);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut two = seeds[1]
        .0
        .start_with(&relay, |cfg| {
            cfg.prekey_rotation = Duration::from_secs(1);
            cfg.pq_policy = PqPolicy::Allowed;
        })
        .await;

    // RCP-002-SHOULD-014: the contact sees the post-quantum bundle, replaces the session and
    // says so.
    contact
        .wait(
            "the notice of the new post-quantum session",
            120,
            |e| matches!(e, AppEvent::Notice(n) if n.contains("now has post-quantum keys")),
        )
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let view = contact_view(&contact, &account).await;
        let with_two: Vec<_> = view
            .sessions
            .iter()
            .filter(|s| s.device_id.as_deref() == Some(two_id.as_str()))
            .collect();
        if with_two.len() == 1 && with_two[0].post_quantum {
            assert!(
                !view.classical_session,
                "the classical mark is gone: {:?}",
                view.sessions
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no post-quantum session with device two: {:?}",
            view.sessions
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    contact
        .handle
        .send_text(&account, "under the new session")
        .await
        .unwrap();
    two.wait("the message under the new session", 60, |e| {
        is_text(e, "under the new session")
    })
    .await;
    let _ = &mut one;
}

// `pq_policy` is a stored setting the user changes at runtime (RCP-002 §11.7): set to
// `allowed`, a classical-only peer gets a classical session; set back to `required`, that
// session is not torn down (its kind is fixed for its lifetime, MUST-060) but marked below
// the policy, the user is told, and messages still flow; after a restart the stored choice
// wins over the configuration's, and the session and its mark are still there.
#[clause("RCP-002-MUST-060", "RCP-002-SHOULD-015")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_policy_is_a_stored_setting_and_required_marks_existing_classical_sessions() {
    let relay = Relay::start(&[]).await;
    let seed = Seed::new("pqpolicy");
    let mut app = seed.start(&relay).await;
    assert_eq!(
        app.handle.snapshot().await.unwrap().pq_policy,
        PqPolicy::Required
    );
    app.handle.set_pq_policy(PqPolicy::Allowed).await.unwrap();
    assert_eq!(
        app.handle.snapshot().await.unwrap().pq_policy,
        PqPolicy::Allowed
    );
    let (mut peer, _) = paired_single_device_peer(&relay, &mut app, true).await;
    let peer_hex = peer.id.peer_id.clone();
    app.wait("the pairing to complete", 30, is_complete).await;
    let view = contact_view(&app, &peer_hex).await;
    assert!(view.classical_session);
    assert!(!view.below_policy);

    app.handle.set_pq_policy(PqPolicy::Required).await.unwrap();
    app.wait(
        "the user is told",
        10,
        |e| matches!(e, AppEvent::Notice(n) if n.contains("now required")),
    )
    .await;
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(view.sessions.len(), 1, "the session is kept");
    assert!(!view.sessions[0].post_quantum);
    assert!(view.sessions[0].below_policy, "marked below the policy");
    assert!(view.below_policy);
    app.handle.send_text(&peer_hex, "still here").await.unwrap();
    let d = peer
        .receive(Duration::from_secs(20), |d| d.msg_type == TEXT)
        .await;
    assert_eq!(d.last().unwrap().plaintext, b"still here");

    // The choice is stored: it wins over a configuration that says otherwise.
    app.handle.shutdown().await;
    drop(app);
    let app = seed
        .start_with(&relay, |cfg| cfg.pq_policy = PqPolicy::Allowed)
        .await;
    let snap = app.handle.snapshot().await.unwrap();
    assert_eq!(snap.pq_policy, PqPolicy::Required, "the stored choice");
    let view = contact_view(&app, &peer_hex).await;
    assert_eq!(
        view.sessions.len(),
        1,
        "the classical session survived the restart"
    );
    assert!(view.sessions[0].below_policy);
}
