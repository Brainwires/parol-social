//! RCP-014 §8 conformance: the relay's side of multi-device accounts, observed on the real
//! relay binary (registration per device, routing, presence, revocation, the per-address
//! cap) and, for the bounds a test cannot reach over a socket in reasonable time, on the
//! relay library the binary calls (the revocation store, the store-and-forward budget).

mod common;

use std::time::Duration;

use common::{Identity, Relay, Ws, register, ws_recv, ws_recv_type, ws_send};
use futures_util::StreamExt as _;
use rtci_chat_clause::clause;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::{sign_device_register, sign_device_revoke};
use rtci_chat_protocol::relay_auth::RelayName;
use rtci_chat_relay_server::devices::{
    DeviceSlot, MAX_DEVICES_PER_PEER, MAX_REVOCATIONS_PER_PEER, MAX_REVOCATIONS_TOTAL, Registry,
    RegistryError, RevocationStore, RevokeError,
};
use rtci_chat_relay_server::storage::{MAX_STORED_MESSAGES_PER_PEER, RelayMessageStore};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

const T: Duration = Duration::from_secs(5);

/// An account: its key and PeerId.
struct Account {
    ak: IdentityKeyPair,
    peer_id: String,
}

impl Account {
    fn new() -> Account {
        let ak = IdentityKeyPair::generate();
        let peer_id = hex::encode(ak.peer_id());
        Account { ak, peer_id }
    }

    /// A new device of this account with its certificate.
    fn device(&self) -> Device {
        let dk = DeviceKeyPair::generate();
        let cert = DeviceCertificate::sign(&self.ak, &dk.public_key_bytes(), 1_796_346_000);
        Device { dk, cert }
    }

    fn revoke_frame(&self, device_id: &[u8; 32]) -> Value {
        json!({
            "type": "device_revoke",
            "peer_id": self.peer_id,
            "device_id": hex::encode(device_id),
            "signature": hex::encode(sign_device_revoke(&self.ak, device_id)),
        })
    }
}

struct Device {
    dk: DeviceKeyPair,
    cert: DeviceCertificate,
}

impl Device {
    fn id(&self) -> String {
        hex::encode(self.dk.device_id())
    }

    fn cert_json(&self) -> Value {
        json!({
            "alg": self.cert.alg,
            "ak": hex::encode(self.cert.ak),
            "dk_alg": self.cert.dk_alg,
            "created": self.cert.created,
            "sig": hex::encode(self.cert.sig),
        })
    }
}

/// The canonical name of the relay a socket dialed (RCP-001 §10.7).
fn dialed(ws: &Ws) -> RelayName {
    match ws.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => {
            RelayName::parse(&tcp.peer_addr().unwrap().to_string()).unwrap()
        }
        _ => panic!("a plain TCP socket"),
    }
}

/// Ask for a challenge as device `device_id` of `peer_id`; returns the nonce.
async fn challenge(ws: &mut Ws, peer_id: &str, device_id: &str) -> [u8; 32] {
    ws_send(
        ws,
        json!({"type": "register", "peer_id": peer_id, "device_id": device_id}),
    )
    .await;
    let ch = ws_recv_type(ws, "challenge", T).await.expect("challenge");
    assert_eq!(ch["peer_id"], peer_id);
    assert_eq!(ch["device_id"], device_id);
    hex::decode(ch["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The reply to a credentialed register: `registered` or `error`.
async fn register_reply(ws: &mut Ws) -> Value {
    loop {
        let v = ws_recv(ws, T).await.expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

/// Register `device` of `account` the way RCP-014 §8.1 says; returns the reply.
async fn register_device(ws: &mut Ws, account: &Account, device: &Device) -> Value {
    let nonce = challenge(ws, &account.peer_id, &device.id()).await;
    let relay = dialed(ws);
    let sig = sign_device_register(&device.dk, &account.ak.peer_id(), &nonce, &relay, None);
    ws_send(
        ws,
        json!({
            "type": "register",
            "peer_id": account.peer_id,
            "device_id": device.id(),
            "alg": rtci_chat_crypto::ED25519,
            "pubkey": hex::encode(device.dk.public_key_bytes()),
            "signature": hex::encode(sig),
            "nonce": hex::encode(nonce),
            "relay": relay.as_str(),
            "cert": device.cert_json(),
        }),
    )
    .await;
    register_reply(ws).await
}

/// A socket registered as `device` of `account`.
async fn online(relay: &Relay, account: &Account, device: &Device) -> Ws {
    let mut ws = relay.ws().await;
    let r = register_device(&mut ws, account, device).await;
    assert_eq!(r["type"], "registered", "{r}");
    assert_eq!(r["device_id"], device.id());
    ws
}

/// True when the relay closes the socket within `t`.
async fn closed_within(ws: &mut Ws, t: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + t;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return false,
            Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

fn offer(to: &str, to_device: Option<&str>, payload: &str) -> Value {
    let mut v = json!({"type": "rtc_offer", "to": to, "payload": payload});
    if let Some(d) = to_device {
        v["to_device"] = json!(d);
    }
    v
}

// ---- §8.1 registration ----------------------------------------------------------------

// A device registers as (peer_id, device_id) with its DK signature over the device register
// message and its certificate; the relay accepts it and says which device it registered.
#[clause("RCP-014-MUST-053", "RCP-014-MUST-054")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_with_a_valid_certificate_registers() {
    let relay = Relay::start(&[]).await;
    let account = Account::new();
    let device = account.device();
    let mut ws = relay.ws().await;
    let r = register_device(&mut ws, &account, &device).await;
    assert_eq!(r["type"], "registered", "{r}");
    assert_eq!(r["peer_id"], account.peer_id);
    assert_eq!(r["device_id"], device.id());
    assert_eq!(r["profile"], "signaling-only");
}

// Every check of MUST-054 refuses with `register_failed`, and nothing is registered.
#[clause("RCP-014-MUST-054")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_that_fails_any_check_is_refused() {
    let relay = Relay::start(&[]).await;
    let account = Account::new();
    let other = Account::new();
    let device = account.device();

    // Each case: (what, peer_id, device_id, pubkey, cert, how the DK signs).
    type Case = (&'static str, String, String, [u8; 32], Value, Signer);
    #[derive(Clone, Copy)]
    enum Signer {
        Good,
        OtherRelayName,
        OtherKey,
    }
    let tampered_cert = {
        let mut c = device.cert_json();
        let mut sig = device.cert.sig;
        sig[0] ^= 1;
        c["sig"] = json!(hex::encode(sig));
        c
    };
    let later_cert = {
        let mut c = device.cert_json();
        c["created"] = json!(device.cert.created + 1);
        c
    };
    let foreign = other.device();
    let cases: Vec<Case> = vec![
        // The certificate is another account's: peer_id ≠ SHA-256(cert.ak).
        (
            "certificate of another account",
            account.peer_id.clone(),
            device.id(),
            device.dk.public_key_bytes(),
            {
                let c = DeviceCertificate::sign(&other.ak, &device.dk.public_key_bytes(), 1);
                json!({"alg": c.alg, "ak": hex::encode(c.ak), "dk_alg": c.dk_alg, "created": c.created, "sig": hex::encode(c.sig)})
            },
            Signer::Good,
        ),
        // A valid device of another account presented under this PeerId.
        (
            "wrong PeerId",
            account.peer_id.clone(),
            foreign.id(),
            foreign.dk.public_key_bytes(),
            foreign.cert_json(),
            Signer::OtherKey,
        ),
        (
            "tampered certificate signature",
            account.peer_id.clone(),
            device.id(),
            device.dk.public_key_bytes(),
            tampered_cert,
            Signer::Good,
        ),
        (
            "certificate time changed",
            account.peer_id.clone(),
            device.id(),
            device.dk.public_key_bytes(),
            later_cert,
            Signer::Good,
        ),
        (
            "no certificate",
            account.peer_id.clone(),
            device.id(),
            device.dk.public_key_bytes(),
            Value::Null,
            Signer::Good,
        ),
        // The DK signed for another relay name.
        (
            "DK signature for another relay",
            account.peer_id.clone(),
            device.id(),
            device.dk.public_key_bytes(),
            device.cert_json(),
            Signer::OtherRelayName,
        ),
        // device_id is not the hash of pubkey.
        (
            "device id of another key",
            account.peer_id.clone(),
            foreign.id(),
            device.dk.public_key_bytes(),
            device.cert_json(),
            Signer::Good,
        ),
    ];
    for (what, peer_id, device_id, pubkey, cert, signer) in cases {
        let mut ws = relay.ws().await;
        let nonce = challenge(&mut ws, &peer_id, &device_id).await;
        let relay_name = dialed(&ws);
        let peer_bytes: [u8; 32] = hex::decode(&peer_id).unwrap().try_into().unwrap();
        let sig = match signer {
            Signer::Good => {
                // Signed by the device key over the claimed ids.
                let msg = rtci_chat_protocol::device::device_register_signable(
                    rtci_chat_crypto::ED25519,
                    &peer_bytes,
                    &hex::decode(&device_id).unwrap().try_into().unwrap(),
                    &nonce,
                    &relay_name,
                    None,
                );
                device.dk.sign(&msg)
            }
            Signer::OtherRelayName => sign_device_register(
                &device.dk,
                &peer_bytes,
                &nonce,
                &RelayName::parse("relay.example:443").unwrap(),
                None,
            ),
            Signer::OtherKey => {
                sign_device_register(&foreign.dk, &peer_bytes, &nonce, &relay_name, None)
            }
        };
        let mut frame = json!({
            "type": "register",
            "peer_id": peer_id,
            "device_id": device_id,
            "alg": rtci_chat_crypto::ED25519,
            "pubkey": hex::encode(pubkey),
            "signature": hex::encode(sig),
            "nonce": hex::encode(nonce),
            "relay": relay_name.as_str(),
        });
        if !cert.is_null() {
            frame["cert"] = cert;
        }
        ws_send(&mut ws, frame).await;
        let r = register_reply(&mut ws).await;
        assert_eq!(r["type"], "error", "{what}: {r}");
        assert_eq!(r["code"], "register_failed", "{what}: {r}");
    }
    // None of them registered: a signal to the account is answered peer_offline.
    let helper_account = Account::new();
    let helper = helper_account.device();
    let mut ws = online(&relay, &helper_account, &helper).await;
    ws_send(&mut ws, offer(&account.peer_id, None, "x")).await;
    let e = ws_recv_type(&mut ws, "error", T).await.expect("answer");
    assert_eq!(e["code"], "peer_offline");
}

// At most 8 devices per PeerId; a ninth is refused; the same pair again replaces the first
// socket, which then receives nothing.
#[clause("RCP-014-MUST-055")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eight_devices_per_account_and_a_second_socket_replaces_the_first() {
    let relay = Relay::start(&[]).await;
    let account = Account::new();
    let devices: Vec<Device> = (0..MAX_DEVICES_PER_PEER + 1)
        .map(|_| account.device())
        .collect();
    assert_eq!(MAX_DEVICES_PER_PEER, 8);
    let mut sockets = Vec::new();
    for d in &devices[..8] {
        sockets.push(online(&relay, &account, d).await);
    }
    let mut ninth = relay.ws().await;
    let r = register_device(&mut ninth, &account, &devices[8]).await;
    assert_eq!(r["code"], "register_failed", "{r}");

    // Device 0 again on a new socket: accepted (it replaces, it is not a ninth).
    let mut again = online(&relay, &account, &devices[0]).await;
    let sender_account = Account::new();
    let sender_device = sender_account.device();
    let mut sender = online(&relay, &sender_account, &sender_device).await;
    ws_send(
        &mut sender,
        offer(&account.peer_id, Some(&devices[0].id()), "to device 0"),
    )
    .await;
    let got = ws_recv_type(&mut again, "rtc_offer", T)
        .await
        .expect("newer socket");
    assert_eq!(got["payload"], "to device 0");
    assert!(
        ws_recv_type(&mut sockets[0], "rtc_offer", Duration::from_millis(500))
            .await
            .is_none()
    );
}

// A register without device_id is RCP-001 §10.7's and still works: the single, unnamed device
// of its PeerId, which gets signaling and whose signals carry no `from_device`.
#[clause("RCP-014-MUST-056")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_register_without_device_id_is_the_unnamed_device() {
    let relay = Relay::start(&[]).await;
    let legacy = Identity::new();
    let mut lw = relay.ws().await;
    let r = register(&mut lw, &legacy).await;
    assert_eq!(r["type"], "registered", "{r}");
    assert!(r.get("device_id").is_none(), "{r}");

    let account = Account::new();
    let device = account.device();
    let mut dw = online(&relay, &account, &device).await;
    ws_send(&mut dw, offer(&legacy.peer_id, None, "hello legacy")).await;
    let got = ws_recv_type(&mut lw, "rtc_offer", T).await.expect("offer");
    assert_eq!(got["from"], account.peer_id);
    assert_eq!(got["from_device"], device.id());

    ws_send(
        &mut lw,
        json!({"type": "rtc_answer", "to": account.peer_id, "payload": "a"}),
    )
    .await;
    let got = ws_recv_type(&mut dw, "rtc_answer", T)
        .await
        .expect("answer");
    assert_eq!(got["from"], legacy.peer_id);
    assert!(got.get("from_device").is_none(), "{got}");

    // A second plain register of the same PeerId replaces the first, as before.
    let mut lw2 = relay.ws().await;
    assert_eq!(register(&mut lw2, &legacy).await["type"], "registered");
    ws_send(&mut dw, offer(&legacy.peer_id, None, "again")).await;
    assert_eq!(
        ws_recv_type(&mut lw2, "rtc_offer", T).await.unwrap()["payload"],
        "again"
    );
    assert!(
        ws_recv_type(&mut lw, "rtc_offer", Duration::from_millis(500))
            .await
            .is_none()
    );
}

// ---- §8.2 routing ---------------------------------------------------------------------

// With `to_device` a frame goes to that device and to no other; when it is not registered
// the answer is `peer_offline` naming the PeerId and the device.
#[clause("RCP-014-MUST-057")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn to_device_reaches_that_device_only() {
    let relay = Relay::start(&[]).await;
    let q = Account::new();
    let (q1, q2, q3) = (q.device(), q.device(), q.device());
    let mut w1 = online(&relay, &q, &q1).await;
    let mut w2 = online(&relay, &q, &q2).await;
    let p = Account::new();
    let p1 = p.device();
    let mut pw = online(&relay, &p, &p1).await;

    ws_send(&mut pw, offer(&q.peer_id, Some(&q2.id()), "for q2")).await;
    assert_eq!(
        ws_recv_type(&mut w2, "rtc_offer", T).await.unwrap()["payload"],
        "for q2"
    );
    assert!(
        ws_recv_type(&mut w1, "rtc_offer", Duration::from_millis(500))
            .await
            .is_none()
    );

    // q3 never registered.
    ws_send(&mut pw, offer(&q.peer_id, Some(&q3.id()), "for q3")).await;
    let e = ws_recv_type(&mut pw, "error", T).await.unwrap();
    assert_eq!(e["code"], "peer_offline");
    assert_eq!(e["peer_id"], q.peer_id);
    assert_eq!(e["device_id"], q3.id());
    assert!(
        ws_recv_type(&mut w1, "rtc_offer", Duration::from_millis(300))
            .await
            .is_none()
    );
    assert!(
        ws_recv_type(&mut w2, "rtc_offer", Duration::from_millis(300))
            .await
            .is_none()
    );
}

// Without `to_device` a frame goes to every registered device of `to`, and `peer_offline`
// is the answer only when none is registered.
#[clause("RCP-014-MUST-058")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_to_device_every_device_gets_the_frame() {
    let relay = Relay::start(&[]).await;
    let q = Account::new();
    let (q1, q2) = (q.device(), q.device());
    let mut w1 = online(&relay, &q, &q1).await;
    let mut w2 = online(&relay, &q, &q2).await;
    let p = Account::new();
    let p1 = p.device();
    let mut pw = online(&relay, &p, &p1).await;

    ws_send(&mut pw, offer(&q.peer_id, None, "everyone")).await;
    assert_eq!(
        ws_recv_type(&mut w1, "rtc_offer", T).await.unwrap()["payload"],
        "everyone"
    );
    assert_eq!(
        ws_recv_type(&mut w2, "rtc_offer", T).await.unwrap()["payload"],
        "everyone"
    );

    // One device left: it still gets it, and the sender hears no peer_offline.
    drop(w1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    ws_send(&mut pw, offer(&q.peer_id, None, "one left")).await;
    assert_eq!(
        ws_recv_type(&mut w2, "rtc_offer", T).await.unwrap()["payload"],
        "one left"
    );
    assert!(
        ws_recv_type(&mut pw, "error", Duration::from_millis(500))
            .await
            .is_none()
    );

    // None left: peer_offline, without a device id.
    drop(w2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    ws_send(&mut pw, offer(&q.peer_id, None, "nobody")).await;
    let e = ws_recv_type(&mut pw, "error", T).await.unwrap();
    assert_eq!(e["code"], "peer_offline");
    assert_eq!(e["peer_id"], q.peer_id);
    assert!(e.get("device_id").is_none(), "{e}");
}

// `from` and `from_device` on forwarded signaling are the sender's registration; whatever
// the client put there is not used.
#[clause("RCP-014-MUST-059")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_device_is_stamped_by_the_relay() {
    let relay = Relay::start(&[]).await;
    let q = Account::new();
    let q1 = q.device();
    let mut qw = online(&relay, &q, &q1).await;
    let p = Account::new();
    let (p1, p2) = (p.device(), p.device());
    let mut pw = online(&relay, &p, &p1).await;
    let _pw2 = online(&relay, &p, &p2).await;

    for t in ["rtc_offer", "rtc_answer", "rtc_ice"] {
        ws_send(
            &mut pw,
            json!({
                "type": t, "to": q.peer_id, "payload": "x",
                "from": Account::new().peer_id, "from_device": p2.id(),
            }),
        )
        .await;
        let got = ws_recv_type(&mut qw, t, T).await.expect(t);
        assert_eq!(got["from"], p.peer_id, "{t}");
        assert_eq!(got["from_device"], p1.id(), "{t}");
    }
}

// ---- §8.3 presence --------------------------------------------------------------------

// Mutuality is the account's; the push lists the registered device ids whenever the set
// changes and says `online:false` once it is empty; a stranger hears nothing.
#[clause("RCP-014-MUST-061")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presence_lists_the_devices_between_mutual_watchers() {
    let relay = Relay::start(&[]).await;
    let x = Account::new();
    let (x1, x2) = (x.device(), x.device());
    let w = Account::new();
    let w1 = w.device();
    let stranger = Account::new();
    let s1 = stranger.device();

    let mut xw1 = online(&relay, &x, &x1).await;
    let mut ww = online(&relay, &w, &w1).await;
    let mut sw = online(&relay, &stranger, &s1).await;

    // W watches X; X's device 1 watches W: mutual.
    ws_send(&mut ww, json!({"type": "watch", "peer_ids": [x.peer_id]})).await;
    ws_send(&mut sw, json!({"type": "watch", "peer_ids": [x.peer_id]})).await;
    ws_send(&mut xw1, json!({"type": "watch", "peer_ids": [w.peer_id]})).await;
    let p = ws_recv_type(&mut ww, "presence", T).await.unwrap();
    assert_eq!(p["peer_id"], x.peer_id);
    assert_eq!(p["online"], true);
    assert_eq!(p["devices"], json!([x1.id()]));
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    assert_eq!(p["peer_id"], w.peer_id);
    assert_eq!(p["devices"], json!([w1.id()]));

    // X's second device registers without watching anything: the account is still mutual
    // with W, and W hears the new set.
    let xw2 = online(&relay, &x, &x2).await;
    let p = ws_recv_type(&mut ww, "presence", T).await.unwrap();
    let mut got: Vec<String> = serde_json::from_value(p["devices"].clone()).unwrap();
    got.sort();
    let mut want = vec![x1.id(), x2.id()];
    want.sort();
    assert_eq!(got, want);

    // Device 2 leaves: W hears the one that is left.
    drop(xw2);
    let p = ws_recv_type(&mut ww, "presence", T).await.unwrap();
    assert_eq!(p["online"], true);
    assert_eq!(p["devices"], json!([x1.id()]));

    // The last device leaves: offline, and no device list.
    drop(xw1);
    let p = ws_recv_type(&mut ww, "presence", T).await.unwrap();
    assert_eq!(p["online"], false);
    assert!(p.get("devices").is_none(), "{p}");

    // The stranger, who watches X but whom X does not watch, heard nothing.
    assert!(
        ws_recv_type(&mut sw, "presence", Duration::from_millis(300))
            .await
            .is_none()
    );
}

// An account may watch itself: a device then hears which of the account's OTHER devices are
// registered as they come and go (its own left out; `online:false` while it is alone), so
// siblings find each other without probing. The pair is mutual by itself; nobody else learns
// anything from it. (RCP-014-MUST-105 of the spec amendment in #84; tagged once it lands.)
#[clause("RCP-014-MUST-061")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_watching_its_own_account_hears_its_siblings() {
    let relay = Relay::start(&[]).await;
    let x = Account::new();
    let (x1, x2, x3) = (x.device(), x.device(), x.device());
    let mut xw1 = online(&relay, &x, &x1).await;
    ws_send(&mut xw1, json!({"type": "watch", "peer_ids": [x.peer_id]})).await;
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    assert_eq!(p["peer_id"], x.peer_id);
    assert_eq!(p["online"], false, "alone: no other device is registered");
    assert!(p.get("devices").is_none(), "{p}");

    // A sibling registers: the push names it, and not the watcher.
    let xw2 = online(&relay, &x, &x2).await;
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    assert_eq!(p["online"], true);
    assert_eq!(p["devices"], json!([x2.id()]));

    // Another: both siblings, still not the watcher.
    let mut xw3 = online(&relay, &x, &x3).await;
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    let mut got: Vec<String> = serde_json::from_value(p["devices"].clone()).unwrap();
    got.sort();
    let mut want = vec![x2.id(), x3.id()];
    want.sort();
    assert_eq!(got, want);
    // Device 3 watches too: it hears the two others, from its own point of view.
    ws_send(&mut xw3, json!({"type": "watch", "peer_ids": [x.peer_id]})).await;
    let p = ws_recv_type(&mut xw3, "presence", T).await.unwrap();
    let mut got: Vec<String> = serde_json::from_value(p["devices"].clone()).unwrap();
    got.sort();
    let mut want = vec![x1.id(), x2.id()];
    want.sort();
    assert_eq!(got, want);

    // The siblings leave: one left, then none (offline, no list).
    drop(xw2);
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    assert_eq!(p["online"], true);
    assert_eq!(p["devices"], json!([x3.id()]));
    drop(xw3);
    let p = ws_recv_type(&mut xw1, "presence", T).await.unwrap();
    assert_eq!(p["online"], false);
    assert!(p.get("devices").is_none(), "{p}");
}

// ---- §8.4 revocation ------------------------------------------------------------------

// An AK-signed `device_revoke` from a device of the account is answered `revoked`; the
// revoked device's socket is closed and its registration refused with `device_revoked`.
#[clause("RCP-014-MUST-062", "RCP-014-MUST-054")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_device_is_closed_and_refused() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let (d1, d2) = (a.device(), a.device());
    let mut w1 = online(&relay, &a, &d1).await;
    let mut w2 = online(&relay, &a, &d2).await;

    ws_send(&mut w1, a.revoke_frame(&d2.dk.device_id())).await;
    let r = ws_recv_type(&mut w1, "revoked", T).await.expect("revoked");
    assert_eq!(r["peer_id"], a.peer_id);
    assert_eq!(r["device_id"], d2.id());
    assert!(
        closed_within(&mut w2, T).await,
        "the revoked socket is closed"
    );

    // It cannot come back while the relay remembers (here: the account is online).
    let mut again = relay.ws().await;
    let r = register_device(&mut again, &a, &d2).await;
    assert_eq!(r["type"], "error");
    assert_eq!(r["code"], "device_revoked", "{r}");

    // A frame to it is peer_offline; the remaining device is unaffected.
    let p = Account::new();
    let p1 = p.device();
    let mut pw = online(&relay, &p, &p1).await;
    ws_send(&mut pw, offer(&a.peer_id, Some(&d2.id()), "x")).await;
    assert_eq!(
        ws_recv_type(&mut pw, "error", T).await.unwrap()["code"],
        "peer_offline"
    );
    ws_send(&mut pw, offer(&a.peer_id, None, "still here")).await;
    assert_eq!(
        ws_recv_type(&mut w1, "rtc_offer", T).await.unwrap()["payload"],
        "still here"
    );
}

// A revocation is accepted only on a socket registered as a device of `peer_id` and only
// with the account key's signature over `device_revoke_message`.
#[clause("RCP-014-MUST-062")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_needs_a_device_of_the_account_and_its_account_key() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let (d1, d2) = (a.device(), a.device());
    let mut w1 = online(&relay, &a, &d1).await;
    let mut w2 = online(&relay, &a, &d2).await;
    let other = Account::new();
    let o1 = other.device();
    let mut ow = online(&relay, &other, &o1).await;

    // Signed by the device key instead of the account key.
    let mut bad = a.revoke_frame(&d2.dk.device_id());
    bad["signature"] = json!(hex::encode(d1.dk.sign(
        &rtci_chat_protocol::device::device_revoke_signable(&a.ak.peer_id(), &d2.dk.device_id())
    )));
    ws_send(&mut w1, bad).await;
    assert_eq!(
        ws_recv_type(&mut w1, "error", T).await.unwrap()["code"],
        "revoke_failed"
    );

    // A device of another account, with a valid signature of A's key.
    ws_send(&mut ow, a.revoke_frame(&d2.dk.device_id())).await;
    assert_eq!(
        ws_recv_type(&mut ow, "error", T).await.unwrap()["code"],
        "revoke_failed"
    );

    // An unregistered socket.
    let mut anon = relay.ws().await;
    ws_send(&mut anon, a.revoke_frame(&d2.dk.device_id())).await;
    assert_eq!(
        ws_recv_type(&mut anon, "error", T).await.unwrap()["code"],
        "not_registered"
    );

    // d2 is still registered and reachable.
    ws_send(&mut ow, offer(&a.peer_id, Some(&d2.id()), "fine")).await;
    assert_eq!(
        ws_recv_type(&mut w2, "rtc_offer", T).await.unwrap()["payload"],
        "fine"
    );
}

// At most 64 revocations per PeerId: the 65th makes the relay forget the oldest, which may
// then register again.
#[clause("RCP-014-MUST-063")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocations_per_account_are_capped_oldest_first() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let d1 = a.device();
    let mut w1 = online(&relay, &a, &d1).await;
    let revoked: Vec<Device> = (0..MAX_REVOCATIONS_PER_PEER + 1)
        .map(|_| a.device())
        .collect();
    assert_eq!(MAX_REVOCATIONS_PER_PEER, 64);
    for d in &revoked {
        ws_send(&mut w1, a.revoke_frame(&d.dk.device_id())).await;
        let r = ws_recv_type(&mut w1, "revoked", T).await.expect("revoked");
        assert_eq!(r["device_id"], d.id());
    }
    // The oldest was dropped; the second oldest is still refused.
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &revoked[0]).await["type"],
        "registered"
    );
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &revoked[1]).await["code"],
        "device_revoked"
    );
}

// The bounds of MUST-063 on the store the relay keeps them in: 64 per PeerId, the
// configured total (65536 in the reference relay), oldest dropped first; and the retention
// of MUST-062: kept while a device of the PeerId is registered, else for the TTL.
#[clause("RCP-014-MUST-063", "RCP-014-MUST-062")]
#[test]
fn the_revocation_store_is_bounded() {
    assert_eq!(MAX_REVOCATIONS_TOTAL, 65_536);
    let id = |n: u32| {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&n.to_be_bytes());
        d
    };
    let mut s = RevocationStore::new();
    for n in 0..65 {
        s.revoke("a", &id(n), 0, |_| true).unwrap();
    }
    assert_eq!(s.count_for("a"), 64);
    assert!(!s.is_revoked("a", &id(0)));
    assert!(s.is_revoked("a", &id(64)));

    // An account with a registered device: here none has one.
    let offline = |_: &str| false;
    let mut s = RevocationStore::with_limits(64, 100, Duration::from_secs(30 * 24 * 3600));
    for n in 0..100 {
        s.revoke(&format!("p{}", n / 10), &id(n), n as u64, offline)
            .unwrap();
    }
    s.revoke("late", &id(1000), 100, offline).unwrap();
    assert_eq!(s.len(), 100);
    assert!(!s.is_revoked("p0", &id(0)), "the oldest in all goes first");
    assert!(s.is_revoked("late", &id(1000)));
    // A replay changes nothing.
    s.revoke("late", &id(1000), 200, offline).unwrap();
    assert_eq!(s.count_for("late"), 1);
    // Past the TTL, kept only for PeerIds with a registered device.
    let month = 30 * 24 * 3600;
    let forgotten = s.expire(month + 1000, |p| p == "p5");
    assert_eq!(forgotten, 100 - 10);
    assert_eq!(s.count_for("p5"), 10);
}

// At the total cap a revocation of an account with a registered device is never the one
// dropped (MUST-062 over MUST-063): the oldest revocation of an account with none goes, and
// when every stored revocation is an online account's, the new one is refused.
#[clause("RCP-014-MUST-062", "RCP-014-MUST-063")]
#[test]
fn an_online_accounts_revocation_is_never_dropped_for_room() {
    let id = |n: u32| {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&n.to_be_bytes());
        d
    };
    let online = |p: &str| p.starts_with("on");
    let mut s = RevocationStore::with_limits(64, 4, Duration::from_secs(30 * 24 * 3600));
    s.revoke("on-a", &id(1), 0, online).unwrap();
    s.revoke("on-b", &id(2), 1, online).unwrap();
    s.revoke("off", &id(3), 2, online).unwrap();
    s.revoke("on-a", &id(4), 3, online).unwrap();
    // Full; the oldest two are online accounts' and stay, "off"'s goes.
    s.revoke("on-c", &id(5), 4, online).unwrap();
    assert!(s.is_revoked("on-a", &id(1)));
    assert!(s.is_revoked("on-b", &id(2)));
    assert!(!s.is_revoked("off", &id(3)));
    assert!(s.is_revoked("on-c", &id(5)));
    // Full of online accounts' revocations: refused, nothing dropped.
    assert_eq!(s.revoke("on-d", &id(6), 5, online), Err(RevokeError::Full));
    assert_eq!(s.len(), 4);
    for (p, n) in [("on-a", 1), ("on-b", 2), ("on-a", 4), ("on-c", 5)] {
        assert!(s.is_revoked(p, &id(n)), "{p} {n}");
    }
    // Once an account has no registered device its revocations can make room again.
    let only_b_c = |p: &str| p == "on-b" || p == "on-c";
    s.revoke("on-d", &id(6), 6, only_b_c).unwrap();
    assert!(!s.is_revoked("on-a", &id(1)));
    assert!(s.is_revoked("on-b", &id(2)));
}

// On the relay binary: with room for one revocation in all, a second revocation while the
// first account is online is refused (`revoke_failed`, reason `revocations_full`) and the first
// stays in force.
#[clause("RCP-014-MUST-062", "RCP-014-MUST-063")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_revocation_store_refuses_rather_than_forget_an_online_accounts() {
    let relay = Relay::start(&[("RELAY_MAX_REVOCATIONS", "1")]).await;
    let a = Account::new();
    let (d1, d2, d3) = (a.device(), a.device(), a.device());
    let mut w1 = online(&relay, &a, &d1).await;
    ws_send(&mut w1, a.revoke_frame(&d2.dk.device_id())).await;
    assert!(ws_recv_type(&mut w1, "revoked", T).await.is_some());
    ws_send(&mut w1, a.revoke_frame(&d3.dk.device_id())).await;
    let e = ws_recv_type(&mut w1, "error", T).await.expect("refusal");
    assert_eq!(e["code"], "revoke_failed");
    assert_eq!(e["reason"], "revocations_full");
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &d2).await["code"],
        "device_revoked"
    );
    // The refused one was not recorded.
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &d3).await["type"],
        "registered"
    );
}

// ---- §8.5 caps and store-and-forward --------------------------------------------------

// "3 PeerIds registered at once from one address" counts distinct PeerIds: an account's
// devices on one address count once.
#[clause("RCP-014-MUST-064")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accounts_devices_count_once_per_address() {
    let relay = Relay::start(&[("RELAY_MAX_PEERS_PER_IP", "1")]).await;
    let a = Account::new();
    let (d1, d2, d3) = (a.device(), a.device(), a.device());
    let _w1 = online(&relay, &a, &d1).await;
    let _w2 = online(&relay, &a, &d2).await;
    let _w3 = online(&relay, &a, &d3).await;
    let b = Account::new();
    let b1 = b.device();
    let mut bw = relay.ws().await;
    assert_eq!(
        register_device(&mut bw, &b, &b1).await["code"],
        "too_many_peers"
    );
}

// The registry the binary keeps: per-PeerId limit, replacement, routing lookups.
#[clause("RCP-014-MUST-055", "RCP-014-MUST-057", "RCP-014-MUST-058")]
#[test]
fn the_registry_holds_eight_devices_per_peer_id() {
    let mut r: Registry<u32> = Registry::new();
    for n in 0..8u8 {
        assert!(
            r.register("p", DeviceSlot::Named([n; 32]), n.into(), n.into())
                .is_ok()
        );
    }
    assert_eq!(
        r.register("p", DeviceSlot::Unnamed, 99, 99),
        Err(RegistryError::TooManyDevices)
    );
    assert_eq!(r.sockets("p").count(), 8);
    assert_eq!(r.device("p", DeviceSlot::Named([3; 32])), Some(&3));
    assert_eq!(r.device("p", DeviceSlot::Named([9; 32])), None);
    assert!(r.remove("p", 3));
    assert_eq!(r.sockets("p").count(), 7);
    assert!(r.is_online("p"));
}

// In the relay profile the store-and-forward bounds are per account: frames queued for any
// device of a PeerId share one budget, and each device drains the account's frames and its
// own.
#[clause("RCP-014-MUST-065")]
#[test]
fn store_and_forward_is_budgeted_per_account() {
    let peer = PeerId([7; 32]);
    let devices = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let mut s = RelayMessageStore::new();
    // Many devices do not multiply the budget: 3 × 256 frames leave 256.
    for n in 0..3 * MAX_STORED_MESSAGES_PER_PEER {
        s.store_for(peer, Some(devices[n % 3]), format!("{n}"));
    }
    let left: usize = devices
        .iter()
        .map(|d| s.retrieve_for(&peer, Some(d)).len())
        .sum();
    assert_eq!(left, MAX_STORED_MESSAGES_PER_PEER);
    assert_eq!(s.total_bytes(), 0);

    // A device takes the account's frames and its own, not its siblings'.
    s.store_for(peer, None, "any".into());
    s.store_for(peer, Some(devices[0]), "d0".into());
    s.store_for(peer, Some(devices[1]), "d1".into());
    assert_eq!(s.retrieve_for(&peer, Some(&devices[0])), vec!["any", "d0"]);
    assert!(
        s.retrieve(&peer).is_empty(),
        "the unnamed device has no frames of its own"
    );
    assert_eq!(s.retrieve_for(&peer, Some(&devices[1])), vec!["d1"]);
    assert_eq!(s.recipients(), 0);
}

// A whole multi-device session (registration of two devices, routing to each, presence,
// a revocation, disconnect) leaves no device id in the relay's log at its default level.
#[clause("RCP-014-SHOULD-005")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_log_names_no_device() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let (a1, a2) = (a.device(), a.device());
    let b = Account::new();
    let b1 = b.device();
    let mut aw1 = online(&relay, &a, &a1).await;
    let mut aw2 = online(&relay, &a, &a2).await;
    let mut bw = online(&relay, &b, &b1).await;
    ws_send(&mut aw1, json!({"type": "watch", "peer_ids": [b.peer_id]})).await;
    ws_send(&mut bw, json!({"type": "watch", "peer_ids": [a.peer_id]})).await;
    ws_send(&mut bw, offer(&a.peer_id, Some(&a2.id()), "x")).await;
    let _ = ws_recv_type(&mut aw2, "rtc_offer", T).await;
    ws_send(&mut aw1, a.revoke_frame(&a2.dk.device_id())).await;
    let _ = ws_recv_type(&mut aw1, "revoked", T).await;
    let mut again = relay.ws().await;
    let _ = register_device(&mut again, &a, &a2).await;
    drop((aw1, aw2, bw, again));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let log = relay.log().to_ascii_lowercase();
    for id in [
        a1.id(),
        a2.id(),
        b1.id(),
        a.peer_id.clone(),
        b.peer_id.clone(),
    ] {
        assert!(!log.contains(&id), "the log names {id}:\n{log}");
    }
}

/// RCP-014-MUST-099: the signaling caps of RCP-001-MUST-074 are per account and a
/// frame is admitted once, before it is fanned out to the recipient's devices, so a
/// fan-out costs the sender what one frame costs. The relay admits a signal with
/// `RelayPolicy::admit_signal`, which knows only that the recipient has a device
/// online, not how many: sixty frames pass whatever the fan-out, the sixty-first is
/// refused. The binary is exercised the same way in
/// `crates/rtci-chat-relay-server/tests/multi_device.rs`
/// (`a_fanned_out_signal_counts_once_against_the_senders_budgets`).
#[clause("RCP-014-MUST-099", "RCP-001-MUST-074")]
#[test]
fn a_fanned_out_signal_is_admitted_once_against_the_senders_budgets() {
    use rtci_chat_relay_server::policy::{
        RelayPolicy, SIGNAL_PER_MINUTE, SignalReject, SignalingLimiter,
    };
    let policy = RelayPolicy::from_lookup(|_| None).unwrap();
    assert_eq!(policy.signal_per_minute, SIGNAL_PER_MINUTE);
    assert_eq!(SIGNAL_PER_MINUTE, 60);
    let limiter = SignalingLimiter::new(&policy);
    let sender = "aa".repeat(32);
    let recipient = "bb".repeat(32);
    // Each call is one frame of the sender's, whatever number of the recipient's devices
    // the relay copies it to afterwards.
    for i in 0..SIGNAL_PER_MINUTE {
        assert_eq!(
            policy.admit_signal(&limiter, &sender, &recipient, true, "rtc_offer", "sdp"),
            Ok(()),
            "frame {i}"
        );
    }
    assert_eq!(
        policy.admit_signal(&limiter, &sender, &recipient, true, "rtc_offer", "sdp"),
        Err(SignalReject::RateLimited)
    );
    // The budget is the sender account's: another account is not affected, and the
    // sender's frames to another recipient are (the per-minute budget is per sender).
    let other = "cc".repeat(32);
    assert_eq!(
        policy.admit_signal(&limiter, &other, &recipient, true, "rtc_offer", "sdp"),
        Ok(())
    );
    assert_eq!(
        policy.admit_signal(&limiter, &sender, &other, true, "rtc_offer", "sdp"),
        Err(SignalReject::RateLimited)
    );
}
