//! End-to-end tests of per-device registration on the relay binary (RCP-014 §8).
//!
//! Same harness as `signaling_only.rs`: each test starts its own `rtci-chat-relay` process
//! (signaling-only, loopback names) and talks to it over real WebSockets. Accounts sign
//! device certificates with their account key; devices answer the register challenge with
//! their device key over the device register message.

#![allow(dead_code)]

use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::{ED25519, IdentityKeyPair};
use rtci_chat_protocol::device::{sign_device_register, sign_device_revoke};
use rtci_chat_protocol::relay_auth::{RelayName, register_signable};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Relay {
    child: Child,
    port: u16,
    dir: PathBuf,
    /// The first `RELAY_PUBLIC_NAMES` entry, canonical, when the test set one.
    public_name: Option<String>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The port a relay started with `RELAY_PORT=0` bound, from the
/// `RTCI_CHAT_RELAY_LISTENING=<addr>` line it prints on stdout once it serves.
/// The rest of its stdout is read and dropped so the relay never blocks on a
/// full pipe.
async fn listening_port(stdout: ChildStdout) -> u16 {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut tx = Some(tx);
        let mut out = std::io::BufReader::new(stdout);
        let mut line = Vec::new();
        while out.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&line);
            if let Some(addr) = text.trim_end().strip_prefix("RTCI_CHAT_RELAY_LISTENING=")
                && let Some(tx) = tx.take()
            {
                let _ = tx.send(addr.to_owned());
            }
            line.clear();
        }
    });
    let addr = tokio::time::timeout(Duration::from_secs(30), rx)
        .await
        .expect("the relay did not report its listening address within 30 s")
        .expect("the relay exited before it reported its listening address");
    addr.parse::<std::net::SocketAddr>()
        .unwrap_or_else(|e| panic!("listening address {addr:?}: {e}"))
        .port()
}

impl Relay {
    /// Start a relay. Generous connection / identity budgets unless the
    /// test overrides them, since every client here shares 127.0.0.1.
    async fn start(envs: &[(&str, &str)]) -> Relay {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rtci-chat-relay-sig-test-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rtci-chat-relay"));
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RELAY_PORT", "0")
            .env("RELAY_KEY_FILE", dir.join("relay.key"))
            .env("RELAY_AUTHORITY_KEY_FILE", dir.join("relay-authority.cbor"))
            .env("RUST_LOG", "warn")
            .env("RELAY_CONN_PER_MINUTE", "1000")
            .env("RELAY_MAX_PEERS_PER_IP", "16")
            .env("RELAY_MAX_CONNS_PER_IP", "32")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let public_name = envs
            .iter()
            .find(|(k, _)| *k == "RELAY_PUBLIC_NAMES")
            .and_then(|(_, v)| v.split(',').map(str::trim).find(|e| !e.is_empty()))
            .map(|e| RelayName::from_config(e).unwrap().as_str().to_owned());
        let mut child = cmd.spawn().expect("spawn relay binary");
        let stdout = child.stdout.take().unwrap();
        // Built before the wait so that a relay that never reports is killed.
        let mut relay = Relay {
            child,
            port: 0,
            dir,
            public_name,
        };
        relay.port = listening_port(stdout).await;
        relay
    }

    /// The canonical name clients here sign for: the relay's public name when
    /// the test configured one, else the loopback address they dial.
    fn name(&self) -> String {
        self.public_name
            .clone()
            .unwrap_or_else(|| format!("127.0.0.1:{}", self.port))
    }

    async fn ws(&self) -> Ws {
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{}/ws", self.port))
            .await
            .expect("ws connect");
        ws
    }
}

struct Identity {
    key: ed25519_dalek::SigningKey,
    peer_id: String,
}

impl Identity {
    fn new() -> Identity {
        use sha2::{Digest, Sha256};
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let peer_id = hex::encode(Sha256::digest(key.verifying_key().to_bytes()));
        Identity { key, peer_id }
    }
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

/// Next JSON text frame, or `None` on close / timeout.
async fn recv(ws: &mut Ws, timeout_ms: u64) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return Some(serde_json::from_str(&t).unwrap()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

/// Next frame of `msg_type`, skipping others.
async fn recv_type(ws: &mut Ws, msg_type: &str, timeout_ms: u64) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        let v = recv(ws, left.as_millis() as u64).await?;
        if v["type"] == msg_type {
            return Some(v);
        }
    }
}

/// True when the server closes the socket within `timeout_ms`.
async fn closed_within(ws: &mut Ws, timeout_ms: u64) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, ws.next()).await {
            Err(_) => return false,
            Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// The canonical name of the relay a socket was opened to.
fn dialed(ws: &Ws) -> RelayName {
    match ws.get_ref() {
        MaybeTlsStream::Plain(tcp) => {
            RelayName::parse(&tcp.peer_addr().unwrap().to_string()).unwrap()
        }
        _ => panic!("plain TCP"),
    }
}

/// A RCP-001 §10.7 registration (no device id).
async fn register_legacy(ws: &mut Ws, id: &Identity) -> Value {
    send(ws, json!({"type": "register", "peer_id": id.peer_id})).await;
    let ch = recv_type(ws, "challenge", 3000).await.expect("challenge");
    let nonce: [u8; 32] = hex::decode(ch["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let relay = dialed(ws);
    use ed25519_dalek::Signer as _;
    let sig = id
        .key
        .sign(&register_signable(ED25519, &nonce, &relay, None));
    send(
        ws,
        json!({
            "type": "register", "peer_id": id.peer_id, "alg": ED25519,
            "pubkey": hex::encode(id.key.verifying_key().to_bytes()),
            "signature": hex::encode(sig.to_bytes()), "nonce": hex::encode(nonce),
            "relay": relay.as_str(),
        }),
    )
    .await;
    reply(ws).await
}

async fn reply(ws: &mut Ws) -> Value {
    loop {
        let v = recv(ws, 3000).await.expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

struct Account {
    ak: IdentityKeyPair,
    peer_id: String,
}

struct Device {
    dk: DeviceKeyPair,
    cert: DeviceCertificate,
}

impl Account {
    fn new() -> Self {
        let ak = IdentityKeyPair::generate();
        let peer_id = hex::encode(ak.peer_id());
        Self { ak, peer_id }
    }
    fn device(&self) -> Device {
        let dk = DeviceKeyPair::generate();
        let cert = DeviceCertificate::sign(&self.ak, &dk.public_key_bytes(), 1_796_346_000);
        Device { dk, cert }
    }
}

impl Device {
    fn id(&self) -> String {
        hex::encode(self.dk.device_id())
    }
}

/// A per-device registration (RCP-014 §8.1), with `cert` as given.
async fn register_device_with(ws: &mut Ws, a: &Account, d: &Device, cert: Value) -> Value {
    send(
        ws,
        json!({"type": "register", "peer_id": a.peer_id, "device_id": d.id()}),
    )
    .await;
    let ch = recv_type(ws, "challenge", 3000).await.expect("challenge");
    assert_eq!(ch["device_id"], d.id());
    let nonce: [u8; 32] = hex::decode(ch["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let relay = dialed(ws);
    let sig = sign_device_register(&d.dk, &a.ak.peer_id(), &nonce, &relay, None);
    send(
        ws,
        json!({
            "type": "register", "peer_id": a.peer_id, "device_id": d.id(), "alg": ED25519,
            "pubkey": hex::encode(d.dk.public_key_bytes()),
            "signature": hex::encode(sig), "nonce": hex::encode(nonce),
            "relay": relay.as_str(), "cert": cert,
        }),
    )
    .await;
    reply(ws).await
}

async fn register_device(ws: &mut Ws, a: &Account, d: &Device) -> Value {
    let cert = json!({
        "alg": d.cert.alg, "ak": hex::encode(d.cert.ak), "dk_alg": d.cert.dk_alg,
        "created": d.cert.created, "sig": hex::encode(d.cert.sig),
    });
    register_device_with(ws, a, d, cert).await
}

async fn online(relay: &Relay, a: &Account, d: &Device) -> Ws {
    let mut ws = relay.ws().await;
    let r = register_device(&mut ws, a, d).await;
    assert_eq!(r["type"], "registered", "{r}");
    ws
}

#[tokio::test]
async fn devices_register_and_signals_fan_out_or_target_one_device() {
    let relay = Relay::start(&[]).await;
    let q = Account::new();
    let (q1, q2) = (q.device(), q.device());
    let mut w1 = online(&relay, &q, &q1).await;
    let mut w2 = online(&relay, &q, &q2).await;
    let p = Account::new();
    let p1 = p.device();
    let mut pw = online(&relay, &p, &p1).await;

    // No to_device: both devices.
    send(
        &mut pw,
        json!({"type": "rtc_offer", "to": q.peer_id, "payload": "all"}),
    )
    .await;
    for w in [&mut w1, &mut w2] {
        let got = recv_type(w, "rtc_offer", 3000).await.expect("fan-out");
        assert_eq!(got["from"], p.peer_id);
        assert_eq!(got["from_device"], p1.id());
    }
    // to_device: that one only.
    send(
        &mut pw,
        json!({"type": "rtc_ice", "to": q.peer_id, "to_device": q1.id(), "payload": "one"}),
    )
    .await;
    assert_eq!(
        recv_type(&mut w1, "rtc_ice", 3000).await.unwrap()["payload"],
        "one"
    );
    assert!(recv_type(&mut w2, "rtc_ice", 300).await.is_none());

    // The answer comes back from the device that sent it.
    send(
        &mut w2,
        json!({"type": "rtc_answer", "to": p.peer_id, "payload": "ans", "from_device": q1.id()}),
    )
    .await;
    let got = recv_type(&mut pw, "rtc_answer", 3000).await.unwrap();
    assert_eq!(got["from_device"], q2.id());
}

#[tokio::test]
async fn bad_certificates_are_refused_and_legacy_register_still_works() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let d = a.device();
    // A certificate whose signature does not verify.
    let mut sig = d.cert.sig;
    sig[5] ^= 0x80;
    let mut ws = relay.ws().await;
    let r = register_device_with(
        &mut ws,
        &a,
        &d,
        json!({"alg": 1, "ak": hex::encode(d.cert.ak), "dk_alg": 1, "created": d.cert.created, "sig": hex::encode(sig)}),
    )
    .await;
    assert_eq!(r["code"], "register_failed", "{r}");
    // A certificate from another account key.
    let other = Account::new();
    let c = DeviceCertificate::sign(&other.ak, &d.dk.public_key_bytes(), 5);
    let mut ws = relay.ws().await;
    let r = register_device_with(
        &mut ws,
        &a,
        &d,
        json!({"alg": c.alg, "ak": hex::encode(c.ak), "dk_alg": c.dk_alg, "created": c.created, "sig": hex::encode(c.sig)}),
    )
    .await;
    assert_eq!(r["code"], "register_failed", "{r}");

    // A client of an earlier revision registers as before.
    let legacy = Identity::new();
    let mut lw = relay.ws().await;
    let r = register_legacy(&mut lw, &legacy).await;
    assert_eq!(r["type"], "registered", "{r}");
    assert!(r.get("device_id").is_none());
}

#[tokio::test]
async fn ninth_device_is_refused() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(online(&relay, &a, &a.device()).await);
    }
    let mut ws = relay.ws().await;
    let r = register_device(&mut ws, &a, &a.device()).await;
    assert_eq!(r["code"], "register_failed", "{r}");
    // Freeing one makes room.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &a.device()).await["type"],
        "registered"
    );
}

#[tokio::test]
async fn revoking_a_device_closes_it_and_keeps_it_out() {
    let relay = Relay::start(&[]).await;
    let a = Account::new();
    let (d1, d2) = (a.device(), a.device());
    let mut w1 = online(&relay, &a, &d1).await;
    let mut w2 = online(&relay, &a, &d2).await;
    let id2 = d2.dk.device_id();
    send(
        &mut w1,
        json!({
            "type": "device_revoke", "peer_id": a.peer_id, "device_id": d2.id(),
            "signature": hex::encode(sign_device_revoke(&a.ak, &id2)),
        }),
    )
    .await;
    let r = recv_type(&mut w1, "revoked", 3000).await.expect("revoked");
    assert_eq!(r["device_id"], d2.id());
    assert!(closed_within(&mut w2, 3000).await);
    let mut ws = relay.ws().await;
    assert_eq!(
        register_device(&mut ws, &a, &d2).await["code"],
        "device_revoked"
    );

    // A socket registered without a device id cannot revoke: it holds no certificate.
    let mut lw = relay.ws().await;
    let legacy = Identity::new();
    assert_eq!(
        register_legacy(&mut lw, &legacy).await["type"],
        "registered"
    );
    send(
        &mut lw,
        json!({"type": "device_revoke", "peer_id": legacy.peer_id, "device_id": d1.id(), "signature": "00"}),
    )
    .await;
    assert_eq!(
        recv_type(&mut lw, "error", 3000).await.unwrap()["code"],
        "revoke_failed"
    );
}

#[tokio::test]
async fn presence_carries_the_device_ids() {
    let relay = Relay::start(&[]).await;
    let x = Account::new();
    let (x1, x2) = (x.device(), x.device());
    let w = Account::new();
    let w1 = w.device();
    let mut xw1 = online(&relay, &x, &x1).await;
    let mut ww = online(&relay, &w, &w1).await;
    send(&mut xw1, json!({"type": "watch", "peer_ids": [w.peer_id]})).await;
    send(&mut ww, json!({"type": "watch", "peer_ids": [x.peer_id]})).await;
    let p = recv_type(&mut ww, "presence", 3000).await.unwrap();
    assert_eq!(p["devices"], json!([x1.id()]));
    let xw2 = online(&relay, &x, &x2).await;
    let p = recv_type(&mut ww, "presence", 3000).await.unwrap();
    assert_eq!(p["devices"].as_array().unwrap().len(), 2);
    drop(xw2);
    let p = recv_type(&mut ww, "presence", 3000).await.unwrap();
    assert_eq!(p["devices"], json!([x1.id()]));
    drop(xw1);
    let p = recv_type(&mut ww, "presence", 3000).await.unwrap();
    assert_eq!(p["online"], false);
}

/// RCP-014-MUST-099: the signaling caps of RCP-001-MUST-074 are per account, and a
/// frame without `to_device` that fans out to every device of the recipient counts
/// once against each budget, not once per copy. Three devices of one account each
/// receive all sixty offers a contact may send in a minute; the sixty-first is
/// refused, as it would be with one device.
#[tokio::test]
async fn a_fanned_out_signal_counts_once_against_the_senders_budgets() {
    let relay = Relay::start(&[]).await;
    let q = Account::new();
    let (q1, q2, q3) = (q.device(), q.device(), q.device());
    let mut w1 = online(&relay, &q, &q1).await;
    let mut w2 = online(&relay, &q, &q2).await;
    let mut w3 = online(&relay, &q, &q3).await;
    let p = Account::new();
    let p1 = p.device();
    let mut pw = online(&relay, &p, &p1).await;

    // Sixty offers, each to all three devices: 180 copies, 60 against the budget.
    for i in 0..60u32 {
        send(
            &mut pw,
            json!({"type": "rtc_offer", "to": q.peer_id, "payload": format!("offer-{i}")}),
        )
        .await;
    }
    for w in [&mut w1, &mut w2, &mut w3] {
        for i in 0..60u32 {
            let got = recv_type(w, "rtc_offer", 5000).await.expect("fan-out copy");
            assert_eq!(got["payload"], format!("offer-{i}"));
            assert_eq!(got["from"], p.peer_id);
        }
    }
    // Nothing was refused so far.
    assert!(recv_type(&mut pw, "error", 300).await.is_none());

    // The sixty-first in the minute: the per-sender budget (60/min) is spent; the
    // fan-out did not spend it three times over, or the twenty-first would have been
    // the one refused.
    send(
        &mut pw,
        json!({"type": "rtc_offer", "to": q.peer_id, "payload": "offer-60"}),
    )
    .await;
    let e = recv_type(&mut pw, "error", 3000)
        .await
        .expect("the 61st is refused");
    assert_eq!(e["code"], "rate_limited", "{e}");
    for w in [&mut w1, &mut w2, &mut w3] {
        assert!(recv_type(w, "rtc_offer", 300).await.is_none());
    }
}
