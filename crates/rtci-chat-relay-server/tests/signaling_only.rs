//! End-to-end tests of the relay binary's operating profiles.
//!
//! Each test starts its own `rtci-chat-relay` process with an isolated key
//! directory, talks to it over real WebSockets and HTTP, and kills it on drop.
//! The relay binds `RELAY_PORT=0` itself and the test reads the port from the
//! `RTCI_CHAT_RELAY_LISTENING=<addr>` line it prints once it serves: a port
//! picked by the test and bound later by the relay could be taken in between
//! by another test's relay. The default profile is signaling-only; tests that
//! need the relay profile pass `SIGNALING_ONLY=0`.
//!
//! No `RELAY_PUBLIC_NAMES` is set unless a test sets it, so a relay here
//! serves loopback names: clients sign their register answer for
//! `127.0.0.1:<port>`, the name they dialed (RCP-001 §10.7). A test that sets
//! it gives the relay a public name, as a relay behind a TLS proxy has, and
//! its clients sign for that name ([`Relay::name`]).

use rtci_chat_protocol::relay_auth::{
    PeersAuthorization, PeersRequest, RelayName, register_signable,
};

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

fn http_client() -> reqwest::Client {
    // reqwest is built without a bundled rustls provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::new()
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

    fn http(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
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

/// Run the challenge-response registration, signed for the address the
/// socket dialed; returns the `registered` frame or the error frame.
async fn register(ws: &mut Ws, id: &Identity) -> Value {
    let name = dialed(ws);
    register_for(ws, id, &name).await
}

/// [`register`], signed for `relay_name`.
async fn register_for(ws: &mut Ws, id: &Identity, relay_name: &str) -> Value {
    send(ws, json!({"type": "register", "peer_id": id.peer_id})).await;
    let ch = recv_type(ws, "challenge", 3000).await.expect("challenge");
    let answer = signed_register(id, ch["nonce"].as_str().unwrap(), relay_name);
    send(ws, answer).await;
    loop {
        let v = recv(ws, 3000).await.expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

async fn registered_peer(relay: &Relay) -> (Ws, Identity) {
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let r = register_for(&mut ws, &id, &relay.name()).await;
    assert_eq!(r["type"], "registered", "{r}");
    (ws, id)
}

#[tokio::test]
async fn registered_announces_signaling_only_profile_and_relays_sdp() {
    let relay = Relay::start(&[]).await;
    let (mut a, ida) = registered_peer(&relay).await;
    let (mut b, idb) = registered_peer(&relay).await;

    send(
        &mut a,
        json!({"type": "rtc_offer", "to": idb.peer_id, "payload": "v=0 offer"}),
    )
    .await;
    let got = recv_type(&mut b, "rtc_offer", 3000).await.expect("offer");
    assert_eq!(got["from"], ida.peer_id);
    assert_eq!(got["payload"], "v=0 offer");

    send(
        &mut b,
        json!({"type": "rtc_answer", "to": ida.peer_id, "payload": "v=0 answer"}),
    )
    .await;
    let got = recv_type(&mut a, "rtc_answer", 3000).await.expect("answer");
    assert_eq!(got["from"], idb.peer_id);

    // A fresh registration reports the profile.
    let mut c = relay.ws().await;
    let r = register(&mut c, &Identity::new()).await;
    assert_eq!(r["profile"], "signaling-only");
}

#[tokio::test]
async fn content_frames_are_refused() {
    let relay = Relay::start(&[]).await;
    let (mut a, _) = registered_peer(&relay).await;
    let (_b, idb) = registered_peer(&relay).await;
    for t in ["message", "gossip", "something_else"] {
        send(
            &mut a,
            json!({"type": t, "to": idb.peer_id, "payload": "00", "token": "00"}),
        )
        .await;
        let e = recv_type(&mut a, "error", 3000).await.expect("error");
        assert_eq!(e["code"], "signaling_only", "{t}: {e}");
    }
}

#[tokio::test]
async fn binary_frames_close_the_socket() {
    let relay = Relay::start(&[]).await;
    let (mut a, _) = registered_peer(&relay).await;
    a.send(Message::Binary(vec![0u8; 512].into()))
        .await
        .unwrap();
    assert!(
        closed_within(&mut a, 3000).await,
        "onion cell must close the socket"
    );
}

#[tokio::test]
async fn oversize_frames_close_the_socket() {
    let relay = Relay::start(&[]).await;
    let (mut a, idb) = registered_peer(&relay).await;
    let big = "x".repeat(33 * 1024);
    send(
        &mut a,
        json!({"type": "rtc_offer", "to": idb.peer_id, "payload": big}),
    )
    .await;
    assert!(closed_within(&mut a, 3000).await, "32 KiB frame cap");
}

#[tokio::test]
async fn signaling_payload_caps() {
    let relay = Relay::start(&[]).await;
    let (mut a, _) = registered_peer(&relay).await;
    let (mut b, idb) = registered_peer(&relay).await;
    send(
        &mut a,
        json!({"type": "rtc_offer", "to": idb.peer_id, "payload": "o".repeat(16 * 1024 + 1)}),
    )
    .await;
    let e = recv_type(&mut a, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "payload_too_large");
    send(
        &mut a,
        json!({"type": "rtc_ice", "to": idb.peer_id, "payload": "i".repeat(2 * 1024 + 1)}),
    )
    .await;
    let e = recv_type(&mut a, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "payload_too_large");
    // Nothing reached B.
    assert!(recv_type(&mut b, "rtc_offer", 300).await.is_none());
    assert!(recv_type(&mut b, "rtc_ice", 100).await.is_none());
}

#[tokio::test]
async fn signaling_to_offline_peer_is_never_queued() {
    let relay = Relay::start(&[]).await;
    let (mut a, _) = registered_peer(&relay).await;
    let offline = Identity::new();
    send(
        &mut a,
        json!({"type": "rtc_offer", "to": offline.peer_id, "payload": "x"}),
    )
    .await;
    let e = recv_type(&mut a, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "peer_offline");
    assert_eq!(e["peer_id"], offline.peer_id);
    // The peer comes online later and receives nothing.
    let mut late = relay.ws().await;
    assert_eq!(register(&mut late, &offline).await["type"], "registered");
    assert!(recv_type(&mut late, "rtc_offer", 500).await.is_none());
}

#[tokio::test]
async fn per_sender_signaling_rate_limit() {
    let relay = Relay::start(&[]).await;
    let (mut a, _) = registered_peer(&relay).await;
    let (_b, idb) = registered_peer(&relay).await;
    for _ in 0..61 {
        send(
            &mut a,
            json!({"type": "rtc_ice", "to": idb.peer_id, "payload": "c"}),
        )
        .await;
    }
    let e = recv_type(&mut a, "error", 3000)
        .await
        .expect("rate limit error");
    assert_eq!(e["code"], "rate_limited", "{e}");
}

#[tokio::test]
async fn unregistered_socket_may_only_register_and_is_closed_on_deadline() {
    let relay = Relay::start(&[("RELAY_REGISTER_TIMEOUT_SECS", "1")]).await;
    let (_b, idb) = registered_peer(&relay).await;
    let mut anon = relay.ws().await;
    send(
        &mut anon,
        json!({"type": "rtc_offer", "to": idb.peer_id, "payload": "x"}),
    )
    .await;
    let e = recv_type(&mut anon, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "not_registered");
    send(
        &mut anon,
        json!({"type": "watch", "peer_ids": [idb.peer_id]}),
    )
    .await;
    let e = recv_type(&mut anon, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "not_registered");
    // ping is allowed before registration
    send(&mut anon, json!({"type": "ping", "ts": 7})).await;
    let p = recv_type(&mut anon, "pong", 3000).await.unwrap();
    assert_eq!(p["ts"], 7);
    assert!(closed_within(&mut anon, 3000).await, "register deadline");
}

#[tokio::test]
async fn presence_push_is_mutual_only() {
    let relay = Relay::start(&[]).await;
    let (mut a, ida) = registered_peer(&relay).await;
    let (mut b, idb) = registered_peer(&relay).await;
    let (mut c, _idc) = registered_peer(&relay).await;

    // A watches B: not mutual, nobody hears anything.
    send(&mut a, json!({"type": "watch", "peer_ids": [idb.peer_id]})).await;
    assert!(recv_type(&mut a, "presence", 300).await.is_none());
    // B watches A: both learn the other is online.
    send(&mut b, json!({"type": "watch", "peer_ids": [ida.peer_id]})).await;
    let pb = recv_type(&mut b, "presence", 3000).await.unwrap();
    assert_eq!(pb["peer_id"], ida.peer_id);
    assert_eq!(pb["online"], true);
    let pa = recv_type(&mut a, "presence", 3000).await.unwrap();
    assert_eq!(pa["peer_id"], idb.peer_id);
    assert_eq!(pa["online"], true);

    // C, a stranger, watches A and learns nothing.
    send(&mut c, json!({"type": "watch", "peer_ids": [ida.peer_id]})).await;
    assert!(recv_type(&mut c, "presence", 300).await.is_none());

    // B leaves: A is told.
    b.close(None).await.unwrap();
    let gone = recv_type(&mut a, "presence", 3000).await.unwrap();
    assert_eq!(gone["peer_id"], idb.peer_id);
    assert_eq!(gone["online"], false);

    // B comes back on a new socket and re-watches: A hears it online again.
    let mut b2 = relay.ws().await;
    assert_eq!(register(&mut b2, &idb).await["type"], "registered");
    send(&mut b2, json!({"type": "watch", "peer_ids": [ida.peer_id]})).await;
    let back = recv_type(&mut a, "presence", 3000).await.unwrap();
    assert_eq!(back["online"], true);
    assert!(recv_type(&mut c, "presence", 200).await.is_none());
}

#[tokio::test]
async fn reconnect_overlap_keeps_the_newer_socket_routable() {
    let relay = Relay::start(&[]).await;
    let (mut a1, ida) = registered_peer(&relay).await;
    let mut a2 = relay.ws().await;
    assert_eq!(register(&mut a2, &ida).await["type"], "registered");
    // The older socket closes after the newer one registered.
    a1.close(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut b, _) = registered_peer(&relay).await;
    send(
        &mut b,
        json!({"type": "rtc_offer", "to": ida.peer_id, "payload": "still here"}),
    )
    .await;
    let got = recv_type(&mut a2, "rtc_offer", 3000)
        .await
        .expect("routed to newer socket");
    assert_eq!(got["payload"], "still here");
}

/// The canonical name of the relay a socket was opened to: what its client
/// dialed.
fn dialed(ws: &Ws) -> String {
    match ws.get_ref() {
        MaybeTlsStream::Plain(tcp) => tcp.peer_addr().unwrap().to_string(),
        _ => panic!("a plain TCP socket"),
    }
}

/// A `register` answer: the credentials a client that dialed `relay_name`
/// sends for `nonce_hex` (RCP-001 §10.7).
fn signed_register(id: &Identity, nonce_hex: &str, relay_name: &str) -> Value {
    use ed25519_dalek::Signer;
    let nonce: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
    let relay = RelayName::parse(relay_name).unwrap();
    let sig = id.key.sign(&register_signable(
        rtci_chat_crypto::ED25519,
        &nonce,
        &relay,
        None,
    ));
    json!({
        "type": "register",
        "peer_id": id.peer_id,
        "alg": rtci_chat_crypto::ED25519,
        "pubkey": hex::encode(id.key.verifying_key().to_bytes()),
        "signature": hex::encode(sig.to_bytes()),
        "nonce": nonce_hex,
        "relay": relay_name,
    })
}

/// The reply to a credentialed `register`: `registered` or `error`.
async fn register_reply(ws: &mut Ws) -> Value {
    loop {
        let v = recv(ws, 3000).await.expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

async fn challenge_nonce(ws: &mut Ws, peer_id: &str) -> String {
    send(ws, json!({"type": "register", "peer_id": peer_id})).await;
    let ch = recv_type(ws, "challenge", 3000).await.expect("challenge");
    ch["nonce"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_captured_register_answer_cannot_be_replayed() {
    let relay = Relay::start(&[]).await;
    let p = Identity::new();

    // P registers on connection 1. Whoever sees this frame (a relay P used,
    // or anyone on the path) holds a (pubkey, signature, nonce) triple.
    let mut c1 = relay.ws().await;
    let nonce = challenge_nonce(&mut c1, &p.peer_id).await;
    let captured = signed_register(&p, &nonce, &relay.name());
    send(&mut c1, captured.clone()).await;
    assert_eq!(register_reply(&mut c1).await["type"], "registered");

    // Connection 2 has no key. It replays the triple without asking for a
    // challenge at all.
    let mut c2 = relay.ws().await;
    send(&mut c2, captured.clone()).await;
    let r = register_reply(&mut c2).await;
    assert_eq!(r["type"], "error", "replay without a challenge: {r}");
    assert_eq!(r["code"], "register_failed", "{r}");
    // The refusal carries no challenge to try next.
    assert!(recv_type(&mut c2, "challenge", 300).await.is_none());

    // Connection 3 asks for its own challenge first and then replays.
    let mut c3 = relay.ws().await;
    let fresh = challenge_nonce(&mut c3, &p.peer_id).await;
    assert_ne!(fresh, nonce, "every socket gets its own nonce");
    send(&mut c3, captured.clone()).await;
    let r = register_reply(&mut c3).await;
    assert_eq!(r["type"], "error", "replay against another challenge: {r}");
    assert_eq!(r["code"], "register_failed", "{r}");

    // P's own socket cannot be made to accept its triple a second time
    // either (a second register of the same id on a registered socket is a
    // no-op, not an answer), and P is still the one who gets P's signaling.
    let (mut b, idb) = registered_peer(&relay).await;
    send(
        &mut b,
        json!({"type": "rtc_offer", "to": p.peer_id, "payload": "for the real P"}),
    )
    .await;
    let got = recv_type(&mut c1, "rtc_offer", 3000)
        .await
        .expect("P keeps its registration");
    assert_eq!(got["from"], idb.peer_id);
    assert!(recv_type(&mut c2, "rtc_offer", 300).await.is_none());
    assert!(recv_type(&mut c3, "rtc_offer", 100).await.is_none());

    // The replaying sockets are not registered: they may not signal as P.
    send(
        &mut c3,
        json!({"type": "rtc_offer", "to": idb.peer_id, "payload": "from a fake P"}),
    )
    .await;
    let e = recv_type(&mut c3, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "not_registered");
    assert!(recv_type(&mut b, "rtc_offer", 300).await.is_none());
}

#[tokio::test]
async fn a_challenge_is_answered_once_and_only_with_its_own_nonce() {
    let relay = Relay::start(&[]).await;

    // A wrong signature spends the challenge: the right one, sent next for
    // the same nonce, is refused, and a new plain register gets a new nonce.
    // (Four register frames: the most one socket may send.)
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let mut bad = signed_register(&id, &nonce, &relay.name());
    bad["signature"] = json!(hex::encode([0u8; 64]));
    send(&mut ws, bad.clone()).await;
    assert_eq!(register_reply(&mut ws).await["code"], "register_failed");
    send(&mut ws, signed_register(&id, &nonce, &relay.name())).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");
    let again = challenge_nonce(&mut ws, &id.peer_id).await;
    assert_ne!(again, nonce);

    // After a refusal, asking again and answering the new nonce registers.
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let mut bad = signed_register(&id, &nonce, &relay.name());
    bad["signature"] = json!(hex::encode([0u8; 64]));
    send(&mut ws, bad).await;
    assert_eq!(register_reply(&mut ws).await["code"], "register_failed");
    let again = challenge_nonce(&mut ws, &id.peer_id).await;
    assert_ne!(again, nonce);
    send(&mut ws, signed_register(&id, &again, &relay.name())).await;
    assert_eq!(register_reply(&mut ws).await["type"], "registered");

    // A nonce the client made up, validly signed, is refused.
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let _ = challenge_nonce(&mut ws, &id.peer_id).await;
    send(
        &mut ws,
        signed_register(&id, &hex::encode([0x5a; 32]), &relay.name()),
    )
    .await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");
}

#[tokio::test]
async fn two_plain_registers_before_the_answer_still_register() {
    // The legacy PWA sends a second plain `register` on boot and answers
    // every challenge it is sent. Both challenges carry one nonce; the first
    // answer registers and the second is a no-op.
    let relay = Relay::start(&[]).await;
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let n1 = challenge_nonce(&mut ws, &id.peer_id).await;
    let n2 = challenge_nonce(&mut ws, &id.peer_id).await;
    assert_eq!(n1, n2);
    send(&mut ws, signed_register(&id, &n1, &relay.name())).await;
    send(&mut ws, signed_register(&id, &n2, &relay.name())).await;
    assert_eq!(register_reply(&mut ws).await["type"], "registered");
    // No error follows for the second answer.
    assert!(recv_type(&mut ws, "error", 300).await.is_none());
}

#[tokio::test]
async fn per_ip_connection_and_identity_caps() {
    let relay = Relay::start(&[
        ("RELAY_MAX_CONNS_PER_IP", "2"),
        ("RELAY_MAX_PEERS_PER_IP", "1"),
    ])
    .await;
    let mut s1 = relay.ws().await;
    let _s2 = relay.ws().await;
    let third = connect_async(format!("ws://127.0.0.1:{}/ws", relay.port)).await;
    assert!(
        third.is_err(),
        "third concurrent socket from one IP is refused"
    );

    assert_eq!(
        register(&mut s1, &Identity::new()).await["type"],
        "registered"
    );
    let mut s2 = _s2;
    let r = register(&mut s2, &Identity::new()).await;
    assert_eq!(r["code"], "too_many_peers", "{r}");

    // Closing a socket frees its slot.
    s1.close(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        connect_async(format!("ws://127.0.0.1:{}/ws", relay.port))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn relay_endpoints_are_absent_and_turn_is_never_minted() {
    let relay = Relay::start(&[
        ("TURN_SECRET", "would-be-secret"),
        ("TURN_DOMAIN", "turn.example"),
        // A `turn:` entry here is a configuration error since production-readiness S6 (the
        // relay refuses to start); the served list is STUN_URIS as given.
        ("STUN_URIS", "stun:stun.example:3478"),
    ])
    .await;
    let (_a, _) = registered_peer(&relay).await;
    let http = http_client();
    for path in ["/tokens/issue", "/telemetry", "/endorse", "/directory/push"] {
        let r = http.post(relay.http(path)).body("x").send().await.unwrap();
        assert_eq!(r.status(), 404, "{path}");
    }
    let r = http.get(relay.http("/federation/v1")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let creds: Value = http
        .get(relay.http("/turn-credentials"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(creds["uris"], json!(["stun:stun.example:3478"]));
    assert_eq!(creds["credential"], "");
    assert_eq!(creds["profile"], "signaling-only");
    let boot: Value = http
        .get(relay.http("/bootstrap?exclude=x"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(boot, json!([]), "no online PeerIds for strangers");
    let r = http.get(relay.http("/directory")).send().await.unwrap();
    assert_eq!(r.status(), 200, "directory stays readable");
    assert!(
        !relay.dir.join("relay-authority.cbor").exists(),
        "no token authority state is written"
    );
}

// ---- relay profile: the default-build security fixes still apply ----------

#[tokio::test]
async fn relay_profile_requires_registration_for_content_frames() {
    let relay = Relay::start(&[("SIGNALING_ONLY", "0")]).await;
    let (_b, idb) = registered_peer(&relay).await;
    let mut anon = relay.ws().await;
    for t in ["message", "gossip"] {
        send(
            &mut anon,
            json!({"type": t, "to": idb.peer_id, "payload": "00", "token": "00"}),
        )
        .await;
        let e = recv_type(&mut anon, "error", 3000).await.unwrap();
        assert_eq!(e["code"], "not_registered", "{t}");
    }
    anon.send(Message::Binary(vec![0u8; 512].into()))
        .await
        .unwrap();
    let e = recv_type(&mut anon, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "not_registered");
    let r = register(&mut anon, &Identity::new()).await;
    assert_eq!(r["profile"], "relay");
}

#[tokio::test]
async fn relay_profile_bounds_token_issuance() {
    let relay = Relay::start(&[("SIGNALING_ONLY", "0")]).await;
    let http = http_client();
    // Over-cap batch: 1025 elements (contents are irrelevant, the count is
    // checked before any element is parsed).
    #[derive(serde::Serialize)]
    struct Req {
        ed25519_pubkey_hex: String,
        ed25519_sig_hex: String,
        challenge_nonce_hex: String,
        blinded_bytes_list: Vec<serde_bytes::ByteBuf>,
    }
    let req = Req {
        ed25519_pubkey_hex: String::new(),
        ed25519_sig_hex: String::new(),
        challenge_nonce_hex: String::new(),
        blinded_bytes_list: vec![serde_bytes::ByteBuf::from(vec![0u8; 32]); 1025],
    };
    let mut body = Vec::new();
    ciborium::into_writer(&req, &mut body).unwrap();
    let r = http
        .post(relay.http("/tokens/issue"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // Per-IP request budget: 10 per minute.
    let mut statuses = Vec::new();
    for _ in 0..12 {
        let r = http
            .post(relay.http("/tokens/issue"))
            .body("junk")
            .send()
            .await
            .unwrap();
        statuses.push(r.status().as_u16());
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    assert!(
        relay.dir.join("relay-authority.cbor").exists(),
        "relay profile keeps its token authority"
    );
}

/// The largest envelope (the 16384-byte bucket, RCP-001 §3.6) goes through a relay-profile
/// relay whole: its `message` frame is the envelope in hex (32768 characters) in JSON, about
/// 33 KB, which the relay profile's 131072-byte WebSocket cap (RCP-001 §10.6) takes with
/// room to spare. A signaling-only relay (32768 bytes) carries no envelope at all
/// (RCP-001-MUST-071), so its smaller cap never meets one.
#[tokio::test]
async fn relay_profile_carries_a_largest_bucket_envelope_whole() {
    use voprf::{EvaluationElement, OprfClient, Ristretto255};
    let relay = Relay::start(&[("SIGNALING_ONLY", "0")]).await;
    let (mut a, ida) = registered_peer(&relay).await;
    let (mut b, idb) = registered_peer(&relay).await;

    // One Privacy Pass token for A (RCP-001 §10.2): blind, issue, finalize.
    let nonce: [u8; 32] = rand::random();
    let blind = OprfClient::<Ristretto255>::blind(&nonce, &mut rand::rngs::OsRng).unwrap();
    let challenge: [u8; 32] = rand::random();
    use ed25519_dalek::Signer as _;
    #[derive(serde::Serialize)]
    struct Req {
        ed25519_pubkey_hex: String,
        ed25519_sig_hex: String,
        challenge_nonce_hex: String,
        blinded_bytes_list: Vec<serde_bytes::ByteBuf>,
    }
    let req = Req {
        ed25519_pubkey_hex: hex::encode(ida.key.verifying_key().to_bytes()),
        ed25519_sig_hex: hex::encode(ida.key.sign(&challenge).to_bytes()),
        challenge_nonce_hex: hex::encode(challenge),
        blinded_bytes_list: vec![serde_bytes::ByteBuf::from(
            blind.message.serialize().to_vec(),
        )],
    };
    let mut body = Vec::new();
    ciborium::into_writer(&req, &mut body).unwrap();
    let r = http_client()
        .post(relay.http("/tokens/issue"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    #[derive(serde::Deserialize)]
    struct Resp {
        #[serde(with = "serde_bytes")]
        epoch_id: Vec<u8>,
        evaluated: Vec<serde_bytes::ByteBuf>,
    }
    let resp: Resp = ciborium::from_reader(r.bytes().await.unwrap().as_ref()).unwrap();
    let evaluated = EvaluationElement::<Ristretto255>::deserialize(&resp.evaluated[0]).unwrap();
    let output = blind.state.finalize(&nonce, &evaluated).unwrap();
    let token = rtci_chat_relay::tokens::Token {
        epoch_id: resp.epoch_id.as_slice().try_into().unwrap(),
        nonce: nonce.to_vec(),
        evaluation: output.to_vec(),
    };
    let mut token_cbor = Vec::new();
    ciborium::into_writer(&token, &mut token_cbor).unwrap();

    // A 16384-byte envelope (its bytes are opaque to the relay).
    let envelope: Vec<u8> = (0..16384u32).map(|i| (i * 7 + 3) as u8).collect();
    let frame = json!({
        "type": "message",
        "to": idb.peer_id,
        "payload": hex::encode(&envelope),
        "token": hex::encode(&token_cbor),
    });
    assert!(
        frame.to_string().len() > 32 * 1024,
        "over the signaling-only cap"
    );
    send(&mut a, frame).await;
    let got = recv_type(&mut b, "message", 5000)
        .await
        .expect("the message frame");
    assert_eq!(
        hex::decode(got["payload"].as_str().unwrap()).unwrap(),
        envelope,
        "the envelope arrived whole"
    );
    assert!(
        !closed_within(&mut a, 500).await,
        "the sender's socket stays open"
    );
}

#[tokio::test]
async fn relay_profile_frame_cap() {
    let relay = Relay::start(&[("SIGNALING_ONLY", "0")]).await;
    let (mut a, _) = registered_peer(&relay).await;
    let big = "x".repeat(129 * 1024);
    send(&mut a, json!({"type": "gossip", "payload": big})).await;
    assert!(closed_within(&mut a, 3000).await, "128 KiB frame cap");
}

// ---- RCP-001 §10.7: a register answer is valid at one relay only ----------

/// The attack: the victim connects to relay E. E opens its own socket to
/// relay R as the victim, takes R's nonce, hands it to the victim as its own
/// challenge and presents the victim's answer at R. The victim signed for E.
#[tokio::test]
async fn an_answer_signed_for_another_relay_does_not_register_here() {
    // R knows its own name; E is any other relay.
    let r = Relay::start(&[("RELAY_PUBLIC_NAMES", "relay-r.example")]).await;
    let e = Relay::start(&[]).await;
    let victim = Identity::new();

    // E's socket to R, claiming the victim's PeerId.
    let mut at_r = r.ws().await;
    let nonce_of_r = challenge_nonce(&mut at_r, &victim.peer_id).await;

    // The victim answers what it takes for E's challenge: R's nonce, signed
    // for the relay it dialed.
    let answer_for_e = signed_register(&victim, &nonce_of_r, &e.name());

    // Presented at R as it was made.
    send(&mut at_r, answer_for_e.clone()).await;
    let reply = register_reply(&mut at_r).await;
    assert_eq!(reply["type"], "error", "{reply}");
    assert_eq!(reply["code"], "register_failed", "{reply}");

    // Presented at R with the unsigned `relay` field rewritten to R's name.
    let mut at_r = r.ws().await;
    let nonce_of_r = challenge_nonce(&mut at_r, &victim.peer_id).await;
    let mut rewritten = signed_register(&victim, &nonce_of_r, &e.name());
    rewritten["relay"] = json!(r.name());
    send(&mut at_r, rewritten).await;
    let reply = register_reply(&mut at_r).await;
    assert_eq!(reply["code"], "register_failed", "{reply}");

    // E is not registered as the victim at R: signaling for the victim does
    // not reach E's socket, and that socket may not signal.
    let (mut other, _) = registered_peer(&r).await;
    send(
        &mut other,
        json!({"type": "rtc_offer", "to": victim.peer_id, "payload": "for the victim"}),
    )
    .await;
    let err = recv_type(&mut other, "error", 3000).await.unwrap();
    assert_eq!(err["code"], "peer_offline", "{err}");
    assert!(recv_type(&mut at_r, "rtc_offer", 300).await.is_none());

    // The victim itself, dialing R, registers.
    let mut own = r.ws().await;
    assert_eq!(
        register_for(&mut own, &victim, &r.name()).await["type"],
        "registered"
    );
}

#[tokio::test]
async fn a_signature_over_the_bare_nonce_or_without_a_relay_name_is_refused() {
    use ed25519_dalek::Signer;
    let relay = Relay::start(&[]).await;
    let id = Identity::new();

    // What clients sent before RCP-001 v0.17: the nonce itself, signed.
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let bare = id.key.sign(&hex::decode(&nonce).unwrap());
    let mut old_style = signed_register(&id, &nonce, &relay.name());
    old_style["signature"] = json!(hex::encode(bare.to_bytes()));
    old_style.as_object_mut().unwrap().remove("relay");
    send(&mut ws, old_style).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");

    // The bare-nonce signature with a relay name beside it.
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let bare = id.key.sign(&hex::decode(&nonce).unwrap());
    let mut named = signed_register(&id, &nonce, &relay.name());
    named["signature"] = json!(hex::encode(bare.to_bytes()));
    send(&mut ws, named).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");

    // A name that is not canonical, though it means this relay.
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let mut spelled = signed_register(&id, &nonce, &relay.name());
    spelled["relay"] = json!(format!("ws://{}/ws", relay.name()));
    send(&mut ws, spelled).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");
}

#[tokio::test]
async fn a_relay_serves_only_its_configured_names() {
    // Configured: exactly these names, and no longer the loopback default.
    let relay = Relay::start(&[("RELAY_PUBLIC_NAMES", "Relay-R.Example, alt.example:8443")]).await;
    for (name, accepted) in [
        ("relay-r.example:443", true),
        ("alt.example:8443", true),
        ("relay-r.example:8443", false),
        ("alt.example:443", false),
        ("other.example:443", false),
    ] {
        let id = Identity::new();
        let mut ws = relay.ws().await;
        let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
        send(&mut ws, signed_register(&id, &nonce, name)).await;
        let r = register_reply(&mut ws).await;
        assert_eq!(r["type"] == "registered", accepted, "{name}: {r}");
    }
    // The address the test dialed is not one of them.
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let r = register(&mut ws, &id).await;
    assert_eq!(r["code"], "register_failed", "{r}");

    // Unconfigured: loopback names only.
    let relay = Relay::start(&[]).await;
    for (name, accepted) in [
        (relay.name(), true),
        ("localhost:1411".to_owned(), true),
        ("[::1]:9000".to_owned(), true),
        ("relay-r.example:443".to_owned(), false),
    ] {
        let id = Identity::new();
        let mut ws = relay.ws().await;
        let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
        send(&mut ws, signed_register(&id, &nonce, &name)).await;
        let r = register_reply(&mut ws).await;
        assert_eq!(r["type"] == "registered", accepted, "{name}: {r}");
    }
}

#[tokio::test]
async fn a_pinned_relay_key_has_to_be_the_relays_own() {
    use ed25519_dalek::Signer;
    // The relay's identity key, fixed for the test.
    let relay_key = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    let relay_pub = relay_key.verifying_key().to_bytes();
    let relay = Relay::start(&[("RELAY_SECRET_KEY", &hex::encode([0x33u8; 32]))]).await;
    let name = RelayName::parse(&relay.name()).unwrap();
    let answer = |id: &Identity, nonce_hex: &str, pinned: &[u8; 32]| {
        let nonce: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
        let sig = id.key.sign(&register_signable(
            rtci_chat_crypto::ED25519,
            &nonce,
            &name,
            Some(pinned),
        ));
        json!({
            "type": "register",
            "peer_id": id.peer_id,
            "alg": rtci_chat_crypto::ED25519,
            "pubkey": hex::encode(id.key.verifying_key().to_bytes()),
            "signature": hex::encode(sig.to_bytes()),
            "nonce": nonce_hex,
            "relay": relay.name(),
            "relay_key": hex::encode(pinned),
        })
    };

    let id = Identity::new();
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    send(&mut ws, answer(&id, &nonce, &relay_pub)).await;
    assert_eq!(register_reply(&mut ws).await["type"], "registered");

    // A client that pinned another relay's key is talking to the wrong relay.
    let id = Identity::new();
    let mut ws = relay.ws().await;
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    send(&mut ws, answer(&id, &nonce, &[0x44; 32])).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");
    // ... and swapping the unsigned field for the right key does not help.
    let nonce = challenge_nonce(&mut ws, &id.peer_id).await;
    let mut swapped = answer(&id, &nonce, &[0x44; 32]);
    swapped["relay_key"] = json!(hex::encode(relay_pub));
    send(&mut ws, swapped).await;
    let r = register_reply(&mut ws).await;
    assert_eq!(r["code"], "register_failed", "{r}");
}

// ---- who may ask who is online (RCP-001-MUST-071, RCP-008 §10.8) ----------

/// An `Authorization` header for a `/peers/*` request, signed by `key` for
/// the relay named `relay_name` at `timestamp`.
fn peers_authorization(
    key: &ed25519_dalek::SigningKey,
    request: PeersRequest,
    relay_name: &str,
    timestamp: u64,
) -> String {
    use ed25519_dalek::Signer;
    PeersAuthorization::sign(
        request,
        key.verifying_key().to_bytes(),
        timestamp,
        RelayName::parse(relay_name).unwrap(),
        |m| key.sign(m).to_bytes(),
    )
    .to_header()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn peer_id_of(id: &Identity) -> rtci_chat_protocol::address::PeerId {
    rtci_chat_protocol::address::PeerId(hex::decode(&id.peer_id).unwrap().try_into().unwrap())
}

async fn get_peers(relay: &Relay, path: &str, authorization: Option<&str>) -> (u16, Vec<u8>) {
    // The relay allows one address 10 presence / lookup requests a second
    // (RCP-008-MUST-066); stay below it.
    tokio::time::sleep(Duration::from_millis(125)).await;
    let mut req = http_client().get(relay.http(path));
    if let Some(a) = authorization {
        req = req.header("Authorization", a);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn a_signaling_only_relay_tells_no_http_caller_who_is_online() {
    let relay = Relay::start(&[]).await;
    let (_a, ida) = registered_peer(&relay).await;
    let offline = Identity::new();

    // Anonymous: the answer is 404 for an online peer and for one that is
    // not, with the same (empty) body.
    let (online_status, online_body) =
        get_peers(&relay, &format!("/peers/lookup?id={}", ida.peer_id), None).await;
    let (offline_status, offline_body) = get_peers(
        &relay,
        &format!("/peers/lookup?id={}", offline.peer_id),
        None,
    )
    .await;
    assert_eq!(online_status, 404);
    assert_eq!(
        (online_status, &online_body),
        (offline_status, &offline_body)
    );
    assert_eq!(get_peers(&relay, "/peers/presence", None).await.0, 404);

    // Signed by a registered peer, for this relay, now: still not served.
    let now = unix_now();
    let lookup = PeersRequest::Lookup(peer_id_of(&ida));
    let auth = peers_authorization(&ida.key, lookup, &relay.name(), now);
    let path = format!("/peers/lookup?id={}", ida.peer_id);
    assert_eq!(get_peers(&relay, &path, Some(&auth)).await.0, 404);
    let auth = peers_authorization(&ida.key, PeersRequest::Presence, &relay.name(), now);
    assert_eq!(
        get_peers(&relay, "/peers/presence", Some(&auth)).await.0,
        404
    );

    // The other HTTP surfaces name no peer either.
    let (status, body) = get_peers(&relay, "/bootstrap", None).await;
    assert_eq!((status, body.as_slice()), (200, b"[]".as_slice()));
    assert_eq!(get_peers(&relay, "/peers", None).await.0, 404);

    // Over the registered socket the peer still learns what it needs: an
    // offer to an offline peer is answered `peer_offline`.
    let (mut b, _) = registered_peer(&relay).await;
    send(
        &mut b,
        json!({"type": "rtc_offer", "to": offline.peer_id, "payload": "x"}),
    )
    .await;
    let e = recv_type(&mut b, "error", 3000).await.unwrap();
    assert_eq!(e["code"], "peer_offline");
}

#[tokio::test]
async fn a_relay_profile_relay_answers_presence_and_lookup_only_to_signed_requests() {
    let federation_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let federation_pub = hex::encode(federation_key.verifying_key().to_bytes());
    let relay = Relay::start(&[
        ("SIGNALING_ONLY", "0"),
        ("RELAY_PUBLIC_NAMES", "relay-r.example"),
        ("FEDERATION_PEER_KEYS", &federation_pub),
    ])
    .await;
    let (_a, ida) = registered_peer(&relay).await;
    let (_b, idb) = registered_peer(&relay).await;
    let stranger = Identity::new();
    let offline = Identity::new();
    let now = unix_now();
    let name = relay.name();
    let lookup_path = |id: &Identity| format!("/peers/lookup?id={}", id.peer_id);
    let lookup_of = |id: &Identity| PeersRequest::Lookup(peer_id_of(id));

    // No credentials: refused the same way whether or not the peer is online.
    let online = get_peers(&relay, &lookup_path(&idb), None).await;
    let absent = get_peers(&relay, &lookup_path(&offline), None).await;
    assert_eq!(online.0, 401);
    assert_eq!(online, absent);
    assert_eq!(get_peers(&relay, "/peers/presence", None).await.0, 401);

    // A registered peer may look a peer up ...
    let auth = peers_authorization(&ida.key, lookup_of(&idb), &name, now);
    let (status, body) = get_peers(&relay, &lookup_path(&idb), Some(&auth)).await;
    assert_eq!(status, 200);
    assert!(!body.is_empty());
    let auth = peers_authorization(&ida.key, lookup_of(&offline), &name, now);
    assert_eq!(
        get_peers(&relay, &lookup_path(&offline), Some(&auth))
            .await
            .0,
        404
    );
    // ... but not list everyone.
    let auth = peers_authorization(&ida.key, PeersRequest::Presence, &name, now);
    assert_eq!(
        get_peers(&relay, "/peers/presence", Some(&auth)).await.0,
        403
    );

    // A key that is not registered here: a valid signature, and no answer,
    // the same for an online and an offline target.
    let auth = peers_authorization(&stranger.key, lookup_of(&idb), &name, now);
    let online = get_peers(&relay, &lookup_path(&idb), Some(&auth)).await;
    let auth = peers_authorization(&stranger.key, lookup_of(&offline), &name, now);
    let absent = get_peers(&relay, &lookup_path(&offline), Some(&auth)).await;
    assert_eq!(online.0, 403);
    assert_eq!(online, absent);

    // A registered peer's credentials do not stretch: another target, an old
    // timestamp, another relay's name.
    let for_b = peers_authorization(&ida.key, lookup_of(&idb), &name, now);
    assert_eq!(
        get_peers(&relay, &lookup_path(&offline), Some(&for_b))
            .await
            .0,
        401
    );
    let stale = peers_authorization(&ida.key, lookup_of(&idb), &name, now - 3600);
    assert_eq!(
        get_peers(&relay, &lookup_path(&idb), Some(&stale)).await.0,
        401
    );
    let elsewhere = peers_authorization(&ida.key, lookup_of(&idb), "relay-e.example:443", now);
    assert_eq!(
        get_peers(&relay, &lookup_path(&idb), Some(&elsewhere))
            .await
            .0,
        401
    );
    assert_eq!(
        get_peers(&relay, &lookup_path(&idb), Some("Bearer token"))
            .await
            .0,
        401
    );

    // No other HTTP endpoint lists who is connected, in this profile either.
    let (status, body) = get_peers(&relay, "/bootstrap?exclude=x", None).await;
    assert_eq!((status, body.as_slice()), (200, b"[]".as_slice()));
    assert_eq!(get_peers(&relay, "/peers", None).await.0, 404);

    // The configured federation peer reads presence and may look up.
    let auth = peers_authorization(&federation_key, PeersRequest::Presence, &name, now);
    let (status, body) = get_peers(&relay, "/peers/presence", Some(&auth)).await;
    assert_eq!(status, 200);
    #[derive(serde::Deserialize)]
    struct Entry {
        peer_id: rtci_chat_protocol::address::PeerId,
    }
    let entries: Vec<Entry> = ciborium::from_reader(body.as_slice()).unwrap();
    let listed: Vec<String> = entries.iter().map(|e| hex::encode(e.peer_id.0)).collect();
    assert!(listed.contains(&ida.peer_id) && listed.contains(&idb.peer_id));
    let auth = peers_authorization(&federation_key, lookup_of(&idb), &name, now);
    assert_eq!(
        get_peers(&relay, &lookup_path(&idb), Some(&auth)).await.0,
        200
    );

    // A peer that has left is no longer allowed to ask.
    drop(_a);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let auth = peers_authorization(&ida.key, lookup_of(&idb), &name, unix_now());
    assert_eq!(
        get_peers(&relay, &lookup_path(&idb), Some(&auth)).await.0,
        403
    );
}
