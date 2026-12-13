//! Integration tests for the opaque MLS Delivery Service endpoints and WebSocket frames
//! (RCP-012 §6.3, §6.4).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::{SinkExt, StreamExt};
use rtci_chat_protocol::relay_auth::{RelayName, register_signable};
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
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn http_client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::new()
}

async fn post_json(http: &reqwest::Client, url: String, body: &Value) -> (u16, Value) {
    let resp = http
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_string(body).unwrap())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    let val = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, val)
}

async fn get_json(http: &reqwest::Client, url: String) -> (u16, Value) {
    let resp = http.get(url).send().await.unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    let val = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, val)
}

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
        .expect("relay did not report listening address")
        .expect("relay exited early");
    addr.parse::<std::net::SocketAddr>().unwrap().port()
}

impl Relay {
    async fn start(envs: &[(&str, &str)]) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rtci-chat-relay-mls-test-{}-{nanos}-{seq}",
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
        let mut child = cmd.spawn().expect("spawn relay binary");
        let stdout = child.stdout.take().unwrap();
        let mut relay = Relay {
            child,
            port: 0,
            dir,
        };
        relay.port = listening_port(stdout).await;
        relay
    }

    fn http(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    fn name(&self) -> String {
        format!("127.0.0.1:{}", self.port)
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
    fn new() -> Self {
        use sha2::{Digest, Sha256};
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let peer_id = hex::encode(Sha256::digest(key.verifying_key().to_bytes()));
        Self { key, peer_id }
    }
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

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

async fn register_peer(relay: &Relay, id: &Identity) -> Ws {
    use ed25519_dalek::Signer;
    let mut ws = relay.ws().await;
    send(&mut ws, json!({"type": "register", "peer_id": id.peer_id})).await;
    let ch = recv_type(&mut ws, "challenge", 3000)
        .await
        .expect("challenge");
    let nonce_hex = ch["nonce"].as_str().unwrap();
    let nonce: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
    let rname = RelayName::parse(&relay.name()).unwrap();
    let msg = register_signable(rtci_chat_crypto::ED25519, &nonce, &rname, None);
    let sig = id.key.sign(&msg);
    send(
        &mut ws,
        json!({
            "type": "register",
            "peer_id": id.peer_id,
            "alg": 1,
            "pubkey": hex::encode(id.key.verifying_key().to_bytes()),
            "signature": hex::encode(sig.to_bytes()),
            "nonce": nonce_hex,
            "relay": relay.name(),
        }),
    )
    .await;
    let reg = recv_type(&mut ws, "registered", 3000)
        .await
        .expect("registered");
    assert_eq!(reg["peer_id"], id.peer_id);
    ws
}

#[tokio::test]
async fn key_package_single_use_commit_conflict_catchup_and_opaque_ws_fanout() {
    let relay = Relay::start(&[("SIGNALING_ONLY", "0")]).await;
    let http = http_client();

    let alice = Identity::new();
    let bob = Identity::new();
    let dev_bob = hex::encode([0xbb; 32]);
    let group_id = hex::encode([0x42; 32]);

    // 1. Upload two opaque KeyPackages for Bob's device; verify single-use pop semantics.
    let kp1 = BASE64.encode(b"opaque-kp-1-no-plaintext-structure-needed");
    let kp2 = BASE64.encode(b"opaque-kp-2");
    let (up_status, up_body) = post_json(
        &http,
        relay.http("/v1/mls/key-packages"),
        &json!({
            "peer_id": bob.peer_id,
            "device_id": dev_bob,
            "key_packages": [kp1, kp2],
        }),
    )
    .await;
    assert_eq!(up_status, 200);
    assert_eq!(up_body["stored"], 2);

    let (s1, pop1) = get_json(
        &http,
        relay.http(&format!("/v1/mls/key-packages/{}", bob.peer_id)),
    )
    .await;
    assert_eq!(s1, 200);
    assert_eq!(pop1["key_packages"].as_array().unwrap().len(), 1);
    assert_eq!(pop1["key_packages"][0]["key_package"], kp1);

    let (_, pop2) = get_json(
        &http,
        relay.http(&format!("/v1/mls/key-packages/{}", bob.peer_id)),
    )
    .await;
    assert_eq!(pop2["key_packages"].as_array().unwrap().len(), 1);
    assert_eq!(pop2["key_packages"][0]["key_package"], kp2);

    let (_, pop3) = get_json(
        &http,
        relay.http(&format!("/v1/mls/key-packages/{}", bob.peer_id)),
    )
    .await;
    assert!(pop3["key_packages"].as_array().unwrap().is_empty());

    // 2. Concurrent commit sequencing: first writer wins (200), loser gets 409 Conflict.
    let commit0_a = BASE64.encode(b"opaque-commit-epoch-0-winner");
    let commit0_b = BASE64.encode(b"opaque-commit-epoch-0-loser");
    let welcome0 = BASE64.encode(b"opaque-welcome-for-offline-bob");

    let (r1_status, r1_body) = post_json(
        &http,
        relay.http(&format!("/v1/mls/groups/{group_id}/commit")),
        &json!({
            "epoch": 0,
            "commit": commit0_a,
            "welcome": welcome0,
            "welcome_targets": [{ "peer_id": bob.peer_id }],
        }),
    )
    .await;
    assert_eq!(r1_status, 200);
    assert_eq!(r1_body["epoch_after"], 1);

    let (r2_status, r2_body) = post_json(
        &http,
        relay.http(&format!("/v1/mls/groups/{group_id}/commit")),
        &json!({
            "epoch": 0,
            "commit": commit0_b,
        }),
    )
    .await;
    assert_eq!(r2_status, 409);
    assert_eq!(r2_body["current_epoch"], 1);

    // 3. Catch-up endpoint returns the canonical commit for since_epoch=0.
    let (cu_status, catchup) = get_json(
        &http,
        relay.http(&format!("/v1/mls/groups/{group_id}/commits?since_epoch=0")),
    )
    .await;
    assert_eq!(cu_status, 200);
    assert_eq!(catchup["current_epoch"], 1);
    assert_eq!(catchup["commits"].as_array().unwrap().len(), 1);
    assert_eq!(catchup["commits"][0]["commit"], commit0_a);

    // 4. Bob connects via WS and immediately receives the offline-buffered Welcome!
    let mut ws_bob = register_peer(&relay, &bob).await;
    let w = recv_type(&mut ws_bob, "mls_welcome", 3000)
        .await
        .expect("buffered mls_welcome");
    assert_eq!(w["group_id"], group_id);
    assert_eq!(w["epoch"], 1);
    assert_eq!(w["payload"], welcome0);

    // 5. Alice & Bob subscribe to the group and exchange opaque WS mls_commit and mls_app frames.
    let mut ws_alice = register_peer(&relay, &alice).await;
    send(
        &mut ws_alice,
        json!({"type": "mls_subscribe", "group_id": group_id}),
    )
    .await;
    send(
        &mut ws_bob,
        json!({"type": "mls_subscribe", "group_id": group_id}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let app_ct = BASE64.encode(vec![0xfe; 256]);
    send(
        &mut ws_alice,
        json!({
            "type": "mls_app",
            "group_id": group_id,
            "epoch": 1,
            "payload": app_ct,
        }),
    )
    .await;
    let got_app = recv_type(&mut ws_bob, "mls_app", 3000)
        .await
        .expect("mls_app");
    assert_eq!(got_app["group_id"], group_id);
    assert_eq!(got_app["epoch"], 1);
    assert_eq!(got_app["payload"], app_ct);

    // WS mls_commit conflict check (stale epoch 0 -> mls_commit_conflict with current_epoch 1).
    send(
        &mut ws_alice,
        json!({
            "type": "mls_commit",
            "group_id": group_id,
            "epoch": 0,
            "payload": BASE64.encode(b"stale-ws-commit"),
        }),
    )
    .await;
    let conflict = recv_type(&mut ws_alice, "mls_commit_conflict", 3000)
        .await
        .expect("mls_commit_conflict");
    assert_eq!(conflict["current_epoch"], 1);

    // Valid WS mls_commit at epoch 1 -> ack to Alice, mls_commit fanout to Bob.
    let commit1 = BASE64.encode(b"opaque-commit-epoch-1");
    send(
        &mut ws_alice,
        json!({
            "type": "mls_commit",
            "group_id": group_id,
            "epoch": 1,
            "payload": commit1,
        }),
    )
    .await;
    let ack = recv_type(&mut ws_alice, "mls_commit_ack", 3000)
        .await
        .expect("mls_commit_ack");
    assert_eq!(ack["epoch"], 2);

    let bob_commit = recv_type(&mut ws_bob, "mls_commit", 3000)
        .await
        .expect("mls_commit fanout");
    assert_eq!(bob_commit["epoch"], 1);
    assert_eq!(bob_commit["payload"], commit1);
}

#[tokio::test]
async fn signaling_only_relay_does_not_serve_mls_ds() {
    let relay = Relay::start(&[]).await;
    let http = http_client();
    let res = http
        .get(relay.http(&format!("/v1/mls/key-packages/{}", hex::encode([0x11; 32]))))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
}
