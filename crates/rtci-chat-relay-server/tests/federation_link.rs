//! End-to-end tests of the federation link on the relay binary (RCP-008 §5.5):
//! a federation peer dials `/federation/v1` over a real WebSocket on loopback,
//! and the relay runs the receiver behind it.
//!
//! Same harness idea as `signaling_only.rs`: each test starts its own
//! `rtci-chat-relay` process in the relay profile, with the test's own relay
//! identity key configured as a federation peer (`FEDERATION_PEER_KEYS`), and
//! reads the relay's public key and port from the two machine-readable lines
//! it prints on stdout.

#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use rtci_chat_protocol::federation::{
    FederationHeartbeat, FederationSync, HeartbeatFlags, LoadHint, SyncScope,
};
use rtci_chat_relay::federation_codec::{FederationFrame, decode_frame, encode_frame};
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
    /// The relay's Ed25519 identity key, from `RTCI_CHAT_RELAY_PUBLIC_KEY=`.
    public_key: [u8; 32],
    dir: PathBuf,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The relay's public key and port, from the `RTCI_CHAT_RELAY_PUBLIC_KEY=<hex>`
/// and `RTCI_CHAT_RELAY_LISTENING=<addr>` lines it prints once it serves.
async fn startup_lines(stdout: ChildStdout) -> ([u8; 32], u16) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut tx = Some(tx);
        let mut key: Option<[u8; 32]> = None;
        let mut out = std::io::BufReader::new(stdout);
        let mut line = Vec::new();
        while out.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end();
            if let Some(k) = text.strip_prefix("RTCI_CHAT_RELAY_PUBLIC_KEY=") {
                key = hex::decode(k).ok().and_then(|b| b.try_into().ok());
            } else if let Some(addr) = text.strip_prefix("RTCI_CHAT_RELAY_LISTENING=")
                && let Some(tx) = tx.take()
            {
                let _ = tx.send((key, addr.to_owned()));
            }
            line.clear();
        }
    });
    let (key, addr) = tokio::time::timeout(Duration::from_secs(30), rx)
        .await
        .expect("the relay did not report its listening address within 30 s")
        .expect("the relay exited before it reported its listening address");
    let port = addr
        .parse::<std::net::SocketAddr>()
        .unwrap_or_else(|e| panic!("listening address {addr:?}: {e}"))
        .port();
    (key.expect("the relay printed its public key"), port)
}

impl Relay {
    /// A relay-profile relay that admits `peers` as federation peers.
    async fn start(peers: &[&SigningKey]) -> Relay {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rtci-chat-relay-fed-test-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let keys: Vec<String> = peers
            .iter()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .collect();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rtci-chat-relay"));
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RELAY_PORT", "0")
            .env("RELAY_KEY_FILE", dir.join("relay.key"))
            .env("RELAY_AUTHORITY_KEY_FILE", dir.join("relay-authority.cbor"))
            .env("RUST_LOG", "warn")
            .env("SIGNALING_ONLY", "0")
            .env("FEDERATION_PEER_KEYS", keys.join(","))
            .env("RELAY_CONN_PER_MINUTE", "1000")
            .env("RELAY_MAX_PEERS_PER_IP", "16")
            .env("RELAY_MAX_CONNS_PER_IP", "32")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn relay binary");
        let stdout = child.stdout.take().unwrap();
        let mut relay = Relay {
            child,
            port: 0,
            public_key: [0u8; 32],
            dir,
        };
        let (key, port) = startup_lines(stdout).await;
        relay.public_key = key;
        relay.port = port;
        relay
    }

    async fn federation_ws(&self) -> Ws {
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{}/federation/v1", self.port))
            .await
            .expect("federation ws connect");
        ws
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// An initial `FederationSync` (RCP-008-MUST-081) signed by `key`: an empty
/// tier-S IBLT, nothing requested, nothing returned.
fn initial_sync(key: &SigningKey, sync_id: [u8; 16]) -> Vec<u8> {
    let iblt = rtci_chat_mesh::sync::Iblt::new();
    let mut s = FederationSync {
        sync_id,
        since_timestamp: now_secs() - 86_400,
        iblt: iblt.to_bytes(),
        scope: SyncScope::DescriptorsOnly,
        requested_digests: Some(Vec::new()),
        response_descriptors: None,
        timestamp: now_secs(),
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    s.sign(key).unwrap();
    encode_frame(&FederationFrame::Sync(s)).unwrap()
}

fn heartbeat(key: &SigningKey, counter: u64) -> Vec<u8> {
    let mut h = FederationHeartbeat {
        counter,
        load_hint: LoadHint::default(),
        flags: HeartbeatFlags::empty(),
        timestamp: now_secs(),
        alg: rtci_chat_crypto::ED25519,
        signature: [0u8; 64],
    };
    h.sign(key).unwrap();
    encode_frame(&FederationFrame::Heartbeat(h)).unwrap()
}

/// The next binary frame, or the close frame's code.
async fn next_frame(ws: &mut Ws) -> Result<Vec<u8>, Option<u16>> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a frame within 10 s");
        match msg {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Close(frame))) => {
                return Err(frame.map(|f| u16::from(f.code)));
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return Err(None),
        }
    }
}

/// A configured federation peer's sync is answered with the relay's own,
/// signed by the relay's identity key (MUST-081, MUST-007, MUST-113); its
/// heartbeat is accepted; a second link as the same peer is closed with 4000
/// (MUST-083).
#[tokio::test]
async fn a_federation_peer_is_answered_and_a_duplicate_link_is_closed() {
    let peer = SigningKey::generate(&mut rand::rngs::OsRng);
    let relay = Relay::start(&[&peer]).await;
    let mut ws = relay.federation_ws().await;
    ws.send(Message::Binary(initial_sync(&peer, [0x11; 16]).into()))
        .await
        .unwrap();
    let reply = next_frame(&mut ws)
        .await
        .expect("a reply frame, not a close");
    let FederationFrame::Sync(sync) = decode_frame(&reply).unwrap() else {
        panic!("the relay answers the initial sync with a sync (MUST-081)");
    };
    assert_eq!(sync.alg, rtci_chat_crypto::ED25519, "MUST-113");
    assert!(
        sync.verify(&relay.public_key).unwrap(),
        "signed by the relay's identity key (MUST-007)"
    );
    assert!(sync.timestamp_fresh(now_secs()), "MUST-008");
    assert_eq!(
        sync.requested_digests,
        Some(Vec::new()),
        "nothing we hold that it lacks"
    );
    assert!(sync.response_descriptors.is_none());
    assert!(rtci_chat_mesh::sync::Iblt::from_bytes(&sync.iblt).is_ok());

    // A heartbeat is taken without a reply and without a close.
    ws.send(Message::Binary(heartbeat(&peer, 1).into()))
        .await
        .unwrap();

    // A second link as the same peer: closed with 4000 (MUST-083); the first stays.
    let mut second = relay.federation_ws().await;
    second
        .send(Message::Binary(initial_sync(&peer, [0x22; 16]).into()))
        .await
        .unwrap();
    assert_eq!(
        next_frame(&mut second).await,
        Err(Some(4000)),
        "the newer link is closed with 4000"
    );

    // The first link still works: the relay's heartbeat check accepts the next counter;
    // a replayed sync_id is dropped, not closed (MUST-006), so the link is still open for
    // a fresh sync afterwards.
    ws.send(Message::Binary(heartbeat(&peer, 2).into()))
        .await
        .unwrap();
    ws.send(Message::Binary(initial_sync(&peer, [0x11; 16]).into()))
        .await
        .unwrap();
    ws.send(Message::Binary(initial_sync(&peer, [0x33; 16]).into()))
        .await
        .unwrap();
    // No reply to the second sync on a link when there is nothing to say; the
    // link is still open: a clean close from our side is acknowledged.
    ws.send(Message::Close(None)).await.unwrap();
    let mut saw_close = false;
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
        match msg {
            Ok(Message::Close(frame)) => {
                saw_close = true;
                assert_ne!(
                    frame.map(|f| u16::from(f.code)),
                    Some(4000),
                    "the first link was never the duplicate"
                );
                break;
            }
            Ok(Message::Binary(b)) => {
                let FederationFrame::Sync(_) = decode_frame(&b).unwrap() else {
                    panic!("only syncs come back")
                };
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(saw_close, "the relay acknowledges the close");
}

/// A sync signed by a key the operator did not configure closes the link
/// (MUST-007: nothing is processed before the signature verifies), and so
/// does one with an unknown `alg` under a configured key (MUST-113).
#[tokio::test]
async fn an_unconfigured_or_unknown_alg_sender_is_closed() {
    let peer = SigningKey::generate(&mut rand::rngs::OsRng);
    let stranger = SigningKey::generate(&mut rand::rngs::OsRng);
    let relay = Relay::start(&[&peer]).await;

    let mut ws = relay.federation_ws().await;
    ws.send(Message::Binary(initial_sync(&stranger, [0x44; 16]).into()))
        .await
        .unwrap();
    assert!(matches!(
        next_frame(&mut ws).await,
        Err(Some(1000)) | Err(None)
    ));

    let mut ws = relay.federation_ws().await;
    let FederationFrame::Sync(mut s) = decode_frame(&initial_sync(&peer, [0x55; 16])).unwrap()
    else {
        unreachable!()
    };
    s.alg = 0x02;
    s.signature = ed25519_dalek::Signer::sign(&peer, &s.signable_bytes().unwrap()).to_bytes();
    ws.send(Message::Binary(
        encode_frame(&FederationFrame::Sync(s)).unwrap().into(),
    ))
    .await
    .unwrap();
    assert!(matches!(
        next_frame(&mut ws).await,
        Err(Some(1000)) | Err(None)
    ));

    // The configured peer is still welcome afterwards.
    let mut ws = relay.federation_ws().await;
    ws.send(Message::Binary(initial_sync(&peer, [0x66; 16]).into()))
        .await
        .unwrap();
    let reply = next_frame(&mut ws).await.expect("a reply frame");
    assert!(matches!(
        decode_frame(&reply).unwrap(),
        FederationFrame::Sync(_)
    ));
}

/// An unknown payload type closes the link with 4002 and an oversize frame
/// with 4003 (MUST-080, MUST-079, MUST-084).
#[tokio::test]
async fn codec_errors_close_with_their_codes() {
    let peer = SigningKey::generate(&mut rand::rngs::OsRng);
    let relay = Relay::start(&[&peer]).await;
    let mut ws = relay.federation_ws().await;
    let mut unknown = Vec::new();
    unknown.extend_from_slice(&2u32.to_be_bytes());
    unknown.extend_from_slice(&[0x09, 0xa0]);
    ws.send(Message::Binary(unknown.into())).await.unwrap();
    assert_eq!(next_frame(&mut ws).await, Err(Some(4002)));

    let mut ws = relay.federation_ws().await;
    let mut oversize = Vec::new();
    oversize.extend_from_slice(&((2 * 1024 * 1024 + 1) as u32).to_be_bytes());
    oversize.push(0x06);
    ws.send(Message::Binary(oversize.into())).await.unwrap();
    assert_eq!(next_frame(&mut ws).await, Err(Some(4003)));
}
