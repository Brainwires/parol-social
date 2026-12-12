//! Black-box harness: the real relay binary, the real headless client (`rtci-chat-app`) and a
//! scripted peer.
//!
//! The scripted peer ([`RawPeer`]) speaks the same protocols as a client but does only what a
//! test tells it to: it registers on the relay, scans the app's pairing code (or shows one
//! for the app to scan), builds a WebRTC connection through the relay and then sends,
//! withholds or corrupts envelopes on the data channel. What the app does in response is
//! observed from outside: its events and what arrives on the channel.
//!
//! Pairing is RCP-003's exchange: [`RawPeer::send_bootstrap`] sends the BootstrapHandshake
//! and [`RawPeer::receive`] first carries the pairing through to the RCP-002 session, the
//! way a client does, before it hands envelopes to the test. A test that wants to play the
//! pairing by hand uses [`RawPeer::next_envelope`] and [`RawPeer::apply`] instead.
//!
//! The scripted peer is one device of its account (RCP-014): it registers as a device
//! ([`register_device`]), names its device and carries its bundle and list in its identity
//! frame (§4.5), pairs with the device's bundle (§9.6) and keeps the device lists the app
//! sends it ([`RawPeer::lists`]) out of what it hands the test. [`RawPeer::legacy`] is a
//! client of an earlier revision (§9.7) for a session made before RCP-014.
//!
//! The relay binary is `RTCI_CHAT_RELAY_BIN` when set, else `rtci-chat-relay` in this test's
//! target directory, brought up to date with `cargo build -p rtci-chat-relay-server` once per
//! test binary (a no-op when it is current).

#![allow(dead_code)]

use std::io::{BufRead as _, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::Signer as _;
use futures_util::{SinkExt as _, StreamExt as _};
use rtci_chat_app::{AppConfig, AppEvent, AppHandle, RelayState};
use rtci_chat_core::bootstrap::NonceTracker;
use rtci_chat_core::bootstrap::pairing::{
    BootstrapKey, MSG_TYPE_HANDSHAKE, Pairing, PairingDevice, PairingOptions, PairingOutput,
    PairingState, Sas,
};
use rtci_chat_core::envelope::{
    DecryptedEnvelope, EnvelopeReceipt, decrypt_from_envelope, encrypt_into_envelope,
    receive_envelope,
};
use rtci_chat_core::session::Ratchet;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::device::{
    DeviceEntry, DeviceList, DeviceListMessage, LinkBundle, sign_device_register,
};
use rtci_chat_protocol::message::MessageType;
use rtci_chat_rtc::rtci::peer_connection::sdp::RTCSessionDescription;
use rtci_chat_rtc::{RtcConfig, RtcEvent, RtcHandle};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::{Receiver, UnboundedReceiver};
use tokio_tungstenite::tungstenite::Message;

pub type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub fn unique_dir(tag: &str) -> PathBuf {
    // The counter keeps two calls in one process apart even when the clock reads the same
    // for both (parallel tests); the time keeps runs apart that reuse a process id.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "rtci-chat-conformance-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    // A directory that is already there belongs to someone else: never share it.
    std::fs::create_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
    d
}

fn relay_binary() -> PathBuf {
    if let Ok(p) = std::env::var("RTCI_CHAT_RELAY_BIN") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().unwrap();
    // target/<profile>/deps/<test>-xxxx → target/<profile>/rtci-chat-relay
    let profile_dir = exe.parent().and_then(Path::parent).unwrap().to_owned();
    let bin = profile_dir.join(format!("rtci-chat-relay{}", std::env::consts::EXE_SUFFIX));
    // Built once per test binary, by whichever test gets here first, and always through
    // cargo: a relay binary that is merely there may be older than the sources (a restored
    // build cache holds one), and cargo does nothing when it is current.
    static BUILD: Mutex<bool> = Mutex::new(false);
    let mut built = BUILD.lock().unwrap_or_else(|e| e.into_inner());
    if !*built {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let mut cmd = Command::new(cargo);
        cmd.args([
            "build",
            "-p",
            "rtci-chat-relay-server",
            "--bin",
            "rtci-chat-relay",
        ]);
        if profile_dir.file_name().is_some_and(|n| n == "release") {
            cmd.arg("--release");
        }
        let status = cmd.status().expect("run cargo build for the relay");
        assert!(status.success(), "building rtci-chat-relay failed");
        *built = true;
    }
    assert!(bin.exists(), "relay binary not found at {}", bin.display());
    bin
}

/// A relay process in its default configuration (signaling-only), plus `envs`.
pub struct Relay {
    child: Child,
    pub port: u16,
    dir: PathBuf,
    /// Everything the relay wrote to stdout and stderr so far.
    log: Arc<Mutex<Vec<u8>>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Relay {
    /// The relay binds `RELAY_PORT=0` itself and reports the port it got with a
    /// `RTCI_CHAT_RELAY_LISTENING=<addr>` line on stdout once it serves; this waits for that
    /// line. (A port picked here and bound later by the relay could be taken in between by
    /// another test's relay, and a readiness probe could then reach the wrong relay.)
    pub async fn start(envs: &[(&str, &str)]) -> Relay {
        let dir = unique_dir("relay");
        let mut cmd = Command::new(relay_binary());
        // No RUST_LOG: the relay logs at its default level.
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RELAY_PORT", "0")
            .env("RELAY_KEY_FILE", dir.join("relay.key"))
            .env("RELAY_AUTHORITY_KEY_FILE", dir.join("relay-authority.cbor"))
            // Every client shares 127.0.0.1 here.
            .env("RELAY_CONN_PER_MINUTE", "1000")
            .env("RELAY_MAX_PEERS_PER_IP", "16")
            .env("RELAY_MAX_CONNS_PER_IP", "32")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn relay");
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut stderr = child.stderr.take().unwrap();
        let err_log = log.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut buf) {
                if n == 0 {
                    break;
                }
                err_log.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        // Stdout line by line: into the log, and the listening line to `listening`.
        let (listening_tx, listening) = tokio::sync::oneshot::channel::<String>();
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let out_log = log.clone();
        std::thread::spawn(move || {
            let mut listening_tx = Some(listening_tx);
            let mut line = Vec::new();
            while stdout.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                out_log.lock().unwrap().extend_from_slice(&line);
                let text = String::from_utf8_lossy(&line);
                if let Some(addr) = text.trim_end().strip_prefix("RTCI_CHAT_RELAY_LISTENING=")
                    && let Some(tx) = listening_tx.take()
                {
                    let _ = tx.send(addr.to_owned());
                }
                line.clear();
            }
        });
        // Built before the wait so that a relay that never reports is killed.
        let mut relay = Relay {
            child,
            port: 0,
            dir,
            log,
        };
        let addr = match tokio::time::timeout(Duration::from_secs(30), listening).await {
            Ok(Ok(addr)) => addr,
            Ok(Err(_)) => panic!(
                "the relay exited before it reported its listening address:\n{}",
                relay.log()
            ),
            Err(_) => panic!(
                "the relay did not report its listening address within 30 s:\n{}",
                relay.log()
            ),
        };
        relay.port = addr
            .parse::<std::net::SocketAddr>()
            .unwrap_or_else(|e| panic!("listening address {addr:?}: {e}"))
            .port();
        relay
    }

    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.port)
    }

    pub async fn ws(&self) -> Ws {
        tokio_tungstenite::connect_async(self.ws_url())
            .await
            .expect("ws connect")
            .0
    }

    /// The relay's log output so far.
    pub fn log(&self) -> String {
        String::from_utf8_lossy(&self.log.lock().unwrap()).into_owned()
    }

    /// `GET path` over plain HTTP/1.1: status code and body.
    pub async fn http_get(&self, path: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", self.port))
            .await
            .unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            self.port
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            // Good enough for the small JSON answers read here: drop the chunk-size lines.
            body.lines()
                .filter(|l| !l.is_empty() && !l.bytes().all(|b| b.is_ascii_hexdigit()))
                .collect::<Vec<_>>()
                .join("")
        } else {
            body.to_owned()
        };
        (status, body)
    }
}

pub async fn ws_send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

/// Next JSON text frame, or `None` on close / timeout.
pub async fn ws_recv(ws: &mut Ws, timeout: Duration) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => return serde_json::from_str(&t).ok(),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

/// Next frame of `msg_type`, skipping others.
pub async fn ws_recv_type(ws: &mut Ws, msg_type: &str, timeout: Duration) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        let v = ws_recv(ws, left).await?;
        if v["type"] == msg_type {
            return Some(v);
        }
    }
}

/// An Ed25519 identity and its PeerId.
pub struct Identity {
    pub key: ed25519_dalek::SigningKey,
    pub public: [u8; 32],
    pub peer_id: String,
}

impl Identity {
    /// The same key as the crypto crate's identity type.
    pub fn keypair(&self) -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&self.key.to_bytes())
    }

    pub fn new() -> Identity {
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let public = key.verifying_key().to_bytes();
        let peer_id = hex::encode(Sha256::digest(public));
        Identity {
            key,
            public,
            peer_id,
        }
    }
}

/// One device of an account (RCP-014 §3): its key, its certificate under the account key
/// and the account's version 1 list naming it alone.
pub struct RawDevice {
    pub dk: DeviceKeyPair,
    pub cert: DeviceCertificate,
    pub list: DeviceList,
}

impl RawDevice {
    /// The first, link-capable device of `id`'s account.
    pub fn first_of(id: &Identity) -> RawDevice {
        let ak = id.keypair();
        let dk = DeviceKeyPair::generate();
        let now = now_secs();
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), now);
        let entry = DeviceEntry::new(dk.public_key_bytes(), Some("scripted".into()), now, true);
        let list = DeviceList::first(&ak, now, entry).unwrap();
        RawDevice { dk, cert, list }
    }

    pub fn device_id(&self) -> [u8; 32] {
        self.dk.device_id()
    }

    pub fn device_id_hex(&self) -> String {
        hex::encode(self.device_id())
    }

    /// This device for a pairing (RCP-014 §9.6).
    pub fn pairing_device(&self) -> PairingDevice {
        PairingDevice::new(&self.dk, self.cert.clone())
    }

    /// The identity frame a device opens its channel with (RCP-014-MUST-013): the
    /// bundle is a fresh one of this device's key (one signed pre-key, no one-time pre-keys).
    pub fn identity_frame(&self, peer_id: &str) -> String {
        use rtci_chat_crypto::identity::SignedPreKey;
        let spk = SignedPreKey::generate_for_device(1, &self.dk).unwrap();
        let bundle = LinkBundle {
            dk: self.dk.public_key_bytes(),
            spk: *spk.public_key.as_bytes(),
            spk_id: spk.id,
            spk_sig: spk.signature,
            opks: Vec::new(),
            pq: None,
            cert: Some(self.cert.clone()),
        };
        json!({
            "type": "identity",
            "peerId": peer_id,
            "deviceId": self.device_id_hex(),
            "bundle": hex::encode(bundle.to_cbor().unwrap()),
            "list": hex::encode(self.list.to_cbor().unwrap()),
        })
        .to_string()
    }
}

/// Per-device challenge-response registration (RCP-014 §8.1): the frame names the device
/// and carries its certificate, and the device key signs the device register message for
/// the relay the socket was opened to. Returns the `registered` (or `error`) frame.
pub async fn register_device(ws: &mut Ws, id: &Identity, device: &RawDevice) -> Value {
    use rtci_chat_protocol::relay_auth::RelayName;
    let relay_name = match ws.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => tcp.peer_addr().unwrap().to_string(),
        _ => panic!("a plain TCP socket"),
    };
    let device_id = device.device_id_hex();
    ws_send(
        ws,
        json!({"type": "register", "peer_id": id.peer_id, "device_id": device_id}),
    )
    .await;
    let ch = ws_recv_type(ws, "challenge", Duration::from_secs(5))
        .await
        .expect("challenge");
    let nonce: [u8; 32] = hex::decode(ch["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .expect("a 32-byte nonce");
    let relay = RelayName::parse(&relay_name).unwrap();
    let peer_id: [u8; 32] = hex::decode(&id.peer_id).unwrap().try_into().unwrap();
    let sig = sign_device_register(&device.dk, &peer_id, &nonce, &relay, None);
    ws_send(
        ws,
        json!({
            "type": "register",
            "peer_id": id.peer_id,
            "device_id": device_id,
            "alg": rtci_chat_crypto::ED25519,
            "pubkey": hex::encode(device.dk.public_key_bytes()),
            "signature": hex::encode(sig),
            "nonce": hex::encode(nonce),
            "relay": relay_name,
            "cert": {
                "alg": device.cert.alg,
                "ak": hex::encode(device.cert.ak),
                "dk_alg": device.cert.dk_alg,
                "created": device.cert.created,
                "sig": hex::encode(device.cert.sig),
            },
        }),
    )
    .await;
    loop {
        let v = ws_recv(ws, Duration::from_secs(5))
            .await
            .expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

/// Challenge-response registration of a client of an earlier revision, without a device
/// (RCP-001 §10.7 as it stands; the single unnamed device of its PeerId under RCP-014
/// §8.1); returns the `registered` (or `error`) frame.
///
/// The answer is signed for the relay the socket was opened to, by the name it was dialed
/// under (RCP-001 §10.7): `127.0.0.1:<port>`, a loopback name every relay here serves.
pub async fn register(ws: &mut Ws, id: &Identity) -> Value {
    use rtci_chat_protocol::relay_auth::{RelayName, register_signable};
    let relay_name = match ws.get_ref() {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp) => tcp.peer_addr().unwrap().to_string(),
        _ => panic!("a plain TCP socket"),
    };
    ws_send(ws, json!({"type": "register", "peer_id": id.peer_id})).await;
    let ch = ws_recv_type(ws, "challenge", Duration::from_secs(5))
        .await
        .expect("challenge");
    let nonce: [u8; 32] = hex::decode(ch["nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .expect("a 32-byte nonce");
    let relay = RelayName::parse(&relay_name).unwrap();
    let sig = id.key.sign(&register_signable(
        rtci_chat_crypto::ED25519,
        &nonce,
        &relay,
        None,
    ));
    ws_send(
        ws,
        json!({
            "type": "register",
            "peer_id": id.peer_id,
            "alg": rtci_chat_crypto::ED25519,
            "pubkey": hex::encode(id.public),
            "signature": hex::encode(sig.to_bytes()),
            "nonce": hex::encode(nonce),
            "relay": relay_name,
        }),
    )
    .await;
    loop {
        let v = ws_recv(ws, Duration::from_secs(5))
            .await
            .expect("register reply");
        if v["type"] == "registered" || v["type"] == "error" {
            return v;
        }
    }
}

// ── The real client ───────────────────────────────────────────

pub struct App {
    pub handle: AppHandle,
    pub events: UnboundedReceiver<AppEvent>,
    dir: PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl App {
    /// A fresh client on loopback, registered on `relay`.
    pub async fn start(relay: &Relay) -> App {
        App::start_with(relay, |_| {}).await
    }

    /// Where the client keeps its files.
    pub fn data_dir(&self) -> PathBuf {
        self.dir.join("data")
    }

    /// [`App::start`] with the configuration adjusted by `configure`.
    pub async fn start_with(relay: &Relay, configure: impl FnOnce(&mut AppConfig)) -> App {
        let dir = unique_dir("app");
        let mut cfg = AppConfig::new(dir.join("data"), relay.ws_url());
        cfg.stun_servers = Some(Vec::new());
        cfg.bind_ip = Some("127.0.0.1".parse().unwrap());
        // No user to compare verification codes, unless a test plays one.
        cfg.request_sas = false;
        configure(&mut cfg);
        let (handle, events) = rtci_chat_app::start(cfg).await.expect("start app");
        let mut app = App {
            handle,
            events,
            dir,
        };
        app.wait("registered", 20, |e| {
            matches!(e, AppEvent::Relay(RelayState::Registered { .. }))
        })
        .await;
        app
    }

    /// The next event matching `pred`; every event skipped on the way is handed to `seen`.
    pub async fn wait_seeing(
        &mut self,
        what: &str,
        secs: u64,
        mut pred: impl FnMut(&AppEvent) -> bool,
        mut seen: impl FnMut(&AppEvent),
    ) -> AppEvent {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            match tokio::time::timeout_at(deadline, self.events.recv()).await {
                Ok(Some(ev)) => {
                    seen(&ev);
                    if pred(&ev) {
                        return ev;
                    }
                }
                Ok(None) => panic!("event channel closed while waiting for {what}"),
                Err(_) => panic!("timed out after {secs}s waiting for {what}"),
            }
        }
    }

    pub async fn wait(
        &mut self,
        what: &str,
        secs: u64,
        pred: impl FnMut(&AppEvent) -> bool,
    ) -> AppEvent {
        self.wait_seeing(what, secs, pred, |_| {}).await
    }

    /// Every event that arrives within `window`.
    pub async fn drain(&mut self, window: Duration) -> Vec<AppEvent> {
        let deadline = tokio::time::Instant::now() + window;
        let mut out = Vec::new();
        while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, self.events.recv()).await {
            out.push(ev);
        }
        out
    }
}

// ── The scripted peer ─────────────────────────────────────────

/// A peer that scanned the app's pairing code and holds the open data channel to it.
pub struct RawPeer {
    pub id: Identity,
    /// This peer's device (RCP-014); `None` for a client of an earlier revision.
    pub device: Option<RawDevice>,
    /// The device lists the app sent in the session (RCP-014 §5.3), newest last.
    pub lists: Vec<DeviceList>,
    pub app_peer: PeerId,
    /// The session with the app: the bootstrap session of RCP-001 §5.3.1 first (classical),
    /// the RCP-002 session once the pairing is through (post-quantum under PQXDH).
    pub session: Ratchet,
    /// The options this peer pairs with (SAS, `pq_policy`, a classical bundle for a peer of
    /// an earlier revision).
    pub pairing_options: PairingOptions,
    /// The app's identity key and the Bootstrap Secret of the pairing.
    pub app_ik: [u8; 32],
    pub bs: [u8; 32],
    /// The pairing under way, if any.
    pub pairing: Option<Pairing>,
    pub nonces: NonceTracker,
    /// The SAS the pairing asked us to show, and whether it ended SAS-verified.
    pub sas: Option<Sas>,
    pub sas_verified: Option<bool>,
    /// Envelopes of the app read while the pairing was carried through.
    pub backlog: std::collections::VecDeque<DecryptedEnvelope>,
    pub ws: Ws,
    pub rtc: Option<RtcHandle>,
    pub events: Receiver<RtcEvent>,
    pub channel: usize,
    /// Our offer and the app's answer, as each crossed the relay.
    pub local_sdp: String,
    pub remote_sdp: String,
    pub opened_at: tokio::time::Instant,
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl RawPeer {
    /// Scan `code` (the app's pairing code), register on the relay, offer a connection to
    /// the app and wait for the data channel. Nothing is sent on the channel yet.
    pub async fn connect(relay: &Relay, code: &str) -> RawPeer {
        RawPeer::connect_as(relay, code, true).await
    }

    /// [`RawPeer::connect`] as a client of an earlier revision (RCP-014 §9.7): no device,
    /// the plain identity frame, RCP-002's bundle in the pairing.
    pub async fn connect_legacy(relay: &Relay, code: &str) -> RawPeer {
        RawPeer::connect_as(relay, code, false).await
    }

    async fn connect_as(relay: &Relay, code: &str, as_device: bool) -> RawPeer {
        let id = Identity::new();
        let device = as_device.then(|| RawDevice::first_of(&id));
        let qr = rtci_chat_core::bootstrap::parse_qr_text(code).expect("pairing code");
        let app_ik: [u8; 32] = qr.ik.as_slice().try_into().unwrap();
        let seed: [u8; 32] = qr.seed.as_slice().try_into().unwrap();
        let rk: [u8; 32] = qr.rk.as_slice().try_into().unwrap();
        let app_peer = PeerId::from_public_key(&app_ik);
        let bs =
            rtci_chat_core::bootstrap::derive_bootstrap_secret(&seed, &id.public, &app_ik).unwrap();
        let session = DoubleRatchetSession::initialize_initiator(bs, &rk)
            .unwrap()
            .into();

        let mut ws = relay.ws().await;
        let r = match &device {
            Some(d) => register_device(&mut ws, &id, d).await,
            None => register(&mut ws, &id).await,
        };
        assert_eq!(r["type"], "registered", "{r}");

        let link = Link::offer(&mut ws, &id, device.as_ref(), &hex::encode(app_peer.0)).await;
        RawPeer {
            id,
            device,
            lists: Vec::new(),
            app_peer,
            session,
            pairing_options: PairingOptions::default(),
            app_ik,
            bs,
            pairing: None,
            nonces: NonceTracker::default(),
            sas: None,
            sas_verified: None,
            backlog: Default::default(),
            ws,
            rtc: Some(link.rtc),
            events: link.events,
            channel: link.channel,
            local_sdp: link.local_sdp,
            remote_sdp: link.remote_sdp,
            opened_at: link.opened_at,
        }
    }

    /// A client of an earlier revision (RCP-014 §9.7) that already holds `session` with
    /// the app (made before RCP-014, keyed by its PeerId alone): registers without a device,
    /// offers a connection to the app and opens it with the plain identity frame.
    pub async fn legacy(
        relay: &Relay,
        id: Identity,
        app_ik: [u8; 32],
        session: DoubleRatchetSession,
    ) -> RawPeer {
        let app_peer = PeerId::from_public_key(&app_ik);
        let mut ws = relay.ws().await;
        let r = register(&mut ws, &id).await;
        assert_eq!(r["type"], "registered", "{r}");
        let link = Link::offer(&mut ws, &id, None, &hex::encode(app_peer.0)).await;
        RawPeer {
            id,
            device: None,
            lists: Vec::new(),
            app_peer,
            session: session.into(),
            pairing_options: PairingOptions::default(),
            app_ik,
            bs: [0u8; 32],
            pairing: None,
            nonces: NonceTracker::default(),
            sas: None,
            sas_verified: None,
            backlog: Default::default(),
            ws,
            rtc: Some(link.rtc),
            events: link.events,
            channel: link.channel,
            local_sdp: link.local_sdp,
            remote_sdp: link.remote_sdp,
            opened_at: link.opened_at,
        }
    }

    /// Close our end of the connection; the relay registration stays.
    pub async fn disconnect(&mut self) {
        if let Some(rtc) = self.rtc.take() {
            rtc.close().await;
        }
    }

    /// Offer the app a new connection (same identity, same session) and wait for its channel.
    pub async fn reconnect(&mut self) {
        self.disconnect().await;
        let app_hex = hex::encode(self.app_peer.0);
        // Clients agree on who offers: the smaller PeerId (`should_initiate`). The app knows
        // us by now, so when that is the app we answer its offer instead of sending ours.
        let link = if rtci_chat_app::wire::should_initiate(&app_hex, &self.id.peer_id) {
            Link::answer(&mut self.ws, &self.id, self.device.as_ref(), &app_hex).await
        } else {
            Link::offer(&mut self.ws, &self.id, self.device.as_ref(), &app_hex).await
        };
        self.rtc = Some(link.rtc);
        self.events = link.events;
        self.channel = link.channel;
        self.local_sdp = link.local_sdp;
        self.remote_sdp = link.remote_sdp;
        self.opened_at = link.opened_at;
    }

    /// An envelope for the app under our session, as wire bytes.
    pub fn seal(&mut self, msg_type: u8, body: &[u8], source_hint: Option<PeerId>) -> Vec<u8> {
        encrypt_into_envelope(
            &mut self.session,
            &self.app_peer,
            msg_type,
            body,
            now_secs(),
            source_hint,
        )
        .unwrap()
    }

    /// Put wire bytes on the data channel the way clients frame envelopes.
    pub fn send_bytes(&self, envelope: &[u8]) {
        self.rtc
            .as_ref()
            .expect("connected")
            .send_text(
                self.channel,
                json!({"type": "chat", "payload": hex::encode(envelope)}).to_string(),
            )
            .unwrap();
    }

    pub fn send(&mut self, msg_type: u8, body: &[u8]) {
        let env = self.seal(msg_type, body, None);
        self.send_bytes(&env);
    }

    /// The bootstrap-completing envelope (RCP-001 §5.3.1): our identity key as source hint,
    /// our BootstrapHandshake (RCP-003 §5.4) as its content. [`RawPeer::receive`] carries
    /// the pairing on from here.
    pub fn send_bootstrap(&mut self) {
        self.send_bootstrap_requesting_sas(false);
    }

    pub fn send_bootstrap_requesting_sas(&mut self, request_sas: bool) {
        let mut bs = self.bs;
        let options = PairingOptions {
            request_sas,
            ..self.pairing_options
        };
        let (pairing, init) = match &self.device {
            // RCP-014 §9.6: the bundle is the device's, the proof the account's.
            Some(device) => Pairing::initiate_as_device(
                self.id.public,
                device.pairing_device(),
                &mut bs,
                self.app_ik,
                options,
                now_secs() * 1000,
            ),
            None => Pairing::initiate_with_options(
                &self.id.keypair(),
                &mut bs,
                self.app_ik,
                options,
                now_secs() * 1000,
            ),
        }
        .unwrap();
        self.pairing = Some(pairing);
        self.send_bootstrap_payload(&init);
    }

    /// A bootstrap-completing envelope with `payload` as its content.
    pub fn send_bootstrap_payload(&mut self, payload: &[u8]) {
        let hint = Some(PeerId(self.id.public));
        let env = self.seal(MSG_TYPE_HANDSHAKE, payload, hint);
        self.send_bytes(&env);
    }

    /// Do what a pairing step asks for: send its messages, switch to its session, send the
    /// new session's first message.
    pub fn apply(&mut self, outputs: Vec<PairingOutput>) {
        for output in outputs {
            match output {
                PairingOutput::Send(payload) => self.send(MSG_TYPE_HANDSHAKE, &payload),
                PairingOutput::ShowSas(sas) => self.sas = Some(sas),
                PairingOutput::Session(session) => self.session = *session,
                PairingOutput::Established { sas_verified } => {
                    self.sas_verified = Some(sas_verified);
                    if self.pairing.as_ref().is_some_and(|p| {
                        p.role() == rtci_chat_core::bootstrap::pairing::Role::Initiator
                    }) {
                        self.send(0x03, &[]);
                    }
                    self.pairing = None;
                }
            }
        }
    }

    /// Feed a handshake message of the app to our pairing.
    pub fn on_handshake(&mut self, payload: &[u8]) {
        let Some(pairing) = self.pairing.as_mut() else {
            return;
        };
        let outputs = pairing
            .on_message(payload, &mut self.nonces, now_secs() * 1000)
            .expect("the app's handshake message is valid");
        self.apply(outputs);
    }

    /// Whether our pairing still has protocol steps to take without a user (it is not
    /// waiting for our SAS confirmation).
    fn pairing_running(&self) -> bool {
        self.pairing.as_ref().is_some_and(|p| {
            p.state() != PairingState::SasPending || p.awaiting_peer_confirmation()
        })
    }

    /// The next envelope the app sends within `window`, as wire bytes.
    pub async fn next_raw(&mut self, window: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + window;
        while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, self.events.recv()).await {
            let RtcEvent::DataChannelMessage { payload, .. } = ev else {
                continue;
            };
            let Ok(v) = serde_json::from_slice::<Value>(&payload) else {
                continue;
            };
            if v["type"] != "chat" {
                continue;
            }
            return Some(hex::decode(v["payload"].as_str().unwrap()).unwrap());
        }
        None
    }

    /// The next envelope the app sends within `window`, decrypted, whatever its type. One a
    /// post-quantum session holds for its epoch key (RCP-015 §6.3) is waited past; the
    /// envelopes it releases later go to the backlog.
    pub async fn next_envelope(&mut self, window: Duration) -> Option<DecryptedEnvelope> {
        let deadline = tokio::time::Instant::now() + window;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let bytes = self.next_raw(left).await?;
            match receive_envelope(&mut self.session, &bytes, now_secs())
                .expect("an envelope from the app decrypts under the session")
            {
                EnvelopeReceipt::Decrypted { envelope, released } => {
                    self.backlog.extend(released);
                    return Some(envelope);
                }
                EnvelopeReceipt::Held => continue,
            }
        }
    }

    /// The next envelope the app sends within `window`, as the session took it: decrypted
    /// (with what it released), or held for its post-quantum epoch key.
    pub async fn next_receipt(&mut self, window: Duration) -> Option<EnvelopeReceipt> {
        let bytes = self.next_raw(window).await?;
        Some(
            receive_envelope(&mut self.session, &bytes, now_secs())
                .expect("an envelope from the app decrypts under the session"),
        )
    }

    /// The post-quantum epoch of our session with the app, `None` for a classical one.
    pub fn pq_epoch(&self) -> Option<u32> {
        self.session.pq_epoch()
    }

    /// Start a RCP-015 epoch with our next message, if we hold the next one (MAY-001).
    pub fn request_pq_epoch(&mut self) {
        if let Ratchet::PostQuantum(s) = &mut self.session {
            s.request_epoch();
        }
    }

    /// Whether our session owes the app a repeat of its pending ciphertext (RCP-015-MUST-014).
    pub fn pq_repeat_due(&self) -> bool {
        self.session.pq_repeat_due()
    }

    /// Carry the pairing through: answer the app's handshake messages until the RCP-002
    /// session is established (or the pairing waits for a user). Other envelopes read on
    /// the way are kept for [`RawPeer::receive`].
    pub async fn complete_pairing(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while self.pairing_running() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let d = self
                .next_envelope(left)
                .await
                .expect("the app carries the pairing on");
            if d.msg_type == MSG_TYPE_HANDSHAKE {
                self.on_handshake(&d.plaintext);
                continue;
            }
            // Any other envelope under the new session is its first message: the
            // responder's RCP-002 ACCEPTED → ESTABLISHED (RCP-002-MUST-021), as a client does.
            if self
                .pairing
                .as_ref()
                .is_some_and(|p| p.state() == PairingState::Accepted)
            {
                let outputs = self.pairing.as_mut().unwrap().on_first_message();
                self.apply(outputs);
            }
            if !self.take_list(&d) {
                self.backlog.push_back(d);
            }
        }
    }

    /// A DEVICE_LIST the app sent (RCP-014 §4.2): kept in [`RawPeer::lists`], not handed to
    /// the test. True when `d` was one.
    fn take_list(&mut self, d: &DecryptedEnvelope) -> bool {
        if d.msg_type != MessageType::DeviceList as u8 {
            return false;
        }
        if let Ok(DeviceListMessage::List(list)) = DeviceListMessage::from_cbor(&d.plaintext) {
            self.lists.push(list);
        }
        true
    }

    /// The binding a conforming peer sends for this connection (RCP-001 §10.5.1).
    pub fn binding(&self) -> rtci_chat_protocol::channel_binding::ChannelBinding {
        rtci_chat_protocol::channel_binding::ChannelBinding::from_sdps(
            &self.local_sdp,
            &self.remote_sdp,
        )
        .unwrap()
    }

    /// Envelopes the app sends within `window`, decrypted (identity frames are skipped, and
    /// so are the handshake messages of a pairing under way, which are answered).
    /// Stops early once `until` holds for a received envelope.
    pub async fn receive(
        &mut self,
        window: Duration,
        mut until: impl FnMut(&DecryptedEnvelope) -> bool,
    ) -> Vec<DecryptedEnvelope> {
        let deadline = tokio::time::Instant::now() + window;
        self.complete_pairing().await;
        let mut out = Vec::new();
        loop {
            let d = match self.backlog.pop_front() {
                Some(d) => d,
                None => {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    match self.next_envelope(left).await {
                        Some(d) => d,
                        None => break,
                    }
                }
            };
            if d.msg_type == MSG_TYPE_HANDSHAKE && self.pairing.is_some() {
                self.on_handshake(&d.plaintext);
                continue;
            }
            if self.take_list(&d) {
                continue;
            }
            let stop = until(&d);
            out.push(d);
            if stop {
                break;
            }
        }
        out
    }

    /// The app scans a code of ours: register, show `app` the code, answer its offer and
    /// read its bootstrap-completing envelope. Returns the peer (holding the bootstrap
    /// session, no pairing yet), the seed of the code and the app's BootstrapHandshake.
    pub async fn presented(relay: &Relay, app: &App) -> (RawPeer, [u8; 32], DecryptedEnvelope) {
        RawPeer::presented_as(relay, app, true).await
    }

    /// [`RawPeer::presented`] as a client of an earlier revision (RCP-014 §9.7).
    pub async fn presented_legacy(
        relay: &Relay,
        app: &App,
    ) -> (RawPeer, [u8; 32], DecryptedEnvelope) {
        RawPeer::presented_as(relay, app, false).await
    }

    async fn presented_as(
        relay: &Relay,
        app: &App,
        as_device: bool,
    ) -> (RawPeer, [u8; 32], DecryptedEnvelope) {
        use rtci_chat_protocol::ProtocolCodec as _;
        let id = Identity::new();
        let device = as_device.then(|| RawDevice::first_of(&id));
        let qr =
            rtci_chat_core::bootstrap::generate_qr_payload_with_ratchet(&id.public, None).unwrap();
        let mut ws = relay.ws().await;
        let r = match &device {
            Some(d) => register_device(&mut ws, &id, d).await,
            None => register(&mut ws, &id).await,
        };
        assert_eq!(r["type"], "registered", "{r}");
        app.handle
            .pair_with_code(&qr.text)
            .await
            .expect("the app takes our code");
        let app_hex = app.handle.peer_id().to_owned();
        let app_ik: [u8; 32] = hex::decode(app.handle.public_key())
            .unwrap()
            .try_into()
            .unwrap();
        let mut link = Link::answer(&mut ws, &id, device.as_ref(), &app_hex).await;
        // The app's first envelope: its identity key as source hint.
        let bytes = loop {
            let ev = next_rtc(&mut link.events, 20).await;
            let RtcEvent::DataChannelMessage { payload, .. } = ev else {
                continue;
            };
            let Ok(v) = serde_json::from_slice::<Value>(&payload) else {
                continue;
            };
            if v["type"] == "chat" {
                break hex::decode(v["payload"].as_str().unwrap()).unwrap();
            }
        };
        let envelope = rtci_chat_protocol::codec::CborCodec.decode(&bytes).unwrap();
        assert_eq!(
            envelope.cleartext_header.source_hint,
            Some(PeerId(app_ik)),
            "RCP-001-MUST-063: the scanner's first envelope carries its identity key"
        );
        let bs = rtci_chat_core::bootstrap::derive_bootstrap_secret(&qr.seed, &id.public, &app_ik)
            .unwrap();
        let mut session: Ratchet = DoubleRatchetSession::initialize_responder(
            bs,
            x25519_dalek::StaticSecret::from(qr.ratchet_secret),
        )
        .unwrap()
        .into();
        let first = decrypt_from_envelope(&mut session, &bytes)
            .expect("the app's bootstrap envelope decrypts under the code's session");
        let peer = RawPeer {
            id,
            device,
            lists: Vec::new(),
            app_peer: PeerId::from_public_key(&app_ik),
            session,
            pairing_options: PairingOptions::default(),
            app_ik,
            bs,
            pairing: None,
            nonces: NonceTracker::default(),
            sas: None,
            sas_verified: None,
            backlog: Default::default(),
            ws,
            rtc: Some(link.rtc),
            events: link.events,
            channel: link.channel,
            local_sdp: link.local_sdp,
            remote_sdp: link.remote_sdp,
            opened_at: link.opened_at,
        };
        (peer, qr.seed, first)
    }

    /// Answer the app's BootstrapHandshake `init` as the presenter of the code with `seed`.
    pub fn respond(&mut self, seed: &[u8; 32], init: &[u8], request_sas: bool) {
        let options = PairingOptions {
            request_sas,
            ..self.pairing_options
        };
        let (pairing, outputs) = match &self.device {
            Some(device) => Pairing::respond_as_device(
                self.id.public,
                device.pairing_device(),
                &BootstrapKey::Seed(seed),
                init,
                Some(&self.app_ik),
                &mut self.nonces,
                options,
                now_secs() * 1000,
            ),
            None => Pairing::respond_with_options(
                &self.id.keypair(),
                &BootstrapKey::Seed(seed),
                init,
                Some(&self.app_ik),
                &mut self.nonces,
                options,
                now_secs() * 1000,
            ),
        }
        .expect("the app's BootstrapHandshake verifies");
        self.pairing = Some(pairing);
        self.apply(outputs);
    }

    /// The presenter's last step: the next envelope of the app is the first message of the
    /// RCP-002 session.
    pub async fn expect_first_message(&mut self) -> DecryptedEnvelope {
        let d = self
            .next_envelope(Duration::from_secs(20))
            .await
            .expect("the app sends the session's first message");
        if let Some(pairing) = self.pairing.as_mut() {
            let outputs = pairing.on_first_message();
            self.apply(outputs);
        }
        d
    }
}

/// One WebRTC connection to the app with its `rtci-chat` data channel open.
struct Link {
    rtc: RtcHandle,
    events: Receiver<RtcEvent>,
    channel: usize,
    local_sdp: String,
    remote_sdp: String,
    opened_at: tokio::time::Instant,
}

/// The identity frame a scripted peer opens its channel with: a device's (RCP-014-MUST-013)
/// or the plain one of an earlier revision.
fn identity_frame(id: &Identity, device: Option<&RawDevice>) -> String {
    match device {
        Some(d) => d.identity_frame(&id.peer_id),
        None => json!({"type": "identity", "peerId": id.peer_id}).to_string(),
    }
}

impl Link {
    /// Offer through the relay, apply the app's answer, wait for the channel and send the
    /// identity frame clients open it with.
    async fn offer(ws: &mut Ws, id: &Identity, device: Option<&RawDevice>, app_hex: &str) -> Link {
        let (rtc, mut events) = rtci_chat_rtc::spawn(RtcConfig {
            data_channel: Some("rtci-chat".into()),
            mdns: false,
            ..Default::default()
        })
        .await
        .expect("rtc");
        rtc.create_offer().unwrap();
        let local_sdp = loop {
            match next_rtc(&mut events, 20).await {
                RtcEvent::LocalDescription(d) => break d.sdp.clone(),
                _ => continue,
            }
        };
        ws_send(
            ws,
            json!({
                "type": "rtc_offer",
                "to": app_hex,
                "payload": json!({"type": "offer", "sdp": local_sdp}).to_string(),
            }),
        )
        .await;
        let answer = ws_recv_type(ws, "rtc_answer", Duration::from_secs(20))
            .await
            .expect("the app answers an offer while its pairing code is open");
        assert_eq!(answer["from"], app_hex);
        let payload: Value = serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap();
        let remote_sdp = payload["sdp"].as_str().unwrap().to_owned();
        rtc.set_remote_description(RTCSessionDescription::answer(remote_sdp.clone()).unwrap())
            .unwrap();
        let channel = loop {
            match next_rtc(&mut events, 30).await {
                RtcEvent::DataChannelOpen { id, .. } => break id,
                _ => continue,
            }
        };
        let opened_at = tokio::time::Instant::now();
        rtc.send_text(channel, identity_frame(id, device)).unwrap();
        Link {
            rtc,
            events,
            channel,
            local_sdp,
            remote_sdp,
            opened_at,
        }
    }
}

impl Link {
    /// Answer the app's next offer and open the channel with our identity frame. Offers it
    /// made while we were away have timed out on its side, so an answer that opens no
    /// channel is followed by the next offer.
    async fn answer(ws: &mut Ws, id: &Identity, device: Option<&RawDevice>, app_hex: &str) -> Link {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let offer = ws_recv_type(ws, "rtc_offer", left)
                .await
                .expect("the app offers a connection to a contact it has messages for");
            if offer["from"] != app_hex {
                continue;
            }
            let payload: Value = serde_json::from_str(offer["payload"].as_str().unwrap()).unwrap();
            let remote_sdp = payload["sdp"].as_str().unwrap().to_owned();
            let (rtc, mut events) = rtci_chat_rtc::spawn(RtcConfig {
                mdns: false,
                ..Default::default()
            })
            .await
            .expect("rtc");
            rtc.set_remote_description(RTCSessionDescription::offer(remote_sdp.clone()).unwrap())
                .unwrap();
            let mut local_sdp = None;
            let mut channel = None;
            let opened = tokio::time::timeout(Duration::from_secs(12), async {
                while let Some(ev) = events.recv().await {
                    match ev {
                        RtcEvent::LocalDescription(d) => {
                            ws_send(
                                ws,
                                json!({
                                    "type": "rtc_answer",
                                    "to": app_hex,
                                    "payload": json!({"type": "answer", "sdp": d.sdp}).to_string(),
                                }),
                            )
                            .await;
                            local_sdp = Some(d.sdp.clone());
                        }
                        RtcEvent::DataChannelOpen { id, .. } => {
                            channel = Some(id);
                            break;
                        }
                        _ => {}
                    }
                }
            })
            .await;
            let (Ok(()), Some(local_sdp), Some(channel)) = (opened, local_sdp, channel) else {
                rtc.close().await;
                continue;
            };
            rtc.send_text(channel, identity_frame(id, device)).unwrap();
            return Link {
                rtc,
                events,
                channel,
                local_sdp,
                remote_sdp,
                opened_at: tokio::time::Instant::now(),
            };
        }
    }
}

async fn next_rtc(events: &mut Receiver<RtcEvent>, secs: u64) -> RtcEvent {
    tokio::time::timeout(Duration::from_secs(secs), events.recv())
        .await
        .expect("timed out waiting for the connection")
        .expect("connection task ended")
}
