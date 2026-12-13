//! Integration tests for opt-in RCP-013 SFU (`--sfu` / `RELAY_SFU=1`) and RCP-016
//! hardened Sealed Sender Mailbox HTTP + WebSocket endpoints on `rtci-chat-relay`.

use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use ed25519_dalek::Signer as _;
use futures_util::{SinkExt, StreamExt};
use rtci::rtp;
use rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
use rtci::shared::marshal::{Marshal, Unmarshal};
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_crypto::sealed_sender::{
    DeliveryAuthKey, DeliveryKeyPair, MailboxKey, SealedEnvelope, SenderCertificate,
};
use rtci_chat_mls::{DeviceTrustStore, MlsDevice};
use rtci_chat_protocol::relay_auth::{RelayName, register_signable};
use rtci_chat_relay_server::sfu::SfuRosterRequest;
use rtci_chat_sframe::{AUDIO_CONTEXT_ID, GroupMediaCipher, SFrameSuite};
use rtci_chat_sfu::{
    AuthorizedRoster, DEFAULT_ADMISSION_TOKEN_TTL_SECS, RoomAdmissionToken, derive_room_id,
};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Relay {
    child: Child,
    port: u16,
    dir: PathBuf,
    cleanup_dir: bool,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if self.cleanup_dir {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn http_client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::new()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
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
    async fn start(args: &[&str], envs: &[(&str, &str)], dir: Option<PathBuf>) -> Self {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (dir, cleanup_dir) = match dir {
            Some(d) => (d, false),
            None => {
                let d = std::env::temp_dir()
                    .join(format!("rtci-relay-sfu-mbx-{}-{seq}", std::process::id()));
                std::fs::create_dir_all(&d).unwrap();
                (d, true)
            }
        };
        let key_path = dir.join("relay.key");
        let auth_key_path = dir.join("relay-authority.cbor");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rtci-chat-relay"));
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(args)
            .env("RELAY_PORT", "0")
            .env("RELAY_KEY_FILE", &key_path)
            .env("RELAY_AUTHORITY_KEY_FILE", &auth_key_path)
            .env("RELAY_CONN_PER_MINUTE", "1000")
            .env("RELAY_MAX_PEERS_PER_IP", "16")
            .env("RELAY_MAX_CONNS_PER_IP", "32")
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn rtci-chat-relay");
        let stdout = child.stdout.take().unwrap();
        let port = listening_port(stdout).await;
        Self {
            child,
            port,
            dir,
            cleanup_dir,
        }
    }

    fn base_http(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.port)
    }
}

async fn connect_and_register(relay: &Relay, kp: &IdentityKeyPair) -> Ws {
    let (mut ws, _) = connect_async(&relay.ws_url()).await.unwrap();
    let peer_hex = hex::encode(kp.peer_id());
    ws.send(Message::Text(
        json!({ "type": "register", "peer_id": peer_hex })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let challenge: Value = loop {
        let msg = ws.next().await.unwrap().unwrap();
        if let Message::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == "challenge" {
                break v;
            }
        }
    };
    let nonce_hex = challenge["nonce"].as_str().unwrap();
    let nonce: [u8; 32] = hex::decode(nonce_hex).unwrap().try_into().unwrap();
    let relay_name = RelayName::parse(&format!("127.0.0.1:{}", relay.port)).unwrap();
    let signable = register_signable(1, &nonce, &relay_name, None);
    let sig = kp.signing_key.sign(&signable).to_bytes();
    ws.send(Message::Text(
        json!({
            "type": "register",
            "peer_id": peer_hex,
            "alg": 1,
            "pubkey": hex::encode(kp.public_key_bytes()),
            "nonce": nonce_hex,
            "relay": relay_name.as_str(),
            "signature": hex::encode(sig),
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    loop {
        let msg = ws.next().await.unwrap().unwrap();
        if let Message::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == "registered" {
                break;
            }
        }
    }
    ws
}

async fn recv_ws_type(ws: &mut Ws, expected: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = ws.next().await.unwrap().unwrap();
            if let Message::Text(t) = msg {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == expected {
                    return v;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for WS frame type {expected}"))
}

#[tokio::test]
async fn sfu_and_mailbox_are_gated_off_by_default() {
    // Signaling-only default (no --sfu, no SIGNALING_ONLY=0): BOTH SFU and mailbox return 404.
    let relay_default = Relay::start(&[], &[], None).await;
    let http = http_client();
    let dummy_id = hex::encode([0x11u8; 32]);

    let sfu_resp = http
        .post(format!(
            "{}/v1/sfu/rooms/{dummy_id}/roster",
            relay_default.base_http()
        ))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(sfu_resp.status().as_u16(), 404);

    let mbx_resp = http
        .get(format!(
            "{}/v1/mailbox/{dummy_id}",
            relay_default.base_http()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(mbx_resp.status().as_u16(), 404);

    // Relay profile without --sfu / RELAY_SFU=1: mailbox IS mounted, SFU stays 404!
    let relay_no_sfu = Relay::start(&[], &[("SIGNALING_ONLY", "0")], None).await;
    let sfu_resp2 = http
        .post(format!(
            "{}/v1/sfu/rooms/{dummy_id}/roster",
            relay_no_sfu.base_http()
        ))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(sfu_resp2.status().as_u16(), 404);

    let mbx_resp2 = http
        .get(format!(
            "{}/v1/mailbox/{dummy_id}",
            relay_no_sfu.base_http()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(mbx_resp2.status().as_u16(), 200);
}

#[tokio::test]
async fn sfu_opt_in_admits_forwards_ciphertext_untouched_and_evicts_on_removal() {
    let relay = Relay::start(&["--sfu"], &[("SIGNALING_ONLY", "0")], None).await;
    let http = http_client();
    let t_now = now_secs();

    // Form 3-member MLS group (Alice, Bob, Carol).
    let ak_a = IdentityKeyPair::from_secret_bytes(&[0x11; 32]);
    let dk_a = DeviceKeyPair::from_secret_bytes(&[0x12; 32]);
    let cert_a = DeviceCertificate::sign(&ak_a, &dk_a.public_key_bytes(), t_now);
    let dev_a = MlsDevice::new(&dk_a, &cert_a, DeviceTrustStore::new()).unwrap();

    let ak_b = IdentityKeyPair::from_secret_bytes(&[0x21; 32]);
    let dk_b = DeviceKeyPair::from_secret_bytes(&[0x22; 32]);
    let cert_b = DeviceCertificate::sign(&ak_b, &dk_b.public_key_bytes(), t_now);
    let dev_b = MlsDevice::new(&dk_b, &cert_b, DeviceTrustStore::new()).unwrap();

    let ak_c = IdentityKeyPair::from_secret_bytes(&[0x31; 32]);
    let dk_c = DeviceKeyPair::from_secret_bytes(&[0x32; 32]);
    let cert_c = DeviceCertificate::sign(&ak_c, &dk_c.public_key_bytes(), t_now);
    let dev_c = MlsDevice::new(&dk_c, &cert_c, DeviceTrustStore::new()).unwrap();

    let mut group_a = dev_a.create_group(t_now).unwrap();
    let kp_b = dev_b.generate_key_package(t_now, 86_400).unwrap();
    let kp_c = dev_c.generate_key_package(t_now, 86_400).unwrap();
    let commit = group_a.add_members(&[&kp_b, &kp_c], t_now).unwrap();
    let welcome = commit.welcome_bytes.as_ref().unwrap();
    let mut group_b = dev_b.join_from_welcome(welcome, t_now).unwrap();
    let group_c = dev_c.join_from_welcome(welcome, t_now).unwrap();

    let room_id = derive_room_id(&group_a.group_id(), &[0xAB; 16]);
    let room_hex = hex::encode(room_id);

    // Push zero-secret MLS roster via HTTP.
    let roster = AuthorizedRoster::from_mls_group(&group_a).unwrap();
    let roster_req = SfuRosterRequest::from_roster(&roster);
    let resp = http
        .post(format!(
            "{}/v1/sfu/rooms/{room_hex}/roster",
            relay.base_http()
        ))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_string(&roster_req).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Connect Alice, Bob, Carol over WS and join via RoomAdmissionToken.
    let mut ws_a = connect_and_register(&relay, &ak_a).await;
    let mut ws_b = connect_and_register(&relay, &ak_b).await;
    let mut ws_c = connect_and_register(&relay, &ak_c).await;

    let tok_a = RoomAdmissionToken::sign_for_mls_group(
        &group_a,
        &dk_a,
        &cert_a,
        room_id,
        t_now,
        DEFAULT_ADMISSION_TOKEN_TTL_SECS,
    )
    .unwrap();
    let tok_b = RoomAdmissionToken::sign_for_mls_group(
        &group_b,
        &dk_b,
        &cert_b,
        room_id,
        t_now,
        DEFAULT_ADMISSION_TOKEN_TTL_SECS,
    )
    .unwrap();
    let tok_c = RoomAdmissionToken::sign_for_mls_group(
        &group_c,
        &dk_c,
        &cert_c,
        room_id,
        t_now,
        DEFAULT_ADMISSION_TOKEN_TTL_SECS,
    )
    .unwrap();

    ws_a.send(Message::Text(
        json!({
            "type": "sfu_join",
            "room_id": room_hex,
            "token": BASE64.encode(tok_a.to_cbor().unwrap()),
            "tracks": [{ "track_id": "alice-audio", "kind": "audio" }]
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let joined_a = recv_ws_type(&mut ws_a, "sfu_joined").await;
    let alice_pid = joined_a["participant_id"].as_str().unwrap().to_owned();

    // Anti-replay: re-submitting tok_a over HTTP must be rejected (401)!
    let replay_resp = http
        .post(format!(
            "{}/v1/sfu/rooms/{room_hex}/join",
            relay.base_http()
        ))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(json!({ "token_cbor_b64": BASE64.encode(tok_a.to_cbor().unwrap()) }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status().as_u16(), 401);

    ws_b.send(Message::Text(
        json!({
            "type": "sfu_join",
            "room_id": room_hex,
            "token": BASE64.encode(tok_b.to_cbor().unwrap()),
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let _ = recv_ws_type(&mut ws_b, "sfu_joined").await;

    ws_c.send(Message::Text(
        json!({
            "type": "sfu_join",
            "room_id": room_hex,
            "token": BASE64.encode(tok_c.to_cbor().unwrap()),
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let joined_c = recv_ws_type(&mut ws_c, "sfu_joined").await;
    let carol_pid = joined_c["participant_id"].as_str().unwrap().to_owned();

    // Alice SFrame-encrypts an audio frame with RFC 6464 AudioLevelExtension and sends via sfu_rtp.
    let mut sf_a =
        GroupMediaCipher::from_mls_group(&group_a, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut sf_b =
        GroupMediaCipher::from_mls_group(&group_b, SFrameSuite::Aes256GcmSha512_128).unwrap();
    let mut sf_c =
        GroupMediaCipher::from_mls_group(&group_c, SFrameSuite::Aes256GcmSha512_128).unwrap();

    let plaintext = b"SFU_ZERO_PLAINTEXT_OPUS_AUDIO_FRAME";
    let ct = sf_a
        .encrypt_frame(AUDIO_CONTEXT_ID, &[], plaintext)
        .unwrap();

    let mut hdr = rtp::header::Header {
        ssrc: 0x1020_3040,
        sequence_number: 1,
        timestamp: 960,
        ..Default::default()
    };
    let ext = AudioLevelExtension {
        level: 10,
        voice: true,
    }
    .marshal()
    .unwrap();
    hdr.set_extension(1, ext.freeze()).unwrap();
    let rtp_pkt = rtp::Packet {
        header: hdr,
        payload: Bytes::from(ct.clone()),
    };
    let raw_rtp = rtp_pkt.marshal().unwrap();

    ws_a.send(Message::Text(
        json!({
            "type": "sfu_rtp",
            "room_id": room_hex,
            "track_id": "alice-audio",
            "keyframe_start": true,
            "payload": BASE64.encode(&raw_rtp),
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let fwd_b = recv_ws_type(&mut ws_b, "sfu_rtp").await;
    let fwd_c = recv_ws_type(&mut ws_c, "sfu_rtp").await;
    let spk_b = recv_ws_type(&mut ws_b, "sfu_speaker").await;
    assert_eq!(spk_b["speaker"].as_str().unwrap(), alice_pid);

    // Verify SFU forwarded SFrame ciphertext byte-for-byte untouched and Bob/Carol decrypt!
    for fwd in [fwd_b, fwd_c] {
        let bytes = BASE64
            .decode(fwd["payload"].as_str().unwrap().as_bytes())
            .unwrap();
        let mut slice = bytes.as_slice();
        let parsed = rtp::Packet::unmarshal(&mut slice).unwrap();
        assert_eq!(parsed.payload.as_ref(), ct.as_slice());
    }
    let dec_b = sf_b.decrypt_frame(&[], &ct).unwrap();
    let dec_c = sf_c.decrypt_frame(&[], &ct).unwrap();
    assert_eq!(&*dec_b.plaintext, plaintext);
    assert_eq!(&*dec_c.plaintext, plaintext);

    // Remove Carol in MLS -> push updated roster over WS -> Carol is immediately evicted!
    let rm = group_a.remove_peer(&ak_c.peer_id()).unwrap();
    group_b.process_commit(&rm.commit_bytes, t_now + 1).unwrap();
    let new_roster = AuthorizedRoster::from_mls_group(&group_a).unwrap();
    let new_req = SfuRosterRequest::from_roster(&new_roster);

    ws_a.send(Message::Text(
        json!({
            "type": "sfu_roster",
            "room_id": room_hex,
            "group_id": new_req.group_id,
            "epoch": new_req.epoch,
            "members": new_req.members,
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let upd = recv_ws_type(&mut ws_a, "sfu_roster_updated").await;
    assert_eq!(upd["evicted"], json!([carol_pid]));
    let ev_c = recv_ws_type(&mut ws_c, "sfu_evicted").await;
    assert_eq!(ev_c["participant_id"].as_str().unwrap(), carol_pid);
}

#[tokio::test]
async fn sealed_mailbox_http_auth_two_phase_ack_and_encrypted_persistence() {
    let dir = std::env::temp_dir().join(format!("rtci-relay-mbx-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mbx_file = dir.join("sealed.rcp16");
    let mbx_key_hex = hex::encode([0x7Au8; 32]);

    let ak_alice = IdentityKeyPair::from_secret_bytes(&[0x41; 32]);
    let dk_alice = DeviceKeyPair::from_secret_bytes(&[0x42; 32]);
    let ak_bob = IdentityKeyPair::from_secret_bytes(&[0x51; 32]);
    let bob_delivery = DeliveryKeyPair::generate(1);
    let bob_mbx_key = MailboxKey::from_bytes([0x55; 32]);
    let blinded = bob_mbx_key.derive_mailbox_id(&ak_bob.peer_id());
    let blinded_hex = hex::encode(blinded);

    let auth_key = DeliveryAuthKey::from_bytes([0x66; 32]);
    let auth_tok = auth_key.derive_token(&blinded, 1);
    let verifier_hex = hex::encode(auth_tok.verifier().as_bytes());

    let t_ms = now_ms();
    let cert = SenderCertificate::sign(
        &ak_alice,
        &dk_alice.public_key_bytes(),
        1,
        t_ms,
        t_ms + 3_600_000,
        None,
    )
    .unwrap();
    let env1 = SealedEnvelope::seal(&bob_delivery.public_key(), blinded, &cert, b"offline-msg-1")
        .unwrap()
        .to_bytes();
    let env2 = SealedEnvelope::seal(&bob_delivery.public_key(), blinded, &cert, b"offline-msg-2")
        .unwrap()
        .to_bytes();

    let http = http_client();
    {
        let relay = Relay::start(
            &[],
            &[
                ("SIGNALING_ONLY", "0"),
                ("SEALED_MAILBOX_PATH", mbx_file.to_str().unwrap()),
                ("SEALED_MAILBOX_KEY_HEX", &mbx_key_hex),
            ],
            Some(dir.clone()),
        )
        .await;

        // Register verifier digest on Bob's blinded mailbox.
        let put_v = http
            .put(format!(
                "{}/v1/mailbox/{blinded_hex}/verifiers",
                relay.base_http()
            ))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json!({ "verifiers": [verifier_hex] }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(put_v.status().as_u16(), 200);

        // Unauthenticated submit without token -> 401.
        let unauth = http
            .post(format!("{}/v1/mailbox/{blinded_hex}", relay.base_http()))
            .body(env1.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        // Oversize body -> 413.
        let oversize = http
            .post(format!("{}/v1/mailbox/{blinded_hex}", relay.base_http()))
            .header("X-Delivery-Auth-Token", hex::encode(auth_tok.as_bytes()))
            .body(vec![0u8; 20_000])
            .send()
            .await
            .unwrap();
        assert_eq!(oversize.status().as_u16(), 413);

        // Invalid wire framing -> 400.
        let bad_wire = http
            .post(format!("{}/v1/mailbox/{blinded_hex}", relay.base_http()))
            .header("X-Delivery-Auth-Token", hex::encode(auth_tok.as_bytes()))
            .body(vec![0xFFu8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_wire.status().as_u16(), 400);

        // Valid unauthenticated sealed submits with DeliveryAuthToken + TTL -> 202.
        for env in [&env1, &env2] {
            let ok = http
                .post(format!("{}/v1/mailbox/{blinded_hex}", relay.base_http()))
                .header("X-Delivery-Auth-Token", hex::encode(auth_tok.as_bytes()))
                .header("X-Message-TTL-Ms", "300000")
                .body(env.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status().as_u16(), 202);
        }

        // Two-phase peek does NOT delete yet.
        let peek1_txt = http
            .get(format!("{}/v1/mailbox/{blinded_hex}", relay.base_http()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let peek1: Value = serde_json::from_str(&peek1_txt).unwrap();
        assert_eq!(peek1["envelopes"].as_array().unwrap().len(), 2);
        let id1 = peek1["envelopes"][0]["id"].as_u64().unwrap();

        // ACK only the first receipt -> 1 remains!
        let ack1_txt = http
            .post(format!(
                "{}/v1/mailbox/{blinded_hex}/ack",
                relay.base_http()
            ))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(json!({ "ids": [id1] }).to_string())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let ack1: Value = serde_json::from_str(&ack1_txt).unwrap();
        assert_eq!(ack1["acked"].as_u64().unwrap(), 1);
    }

    // Restart relay from encrypted-at-rest persistent snapshot: env2 & verifier survive!
    {
        let relay2 = Relay::start(
            &[],
            &[
                ("SIGNALING_ONLY", "0"),
                ("SEALED_MAILBOX_PATH", mbx_file.to_str().unwrap()),
                ("SEALED_MAILBOX_KEY_HEX", &mbx_key_hex),
            ],
            Some(dir.clone()),
        )
        .await;

        let drained_txt = http
            .get(format!(
                "{}/v1/mailbox/{blinded_hex}?drain=1",
                relay2.base_http()
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let drained: Value = serde_json::from_str(&drained_txt).unwrap();
        assert_eq!(drained["drained"], json!(true));
        let arr = drained["envelopes"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let got_bytes = BASE64
            .decode(arr[0]["envelope_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(got_bytes, env2);

        // Mailbox is now completely empty.
        let empty_txt = http
            .get(format!("{}/v1/mailbox/{blinded_hex}", relay2.base_http()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let empty: Value = serde_json::from_str(&empty_txt).unwrap();
        assert!(empty["envelopes"].as_array().unwrap().is_empty());
    }

    let _ = std::fs::remove_dir_all(&dir);
}
