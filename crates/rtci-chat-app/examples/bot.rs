//! A headless RTCI Chat peer for scripts and interop tests (the plan's "bot").
//!
//! ```text
//! cargo run -p rtci-chat-app --example bot -- --relay ws://127.0.0.1:8080/ws \
//!     --data-dir /tmp/bot [--show-code | --pair CODE] [--echo] [--host-only] [--bind IP]
//!     [--downloads DIR] [--accept-files]
//! ```
//!
//! Prints one JSON object per line on stdout: `ready` (peer id), `code` (with
//! `--show-code`; the pairing code in its text form, without blanks), `pairing` (a pairing
//! was started with `pair`), `sas` (the verification code to compare), `paired` (the pairing
//! completed; `sas_verified`), `pairing_failed`, `code_closed`, `contact`,
//! `contact_removed`, `path`, `relay`, `message`, `notice`, `call` (state and video
//! changes) and, during a call, once a second `media` (RTP packets received per kind) and
//! `quality`, plus `bitrate` (the congestion controller's estimate) and `video` (the
//! contact's or our video starting or stopping). Reads commands on stdin, one per line:
//! `send <peer-id> <text>`, `code`, `pair <code>`, `sas-confirm <peer-id>`, `sas-reject
//! <peer-id>` (the answer to a `sas` line), `call <peer-id> [video]`, `accept
//! [call-id]`, `reject [call-id]`, `hangup [call-id]`, `video on|off [call-id]` (renegotiate
//! our video), `network-changed` (restart ICE as after an interface change), `quit`. With
//! `--echo` every received message is answered with `echo: <text>`.
//!
//! Files (RCP-010): `sendfile <peer-id> <path>`, `acceptfile [id]`, `declinefile [id]`,
//! `cancelfile [id]`. A `transfer` line is printed whenever a transfer changes state; a
//! received file's line carries its path and SHA-256 once it is complete. With
//! `--accept-files` every offer is accepted; received files go to `--downloads`.
//!
//! In a call the bot sends a 440 Hz tone (Opus, encoded with opus-rs) and, for a video call,
//! loops `testpattern.ivf` (VP8, 160x120, 30 fps: colour bars, a moving box and a frame
//! counter, written by the desktop app's encoder test `write_bot_ivf`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rtci_chat_app::KeyStorage;
use rtci_chat_app::{
    AppConfig, AppEvent, AppHandle, CallMedia, CallState, Direction, MediaEvent, MediaKind,
    TransferInfo, TransferState,
};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, BufReader};

const TEST_PATTERN: &[u8] = include_bytes!("testpattern.ivf");

fn out(v: serde_json::Value) {
    println!("{v}");
}

/// SHA-256 (hex) of a file, read 1 MiB at a time.
fn sha256_of(path: &std::path::Path) -> Option<String> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut block = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut block).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&block[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn transfer_line(t: &TransferInfo) -> serde_json::Value {
    let state = match t.state {
        TransferState::Cancelled { by_peer, reason } => {
            format!(
                "Cancelled({reason:?}{})",
                if by_peer { ", by peer" } else { "" }
            )
        }
        s => format!("{s:?}"),
    };
    let received = t.direction == Direction::Received && t.state == TransferState::Complete;
    json!({
        "event": "transfer", "id": t.id, "peer_id": t.peer_id,
        "direction": format!("{:?}", t.direction), "name": t.name, "size": t.size,
        "state": state, "bytes_done": t.bytes_done, "pending": t.pending,
        "path": t.path.as_ref().map(|p| p.display().to_string()),
        "sha256": if received { t.path.as_deref().and_then(sha256_of) } else { None },
    })
}

/// The frames of an IVF file.
fn ivf_frames(data: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let header = data
        .get(6..8)
        .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
        .unwrap_or(32);
    let mut at = header;
    while at + 12 <= data.len() {
        let len = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize;
        at += 12;
        let Some(frame) = data.get(at..at + len) else {
            break;
        };
        frames.push(frame.to_vec());
        at += len;
    }
    frames
}

/// Send the tone and the test pattern; report what arrives. `video` says whether the test
/// pattern is produced (the core drops it while our video is not negotiated).
async fn run_media(call_id: String, media: CallMedia, video: Arc<AtomicBool>) {
    let CallMedia { frames, mut events } = media;
    let sender = {
        let frames = frames.clone();
        tokio::task::spawn_blocking(move || {
            let mut enc = match opus_rs::OpusEncoder::new(48_000, 1, opus_rs::Application::Voip) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("opus encoder: {e}");
                    return;
                }
            };
            let pattern = ivf_frames(TEST_PATTERN);
            let mut pcm = vec![0f32; 960];
            let mut buf = vec![0u8; 1500];
            let mut phase = 0f32;
            let step = 2.0 * std::f32::consts::PI * 440.0 / 48_000.0;
            let start = std::time::Instant::now();
            for tick in 0u64.. {
                // 20 ms of audio every tick; a video frame every 33 ms or so (every third
                // 20 ms tick would be 60 ms; pace video by time instead).
                for s in pcm.iter_mut() {
                    *s = 0.3 * phase.sin();
                    phase = (phase + step) % (2.0 * std::f32::consts::PI);
                }
                if let Ok(n) = enc.encode(&pcm, 960, &mut buf)
                    && !frames.send(MediaKind::Audio, buf[..n].to_vec(), 960)
                {
                    return;
                }
                if video.load(Ordering::Relaxed) && !pattern.is_empty() {
                    let due = (start.elapsed().as_millis() as u64 * 30) / 1000;
                    let sent = (tick * 20 * 30) / 1000;
                    if due >= sent {
                        let f = &pattern[(sent as usize) % pattern.len()];
                        if !frames.send(MediaKind::Video, f.clone(), 3000) {
                            return;
                        }
                    }
                }
                let next = start + Duration::from_millis((tick + 1) * 20);
                std::thread::sleep(next.saturating_duration_since(std::time::Instant::now()));
            }
        })
    };
    let (mut audio, mut video_rx) = (0u64, 0u64);
    let mut report = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(MediaEvent::Rtp { kind: MediaKind::Audio, .. }) => audio += 1,
                Some(MediaEvent::Rtp { kind: MediaKind::Video, .. }) => video_rx += 1,
                Some(MediaEvent::Track { kind, mime_type }) => out(json!({
                    "event": "track", "call_id": call_id, "kind": format!("{kind:?}"), "mime_type": mime_type
                })),
                Some(MediaEvent::KeyframeRequested) => {}
                // Reported only: the bot's test tone is a fixed 64 kbit/s fullband stream.
                Some(MediaEvent::RemoteOpusParameters { fmtp }) => out(json!({
                    "event": "opus", "call_id": call_id, "fmtp": fmtp
                })),
                Some(MediaEvent::TargetBitrate { bps }) => out(json!({
                    "event": "bitrate", "call_id": call_id, "bps": bps
                })),
                Some(MediaEvent::RemoteVideo { sending }) => out(json!({
                    "event": "video", "call_id": call_id, "who": "remote", "sending": sending
                })),
                Some(MediaEvent::LocalVideo { sending }) => out(json!({
                    "event": "video", "call_id": call_id, "who": "local", "sending": sending
                })),
                None => break,
            },
            _ = report.tick() => out(json!({
                "event": "media", "call_id": call_id, "audio_rx": audio, "video_rx": video_rx
            })),
        }
    }
    out(
        json!({"event": "media", "call_id": call_id, "audio_rx": audio, "video_rx": video_rx, "final": true}),
    );
    drop(frames);
    let _ = sender.await;
}

async fn start_media(app: &AppHandle, call_id: &str, video: Arc<AtomicBool>) {
    match app.take_call_media(call_id).await {
        Ok(media) => {
            tokio::spawn(run_media(call_id.to_owned(), media, video));
        }
        Err(e) => out(json!({"event": "error", "text": e.to_string()})),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut relay = "wss://rtci.chat/ws".to_owned();
    let mut data_dir = PathBuf::from("rtci-chat-bot");
    let (mut show_code, mut pair, mut echo, mut host_only) = (false, None, false, false);
    let mut bind = None;
    let mut downloads = None;
    let mut accept_files = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--relay" => relay = args.next().ok_or("--relay needs a value")?,
            "--data-dir" => {
                data_dir = PathBuf::from(args.next().ok_or("--data-dir needs a value")?)
            }
            "--show-code" => show_code = true,
            "--pair" => pair = Some(args.next().ok_or("--pair needs a value")?),
            "--echo" => echo = true,
            "--host-only" => host_only = true,
            "--bind" => bind = Some(args.next().ok_or("--bind needs a value")?.parse()?),
            "--downloads" => {
                downloads = Some(PathBuf::from(
                    args.next().ok_or("--downloads needs a value")?,
                ))
            }
            "--accept-files" => accept_files = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }

    let mut cfg = AppConfig::new(data_dir, relay);
    // Headless (CI, containers): there is no keychain service, so the store's key is a file
    // in the data directory.
    cfg.key_storage = KeyStorage::File;
    // No user to compare verification codes; a contact who asks for the SAS still gets it
    // (the `sas` event) and can be answered with `sas-confirm` / `sas-reject`.
    cfg.request_sas = false;
    if host_only {
        cfg.stun_servers = Some(Vec::new());
    }
    cfg.bind_ip = bind;
    cfg.downloads_dir = downloads;
    let (app, mut events) = rtci_chat_app::start(cfg).await?;
    out(json!({"event": "ready", "peer_id": app.peer_id(), "public_key": app.public_key()}));
    if show_code {
        let code = app.create_pairing_code().await?;
        out(json!({"event": "code", "code": rtci_chat_app::pairing_code_text(&code)}));
    }
    if let Some(code) = pair {
        let c = app.pair_with_code(&code).await?;
        out(json!({"event": "pairing", "peer_id": c.peer_id}));
    }

    // The latest call (for `accept` / `reject` / `hangup` without an id).
    let mut last_call: Option<(String, bool)> = None;
    // The latest offer (for `acceptfile` / `declinefile` / `cancelfile` without an id), and
    // what was last printed about each transfer (progress alone prints nothing).
    let mut last_transfer: Option<String> = None;
    let mut shown: std::collections::HashMap<String, (TransferState, bool)> =
        std::collections::HashMap::new();
    // Whether the test pattern is produced for the call under way.
    let mut sending_video = Arc::new(AtomicBool::new(false));
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    AppEvent::Relay(r) => out(json!({"event": "relay", "state": format!("{r:?}")})),
                    AppEvent::ContactAdded(c) | AppEvent::ContactUpdated(c) => {
                        out(json!({"event": "contact", "peer_id": c.peer_id, "name": c.name}))
                    }
                    AppEvent::Path { peer_id, state } => {
                        out(json!({"event": "path", "peer_id": peer_id, "state": format!("{state:?}")}))
                    }
                    AppEvent::PathRoute { peer_id, route } => {
                        out(json!({"event": "path_route", "peer_id": peer_id, "route": route.map(|r| format!("{r:?}"))}))
                    }
                    AppEvent::Message(m) if m.direction == Direction::Received => {
                        out(json!({"event": "message", "from": m.peer_id, "text": m.text}));
                        if echo {
                            let _ = app.send_text(&m.peer_id, &format!("echo: {}", m.text)).await;
                        }
                    }
                    AppEvent::Message(_) | AppEvent::MessageState { .. } => {}
                    AppEvent::Notice(n) => out(json!({"event": "notice", "text": n})),
                    // The device layer (RCP-014): reported as notices for a bot's log.
                    AppEvent::PairingNeedsLinkCapableDevice { peer_id } => {
                        out(json!({"event": "pairing_needs_link_capable_device", "peer_id": peer_id}))
                    }
                    AppEvent::ContactDeviceAdded { peer_id, device } => out(json!({
                        "event": "contact_device_added", "peer_id": peer_id,
                        "device_id": device.device_id, "label": device.label
                    })),
                    AppEvent::ContactDeviceRemoved { peer_id, device } => out(json!({
                        "event": "contact_device_removed", "peer_id": peer_id,
                        "device_id": device.device_id
                    })),
                    AppEvent::ContactDevices { peer_id, version, devices } => out(json!({
                        "event": "contact_devices", "peer_id": peer_id, "version": version,
                        "devices": devices.iter().map(|d| d.device_id.clone()).collect::<Vec<_>>()
                    })),
                    AppEvent::ContactDevicesInConflict { peer_id } => {
                        out(json!({"event": "contact_devices_in_conflict", "peer_id": peer_id}))
                    }
                    AppEvent::OwnDevices { version, devices } => out(json!({
                        "event": "own_devices", "version": version,
                        "devices": devices.iter().map(|d| d.device_id.clone()).collect::<Vec<_>>()
                    })),
                    AppEvent::OwnDevicesForked { needs_user, .. } => {
                        out(json!({"event": "own_devices_forked", "needs_user": needs_user}))
                    }
                    AppEvent::OwnDeviceRemoved => {
                        out(json!({"event": "own_device_removed"}));
                        break;
                    }
                    AppEvent::AccountRotated { peer_id } => {
                        out(json!({"event": "account_rotated", "peer_id": peer_id}))
                    }
                    AppEvent::ContactRotated { old_peer_id, new_peer_id } => out(json!({
                        "event": "contact_rotated", "old_peer_id": old_peer_id,
                        "new_peer_id": new_peer_id
                    })),
                    AppEvent::PairingCodeClosed => out(json!({"event": "code_closed"})),
                    AppEvent::LinkSas { digits, emoji } => {
                        out(json!({"event": "link_sas", "digits": digits, "emoji": emoji}))
                    }
                    AppEvent::LinkFailed { reason } => {
                        out(json!({"event": "link_failed", "reason": reason}))
                    }
                    AppEvent::DeviceLinked { peer_id, device_id, link_capable } => out(json!({
                        "event": "device_linked", "peer_id": peer_id, "device_id": device_id,
                        "link_capable": link_capable
                    })),
                    AppEvent::LinkComplete { device_id, confirmed } => out(json!({
                        "event": "link_complete", "device_id": device_id, "confirmed": confirmed
                    })),
                    AppEvent::ContactRemoved { peer_id } => {
                        out(json!({"event": "contact_removed", "peer_id": peer_id}))
                    }
                    AppEvent::SasVerification { peer_id, digits, emoji } => out(json!({
                        "event": "sas", "peer_id": peer_id, "digits": digits, "emoji": emoji
                    })),
                    AppEvent::PairingComplete { peer_id, sas_verified } => out(json!({
                        "event": "paired", "peer_id": peer_id, "sas_verified": sas_verified
                    })),
                    AppEvent::ClassicalSession { peer_id, device_id } => out(json!({
                        "event": "classical_session", "peer_id": peer_id, "device_id": device_id
                    })),
                    AppEvent::NoPostQuantumKey { peer_id, device_id } => out(json!({
                        "event": "no_post_quantum_key", "peer_id": peer_id, "device_id": device_id
                    })),
                    AppEvent::PairingFailed { peer_id, reason } => out(json!({
                        "event": "pairing_failed", "peer_id": peer_id, "reason": reason
                    })),
                    AppEvent::Call(c) => {
                        let state = match &c.state {
                            CallState::Ended(why) => format!("Ended({why:?})"),
                            s => format!("{s:?}"),
                        };
                        out(json!({
                            "event": "call", "call_id": c.call_id, "peer_id": c.peer_id,
                            "state": state, "video": c.video, "incoming": c.incoming,
                            "local_video": c.local_video, "remote_video": c.remote_video,
                            "renegotiable": c.renegotiable, "remote_device": c.remote_device
                        }));
                        if c.state == CallState::Incoming {
                            last_call = Some((c.call_id.clone(), c.video));
                        }
                    }
                    AppEvent::Transfer(t) => {
                        let now = (t.state, t.pending);
                        if shown.insert(t.id.clone(), now) != Some(now) {
                            out(transfer_line(&t));
                        }
                        if t.direction == Direction::Received && t.state == TransferState::Offered {
                            last_transfer = Some(t.id.clone());
                            if accept_files && let Err(e) = app.accept_transfer(&t.id).await {
                                out(json!({"event": "error", "text": e.to_string()}));
                            }
                        }
                    }
                    AppEvent::CallElsewhere { call_id, device_id, peer_id, held } => out(json!({
                        "event": "call_elsewhere", "call_id": call_id, "device_id": device_id,
                        "peer_id": peer_id, "held": held
                    })),
                    AppEvent::CallQuality { call_id, quality } => out(json!({
                        "event": "quality", "call_id": call_id,
                        "rtt_ms": quality.stats.rtt_ms,
                        "loss_sent": quality.stats.loss_sent,
                        "loss_received": quality.stats.loss_received,
                        "send_bps": quality.stats.send_bps,
                        "recv_bps": quality.stats.recv_bps,
                        "available_bps": quality.stats.available_bps,
                        "local_candidate": quality.stats.local_candidate.map(|k| format!("{k:?}")),
                        "remote_candidate": quality.stats.remote_candidate.map(|k| format!("{k:?}")),
                        "weak": quality.summary(),
                    })),
                    AppEvent::ReactionUpdated {
                        peer_id,
                        message_id,
                        sender_peer_id,
                        emoji,
                        remove,
                        timestamp_ms,
                    } => out(json!({
                        "event": "reaction_updated",
                        "peer_id": peer_id,
                        "message_id": message_id,
                        "sender_peer_id": sender_peer_id,
                        "emoji": emoji,
                        "remove": remove,
                        "timestamp_ms": timestamp_ms,
                    })),
                    AppEvent::EphemeralTimerChanged {
                        peer_id,
                        expires_in_secs,
                    } => out(json!({
                        "event": "ephemeral_timer_changed",
                        "peer_id": peer_id,
                        "expires_in_secs": expires_in_secs,
                    })),
                    AppEvent::MessagesExpired {
                        peer_id,
                        message_ids,
                    } => out(json!({
                        "event": "messages_expired",
                        "peer_id": peer_id,
                        "message_ids": message_ids,
                    })),
                    AppEvent::GroupCreated(group) => out(json!({
                        "event": "group_created",
                        "group": group,
                    })),
                    AppEvent::GroupUpdated(group) => out(json!({
                        "event": "group_updated",
                        "group": group,
                    })),
                    AppEvent::GroupRemoved { group_id } => out(json!({
                        "event": "group_removed",
                        "group_id": group_id,
                    })),
                    AppEvent::GroupMessage(msg) => out(json!({
                        "event": "group_message",
                        "message": msg,
                    })),
                    AppEvent::GroupForkDetected { group_id, epoch } => out(json!({
                        "event": "group_fork_detected",
                        "group_id": group_id,
                        "epoch": epoch,
                    })),
                    AppEvent::GroupCall(info) => out(json!({
                        "event": "group_call",
                        "call": info,
                    })),
                    AppEvent::GroupCallSpeaker { call_id, peer_id } => out(json!({
                        "event": "group_call_speaker",
                        "call_id": call_id,
                        "peer_id": peer_id,
                    })),
                }
            }
            line = stdin.next_line() => {
                let Ok(Some(line)) = line else { break };
                let line = line.trim();
                let mut words = line.split_whitespace();
                match words.next() {
                    Some("quit") => break,
                    Some("code") => {
                        // The text form: one word, as `pair` takes it.
                        let code = app.create_pairing_code().await?;
                        out(json!({"event": "code", "code": rtci_chat_app::pairing_code_text(&code)}));
                    }
                    // `paired` follows when the pairing completes, `pairing_failed` if not.
                    Some("pair") => match app.pair_with_code(words.next().unwrap_or("")).await {
                        Ok(c) => out(json!({"event": "pairing", "peer_id": c.peer_id})),
                        Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                    },
                    Some("sas-confirm") => {
                        if let Err(e) = app.confirm_sas(words.next().unwrap_or("")).await {
                            out(json!({"event": "error", "text": e.to_string()}));
                        }
                    }
                    Some("sas-reject") => app.reject_sas(words.next().unwrap_or("")),
                    Some("send") => {
                        let rest = line.strip_prefix("send").unwrap_or("").trim_start();
                        let (peer, text) = rest.split_once(' ').unwrap_or((rest, ""));
                        match app.send_text(peer, text).await {
                            Ok(m) => out(json!({"event": "sent", "id": m.id, "state": format!("{:?}", m.state)})),
                            Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                        }
                    }
                    Some("call") => {
                        let peer = words.next().unwrap_or("");
                        let video = words.next() == Some("video");
                        match app.start_call(peer, video).await {
                            Ok(c) => {
                                last_call = Some((c.call_id.clone(), video));
                                sending_video = Arc::new(AtomicBool::new(video));
                                start_media(&app, &c.call_id, sending_video.clone()).await;
                            }
                            Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                        }
                    }
                    Some("accept") => {
                        let id = words.next().map(str::to_owned).or_else(|| last_call.as_ref().map(|c| c.0.clone()));
                        let Some(id) = id else {
                            out(json!({"event": "error", "text": "no call to accept"}));
                            continue;
                        };
                        match app.accept_call(&id).await {
                            Ok(c) => {
                                last_call = Some((id.clone(), c.video));
                                sending_video = Arc::new(AtomicBool::new(c.video));
                                start_media(&app, &id, sending_video.clone()).await;
                            }
                            Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                        }
                    }
                    Some("video") => {
                        let on = match words.next() {
                            Some("on") => true,
                            Some("off") => false,
                            _ => {
                                out(json!({"event": "error", "text": "video on|off [call-id]"}));
                                continue;
                            }
                        };
                        let id = words.next().map(str::to_owned).or_else(|| last_call.as_ref().map(|c| c.0.clone()));
                        let Some(id) = id else {
                            out(json!({"event": "error", "text": "no call"}));
                            continue;
                        };
                        match app.set_call_video(&id, on).await {
                            Ok(change) => {
                                // With a contact that does not renegotiate the stream stays
                                // as it is (a real client sends black for "off").
                                if change == rtci_chat_app::VideoChange::Renegotiating {
                                    sending_video.store(on, Ordering::Relaxed);
                                }
                                out(json!({"event": "video-change", "call_id": id, "on": on, "how": format!("{change:?}")}));
                            }
                            Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                        }
                    }
                    Some("network-changed") => app.network_changed(),
                    Some(cmd @ ("reject" | "hangup")) => {
                        let id = words.next().map(str::to_owned).or_else(|| last_call.as_ref().map(|c| c.0.clone()));
                        match id {
                            Some(id) if cmd == "reject" => app.reject_call(&id),
                            Some(id) => app.hangup(&id),
                            None => out(json!({"event": "error", "text": "no call"})),
                        }
                    }
                    Some("sendfile") => {
                        let rest = line.strip_prefix("sendfile").unwrap_or("").trim_start();
                        let (peer, path) = rest.split_once(' ').unwrap_or((rest, ""));
                        match app.offer_file(peer, path.trim()).await {
                            Ok(t) => last_transfer = Some(t.id),
                            Err(e) => out(json!({"event": "error", "text": e.to_string()})),
                        }
                    }
                    Some(cmd @ ("acceptfile" | "declinefile" | "cancelfile")) => {
                        let id = words.next().map(str::to_owned).or_else(|| last_transfer.clone());
                        let Some(id) = id else {
                            out(json!({"event": "error", "text": "no transfer"}));
                            continue;
                        };
                        let result = match cmd {
                            "acceptfile" => app.accept_transfer(&id).await,
                            "declinefile" => app.decline_transfer(&id).await,
                            _ => app.cancel_transfer(&id).await,
                        };
                        if let Err(e) = result {
                            out(json!({"event": "error", "text": e.to_string()}));
                        }
                    }
                    Some(other) => {
                        out(json!({"event": "error", "text": format!("unknown command {other:?}")}));
                    }
                    None => {}
                }
            }
        }
    }
    app.shutdown().await;
    Ok(())
}
