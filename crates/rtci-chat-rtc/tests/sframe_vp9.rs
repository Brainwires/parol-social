//! Integration tests for RCP-013 SFrame media transform, VP9 negotiation, and cleartext
//! RFC 6464 `AudioLevelExtension` + AOM `DependencyDescriptor` RTP header extensions in
//! `rtci-chat-rtc`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rtci_chat_rtc::rtci::media_stream::MediaStreamTrackId;
use rtci_chat_rtc::rtci::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtci_chat_rtc::rtci::peer_connection::state::RTCPeerConnectionState;
use rtci_chat_rtc::rtci::rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI;
use rtci_chat_rtc::rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_chat_rtc::rtci::sdp::extmap::AUDIO_LEVEL_URI;
use rtci_chat_rtc::{MediaConfig, MediaKind, RtcConfig, RtcEvent};
use rtci_chat_sframe::{GroupMediaCipher, SFrameSuite};
use tokio::sync::mpsc::Receiver;

#[derive(Default)]
struct Seen {
    connected: bool,
    kinds: HashMap<MediaStreamTrackId, RtpCodecKind>,
    audio_payloads: Vec<Vec<u8>>,
    video_payloads: Vec<Vec<u8>>,
}

fn note(seen: &mut Seen, ev: RtcEvent) {
    match ev {
        RtcEvent::ConnectionState(RTCPeerConnectionState::Connected) => seen.connected = true,
        RtcEvent::Track { track_id, kind, .. } => {
            seen.kinds.insert(track_id, kind);
        }
        RtcEvent::Rtp { track_id, packet } => match seen.kinds.get(&track_id) {
            Some(RtpCodecKind::Audio) => seen.audio_payloads.push(packet.payload.to_vec()),
            Some(RtpCodecKind::Video) => seen.video_payloads.push(packet.payload.to_vec()),
            _ => {}
        },
        RtcEvent::Closed { error } => panic!("connection closed: {error:?}"),
        _ => {}
    }
}

async fn next_description(rx: &mut Receiver<RtcEvent>, seen: &mut Seen) -> RTCSessionDescription {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(RtcEvent::LocalDescription(d))) => return *d,
            Ok(Some(ev)) => note(seen, ev),
            other => panic!("no local description: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vp9_and_rtp_header_extensions_are_negotiated_and_sframe_roundtrips() {
    let base_key_ep1 = [0x11u8; 32];
    let base_key_ep2 = [0x22u8; 32];
    let cipher_a = Arc::new(Mutex::new(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 0, 1, &base_key_ep1)
            .unwrap(),
    ));
    let cipher_b = Arc::new(Mutex::new(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 1, 1, &base_key_ep1)
            .unwrap(),
    ));

    let cfg = |cipher: Arc<Mutex<GroupMediaCipher>>| RtcConfig {
        media: MediaConfig {
            recv_vp9: true,
            send_vp9: true,
            recv_opus: true,
            send_opus: true,
            ..Default::default()
        },
        sframe: Some(cipher),
        ..Default::default()
    };

    let (a, mut a_rx) = rtci_chat_rtc::spawn(cfg(cipher_a.clone())).await.unwrap();
    let (b, mut b_rx) = rtci_chat_rtc::spawn(cfg(cipher_b.clone())).await.unwrap();
    let (mut sa, mut sb) = (Seen::default(), Seen::default());

    a.create_offer().unwrap();
    let offer = next_description(&mut a_rx, &mut sa).await;
    assert_eq!(offer.sdp_type, RTCSdpType::Offer);
    assert!(
        offer.sdp.contains("VP9/90000"),
        "VP9 missing from offer SDP: {}",
        offer.sdp
    );
    assert!(
        offer.sdp.contains(AUDIO_LEVEL_URI),
        "RFC 6464 AudioLevelExtension missing from offer SDP: {}",
        offer.sdp
    );
    assert!(
        offer.sdp.contains(DEPENDENCY_DESCRIPTOR_URI),
        "AOM DependencyDescriptor missing from offer SDP: {}",
        offer.sdp
    );

    b.set_remote_description(offer).unwrap();
    let answer = next_description(&mut b_rx, &mut sb).await;
    assert!(answer.sdp.contains("VP9/90000"), "{}", answer.sdp);
    assert!(answer.sdp.contains(AUDIO_LEVEL_URI), "{}", answer.sdp);
    assert!(
        answer.sdp.contains(DEPENDENCY_DESCRIPTOR_URI),
        "{}",
        answer.sdp
    );
    a.set_remote_description(answer).unwrap();

    let audio_msg = b"opus-sframe-epoch-1-payload".to_vec();
    // Multi-MTU video frame (> 1200 B) verifies SFramePayloader fragmentation + SFrameReassembler.
    let video_msg = vec![0x5Au8; 2_600];

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
        tokio::select! {
            ev = a_rx.recv() => note(&mut sa, ev.expect("a events")),
            ev = b_rx.recv() => note(&mut sb, ev.expect("b events")),
            _ = tick.tick() => {
                let _ = a.send_frame(MediaKind::Audio, audio_msg.clone(), 960);
                let _ = a.send_frame(MediaKind::Video, video_msg.clone(), 3000);
                let _ = b.send_frame(MediaKind::Audio, audio_msg.clone(), 960);
                let _ = b.send_frame(MediaKind::Video, video_msg.clone(), 3000);
            }
        }
        if sa.connected
            && sb.connected
            && !sa.audio_payloads.is_empty()
            && !sa.video_payloads.is_empty()
            && !sb.audio_payloads.is_empty()
            && !sb.video_payloads.is_empty()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SFrame loopback (sa={}/{}, sb={}/{})",
            sa.audio_payloads.len(),
            sa.video_payloads.len(),
            sb.audio_payloads.len(),
            sb.video_payloads.len(),
        );
    }

    assert!(sa.audio_payloads.iter().all(|p| p == &audio_msg));
    assert!(sb.audio_payloads.iter().all(|p| p == &audio_msg));
    assert!(sa.video_payloads.iter().all(|p| p == &video_msg));
    assert!(sb.video_payloads.iter().all(|p| p == &video_msg));

    // In-place epoch rotation via RtcHandle::sframe() without restarting PeerDriver.
    a.sframe()
        .unwrap()
        .lock()
        .unwrap()
        .advance_epoch(2, &base_key_ep2)
        .unwrap();
    b.sframe()
        .unwrap()
        .lock()
        .unwrap()
        .advance_epoch(2, &base_key_ep2)
        .unwrap();

    let ep2_audio = b"opus-sframe-epoch-2-rotated".to_vec();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        tokio::select! {
            ev = a_rx.recv() => note(&mut sa, ev.expect("a events")),
            ev = b_rx.recv() => note(&mut sb, ev.expect("b events")),
            _ = tick.tick() => {
                let _ = a.send_frame(MediaKind::Audio, ep2_audio.clone(), 960);
            }
        }
        if sb.audio_payloads.iter().any(|p| p == &ep2_audio) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for post-rotation epoch-2 SFrame packet"
        );
    }

    let stats_a = a.sframe_stats().unwrap();
    let stats_b = b.sframe_stats().unwrap();
    assert!(stats_a.encrypted > 0 && stats_a.decrypted > 0);
    assert!(stats_b.encrypted > 0 && stats_b.decrypted > 0);
    assert_eq!(a.sframe_rejected_frames(), 0);
    assert_eq!(b.sframe_rejected_frames(), 0);

    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sframe_wrong_key_frames_are_silently_rejected_and_counted() {
    let cipher_a = Arc::new(Mutex::new(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 0, 1, &[0xAA; 32])
            .unwrap(),
    ));
    // Bob holds a different base key -> every frame from Alice MUST fail authentication and be
    // silently dropped without delivering any RTP event to Bob's application layer.
    let cipher_b = Arc::new(Mutex::new(
        GroupMediaCipher::new_with_base_key(SFrameSuite::Aes256GcmSha512_128, 1, 1, &[0xBB; 32])
            .unwrap(),
    ));

    let cfg = |cipher: Arc<Mutex<GroupMediaCipher>>| RtcConfig {
        media: MediaConfig {
            recv_opus: true,
            send_opus: true,
            ..Default::default()
        },
        sframe: Some(cipher),
        ..Default::default()
    };

    let (a, mut a_rx) = rtci_chat_rtc::spawn(cfg(cipher_a)).await.unwrap();
    let (b, mut b_rx) = rtci_chat_rtc::spawn(cfg(cipher_b)).await.unwrap();
    let (mut sa, mut sb) = (Seen::default(), Seen::default());

    a.create_offer().unwrap();
    let offer = next_description(&mut a_rx, &mut sa).await;
    b.set_remote_description(offer).unwrap();
    let answer = next_description(&mut b_rx, &mut sb).await;
    a.set_remote_description(answer).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    loop {
        tokio::select! {
            ev = a_rx.recv() => note(&mut sa, ev.expect("a events")),
            ev = b_rx.recv() => note(&mut sb, ev.expect("b events")),
            _ = tick.tick() => {
                let _ = a.send_frame(MediaKind::Audio, b"secret-from-alice".to_vec(), 960);
            }
        }
        if b.sframe_rejected_frames() >= 3 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for rejected SFrame counter (rejected={})",
            b.sframe_rejected_frames()
        );
    }

    assert!(
        sb.audio_payloads.is_empty(),
        "tampered/wrong-key frames must never reach application layer"
    );
    assert!(b.sframe_rejected_frames() >= 3);
    assert_eq!(b.sframe_stats().unwrap().decrypted, 0);

    a.close().await;
    b.close().await;
}
