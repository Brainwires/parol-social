//! Two drivers on loopback send each other VP8 and Opus tracks (opaque payloads: the test
//! checks negotiation, packetization, SRTP and delivery, not the codecs).

use std::collections::HashMap;
use std::time::Duration;

use rtci_chat_rtc::rtci::media_stream::MediaStreamTrackId;
use rtci_chat_rtc::rtci::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtci_chat_rtc::rtci::peer_connection::state::RTCPeerConnectionState;
use rtci_chat_rtc::rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_chat_rtc::{MediaConfig, MediaKind, RtcConfig, RtcEvent, RtcHandle};
use tokio::sync::mpsc::Receiver;

fn config() -> RtcConfig {
    RtcConfig {
        media: MediaConfig {
            recv_vp8: true,
            recv_opus: true,
            send_vp8: true,
            send_opus: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The next local description from `rx`; the events before it go to `seen` (the answerer reports
/// the offer's Opus parameters before its answer is ready).
async fn description(rx: &mut Receiver<RtcEvent>, seen: &mut Seen) -> RTCSessionDescription {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(RtcEvent::LocalDescription(d))) => return *d,
            Ok(Some(ev)) => note(seen, ev),
            other => panic!("no local description: {other:?}"),
        }
    }
}

#[derive(Default)]
struct Seen {
    connected: bool,
    kinds: HashMap<MediaStreamTrackId, RtpCodecKind>,
    packets: HashMap<RtpCodecKind, usize>,
    /// The peer's Opus parameters, as reported.
    opus: Vec<String>,
}

fn note(seen: &mut Seen, ev: RtcEvent) {
    match ev {
        RtcEvent::ConnectionState(RTCPeerConnectionState::Connected) => seen.connected = true,
        RtcEvent::Track { track_id, kind, .. } => {
            seen.kinds.insert(track_id, kind);
        }
        RtcEvent::Rtp { track_id, .. } => {
            if let Some(kind) = seen.kinds.get(&track_id) {
                *seen.packets.entry(*kind).or_default() += 1;
            } else {
                *seen.packets.entry(RtpCodecKind::Unspecified).or_default() += 1;
            }
        }
        RtcEvent::RemoteOpusParameters { fmtp } => seen.opus.push(fmtp),
        RtcEvent::Closed { error } => panic!("connection closed: {error:?}"),
        _ => {}
    }
}

async fn send_some(h: &RtcHandle) {
    let _ = h.send_frame(MediaKind::Audio, vec![0xf8u8; 60], 960);
    let _ = h.send_frame(MediaKind::Video, vec![0x10u8; 2500], 3000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vp8_and_opus_flow_both_ways() {
    let (a, mut a_rx) = rtci_chat_rtc::spawn(config()).await.unwrap();
    let (b, mut b_rx) = rtci_chat_rtc::spawn(config()).await.unwrap();
    let (mut sa, mut sb) = (Seen::default(), Seen::default());
    a.create_offer().unwrap();
    let offer = description(&mut a_rx, &mut sa).await;
    assert_eq!(offer.sdp_type, RTCSdpType::Offer);
    assert!(offer.sdp.contains("m=audio") && offer.sdp.contains("m=video"));
    assert!(offer.sdp.contains("a=sendrecv"));
    // The audio section states the longest packet we take (RFC 9429 sections 5.2.1, 5.3.1).
    assert!(offer.sdp.contains("a=maxptime:120"), "{}", offer.sdp);
    b.set_remote_description(offer).unwrap();
    let answer = description(&mut b_rx, &mut sb).await;
    assert!(answer.sdp.contains("a=maxptime:120"), "{}", answer.sdp);
    a.set_remote_description(answer).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    loop {
        tokio::select! {
            ev = a_rx.recv() => note(&mut sa, ev.expect("a events")),
            ev = b_rx.recv() => note(&mut sb, ev.expect("b events")),
            _ = tick.tick() => {
                send_some(&a).await;
                send_some(&b).await;
            }
        }
        let done = |s: &Seen| {
            s.packets.get(&RtpCodecKind::Audio).copied().unwrap_or(0) >= 20
                && s.packets.get(&RtpCodecKind::Video).copied().unwrap_or(0) >= 20
        };
        if done(&sa) && done(&sb) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "media did not flow: a {:?} (connected {}), b {:?} (connected {})",
            sa.packets,
            sa.connected,
            sb.packets,
            sb.connected
        );
    }
    // Each side was told the other's Opus parameters once (RFC 7587 section 7.1: the encoder
    // keeps within them): RtciChat's own, from the offer and from the answer.
    for seen in [&sa, &sb] {
        assert_eq!(seen.opus.len(), 1, "{:?}", seen.opus);
        assert!(seen.opus[0].contains("useinbandfec=1"), "{:?}", seen.opus);
    }
    a.close().await;
    b.close().await;
}
