//! A seeded call replays exactly, and what a replay shows about a long video freeze.
//!
//! - `a_seed_replays_exactly`: the same seed on the M1 "2% loss" profile, twice in one
//!   process (each on a fresh virtual-time runtime): the same datagrams at the same instants
//!   with the same fates, and the same figures on both sides. It also prints a digest of the
//!   run, so that two processes can be compared (`grep digest`).
//! - `seed_27_does_not_freeze` and `a_lost_keyframe_request_is_asked_again`: the 1.5 s
//!   freeze seed 27 showed, and its mechanism (a gap given up, its PLI lost) on its own.
//! - `freeze_timeline` (ignored, a diagnostic): one seed's call, and around each side's
//!   longest freeze everything that made it: the video packets the sender sent and what the
//!   link did with them, the retransmissions, the receiver's RTCP, the frames it assembled,
//!   its keyframe requests (PLI), when they reached the sender's encoder and the keyframes
//!   that answered. `SIMNET_SEED` picks the seed (default 2), `SIMNET_PROFILE` the profile
//!   (`loss`, the default, `cap` or `jitter`), `SIMNET_BEFORE_MS` how much before the freeze
//!   is shown (1500), `SIMNET_QUIET` leaves out the video packets that arrived.

use std::time::Duration;

use rtci_chat_rtc::rtci::peer_connection::state::RTCPeerConnectionState;
use rtci_chat_simnet::call::{CallConfig, Metrics, SimCall};
use rtci_chat_simnet::{LinkProfile, LinkStats, RTX_PAYLOAD_TYPE, Sent, SentFate, SimNet, Wire};

/// The payload types `rtci-chat-rtc` registers: VP8 and Opus.
const VP8: u8 = 96;
const OPUS: u8 = 111;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// What one side measured, the parts a replay must give again (the quality digests are left
/// out: they are sums over the engine's statistics).
#[derive(Debug, Clone, PartialEq)]
struct Side {
    states: Vec<(Duration, RTCPeerConnectionState)>,
    targets: Vec<(Duration, u32)>,
    frames: Vec<(Duration, Option<u32>, bool, bool)>,
    usable_at: Vec<Duration>,
    keyframe_requests_at: Vec<Duration>,
    keyframe_requests_received_at: Vec<Duration>,
    keyframes_sent_at: Vec<Duration>,
    video_sent: (u64, u64, u64),
    video_packets_received: u64,
    audio: (u64, u64, u64),
    audio_windows: Vec<(Duration, bool)>,
    stats: LinkStats,
}

impl Side {
    fn of(m: &Metrics, stats: LinkStats) -> Side {
        Side {
            states: m.states.clone(),
            targets: m.targets.clone(),
            frames: m.video.frames.clone(),
            usable_at: m.video.usable_at.clone(),
            keyframe_requests_at: m.video.keyframe_requests_at.clone(),
            keyframe_requests_received_at: m.video.keyframe_requests_received_at.clone(),
            keyframes_sent_at: m.video.keyframes_sent_at.clone(),
            video_sent: (
                m.video.frames_sent,
                m.video.bytes_sent,
                m.video.keyframes_sent,
            ),
            video_packets_received: m.video.packets_received,
            audio: (
                m.audio.packets_sent,
                m.audio.packets_received,
                m.audio.underruns,
            ),
            audio_windows: m.audio.windows.clone(),
            stats,
        }
    }
}

/// One run of a seeded call.
#[derive(Debug, Clone)]
struct Run {
    connected: Duration,
    end: Duration,
    trace: Vec<Sent>,
    /// Caller, callee.
    sides: [Side; 2],
    metrics: [Metrics; 2],
}

/// A call on `link` (both directions) with `seed`, for `length` after it connected, on a
/// fresh virtual-time runtime.
fn run_call(link: LinkProfile, seed: u64, length: Duration) -> Run {
    rtci_chat_simnet::run_seeded(seed, async move {
        let config = CallConfig {
            seed,
            ..Default::default()
        };
        let net = SimNet::new(config.seed);
        let hosts = [
            net.host(&config.addresses[0]),
            net.host(&config.addresses[1]),
        ];
        for host in &hosts {
            host.set_profile(link.clone());
        }
        let call = SimCall::start_on(net, hosts, config).await;
        let connected = call.until_connected(secs(10)).await;
        call.run_for(length).await;
        let end = call.elapsed();
        let metrics = [call.caller.snapshot(), call.callee.snapshot()];
        let sides = [
            Side::of(&metrics[0], call.caller.host.stats()),
            Side::of(&metrics[1], call.callee.host.stats()),
        ];
        let trace = call.net.trace();
        call.close().await;
        Run {
            connected,
            end,
            trace,
            sides,
            metrics,
        }
    })
}

/// FNV-1a: a digest that is the same in every process (std's hasher is seeded per process).
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn digest(run: &Run) -> u64 {
    fnv1a(format!("{:?} {:?} {:?}", run.connected, run.trace, run.sides).as_bytes())
}

/// Where two runs part, said as precisely as the trace allows.
fn first_difference(a: &Run, b: &Run) -> Option<String> {
    let at = a
        .trace
        .iter()
        .zip(&b.trace)
        .position(|(x, y)| x != y)
        .or_else(|| (a.trace.len() != b.trace.len()).then(|| a.trace.len().min(b.trace.len())));
    if let Some(i) = at {
        let from = i.saturating_sub(8);
        let show = |run: &Run| -> String {
            run.trace
                .iter()
                .enumerate()
                .skip(from)
                .take(i + 3 - from)
                .map(|(n, s)| format!("  {}{n}: {s:?}", if n == i { ">" } else { " " }))
                .collect::<Vec<_>>()
                .join("\n")
        };
        return Some(format!(
            "the traces part at datagram {i} of {} / {}\nfirst run:\n{}\nsecond run:\n{}",
            a.trace.len(),
            b.trace.len(),
            show(a),
            show(b)
        ));
    }
    if a.connected != b.connected {
        return Some(format!(
            "connected at {:?} / {:?}",
            a.connected, b.connected
        ));
    }
    for (index, name) in [(0, "caller"), (1, "callee")] {
        let (x, y) = (&a.sides[index], &b.sides[index]);
        if x != y {
            return Some(format!(
                "the {name}'s figures differ with the same trace:\n{x:?}\n{y:?}"
            ));
        }
    }
    None
}

#[test]
fn a_seed_replays_exactly() {
    let link = LinkProfile::lossy();
    let first = run_call(link.clone(), 2, secs(30));
    let second = run_call(link, 2, secs(30));
    for (n, run) in [(1, &first), (2, &second)] {
        eprintln!(
            "figure replay | 2% loss, seed 2, run {n} | digest / datagrams / longest freeze caller, callee = {:016x} / {} / {:?}, {:?}",
            digest(run),
            run.trace.len(),
            run.metrics[0]
                .video
                .longest_gap(run.connected + secs(2), run.end),
            run.metrics[1]
                .video
                .longest_gap(run.connected + secs(2), run.end),
        );
    }
    // The call did something worth replaying.
    assert!(
        first.trace.len() > 10_000,
        "{} datagrams",
        first.trace.len()
    );
    assert!(first.trace.iter().any(|s| s.fate == SentFate::Lost));
    if let Some(difference) = first_difference(&first, &second) {
        panic!("seed 2 did not replay: {difference}");
    }
}

/// The 2% loss freeze of seed 27 (run 47496563468): on the callee, 1.53 s without a usable
/// frame. Packet 7084 was lost and its first retransmission too; NACKs go out at the
/// generator's 100 ms looks, so the third repair round arrived 27 ms after the sample builder
/// had given the gap up (300 ms); the PLI it sent then was lost, and the receiver asked again
/// only a second later. Now a receiver without a picture asks again after
/// `KEYFRAME_REQUEST_RETRY` (300 ms); everything before that second request is as it was.
///
/// The bound, from that path (one-way delay 30 ms, a frame every 33 ms, NACK looks every
/// 100 ms): the gap is given up at most 333 ms after the last usable frame (the packet behind
/// the gap comes within a frame, the builder waits 300 ms); the lost PLI is asked again 300
/// ms later, at the first packet after that (up to 33 ms); the PLI takes 30 ms, the encoder's
/// next frame up to 33 ms, the keyframe 30 ms; one of its packets lost costs one repair round
/// (up to 100 ms to the next look, 30 ms each way: 160 ms). 333 + 333 + 93 + 160 = 919 ms:
/// at most 0.95 s, on both sides. With the old one-second retry the same path is about 1.6 s.
#[test]
fn seed_27_does_not_freeze() {
    let run = run_call(LinkProfile::lossy(), 27, secs(30));
    for (side, name) in [(0, "caller"), (1, "callee")] {
        let m = &run.metrics[side];
        let (from, to) = m.video.longest_gap_span(run.connected + secs(2), run.end);
        eprintln!(
            "figure replay | 2% loss, seed 27, {name} | longest freeze = {:?} ({from:?} to {to:?})",
            to - from
        );
        assert!(
            to - from <= Duration::from_millis(950),
            "seed 27, {name}: frozen {:?} from {from:?}",
            to - from
        );
    }
}

/// A gap given up and its PLI lost: the receiver asks again `KEYFRAME_REQUEST_RETRY` later,
/// and the picture is back about a round trip and a frame after that. On a clean 10 ms link,
/// the test loses one video packet and every retransmission for half a second (so the gap is
/// given up), and the first PLI.
#[test]
fn a_lost_keyframe_request_is_asked_again() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let run = rtci_chat_simnet::run_seeded(1, async {
        let config = CallConfig::default();
        let call = SimCall::start(config).await;
        call.until_connected(secs(10)).await;
        call.run_for(secs(3)).await;
        // The trace counts from the network's start, which is the call's.
        let start = call.elapsed();
        let until = start + Duration::from_millis(500);
        let (video_lost, pli_lost) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (v, p) = (video_lost.clone(), pli_lost.clone());
        call.net
            .drop_when(Some(Box::new(move |s: &Sent| match s.wire {
                Wire::Rtp { pt: VP8, .. } if s.host == 0 => !v.swap(true, Ordering::Relaxed),
                Wire::Rtp {
                    pt: RTX_PAYLOAD_TYPE,
                    ..
                } => s.host == 0 && s.at < until,
                Wire::Rtcp { pt: 206, count: 1 } if s.host == 1 => !p.swap(true, Ordering::Relaxed),
                _ => false,
            })));
        call.run_for(secs(3)).await;
        let callee = call.callee.snapshot();
        let caller = call.caller.snapshot();
        call.close().await;
        (
            start,
            callee,
            caller,
            video_lost.load(Ordering::Relaxed),
            pli_lost.load(Ordering::Relaxed),
        )
    });
    let (start, callee, caller, video_lost, pli_lost) = run;
    assert!(
        video_lost && pli_lost,
        "the test lost what it meant to: {video_lost} {pli_lost}"
    );
    let requests: Vec<Duration> = callee
        .video
        .keyframe_requests_at
        .iter()
        .copied()
        .filter(|t| *t > start)
        .collect();
    let keyframes: Vec<Duration> = caller
        .video
        .keyframes_sent_at
        .iter()
        .copied()
        .filter(|t| *t > start)
        .collect();
    let (from, to) = callee.video.longest_gap_span(start, start + secs(3));
    eprintln!(
        "figure replay | lost PLI | requests / keyframes sent / freeze = {requests:?} / {keyframes:?} / {:?} ({from:?} to {to:?})",
        to - from
    );
    assert!(requests.len() >= 2, "{requests:?}");
    let retry = requests[1] - requests[0];
    // The next look after the retry time: a packet every frame (33 ms) triggers it.
    assert!(
        retry >= rtci_chat_rtc::KEYFRAME_REQUEST_RETRY
            && retry <= rtci_chat_rtc::KEYFRAME_REQUEST_RETRY + Duration::from_millis(40),
        "asked again after {retry:?}"
    );
    assert!(
        keyframes.iter().any(|k| *k > requests[1]),
        "no keyframe after the second request: {keyframes:?}"
    );
    // The gap bound (300 ms after the packet behind the gap), the lost PLI's retry (300 ms),
    // then 10 ms to the sender, up to 33 ms to its next frame and 10 ms back, a frame
    // interval of slack: under 0.75 s (a second's retry made it about 1.4 s).
    assert!(
        to - from <= Duration::from_millis(750),
        "frozen {:?} from {from:?}",
        to - from
    );
}

/// One line of the timeline.
fn line(at: Duration, what: String) -> (Duration, String) {
    (at, what)
}

fn fate(sent: &Sent) -> &'static str {
    match sent.fate {
        SentFate::Passed => "",
        SentFate::Lost => "  LOST",
        SentFate::Unroutable => "  unroutable",
        SentFate::Foreign => "  foreign",
        SentFate::FirewallBlocked => "  firewall",
        _ => "  other",
    }
}

/// Everything around one side's longest freeze, in time order.
fn timeline(run: &Run, receiver: usize) -> Vec<(Duration, String)> {
    let sender = 1 - receiver;
    let (m, o) = (&run.metrics[receiver], &run.metrics[sender]);
    let (gap_from, gap_to) = m.video.longest_gap_span(run.connected + secs(2), run.end);
    let (from, to) = (
        gap_from.saturating_sub(Duration::from_millis(
            std::env::var("SIMNET_BEFORE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1500),
        )),
        gap_to + Duration::from_millis(300),
    );
    let within = |t: &Duration| *t >= from && *t <= to;
    let quiet = std::env::var_os("SIMNET_QUIET").is_some();
    let mut lines = vec![
        line(
            gap_from,
            "==== freeze starts (last usable frame)".to_owned(),
        ),
        line(gap_to, "==== freeze ends (next usable frame)".to_owned()),
    ];
    for sent in run.trace.iter().filter(|s| within(&s.at)) {
        match sent.wire {
            Wire::Rtp {
                pt,
                ssrc,
                marker,
                seq,
            } if sent.host == sender
                && pt != OPUS
                // `SIMNET_QUIET`: only the lost video packets and every retransmission.
                && !(quiet && pt == VP8 && sent.fate == SentFate::Passed) =>
            {
                let kind = if pt == VP8 {
                    "video"
                } else if pt == RTX_PAYLOAD_TYPE {
                    "rtx  "
                } else {
                    "rtp  "
                };
                lines.push(line(
                    sent.at,
                    format!(
                        "  sender   {kind} ssrc {ssrc:08x} seq {seq:?}{} {} B{}",
                        if marker { " M" } else { "" },
                        sent.len,
                        fate(sent)
                    ),
                ));
            }
            Wire::Rtp { pt: OPUS, .. } => {
                if sent.fate == SentFate::Lost {
                    let who = if sent.host == sender {
                        "sender  "
                    } else {
                        "receiver"
                    };
                    lines.push(line(sent.at, format!("  {who} audio{}", fate(sent))));
                }
            }
            Wire::Rtcp { pt, count } => {
                let who = if sent.host == receiver {
                    "receiver"
                } else {
                    "sender  "
                };
                lines.push(line(
                    sent.at,
                    format!(
                        "  {who} rtcp pt {pt} count {count} {} B{}",
                        sent.len,
                        fate(sent)
                    ),
                ));
            }
            _ => {}
        }
    }
    for (at, number, key, usable) in m.video.frames.iter().filter(|f| within(&f.0)) {
        lines.push(line(
            *at,
            format!(
                "receiver frame {number:?}{}{}",
                if *key { " KEY" } else { "" },
                if *usable { "" } else { " unusable" }
            ),
        ));
    }
    for at in m.video.keyframe_requests_at.iter().filter(|t| within(t)) {
        lines.push(line(*at, "receiver asks for a keyframe (PLI)".to_owned()));
    }
    for at in o
        .video
        .keyframe_requests_received_at
        .iter()
        .filter(|t| within(t))
    {
        lines.push(line(
            *at,
            "sender's encoder gets a keyframe request".to_owned(),
        ));
    }
    for at in o.video.keyframes_sent_at.iter().filter(|t| within(t)) {
        lines.push(line(*at, "sender's encoder makes a KEYFRAME".to_owned()));
    }
    for (at, bps) in o.targets.iter().filter(|t| within(&t.0)) {
        lines.push(line(*at, format!("sender's estimate {bps} bit/s")));
    }
    lines.sort_by_key(|l| l.0);
    lines
}

#[test]
#[ignore = "a diagnostic: the timeline of one seed's longest freezes"]
fn freeze_timeline() {
    let seed = std::env::var("SIMNET_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let profile = std::env::var("SIMNET_PROFILE").unwrap_or_else(|_| "loss".to_owned());
    let link = match profile.as_str() {
        "cap" => LinkProfile::capped_300k(),
        "jitter" => LinkProfile::jittery(),
        _ => LinkProfile::lossy(),
    };
    let run = run_call(link, seed, secs(30));
    eprintln!(
        "figure timeline | {profile}, seed {seed} | digest / connected = {:016x} / {:?}",
        digest(&run),
        run.connected
    );
    for (receiver, name) in [(0, "caller"), (1, "callee")] {
        let m = &run.metrics[receiver];
        let (gap_from, gap_to) = m.video.longest_gap_span(run.connected + secs(2), run.end);
        eprintln!(
            "timeline {profile}, seed {seed}, {name} receives: longest freeze {:?} ({gap_from:?} to {gap_to:?})",
            gap_to - gap_from
        );
        for (at, what) in timeline(&run, receiver) {
            eprintln!("timeline {name} {:>9.3} {what}", at.as_secs_f64());
        }
    }
}
