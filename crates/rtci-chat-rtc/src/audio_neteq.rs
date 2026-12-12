//! NetEQ-backed adaptive audio jitter buffering and pure-Rust Opus playout for `rtci-chat-rtc`
//! (RCP-013-SHOULD-003).
//!
//! Provides two sans-I/O adapters over `rtci_audio::neteq` (`#![forbid(unsafe_code)]`, pure Rust):
//!
//! 1. [`NetEqJitterBuffer`]: packet-level adaptive RTP de-jittering used by [`crate::Driver`]
//!    when [`crate::RtcConfig::jitter_buffer`] is enabled. Powered by `rtci_audio::neteq::DelayManager`
//!    (97th-percentile exponentially-forgotten arrival-delay histogram + reorder penalty +
//!    RFC 8445 §12.2 `rebase()`), releasing RTP packets in sequence order while keeping RTP
//!    payloads opaque (works for both 1:1 Opus and SFrame-encrypted group call audio).
//! 2. [`NetEqAudioPlayout`]: full decoded-PCM playout controller wrapping
//!    `rtci_audio::NetEq<OpusNetEqDecoder>`, delivering 10 ms PCM frames with adaptive jitter
//!    delay, Opus PLC (`Expand`), in-band FEC recovery (`Fec`), WSOLA time-stretching
//!    (`Accelerate` / `PreemptiveExpand`), comfort noise generation (`Cng`), and W3C `NetEqStats`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rtci::rtp::Packet;
use rtci_audio::neteq::{
    DelayManager, DelayManagerConfig, InsertStatus, NetEq, NetEqConfig, NetEqStats,
    OpusNetEqDecoder, PlayoutDecision,
};
use rtci_audio::{FRAME_20MS, MediaError};

/// Maximum buffered RTP packets in [`NetEqJitterBuffer`] (2 seconds of 20 ms packets).
const MAX_BUFFERED_PACKETS: usize = 200;

/// Adaptive packet-level audio jitter buffer driven by NetEQ's [`DelayManager`].
///
/// Replaces the simpler fixed-window `AudioJitterBuffer` inside `rtci-chat-rtc`'s receive loop:
/// packets are ordered by extended RTP sequence number and held until their shortest-path arrival
/// estimate plus NetEQ's 97th-percentile histogram target delay.
#[derive(Debug)]
pub struct NetEqJitterBuffer {
    clock_rate: u32,
    origin: Option<Instant>,
    delay_manager: DelayManager,
    held: BTreeMap<u64, Packet>,
    highest_seq: Option<u64>,
    released_seq: Option<u64>,
    ts_unwrapper_ref: Option<u64>,
    /// `(anchor_rtp_ts, anchor_arrival)` tracking the path's shortest observed transit time.
    anchor: Option<(u32, Instant)>,
    late_drops: u64,
}

impl NetEqJitterBuffer {
    /// Create a NetEQ-backed packet jitter buffer for an audio stream at `clock_rate` Hz
    /// (typically `48_000` for Opus).
    #[must_use]
    pub fn new(clock_rate: u32) -> Self {
        Self::with_config(clock_rate, DelayManagerConfig::default())
    }

    /// Create a NetEQ-backed packet jitter buffer with explicit [`DelayManagerConfig`].
    #[must_use]
    pub fn with_config(clock_rate: u32, config: DelayManagerConfig) -> Self {
        let sr = clock_rate.max(1);
        let nominal_samples = ((u64::from(sr) * 20) / 1000).max(1) as usize;
        Self {
            clock_rate: sr,
            origin: None,
            delay_manager: DelayManager::new(sr, nominal_samples, config),
            held: BTreeMap::new(),
            highest_seq: None,
            released_seq: None,
            ts_unwrapper_ref: None,
            anchor: None,
            late_drops: 0,
        }
    }

    /// Current adaptive NetEQ target delay.
    #[must_use]
    pub fn target_delay(&self) -> Duration {
        self.delay_manager.target_delay()
    }

    /// Number of packets dropped because they arrived after a successor had already been released.
    #[must_use]
    pub fn late_drops(&self) -> u64 {
        self.late_drops
    }

    /// Number of out-of-order packets detected by NetEQ's delay manager.
    #[must_use]
    pub fn reordered_packets(&self) -> u64 {
        self.delay_manager.reordered_packets()
    }

    /// Reset path-delay baselines after an ICE candidate pair switch (RFC 8445 §12.2).
    pub fn rebase(&mut self) {
        self.anchor = None;
        self.delay_manager.rebase();
    }

    fn extend_seq(&mut self, seq: u16) -> u64 {
        let extended = match self.highest_seq {
            None => u64::from(seq) + (1 << 32),
            Some(highest) => {
                let delta = seq.wrapping_sub(highest as u16) as i16;
                highest.wrapping_add_signed(i64::from(delta))
            }
        };
        if self.highest_seq.is_none_or(|h| extended > h) {
            self.highest_seq = Some(extended);
        }
        extended
    }

    fn unwrap_timestamp(&mut self, ts: u32) -> u64 {
        let ext = match self.ts_unwrapper_ref {
            None => u64::from(ts) + (1u64 << 32),
            Some(r) => {
                let delta = ts.wrapping_sub(r as u32) as i32;
                r.wrapping_add_signed(i64::from(delta))
            }
        };
        if self.ts_unwrapper_ref.is_none_or(|r| ext > r) {
            self.ts_unwrapper_ref = Some(ext);
        }
        ext
    }

    fn on_time(&self, timestamp: u32) -> Option<Instant> {
        let (anchor_ts, anchor_at) = self.anchor?;
        let ticks = i64::from(timestamp.wrapping_sub(anchor_ts) as i32);
        let offset =
            Duration::from_secs_f64(ticks.unsigned_abs() as f64 / f64::from(self.clock_rate));
        Some(if ticks >= 0 {
            anchor_at + offset
        } else {
            anchor_at.checked_sub(offset).unwrap_or(anchor_at)
        })
    }

    /// Insert an RTP audio packet arriving at `now`.
    pub fn push(&mut self, now: Instant, packet: Packet) {
        let origin = *self.origin.get_or_insert(now);
        let rel_now = now.saturating_duration_since(origin);

        let seq = self.extend_seq(packet.header.sequence_number);
        let timestamp = packet.header.timestamp;
        let ext_ts = self.unwrap_timestamp(timestamp);

        // Update NetEQ's adaptive arrival-delay histogram.
        self.delay_manager.update(rel_now, ext_ts);

        // Update shortest-path anchor so `on_time(ts)` tracks minimum path delay.
        match self.on_time(timestamp) {
            Some(expected) if now < expected => {
                self.anchor = Some((timestamp, now));
            }
            None => {
                self.anchor = Some((timestamp, now));
            }
            _ => {}
        }

        // Drop packets older than the last already-released sequence number.
        if self.released_seq.is_some_and(|r| seq <= r) {
            self.late_drops = self.late_drops.saturating_add(1);
            return;
        }

        // Enforce bounded capacity by evicting oldest buffered packet.
        while self.held.len() >= MAX_BUFFERED_PACKETS {
            if let Some((oldest_seq, _)) = self.held.pop_first() {
                self.released_seq = Some(oldest_seq);
            }
        }
        self.held.entry(seq).or_insert(packet);
    }

    /// Instant at which the earliest buffered packet is due for release, if any.
    #[must_use]
    pub fn next_release(&self) -> Option<Instant> {
        let (_, pkt) = self.held.first_key_value()?;
        let base = self.on_time(pkt.header.timestamp)?;
        Some(base + self.delay_manager.target_delay())
    }

    /// Pop the next packet ready for playout at `now`, if its scheduled release time has arrived.
    pub fn pop(&mut self, now: Instant) -> Option<Packet> {
        let due = self.next_release()?;
        if now < due {
            return None;
        }
        let (seq, pkt) = self.held.pop_first()?;
        self.released_seq = Some(seq);
        Some(pkt)
    }
}

/// Full pure-Rust [`NetEq`] audio playout controller with built-in Opus decoding, adaptive jitter
/// delay, Opus PLC (`Expand`), in-band FEC recovery (`Fec`), WSOLA time-stretching
/// (`Accelerate` / `PreemptiveExpand`), comfort noise generation (`Cng`), and W3C [`NetEqStats`]
/// (RCP-013-SHOULD-003).
pub struct NetEqAudioPlayout {
    neteq: NetEq<OpusNetEqDecoder>,
    origin: Option<Instant>,
}

impl NetEqAudioPlayout {
    /// Create a 48 kHz mono Opus [`NetEqAudioPlayout`] with the given [`NetEqConfig`].
    pub fn new(config: NetEqConfig) -> Result<Self, MediaError> {
        let decoder = OpusNetEqDecoder::new()?.with_frame_samples(FRAME_20MS);
        Ok(Self {
            neteq: NetEq::new(decoder, config),
            origin: None,
        })
    }

    /// Create a 48 kHz mono Opus [`NetEqAudioPlayout`] with default NetEQ parameters.
    pub fn with_default_config() -> Result<Self, MediaError> {
        Self::new(NetEqConfig::default())
    }

    /// Insert a received (decrypted) Opus RTP packet arriving at `now`.
    pub fn push_rtp(&mut self, now: Instant, packet: &Packet) -> InsertStatus {
        let origin = *self.origin.get_or_insert(now);
        let rel = now.saturating_duration_since(origin);
        self.neteq.push_rtp(rel, packet)
    }

    /// Pull one 10 ms frame (`480` samples at 48 kHz mono) of decoded / PLC / time-stretched PCM.
    pub fn get_audio_10ms(&mut self, now: Instant, out: &mut [f32]) -> PlayoutDecision {
        let origin = *self.origin.get_or_insert(now);
        let rel = now.saturating_duration_since(origin);
        self.neteq.get_audio(rel, out)
    }

    /// Reset delay-manager baselines on ICE candidate pair change (RFC 8445 §12.2).
    pub fn rebase(&mut self, now: Instant) {
        let origin = *self.origin.get_or_insert(now);
        let rel = now.saturating_duration_since(origin);
        self.neteq.rebase(rel);
    }

    /// Current adaptive NetEQ target delay.
    #[must_use]
    pub fn target_delay(&self) -> Duration {
        self.neteq.target_delay()
    }

    /// W3C audio playout and jitter buffer statistics.
    #[must_use]
    pub fn stats(&self) -> &NetEqStats {
        self.neteq.stats()
    }

    /// Number of encoded packets currently queued inside NetEQ.
    #[must_use]
    pub fn queued_packets(&self) -> usize {
        self.neteq.queued_packets()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rtci::rtp::header::Header;
    use rtci_audio::FRAME_10MS;
    use rtci_audio::opus::OpusEncoder;

    fn make_rtp(seq: u16, ts: u32, payload: Vec<u8>) -> Packet {
        Packet {
            header: Header {
                version: 2,
                payload_type: 111,
                sequence_number: seq,
                timestamp: ts,
                ssrc: 0xAABB_CCDD,
                ..Default::default()
            },
            payload: Bytes::from(payload),
        }
    }

    #[test]
    fn neteq_jitter_buffer_reorders_adapts_and_rebases() {
        let mut jb = NetEqJitterBuffer::new(48_000);
        let t0 = Instant::now();

        // Deliver packet 2 before packet 1 with jitter.
        jb.push(t0 + Duration::from_millis(25), make_rtp(2, 1920, vec![2]));
        jb.push(t0 + Duration::from_millis(30), make_rtp(1, 960, vec![1]));
        jb.push(t0 + Duration::from_millis(75), make_rtp(3, 2880, vec![3]));

        assert_eq!(jb.reordered_packets(), 1);
        assert!(jb.target_delay() >= Duration::from_millis(20));

        // Release after target delay elapses -> strictly ascending sequence order.
        let later = t0 + Duration::from_millis(300);
        let mut seqs = Vec::new();
        while let Some(p) = jb.pop(later) {
            seqs.push(p.header.sequence_number);
        }
        assert_eq!(seqs, vec![1, 2, 3]);

        // Rebase resets delay baseline without losing functionality.
        jb.rebase();
        jb.push(t0 + Duration::from_millis(1200), make_rtp(4, 3840, vec![4]));
        let p4 = jb.pop(t0 + Duration::from_millis(1500)).unwrap();
        assert_eq!(p4.header.sequence_number, 4);
    }

    #[test]
    fn neteq_audio_playout_handles_opus_decode_plc_and_stats() {
        let mut enc = OpusEncoder::new().unwrap();
        let mut playout = NetEqAudioPlayout::with_default_config().unwrap();
        let t0 = Instant::now();

        // Synthesize 440 Hz tone frames (20 ms each = 960 samples at 48 kHz).
        let make_tone = |frame_idx: usize| -> Vec<f32> {
            (0..FRAME_20MS)
                .map(|i| {
                    let s = frame_idx * FRAME_20MS + i;
                    (2.0 * std::f32::consts::PI * 440.0 * s as f32 / 48_000.0).sin() * 0.4
                })
                .collect()
        };

        // Feed frames 0, 1, 2, skip frame 3 (simulated loss!), feed frame 4, 5.
        for idx in [0usize, 1, 2, 4, 5] {
            let pcm = make_tone(idx);
            let encoded = enc.encode(&pcm).unwrap().to_vec();
            let pkt = make_rtp(idx as u16 + 1, (idx as u32) * 960, encoded);
            let arrival = t0 + Duration::from_millis((idx as u64) * 20);
            let status = playout.push_rtp(arrival, &pkt);
            assert_eq!(status, InsertStatus::Inserted);
        }

        // Pull 10 ms frames across the stream (120 ms = 12 pulls).
        let mut decisions = Vec::new();
        let mut out = vec![0.0f32; FRAME_10MS];
        for step in 0..14u64 {
            let now = t0 + Duration::from_millis(20 + step * 10);
            let dec = playout.get_audio_10ms(now, &mut out);
            decisions.push(dec);
        }

        assert!(
            decisions.contains(&PlayoutDecision::Normal),
            "expected Normal decoded playout, got {decisions:?}"
        );
        assert!(
            decisions
                .iter()
                .any(|d| matches!(d, PlayoutDecision::Expand | PlayoutDecision::Fec)),
            "expected PLC Expand or FEC recovery on missing packet 3, got {decisions:?}"
        );
        assert!(playout.stats().total_samples_received > 0);
    }
}
