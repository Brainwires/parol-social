//! Opus for calls: 48 kHz mono, 20 ms frames, through `opus-rs` (pure Rust).

use crate::{FRAME_20MS, MediaError, SAMPLE_RATE};

/// The longest Opus frame (120 ms at 48 kHz): the decoder's output never exceeds it.
const MAX_FRAME: usize = 5760;

/// The rate the encoder codes at when the peer states no limit, in bit/s (`opus-rs`'s
/// default, which `parolnet_app::AUDIO_SHARE_BPS` budgets for).
pub const DEFAULT_BITRATE: u32 = 64_000;

/// What the peer's description asks of the Opus we send it: the receiver's parameters of its
/// `a=fmtp` line for Opus (RFC 7587 section 6.1). We send mono whatever `stereo` says, which
/// RFC 7587 section 7.1 allows, so only the two limits matter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpusSendLimits {
    /// `maxaveragebitrate`, in bit/s: the average rate is never above it (RFC 7587 section
    /// 7.1, "MUST NOT"). A value outside 6000 to 510000 is ignored (section 6.1).
    pub max_average_bitrate: Option<u32>,
    /// `maxplaybackrate`, in Hz: no audio bandwidth above what the receiver plays (RFC 7587
    /// section 7.1, "MUST NOT").
    pub max_playback_rate: Option<u32>,
}

impl OpusSendLimits {
    /// The limits of an Opus format's parameters (the part of `a=fmtp:<pt>` after the payload
    /// type, such as `minptime=10;useinbandfec=1`). Unknown and malformed parameters are
    /// ignored; names are case-insensitive (RFC 8866 section 6.15 leaves them to the format,
    /// and RFC 7587 section 6.1's are lower case).
    pub fn from_fmtp(fmtp: &str) -> Self {
        let mut limits = Self::default();
        for parameter in fmtp.split(';') {
            let Some((name, value)) = parameter.split_once('=') else {
                continue;
            };
            let Ok(value) = value.trim().parse::<u32>() else {
                continue;
            };
            match name.trim().to_ascii_lowercase().as_str() {
                "maxaveragebitrate" if (6_000..=510_000).contains(&value) => {
                    limits.max_average_bitrate = Some(value)
                }
                "maxplaybackrate" if value > 0 => limits.max_playback_rate = Some(value),
                _ => {}
            }
        }
        limits
    }

    /// The rate to code at: [`DEFAULT_BITRATE`], or less when the peer says so.
    pub fn bitrate(&self) -> u32 {
        self.max_average_bitrate
            .map_or(DEFAULT_BITRATE, |max| max.min(DEFAULT_BITRATE))
    }

    /// The widest audio bandwidth the receiver plays (libopus's mapping of a playback rate,
    /// as libwebrtc's `GetMaxPlaybackRate` uses it): narrowband up to 8 kHz, mediumband up to
    /// 12, wideband up to 16, super-wideband up to 24, fullband above.
    fn max_bandwidth(&self) -> opus_rs::Bandwidth {
        match self.max_playback_rate {
            Some(..=8_000) => opus_rs::Bandwidth::Narrowband,
            Some(..=12_000) => opus_rs::Bandwidth::Mediumband,
            Some(..=16_000) => opus_rs::Bandwidth::Wideband,
            Some(..=24_000) => opus_rs::Bandwidth::Superwideband,
            _ => opus_rs::Bandwidth::Fullband,
        }
    }
}

/// An Opus encoder for voice: one packet per 20 ms frame.
pub struct OpusEncoder {
    inner: opus_rs::OpusEncoder,
    packet: Vec<u8>,
}

impl OpusEncoder {
    /// A VoIP-tuned encoder at 48 kHz mono.
    pub fn new() -> Result<Self, MediaError> {
        let inner = opus_rs::OpusEncoder::new(SAMPLE_RATE as i32, 1, opus_rs::Application::Voip)
            .map_err(|e| MediaError::Codec(format!("Opus encoder: {e}")))?;
        Ok(Self {
            inner,
            packet: vec![0; 1500],
        })
    }

    /// Code within what the peer's description asks ([`OpusSendLimits::from_fmtp`] of its
    /// Opus parameters): applied from the next frame on, and again whenever a renegotiation
    /// changes them.
    pub fn apply_limits(&mut self, limits: OpusSendLimits) {
        self.inner.bitrate_bps = limits.bitrate() as i32;
        self.inner.set_max_bandwidth(limits.max_bandwidth());
    }

    /// Encode one 20 ms frame ([`FRAME_20MS`] samples). The packet is valid until the next
    /// call.
    pub fn encode(&mut self, frame: &[f32]) -> Result<&[u8], MediaError> {
        if frame.len() != FRAME_20MS {
            return Err(MediaError::Format(format!(
                "Opus takes {FRAME_20MS} samples, got {}",
                frame.len()
            )));
        }
        let n = self
            .inner
            .encode(frame, FRAME_20MS, &mut self.packet)
            .map_err(|e| MediaError::Codec(format!("Opus encode: {e}")))?;
        Ok(&self.packet[..n])
    }
}

/// An Opus decoder: packets of any frame length to 48 kHz mono.
pub struct OpusDecoder {
    inner: opus_rs::OpusDecoder,
    pcm: Vec<f32>,
}

impl OpusDecoder {
    pub fn new() -> Result<Self, MediaError> {
        let inner = opus_rs::OpusDecoder::new(SAMPLE_RATE as i32, 1)
            .map_err(|e| MediaError::Codec(format!("Opus decoder: {e}")))?;
        Ok(Self {
            inner,
            pcm: vec![0.0; MAX_FRAME],
        })
    }

    /// Decode one packet. The samples are valid until the next call.
    pub fn decode(&mut self, packet: &[u8]) -> Result<&[f32], MediaError> {
        let n = self
            .inner
            .decode(packet, MAX_FRAME, &mut self.pcm)
            .map_err(|e| MediaError::Codec(format!("Opus decode: {e}")))?;
        Ok(&self.pcm[..n.min(MAX_FRAME)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Tone;

    #[test]
    fn a_tone_survives_the_round_trip() {
        let mut enc = OpusEncoder::new().unwrap();
        let mut dec = OpusDecoder::new().unwrap();
        let mut tone = Tone::new(SAMPLE_RATE, 440.0, 0.3);
        let mut decoded = Vec::new();
        let mut frame = Vec::new();
        for _ in 0..50 {
            frame.clear();
            tone.generate(FRAME_20MS, &mut frame);
            let packet = enc.encode(&frame).unwrap().to_vec();
            assert!(!packet.is_empty() && packet.len() < 400);
            decoded.extend_from_slice(dec.decode(&packet).unwrap());
        }
        assert_eq!(decoded.len(), 50 * FRAME_20MS);
        // The second half (past the codec's start-up) carries the tone's power (0.3^2 / 2).
        let tail = &decoded[decoded.len() / 2..];
        let power = tail.iter().map(|v| f64::from(*v).powi(2)).sum::<f64>() / tail.len() as f64;
        assert!((0.02..=0.07).contains(&power), "{power}");
    }

    #[test]
    fn the_limits_are_read_from_the_peers_parameters() {
        assert_eq!(
            OpusSendLimits::from_fmtp("minptime=10;useinbandfec=1"),
            OpusSendLimits::default()
        );
        assert_eq!(
            OpusSendLimits::from_fmtp("minptime=10; maxaveragebitrate=20000;MaxPlaybackRate=16000"),
            OpusSendLimits {
                max_average_bitrate: Some(20_000),
                max_playback_rate: Some(16_000),
            }
        );
        // RFC 7587 section 6.1: a maxaveragebitrate outside 6000 to 510000 is ignored.
        for out_of_range in ["maxaveragebitrate=5999", "maxaveragebitrate=510001"] {
            assert_eq!(
                OpusSendLimits::from_fmtp(out_of_range).max_average_bitrate,
                None
            );
        }
        assert_eq!(
            OpusSendLimits::from_fmtp("maxaveragebitrate=6000").max_average_bitrate,
            Some(6_000)
        );
        // Malformed values are ignored, not an error.
        assert_eq!(
            OpusSendLimits::from_fmtp("maxaveragebitrate=lots;maxplaybackrate=;=;x"),
            OpusSendLimits::default()
        );
        // The rate is the peer's limit, never more than the default.
        assert_eq!(OpusSendLimits::default().bitrate(), DEFAULT_BITRATE);
        assert_eq!(
            OpusSendLimits::from_fmtp("maxaveragebitrate=510000").bitrate(),
            DEFAULT_BITRATE
        );
        assert_eq!(
            OpusSendLimits::from_fmtp("maxaveragebitrate=16000").bitrate(),
            16_000
        );
    }

    /// The average rate of what is sent, in bit/s, over the second half of `frames` 20 ms
    /// frames of a tone (past the codec's start-up).
    fn average_rate(enc: &mut OpusEncoder, frames: usize) -> f64 {
        let mut tone = Tone::new(SAMPLE_RATE, 440.0, 0.3);
        let mut frame = Vec::new();
        let mut bytes = 0usize;
        for i in 0..frames {
            frame.clear();
            tone.generate(FRAME_20MS, &mut frame);
            let n = enc.encode(&frame).unwrap().len();
            if i >= frames / 2 {
                bytes += n;
            }
        }
        (bytes * 8) as f64 / ((frames - frames / 2) as f64 * 0.02)
    }

    /// RFC 7587 section 7.1: the sender "MUST NOT exceed the receiver's maxaveragebitrate"
    /// and "MUST NOT use an audio bandwidth higher than necessary" for its maxplaybackrate.
    #[test]
    fn the_encoder_keeps_within_the_peers_limits() {
        let mut capped = OpusEncoder::new().unwrap();
        capped.apply_limits(OpusSendLimits::from_fmtp("maxaveragebitrate=12000"));
        let rate = average_rate(&mut capped, 100);
        assert!(
            rate <= 12_000.0 * 1.1,
            "{rate} bit/s against a limit of 12000"
        );

        let mut narrow = OpusEncoder::new().unwrap();
        narrow.apply_limits(OpusSendLimits::from_fmtp("maxplaybackrate=8000"));
        let _ = average_rate(&mut narrow, 20);
        assert_eq!(narrow.inner.bandwidth(), opus_rs::Bandwidth::Narrowband);
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        let mut enc = OpusEncoder::new().unwrap();
        assert!(enc.encode(&[0.0; 100]).is_err());
        let mut dec = OpusDecoder::new().unwrap();
        // Garbage either decodes to something or fails; it must not panic.
        let _ = dec.decode(&[0xff, 0xff, 0xff]);
        let _ = dec.decode(&[]);
    }
}
