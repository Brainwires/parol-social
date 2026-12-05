//! A connection that does the same thing every time it runs (feature `reproducible`, for
//! `parolnet-simnet`): every random number it draws, and every wall-clock time it writes,
//! follows a seed instead of the system's generator and clock.
//!
//! Under a virtual clock (`rtci-stream-driver`'s `MockRuntime`) that makes a simulated call
//! replay exactly from its seed, datagram for datagram. What follows the seed:
//!
//! - the engine's crypto provider's `random()` (`SettingEngineBuilder::with_crypto_provider`):
//!   ICE credentials and tie-breaker, DTLS randoms and cookies, the `o=` session id. The
//!   provider's operations are the default provider's;
//! - the RTCP session's random numbers (`RtcpSessionBuilder::with_random`): the report
//!   interval's randomisation (RFC 3550 section 6.3.1) and the dither of early feedback (RFC
//!   4585 section 3.5.2), which decide when every report and every NACK and PLI leaves, and
//!   its SSRC and CNAME;
//! - the SSRCs of our tracks and their retransmission streams, and the first sequence number
//!   of each track's RTP stream;
//! - the DTLS certificate: an Ed25519 key from the seed in a self-signed certificate with
//!   rcgen's fixed defaults (validity 1975 to 4096, serial from the key), so the handshake's
//!   datagrams have the same sizes every time (an ECDSA signature's DER length varies);
//! - the wall clock: [`WALL_CLOCK_EPOCH`] at the instant the connection is built, for the
//!   NTP times of sender reports (RFC 3550 section 6.4.1) and the session version of `o=`.
//!
//! **Never for a real connection**: the keys are predictable. The feature exists for the
//! simulation crate alone. Without it only [`Ids`] is compiled, which then draws from the
//! system's randomness.
#![cfg_attr(not(feature = "reproducible"), allow(dead_code))]

use std::sync::{Arc, Mutex};
#[cfg(feature = "reproducible")]
use std::time::{Duration, Instant};

#[cfg(feature = "reproducible")]
use rtci::crypto::{CryptoError, RTCCrypto, RTCCryptoProvider, RTCRandom, SignatureScheme};
#[cfg(feature = "reproducible")]
use rtci::interceptor::RtcpRandom;
#[cfg(feature = "reproducible")]
use rtci::peer_connection::certificate::{CertificateParams, RTCCertificate};
use rtci::rtp::sequence::Sequencer;
#[cfg(feature = "reproducible")]
use rtci::shared::time::SystemInstant;

#[cfg(feature = "reproducible")]
use crate::RtcError;

#[cfg(feature = "reproducible")]
/// The wall-clock time a reproducible connection says it was built at: 2026-01-01 00:00:00
/// UTC, as seconds since the Unix epoch.
pub const WALL_CLOCK_EPOCH: Duration = Duration::from_secs(1_767_225_600);

#[cfg(feature = "reproducible")]
/// The seed of a reproducible connection ([`crate::RtcConfig::reproducible`]). The two ends of
/// a call need different seeds: equal ones give them the same ICE credentials and
/// tie-breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reproducible {
    pub seed: u64,
}

/// splitmix64: small, seedable, the same on every platform. Not a cryptographic generator,
/// which is the point here.
#[derive(Debug)]
struct SplitMix(u64);

impl SplitMix {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, output: &mut [u8]) {
        for chunk in output.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

/// One stream of the seed, for one use: each use draws from its own, so that how much one of
/// them draws does not move what the others get.
fn stream(seed: u64, purpose: u64) -> SplitMix {
    let mut mix = SplitMix(seed ^ purpose.wrapping_mul(0xd6e8_feb8_6659_fd93));
    // Leave the first output, which is close to the seed for small seeds.
    mix.next_u64();
    mix
}

#[cfg(feature = "reproducible")]
const PURPOSE_PROVIDER: u64 = 1;
#[cfg(feature = "reproducible")]
const PURPOSE_RTCP: u64 = 2;
#[cfg(feature = "reproducible")]
const PURPOSE_IDS: u64 = 3;
#[cfg(feature = "reproducible")]
const PURPOSE_CERTIFICATE: u64 = 4;

#[cfg(feature = "reproducible")]
struct SeededRandom(Mutex<SplitMix>);

#[cfg(feature = "reproducible")]
impl RTCRandom for SeededRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fill(output);
        Ok(())
    }
}

#[cfg(feature = "reproducible")]
/// The default provider's operations with a seeded `random()`.
struct SeededProvider {
    inner: Arc<dyn RTCCryptoProvider>,
    random: SeededRandom,
}

#[cfg(feature = "reproducible")]
impl RTCCryptoProvider for SeededProvider {
    fn name(&self) -> &'static str {
        "parolnet-reproducible"
    }

    fn crypto(&self) -> &dyn RTCCrypto {
        self.inner.crypto()
    }

    fn random(&self) -> &dyn RTCRandom {
        &self.random
    }
}

#[cfg(feature = "reproducible")]
struct SeededRtcpRandom(SplitMix);

#[cfg(feature = "reproducible")]
impl RtcpRandom for SeededRtcpRandom {
    fn next_u32(&mut self) -> u32 {
        (self.0.next_u64() >> 32) as u32
    }
}

#[cfg(feature = "reproducible")]
/// What a reproducible connection is built with.
pub(crate) struct Setup {
    pub provider: Arc<dyn RTCCryptoProvider>,
    pub wall_clock: SystemInstant,
    pub certificate: RTCCertificate,
    seed: u64,
}

#[cfg(feature = "reproducible")]
impl Setup {
    pub fn new(reproducible: Reproducible, now: Instant) -> Result<Setup, RtcError> {
        let seed = reproducible.seed;
        let inner =
            rtci::crypto::default_provider().map_err(|e| other(format!("crypto provider: {e}")))?;
        let certificate = certificate(inner.crypto(), seed)?;
        Ok(Setup {
            provider: Arc::new(SeededProvider {
                inner,
                random: SeededRandom(Mutex::new(stream(seed, PURPOSE_PROVIDER))),
            }),
            wall_clock: SystemInstant::at(now, WALL_CLOCK_EPOCH),
            certificate,
            seed,
        })
    }

    pub fn rtcp_random(&self) -> impl RtcpRandom + 'static {
        SeededRtcpRandom(stream(self.seed, PURPOSE_RTCP))
    }

    pub fn ids(&self) -> Ids {
        Ids(Some(Arc::new(Mutex::new(stream(self.seed, PURPOSE_IDS)))))
    }
}

#[cfg(feature = "reproducible")]
fn other(message: String) -> RtcError {
    RtcError::Engine(rtci::shared::error::Error::Other(message))
}

#[cfg(feature = "reproducible")]
/// An Ed25519 key from the seed (RFC 8410 section 7: a PKCS#8 v1 `OneAsymmetricKey` whose
/// private key is the 32-byte seed) in a self-signed certificate with rcgen's defaults.
fn certificate(crypto: &dyn RTCCrypto, seed: u64) -> Result<RTCCertificate, RtcError> {
    const PKCS8_ED25519_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut pkcs8 = zeroize::Zeroizing::new(Vec::with_capacity(48));
    pkcs8.extend_from_slice(&PKCS8_ED25519_PREFIX);
    let mut key = [0u8; 32];
    stream(seed, PURPOSE_CERTIFICATE).fill(&mut key);
    pkcs8.extend_from_slice(&key);
    let signing_key = crypto
        .import_signing_key(SignatureScheme::Ed25519, &pkcs8)
        .map_err(|e| other(format!("certificate key: {e}")))?;
    let params = CertificateParams::new(vec!["parolnet-simnet".to_owned()])
        .map_err(|e| other(format!("certificate: {e}")))?;
    Ok(RTCCertificate::generate_from_signing_key(
        params,
        SignatureScheme::Ed25519,
        signing_key,
    )?)
}

/// Where a connection's SSRCs and first sequence numbers come from: the seed's stream for a
/// reproducible connection, the system's randomness otherwise.
#[derive(Clone, Default)]
pub(crate) struct Ids(Option<Arc<Mutex<SplitMix>>>);

impl Ids {
    /// A non-zero SSRC (RFC 3550 section 8.1).
    pub fn ssrc(&self) -> u32 {
        match &self.0 {
            Some(stream) => {
                let value = stream.lock().unwrap_or_else(|e| e.into_inner()).next_u64();
                ((value >> 32) as u32).max(1)
            }
            None => crate::rand_ssrc(),
        }
    }

    /// The sequencer of a new RTP stream (RFC 3550 section 5.1: a random first sequence
    /// number).
    pub fn sequencer(&self) -> Box<dyn Sequencer> {
        match &self.0 {
            Some(stream) => {
                let value = stream.lock().unwrap_or_else(|e| e.into_inner()).next_u64();
                Box::new(rtci::rtp::sequence::new_fixed_sequencer(
                    (value >> 48) as u16,
                ))
            }
            None => Box::new(rtci::rtp::sequence::new_random_sequencer()),
        }
    }
}
