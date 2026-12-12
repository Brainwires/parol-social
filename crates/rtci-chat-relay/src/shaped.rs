//! Traffic shaping on a circuit (RCP-006 §4.1 to §4.3).
//!
//! A [`ShapedCircuit`] owns an established circuit and is the only thing that sends on it:
//! the circuit's own idle padding (RCP-004 §5.9, `EstablishedCircuit::start_padding`) is
//! stopped, because the schedule here sends a cell in every slot. Sends happen in slots one
//! padding interval (plus jitter) apart. A slot carries the oldest queued real message when
//! there is one, and otherwise a PADDING cell or a dummy message, in the proportion the
//! bandwidth mode sets.
//!
//! Real and dummy messages are both DATA cells on one stream of the circuit. The data of
//! each (RCP-004 §3.7) starts with one flag byte ([`FLAG_REAL`] or [`FLAG_DUMMY`]); the
//! circuit pads the payload with random bytes to [`MAX_DATA_PAYLOAD`](crate::MAX_DATA_PAYLOAD)
//! and wraps it in every hop's AEAD layer, under the circuit's forward counters like any
//! other cell. A relay on the way therefore sees a full-size DATA cell either way; only the
//! final recipient, after the innermost layer is off, reads the flag ([`open_inner`]).

use crate::circuit::EstablishedCircuit;
use crate::stream::DataCommand;
use crate::{Circuit, MAX_STREAM_DATA, RelayError};
use rand::rngs::OsRng;
use rand::{CryptoRng, Rng, RngCore};
use rtci_chat_transport::noise::{BandwidthMode, SendChoice, SendScheduler, TrafficProfile};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// First byte of a dummy message's data (RCP-006 §4.3.4).
pub const FLAG_DUMMY: u8 = 0x00;
/// First byte of a real message's data (RCP-006 §4.3.4).
pub const FLAG_REAL: u8 = 0x01;

/// The most application bytes one shaped DATA cell carries: what a DATA cell carries
/// (RCP-004 §3.7) less the flag byte.
pub const MAX_SHAPED_DATA: usize = MAX_STREAM_DATA - 1;

/// What the final recipient finds in a DATA cell once the innermost layer is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inner {
    /// A real message for the application.
    Real(Vec<u8>),
    /// A dummy: it is dropped, and nothing is said about it.
    Dummy,
}

/// The data of a shaped DATA cell: the flag, then `data`.
fn flagged(flag: u8, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= MAX_SHAPED_DATA);
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(flag);
    out.extend_from_slice(data);
    out
}

/// A dummy message's data: a random length of random bytes behind the flag.
fn dummy_data<R: RngCore + CryptoRng>(rng: &mut R) -> Vec<u8> {
    let len = rng.gen_range(0..=MAX_SHAPED_DATA);
    let mut data = vec![0u8; len];
    rng.fill_bytes(&mut data);
    flagged(FLAG_DUMMY, &data)
}

/// Read the data of a DATA cell (the §3.7 Data bytes, as the exit relay delivers them and
/// `EstablishedCircuit::recv_stream` returns them) as its final recipient: a real message's
/// bytes, or the fact that it was a dummy.
pub fn open_inner(data: &[u8]) -> Result<Inner, RelayError> {
    match data.split_first() {
        None => Err(RelayError::CellError("DATA without a flag byte".into())),
        Some((&FLAG_DUMMY, _)) => Ok(Inner::Dummy),
        Some((&FLAG_REAL, rest)) => Ok(Inner::Real(rest.to_vec())),
        Some((other, _)) => Err(RelayError::CellError(format!(
            "unknown dummy flag 0x{other:02x}"
        ))),
    }
}

/// What waits in a shaped circuit's queue.
enum Item {
    Data(Vec<u8>),
    /// Tear the circuit down: sent ahead of queued data (RCP-006-MAY-002).
    Destroy,
}

/// How many cells of each kind a shaped circuit has sent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShapedStats {
    pub real: u64,
    pub padding: u64,
    pub dummy: u64,
}

#[derive(Default)]
struct Counters {
    real: AtomicU64,
    padding: AtomicU64,
    dummy: AtomicU64,
}

struct Shared<R> {
    circuit: EstablishedCircuit,
    scheduler: Mutex<SendScheduler<Item, R>>,
    counters: Counters,
    stop: Notify,
}

/// An established circuit whose every send goes through the RCP-006 schedule.
pub struct ShapedCircuit<R = OsRng> {
    shared: Arc<Shared<R>>,
    task: tokio::task::JoinHandle<()>,
}

impl ShapedCircuit<OsRng> {
    /// Start shaping `circuit` in `mode`: from now on it sends one cell per padding
    /// interval, whether or not there is anything to say (RCP-006-MUST-004).
    pub fn start(circuit: EstablishedCircuit, mode: BandwidthMode) -> Self {
        Self::start_with(circuit, SendSchedulerConfig::new(mode), OsRng)
    }
}

/// How a shaped circuit is set up.
#[derive(Clone, Debug)]
pub struct SendSchedulerConfig {
    pub mode: BandwidthMode,
    /// Shape sends into this request-response cadence instead of the constant rate
    /// (RCP-006 §4.6 "stealth mode").
    pub profile: Option<TrafficProfile>,
}

impl SendSchedulerConfig {
    pub fn new(mode: BandwidthMode) -> Self {
        SendSchedulerConfig {
            mode,
            profile: None,
        }
    }
}

impl<R: RngCore + CryptoRng + Send + 'static> ShapedCircuit<R> {
    /// As [`ShapedCircuit::start`], with the random source of the jitter, of the dummy /
    /// padding choice and of the dummy bytes given by the caller.
    pub fn start_with(circuit: EstablishedCircuit, config: SendSchedulerConfig, rng: R) -> Self {
        // This is the circuit's one sender from here on.
        circuit.stop_padding();
        let mut scheduler = SendScheduler::with_rng(config.mode, rng);
        scheduler.set_traffic_profile(config.profile);
        let shared = Arc::new(Shared {
            circuit,
            scheduler: Mutex::new(scheduler),
            counters: Counters::default(),
            stop: Notify::new(),
        });
        let task = tokio::spawn(pump(shared.clone()));
        ShapedCircuit { shared, task }
    }

    fn scheduler(&self) -> std::sync::MutexGuard<'_, SendScheduler<Item, R>> {
        self.shared
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Queue `data` (at most [`MAX_SHAPED_DATA`] bytes) for the circuit. It leaves in a
    /// send slot of its own, behind everything queued before it (RCP-006-MUST-007 to
    /// MUST-009).
    pub fn send(&self, data: &[u8]) -> Result<(), RelayError> {
        if data.len() > MAX_SHAPED_DATA {
            return Err(RelayError::CellError(format!(
                "{} bytes do not fit one shaped DATA cell ({MAX_SHAPED_DATA})",
                data.len()
            )));
        }
        self.scheduler().push(Item::Data(data.to_vec()));
        Ok(())
    }

    /// Change the bandwidth mode; the circuit's padding rate follows from its next slot
    /// (RCP-004 §5.9).
    pub fn set_mode(&self, mode: BandwidthMode) {
        self.scheduler().set_mode(mode);
    }

    pub fn mode(&self) -> BandwidthMode {
        self.scheduler().mode()
    }

    /// Messages still waiting for a slot.
    pub fn queued(&self) -> usize {
        self.scheduler().len()
    }

    pub fn stats(&self) -> ShapedStats {
        let c = &self.shared.counters;
        ShapedStats {
            real: c.real.load(Ordering::Relaxed),
            padding: c.padding.load(Ordering::Relaxed),
            dummy: c.dummy.load(Ordering::Relaxed),
        }
    }

    /// Tear the circuit down: the DESTROY cell takes the next slot, ahead of queued data,
    /// and the shaping ends with it.
    pub async fn destroy(mut self) {
        self.scheduler().push_priority(Item::Destroy);
        let _ = (&mut self.task).await;
    }

    /// Stop shaping without a DESTROY (the connection is gone).
    pub fn abort(&self) {
        self.shared.stop.notify_one();
    }
}

impl<R> Drop for ShapedCircuit<R> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The send loop: wait one interval plus jitter, send exactly one cell, repeat.
async fn pump<R: RngCore + CryptoRng + Send + 'static>(shared: Arc<Shared<R>>) {
    // Real and dummy messages share one stream of the circuit.
    let stream = match shared.circuit.open_stream() {
        Ok(stream) => stream,
        Err(e) => {
            tracing::debug!(%e, "shaped circuit: no stream; not started");
            return;
        }
    };
    loop {
        let delay: Duration = {
            let mut scheduler = shared.scheduler.lock().unwrap_or_else(|e| e.into_inner());
            scheduler.next_delay(Some(Duration::ZERO))
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shared.stop.notified() => return,
        }
        // Decide what the slot carries and build it under the lock (the dummy's bytes come
        // from the scheduler's random source); send outside it.
        let (cell, counter) = {
            let mut scheduler = shared.scheduler.lock().unwrap_or_else(|e| e.into_inner());
            match scheduler.on_slot() {
                Some(SendChoice::Real(Item::Destroy)) => (Slot::Destroy, None),
                Some(SendChoice::Real(Item::Data(data))) => (
                    Slot::Data(flagged(FLAG_REAL, &data)),
                    Some(&shared.counters.real),
                ),
                Some(SendChoice::Dummy) => {
                    let data = scheduler.with_rng_mut(dummy_data);
                    (Slot::Data(data), Some(&shared.counters.dummy))
                }
                Some(SendChoice::Padding) => (Slot::Padding, Some(&shared.counters.padding)),
                // Cover traffic is never off on a circuit.
                None => continue,
            }
        };
        let sent = match cell {
            Slot::Destroy => {
                let _ = shared.circuit.destroy().await;
                return;
            }
            // Real and dummy take the same path: one DATA cell, padded to the full payload,
            // under every hop's AEAD layer (RCP-006-MUST-016 / MUST-017).
            Slot::Data(data) => {
                shared
                    .circuit
                    .send_stream(stream, DataCommand::Data, &data)
                    .await
            }
            Slot::Padding => shared.circuit.send_padding().await,
        };
        if let Err(e) = sent {
            tracing::debug!(%e, "shaped circuit: send failed; stopping");
            return;
        }
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

enum Slot {
    Data(Vec<u8>),
    Padding,
    Destroy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_and_dummy_data_open_as_what_they_are() {
        let real = flagged(FLAG_REAL, b"hello");
        let dummy = dummy_data(&mut OsRng);
        assert_eq!(open_inner(&real).unwrap(), Inner::Real(b"hello".to_vec()));
        assert_eq!(open_inner(&dummy).unwrap(), Inner::Dummy);
        let empty = flagged(FLAG_REAL, b"");
        assert_eq!(open_inner(&empty).unwrap(), Inner::Real(Vec::new()));
        let full = flagged(FLAG_REAL, &[7u8; MAX_SHAPED_DATA]);
        assert_eq!(full.len(), MAX_STREAM_DATA);
        assert_eq!(
            open_inner(&full).unwrap(),
            Inner::Real(vec![7u8; MAX_SHAPED_DATA])
        );
        // Every dummy fits one DATA cell.
        for _ in 0..200 {
            assert!(dummy_data(&mut OsRng).len() <= MAX_STREAM_DATA);
        }
    }

    #[test]
    fn malformed_data_is_refused() {
        assert!(open_inner(&[]).is_err());
        assert!(open_inner(&[0x7f, 1, 2]).is_err());
    }
}
