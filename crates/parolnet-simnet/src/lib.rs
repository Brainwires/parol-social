//! # parolnet-simnet
//!
//! A deterministic in-memory network for `parolnet-rtc`, and the call scenarios M1 checks on
//! it. Test-only: nothing ships from this crate.
//!
//! The network is `rtci-stream-driver`'s `MockRuntime`: a virtual clock and an in-memory UDP
//! network, on which `parolnet-rtc`'s driver (`PeerDriver`) runs exactly as it does on tokio
//! and the operating system's sockets. [`SimNet`] puts a flat internet of [`SimHost`]s on it.
//! A host has addresses (which the test may change mid-run, as when a laptop moves from one
//! network to another) and an uplink with a [`LinkProfile`]: random loss, a fixed delay,
//! jitter (with or without reordering) and a rate cap with a drop-tail queue. A host is a
//! `Runtime` of its own ([`SimHost::runtime`]): the shared clock and network, with its own
//! interface list, so a driver selects and binds its addresses on it as on a machine.
//!
//! Time is the runtime's. A test runs in [`run`]: the whole simulation runs in virtual time,
//! the clock moving to the next timer whenever nothing can run, so a ten-second call takes as
//! long as its packets take to compute, and nothing depends on the machine's load. Loss comes
//! from a generator seeded per [`SimNet`], jitter from the runtime's (the draws continue
//! across the networks of one test); deliveries are ordered by time. The runtime is
//! deterministic (`MockRuntime::deterministic`, rtci's test-only `deterministic` feature,
//! which `runtime-mock` turns on): the engine draws every random number and wall-clock time of
//! the call's connections from the runtime's seed too ([`run_seeded`], [`call`]), so a call
//! replays from its seed datagram for datagram: [`SimNet::trace`] is the same in every run and
//! every process.
//!
//! How the profile maps onto the mock network: delay, jitter, reordering and the rate cap are
//! the `LinkConfig` of every link from one of the host's addresses to another host's address
//! (so a cap applies per destination address: the same as an uplink cap with one peer address,
//! as in every scenario here); loss, and the addresses a host no longer has, are decided by the
//! network's datagram filter, which also counts what each host sends ([`LinkStats`]).
//!
//! [`call`] builds two drivers on such a network with the synthetic media of
//! `parolnet-media` (a tone through Opus into the desktop's playout buffer; a rate-following
//! video source) and measures what the M1 exit bar is stated in: frame gaps, audio that is
//! still the tone, the estimator's trajectory.
//!
//! Not modelled: NAT (every address reaches every other of its family), ICMP, path MTU.

pub mod call;

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use parolnet_rtc::rtci::shared::stream::{DnsRecord, RecordKind};
use parolnet_rtc::rtci_stream_driver::runtime::mock::{Fate, LinkConfig, MockDatagram};
use parolnet_rtc::rtci_stream_driver::runtime::{
    AsyncTcpListener, AsyncTcpStream, AsyncUdpSocket, BoxFuture, JoinHandle, LocalInterface,
    MockRuntime, MulticastConfig, Runtime,
};

thread_local! {
    static CURRENT: RefCell<Option<MockRuntime>> = const { RefCell::new(None) };
}

/// Run a simulation: `future` on a fresh virtual-time runtime, on this thread, the clock
/// moving to the next timer whenever nothing can run. [`SimNet::new`] builds its network on
/// this runtime. Panics when the simulation would wait forever (nothing can run and no timer
/// is pending).
pub fn run<F: Future>(future: F) -> F::Output {
    run_seeded(1, future)
}

/// [`run`] on a runtime whose jitter draws, and the engine's random numbers and wall clock
/// (`MockRuntime::deterministic`; test only: every key is predictable), follow `seed`
/// ([`run`]'s is 1). A call measured per seed runs on its own: `run_seeded(seed, ...)` with a
/// [`SimNet::new`]`(seed)` inside is the same call every time, whatever ran before it in the
/// process.
pub fn run_seeded<F: Future>(seed: u64, future: F) -> F::Output {
    let runtime = MockRuntime::deterministic(seed);
    let previous = CURRENT.with(|c| c.replace(Some(runtime.clone())));
    struct Restore(Option<MockRuntime>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            CURRENT.with(|c| *c.borrow_mut() = previous);
        }
    }
    let _restore = Restore(previous);
    runtime.run(future)
}

/// The runtime of the [`run`] this thread is in.
fn current() -> MockRuntime {
    CURRENT
        .with(|c| c.borrow().clone())
        .expect("a SimNet is built inside parolnet_simnet::run")
}

/// How one host's uplink treats what the host sends.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkProfile {
    /// The share of datagrams lost at random (0.0 to 1.0).
    pub loss: f64,
    /// One-way delay every datagram takes.
    pub delay: Duration,
    /// Extra delay, uniform between zero and this, per datagram.
    pub jitter: Duration,
    /// Whether jitter may reorder datagrams. Off: a datagram never overtakes an earlier one
    /// (the delay variation of a queue); on: each is delayed on its own (several paths).
    pub reorder: bool,
    /// The link's capacity in bits per second (`None`: unlimited).
    pub rate_bps: Option<u64>,
    /// How much may wait for a capped link before the tail is dropped, as time at the
    /// link's rate.
    pub queue: Duration,
}

impl Default for LinkProfile {
    /// A good link: 10 ms each way, nothing lost, no cap.
    fn default() -> Self {
        LinkProfile {
            loss: 0.0,
            delay: Duration::from_millis(10),
            jitter: Duration::ZERO,
            reorder: false,
            rate_bps: None,
            queue: Duration::from_millis(300),
        }
    }
}

impl LinkProfile {
    /// The M1 profile "2% loss".
    pub fn lossy() -> Self {
        LinkProfile {
            loss: 0.02,
            delay: Duration::from_millis(30),
            ..Default::default()
        }
    }

    /// The M1 profile "300 kbps cap".
    pub fn capped_300k() -> Self {
        LinkProfile {
            delay: Duration::from_millis(30),
            rate_bps: Some(300_000),
            ..Default::default()
        }
    }

    /// The M1 profile "100 ms jitter" (with reordering).
    pub fn jittery() -> Self {
        LinkProfile {
            delay: Duration::from_millis(30),
            jitter: Duration::from_millis(100),
            reorder: true,
            ..Default::default()
        }
    }
}

/// What a host's uplink did so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Datagrams the host sent.
    pub sent: u64,
    pub sent_bytes: u64,
    /// Of those, datagrams whose first byte is in RFC 7983's RTP / RTCP range (128 to 191):
    /// (S)RTP or (S)RTCP, which a data-only connection sends none of.
    pub sent_rtp_or_rtcp: u64,
    /// Of those, STUN messages (RFC 7983's 0 to 3, the RFC 8489 magic cookie): ICE checks
    /// and their responses, consent checks, Binding requests to a STUN server.
    pub sent_stun: u64,
    /// Of the STUN messages, those carrying a SOFTWARE attribute (RFC 8489 section 14.14),
    /// an implementation fingerprint a ParolNet peer never puts on the wire.
    pub sent_stun_with_software: u64,
    /// Of those, DTLS ServerHello messages (the first record of a server's flight; a
    /// HelloRetryRequest is not counted here).
    pub sent_dtls_server_hellos: u64,
    /// Of those, HelloRetryRequests (RFC 8446 section 4.1.4): the server had none of the
    /// client's key shares and asked for another group.
    pub sent_dtls_hello_retry_requests: u64,
    /// The group of the last ServerHello's `key_share` (RFC 8446 section 4.2.8), which only a
    /// DTLS 1.3 ServerHello has: the key exchange the handshake used, e.g. 0x11EC for
    /// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem) or 0x001D for X25519.
    pub last_dtls_key_share_group: Option<u16>,
    /// Of those, datagrams that start with a DTLS ClientHello fragment (epoch 0): the
    /// datagrams a DTLS client's first flight took, retransmissions included. Two with
    /// X25519MLKEM768's key share alone at the default MTU, three when SecP384r1MLKEM1024's
    /// (1665 bytes) comes first.
    pub sent_dtls_client_hello_datagrams: u64,
    /// Lost at random.
    pub lost: u64,
    /// Dropped by the capped link's full queue.
    pub queue_drops: u64,
    /// Sent from an address the host no longer has, or to one nobody is bound to.
    pub unroutable: u64,
    /// Handed to the destination socket.
    pub delivered: u64,
    pub delivered_bytes: u64,
}

/// `None` when `data` is not a STUN message; otherwise whether one of its attributes is
/// SOFTWARE (type 0x8022). Read from the wire format (RFC 8489 sections 5 and 14), not with
/// the engine's parser, so the check does not depend on the code it checks.
fn stun_has_software(data: &[u8]) -> Option<bool> {
    const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
    const SOFTWARE: u16 = 0x8022;
    if data.len() < 20 || data[0] > 3 || data[4..8] != MAGIC_COOKIE {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let body = data.get(20..20 + length)?;
    let mut at = 0;
    while at + 4 <= body.len() {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        if typ == SOFTWARE {
            return Some(true);
        }
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        at += 4 + len.div_ceil(4) * 4;
    }
    Some(false)
}

/// Whether `data` starts with a DTLS handshake record (epoch 0) carrying a fragment of a
/// ClientHello (RFC 9147 section 5.2, RFC 6347 section 4.2.2), read from the wire format.
fn dtls_client_hello(data: &[u8]) -> bool {
    const HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    data.len() >= 13 + 12
        && data[0] == HANDSHAKE
        && data[1] == 254
        && data[3..5] == [0, 0]
        && data[13] == CLIENT_HELLO
}

/// What a DTLS ServerHello (or HelloRetryRequest) at the start of a datagram says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DtlsServerHello {
    hello_retry: bool,
    /// The group of its `key_share` extension (DTLS 1.3 only).
    key_share_group: Option<u16>,
}

/// `None` when `data` does not start with a DTLS handshake record (epoch 0, RFC 9147 section
/// 4 / RFC 6347 section 4.1) carrying the first fragment of a ServerHello; otherwise whether
/// it is a HelloRetryRequest and the group of its `key_share`. Read from the wire format
/// (RFC 8446 sections 4.1.3 and 4.2.8, RFC 9147 section 5.2), not with the engine's parser,
/// so the check does not depend on the code it checks. A fragment that ends inside the
/// extensions gives what it carries.
fn dtls_server_hello(data: &[u8]) -> Option<DtlsServerHello> {
    const HANDSHAKE: u8 = 22;
    const SERVER_HELLO: u8 = 2;
    const KEY_SHARE: u16 = 51;
    /// RFC 8446 section 4.1.3: the `random` of a HelloRetryRequest, SHA-256 of
    /// "HelloRetryRequest".
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    // Record header: type, version (254, x), epoch, sequence number (6), length.
    if data.len() < 13 + 12 || data[0] != HANDSHAKE || data[1] != 254 || data[3..5] != [0, 0] {
        return None;
    }
    let record_length = usize::from(u16::from_be_bytes([data[11], data[12]]));
    let record = data.get(13..(13 + record_length).min(data.len()))?;
    // Handshake header: type, length (3), message_seq (2), fragment_offset (3),
    // fragment_length (3).
    if record.len() < 12 || record[0] != SERVER_HELLO || record[6..9] != [0, 0, 0] {
        return None;
    }
    let body = &record[12..];
    // legacy_version (2), random (32), legacy_session_id_echo, cipher_suite (2),
    // legacy_compression_method (1), extensions.
    let random = body.get(2..34)?;
    let hello_retry = random == HRR_RANDOM;
    let session_id_length = usize::from(*body.get(34)?);
    let mut at = 35 + session_id_length + 3;
    let extensions_end =
        at + 2 + usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
    at += 2;
    let mut key_share_group = None;
    while at + 4 <= extensions_end.min(body.len()) {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        if typ == KEY_SHARE && len >= 2 {
            key_share_group = body
                .get(at + 4..at + 6)
                .map(|group| u16::from_be_bytes([group[0], group[1]]));
        }
        at += 4 + len;
    }
    Some(DtlsServerHello {
        hello_retry,
        key_share_group,
    })
}

struct Host {
    addresses: Vec<IpAddr>,
    /// Every address it ever had: what it sent from them is its own.
    ever: Vec<IpAddr>,
    profile: LinkProfile,
    stats: LinkStats,
}

struct World {
    hosts: Vec<Host>,
    rng: u64,
    /// Every datagram the filter saw, in order.
    trace: Vec<Sent>,
    /// When the network was made: the trace's times count from here.
    start: Instant,
    /// A test's own losses ([`SimNet::drop_when`]).
    dropper: Option<Dropper>,
}

/// Says whether to lose a datagram the link would have carried ([`SimNet::drop_when`]).
pub type Dropper = Box<dyn FnMut(&Sent) -> bool + Send>;

/// One datagram a host sent, as the network saw it ([`SimNet::trace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// When, since the network was made.
    pub at: Duration,
    /// The sending host (in the order the hosts were added).
    pub host: usize,
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub len: usize,
    pub wire: Wire,
    pub fate: SentFate,
}

/// What a datagram is, read from its header (RFC 7983's demultiplexing by first byte); only
/// the fields a seeded connection sends the same in every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// A STUN message and its type.
    Stun(u16),
    /// A DTLS record and its first byte (content type, or the DTLS 1.3 unified header).
    Dtls(u8),
    /// An (S)RTP packet: payload type, SSRC, marker bit and sequence number. The sequence
    /// number of a retransmission stream (RFC 4588) is left out: the engine draws its first
    /// one from the system's generator.
    Rtp {
        pt: u8,
        ssrc: u32,
        marker: bool,
        seq: Option<u16>,
    },
    /// An (S)RTCP packet: the type and count / format of its first packet (the rest of a
    /// compound packet is encrypted).
    Rtcp {
        pt: u8,
        count: u8,
    },
    Other(u8),
}

/// The payload type of VP8's retransmissions (RFC 4588), as `parolnet-rtc` registers it.
pub const RTX_PAYLOAD_TYPE: u8 = 97;

impl Wire {
    fn of(data: &[u8]) -> Wire {
        match data.first().copied() {
            Some(0..=3) if data.len() >= 2 => Wire::Stun(u16::from_be_bytes([data[0], data[1]])),
            Some(b @ 20..=63) => Wire::Dtls(b),
            Some(b @ 128..=191) if data.len() >= 12 => {
                if (192..=223).contains(&data[1]) {
                    Wire::Rtcp {
                        pt: data[1],
                        count: b & 0x1f,
                    }
                } else {
                    let pt = data[1] & 0x7f;
                    Wire::Rtp {
                        pt,
                        ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                        marker: data[1] & 0x80 != 0,
                        seq: (pt != RTX_PAYLOAD_TYPE)
                            .then(|| u16::from_be_bytes([data[2], data[3]])),
                    }
                }
            }
            Some(b) => Wire::Other(b),
            None => Wire::Other(0),
        }
    }
}

/// What the filter did with a datagram (a capped link's queue may still drop one it passed:
/// [`LinkStats::queue_drops`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentFate {
    Passed,
    Lost,
    Unroutable,
    /// From an address no host has.
    Foreign,
}

impl World {
    /// splitmix64: small, seedable, and the same on every platform.
    fn next_random(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next_random() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn sender(&self, ip: IpAddr) -> Option<usize> {
        self.hosts.iter().position(|h| h.ever.contains(&ip))
    }

    /// The datagram filter: counts what each host sends, drops what an address the host no
    /// longer has sends or is sent, and what the link loses.
    fn pass(&mut self, datagram: &MockDatagram<'_>) -> bool {
        let fate = self.decide(datagram);
        let host = self.sender(datagram.from.ip());
        let mut sent = Sent {
            at: datagram.at.saturating_duration_since(self.start),
            host: host.unwrap_or(usize::MAX),
            from: datagram.from,
            to: datagram.to,
            len: datagram.data.len(),
            wire: Wire::of(datagram.data),
            fate,
        };
        if fate == SentFate::Passed
            && let Some(id) = host
            && self.dropper.as_mut().is_some_and(|drop| drop(&sent))
        {
            sent.fate = SentFate::Lost;
            self.hosts[id].stats.lost += 1;
        }
        self.trace.push(sent);
        matches!(sent.fate, SentFate::Passed | SentFate::Foreign)
    }

    fn decide(&mut self, datagram: &MockDatagram<'_>) -> SentFate {
        let Some(id) = self.sender(datagram.from.ip()) else {
            return SentFate::Foreign;
        };
        let size = datagram.data.len() as u64;
        {
            let stats = &mut self.hosts[id].stats;
            stats.sent += 1;
            stats.sent_bytes += size;
            if datagram
                .data
                .first()
                .is_some_and(|b| (128..=191).contains(b))
            {
                stats.sent_rtp_or_rtcp += 1;
            }
            if let Some(software) = stun_has_software(datagram.data) {
                stats.sent_stun += 1;
                if software {
                    stats.sent_stun_with_software += 1;
                }
            }
            if dtls_client_hello(datagram.data) {
                stats.sent_dtls_client_hello_datagrams += 1;
            }
            if let Some(hello) = dtls_server_hello(datagram.data) {
                if hello.hello_retry {
                    stats.sent_dtls_hello_retry_requests += 1;
                } else {
                    stats.sent_dtls_server_hellos += 1;
                    stats.last_dtls_key_share_group = hello.key_share_group;
                }
            }
        }
        // An address the machine lost, a destination of the other family, or one that is not
        // a host's address any more: nowhere to go.
        let to = datagram.to.ip();
        let routable = self.hosts[id].addresses.contains(&datagram.from.ip())
            && datagram.from.is_ipv4() == datagram.to.is_ipv4()
            && (to.is_multicast() || self.hosts.iter().any(|h| h.addresses.contains(&to)));
        if !routable {
            self.hosts[id].stats.unroutable += 1;
            return SentFate::Unroutable;
        }
        let loss = self.hosts[id].profile.loss;
        if loss > 0.0 && self.unit() < loss {
            self.hosts[id].stats.lost += 1;
            return SentFate::Lost;
        }
        SentFate::Passed
    }
}

fn lock(world: &Mutex<World>) -> MutexGuard<'_, World> {
    world.lock().unwrap_or_else(|e| e.into_inner())
}

/// The simulated internet.
#[derive(Clone)]
pub struct SimNet {
    runtime: MockRuntime,
    world: Arc<Mutex<World>>,
    /// Where this network's datagrams begin in the mock network's log.
    log_start: usize,
}

impl fmt::Debug for SimNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimNet").finish_non_exhaustive()
    }
}

impl SimNet {
    /// A network whose losses follow `seed`, on the runtime of the [`run`] this is called in.
    /// It takes the runtime's network over: a test may build several in turn (one call after
    /// the other), not at once.
    pub fn new(seed: u64) -> SimNet {
        let runtime = current();
        let world = Arc::new(Mutex::new(World {
            hosts: Vec::new(),
            rng: seed,
            trace: Vec::new(),
            start: runtime.now(),
            dropper: None,
        }));
        let filtered = world.clone();
        let net = runtime.net();
        // Every datagram reaches the filter (no link of the mock network blocks or loses):
        // it counts them, and drops what has nowhere to go.
        net.set_filter(Box::new(move |datagram| lock(&filtered).pass(datagram)));
        net.set_default_link(LinkConfig::new());
        SimNet {
            log_start: net.log().len(),
            runtime,
            world,
        }
    }

    /// Add a machine with these addresses (the first of each family is the one its default
    /// route uses) on interface `sim0`.
    pub fn host(&self, addresses: &[&str]) -> SimHost {
        let addresses = parse_addresses(addresses);
        let id = {
            let mut world = lock(&self.world);
            world.hosts.push(Host {
                ever: addresses.clone(),
                addresses,
                profile: LinkProfile::default(),
                stats: LinkStats::default(),
            });
            world.hosts.len() - 1
        };
        self.update_links();
        SimHost {
            net: self.clone(),
            id,
        }
    }

    /// The virtual clock.
    pub fn now(&self) -> Instant {
        self.runtime.now()
    }

    /// Lose, besides the links' own losses, every datagram a host sends from now on for which
    /// `dropper` says so (it sees the datagram as [`SimNet::trace`] will list it); `None` stops.
    /// For a test that needs one particular datagram lost.
    pub fn drop_when(&self, dropper: Option<Dropper>) {
        lock(&self.world).dropper = dropper;
    }

    /// Every datagram sent on this network so far, in the order sent, with what the filter
    /// did with it. Two runs of the same seeded call give the same trace.
    pub fn trace(&self) -> Vec<Sent> {
        lock(&self.world).trace.clone()
    }

    /// Wait `time` of virtual time.
    pub async fn sleep(&self, time: Duration) {
        self.runtime.sleep_until(self.runtime.now() + time).await;
    }

    /// Wait until `deadline`; never completes for `None`.
    pub async fn sleep_until(&self, deadline: Option<Instant>) {
        match deadline {
            Some(at) => self.runtime.sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Run `future` as a task of the simulation; dropping the handle detaches it.
    pub fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) -> Box<dyn JoinHandle> {
        self.runtime.spawn(Box::pin(future))
    }

    /// The runtime (the shared clock and network, without a host's interfaces).
    pub fn runtime(&self) -> Arc<dyn Runtime> {
        Arc::new(self.runtime.clone())
    }

    /// The links between the hosts' present addresses, from their senders' profiles.
    fn update_links(&self) {
        let links: Vec<(IpAddr, IpAddr, LinkConfig)> = {
            let world = lock(&self.world);
            let mut links = Vec::new();
            for (i, from) in world.hosts.iter().enumerate() {
                let link = link_config(&from.profile);
                for (j, to) in world.hosts.iter().enumerate() {
                    if i == j {
                        continue;
                    }
                    for a in &from.addresses {
                        for b in to.addresses.iter().filter(|b| b.is_ipv4() == a.is_ipv4()) {
                            links.push((*a, *b, link));
                        }
                    }
                }
            }
            links
        };
        let net = self.runtime.net();
        for (a, b, link) in links {
            net.set_link(a, b, link);
        }
    }
}

/// A profile's delay, jitter, reordering and rate cap (its loss is the filter's).
fn link_config(profile: &LinkProfile) -> LinkConfig {
    let mut link = LinkConfig::new()
        .with_delay(profile.delay)
        .with_jitter(profile.jitter)
        .with_reorder(profile.reorder)
        .with_queue(profile.queue);
    if let Some(rate) = profile.rate_bps.filter(|r| *r > 0) {
        link = link.with_rate_bps(rate);
    }
    link
}

fn parse_addresses(addresses: &[&str]) -> Vec<IpAddr> {
    addresses
        .iter()
        .map(|a| a.parse().expect("an IP address"))
        .collect()
}

/// One machine on the network. Cloning gives another handle to the same machine. It is a
/// `Runtime`: the network's, with this machine's interfaces.
#[derive(Clone)]
pub struct SimHost {
    net: SimNet,
    id: usize,
}

impl fmt::Debug for SimHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimHost").field("id", &self.id).finish()
    }
}

impl SimHost {
    /// How this host's uplink treats what it sends from now on.
    pub fn set_profile(&self, profile: LinkProfile) {
        lock(&self.net.world).hosts[self.id].profile = profile;
        self.net.update_links();
    }

    pub fn profile(&self) -> LinkProfile {
        lock(&self.net.world).hosts[self.id].profile
    }

    /// The machine moved: it has these addresses now. Sockets bound to an address it no
    /// longer has stay open but neither send nor receive, like a socket on an interface that
    /// went away.
    pub fn set_addresses(&self, addresses: &[&str]) {
        {
            let mut world = lock(&self.net.world);
            let host = &mut world.hosts[self.id];
            host.addresses = parse_addresses(addresses);
            for ip in host.addresses.clone() {
                if !host.ever.contains(&ip) {
                    host.ever.push(ip);
                }
            }
        }
        self.net.update_links();
    }

    /// What this host's uplink did so far.
    pub fn stats(&self) -> LinkStats {
        let (mut stats, ever) = {
            let world = lock(&self.net.world);
            let host = &world.hosts[self.id];
            (host.stats, host.ever.clone())
        };
        let log = self.net.runtime.net().log();
        for record in log
            .iter()
            .skip(self.net.log_start)
            .filter(|r| ever.contains(&r.from.ip()))
        {
            match record.fate {
                Fate::Delivered(_) => {
                    stats.delivered += 1;
                    stats.delivered_bytes += record.len as u64;
                }
                Fate::QueueFull => stats.queue_drops += 1,
                Fate::Unbound | Fate::Blocked => stats.unroutable += 1,
                _ => {}
            }
        }
        stats
    }

    /// This host as a driver's runtime.
    pub fn runtime(&self) -> Arc<dyn Runtime> {
        Arc::new(self.clone())
    }

    fn addresses(&self) -> Vec<IpAddr> {
        lock(&self.net.world).hosts[self.id].addresses.clone()
    }
}

impl Runtime for SimHost {
    fn spawn(&self, future: BoxFuture<'static, ()>) -> Box<dyn JoinHandle> {
        self.net.runtime.spawn(future)
    }

    fn now(&self) -> Instant {
        self.net.runtime.now()
    }

    fn sleep_until(&self, deadline: Instant) -> BoxFuture<'static, ()> {
        self.net.runtime.sleep_until(deadline)
    }

    /// Only on an address the machine has.
    fn bind_udp(&self, local: SocketAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if !local.ip().is_unspecified() && !self.addresses().contains(&local.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("{} is not an address of this host", local.ip()),
            ));
        }
        self.net.runtime.bind_udp(local)
    }

    fn bind_udp_multicast(&self, config: &MulticastConfig) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.net.runtime.bind_udp_multicast(config)
    }

    fn listen_tcp(
        &self,
        local: SocketAddr,
        reuse_address: bool,
    ) -> io::Result<Arc<dyn AsyncTcpListener>> {
        self.net.runtime.listen_tcp(local, reuse_address)
    }

    fn connect_tcp(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        reuse_address: bool,
    ) -> BoxFuture<'static, io::Result<Arc<dyn AsyncTcpStream>>> {
        self.net.runtime.connect_tcp(local, remote, reuse_address)
    }

    fn resolve_host(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> {
        self.net.runtime.resolve_host(host, port)
    }

    fn resolve_family(
        &self,
        host: &str,
        port: u16,
        ipv6: bool,
    ) -> Option<BoxFuture<'static, Vec<SocketAddr>>> {
        self.net.runtime.resolve_family(host, port, ipv6)
    }

    fn resolve_records(&self, name: &str, kind: RecordKind) -> BoxFuture<'static, Vec<DnsRecord>> {
        self.net.runtime.resolve_records(name, kind)
    }

    fn block_on(&self, future: Pin<Box<dyn Future<Output = ()> + '_>>) {
        self.net.runtime.block_on(future)
    }

    fn virtual_clock(&self) -> bool {
        true
    }

    /// The machine's addresses, on interface `sim0`.
    fn interfaces(&self) -> io::Result<Vec<LocalInterface>> {
        Ok(self
            .addresses()
            .into_iter()
            .map(|ip| {
                LocalInterface::new("sim0", ip).with_prefix_len(if ip.is_ipv4() { 24 } else { 64 })
            })
            .collect())
    }

    /// The first address of the family: the one its default route uses.
    fn preferred_source(&self, ipv6: bool) -> Option<IpAddr> {
        self.addresses().into_iter().find(|ip| ip.is_ipv6() == ipv6)
    }

    fn route_source(&self, destination: IpAddr) -> Option<IpAddr> {
        self.preferred_source(destination.is_ipv6())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parolnet_rtc::rtci_stream_driver::runtime::timeout;

    fn socket(host: &SimHost, addr: &str) -> Arc<dyn AsyncUdpSocket> {
        host.bind_udp(addr.parse().unwrap()).unwrap()
    }

    /// Send `count` datagrams of `size` bytes, one every `every`; returns each one's
    /// (sequence number, arrival time after the first send) in arrival order.
    async fn send_and_receive(
        profile: LinkProfile,
        seed: u64,
        count: u32,
        size: usize,
        every: Duration,
    ) -> (Vec<(u32, Duration)>, LinkStats) {
        let net = SimNet::new(seed);
        let (a, b) = (net.host(&["10.0.0.1"]), net.host(&["10.0.0.2"]));
        a.set_profile(profile);
        let tx = socket(&a, "10.0.0.1:0");
        let rx = socket(&b, "10.0.0.2:5000");
        let start = net.now();
        let clock = net.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let runtime = net.runtime();
        drop(net.spawn(async move {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 2048];
            while let Ok(Ok((n, _))) = timeout(
                runtime.as_ref(),
                Duration::from_secs(5),
                rx.recv_from(&mut buf),
            )
            .await
            {
                assert_eq!(n, size);
                let seq = u32::from_be_bytes(buf[..4].try_into().unwrap());
                got.push((seq, clock.now() - start));
            }
            let _ = done_tx.send(got);
        }));
        for seq in 0..count {
            let mut data = vec![0u8; size];
            data[..4].copy_from_slice(&seq.to_be_bytes());
            tx.send_to(&data, "10.0.0.2:5000".parse().unwrap())
                .await
                .unwrap();
            net.sleep(every).await;
        }
        (done_rx.await.unwrap(), a.stats())
    }

    /// A DTLS 1.3 ServerHello record as RFC 9147 / RFC 8446 lay it out: `random`, a session
    /// id echo of `session_id` bytes, supported_versions (DTLS 1.3) and a key_share for
    /// `group` with a `share`-byte key, the message cut after `cut` bytes of its body (a first
    /// fragment).
    fn server_hello(
        random: [u8; 32],
        session_id: u8,
        group: u16,
        share: usize,
        cut: usize,
    ) -> Vec<u8> {
        let mut extensions = vec![0, 43, 0, 2, 0xfe, 0xfc];
        extensions.extend_from_slice(&[0, 51]);
        extensions.extend_from_slice(&((4 + share) as u16).to_be_bytes());
        extensions.extend_from_slice(&group.to_be_bytes());
        extensions.extend_from_slice(&(share as u16).to_be_bytes());
        extensions.extend(std::iter::repeat_n(0x5a, share));
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&random);
        body.push(session_id);
        body.extend(std::iter::repeat_n(0x11, usize::from(session_id)));
        body.extend_from_slice(&[0x13, 0x01, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let length = body.len() as u32;
        body.truncate(cut);
        let mut handshake = vec![2];
        handshake.extend_from_slice(&length.to_be_bytes()[1..]);
        handshake.extend_from_slice(&[0, 0, 0, 0, 0]);
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn a_server_hello_gives_its_key_share_group() {
        let whole = server_hello([7; 32], 0, 0x11ec, 1120, usize::MAX);
        assert_eq!(
            dtls_server_hello(&whole),
            Some(DtlsServerHello {
                hello_retry: false,
                key_share_group: Some(0x11ec)
            })
        );
        // A first fragment that ends inside the key share still names its group.
        let first = server_hello([7; 32], 32, 0x11ec, 1120, 120);
        assert_eq!(
            dtls_server_hello(&first).and_then(|h| h.key_share_group),
            Some(0x11ec)
        );
        let x25519 = server_hello([7; 32], 0, 0x001d, 32, usize::MAX);
        assert_eq!(
            dtls_server_hello(&x25519).and_then(|h| h.key_share_group),
            Some(0x001d)
        );
        // RFC 8446 section 4.1.3: the HelloRetryRequest's random.
        let hrr_random = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let hrr = server_hello(hrr_random, 0, 0x11ec, 0, usize::MAX);
        assert!(dtls_server_hello(&hrr).is_some_and(|h| h.hello_retry));
        // Not a ServerHello: a ClientHello, an encrypted record, STUN, RTP.
        let mut client_hello = whole.clone();
        client_hello[13] = 1;
        assert_eq!(dtls_server_hello(&client_hello), None);
        assert!(dtls_client_hello(&client_hello));
        assert!(!dtls_client_hello(&whole));
        let mut epoch_2 = whole.clone();
        epoch_2[4] = 2;
        assert_eq!(dtls_server_hello(&epoch_2), None);
        let mut client_epoch_2 = client_hello.clone();
        client_epoch_2[4] = 2;
        assert!(!dtls_client_hello(&client_epoch_2));
        assert!(!dtls_client_hello(&[0u8; 40]));
        assert_eq!(dtls_server_hello(&[0u8; 40]), None);
        assert_eq!(dtls_server_hello(&[0x80; 40]), None);
    }

    #[test]
    fn a_clean_link_delivers_everything_in_order_after_its_delay() {
        let real = std::time::Instant::now();
        let (got, stats) = run(send_and_receive(
            LinkProfile::default(),
            1,
            500,
            200,
            Duration::from_millis(20),
        ));
        assert_eq!(got.len(), 500);
        assert!(got.iter().map(|g| g.0).eq(0..500));
        for (seq, at) in &got {
            assert_eq!(
                *at,
                Duration::from_millis(20) * *seq + Duration::from_millis(10)
            );
        }
        assert_eq!((stats.sent, stats.delivered, stats.lost), (500, 500, 0));
        // Ten virtual seconds (and the receiver's five of waiting) took no real time.
        assert!(real.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn loss_follows_the_seed_and_the_rate() {
        let profile = LinkProfile {
            loss: 0.02,
            ..Default::default()
        };
        let every = Duration::from_millis(1);
        let (first, stats) = run(send_and_receive(profile, 7, 20_000, 100, every));
        let lost = 20_000 - first.len();
        assert_eq!(stats.lost as usize, lost);
        assert!(
            (300..=500).contains(&lost),
            "2% of 20000 is 400, got {lost}"
        );
        // The same seed loses the same datagrams; another seed loses others.
        let (again, _) = run(send_and_receive(profile, 7, 20_000, 100, every));
        assert_eq!(first, again);
        let (other, _) = run(send_and_receive(profile, 8, 20_000, 100, every));
        assert_ne!(
            first.iter().map(|g| g.0).collect::<Vec<_>>(),
            other.iter().map(|g| g.0).collect::<Vec<_>>()
        );
    }

    #[test]
    fn jitter_spreads_arrivals_and_reorders_only_when_asked() {
        let jitter = Duration::from_millis(100);
        let mut profile = LinkProfile {
            jitter,
            reorder: true,
            ..Default::default()
        };
        let every = Duration::from_millis(20);
        let (got, _) = run(send_and_receive(profile, 3, 1000, 100, every));
        assert_eq!(got.len(), 1000);
        let delays: Vec<Duration> = got.iter().map(|(seq, at)| *at - every * *seq).collect();
        let (min, max) = (delays.iter().min().unwrap(), delays.iter().max().unwrap());
        assert!(*min >= Duration::from_millis(10) && *min < Duration::from_millis(20));
        assert!(*max > Duration::from_millis(100) && *max <= Duration::from_millis(110));
        let out_of_order = got.windows(2).filter(|w| w[1].0 < w[0].0).count();
        assert!(out_of_order > 100, "{out_of_order} reordered");

        profile.reorder = false;
        let (got, _) = run(send_and_receive(profile, 3, 1000, 100, every));
        assert!(got.iter().map(|g| g.0).eq(0..1000), "in order");
        let delays: Vec<Duration> = got.iter().map(|(seq, at)| *at - every * *seq).collect();
        assert!(delays.iter().max().unwrap() > &Duration::from_millis(90));
    }

    #[test]
    fn a_rate_cap_paces_and_its_queue_drops_the_excess() {
        // 1000-byte datagrams every 10 ms are 800 kbit/s into a 300 kbit/s link.
        let profile = LinkProfile {
            rate_bps: Some(300_000),
            queue: Duration::from_millis(200),
            delay: Duration::ZERO,
            ..Default::default()
        };
        let (got, stats) = run(send_and_receive(
            profile,
            5,
            1000,
            1000,
            Duration::from_millis(10),
        ));
        assert_eq!(stats.sent, 1000);
        assert_eq!(stats.delivered + stats.queue_drops, 1000);
        // Ten seconds at 300 kbit/s carry 375 datagrams of 1000 bytes (plus what the queue
        // still held at the end).
        assert!((370..=385).contains(&got.len()), "{}", got.len());
        let span = got.last().unwrap().1 - got[0].1;
        let rate = (got.len() - 1) as f64 * 8000.0 / span.as_secs_f64();
        assert!((295_000.0..=305_000.0).contains(&rate), "{rate}");
        // Nothing waited longer than the queue allows (plus its own time on the wire).
        for (seq, at) in &got {
            let waited = *at - Duration::from_millis(10) * *seq;
            assert!(waited <= Duration::from_millis(230), "{waited:?}");
        }
        // Under the cap nothing is dropped or delayed beyond its own transmission.
        let (got, stats) = run(send_and_receive(
            profile,
            5,
            200,
            300,
            Duration::from_millis(10),
        ));
        assert_eq!((got.len(), stats.queue_drops), (200, 0));
    }

    #[test]
    fn an_address_that_left_neither_sends_nor_receives() {
        run(async {
            let net = SimNet::new(1);
            let (a, b) = (net.host(&["10.0.0.1", "fd00::1"]), net.host(&["10.0.0.2"]));
            assert_eq!(a.preferred_source(false), Some("10.0.0.1".parse().unwrap()));
            assert_eq!(a.preferred_source(true), Some("fd00::1".parse().unwrap()));
            assert_eq!(a.interfaces().unwrap().len(), 2);
            assert!(a.bind_udp("10.9.9.9:0".parse().unwrap()).is_err());
            let old = socket(&a, "10.0.0.1:4000");
            assert!(
                a.bind_udp("10.0.0.1:4000".parse().unwrap()).is_err(),
                "in use"
            );
            let peer = socket(&b, "10.0.0.2:5000");
            let to_b: SocketAddr = "10.0.0.2:5000".parse().unwrap();
            let mut buf = [0u8; 64];
            old.send_to(b"one", to_b).await.unwrap();
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(
                (&buf[..n], from),
                (&b"one"[..], "10.0.0.1:4000".parse().unwrap())
            );
            // No route between families.
            let v6 = socket(&a, "[fd00::1]:0");
            v6.send_to(b"x", to_b).await.unwrap();

            a.set_addresses(&["10.0.1.1"]);
            assert_eq!(a.interfaces().unwrap().len(), 1);
            old.send_to(b"two", to_b).await.unwrap();
            peer.send_to(b"reply", from).await.unwrap();
            let new = socket(&a, "10.0.1.1:0");
            new.send_to(b"three", to_b).await.unwrap();
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"three");
            assert_eq!(from.ip(), "10.0.1.1".parse::<IpAddr>().unwrap());
            let runtime = net.runtime();
            let nothing = timeout(
                runtime.as_ref(),
                Duration::from_secs(1),
                old.recv_from(&mut buf),
            )
            .await;
            assert!(nothing.is_err(), "the old address receives nothing");
            assert_eq!(a.stats().unroutable, 2);
            assert_eq!(b.stats().unroutable, 1);
        });
    }
}
