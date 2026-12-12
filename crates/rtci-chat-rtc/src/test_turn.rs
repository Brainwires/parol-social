//! An in-process TURN server for tests (feature `test-turn`), wrapping `rtci::turn::server::Server`
//! over loopback UDP with one long-term credential and permissive peer policy.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use rtci::stun::attributes::ATTR_SOFTWARE;
use rtci::stun::error_code::{CODE_STALE_NONCE, CODE_UNAUTHORIZED, ErrorCodeAttribute};
use rtci::stun::message::{
    CLASS_ERROR_RESPONSE, CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, Getter as _, METHOD_REFRESH,
    Message, is_stun_message,
};
use rtci::turn::proto::lifetime::Lifetime;
use rtci_turn::server::{
    AddressFamily, Credentials, FiveTuple, Output, PeerPolicy, RelayId, Server, ServerConfig,
    ServerEvent, TransportProtocol,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const REALM: &str = "rtci-chat-test";
const LIFETIME: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Stats {
    live: AtomicUsize,
    allocated: AtomicU64,
    relayed: AtomicU64,
    refused: AtomicU64,
    refreshes: AtomicU64,
    software: AtomicU64,
}

/// The server; it stops when dropped.
pub struct TestTurnServer {
    addr: SocketAddr,
    stats: Arc<Stats>,
    task: JoinHandle<()>,
}

impl Drop for TestTurnServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestTurnServer {
    /// Listen on a free loopback port and accept `username` / `password`.
    pub async fn start(username: &str, password: &str) -> std::io::Result<TestTurnServer> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = socket.local_addr()?;
        let provider = rtci::crypto::default_provider().map_err(std::io::Error::other)?;
        let config = ServerConfig {
            realm: REALM.to_owned(),
            credentials: Credentials::new().with_user(username, password),
            software: None,
            relay_ipv4: true,
            relay_ipv6: false,
            own_addresses: vec![addr],
            peer_policy: PeerPolicy::permissive(),
            default_lifetime: LIFETIME,
            max_lifetime: LIFETIME,
            ..Default::default()
        };
        let core = Server::new(config, provider, Instant::now(), SystemTime::now())
            .map_err(std::io::Error::other)?;
        let stats = Arc::new(Stats::default());
        let task = tokio::spawn(run_loop(socket, addr, core, stats.clone()));
        Ok(TestTurnServer { addr, stats, task })
    }

    /// The address the server listens on (UDP).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The URI a user would enter in settings.
    pub fn uri(&self) -> String {
        format!("turn:{}?transport=udp", self.addr)
    }

    /// Allocations that exist now.
    pub fn live_allocations(&self) -> usize {
        self.stats.live.load(Ordering::Relaxed)
    }

    /// Allocations made since the start.
    pub fn allocations_made(&self) -> u64 {
        self.stats.allocated.load(Ordering::Relaxed)
    }

    /// Datagrams relayed in either direction.
    pub fn relayed_datagrams(&self) -> u64 {
        self.stats.relayed.load(Ordering::Relaxed)
    }

    /// Refresh requests that kept an allocation alive (releases not counted).
    pub fn refreshes(&self) -> u64 {
        self.stats.refreshes.load(Ordering::Relaxed)
    }

    /// Requests refused for a missing or wrong credential (the first, unauthenticated
    /// Allocate of every client included).
    pub fn refused_requests(&self) -> u64 {
        self.stats.refused.load(Ordering::Relaxed)
    }

    /// STUN messages carrying a SOFTWARE attribute (RFC 8489 section 14.14): the client's own
    /// requests and indications, and the STUN messages it relays to peers (ICE checks and
    /// their responses inside Send indications and ChannelData).
    pub fn stun_with_software(&self) -> u64 {
        self.stats.software.load(Ordering::Relaxed)
    }
}

fn carries_software(data: &[u8]) -> bool {
    if !is_stun_message(data) {
        return false;
    }
    let mut msg = Message::new();
    msg.raw = data.to_vec();
    msg.decode().is_ok() && msg.contains(ATTR_SOFTWARE)
}

fn is_keepalive_refresh_request(data: &[u8]) -> bool {
    if !is_stun_message(data) {
        return false;
    }
    let mut msg = Message::new();
    msg.raw = data.to_vec();
    if msg.decode().is_err() {
        return false;
    }
    if msg.typ.method != METHOD_REFRESH || msg.typ.class != CLASS_REQUEST {
        return false;
    }
    let mut lt = Lifetime::default();
    lt.get_from(&msg).map_or(true, |()| !lt.0.is_zero())
}

fn is_auth_refusal_response(data: &[u8]) -> bool {
    if !is_stun_message(data) {
        return false;
    }
    let mut msg = Message::new();
    msg.raw = data.to_vec();
    if msg.decode().is_err() || msg.typ.class != CLASS_ERROR_RESPONSE {
        return false;
    }
    let mut code = ErrorCodeAttribute::default();
    code.get_from(&msg).is_ok() && (code.code == CODE_UNAUTHORIZED || code.code == CODE_STALE_NONCE)
}

fn is_refresh_success_response(data: &[u8]) -> bool {
    if !is_stun_message(data) {
        return false;
    }
    let mut msg = Message::new();
    msg.raw = data.to_vec();
    if msg.decode().is_err() {
        return false;
    }
    if msg.typ.method != METHOD_REFRESH || msg.typ.class != CLASS_SUCCESS_RESPONSE {
        return false;
    }
    let mut lt = Lifetime::default();
    lt.get_from(&msg).is_ok() && !lt.0.is_zero()
}

struct RelaySocket {
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
}

async fn run_loop(socket: UdpSocket, server_addr: SocketAddr, mut core: Server, stats: Arc<Stats>) {
    let mut relays: HashMap<RelayId, RelaySocket> = HashMap::new();
    let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<(RelayId, SocketAddr, Vec<u8>)>();
    let mut buf = vec![0u8; 65_536];

    loop {
        let next_wake = core
            .poll_timeout()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(60));
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let Ok((n, client)) = res else { break };
                let data = &buf[..n];
                if carries_software(data) {
                    stats.software.fetch_add(1, Ordering::Relaxed);
                }
                let _ = is_keepalive_refresh_request(data);
                let tuple = FiveTuple {
                    client,
                    server: server_addr,
                    protocol: TransportProtocol::UDP,
                };
                core.handle_client(Instant::now(), tuple, data);
            }
            Some((relay, peer, data)) = peer_rx.recv() => {
                if carries_software(&data) {
                    stats.software.fetch_add(1, Ordering::Relaxed);
                }
                stats.relayed.fetch_add(1, Ordering::Relaxed);
                core.handle_peer(Instant::now(), relay, peer, &data);
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(next_wake)) => {
                core.handle_timeout(Instant::now());
            }
        }

        while let Some(out) = core.poll_output() {
            match out {
                Output::ToClient { tuple, data } => {
                    if is_auth_refusal_response(&data) {
                        stats.refused.fetch_add(1, Ordering::Relaxed);
                    } else if is_refresh_success_response(&data) {
                        stats.refreshes.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = socket.send_to(&data, tuple.client).await;
                }
                Output::ToPeer { relay, peer, data }
                | Output::ToPeerDontFragment { relay, peer, data } => {
                    if carries_software(&data) {
                        stats.software.fetch_add(1, Ordering::Relaxed);
                    }
                    stats.relayed.fetch_add(1, Ordering::Relaxed);
                    if let Some(rs) = relays.get(&relay) {
                        let _ = rs.socket.send_to(&data, peer).await;
                    }
                }
                Output::OpenRelay { relay, family, .. } => {
                    let bind_ip: std::net::IpAddr = match family {
                        AddressFamily::Ipv4 => Ipv4Addr::LOCALHOST.into(),
                        AddressFamily::Ipv6 => Ipv6Addr::LOCALHOST.into(),
                    };
                    match UdpSocket::bind((bind_ip, 0)).await {
                        Ok(relay_sock) => {
                            let relayed = relay_sock.local_addr().expect("relay local_addr");
                            let relay_sock = Arc::new(relay_sock);
                            let r_sock = relay_sock.clone();
                            let tx = peer_tx.clone();
                            let reader = tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65_536];
                                while let Ok((n, peer)) = r_sock.recv_from(&mut rbuf).await {
                                    if tx.send((relay, peer, rbuf[..n].to_vec())).is_err() {
                                        break;
                                    }
                                }
                            });
                            relays.insert(
                                relay,
                                RelaySocket {
                                    socket: relay_sock,
                                    reader,
                                },
                            );
                            core.relay_opened(Instant::now(), relay, Some(relayed));
                        }
                        Err(_) => {
                            core.relay_opened(Instant::now(), relay, None);
                        }
                    }
                }
                Output::CloseRelay { relay } => {
                    if let Some(rs) = relays.remove(&relay) {
                        rs.reader.abort();
                    }
                }
                Output::Event(ServerEvent::AllocationCreated { .. }) => {
                    stats.allocated.fetch_add(1, Ordering::Relaxed);
                    stats.live.fetch_add(1, Ordering::Relaxed);
                }
                Output::Event(ServerEvent::AllocationDeleted { .. }) => {
                    stats.live.fetch_sub(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    for (_, rs) in relays {
        rs.reader.abort();
    }
}
