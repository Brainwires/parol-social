//! Several sockets per connection, on real loopback sockets: with `Gather::Interfaces` a
//! connection binds every address the runtime lists, IPv4 and IPv6, the engine asks the STUN
//! servers of each family, and an ICE restart moves it to the addresses the machine has then.
//!
//! The machine's interface list is a test double (a tokio runtime whose interfaces are
//! loopback only, changed by the test); the sockets are the operating system's. Hosts without
//! IPv6 loopback skip the dual-stack parts.

mod support;

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rtci_chat_rtc::rtci::shared::stream::{DnsRecord, RecordKind};
use rtci_chat_rtc::rtci::stun::message::{BINDING_SUCCESS, Message, TransactionId};
use rtci_chat_rtc::rtci::stun::xoraddr::XorMappedAddress;
use rtci_chat_rtc::rtci_stream_driver::runtime::{
    AsyncTcpListener, AsyncTcpStream, AsyncUdpSocket, BoxFuture, JoinHandle, LocalInterface,
    MulticastConfig, Runtime, TokioRuntime,
};
use rtci_chat_rtc::{Gather, RtcConfig, RtcEvent};
use support::{Pair, host_addresses, ufrag};
use tokio::net::UdpSocket;

/// A machine whose interface list the test controls; its sockets and clock are tokio's.
#[derive(Debug)]
struct Loopbacks {
    addresses: Mutex<Vec<IpAddr>>,
    tokio: TokioRuntime,
}

impl Loopbacks {
    fn new(addrs: &[&str]) -> Arc<Loopbacks> {
        let list = Loopbacks {
            addresses: Mutex::new(Vec::new()),
            tokio: TokioRuntime::new(),
        };
        list.set(addrs);
        Arc::new(list)
    }

    fn set(&self, addrs: &[&str]) {
        *self.addresses.lock().unwrap() = addrs.iter().map(|a| a.parse().unwrap()).collect();
    }
}

impl Runtime for Loopbacks {
    fn spawn(&self, future: BoxFuture<'static, ()>) -> Box<dyn JoinHandle> {
        self.tokio.spawn(future)
    }
    fn now(&self) -> Instant {
        self.tokio.now()
    }
    fn sleep_until(&self, deadline: Instant) -> BoxFuture<'static, ()> {
        self.tokio.sleep_until(deadline)
    }
    fn bind_udp(&self, local: SocketAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.tokio.bind_udp(local)
    }
    fn bind_udp_multicast(&self, config: &MulticastConfig) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        self.tokio.bind_udp_multicast(config)
    }
    fn listen_tcp(
        &self,
        local: SocketAddr,
        reuse_address: bool,
    ) -> io::Result<Arc<dyn AsyncTcpListener>> {
        self.tokio.listen_tcp(local, reuse_address)
    }
    fn connect_tcp(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        reuse_address: bool,
    ) -> BoxFuture<'static, io::Result<Arc<dyn AsyncTcpStream>>> {
        self.tokio.connect_tcp(local, remote, reuse_address)
    }
    fn resolve_host(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, io::Result<Vec<SocketAddr>>> {
        self.tokio.resolve_host(host, port)
    }
    fn resolve_records(&self, name: &str, kind: RecordKind) -> BoxFuture<'static, Vec<DnsRecord>> {
        self.tokio.resolve_records(name, kind)
    }
    fn block_on(&self, future: Pin<Box<dyn Future<Output = ()> + '_>>) {
        self.tokio.block_on(future)
    }
    fn interfaces(&self) -> io::Result<Vec<LocalInterface>> {
        Ok(self
            .addresses
            .lock()
            .unwrap()
            .iter()
            .map(|ip| {
                LocalInterface::new("lo0", *ip).with_prefix_len(if ip.is_ipv4() { 8 } else { 128 })
            })
            .collect())
    }
    fn preferred_source(&self, _ipv6: bool) -> Option<IpAddr> {
        None
    }
    fn route_source(&self, _destination: IpAddr) -> Option<IpAddr> {
        None
    }
}

fn ipv6_loopback() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

fn config(network: &Arc<Loopbacks>, offerer: bool) -> RtcConfig {
    RtcConfig {
        gather: Gather::Interfaces,
        bind: "0.0.0.0:0".parse().unwrap(),
        runtime: network.clone(),
        data_channel: offerer.then(|| "pn-test".to_owned()),
        polite: !offerer,
        // The test machine has loopback interfaces only (see the module comment).
        loopback_for_tests: true,
        ..Default::default()
    }
}

async fn ping_pong(pair: &mut Pair, what: &str) {
    let (a_channel, b_channel) = (pair.a.seen.channel.unwrap(), pair.b.seen.channel.unwrap());
    let (a_before, b_before) = (pair.a.seen.messages.len(), pair.b.seen.messages.len());
    pair.a.handle.send_data(a_channel, what.as_bytes()).unwrap();
    pair.b.handle.send_data(b_channel, what.as_bytes()).unwrap();
    pair.until(what, 10, |p| {
        p.a.seen.messages.len() > a_before && p.b.seen.messages.len() > b_before
    })
    .await;
}

/// Answers binding requests with the sender's own address moved to another port, so the
/// mapped address differs from the socket's (as behind a NAT).
async fn stun_server(bind: &str) -> SocketAddr {
    let socket = UdpSocket::bind(bind).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let mut req = Message::new();
            req.raw = buf[..n].to_vec();
            if req.decode().is_err() {
                continue;
            }
            let mut resp = Message::new();
            resp.build(&[
                Box::new(TransactionId(req.transaction_id.0)),
                Box::new(BINDING_SUCCESS),
                Box::new(XorMappedAddress {
                    ip: from.ip(),
                    port: 40_000,
                }),
            ])
            .unwrap();
            let _ = socket.send_to(&resp.raw, from).await;
        }
    });
    addr
}

#[tokio::test]
async fn host_candidates_of_both_families_and_dual_stack_stun() {
    if !ipv6_loopback() {
        eprintln!("skipped: no IPv6 loopback on this host");
        return;
    }
    let (net_a, net_b) = (
        Loopbacks::new(&["127.0.0.1", "::1"]),
        Loopbacks::new(&["127.0.0.1", "::1"]),
    );
    let (stun4, stun6) = (
        stun_server("127.0.0.1:0").await,
        stun_server("[::1]:0").await,
    );
    let mut a = config(&net_a, true);
    a.stun_servers = vec![
        format!("stun:{stun4}"),
        format!("stun:[::1]:{}", stun6.port()),
    ];
    let mut pair = Pair::new(a, config(&net_b, false)).await;
    // Sockets are bound when the first description gathers.
    assert!(pair.a.handle.local_addrs().await.unwrap().is_empty());

    pair.connect().await;
    let locals = pair.a.handle.local_addrs().await.unwrap();
    assert_eq!(locals.len(), 2, "{locals:?}");
    assert!(
        locals[0].is_ipv6() && locals[1].is_ipv4(),
        "IPv6 first: {locals:?}"
    );
    let offer = &pair.a.seen.descriptions[0].sdp;
    assert_eq!(host_addresses(offer), ["127.0.0.1", "::1"], "{offer}");
    assert_eq!(
        host_addresses(&pair.b.seen.descriptions[0].sdp),
        ["127.0.0.1", "::1"]
    );
    // Each socket asked the server of its own family (the engine's Binding requests from the
    // driver's sockets), and each answer became a candidate related to that socket.
    let srflx: Vec<&str> = offer.lines().filter(|l| l.contains("typ srflx")).collect();
    assert!(
        srflx
            .iter()
            .any(|l| l.contains(" 127.0.0.1 40000 ") && l.contains("raddr 127.0.0.1")),
        "{srflx:?}"
    );
    assert!(
        srflx
            .iter()
            .any(|l| l.contains(" ::1 40000 ") && l.contains("raddr ::1")),
        "{srflx:?}"
    );
    // The IPv6 host candidate outranks the IPv4 one, and every host one every srflx one.
    let priority = |needle: &str| -> u32 {
        offer
            .lines()
            .find(|l| l.contains("candidate:") && l.contains(needle))
            .and_then(|l| l.split_ascii_whitespace().nth(3))
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no candidate with {needle} in {offer}"))
    };
    let (v6, v4) = (priority(" ::1 "), priority(" 127.0.0.1 "));
    assert!(v6 > v4, "{v6} {v4}");
    let best_srflx = srflx
        .iter()
        .filter_map(|l| l.split_ascii_whitespace().nth(3)?.parse::<u32>().ok())
        .max()
        .unwrap();
    assert!(v4 > best_srflx);

    pair.until("the data channel", 10, |p| {
        p.a.seen.channel.is_some() && p.b.seen.channel.is_some()
    })
    .await;
    ping_pong(&mut pair, "over one of the pairs").await;
    pair.close().await;
}

/// A STUN server that never answers costs a description at most the STUN timeout: it goes
/// out then with what the other server's answer gave. (The engine's Binding transactions take
/// 39.5 s to give up, RFC 8489 section 6.2.1; the description does not wait for them.)
#[tokio::test]
async fn a_silent_stun_server_costs_a_description_at_most_the_stun_timeout() {
    if !ipv6_loopback() {
        eprintln!("skipped: no IPv6 loopback on this host");
        return;
    }
    let net = Loopbacks::new(&["127.0.0.1", "::1"]);
    let stun4 = stun_server("127.0.0.1:0").await;
    // An IPv6 "server" that never answers.
    let silent = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut config = config(&net, true);
    config.stun_servers = vec![
        format!("stun:{stun4}"),
        format!("stun:[::1]:{}", silent.local_addr().unwrap().port()),
    ];
    config.stun_timeout = Duration::from_secs(1);
    let mut pair = Pair::new(config, self::config(&net, false)).await;
    let started = Instant::now();
    pair.a.handle.create_offer().unwrap();
    pair.until("the offer", 10, |p| !p.a.seen.descriptions.is_empty())
        .await;
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(3),
        "the offer took {took:?}"
    );
    let offer = &pair.a.seen.descriptions[0].sdp;
    assert!(
        offer
            .lines()
            .any(|l| l.contains("typ srflx") && l.contains(" 127.0.0.1 40000 ")),
        "{offer}"
    );
    // Gathering is not complete (a transaction is still running), so the description does
    // not end it.
    assert!(!offer.contains("a=end-of-candidates"), "{offer}");
    pair.close().await;
}

#[tokio::test]
async fn an_ice_restart_moves_to_the_addresses_the_machine_has_now() {
    if !ipv6_loopback() {
        eprintln!("skipped: no IPv6 loopback on this host");
        return;
    }
    // Both machines start on an IPv4-only network.
    let (net_a, net_b) = (
        Loopbacks::new(&["127.0.0.1"]),
        Loopbacks::new(&["127.0.0.1"]),
    );
    let mut pair = Pair::new(config(&net_a, true), config(&net_b, false)).await;
    pair.connect().await;
    pair.until("the data channel", 10, |p| {
        p.a.seen.channel.is_some() && p.b.seen.channel.is_some()
    })
    .await;
    assert_eq!(
        host_addresses(&pair.a.seen.descriptions[0].sdp),
        ["127.0.0.1"]
    );
    ping_pong(&mut pair, "on the first network").await;
    let before = pair.a.handle.local_addrs().await.unwrap();

    // Both move to a network that has IPv6 only. `a` notices and restarts; `b` learns of it
    // from the offer and gathers on what it has now.
    net_a.set(&["::1"]);
    net_b.set(&["::1"]);
    pair.a.handle.restart_ice().unwrap();
    pair.until("the restart", 10, |p| {
        p.a.seen.offers() == 2 && p.b.seen.answers() == 2
    })
    .await;
    let offer = pair.a.seen.descriptions.last().unwrap();
    let answer = pair.b.seen.descriptions.last().unwrap();
    assert_ne!(ufrag(offer), ufrag(&pair.a.seen.descriptions[0]));
    assert_eq!(host_addresses(&offer.sdp), ["::1"], "{}", offer.sdp);
    assert_eq!(host_addresses(&answer.sdp), ["::1"], "{}", answer.sdp);
    let after = pair.a.handle.local_addrs().await.unwrap();
    assert!(after.iter().any(SocketAddr::is_ipv6), "{after:?}");

    pair.until("connected on the new network", 15, |p| {
        p.a.seen.connected() && p.b.seen.connected()
    })
    .await;
    ping_pong(&mut pair, "on the second network").await;
    // The old socket closes once the new pair is selected and its linger (5 s) has passed.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        pair.settle(250).await;
        let now = pair.a.handle.local_addrs().await.unwrap();
        if now.iter().all(SocketAddr::is_ipv6) && !now.contains(&before[0]) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the old socket is still open: {now:?}"
        );
    }
    // The same SCTP association and channel throughout.
    let quality = pair.a.handle.quality().await.unwrap();
    assert!(quality.local_candidate.is_some());
    pair.settle(100).await;
    pair.close().await;
}

#[tokio::test]
async fn a_machine_without_any_address_does_not_start() {
    let nothing = Loopbacks::new(&[]);
    let err = rtci_chat_rtc::spawn(config(&nothing, true)).await.err();
    assert!(
        matches!(err, Some(rtci_chat_rtc::RtcError::NoInterface)),
        "{err:?}"
    );
    // One whose address cannot be bound ends at its first gathering with the socket error
    // (unless the test runs with the privilege to bind port 1).
    let mut cfg = config(&Loopbacks::new(&["127.0.0.1"]), true);
    cfg.gather = Gather::Bound;
    cfg.bind = "127.0.0.1:1".parse().unwrap(); // a privileged port
    let (handle, mut events) = rtci_chat_rtc::spawn(cfg).await.expect("starts");
    handle.create_offer().unwrap();
    loop {
        match events.recv().await.expect("events") {
            RtcEvent::LocalDescription(_) => break,
            RtcEvent::Closed { error } => {
                assert!(error.is_some(), "closed without the socket error");
                break;
            }
            _ => {}
        }
    }
    handle.close().await;
}
