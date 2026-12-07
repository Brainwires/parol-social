//! PNP-001 §10.6 resource bounds of the reference relay, at the unit the relay is built
//! from: the per-socket outbound queue (MUST-093), the client address behind a trusted proxy
//! (MUST-075) and TURN credential issuance (§10.5, MUST-092).

use parolnet_clause::clause;

// -- §10.6 — the outbound queue is bounded; a client that does not read is closed -------

#[clause("PNP-001-MUST-093")]
#[tokio::test]
async fn the_outbound_queue_is_bounded_and_a_run_of_drops_closes_the_socket() {
    use parolnet_relay_server::outbound::{
        CloseFrame, Message, OUTBOUND_DROPS_BEFORE_CLOSE, OUTBOUND_QUEUE_FRAMES, Outbound,
        SendError,
    };
    use std::time::Duration;
    assert_eq!(OUTBOUND_QUEUE_FRAMES, 256);
    assert_eq!(OUTBOUND_DROPS_BEFORE_CLOSE, 32);
    let (tx, mut rx) = Outbound::channel();
    // A recipient that registered and stopped reading: 256 frames are held, not one more.
    let frame = |i: usize| Message::Text(format!("{{\"type\":\"message\",\"n\":{i}}}").into());
    for i in 0..OUTBOUND_QUEUE_FRAMES {
        assert_eq!(tx.send(frame(i)), Ok(()));
    }
    let mut dropped = 0;
    while tokio::time::timeout(Duration::from_millis(5), tx.overflowed())
        .await
        .is_err()
    {
        assert_eq!(tx.send(frame(9_999)), Err(SendError::Dropped));
        dropped += 1;
        assert!(dropped <= OUTBOUND_DROPS_BEFORE_CLOSE, "closed late");
    }
    assert_eq!(dropped, OUTBOUND_DROPS_BEFORE_CLOSE);
    // The owner closes with 1008; the close frame is written before the queued data.
    tx.control(Message::Close(Some(CloseFrame {
        code: 1008,
        reason: "outbound queue overflow".into(),
    })))
    .unwrap();
    assert!(matches!(
        rx.recv().await,
        Some(Message::Close(Some(f))) if f.code == 1008
    ));
    // What was held is exactly the queue's capacity: the dropped frames were never stored.
    let mut held = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(5), rx.recv()).await {
        held += 1;
    }
    assert_eq!(held, OUTBOUND_QUEUE_FRAMES);
}

// -- §10.6 — the client address behind a trusted proxy is the proxy's, never the client's --

#[clause("PNP-001-MUST-075")]
#[test]
fn the_client_address_comes_from_the_trusted_proxy_not_the_client() {
    use parolnet_relay_server::client_ip::{client_ip, limiter_key};
    use std::collections::HashSet;
    use std::net::IpAddr;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let trusted = HashSet::from([ip("127.0.0.1")]);
    let mut headers = parolnet_relay_server::client_ip::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        "203.0.113.9, 198.51.100.7".parse().unwrap(),
    );
    // Through the trusted proxy, which appended the real address: the rightmost untrusted
    // entry, not the one the client wrote.
    assert_eq!(
        client_ip(ip("127.0.0.1"), &headers, &trusted),
        ip("198.51.100.7")
    );
    // Directly, with the same header: the connecting address, the header ignored.
    assert_eq!(
        client_ip(ip("198.51.100.7"), &headers, &trusted),
        ip("198.51.100.7")
    );
    assert_eq!(
        client_ip(ip("203.0.113.9"), &headers, &trusted),
        ip("203.0.113.9")
    );
    // The proxy's single-valued header wins over X-Forwarded-For.
    headers.insert("x-real-ip", "192.0.2.4".parse().unwrap());
    assert_eq!(
        client_ip(ip("127.0.0.1"), &headers, &trusted),
        ip("192.0.2.4")
    );
    // IPv6 limits are keyed on the /64.
    assert_eq!(
        limiter_key(ip("2001:db8:a:b:1:2:3:4")),
        limiter_key(ip("2001:db8:a:b:ffff::"))
    );
    assert_ne!(
        limiter_key(ip("2001:db8:a:b::1")),
        limiter_key(ip("2001:db8:a:c::1"))
    );
}
