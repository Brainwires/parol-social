use rtci_chat_transport::noise::{BandwidthMode, StandardShaper};
use rtci_chat_transport::tls_camouflage::FingerprintProfile;
use rtci_chat_transport::tls_stream::TlsTransport;
use rtci_chat_transport::traits::TrafficShaper;
use rtci_chat_transport::websocket::WebSocketConnection;
use rtci_chat_transport::{Connection, Listener, Transport, TransportError};
use std::net::SocketAddr;
use std::time::Duration;

// ── Bandwidth Mode Tests ────────────────────────────────────────

#[test]
fn test_bandwidth_mode_intervals() {
    assert_eq!(
        BandwidthMode::Low.padding_interval(),
        Duration::from_millis(2000)
    );
    assert_eq!(
        BandwidthMode::Normal.padding_interval(),
        Duration::from_millis(500)
    );
    assert_eq!(
        BandwidthMode::High.padding_interval(),
        Duration::from_millis(100)
    );
}

#[test]
fn test_bandwidth_mode_jitter() {
    assert_eq!(BandwidthMode::Low.jitter_max(), Duration::from_millis(500));
    assert_eq!(
        BandwidthMode::Normal.jitter_max(),
        Duration::from_millis(100)
    );
    assert_eq!(BandwidthMode::High.jitter_max(), Duration::from_millis(30));
}

#[test]
fn test_dummy_traffic_percent() {
    assert_eq!(BandwidthMode::Low.dummy_traffic_percent(), 5);
    assert_eq!(BandwidthMode::Normal.dummy_traffic_percent(), 20);
    assert_eq!(BandwidthMode::High.dummy_traffic_percent(), 40);
}

// ── Traffic Shaper Tests ────────────────────────────────────────

#[test]
fn test_standard_shaper_has_dummy_interval() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };
    assert!(shaper.dummy_traffic_interval().is_some());
    assert_eq!(
        shaper.dummy_traffic_interval().unwrap(),
        Duration::from_millis(500)
    );
}

#[test]
fn test_shaper_delay_within_bounds() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };

    // Run 100 times and verify delays are within expected range
    for _ in 0..100 {
        let delay = shaper.delay_before_send();
        // Normal mode: 500ms base + 0-100ms jitter = 500-600ms
        assert!(
            delay >= Duration::from_millis(500),
            "delay {delay:?} too low"
        );
        assert!(
            delay <= Duration::from_millis(600),
            "delay {delay:?} too high"
        );
    }
}

#[test]
fn test_shaper_delay_low_mode() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Low,
    };
    for _ in 0..50 {
        let delay = shaper.delay_before_send();
        assert!(delay >= Duration::from_millis(2000));
        assert!(delay <= Duration::from_millis(2500));
    }
}

#[test]
fn test_shaper_delay_high_mode() {
    let shaper = StandardShaper {
        mode: BandwidthMode::High,
    };
    for _ in 0..50 {
        let delay = shaper.delay_before_send();
        assert!(delay >= Duration::from_millis(100));
        assert!(delay <= Duration::from_millis(130));
    }
}

#[test]
fn test_shaper_burst_smoothing() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };

    // Small burst: all at base rate
    let messages: Vec<Vec<u8>> = (0..5).map(|i| vec![i]).collect();
    let shaped = shaper.shape(messages);
    assert_eq!(shaped.len(), 5);
    for (delay, _) in &shaped {
        assert!(*delay >= Duration::from_millis(500));
    }
}

#[test]
fn test_shaper_large_burst_doubles_rate() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };

    // Large burst (>32): the rate doubles, for at most five seconds (RCP-006-MAY-001).
    let messages: Vec<Vec<u8>> = (0..50).map(|i| vec![i]).collect();
    let shaped = shaper.shape(messages);
    assert_eq!(shaped.len(), 50);

    let doubled: Vec<Duration> = shaped
        .iter()
        .map(|(d, _)| *d)
        .take_while(|d| *d < Duration::from_millis(500))
        .collect();
    assert!(!doubled.is_empty(), "the burst never doubled the rate");
    for delay in &doubled {
        assert!(
            *delay >= Duration::from_millis(250) && *delay <= Duration::from_millis(350),
            "burst delay {delay:?} out of range"
        );
    }
    assert!(doubled.iter().sum::<Duration>() <= Duration::from_secs(5));

    // After it, the base rate for the rest of the queue.
    for (delay, _) in &shaped[doubled.len()..] {
        assert!(*delay >= Duration::from_millis(500));
    }
}

// ── TLS Fingerprint Tests ───────────────────────────────────────

#[test]
fn test_chrome_fingerprint_profile() {
    let profile = FingerprintProfile::chrome();
    assert!(!profile.cipher_suites.is_empty());
    assert!(profile.alpn_protocols.contains(&"h2".to_string()));
    assert!(profile.alpn_protocols.contains(&"http/1.1".to_string()));
    // x25519 should be in supported groups
    assert!(profile.supported_groups.contains(&0x001D));
}

#[test]
fn test_firefox_fingerprint_profile() {
    let profile = FingerprintProfile::firefox();
    assert!(!profile.cipher_suites.is_empty());
    assert!(profile.alpn_protocols.contains(&"h2".to_string()));
    // Firefox and Chrome have different cipher suite ordering
    assert_ne!(
        profile.cipher_suites,
        FingerprintProfile::chrome().cipher_suites
    );
}

#[test]
fn test_fingerprint_builds_client_config() {
    let profile = FingerprintProfile::chrome();
    let config = profile.build_client_config();
    assert!(config.is_ok());

    let config = config.unwrap();
    assert_eq!(config.alpn_protocols.len(), 2);
}

// ── Traffic Shaper Property Tests ──────────────────────────────

#[test]
fn test_shaper_jitter_never_below_base() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };
    let base = Duration::from_millis(500);
    for _ in 0..1000 {
        let delay = shaper.delay_before_send();
        assert!(
            delay >= base,
            "delay {delay:?} is below base interval {base:?}"
        );
    }
}

#[test]
fn test_shaper_shape_preserves_message_order() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };
    let messages: Vec<Vec<u8>> = (0..10).map(|i| format!("{i}").into_bytes()).collect();
    let shaped = shaper.shape(messages);
    assert_eq!(shaped.len(), 10);
    for (i, (_delay, data)) in shaped.iter().enumerate() {
        let expected = format!("{i}");
        assert_eq!(
            String::from_utf8_lossy(data),
            expected,
            "message at index {i} has wrong content"
        );
    }
}

#[test]
fn test_shaper_shape_empty_input() {
    let shaper = StandardShaper {
        mode: BandwidthMode::Normal,
    };
    let shaped = shaper.shape(vec![]);
    assert!(shaped.is_empty());
}

// ── TLS Fingerprint Validation Tests ───────────────────────────

#[test]
fn test_fingerprint_both_profiles_have_cipher_suites() {
    let chrome = FingerprintProfile::chrome();
    let firefox = FingerprintProfile::firefox();
    assert!(
        !chrome.cipher_suites.is_empty(),
        "Chrome profile has no cipher suites"
    );
    assert!(
        !firefox.cipher_suites.is_empty(),
        "Firefox profile has no cipher suites"
    );
}

#[test]
fn test_fingerprint_alpn_h2_first() {
    let chrome = FingerprintProfile::chrome();
    let firefox = FingerprintProfile::firefox();
    assert_eq!(
        chrome.alpn_protocols[0], "h2",
        "Chrome ALPN[0] should be h2"
    );
    assert_eq!(
        firefox.alpn_protocols[0], "h2",
        "Firefox ALPN[0] should be h2"
    );
}

#[test]
fn test_fingerprint_x25519_in_groups() {
    let chrome = FingerprintProfile::chrome();
    let firefox = FingerprintProfile::firefox();
    assert!(
        chrome.supported_groups.contains(&0x001D),
        "Chrome profile missing x25519 (0x001D)"
    );
    assert!(
        firefox.supported_groups.contains(&0x001D),
        "Firefox profile missing x25519 (0x001D)"
    );
}

// ── Transport Error Tests ──────────────────────────────────────

#[test]
fn test_fingerprint_config_alpn_matches() {
    let profile = FingerprintProfile::chrome();
    let config = profile
        .build_client_config()
        .expect("build_client_config failed");
    assert_eq!(
        config.alpn_protocols.len(),
        2,
        "Expected 2 ALPN entries in client config"
    );
}

#[test]
fn test_bandwidth_modes_are_distinct() {
    let modes = [
        BandwidthMode::Low,
        BandwidthMode::Normal,
        BandwidthMode::High,
    ];
    for i in 0..modes.len() {
        for j in (i + 1)..modes.len() {
            let a = modes[i];
            let b = modes[j];
            assert_ne!(
                a.padding_interval(),
                b.padding_interval(),
                "{a:?} and {b:?} have same padding_interval"
            );
            assert_ne!(
                a.jitter_max(),
                b.jitter_max(),
                "{a:?} and {b:?} have same jitter_max"
            );
            assert_ne!(
                a.dummy_traffic_percent(),
                b.dummy_traffic_percent(),
                "{a:?} and {b:?} have same dummy_traffic_percent"
            );
        }
    }
}

// ── Helper: build TlsTransport with self-signed cert ──────────────

/// Generate a self-signed cert for the default SNI hostname and return a
/// TlsTransport configured to trust it.
fn build_test_tls_transport() -> TlsTransport {
    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec![
        rtci_chat_transport::tls_stream::DEFAULT_SNI.to_string(),
    ])
    .expect("generate self-signed cert");

    let cert_der = cert.der().clone();
    let key_der = signing_key.serialize_der();

    // An explicit provider: the workspace builds rustls with both aws-lc-rs (this crate) and ring
    // (rtci-chat-rtc's DTLS), so the process-level default can't be picked from features.
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    // Server config
    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.to_vec())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key_der,
            )),
        )
        .expect("build server config");

    // Client config trusting the self-signed cert
    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(cert_der)
        .expect("add self-signed cert to root store");
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();

    TlsTransport::with_configs(client_config, server_config)
}

// ── TLS Loopback Tests ────────────────────────────────────────────

#[tokio::test]
async fn test_tls_loopback_send_recv() {
    let transport = build_test_tls_transport();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = transport.listen(addr).await.expect("listen");
    let bound_addr = listener.local_addr();

    // Spawn echo server
    let server_handle = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept");
        let data = conn.recv().await.expect("server recv");
        conn.send(&data).await.expect("server send");
        conn.close().await.expect("server close");
    });

    // Client connects, sends, receives echo
    let client_conn = transport.connect(bound_addr).await.expect("connect");
    client_conn
        .send(b"hello rtci-chat")
        .await
        .expect("client send");
    let echoed = client_conn.recv().await.expect("client recv");
    assert_eq!(echoed, b"hello rtci-chat");
    client_conn.close().await.expect("client close");

    server_handle.await.expect("server task");
}

#[tokio::test]
async fn test_tls_connect_refused() {
    let transport = build_test_tls_transport();
    // Port 1 should have nothing listening (and even if it did, our
    // self-signed cert wouldn't match).
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let result = transport.connect(addr).await;
    assert!(result.is_err(), "connecting to a closed port should fail");
}

#[tokio::test]
async fn test_tls_loopback_multiple_messages() {
    let transport = build_test_tls_transport();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = transport.listen(addr).await.expect("listen");
    let bound_addr = listener.local_addr();

    // Spawn echo server that echoes 10 messages
    let server_handle = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept");
        for _ in 0..10 {
            let data = conn.recv().await.expect("server recv");
            conn.send(&data).await.expect("server send");
        }
        conn.close().await.expect("server close");
    });

    let client_conn = transport.connect(bound_addr).await.expect("connect");
    for i in 0..10u32 {
        let msg = format!("message {i}");
        client_conn.send(msg.as_bytes()).await.expect("client send");
        let echoed = client_conn.recv().await.expect("client recv");
        assert_eq!(echoed, msg.as_bytes(), "echo mismatch at message {i}");
    }
    client_conn.close().await.expect("client close");

    server_handle.await.expect("server task");
}

// ── WebSocket Error Test ──────────────────────────────────────────

#[tokio::test]
async fn test_websocket_connect_invalid_url() {
    let result = WebSocketConnection::connect("ws://127.0.0.1:1/invalid").await;
    assert!(result.is_err(), "connecting to invalid WS URL should fail");
    match result {
        Err(TransportError::ConnectionFailed(_)) => {} // expected
        Err(other) => panic!("expected ConnectionFailed, got: {other:?}"),
        Ok(_) => panic!("expected error, got Ok"),
    }
}

// ── WebSocket Loopback Tests ─────────────────────────────────────

#[tokio::test]
async fn test_websocket_loopback_send_recv() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_listener.local_addr().unwrap().port();

    // Spawn echo server
    let server_handle = tokio::spawn(async move {
        let (stream, _) = tcp_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        if let Some(Ok(Message::Binary(data))) = ws.next().await {
            ws.send(Message::Binary(data)).await.unwrap();
        }
        ws.close(None).await.ok();
    });

    let conn = WebSocketConnection::connect(&format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect");
    conn.send(b"hello websocket").await.expect("send");
    let echoed = conn.recv().await.expect("recv");
    assert_eq!(echoed, b"hello websocket");
    conn.close().await.expect("close");

    server_handle.await.expect("server task");
}

#[tokio::test]
async fn test_websocket_loopback_multiple_messages() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_listener.local_addr().unwrap().port();

    let server_handle = tokio::spawn(async move {
        let (stream, _) = tcp_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Binary(data) => {
                    ws.send(Message::Binary(data)).await.unwrap();
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    let conn = WebSocketConnection::connect(&format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect");

    for i in 0..5u32 {
        let msg = format!("message {i}");
        conn.send(msg.as_bytes()).await.expect("send");
        let echoed = conn.recv().await.expect("recv");
        assert_eq!(echoed, msg.as_bytes(), "echo mismatch at message {i}");
    }
    conn.close().await.expect("close");

    server_handle.await.expect("server task");
}

#[tokio::test]
async fn test_websocket_close_then_recv_fails() {
    use tokio::net::TcpListener;

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_listener.local_addr().unwrap().port();

    // Server accepts then immediately closes
    let server_handle = tokio::spawn(async move {
        let (stream, _) = tcp_listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        // Drop the WebSocket to close it
        drop(ws);
    });

    let conn = WebSocketConnection::connect(&format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect");

    // Give server time to close
    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = conn.recv().await;
    assert!(result.is_err(), "recv after server close should fail");
    match result {
        Err(TransportError::ConnectionClosed) | Err(TransportError::ReceiveFailed(_)) => {}
        Err(other) => panic!("expected ConnectionClosed or ReceiveFailed, got: {other:?}"),
        Ok(_) => panic!("expected error, got Ok"),
    }

    server_handle.await.expect("server task");
}

// ── TLS Error Branch Tests ───────────────────────────────────────

#[tokio::test]
async fn test_tls_server_recv_after_client_close() {
    let transport = build_test_tls_transport();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = transport.listen(addr).await.expect("listen");
    let bound_addr = listener.local_addr();

    let server_handle = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept");
        // Receive one message successfully
        let data = conn.recv().await.expect("server recv");
        assert_eq!(data, b"ping");
        // Client will close; second recv should fail with ConnectionClosed
        let result = conn.recv().await;
        assert!(
            result.is_err(),
            "server recv after client close should fail"
        );
        match result {
            Err(TransportError::ConnectionClosed) => {}
            Err(other) => panic!("expected ConnectionClosed, got: {other:?}"),
            Ok(d) => panic!("expected error, got Ok with data: {d:?}"),
        }
    });

    let client_conn = transport.connect(bound_addr).await.expect("connect");
    client_conn.send(b"ping").await.expect("client send");
    client_conn.close().await.expect("client close");

    server_handle.await.expect("server task");
}

#[tokio::test]
async fn test_tls_send_after_close_fails() {
    let transport = build_test_tls_transport();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = transport.listen(addr).await.expect("listen");
    let bound_addr = listener.local_addr();

    let server_handle = tokio::spawn(async move {
        let _conn = listener.accept().await.expect("accept");
        // Keep the connection alive until client is done
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let client_conn = transport.connect(bound_addr).await.expect("connect");
    client_conn.close().await.expect("close");

    let result = client_conn.send(b"should fail").await;
    assert!(result.is_err(), "send after close should fail");

    server_handle.await.expect("server task");
}

#[tokio::test]
async fn test_tls_peer_addr_is_set() {
    let transport = build_test_tls_transport();

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let listener = transport.listen(addr).await.expect("listen");
    let bound_addr = listener.local_addr();

    let server_handle = tokio::spawn(async move {
        let conn = listener.accept().await.expect("accept");
        let server_peer = conn.peer_addr();
        assert!(
            server_peer.is_some(),
            "server-side peer_addr should be Some"
        );
        // Server sees the client's ephemeral port on 127.0.0.1
        assert_eq!(server_peer.unwrap().ip(), std::net::Ipv4Addr::LOCALHOST);
        conn.close().await.ok();
    });

    let client_conn = transport.connect(bound_addr).await.expect("connect");
    let client_peer = client_conn.peer_addr();
    assert!(
        client_peer.is_some(),
        "client-side peer_addr should be Some"
    );
    // Client's peer_addr should match the listener address
    assert_eq!(client_peer.unwrap(), bound_addr);
    client_conn.close().await.ok();

    server_handle.await.expect("server task");
}

// ── MediaCall Bandwidth Mode Test ──────────────────────────────

#[test]
fn test_media_call_bandwidth_mode() {
    assert_eq!(
        BandwidthMode::MediaCall.padding_interval(),
        Duration::from_millis(20)
    );
    assert_eq!(
        BandwidthMode::MediaCall.jitter_max(),
        Duration::from_millis(5)
    );
    assert_eq!(BandwidthMode::MediaCall.dummy_traffic_percent(), 10);
}
