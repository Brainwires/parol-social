//! The TCP and TLS side of the relay socket: how the connection is opened and closed, as
//! RCP-006 §4.5 asks of a long-lived TLS connection.

use std::sync::Arc;
use std::time::Duration;

use futures_util::SinkExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

/// TCP keepalive on the relay socket: the first probe after this long without traffic, and
/// one every this long after it (RCP-006-MUST-027).
pub const TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// How long a graceful close may take before the socket is simply dropped.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) type RelaySocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Open the TCP connection every relay socket rides on, with TCP keepalive enabled at
/// [`TCP_KEEPALIVE`] (RCP-006-MUST-027).
pub async fn tcp_connect(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect((host, port)).await?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE)
        .with_interval(TCP_KEEPALIVE);
    socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive)?;
    Ok(stream)
}

/// The TLS configuration for a relay whose certificate chains to one of `anchors` (DER) or
/// to a public root, on [`crate::tls_crypto_provider`]: X25519MLKEM768 offered first.
fn tls_config(anchors: &[Vec<u8>]) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in anchors {
        roots
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(|e| format!("relay trust anchor: {e}"))?;
    }
    let mut config = rustls::ClientConfig::builder_with_provider(crate::tls_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("relay TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.kx_selector = &rtci_chat_rtc::rtci::dtls::rustls_provider::HybridKeyShareSelector;
    Ok(config)
}

/// Connect to the relay at `url` (`ws://` or `wss://`): TCP with keepalive, TLS for `wss`
/// with the relay's host name as SNI (RCP-006-MUST-032), then the WebSocket upgrade.
pub(crate) async fn connect(url: &str, anchors: &[Vec<u8>]) -> Result<RelaySocket, String> {
    let request = url
        .into_client_request()
        .map_err(|e| format!("connect: {e}"))?;
    let uri = request.uri();
    let tls = uri.scheme_str() == Some("wss");
    let host = uri
        .host()
        .ok_or_else(|| "connect: the relay URL has no host".to_owned())?
        // An IPv6 literal is bracketed in a URL and bare in a socket address.
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let stream = tcp_connect(&host, port)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let connector = if tls {
        Connector::Rustls(Arc::new(tls_config(anchors)?))
    } else {
        Connector::Plain
    };
    let (ws, _) =
        tokio_tungstenite::client_async_tls_with_config(request, stream, None, Some(connector))
            .await
            .map_err(|e| format!("connect: {e}"))?;
    Ok(ws)
}

/// Close the socket properly (RCP-006-MUST-026): the WebSocket close frame, then TLS
/// `close_notify` and the TCP FIN. Bounded: a relay that does not answer is not waited for.
pub(crate) async fn close(mut ws: RelaySocket) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        let _ = ws.close(None).await;
        let _ = ws.flush().await;
        let _ = ws.get_mut().shutdown().await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{HandshakeKind, NamedGroup, ProtocolVersion};

    const RELAY: &str = "relay.test";

    /// A self-signed certificate for [`RELAY`] (DER) and its PKCS #8 key.
    fn certificate() -> (CertificateDer<'static>, Vec<u8>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![RELAY.to_owned()]).unwrap();
        (cert.der().clone(), signing_key.serialize_der())
    }

    fn server(provider: rustls::crypto::CryptoProvider) -> (rustls::ServerConnection, Vec<u8>) {
        let (der, key) = certificate();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap();
        (
            rustls::ServerConnection::new(Arc::new(config)).unwrap(),
            der.to_vec(),
        )
    }

    /// Run the app's client configuration (trusting the server's certificate) against
    /// `server` in memory until both sides finish the handshake.
    fn handshake(
        mut server: rustls::ServerConnection,
        anchor: Vec<u8>,
    ) -> (rustls::ClientConnection, rustls::ServerConnection) {
        let config = tls_config(&[anchor]).unwrap();
        let mut client =
            rustls::ClientConnection::new(Arc::new(config), ServerName::try_from(RELAY).unwrap())
                .unwrap();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            let mut at = &wire[..];
            while !at.is_empty() {
                server.read_tls(&mut at).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut at = &wire[..];
            while !at.is_empty() {
                client.read_tls(&mut at).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    #[test]
    fn the_relay_tls_offers_the_hybrid_group_first() {
        let config = tls_config(&[]).unwrap();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519MLKEM768,
                // SecP384r1MLKEM1024 (RFC 10024): named in rustls 0.23.49+, Unknown(0x11ed) before.
                NamedGroup::from(0x11ed),
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
        // The process default reqwest takes is the same provider.
        crate::install_crypto_provider();
        let installed = rustls::crypto::CryptoProvider::get_default().expect("installed");
        assert_eq!(installed.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn a_server_with_the_hybrid_group_negotiates_it() {
        let (server, anchor) =
            server(rtci_chat_rtc::rtci::dtls::rustls_provider::ring_crypto_provider());
        let (client, server) = handshake(server, anchor);
        for (who, kx, version, kind) in [
            (
                "client",
                client.negotiated_key_exchange_group(),
                client.protocol_version(),
                client.handshake_kind(),
            ),
            (
                "server",
                server.negotiated_key_exchange_group(),
                server.protocol_version(),
                server.handshake_kind(),
            ),
        ] {
            assert_eq!(version, Some(ProtocolVersion::TLSv1_3), "{who}");
            assert_eq!(
                kx.map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768),
                "{who}"
            );
            assert_eq!(
                kind,
                Some(HandshakeKind::Full),
                "{who}: no HelloRetryRequest"
            );
        }
    }

    #[test]
    // rustls 0.23.48 deprecates its ring provider for lacking ML-KEM, which is exactly the
    // classical server this test needs.
    #[allow(deprecated)]
    fn a_classical_server_takes_the_x25519_share_without_a_hello_retry() {
        // Classical-only server offering X25519 and P-256 (P-384 is omitted because
        // rustls 0.23.49 servers rank secp384r1 ahead of X25519 regardless of client
        // key-share preference).
        let mut classical = rustls::crypto::ring::default_provider();
        classical
            .kx_groups
            .retain(|g| g.name() != NamedGroup::secp384r1);
        let (server, anchor) = server(classical);
        let (client, _server) = handshake(server, anchor);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        // The ClientHello carries X25519MLKEM768's share and, beside it, an X25519 share (the
        // hybrid's X25519 half, rtci-dtls 0.6.6+), which the server takes at once.
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    }
}
