//! The user's own TURN server (PNP-001-MUST-082): its URI and long-term credential, and the
//! engine configuration made of them. The engine runs the TURN client (rtci's
//! `RelayGathering::Engine`): the allocation from the connection's host sockets, refreshes,
//! permissions, channels, the data path and the release when the connection closes.
//!
//! Only `turn:host[:port][?transport=udp]` is accepted: TURN over TCP and TLS stay off
//! (`SettingEngineBuilder::with_turn_over_streams(false)`).

use rtci::peer_connection::transport::RTCIceServer;
use zeroize::Zeroize;

use crate::RtcError;

/// The default TURN port (RFC 8656).
const DEFAULT_PORT: u16 = 3478;

/// A TURN server and the long-term credential for it. The password is wiped when the value
/// is dropped and never shown by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnServer {
    /// `turn:host[:port]`, optionally with `?transport=udp`.
    pub uri: String,
    /// The long-term credential's user name.
    pub username: String,
    /// The long-term credential's password (wiped on drop).
    pub password: String,
}

impl std::fmt::Debug for TurnServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnServer")
            .field("uri", &self.uri)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Drop for TurnServer {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl TurnServer {
    /// The engine's ICE server for it: `turn:host:port?transport=udp` with the credential.
    pub fn ice_server(&self) -> Result<RTCIceServer, RtcError> {
        let host_port = parse_turn_uri(&self.uri)?;
        Ok(RTCIceServer {
            urls: vec![format!("turn:{host_port}?transport=udp")],
            username: self.username.clone(),
            credential: self.password.clone(),
        })
    }
}

/// `host:port` of a TURN URI (RFC 7065) this driver can use: `turn:host[:port]` reached over
/// UDP. `turns:` and `?transport=tcp` are refused with the reason.
pub fn parse_turn_uri(uri: &str) -> Result<String, RtcError> {
    let bad = |why: &str| RtcError::TurnUri(format!("{why} (expected turn:host:port)"));
    let uri = uri.trim();
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(bad("not a TURN URI"));
    };
    if scheme.eq_ignore_ascii_case("turns") {
        return Err(RtcError::TurnUri(
            "TURN over TLS (turns:) is not supported yet; use turn:host:port over UDP".into(),
        ));
    }
    if !scheme.eq_ignore_ascii_case("turn") {
        return Err(bad("not a TURN URI"));
    }
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    match query.map(str::to_ascii_lowercase).as_deref() {
        None | Some("transport=udp") => {}
        Some("transport=tcp") => {
            return Err(RtcError::TurnUri(
                "TURN over TCP is not supported yet; use turn:host:port over UDP".into(),
            ));
        }
        Some(_) => return Err(bad("unknown TURN URI parameter")),
    }
    if authority.is_empty() || authority.contains(['/', '@', ' ']) {
        return Err(bad("no host"));
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        let Some((host, after)) = stripped.split_once(']') else {
            return Err(bad("unclosed IPv6 address"));
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad("bad IPv6 address"));
        }
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| bad("bad port"))?,
            None if after.is_empty() => DEFAULT_PORT,
            None => return Err(bad("bad port")),
        };
        return Ok(format!("[{host}]:{port}"));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() || host.contains(':') {
                return Err(bad("an IPv6 address needs brackets"));
            }
            let port = port.parse::<u16>().map_err(|_| bad("bad port"))?;
            Ok(format!("{host}:{port}"))
        }
        None => Ok(format!("{authority}:{DEFAULT_PORT}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(uri: &str) -> String {
        parse_turn_uri(uri).unwrap_or_else(|e| panic!("{uri}: {e}"))
    }

    #[test]
    fn turn_uris_over_udp_are_accepted() {
        assert_eq!(ok("turn:turn.example.org"), "turn.example.org:3478");
        assert_eq!(ok("turn:turn.example.org:3479"), "turn.example.org:3479");
        assert_eq!(ok("TURN:1.2.3.4:5?transport=udp"), "1.2.3.4:5");
        assert_eq!(ok(" turn:host?transport=UDP "), "host:3478");
        assert_eq!(ok("turn:[2001:db8::1]:3478"), "[2001:db8::1]:3478");
        assert_eq!(ok("turn:[::1]"), "[::1]:3478");
    }

    #[test]
    fn other_transports_and_malformed_uris_are_refused_with_a_reason() {
        let err = |uri: &str| match parse_turn_uri(uri) {
            Err(RtcError::TurnUri(why)) => why,
            other => panic!("{uri}: {other:?}"),
        };
        assert!(err("turn:host:3478?transport=tcp").contains("TCP"));
        assert!(err("turns:host:5349").contains("TLS"));
        assert!(err("turns:host:443?transport=tcp").contains("TLS"));
        for uri in [
            "",
            "host:3478",
            "stun:host:3478",
            "turn:",
            "turn::3478",
            "turn:host:port",
            "turn:host:99999",
            "turn:host?foo=bar",
            "turn:2001:db8::1",
            "turn:[::1",
            "turn:[nope]:1",
            "turn:user@host",
            "turn:host/path",
        ] {
            assert!(parse_turn_uri(uri).is_err(), "{uri:?} must be refused");
        }
    }

    #[test]
    fn debug_never_shows_the_password() {
        let server = TurnServer {
            uri: "turn:host".into(),
            username: "pat".into(),
            password: "hunter2-secret".into(),
        };
        let shown = format!("{server:?}");
        assert!(shown.contains("pat") && shown.contains("turn:host"));
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}
