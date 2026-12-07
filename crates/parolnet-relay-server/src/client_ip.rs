//! The client address a request is attributed to (PNP-001 §10.6: "behind a reverse proxy the
//! client address is the one the proxy reports, accepted only from configured trusted
//! proxies").
//!
//! Every per-address limit of the relay (connection rate and slots, registered PeerIds,
//! lookups, token issuance) is keyed on what this module returns, so a client must not be
//! able to choose it. The rules:
//!
//! * A connection from an address that is not a trusted proxy is attributed to that address,
//!   whatever headers it carries.
//! * From a trusted proxy, `X-Real-IP` wins when it is present and parses: it is a
//!   single-valued header the proxy sets (the reference nginx config sets it to the address
//!   it attributes the request to, Cloudflare's `CF-Connecting-IP` behind the tunnel).
//! * Otherwise `X-Forwarded-For` is read from the **right**: the rightmost entry that is not
//!   itself a trusted proxy is the client (RFC 7239 practice). A proxy that *appends* the
//!   connecting address leaves a client-supplied entry on the left, where it is ignored;
//!   nothing a client puts in the header is ever taken when a proxy wrote after it.
//! * An entry that does not parse is skipped; with nothing usable, the connecting address.
//!
//! IPv6 clients are keyed on their /64 for the per-address limits
//! ([`limiter_key`]): a client rotates addresses within its prefix for free.

use std::collections::HashSet;
use std::net::IpAddr;

pub use axum::http::HeaderMap;

/// The address a request from `connecting_ip` with `headers` is attributed to.
pub fn client_ip(
    connecting_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> IpAddr {
    if !trusted_proxies.contains(&connecting_ip) {
        return connecting_ip;
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    forwarded_client(
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        trusted_proxies,
    )
    .unwrap_or(connecting_ip)
}

/// The rightmost entry of an `X-Forwarded-For` value that is an address and not a trusted
/// proxy.
pub fn forwarded_client(xff: &str, trusted_proxies: &HashSet<IpAddr>) -> Option<IpAddr> {
    xff.rsplit(',')
        .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
        .find(|ip| !trusted_proxies.contains(ip))
}

/// The key the per-address limits use for `ip`: the address itself for IPv4, the /64 for
/// IPv6 (the smallest allocation a client usually controls in full, so finer keys would be
/// rotated through for free; production-readiness B5).
pub fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut bytes = v6.octets();
            bytes[8..].fill(0);
            IpAddr::V6(bytes.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn an_untrusted_connection_is_itself_whatever_it_claims() {
        let trusted = HashSet::from([ip("127.0.0.1")]);
        let h = headers(&[("x-forwarded-for", "1.2.3.4"), ("x-real-ip", "5.6.7.8")]);
        assert_eq!(
            client_ip(ip("203.0.113.9"), &h, &trusted),
            ip("203.0.113.9")
        );
        assert_eq!(
            client_ip(ip("203.0.113.9"), &HeaderMap::new(), &trusted),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn behind_a_trusted_proxy_the_rightmost_untrusted_entry_is_the_client() {
        let trusted = HashSet::from([ip("127.0.0.1"), ip("10.0.0.2")]);
        // The client sent its own X-Forwarded-For; the proxy appended the real address.
        let h = headers(&[("x-forwarded-for", "1.2.3.4, 198.51.100.7")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("198.51.100.7"));
        // Two proxies in a row: their own addresses on the right are skipped.
        let h = headers(&[("x-forwarded-for", "1.2.3.4, 198.51.100.7, 10.0.0.2")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("198.51.100.7"));
        // A single value is that value.
        let h = headers(&[("x-forwarded-for", "198.51.100.7")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("198.51.100.7"));
        // Garbage on the right is skipped, not taken.
        let h = headers(&[("x-forwarded-for", "198.51.100.7, unknown, _hidden")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("198.51.100.7"));
        // Nothing usable: the connecting address (the proxy itself).
        let h = headers(&[("x-forwarded-for", "nonsense")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("127.0.0.1"));
        assert_eq!(
            client_ip(ip("127.0.0.1"), &HeaderMap::new(), &trusted),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn x_real_ip_from_a_trusted_proxy_wins() {
        let trusted = HashSet::from([ip("127.0.0.1")]);
        let h = headers(&[
            ("x-forwarded-for", "1.2.3.4, 9.9.9.9"),
            ("x-real-ip", "198.51.100.7"),
        ]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("198.51.100.7"));
        // An X-Real-IP that does not parse is ignored; X-Forwarded-For decides.
        let h = headers(&[
            ("x-forwarded-for", "1.2.3.4, 9.9.9.9"),
            ("x-real-ip", "not-an-address"),
        ]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("9.9.9.9"));
        // IPv6 works the same.
        let h = headers(&[("x-real-ip", "2001:db8::1")]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &trusted), ip("2001:db8::1"));
    }

    #[test]
    fn ipv6_limits_are_keyed_on_the_slash_64() {
        assert_eq!(limiter_key(ip("198.51.100.7")), ip("198.51.100.7"));
        assert_eq!(
            limiter_key(ip("2001:db8:1:2:3:4:5:6")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(
            limiter_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")),
            limiter_key(ip("2001:db8:1:2::1"))
        );
        assert_ne!(
            limiter_key(ip("2001:db8:1:2::1")),
            limiter_key(ip("2001:db8:1:3::1"))
        );
    }
}
