//! `GET /turn-credentials` (PNP-001 §10.5, MUST-070 and MUST-092).
//!
//! A signaling-only relay answers STUN URIs and nothing else. A relay-profile relay issues
//! TURN credentials (HMAC-SHA1 over `expiry:random`, the TURN REST API pattern coturn's
//! `use-auth-secret` verifies) only to a request that carries a `PNP-Ed25519` signature
//! (PNP-008 §10.8.1, request kind `0x03`) by a peer registered on it at that moment, within
//! a per-address rate limit, for at most an hour; to a request without credentials it
//! answers STUN URIs only, as a signaling-only relay does, so a client that wants STUN alone
//! (every shipped client: PNP-001-MUST-082) needs no signature. An operator's TURN server
//! would otherwise be an open relay for anyone on the Internet.

use crate::peers_auth::PeersAuthError;
use crate::policy::TURN_CREDENTIAL_TTL_SECS;

/// What a `GET /turn-credentials` request gets (PNP-001-MUST-092).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TurnAnswer {
    /// STUN URIs, empty `username` / `credential`: the signaling-only profile, and a
    /// relay-profile request that carries no `Authorization` header.
    StunOnly,
    /// HTTP 429: more than `TURN_CREDENTIALS_PER_MINUTE_PER_IP` requests from the address.
    RateLimited,
    /// HTTP 401: an `Authorization` header that does not authenticate.
    Unauthorized(PeersAuthError),
    /// HTTP 403: authenticated, but the key is not a peer registered on this relay now.
    NotRegistered,
    /// TURN credentials for the authenticated, registered peer.
    Credentials,
}

/// The decision of MUST-092, from what the handler established: the profile, the rate
/// limit, the outcome of authenticating the `Authorization` header (`None` when the request
/// carried none) and whether the authenticated key is registered here.
pub fn turn_answer(
    signaling_only: bool,
    rate_limited: bool,
    authentication: Option<Result<[u8; 32], PeersAuthError>>,
    is_registered: impl FnOnce(&[u8; 32]) -> bool,
) -> TurnAnswer {
    if signaling_only {
        return TurnAnswer::StunOnly;
    }
    if rate_limited {
        return TurnAnswer::RateLimited;
    }
    match authentication {
        None => TurnAnswer::StunOnly,
        Some(Err(e)) => TurnAnswer::Unauthorized(e),
        Some(Ok(key)) if !is_registered(&key) => TurnAnswer::NotRegistered,
        Some(Ok(_)) => TurnAnswer::Credentials,
    }
}

/// The lifetime a relay-profile relay gives a TURN credential: [`TURN_CREDENTIAL_TTL_SECS`],
/// an hour (MUST-092: at most one).
pub fn credential_ttl_secs() -> u64 {
    const { assert!(TURN_CREDENTIAL_TTL_SECS <= 3600) };
    TURN_CREDENTIAL_TTL_SECS
}

/// Time-limited TURN credentials (the TURN REST API pattern): `username` is
/// `expiry:random`, `credential` the base64 HMAC-SHA1 of it under the operator's secret.
pub fn mint_credentials(secret: &str, now_secs: u64, random_id: u64) -> (String, String, u64) {
    use hmac::{Hmac, KeyInit, Mac};
    use sha1::Sha1;
    let ttl = credential_ttl_secs();
    let expiry = now_secs + ttl;
    let username = format!("{expiry}:{random_id:016x}");
    let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key");
    mac.update(username.as_bytes());
    let credential = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        mac.finalize().into_bytes(),
    );
    (username, credential, ttl)
}

/// The TURN URIs a relay-profile relay announces: `TURN_URIS` as written, or the standard
/// four built from `TURN_DOMAIN` / `TURN_EXTERNAL_IP`.
pub fn turn_uris(
    explicit: Option<&str>,
    domain: Option<&str>,
    external_ip: Option<&str>,
) -> Vec<String> {
    if let Some(list) = explicit.filter(|s| !s.trim().is_empty()) {
        return list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let host = domain
        .filter(|s| !s.is_empty())
        .or(external_ip.filter(|s| !s.is_empty()));
    match host {
        None => vec![],
        Some(host) => vec![
            format!("stun:{host}:3478"),
            format!("turn:{host}:3478"),
            format!("turn:{host}:3478?transport=tcp"),
            format!("turns:{host}:5349"),
        ],
    }
}

/// The STUN URIs among `uris` (what an unauthenticated request of a relay-profile relay is
/// told, beside `STUN_URIS`).
pub fn stun_only(uris: &[String]) -> Vec<String> {
    uris.iter()
        .filter(|u| {
            let l = u.to_ascii_lowercase();
            l.starts_with("stun:") || l.starts_with("stuns:")
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn signaling_only_is_stun_whatever_the_request_carries() {
        assert_eq!(
            turn_answer(true, true, Some(Ok(KEY)), |_| true),
            TurnAnswer::StunOnly
        );
        assert_eq!(
            turn_answer(true, false, None, |_| false),
            TurnAnswer::StunOnly
        );
    }

    #[test]
    fn relay_profile_issues_credentials_to_registered_signers_only() {
        assert_eq!(
            turn_answer(false, false, None, |_| true),
            TurnAnswer::StunOnly
        );
        assert_eq!(
            turn_answer(
                false,
                false,
                Some(Err(PeersAuthError::BadSignature)),
                |_| true
            ),
            TurnAnswer::Unauthorized(PeersAuthError::BadSignature)
        );
        assert_eq!(
            turn_answer(false, false, Some(Ok(KEY)), |_| false),
            TurnAnswer::NotRegistered
        );
        assert_eq!(
            turn_answer(false, false, Some(Ok(KEY)), |k| *k == KEY),
            TurnAnswer::Credentials
        );
        assert_eq!(
            turn_answer(false, true, Some(Ok(KEY)), |_| true),
            TurnAnswer::RateLimited
        );
    }

    #[test]
    fn credentials_last_an_hour_at_most_and_verify_under_the_secret() {
        let (username, credential, ttl) = mint_credentials("s3cret", 1_800_000_000, 0xABCD);
        assert_eq!(ttl, 3600);
        assert_eq!(username, "1800003600:000000000000abcd");
        // The same HMAC coturn computes for `use-auth-secret`.
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(b"s3cret").unwrap();
        mac.update(username.as_bytes());
        assert_eq!(
            credential,
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                mac.finalize().into_bytes()
            )
        );
    }

    #[test]
    fn uris_and_their_stun_subset() {
        let four = turn_uris(None, Some("turn.example"), None);
        assert_eq!(four.len(), 4);
        assert_eq!(stun_only(&four), ["stun:turn.example:3478"]);
        assert_eq!(
            turn_uris(Some("turn:a:1, turns:b:2"), None, None),
            ["turn:a:1", "turns:b:2"]
        );
        assert!(turn_uris(None, None, None).is_empty());
        assert_eq!(
            turn_uris(None, None, Some("192.0.2.1"))[1],
            "turn:192.0.2.1:3478"
        );
    }
}
