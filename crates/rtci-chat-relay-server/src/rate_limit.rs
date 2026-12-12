//! In-memory sliding-window rate limiters keyed by IP or peer-id.
//!
//! Pulled out of `main.rs` as part of the #58 refactor. All behavior is
//! byte-identical — only the home of these definitions moved.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Per-IP WebSocket connection rate limiter.
/// Max 10 new connections per minute per IP address.
pub const WS_CONN_RATE_LIMIT: u32 = 10;
pub const WS_CONN_RATE_WINDOW_SECS: u64 = 60;

/// Per-peer message rate limiter.
/// Max 100 messages per minute per connected peer.
pub const MSG_RATE_LIMIT: u32 = 100;
pub const MSG_RATE_WINDOW_SECS: u64 = 60;

/// Per-IP rate limiter for POST /directory/push requests.
/// Max 10 pushes per minute per source IP.
pub const PUSH_RATE_LIMIT: u32 = 10;
pub const PUSH_RATE_WINDOW_SECS: u64 = 60;

/// Per-IP rate limiter for GET /peers/lookup.
pub const LOOKUP_RATE_LIMIT: u32 = 10;
pub const LOOKUP_RATE_WINDOW_SECS: u64 = 1;

/// Keys one limiter tracks at most (review L-6, production-readiness N5): a flood of
/// distinct addresses (IPv6 is keyed on the /64, still plenty) cannot grow the map without
/// bound between the periodic cleanups. Past the cap, expired entries go first, then an
/// arbitrary one.
pub const MAX_TRACKED_KEYS: usize = 65_536;

/// In-memory rate limiter tracking (window_start, count) per key.
pub struct RateLimiter<K: std::hash::Hash + Eq> {
    limits: std::sync::Mutex<HashMap<K, (std::time::Instant, u32)>>,
    max_count: u32,
    window: Duration,
    max_keys: usize,
}

impl<K: std::hash::Hash + Eq + Clone> RateLimiter<K> {
    pub fn new(max_count: u32, window_secs: u64) -> Self {
        Self {
            limits: std::sync::Mutex::new(HashMap::new()),
            max_count,
            window: Duration::from_secs(window_secs),
            max_keys: MAX_TRACKED_KEYS,
        }
    }

    /// A limiter that tracks at most `max_keys` keys (tests; the default is
    /// [`MAX_TRACKED_KEYS`]).
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys.max(1);
        self
    }

    /// Keys tracked right now.
    pub fn tracked(&self) -> usize {
        self.limits.lock().unwrap().len()
    }

    /// Check if a key is rate-limited. Increments the counter.
    /// Returns true if the request should be rejected.
    pub fn is_limited(&self, key: &K) -> bool {
        let mut limits = self.limits.lock().unwrap();
        let now = std::time::Instant::now();
        if !limits.contains_key(key) && limits.len() >= self.max_keys {
            // Make room: expired windows first, then whatever comes first.
            let window = self.window;
            limits.retain(|_, (start, _)| now.duration_since(*start) < window);
            if limits.len() >= self.max_keys
                && let Some(victim) = limits.keys().next().cloned()
            {
                limits.remove(&victim);
            }
        }
        let entry = limits.entry(key.clone()).or_insert((now, 0));

        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return false;
        }

        entry.1 += 1;
        entry.1 > self.max_count
    }

    /// Periodically clean up expired entries.
    pub fn cleanup(&self) {
        let mut limits = self.limits.lock().unwrap();
        let now = std::time::Instant::now();
        limits.retain(|_, (start, _)| now.duration_since(*start) < self.window);
    }
}

pub type ConnRateLimiter = Arc<RateLimiter<std::net::IpAddr>>;
pub type MsgRateLimiter = Arc<RateLimiter<String>>;
pub type PushRateLimiter = Arc<RateLimiter<std::net::IpAddr>>;
pub type LookupRateLimiter = Arc<RateLimiter<std::net::IpAddr>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_map_never_grows_past_its_cap() {
        let rl = RateLimiter::<u64>::new(3, 60).with_max_keys(100);
        for key in 0..10_000u64 {
            assert!(!rl.is_limited(&key), "a first request is never limited");
            assert!(rl.tracked() <= 100, "after key {key}: {}", rl.tracked());
        }
        assert_eq!(rl.tracked(), 100);
        // A key still tracked keeps its count.
        let key = 9_999u64;
        assert!(!rl.is_limited(&key));
        assert!(!rl.is_limited(&key));
        assert!(
            rl.is_limited(&key),
            "the fourth request in the window is refused"
        );
        assert_eq!(RateLimiter::<u64>::new(1, 1).max_keys, MAX_TRACKED_KEYS);
    }
}
