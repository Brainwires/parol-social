//! Relay directory — gossip-based discovery (RCP-004 Section 5.6).

use crate::RelayInfo;
use crate::authority::{AuthorityEndorsement, EndorsedDescriptor, SignedDirectory};
use crate::health::{ObservationEvent, RelayReputation};
use crate::trust_roots;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use rtci_chat_protocol::address::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Serde helper for `[u8; 64]` arrays (signatures).
mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(bytes.as_slice()).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = serde_bytes::ByteBuf::deserialize(deserializer)?.into_vec();
        v.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected 64 bytes, got {}", v.len()))
        })
    }
}

/// Minimum relay descriptors to maintain locally.
pub const MIN_DESCRIPTORS: usize = 100;
/// Maximum descriptor age before considered stale (24 hours).
pub const MAX_DESCRIPTOR_AGE_SECS: u64 = 86400;
/// Descriptor refresh interval (6 hours).
pub const DESCRIPTOR_REFRESH_SECS: u64 = 21600;

/// A signed relay descriptor (RCP-004 Section 5.6; RCP-008 §3
/// `relay-descriptor`). Decoding refuses a map with an unknown or a missing key
/// (RCP-008-MUST-112).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDescriptor {
    /// The byte fields are CBOR byte strings (RCP-008 §3, v0.9): the PeerId (its own serde)
    /// and the two keys.
    pub peer_id: PeerId,
    /// The algorithm of `identity_key`, `next_pubkey` and `signature` (RCP-002 §12,
    /// RCP-008-MUST-113); under the relay's signature and every endorsement.
    pub alg: u8,
    #[serde(with = "serde_bytes")]
    pub identity_key: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub x25519_key: [u8; 32],
    pub addr: std::net::SocketAddr,
    pub bandwidth_class: u8,
    pub uptime_secs: u64,
    pub timestamp: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
    /// Estimated bandwidth in bytes/sec for weighted relay selection.
    pub bandwidth_estimate: u64,
    /// Optional next public key for future key rotation. The key is always
    /// present on the wire, null when there is none (RCP-008-MUST-112).
    #[serde(with = "serde_bytes")]
    pub next_pubkey: Option<[u8; 32]>,
}

/// Guard set size (RCP-004 §5.7: "2-3 relays").
pub const GUARD_SET_SIZE: usize = 3;
/// A guard has been up for more than this long.
pub const GUARD_MIN_UPTIME_SECS: u64 = 7 * 24 * 3600;
/// The guard set is kept for this long before it is chosen anew.
pub const GUARD_SET_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// The network a relay sits in, for the diversity rule of RCP-004-MUST-047: the /16 of
/// an IPv4 address (also of an IPv4-mapped IPv6 one), the /48 of an IPv6 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Subnet {
    V4([u8; 2]),
    V6([u8; 6]),
}

/// The [`Subnet`] of an address.
pub fn subnet_of(addr: &std::net::SocketAddr) -> Subnet {
    let v4 = |ip: std::net::Ipv4Addr| {
        let o = ip.octets();
        Subnet::V4([o[0], o[1]])
    };
    match addr.ip() {
        std::net::IpAddr::V4(ip) => v4(ip),
        std::net::IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => v4(mapped),
            None => {
                let o = ip.octets();
                Subnet::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        },
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl RelayDescriptor {
    /// The bytes the relay signs (RCP-008-MUST-001): the label
    /// `RCP-008-relay-descriptor-v1`, then the deterministic CBOR of this
    /// descriptor's map without its `signature` entry.
    pub fn signable_bytes(&self) -> Vec<u8> {
        rtci_chat_protocol::federation::signing_input(
            rtci_chat_protocol::federation::RELAY_DESCRIPTOR_SIGNING_LABEL,
            self,
        )
        .expect("a relay descriptor always encodes as CBOR")
    }

    /// `descriptor_cbor` (RCP-008 §3, §4.1.1): this descriptor's deterministic
    /// CBOR encoding, the relay's own signature included and no endorsement.
    /// It is what an endorsement's signing input holds (RCP-008-MUST-002),
    /// what the digest is over (MUST-106), what an `endorsed-descriptor`
    /// carries and what the tie-break of MUST-030 compares.
    pub fn descriptor_cbor(&self) -> Vec<u8> {
        rtci_chat_protocol::det_cbor::to_deterministic_cbor(self)
            .expect("a relay descriptor always encodes as CBOR")
    }

    /// The descriptor digest that `FederationSync.requested_digests` and the
    /// federation IBLT carry (RCP-008-MUST-106):
    /// `SHA-256("RCP-008-descriptor-digest-v1" || det_cbor)` over the same
    /// bytes [`Self::descriptor_cbor`] gives.
    pub fn digest(&self) -> [u8; 32] {
        rtci_chat_protocol::federation::descriptor_digest(&self.descriptor_cbor())
    }

    /// Whether this descriptor is its relay's own statement (RCP-008-MUST-027 item 1):
    /// `alg` is known (RCP-008-MUST-113, refused before anything is verified), `peer_id`
    /// is the hash of `identity_key`, and `signature` is that key's over
    /// [`Self::signable_bytes`]. Without the PeerId check a descriptor signed with any key
    /// could claim any relay's PeerId, endorsements and directory entry with it.
    pub fn verify_self_signature(&self) -> bool {
        if check_sig_alg(self.alg, "relay descriptor alg").is_err() {
            return false;
        }
        if PeerId::from_public_key(&self.identity_key) != self.peer_id {
            return false;
        }
        let Ok(verifying_key) = VerifyingKey::from_bytes(&self.identity_key) else {
            return false;
        };
        verifying_key
            .verify(
                &self.signable_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .is_ok()
    }

    /// Convert to a RelayInfo for circuit building.
    pub fn to_relay_info(&self) -> RelayInfo {
        RelayInfo {
            peer_id: self.peer_id,
            identity_key: self.identity_key,
            x25519_key: self.x25519_key,
            addr: self.addr,
            bandwidth_class: self.bandwidth_class,
        }
    }
}

/// Health metrics for a relay, tracked locally.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayHealth {
    /// Exponential moving average of latency in milliseconds.
    pub latency_ms: f64,
    /// Total number of connection/communication failures.
    pub failure_count: u32,
    /// Total number of successful interactions.
    pub success_count: u32,
    /// Unix timestamp of last successful interaction.
    pub last_seen: u64,
    /// Computed health score (0.0 to 1.0). Higher is better.
    pub score: f64,
}

impl Default for RelayHealth {
    fn default() -> Self {
        Self {
            latency_ms: 0.0,
            failure_count: 0,
            success_count: 0,
            last_seen: 0,
            score: 1.0,
        }
    }
}

/// What [`RelayDirectory::ingest_response_descriptors`] did with a
/// `FederationSync`'s `response_descriptors` (RCP-008-MUST-109).
#[derive(Clone, Debug, Default)]
pub struct ResponseIngest {
    /// Digests (RCP-008-MUST-106) of the entries that passed validation.
    pub valid: Vec<[u8; 32]>,
    /// How many of those were stored (newer than what was held).
    pub stored: usize,
    /// Digests of the entries refused, and why.
    pub refused: Vec<([u8; 32], crate::authority::ResponseEntryError)>,
}

/// What [`RelayDirectory::insert_resolved`] did with a descriptor under the
/// conflict rules of RCP-008-MUST-030.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// No descriptor of that relay was held: stored.
    New,
    /// Newer than the one held, or the same timestamp and the smaller
    /// encoding: it replaced the one held.
    Replaced,
    /// The same descriptor as the one held (same timestamp, same bytes): kept,
    /// with any endorsement of the received one it did not hold yet.
    Same,
    /// Older than the one held, or the same timestamp and the larger
    /// encoding: discarded.
    Discarded,
}

impl Resolution {
    /// Whether the received descriptor is the one held now.
    pub fn stored(self) -> bool {
        matches!(self, Self::New | Self::Replaced)
    }
}

/// Local cache of relay descriptors.
pub struct RelayDirectory {
    descriptors: HashMap<PeerId, RelayDescriptor>,
    /// The authority endorsements held for the descriptor in `descriptors`
    /// (RCP-008-MUST-108: a relay returns a descriptor with the endorsements it
    /// holds; MUST-030: they go with the descriptor they endorse). A relay
    /// without an entry here has an unendorsed descriptor (gossip, RCP-004).
    endorsements: HashMap<PeerId, Vec<AuthorityEndorsement>>,
    /// Guard set: 2-3 stable relays reused across circuits.
    guards: Vec<PeerId>,
    /// When the guard set was chosen (unix seconds).
    guards_chosen_at: Option<u64>,
    /// Health metrics for known relays.
    health: HashMap<PeerId, RelayHealth>,
    /// Federation-peer reputation (RCP-008 §7). Populated lazily on first
    /// observation; absence means the peer is treated as reputation-neutral.
    reputation: HashMap<PeerId, RelayReputation>,
}

impl Default for RelayDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayDirectory {
    /// Minimum health score to be eligible for path selection.
    const MIN_HEALTH_SCORE: f64 = 0.1;

    pub fn new() -> Self {
        Self {
            descriptors: HashMap::new(),
            endorsements: HashMap::new(),
            guards: Vec::new(),
            guards_chosen_at: None,
            health: HashMap::new(),
            reputation: HashMap::new(),
        }
    }

    /// Feed a RCP-008 §7 reputation event for `peer_id`. Lazily creates a
    /// reputation record starting from `REPUTATION_INITIAL_SCORE`.
    pub fn record_reputation_event(&mut self, peer_id: &PeerId, event: ObservationEvent, now: u64) {
        let rep = self
            .reputation
            .entry(*peer_id)
            .or_insert_with(|| RelayReputation::new(now));
        rep.record(event, now);
    }

    /// Look up a peer's reputation record, if tracked.
    pub fn reputation(&self, peer_id: &PeerId) -> Option<&RelayReputation> {
        self.reputation.get(peer_id)
    }

    /// Mutable access for reputation-aware subsystems that need to drive the
    /// `mark_active_tick`/`evaluate_flags` state machine (federation manager).
    pub fn reputation_mut(&mut self, peer_id: &PeerId) -> Option<&mut RelayReputation> {
        self.reputation.get_mut(peer_id)
    }

    /// Whether `peer_id` is currently eligible for new circuit selection.
    ///
    /// Returns `true` when no reputation is tracked (reputation-neutral); the
    /// RCP-008-MUST-034 / MUST-035 exclusions only fire once observations
    /// have driven the flags. Unknown peers therefore keep Tor-style benefit
    /// of the doubt — see also `RelayDirectory::MIN_HEALTH_SCORE`.
    pub fn is_reputation_eligible(&self, peer_id: &PeerId) -> bool {
        self.reputation
            .get(peer_id)
            .map(|r| r.is_eligible_for_circuits())
            .unwrap_or(true)
    }

    /// Record a successful interaction with a relay.
    pub fn record_success(&mut self, peer_id: &PeerId, latency_ms: f64, now: u64) {
        let health = self.health.entry(*peer_id).or_default();
        health.success_count += 1;
        health.last_seen = now;
        // Exponential moving average for latency (alpha = 0.3)
        if health.latency_ms == 0.0 {
            health.latency_ms = latency_ms;
        } else {
            health.latency_ms = 0.7 * health.latency_ms + 0.3 * latency_ms;
        }
        health.score = Self::compute_score(health);
    }

    /// Record a failed interaction with a relay.
    pub fn record_failure(&mut self, peer_id: &PeerId) {
        let health = self.health.entry(*peer_id).or_default();
        health.failure_count += 1;
        health.score = Self::compute_score(health);
    }

    /// Compute the health score for a relay.
    fn compute_score(health: &RelayHealth) -> f64 {
        let total = health.success_count + health.failure_count;
        let success_ratio = if total == 0 {
            1.0 // Unknown relay gets benefit of the doubt
        } else {
            health.success_count as f64 / total as f64
        };
        let latency_factor = 1.0 / (1.0 + health.latency_ms / 1000.0);
        let failure_penalty = 1.0 / (1.0 + health.failure_count as f64);
        (success_ratio * latency_factor * failure_penalty).clamp(0.0, 1.0)
    }

    /// Get health score for a relay (1.0 if unknown).
    pub fn health_score(&self, peer_id: &PeerId) -> f64 {
        self.health.get(peer_id).map_or(1.0, |h| h.score)
    }

    /// Get health metrics for a relay.
    pub fn get_health(&self, peer_id: &PeerId) -> Option<&RelayHealth> {
        self.health.get(peer_id)
    }

    /// Get all health metrics.
    pub fn all_health(&self) -> &HashMap<PeerId, RelayHealth> {
        &self.health
    }

    /// Weight of a relay in random selection: its advertised bandwidth class
    /// (RCP-004-SHOULD-005), its advertised bandwidth and its observed health.
    fn selection_weight(&self, d: &RelayDescriptor) -> f64 {
        let class = crate::capabilities::bandwidth_class(d.bandwidth_class) as f64 + 1.0;
        self.health_score(&d.peer_id) * d.bandwidth_estimate.max(1) as f64 * class
    }

    /// Select from candidates using health-weighted random selection.
    fn weighted_select(&self, candidates: &[&RelayDescriptor]) -> Option<RelayInfo> {
        use rand::Rng;
        let mut rng = rand::thread_rng();

        // RCP-008-MUST-034 / MUST-035: exclude SUSPECT and BANNED peers from
        // new selection, then apply the health floor on top.
        let eligible: Vec<_> = candidates
            .iter()
            .filter(|d| self.is_reputation_eligible(&d.peer_id))
            .filter(|d| self.health_score(&d.peer_id) >= Self::MIN_HEALTH_SCORE)
            .copied()
            .collect();

        // Fall back to all candidates if none meet health threshold
        let pool = if eligible.is_empty() {
            candidates
        } else {
            &eligible
        };

        let weights: Vec<f64> = pool.iter().map(|d| self.selection_weight(d)).collect();

        let total: f64 = weights.iter().sum();
        if total <= 0.0 {
            return pool.first().map(|d| d.to_relay_info());
        }

        let mut pick: f64 = rng.r#gen::<f64>() * total;
        for (i, w) in weights.iter().enumerate() {
            pick -= w;
            if pick <= 0.0 {
                return Some(pool[i].to_relay_info());
            }
        }
        pool.last().map(|d| d.to_relay_info())
    }

    /// Add or update a relay descriptor, with no endorsement: whatever was
    /// held for that relay, endorsements included, is replaced.
    pub fn insert(&mut self, descriptor: RelayDescriptor) {
        self.endorsements.remove(&descriptor.peer_id);
        self.descriptors.insert(descriptor.peer_id, descriptor);
    }

    /// The descriptor held for `peer_id` with the endorsements held for it.
    pub fn endorsed(&self, peer_id: &PeerId) -> Option<EndorsedDescriptor> {
        let descriptor = self.descriptors.get(peer_id)?.clone();
        Some(EndorsedDescriptor {
            endorsements: self.endorsements.get(peer_id).cloned().unwrap_or_default(),
            descriptor,
        })
    }

    /// The digests (RCP-008-MUST-106) of every descriptor held: the set a
    /// `FederationSync`'s IBLT summarizes (MUST-023).
    pub fn digests(&self) -> Vec<[u8; 32]> {
        self.descriptors
            .values()
            .map(RelayDescriptor::digest)
            .collect()
    }

    /// Answer a `FederationSync`'s `requested_digests` (RCP-008-MUST-009,
    /// MUST-108): for each digest, the held descriptor it is the digest of,
    /// with its endorsements, when at least `threshold` of `authority_pubkeys`
    /// endorse it as of `now`; a digest of no such descriptor is left out, and
    /// nothing is made up.
    pub fn response_entries(
        &self,
        requested: &[[u8; 32]],
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now: u64,
    ) -> Vec<rtci_chat_protocol::federation::ResponseDescriptor> {
        let by_digest: HashMap<[u8; 32], &PeerId> = self
            .descriptors
            .iter()
            .map(|(id, d)| (d.digest(), id))
            .collect();
        requested
            .iter()
            .filter_map(|digest| by_digest.get(digest))
            .filter_map(|peer_id| self.endorsed(peer_id))
            .filter(|e| {
                e.verify_threshold_at(authority_pubkeys, threshold, now)
                    .unwrap_or(false)
            })
            .map(|e| e.to_response_entry())
            .collect()
    }

    /// Get the number of known relays.
    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    /// Return a reference to all known descriptors.
    pub fn descriptors(&self) -> &HashMap<PeerId, RelayDescriptor> {
        &self.descriptors
    }

    /// Look up a relay's SocketAddr by PeerId.
    pub fn lookup_addr(&self, peer_id: &PeerId) -> Option<std::net::SocketAddr> {
        self.descriptors.get(peer_id).map(|d| d.addr)
    }

    /// Remove stale descriptors older than `max_age_secs`.
    pub fn prune_stale(&mut self, now: u64) {
        self.descriptors
            .retain(|_, d| now.saturating_sub(d.timestamp) < MAX_DESCRIPTOR_AGE_SECS);
        let descriptors = &self.descriptors;
        self.endorsements
            .retain(|id, _| descriptors.contains_key(id));
    }

    /// Select guard nodes (RCP-004 Section 5.7).
    ///
    /// Returns up to `count` relays of the guard set. The set holds up to
    /// [`GUARD_SET_SIZE`] relays whose uptime exceeds 7 days, chosen with
    /// bandwidth-weighted random selection, and stays as it is for 30 days.
    pub fn select_guards(&mut self, count: usize) -> Vec<RelayInfo> {
        let mut guards = self.guard_set(unix_now());
        guards.truncate(count);
        guards
    }

    /// The guard set as of `now` (unix seconds), filling or renewing it when due
    /// (RCP-004-SHOULD-004).
    pub fn guard_set(&mut self, now: u64) -> Vec<RelayInfo> {
        // After 30 days the set is chosen anew.
        if self
            .guards_chosen_at
            .is_some_and(|at| now.saturating_sub(at) >= GUARD_SET_LIFETIME_SECS)
        {
            self.guards.clear();
            self.guards_chosen_at = None;
        }
        // A guard whose descriptor is gone is replaced; the others stay.
        let descriptors = &self.descriptors;
        self.guards.retain(|id| descriptors.contains_key(id));

        while self.guards.len() < GUARD_SET_SIZE {
            let candidates: Vec<&RelayDescriptor> = self
                .descriptors
                .values()
                .filter(|d| d.uptime_secs > GUARD_MIN_UPTIME_SECS)
                .filter(|d| now.saturating_sub(d.timestamp) < MAX_DESCRIPTOR_AGE_SECS)
                .filter(|d| !self.guards.contains(&d.peer_id))
                .collect();
            let Some(pick) = self.weighted_select(&candidates) else {
                break;
            };
            self.guards.push(pick.peer_id);
            self.guards_chosen_at.get_or_insert(now);
        }

        self.guards
            .iter()
            .filter_map(|id| self.descriptors.get(id))
            .map(|d| d.to_relay_info())
            .collect()
    }

    /// Select a random relay excluding the given PeerIds (RCP-004 Section 5.7).
    ///
    /// Enforces subnet diversity (RCP-004-MUST-047): a candidate in the /16 (IPv4) or
    /// /48 (IPv6) of any excluded relay is never returned. `None` when no relay is left.
    pub fn select_random(&self, exclude: &[PeerId]) -> Option<RelayInfo> {
        self.pick_hop(exclude, &[], None)
    }

    /// One hop for a circuit: not in `chosen` nor in any of their subnets, not in
    /// `avoid`, and, when `now` is given, not stale (RCP-004-SHOULD-002).
    fn pick_hop(&self, chosen: &[PeerId], avoid: &[PeerId], now: Option<u64>) -> Option<RelayInfo> {
        let taken_subnets: Vec<Subnet> = chosen
            .iter()
            .filter_map(|pid| self.descriptors.get(pid))
            .map(|d| subnet_of(&d.addr))
            .collect();

        let candidates: Vec<_> = self
            .descriptors
            .values()
            .filter(|d| !chosen.contains(&d.peer_id) && !avoid.contains(&d.peer_id))
            .filter(|d| !taken_subnets.contains(&subnet_of(&d.addr)))
            .filter(|d| now.is_none_or(|n| n.saturating_sub(d.timestamp) < MAX_DESCRIPTOR_AGE_SECS))
            .collect();

        self.weighted_select(&candidates)
    }

    /// Create a signed relay descriptor for this node.
    ///
    /// Signs the descriptor with the provided Ed25519 key.
    #[allow(clippy::too_many_arguments)]
    pub fn create_descriptor(
        peer_id: PeerId,
        identity_key: [u8; 32],
        x25519_key: [u8; 32],
        addr: std::net::SocketAddr,
        bandwidth_class: u8,
        uptime_secs: u64,
        now: u64,
        signing_key: &SigningKey,
    ) -> RelayDescriptor {
        let mut desc = RelayDescriptor {
            peer_id,
            alg: ED25519,
            identity_key,
            x25519_key,
            addr,
            bandwidth_class,
            uptime_secs,
            timestamp: now,
            signature: [0u8; 64],
            bandwidth_estimate: 1000,
            next_pubkey: None,
        };
        let sig = signing_key.sign(&desc.signable_bytes());
        desc.signature = sig.to_bytes();
        desc
    }

    /// Merge a batch of relay descriptors from a peer relay.
    ///
    /// Skips our own descriptor (identified by `our_peer_id`) and uses
    /// `handle_gossip_descriptor` for each remaining descriptor, which
    /// validates timestamp, Ed25519 signature, and freshness.
    ///
    /// Returns the number of newly merged (accepted) descriptors.
    pub fn merge_descriptors(
        &mut self,
        descriptors: Vec<RelayDescriptor>,
        our_peer_id: &PeerId,
        now: u64,
    ) -> usize {
        let mut merged = 0;
        for desc in descriptors {
            if desc.peer_id == *our_peer_id {
                continue;
            }
            if self.handle_gossip_descriptor(desc, now) {
                merged += 1;
            }
        }
        merged
    }

    /// Process a received relay descriptor from gossip.
    ///
    /// Validates the timestamp is not stale (within 24 hours of `now`),
    /// inserts it if valid, and returns `true` if the descriptor was new
    /// or updated an existing entry.
    pub fn handle_gossip_descriptor(&mut self, desc: RelayDescriptor, now: u64) -> bool {
        // Reject stale descriptors
        if now.saturating_sub(desc.timestamp) >= MAX_DESCRIPTOR_AGE_SECS {
            return false;
        }

        // The relay's own Ed25519 signature, by the key its PeerId is the hash of
        if !desc.verify_self_signature() {
            return false;
        }

        // Only accept if newer than what we have
        if let Some(existing) = self.descriptors.get(&desc.peer_id)
            && existing.timestamp >= desc.timestamp
        {
            return false;
        }

        self.insert(desc);
        true
    }

    /// Process an authority-endorsed descriptor.
    ///
    /// Verifies the descriptor (its relay's signature and its age) and that it
    /// has sufficient authority endorsements (meeting the configured threshold),
    /// then stores it under the conflict rules of RCP-008-MUST-030 with the
    /// endorsements that verified: an endorsed descriptor stays valid for seven
    /// days, and an older one must not replace a newer one.
    pub fn handle_endorsed_descriptor(
        &mut self,
        desc: EndorsedDescriptor,
    ) -> Result<(), crate::RelayError> {
        if !desc.verify_threshold(
            trust_roots::AUTHORITY_PUBKEYS,
            trust_roots::AUTHORITY_THRESHOLD,
        )? {
            return Err(crate::RelayError::CellError(
                "endorsed descriptor did not pass validation or meet authority threshold".into(),
            ));
        }
        let endorsements = desc.valid_endorsements(trust_roots::AUTHORITY_PUBKEYS);
        self.insert_resolved(EndorsedDescriptor {
            descriptor: desc.descriptor,
            endorsements,
        });
        Ok(())
    }

    /// Take in the `response_descriptors` of a `FederationSync` from the
    /// federation peer `from` (RCP-008-MUST-109), against the compiled-in
    /// authorities ([`trust_roots::AUTHORITY_PUBKEYS`],
    /// [`trust_roots::AUTHORITY_THRESHOLD`]).
    pub fn ingest_response_descriptors(
        &mut self,
        from: &PeerId,
        entries: &[rtci_chat_protocol::federation::ResponseDescriptor],
        now: u64,
    ) -> ResponseIngest {
        self.ingest_response_descriptors_with(
            from,
            entries,
            trust_roots::AUTHORITY_PUBKEYS,
            trust_roots::AUTHORITY_THRESHOLD,
            now,
        )
    }

    /// [`Self::ingest_response_descriptors`] against the given authorities.
    ///
    /// Every entry goes through RCP-008-MUST-027 with the endorsements it
    /// carries ([`EndorsedDescriptor::from_response_entry`]). One that fails is
    /// dropped, not stored (RCP-008-MUST-028), and counted against `from`
    /// (RCP-008-MUST-029, a `DescriptorSignatureInvalid` observation); it does
    /// not stop the others. One that passes is stored unless a descriptor at
    /// least as recent is held (RCP-008-MUST-030).
    pub fn ingest_response_descriptors_with(
        &mut self,
        from: &PeerId,
        entries: &[rtci_chat_protocol::federation::ResponseDescriptor],
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now: u64,
    ) -> ResponseIngest {
        let mut out = ResponseIngest::default();
        for entry in entries {
            match EndorsedDescriptor::from_response_entry(entry, authority_pubkeys, threshold, now)
            {
                Ok(endorsed) => {
                    self.record_reputation_event(
                        from,
                        ObservationEvent::DescriptorSignatureValid,
                        now,
                    );
                    out.valid.push(entry.digest());
                    let endorsements = endorsed.valid_endorsements(authority_pubkeys);
                    if self
                        .insert_resolved(EndorsedDescriptor {
                            descriptor: endorsed.descriptor,
                            endorsements,
                        })
                        .stored()
                    {
                        out.stored += 1;
                    }
                }
                Err(e) => {
                    self.record_reputation_event(
                        from,
                        ObservationEvent::DescriptorSignatureInvalid,
                        now,
                    );
                    out.refused.push((entry.digest(), e));
                }
            }
        }
        out
    }

    /// Store a validated descriptor with its endorsements under the conflict
    /// rules of RCP-008-MUST-030: a newer descriptor of the relay replaces the
    /// one held; one with the same `timestamp` is kept or replaced by the
    /// bytewise order of `descriptor_cbor` (the smaller encoding is retained,
    /// whichever arrived first); the same descriptor adds the endorsements it
    /// brings that are not held yet; an older one is discarded. Endorsements go
    /// with the descriptor they endorse. The caller has verified the
    /// endorsements it passes (MUST-002); none is checked here.
    pub fn insert_resolved(&mut self, received: EndorsedDescriptor) -> Resolution {
        let peer_id = received.descriptor.peer_id;
        let resolution = match self.descriptors.get(&peer_id) {
            None => Resolution::New,
            Some(held) => match received.descriptor.timestamp.cmp(&held.timestamp) {
                std::cmp::Ordering::Greater => Resolution::Replaced,
                std::cmp::Ordering::Less => Resolution::Discarded,
                std::cmp::Ordering::Equal => {
                    match received
                        .descriptor
                        .descriptor_cbor()
                        .cmp(&held.descriptor_cbor())
                    {
                        std::cmp::Ordering::Less => Resolution::Replaced,
                        std::cmp::Ordering::Equal => Resolution::Same,
                        std::cmp::Ordering::Greater => Resolution::Discarded,
                    }
                }
            },
        };
        match resolution {
            Resolution::New | Resolution::Replaced => {
                self.descriptors.insert(peer_id, received.descriptor);
                self.endorsements.insert(peer_id, Vec::new());
                self.merge_endorsements(&peer_id, received.endorsements);
            }
            Resolution::Same => self.merge_endorsements(&peer_id, received.endorsements),
            Resolution::Discarded => {}
        }
        resolution
    }

    /// Add the endorsements of `incoming` whose authority is not among those
    /// held for `peer_id`.
    fn merge_endorsements(&mut self, peer_id: &PeerId, incoming: Vec<AuthorityEndorsement>) {
        let held = self.endorsements.entry(*peer_id).or_default();
        for e in incoming {
            if !held
                .iter()
                .any(|h| h.authority_pubkey == e.authority_pubkey)
            {
                held.push(e);
            }
        }
        if held.is_empty() {
            self.endorsements.remove(peer_id);
        }
    }

    /// Process a signed directory snapshot from an authority (RCP-008 §6.6,
    /// MUST-114) against the compiled-in authorities.
    ///
    /// Verifies the directory's signature, then runs RCP-008-MUST-027 on every
    /// entry with that entry's endorsements and stores the ones that pass under
    /// MUST-030; an entry that fails is dropped and the rest is used.
    pub fn handle_signed_directory(
        &mut self,
        dir: SignedDirectory,
    ) -> Result<ResponseIngest, crate::RelayError> {
        self.handle_signed_directory_with(
            dir,
            trust_roots::AUTHORITY_PUBKEYS,
            trust_roots::AUTHORITY_THRESHOLD,
            unix_now(),
        )
    }

    /// [`Self::handle_signed_directory`] against the given authorities as of `now`.
    pub fn handle_signed_directory_with(
        &mut self,
        dir: SignedDirectory,
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now: u64,
    ) -> Result<ResponseIngest, crate::RelayError> {
        dir.check(authority_pubkeys)
            .map_err(|e| crate::RelayError::CellError(e.to_string()))?;
        Ok(self.ingest_endorsed(&dir.descriptors, authority_pubkeys, threshold, now))
    }

    /// Store the entries of a bootstrap bundle (RCP-008-MUST-115) or a signed
    /// directory (MUST-114) that pass RCP-008-MUST-027 with their own
    /// endorsements, under MUST-030. The bundle's or directory's own signature
    /// is the caller's to check first. Nothing is counted against a federation
    /// peer: an authority is not one.
    pub fn ingest_endorsed(
        &mut self,
        entries: &[EndorsedDescriptor],
        authority_pubkeys: &[[u8; 32]],
        threshold: usize,
        now: u64,
    ) -> ResponseIngest {
        let mut out = ResponseIngest::default();
        for entry in entries {
            let digest = entry.descriptor.digest();
            if entry
                .verify_threshold_at(authority_pubkeys, threshold, now)
                .unwrap_or(false)
            {
                out.valid.push(digest);
                let endorsements = entry.valid_endorsements(authority_pubkeys);
                if self
                    .insert_resolved(EndorsedDescriptor {
                        descriptor: entry.descriptor.clone(),
                        endorsements,
                    })
                    .stored()
                {
                    out.stored += 1;
                }
            } else {
                out.refused
                    .push((digest, crate::authority::ResponseEntryError::Invalid));
            }
        }
        out
    }

    /// Pick a random relay weighted by RCP-008 reputation score.
    ///
    /// Complements [`Self::select_random`]: where `select_random` weights by
    /// connection health (latency + success rate), this method weights by
    /// the federation-peer trust signal defined in RCP-008 §7. Use it when
    /// the federation manager needs to pick a peer whose long-term trust
    /// matters more than its last-minute latency — e.g. initial
    /// `FederationSync` targets. BANNED and SUSPECT peers are excluded
    /// outright per MUST-034 / MUST-035. Peers without a reputation record
    /// use the initial score (0.5) so new peers get a reasonable chance.
    pub fn select_by_reputation(&self, exclude: &[PeerId]) -> Option<RelayInfo> {
        use rand::Rng;
        let mut rng = rand::thread_rng();

        let candidates: Vec<&RelayDescriptor> = self
            .descriptors
            .values()
            .filter(|d| !exclude.contains(&d.peer_id))
            .filter(|d| self.is_reputation_eligible(&d.peer_id))
            .collect();
        if candidates.is_empty() {
            return None;
        }

        let weights: Vec<f64> = candidates
            .iter()
            .map(|d| {
                self.reputation(&d.peer_id)
                    .map(|r| r.score)
                    .unwrap_or(crate::health::REPUTATION_INITIAL_SCORE)
                    * d.bandwidth_estimate.max(1) as f64
            })
            .collect();

        let total: f64 = weights.iter().sum();
        if total <= 0.0 {
            return candidates.first().map(|d| d.to_relay_info());
        }

        let mut pick: f64 = rng.r#gen::<f64>() * total;
        for (i, w) in weights.iter().enumerate() {
            pick -= w;
            if pick <= 0.0 {
                return Some(candidates[i].to_relay_info());
            }
        }
        candidates.last().map(|d| d.to_relay_info())
    }

    /// Select a relay path: 1 guard + 2 random relays, with subnet diversity.
    pub fn select_path(&mut self) -> Option<[RelayInfo; 3]> {
        self.select_path_at(unix_now(), &[])
    }

    /// As [`Self::select_path`], leaving out the relays in `avoid` (those a previous
    /// attempt failed on, RCP-004-MUST-029).
    pub fn select_path_excluding(&mut self, avoid: &[PeerId]) -> Option<[RelayInfo; 3]> {
        self.select_path_at(unix_now(), avoid)
    }

    /// Select a path as of `now` (unix seconds).
    ///
    /// Hop 1 comes from the guard set (RCP-004-MUST-045). Hops 2 and 3 are drawn at
    /// random from the other relays, never the guard and never each other
    /// (RCP-004-MUST-046). No two hops share a /16 or a /48 (RCP-004-MUST-047), and no
    /// descriptor older than 24 hours is used (RCP-004-SHOULD-002).
    pub fn select_path_at(&mut self, now: u64, avoid: &[PeerId]) -> Option<[RelayInfo; 3]> {
        use rand::seq::SliceRandom;
        let fresh = |d: &RelayDescriptor| now.saturating_sub(d.timestamp) < MAX_DESCRIPTOR_AGE_SECS;

        let guards: Vec<RelayInfo> = self
            .guard_set(now)
            .into_iter()
            .filter(|g| !avoid.contains(&g.peer_id))
            .filter(|g| self.descriptors.get(&g.peer_id).is_some_and(fresh))
            .collect();
        let guard = guards.choose(&mut rand::thread_rng())?.clone();

        let middle = self.pick_hop(&[guard.peer_id], avoid, Some(now))?;
        let exit = self.pick_hop(&[guard.peer_id, middle.peer_id], avoid, Some(now))?;

        Some([guard, middle, exit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a test descriptor with a specific /16 subnet to avoid diversity filter issues.
    fn make_test_descriptor(index: u8, bandwidth: u64) -> RelayDescriptor {
        let peer_id = PeerId([index; 32]);
        RelayDescriptor {
            peer_id,
            alg: ED25519,
            identity_key: [index; 32],
            x25519_key: [index; 32],
            // Each descriptor gets a unique /16 subnet
            addr: format!("{}.{}.0.1:9001", index, index).parse().unwrap(),
            bandwidth_class: 1,
            uptime_secs: 8 * 24 * 3600, // 8 days, qualifies as guard
            timestamp: 1000,
            signature: [0u8; 64],
            bandwidth_estimate: bandwidth,
            next_pubkey: None,
        }
    }

    #[test]
    fn test_relay_health_default_score() {
        let dir = RelayDirectory::new();
        let peer_id = PeerId([1; 32]);
        assert_eq!(dir.health_score(&peer_id), 1.0);
    }

    #[test]
    fn test_relay_health_success_updates() {
        let mut dir = RelayDirectory::new();
        let peer_id = PeerId([1; 32]);

        dir.record_success(&peer_id, 50.0, 1000);
        let health = dir.get_health(&peer_id).unwrap();
        assert_eq!(health.success_count, 1);
        assert_eq!(health.last_seen, 1000);
        assert!((health.latency_ms - 50.0).abs() < f64::EPSILON);
        assert!(health.score > 0.0 && health.score <= 1.0);

        // Second success with different latency uses EMA
        dir.record_success(&peer_id, 100.0, 2000);
        let health = dir.get_health(&peer_id).unwrap();
        assert_eq!(health.success_count, 2);
        assert_eq!(health.last_seen, 2000);
        let expected_latency = 0.7 * 50.0 + 0.3 * 100.0;
        assert!((health.latency_ms - expected_latency).abs() < f64::EPSILON);
    }

    #[test]
    fn test_relay_health_failure_decreases_score() {
        let mut dir = RelayDirectory::new();
        let peer_id = PeerId([1; 32]);

        // Record a success first to establish a baseline
        dir.record_success(&peer_id, 50.0, 1000);
        let score_before = dir.health_score(&peer_id);

        // Record failures
        dir.record_failure(&peer_id);
        let score_after = dir.health_score(&peer_id);
        let health = dir.get_health(&peer_id).unwrap();

        assert_eq!(health.failure_count, 1);
        assert!(
            score_after < score_before,
            "score should decrease after failure: {} >= {}",
            score_after,
            score_before
        );
    }

    #[test]
    fn test_relay_health_weighted_selection() {
        let mut dir = RelayDirectory::new();

        let healthy_desc = make_test_descriptor(1, 1000);
        let degraded_desc = make_test_descriptor(2, 1000);

        dir.insert(healthy_desc);
        dir.insert(degraded_desc);

        let healthy_id = PeerId([1; 32]);
        let degraded_id = PeerId([2; 32]);

        // Make relay 1 healthy
        for _ in 0..10 {
            dir.record_success(&healthy_id, 20.0, 1000);
        }

        // Make relay 2 degraded
        for _ in 0..10 {
            dir.record_failure(&degraded_id);
        }

        let mut healthy_count = 0;
        let iterations = 200;
        for _ in 0..iterations {
            if let Some(info) = dir.select_random(&[])
                && info.peer_id == healthy_id
            {
                healthy_count += 1;
            }
        }

        // Healthy relay should be selected significantly more often
        assert!(
            healthy_count > iterations / 2,
            "healthy relay selected only {healthy_count}/{iterations} times, expected majority",
        );
    }

    #[test]
    fn test_relay_health_minimum_threshold() {
        let mut dir = RelayDirectory::new();

        let good_desc = make_test_descriptor(1, 1000);
        let bad_desc = make_test_descriptor(2, 1000);

        dir.insert(good_desc);
        dir.insert(bad_desc);

        let bad_id = PeerId([2; 32]);
        let good_id = PeerId([1; 32]);

        // Make relay 2 very unhealthy (below MIN_HEALTH_SCORE)
        for _ in 0..100 {
            dir.record_failure(&bad_id);
        }
        // Record high latency too
        dir.record_success(&bad_id, 100_000.0, 1000);

        assert!(
            dir.health_score(&bad_id) < RelayDirectory::MIN_HEALTH_SCORE,
            "bad relay score {} should be below threshold {}",
            dir.health_score(&bad_id),
            RelayDirectory::MIN_HEALTH_SCORE,
        );

        // With health filtering, the good relay should always be selected
        let mut good_count = 0;
        let iterations = 50;
        for _ in 0..iterations {
            if let Some(info) = dir.select_random(&[])
                && info.peer_id == good_id
            {
                good_count += 1;
            }
        }

        assert_eq!(
            good_count, iterations,
            "good relay should be selected every time when bad relay is below threshold",
        );
    }

    /// Helper: create a properly signed descriptor for merge/gossip tests.
    fn make_signed_descriptor(
        signing_key: &ed25519_dalek::SigningKey,
        addr: std::net::SocketAddr,
        timestamp: u64,
    ) -> RelayDescriptor {
        use sha2::{Digest, Sha256};
        let pubkey = signing_key.verifying_key().to_bytes();
        let peer_id = PeerId(Sha256::digest(pubkey).into());
        RelayDirectory::create_descriptor(
            peer_id,
            pubkey,
            [0xAA; 32], // dummy x25519 key
            addr,
            1,
            8 * 24 * 3600,
            timestamp,
            signing_key,
        )
    }

    #[test]
    fn test_merge_descriptors_basic() {
        let mut dir = RelayDirectory::new();
        let our_peer_id = PeerId([0xFF; 32]);
        let now = 5000u64;

        let key1 = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let key2 = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
        let desc1 = make_signed_descriptor(&key1, "10.0.0.1:9001".parse().unwrap(), now - 100);
        let desc2 = make_signed_descriptor(&key2, "10.1.0.1:9001".parse().unwrap(), now - 200);

        let count = dir.merge_descriptors(vec![desc1, desc2], &our_peer_id, now);
        assert_eq!(count, 2, "both descriptors should be merged");
        assert_eq!(dir.len(), 2);
    }

    #[test]
    fn test_merge_descriptors_skips_own() {
        let mut dir = RelayDirectory::new();
        let now = 5000u64;

        let our_key = ed25519_dalek::SigningKey::from_bytes(&[0xAA; 32]);
        let our_desc =
            make_signed_descriptor(&our_key, "10.0.0.1:9001".parse().unwrap(), now - 100);
        let our_peer_id = our_desc.peer_id;

        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0xBB; 32]);
        let other_desc =
            make_signed_descriptor(&other_key, "10.1.0.1:9001".parse().unwrap(), now - 100);

        let count = dir.merge_descriptors(vec![our_desc, other_desc], &our_peer_id, now);
        assert_eq!(count, 1, "own descriptor should be skipped");
        assert_eq!(dir.len(), 1);
    }

    #[test]
    fn test_merge_descriptors_skips_stale() {
        let mut dir = RelayDirectory::new();
        let our_peer_id = PeerId([0xFF; 32]);
        let now = 200_000u64;

        let key1 = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        // Descriptor older than MAX_DESCRIPTOR_AGE_SECS (86400)
        let stale_desc = make_signed_descriptor(&key1, "10.0.0.1:9001".parse().unwrap(), 1000);

        let count = dir.merge_descriptors(vec![stale_desc], &our_peer_id, now);
        assert_eq!(count, 0, "stale descriptor should be rejected");
        assert_eq!(dir.len(), 0);
    }

    // -- Reputation integration (RCP-008 §7) ---------------------------------

    #[test]
    fn unknown_peer_is_reputation_neutral() {
        let dir = RelayDirectory::new();
        let peer = PeerId([0x11; 32]);
        assert!(dir.reputation(&peer).is_none());
        assert!(dir.is_reputation_eligible(&peer));
    }

    #[test]
    fn record_reputation_event_creates_entry() {
        use crate::health::ObservationEvent;
        let mut dir = RelayDirectory::new();
        let peer = PeerId([0x22; 32]);
        dir.record_reputation_event(&peer, ObservationEvent::FederationSyncSuccess, 100);
        let r = dir.reputation(&peer).expect("record created");
        assert!(r.score > crate::health::REPUTATION_INITIAL_SCORE);
    }

    #[test]
    fn banned_peer_excluded_from_weighted_select() {
        use crate::health::ObservationEvent;
        let mut dir = RelayDirectory::new();
        // Two candidates, both in distinct subnets, high uptime.
        dir.insert(make_test_descriptor(1, 1000));
        dir.insert(make_test_descriptor(2, 1000));
        // Hammer peer 1 with enough missed-heartbeat events to force BAN.
        let peer1 = PeerId([1; 32]);
        for t in 0..100u64 {
            dir.record_reputation_event(&peer1, ObservationEvent::HeartbeatMissed, t);
        }
        assert!(dir.reputation(&peer1).unwrap().is_banned());
        // 100 calls to select_random — peer1 MUST never be picked.
        for _ in 0..100 {
            let pick = dir.select_random(&[]).expect("a relay was selected");
            assert_ne!(pick.peer_id, peer1, "BANNED peer must be excluded");
        }
    }

    #[test]
    fn select_by_reputation_excludes_banned_and_uses_score_weighting() {
        use crate::health::ObservationEvent;
        let mut dir = RelayDirectory::new();
        dir.insert(make_test_descriptor(1, 1000));
        dir.insert(make_test_descriptor(2, 1000));

        // Ban peer 1.
        let peer1 = PeerId([1; 32]);
        for t in 0..100u64 {
            dir.record_reputation_event(&peer1, ObservationEvent::HeartbeatMissed, t);
        }
        // Boost peer 2.
        let peer2 = PeerId([2; 32]);
        for t in 0..100u64 {
            dir.record_reputation_event(&peer2, ObservationEvent::FederationSyncSuccess, t);
        }

        for _ in 0..50 {
            let pick = dir
                .select_by_reputation(&[])
                .expect("reputation-weighted select returns");
            assert_eq!(pick.peer_id, peer2, "only peer 2 is eligible");
        }
    }

    #[test]
    fn select_by_reputation_returns_none_when_all_banned() {
        use crate::health::ObservationEvent;
        let mut dir = RelayDirectory::new();
        dir.insert(make_test_descriptor(1, 1000));
        let peer1 = PeerId([1; 32]);
        for t in 0..100u64 {
            dir.record_reputation_event(&peer1, ObservationEvent::HeartbeatMissed, t);
        }
        assert!(dir.select_by_reputation(&[]).is_none());
    }

    // -- RCP-008-MUST-030, MUST-009, MUST-108: conflicts, endorsements, answers --

    fn endorsed_at(relay_seed: u8, addr: &str, ts: u64, authorities: &[u8]) -> EndorsedDescriptor {
        let relay = ed25519_dalek::SigningKey::from_bytes(&[relay_seed; 32]);
        let d = make_signed_descriptor(&relay, addr.parse().unwrap(), ts);
        EndorsedDescriptor {
            endorsements: authorities
                .iter()
                .map(|a| {
                    AuthorityEndorsement::sign(
                        &d,
                        &ed25519_dalek::SigningKey::from_bytes(&[*a; 32]),
                    )
                })
                .collect(),
            descriptor: d,
        }
    }

    #[test]
    fn insert_resolved_applies_the_must_030_rules() {
        let mut dir = RelayDirectory::new();
        let older = endorsed_at(7, "10.0.0.1:443", 1000, &[1]);
        let newer = endorsed_at(7, "10.0.0.2:443", 2000, &[1]);
        assert_eq!(dir.insert_resolved(older.clone()), Resolution::New);
        // Older than held: discarded, the held one and its endorsements stay.
        assert_eq!(dir.insert_resolved(newer.clone()), Resolution::Replaced);
        assert_eq!(dir.insert_resolved(older.clone()), Resolution::Discarded);
        assert_eq!(
            dir.lookup_addr(&newer.descriptor.peer_id),
            Some(newer.descriptor.addr)
        );
        assert_eq!(
            dir.endorsed(&newer.descriptor.peer_id)
                .unwrap()
                .endorsements,
            newer.endorsements
        );

        // Equal timestamps: the smaller descriptor_cbor is retained whichever arrived first.
        let x = endorsed_at(8, "10.0.0.1:443", 3000, &[1]);
        let y = endorsed_at(8, "10.0.0.9:443", 3000, &[1]);
        let (small, large) = if x.descriptor.descriptor_cbor() < y.descriptor.descriptor_cbor() {
            (x, y)
        } else {
            (y, x)
        };
        let mut first_small = RelayDirectory::new();
        assert_eq!(first_small.insert_resolved(small.clone()), Resolution::New);
        assert_eq!(
            first_small.insert_resolved(large.clone()),
            Resolution::Discarded
        );
        assert_eq!(
            first_small.lookup_addr(&small.descriptor.peer_id),
            Some(small.descriptor.addr)
        );
        let mut first_large = RelayDirectory::new();
        assert_eq!(first_large.insert_resolved(large.clone()), Resolution::New);
        assert_eq!(
            first_large.insert_resolved(small.clone()),
            Resolution::Replaced
        );
        assert_eq!(
            first_large.lookup_addr(&small.descriptor.peer_id),
            Some(small.descriptor.addr)
        );
        // The replaced descriptor's endorsements went with it.
        assert_eq!(
            first_large
                .endorsed(&small.descriptor.peer_id)
                .unwrap()
                .endorsements,
            small.endorsements
        );

        // The same descriptor again, with another authority's endorsement: merged, not stored.
        let again = endorsed_at(8, &small.descriptor.addr.to_string(), 3000, &[2]);
        assert_eq!(
            again.descriptor.descriptor_cbor(),
            small.descriptor.descriptor_cbor()
        );
        assert_eq!(first_large.insert_resolved(again.clone()), Resolution::Same);
        let held = first_large
            .endorsed(&small.descriptor.peer_id)
            .unwrap()
            .endorsements;
        assert_eq!(held.len(), 2);
        assert!(held.contains(&small.endorsements[0]) && held.contains(&again.endorsements[0]));
        // And once more with the same authority: nothing added.
        assert_eq!(first_large.insert_resolved(again), Resolution::Same);
        assert_eq!(
            first_large
                .endorsed(&small.descriptor.peer_id)
                .unwrap()
                .endorsements
                .len(),
            2
        );

        // A gossip (unendorsed) insert of a newer descriptor drops the endorsements.
        let gossip = endorsed_at(8, "10.0.0.3:443", 4000, &[]);
        assert!(first_large.handle_gossip_descriptor(gossip.descriptor.clone(), 4001));
        assert!(
            first_large
                .endorsed(&small.descriptor.peer_id)
                .unwrap()
                .endorsements
                .is_empty()
        );
    }

    #[test]
    fn response_entries_answer_only_held_endorsed_descriptors() {
        let a1 = ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes();
        let a2 = ed25519_dalek::SigningKey::from_bytes(&[2; 32])
            .verifying_key()
            .to_bytes();
        let now = 5000;
        let mut dir = RelayDirectory::new();
        let endorsed = endorsed_at(7, "10.0.0.1:443", now, &[1]);
        let two = endorsed_at(8, "10.1.0.1:443", now, &[1, 2]);
        let unendorsed = endorsed_at(9, "10.2.0.1:443", now, &[]);
        let foreign = endorsed_at(10, "10.3.0.1:443", now, &[3]);
        for e in [&endorsed, &two, &unendorsed, &foreign] {
            assert!(dir.insert_resolved(e.clone()).stored());
        }
        assert_eq!(dir.digests().len(), 4);
        let asked = [
            endorsed.descriptor.digest(),
            two.descriptor.digest(),
            unendorsed.descriptor.digest(),
            foreign.descriptor.digest(),
            [0xEE; 32],
        ];
        // Threshold 1 under {a1, a2}: the two endorsed by a1; nothing for the unknown
        // digest (MUST-009), the unendorsed or the foreign one (MUST-108).
        let got = dir.response_entries(&asked, &[a1, a2], 1, now);
        let digests: Vec<[u8; 32]> = got.iter().map(|e| e.digest()).collect();
        assert_eq!(
            digests,
            vec![endorsed.descriptor.digest(), two.descriptor.digest()]
        );
        assert_eq!(got[0].endorsements.len(), 1);
        assert_eq!(got[1].endorsements.len(), 2);
        // Threshold 2: only the one two authorities endorse.
        let got = dir.response_entries(&asked, &[a1, a2], 2, now);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].digest(), two.descriptor.digest());
        // Stale (seven days): nothing.
        assert!(
            dir.response_entries(&asked, &[a1, a2], 1, now + 8 * 86400)
                .is_empty()
        );
        // Pruning drops the endorsements with the descriptors.
        dir.prune_stale(now + 2 * 86400);
        assert_eq!(dir.len(), 0);
        assert!(dir.endorsed(&two.descriptor.peer_id).is_none());
    }
}
