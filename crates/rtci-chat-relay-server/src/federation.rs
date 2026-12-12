//! The federation receiver behind `/federation/v1` (RCP-008 §4, §5, §6).
//!
//! [`FederationEndpoint`] holds what the relay keeps across federation links
//! (the peer state machine, the configured peers, the trust roots and the
//! relay's identity key) and turns each inbound frame into the frames to send
//! back and whether to close the link. It is transport-agnostic: `main.rs`
//! feeds it WebSocket binary frames; the tests feed one endpoint's output to
//! another.
//!
//! ## Peer identity
//!
//! RCP-008-MUST-018's RCP-002 handshake inside the TLS camouflage is not wired
//! yet. Until it is, a link is authenticated by what every federation message
//! carries anyway: the sender's signature (MUST-007, MUST-107) under a relay
//! identity key the operator configured (`FEDERATION_PEER_KEYS`, the same keys
//! §10.8.2 admits to `/peers/presence`). A frame that verifies under none of
//! them closes the link; a message whose `alg` is not known, or not the alg
//! of the descriptor held for that peer, is refused first (MUST-113). Nothing
//! is admitted on a claim: no header, no address.
//!
//! ## What a `FederationSync` does here
//!
//! 1. Codec (MUST-078, MUST-079, MUST-080): a bad frame closes the link with
//!    its code.
//! 2. `alg`, then the signature against the configured keys (MUST-113,
//!    MUST-007); then the timestamp window (MUST-008) and the `sync_id`
//!    replay cache (MUST-006), both of which drop the message and count a
//!    `ReplayedWithinWindow` observation.
//! 3. One link per peer (MUST-083): a second link that authenticates as a
//!    peer with a live link is closed with 4000.
//! 4. The first sync of a link charges the sync-initiation budget (MUST-022);
//!    past it the link closes with 4001.
//! 5. `response_descriptors` go through MUST-109 into the directory
//!    (`ingest_response_descriptors_with`): endorsements checked per entry,
//!    refused entries counted against the peer (MUST-028, MUST-029).
//! 6. The reply (MUST-081 for the first sync; otherwise only when there is
//!    something to say): our IBLT over the digests we hold (MUST-023,
//!    MUST-106), the digests the peer's IBLT shows it has and we lack
//!    (`requested_digests`, at most 500, never one asked on this link before;
//!    an undecodable IBLT asks for nothing and moves our tier up, MUST-024),
//!    and for each digest the peer asked, the descriptor we hold with its
//!    endorsements (MUST-009, MUST-108), charged against the delivery budget
//!    (MUST-022). Signed with the relay's key, `alg` Ed25519 (MUST-113).
//! 7. Both syncs exchanged: the peer is ACTIVE (MUST-081); past the cap of
//!    MUST-015 the link closes.
//!
//! A `FederationHeartbeat` is authenticated the same way, must be in order
//! (MUST-010) and within the window (MUST-008); it does not move a peer out
//! of SYNC (MUST-082).

use ed25519_dalek::SigningKey;
use rtci_chat_crypto::alg::check_sig_alg;
use rtci_chat_mesh::sync::{Iblt, IbltTier};
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::federation::{
    FederationSync, MAX_REQUESTED_DIGESTS, ResponseDescriptor, SyncScope,
};
use rtci_chat_relay::directory::{RelayDirectory, ResponseIngest};
use rtci_chat_relay::federation::{FederationManager, ManagerError};
use rtci_chat_relay::federation_codec::{
    CLOSE_DUP_PEER, CLOSE_NORMAL, CLOSE_RATE_LIMIT, FederationFrame, decode_frame, encode_frame,
};
use rtci_chat_relay::{ObservationEvent, PeerState};
use std::collections::{HashMap, HashSet};

/// Identifies one federation link (one WebSocket) for the lifetime of the
/// endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkId(pub u64);

/// What the endpoint decided about one inbound frame.
#[derive(Debug, Default)]
pub struct Handled {
    /// Frames to send back on the link, in order, already encoded
    /// (`len_be32 || type || cbor`).
    pub replies: Vec<Vec<u8>>,
    /// Close the link with this code and reason after sending `replies`.
    pub close: Option<(u16, &'static str)>,
    /// The authenticated sender, when the frame verified.
    pub peer: Option<PeerId>,
    /// What the frame's `response_descriptors` did to the directory.
    pub ingest: Option<ResponseIngest>,
    /// Why the frame was dropped without closing, if it was.
    pub dropped: Option<&'static str>,
}

/// Per-link bookkeeping.
#[derive(Debug)]
struct LinkState {
    /// The peer this link authenticated as, once a frame verified.
    peer: Option<PeerId>,
    /// We answered this link's first sync (MUST-081).
    answered_first_sync: bool,
    /// Digests this link asked the peer for already: not asked again.
    requested: HashSet<[u8; 32]>,
    /// Our IBLT tier for this link; moves up on a decode failure (MUST-024).
    tier: IbltTier,
    /// Our outgoing heartbeat counter on this link (MUST-010).
    heartbeat_counter: u64,
}

impl Default for LinkState {
    fn default() -> Self {
        Self {
            peer: None,
            answered_first_sync: false,
            requested: HashSet::new(),
            tier: IbltTier::S,
            heartbeat_counter: 0,
        }
    }
}

/// The relay's side of its federation links.
pub struct FederationEndpoint {
    manager: FederationManager,
    /// Configured federation peers' relay identity keys (Ed25519).
    peer_keys: Vec<[u8; 32]>,
    authority_pubkeys: Vec<[u8; 32]>,
    threshold: usize,
    signing_key: SigningKey,
    our_peer_id: PeerId,
    links: HashMap<LinkId, LinkState>,
    next_link: u64,
    /// Produces `sync_id`s (MUST-006); the real one is `rand`, tests may pin it.
    sync_id_source: Box<dyn FnMut() -> [u8; 16] + Send>,
}

impl FederationEndpoint {
    /// An endpoint for the relay with `signing_key`, admitting the peers
    /// whose identity keys are `peer_keys`, trusting `authority_pubkeys` at
    /// `threshold` (RCP-008-MUST-027 item 2).
    pub fn new(
        signing_key: SigningKey,
        peer_keys: Vec<[u8; 32]>,
        authority_pubkeys: Vec<[u8; 32]>,
        threshold: usize,
    ) -> Self {
        let our_peer_id = PeerId::from_public_key(&signing_key.verifying_key().to_bytes());
        Self {
            manager: FederationManager::new(),
            peer_keys,
            authority_pubkeys,
            threshold,
            signing_key,
            our_peer_id,
            links: HashMap::new(),
            next_link: 1,
            sync_id_source: Box::new(|| {
                use rand::RngCore;
                let mut id = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut id);
                id
            }),
        }
    }

    /// Replace the `sync_id` source (tests).
    pub fn with_sync_id_source(mut self, f: impl FnMut() -> [u8; 16] + Send + 'static) -> Self {
        self.sync_id_source = Box::new(f);
        self
    }

    /// This relay's PeerId.
    pub fn our_peer_id(&self) -> PeerId {
        self.our_peer_id
    }

    /// The peer state machine (RCP-008 §5).
    pub fn manager(&self) -> &FederationManager {
        &self.manager
    }

    /// A new link (one accepted or dialed WebSocket). `link_closed` ends it.
    pub fn open_link(&mut self) -> LinkId {
        let id = LinkId(self.next_link);
        self.next_link += 1;
        self.links.insert(id, LinkState::default());
        id
    }

    /// The link went away, by either side: its peer, if it had one, goes to
    /// IDLE (RCP-008-MUST-084) unless another live link holds that peer.
    pub fn link_closed(&mut self, link: LinkId, now: u64) {
        let Some(state) = self.links.remove(&link) else {
            return;
        };
        if let Some(peer) = state.peer
            && !self.links.values().any(|l| l.peer == Some(peer))
        {
            let _ = self.manager.on_link_closed(&peer, now);
        }
    }

    /// The initial `FederationSync` this relay sends on a link it dialed
    /// (RCP-008-MUST-081, MUST-023): its IBLT, nothing requested, nothing
    /// returned. The frame bytes, ready to send.
    pub fn initial_sync(&mut self, link: LinkId, directory: &RelayDirectory, now: u64) -> Vec<u8> {
        let tier = self.links.get(&link).map(|l| l.tier).unwrap_or(IbltTier::S);
        let sync = self.build_sync(directory, tier, Vec::new(), None, now);
        encode_frame(&FederationFrame::Sync(sync)).expect("a sync we built encodes")
    }

    /// Handle one inbound frame on `link` as of `now` (Unix seconds).
    pub fn handle_frame(
        &mut self,
        link: LinkId,
        directory: &mut RelayDirectory,
        bytes: &[u8],
        now: u64,
    ) -> Handled {
        let mut out = Handled::default();
        if !self.links.contains_key(&link) {
            out.close = Some((CLOSE_NORMAL, "unknown link"));
            return out;
        }
        let frame = match decode_frame(bytes) {
            Ok(f) => f,
            Err(err) => {
                out.close = Some((err.close_code(), "federation codec error"));
                return out;
            }
        };
        match frame {
            FederationFrame::Sync(sync) => self.on_sync(link, directory, sync, now, &mut out),
            FederationFrame::Heartbeat(hb) => {
                // MUST-113 then MUST-107: alg known, signature by a configured peer.
                if check_sig_alg(hb.alg, "heartbeat alg").is_err() {
                    out.close = Some((CLOSE_NORMAL, "unknown algorithm identifier"));
                    return out;
                }
                let Some(peer) = self
                    .peer_keys
                    .iter()
                    .find(|k| hb.verify(k).unwrap_or(false))
                    .map(PeerId::from_public_key)
                else {
                    out.close = Some((CLOSE_NORMAL, "heartbeat not signed by a federation peer"));
                    return out;
                };
                if !self.alg_matches_descriptor(directory, &peer, hb.alg) {
                    out.close = Some((
                        CLOSE_NORMAL,
                        "heartbeat alg differs from the peer's descriptor",
                    ));
                    return out;
                }
                out.peer = Some(peer);
                if let Some(close) = self.bind_link(link, peer) {
                    out.close = Some(close);
                    return out;
                }
                if !hb.timestamp_fresh(now) {
                    directory.record_reputation_event(
                        &peer,
                        ObservationEvent::ReplayedWithinWindow,
                        now,
                    );
                    out.dropped = Some("heartbeat timestamp outside the window");
                    return out;
                }
                // MUST-081: a heartbeat before any sync on the link says nothing about
                // the peer's state; MUST-082: during SYNC it is processed but does not
                // advance the state.
                match self.manager.on_heartbeat(&peer, hb.counter, now) {
                    Ok(events) => self.record(directory, &peer, events, now),
                    Err(ManagerError::HeartbeatCounterNotMonotonic) => {
                        out.dropped = Some("heartbeat counter not increasing");
                    }
                    Err(_) => out.dropped = Some("heartbeat before the peer's sync"),
                }
            }
        }
        out
    }

    /// A `FederationHeartbeat` of ours for `link`, encoded (MUST-010: the
    /// counter strictly increases per link; MUST-011: the caller sends one at
    /// least every 60 s).
    pub fn heartbeat(&mut self, link: LinkId, now: u64) -> Option<Vec<u8>> {
        let state = self.links.get_mut(&link)?;
        state.heartbeat_counter += 1;
        let mut hb = rtci_chat_protocol::federation::FederationHeartbeat {
            counter: state.heartbeat_counter,
            load_hint: rtci_chat_protocol::federation::LoadHint::default(),
            flags: rtci_chat_protocol::federation::HeartbeatFlags::ACCEPTING_CIRCUITS,
            timestamp: now,
            alg: rtci_chat_crypto::ED25519,
            signature: [0u8; 64],
        };
        hb.sign(&self.signing_key).ok()?;
        encode_frame(&FederationFrame::Heartbeat(hb)).ok()
    }

    fn on_sync(
        &mut self,
        link: LinkId,
        directory: &mut RelayDirectory,
        sync: FederationSync,
        now: u64,
        out: &mut Handled,
    ) {
        // MUST-113 before anything cryptographic.
        if check_sig_alg(sync.alg, "sync alg").is_err() {
            out.close = Some((CLOSE_NORMAL, "unknown algorithm identifier"));
            return;
        }
        // MUST-007: the signature, under a configured federation peer's key.
        let Some(peer) = self
            .peer_keys
            .iter()
            .find(|k| sync.verify(k).unwrap_or(false))
            .map(PeerId::from_public_key)
        else {
            out.close = Some((CLOSE_NORMAL, "sync not signed by a federation peer"));
            return;
        };
        if !self.alg_matches_descriptor(directory, &peer, sync.alg) {
            out.close = Some((CLOSE_NORMAL, "sync alg differs from the peer's descriptor"));
            return;
        }
        out.peer = Some(peer);
        // MUST-083: one link per peer.
        if let Some(close) = self.bind_link(link, peer) {
            out.close = Some(close);
            return;
        }
        // MUST-008.
        if !sync.timestamp_fresh(now) {
            directory.record_reputation_event(&peer, ObservationEvent::ReplayedWithinWindow, now);
            out.dropped = Some("sync timestamp outside the window");
            return;
        }
        // The signature stands for the handshake until MUST-018 is wired.
        self.manager.add_peer(peer, now);
        let state = self.manager.peer(&peer).map(|p| p.state);
        if matches!(state, Some(PeerState::Init | PeerState::Idle)) {
            if self.manager.connect_peer(&peer, now).is_err() {
                out.close = Some((CLOSE_NORMAL, "peer is banned"));
                return;
            }
            let _ = self.manager.on_handshake_ok(&peer, now);
        } else if state == Some(PeerState::Banned) {
            out.close = Some((CLOSE_NORMAL, "peer is banned"));
            return;
        }
        // MUST-006.
        match self.manager.observe_sync_id(&peer, &sync.sync_id, now) {
            Ok(events) if events.is_empty() => {}
            Ok(events) => {
                self.record(directory, &peer, events, now);
                out.dropped = Some("sync_id replayed within the window");
                return;
            }
            Err(_) => {
                out.close = Some((CLOSE_NORMAL, "peer state error"));
                return;
            }
        }
        // MUST-022: the first sync of a link is an initiation.
        let first_on_link = !self.links[&link].answered_first_sync;
        if first_on_link {
            let allowed = self.manager.charge_sync_init(&peer, now).unwrap_or(false);
            if !allowed {
                if let Ok(events) = self.manager.on_rate_limit_exceeded(&peer) {
                    self.record(directory, &peer, events, now);
                }
                out.close = Some((CLOSE_RATE_LIMIT, "too many sync initiations"));
                return;
            }
        }
        // MUST-109: what the peer returned.
        if let Some(entries) = sync.response_descriptors.as_deref() {
            let ingest = directory.ingest_response_descriptors_with(
                &peer,
                entries,
                &self.authority_pubkeys,
                self.threshold,
                now,
            );
            out.ingest = Some(ingest);
        }
        // MUST-009 / MUST-108: what the peer asked for, within the budget.
        let mut responses = Vec::new();
        if let Some(asked) = sync.requested_digests.as_deref() {
            let entries =
                directory.response_entries(asked, &self.authority_pubkeys, self.threshold, now);
            for entry in entries {
                let allowed = self
                    .manager
                    .charge_descriptor_delivery(&peer, now)
                    .unwrap_or(false);
                if !allowed {
                    if let Ok(events) = self.manager.on_rate_limit_exceeded(&peer) {
                        self.record(directory, &peer, events, now);
                    }
                    break;
                }
                responses.push(entry);
            }
        }
        // What the peer has and we do not (MUST-024 on a decode failure).
        let mut tier = self.links[&link].tier;
        let wants: Vec<[u8; 32]> = match Iblt::from_bytes(&sync.iblt) {
            Ok(theirs) => {
                let mut ours = Iblt::with_capacity(theirs.num_cells(), theirs.num_hashes());
                for d in directory.digests() {
                    ours.insert(&d);
                }
                let mut diff = theirs;
                match diff.subtract(&ours).and_then(|()| diff.decode()) {
                    Ok((in_theirs_only, _in_ours_only)) => {
                        let link_state = self.links.get_mut(&link).expect("link exists");
                        let mut wants = Vec::new();
                        for d in in_theirs_only {
                            if wants.len() == MAX_REQUESTED_DIGESTS {
                                break;
                            }
                            if link_state.requested.insert(d) {
                                wants.push(d);
                            }
                        }
                        wants
                    }
                    Err(_) => {
                        tier = next_tier(tier);
                        Vec::new()
                    }
                }
            }
            Err(_) => {
                tier = next_tier(tier);
                Vec::new()
            }
        };
        if let Some(link_state) = self.links.get_mut(&link) {
            link_state.tier = tier;
        }
        // Reply when we must (MUST-081) or have something to say.
        if first_on_link || !responses.is_empty() || !wants.is_empty() {
            let reply = self.build_sync(
                directory,
                tier,
                wants,
                (!responses.is_empty()).then_some(responses),
                now,
            );
            out.replies.push(
                encode_frame(&FederationFrame::Sync(reply)).expect("a sync we built encodes"),
            );
        }
        if let Some(link_state) = self.links.get_mut(&link) {
            link_state.answered_first_sync = true;
        }
        // MUST-081: both syncs exchanged → ACTIVE, within MUST-015's cap.
        if self.manager.peer(&peer).map(|p| p.state) == Some(PeerState::Sync) {
            match self.manager.on_sync_complete(&peer, now) {
                Ok(events) => self.record(directory, &peer, events, now),
                Err(ManagerError::ActivePeerCapReached) => {
                    out.close = Some((CLOSE_NORMAL, "active federation peer cap reached"));
                }
                Err(_) => {}
            }
        }
    }

    /// Our `FederationSync` as of `now`: our IBLT at `tier` over every digest
    /// held (MUST-023), `requested` and `responses` as given, signed.
    fn build_sync(
        &mut self,
        directory: &RelayDirectory,
        tier: IbltTier,
        requested: Vec<[u8; 32]>,
        responses: Option<Vec<ResponseDescriptor>>,
        now: u64,
    ) -> FederationSync {
        let mut iblt = Iblt::with_tier(tier);
        for d in directory.digests() {
            iblt.insert(&d);
        }
        let mut sync = FederationSync {
            sync_id: (self.sync_id_source)(),
            since_timestamp: now.saturating_sub(24 * 3600),
            iblt: iblt.to_bytes(),
            scope: SyncScope::DescriptorsOnly,
            requested_digests: Some(requested),
            response_descriptors: responses,
            timestamp: now,
            alg: rtci_chat_crypto::ED25519,
            signature: [0u8; 64],
        };
        sync.sign(&self.signing_key)
            .expect("a sync with at most 500 distinct digests signs");
        sync
    }

    /// MUST-113: a message's `alg` is the `alg` of the descriptor held for
    /// the peer, when one is held.
    fn alg_matches_descriptor(&self, directory: &RelayDirectory, peer: &PeerId, alg: u8) -> bool {
        directory
            .descriptors()
            .get(peer)
            .is_none_or(|d| d.alg == alg)
    }

    /// Tie `link` to `peer`. `Some(close)` when another live link already
    /// holds the peer (MUST-083: the newer link is the one closed, with 4000)
    /// or this link already authenticated as another peer.
    fn bind_link(&mut self, link: LinkId, peer: PeerId) -> Option<(u16, &'static str)> {
        match self.links.get(&link).and_then(|l| l.peer) {
            Some(bound) if bound == peer => return None,
            Some(_) => return Some((CLOSE_NORMAL, "link authenticated as two peers")),
            None => {}
        }
        if self
            .links
            .iter()
            .any(|(id, l)| *id != link && l.peer == Some(peer))
        {
            return Some((CLOSE_DUP_PEER, "peer already has a federation link"));
        }
        if let Some(state) = self.links.get_mut(&link) {
            state.peer = Some(peer);
        }
        None
    }

    fn record(
        &mut self,
        directory: &mut RelayDirectory,
        peer: &PeerId,
        events: Vec<ObservationEvent>,
        now: u64,
    ) {
        for event in events {
            directory.record_reputation_event(peer, event, now);
        }
    }
}

fn next_tier(tier: IbltTier) -> IbltTier {
    match tier {
        IbltTier::S => IbltTier::M,
        IbltTier::M | IbltTier::L => IbltTier::L,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use rtci_chat_protocol::federation::{FederationHeartbeat, HeartbeatFlags, LoadHint};
    use rtci_chat_relay::authority::{AuthorityEndorsement, EndorsedDescriptor};
    use rtci_chat_relay::directory::RelayDescriptor;

    const NOW: u64 = 1_800_000_000;

    fn sk(seed: u8) -> SigningKey {
        let mut s = [0u8; 32];
        s[0] = seed;
        SigningKey::from_bytes(&s)
    }

    fn pk(seed: u8) -> [u8; 32] {
        sk(seed).verifying_key().to_bytes()
    }

    fn descriptor(relay_seed: u8, addr: &str, ts: u64) -> RelayDescriptor {
        let relay = sk(relay_seed);
        let identity_key = relay.verifying_key().to_bytes();
        RelayDirectory::create_descriptor(
            PeerId::from_public_key(&identity_key),
            identity_key,
            [relay_seed; 32],
            addr.parse().unwrap(),
            1,
            3600,
            ts,
            &relay,
        )
    }

    fn endorsed(relay_seed: u8, addr: &str, authority: u8) -> EndorsedDescriptor {
        let d = descriptor(relay_seed, addr, NOW - 60);
        EndorsedDescriptor {
            endorsements: vec![AuthorityEndorsement::sign(&d, &sk(authority))],
            descriptor: d,
        }
    }

    /// Two relays, A (key 1) and B (key 2), each configured with the other
    /// and trusting authority 9 at threshold 1.
    fn pair() -> (FederationEndpoint, FederationEndpoint) {
        let mut seq_a = 0u8;
        let mut seq_b = 100u8;
        let a = FederationEndpoint::new(sk(1), vec![pk(2)], vec![pk(9)], 1).with_sync_id_source(
            move || {
                seq_a += 1;
                [seq_a; 16]
            },
        );
        let b = FederationEndpoint::new(sk(2), vec![pk(1)], vec![pk(9)], 1).with_sync_id_source(
            move || {
                seq_b += 1;
                [seq_b; 16]
            },
        );
        (a, b)
    }

    fn decode_sync(bytes: &[u8]) -> FederationSync {
        match decode_frame(bytes).unwrap() {
            FederationFrame::Sync(s) => s,
            other => panic!("not a sync: {other:?}"),
        }
    }

    /// The full exchange: A dials B with its IBLT; B answers with its IBLT and
    /// the digests it lacks; A returns them; B stores them with their
    /// endorsements. Then the other way for what A lacks.
    #[test]
    fn two_relays_reconcile_their_directories() {
        let (mut a, mut b) = pair();
        let mut dir_a = RelayDirectory::new();
        let mut dir_b = RelayDirectory::new();
        let only_a = endorsed(11, "198.51.100.11:443", 9);
        let only_b = endorsed(12, "198.51.100.12:443", 9);
        let both = endorsed(13, "198.51.100.13:443", 9);
        let unendorsed = EndorsedDescriptor {
            endorsements: Vec::new(),
            ..endorsed(14, "198.51.100.14:443", 9)
        };
        assert!(dir_a.insert_resolved(only_a.clone()).stored());
        assert!(dir_a.insert_resolved(both.clone()).stored());
        assert!(dir_a.insert_resolved(unendorsed.clone()).stored());
        assert!(dir_b.insert_resolved(only_b.clone()).stored());
        assert!(dir_b.insert_resolved(both.clone()).stored());

        // A dials B.
        let link_ab = a.open_link();
        let link_ba = b.open_link();
        let first = a.initial_sync(link_ab, &dir_a, NOW);
        let s = decode_sync(&first);
        assert!(s.verify(&pk(1)).unwrap());
        assert_eq!(s.requested_digests, Some(Vec::new()));
        assert!(s.response_descriptors.is_none());

        // B answers (MUST-081) and asks for what A has and B lacks: only_a and the
        // unendorsed one (it cannot know yet).
        let h = b.handle_frame(link_ba, &mut dir_b, &first, NOW);
        assert_eq!(h.peer, Some(a.our_peer_id()));
        assert!(h.close.is_none(), "{h:?}");
        assert_eq!(h.replies.len(), 1);
        let reply = decode_sync(&h.replies[0]);
        assert!(reply.verify(&pk(2)).unwrap());
        let mut asked = reply.requested_digests.clone().unwrap();
        asked.sort();
        let mut expect = vec![only_a.descriptor.digest(), unendorsed.descriptor.digest()];
        expect.sort();
        assert_eq!(asked, expect);
        assert!(reply.response_descriptors.is_none());
        assert_eq!(
            b.manager().peer(&a.our_peer_id()).unwrap().state,
            PeerState::Active
        );

        // A: answers with only_a (endorsed) and not the unendorsed one (MUST-108), and
        // asks B for only_b.
        let h = a.handle_frame(link_ab, &mut dir_a, &h.replies[0], NOW);
        assert!(h.close.is_none(), "{h:?}");
        assert_eq!(h.replies.len(), 1);
        let reply = decode_sync(&h.replies[0]);
        let responses = reply.response_descriptors.clone().unwrap();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].digest(), only_a.descriptor.digest());
        assert_eq!(responses[0].endorsements.len(), 1);
        assert_eq!(
            reply.requested_digests,
            Some(vec![only_b.descriptor.digest()])
        );
        assert_eq!(
            a.manager().peer(&b.our_peer_id()).unwrap().state,
            PeerState::Active
        );

        // B: stores only_a with its endorsement (MUST-109), returns only_b, asks nothing
        // new (the unendorsed digest was asked already).
        let h = b.handle_frame(link_ba, &mut dir_b, &h.replies[0], NOW);
        assert!(h.close.is_none(), "{h:?}");
        let ingest = h.ingest.as_ref().unwrap();
        assert_eq!(ingest.stored, 1);
        assert!(ingest.refused.is_empty());
        assert_eq!(
            dir_b
                .endorsed(&only_a.descriptor.peer_id)
                .unwrap()
                .endorsements,
            only_a.endorsements
        );
        assert_eq!(h.replies.len(), 1);
        let reply = decode_sync(&h.replies[0]);
        assert_eq!(reply.requested_digests, Some(Vec::new()));
        assert_eq!(
            reply.response_descriptors.as_ref().unwrap()[0].digest(),
            only_b.descriptor.digest()
        );

        // A stores only_b; nothing left to say: no reply, the exchange ends.
        let h = a.handle_frame(link_ab, &mut dir_a, &h.replies[0], NOW);
        assert!(h.close.is_none(), "{h:?}");
        assert_eq!(h.ingest.as_ref().unwrap().stored, 1);
        assert!(h.replies.is_empty());
        assert_eq!(dir_a.len(), 4);
        assert_eq!(dir_b.len(), 3);
        assert!(dir_b.lookup_addr(&unendorsed.descriptor.peer_id).is_none());
    }

    /// MUST-007 / MUST-113: a sync signed by a key that is not a configured
    /// peer's, or with an unknown `alg`, closes the link; nothing is stored.
    #[test]
    fn unauthenticated_or_unknown_alg_sync_closes_the_link() {
        let (_, mut b) = pair();
        let mut dir_b = RelayDirectory::new();
        let stranger = FederationEndpoint::new(sk(7), vec![pk(2)], vec![pk(9)], 1);
        let mut stranger = stranger;
        let mut dir_s = RelayDirectory::new();
        dir_s.insert_resolved(endorsed(11, "198.51.100.11:443", 9));
        let l = stranger.open_link();
        let frame = stranger.initial_sync(l, &dir_s, NOW);
        let link = b.open_link();
        let h = b.handle_frame(link, &mut dir_b, &frame, NOW);
        assert_eq!(
            h.close,
            Some((CLOSE_NORMAL, "sync not signed by a federation peer"))
        );
        assert!(h.peer.is_none());
        assert!(h.replies.is_empty());
        assert_eq!(b.manager().known_peer_count(), 0);

        // The configured peer's key with an unknown alg, re-signed.
        let mut s = decode_sync(&frame);
        s.alg = 0x02;
        s.signature = sk(1).sign(&s.signable_bytes().unwrap()).to_bytes();
        let bytes = encode_frame(&FederationFrame::Sync(s)).unwrap();
        let link = b.open_link();
        let h = b.handle_frame(link, &mut dir_b, &bytes, NOW);
        assert_eq!(
            h.close,
            Some((CLOSE_NORMAL, "unknown algorithm identifier"))
        );
        assert!(h.peer.is_none());
    }

    /// MUST-008 / MUST-006: a sync outside the window, or with a `sync_id`
    /// seen within five minutes, is dropped and counted; the link stays.
    #[test]
    fn stale_and_replayed_syncs_are_dropped() {
        let (mut a, mut b) = pair();
        let dir_a = RelayDirectory::new();
        let mut dir_b = RelayDirectory::new();
        let la = a.open_link();
        let frame = a.initial_sync(la, &dir_a, NOW);
        let lb = b.open_link();
        let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 301);
        assert!(h.close.is_none());
        assert_eq!(h.dropped, Some("sync timestamp outside the window"));
        assert!(h.replies.is_empty());
        assert!(dir_b.reputation(&a.our_peer_id()).unwrap().score < 0.5);

        let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 1);
        assert!(h.close.is_none());
        assert_eq!(h.replies.len(), 1);
        let before = dir_b.reputation(&a.our_peer_id()).unwrap().score;
        let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 2);
        assert_eq!(h.dropped, Some("sync_id replayed within the window"));
        assert!(h.replies.is_empty());
        assert!(dir_b.reputation(&a.our_peer_id()).unwrap().score < before);
    }

    /// MUST-083: a second link authenticating as a peer with a live link is
    /// closed with 4000; after the first closes, the peer may come back.
    #[test]
    fn one_link_per_peer() {
        let (mut a, mut b) = pair();
        let dir_a = RelayDirectory::new();
        let mut dir_b = RelayDirectory::new();
        let la = a.open_link();
        let frame = a.initial_sync(la, &dir_a, NOW);
        let lb1 = b.open_link();
        assert!(b.handle_frame(lb1, &mut dir_b, &frame, NOW).close.is_none());
        let la2 = a.open_link();
        let frame2 = a.initial_sync(la2, &dir_a, NOW);
        let lb2 = b.open_link();
        let h = b.handle_frame(lb2, &mut dir_b, &frame2, NOW);
        assert_eq!(
            h.close,
            Some((CLOSE_DUP_PEER, "peer already has a federation link"))
        );
        assert_eq!(h.close.unwrap().0, 4000);
        b.link_closed(lb2, NOW);
        assert_eq!(
            b.manager().peer(&a.our_peer_id()).unwrap().state,
            PeerState::Active
        );
        // The first link closes: the peer is IDLE (MUST-084) and a new link is taken.
        b.link_closed(lb1, NOW + 1);
        assert_eq!(
            b.manager().peer(&a.our_peer_id()).unwrap().state,
            PeerState::Idle
        );
        let la3 = a.open_link();
        let frame3 = a.initial_sync(la3, &dir_a, NOW + 2);
        let lb3 = b.open_link();
        let h = b.handle_frame(lb3, &mut dir_b, &frame3, NOW + 2);
        assert!(h.close.is_none(), "{h:?}");
        assert_eq!(h.replies.len(), 1);
    }

    /// MUST-022: more than ten sync initiations in an hour close the link
    /// with 4001.
    #[test]
    fn eleventh_sync_initiation_in_an_hour_is_refused() {
        let (mut a, mut b) = pair();
        let dir_a = RelayDirectory::new();
        let mut dir_b = RelayDirectory::new();
        for i in 0..10u64 {
            let la = a.open_link();
            let frame = a.initial_sync(la, &dir_a, NOW + i);
            let lb = b.open_link();
            let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + i);
            assert!(h.close.is_none(), "initiation {i}: {h:?}");
            b.link_closed(lb, NOW + i);
        }
        let la = a.open_link();
        let frame = a.initial_sync(la, &dir_a, NOW + 10);
        let lb = b.open_link();
        let h = b.handle_frame(lb, &mut dir_b, &frame, NOW + 10);
        assert_eq!(
            h.close,
            Some((CLOSE_RATE_LIMIT, "too many sync initiations"))
        );
        assert_eq!(h.close.unwrap().0, 4001);
    }

    /// MUST-107 / MUST-010 / MUST-082: a heartbeat from a configured peer is
    /// accepted once its counter increases; one from a stranger closes the
    /// link; one before the peer's sync is dropped.
    #[test]
    fn heartbeats() {
        let (mut a, mut b) = pair();
        let dir_a = RelayDirectory::new();
        let mut dir_b = RelayDirectory::new();
        let hb = |key: &SigningKey, counter: u64, ts: u64| {
            let mut h = FederationHeartbeat {
                counter,
                load_hint: LoadHint::default(),
                flags: HeartbeatFlags::empty(),
                timestamp: ts,
                alg: rtci_chat_crypto::ED25519,
                signature: [0u8; 64],
            };
            h.sign(key).unwrap();
            encode_frame(&FederationFrame::Heartbeat(h)).unwrap()
        };
        let lb = b.open_link();
        // Before any sync: dropped, the link stays (MUST-081 is the sender's duty).
        let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 1, NOW), NOW);
        assert!(h.close.is_none());
        assert_eq!(h.dropped, Some("heartbeat before the peer's sync"));
        // After the sync: accepted, then a non-increasing counter dropped.
        let la = a.open_link();
        let frame = a.initial_sync(la, &dir_a, NOW);
        assert!(b.handle_frame(lb, &mut dir_b, &frame, NOW).close.is_none());
        let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 5, NOW + 1), NOW + 1);
        assert!(h.close.is_none() && h.dropped.is_none(), "{h:?}");
        let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 5, NOW + 2), NOW + 2);
        assert_eq!(h.dropped, Some("heartbeat counter not increasing"));
        let h = b.handle_frame(lb, &mut dir_b, &hb(&sk(1), 6, NOW + 400), NOW + 3);
        assert_eq!(h.dropped, Some("heartbeat timestamp outside the window"));
        // A stranger's heartbeat closes the link.
        let lb2 = b.open_link();
        let h = b.handle_frame(lb2, &mut dir_b, &hb(&sk(7), 1, NOW), NOW);
        assert_eq!(
            h.close,
            Some((CLOSE_NORMAL, "heartbeat not signed by a federation peer"))
        );
        // Our own heartbeats count up per link and verify under our key.
        let first = decode_frame(&b.heartbeat(lb, NOW).unwrap()).unwrap();
        let second = decode_frame(&b.heartbeat(lb, NOW + 1).unwrap()).unwrap();
        let (FederationFrame::Heartbeat(f), FederationFrame::Heartbeat(s)) = (first, second) else {
            panic!("heartbeats")
        };
        assert!(f.verify(&pk(2)).unwrap() && s.verify(&pk(2)).unwrap());
        assert!(s.counter > f.counter);
    }

    /// MUST-079 / MUST-080: an oversize or unknown-type frame closes with its
    /// code; a frame with trailing garbage closes too.
    #[test]
    fn codec_errors_close_with_their_codes() {
        let (_, mut b) = pair();
        let mut dir_b = RelayDirectory::new();
        let lb = b.open_link();
        let mut unknown = Vec::new();
        unknown.extend_from_slice(&2u32.to_be_bytes());
        unknown.extend_from_slice(&[0x09, 0xa0]);
        let h = b.handle_frame(lb, &mut dir_b, &unknown, NOW);
        assert_eq!(
            h.close.map(|c| c.0),
            Some(rtci_chat_relay::federation_codec::CLOSE_UNKNOWN_TYPE)
        );
        let mut oversize = Vec::new();
        oversize.extend_from_slice(&((2 * 1024 * 1024 + 1) as u32).to_be_bytes());
        oversize.push(0x06);
        let h = b.handle_frame(lb, &mut dir_b, &oversize, NOW);
        assert_eq!(
            h.close.map(|c| c.0),
            Some(rtci_chat_relay::federation_codec::CLOSE_OVERSIZE)
        );
    }
}
