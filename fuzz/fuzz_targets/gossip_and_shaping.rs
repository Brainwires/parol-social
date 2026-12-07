//! PNP-005 gossip (envelopes, relay descriptors, peer announcements) and the PNP-006 traffic
//! profile a peer proposes. No panic on any input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use parolnet_protocol::gossip::{GossipEnvelope, PeerAnnouncement, RelayDescriptorGossip};
use parolnet_protocol::shaping::TrafficProfile;

fuzz_target!(|data: &[u8]| {
    let _ = GossipEnvelope::from_cbor(data);
    let _ = GossipEnvelope::decode_unvalidated(data);
    let _ = RelayDescriptorGossip::from_cbor(data);
    let _ = PeerAnnouncement::from_cbor(data);
    let _ = TrafficProfile::from_cbor(data);
});
