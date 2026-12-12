//! Envelopes from a device not (yet) on the contact's list (RCP-014 §5.5, MUST-026).
//!
//! Where no `identity` frame precedes an envelope, a receiver that does not have the sending
//! device on its list of the contact holds the envelope, asks for the list, and processes the
//! envelope only once a list that names the device is accepted. Held envelopes are dropped
//! after 60 seconds; at most 16 are held per contact and 64 in all.

use std::collections::VecDeque;

use rtci_chat_protocol::address::PeerId;

use crate::session::{DeviceId, SessionKey};

/// How long an envelope from an unknown device is held (RCP-014-MUST-026).
pub const HOLD_SECS: u64 = 60;
/// At most this many held envelopes per contact (RCP-014-MUST-026).
pub const HOLD_PER_CONTACT: usize = 16;
/// At most this many held envelopes in all (RCP-014-MUST-026).
pub const HOLD_TOTAL: usize = 64;

struct Held {
    from: SessionKey,
    envelope: Vec<u8>,
    held_at: u64,
}

/// The held envelopes, oldest first.
#[derive(Default)]
pub struct HeldEnvelopes {
    entries: VecDeque<Held>,
}

impl HeldEnvelopes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `envelope` from `from` at `now_secs`. Returns `false` (and holds nothing) when
    /// the contact's 16 or the total 64 are full after expiry; the envelope is then dropped.
    pub fn hold(&mut self, from: SessionKey, envelope: Vec<u8>, now_secs: u64) -> bool {
        self.expire(now_secs);
        let per_contact = self
            .entries
            .iter()
            .filter(|h| h.from.peer_id == from.peer_id)
            .count();
        if per_contact >= HOLD_PER_CONTACT || self.entries.len() >= HOLD_TOTAL {
            return false;
        }
        self.entries.push_back(Held {
            from,
            envelope,
            held_at: now_secs,
        });
        true
    }

    /// Drop every envelope held for 60 seconds or more. Returns how many were dropped.
    pub fn expire(&mut self, now_secs: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|h| now_secs.saturating_sub(h.held_at) < HOLD_SECS);
        before - self.entries.len()
    }

    /// Take the envelopes held from the devices of `peer_id` that `named` says are now on the
    /// list, oldest first, as `(from, envelope)`.
    pub fn release(
        &mut self,
        peer_id: &PeerId,
        named: impl Fn(&DeviceId) -> bool,
    ) -> Vec<(SessionKey, Vec<u8>)> {
        let mut out = Vec::new();
        let mut kept = VecDeque::with_capacity(self.entries.len());
        for h in self.entries.drain(..) {
            let release = h.from.peer_id == *peer_id && h.from.device_id.is_some_and(|d| named(&d));
            if release {
                out.push((h.from, h.envelope));
            } else {
                kept.push_back(h);
            }
        }
        self.entries = kept;
        out
    }

    /// Drop everything held from `peer_id` (the contact was removed).
    pub fn drop_for(&mut self, peer_id: &PeerId) {
        self.entries.retain(|h| h.from.peer_id != *peer_id);
    }

    /// Whether anything is held from `peer_id`.
    pub fn holds_from(&self, peer_id: &PeerId) -> bool {
        self.entries.iter().any(|h| h.from.peer_id == *peer_id)
    }

    /// How many envelopes are held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(peer: u8, device: u8) -> SessionKey {
        SessionKey::device(PeerId([peer; 32]), [device; 32])
    }

    #[test]
    fn the_limits_are_sixteen_per_contact_sixty_four_in_all_and_sixty_seconds() {
        let mut held = HeldEnvelopes::new();
        for i in 0..HOLD_PER_CONTACT {
            assert!(held.hold(key(1, i as u8), vec![i as u8], 100));
        }
        assert!(!held.hold(key(1, 99), vec![], 100), "17th for one contact");
        assert_eq!(held.len(), HOLD_PER_CONTACT);
        for peer in 2..=4u8 {
            for i in 0..HOLD_PER_CONTACT {
                assert!(held.hold(key(peer, i as u8), vec![], 100));
            }
        }
        assert_eq!(held.len(), HOLD_TOTAL);
        assert!(!held.hold(key(5, 0), vec![], 100), "65th in all");

        // 60 s later everything is gone and there is room again.
        assert!(held.hold(key(5, 0), vec![], 100 + HOLD_SECS));
        assert_eq!(held.len(), 1);
    }

    #[test]
    fn release_takes_the_named_devices_of_one_contact_only() {
        let mut held = HeldEnvelopes::new();
        held.hold(key(1, 1), vec![1], 0);
        held.hold(key(1, 2), vec![2], 0);
        held.hold(key(2, 1), vec![3], 0);
        let out = held.release(&PeerId([1; 32]), |d| *d == [1; 32]);
        assert_eq!(out, vec![(key(1, 1), vec![1])]);
        assert_eq!(held.len(), 2);
        assert!(held.holds_from(&PeerId([1; 32])));
        held.drop_for(&PeerId([1; 32]));
        assert_eq!(held.len(), 1);
    }
}
