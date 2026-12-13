//! Pairing (RCP-003) in the core actor: the pairing code, the BootstrapHandshake exchange on
//! the data channel, SAS verification and the hand-over to the RCP-002 session.
//!
//! The protocol itself is `rtci_chat_core::bootstrap::pairing`; this module carries its
//! messages as `HANDSHAKE` (0x05) envelopes of the bootstrap session (RCP-001 §5.3.1) and
//! turns its outputs into sessions, contacts and events.
//!
//! While a pairing is under way its peer has a session that is about to be replaced, so
//! nothing but handshake messages and the channel binding is sent under it: texts are held
//! as plaintext in the [`PairingSlot`] and encrypted once the RCP-002 session exists.
//!
//! Under RCP-014 (§9.6) this client pairs as a *device* of its account: the code and the
//! proofs are the account's, the pre-key bundle is this device's (certificate inside), the
//! RCP-002 session that results is keyed by the contact's device, and the contact's device
//! list, carried in its identity frame, is accepted with it; the first message of the new
//! session is this account's own list (RCP-014-MUST-073).
//!
//! The bundle this device puts in its BootstrapHandshake is post-quantum (RCP-002 §11.8) and
//! the handshake PQXDH; a contact whose bundle is classical gets what
//! `AppConfig::pq_policy` says (§11.7): the pairing fails under `Required`
//! ([`AppEvent::NoPostQuantumKey`]) and makes a classical session, shown as such, under
//! `Allowed` ([`AppEvent::ClassicalSession`]).

use std::collections::VecDeque;
use std::time::Instant;

use rtci_chat_core::bootstrap::pairing::{
    BootstrapKey, Pairing, PairingDevice, PairingError, PairingOptions, PairingOutput,
    PairingState, Role,
};
use rtci_chat_core::bootstrap::{self, QrPayload};
use rtci_chat_core::envelope::{DecryptedEnvelope, encrypt_for_peer};
use rtci_chat_core::session::SessionKey;
use rtci_chat_protocol::PeerId;
use zeroize::Zeroize;

use super::{Conn, Engine, PendingBootstrap, Route, now_secs, peer_id_of};
use crate::wire::msg_type;
use crate::{
    AppError, AppEvent, ChatMessage, Contact, DeliveryState, Direction, PairingMark, PathState,
    now_ms,
};

/// One bootstrap under way with a peer.
pub(super) struct PairingSlot {
    pub(super) pairing: Pairing,
    /// Handshake messages waiting for the data channel.
    outbox: VecDeque<Vec<u8>>,
    /// Our next envelope is the bootstrap-completing one: it carries our identity key as
    /// `source_hint` (RCP-001-MUST-063).
    hint: bool,
    /// A handshake message went out or came in: losing the connection now ends the pairing.
    pub(super) started: bool,
    /// This pairing added the contact (it goes again if the pairing fails).
    created_contact: bool,
    /// The connection (by epoch) the handshake runs over, from its first message out or in:
    /// every later message goes on it and on no other connection to the account. A scanner
    /// that learns the presenter's siblings mid-pairing (the presence push the presenter's
    /// `watch` causes) connects to them too, and the pairing must not move to one of those.
    conn: Option<u64>,
    /// Texts sent meanwhile: message id and plaintext. Erased when dropped.
    deferred: Vec<(u64, String)>,
}

impl PairingSlot {
    /// Whether losing the connection of `epoch` ends this pairing: it does once a handshake
    /// message has gone out or come in on that connection (another connection to the
    /// account, such as one to a sibling of the presenter, does not).
    pub(super) fn lost_with(&self, epoch: u64) -> bool {
        lost_with(self.started, self.conn, epoch)
    }
}

/// [`PairingSlot::lost_with`] on the slot's `started` and `conn`.
fn lost_with(started: bool, conn: Option<u64>, epoch: u64) -> bool {
    started && conn.is_none_or(|c| c == epoch)
}

/// The route a pairing's messages go on, among `conns` (every route to the peer that has a
/// connection, with its epoch): the pinned connection's once the handshake has one (and
/// none when it is gone), else a device route before the legacy one.
fn pick_pairing_route<'a>(
    conns: impl IntoIterator<Item = (&'a Route, u64)>,
    pinned: Option<u64>,
) -> Option<Route> {
    let mut routes: Vec<(&Route, u64)> = conns.into_iter().collect();
    if let Some(epoch) = pinned {
        return routes
            .into_iter()
            .find(|(_, e)| *e == epoch)
            .map(|(r, _)| r.clone());
    }
    routes.sort_by_key(|(r, _)| r.device.is_none());
    routes.first().map(|(r, _)| (*r).clone())
}

impl Drop for PairingSlot {
    fn drop(&mut self) {
        for (_, text) in &mut self.deferred {
            text.zeroize();
        }
    }
}

impl Engine {
    /// This device for a pairing (RCP-014 §9.6): its device key and certificate, and the
    /// account key where it holds it (a link-capable device pairs with a single-device
    /// client too, §9.7, by falling back to the single-device kind).
    /// The options of a pairing this device starts or answers.
    fn pairing_options(&self) -> PairingOptions {
        PairingOptions {
            request_sas: self.cfg.request_sas,
            pq_policy: self.cfg.pq_policy,
            classical_bundle: false,
        }
    }

    fn pairing_device(&self) -> PairingDevice {
        let own = self.devices.own();
        match own.account_key() {
            Some(account) => {
                PairingDevice::with_account(own.device_key(), own.certificate().clone(), account)
            }
            None => PairingDevice::new(own.device_key(), own.certificate().clone()),
        }
    }

    /// The connection a pairing with `peer` runs over: the one its handshake started on
    /// (wherever `adopt_route` moved it), else the one to its device (known once it answered
    /// or offered), else the one offered to the account.
    fn pairing_route(&self, peer: &str) -> Option<Route> {
        let pinned = self.pairings.get(peer).and_then(|slot| slot.conn);
        pick_pairing_route(
            self.peers
                .iter()
                .filter(|(r, _)| r.peer == peer)
                .filter_map(|(r, p)| p.conn.as_ref().map(|c| (r, c.epoch))),
            pinned,
        )
    }

    /// The pairing code on display: present from `create_pairing_code` until a contact
    /// bootstraps with it, it expires or it is cancelled.
    pub(super) fn shown_code(&self) -> Option<&PendingBootstrap> {
        self.pending_bootstrap
            .as_ref()
            .filter(|pb| now_ms() < pb.expires_ms)
    }

    pub(super) fn create_pairing_code(&mut self) -> Result<String, AppError> {
        let hint = bootstrap::rotate_relay_hint(&self.cfg.relay_hints, self.codes_made);
        let result = bootstrap::generate_qr_payload_with_ratchet(&self.my_pk, hint)
            .map_err(|e| AppError::Crypto(e.to_string()))?;
        self.codes_made = self.codes_made.wrapping_add(1);
        // A scanner refuses a code older than 30 minutes (RCP-003-MUST-011).
        let window = self
            .cfg
            .pairing_window
            .min(std::time::Duration::from_secs(bootstrap::QR_MAX_AGE_SECS));
        self.pending_bootstrap = Some(PendingBootstrap {
            seed: result.seed,
            ratchet_secret: result.ratchet_secret,
            code: result.text.clone(),
            expires_ms: now_ms() + window.as_millis() as u64,
        });
        self.pairing_until = Some(Instant::now() + window);
        Ok(result.text.clone())
    }

    /// Stop showing (and accepting) the pairing code.
    pub(super) fn close_pairing_code(&mut self) {
        self.pairing_until = None;
        if self.pending_bootstrap.take().is_some() {
            self.emit(AppEvent::PairingCodeClosed);
        }
    }

    pub(super) fn pair_with_code(&mut self, code: &str) -> Result<Contact, AppError> {
        let invalid = |e: rtci_chat_core::CoreError| AppError::InvalidCode(e.to_string());
        // RCP-003-MUST-010 / -MUST-011: decoded, validated, not older than 30 minutes.
        let payload: QrPayload = bootstrap::parse_qr_text(code).map_err(invalid)?;
        let their_ik: [u8; 32] = payload
            .ik
            .as_slice()
            .try_into()
            .map_err(|_| AppError::InvalidCode("identity key must be 32 bytes".into()))?;
        if their_ik == self.my_pk {
            return Err(AppError::OwnCode);
        }
        let ratchet_key: [u8; 32] = payload
            .rk
            .as_slice()
            .try_into()
            .map_err(|_| AppError::InvalidCode("the code has no ratchet key".into()))?;
        let mut seed: [u8; 32] = payload
            .seed
            .as_slice()
            .try_into()
            .map_err(|_| AppError::InvalidCode("seed must be 32 bytes".into()))?;
        let bs = bootstrap::derive_bootstrap_secret(&seed, &self.my_pk, &their_ik);
        seed.zeroize();
        drop(payload); // erases its copy of the seed
        let mut bs = bs.map_err(invalid)?;

        let their_pid = PeerId::from_public_key(&their_ik);
        let peer = hex::encode(their_pid.0);
        // The bootstrap session of RCP-001 §5.3.1: it carries the handshake and is replaced
        // by the RCP-002 session.
        let established = self.client.establish_session(
            their_pid,
            rtci_chat_crypto::SharedSecret(bs),
            &ratchet_key,
            true,
        );
        let started = established
            .map_err(|e| AppError::Crypto(e.to_string()))
            .and_then(|()| {
                Pairing::initiate_as_device(
                    self.my_pk,
                    self.pairing_device(),
                    &mut bs,
                    their_ik,
                    self.pairing_options(),
                    now_ms(),
                )
                .map_err(|e| AppError::Crypto(e.to_string()))
            });
        bs.zeroize();
        let (pairing, init) = started?;

        // A new session replaces whatever was queued under the old one.
        let stale = self.state.take_queue_for(&peer);
        for e in stale {
            if let Some(id) = e.message_id {
                self.mark_message(&peer, id, DeliveryState::Dropped);
            }
        }
        let waiting: Vec<u64> = self
            .state
            .pending
            .iter()
            .filter(|p| p.peer_id == peer)
            .filter_map(|p| p.message_id)
            .collect();
        self.state.pending.retain(|p| p.peer_id != peer);
        for id in waiting {
            self.mark_message(&peer, id, DeliveryState::Dropped);
        }
        if let Some(mut old) = self.pairings.remove(&peer) {
            old.pairing.abort();
            self.drop_deferred(&peer, &mut old);
        }
        let (_, new) = self.upsert_contact(&peer, Some(hex::encode(their_ik)));
        let contact = self.mark_pairing(&peer, new);
        self.pairings.insert(
            peer.clone(),
            PairingSlot {
                pairing,
                outbox: VecDeque::from([init]),
                hint: true,
                started: false,
                created_contact: contact.pairing == Some(PairingMark::New),
                conn: None,
                deferred: Vec::new(),
            },
        );
        self.emit(if new {
            AppEvent::ContactAdded(contact.clone())
        } else {
            AppEvent::ContactUpdated(contact.clone())
        });
        self.persist_sessions();
        self.send_watch();
        // The presenter does not know us yet, so it neither watches us nor offers: offer now,
        // to the account (which of its devices shows the code is unknown; the one that
        // answers is the connection's device from then on).
        self.drop_conns_of(&peer);
        let route = Route::legacy(&peer);
        let st = self.peer_mut(&route);
        st.online = None;
        st.offline_by_error = false;
        st.quiet_probe = false;
        st.attempt = 0;
        st.failures = 0;
        self.probes.clear(&route.key());
        self.connect(&route, true);
        Ok(contact)
    }

    /// The contacts we entered a code of whose pairing has not sent its first message: the
    /// connection it goes over is ours to offer (`pair_with_code`).
    pub(super) fn scanner_pairings_waiting(&self) -> Vec<String> {
        self.pairings
            .iter()
            .filter(|(_, slot)| slot.hint && !slot.started)
            .map(|(peer, _)| peer.clone())
            .collect()
    }

    /// Mark the contact as being paired (saved with it): if a restart interrupts the
    /// pairing, the next start removes what it left (`State::forget_unfinished_pairings`).
    fn mark_pairing(&mut self, peer: &str, new: bool) -> Contact {
        let mark = if new {
            PairingMark::New
        } else {
            PairingMark::Again
        };
        let contact = self
            .state
            .contacts
            .iter_mut()
            .find(|c| c.peer_id == peer)
            .expect("the contact was just added or found");
        // A pairing that replaces one still under way keeps what that one knew.
        if contact.pairing != Some(PairingMark::New) {
            contact.pairing = Some(mark);
        }
        contact.clone()
    }

    /// The pairing is over: take the mark off, and record a confirmed SAS. Returns the
    /// contact when it changed.
    fn unmark_pairing(&mut self, peer: &str, sas_verified: bool) -> Option<Contact> {
        let contact = self.state.contacts.iter_mut().find(|c| c.peer_id == peer)?;
        if contact.pairing.is_none() && (contact.sas_verified || !sas_verified) {
            return None;
        }
        contact.pairing = None;
        contact.sas_verified |= sas_verified;
        Some(contact.clone())
    }

    /// A text sent while the pairing is under way: shown as queued, encrypted later.
    pub(super) fn defer_text(&mut self, peer: &str, text: &str) -> ChatMessage {
        let id = self.state.alloc_message_id();
        let msg = ChatMessage {
            id,
            peer_id: peer.to_owned(),
            direction: Direction::Sent,
            text: text.to_owned(),
            timestamp_ms: now_ms(),
            state: DeliveryState::Queued,
            wire_id: None,
            expires_at_ms: None,
            reply_to_id: None,
        };
        if let Some(slot) = self.pairings.get_mut(peer) {
            slot.deferred.push((id, text.to_owned()));
        }
        self.state.push_message(msg.clone());
        self.save();
        self.emit(AppEvent::Message(msg.clone()));
        msg
    }

    fn drop_deferred(&mut self, peer: &str, slot: &mut PairingSlot) {
        for (id, mut text) in std::mem::take(&mut slot.deferred) {
            text.zeroize();
            self.mark_message(peer, id, DeliveryState::Dropped);
        }
    }

    /// Send the waiting handshake messages on the open data channel to `route`, as HANDSHAKE
    /// envelopes of the bootstrap session we hold with the peer (keyed by its PeerId,
    /// RCP-001 §5.3.1). The first one of a scanner is the bootstrap-completing envelope and
    /// carries our account key (RCP-001-MUST-063).
    pub(super) fn flush_pairing(&mut self, route: &Route) {
        let peer = route.peer.as_str();
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        let mut sent = false;
        loop {
            let Some(epoch) = self
                .peers
                .get(route)
                .and_then(|p| p.conn.as_ref())
                .filter(|c| c.is_open())
                .map(|c| c.epoch)
            else {
                break;
            };
            let Some(slot) = self.pairings.get(peer) else {
                break;
            };
            // Only on the connection the handshake runs over.
            if slot.conn.is_some_and(|c| c != epoch) {
                break;
            }
            let Some(payload) = slot.outbox.front() else {
                break;
            };
            if !self.client.sessions().has_session(&pid) {
                break;
            }
            let hint = slot.hint.then_some(PeerId(self.my_pk));
            let envelope = match encrypt_for_peer(
                self.client.sessions(),
                &pid,
                msg_type::HANDSHAKE,
                payload,
                now_secs(),
                hint,
            ) {
                Ok(e) => hex::encode(e),
                Err(e) => {
                    tracing::warn!(peer = %route, %e, "handshake encrypt failed");
                    break;
                }
            };
            if !self.send_raw(route, &envelope) {
                break;
            }
            sent = true;
            if let Some(slot) = self.pairings.get_mut(peer) {
                slot.outbox.pop_front();
                slot.hint = false;
                slot.started = true;
                slot.conn = Some(epoch);
            }
        }
        if sent {
            self.persist_sessions();
        }
    }

    /// The presenter's side of RCP-001 §5.3.1 step 6: `d` decrypted under the session the
    /// pairing code's seed materialized. That consumed the code (one bootstrap per seed,
    /// RCP-003-MUST-040); what it carries must be the scanner's BootstrapHandshake with a
    /// valid proof (RCP-003-MUST-022), or the bootstrap is aborted and nothing is kept.
    pub(super) fn on_bootstrap_envelope(
        &mut self,
        route: &Route,
        ik: [u8; 32],
        d: &DecryptedEnvelope,
    ) {
        let peer = route.peer.as_str();
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        let Some(pending) = self.pending_bootstrap.take() else {
            return;
        };
        // The code is spent: strangers are no longer answered on its account.
        self.pairing_until = None;
        self.emit(AppEvent::PairingCodeClosed);
        let options = self.pairing_options();
        let responded = if d.msg_type == msg_type::HANDSHAKE {
            Pairing::respond_as_device(
                self.my_pk,
                self.pairing_device(),
                &BootstrapKey::Seed(&pending.seed),
                &d.plaintext,
                Some(&ik),
                &mut self.nonces,
                options,
                now_ms(),
            )
        } else {
            Err(PairingError::Malformed)
        };
        drop(pending); // seed and ratchet secret are erased
        match responded {
            Ok((pairing, outputs)) => {
                if let Some(mut old) = self.pairings.remove(peer) {
                    old.pairing.abort();
                    self.drop_deferred(peer, &mut old);
                }
                let (_, new) = self.upsert_contact(peer, Some(hex::encode(ik)));
                let contact = self.mark_pairing(peer, new);
                tracing::info!(peer = %route, "bootstrap authenticated (presenter side)");
                // The handshake runs over the connection this envelope came in on.
                let conn = self
                    .peers
                    .get(route)
                    .and_then(|p| p.conn.as_ref())
                    .map(|c| c.epoch);
                self.pairings.insert(
                    peer.to_owned(),
                    PairingSlot {
                        pairing,
                        outbox: VecDeque::new(),
                        hint: false,
                        started: true,
                        created_contact: contact.pairing == Some(PairingMark::New),
                        conn,
                        deferred: Vec::new(),
                    },
                );
                self.emit(if new {
                    AppEvent::ContactAdded(contact)
                } else {
                    AppEvent::ContactUpdated(contact)
                });
                self.send_watch();
                // The account is known now: the list its device's identity frame carried is
                // accepted (RCP-014-MUST-073, MUST-025).
                self.on_contact_known(route);
                self.apply_pairing_outputs(peer, outputs);
                // A binding sent before (to a contact that is being added again) was made
                // under the session this one replaced, and the peer could not read it.
                if let Some(c) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                    c.binding_sent = false;
                }
                self.send_binding(route);
            }
            Err(e) => {
                let reason = e.to_string();
                tracing::info!(peer = %route, %reason, "bootstrap aborted");
                self.client.sessions().remove_session(&pid);
                self.needs_link_capable(peer, &e);
                self.emit(AppEvent::PairingFailed {
                    peer_id: peer.to_owned(),
                    reason: reason.clone(),
                });
                self.emit(AppEvent::Notice(format!("Pairing failed: {reason}")));
                if !self.is_contact(peer) {
                    self.drop_conn(route);
                }
            }
        }
    }

    /// The pairing failed for a reason the user can act on: the contact's app is a
    /// single-device client and this device does not hold the account key (RCP-014 §9.7), or
    /// the contact's device offers no post-quantum key under `pq_policy` `required`
    /// (RCP-002-MUST-060).
    fn needs_link_capable(&self, peer: &str, e: &PairingError) {
        match e {
            PairingError::LegacyPeer => {
                self.emit(AppEvent::PairingNeedsLinkCapableDevice {
                    peer_id: peer.to_owned(),
                });
                self.emit(AppEvent::Notice(
                    "The contact's app runs on one device only. Pair with them from a device of \
                     this account that can link (one that holds the account key)."
                        .into(),
                ));
            }
            PairingError::PostQuantumRequired => {
                self.emit(AppEvent::NoPostQuantumKey {
                    peer_id: peer.to_owned(),
                    device_id: None,
                });
                self.emit(AppEvent::Notice(
                    "The contact's app offers no post-quantum key, and this app requires one. \
                     Ask them to update their app, or allow classical sessions in the settings."
                        .into(),
                ));
            }
            _ => {}
        }
    }

    /// A HANDSHAKE envelope from a peer we are pairing with.
    pub(super) fn on_handshake(&mut self, peer: &str, payload: &[u8]) {
        let Some(slot) = self.pairings.get_mut(peer) else {
            tracing::debug!(peer = %crate::short_id(peer), "handshake message without a pairing");
            return;
        };
        slot.started = true;
        match slot.pairing.on_message(payload, &mut self.nonces, now_ms()) {
            Ok(outputs) => self.apply_pairing_outputs(peer, outputs),
            Err(e) => {
                self.needs_link_capable(peer, &e);
                self.abort_pairing(peer, &e.to_string());
            }
        }
    }

    /// The responder's RCP-002 ACCEPTED → ESTABLISHED: the session's first message arrived.
    pub(super) fn on_first_session_message(&mut self, peer: &str) {
        let Some(slot) = self.pairings.get_mut(peer) else {
            return;
        };
        let outputs = slot.pairing.on_first_message();
        self.apply_pairing_outputs(peer, outputs);
    }

    fn apply_pairing_outputs(&mut self, peer: &str, outputs: Vec<PairingOutput>) {
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        for output in outputs {
            match output {
                PairingOutput::Send(payload) => {
                    if let Some(slot) = self.pairings.get_mut(peer) {
                        slot.outbox.push_back(payload);
                    }
                    if let Some(route) = self.pairing_route(peer) {
                        self.flush_pairing(&route);
                    }
                }
                PairingOutput::ShowSas(sas) => self.emit(AppEvent::SasVerification {
                    peer_id: peer.to_owned(),
                    digits: sas.digits,
                    emoji: sas.emoji.iter().collect(),
                }),
                PairingOutput::Session(session) => {
                    // What is still waiting was meant for the session this one replaces.
                    if self
                        .pairings
                        .get(peer)
                        .is_some_and(|slot| !slot.outbox.is_empty())
                    {
                        self.abort_pairing(peer, "the connection was lost during pairing");
                        return;
                    }
                    let Some(slot) = self.pairings.get(peer) else {
                        return;
                    };
                    let initiator = slot.pairing.role() == Role::Initiator;
                    let kind = session.kind();
                    let Some(device) = slot.pairing.peer_device_id() else {
                        // A single-device peer (RCP-014 §9.7): its one session, keyed by the
                        // PeerId, post-quantum when its bundle was (RCP-002 §11.8).
                        let session = self.with_schedule(*session);
                        self.client.sessions().add_session(pid, session);
                        self.note_session_kind(&SessionKey::legacy(pid), kind);
                        self.persist_sessions();
                        continue;
                    };
                    // RCP-014-MUST-066: the session is the device's, the one the connection
                    // is to; the bootstrap session keyed by the PeerId is done with.
                    let device_hex = hex::encode(device);
                    let route = self.pairing_route(peer);
                    if route
                        .as_ref()
                        .is_some_and(|r| r.device.as_deref() != Some(device_hex.as_str()))
                    {
                        self.abort_pairing(
                            peer,
                            "the device in the handshake is not the one connected",
                        );
                        return;
                    }
                    let key = SessionKey::device(pid, device);
                    self.client.sessions().remove_session(&pid);
                    if let Some(ak) = self
                        .state
                        .contact(peer)
                        .and_then(|c| c.identity_key.as_deref())
                        .and_then(super::decode_32)
                    {
                        self.devices.add_contact(pid, ak);
                    }
                    // The contact's list from its identity frame (RCP-014-MUST-073).
                    if let Some(route) = &route {
                        self.on_contact_known(route);
                    }
                    // The initiator's first message is this account's list (MUST-073;
                    // RCP-002-MUST-021): it leaves now, on the open channel, as the empty
                    // first message did (the responder's session has no sending chain until
                    // it arrives, so nothing of the contact's can wait on the binding for
                    // it); the responder sends its lists when it arrives.
                    match self.devices.session_opened(
                        self.client.sessions(),
                        key,
                        *session,
                        initiator,
                        now_secs(),
                    ) {
                        Ok(actions) => match &route {
                            Some(route) => self.deliver_now(route, actions),
                            None => self.apply_actions(actions),
                        },
                        Err(e) => {
                            tracing::warn!(peer = %crate::short_id(peer), %e, "session_opened failed")
                        }
                    }
                    self.note_session_kind(&key, kind);
                    self.persist_sessions();
                }
                PairingOutput::Established { sas_verified } => {
                    self.pairing_established(peer, sas_verified)
                }
            }
        }
    }

    /// The RCP-002 session is ESTABLISHED: the core has erased the Bootstrap Secret
    /// (RCP-003-MUST-024). Content flows from here on.
    fn pairing_established(&mut self, peer: &str, sas_verified: bool) {
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        // The pairing's own connection, looked up while its slot still pins it.
        let pairing_route = self.pairing_route(peer);
        let Some(mut slot) = self.pairings.remove(peer) else {
            return;
        };
        debug_assert!(!slot.pairing.holds_bootstrap_secret());
        // RCP-002-MUST-021: the initiator's first Double Ratchet message confirms the
        // session. Under RCP-014 it is this account's device list, sent when the session was
        // added (`session_opened`); only a single-device peer gets the empty message.
        if slot.pairing.role() == Role::Initiator && slot.pairing.peer_device_id().is_none() {
            match encrypt_for_peer(
                self.client.sessions(),
                &pid,
                msg_type::SYSTEM,
                &[],
                now_secs(),
                None,
            ) {
                Ok(e) => {
                    let envelope = hex::encode(e);
                    let sent = pairing_route
                        .as_ref()
                        .is_some_and(|route| self.send_raw(route, &envelope));
                    if !sent {
                        self.state.enqueue_front(crate::store::QueuedEnvelope {
                            peer_id: peer.to_owned(),
                            device_id: None,
                            envelope,
                            created_ms: now_ms(),
                            message_id: None,
                            carrier: false,
                        });
                    }
                }
                Err(e) => tracing::warn!(peer = %crate::short_id(peer), %e, "first message failed"),
            }
        }
        tracing::info!(peer = %crate::short_id(peer), sas_verified, "paired");
        if let Some(contact) = self.unmark_pairing(peer, sas_verified) {
            self.emit(AppEvent::ContactUpdated(contact));
        }
        for (id, mut text) in std::mem::take(&mut slot.deferred) {
            let queued = self.queue_content(peer, msg_type::CHAT, text.as_bytes(), Some(id));
            text.zeroize();
            if let Err(e) = queued {
                tracing::debug!(peer = %crate::short_id(peer), %e, "a deferred text could not be sent");
                self.mark_message(peer, id, DeliveryState::Dropped);
            }
        }
        self.persist_sessions();
        self.emit(AppEvent::PairingComplete {
            peer_id: peer.to_owned(),
            sas_verified,
        });
        // This account's other devices learn the contact (RCP-014 §6.5's `contacts` state,
        // sent outside a linking as well; see the CHANGELOG's spec notes).
        self.share_contact_with_siblings(peer);
        let verified: Vec<Route> = self
            .peers
            .iter()
            .filter(|(r, p)| r.peer == peer && p.conn.as_ref().is_some_and(Conn::is_verified))
            .map(|(r, _)| r.clone())
            .collect();
        for route in &verified {
            self.set_path(route, PathState::Direct);
            self.exchange_sealed_bundle(route);
            self.flush_queue(route);
        }
        if !verified.is_empty() {
            // What a transfer owed the contact while the pairing was under way.
            self.transfers_on_verified(peer);
        }
        self.flush_call_signals(peer);
    }

    /// Abort a pairing (RCP-003 §4: back to NO_CONTACT): its secrets are erased, its session
    /// is removed and so is the contact it added.
    pub(super) fn abort_pairing(&mut self, peer: &str, reason: &str) {
        let Some(mut slot) = self.pairings.remove(peer) else {
            return;
        };
        slot.pairing.abort();
        tracing::info!(peer = %crate::short_id(peer), %reason, "pairing aborted");
        if let Some(pid) = peer_id_of(peer) {
            // The bootstrap session and any device session the pairing made.
            self.client.sessions().remove_sessions_with(&pid);
            if slot.created_contact {
                let actions = self.devices.remove_contact(self.client.sessions(), &pid);
                self.apply_actions(actions);
            }
        }
        self.drop_deferred(peer, &mut slot);
        if slot.created_contact {
            self.state.contacts.retain(|c| c.peer_id != peer);
            let _ = self.state.take_queue_for(peer);
            self.state.pending.retain(|p| p.peer_id != peer);
            self.emit(AppEvent::ContactRemoved {
                peer_id: peer.to_owned(),
            });
            self.send_watch();
        } else if let Some(contact) = self.unmark_pairing(peer, false) {
            self.emit(AppEvent::ContactUpdated(contact));
        }
        self.persist_sessions();
        self.emit(AppEvent::PairingFailed {
            peer_id: peer.to_owned(),
            reason: reason.to_owned(),
        });
        self.emit(AppEvent::Notice(format!("Pairing failed: {reason}")));
        self.drop_conns_of(peer);
        if !slot.created_contact {
            for route in self.routes_for(peer) {
                self.set_path(&route, PathState::Unknown);
            }
        }
    }

    pub(super) fn confirm_sas(&mut self, peer: &str) -> Result<(), AppError> {
        let Some(slot) = self.pairings.get_mut(peer) else {
            return Err(AppError::NoPairing(peer.to_owned()));
        };
        if slot.pairing.state() != PairingState::SasPending {
            return Err(AppError::NoPairing(peer.to_owned()));
        }
        match slot.pairing.confirm_sas(now_ms()) {
            Ok(outputs) => {
                self.apply_pairing_outputs(peer, outputs);
                Ok(())
            }
            Err(e) => Err(AppError::Crypto(e.to_string())),
        }
    }

    pub(super) fn reject_sas(&mut self, peer: &str) {
        if self
            .pairings
            .get(peer)
            .is_some_and(|slot| slot.pairing.state() == PairingState::SasPending)
        {
            self.abort_pairing(peer, "the verification code was rejected");
        }
    }

    /// The timeouts of RCP-003 §4 and of the RCP-002 handshake.
    pub(super) fn tick_pairings(&mut self) {
        let now = now_ms();
        let timed_out: Vec<String> = self
            .pairings
            .iter_mut()
            .filter_map(|(peer, slot)| slot.pairing.check_timeout(now).err().map(|_| peer.clone()))
            .collect();
        for peer in timed_out {
            self.abort_pairing(&peer, "the pairing timed out");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "aa";

    // The scanner's view of the failing run: its connection to the presenting device (epoch
    // 1, adopted from the offer to the account) and one to the presenter's sibling (epoch 2)
    // that the presence push started mid-pairing. The handshake goes on its own connection
    // whichever order the routes come in (the map they live in has none).
    #[test]
    fn a_pinned_pairing_keeps_its_connection_whatever_else_is_connected() {
        let one = Route::device(ACCOUNT, "01");
        let two = Route::device(ACCOUNT, "02");
        for conns in [[(&one, 1), (&two, 2)], [(&two, 2), (&one, 1)]] {
            assert_eq!(pick_pairing_route(conns, Some(1)), Some(one.clone()));
        }
        // Its connection gone, a pairing has no route: nothing of it goes to a sibling.
        assert_eq!(pick_pairing_route([(&two, 2)], Some(1)), None);
    }

    #[test]
    fn an_unpinned_pairing_takes_the_device_route_before_the_legacy_one() {
        let legacy = Route::legacy(ACCOUNT);
        let one = Route::device(ACCOUNT, "01");
        assert_eq!(
            pick_pairing_route([(&legacy, 1), (&one, 2)], None),
            Some(one.clone())
        );
        assert_eq!(
            pick_pairing_route([(&legacy, 1)], None),
            Some(legacy.clone())
        );
        assert_eq!(pick_pairing_route([], None), None);
    }

    #[test]
    fn only_the_pairings_own_connection_ends_it() {
        assert!(lost_with(true, Some(1), 1));
        assert!(
            !lost_with(true, Some(1), 2),
            "a sibling's connection failing"
        );
        assert!(
            !lost_with(false, None, 2),
            "nothing of the handshake went out yet"
        );
        assert!(lost_with(true, None, 2));
    }
}
