//! The device layer in the core actor (RCP-014): what the sans-I/O
//! [`DeviceEngine`] decides, carried out here.
//!
//! - **Boot** ([`boot`]): this device is restored from the store, or made on first start
//!   (a new install, or a store written before RCP-014: the identity becomes the account
//!   key, RCP-014-MUST-001, and this device the account's first, MUST-016).
//! - **Sending** ([`Engine::queue_content`]): a content message is fanned out to every
//!   device of the contact and copied to this account's siblings (§9.3, §9.4); each copy
//!   waits in the stored queue for its device's channel, and a copy for a device without a
//!   session waits as plaintext ([`crate::store::PendingContent`]) until one exists.
//! - **Sessions** ([`Engine::maybe_open_session`], [`Engine::on_handshake_frame`]): the
//!   RCP-002 handshake between devices (§9.2) on the bundle the peer's identity frame
//!   carried, the designated initiator (§9.5) sending first, over `handshake` frames of the
//!   data channel (no session exists to put it in an envelope).
//! - **Receiving** ([`Engine::on_received`]): content is shown, a sibling's DEVICE_SYNC is
//!   recorded as sent (MUST-071), a contact added on a sibling is taken over, and the
//!   engine's actions (sends, sessions to open, queues to drop, held envelopes to re-feed,
//!   state to store, the user to tell) are carried out ([`Engine::apply_actions`]).
//! - **Rotation** (§13): [`Engine::rotate_account`] and what arrives from a contact's or a
//!   sibling's rotation.

use std::sync::Arc;

use rtci_chat_core::device::{
    Action, DeviceEngine, DeviceEvent, Outbound, OutboundKind, OwnDevice, Persist, ReceivedKind,
    StoredDevice, complete, init_is_post_quantum, initiate, initiator_device, respond,
};
use rtci_chat_core::envelope::seal_for_key;
use rtci_chat_core::identity_rotation::PayloadJson;
use rtci_chat_core::session::{DeviceId, Ratchet, SessionKey};
use rtci_chat_core::{CoreError, RtciChat};
use rtci_chat_crypto::device::{DeviceKeyPair, device_id};
use rtci_chat_crypto::pqxdh::DevicePreKeyBundleKind;
use rtci_chat_crypto::{CryptoError, IdentityKeyPair, SessionKind};
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::{
    DeviceEntry, DeviceLinkMessage, DeviceList, DeviceSyncReceived, DeviceSyncSent, LinkBundle,
    MergeOutcome, StateKind, sign_device_revoke,
};
use rtci_chat_protocol::identity_rotation::{IdentityRotationPayload, verify_identity_rotation};
use rtci_chat_protocol::message::MessageType;
use zeroize::Zeroize;

use super::{Engine, Outgoing, Route, decode_32, dropped_owners, now_secs, peer_id_of};
use crate::signaling::{DeviceRegistration, Registration, Signer};
use crate::store::{PendingContent, PendingRaw, PendingRevocation, QueuedEnvelope, State, Store};
use crate::wire::{CertJson, ClientFrame, DcFrame, DeviceIdentity, msg_type};
use crate::{AppError, AppEvent, ChatMessage, DeliveryState, DeviceView, Direction, now_ms};

const MT_DEVICE_LINK: u8 = MessageType::DeviceLink as u8;

/// What a peer's identity frame said of its device (RCP-014 §4.5).
pub(super) struct PeerDevice {
    /// The device's bundle, post-quantum or classical (RCP-002 §11.1).
    pub(super) bundle: DevicePreKeyBundleKind,
    /// The user was told that no session can be made with this device under the policy
    /// (RCP-002-MUST-060): once per connection.
    pub(super) pq_refused: bool,
}

fn core_err(e: CoreError) -> AppError {
    match e {
        CoreError::NotLinkCapable => AppError::NotLinkCapable,
        CoreError::DeviceRemoved => AppError::DeviceRemoved,
        other => AppError::Crypto(other.to_string()),
    }
}

/// This device under RCP-014: restored from the store, or made now.
pub(super) fn boot(
    store: &Store,
    state: &mut State,
    client: &RtciChat,
) -> Result<DeviceEngine, AppError> {
    let secret = client.export_identity_secret();
    let identity = IdentityKeyPair::from_secret_bytes(&secret);
    let now = now_secs();
    match store.own_device()? {
        None => {
            // RCP-014-MUST-001, MUST-002, MUST-016: the identity is the account key, the
            // PeerId does not change, a new device key is made and certified, and version 1
            // names this device alone, link-capable.
            let (own, list) = OwnDevice::adopt_identity(identity, now, None).map_err(core_err)?;
            let engine = DeviceEngine::new(own, list).map_err(core_err)?;
            store.save_own_device(&engine.own().to_stored().map_err(core_err)?)?;
            let me = hex::encode(engine.peer_id().0);
            if let Some(bytes) = engine.lists_state(None).map_err(core_err)? {
                state.device_lists.insert(me, bytes);
            }
            store.save_state(state)?;
            tracing::info!("this install is the first device of its account (RCP-014)");
            Ok(engine)
        }
        Some(record) => {
            let stored = StoredDevice {
                device_secret: *record.device_secret,
                account_public: record.account_public,
                certificate: record.certificate.clone(),
                prekeys: record.prekeys.to_vec(),
            };
            // The identity secret is the account key where this device is link-capable.
            let mut account_secret =
                (record.account_public == identity.public_key_bytes()).then(|| secret.clone());
            let own = OwnDevice::restore(&stored, account_secret.as_deref()).map_err(core_err)?;
            account_secret.zeroize();
            let me = hex::encode(own.peer_id().0);
            let own_lists = match state.device_lists.get(&me) {
                Some(bytes) => DeviceEngine::lists_from_state(bytes).map_err(core_err)?,
                None => {
                    return Err(AppError::Store(
                        "the store has a device but no list of its account".into(),
                    ));
                }
            };
            let mut contacts = Vec::new();
            for (peer, bytes) in &state.device_lists {
                if *peer == me {
                    continue;
                }
                let Some(pid) = peer_id_of(peer) else {
                    continue;
                };
                match DeviceEngine::lists_from_state(bytes) {
                    Ok(lists) => contacts.push((pid, lists)),
                    Err(e) => {
                        tracing::warn!(peer = %crate::short_id(peer), %e, "skipping unreadable device lists")
                    }
                }
            }
            DeviceEngine::restore(own, own_lists, contacts).map_err(core_err)
        }
    }
}

/// Who this device is to the relay (RCP-014 §8.1): the registration frames carry its id and
/// certificate, and the device key answers the challenge.
pub(super) fn registration(own: &OwnDevice) -> Registration {
    let mut secret = own.device_key().secret_bytes();
    let dk = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    let device_key_hex = hex::encode(dk.public_key_bytes());
    let signer: Signer = Arc::new(move |message: &[u8]| dk.sign(message));
    let cert = own.certificate();
    Registration {
        peer_id: hex::encode(own.peer_id().0),
        device_key_hex,
        device: Some(DeviceRegistration {
            device_id: hex::encode(own.device_id()),
            cert: CertJson::from(cert),
        }),
        signer,
    }
}

/// This device's part of the identity frame (RCP-014-MUST-013): its id, its current bundle
/// and its account's newest list.
pub(super) fn identity_frame(devices: &DeviceEngine) -> Option<DeviceIdentity> {
    let bundle = LinkBundle::from(&devices.own().bundle()).to_cbor().ok()?;
    let list = devices.own_list()?.to_cbor().ok()?;
    Some(DeviceIdentity {
        device_id: hex::encode(devices.device_id()),
        bundle,
        list,
    })
}

fn view(entry: &DeviceEntry, me: Option<&DeviceId>) -> DeviceView {
    DeviceView {
        device_id: hex::encode(entry.id),
        label: entry.label.clone(),
        added_secs: entry.added,
        link_capable: entry.link,
        this_device: me == Some(&entry.id),
        post_quantum: entry.pq,
    }
}

fn decode_16(hex_text: &str) -> Option<[u8; 16]> {
    hex::decode(hex_text).ok()?.try_into().ok()
}

fn session_ref(key: &SessionKey) -> (String, Option<String>) {
    (hex::encode(key.peer_id.0), key.device_id.map(hex::encode))
}

impl Engine {
    // ── Views ─────────────────────────────────────────────────────

    pub(super) fn own_devices(&self) -> Vec<DeviceView> {
        let me = self.devices.device_id();
        self.devices
            .own_list()
            .map(|l| l.devices.iter().map(|d| view(d, Some(&me))).collect())
            .unwrap_or_default()
    }

    pub(super) fn contact_devices(&self, peer: &str) -> Vec<DeviceView> {
        peer_id_of(peer)
            .and_then(|pid| self.devices.contact_lists(&pid))
            .and_then(|l| l.held())
            .map(|l| l.devices.iter().map(|d| view(d, None)).collect())
            .unwrap_or_default()
    }

    /// The account key held for `peer`: this account's for its own devices, the contact's
    /// identity key from pairing (what its lists are verified under, RCP-014-MUST-017).
    fn account_key_for(&self, peer: &str) -> Option<[u8; 32]> {
        if peer == self.me {
            return Some(self.devices.own().account_public());
        }
        self.state
            .contact(peer)
            .and_then(|c| c.identity_key.as_deref())
            .and_then(decode_32)
    }

    /// Whether the device at `route` is named on a list held for its account (RCP-014
    /// MUST-067, §5.5; any branch of a fork counts, MUST-101).
    fn device_known(&self, route: &Route) -> bool {
        let Some(d) = route.device.as_deref().and_then(decode_32) else {
            return false;
        };
        if route.peer == self.me {
            return self
                .devices
                .own_lists()
                .branches()
                .iter()
                .any(|b| b.names(&d));
        }
        peer_id_of(&route.peer)
            .and_then(|pid| self.devices.contact_lists(&pid))
            .is_some_and(|l| l.branches().iter().any(|b| b.names(&d)))
    }

    pub(super) fn contact_name(&self, peer: &str) -> String {
        self.state
            .contact(peer)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| crate::short_id(peer))
    }

    // ── Sending ───────────────────────────────────────────────────

    /// Send a content message to contact `peer` (RCP-014 §9.3, §9.4): one encrypted copy
    /// per device on the contact's sending set and one DEVICE_SYNC per own sibling, each
    /// queued for its device's channel; copies for devices this device has no session with
    /// wait as plaintext until the session exists ([`Engine::flush_pending_for`]).
    pub(super) fn queue_content(
        &mut self,
        peer: &str,
        msg_type: u8,
        body: &[u8],
        message_id: Option<u64>,
    ) -> Result<[u8; 16], AppError> {
        let pid = peer_id_of(peer).ok_or_else(|| AppError::UnknownContact(peer.to_owned()))?;
        let fanout = self
            .devices
            .send_content(self.client.sessions(), pid, msg_type, body, now_secs())
            .map_err(|e| match e {
                CoreError::NoDeviceList | CoreError::NoSession => {
                    AppError::NoSession(peer.to_owned())
                }
                other => core_err(other),
            })?;
        let logical_id = fanout.message_id;
        let now = now_ms();
        for out in fanout.envelopes {
            self.enqueue_outbound(out, message_id, now);
        }
        if fanout.blocked.is_some() {
            // RCP-014-MUST-094: the contact's fork has no device in common; the message
            // waits for the merge.
            self.emit(AppEvent::Notice(format!(
                "{}'s devices are in conflict: nothing new is sent until they agree.",
                self.contact_name(peer)
            )));
        }
        if !fanout.missing_sessions.is_empty() || fanout.blocked.is_some() {
            self.state.pending.push(PendingContent {
                peer_id: peer.to_owned(),
                message_id,
                logical_id: hex::encode(logical_id),
                msg_type,
                body: hex::encode(body),
                created_ms: now,
                devices: fanout.missing_sessions.iter().map(session_ref).collect(),
                received: false,
            });
            for key in &fanout.missing_sessions {
                self.want_session(key);
            }
        }
        self.save();
        self.arm_probe_wake();
        Ok(logical_id)
    }

    /// Put an encrypted envelope of the device layer in the stored queue of the device it is
    /// for and arm its channel; `message_id` names the chat message a content copy to a
    /// contact's device carries (the copies to siblings carry none: their acknowledgement
    /// does not make the message sent).
    fn enqueue_outbound(&mut self, mut out: Outbound, message_id: Option<u64>, now: u64) {
        let route = Route::from_key(&out.to);
        // RCP-015 §5.7: the carrier goes into the queue first, so that it is sent first, marked
        // as the carrier of the envelope after it: the two are evicted together
        // (`State::enqueue`). It carries no message of the user's, so it has no delivery state
        // of its own.
        let mut dropped = Vec::new();
        let carrier_bytes = out.carrier.take();
        if let Some(ref carrier) = carrier_bytes {
            dropped.extend(self.state.enqueue(
                QueuedEnvelope {
                    peer_id: route.peer.clone(),
                    device_id: route.device.clone(),
                    envelope: hex::encode(carrier),
                    created_ms: now,
                    message_id: None,
                    carrier: true,
                },
                now,
            ));
        }
        let message_id =
            message_id.filter(|_| out.kind == OutboundKind::Content && route.peer != self.me);
        dropped.extend(self.state.enqueue(
            QueuedEnvelope {
                peer_id: route.peer.clone(),
                device_id: route.device.clone(),
                envelope: hex::encode(&out.envelope),
                created_ms: now,
                message_id,
                carrier: false,
            },
            now,
        ));
        for (p, d) in dropped_owners(&self.state, dropped) {
            self.mark_message(&p, d, DeliveryState::Dropped);
        }
        let verified = self
            .peers
            .get(&route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(super::Conn::is_verified);
        let offline = self
            .peers
            .get(&route)
            .is_some_and(|p| p.online == Some(false));
        if verified && !offline {
            self.pump(&route);
        } else {
            // RCP-016: when the contact is offline on a relay-profile server and we hold their
            // verified DeliveryKeyBundle + blinded mailbox ID, submit sealed envelope(s) over
            // unauthenticated HTTP in parallel with normal direct-path probing.
            if route.peer != self.me && out.kind == OutboundKind::Content {
                if let Some(ref carrier) = carrier_bytes {
                    self.try_submit_sealed_offline(&route, carrier, None);
                }
                self.try_submit_sealed_offline(&route, &out.envelope, message_id);
            }
            if !verified {
                self.connect(&route, false);
            }
        }
    }

    /// Encrypt a device-layer body for `key` and queue it, or keep it until the session can
    /// send (a responder's, before the initiator's first message).
    fn send_to_key(&mut self, key: SessionKey, msg_type: u8, body: &[u8], kind: OutboundKind) {
        if self.client.sessions().can_send(&key) == Some(true) {
            match seal_for_key(
                self.client.sessions(),
                &key,
                msg_type,
                body,
                now_secs(),
                None,
            ) {
                Ok(sealed) => {
                    self.enqueue_outbound(
                        Outbound {
                            to: key,
                            envelope: sealed.envelope,
                            kind,
                            carrier: sealed.carrier,
                        },
                        None,
                        now_ms(),
                    );
                    self.persist_sessions();
                }
                Err(e) => tracing::warn!(%e, "device-layer encrypt failed"),
            }
            return;
        }
        self.state.pending_raw.push(PendingRaw {
            to: session_ref(&key),
            msg_type,
            body: hex::encode(body),
        });
        self.want_session(&key);
        self.save();
    }

    /// A session with `key` exists and can send: make the copies that waited for it.
    pub(super) fn flush_pending_for(&mut self, key: &SessionKey) {
        if self.client.sessions().can_send(key) != Some(true) {
            return;
        }
        let r = session_ref(key);
        let now = now_secs();
        let mut outs: Vec<(Outbound, Option<u64>)> = Vec::new();
        let sessions = self.client.sessions();
        for p in self.state.pending.iter_mut() {
            if !p.devices.contains(&r) {
                continue;
            }
            p.devices.retain(|d| *d != r);
            let (Some(contact), Some(logical), Ok(body)) = (
                peer_id_of(&p.peer_id),
                decode_16(&p.logical_id),
                hex::decode(&p.body),
            ) else {
                continue;
            };
            let made = if p.received {
                self.devices.sync_received_to(
                    sessions,
                    contact,
                    *key,
                    p.msg_type,
                    &body,
                    logical,
                    p.created_ms / 1000,
                    now,
                )
            } else {
                self.devices
                    .content_to(sessions, contact, *key, p.msg_type, &body, logical, now)
            };
            match made {
                Ok(Some(out)) => outs.push((out, p.message_id)),
                // The device is no longer sent to (it left the list, RCP-014-MUST-069).
                Ok(None) => {}
                Err(e) => tracing::debug!(%e, "a waiting copy could not be made"),
            }
        }
        self.state.pending.retain(|p| !p.devices.is_empty());
        let raw: Vec<PendingRaw> = {
            let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.pending_raw)
                .into_iter()
                .partition(|p| p.to == r);
            self.state.pending_raw = rest;
            mine
        };
        for p in raw {
            if let Ok(body) = hex::decode(&p.body)
                && let Ok(sealed) = seal_for_key(sessions, key, p.msg_type, &body, now, None)
            {
                outs.push((
                    Outbound {
                        to: *key,
                        envelope: sealed.envelope,
                        kind: OutboundKind::DeviceLink,
                        carrier: sealed.carrier,
                    },
                    None,
                ));
            }
        }
        let now_ms = now_ms();
        for (out, mid) in outs {
            self.enqueue_outbound(out, mid, now_ms);
        }
        self.save();
    }

    /// A session with the device under `key` is wanted (`Action::OpenSession`): connect to
    /// it; the handshake runs when the channel is open and its identity frame has arrived.
    fn want_session(&mut self, key: &SessionKey) {
        let route = Route::from_key(key);
        if route.peer == self.me && route.device.as_deref() == Some(self.my_device.as_str()) {
            return;
        }
        self.connect(&route, false);
        self.maybe_open_session(&route);
    }

    // ── The engine's actions and events ───────────────────────────

    /// [`Self::apply_actions`], with the envelopes for the device at `route` written to its
    /// open channel at once, verified or not: a session's first message (RCP-002-MUST-021),
    /// which the other side's session cannot do without. Anything that cannot be written
    /// now is queued as usual.
    pub(super) fn deliver_now(&mut self, route: &Route, actions: Vec<Action>) {
        let mut rest = Vec::new();
        for action in actions {
            match action {
                Action::Send(mut out) if Route::from_key(&out.to) == *route => {
                    // The carrier of RCP-015 §5.7 first; whatever cannot be written now is
                    // queued in order.
                    if let Some(carrier) = out.carrier.take()
                        && !self.send_raw(route, &hex::encode(&carrier))
                    {
                        out.carrier = Some(carrier);
                        self.enqueue_outbound(out, None, now_ms());
                        continue;
                    }
                    let hex = hex::encode(&out.envelope);
                    if !self.send_raw(route, &hex) {
                        self.enqueue_outbound(out, None, now_ms());
                    }
                }
                other => rest.push(other),
            }
        }
        self.apply_actions(rest);
    }

    pub(super) fn apply_actions(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Send(out) => self.enqueue_outbound(out, None, now_ms()),
                Action::OpenSession(key) => self.want_session(&key),
                Action::AwaitSession(_) => {}
                Action::DropQueue(key) => {
                    // RCP-014-MUST-069: the device left the list; nothing more goes to it.
                    let route = Route::from_key(&key);
                    let r = session_ref(&key);
                    let _ = self
                        .state
                        .take_queue_for_device(&route.peer, route.device.as_deref());
                    for p in self.state.pending.iter_mut() {
                        p.devices.retain(|d| *d != r);
                    }
                    self.state.pending.retain(|p| !p.devices.is_empty());
                    self.state.pending_raw.retain(|p| p.to != r);
                    self.drop_conn(&route);
                    self.peers.remove(&route);
                    self.save();
                }
                Action::ReleaseHeld { from, envelope } => {
                    // RCP-014-MUST-026: the sender is on the list now.
                    let route = Route::from_key(&from);
                    self.on_envelope(&route, &envelope);
                }
                Action::Persist(Persist::Lists(peer_id)) => self.persist_lists(&peer_id),
                Action::Persist(Persist::OwnDevice) => self.persist_own_device(),
                Action::Event(event) => self.on_device_event(event),
            }
        }
    }

    fn persist_lists(&mut self, peer_id: &PeerId) {
        let peer = hex::encode(peer_id.0);
        let own = peer == self.me;
        match self
            .devices
            .lists_state(if own { None } else { Some(peer_id) })
        {
            Ok(Some(bytes)) => {
                self.state.device_lists.insert(peer, bytes);
            }
            Ok(None) => {
                self.state.device_lists.remove(&peer);
            }
            Err(e) => tracing::error!(%e, "encoding device lists failed"),
        }
        self.save();
    }

    /// This device's own identity changed (a pre-key was used, a certificate installed, the
    /// account rotated): store it, and follow the account's PeerId where it changed.
    pub(super) fn persist_own_device(&mut self) {
        match self.devices.own().to_stored() {
            Ok(stored) => {
                if let Err(e) = self.store.save_own_device(&stored) {
                    tracing::error!(%e, "saving the device failed");
                }
            }
            Err(e) => tracing::error!(%e, "encoding the device failed"),
        }
        if let Some(ak) = self.devices.own().account_key() {
            let secret = ak.secret_bytes();
            if let Err(e) = self.store.replace_identity_secret(&secret) {
                tracing::error!(%e, "saving the account key failed");
            }
        }
        self.sync_identity();
    }

    /// The account's PeerId follows the device layer (RCP-014 §13: a rotation, here or on a
    /// sibling): what is keyed by it moves, the relay registration is made again under the
    /// new PeerId and certificate, and the user is told.
    fn sync_identity(&mut self) {
        let new_me = hex::encode(self.devices.peer_id().0);
        if new_me == self.me {
            return;
        }
        let old_me = std::mem::replace(&mut self.me, new_me.clone());
        self.my_pk = self.devices.own().account_public();
        tracing::info!(from = %crate::short_id(&old_me), to = %crate::short_id(&new_me), "the account rotated");
        let moved: Vec<Route> = self
            .peers
            .keys()
            .filter(|r| r.peer == old_me)
            .cloned()
            .collect();
        for route in moved {
            if let Some(st) = self.peers.remove(&route) {
                self.peers.insert(
                    Route {
                        peer: new_me.clone(),
                        device: route.device,
                    },
                    st,
                );
            }
        }
        for e in self.state.queue.iter_mut() {
            if e.peer_id == old_me {
                e.peer_id = new_me.clone();
            }
        }
        for p in self.state.pending.iter_mut() {
            for d in p.devices.iter_mut() {
                if d.0 == old_me {
                    d.0 = new_me.clone();
                }
            }
        }
        for p in self.state.pending_raw.iter_mut() {
            if p.to.0 == old_me {
                p.to.0 = new_me.clone();
            }
        }
        self.state.device_lists.remove(&old_me);
        self.contact_path.remove(&old_me);
        if let Some(ak) = self.devices.own().account_key_copy() {
            self.client.replace_identity_preserving_sessions(ak);
        }
        self.mls.rebind_device(self.devices.own());
        self.restart_signaling();
        self.save();
        self.emit(AppEvent::AccountRotated { peer_id: new_me });
    }

    /// Register at the relay again, as this device is now (RCP-014 §8.1: new PeerId and
    /// certificate after a rotation).
    pub(super) fn restart_signaling(&mut self) {
        self.restart_signaling_with(registration(self.devices.own()));
    }

    /// Register at the relay again as `registration` says: the device, or a device being
    /// linked under its provisional PeerId (RCP-014-MUST-031).
    pub(super) fn restart_signaling_with(&mut self, registration: Registration) {
        let new = crate::signaling::spawn(
            self.cfg.relay_url.clone(),
            self.cfg.relay_trust_anchors.clone(),
            registration,
            self.sig_events.clone(),
        );
        let mut old = std::mem::replace(&mut self.sig, new);
        self.registered = false;
        tokio::spawn(async move { old.stop().await });
    }

    fn on_device_event(&mut self, event: DeviceEvent) {
        match event {
            DeviceEvent::ContactDeviceAdded { peer_id, entry } => {
                // RCP-014-MUST-020: in the conversation, with the label and the time.
                let peer = hex::encode(peer_id.0);
                let device = view(&entry, None);
                self.emit(AppEvent::Notice(format!(
                    "{} added a device: {} (added {}).",
                    self.contact_name(&peer),
                    device.label.as_deref().unwrap_or("unnamed device"),
                    device.added_secs
                )));
                self.emit(AppEvent::ContactDeviceAdded {
                    peer_id: peer,
                    device,
                });
            }
            DeviceEvent::ContactDeviceRemoved { peer_id, entry } => {
                let peer = hex::encode(peer_id.0);
                let device = view(&entry, None);
                self.emit(AppEvent::Notice(format!(
                    "{} removed a device: {}.",
                    self.contact_name(&peer),
                    device.label.as_deref().unwrap_or("unnamed device")
                )));
                self.emit(AppEvent::ContactDeviceRemoved {
                    peer_id: peer,
                    device,
                });
            }
            DeviceEvent::ContactListAccepted {
                peer_id,
                version,
                devices,
                ..
            } => {
                let peer = hex::encode(peer_id.0);
                self.emit(AppEvent::ContactDevices {
                    peer_id: peer.clone(),
                    version,
                    devices: devices.iter().map(|d| view(d, None)).collect(),
                });
                // What waited for the contact's devices to agree (RCP-014-MUST-094) is
                // sent to the devices the list names.
                self.resend_blocked(&peer);
            }
            DeviceEvent::ContactFork {
                peer_id, conflict, ..
            } => {
                if conflict {
                    let peer = hex::encode(peer_id.0);
                    self.emit(AppEvent::Notice(format!(
                        "{}'s devices are in conflict: nothing new is sent until they agree.",
                        self.contact_name(&peer)
                    )));
                    self.emit(AppEvent::ContactDevicesInConflict { peer_id: peer });
                }
            }
            DeviceEvent::OwnListAccepted {
                version, removed, ..
            } => {
                for d in &removed {
                    let route = Route::device(&self.me, &hex::encode(d.id));
                    self.drop_conn(&route);
                    self.peers.remove(&route);
                }
                self.emit(AppEvent::OwnDevices {
                    version,
                    devices: self.own_devices(),
                });
            }
            DeviceEvent::OwnListIssued { version } => {
                self.emit(AppEvent::OwnDevices {
                    version,
                    devices: self.own_devices(),
                });
            }
            DeviceEvent::OwnFork {
                on_every_branch,
                merge,
                ..
            } => {
                let needs_user = matches!(
                    merge,
                    Some(
                        MergeOutcome::NeedsUserConfirmation { .. } | MergeOutcome::OverLimit { .. }
                    )
                );
                self.emit(AppEvent::Notice(
                    "This account's device lists disagree; until they are merged nothing new \
                     is sent."
                        .into(),
                ));
                self.emit(AppEvent::OwnDevicesForked {
                    on_every_branch,
                    needs_user,
                });
            }
            DeviceEvent::OwnDeviceRemoved => self.wipe_removed_device(),
            DeviceEvent::SiblingLeft { device_id } => {
                let route = Route::device(&self.me, &hex::encode(device_id));
                self.drop_conn(&route);
                self.peers.remove(&route);
                self.emit(AppEvent::Notice(
                    "One of this account's devices left the account.".into(),
                ));
            }
            DeviceEvent::ListWanted { peer_id } => {
                // RCP-014-MUST-026: ask a device of the account that is on its list.
                let peer = hex::encode(peer_id.0);
                for route in self.routes_for(&peer) {
                    self.connect(&route, false);
                }
            }
        }
    }

    /// Content that waited for a contact's fork to be merged (RCP-014-MUST-094): fanned out
    /// now to the devices the accepted list names.
    fn resend_blocked(&mut self, peer: &str) {
        let blocked: Vec<PendingContent> = {
            let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.pending)
                .into_iter()
                .partition(|p| p.peer_id == peer && p.devices.is_empty());
            self.state.pending = rest;
            mine
        };
        for p in blocked {
            if let Ok(body) = hex::decode(&p.body)
                && let Err(e) = self.queue_content(peer, p.msg_type, &body, p.message_id)
            {
                tracing::debug!(%e, "a blocked message could not be sent");
            }
        }
    }

    /// RCP-014-MUST-049: this device is no longer on its account's list. Every session (the
    /// engine wiped them), contact, message, queue and key goes; nothing is sent again. The
    /// client is told and removes the store's files ([`crate::delete_all_data`]).
    fn wipe_removed_device(&mut self) {
        tracing::warn!("this device was removed from its account; erasing everything");
        let calls: Vec<String> = self.calls.keys().cloned().collect();
        for id in calls {
            self.end_call(&id, crate::call::CallEnd::HungUp);
        }
        self.stop_transfers();
        let routes: Vec<Route> = self.peers.keys().cloned().collect();
        for route in routes {
            self.drop_conn(&route);
        }
        self.peers.clear();
        self.contact_path.clear();
        self.pairings.clear();
        self.pending_bootstrap = None;
        self.pairing_until = None;
        self.state = State::empty();
        self.mls.wipe();
        self.group_calls.wipe();
        self.mailbox.wipe();
        self.save();
        if let Err(e) = self.store.wipe_keys() {
            tracing::error!(%e, "erasing the keys failed");
        }
        self.emit(AppEvent::Notice(
            "This device was removed from the account. Everything on it was erased.".into(),
        ));
        self.emit(AppEvent::OwnDeviceRemoved);
    }

    // ── Receiving ─────────────────────────────────────────────────

    /// What the device layer made of an envelope from `route`.
    pub(super) fn on_received(&mut self, route: &Route, key: SessionKey, kind: ReceivedKind) {
        match kind {
            ReceivedKind::Content {
                msg_type,
                body,
                message_id,
                ..
            } => self.on_content(route, key, msg_type, &body, message_id),
            ReceivedKind::Synced { sent, .. } => self.on_synced(sent),
            ReceivedKind::SyncedReceived { received, .. } => self.on_synced_received(received),
            ReceivedKind::Link {
                from_device,
                message,
            } => self.on_link_message(from_device, message),
            ReceivedKind::DeviceList => {}
            ReceivedKind::Held => {
                tracing::debug!(peer = %route, "envelope held: the device is not on its list yet")
            }
            ReceivedKind::HeldForEpoch => {
                tracing::debug!(peer = %route, "envelope held for its post-quantum epoch key")
            }
            ReceivedKind::Discarded(why) => {
                tracing::debug!(peer = %route, ?why, "envelope discarded")
            }
        }
    }

    /// A copy of a message this account sent from another device (RCP-014-MUST-012,
    /// MUST-071): recorded as sent to `sent.to`, never as received from it.
    fn on_synced(&mut self, sent: DeviceSyncSent) {
        let peer = hex::encode(sent.to);
        if sent.mt == msg_type::SYSTEM {
            let sender = self.me.clone();
            self.on_control_message(&peer, &sender, &sent.body);
            return;
        }
        if sent.mt != msg_type::CHAT {
            tracing::debug!(mt = sent.mt, "a synced message of a type not shown yet");
            return;
        }
        let decoded = match rtci_chat_protocol::envelope::decode_text_body(&sent.body) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(%e, "malformed synced text body");
                return;
            }
        };
        if !self.is_contact(&peer) {
            // A contact the sibling added that has not reached this device yet.
            let (contact, _) = self.upsert_contact(&peer, None);
            self.emit(AppEvent::ContactAdded(contact));
            self.send_watch();
        }
        let ts_ms = sent.ts.saturating_mul(1000);
        let expires_at_ms =
            rtci_chat_protocol::ephemeral::expires_at_ms(ts_ms, decoded.expires_in_secs);
        let id = self.state.alloc_message_id();
        let msg = ChatMessage {
            id,
            peer_id: peer,
            direction: Direction::Sent,
            text: decoded.text,
            timestamp_ms: ts_ms,
            state: DeliveryState::Sent,
            wire_id: Some(hex::encode(sent.id)),
            expires_at_ms,
            reply_to_id: decoded.reply_to_id.map(hex::encode),
        };
        self.state.push_message(msg.clone());
        self.save();
        self.emit(AppEvent::Message(msg));
        if expires_at_ms.is_some() {
            self.arm_expiry_sweep();
        }
    }

    /// A copy of a message a sibling received from a single-device contact
    /// (RCP-014-MUST-110): recorded as received from `received.from`.
    fn on_synced_received(&mut self, received: DeviceSyncReceived) {
        let peer = hex::encode(received.from);
        if received.mt == msg_type::SYSTEM {
            self.on_control_message(&peer, &peer, &received.body);
            return;
        }
        if received.mt != msg_type::CHAT {
            tracing::debug!(
                mt = received.mt,
                "a synced received message of a type not shown yet"
            );
            return;
        }
        let decoded = match rtci_chat_protocol::envelope::decode_text_body(&received.body) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(%e, "malformed synced received text body");
                return;
            }
        };
        if !self.is_contact(&peer) {
            let (contact, _) = self.upsert_contact(&peer, None);
            self.emit(AppEvent::ContactAdded(contact));
            self.send_watch();
        }
        let ts_ms = received.ts.saturating_mul(1000);
        let expires_at_ms =
            rtci_chat_protocol::ephemeral::expires_at_ms(ts_ms, decoded.expires_in_secs);
        let id = self.state.alloc_message_id();
        let msg = ChatMessage {
            id,
            peer_id: peer,
            direction: Direction::Received,
            text: decoded.text,
            timestamp_ms: ts_ms,
            state: DeliveryState::Received,
            wire_id: Some(hex::encode(received.id)),
            expires_at_ms,
            reply_to_id: decoded.reply_to_id.map(hex::encode),
        };
        self.state.push_message(msg.clone());
        self.save();
        self.emit(AppEvent::Message(msg));
        if expires_at_ms.is_some() {
            self.arm_expiry_sweep();
        }
    }

    /// A content message arrived from a single-device contact (§9.7), whose session this
    /// device alone holds: every sibling gets a DEVICE_SYNC `Received` copy
    /// (RCP-014-MUST-110); a sibling without a session gets it once there is one.
    pub(super) fn sync_received_to_siblings(
        &mut self,
        peer: &str,
        msg_type: u8,
        body: &[u8],
        message_id: [u8; 16],
    ) {
        if !matches!(
            msg_type,
            msg_type::CHAT | msg_type::SYSTEM | rtci_chat_transfer::MSG_TYPE_FILE_TRANSFER
        ) {
            return;
        }
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        if self.devices.sibling_ids().is_empty() {
            return;
        }
        let fanout = match self.devices.sync_received(
            self.client.sessions(),
            pid,
            msg_type,
            body,
            message_id,
            now_secs(),
        ) {
            Ok(f) => f,
            Err(e) => {
                tracing::debug!(%e, "a received message was not synced");
                return;
            }
        };
        let now = now_ms();
        for out in fanout.envelopes {
            self.enqueue_outbound(out, None, now);
        }
        if !fanout.missing_sessions.is_empty() {
            self.state.pending.push(PendingContent {
                peer_id: peer.to_owned(),
                message_id: None,
                logical_id: hex::encode(message_id),
                msg_type,
                body: hex::encode(body),
                created_ms: now,
                devices: fanout.missing_sessions.iter().map(session_ref).collect(),
                received: true,
            });
            for key in &fanout.missing_sessions {
                self.want_session(key);
            }
        }
        self.save();
    }

    /// A DEVICE_LINK from a sibling that the engine left to the application: the `State`
    /// of kind `contacts` a sibling sends when it adds a contact (RCP-014-MAY-003, MUST-104).
    /// The link flow's own messages travel on the link exchange's channel (`link`).
    fn on_link_message(&mut self, from_device: DeviceId, message: DeviceLinkMessage) {
        match message {
            DeviceLinkMessage::State {
                kind: StateKind::Contacts,
                data,
                ..
            } => self.on_contacts_state(&data),
            other => tracing::debug!(
                from = %crate::short_id(&hex::encode(from_device)),
                kind = ?std::mem::discriminant(&other),
                "a link message outside a linking flow"
            ),
        }
    }

    /// The `contacts` state of RCP-014 §6.5 for `peers`: one entry per contact with its
    /// account key, name, verification and newest device list.
    pub(super) fn contacts_state(&self, peers: &[&str]) -> Option<Vec<u8>> {
        use ciborium::Value;
        let mut entries = Vec::new();
        for peer in peers {
            let c = self.state.contact(peer)?;
            let ak = c.identity_key.as_deref().and_then(decode_32)?;
            let pid = decode_32(peer)?;
            let list = self
                .devices
                .contact_lists(&PeerId(pid))
                .and_then(|l| l.held())
                .and_then(|l| l.to_cbor().ok())
                .and_then(|b| ciborium::from_reader::<Value, _>(b.as_slice()).ok())
                .unwrap_or(Value::Null);
            entries.push(Value::Map(vec![
                (Value::Text("peer_id".into()), Value::Bytes(pid.to_vec())),
                (Value::Text("ak".into()), Value::Bytes(ak.to_vec())),
                (Value::Text("name".into()), Value::Text(c.name.clone())),
                (
                    Value::Text("added".into()),
                    Value::Integer((c.added_ms / 1000).into()),
                ),
                (
                    Value::Text("verified".into()),
                    Value::Integer(u8::from(c.sas_verified).into()),
                ),
                (Value::Text("verified_at".into()), Value::Null),
                (Value::Text("list".into()), list),
            ]));
        }
        let mut out = Vec::new();
        ciborium::into_writer(&Value::Array(entries), &mut out).ok()?;
        Some(out)
    }

    /// A contact was added (a pairing completed): tell this account's other devices, as a
    /// DEVICE_LINK `State` of kind `contacts`, so that they hold its account key and list
    /// and can take its devices' sessions and messages.
    pub(super) fn share_contact_with_siblings(&mut self, peer: &str) {
        let siblings = self.devices.sibling_ids();
        if siblings.is_empty() {
            return;
        }
        let Some(data) = self.contacts_state(&[peer]) else {
            return;
        };
        let body = match (DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::Contacts,
            data,
        })
        .to_cbor()
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(%e, "encoding the contacts state failed");
                return;
            }
        };
        let me = self.devices.peer_id();
        for sibling in siblings {
            self.send_to_key(
                SessionKey::device(me, sibling),
                MT_DEVICE_LINK,
                &body,
                OutboundKind::DeviceLink,
            );
        }
    }

    pub(super) fn on_contacts_state(&mut self, data: &[u8]) {
        use ciborium::Value;
        let Ok(Value::Array(entries)) = ciborium::from_reader::<Value, _>(data) else {
            tracing::debug!("malformed contacts state");
            return;
        };
        let field = |m: &[(Value, Value)], k: &str| -> Option<Value> {
            m.iter()
                .find(|(key, _)| matches!(key, Value::Text(t) if t == k))
                .map(|(_, v)| v.clone())
        };
        let mut added = Vec::new();
        for entry in entries.iter().take(256) {
            let Value::Map(m) = entry else {
                continue;
            };
            let (Some(Value::Bytes(pid)), Some(Value::Bytes(ak))) =
                (field(m, "peer_id"), field(m, "ak"))
            else {
                continue;
            };
            let (Ok(pid), Ok(ak)) = (<[u8; 32]>::try_from(pid), <[u8; 32]>::try_from(ak)) else {
                continue;
            };
            // RCP-014-MUST-001: the account key hashes to the PeerId.
            if PeerId::from_public_key(&ak) != PeerId(pid) {
                continue;
            }
            let peer = hex::encode(pid);
            if peer == self.me {
                continue;
            }
            let name = match field(m, "name") {
                Some(Value::Text(n)) if !n.is_empty() => Some(n.chars().take(64).collect()),
                _ => None,
            };
            let verified = matches!(field(m, "verified"), Some(Value::Integer(i)) if i != 0.into());
            let (contact, new) = self.upsert_contact(&peer, Some(hex::encode(ak)));
            if new {
                if let Some(c) = self.state.contacts.iter_mut().find(|c| c.peer_id == peer) {
                    if let Some(name) = name {
                        c.name = name;
                    }
                    c.sas_verified = verified;
                }
                let contact = self.state.contact(&peer).cloned().unwrap_or(contact);
                self.emit(AppEvent::ContactAdded(contact));
                added.push(peer.clone());
            }
            // A record with a null list is a contact of the single-device kind (§9.7): no
            // account to hold lists for, and read-only here unless this device holds the
            // account key (RCP-014-MUST-109).
            let list = field(m, "list").filter(|l| !matches!(l, Value::Null));
            if list.is_some() {
                self.devices.add_contact(PeerId(pid), ak);
            }
            if let Some(list) = list {
                let mut bytes = Vec::new();
                if ciborium::into_writer(&list, &mut bytes).is_ok()
                    && let Ok(list) = DeviceList::from_cbor(&bytes)
                    && let Some(first) = list.devices.first()
                {
                    let from = SessionKey::device(PeerId(pid), first.id);
                    match self
                        .devices
                        .accept_list(self.client.sessions(), from, list, now_secs())
                    {
                        Ok(Some(actions)) => self.apply_actions(actions),
                        Ok(None) => {}
                        Err(e) => tracing::debug!(%e, "a sibling's list of a contact was refused"),
                    }
                }
            }
            // Connections from the contact's devices that waited for this account to be known.
            let routes: Vec<Route> = self
                .peers
                .keys()
                .filter(|r| r.peer == peer)
                .cloned()
                .collect();
            for route in routes {
                self.on_contact_known(&route);
            }
        }
        if !added.is_empty() {
            self.send_watch();
        }
        self.save();
    }

    // ── The identity frame and the device handshake ───────────────

    /// The peer's identity frame arrived (RCP-014 §4.5, MUST-013): a device's id, bundle and
    /// list, or none for a client of an earlier revision (§9.7).
    pub(super) fn on_identity(&mut self, route: &Route, device: Option<DeviceIdentity>) {
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return;
        };
        match device {
            None => {
                conn.peer_device = Some(None);
                if route.device.is_some() {
                    tracing::warn!(peer = %route, "a named device whose identity frame names no device");
                }
            }
            Some(d) => {
                // RCP-014-MUST-025 / MUST-059: the device the frame names is the one the
                // relay registered the connection's sender as.
                if route.device.as_deref() != Some(d.device_id.as_str()) {
                    tracing::warn!(peer = %route, "identity frame names another device; closing");
                    self.conn_failed(route, super::FailReason::Error);
                    return;
                }
                let bundle = LinkBundle::from_cbor(&d.bundle)
                    .ok()
                    .and_then(|b| b.certified_kind())
                    .filter(|b| hex::encode(device_id(b.device_key())) == d.device_id);
                let list = DeviceList::from_cbor(&d.list).ok();
                let (Some(bundle), Some(list)) = (bundle, list) else {
                    tracing::warn!(peer = %route, "identity frame with an unreadable bundle or list; closing");
                    self.conn_failed(route, super::FailReason::Error);
                    return;
                };
                let post_quantum = bundle.is_post_quantum();
                conn.peer_device = Some(Some(PeerDevice {
                    bundle,
                    pq_refused: false,
                }));
                conn.stashed_list = Some(list);
                self.on_contact_known(route);
                if post_quantum {
                    self.mark_pq_seen(&route.peer);
                }
                // RCP-014-SHOULD-013: a sibling whose bundle is of the other kind than the
                // newest list says gets a new list from a link-capable device (MUST-111).
                if route.peer == self.me
                    && let Some(sibling) = route.device.as_deref().and_then(decode_32)
                {
                    match self.devices.set_sibling_pq(
                        self.client.sessions(),
                        &sibling,
                        post_quantum,
                        now_secs(),
                    ) {
                        Ok(Some((list, actions))) => {
                            tracing::info!(
                                version = list.version,
                                post_quantum,
                                "the sibling's pq flag changed: list issued"
                            );
                            self.apply_actions(actions);
                        }
                        Ok(None) => {}
                        Err(e) => tracing::debug!(%e, "the sibling's pq flag could not be updated"),
                    }
                }
            }
        }
        self.send_binding(route);
    }

    /// The `pq` flag of the device at `route` on the newest list held for its account
    /// (RCP-014 §3.3), `None` when the device is not listed.
    fn listed_pq(&self, route: &Route) -> Option<bool> {
        let d = route.device.as_deref().and_then(decode_32)?;
        let lists = if route.peer == self.me {
            self.devices.own_lists()
        } else {
            self.devices.contact_lists(&peer_id_of(&route.peer)?)?
        };
        lists.held()?.entry(&d).map(|e| e.pq)
    }

    /// Whether a classical bundle from the device at `route` is refused whatever the
    /// policy (`initiate`'s `listed_pq`): the device's list entry says `pq`
    /// (RCP-002-MUST-061), or, for a device on no list, a post-quantum bundle or session
    /// of the account's was seen once (`Contact::pq_seen`, security review L-8).
    fn pq_pinned(&self, route: &Route) -> Option<bool> {
        let seen =
            route.peer != self.me && self.state.contact(&route.peer).is_some_and(|c| c.pq_seen);
        pq_pin(self.listed_pq(route), seen)
    }

    /// A post-quantum bundle or session of `peer`'s was seen: remember it on the contact
    /// (security review L-8), once.
    pub(super) fn mark_pq_seen(&mut self, peer: &str) {
        if peer == self.me {
            return;
        }
        let Some(contact) = self.state.contacts.iter_mut().find(|c| c.peer_id == peer) else {
            return;
        };
        if contact.pq_seen {
            return;
        }
        contact.pq_seen = true;
        let contact = contact.clone();
        tracing::info!(peer = %crate::short_id(peer), "post-quantum keys seen: classical bundles refused from now on");
        self.emit(AppEvent::ContactUpdated(contact));
        self.save();
    }

    /// A session with `key` was established: record and show its kind
    /// (RCP-002-MUST-060, SHOULD-015).
    pub(super) fn note_session_kind(&mut self, key: &SessionKey, kind: SessionKind) {
        let peer = hex::encode(key.peer_id.0);
        match kind {
            SessionKind::PostQuantum => {
                tracing::info!(peer = %crate::short_id(&peer), "post-quantum session established");
                self.mark_pq_seen(&peer);
            }
            SessionKind::Classical => {
                tracing::warn!(peer = %crate::short_id(&peer), "classical session established (no post-quantum key)");
                self.emit(AppEvent::Notice(format!(
                    "The session with {}'s device is not post-quantum: its app offers no post-quantum key.",
                    self.contact_name(&peer)
                )));
                self.emit(AppEvent::ClassicalSession {
                    peer_id: peer,
                    device_id: key.device_id.map(hex::encode),
                });
            }
        }
    }

    /// No session can be made with the device at `route` under the policy
    /// (RCP-002-MUST-060, MUST-061): tell the user, once per connection.
    fn refuse_classical(&mut self, route: &Route, e: &CryptoError) {
        let Some(pd) = self
            .peers
            .get_mut(route)
            .and_then(|p| p.conn.as_mut())
            .and_then(|c| c.peer_device.as_mut())
            .and_then(|d| d.as_mut())
        else {
            return;
        };
        if pd.pq_refused {
            return;
        }
        pd.pq_refused = true;
        let what = match e {
            CryptoError::DeviceListedPostQuantum => {
                "its account says it has post-quantum keys, but its bundle has none"
            }
            _ => "its app offers no post-quantum key",
        };
        tracing::warn!(peer = %route, %e, "no session with the device");
        self.emit(AppEvent::Notice(format!(
            "No secure session with {}'s device: {what}.",
            self.contact_name(&route.peer)
        )));
        self.emit(AppEvent::NoPostQuantumKey {
            peer_id: route.peer.clone(),
            device_id: route.device.clone(),
        });
    }

    /// A `device_list` frame (RCP-014 §4.5): a list outside a session.
    pub(super) fn on_device_list_frame(&mut self, route: &Route, list: &[u8]) {
        let Ok(list) = DeviceList::from_cbor(list) else {
            return;
        };
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return;
        };
        conn.stashed_list = Some(list);
        self.on_contact_known(route);
    }

    /// The account at the end of `route` is known (its key is held): accept the list its
    /// device brought, refuse a device the list does not name (RCP-014-MUST-025), open the
    /// session where this side initiates, and take up a HandshakeInit that waited.
    pub(super) fn on_contact_known(&mut self, route: &Route) {
        let Some(account_key) = self.account_key_for(&route.peer) else {
            return;
        };
        let Some(pid) = peer_id_of(&route.peer) else {
            return;
        };
        let is_device = self
            .peers
            .get(route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(|c| matches!(c.peer_device, Some(Some(_))));
        if !is_device {
            return;
        }
        if route.peer != self.me {
            self.devices.add_contact(pid, account_key);
        }
        let stashed = self
            .peers
            .get_mut(route)
            .and_then(|p| p.conn.as_mut())
            .and_then(|c| c.stashed_list.take());
        if let (Some(list), Some(from)) = (stashed, route.session_key()) {
            match self
                .devices
                .accept_list(self.client.sessions(), from, list, now_secs())
            {
                Ok(Some(actions)) => self.apply_actions(actions),
                Ok(None) => {
                    tracing::debug!(peer = %route, "the list in the identity frame was not accepted")
                }
                Err(e) => {
                    tracing::debug!(peer = %route, %e, "the list in the identity frame failed")
                }
            }
        }
        if !self.device_known(route) {
            // RCP-014-MUST-025: not on any list held for its account.
            tracing::info!(peer = %route, "device not on its account's list; closing");
            self.conn_failed(route, super::FailReason::Error);
            return;
        }
        self.maybe_open_session(route);
        let pending = self
            .peers
            .get_mut(route)
            .and_then(|p| p.conn.as_mut())
            .and_then(|c| c.pending_init.take());
        if let Some(init) = pending {
            self.on_handshake_frame(route, &init);
        }
    }

    /// Open the session with the device at `route` (RCP-014 §9.2) when this side is the
    /// designated initiator (§9.5), the channel is open, the device's bundle is known and
    /// it is on its account's list (MUST-067), and no session exists.
    pub(super) fn maybe_open_session(&mut self, route: &Route) {
        let Some(key) = route.session_key().filter(|k| !k.is_legacy()) else {
            return;
        };
        if self.pairings.contains_key(&route.peer)
            || !self.designated_initiator(route)
            || !self.device_known(route)
        {
            return;
        }
        let Some(account_key) = self.account_key_for(&route.peer) else {
            return;
        };
        let Some(conn) = self.peers.get(route).and_then(|p| p.conn.as_ref()) else {
            return;
        };
        if !conn.is_open() || conn.handshake.is_some() {
            return;
        }
        let Some(Some(pd)) = &conn.peer_device else {
            return;
        };
        let bundle = pd.bundle.clone();
        if self.client.sessions().has_session_keyed(&key) {
            // RCP-002-SHOULD-014: a classical session with a device that now publishes a
            // post-quantum bundle is closed and a post-quantum one established; a classical
            // session is never upgraded in place (RCP-015-MUST-021).
            let classical =
                self.client.sessions().session_kind(&key) == Some(SessionKind::Classical);
            if !(classical && bundle.is_post_quantum()) {
                return;
            }
            tracing::info!(peer = %route, "the device's bundle is post-quantum now: replacing the classical session");
            self.emit(AppEvent::Notice(format!(
                "{}'s device now has post-quantum keys: a new session is being made.",
                self.contact_name(&route.peer)
            )));
            self.client.sessions().remove_session_keyed(&key);
            self.persist_sessions();
        }
        if bundle.is_post_quantum() {
            self.mark_pq_seen(&route.peer);
        }
        let listed_pq = self.pq_pinned(route);
        match initiate(
            self.devices.own(),
            key,
            &bundle,
            &account_key,
            self.cfg.pq_policy,
            listed_pq,
            now_secs(),
        ) {
            Ok((pending, init)) => {
                if let Some(c) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                    c.handshake = Some(pending);
                }
                tracing::info!(peer = %route, "opening the session with the device");
                self.send_frame(route, Outgoing::Frame(DcFrame::handshake(&init)));
            }
            Err(CoreError::Crypto(
                e @ (CryptoError::PostQuantumRequired | CryptoError::DeviceListedPostQuantum),
            )) => self.refuse_classical(route, &e),
            Err(e) => tracing::warn!(peer = %route, %e, "the device's bundle does not verify"),
        }
    }

    /// A `handshake` frame: the response to the HandshakeInit this side sent, or a
    /// HandshakeInit from the device at `route` (RCP-014 §9.2).
    pub(super) fn on_handshake_frame(&mut self, route: &Route, payload: &[u8]) {
        let Some(key) = route.session_key().filter(|k| !k.is_legacy()) else {
            return;
        };
        let pending = match self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
            Some(conn) if conn.is_open() => conn.handshake.take(),
            _ => return,
        };
        if let Some(pending) = pending {
            match complete(pending, payload) {
                Ok((k, session)) if k == key => {
                    let kind = session.kind();
                    match self.devices.session_opened(
                        self.client.sessions(),
                        k,
                        session,
                        true,
                        now_secs(),
                    ) {
                        Ok(actions) => self.apply_actions(actions),
                        Err(e) => {
                            tracing::warn!(peer = %route, %e, "the new session's first message failed")
                        }
                    }
                    self.note_session_kind(&k, kind);
                    tracing::info!(peer = %route, "session with the device opened");
                    self.send_binding(route);
                    self.flush_pending_for(&key);
                    self.persist_sessions();
                }
                Ok(_) => tracing::warn!(peer = %route, "handshake response for another device"),
                Err(e) => {
                    tracing::warn!(peer = %route, %e, "the device handshake failed; closing");
                    self.conn_failed(route, super::FailReason::Error);
                }
            }
            return;
        }
        if self.pairings.contains_key(&route.peer) {
            return; // the pairing makes the session
        }
        // RCP-014-MUST-103: a HandshakeInit before the peer's identity frame on this
        // channel, or while a session with the device exists, is ignored; the one
        // exception is a post-quantum init while the session held is classical
        // (RCP-002-SHOULD-014: that session is closed and a post-quantum one made).
        let identified = self
            .peers
            .get(route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(|c| c.peer_device.is_some());
        if !identified {
            tracing::debug!(peer = %route, "HandshakeInit before the identity frame; ignored");
            return;
        }
        if self.client.sessions().has_session_keyed(&key) {
            let classical =
                self.client.sessions().session_kind(&key) == Some(SessionKind::Classical);
            let post_quantum_init = init_is_post_quantum(payload).unwrap_or(false);
            if !(classical && post_quantum_init) {
                tracing::debug!(peer = %route, "HandshakeInit while a session exists; ignored");
                return;
            }
        }
        let Ok((_, device)) = initiator_device(payload) else {
            return;
        };
        if route.device.as_deref() != Some(hex::encode(device).as_str()) {
            tracing::warn!(peer = %route, "HandshakeInit from another device");
            return;
        }
        if !self.device_known(route) {
            // Its account or list is not known yet (a sibling's contacts state, the list in
            // its identity frame): taken up when it is.
            if let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                conn.pending_init = Some(payload.to_vec());
            }
            return;
        }
        match respond(self.devices.own_mut(), key, payload, now_secs()) {
            Ok((session, resp)) => {
                let kind = session.kind();
                self.send_frame(route, Outgoing::Frame(DcFrame::handshake(&resp)));
                match self.devices.session_opened(
                    self.client.sessions(),
                    key,
                    session,
                    false,
                    now_secs(),
                ) {
                    Ok(actions) => self.apply_actions(actions),
                    Err(e) => tracing::warn!(peer = %route, %e, "session_opened failed"),
                }
                self.note_session_kind(&key, kind);
                tracing::info!(peer = %route, "session with the device accepted");
                // A one-time pre-key was used: the stored pre-keys changed.
                self.persist_own_device();
                self.send_binding(route);
                self.persist_sessions();
            }
            Err(e) => tracing::warn!(peer = %route, %e, "HandshakeInit refused"),
        }
    }

    // ── The post-quantum ratchets (RCP-015) ───────────────────────

    /// The empty CONTROL messages the post-quantum ratchets owe (RCP-015-SHOULD-001 and the
    /// repeat of MUST-014): a session that is due to repeat its ciphertext and has no
    /// content waiting to carry it, or that has held a message long enough, is sent one now.
    /// Arms a timer for the next look while a session holds or owes something.
    pub(super) fn pq_maintenance(&mut self) {
        let pending = &self.state.pending;
        let idle = |key: &SessionKey| {
            let r = session_ref(key);
            !pending.iter().any(|p| p.devices.contains(&r))
        };
        let actions = match self
            .devices
            .pq_maintenance(self.client.sessions(), now_secs(), idle)
        {
            Ok(actions) => actions,
            Err(e) => {
                tracing::debug!(%e, "post-quantum maintenance failed");
                Vec::new()
            }
        };
        if !actions.is_empty() {
            self.apply_actions(actions);
            self.persist_sessions();
        }
        if self.client.sessions().pq_attention_wanted() && !self.pq_timer_armed {
            self.pq_timer_armed = true;
            self.after(
                std::time::Duration::from_secs(
                    rtci_chat_crypto::pq_ratchet::PQ_HOLD_NUDGE_SECS + 1,
                ),
                super::Timer::PqMaintenance,
            );
        }
    }

    /// A session the pairing made for a contact of the single-device kind (RCP-014 §9.7),
    /// with this client's epoch schedule.
    pub(super) fn with_schedule(&self, session: Ratchet) -> Ratchet {
        session.with_pq_schedule(self.cfg.pq_schedule)
    }

    // ── Unlinking and fork resolution (§7.1, §5.6) ────────────────

    /// Remotely unlink another device of this account (RCP-014 §7.1, MUST-047): issue a new
    /// device list without `device_id_hex`, push it to contacts and siblings, deliver
    /// `Unlink` to the removed device if a session exists, and send a signed `device_revoke`
    /// to the home relay (§8.4).
    pub(super) fn remove_device(&mut self, device_id_hex: &str) -> Result<(), AppError> {
        let device_id_clean = device_id_hex.trim().to_ascii_lowercase();
        let device_id = decode_32(&device_id_clean)
            .ok_or_else(|| AppError::Config("invalid device id".into()))?;
        if self.devices.own_lists().is_forked() {
            return Err(AppError::Link(
                "this account's device lists are forked: merge first".into(),
            ));
        }
        let (_list, actions) = self
            .devices
            .remove_device(self.client.sessions(), &device_id, now_secs())
            .map_err(|e| match e {
                CoreError::NotLinkCapable => AppError::NotLinkCapable,
                CoreError::DeviceRemoved => AppError::DeviceRemoved,
                other => AppError::Link(other.to_string()),
            })?;
        // RCP-014-MUST-047 / §8.4: revoke at the relay with the account key.
        if let Some(ak) = self.devices.own().account_key() {
            let sig = hex::encode(sign_device_revoke(ak, &device_id));
            let pending = PendingRevocation {
                peer_id: self.me.clone(),
                device_id: device_id_clean.clone(),
                signature: sig.clone(),
            };
            if !self
                .state
                .pending_revocations
                .iter()
                .any(|r| r.peer_id == pending.peer_id && r.device_id == pending.device_id)
            {
                self.state.pending_revocations.push(pending);
            }
            if self.registered {
                self.sig.send(ClientFrame::DeviceRevoke {
                    peer_id: self.me.clone(),
                    device_id: device_id_clean.clone(),
                    signature: sig,
                });
            }
        }
        // Deliver the `Unlink` envelope straight onto the removed device's open channel
        // before `DropQueue` tears that channel down.
        let removed_route = Route::device(&self.me, &device_id_clean);
        self.deliver_now(&removed_route, actions);
        self.persist_sessions();
        self.save();
        tracing::info!(
            device = %crate::short_id(&device_id_clean),
            "device unlinked and revocation queued"
        );
        Ok(())
    }

    /// Resolve a fork in this account's device lists (RCP-014 §5.6).
    pub(super) fn merge_fork(&mut self) -> Result<(), AppError> {
        let actions = self
            .devices
            .merge_fork(self.client.sessions(), now_secs(), None)
            .map_err(|e| match e {
                CoreError::NotLinkCapable => AppError::NotLinkCapable,
                CoreError::DeviceRemoved => AppError::DeviceRemoved,
                other => AppError::Link(other.to_string()),
            })?;
        self.apply_actions(actions);
        self.persist_sessions();
        self.save();
        Ok(())
    }

    /// Send any unacknowledged relay device revocations for the current account
    /// (RCP-014-MUST-047, MUST-063).
    pub(super) fn flush_pending_revocations(&self) {
        if !self.registered {
            return;
        }
        for rev in &self.state.pending_revocations {
            if rev.peer_id == self.me {
                self.sig.send(ClientFrame::DeviceRevoke {
                    peer_id: rev.peer_id.clone(),
                    device_id: rev.device_id.clone(),
                    signature: rev.signature.clone(),
                });
            }
        }
    }

    // ── Identity rotation (§13) ───────────────────────────────────

    /// Rotate the account key (RCP-002 §8 under RCP-014 §13).
    pub(super) fn rotate_account(&mut self) -> Result<String, AppError> {
        let rotation = self
            .devices
            .rotate_account(self.client.sessions(), now_secs())
            .map_err(core_err)?;
        // The engine replaced this device's account key and certificate: follow it (the
        // store, the client's identity, the relay registration), then deliver what it made.
        self.persist_own_device();
        self.apply_actions(rotation.actions);
        if let Ok(json) = serde_json::to_vec(&PayloadJson::from(&rotation.payload)) {
            // Sessions that could not send yet get the rotation once they can; the list
            // follows from the engine.
            for key in rotation.not_ready {
                self.state.pending_raw.push(PendingRaw {
                    to: session_ref(&key),
                    msg_type: msg_type::IDENTITY_ROTATE,
                    body: hex::encode(&json),
                });
            }
        }
        self.persist_sessions();
        Ok(self.me.clone())
    }

    /// An IDENTITY_ROTATE in the session `key` (RCP-002 §8.4): from a sibling, the key it
    /// announced is the one the `Recert` that follows is accepted under (RCP-014-MUST-100);
    /// from a contact, the contact is its new account from here on (MUST-102 keeps its
    /// devices known until its first list under the new key arrives).
    pub(super) fn on_identity_rotate(&mut self, route: &Route, key: SessionKey, plaintext: &[u8]) {
        let Ok(json) = serde_json::from_slice::<PayloadJson>(plaintext) else {
            tracing::debug!(peer = %route, "malformed rotation payload");
            return;
        };
        let Ok(payload) = IdentityRotationPayload::try_from(&json) else {
            return;
        };
        let peer = route.peer.clone();
        if peer == self.me {
            if verify_identity_rotation(&payload, &self.my_pk).is_err() {
                tracing::warn!(peer = %route, "a sibling's rotation does not verify");
                return;
            }
            self.devices
                .on_sibling_rotation_announced(key, payload.new_ed25519_pub);
            return;
        }
        let Some(old_pk) = self.account_key_for(&peer) else {
            return;
        };
        if verify_identity_rotation(&payload, &old_pk).is_err() {
            tracing::warn!(peer = %route, "a contact's rotation does not verify");
            return;
        }
        let Some(old_pid) = peer_id_of(&peer) else {
            return;
        };
        let new_pk = payload.new_ed25519_pub;
        let new_peer = hex::encode(PeerId::from_public_key(&new_pk).0);
        tracing::info!(from = %crate::short_id(&peer), to = %crate::short_id(&new_peer), "a contact rotated");
        let actions = self
            .devices
            .on_contact_rotated(self.client.sessions(), &old_pid, new_pk);
        self.rekey_contact(&peer, &new_peer, &new_pk);
        self.apply_actions(actions);
        self.send_watch();
        self.save();
        self.emit(AppEvent::ContactRotated {
            old_peer_id: peer,
            new_peer_id: new_peer,
        });
    }

    /// Everything kept under a contact's old PeerId follows it to the new one.
    fn rekey_contact(&mut self, old: &str, new: &str, new_pk: &[u8; 32]) {
        if let Some(c) = self.state.contacts.iter_mut().find(|c| c.peer_id == old) {
            c.peer_id = new.to_owned();
            c.identity_key = Some(hex::encode(new_pk));
        }
        if let Some(mut list) = self.state.messages.remove(old) {
            for m in &mut list {
                m.peer_id = new.to_owned();
            }
            self.state.messages.insert(new.to_owned(), list);
        }
        if let Some(secs) = self.state.ephemeral_timers.remove(old) {
            self.state.ephemeral_timers.insert(new.to_owned(), secs);
        }
        for t in self.state.transfers.iter_mut() {
            if t.peer_id == old {
                t.peer_id = new.to_owned();
            }
        }
        for e in self.state.queue.iter_mut() {
            if e.peer_id == old {
                e.peer_id = new.to_owned();
            }
        }
        for p in self.state.pending.iter_mut() {
            if p.peer_id == old {
                p.peer_id = new.to_owned();
            }
            for d in p.devices.iter_mut() {
                if d.0 == old {
                    d.0 = new.to_owned();
                }
            }
        }
        for p in self.state.pending_raw.iter_mut() {
            if p.to.0 == old {
                p.to.0 = new.to_owned();
            }
        }
        for c in self.calls.values_mut() {
            if c.info.peer_id == old {
                c.info.peer_id = new.to_owned();
            }
        }
        let moved: Vec<Route> = self
            .peers
            .keys()
            .filter(|r| r.peer == old)
            .cloned()
            .collect();
        for route in moved {
            if let Some(st) = self.peers.remove(&route) {
                self.peers.insert(
                    Route {
                        peer: new.to_owned(),
                        device: route.device,
                    },
                    st,
                );
            }
        }
        if let Some(path) = self.contact_path.remove(old) {
            self.contact_path.insert(new.to_owned(), path);
        }
        if let Some(contact) = self.state.contact(new).cloned() {
            self.emit(AppEvent::ContactUpdated(contact));
        }
    }
}

/// What `initiate` is told about a device's post-quantum standing: for a device on the
/// account's list, the list's `pq` flag (RCP-002-MUST-061, RCP-014-MUST-111: the issuer's
/// statement per device, so a sibling still on classical keys is not refused because
/// another sibling is post-quantum); for a device not on any list, `Some(true)` when a
/// post-quantum bundle or session of the account's was seen once (security review L-8:
/// the window the list closes for listed devices, closed for unlisted ones), else `None`.
pub(super) fn pq_pin(listed: Option<bool>, seen: bool) -> Option<bool> {
    match listed {
        Some(flag) => Some(flag),
        None => seen.then_some(true),
    }
}

#[cfg(test)]
mod pq_pin_tests {
    use super::pq_pin;
    use rtci_chat_crypto::CryptoError;
    use rtci_chat_crypto::pqxdh::{PqPolicy, initiator_session_kind};

    /// Security review L-8: once a post-quantum bundle of a peer was seen, a classical
    /// bundle of theirs is refused under `allowed` as it is for a listed `pq` device
    /// (RCP-002-MUST-061), whether or not the device is on a list.
    #[test]
    fn a_peer_seen_post_quantum_refuses_classical_bundles_afterwards() {
        assert_eq!(pq_pin(None, false), None);
        assert_eq!(pq_pin(Some(false), false), Some(false));
        assert_eq!(pq_pin(Some(true), false), Some(true));
        assert_eq!(pq_pin(None, true), Some(true));
        // A listed device keeps the list's word: a sibling on classical keys is not
        // refused because another sibling of the account is post-quantum.
        assert_eq!(pq_pin(Some(false), true), Some(false));
        assert!(
            initiator_session_kind(false, PqPolicy::Allowed, pq_pin(Some(false), true)).is_ok()
        );
        // An unlisted peer under `allowed`: classical accepted before, refused after.
        assert!(initiator_session_kind(false, PqPolicy::Allowed, pq_pin(None, false)).is_ok());
        assert!(matches!(
            initiator_session_kind(false, PqPolicy::Allowed, pq_pin(None, true)),
            Err(CryptoError::DeviceListedPostQuantum)
        ));
        // A post-quantum bundle is taken either way.
        assert!(initiator_session_kind(true, PqPolicy::Allowed, pq_pin(None, true)).is_ok());
    }
}
