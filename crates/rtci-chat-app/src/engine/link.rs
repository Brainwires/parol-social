//! Linking a device (RCP-014 §6) in the core actor: the link code, the link exchange on the
//! data channel, the own-device session, the grant and the account state, and the switch of
//! the new device into the account.
//!
//! The protocol is `rtci_chat_core::device::link`; this module carries its messages and acts
//! on its outputs.
//!
//! - **The new device** ([`Engine::start_device_link`]): a client whose account has no
//!   contact and no other device (§6.6) makes a new device key and link secret, registers at
//!   the relay under the provisional PeerId `SHA-256(dk)` (MUST-031) and shows the code. Its
//!   identity frame names no device while it is being linked (MUST-033). Once the grant has
//!   verified (MUST-044) the account it made at first start is discarded and it becomes the
//!   granted device: it stores the device and the account's list, takes the contacts, sends
//!   `Done` and registers as the device (dropping the provisional registration, MUST-032).
//! - **The linker** ([`Engine::link_device`]): a link-capable device takes the code
//!   (MUST-028, MUST-029, MUST-046, MUST-097), connects to the provisional PeerId and sends
//!   `LINK_INIT`; after both SAS confirmations it answers the new device's HandshakeInit and,
//!   once the new device's channel binding has verified in that session (MUST-112), signs
//!   the certificate, issues the list with the device added and sends the grant and the
//!   account state (MUST-041 to MUST-043). On `Done`, or 10 minutes after the grant, it pushes
//!   the list (MUST-045).
//!
//! Every link message travels as a `link` frame on the one channel of the exchange, and the
//! grant only as DEVICE_LINK envelopes of the own-device session on that channel (MUST-033,
//! MUST-112). One exchange at a time, in either role (MUST-046).

use std::collections::VecDeque;
use std::sync::Arc;

use rtci_chat_core::device::link::NET_INTERNET_RELAY;
use rtci_chat_core::device::{
    DeviceEngine, Granted, LinkError, LinkOutput, Linker, LinkerState, LinkerTimeout,
    NewDeviceLink, NewDeviceState,
};
use rtci_chat_core::envelope::{EnvelopeReceipt, decrypt_for_key, seal_for_key};
use rtci_chat_core::session::SessionKey;
use rtci_chat_crypto::device::DeviceKeyPair;
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::DeviceLinkMessage;
use rtci_chat_protocol::message::MessageType;
use rtci_chat_protocol::relay_auth::RelayName;
use zeroize::Zeroize;

use super::{Engine, Outgoing, Route, now_secs};
use crate::signaling::{Registration, Signer};
use crate::wire::{DcFrame, msg_type};
use crate::{AppError, AppEvent, now_ms};

const MT_DEVICE_LINK: u8 = MessageType::DeviceLink as u8;

/// The settings state (RCP-014 §6.5) this client sends: an empty CBOR map. It keeps no
/// account-wide settings yet (the TURN server and the policies are this device's).
const EMPTY_SETTINGS: [u8; 1] = [0xa0];

/// The role this device has in the exchange under way.
pub(super) enum LinkRole {
    New(Box<NewDeviceLink>),
    Linker(Box<Linker>),
}

/// The link exchange under way (RCP-014-MUST-046: at most one).
pub(super) struct LinkSlot {
    role: LinkRole,
    /// The channel the exchange runs over: the linker's route to the provisional PeerId; on
    /// the new device, the linker's device once its first link frame arrived (MUST-033:
    /// frames on any other channel are ignored).
    route: Option<Route>,
    /// Link frames waiting for the channel to open.
    outbox: VecDeque<Vec<u8>>,
    /// The linker user's answers (MUST-041): the label and whether the new device is
    /// link-capable. Given with the SAS confirmation.
    choice: Option<(Option<String>, bool)>,
}

impl LinkSlot {
    fn is_new_device(&self) -> bool {
        matches!(self.role, LinkRole::New(_))
    }

    fn session_key(&self) -> Option<SessionKey> {
        match &self.role {
            LinkRole::New(n) => n.session_key(),
            LinkRole::Linker(l) => l.session_key(),
        }
    }
}

fn link_err(e: LinkError) -> AppError {
    match e {
        LinkError::NotLinkCapable => AppError::NotLinkCapable,
        other => AppError::Link(other.to_string()),
    }
}

/// The provisional registration of a device being linked (RCP-014-MUST-031): the provisional
/// PeerId, the device key, no device id and no certificate.
fn provisional_registration(device: &DeviceKeyPair) -> Registration {
    let mut secret = device.secret_bytes();
    let dk = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    let public = dk.public_key_bytes();
    let signer: Signer = Arc::new(move |message: &[u8]| dk.sign(message));
    Registration {
        peer_id: hex::encode(PeerId::from_public_key(&public).0),
        device_key_hex: hex::encode(public),
        device: None,
        signer,
    }
}

impl Engine {
    // ── Queries the rest of the engine asks ──────────────────────────

    /// The connection at `route` is the one a link exchange runs over (or, on a new device
    /// whose linker has not spoken yet, may be): its frames go to the exchange, it has no
    /// path for the user, and its binding waits for the own-device session.
    pub(super) fn link_channel(&self, route: &Route) -> bool {
        match &self.link {
            Some(slot) => match &slot.route {
                Some(r) => r == route,
                None => slot.is_new_device(),
            },
            None => false,
        }
    }

    /// The session the link exchange's channel is under (MUST-112), once open.
    pub(super) fn link_session_for(&self, route: &Route) -> Option<SessionKey> {
        let slot = self.link.as_ref()?;
        (slot.route.as_ref() == Some(route))
            .then(|| slot.session_key())
            .flatten()
    }

    /// This device is being linked and is not a device of the account yet: it takes offers
    /// from whoever scanned its code, and its identity frame names no device (MUST-033).
    /// Returns the provisional PeerId (hex).
    pub(super) fn linking_as_new(&self) -> Option<String> {
        match &self.link.as_ref()?.role {
            LinkRole::New(n) if n.state() != NewDeviceState::Linked => {
                Some(hex::encode(n.provisional_peer_id().0))
            }
            _ => None,
        }
    }

    /// The linker's route to a new device whose channel is not up yet (the code was taken
    /// while the relay was away): offered to again on registration.
    pub(super) fn linker_route_waiting(&self) -> Option<Route> {
        let slot = self.link.as_ref()?;
        if slot.is_new_device() || slot.outbox.is_empty() {
            return None;
        }
        slot.route.clone()
    }

    // ── Starting ──────────────────────────────────────────────────────

    /// The new device's side (RCP-014 §6.1, §6.2): make the device key and the link secret,
    /// register under the provisional PeerId and return the link code to show.
    pub(super) fn start_device_link(&mut self) -> Result<String, AppError> {
        if self.link.is_some() {
            return Err(AppError::Link("a device link is already under way".into()));
        }
        // §6.6: installing a grant discards the account this client made at first start;
        // only one with nothing in it may be linked.
        let siblings = self.devices.own_list().is_some_and(|l| l.devices.len() > 1);
        if !self.state.contacts.is_empty() || siblings {
            return Err(AppError::Link(
                "this device already has contacts or other devices; remove this device from its \
                 account before linking it to another"
                    .into(),
            ));
        }
        let relay = RelayName::from_url(&self.cfg.relay_url)
            .ok()
            .map(|n| n.as_str().to_owned());
        let link = NewDeviceLink::start(
            relay,
            NET_INTERNET_RELAY,
            self.cfg.pq_policy,
            now_secs(),
            now_ms(),
        )
        .map_err(link_err)?;
        let code = link.code().map_err(link_err)?;
        // RCP-014-MUST-031: reachable under the provisional PeerId before the code is shown.
        self.restart_signaling_with(provisional_registration(link.device_key()));
        tracing::info!(
            provisional = %crate::short_id(&hex::encode(link.provisional_peer_id().0)),
            "showing a link code"
        );
        self.link = Some(LinkSlot {
            role: LinkRole::New(Box::new(link)),
            route: None,
            outbox: VecDeque::new(),
            choice: None,
        });
        Ok(code)
    }

    /// The linker's side (RCP-014 §6.1, §6.3): take the code, connect to the new device's
    /// provisional PeerId and send `LINK_INIT` when the channel opens.
    pub(super) fn link_device(&mut self, code: &str) -> Result<(), AppError> {
        if self.link.is_some() {
            return Err(AppError::Link("a device link is already under way".into()));
        }
        let newest = self
            .devices
            .own_list()
            .cloned()
            .ok_or_else(|| AppError::Link("this device holds no list of its account".into()))?;
        let (linker, init) = Linker::scan(code, self.devices.own(), &newest, now_secs(), now_ms())
            .map_err(link_err)?;
        let peer = hex::encode(linker.provisional_peer_id().0);
        let route = Route::legacy(&peer);
        tracing::info!(provisional = %crate::short_id(&peer), "linking a device");
        self.link = Some(LinkSlot {
            role: LinkRole::Linker(Box::new(linker)),
            route: Some(route.clone()),
            outbox: VecDeque::from([init]),
            choice: None,
        });
        // The new device does not know us, so it never offers: we do.
        self.drop_conns_of(&peer);
        let st = self.peer_mut(&route);
        st.online = None;
        st.offline_by_error = false;
        st.quiet_probe = false;
        st.attempt = 0;
        st.failures = 0;
        self.connect(&route, true);
        Ok(())
    }

    /// The user compared the SAS and it matches (RCP-014-MUST-038). On the linker, `label`
    /// and `link_capable` are the user's answers for the new device (MUST-041); the new
    /// device ignores them.
    pub(super) fn confirm_link_sas(
        &mut self,
        label: Option<String>,
        link_capable: bool,
    ) -> Result<(), AppError> {
        let Some(slot) = self.link.as_mut() else {
            return Err(AppError::Link(
                "no device link is waiting for a confirmation".into(),
            ));
        };
        let result = match &mut slot.role {
            LinkRole::New(n) => n.confirm_sas(now_secs(), now_ms()),
            LinkRole::Linker(l) => {
                let label = label
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .map(|l| truncate_label(&l));
                slot.choice = Some((label, link_capable));
                l.confirm_sas(now_ms())
            }
        };
        match result {
            Ok(outputs) => {
                self.apply_link_outputs(outputs);
                Ok(())
            }
            Err(e) if e.is_ignorable() => Err(link_err(e)),
            Err(e) => {
                let reason = e.to_string();
                self.fail_link(&reason);
                Err(link_err(e))
            }
        }
    }

    /// The SAS differs, or the user gave up (RCP-014-MUST-040): abort and erase.
    pub(super) fn cancel_link(&mut self, reason: &str) {
        if let Some(slot) = self.link.as_mut() {
            match &mut slot.role {
                LinkRole::New(n) => n.reject_sas(),
                LinkRole::Linker(l) => l.reject_sas(),
            }
            self.fail_link(reason);
        }
    }

    // ── The channel ───────────────────────────────────────────────────

    /// Send the waiting link frames on the exchange's channel, if it is open.
    pub(super) fn flush_link(&mut self, route: &Route) {
        loop {
            let Some(slot) = self.link.as_ref() else {
                return;
            };
            if slot.route.as_ref() != Some(route) {
                return;
            }
            let Some(payload) = slot.outbox.front().cloned() else {
                return;
            };
            if !self.send_frame(route, Outgoing::Frame(DcFrame::link(&payload))) {
                return;
            }
            if let Some(slot) = self.link.as_mut() {
                slot.outbox.pop_front();
            }
        }
    }

    /// A `link` frame (RCP-014 §4.5) on the channel at `route`.
    pub(super) fn on_link_frame(&mut self, route: &Route, payload: &[u8]) {
        let Some(slot) = self.link.as_mut() else {
            tracing::debug!(peer = %route, "a link frame without a link exchange");
            return;
        };
        // MUST-033: the frames of one exchange on one channel. On the new device the
        // linker's first frame picks it.
        match &slot.route {
            Some(r) if r != route => {
                tracing::debug!(peer = %route, "a link frame on another channel");
                return;
            }
            Some(_) => {}
            None => slot.route = Some(route.clone()),
        }
        let now = (now_secs(), now_ms());
        let result = match &mut slot.role {
            LinkRole::New(n) => n.on_message(payload, &mut self.nonces, now.0, now.1),
            LinkRole::Linker(l) => {
                if rtci_chat_core::bootstrap::pairing::message_type(payload)
                    == Some(rtci_chat_core::bootstrap::pairing::HANDSHAKE_INIT)
                {
                    match l.on_handshake_init(self.devices.own_mut(), payload, now.0, now.1) {
                        Ok((key, ratchet, response)) => {
                            // MUST-112: the own-device session, keyed by the new device under
                            // this account. A one-time pre-key of ours may be spent.
                            let ratchet = self.with_schedule(ratchet);
                            self.client.sessions().add_session_keyed(key, ratchet);
                            self.persist_own_device();
                            self.persist_sessions();
                            Ok(vec![LinkOutput::Send(response)])
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    l.on_message(payload, &mut self.nonces, now.0, now.1)
                }
            }
        };
        match result {
            Ok(outputs) => self.apply_link_outputs(outputs),
            Err(e) if e.is_ignorable() => {
                tracing::debug!(peer = %route, %e, "a link frame was not taken")
            }
            Err(e) => self.fail_link(&e.to_string()),
        }
    }

    fn apply_link_outputs(&mut self, outputs: Vec<LinkOutput>) {
        for output in outputs {
            match output {
                LinkOutput::Send(payload) => {
                    if let Some(slot) = self.link.as_mut() {
                        slot.outbox.push_back(payload);
                    }
                    if let Some(route) = self.link.as_ref().and_then(|s| s.route.clone()) {
                        self.flush_link(&route);
                    }
                }
                LinkOutput::ShowSas(sas) => self.emit(AppEvent::LinkSas {
                    digits: sas.digits,
                    emoji: sas.emoji.iter().collect(),
                }),
                LinkOutput::Session { key, ratchet } => {
                    // The new device opened the own-device session (MUST-112): its first
                    // message is our binding, which gives the linker's session its chain.
                    let ratchet = self.with_schedule(*ratchet);
                    self.client.sessions().add_session_keyed(key, ratchet);
                    self.persist_sessions();
                    if let Some(route) = self.link.as_ref().and_then(|s| s.route.clone()) {
                        self.send_binding(&route);
                    }
                }
            }
        }
    }

    /// An envelope on the exchange's channel: under the own-device session only (MUST-112),
    /// the CHANNEL_BINDING and the DEVICE_LINK bodies of the grant and of `Done`.
    pub(super) fn on_link_envelope(&mut self, route: &Route, bytes: &[u8]) {
        let Some(key) = self.link_session_for(route) else {
            tracing::debug!(peer = %route, "an envelope before the link's session");
            return;
        };
        let (first, released) = match decrypt_for_key(
            self.client.sessions(),
            &key,
            bytes,
            now_secs(),
        ) {
            Ok(EnvelopeReceipt::Decrypted { envelope, released }) => (envelope, released),
            Ok(EnvelopeReceipt::Held) => return,
            Err(e) => {
                tracing::debug!(peer = %route, %e, "an envelope on the link channel did not decrypt");
                return;
            }
        };
        self.persist_sessions();
        // What waited for this envelope's post-quantum epoch follows it (RCP-015-MUST-019).
        for d in std::iter::once(first).chain(released) {
            if self.link_session_for(route) != Some(key) {
                return; // the exchange ended on an earlier message
            }
            match d.msg_type {
                msg_type::CHANNEL_BINDING => {
                    self.on_binding(route, &d.plaintext);
                    let verified = self
                        .peers
                        .get(route)
                        .and_then(|p| p.conn.as_ref())
                        .is_some_and(|c| c.verified);
                    if verified {
                        self.link_channel_verified(route);
                    }
                }
                MT_DEVICE_LINK => match DeviceLinkMessage::from_cbor(&d.plaintext) {
                    Ok(message) => self.on_link_device_message(route, key, message),
                    Err(e) => tracing::debug!(peer = %route, %e, "a malformed DEVICE_LINK body"),
                },
                msg_type::SYSTEM => {}
                other => {
                    tracing::debug!(peer = %route, msg_type = other, "not a link message; ignored")
                }
            }
        }
    }

    /// The channel's binding verified in the own-device session. On the linker that is when
    /// the grant may go (MUST-112).
    fn link_channel_verified(&mut self, route: &Route) {
        let Some(slot) = self.link.as_mut() else {
            return;
        };
        if let LinkRole::Linker(l) = &mut slot.role {
            l.binding_verified();
            if l.ready_to_grant() {
                self.send_grant(route);
            }
        }
    }

    /// The linker's grant (RCP-014 §6.5, MUST-041 to MUST-043): the certificate, the list
    /// with the new device added (issued here, pushed on `Done`, MUST-045), the account key
    /// when the user made the device link-capable, and the account state, in the session.
    fn send_grant(&mut self, route: &Route) {
        let prepared = {
            let Some(slot) = self.link.as_ref() else {
                return;
            };
            let Some((label, link_capable)) = slot.choice.clone() else {
                return;
            };
            let LinkRole::Linker(l) = &slot.role else {
                return;
            };
            let Some(key) = l.session_key() else {
                return;
            };
            let now = now_secs();
            l.certify(self.devices.own(), now)
                .map(|cert| (key, cert, l.entry(label, link_capable, now)))
        };
        let (key, cert, entry) = match prepared {
            Ok(p) => p,
            Err(e) => return self.fail_link(&e.to_string()),
        };
        let now = now_secs();
        let list = match self
            .devices
            .add_linked_device(self.client.sessions(), entry, now)
        {
            Ok((list, actions)) => {
                self.apply_actions(actions);
                list
            }
            Err(e) => return self.fail_link(&format!("the list could not be issued: {e}")),
        };
        let peers: Vec<String> = self
            .state
            .contacts
            .iter()
            .filter(|c| c.identity_key.is_some() && c.pairing.is_none())
            .map(|c| c.peer_id.clone())
            .collect();
        let refs: Vec<&str> = peers.iter().map(String::as_str).collect();
        let Some(contacts) = self.contacts_state(&refs) else {
            return self.fail_link("the contacts could not be encoded");
        };
        let bodies = {
            let Some(LinkRole::Linker(l)) = self.link.as_mut().map(|s| &mut s.role) else {
                return;
            };
            l.grant(
                self.devices.own(),
                cert,
                &list,
                &contacts,
                &EMPTY_SETTINGS,
                None,
                now_ms(),
            )
        };
        let mut bodies = match bodies {
            Ok(b) => b,
            Err(e) => return self.fail_link(&e.to_string()),
        };
        for body in &mut bodies {
            let sent = self.seal_and_send(route, &key, body);
            body.zeroize(); // the Grant may carry the account secret
            if let Err(e) = sent {
                return self.fail_link(&e);
            }
        }
        self.persist_sessions();
        tracing::info!(peer = %route, "grant sent to the new device");
    }

    /// Seal a DEVICE_LINK body in the own-device session (with the RCP-015 §5.7 carrier
    /// first when the session owes one) and write it to the exchange's channel.
    fn seal_and_send(
        &mut self,
        route: &Route,
        key: &SessionKey,
        body: &[u8],
    ) -> Result<(), String> {
        let sealed = seal_for_key(
            self.client.sessions(),
            key,
            MT_DEVICE_LINK,
            body,
            now_secs(),
            None,
        )
        .map_err(|e| format!("a link message could not be sealed: {e}"))?;
        if let Some(carrier) = &sealed.carrier
            && !self.send_raw(route, &hex::encode(carrier))
        {
            return Err("the channel to the other device closed".into());
        }
        if !self.send_raw(route, &hex::encode(&sealed.envelope)) {
            return Err("the channel to the other device closed".into());
        }
        self.persist_sessions();
        Ok(())
    }

    fn on_link_device_message(
        &mut self,
        route: &Route,
        key: SessionKey,
        message: DeviceLinkMessage,
    ) {
        let Some(slot) = self.link.as_mut() else {
            return;
        };
        match &mut slot.role {
            LinkRole::New(n) => match n.on_link_message(message) {
                Ok(Some(granted)) => self.install_grant(route, key, granted),
                Ok(None) => {}
                Err(e) if e.is_ignorable() => {
                    tracing::debug!(peer = %route, %e, "a DEVICE_LINK body was not taken")
                }
                Err(e) => self.fail_link(&e.to_string()),
            },
            LinkRole::Linker(l) => match message {
                DeviceLinkMessage::Done { device_id } => match l.on_done(&device_id) {
                    Ok(()) => self.finish_linking(true),
                    Err(e) => tracing::debug!(peer = %route, %e, "a Done that was not taken"),
                },
                _ => tracing::debug!(peer = %route, "a DEVICE_LINK body the linker does not take"),
            },
        }
    }

    /// The new device's grant verified (MUST-044): this client becomes the granted device of
    /// the account (§6.6). The account it made at first start is discarded; the device, the
    /// list and the contacts are stored; `Done` goes to the linker in the session; the
    /// device registers as `(PeerId, device_id)` with its certificate, which drops the
    /// provisional registration (MUST-032).
    fn install_grant(&mut self, route: &Route, key: SessionKey, granted: Granted) {
        let done = match self.link.as_ref().map(|s| &s.role) {
            Some(LinkRole::New(n)) => n.done_message(),
            _ => return,
        };
        let Granted {
            own,
            list,
            contacts,
            settings: _,
            history: _,
        } = granted;
        let link_capable = own.is_link_capable();
        let mut engine = match DeviceEngine::new(own, list) {
            Ok(e) => e,
            Err(e) => return self.fail_link(&format!("the grant could not be installed: {e}")),
        };
        engine.set_pq_schedule(self.cfg.pq_schedule);
        let old_me = std::mem::replace(&mut self.me, hex::encode(engine.peer_id().0));
        self.devices = engine;
        self.my_pk = self.devices.own().account_public();
        self.my_device = hex::encode(self.devices.device_id());
        self.state.device_lists.remove(&old_me);
        self.contact_path.remove(&old_me);
        match self.devices.lists_state(None) {
            Ok(Some(bytes)) => {
                self.state.device_lists.insert(self.me.clone(), bytes);
            }
            Ok(None) => {}
            Err(e) => tracing::error!(%e, "encoding the account's list failed"),
        }
        // The device is stored, and the account key with it where it is link-capable; the
        // client's identity follows (a device without the account key keeps the key the
        // store holds, which is no longer an account's).
        self.persist_own_device();
        if let Some(ak) = self.devices.own().account_key_copy() {
            self.client.replace_identity_preserving_sessions(ak);
        }
        // §6.6: Done in the session, then register as the device; the contacts are taken
        // once the registration is under way, so that nothing is offered to them under the
        // provisional PeerId.
        match done {
            Ok(body) => {
                if let Err(e) = self.seal_and_send(route, &key, &body) {
                    tracing::warn!(peer = %route, %e, "Done could not be sent; the linker pushes the list after its timeout");
                }
            }
            Err(e) => tracing::warn!(%e, "no Done to send"),
        }
        self.link = None;
        self.mls.rebind_device(self.devices.own());
        self.restart_signaling();
        // The account's contacts, with their keys and lists (§6.5): connections to their
        // devices follow the registration.
        self.on_contacts_state(&contacts);
        self.persist_sessions();
        self.save();
        tracing::info!(account = %crate::short_id(&self.me), "this device was linked to the account");
        self.emit(AppEvent::DeviceLinked {
            peer_id: self.me.clone(),
            device_id: self.my_device.clone(),
            link_capable,
        });
    }

    /// The linker's end (MUST-045): the list goes to the contacts and the siblings, the
    /// channel to the provisional PeerId is closed (the new device is reached as a sibling
    /// from now on), and the user is told — and told too when `Done` did not arrive.
    fn finish_linking(&mut self, done: bool) {
        let Some(slot) = self.link.take() else {
            return;
        };
        let device = match &slot.role {
            LinkRole::Linker(l) => hex::encode(l.new_device_id()),
            LinkRole::New(_) => return,
        };
        match self
            .devices
            .push_own_list(self.client.sessions(), now_secs())
        {
            Ok(actions) => self.apply_actions(actions),
            Err(e) => tracing::warn!(%e, "the new list could not be pushed"),
        }
        if let Some(route) = slot.route {
            self.drop_conn(&route);
            self.peers.remove(&route);
        }
        if !done {
            self.emit(AppEvent::Notice(
                "The new device did not confirm that it was linked. It is on the account's \
                 device list; remove it there if it is not yours."
                    .into(),
            ));
        }
        self.emit(AppEvent::LinkComplete {
            device_id: device,
            confirmed: done,
        });
        self.save();
    }

    /// The exchange failed: everything of it is erased; a new device registers as itself
    /// again (MUST-032), a linker closes the channel (a list already issued stands).
    pub(super) fn fail_link(&mut self, reason: &str) {
        // A grant that went out stands with its list (§6.7): the linker finishes as if
        // `Done` had not come.
        let granting = matches!(
            self.link.as_ref().map(|s| &s.role),
            Some(LinkRole::Linker(l)) if l.state() == LinkerState::Granting
        );
        if granting {
            self.finish_linking(false);
            return;
        }
        let Some(mut slot) = self.link.take() else {
            return;
        };
        tracing::info!(%reason, "device link aborted");
        let (key, new_device) = match &mut slot.role {
            LinkRole::New(n) => {
                let key = n.session_key();
                n.abort();
                (key, true)
            }
            LinkRole::Linker(l) => {
                let key = l.session_key();
                l.abort();
                (key, false)
            }
        };
        if let Some(key) = key {
            self.client.sessions().remove_session_keyed(&key);
        }
        if new_device {
            // MUST-032: the provisional registration goes; this client is itself again.
            self.restart_signaling();
        }
        if let Some(route) = slot.route {
            self.drop_conn(&route);
            self.peers.remove(&route);
        }
        self.persist_sessions();
        self.emit(AppEvent::LinkFailed {
            reason: reason.to_owned(),
        });
        self.emit(AppEvent::Notice(format!(
            "Linking the device failed: {reason}"
        )));
    }

    /// The exchange's timeouts (RCP-014 §6.3, §6.4, §6.7), from the tick.
    pub(super) fn tick_link(&mut self) {
        let now = now_ms();
        let outcome = match self.link.as_mut() {
            None => return,
            Some(slot) => match &mut slot.role {
                LinkRole::New(n) => {
                    let showing = n.state() == NewDeviceState::Showing;
                    n.check_timeout(now).err().map(|e| {
                        Err(if showing {
                            "the link code expired".to_owned()
                        } else {
                            e.to_string()
                        })
                    })
                }
                LinkRole::Linker(l) => match l.check_timeout(now) {
                    Ok(Some(LinkerTimeout::DoneMissing)) => Some(Ok(())),
                    Ok(None) => None,
                    Err(e) => Some(Err(e.to_string())),
                },
            },
        };
        match outcome {
            None => {}
            Some(Ok(())) => self.finish_linking(false),
            Some(Err(reason)) => self.fail_link(&reason),
        }
    }

    /// The channel of the exchange was lost: before the grant there is nothing to resume.
    pub(super) fn link_channel_lost(&mut self, route: &Route) {
        let ours = self
            .link
            .as_ref()
            .is_some_and(|s| s.route.as_ref() == Some(route));
        if ours {
            self.fail_link("the connection to the other device was lost");
        }
    }
}

/// A label cut to the 64 bytes a list entry holds (RCP-014-MUST-008), at a character
/// boundary.
fn truncate_label(label: &str) -> String {
    let mut end = label.len().min(rtci_chat_protocol::device::MAX_LABEL_BYTES);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label[..end].to_owned()
}
