//! The device engine: lists, fan-out, held envelopes, forks, unlink, rotation (RCP-014 §5,
//! §7, §9, §13). See the module documentation of [`crate::device`].
//!
//! Everything here is sans-I/O. A method that would send returns [`Action::Send`] with the
//! envelope already encrypted to one device; one that needs a session this device does not
//! have returns [`Action::OpenSession`] (the caller opens it with [`super::handshake`] and
//! tries again); a change the caller must store is an [`Action::Persist`]; what the user is
//! to be told is an [`Action::Event`].

use std::collections::{BTreeSet, HashMap, VecDeque};

use rand::RngCore;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, device_id as device_id_of};
use rtci_chat_crypto::pq_ratchet::PqSchedule;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::device::{
    AccountKeySecret, AccountLists, DeviceEntry, DeviceLinkMessage, DeviceList, DeviceListMessage,
    DeviceSyncMessage, DeviceSyncReceived, DeviceSyncSent, MergeOutcome, Outcome, Refusal,
};
use rtci_chat_protocol::identity_rotation::{IdentityRotationPayload, rotate_identity};
use rtci_chat_protocol::message::MessageType;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use super::hold::HeldEnvelopes;
use super::own::OwnDevice;
use crate::CoreError;
use crate::envelope::{
    EnvelopeReceipt, decrypt_for_key, encrypt_for_key, peek_header, seal_for_key,
};
use crate::identity_rotation::PayloadJson;
use crate::session::{DeviceId, Ratchet, SessionKey, SessionManager};

/// A list is sent in answer to a stale `dlv` at most once per minute per sending device
/// (RCP-014-MUST-024, the SHOULD).
pub const DLV_REPLY_INTERVAL_SECS: u64 = 60;
/// A contact's list is requested for held envelopes at most once per minute per contact.
pub const LIST_REQUEST_INTERVAL_SECS: u64 = 60;
/// How many `(to, id)` pairs of synced messages are remembered for deduplication
/// (RCP-014-MUST-071).
const SYNCED_MEMORY: usize = 1024;
/// A RCP-015-SHOULD-001 nudge goes to one session at most this often while its hold lasts.
const PQ_NUDGE_INTERVAL_SECS: u64 = 60;

const MT_TEXT: u8 = MessageType::Text as u8;
const MT_CONTROL: u8 = MessageType::Control as u8;
const MT_CALL_SIGNAL: u8 = MessageType::CallSignal as u8;
const MT_FILE_TRANSFER: u8 = MessageType::FileTransfer as u8;
const MT_IDENTITY_ROTATE: u8 = MessageType::IdentityRotate as u8;
const MT_DEVICE_LIST: u8 = MessageType::DeviceList as u8;
const MT_DEVICE_LINK: u8 = MessageType::DeviceLink as u8;
const MT_DEVICE_SYNC: u8 = MessageType::DeviceSync as u8;

/// Content message types (RCP-014 §9.3): fanned out to every device of the contact.
fn is_content(msg_type: u8) -> bool {
    matches!(
        msg_type,
        MT_TEXT | MT_CONTROL | MT_FILE_TRANSFER | MT_CALL_SIGNAL
    )
}

/// Content types copied to the account's own devices (RCP-014-MUST-070): CALL_SIGNAL is not.
fn is_synced(msg_type: u8) -> bool {
    matches!(msg_type, MT_TEXT | MT_CONTROL | MT_FILE_TRANSFER)
}

/// What an envelope is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundKind {
    /// A content message (RCP-014 §9.3).
    Content,
    /// A DEVICE_SYNC `Sent` to one of the account's own devices (§9.4).
    DeviceSync,
    /// A DEVICE_LIST `list` or `request` (§5.3).
    DeviceList,
    /// A DEVICE_LINK (§7: `Unlink`).
    DeviceLink,
    /// An IDENTITY_ROTATE (§13).
    IdentityRotate,
}

/// One envelope to carry to one device.
#[derive(Clone, PartialEq, Eq)]
pub struct Outbound {
    pub to: SessionKey,
    /// The wire-ready, padded RCP-001 envelope.
    pub envelope: Vec<u8>,
    pub kind: OutboundKind,
    /// The carrier of RCP-015 §5.7, when the rule applied: an empty CONTROL envelope with the
    /// due post-quantum key or ciphertext, which goes on the wire to the same device
    /// immediately before `envelope`.
    pub carrier: Option<Vec<u8>>,
}

impl Outbound {
    /// The envelopes in the order they go on the wire: the carrier first, when there is one.
    pub fn in_order(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.carrier.iter().chain(std::iter::once(&self.envelope))
    }
}

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound")
            .field("to", &self.to)
            .field("len", &self.envelope.len())
            .field("kind", &self.kind)
            .field("carrier", &self.carrier.as_ref().map(Vec::len))
            .finish()
    }
}

/// What the caller must store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Persist {
    /// The lists held for this account changed ([`DeviceEngine::lists_state`]).
    Lists(PeerId),
    /// This device's own identity changed ([`OwnDevice::to_stored`]).
    OwnDevice,
}

/// What the user is told, or what the application has to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceEvent {
    /// A contact's accepted list adds a device (RCP-014-MUST-020): tell the user, naming the
    /// label (or "unnamed device") and `added`, in the conversation with the contact.
    ContactDeviceAdded { peer_id: PeerId, entry: DeviceEntry },
    /// A contact's accepted list removed a device (RCP-014-MUST-020, the SHOULD).
    ContactDeviceRemoved { peer_id: PeerId, entry: DeviceEntry },
    /// A list was accepted for a contact: its devices now. Also emitted for the first list.
    ContactListAccepted {
        peer_id: PeerId,
        version: u64,
        devices: Vec<DeviceEntry>,
        /// `prev_hash` named no list held: a list was missed (RCP-014-MAY-001).
        gap: bool,
    },
    /// A contact's lists forked (§5.6). With `conflict`, the branches have no device in
    /// common: nothing new is sent to the contact and the user is told (RCP-014-MUST-094).
    ContactFork {
        peer_id: PeerId,
        branches: usize,
        conflict: bool,
    },
    /// This device accepted a list of its own account naming it: its siblings now.
    OwnListAccepted {
        version: u64,
        added: Vec<DeviceEntry>,
        removed: Vec<DeviceEntry>,
    },
    /// The own account's lists forked. `merge` says what a link-capable device should do
    /// about it when it is not done here: it is `None` when the merge was issued or needs no
    /// issuing, otherwise the user has to decide (RCP-014-MUST-093, MUST-095) or another
    /// device is expected to merge first (RCP-014-SHOULD-010; [`DeviceEngine::merge_fork`]
    /// after 10 minutes). With `on_every_branch` false this device is absent from a branch:
    /// it sends nothing new until a merge names it (RCP-014-MUST-089; see
    /// [`DeviceEngine::in_conflict`]).
    OwnFork {
        branches: usize,
        on_every_branch: bool,
        merge: Option<MergeOutcome>,
    },
    /// This device is no longer on its account's list (RCP-014-MUST-019, MUST-049): the
    /// caller wipes everything and tells the user. The engine sends nothing from now on.
    OwnDeviceRemoved,
    /// A sibling left the account (RCP-014-MUST-051); a link-capable device issued the list
    /// without it (the actions carry the push), any other tells the user.
    SiblingLeft { device_id: DeviceId },
    /// An envelope from a device not on the contact's list is held and no device of that
    /// account has a session to ask for the list (RCP-014-MUST-026): the caller connects to
    /// one.
    ListWanted { peer_id: PeerId },
    /// A list of the own account was issued (added or removed a device, merged a fork,
    /// rotated).
    OwnListIssued { version: u64 },
}

/// One of the caller's duties after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Carry this envelope to its device (or queue it, RCP-014-MUST-069).
    Send(Outbound),
    /// Open a session with this device first (RCP-014 §9.2) and retry what produced this.
    OpenSession(SessionKey),
    /// A session with this device exists but cannot send yet: this device answered the
    /// handshake and the initiator's first message has not arrived (RCP-002 §5.4). The
    /// engine sends its lists to the device as soon as that message is received; anything
    /// else is retried then.
    AwaitSession(SessionKey),
    /// Drop the queue of this device: it left the list (RCP-014-MUST-069).
    DropQueue(SessionKey),
    /// A held envelope whose sender is now on the list (RCP-014-MUST-026): feed it to
    /// [`DeviceEngine::receive`] again.
    ReleaseHeld {
        from: SessionKey,
        envelope: Vec<u8>,
    },
    Persist(Persist),
    Event(DeviceEvent),
}

/// Why a content message was not fanned out to the contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FanoutBlocked {
    /// The contact's fork branches share no device (RCP-014-MUST-094): send nothing new,
    /// keep the message queued for the devices the merge names.
    DevicesInConflict,
}

/// The envelopes of one content message (RCP-014 §9.3, §9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fanout {
    /// The message's id: the first envelope's `message_id`, which the DEVICE_SYNC copies
    /// name (§4.4).
    pub message_id: [u8; 16],
    /// One envelope per device of the contact on its sending set (dest_device_id, dlv) and
    /// one DEVICE_SYNC per own sibling.
    pub envelopes: Vec<Outbound>,
    /// Devices on the set this device has no session with, or whose session cannot send yet
    /// (the initiator's first message has not arrived): open one (§9.2) or wait for it, then
    /// send the message (the caller keeps the plaintext for that).
    pub missing_sessions: Vec<SessionKey>,
    pub blocked: Option<FanoutBlocked>,
}

/// Why a received envelope was discarded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discard {
    /// `dest_device_id` names another device (RCP-014-MUST-014).
    NotForThisDevice,
    /// The sender's account is no contact: no account key is held (§5.5 item 3).
    UnknownAccount,
    /// The sender's device is not on the list and the hold is full (RCP-014-MUST-026).
    NoRoomToHold,
    /// A DEVICE_SYNC or DEVICE_LINK from a device that is not of this account
    /// (RCP-014-MUST-011, MUST-012).
    NotFromOwnAccount,
    /// A DEVICE_LIST whose list is of neither the sender's account nor this one (§4.2), or a
    /// body that does not parse (RCP-014-MUST-010).
    Malformed,
    /// A synced message already recorded (RCP-014-MUST-071, MUST-110).
    Duplicate,
    /// A DEVICE_SYNC `Received` for a contact whose device list this device holds
    /// (RCP-014-MUST-110): that contact's devices sent to this device themselves.
    SyncedForListedContact,
    /// A list that was refused (RCP-014-MUST-017, MUST-018, MUST-092).
    ListRefused(Refusal),
}

/// What a received envelope was.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ReceivedKind {
    /// A content message from a contact's device (or a legacy contact): show it.
    Content {
        from: SessionKey,
        msg_type: u8,
        body: Vec<u8>,
        message_id: [u8; 16],
        timestamp: u64,
    },
    /// A copy of a message this account sent from another device (RCP-014-MUST-012,
    /// MUST-071): record it as sent to `sent.to`, never as received.
    Synced {
        from_device: DeviceId,
        sent: DeviceSyncSent,
    },
    /// A copy of a message a sibling received from a single-device contact
    /// (RCP-014-MUST-110): record it as received from `received.from`.
    SyncedReceived {
        from_device: DeviceId,
        received: DeviceSyncReceived,
    },
    /// A linking message from a sibling (§6.5, §6.6): the link flow's.
    Link {
        from_device: DeviceId,
        message: DeviceLinkMessage,
    },
    /// A DEVICE_LIST, dealt with; the actions say what followed.
    DeviceList,
    /// The sender's device is not on its account's list: the envelope is held and the list
    /// requested (RCP-014-MUST-026).
    Held,
    /// The envelope is under the next post-quantum epoch of its session and that key does
    /// not exist yet: the session holds it (RCP-015 §6.3, MUST-019) and nothing changed; it
    /// is dealt with, as [`Received::released`], when the message that completes the epoch
    /// arrives.
    HeldForEpoch,
    Discarded(Discard),
}

/// A received envelope and the caller's duties that follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub kind: ReceivedKind,
    /// What the envelopes a post-quantum session released with this one were
    /// (RCP-015-MUST-019), in the order held, each dealt with as a newly arrived envelope;
    /// their actions are in `actions`. Empty for a classical session.
    pub released: Vec<ReceivedKind>,
    pub actions: Vec<Action>,
}

impl Received {
    fn discarded(d: Discard) -> Self {
        Self {
            kind: ReceivedKind::Discarded(d),
            released: Vec::new(),
            actions: Vec::new(),
        }
    }
}

/// What an identity rotation produced (RCP-014 §13).
pub struct Rotation {
    /// The RCP-002 §8 payload, signed by the old account key.
    pub payload: IdentityRotationPayload,
    /// The version 1 list under the new account key, same entries (RCP-014-MUST-088).
    pub new_list: DeviceList,
    /// A certificate under the new account key for every device on the list, this one's
    /// included. Each sibling with a session was sent its own as a DEVICE_LINK `Recert`
    /// (RCP-014-MUST-100); a sibling in `not_ready` gets it from the caller.
    pub certificates: Vec<DeviceCertificate>,
    /// Per session: the IDENTITY_ROTATE envelope, then (to device sessions) the DEVICE_LIST.
    pub actions: Vec<Action>,
    /// Sessions that could not send yet (see [`Action::AwaitSession`]): the caller sends them
    /// the rotation ([`IdentityRotationPayload`], as [`crate::identity_rotation::PayloadJson`])
    /// once they can; the list follows from the engine.
    pub not_ready: Vec<SessionKey>,
}

/// What encrypting to one device gave.
enum Encrypted {
    Sent(Outbound, [u8; 16]),
    /// No session with the device.
    NoSession(SessionKey),
    /// A session that cannot send until the initiator's first message arrives.
    NotReady(SessionKey),
}

/// The stored form of the lists held for one account.
#[derive(Serialize, Deserialize)]
struct ListsState {
    account_key: ByteBuf,
    branches: Vec<ByteBuf>,
    parent: Option<ByteBuf>,
}

/// The device lists and sessions of one account's device: see the module documentation.
pub struct DeviceEngine {
    own: OwnDevice,
    own_lists: AccountLists,
    /// The RCP-014 contacts: the lists held for each. A contact with no entry is of the
    /// single-device kind (§9.7).
    contacts: HashMap<PeerId, AccountLists>,
    /// Per sibling session, the new account key an IDENTITY_ROTATE verified in it announced
    /// (RCP-014-MUST-100: a `Recert` is accepted only under that key).
    announced_rotations: HashMap<SessionKey, [u8; 32]>,
    held: HeldEnvelopes,
    /// Devices of an account that rotated (§13) and has no list under its new key yet: they
    /// were on the list under the old key, and the first list under the new key arrives from
    /// one of them. Cleared when a list is accepted.
    carried_over: HashMap<PeerId, BTreeSet<DeviceId>>,
    /// Sessions a list could not be sent to because they could not send yet: the lists go
    /// out when the first message from the device arrives.
    pending_push: BTreeSet<SessionKey>,
    dlv_replied: HashMap<SessionKey, u64>,
    list_requested: HashMap<PeerId, u64>,
    synced_seen: VecDeque<([u8; 32], [u8; 16])>,
    /// `(from, id)` of the `Received` copies recorded (RCP-014-MUST-110).
    synced_received_seen: VecDeque<([u8; 32], [u8; 16])>,
    removed: bool,
    /// The RCP-015 epoch schedule of the post-quantum sessions this engine adds
    /// (RCP-015-MAY-001).
    pq_schedule: PqSchedule,
    /// When each session was last sent the nudge of RCP-015-SHOULD-001.
    pq_nudged: HashMap<SessionKey, u64>,
}

impl DeviceEngine {
    /// A device with its account's `list` (the first list of a new account, RCP-014-MUST-016,
    /// or the list a linker granted). The list must name this device and verify under its
    /// account key.
    pub fn new(own: OwnDevice, list: DeviceList) -> Result<Self, CoreError> {
        let mut own_lists = AccountLists::new(own.account_public());
        match own_lists.receive(list) {
            Outcome::Accepted(_) => {}
            Outcome::Refused(r) => {
                return Err(CoreError::SessionError(format!(
                    "own device list refused: {r:?}"
                )));
            }
            Outcome::ForkRecorded(_) => unreachable!("a first list cannot fork"),
        }
        if !own_lists.names_on_every_branch(&own.device_id()) {
            return Err(CoreError::DeviceRemoved);
        }
        Ok(Self::assemble(own, own_lists, HashMap::new()))
    }

    /// Restore from storage: the own device, the lists held for the own account and for each
    /// contact (decoded with [`Self::lists_from_state`]).
    pub fn restore(
        own: OwnDevice,
        own_lists: AccountLists,
        contacts: impl IntoIterator<Item = (PeerId, AccountLists)>,
    ) -> Result<Self, CoreError> {
        if own_lists.account_key() != &own.account_public() {
            return Err(CoreError::SessionError(
                "own lists are not under the own account key".into(),
            ));
        }
        let removed =
            own_lists.version().is_some() && !own_lists.names_on_every_branch(&own.device_id());
        let mut engine = Self::assemble(own, own_lists, contacts.into_iter().collect());
        engine.removed = removed;
        Ok(engine)
    }

    fn assemble(
        own: OwnDevice,
        own_lists: AccountLists,
        contacts: HashMap<PeerId, AccountLists>,
    ) -> Self {
        Self {
            own,
            own_lists,
            contacts,
            announced_rotations: HashMap::new(),
            held: HeldEnvelopes::new(),
            carried_over: HashMap::new(),
            pending_push: BTreeSet::new(),
            dlv_replied: HashMap::new(),
            list_requested: HashMap::new(),
            synced_seen: VecDeque::new(),
            synced_received_seen: VecDeque::new(),
            removed: false,
            pq_schedule: PqSchedule::DEFAULT,
            pq_nudged: HashMap::new(),
        }
    }

    /// Use `schedule` for the epochs of every post-quantum session added from now on
    /// (RCP-015-MAY-001; the default is the specification's).
    pub fn set_pq_schedule(&mut self, schedule: PqSchedule) {
        self.pq_schedule = schedule;
    }

    /// The epoch schedule post-quantum sessions are added with.
    pub fn pq_schedule(&self) -> PqSchedule {
        self.pq_schedule
    }

    // ── State ─────────────────────────────────────────────────────────────

    pub fn own(&self) -> &OwnDevice {
        &self.own
    }

    pub fn own_mut(&mut self) -> &mut OwnDevice {
        &mut self.own
    }

    pub fn peer_id(&self) -> PeerId {
        self.own.peer_id()
    }

    pub fn device_id(&self) -> DeviceId {
        self.own.device_id()
    }

    /// The lists held for the own account.
    pub fn own_lists(&self) -> &AccountLists {
        &self.own_lists
    }

    /// The newest list of the own account this device holds (the first branch when forked).
    pub fn own_list(&self) -> Option<&DeviceList> {
        self.own_lists.held()
    }

    /// The lists held for a RCP-014 contact; `None` for a contact of the single-device kind.
    pub fn contact_lists(&self, peer_id: &PeerId) -> Option<&AccountLists> {
        self.contacts.get(peer_id)
    }

    /// The RCP-014 contacts.
    pub fn contacts(&self) -> impl Iterator<Item = &PeerId> {
        self.contacts.keys()
    }

    /// Whether this device was removed from its account (RCP-014-MUST-049).
    pub fn is_removed(&self) -> bool {
        self.removed
    }

    /// Whether this device is absent from a branch of its own account's fork
    /// (RCP-014-MUST-089): it then sends nothing new. It does not wipe: §7.2's wipe follows an
    /// *accepted* list that does not name the device (MUST-019, MUST-049), and a device added on
    /// one branch "waits for the merge" (§5.6 rule 1); a link-capable device in this position is
    /// the one §5.6 rule 5 asks to confirm (MUST-093), which it could not do once wiped.
    pub fn in_conflict(&self) -> bool {
        self.own_lists.is_forked() && !self.own_lists.names_on_every_branch(&self.own.device_id())
    }

    /// The envelopes held from devices not on their list.
    pub fn held(&self) -> &HeldEnvelopes {
        &self.held
    }

    /// Know a contact as a RCP-014 account: `account_key` is the key pairing gave (its lists
    /// verify under it and nothing else, RCP-014-MUST-017). Nothing changes for a contact
    /// already known.
    pub fn add_contact(&mut self, peer_id: PeerId, account_key: [u8; 32]) {
        self.contacts
            .entry(peer_id)
            .or_insert_with(|| AccountLists::new(account_key));
    }

    /// Forget a contact: its lists, its sessions and what was held from it.
    pub fn remove_contact(&mut self, sessions: &SessionManager, peer_id: &PeerId) -> Vec<Action> {
        self.contacts.remove(peer_id);
        self.held.drop_for(peer_id);
        let mut actions: Vec<Action> = sessions
            .sessions_with(peer_id)
            .into_iter()
            .map(Action::DropQueue)
            .collect();
        sessions.remove_sessions_with(peer_id);
        actions.push(Action::Persist(Persist::Lists(*peer_id)));
        actions
    }

    /// The stored form of the lists held for `peer_id` (`None`: the own account), or `None`
    /// when the account is not known.
    pub fn lists_state(&self, peer_id: Option<&PeerId>) -> Result<Option<Vec<u8>>, CoreError> {
        let lists = match peer_id {
            None => &self.own_lists,
            Some(p) => match self.contacts.get(p) {
                Some(l) => l,
                None => return Ok(None),
            },
        };
        let cbor = |l: &DeviceList| l.to_cbor().map(ByteBuf::from).map_err(CoreError::Protocol);
        let state = ListsState {
            account_key: ByteBuf::from(lists.account_key().to_vec()),
            branches: lists
                .branches()
                .iter()
                .map(cbor)
                .collect::<Result<_, _>>()?,
            parent: lists.parent().map(cbor).transpose()?,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&state, &mut out).map_err(|e| {
            CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborEncode(e.to_string()))
        })?;
        Ok(Some(out))
    }

    /// Decode what [`Self::lists_state`] produced. Every list is verified again under the
    /// stored account key.
    pub fn lists_from_state(bytes: &[u8]) -> Result<AccountLists, CoreError> {
        let state: ListsState = ciborium::from_reader(bytes).map_err(|e| {
            CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborDecode(e.to_string()))
        })?;
        let account_key: [u8; 32] = state
            .account_key
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::SessionError("stored lists: account key".into()))?;
        let branches = state
            .branches
            .iter()
            .map(|b| DeviceList::from_cbor(b).map_err(CoreError::Protocol))
            .collect::<Result<Vec<_>, _>>()?;
        let parent = state
            .parent
            .as_ref()
            .map(|p| DeviceList::from_cbor(p).map_err(CoreError::Protocol))
            .transpose()?;
        AccountLists::from_parts(account_key, branches, parent).map_err(CoreError::DeviceList)
    }

    /// The own account's other devices to send to: those on every branch held, this one
    /// excluded (RCP-014-MUST-070, MUST-089).
    pub fn sibling_ids(&self) -> Vec<DeviceId> {
        let me = self.own.device_id();
        self.own_lists
            .sending_set()
            .unwrap_or_default()
            .into_iter()
            .filter(|d| *d != me)
            .collect()
    }

    /// Whether `device_id` is named on any list held for `peer_id` (the own account when it
    /// is this device's PeerId). For a fork, any branch counts: a device on one branch is
    /// the account's by the account key's word, and only *sending* is restricted to the
    /// intersection (RCP-014-MUST-089).
    fn names_device(&self, peer_id: &PeerId, device_id: &DeviceId) -> Option<bool> {
        let lists = if *peer_id == self.own.peer_id() {
            &self.own_lists
        } else {
            self.contacts.get(peer_id)?
        };
        if lists.version().is_none()
            && let Some(carried) = self.carried_over.get(peer_id)
        {
            return Some(carried.contains(device_id));
        }
        Some(lists.branches().iter().any(|b| b.names(device_id)))
    }

    // ── Sending ───────────────────────────────────────────────────────────

    /// Encrypt `body` to the session under `to`, or say why it cannot be done now.
    #[allow(clippy::too_many_arguments)]
    fn to_device(
        &self,
        sessions: &SessionManager,
        to: SessionKey,
        msg_type: u8,
        body: &[u8],
        now_secs: u64,
        dlv: Option<u64>,
        kind: OutboundKind,
    ) -> Result<Encrypted, CoreError> {
        match sessions.can_send(&to) {
            None => return Ok(Encrypted::NoSession(to)),
            Some(false) => return Ok(Encrypted::NotReady(to)),
            Some(true) => {}
        }
        // RCP-015 §5.7: a near-limit message that a due key or ciphertext would push past the
        // largest bucket gets a carrier before it.
        let sealed = seal_for_key(sessions, &to, msg_type, body, now_secs, dlv)?;
        Ok(Encrypted::Sent(
            Outbound {
                to,
                envelope: sealed.envelope,
                kind,
                carrier: sealed.carrier,
            },
            sealed.message_id,
        ))
    }

    /// A session with `key` was opened (§9.2): keep it, and when this device initiated,
    /// send the first message of the session now (RCP-002-MUST-021): the own account's
    /// newest list (RCP-014-MUST-021: the push rides on the new session). A responder sends
    /// nothing until that first message arrives (it has no sending chain before it,
    /// RCP-002 §5.4); the engine sends it its lists then.
    pub fn session_opened(
        &mut self,
        sessions: &SessionManager,
        key: SessionKey,
        session: impl Into<Ratchet>,
        initiator: bool,
        now_secs: u64,
    ) -> Result<Vec<Action>, CoreError> {
        let session = session.into().with_pq_schedule(self.pq_schedule);
        sessions.add_session_keyed(key, session);
        self.pq_nudged.remove(&key);
        let mut actions = Vec::new();
        if initiator {
            let branches = self.own_lists.branches().to_vec();
            self.lists_to(sessions, key, &branches, now_secs, &mut actions)?;
        } else {
            self.pending_push.insert(key);
        }
        Ok(actions)
    }

    /// Send a content message to contact `to` (RCP-014 §9.3, §9.4): one envelope per device
    /// on the contact's sending set, each with `dest_device_id` and `dlv`
    /// (RCP-014-MUST-068), none to a device off the set; and a DEVICE_SYNC `Sent` to each own
    /// sibling for TEXT, CONTROL and FILE_TRANSFER (RCP-014-MUST-070). A contact of the
    /// single-device kind gets one envelope without `dest_device_id` (§9.7).
    ///
    /// Devices this device has no session with come back in `missing_sessions`; a contact
    /// whose fork has an empty intersection in `blocked` (RCP-014-MUST-094).
    pub fn send_content(
        &self,
        sessions: &SessionManager,
        to: PeerId,
        msg_type: u8,
        body: &[u8],
        now_secs: u64,
    ) -> Result<Fanout, CoreError> {
        if self.removed {
            return Err(CoreError::DeviceRemoved);
        }
        if self.in_conflict() {
            return Err(CoreError::DeviceInConflict);
        }
        if !is_content(msg_type) {
            return Err(CoreError::SessionError(format!(
                "message type {msg_type:#04x} is not fanned out as content"
            )));
        }
        let mut fanout = Fanout {
            message_id: [0u8; 16],
            envelopes: Vec::new(),
            missing_sessions: Vec::new(),
            blocked: None,
        };
        let mut first_id: Option<[u8; 16]> = None;
        let push = |r: Encrypted, fanout: &mut Fanout, first_id: &mut Option<[u8; 16]>| match r {
            Encrypted::Sent(out, id) => {
                first_id.get_or_insert(id);
                fanout.envelopes.push(out);
            }
            Encrypted::NoSession(key) | Encrypted::NotReady(key) => {
                fanout.missing_sessions.push(key)
            }
        };

        match self.contacts.get(&to) {
            None => {
                let key = SessionKey::legacy(to);
                let r = self.to_device(
                    sessions,
                    key,
                    msg_type,
                    body,
                    now_secs,
                    None,
                    OutboundKind::Content,
                )?;
                push(r, &mut fanout, &mut first_id);
            }
            Some(lists) => match lists.sending_set() {
                None => return Err(CoreError::NoDeviceList),
                Some(set) if set.is_empty() => {
                    fanout.blocked = Some(FanoutBlocked::DevicesInConflict);
                }
                Some(set) => {
                    let dlv = lists.version();
                    for id in set {
                        let key = SessionKey::device(to, id);
                        let r = self.to_device(
                            sessions,
                            key,
                            msg_type,
                            body,
                            now_secs,
                            dlv,
                            OutboundKind::Content,
                        )?;
                        push(r, &mut fanout, &mut first_id);
                    }
                }
            },
        }

        fanout.message_id = first_id.unwrap_or_else(|| {
            let mut id = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut id);
            id
        });

        if is_synced(msg_type) {
            let sent = DeviceSyncSent {
                to: to.0,
                mt: msg_type,
                id: fanout.message_id,
                ts: now_secs,
                body: body.to_vec(),
            }
            .to_cbor()
            .map_err(CoreError::Protocol)?;
            let own_version = self.own_lists.version();
            for sibling in self.sibling_ids() {
                let key = SessionKey::device(self.own.peer_id(), sibling);
                let r = self.to_device(
                    sessions,
                    key,
                    MT_DEVICE_SYNC,
                    &sent,
                    now_secs,
                    own_version,
                    OutboundKind::DeviceSync,
                )?;
                push(r, &mut fanout, &mut first_id);
            }
        }
        Ok(fanout)
    }

    /// One copy of a content message to one device: the copy a fan-out could not make because
    /// the session with the device was missing or could not send yet
    /// ([`Fanout::missing_sessions`]), made once it can. `contact` is the account the message
    /// is to and `message_id` the fan-out's logical id (§4.4); `to` is a device of the
    /// contact on its sending set (or the contact's one legacy session), which gets the
    /// content envelope with `dest_device_id` and `dlv` (RCP-014-MUST-068), or one of this
    /// account's own siblings, which gets the DEVICE_SYNC `Sent` (RCP-014-MUST-070, with the
    /// same `id` as the copies made before). `Ok(None)` when the session still cannot send,
    /// or when `to` is no longer sent to (it left the list, MUST-069).
    #[allow(clippy::too_many_arguments)]
    pub fn content_to(
        &self,
        sessions: &SessionManager,
        contact: PeerId,
        to: SessionKey,
        msg_type: u8,
        body: &[u8],
        message_id: [u8; 16],
        now_secs: u64,
    ) -> Result<Option<Outbound>, CoreError> {
        if self.removed {
            return Err(CoreError::DeviceRemoved);
        }
        if self.in_conflict() {
            return Err(CoreError::DeviceInConflict);
        }
        if !is_content(msg_type) {
            return Err(CoreError::SessionError(format!(
                "message type {msg_type:#04x} is not fanned out as content"
            )));
        }
        let r = if to.peer_id == self.own.peer_id() {
            let Some(sibling) = to.device_id else {
                return Ok(None);
            };
            if !is_synced(msg_type) || !self.sibling_ids().contains(&sibling) {
                return Ok(None);
            }
            let sent = DeviceSyncSent {
                to: contact.0,
                mt: msg_type,
                id: message_id,
                ts: now_secs,
                body: body.to_vec(),
            }
            .to_cbor()
            .map_err(CoreError::Protocol)?;
            self.to_device(
                sessions,
                to,
                MT_DEVICE_SYNC,
                &sent,
                now_secs,
                self.own_lists.version(),
                OutboundKind::DeviceSync,
            )?
        } else {
            if to.peer_id != contact {
                return Err(CoreError::SessionError(
                    "the device is not the contact's".into(),
                ));
            }
            let dlv = match (self.contacts.get(&contact), to.device_id) {
                (None, None) => None,
                (Some(lists), Some(device)) => {
                    if !lists.sending_set().is_some_and(|set| set.contains(&device)) {
                        return Ok(None);
                    }
                    lists.version()
                }
                // A legacy session with a RCP-014 contact, or a device session with a
                // single-device contact: neither is sent to.
                _ => return Ok(None),
            };
            self.to_device(
                sessions,
                to,
                msg_type,
                body,
                now_secs,
                dlv,
                OutboundKind::Content,
            )?
        };
        Ok(match r {
            Encrypted::Sent(out, _) => Some(out),
            Encrypted::NoSession(_) | Encrypted::NotReady(_) => None,
        })
    }

    /// A content message received from a single-device contact `from` (§9.7), whose session
    /// this device alone holds, copied to every own sibling as a DEVICE_SYNC `Received`
    /// (RCP-014-MUST-110): `message_id` is the envelope's, `now_secs` the receipt time. Only
    /// TEXT, CONTROL and FILE_TRANSFER are copied, and nothing of a contact whose device list
    /// is held (its devices sent to the siblings themselves). Siblings without a session (or
    /// whose session cannot send yet) come back in `missing_sessions`, for
    /// [`Self::sync_received_to`] once they can.
    pub fn sync_received(
        &self,
        sessions: &SessionManager,
        from: PeerId,
        msg_type: u8,
        body: &[u8],
        message_id: [u8; 16],
        now_secs: u64,
    ) -> Result<Fanout, CoreError> {
        if self.removed {
            return Err(CoreError::DeviceRemoved);
        }
        if !is_synced(msg_type) {
            return Err(CoreError::SessionError(format!(
                "message type {msg_type:#04x} is not synced"
            )));
        }
        if self.contacts.contains_key(&from) {
            return Err(CoreError::SessionError(
                "a contact with a device list sends to every device itself".into(),
            ));
        }
        let mut fanout = Fanout {
            message_id,
            envelopes: Vec::new(),
            missing_sessions: Vec::new(),
            blocked: None,
        };
        for sibling in self.sibling_ids() {
            let to = SessionKey::device(self.own.peer_id(), sibling);
            match self.sync_received_to(
                sessions, from, to, msg_type, body, message_id, now_secs, now_secs,
            )? {
                Some(out) => fanout.envelopes.push(out),
                None => fanout.missing_sessions.push(to),
            }
        }
        Ok(fanout)
    }

    /// One DEVICE_SYNC `Received` copy to sibling `to` (RCP-014-MUST-110); `received_secs`
    /// is when the message was received. `Ok(None)` when the session cannot send yet, or
    /// `to` is no longer a sibling sent to.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_received_to(
        &self,
        sessions: &SessionManager,
        from: PeerId,
        to: SessionKey,
        msg_type: u8,
        body: &[u8],
        message_id: [u8; 16],
        received_secs: u64,
        now_secs: u64,
    ) -> Result<Option<Outbound>, CoreError> {
        if self.removed {
            return Err(CoreError::DeviceRemoved);
        }
        let Some(sibling) = to.device_id.filter(|_| to.peer_id == self.own.peer_id()) else {
            return Ok(None);
        };
        if !is_synced(msg_type)
            || self.contacts.contains_key(&from)
            || !self.sibling_ids().contains(&sibling)
        {
            return Ok(None);
        }
        let body = DeviceSyncMessage::Received(DeviceSyncReceived {
            from: from.0,
            mt: msg_type,
            id: message_id,
            ts: received_secs,
            body: body.to_vec(),
        })
        .to_cbor()
        .map_err(CoreError::Protocol)?;
        Ok(
            match self.to_device(
                sessions,
                to,
                MT_DEVICE_SYNC,
                &body,
                now_secs,
                self.own_lists.version(),
                OutboundKind::DeviceSync,
            )? {
                Encrypted::Sent(out, _) => Some(out),
                Encrypted::NoSession(_) | Encrypted::NotReady(_) => None,
            },
        )
    }

    /// The envelopes carrying `lists` to `to`, or the request to open the session.
    fn lists_to(
        &mut self,
        sessions: &SessionManager,
        to: SessionKey,
        lists: &[DeviceList],
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<(), CoreError> {
        if to.is_legacy() {
            // RCP-014-MUST-074: a peer that does not implement this specification is sent no
            // DEVICE_LIST.
            return Ok(());
        }
        for list in lists {
            let body = DeviceListMessage::List(list.clone())
                .to_cbor()
                .map_err(CoreError::Protocol)?;
            match self.to_device(
                sessions,
                to,
                MT_DEVICE_LIST,
                &body,
                now_secs,
                None,
                OutboundKind::DeviceList,
            )? {
                Encrypted::Sent(out, _) => actions.push(Action::Send(out)),
                Encrypted::NoSession(key) => {
                    actions.push(Action::OpenSession(key));
                    return Ok(());
                }
                Encrypted::NotReady(key) => {
                    self.pending_push.insert(key);
                    actions.push(Action::AwaitSession(key));
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Every device session held: the own siblings' and every contact device's (legacy
    /// sessions excluded, RCP-014-MUST-074).
    fn device_sessions(&self, sessions: &SessionManager) -> Vec<SessionKey> {
        let mut keys: Vec<SessionKey> = sessions
            .session_keys()
            .into_iter()
            .filter(|k| !k.is_legacy())
            .collect();
        keys.sort();
        keys
    }

    /// Push the own account's newest list (every branch, when forked) in every device
    /// session: to each sibling and to every contact device (RCP-014-MUST-021). A contact
    /// device with no session yet is asked for one; the push then rides on the new session.
    pub fn push_own_list(
        &mut self,
        sessions: &SessionManager,
        now_secs: u64,
    ) -> Result<Vec<Action>, CoreError> {
        let mut actions = Vec::new();
        let branches = self.own_lists.branches().to_vec();
        for key in self.device_sessions(sessions) {
            self.lists_to(sessions, key, &branches, now_secs, &mut actions)?;
        }
        // Contact devices this device knows but has no session with (RCP-014-MUST-021).
        for (peer, lists) in &self.contacts {
            for id in lists.sending_set().unwrap_or_default() {
                let key = SessionKey::device(*peer, id);
                if !sessions.has_session_keyed(&key) {
                    actions.push(Action::OpenSession(key));
                }
            }
        }
        Ok(actions)
    }

    /// Ask device `via` for the list of account `of` (RCP-014-MAY-002): `of` is the device's
    /// own account, or this device's (to learn what the contact holds of it, §5.3 item 3).
    pub fn request_list(
        &self,
        sessions: &SessionManager,
        of: PeerId,
        via: SessionKey,
        now_secs: u64,
    ) -> Result<Action, CoreError> {
        let body = DeviceListMessage::Request { of: of.0 }
            .to_cbor()
            .map_err(CoreError::Protocol)?;
        Ok(
            match self.to_device(
                sessions,
                via,
                MT_DEVICE_LIST,
                &body,
                now_secs,
                None,
                OutboundKind::DeviceList,
            )? {
                Encrypted::Sent(out, _) => Action::Send(out),
                Encrypted::NoSession(key) => Action::OpenSession(key),
                Encrypted::NotReady(key) => Action::AwaitSession(key),
            },
        )
    }

    /// Request the list of `of` from a device of that account this device has a session with
    /// (RCP-014-MUST-026), at most once a minute per account.
    fn request_list_from_any(
        &mut self,
        sessions: &SessionManager,
        of: PeerId,
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<(), CoreError> {
        if self
            .list_requested
            .get(&of)
            .is_some_and(|t| now_secs.saturating_sub(*t) < LIST_REQUEST_INTERVAL_SECS)
        {
            return Ok(());
        }
        let mut keys: Vec<SessionKey> = sessions
            .sessions_with(&of)
            .into_iter()
            .filter(|k| {
                k.device_id
                    .is_some_and(|d| self.names_device(&of, &d) == Some(true))
                    && sessions.can_send(k) == Some(true)
            })
            .collect();
        keys.sort();
        match keys.first() {
            Some(via) => {
                actions.push(self.request_list(sessions, of, *via, now_secs)?);
                self.list_requested.insert(of, now_secs);
            }
            None => actions.push(Action::Event(DeviceEvent::ListWanted { peer_id: of })),
        }
        Ok(())
    }

    // ── Receiving ─────────────────────────────────────────────────────────

    /// Drop held envelopes past 60 seconds (RCP-014-MUST-026). Called by `receive` too.
    pub fn expire(&mut self, now_secs: u64) -> usize {
        self.held.expire(now_secs)
    }

    /// An envelope arrived from `from` (the account and, where the carrier tells, the device
    /// it came from). Decrypts it with that device's session and acts on what it is: content
    /// (returned to show), a DEVICE_LIST (§5), a DEVICE_SYNC (§4.4) or a DEVICE_LINK (§4.3).
    ///
    /// An envelope whose `dest_device_id` is another device's is discarded
    /// (RCP-014-MUST-014). One from a device not on its account's list is held and the list
    /// requested (RCP-014-MUST-026). A content envelope whose `dlv` is below this account's
    /// list version is answered with the list (RCP-014-MUST-024).
    pub fn receive(
        &mut self,
        sessions: &SessionManager,
        from: SessionKey,
        envelope: &[u8],
        now_secs: u64,
    ) -> Result<Received, CoreError> {
        self.held.expire(now_secs);
        let header = peek_header(envelope)?;
        if let Some(dest) = header.dest_device_id
            && dest != self.own.device_id()
        {
            return Ok(Received::discarded(Discard::NotForThisDevice));
        }

        if let Some(device) = from.device_id {
            match self.names_device(&from.peer_id, &device) {
                None => return Ok(Received::discarded(Discard::UnknownAccount)),
                Some(true) => {}
                Some(false) => {
                    if !self.held.hold(from, envelope.to_vec(), now_secs) {
                        return Ok(Received::discarded(Discard::NoRoomToHold));
                    }
                    let mut actions = Vec::new();
                    self.request_list_from_any(sessions, from.peer_id, now_secs, &mut actions)?;
                    return Ok(Received {
                        kind: ReceivedKind::Held,
                        released: Vec::new(),
                        actions,
                    });
                }
            }
        }

        let (d, released) = match decrypt_for_key(sessions, &from, envelope, now_secs)? {
            EnvelopeReceipt::Decrypted { envelope, released } => (envelope, released),
            // RCP-015-MUST-019: the session holds it; nothing changed.
            EnvelopeReceipt::Held => {
                return Ok(Received {
                    kind: ReceivedKind::HeldForEpoch,
                    released: Vec::new(),
                    actions: Vec::new(),
                });
            }
        };
        let own_account = from.peer_id == self.own.peer_id();
        // The first message from a device this one answered the handshake of gives the
        // session its sending chain: the lists that waited for it go out now.
        let mut pending_actions = Vec::new();
        if self.pending_push.remove(&from) && !from.is_legacy() {
            let branches = self.own_lists.branches().to_vec();
            self.lists_to(sessions, from, &branches, now_secs, &mut pending_actions)?;
        }
        let mut received = self.dispatch(sessions, from, d, own_account, now_secs)?;
        pending_actions.append(&mut received.actions);
        // The messages that waited for this one's epoch, each as a newly arrived envelope
        // (RCP-015-MUST-019).
        for d in released {
            let mut more = self.dispatch(sessions, from, d, own_account, now_secs)?;
            pending_actions.append(&mut more.actions);
            received.released.push(more.kind);
        }
        received.actions = pending_actions;
        Ok(received)
    }

    /// The post-quantum ratchets' housekeeping (RCP-015 §5.4, §6.3): for every session that
    /// is due to repeat a pending ciphertext and has nothing else to carry it (`idle`), or
    /// that has held a message for `PQ_HOLD_NUDGE` seconds and is its epoch's holder
    /// (RCP-015-SHOULD-001), an empty CONTROL message (RCP-001 §3.4, 0x03) to that device,
    /// so that the epoch completes without waiting for the next message the user sends. The
    /// nudge goes at most once a minute per session while the hold lasts.
    pub fn pq_maintenance(
        &mut self,
        sessions: &SessionManager,
        now_secs: u64,
        idle: impl Fn(&SessionKey) -> bool,
    ) -> Result<Vec<Action>, CoreError> {
        let mut actions = Vec::new();
        if self.removed {
            return Ok(actions);
        }
        for key in sessions.pq_due(now_secs) {
            if !idle(&key) {
                continue;
            }
            let (repeat, nudge) = sessions
                .with_session_keyed_mut(&key, |r| Ok((r.pq_repeat_due(), r.pq_nudge_due(now_secs))))
                .unwrap_or((false, false));
            let nudge_fresh = nudge
                && self
                    .pq_nudged
                    .get(&key)
                    .is_none_or(|t| now_secs.saturating_sub(*t) >= PQ_NUDGE_INTERVAL_SECS);
            if !repeat && !nudge_fresh {
                continue;
            }
            // The `dlv` of a content envelope to this device (RCP-014-MUST-068), none for a
            // legacy session.
            let dlv = match (key.peer_id == self.own.peer_id(), key.device_id) {
                (_, None) => None,
                (true, Some(_)) => self.own_lists.version(),
                (false, Some(_)) => self.contacts.get(&key.peer_id).and_then(|l| l.version()),
            };
            if let Encrypted::Sent(out, _) = self.to_device(
                sessions,
                key,
                MT_CONTROL,
                &[],
                now_secs,
                dlv,
                OutboundKind::Content,
            )? {
                actions.push(Action::Send(out));
                if nudge {
                    self.pq_nudged.insert(key, now_secs);
                }
            }
        }
        Ok(actions)
    }

    /// A sibling's `identity` frame showed a bundle of the other kind than the newest list
    /// says (RCP-014-SHOULD-013): a link-capable device issues the next list with the entry's
    /// `pq` set from what the sibling publishes (MUST-111). `Ok(None)` when nothing is to be
    /// issued (the list agrees, this device cannot issue, or the lists are forked).
    pub fn set_sibling_pq(
        &mut self,
        sessions: &SessionManager,
        device: &DeviceId,
        pq: bool,
        now_secs: u64,
    ) -> Result<Option<(DeviceList, Vec<Action>)>, CoreError> {
        if !self.own.is_link_capable() || self.own_lists.is_forked() || self.removed {
            return Ok(None);
        }
        let Some(newest) = self.own_lists.held() else {
            return Ok(None);
        };
        let Some(entry) = newest.entry(device) else {
            return Ok(None);
        };
        if entry.pq == pq {
            return Ok(None);
        }
        let devices: Vec<DeviceEntry> = newest
            .devices
            .iter()
            .map(|d| {
                if d.id == *device {
                    d.clone().with_pq(pq)
                } else {
                    d.clone()
                }
            })
            .collect();
        let list = self.own.issue_next(newest, now_secs, devices)?;
        let mut actions = Vec::new();
        self.issue_own_list(sessions, list.clone(), now_secs, &mut actions)?;
        Ok(Some((list, actions)))
    }

    fn dispatch(
        &mut self,
        sessions: &SessionManager,
        from: SessionKey,
        d: crate::envelope::DecryptedEnvelope,
        own_account: bool,
        now_secs: u64,
    ) -> Result<Received, CoreError> {
        match d.msg_type {
            MT_DEVICE_LIST => self.on_device_list(sessions, from, &d.plaintext, now_secs),
            MT_DEVICE_SYNC => {
                let Some(from_device) = from.device_id.filter(|_| own_account) else {
                    return Ok(Received::discarded(Discard::NotFromOwnAccount));
                };
                match DeviceSyncMessage::from_cbor(&d.plaintext) {
                    Ok(DeviceSyncMessage::Sent(sent)) => {
                        let key = (sent.to, sent.id);
                        if self.synced_seen.contains(&key) {
                            return Ok(Received::discarded(Discard::Duplicate));
                        }
                        if self.synced_seen.len() >= SYNCED_MEMORY {
                            self.synced_seen.pop_front();
                        }
                        self.synced_seen.push_back(key);
                        Ok(Received {
                            kind: ReceivedKind::Synced { from_device, sent },
                            released: Vec::new(),
                            actions: Vec::new(),
                        })
                    }
                    Ok(DeviceSyncMessage::Received(received)) => {
                        // RCP-014-MUST-110: only for a contact of the single-device kind; a
                        // contact whose list is held sent to this device itself.
                        if self
                            .contacts
                            .get(&PeerId(received.from))
                            .is_some_and(|l| l.held().is_some())
                        {
                            return Ok(Received::discarded(Discard::SyncedForListedContact));
                        }
                        let key = (received.from, received.id);
                        if self.synced_received_seen.contains(&key) {
                            return Ok(Received::discarded(Discard::Duplicate));
                        }
                        if self.synced_received_seen.len() >= SYNCED_MEMORY {
                            self.synced_received_seen.pop_front();
                        }
                        self.synced_received_seen.push_back(key);
                        Ok(Received {
                            kind: ReceivedKind::SyncedReceived {
                                from_device,
                                received,
                            },
                            released: Vec::new(),
                            actions: Vec::new(),
                        })
                    }
                    Err(_) => Ok(Received::discarded(Discard::Malformed)),
                }
            }
            MT_DEVICE_LINK => {
                let Some(from_device) = from.device_id.filter(|_| own_account) else {
                    return Ok(Received::discarded(Discard::NotFromOwnAccount));
                };
                let Ok(message) = DeviceLinkMessage::from_cbor(&d.plaintext) else {
                    return Ok(Received::discarded(Discard::Malformed));
                };
                self.on_device_link(sessions, from_device, message, now_secs)
            }
            _ => {
                let mut actions = Vec::new();
                // RCP-014-MUST-024: a stale `dlv` is answered with this account's list.
                if !own_account
                    && let Some(dlv) = d.dlv
                    && let Some(own) = self.own_lists.version()
                    && dlv < own
                    && self
                        .dlv_replied
                        .get(&from)
                        .is_none_or(|t| now_secs.saturating_sub(*t) >= DLV_REPLY_INTERVAL_SECS)
                {
                    let branches = self.own_lists.branches().to_vec();
                    self.lists_to(sessions, from, &branches, now_secs, &mut actions)?;
                    self.dlv_replied.insert(from, now_secs);
                }
                Ok(Received {
                    kind: ReceivedKind::Content {
                        from,
                        msg_type: d.msg_type,
                        body: d.plaintext,
                        message_id: d.message_id,
                        timestamp: d.timestamp,
                    },
                    released: Vec::new(),
                    actions,
                })
            }
        }
    }

    /// A list learned outside a session: from the `identity` frame or a `device_list` frame
    /// of a direct channel with device `from` (RCP-014 §4.5, MUST-013, MUST-025), or from a
    /// bootstrap handshake (§9.6). It is of the own account or of `from`'s account and is
    /// verified under the key held (RCP-014-MUST-017) before anything happens; the actions
    /// are those of a DEVICE_LIST `list` in a session. `Ok(None)` when the list is of an
    /// account this device holds no key for or is refused.
    pub fn accept_list(
        &mut self,
        sessions: &SessionManager,
        from: SessionKey,
        list: DeviceList,
        now_secs: u64,
    ) -> Result<Option<Vec<Action>>, CoreError> {
        let subject = PeerId(list.peer_id);
        let mut actions = Vec::new();
        if subject == self.own.peer_id() {
            self.on_own_list(sessions, Some(from), list, now_secs, &mut actions)?;
        } else if subject == from.peer_id && self.contacts.contains_key(&subject) {
            self.on_contact_list(sessions, from, list, now_secs, &mut actions)?;
        } else {
            return Ok(None);
        }
        Ok(Some(actions))
    }

    /// A DEVICE_LIST body from `from` (RCP-014 §4.2, §5.2, §5.3, §5.6).
    fn on_device_list(
        &mut self,
        sessions: &SessionManager,
        from: SessionKey,
        body: &[u8],
        now_secs: u64,
    ) -> Result<Received, CoreError> {
        let Ok(message) = DeviceListMessage::from_cbor(body) else {
            return Ok(Received::discarded(Discard::Malformed));
        };
        let mut actions = Vec::new();
        match message {
            DeviceListMessage::Request { of } => {
                let of = PeerId(of);
                // RCP-014-MUST-022: this account's list, or what is held of the requester's.
                let lists: Vec<DeviceList> = if of == self.own.peer_id() {
                    self.own_lists.branches().to_vec()
                } else if of == from.peer_id {
                    self.contacts
                        .get(&of)
                        .map(|l| l.branches().to_vec())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                self.lists_to(sessions, from, &lists, now_secs, &mut actions)?;
                Ok(Received {
                    kind: ReceivedKind::DeviceList,
                    released: Vec::new(),
                    actions,
                })
            }
            DeviceListMessage::List(list) => {
                let subject = PeerId(list.peer_id);
                if subject == self.own.peer_id() {
                    self.on_own_list(sessions, Some(from), list, now_secs, &mut actions)?;
                } else if subject == from.peer_id && self.contacts.contains_key(&subject) {
                    self.on_contact_list(sessions, from, list, now_secs, &mut actions)?;
                } else {
                    // A list of neither the sender's account nor this one (§4.2), or of an
                    // account whose key this device does not hold (RCP-014-MUST-017).
                    return Ok(Received::discarded(Discard::Malformed));
                }
                Ok(Received {
                    kind: ReceivedKind::DeviceList,
                    released: Vec::new(),
                    actions,
                })
            }
        }
    }

    /// A list of contact `from.peer_id` arrived from its device `from` (§5.2).
    fn on_contact_list(
        &mut self,
        sessions: &SessionManager,
        from: SessionKey,
        list: DeviceList,
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<(), CoreError> {
        let peer = from.peer_id;
        let Some(lists) = self.contacts.get_mut(&peer) else {
            return Ok(());
        };
        let had_list = lists.version().is_some();
        let sent_to_before = lists.sending_set().unwrap_or_default();
        match lists.receive(list) {
            Outcome::Accepted(a) => {
                self.carried_over.remove(&peer);
                let version = lists.version().unwrap_or(0);
                let devices = lists.held().map(|l| l.devices.clone()).unwrap_or_default();
                // RCP-014-MUST-019: stop sending to the devices that left.
                for d in &a.removed {
                    let key = SessionKey::device(peer, d.id);
                    sessions.remove_session_keyed(&key);
                    actions.push(Action::DropQueue(key));
                    actions.push(Action::Event(DeviceEvent::ContactDeviceRemoved {
                        peer_id: peer,
                        entry: d.clone(),
                    }));
                }
                // RCP-014-MUST-020: the user is told of each device a replacing list names
                // that the held one did not; the first list accepted for a contact is reported
                // as the list accepted, not as additions. With a fork held, "held" is what was
                // being sent to (the intersection): a device on one branch only is announced
                // when the merge keeps it.
                if had_list {
                    for d in &devices {
                        if !sent_to_before.contains(&d.id) {
                            actions.push(Action::Event(DeviceEvent::ContactDeviceAdded {
                                peer_id: peer,
                                entry: d.clone(),
                            }));
                        }
                    }
                }
                actions.push(Action::Event(DeviceEvent::ContactListAccepted {
                    peer_id: peer,
                    version,
                    devices: devices.clone(),
                    gap: a.gap,
                }));
                // Every device now sent to needs a session (MUST-019, MUST-068): those that
                // joined, and those a resolved fork kept that were on one branch only.
                for d in &devices {
                    let key = SessionKey::device(peer, d.id);
                    if !sessions.has_session_keyed(&key) {
                        actions.push(Action::OpenSession(key));
                    }
                }
                // RCP-014-MUST-026: held envelopes whose sender is now on the list.
                let named = lists.held().map(|l| l.device_ids()).unwrap_or_default();
                for (from, envelope) in self.held.release(&peer, |d| named.contains(d)) {
                    actions.push(Action::ReleaseHeld { from, envelope });
                }
                actions.push(Action::Persist(Persist::Lists(peer)));
            }
            Outcome::ForkRecorded(f) => {
                // RCP-014-MUST-089: forward every branch to every device of the account this
                // device has a session with, and send only to the intersection from now on.
                let branches = lists.branches().to_vec();
                let conflict = f.intersection.is_empty();
                let mut peers: Vec<SessionKey> = sessions
                    .sessions_with(&peer)
                    .into_iter()
                    .filter(|k| !k.is_legacy())
                    .collect();
                peers.sort();
                for key in peers {
                    self.lists_to(sessions, key, &branches, now_secs, actions)?;
                }
                actions.push(Action::Event(DeviceEvent::ContactFork {
                    peer_id: peer,
                    branches: f.branches,
                    conflict,
                }));
                actions.push(Action::Persist(Persist::Lists(peer)));
            }
            Outcome::Refused(Refusal::Rollback { .. }) => {
                // RCP-014-MUST-023: a device of the account that fell behind is sent what is
                // held.
                let held = lists.branches().to_vec();
                self.lists_to(sessions, from, &held, now_secs, actions)?;
            }
            Outcome::Refused(Refusal::AlreadyHeld) => {}
            Outcome::Refused(r) => {
                tracing::debug!(refusal = ?r, "a contact's device list was refused");
            }
        }
        Ok(())
    }

    /// A list of this device's own account: issued here (`from` is `None`) or received from a
    /// sibling (§5.2, §7.2, §5.6).
    fn on_own_list(
        &mut self,
        sessions: &SessionManager,
        from: Option<SessionKey>,
        list: DeviceList,
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<(), CoreError> {
        let me = self.own.device_id();
        let own_peer = self.own.peer_id();
        match self.own_lists.receive(list) {
            Outcome::Accepted(a) => {
                self.carried_over.remove(&own_peer);
                let version = self.own_lists.version().unwrap_or(0);
                if !self.own_lists.names_on_every_branch(&me) {
                    // RCP-014-MUST-019, MUST-049: this device was removed.
                    self.act_as_removed(sessions, actions);
                    return Ok(());
                }
                for d in &a.removed {
                    let key = SessionKey::device(own_peer, d.id);
                    sessions.remove_session_keyed(&key);
                    actions.push(Action::DropQueue(key));
                }
                for id in self.own_lists.sending_set().unwrap_or_default() {
                    let key = SessionKey::device(own_peer, id);
                    if id != me && !sessions.has_session_keyed(&key) {
                        actions.push(Action::OpenSession(key));
                    }
                }
                actions.push(Action::Event(DeviceEvent::OwnListAccepted {
                    version,
                    added: a.added.clone(),
                    removed: a.removed.clone(),
                }));
                // RCP-014-MUST-021: a list accepted from a sibling is forwarded to every
                // contact device with a session; a list issued here is pushed everywhere by
                // the issuer.
                if let Some(from) = from {
                    let branches = self.own_lists.branches().to_vec();
                    for key in self.device_sessions(sessions) {
                        // Siblings learn it from the issuer (MUST-021 item 1); the sender has it.
                        if key.peer_id == own_peer || key == from {
                            continue;
                        }
                        self.lists_to(sessions, key, &branches, now_secs, actions)?;
                    }
                }
                let named = self
                    .own_lists
                    .held()
                    .map(|l| l.device_ids())
                    .unwrap_or_default();
                for (from, envelope) in self.held.release(&own_peer, |d| named.contains(d)) {
                    actions.push(Action::ReleaseHeld { from, envelope });
                }
                actions.push(Action::Persist(Persist::Lists(own_peer)));
            }
            Outcome::ForkRecorded(f) => {
                // RCP-014-MUST-089: every branch goes to every device with a session; absent
                // from a branch, this device sends nothing new (`in_conflict`).
                let branches = self.own_lists.branches().to_vec();
                for key in self.device_sessions(sessions) {
                    if Some(key) == from {
                        continue;
                    }
                    self.lists_to(sessions, key, &branches, now_secs, actions)?;
                }
                actions.push(Action::Persist(Persist::Lists(own_peer)));
                let merge = self.try_merge(sessions, now_secs, actions)?;
                actions.push(Action::Event(DeviceEvent::OwnFork {
                    branches: f.branches,
                    on_every_branch: self.own_lists.names_on_every_branch(&me),
                    merge,
                }));
            }
            Outcome::Refused(Refusal::Rollback { .. }) => {
                if let Some(from) = from {
                    // RCP-014-MUST-023: the sibling fell behind.
                    let held = self.own_lists.branches().to_vec();
                    self.lists_to(sessions, from, &held, now_secs, actions)?;
                }
            }
            Outcome::Refused(Refusal::AlreadyHeld) => {}
            Outcome::Refused(r) => {
                tracing::debug!(refusal = ?r, "an own device list was refused");
            }
        }
        Ok(())
    }

    /// RCP-014-MUST-049: erase what is this device's to erase here (its sessions), tell the
    /// caller to wipe the rest, and send nothing more.
    fn act_as_removed(&mut self, sessions: &SessionManager, actions: &mut Vec<Action>) {
        self.removed = true;
        sessions.wipe_all();
        actions.push(Action::Persist(Persist::Lists(self.own.peer_id())));
        actions.push(Action::Event(DeviceEvent::OwnDeviceRemoved));
    }

    /// §5.6 rules 2, 4 to 7 for a link-capable device that holds a fork. Issues the merge
    /// when this device is the one that should (the lowest device id among the link-capable
    /// devices on every branch, RCP-014-SHOULD-010) and no user decision is needed.
    fn try_merge(
        &mut self,
        sessions: &SessionManager,
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<Option<MergeOutcome>, CoreError> {
        if !self.own.is_link_capable() || !self.own_lists.is_forked() {
            return Ok(None);
        }
        let me = self.own.device_id();
        let outcome = self
            .own_lists
            .plan_merge(&me)
            .map_err(|e| CoreError::SessionError(format!("merge: {e}")))?;
        match outcome {
            MergeOutcome::NotNeeded => Ok(None),
            MergeOutcome::Ready(plan) => {
                let lowest = self.lowest_link_capable_on_every_branch();
                if lowest != Some(me) {
                    return Ok(Some(MergeOutcome::Ready(plan)));
                }
                let ak = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
                let merge = plan.issue(ak, now_secs).map_err(CoreError::DeviceList)?;
                self.issue_own_list(sessions, merge, now_secs, actions)?;
                Ok(None)
            }
            other => Ok(Some(other)),
        }
    }

    /// Merge the own account's fork now (RCP-014-SHOULD-010 after the wait, or the user's
    /// decision under RCP-014-MUST-093 / MUST-095 with `devices` chosen). `None` issues the
    /// rule-2 merge as planned.
    pub fn merge_fork(
        &mut self,
        sessions: &SessionManager,
        now_secs: u64,
        devices: Option<Vec<DeviceEntry>>,
    ) -> Result<Vec<Action>, CoreError> {
        let me = self.own.device_id();
        let ak = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
        let outcome = self
            .own_lists
            .plan_merge(&me)
            .map_err(|e| CoreError::SessionError(format!("merge: {e}")))?;
        let plan = match (outcome, devices) {
            (MergeOutcome::NotNeeded, _) => return Ok(Vec::new()),
            (MergeOutcome::Ready(plan), None) => plan,
            (MergeOutcome::Ready(plan), Some(devices)) => plan.with_devices(devices),
            (MergeOutcome::NeedsUserConfirmation { confirmed, .. }, _) => confirmed,
            (MergeOutcome::OverLimit { unattended, .. }, None) => unattended,
            (MergeOutcome::OverLimit { unattended, .. }, Some(devices)) => {
                unattended.with_devices(devices)
            }
        };
        let merge = plan.issue(ak, now_secs).map_err(CoreError::DeviceList)?;
        let mut actions = Vec::new();
        self.issue_own_list(sessions, merge, now_secs, &mut actions)?;
        Ok(actions)
    }

    /// The lowest device id among the link-capable devices present on every branch.
    fn lowest_link_capable_on_every_branch(&self) -> Option<DeviceId> {
        let set = self.own_lists.sending_set()?;
        let held = self.own_lists.held()?;
        set.into_iter()
            .filter(|id| held.entry(id).is_some_and(|e| e.link))
            .min()
    }

    /// Accept a list this device issued and push it everywhere (RCP-014-MUST-021).
    fn issue_own_list(
        &mut self,
        sessions: &SessionManager,
        list: DeviceList,
        now_secs: u64,
        actions: &mut Vec<Action>,
    ) -> Result<(), CoreError> {
        let version = list.version;
        self.on_own_list(sessions, None, list, now_secs, actions)?;
        if self.removed {
            return Ok(());
        }
        actions.extend(self.push_own_list(sessions, now_secs)?);
        actions.push(Action::Event(DeviceEvent::OwnListIssued { version }));
        Ok(())
    }

    /// A DEVICE_LINK from sibling `from_device` (§4.3, §7).
    fn on_device_link(
        &mut self,
        sessions: &SessionManager,
        from_device: DeviceId,
        message: DeviceLinkMessage,
        now_secs: u64,
    ) -> Result<Received, CoreError> {
        let mut actions = Vec::new();
        match message {
            DeviceLinkMessage::Unlink { device_id, list } => {
                // §7.2: an Unlink naming this device whose list verifies. Any Unlink carries a
                // list of the own account: it is accepted like one (MUST-011: verified first).
                let names_me = device_id == self.own.device_id();
                self.on_own_list(
                    sessions,
                    Some(SessionKey::device(self.own.peer_id(), from_device)),
                    list,
                    now_secs,
                    &mut actions,
                )?;
                if names_me
                    && !self.removed
                    && !self.own_lists.names_on_every_branch(&self.own.device_id())
                {
                    self.act_as_removed(sessions, &mut actions);
                }
                Ok(Received {
                    kind: ReceivedKind::DeviceList,
                    released: Vec::new(),
                    actions,
                })
            }
            DeviceLinkMessage::Recert { cert, list, ak } => {
                // RCP-014-MUST-100: only after an IDENTITY_ROTATE of the own account verified in
                // this session, and only for the key it announced; the certificate is for this
                // device; the list is version 1 under that key and names this device.
                let from = SessionKey::device(self.own.peer_id(), from_device);
                let announced = self.announced_rotations.get(&from).copied();
                let me = self.own.device_id();
                let accepted = announced == Some(cert.ak)
                    && cert.dk == self.own.device_key().public_key_bytes()
                    && cert.verify(&cert.peer_id()).is_ok()
                    && list.version == 1
                    && list.verify(&cert.ak).is_ok()
                    && list.names(&me);
                if !accepted {
                    return Ok(Received::discarded(Discard::Malformed));
                }
                self.announced_rotations.remove(&from);
                // The new account key comes with the Recert when and only when this device is
                // link-capable on the new list (as a Grant's `ak`, MUST-042); it is taken only
                // if it is the key the rotation announced and the list says so.
                let link_capable = list.entry(&me).is_some_and(|e| e.link);
                let new_account = ak
                    .filter(|_| link_capable)
                    .map(|k| k.to_identity())
                    .filter(|k| k.public_key_bytes() == cert.ak);
                let mut actions = self.on_account_rotated(sessions, cert.clone())?;
                if let Some(account) = new_account {
                    self.own.rotate_to(account, cert);
                }
                self.on_own_list(sessions, Some(from), list, now_secs, &mut actions)?;
                Ok(Received {
                    kind: ReceivedKind::DeviceList,
                    released: Vec::new(),
                    actions,
                })
            }
            DeviceLinkMessage::Leave { device_id } => {
                if device_id != from_device {
                    return Ok(Received::discarded(Discard::Malformed));
                }
                // RCP-014-MUST-051: a link-capable device issues the list without it.
                if self.own.is_link_capable() {
                    match self.remove_device(sessions, &device_id, now_secs) {
                        Ok((_, more)) => actions.extend(more),
                        Err(CoreError::DeviceList(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                actions.push(Action::Event(DeviceEvent::SiblingLeft { device_id }));
                Ok(Received {
                    kind: ReceivedKind::DeviceList,
                    released: Vec::new(),
                    actions,
                })
            }
            other => Ok(Received {
                kind: ReceivedKind::Link {
                    from_device,
                    message: other,
                },
                released: Vec::new(),
                actions,
            }),
        }
    }

    // ── Issuing (link-capable devices) ────────────────────────────────────

    /// Issue the next list with `entry` added (RCP-014-MUST-015, §6.5) and push it
    /// (RCP-014-MUST-021). Returns the list and the actions. Refused without the account key,
    /// at 8 devices (RCP-014-MUST-046), or while the own lists are forked (merge first).
    pub fn add_device(
        &mut self,
        sessions: &SessionManager,
        entry: DeviceEntry,
        now_secs: u64,
    ) -> Result<(DeviceList, Vec<Action>), CoreError> {
        let ak = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
        if self.own_lists.is_forked() {
            return Err(CoreError::SessionError(
                "the account's lists are forked: merge first".into(),
            ));
        }
        let newest = self.own_lists.held().ok_or(CoreError::NoDeviceList)?;
        let list = newest
            .adding(ak, now_secs, entry)
            .map_err(CoreError::DeviceList)?;
        let mut actions = Vec::new();
        self.issue_own_list(sessions, list.clone(), now_secs, &mut actions)?;
        Ok((list, actions))
    }

    /// Issue the next list with a device that is being linked (RCP-014 §6.5, MUST-041): as
    /// [`Self::add_device`], but the list is only accepted here, not pushed: the linker pushes
    /// it when the new device's `Done` arrives, or 10 minutes after the grant if it does not
    /// (RCP-014-MUST-045, [`Self::push_own_list`]). Refused at 8 devices (MUST-046), without
    /// the account key, while the own lists are forked, and for a device already listed (a
    /// device key is never used twice, MUST-002).
    pub fn add_linked_device(
        &mut self,
        sessions: &SessionManager,
        entry: DeviceEntry,
        now_secs: u64,
    ) -> Result<(DeviceList, Vec<Action>), CoreError> {
        let ak = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
        if self.own_lists.is_forked() {
            return Err(CoreError::SessionError(
                "the account's lists are forked: merge first".into(),
            ));
        }
        let newest = self.own_lists.held().ok_or(CoreError::NoDeviceList)?;
        if newest.names(&entry.id) {
            return Err(CoreError::SessionError(
                "the device is already on the list".into(),
            ));
        }
        let list = newest
            .adding(ak, now_secs, entry)
            .map_err(CoreError::DeviceList)?;
        let version = list.version;
        let mut actions = Vec::new();
        self.on_own_list(sessions, None, list.clone(), now_secs, &mut actions)?;
        actions.push(Action::Event(DeviceEvent::OwnListIssued { version }));
        Ok((list, actions))
    }

    /// Remove device `id` (RCP-014 §7.1, MUST-047): issue the list without it, push it, send
    /// `Unlink` to the device if a session with it exists, and drop its session and queue.
    /// Refused for this device itself and for the last link-capable device
    /// (RCP-014-MUST-048). The relay revocation (§8.4) is the caller's.
    pub fn remove_device(
        &mut self,
        sessions: &SessionManager,
        id: &DeviceId,
        now_secs: u64,
    ) -> Result<(DeviceList, Vec<Action>), CoreError> {
        let ak = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
        if *id == self.own.device_id() {
            return Err(CoreError::SessionError(
                "a device does not remove itself this way (RCP-014 §7.3)".into(),
            ));
        }
        let newest = self.own_lists.held().ok_or(CoreError::NoDeviceList)?;
        if !newest.names(id) {
            return Err(CoreError::SessionError(
                "the device is not on the list".into(),
            ));
        }
        let list = newest
            .removing(ak, now_secs, id)
            .map_err(CoreError::DeviceList)?;
        let mut actions = Vec::new();
        // The Unlink goes out on the session before the list's acceptance removes it.
        let key = SessionKey::device(self.own.peer_id(), *id);
        if sessions.has_session_keyed(&key) {
            let body = DeviceLinkMessage::Unlink {
                device_id: *id,
                list: list.clone(),
            }
            .to_cbor()
            .map_err(CoreError::Protocol)?;
            match self.to_device(
                sessions,
                key,
                MT_DEVICE_LINK,
                &body,
                now_secs,
                None,
                OutboundKind::DeviceLink,
            )? {
                Encrypted::Sent(out, _) => actions.push(Action::Send(out)),
                Encrypted::NoSession(_) => {}
                Encrypted::NotReady(k) => actions.push(Action::AwaitSession(k)),
            }
        }
        self.issue_own_list(sessions, list.clone(), now_secs, &mut actions)?;
        Ok((list, actions))
    }

    // ── Identity rotation (§13) ───────────────────────────────────────────

    /// Rotate the account key (RCP-002 §8 under RCP-014 §13): a link-capable device signs the
    /// rotation with the old key, certifies every device on the newest list under the new key
    /// and issues version 1 under it with the same entries, and sends, in every session, the
    /// IDENTITY_ROTATE envelope and then the new list (RCP-014-MUST-088). This device's own
    /// account key and certificate are replaced; the caller swaps the client's identity
    /// ([`crate::RtciChat::replace_identity_preserving_sessions`]) and delivers each sibling
    /// its certificate.
    pub fn rotate_account(
        &mut self,
        sessions: &SessionManager,
        now_secs: u64,
    ) -> Result<Rotation, CoreError> {
        let old = self.own.account_key().ok_or(CoreError::NotLinkCapable)?;
        if self.own_lists.is_forked() {
            return Err(CoreError::SessionError(
                "the account's lists are forked: merge first".into(),
            ));
        }
        let newest = self
            .own_lists
            .held()
            .ok_or(CoreError::NoDeviceList)?
            .clone();
        let (new_ak, payload) = rotate_identity(old, now_secs).map_err(CoreError::Crypto)?;
        let certificates: Vec<DeviceCertificate> = newest
            .devices
            .iter()
            .map(|d| DeviceCertificate::sign(&new_ak, &d.dk, now_secs))
            .collect();
        let new_list = DeviceList::issue(&new_ak, 1, now_secs, None, None, newest.devices.clone())
            .map_err(CoreError::DeviceList)?;
        let payload_json = serde_json::to_vec(&PayloadJson::from(&payload))
            .map_err(|e| CoreError::SessionError(format!("rotation payload JSON: {e}")))?;

        let old_peer = self.own.peer_id();
        let mut actions = Vec::new();
        let mut not_ready = Vec::new();
        let mut keys = sessions.session_keys();
        keys.sort();
        for key in keys {
            if sessions.can_send(&key) != Some(true) {
                not_ready.push(key);
                self.pending_push.insert(key);
                continue;
            }
            let (envelope, _) = encrypt_for_key(
                sessions,
                &key,
                MT_IDENTITY_ROTATE,
                &payload_json,
                now_secs,
                None,
            )?;
            actions.push(Action::Send(Outbound {
                to: key,
                envelope,
                kind: OutboundKind::IdentityRotate,
                carrier: None,
            }));
            self.lists_to(
                sessions,
                key,
                std::slice::from_ref(&new_list),
                now_secs,
                &mut actions,
            )?;
            // RCP-014-MUST-100: each sibling gets its certificate under the new key, and a
            // link-capable sibling the new account key with it (it held the old one).
            if key.peer_id == old_peer
                && let Some(device) = key.device_id
                && let Some(cert) = certificates.iter().find(|c| device_id_of(&c.dk) == device)
            {
                let link_capable = newest.entry(&device).is_some_and(|e| e.link);
                let body = DeviceLinkMessage::Recert {
                    cert: cert.clone(),
                    list: new_list.clone(),
                    ak: link_capable.then(|| AccountKeySecret(*new_ak.secret_bytes())),
                }
                .to_cbor()
                .map_err(CoreError::Protocol)?;
                let (envelope, _) =
                    encrypt_for_key(sessions, &key, MT_DEVICE_LINK, &body, now_secs, None)?;
                actions.push(Action::Send(Outbound {
                    to: key,
                    envelope,
                    kind: OutboundKind::DeviceLink,
                    carrier: None,
                }));
            }
        }

        let own_cert = certificates
            .iter()
            .find(|c| c.dk == self.own.device_key().public_key_bytes())
            .cloned()
            .ok_or_else(|| CoreError::SessionError("this device is not on its own list".into()))?;
        self.own.rotate_to(new_ak, own_cert);
        // The sessions with the siblings are keyed by the own account's PeerId: they follow it
        // (RCP-002 §8.5, per device).
        sessions.move_peer(&old_peer, self.own.peer_id());
        let mut own_lists = AccountLists::new(self.own.account_public());
        match own_lists.receive(new_list.clone()) {
            Outcome::Accepted(_) => {}
            other => {
                return Err(CoreError::SessionError(format!(
                    "new list not accepted: {other:?}"
                )));
            }
        }
        self.own_lists = own_lists;
        actions.push(Action::Persist(Persist::OwnDevice));
        actions.push(Action::Persist(Persist::Lists(self.own.peer_id())));
        actions.push(Action::Event(DeviceEvent::OwnListIssued { version: 1 }));
        Ok(Rotation {
            payload,
            new_list,
            certificates,
            actions,
            not_ready,
        })
    }

    /// A contact's rotation payload verified (RCP-002 §8.4): the contact is now account
    /// `new_account_key`, its sessions follow (RCP-002 §8.5, per device), and lists for the
    /// new PeerId are accepted from here on (RCP-014-MUST-088: not before).
    pub fn on_contact_rotated(
        &mut self,
        sessions: &SessionManager,
        old_peer_id: &PeerId,
        new_account_key: [u8; 32],
    ) -> Vec<Action> {
        let new_peer = PeerId::from_public_key(&new_account_key);
        let mut actions = Vec::new();
        if let Some(old) = self.contacts.remove(old_peer_id) {
            let known: BTreeSet<DeviceId> =
                old.branches().iter().flat_map(|b| b.device_ids()).collect();
            self.carried_over.insert(new_peer, known);
            self.contacts
                .insert(new_peer, AccountLists::new(new_account_key));
            actions.push(Action::Persist(Persist::Lists(*old_peer_id)));
            actions.push(Action::Persist(Persist::Lists(new_peer)));
        }
        self.held.drop_for(old_peer_id);
        sessions.move_peer(old_peer_id, new_peer);
        actions
    }

    /// An IDENTITY_ROTATE of this device's own account, received in the session with sibling
    /// `from`, verified under the old account key (RCP-002-MUST-037): the `Recert` that follows
    /// in that session is accepted for `new_account_key` and no other (RCP-014-MUST-100).
    pub fn on_sibling_rotation_announced(&mut self, from: SessionKey, new_account_key: [u8; 32]) {
        self.announced_rotations.insert(from, new_account_key);
    }

    /// A sibling rotated the account (RCP-014 §13): this device installs the certificate it
    /// was issued under the new key, and holds lists for the new account from here on. The
    /// sessions with the siblings follow the account's PeerId (RCP-002 §8.5, per device);
    /// those with contacts are keyed by *their* accounts and are unchanged. The `Recert` of
    /// MUST-100 arrives through [`Self::receive`] and ends here; this is for a certificate
    /// obtained another way the caller has verified.
    pub fn on_account_rotated(
        &mut self,
        sessions: &SessionManager,
        certificate: DeviceCertificate,
    ) -> Result<Vec<Action>, CoreError> {
        let known: BTreeSet<DeviceId> = self
            .own_lists
            .branches()
            .iter()
            .flat_map(|b| b.device_ids())
            .collect();
        let old_peer = self.own.peer_id();
        self.own.install_certificate(certificate)?;
        sessions.move_peer(&old_peer, self.own.peer_id());
        self.carried_over.insert(self.own.peer_id(), known);
        self.own_lists = AccountLists::new(self.own.account_public());
        Ok(vec![
            Action::Persist(Persist::OwnDevice),
            Action::Persist(Persist::Lists(self.own.peer_id())),
        ])
    }

    /// Replace the account key held by this link-capable device with `account`: used when a
    /// rotation made elsewhere hands this device the new key (the link grant of §6.5 does the
    /// same for a new device).
    pub fn set_account_key(
        &mut self,
        account: IdentityKeyPair,
        certificate: DeviceCertificate,
    ) -> Result<(), CoreError> {
        if account.public_key_bytes() != certificate.ak {
            return Err(CoreError::SessionError(
                "account key does not match the certificate".into(),
            ));
        }
        self.own.install_certificate(certificate)?;
        self.own.rotate_to(account, self.own.certificate().clone());
        self.own_lists = AccountLists::new(self.own.account_public());
        Ok(())
    }

    /// The device ids a contact's content is sent to now (the intersection when forked).
    pub fn sending_set(&self, peer_id: &PeerId) -> Option<BTreeSet<DeviceId>> {
        self.contacts.get(peer_id).and_then(|l| l.sending_set())
    }
}
