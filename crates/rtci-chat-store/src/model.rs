//! The stored records and the incremental write operations.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A paired contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    /// The contact's PeerId (hex).
    pub peer_id: String,
    /// The name the user gave the contact.
    pub name: String,
    /// The contact's Ed25519 identity key (hex) at pairing time.
    pub identity_key: Option<String>,
    /// When the contact was added, in milliseconds since the Unix epoch.
    pub added_ms: u64,
    /// Both users confirmed the Short Authentication String when they paired (RCP-003 §5.5).
    #[serde(default)]
    pub sas_verified: bool,
    /// A pairing with the contact is under way: 0 none, 1 the pairing added the contact,
    /// 2 the contact existed before. A pairing does not survive a restart, so a contact
    /// found with a mark at start is one that was never finished.
    #[serde(default)]
    pub pairing: u8,
    /// A post-quantum bundle or session of the contact's was seen once: a classical bundle
    /// of theirs is refused from then on, whatever the policy (security review L-8).
    #[serde(default)]
    pub pq_seen: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Who wrote a message.
pub enum Direction {
    /// This device's user.
    Sent,
    /// The contact.
    Received,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Where a message is in its delivery.
pub enum DeliveryState {
    /// Waiting for the contact's data channel.
    Queued,
    /// Handed to the data channel.
    Sent,
    /// A message the contact sent us.
    Received,
    /// Given up on (the queue dropped it).
    Dropped,
}

/// One chat message. `(peer_id, id)` is its key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    /// The message's id, unique per contact.
    pub id: u64,
    /// The contact's PeerId (hex).
    pub peer_id: String,
    /// Sent or received.
    pub direction: Direction,
    /// The message text.
    pub text: String,
    /// When it was written or received, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Its delivery state.
    pub state: DeliveryState,
    /// Optional 128-bit logical wire message id (32 lowercase hex chars) shared across peers
    /// and devices for replies and reactions.
    #[serde(default)]
    pub wire_id: Option<String>,
    /// Optional Unix-millisecond expiration timestamp for disappearing messages.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    /// Optional logical wire message id (hex) of the message this one replies to.
    #[serde(default)]
    pub reply_to_id: Option<String>,
}

/// One emoji reaction on a message, keyed by `(message_id, sender_peer_id, emoji)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionRecord {
    /// Logical 128-bit wire id of the target message (hex).
    pub message_id: String,
    /// PeerId of the sender who placed the reaction (hex).
    pub sender_peer_id: String,
    /// Reaction emoji (1..=32 UTF-8 bytes).
    pub emoji: String,
    /// When the reaction was created or updated, in Unix milliseconds.
    pub timestamp_ms: u64,
}

impl fmt::Debug for ReactionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the emoji or peer id.
        f.debug_struct("ReactionRecord")
            .field("timestamp_ms", &self.timestamp_ms)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for MessageRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the text.
        f.debug_struct("MessageRecord")
            .field("id", &self.id)
            .field("direction", &self.direction)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// An envelope waiting for the contact's data channel.
///
/// The queue is per device (RCP-014-MUST-069): `device_id` names the device of `peer_id` the
/// envelope is for, `None` for a contact of the single-device kind (RCP-014 §9.7).
#[derive(Clone, PartialEq, Eq)]
pub struct QueuedRecord {
    /// The contact's PeerId (hex).
    pub peer_id: String,
    /// The recipient device's id (hex), `None` for the contact's one unnamed device.
    pub device_id: Option<String>,
    /// The padded RCP-001 envelope (already ratchet-encrypted).
    pub envelope: Vec<u8>,
    /// When it was queued, in milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// The chat message this envelope carries, if any.
    pub message_id: Option<u64>,
    /// The envelope is the RCP-015 §5.7 carrier of the next envelope queued for the same
    /// device (the client keeps the two together).
    pub carrier: bool,
}

impl fmt::Debug for QueuedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedRecord")
            .field("len", &self.envelope.len())
            .field("message_id", &self.message_id)
            .field("carrier", &self.carrier)
            .finish_non_exhaustive()
    }
}

/// A contact's exported Double Ratchet session. Zeroized on drop; `Debug` prints nothing of
/// it.
///
/// Sessions are between devices and keyed by `(peer_id, device_id)` (RCP-014-MUST-066);
/// `device_id` is `None` for the session with a contact of the single-device kind (RCP-014
/// §9.7), which is also what a store written before RCP-014 holds.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The contact's PeerId (hex).
    pub peer_id: String,
    /// The remote device's id (hex), `None` for the contact's one unnamed device.
    pub device_id: Option<String>,
    /// The session as the crypto layer exports it.
    pub data: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionRecord(..)")
    }
}

/// The device lists held for one account (RCP-014 §5.2, §5.6): the client's encoding of the
/// newest accepted list or the branches of a fork, with the list they replaced. Signed public
/// data; the account key it is verified under is the contact's (or the own account's).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceListsRecord {
    /// The account's PeerId (hex).
    pub peer_id: String,
    /// The client's encoding of the lists.
    pub state: Vec<u8>,
}

impl fmt::Debug for DeviceListsRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceListsRecord")
            .field("len", &self.state.len())
            .finish_non_exhaustive()
    }
}

/// This device's own identity under RCP-014 (§3.1, §3.2, §3.4): its device key, its
/// certificate, the account's public key and its pre-key secrets. The account key's secret,
/// when this device is link-capable, stays where the identity always was
/// ([`crate::Database::identity_secret`]). Secrets are zeroized on drop; `Debug` prints
/// nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnDeviceRecord {
    /// The Ed25519 device key's secret.
    pub device_secret: Zeroizing<[u8; 32]>,
    /// The account's Ed25519 public key.
    pub account_public: [u8; 32],
    /// The device certificate (CBOR, RCP-014 §3.2).
    pub certificate: Vec<u8>,
    /// The pre-key secrets as the client encodes them.
    pub prekeys: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for OwnDeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnDeviceRecord(..)")
    }
}

/// One incremental write. A batch of them is applied in a single transaction
/// ([`crate::Database::apply`], [`crate::Writer::submit`]).
#[derive(Clone)]
pub enum Op {
    /// Insert or replace a contact.
    PutContact(ContactRecord),
    /// Delete a contact.
    DeleteContact {
        /// The contact's PeerId (hex).
        peer_id: String,
    },
    /// Insert or replace a device's exported Double Ratchet session.
    PutSession(SessionRecord),
    /// Delete one device's session (`device_id` `None`: the unnamed device's).
    DeleteSession {
        /// The contact's PeerId (hex).
        peer_id: String,
        /// The device's id (hex).
        device_id: Option<String>,
    },
    /// Delete every session with a contact's devices.
    DeleteSessionsFor {
        /// The contact's PeerId (hex).
        peer_id: String,
    },
    /// Insert or replace a message.
    PutMessage(MessageRecord),
    /// Delete one message.
    DeleteMessage {
        /// The contact's PeerId (hex).
        peer_id: String,
        /// The message's id.
        id: u64,
    },
    /// Delete a contact's whole history.
    DeleteMessagesFor {
        /// The contact's PeerId (hex).
        peer_id: String,
    },
    /// Add a queued envelope at position `seq` (the queue is read back in `seq` order; a
    /// lower `seq` than every stored one puts it at the front).
    QueueInsert {
        /// The position in the queue.
        seq: i64,
        /// The envelope.
        record: QueuedRecord,
    },
    /// Delete the queued envelope at a position.
    QueueDelete {
        /// The position in the queue.
        seq: i64,
    },
    /// Drop the queue of one device (RCP-014-MUST-069: a device that left the list).
    QueueDeleteFor {
        /// The contact's PeerId (hex).
        peer_id: String,
        /// The device's id (hex), `None` for the unnamed device.
        device_id: Option<String>,
    },
    /// Empty the whole queue.
    QueueClear,
    /// Insert or replace an application setting.
    PutSetting {
        /// The setting's name.
        key: String,
        /// Its value.
        value: Vec<u8>,
    },
    /// Delete an application setting.
    DeleteSetting {
        /// The setting's name.
        key: String,
    },
    /// The last allocated message id.
    SetNextMessageId(u64),
    /// Insert or replace the device lists held for an account.
    PutDeviceLists(DeviceListsRecord),
    /// Delete the device lists held for an account.
    DeleteDeviceLists {
        /// The account's PeerId (hex).
        peer_id: String,
    },
    /// Insert or replace this device's own RCP-014 identity.
    PutOwnDevice(OwnDeviceRecord),
    /// Replace the identity secret: the account key after a rotation (RCP-014 §13). Unlike
    /// [`crate::Database::set_identity_secret`] it overwrites an existing one.
    ReplaceIdentitySecret(Zeroizing<[u8; 32]>),
    /// Erase every key this device holds: the identity (account) secret and the own device
    /// (RCP-014-MUST-049, a device removed from its account). The tables are emptied by the
    /// other operations.
    WipeKeys,
    /// Set or clear the per-conversation disappearing-messages timer (in seconds).
    SetConversationEphemeralTimer {
        /// The contact's PeerId (hex).
        peer_id: String,
        /// Timer duration in seconds, or `None` to disable disappearing messages.
        expires_in_secs: Option<u32>,
    },
    /// Insert or replace an emoji reaction on a message.
    AddReaction(ReactionRecord),
    /// Remove an emoji reaction from a message.
    RemoveReaction {
        /// Logical 128-bit wire id of the target message (hex).
        message_id: String,
        /// PeerId of the sender who placed the reaction (hex).
        sender_peer_id: String,
        /// Reaction emoji to remove.
        emoji: String,
    },
    /// Securely overwrite and delete all messages with `expires_at_ms <= now_ms`.
    PurgeExpiredMessages {
        /// Current wall-clock time in Unix milliseconds.
        now_ms: u64,
    },
}

impl fmt::Debug for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The kind only: no peer ids, names, text or session bytes.
        f.write_str(match self {
            Op::PutContact(_) => "PutContact",
            Op::DeleteContact { .. } => "DeleteContact",
            Op::PutSession(_) => "PutSession",
            Op::DeleteSession { .. } => "DeleteSession",
            Op::DeleteSessionsFor { .. } => "DeleteSessionsFor",
            Op::PutMessage(_) => "PutMessage",
            Op::DeleteMessage { .. } => "DeleteMessage",
            Op::DeleteMessagesFor { .. } => "DeleteMessagesFor",
            Op::QueueInsert { .. } => "QueueInsert",
            Op::QueueDelete { .. } => "QueueDelete",
            Op::QueueDeleteFor { .. } => "QueueDeleteFor",
            Op::QueueClear => "QueueClear",
            Op::PutSetting { .. } => "PutSetting",
            Op::DeleteSetting { .. } => "DeleteSetting",
            Op::SetNextMessageId(_) => "SetNextMessageId",
            Op::PutDeviceLists(_) => "PutDeviceLists",
            Op::DeleteDeviceLists { .. } => "DeleteDeviceLists",
            Op::PutOwnDevice(_) => "PutOwnDevice",
            Op::ReplaceIdentitySecret(_) => "ReplaceIdentitySecret",
            Op::WipeKeys => "WipeKeys",
            Op::SetConversationEphemeralTimer { .. } => "SetConversationEphemeralTimer",
            Op::AddReaction(_) => "AddReaction",
            Op::RemoveReaction { .. } => "RemoveReaction",
            Op::PurgeExpiredMessages { .. } => "PurgeExpiredMessages",
        })
    }
}

impl Direction {
    pub(crate) fn code(self) -> i64 {
        match self {
            Direction::Sent => 0,
            Direction::Received => 1,
        }
    }

    pub(crate) fn from_code(code: i64) -> Option<Direction> {
        match code {
            0 => Some(Direction::Sent),
            1 => Some(Direction::Received),
            _ => None,
        }
    }
}

impl DeliveryState {
    pub(crate) fn code(self) -> i64 {
        match self {
            DeliveryState::Queued => 0,
            DeliveryState::Sent => 1,
            DeliveryState::Received => 2,
            DeliveryState::Dropped => 3,
        }
    }

    pub(crate) fn from_code(code: i64) -> Option<DeliveryState> {
        match code {
            0 => Some(DeliveryState::Queued),
            1 => Some(DeliveryState::Sent),
            2 => Some(DeliveryState::Received),
            3 => Some(DeliveryState::Dropped),
            _ => None,
        }
    }
}
