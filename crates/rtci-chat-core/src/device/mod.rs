//! Multi-device accounts (RCP-014): the session layer.
//!
//! Phase 1 (`rtci_chat_crypto::device`, `rtci_chat_protocol::device`) gave the keys, the
//! certificate, the device list and its acceptance rules as pure types and decisions. This
//! module is what a client runs on them, sans-I/O:
//!
//! - [`OwnDevice`]: this device's identity (§3): the account key where the device is
//!   link-capable, the device key, the certificate, the pre-keys and the bundle.
//! - [`DeviceEngine`]: the device lists held for the own account and for every contact
//!   (§5), fan-out of content to every device of a contact and to the account's own devices
//!   (§9.3, §9.4), the envelopes held from a device not yet on the list (§5.5), the push,
//!   fetch and request of lists (§5.3, §5.4), forks (§5.6), unlink (§7) and the identity
//!   rotation's effect on all of it (§13). It decides and encrypts; the caller carries the
//!   envelopes ([`Action::Send`]), opens sessions where none exists ([`Action::OpenSession`],
//!   with [`handshake`]), stores what changed ([`Action::Persist`]) and shows the user what the
//!   spec says to show ([`Action::Event`]).
//! - [`handshake`]: opening a Double Ratchet session between two devices (§9.2).
//! - [`link`]: linking a new device to the account (§6), both roles.
//!
//! Sessions are keyed by `(PeerId, device_id)` in [`crate::session::SessionManager`]
//! (RCP-014-MUST-066); a contact that does not implement RCP-014 keeps its one PeerId-keyed
//! session and is sent to as before (§9.7).

pub mod engine;
pub mod handshake;
pub mod hold;
pub mod link;
pub mod own;

pub use engine::{
    Action, DLV_REPLY_INTERVAL_SECS, DeviceEngine, DeviceEvent, Discard, Fanout, FanoutBlocked,
    LIST_REQUEST_INTERVAL_SECS, Outbound, OutboundKind, Persist, Received, ReceivedKind, Rotation,
};
pub use handshake::{
    PendingDeviceHandshake, complete, init_is_post_quantum, initiate, initiate_with_key,
    initiator_device, respond,
};
pub use hold::{HOLD_PER_CONTACT, HOLD_SECS, HOLD_TOTAL, HeldEnvelopes};
pub use link::{
    Granted, LinkError, LinkOutput, LinkSas, Linker, LinkerState, LinkerTimeout, NewDeviceLink,
    NewDeviceState,
};
pub use own::{
    NamedGeneration, ONE_TIME_PREKEYS, OwnDevice, SPK_ROTATION_MAX_SECS, SPK_ROTATION_SECS,
    StoredDevice,
};
