use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("bootstrap failed: {0}")]
    BootstrapFailed(String),

    #[error("session error: {0}")]
    SessionError(String),

    #[error("no active session with peer")]
    NoSession,

    /// The message is under the next post-quantum epoch and this side cannot derive its key
    /// yet: it is held in the session until the epoch's ciphertext arrives (RCP-015 §6.3).
    /// Nothing changed.
    #[error("the message is held until its post-quantum epoch key arrives")]
    HeldForEpoch,

    #[error("panic wipe failed: {0}")]
    WipeFailed(String),

    #[error("crypto error: {0}")]
    Crypto(#[from] rtci_chat_crypto::CryptoError),

    #[error("protocol error: {0}")]
    Protocol(#[from] rtci_chat_protocol::ProtocolError),

    #[error("group error: {0}")]
    GroupError(String),

    #[error("not a group admin")]
    NotGroupAdmin,

    #[error("group not found")]
    GroupNotFound,

    #[error("group is full")]
    GroupFull,

    /// The group's version counter is at its limit (RCP-009-MUST-082): no further
    /// operation can be issued for this group. Nothing was changed.
    #[error("group version counter exhausted: create a new group")]
    GroupVersionExhausted,

    /// A group version received from a peer is past the limit (RCP-009-MUST-083).
    #[error("group version {version} is past the limit of {limit}")]
    GroupVersionOutOfRange { version: u64, limit: u64 },

    /// A device list could not be issued or does not verify (RCP-014 §3.3, §5.1).
    #[error("device list: {0}")]
    DeviceList(#[source] rtci_chat_protocol::device::DeviceListError),

    /// Only a link-capable device, which holds the account key, may do this
    /// (RCP-014-MUST-015, MUST-048).
    #[error("this device does not hold the account key")]
    NotLinkCapable,

    /// No device list is held for the contact yet: there is no set of devices to send to
    /// (RCP-014-MUST-068).
    #[error("no device list is held for the contact")]
    NoDeviceList,

    /// This device was removed from its account (RCP-014-MUST-049): it sends nothing more.
    #[error("this device was removed from the account")]
    DeviceRemoved,

    /// This device is absent from a branch of its own account's fork (RCP-014-MUST-089): it
    /// sends nothing new until a merge names it.
    #[error("this device is on no common branch of its account's forked device list")]
    DeviceInConflict,

    #[cfg(feature = "native")]
    #[error("transport error: {0}")]
    Transport(#[from] rtci_chat_transport::TransportError),

    #[cfg(feature = "native")]
    #[error("relay error: {0}")]
    Relay(#[from] rtci_chat_relay::RelayError),

    #[cfg(feature = "mesh")]
    #[error("mesh error: {0}")]
    Mesh(#[from] rtci_chat_mesh::MeshError),
}

impl CoreError {
    /// Return an opaque error message safe for external consumers.
    ///
    /// Internal details (paths, keys, peer IDs) are never leaked.
    pub fn to_external(&self) -> &str {
        match self {
            CoreError::BootstrapFailed(_) => "bootstrap failed",
            CoreError::SessionError(_) => "session error",
            CoreError::NoSession => "no session",
            CoreError::HeldForEpoch => "held for epoch key",
            CoreError::WipeFailed(_) => "wipe failed",
            CoreError::Crypto(_) => "crypto error",
            CoreError::Protocol(_) => "protocol error",
            CoreError::GroupError(_) => "group error",
            CoreError::NotGroupAdmin => "not group admin",
            CoreError::GroupNotFound => "group not found",
            CoreError::GroupFull => "group full",
            CoreError::GroupVersionExhausted => "group version exhausted",
            CoreError::GroupVersionOutOfRange { .. } => "group version out of range",
            CoreError::DeviceList(_) => "device list error",
            CoreError::NotLinkCapable => "not link-capable",
            CoreError::NoDeviceList => "no device list",
            CoreError::DeviceRemoved => "device removed",
            CoreError::DeviceInConflict => "device in conflict",
            #[cfg(feature = "native")]
            CoreError::Transport(_) => "transport error",
            #[cfg(feature = "native")]
            CoreError::Relay(_) => "relay error",
            #[cfg(feature = "mesh")]
            CoreError::Mesh(_) => "mesh error",
        }
    }
}
