//! Message types and payload structures.

use serde::{Deserialize, Serialize};

/// Message type codes (RCP-001 Section 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageType {
    Text = 0x01,
    File = 0x02,
    Control = 0x03,
    Decoy = 0x04,
    Handshake = 0x05,
    RelayControl = 0x06,
    Audio = 0x07,
    Video = 0x08,
    FileChunk = 0x09,
    FileControl = 0x0A,
    CallSignal = 0x0B,
    GroupText = 0x0C,
    GroupCallSignal = 0x0D,
    GroupFileOffer = 0x0E,
    GroupFileChunk = 0x0F,
    GroupFileControl = 0x10,
    SenderKeyDistribution = 0x11,
    IdentityRotate = 0x13,
    /// Direct data-channel binding (RCP-001 §10.5.1).
    ChannelBinding = 0x14,
    /// File transfer offer and control (RCP-010 §4).
    FileTransfer = 0x15,
    /// A signed device list of an account, or a request for one (RCP-014 §4.2).
    DeviceList = 0x16,
    /// Linking and unlinking between devices of one account (RCP-014 §4.3).
    DeviceLink = 0x17,
    /// A copy, for the sender's own devices, of a message the sender sent (RCP-014 §4.4).
    DeviceSync = 0x18,
    /// RFC 9420 MLS Welcome inviting a device into a group (RCP-012 §7.1).
    MlsWelcome = 0x19,
    /// RFC 9420 MLS Commit advancing a group epoch (RCP-012 §7.1).
    MlsCommit = 0x1A,
    /// RFC 9420 MLS Application message carrying bucket-padded content (RCP-012 §7.1, §8).
    MlsApp = 0x1B,
    /// RFC 9420 MLS Proposal queued for the next Commit (RCP-012 §7.1).
    MlsProposal = 0x1C,
    /// RFC 9420 MLS KeyPackage published by a device (RCP-012 §7.1).
    MlsKeyPackage = 0x1D,
}

impl MessageType {
    /// Decode a wire byte to a `MessageType`, per the RCP-001 §3.4 registry.
    ///
    /// Returns `None` for unassigned / reserved codes.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci_chat_protocol::message::MessageType;
    ///
    /// assert_eq!(MessageType::from_u8(0x01), Some(MessageType::Text));
    /// assert_eq!(MessageType::from_u8(0x11), Some(MessageType::SenderKeyDistribution));
    /// assert_eq!(MessageType::from_u8(0x13), Some(MessageType::IdentityRotate));
    /// assert_eq!(MessageType::from_u8(0x00), None);
    /// assert_eq!(MessageType::from_u8(0x12), None);
    /// assert_eq!(MessageType::from_u8(0x14), Some(MessageType::ChannelBinding));
    /// assert_eq!(MessageType::from_u8(0x15), Some(MessageType::FileTransfer));
    /// assert_eq!(MessageType::from_u8(0x16), Some(MessageType::DeviceList));
    /// assert_eq!(MessageType::from_u8(0x17), Some(MessageType::DeviceLink));
    /// assert_eq!(MessageType::from_u8(0x18), Some(MessageType::DeviceSync));
    /// assert_eq!(MessageType::from_u8(0x19), Some(MessageType::MlsWelcome));
    /// assert_eq!(MessageType::from_u8(0x1A), Some(MessageType::MlsCommit));
    /// assert_eq!(MessageType::from_u8(0x1B), Some(MessageType::MlsApp));
    /// assert_eq!(MessageType::from_u8(0x1C), Some(MessageType::MlsProposal));
    /// assert_eq!(MessageType::from_u8(0x1D), Some(MessageType::MlsKeyPackage));
    /// assert_eq!(MessageType::from_u8(0x1E), None);
    /// ```
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Text),
            0x02 => Some(Self::File),
            0x03 => Some(Self::Control),
            0x04 => Some(Self::Decoy),
            0x05 => Some(Self::Handshake),
            0x06 => Some(Self::RelayControl),
            0x07 => Some(Self::Audio),
            0x08 => Some(Self::Video),
            0x09 => Some(Self::FileChunk),
            0x0A => Some(Self::FileControl),
            0x0B => Some(Self::CallSignal),
            0x0C => Some(Self::GroupText),
            0x0D => Some(Self::GroupCallSignal),
            0x0E => Some(Self::GroupFileOffer),
            0x0F => Some(Self::GroupFileChunk),
            0x10 => Some(Self::GroupFileControl),
            0x11 => Some(Self::SenderKeyDistribution),
            0x13 => Some(Self::IdentityRotate),
            0x14 => Some(Self::ChannelBinding),
            0x15 => Some(Self::FileTransfer),
            0x16 => Some(Self::DeviceList),
            0x17 => Some(Self::DeviceLink),
            0x18 => Some(Self::DeviceSync),
            0x19 => Some(Self::MlsWelcome),
            0x1A => Some(Self::MlsCommit),
            0x1B => Some(Self::MlsApp),
            0x1C => Some(Self::MlsProposal),
            0x1D => Some(Self::MlsKeyPackage),
            _ => None,
        }
    }
}

/// Flags bitfield for the encrypted payload (RCP-001 Section 3.3).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct MessageFlags(pub u8);

impl MessageFlags {
    pub fn is_decoy(self) -> bool {
        self.0 & 0x01 != 0
    }
    pub fn requires_ack(self) -> bool {
        self.0 & 0x02 != 0
    }
    pub fn is_fragment(self) -> bool {
        self.0 & 0x04 != 0
    }
    pub fn is_final_fragment(self) -> bool {
        self.0 & 0x08 != 0
    }

    pub fn set_decoy(&mut self) {
        self.0 |= 0x01;
    }
    pub fn set_requires_ack(&mut self) {
        self.0 |= 0x02;
    }
    pub fn set_fragment(&mut self) {
        self.0 |= 0x04;
    }
    pub fn set_final_fragment(&mut self) {
        self.0 |= 0x08;
    }

    pub fn is_group(self) -> bool {
        self.0 & 0x10 != 0
    }
    pub fn set_group(&mut self) {
        self.0 |= 0x10;
    }
}
