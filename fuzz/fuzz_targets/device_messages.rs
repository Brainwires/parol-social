//! RCP-014 §4 to §9 messages between the devices of an account and of a link exchange: list
//! updates, link grants, sync, the link handshake, SAS confirmation and the link payload a
//! QR code or link code carries. No panic on any input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::device::{
    DeviceLinkMessage, DeviceListMessage, DeviceSyncMessage, DeviceSyncReceived, DeviceSyncSent,
    LinkBundle, LinkHandshake, LinkPayload, LinkSasConfirm, StateKind,
};

fuzz_target!(|data: &[u8]| {
    let _ = DeviceListMessage::from_cbor(data);
    let _ = DeviceLinkMessage::from_cbor(data);
    let _ = DeviceSyncSent::from_cbor(data);
    let _ = DeviceSyncReceived::from_cbor(data);
    let _ = DeviceSyncMessage::from_cbor(data);
    let _ = LinkBundle::from_cbor(data);
    let _ = LinkHandshake::from_cbor(data);
    let _ = LinkSasConfirm::from_cbor(data);
    let _ = LinkPayload::from_cbor(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = StateKind::parse(text);
    }
});
