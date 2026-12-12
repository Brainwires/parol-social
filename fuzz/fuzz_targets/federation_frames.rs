//! RCP-008 §5 federation link frames (`len_be32 || type || cbor`) and the federation
//! messages inside them, as a peer relay sends them. No panic on any input; a frame that
//! decodes re-encodes to bytes that decode to the same encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::federation::{BridgeAnnouncement, FederationHeartbeat, FederationSync};
use rtci_chat_relay::federation_codec::{decode_frame, encode_frame};

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = decode_frame(data)
        && let Ok(bytes) = encode_frame(&frame)
    {
        let again = decode_frame(&bytes).expect("an encoded frame decodes");
        assert_eq!(encode_frame(&again).expect("re-encode"), bytes);
    }
    let _ = FederationSync::from_cbor(data);
    let _ = FederationHeartbeat::from_cbor(data);
    let _ = BridgeAnnouncement::from_cbor(data);
});
