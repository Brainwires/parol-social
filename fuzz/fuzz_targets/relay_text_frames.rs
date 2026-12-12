//! What the native client parses from the relay and from peers (RCP-001 §10): relay text
//! frames on the WebSocket, data-channel frames from a peer, and call signal bodies
//! (RCP-011). No panic on any input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_app::call::CallSignal;
use rtci_chat_app::wire::{DcFrame, ServerFrame};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ServerFrame::parse(text);
    }
    let _ = DcFrame::parse(data);
    let _ = CallSignal::parse(data);
});
