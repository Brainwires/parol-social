//! RCP-002 §3 / §11.1 pre-key bundles and handshake inits as a peer or the relay delivers
//! them (classical and post-quantum). No panic on any input, through the conversions the
//! handshake runs on a decoded value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::prekey::{WireHandshakeInit, WirePreKeyBundle};

fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = WirePreKeyBundle::from_cbor(data) {
        let _ = bundle.into_kind();
    }
    if let Ok(init) = WireHandshakeInit::from_cbor(data) {
        let _ = init.x3dh_header();
        let _ = init.pq();
    }
});
