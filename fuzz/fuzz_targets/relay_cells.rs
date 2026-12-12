//! RCP-004 relay circuit cells as a relay receives them: the fixed 512-byte cell, the CREATE
//! extensions, the decrypted EXTEND payload and the stream DATA payload. No panic on any
//! input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_relay::handshake::{CircuitHandshake, HandshakeExtensions};
use rtci_chat_relay::stream::decode_data_payload;
use rtci_chat_relay::{CELL_SIZE, RelayCell};

fuzz_target!(|data: &[u8]| {
    let mut cell = [0u8; CELL_SIZE];
    let n = data.len().min(CELL_SIZE);
    cell[..n].copy_from_slice(&data[..n]);
    if let Ok(parsed) = RelayCell::from_bytes(&cell) {
        let _ = parsed.to_bytes();
    }
    let _ = HandshakeExtensions::decode(data);
    let _ = CircuitHandshake::parse_extend_payload(data);
    let _ = decode_data_payload(data);
});
