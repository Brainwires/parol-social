//! RCP-003 bootstrap input from another person: the pairing QR payload (bytes from a camera,
//! text from a paste), the passphrase payload, the LAN discovery announcement and the
//! bootstrap base45. No panic on any input. The clock is fixed so a run is reproducible.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_core::bootstrap::discovery::DiscoveryAnnouncement;
use rtci_chat_core::bootstrap::passphrase::PassphrasePayload;
use rtci_chat_core::bootstrap::{base45, parse_qr_payload_at, parse_qr_text_at};

/// 2026-12-01T00:00:00Z.
const NOW: u64 = 1_796_083_200;

fuzz_target!(|data: &[u8]| {
    let _ = parse_qr_payload_at(data, NOW);
    let _ = PassphrasePayload::decode(data);
    let _ = DiscoveryAnnouncement::decode(data);
    let text = String::from_utf8_lossy(data);
    let _ = parse_qr_text_at(&text, NOW);
    let _ = base45::decode(&text);
});
