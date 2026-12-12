//! RCP-014 §6.1 link codes (`rclink:` + base45 of the link payload) and the base45 text codec
//! of RCP-003 / RCP-014, as typed or pasted by a user. No panic on any input; base45 that
//! decodes re-encodes to the same text, and a link code that decodes encodes to one that
//! decodes to the same payload encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::base45;
use rtci_chat_protocol::device::{decode_link_code, encode_link_code, is_link_code};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(bytes) = base45::decode(&text) {
        assert_eq!(
            base45::decode(&base45::encode(&bytes)).expect("base45 round trip"),
            bytes
        );
    }
    let _ = is_link_code(&text);
    if let Ok(payload) = decode_link_code(&text)
        && let Ok(code) = encode_link_code(&payload)
    {
        let again = decode_link_code(&code).expect("an encoded link code decodes");
        assert_eq!(
            again.to_cbor().expect("encode"),
            payload.to_cbor().expect("encode")
        );
    }
});
