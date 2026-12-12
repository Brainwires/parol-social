//! RCP-001 §3.2 cleartext header and RCP-002 §5.7 / RCP-015 §5 ratchet header: the CBOR every
//! envelope starts with. No panic on any input; a header that decodes re-encodes to bytes that
//! decode and re-encode to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::codec::{decode_header, encode_header};
use rtci_chat_protocol::envelope::{decode_ratchet_header, encode_ratchet_header};

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = decode_header(data)
        && let Ok(bytes) = encode_header(&header)
    {
        let again = decode_header(&bytes).expect("an encoded cleartext header decodes");
        assert_eq!(encode_header(&again).expect("re-encode"), bytes);
    }
    if let Ok(header) = decode_ratchet_header(data)
        && let Ok(bytes) = encode_ratchet_header(&header)
    {
        let again = decode_ratchet_header(&bytes).expect("an encoded ratchet header decodes");
        assert_eq!(encode_ratchet_header(&again).expect("re-encode"), bytes);
    }
});
