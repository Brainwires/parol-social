//! RCP-014 §3.2 device certificates and §3.3 device lists, which contacts and the relay
//! receive from any device of an account. No panic on any input; a value that decodes
//! re-encodes to bytes that decode to the same encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::device::{DeviceList, decode_device_certificate, encode_device_certificate};

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = decode_device_certificate(data)
        && let Ok(bytes) = encode_device_certificate(&cert)
    {
        let again = decode_device_certificate(&bytes).expect("an encoded certificate decodes");
        assert_eq!(again, cert);
    }
    if let Ok(list) = DeviceList::from_cbor(data)
        && let Ok(bytes) = list.to_cbor()
    {
        let again = DeviceList::from_cbor(&bytes).expect("an encoded device list decodes");
        assert_eq!(again.to_cbor().expect("re-encode"), bytes);
    }
});
