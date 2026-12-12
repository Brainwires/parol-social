//! RCP-001 §10.5.1 channel binding (the DTLS fingerprints a peer sends on the data channel)
//! and the §10.7 relay authorization header and relay names. No panic on any input; a binding
//! that decodes is canonical after one re-encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_protocol::channel_binding::ChannelBinding;
use rtci_chat_protocol::relay_auth::{PeersAuthorization, RelayName};

fuzz_target!(|data: &[u8]| {
    if let Ok(binding) = ChannelBinding::decode(data) {
        let canonical =
            ChannelBinding::decode(&binding.encode()).expect("an encoded binding decodes");
        assert_eq!(
            ChannelBinding::decode(&canonical.encode()).expect("canonical binding decodes"),
            canonical
        );
    }
    let text = String::from_utf8_lossy(data);
    let _ = PeersAuthorization::parse_header(&text);
    let _ = RelayName::parse(&text);
});
