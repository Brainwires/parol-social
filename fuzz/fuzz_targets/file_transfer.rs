//! RCP-010 file transfer as the receiver sees it: the FILE_TRANSFER control bodies, the
//! binary frames on the transfer channel, and a receiver fed the input as a sequence of
//! frames. No panic on any input; a frame that parses encodes to the bytes it came from, and
//! a control body that decodes re-encodes to a fixed point.
//!
//! Input layout for the receiver: repeated `len (1 byte) || frame`; the offer is fixed
//! (`specs/vectors/RCP-010/record_stream.json`'s key and id, a 3-record file).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rtci_chat_transfer::{Control, FileKey, Frame, Offer, Receiver, TransferId};

fuzz_target!(|data: &[u8]| {
    if let Ok(control) = Control::decode(data)
        && let Ok(bytes) = control.encode()
    {
        let again = Control::decode(&bytes).expect("an encoded control body decodes");
        assert_eq!(again.encode().expect("re-encode"), bytes);
    }
    if let Ok(frame) = Frame::parse(data) {
        assert_eq!(frame.encode(), data);
    }

    let offer = Offer {
        id: TransferId([0x10; 16]),
        name: "fuzz.bin".into(),
        size: 2 * 65_519 + 7,
        mime: String::new(),
        sha256: [0; 32],
        key: FileKey::from_bytes([0x77; 32]),
    };
    let mut receiver = Receiver::new(&offer);
    let _ = receiver.begin([0x40; 16]);
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        let len = (len as usize).min(tail.len());
        let (message, next) = tail.split_at(len);
        let _ = receiver.on_message(message);
        rest = next;
    }
});
