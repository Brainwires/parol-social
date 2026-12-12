//! Base45 (RFC 9285): the text form of a QR payload (RCP-003 §3.1, §5.1 step 2).
//!
//! The codec is `rtci_chat_protocol::base45`, shared with the link code of RCP-014 §6.1; this
//! module keeps the bootstrap's error type.

use crate::CoreError;

pub use rtci_chat_protocol::base45::encode;

/// Decode base45. Refuses characters outside the alphabet, a length no encoder produces and
/// groups whose value does not fit their bytes.
pub fn decode(text: &str) -> Result<Vec<u8>, CoreError> {
    rtci_chat_protocol::base45::decode(text)
        .map_err(|e| CoreError::BootstrapFailed(format!("base45: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9285_examples() {
        assert_eq!(encode(b"AB"), "BB8");
        assert_eq!(encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(decode("QED8WEX0").unwrap(), b"ietf!");
        assert_eq!(decode("").unwrap(), b"");
    }

    #[test]
    fn refuses_what_no_encoder_produces() {
        assert!(decode("A").is_err()); // length 1 mod 3
        assert!(decode("ab8").is_err()); // lower case
        assert!(decode(":::").is_err()); // 44 + 44*45 + 44*2025 > 65535
        assert!(decode("::").is_err()); // 44 + 44*45 > 255
    }
}
