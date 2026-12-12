//! Federation-link on-wire codec (RCP-008 §5.5 + §5.6).
//!
//! Each federation message is a single WebSocket binary frame whose payload is
//! `len_be32 || type || cbor_bytes`: `type` is the message's one-byte payload
//! type code (`0x06` [`FederationSync`], `0x07` [`FederationHeartbeat`]),
//! `cbor_bytes` the message's deterministic CBOR (RCP-008 §4.1.1), and
//! `len_be32` the big-endian 32-bit length of `type || cbor_bytes`. The type
//! byte is the type-prefix RCP-005 §5.7 gives its sync messages.
//!
//! Clauses pinned here:
//! - **RCP-008-MUST-077** — WSS path `/federation/v1` ([`FEDERATION_LINK_PATH`]).
//! - **RCP-008-MUST-078** — `len_be32 || type || cbor` framing ([`encode_frame`]).
//! - **RCP-008-MUST-079** — 2 MiB hard cap ([`MAX_FRAME_BYTES`]).
//! - **RCP-008-MUST-080** — unknown payload type ⇒ close 4002
//!   ([`CodecError::UnknownType`], [`CLOSE_UNKNOWN_TYPE`]).
//! - **RCP-008-MUST-084** — close-code registry (the `CLOSE_*` constants).

use rtci_chat_protocol::federation::{FederationHeartbeat, FederationPayloadType, FederationSync};

/// WSS path that terminates inbound federation links (RCP-008-MUST-077).
pub const FEDERATION_LINK_PATH: &str = "/federation/v1";

/// Informational WebSocket subprotocol label. Per MUST-077 the subprotocol
/// header is NOT required — it's provided for operator logs only.
pub const FEDERATION_SUBPROTOCOL: &str = "rtci-chat.federation.v1";

/// 4-byte big-endian length prefix (RCP-008-MUST-078).
pub const FRAME_LEN_PREFIX_BYTES: usize = 4;

/// One payload type byte after the length prefix (RCP-008-MUST-078).
pub const FRAME_TYPE_BYTES: usize = 1;

/// Hard cap on a single decoded frame (RCP-008-MUST-079).
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Close code registry (RCP-008-MUST-084).
pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_DUP_PEER: u16 = 4000;
pub const CLOSE_RATE_LIMIT: u16 = 4001;
pub const CLOSE_UNKNOWN_TYPE: u16 = 4002;
pub const CLOSE_OVERSIZE: u16 = 4003;

/// A single decoded federation-link frame.
#[derive(Clone, Debug)]
pub enum FederationFrame {
    Sync(FederationSync),
    Heartbeat(FederationHeartbeat),
}

impl FederationFrame {
    pub fn payload_type(&self) -> FederationPayloadType {
        match self {
            Self::Sync(_) => FederationPayloadType::FederationSync,
            Self::Heartbeat(_) => FederationPayloadType::FederationHeartbeat,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("frame shorter than 4-byte length prefix")]
    TooShort,
    #[error("declared length {declared} does not match remainder {remainder}")]
    LengthMismatch { declared: usize, remainder: usize },
    /// MUST-079: emit close code 4003 when observed on the wire.
    #[error("frame exceeds 2 MiB cap: {size} > {MAX_FRAME_BYTES}")]
    Oversize { size: usize },
    #[error("CBOR decode: {0}")]
    Cbor(String),
    /// MUST-080: emit close code 4002 when observed on the wire.
    #[error("unknown federation payload type: 0x{byte:02x}")]
    UnknownType { byte: u8 },
    #[error("frame body carries no CBOR type discriminator")]
    EmptyBody,
}

impl CodecError {
    /// Map a codec error to the WebSocket close code it implies
    /// (RCP-008-MUST-079, MUST-080, MUST-084).
    pub fn close_code(&self) -> u16 {
        match self {
            Self::Oversize { .. } => CLOSE_OVERSIZE,
            Self::UnknownType { .. } => CLOSE_UNKNOWN_TYPE,
            _ => CLOSE_NORMAL,
        }
    }
}

/// Encode a federation frame for transmission.
///
/// Output is `len_be32 || type || cbor_bytes` suitable for a single WebSocket
/// binary frame (RCP-008-MUST-078); `cbor_bytes` is deterministic CBOR.
pub fn encode_frame(frame: &FederationFrame) -> Result<Vec<u8>, CodecError> {
    let cbor = match frame {
        FederationFrame::Sync(s) => s.to_cbor(),
        FederationFrame::Heartbeat(h) => h.to_cbor(),
    }
    .map_err(|e| CodecError::Cbor(e.to_string()))?;
    let body_len = FRAME_TYPE_BYTES + cbor.len();
    if body_len > MAX_FRAME_BYTES {
        return Err(CodecError::Oversize { size: body_len });
    }
    let mut out = Vec::with_capacity(FRAME_LEN_PREFIX_BYTES + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.push(frame.payload_type() as u8);
    out.extend_from_slice(&cbor);
    Ok(out)
}

/// Decode a federation frame from the raw WebSocket binary payload.
///
/// Enforces MUST-078 (prefix matches body), MUST-079 (2 MiB cap), and
/// MUST-080 (an unknown type byte is refused before any CBOR is parsed).
pub fn decode_frame(bytes: &[u8]) -> Result<FederationFrame, CodecError> {
    if bytes.len() < FRAME_LEN_PREFIX_BYTES {
        return Err(CodecError::TooShort);
    }
    let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let body = &bytes[FRAME_LEN_PREFIX_BYTES..];
    if declared > MAX_FRAME_BYTES {
        return Err(CodecError::Oversize { size: declared });
    }
    if declared != body.len() {
        return Err(CodecError::LengthMismatch {
            declared,
            remainder: body.len(),
        });
    }
    let Some((&type_byte, cbor)) = body.split_first() else {
        return Err(CodecError::EmptyBody);
    };
    // MUST-080: only 0x06 and 0x07 travel on a federation link; anything else
    // (0x08 BridgeAnnouncement included) closes it with 4002.
    let cbor_err = |e: rtci_chat_protocol::ProtocolError| CodecError::Cbor(e.to_string());
    match FederationPayloadType::from_u8(type_byte) {
        Some(FederationPayloadType::FederationSync) => FederationSync::from_cbor(cbor)
            .map(FederationFrame::Sync)
            .map_err(cbor_err),
        Some(FederationPayloadType::FederationHeartbeat) => FederationHeartbeat::from_cbor(cbor)
            .map(FederationFrame::Heartbeat)
            .map_err(cbor_err),
        _ => Err(CodecError::UnknownType { byte: type_byte }),
    }
}

/// The payload type byte of a raw frame, without parsing its CBOR (the byte
/// after the length prefix, RCP-008-MUST-078). `None` when the frame has no
/// body.
pub fn peek_raw_type_byte(bytes: &[u8]) -> Option<u8> {
    if bytes.len() <= FRAME_LEN_PREFIX_BYTES {
        return None;
    }
    Some(bytes[FRAME_LEN_PREFIX_BYTES])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_protocol::federation::{HeartbeatFlags, LoadHint};

    fn sample_heartbeat() -> FederationHeartbeat {
        FederationHeartbeat {
            counter: 1,
            load_hint: LoadHint::default(),
            flags: HeartbeatFlags::empty(),
            timestamp: 1_700_000_000,
            alg: rtci_chat_crypto::ED25519,
            signature: [0u8; 64],
        }
    }

    #[test]
    fn roundtrip_heartbeat() {
        let f = FederationFrame::Heartbeat(sample_heartbeat());
        let bytes = encode_frame(&f).unwrap();
        // Length prefix matches body length.
        let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        assert_eq!(declared, bytes.len() - FRAME_LEN_PREFIX_BYTES);
        // Decode returns same type discriminator.
        let back = decode_frame(&bytes).unwrap();
        assert_eq!(
            back.payload_type(),
            FederationPayloadType::FederationHeartbeat
        );
    }

    #[test]
    fn too_short_rejected() {
        assert!(matches!(
            decode_frame(&[0, 0, 1]).unwrap_err(),
            CodecError::TooShort
        ));
    }

    #[test]
    fn length_mismatch_rejected() {
        let mut bytes = encode_frame(&FederationFrame::Heartbeat(sample_heartbeat())).unwrap();
        bytes.push(0xFF); // tail byte that the prefix does not describe
        assert!(matches!(
            decode_frame(&bytes).unwrap_err(),
            CodecError::LengthMismatch { .. }
        ));
    }

    #[test]
    fn oversize_declared_rejected() {
        // Declared length > MAX_FRAME_BYTES; body contents irrelevant.
        let mut bytes = vec![0u8; FRAME_LEN_PREFIX_BYTES];
        let oversized = (MAX_FRAME_BYTES as u32) + 1;
        bytes[..FRAME_LEN_PREFIX_BYTES].copy_from_slice(&oversized.to_be_bytes());
        bytes.push(0x00);
        let err = decode_frame(&bytes).unwrap_err();
        assert!(matches!(err, CodecError::Oversize { .. }));
        assert_eq!(err.close_code(), CLOSE_OVERSIZE);
    }

    #[test]
    fn close_code_registry_stable() {
        // MUST-084: close-code registry must not drift silently.
        assert_eq!(CLOSE_NORMAL, 1000);
        assert_eq!(CLOSE_DUP_PEER, 4000);
        assert_eq!(CLOSE_RATE_LIMIT, 4001);
        assert_eq!(CLOSE_UNKNOWN_TYPE, 4002);
        assert_eq!(CLOSE_OVERSIZE, 4003);
    }

    #[test]
    fn unknown_type_error_maps_to_4002() {
        let err = CodecError::UnknownType { byte: 0x09 };
        assert_eq!(err.close_code(), CLOSE_UNKNOWN_TYPE);
    }

    #[test]
    fn empty_body_rejected() {
        let mut bytes = vec![0u8; FRAME_LEN_PREFIX_BYTES];
        bytes[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            decode_frame(&bytes).unwrap_err(),
            CodecError::EmptyBody
        ));
    }

    #[test]
    fn type_byte_follows_the_prefix() {
        let bytes = encode_frame(&FederationFrame::Heartbeat(sample_heartbeat())).unwrap();
        assert_eq!(peek_raw_type_byte(&bytes), Some(0x07));
        let cbor = sample_heartbeat().to_cbor().unwrap();
        assert_eq!(
            &bytes[FRAME_LEN_PREFIX_BYTES + FRAME_TYPE_BYTES..],
            &cbor[..]
        );
    }

    #[test]
    fn unknown_type_byte_rejected_with_4002() {
        let good = encode_frame(&FederationFrame::Heartbeat(sample_heartbeat())).unwrap();
        for byte in [0x00u8, 0x05, 0x08, 0x09, 0xA5, 0xFF] {
            let mut bytes = good.clone();
            bytes[FRAME_LEN_PREFIX_BYTES] = byte;
            let err = decode_frame(&bytes).unwrap_err();
            assert!(
                matches!(err, CodecError::UnknownType { byte: b } if b == byte),
                "0x{byte:02x}"
            );
            assert_eq!(err.close_code(), CLOSE_UNKNOWN_TYPE);
        }
    }

    #[test]
    fn type_byte_must_match_the_body() {
        // A heartbeat body under the Sync type byte is not a FederationSync.
        let mut bytes = encode_frame(&FederationFrame::Heartbeat(sample_heartbeat())).unwrap();
        bytes[FRAME_LEN_PREFIX_BYTES] = 0x06;
        assert!(matches!(
            decode_frame(&bytes).unwrap_err(),
            CodecError::Cbor(_)
        ));
    }

    #[test]
    fn path_and_subprotocol_stable() {
        // MUST-077: any drift here is a breaking wire change.
        assert_eq!(FEDERATION_LINK_PATH, "/federation/v1");
        assert_eq!(FEDERATION_SUBPROTOCOL, "rtci-chat.federation.v1");
    }
}
