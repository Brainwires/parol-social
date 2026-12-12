//! Multi-device accounts (RCP-014): the wire forms of the device certificate and the
//! per-device pre-key bundle (§3.2, §3.4), the device list and its acceptance rules (§3.3,
//! §5), the message bodies and handshake payloads (§4, §6), the link code (§6.1) and the
//! per-device relay registration and revocation inputs (§8).
//!
//! Everything here is pure: types, encodings, signatures and decisions. Sessions, fan-out,
//! the relay and the user interface are built on it elsewhere.

pub mod acceptance;
pub mod list;
pub mod messages;
pub mod register;

pub use acceptance::{
    AccountLists, Fork, MergeError, MergeOutcome, MergePlan, Outcome, Refusal, check_merge,
    fork_intersection, merge_entries,
};
pub use list::{
    DEVICE_LIST_LABEL, DeviceEntry, DeviceList, DeviceListError, MAX_DEVICES, MAX_LABEL_BYTES,
    MAX_LIST_VERSION, MAX_SUPERSEDES, MIN_SUPERSEDES,
};
pub use messages::{
    AccountKeySecret, DeviceLinkGrant, DeviceLinkMessage, DeviceListMessage, DeviceSyncMessage,
    DeviceSyncReceived, DeviceSyncSent, GrantError, LINK_CODE_PREFIX, LINK_PAYLOAD_MAX_AGE_SECS,
    LinkBundle, LinkCodeError, LinkHandshake, LinkHandshakeType, LinkPayload, LinkSasConfirm,
    MAX_STATE_DATA, StateKind, decode_link_code, encode_link_code, is_link_code,
    link_code_for_copying,
};
pub use register::{
    DEVICE_REGISTER_LABEL, DEVICE_REVOKE_LABEL, RegisterError, device_register_signable,
    device_revoke_signable, sign_device_register, sign_device_revoke, verify_device_register,
    verify_device_revoke,
};

use crate::ProtocolError;
use rtci_chat_crypto::alg::check_sig_alg;
use rtci_chat_crypto::device::DeviceCertificate;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

/// The wire form of a [`DeviceCertificate`] (RCP-014 §3.2): keys `alg`, `ak`, `dk_alg`, `dk`,
/// `created`, `sig`.
#[derive(Serialize, Deserialize)]
pub(crate) struct WireDeviceCertificate {
    alg: u8,
    ak: ByteBuf,
    dk_alg: u8,
    dk: ByteBuf,
    created: u64,
    sig: ByteBuf,
}

impl From<&DeviceCertificate> for WireDeviceCertificate {
    fn from(c: &DeviceCertificate) -> Self {
        Self {
            alg: c.alg,
            ak: ByteBuf::from(c.ak.to_vec()),
            dk_alg: c.dk_alg,
            dk: ByteBuf::from(c.dk.to_vec()),
            created: c.created,
            sig: ByteBuf::from(c.sig.to_vec()),
        }
    }
}

impl TryFrom<WireDeviceCertificate> for DeviceCertificate {
    type Error = ProtocolError;
    fn try_from(w: WireDeviceCertificate) -> Result<Self, ProtocolError> {
        // RCP-002-MUST-064: an algorithm this version does not define is refused before the
        // keys are read.
        check_sig_alg(w.alg, "cert.alg").map_err(|_| ProtocolError::UnknownAlgorithm {
            what: "cert.alg",
            id: w.alg,
        })?;
        check_sig_alg(w.dk_alg, "cert.dk_alg").map_err(|_| ProtocolError::UnknownAlgorithm {
            what: "cert.dk_alg",
            id: w.dk_alg,
        })?;
        Ok(Self {
            alg: w.alg,
            ak: fixed::<32>(&w.ak, "cert.ak")?,
            dk_alg: w.dk_alg,
            dk: fixed::<32>(&w.dk, "cert.dk")?,
            created: w.created,
            sig: fixed::<64>(&w.sig, "cert.sig")?,
        })
    }
}

/// A received byte string of a fixed length, or a decode error naming the field.
pub(crate) fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], ProtocolError> {
    <[u8; N]>::try_from(bytes)
        .map_err(|_| ProtocolError::CborDecode(format!("{what} must be {N} bytes")))
}

pub(crate) fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

pub(crate) fn from_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtocolError> {
    ciborium::from_reader(bytes).map_err(|e| ProtocolError::CborDecode(e.to_string()))
}

/// Encode a device certificate as the CBOR map of RCP-014 §3.2.
pub fn encode_device_certificate(cert: &DeviceCertificate) -> Result<Vec<u8>, ProtocolError> {
    to_cbor(&WireDeviceCertificate::from(cert))
}

/// Decode a device certificate from the CBOR map of RCP-014 §3.2. The result is not
/// verified: see [`DeviceCertificate::verify`].
pub fn decode_device_certificate(bytes: &[u8]) -> Result<DeviceCertificate, ProtocolError> {
    from_cbor::<WireDeviceCertificate>(bytes)?.try_into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::{DeviceKeyPair, IdentityKeyPair};

    #[test]
    fn certificate_cbor_round_trip_with_keys_in_order() {
        let ak = IdentityKeyPair::from_secret_bytes(&[1; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[2; 32]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), 1_796_342_400);
        let bytes = encode_device_certificate(&cert).unwrap();
        // {"alg": 1, "ak": h'..', "dk_alg": 1, "dk": h'..', "created": .., "sig": h'..'}
        assert_eq!(bytes[0], 0xa6);
        assert_eq!(&bytes[1..6], b"\x63alg\x01");
        assert_eq!(&bytes[6..9], b"\x62ak");
        let back = decode_device_certificate(&bytes).unwrap();
        assert_eq!(back, cert);
        back.verify(&ak.peer_id()).unwrap();
        // Wrong lengths are refused at decode time.
        let mut short = bytes.clone();
        short[8 + 1] = 0x58;
        short[8 + 2] = 0x1f;
        assert!(decode_device_certificate(&short).is_err());
        // An algorithm this version does not define is refused at decode time
        // (RCP-002-MUST-064), for either key.
        let mut other_alg = bytes.clone();
        other_alg[5] = 0x02;
        assert!(matches!(
            decode_device_certificate(&other_alg),
            Err(ProtocolError::UnknownAlgorithm {
                what: "cert.alg",
                id: 0x02
            })
        ));
    }
}
