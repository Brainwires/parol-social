//! Per-device relay registration and revocation (RCP-014 §8.1, §8.4): the fixed-layout
//! messages the device key and the account key sign, and their verification.

use crate::relay_auth::{REGISTER_NONCE_LEN, RelayName, push_name};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use rtci_chat_crypto::device::device_id;
use rtci_chat_crypto::{DeviceKeyPair, IdentityKeyPair};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Label of a per-device register answer (RCP-014-MUST-053, v0.7): 26 ASCII bytes.
pub const DEVICE_REGISTER_LABEL: &[u8; 26] = b"RCP-014-device-register-v2";
/// Label of a device revocation (RCP-014 §8.4): 24 ASCII bytes.
pub const DEVICE_REVOKE_LABEL: &[u8; 24] = b"RCP-014-device-revoke-v1";
/// Length of [`device_revoke_signable`]: label, peer_id, device_id.
pub const DEVICE_REVOKE_LEN: usize = 24 + 32 + 32;

/// Why a registration or revocation signature is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// `device_id` is not `SHA-256("RCP-014-device-id-v1" || pubkey)` (RCP-014-MUST-054).
    #[error("device id is not the hash of the device key")]
    DeviceId,
    /// `peer_id` is not `SHA-256(account key)` (RCP-014-MUST-054, MUST-062).
    #[error("peer id is not the hash of the account key")]
    PeerId,
    /// The public key is not a valid Ed25519 key.
    #[error("not a valid Ed25519 public key")]
    BadKey,
    /// The signature does not verify over the rebuilt message.
    #[error("signature does not verify")]
    BadSignature,
    /// `alg` is not an algorithm this version defines (RCP-002 §12, RCP-002-MUST-064).
    #[error("unknown algorithm identifier {0:#04x}")]
    UnknownAlgorithm(u8),
}

/// The bytes a device signs to answer a register challenge (RCP-014 §8.1):
///
/// ```text
/// label      26  "RCP-014-device-register-v2"
/// alg         1  algorithm of the device key (RCP-002 §12): 0x01 = Ed25519
/// peer_id    32
/// device_id  32
/// nonce      32  the relay's challenge
/// pin         1  0x01 if the client pins the relay's identity key, else 0x00 (RCP-001 §10.7)
/// relay_key  32  that Ed25519 key, or 32 zero bytes when pin is 0x00
/// name_len    2  big-endian
/// name        n  the canonical relay name the client dialed
/// ```
pub fn device_register_signable(
    alg: u8,
    peer_id: &[u8; 32],
    device_id: &[u8; 32],
    nonce: &[u8; REGISTER_NONCE_LEN],
    relay: &RelayName,
    pinned_relay_key: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(26 + 1 + 32 * 3 + 1 + 32 + 2 + relay.as_str().len());
    buf.extend_from_slice(DEVICE_REGISTER_LABEL);
    buf.push(alg);
    buf.extend_from_slice(peer_id);
    buf.extend_from_slice(device_id);
    buf.extend_from_slice(nonce);
    match pinned_relay_key {
        Some(key) => {
            buf.push(0x01);
            buf.extend_from_slice(key);
        }
        None => {
            buf.push(0x00);
            buf.extend_from_slice(&[0u8; 32]);
        }
    }
    push_name(&mut buf, relay);
    buf
}

/// Sign a register answer with the device key (RCP-014-MUST-053). The device id is the
/// key's own.
pub fn sign_device_register(
    device_key: &DeviceKeyPair,
    peer_id: &[u8; 32],
    nonce: &[u8; REGISTER_NONCE_LEN],
    relay: &RelayName,
    pinned_relay_key: Option<&[u8; 32]>,
) -> [u8; 64] {
    device_key.sign(&device_register_signable(
        ED25519,
        peer_id,
        &device_key.device_id(),
        nonce,
        relay,
        pinned_relay_key,
    ))
}

/// What a relay checks of the signature on a per-device `register` (RCP-014-MUST-054, the
/// parts about the device key): `alg` is one this version defines (first, RCP-002-MUST-064),
/// `device_id` is the hash of `pubkey`, and `signature` verifies under `pubkey` over the
/// message rebuilt from `alg` as received and the relay's own nonce and name. The
/// certificate check is [`rtci_chat_crypto::DeviceCertificate::verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_device_register(
    alg: u8,
    pubkey: &[u8; 32],
    peer_id: &[u8; 32],
    device_id_claimed: &[u8; 32],
    nonce: &[u8; REGISTER_NONCE_LEN],
    relay: &RelayName,
    pinned_relay_key: Option<&[u8; 32]>,
    signature: &[u8; 64],
) -> Result<(), RegisterError> {
    check_sig_alg(alg, "register alg").map_err(|_| RegisterError::UnknownAlgorithm(alg))?;
    if !bool::from(device_id(pubkey).ct_eq(device_id_claimed)) {
        return Err(RegisterError::DeviceId);
    }
    let key = VerifyingKey::from_bytes(pubkey).map_err(|_| RegisterError::BadKey)?;
    let message = device_register_signable(
        alg,
        peer_id,
        device_id_claimed,
        nonce,
        relay,
        pinned_relay_key,
    );
    key.verify(&message, &Signature::from_bytes(signature))
        .map_err(|_| RegisterError::BadSignature)
}

/// The bytes a revocation signs (RCP-014 §8.4): `label || peer_id || device_id`. It carries
/// no time: a device id is never reused, so a revocation is permanent.
pub fn device_revoke_signable(peer_id: &[u8; 32], device_id: &[u8; 32]) -> [u8; DEVICE_REVOKE_LEN] {
    let mut out = [0u8; DEVICE_REVOKE_LEN];
    out[..24].copy_from_slice(DEVICE_REVOKE_LABEL);
    out[24..56].copy_from_slice(peer_id);
    out[56..].copy_from_slice(device_id);
    out
}

/// Sign the revocation of `device_id` with the account key (RCP-014-MUST-047).
pub fn sign_device_revoke(account_key: &IdentityKeyPair, device_id: &[u8; 32]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    account_key
        .signing_key
        .sign(&device_revoke_signable(&account_key.peer_id(), device_id))
        .to_bytes()
}

/// What a relay checks of a `device_revoke` (RCP-014-MUST-062): `peer_id` is the hash of
/// the account key it holds for the socket, and the signature verifies under that key.
pub fn verify_device_revoke(
    account_key: &[u8; 32],
    peer_id: &[u8; 32],
    device_id: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), RegisterError> {
    let expected: [u8; 32] = Sha256::digest(account_key).into();
    if !bool::from(expected.ct_eq(peer_id)) {
        return Err(RegisterError::PeerId);
    }
    let key = VerifyingKey::from_bytes(account_key).map_err(|_| RegisterError::BadKey)?;
    key.verify(
        &device_revoke_signable(peer_id, device_id),
        &Signature::from_bytes(signature),
    )
    .map_err(|_| RegisterError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_round_trip_and_refusals() {
        let ak = IdentityKeyPair::from_secret_bytes(&[1; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[3; 32]);
        let relay = RelayName::parse("rtci.chat:443").unwrap();
        let nonce = [0x5a; 32];
        let sig = sign_device_register(&dk, &ak.peer_id(), &nonce, &relay, None);
        verify_device_register(
            ED25519,
            &dk.public_key_bytes(),
            &ak.peer_id(),
            &dk.device_id(),
            &nonce,
            &relay,
            None,
            &sig,
        )
        .unwrap();
        // Another relay's name, a pinned key the signer did not pin, another nonce, a
        // device id that is not the key's: each is refused.
        let other = RelayName::parse("other.example:443").unwrap();
        let v = |relay, pinned, nonce: [u8; 32], id| {
            verify_device_register(
                ED25519,
                &dk.public_key_bytes(),
                &ak.peer_id(),
                &id,
                &nonce,
                relay,
                pinned,
                &sig,
            )
        };
        assert_eq!(
            v(&other, None, nonce, dk.device_id()),
            Err(RegisterError::BadSignature)
        );
        assert_eq!(
            v(&relay, Some(&[0x11; 32]), nonce, dk.device_id()),
            Err(RegisterError::BadSignature)
        );
        assert_eq!(
            v(&relay, None, [0x5b; 32], dk.device_id()),
            Err(RegisterError::BadSignature)
        );
        assert_eq!(
            v(&relay, None, nonce, dk.provisional_peer_id()),
            Err(RegisterError::DeviceId)
        );
        // An algorithm this version does not define is refused before anything else
        // (RCP-002-MUST-064), and a known one the signer did not sign for fails the
        // signature: the byte is under it.
        assert_eq!(
            verify_device_register(
                0x02,
                &dk.public_key_bytes(),
                &ak.peer_id(),
                &dk.device_id(),
                &nonce,
                &relay,
                None,
                &sig,
            ),
            Err(RegisterError::UnknownAlgorithm(0x02))
        );
        let other_alg =
            device_register_signable(0x02, &ak.peer_id(), &dk.device_id(), &nonce, &relay, None);
        assert_ne!(
            other_alg,
            device_register_signable(
                ED25519,
                &ak.peer_id(),
                &dk.device_id(),
                &nonce,
                &relay,
                None
            )
        );
        assert_eq!(&other_alg[..26], b"RCP-014-device-register-v2");
        assert_eq!(other_alg[26], 0x02);
    }

    #[test]
    fn revoke_round_trip_and_refusals() {
        let ak = IdentityKeyPair::from_secret_bytes(&[1; 32]);
        let other = IdentityKeyPair::from_secret_bytes(&[2; 32]);
        let device = [7u8; 32];
        let sig = sign_device_revoke(&ak, &device);
        verify_device_revoke(&ak.public_key_bytes(), &ak.peer_id(), &device, &sig).unwrap();
        assert_eq!(
            verify_device_revoke(&other.public_key_bytes(), &ak.peer_id(), &device, &sig),
            Err(RegisterError::PeerId)
        );
        assert_eq!(
            verify_device_revoke(&other.public_key_bytes(), &other.peer_id(), &device, &sig),
            Err(RegisterError::BadSignature)
        );
        assert_eq!(
            verify_device_revoke(&ak.public_key_bytes(), &ak.peer_id(), &[8; 32], &sig),
            Err(RegisterError::BadSignature)
        );
        assert_eq!(device_revoke_signable(&[0; 32], &[0; 32]).len(), 88);
    }
}
