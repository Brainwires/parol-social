//! Opening a session between two devices (PNP-014 §9.2): the PNP-002 §5 handshake with the
//! device key in the identity key's place.
//!
//! The initiator holds the responder's [`DevicePreKeyBundle`] (from an `identity` frame, a
//! bootstrap handshake or any path PNP-002 §5.1 allows), verifies it through the chain
//! *account key → certificate → device key → pre-keys* and computes X3DH
//! ([`DeviceX3dhKeyAgreement`]); the `HandshakeInit` of PNP-002 §3.2 carries the device key in
//! `ik_a`, and the `HandshakeResponse` the responder's ratchet key. The messages are the
//! same CBOR maps PNP-003 pairing uses for the single-device handshake
//! ([`crate::bootstrap::pairing::HandshakeInit`], [`HandshakeResponse`]), with the AAD of the
//! handshake ciphertexts being `DK_a || DK_b` where it was `IK_a || IK_b`.
//!
//! Whether the other device is on its account's newest list (PNP-014-MUST-067, §5.5) is the
//! engine's check, made before anything here runs.

use parolnet_crypto::aead::ChaCha20Poly1305Cipher;
use parolnet_crypto::device::{DeviceKeyPair, DevicePreKeyBundle, device_id};
use parolnet_crypto::double_ratchet::DoubleRatchetSession;
use parolnet_crypto::kdf::hkdf_sha256;
use parolnet_crypto::x3dh::DeviceX3dhKeyAgreement;
use parolnet_crypto::{Aead as _, X3dhHeader};
use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::own::OwnDevice;
use crate::CoreError;
use crate::bootstrap::pairing::{
    HANDSHAKE_INIT, HANDSHAKE_RESPONSE, HandshakeInit, HandshakeResponse,
};
use crate::session::{DeviceId, SessionKey};

fn to_cbor<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| {
        CoreError::Protocol(parolnet_protocol::ProtocolError::CborEncode(e.to_string()))
    })?;
    Ok(buf)
}

fn from_cbor<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, CoreError> {
    ciborium::from_reader(data).map_err(|e| {
        CoreError::Protocol(parolnet_protocol::ProtocolError::CborDecode(e.to_string()))
    })
}

fn arr<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], CoreError> {
    bytes
        .try_into()
        .map_err(|_| CoreError::SessionError(format!("device handshake: {what} must be {N} bytes")))
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

type Secret = Zeroizing<Vec<u8>>;

/// `HKDF-SHA-256(salt = SK, ikm = label)`: the PNP-002 §5.2 step 3 key and IV.
fn key_iv(sk: &[u8; 32], key_label: &[u8], iv_label: &[u8]) -> Result<(Secret, Secret), CoreError> {
    Ok((
        hkdf_sha256(sk, key_label, b"", 32).map_err(CoreError::Crypto)?,
        hkdf_sha256(sk, iv_label, b"", 12).map_err(CoreError::Crypto)?,
    ))
}

/// AAD of the handshake ciphertexts: `DK_a || DK_b`, then `extra`.
fn aad(dk_a: &[u8; 32], dk_b: &[u8; 32], extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + extra.len());
    out.extend_from_slice(dk_a);
    out.extend_from_slice(dk_b);
    out.extend_from_slice(extra);
    out
}

fn clone_device(device: &DeviceKeyPair) -> DeviceKeyPair {
    let mut secret = device.secret_bytes();
    let copy = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

/// An initiator's handshake under way: the X3DH secret, waiting for the responder's ratchet
/// key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PendingDeviceHandshake {
    #[zeroize(skip)]
    to: SessionKey,
    sk: [u8; 32],
    our_dk: [u8; 32],
    their_dk: [u8; 32],
}

impl PendingDeviceHandshake {
    /// The device the session is being opened with.
    pub fn to(&self) -> SessionKey {
        self.to
    }
}

/// The device a `HandshakeInit` comes from: its device key and id, read before anything is
/// computed so that the engine can check the device against the account's list (§5.5).
pub fn initiator_device(init: &[u8]) -> Result<([u8; 32], DeviceId), CoreError> {
    let msg: HandshakeInit = from_cbor(init)?;
    if msg.msg_type != HANDSHAKE_INIT {
        return Err(CoreError::SessionError("not a HandshakeInit".into()));
    }
    let dk: [u8; 32] = arr(&msg.ik_a, "ik_a")?;
    Ok((dk, device_id(&dk)))
}

/// Open a session with the device whose bundle this is, as Alice (PNP-002 §5.2 with the
/// substitutions of PNP-014 §9.2). `account_key` is the key this device holds for the
/// bundle's account; the bundle is verified against it first (PNP-014-MUST-009, MUST-067).
/// Returns the pending handshake and the `HandshakeInit` to carry to the device.
pub fn initiate(
    own: &OwnDevice,
    to: SessionKey,
    bundle: &DevicePreKeyBundle,
    account_key: &[u8; 32],
) -> Result<(PendingDeviceHandshake, Vec<u8>), CoreError> {
    if to.device_id != Some(bundle.device_id()) {
        return Err(CoreError::SessionError(
            "the bundle is another device's".into(),
        ));
    }
    let agreement = DeviceX3dhKeyAgreement {
        device: clone_device(own.device_key()),
    };
    let (sk, header) = agreement
        .initiate(bundle, account_key)
        .map_err(CoreError::Crypto)?;
    let our_dk = own.device_key().public_key_bytes();
    let (key, iv) = key_iv(&sk.0, b"ParolNet_init_key", b"ParolNet_init_iv")?;
    let ciphertext = ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .encrypt(&iv, b"", &aad(&our_dk, &bundle.device_key, &[]))
        .map_err(CoreError::Crypto)?;
    let init = to_cbor(&HandshakeInit {
        msg_type: HANDSHAKE_INIT,
        ik_a: our_dk.to_vec(),
        ek_a: header.ephemeral_key.to_vec(),
        spk_id_b: header.signed_prekey_id,
        opk_id_b: header.one_time_prekey_id,
        nonce: random::<16>().to_vec(),
        ciphertext,
        aead_algo: 0x01,
    })?;
    Ok((
        PendingDeviceHandshake {
            to,
            sk: sk.0,
            our_dk,
            their_dk: bundle.device_key,
        },
        init,
    ))
}

/// Accept a session opened with this device's bundle, as Bob (PNP-002 §5.3). `from` is the
/// device the init came from (its id must be the hash of `ik_a`). Returns the session, keyed
/// by `from`, and the `HandshakeResponse` to carry back. The one-time pre-key the initiator
/// used is deleted.
pub fn respond(
    own: &mut OwnDevice,
    from: SessionKey,
    init: &[u8],
) -> Result<(DoubleRatchetSession, Vec<u8>), CoreError> {
    let msg: HandshakeInit = from_cbor(init)?;
    let bad = |what: &str| CoreError::SessionError(format!("device handshake: {what}"));
    if msg.msg_type != HANDSHAKE_INIT {
        return Err(bad("not a HandshakeInit"));
    }
    let their_dk: [u8; 32] = arr(&msg.ik_a, "ik_a")?;
    let ek_a: [u8; 32] = arr(&msg.ek_a, "ek_a")?;
    arr::<16>(&msg.nonce, "nonce")?;
    if from.device_id != Some(device_id(&their_dk)) {
        return Err(bad("HandshakeInit from another device"));
    }
    if msg.aead_algo > 0x01 {
        return Err(bad("unsupported AEAD"));
    }
    if msg.spk_id_b != own.signed_prekey().id {
        return Err(bad("unknown signed pre-key"));
    }
    let opk = match msg.opk_id_b {
        None => None,
        Some(id) => Some(
            own.take_one_time_prekey(id)
                .ok_or_else(|| bad("unknown one-time pre-key"))?,
        ),
    };
    let agreement = DeviceX3dhKeyAgreement {
        device: clone_device(own.device_key()),
    };
    let sk = agreement
        .respond(
            &X3dhHeader {
                identity_key: their_dk,
                ephemeral_key: ek_a,
                signed_prekey_id: msg.spk_id_b,
                one_time_prekey_id: msg.opk_id_b,
            },
            &own.signed_prekey().private_key,
            opk.as_ref().map(|o| &o.private_key),
        )
        .map_err(CoreError::Crypto)?;
    let our_dk = own.device_key().public_key_bytes();
    let (key, iv) = key_iv(&sk.0, b"ParolNet_init_key", b"ParolNet_init_iv")?;
    ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .decrypt(&iv, &msg.ciphertext, &aad(&their_dk, &our_dk, &[]))
        .map_err(|_| bad("HandshakeInit does not verify"))?;

    let ratchet_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let ratchet_key = *PublicKey::from(&ratchet_secret).as_bytes();
    let (key, iv) = key_iv(&sk.0, b"ParolNet_resp_key", b"ParolNet_resp_iv")?;
    let ciphertext = ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .encrypt(&iv, b"", &aad(&their_dk, &our_dk, &ratchet_key))
        .map_err(CoreError::Crypto)?;
    let session = DoubleRatchetSession::initialize_responder(sk.0, ratchet_secret)
        .map_err(CoreError::Crypto)?;
    let resp = to_cbor(&HandshakeResponse {
        msg_type: HANDSHAKE_RESPONSE,
        ik_b: our_dk.to_vec(),
        ek_b: PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng))
            .as_bytes()
            .to_vec(),
        nonce: random::<16>().to_vec(),
        ciphertext,
        ratchet_key: ratchet_key.to_vec(),
    })?;
    own.replenish_one_time_prekeys();
    Ok((session, resp))
}

/// Finish the handshake as Alice (PNP-002 §5.4): verify the `HandshakeResponse` and derive
/// the session, keyed by the device the handshake was for.
pub fn complete(
    pending: PendingDeviceHandshake,
    response: &[u8],
) -> Result<(SessionKey, DoubleRatchetSession), CoreError> {
    let msg: HandshakeResponse = from_cbor(response)?;
    let bad = |what: &str| CoreError::SessionError(format!("device handshake: {what}"));
    if msg.msg_type != HANDSHAKE_RESPONSE {
        return Err(bad("not a HandshakeResponse"));
    }
    let ik_b: [u8; 32] = arr(&msg.ik_b, "ik_b")?;
    let ratchet_key: [u8; 32] = arr(&msg.ratchet_key, "ratchet_key")?;
    arr::<32>(&msg.ek_b, "ek_b")?;
    arr::<16>(&msg.nonce, "nonce")?;
    if ik_b != pending.their_dk {
        return Err(bad("HandshakeResponse from another device"));
    }
    let (key, iv) = key_iv(&pending.sk, b"ParolNet_resp_key", b"ParolNet_resp_iv")?;
    ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .decrypt(
            &iv,
            &msg.ciphertext,
            &aad(&pending.our_dk, &pending.their_dk, &ratchet_key),
        )
        .map_err(|_| bad("HandshakeResponse does not verify"))?;
    let session = DoubleRatchetSession::initialize_initiator(pending.sk, &ratchet_key)
        .map_err(CoreError::Crypto)?;
    Ok((pending.to, session))
}
