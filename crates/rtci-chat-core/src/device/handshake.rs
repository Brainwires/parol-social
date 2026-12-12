//! Opening a session between two devices (RCP-014 §9.2): the RCP-002 §5 handshake with the
//! device key in the identity key's place, by PQXDH when the responder's bundle is
//! post-quantum (RCP-002 §11.8) and by X3DH only where §11.7 allows a classical session.
//!
//! The initiator holds the responder's bundle (from an `identity` frame, a bootstrap
//! handshake or any path RCP-002 §5.1 allows), verifies it through the chain *account key →
//! certificate → device key → pre-keys* and runs the key agreement of the bundle's kind
//! ([`DevicePqxdhKeyAgreement`], [`DeviceX3dhKeyAgreement`]); the `HandshakeInit` of RCP-002
//! §3.2 (with the fields of §11.3 for PQXDH) carries the device key in `ik_a`, and the
//! `HandshakeResponse` the responder's ratchet key. The messages are the same CBOR maps
//! RCP-003 pairing uses for the single-device handshake
//! ([`crate::bootstrap::pairing::HandshakeInit`], [`HandshakeResponse`]), with the AAD of the
//! handshake ciphertexts being `DK_a || DK_b || aead_algo` where it was `IK_a || IK_b ||
//! aead_algo` (and `AD_init` / `AD_response` of RCP-002 §11.5 in a post-quantum handshake).
//!
//! Whether the other device is on its account's newest list (RCP-014-MUST-067, §5.5) is the
//! engine's check, made before anything here runs; what that list says of the device's `pq`
//! flag is passed in (`listed_pq`, RCP-002-MUST-061).

use rand::RngCore;
use rtci_chat_crypto::aead::ChaCha20Poly1305Cipher;
use rtci_chat_crypto::device::{DeviceKeyPair, device_id};
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::kdf::hkdf_sha256;
use rtci_chat_crypto::pq_ratchet::PqRatchetSession;
use rtci_chat_crypto::pqxdh::{
    AEAD_ALGO_CHACHA20_POLY1305, DevicePqxdhKeyAgreement, DevicePreKeyBundleKind, PqPolicy,
    PqPreKeyRef, PqxdhHeader, handshake_ad_classical, handshake_ad_init, handshake_ad_response,
    initiator_session_kind, responder_session_kind,
};
use rtci_chat_crypto::x3dh::DeviceX3dhKeyAgreement;
use rtci_chat_crypto::{Aead as _, MlKemDecapsulationKey, SessionKind, SharedSecret};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::own::OwnDevice;
use crate::CoreError;
use crate::bootstrap::pairing::{
    HANDSHAKE_INIT, HANDSHAKE_RESPONSE, HandshakeInit, HandshakeResponse,
};
use crate::session::{DeviceId, Ratchet, SessionKey};

fn to_cbor<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| {
        CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborEncode(e.to_string()))
    })?;
    Ok(buf)
}

fn from_cbor<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, CoreError> {
    ciborium::from_reader(data).map_err(|e| {
        CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborDecode(e.to_string()))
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

/// `HKDF-SHA-256(salt = SK, ikm = label)`: the RCP-002 §5.2 step 3 key and IV.
fn key_iv(sk: &[u8; 32], key_label: &[u8], iv_label: &[u8]) -> Result<(Secret, Secret), CoreError> {
    Ok((
        hkdf_sha256(sk, key_label, b"", 32).map_err(CoreError::Crypto)?,
        hkdf_sha256(sk, iv_label, b"", 12).map_err(CoreError::Crypto)?,
    ))
}

/// AAD of the classical handshake ciphertexts (RCP-002 §11.5): `DK_a || DK_b || aead_algo`,
/// then `extra`.
fn aad(dk_a: &[u8; 32], dk_b: &[u8; 32], aead_algo: u8, extra: &[u8]) -> Vec<u8> {
    let mut out = handshake_ad_classical(dk_a, dk_b, aead_algo).to_vec();
    out.extend_from_slice(extra);
    out
}

fn clone_device(device: &DeviceKeyPair) -> DeviceKeyPair {
    let mut secret = device.secret_bytes();
    let copy = DeviceKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

/// An initiator's handshake under way: the key agreement's secret, waiting for the
/// responder's ratchet key. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PendingDeviceHandshake {
    #[zeroize(skip)]
    to: SessionKey,
    sk: [u8; 32],
    our_dk: [u8; 32],
    their_dk: [u8; 32],
    /// `AD_init` of the handshake (RCP-002 §11.5), classical or post-quantum.
    ad_init: Vec<u8>,
    #[zeroize(skip)]
    kind: SessionKind,
    /// When the handshake started (Unix seconds): epoch 0 of the RCP-015 ratchet begins then.
    started_secs: u64,
}

impl PendingDeviceHandshake {
    /// The device the session is being opened with.
    pub fn to(&self) -> SessionKey {
        self.to
    }

    /// The kind of session this handshake makes (RCP-002-MUST-060).
    pub fn kind(&self) -> SessionKind {
        self.kind
    }
}

/// The device a `HandshakeInit` comes from: its device key and id, read before anything is
/// computed so that the engine can check the device against the account's list (§5.5).
/// Whether `init` is a post-quantum `HandshakeInit` (RCP-002 §11.3: it carries the
/// KEM fields), without verifying anything; for RCP-014-MUST-103's one exception (a
/// post-quantum init replaces a classical session).
pub fn init_is_post_quantum(init: &[u8]) -> Result<bool, CoreError> {
    let msg: HandshakeInit = from_cbor(init)?;
    if msg.msg_type != HANDSHAKE_INIT {
        return Err(CoreError::SessionError("not a HandshakeInit".into()));
    }
    Ok(msg.pq().map_err(CoreError::Protocol)?.is_some())
}

pub fn initiator_device(init: &[u8]) -> Result<([u8; 32], DeviceId), CoreError> {
    let msg: HandshakeInit = from_cbor(init)?;
    if msg.msg_type != HANDSHAKE_INIT {
        return Err(CoreError::SessionError("not a HandshakeInit".into()));
    }
    let dk: [u8; 32] = arr(&msg.ik_a, "ik_a")?;
    Ok((dk, device_id(&dk)))
}

/// Open a session with the device whose bundle this is, as Alice (RCP-002 §5.2 with the
/// substitutions of RCP-014 §9.2; §11.4 and §11.5 for a post-quantum bundle). `account_key`
/// is the key this device holds for the bundle's account; the bundle is verified against it
/// first (RCP-014-MUST-009, MUST-067). A classical bundle yields a session only as `policy`
/// and the account's list (`listed_pq`, the entry's `pq` flag) allow (RCP-002-MUST-059 to
/// MUST-061): `CryptoError::PostQuantumRequired` or `DeviceListedPostQuantum` otherwise.
/// Returns the pending handshake and the `HandshakeInit` to carry to the device.
pub fn initiate(
    own: &OwnDevice,
    to: SessionKey,
    bundle: &DevicePreKeyBundleKind,
    account_key: &[u8; 32],
    policy: PqPolicy,
    listed_pq: Option<bool>,
    now_secs: u64,
) -> Result<(PendingDeviceHandshake, Vec<u8>), CoreError> {
    initiate_with_key(
        own.device_key(),
        to,
        bundle,
        account_key,
        policy,
        listed_pq,
        now_secs,
    )
}

/// [`initiate`] with this device's key alone: a device being linked (RCP-014-MUST-112) has
/// no certificate yet, and the handshake needs none of its own (the initiator's device key
/// goes in `ik_a`; nothing of ours is verified by the responder but that key).
pub fn initiate_with_key(
    device: &DeviceKeyPair,
    to: SessionKey,
    bundle: &DevicePreKeyBundleKind,
    account_key: &[u8; 32],
    policy: PqPolicy,
    listed_pq: Option<bool>,
    now_secs: u64,
) -> Result<(PendingDeviceHandshake, Vec<u8>), CoreError> {
    if to.device_id != Some(device_id(bundle.device_key())) {
        return Err(CoreError::SessionError(
            "the bundle is another device's".into(),
        ));
    }
    let kind = initiator_session_kind(bundle.is_post_quantum(), policy, listed_pq)
        .map_err(CoreError::Crypto)?;
    let our_dk = device.public_key_bytes();
    let their_dk = *bundle.device_key();
    let nonce: [u8; 16] = random();
    let (sk, ad_init, init) = match bundle {
        DevicePreKeyBundleKind::Classical(bundle) => {
            let agreement = DeviceX3dhKeyAgreement {
                device: clone_device(device),
            };
            let (sk, header) = agreement
                .initiate(bundle, account_key)
                .map_err(CoreError::Crypto)?;
            let ad = aad(&our_dk, &their_dk, AEAD_ALGO_CHACHA20_POLY1305, &[]);
            let (key, iv) = key_iv(&sk.0, b"RtciChat_init_key", b"RtciChat_init_iv")?;
            let ciphertext = ChaCha20Poly1305Cipher::new(&key)
                .map_err(CoreError::Crypto)?
                .encrypt(&iv, b"", &ad)
                .map_err(CoreError::Crypto)?;
            (
                sk,
                ad,
                HandshakeInit::classical(&header, &nonce, &ciphertext, AEAD_ALGO_CHACHA20_POLY1305),
            )
        }
        DevicePreKeyBundleKind::PostQuantum(bundle) => {
            let agreement = DevicePqxdhKeyAgreement {
                device: clone_device(device),
            };
            let (sk, header) = agreement
                .initiate(bundle, account_key)
                .map_err(CoreError::Crypto)?;
            // RCP-002-MUST-055: AD_init binds the KEM, the PQ pre-key encapsulated to, the
            // AEAD named and the ciphertext sent.
            let pqpk = bundle
                .pq
                .key_for(header.pq_prekey)
                .ok_or_else(|| CoreError::SessionError("PQ pre-key not in the bundle".into()))?;
            let ad = handshake_ad_init(
                &our_dk,
                &their_dk,
                header.kem_id,
                pqpk,
                AEAD_ALGO_CHACHA20_POLY1305,
                &header.pq_ciphertext,
            );
            let (key, iv) = key_iv(&sk.0, b"RtciChat_init_key", b"RtciChat_init_iv")?;
            let ciphertext = ChaCha20Poly1305Cipher::new(&key)
                .map_err(CoreError::Crypto)?
                .encrypt(&iv, b"", &ad)
                .map_err(CoreError::Crypto)?;
            (
                sk,
                ad,
                HandshakeInit::post_quantum(
                    &header,
                    &nonce,
                    &ciphertext,
                    AEAD_ALGO_CHACHA20_POLY1305,
                ),
            )
        }
    };
    let init = init.to_cbor().map_err(CoreError::Protocol)?;
    Ok((
        PendingDeviceHandshake {
            to,
            sk: sk.0,
            our_dk,
            their_dk,
            ad_init,
            kind,
            started_secs: now_secs,
        },
        init,
    ))
}

/// Accept a session opened with this device's bundle, as Bob (RCP-002 §5.3; §11.6 for a
/// post-quantum init). `from` is the device the init came from (its id must be the hash of
/// `ik_a`). Returns the session, keyed by `from`, and the `HandshakeResponse` to carry back.
/// The one-time pre-keys the initiator used are deleted once the init has verified
/// (RCP-002-MUST-063); an init that fails leaves them. A classical init against this
/// device's post-quantum bundle is refused (RCP-002-MUST-058,
/// `CryptoError::ClassicalInitAgainstPostQuantumBundle`).
pub fn respond(
    own: &mut OwnDevice,
    from: SessionKey,
    init: &[u8],
    now_secs: u64,
) -> Result<(Ratchet, Vec<u8>), CoreError> {
    let msg = HandshakeInit::from_cbor(init).map_err(CoreError::Protocol)?;
    let bad = |what: &str| CoreError::SessionError(format!("device handshake: {what}"));
    if msg.msg_type != HANDSHAKE_INIT {
        return Err(bad("not a HandshakeInit"));
    }
    let x3dh = msg.x3dh_header().map_err(CoreError::Protocol)?;
    let their_dk = x3dh.identity_key;
    arr::<16>(&msg.nonce, "nonce")?;
    if from.device_id != Some(device_id(&their_dk)) {
        return Err(bad("HandshakeInit from another device"));
    }
    if msg.aead_algo > 0x01 {
        return Err(bad("unsupported AEAD"));
    }
    // RCP-002-MUST-012, SHOULD-002: the SPK named is the current one or the previous
    // rotation period's; a deleted generation is unknown (MUST-031).
    let generation = own
        .signed_generation(x3dh.signed_prekey_id)
        .ok_or_else(|| bad("unknown signed pre-key"))?;
    // RCP-002-MUST-058: a classical init against a post-quantum generation is refused; a
    // post-quantum init against a classical generation names no PQ pre-key (MUST-057).
    let pq = msg.pq().map_err(CoreError::Protocol)?;
    let kind = responder_session_kind(pq.is_some(), generation.pqspk.is_some())
        .map_err(CoreError::Crypto)?;
    // The one-time pre-keys the init names are looked up here and spent only once the init
    // has verified (RCP-002-MUST-013, MUST-063): an init that fails leaves the pools as they
    // were, so a party that can deliver inits cannot empty them by naming every id.
    let opk = match x3dh.one_time_prekey_id {
        None => None,
        Some(id) => Some(
            own.one_time_prekey(id)
                .ok_or_else(|| bad("unknown one-time pre-key"))?,
        ),
    };
    let pq_opk_id = match pq {
        Some((_, PqPreKeyRef::OneTime(id), _)) => Some(id),
        _ => None,
    };
    // RCP-002-MUST-057: the PQ pre-key named is ours; a one-time one is deleted with its use,
    // a last-resort one is the named generation's.
    let pq_secret = match pq {
        None => None,
        Some((_, PqPreKeyRef::OneTime(id), _)) => {
            let key = own
                .pq_one_time_prekey(id)
                .ok_or_else(|| bad("unknown one-time PQ pre-key"))?;
            Some((
                MlKemDecapsulationKey::from_seed(key.secret.seed()),
                key.public.clone(),
            ))
        }
        Some((_, PqPreKeyRef::LastResort(id), _)) => {
            let key = generation
                .pqspk
                .as_ref()
                .filter(|k| k.id == id)
                .ok_or_else(|| bad("unknown last-resort PQ pre-key"))?;
            Some((
                MlKemDecapsulationKey::from_seed(key.secret.seed()),
                key.public.clone(),
            ))
        }
    };
    let our_dk = own.device_key().public_key_bytes();
    let header = pq.map(|(kem_id, pq_prekey, pq_ciphertext)| PqxdhHeader {
        x3dh: x3dh.clone(),
        kem_id,
        pq_prekey,
        pq_ciphertext,
    });
    let sk = match (&header, &pq_secret) {
        (None, None) => {
            let agreement = DeviceX3dhKeyAgreement {
                device: clone_device(own.device_key()),
            };
            agreement
                .respond(&x3dh, &generation.spk_secret, opk.map(|o| &o.private_key))
                .map_err(CoreError::Crypto)?
        }
        (Some(header), Some((dk, _))) => {
            let agreement = DevicePqxdhKeyAgreement {
                device: clone_device(own.device_key()),
            };
            agreement
                .respond(
                    header,
                    &generation.spk_secret,
                    opk.map(|o| &o.private_key),
                    dk,
                )
                .map_err(CoreError::Crypto)?
        }
        _ => return Err(bad("inconsistent post-quantum fields")),
    };
    // RCP-002-MUST-055: the associated data is built from the init as received (its
    // `aead_algo`, `kem_id` and `pq_ct`), so an init a party on the path changed does not
    // verify.
    let ad_init = match (&pq_secret, &header) {
        (Some((_, pqpk)), Some(h)) => handshake_ad_init(
            &their_dk,
            &our_dk,
            h.kem_id,
            pqpk,
            msg.aead_algo,
            &h.pq_ciphertext,
        ),
        _ => aad(&their_dk, &our_dk, msg.aead_algo, &[]),
    };
    let (key, iv) = key_iv(&sk.0, b"RtciChat_init_key", b"RtciChat_init_iv")?;
    ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .decrypt(&iv, &msg.ciphertext, &ad_init)
        .map_err(|_| bad("HandshakeInit does not verify"))?;
    // Verified: the one-time pre-keys this init used are spent now (RCP-002-MUST-063).
    if let Some(id) = x3dh.one_time_prekey_id {
        own.take_one_time_prekey(id);
    }
    if let Some(id) = pq_opk_id {
        own.take_pq_one_time_prekey(id);
    }

    let ratchet_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let ratchet_key = *PublicKey::from(&ratchet_secret).as_bytes();
    let ad_response = match (&pq_secret, &header) {
        (Some((_, pqpk)), Some(h)) => handshake_ad_response(
            &their_dk,
            &our_dk,
            h.kem_id,
            pqpk,
            msg.aead_algo,
            &h.pq_ciphertext,
            &ratchet_key,
        ),
        _ => aad(&their_dk, &our_dk, msg.aead_algo, &ratchet_key),
    };
    let (key, iv) = key_iv(&sk.0, b"RtciChat_resp_key", b"RtciChat_resp_iv")?;
    let ciphertext = ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .encrypt(&iv, b"", &ad_response)
        .map_err(CoreError::Crypto)?;
    let session = match kind {
        SessionKind::Classical => Ratchet::Classical(
            DoubleRatchetSession::initialize_responder(sk.0, ratchet_secret)
                .map_err(CoreError::Crypto)?,
        ),
        // RCP-015-MUST-020: epoch 0 from SK; this side (the responder) holds the even epochs.
        SessionKind::PostQuantum => Ratchet::PostQuantum(
            PqRatchetSession::initialize_responder(&sk, ratchet_secret, now_secs)
                .map_err(CoreError::Crypto)?,
        ),
    };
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

/// Finish the handshake as Alice (RCP-002 §5.4): verify the `HandshakeResponse` and derive
/// the session, keyed by the device the handshake was for, of the kind the bundle decided.
pub fn complete(
    pending: PendingDeviceHandshake,
    response: &[u8],
) -> Result<(SessionKey, Ratchet), CoreError> {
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
    // RCP-002-MUST-055: AD_response = AD_init || ratchet_key.
    let mut ad = pending.ad_init.clone();
    ad.extend_from_slice(&ratchet_key);
    let (key, iv) = key_iv(&pending.sk, b"RtciChat_resp_key", b"RtciChat_resp_iv")?;
    ChaCha20Poly1305Cipher::new(&key)
        .map_err(CoreError::Crypto)?
        .decrypt(&iv, &msg.ciphertext, &ad)
        .map_err(|_| bad("HandshakeResponse does not verify"))?;
    let session = match pending.kind {
        SessionKind::Classical => Ratchet::Classical(
            DoubleRatchetSession::initialize_initiator(pending.sk, &ratchet_key)
                .map_err(CoreError::Crypto)?,
        ),
        // RCP-015-MUST-020: the initiator holds the odd epochs.
        SessionKind::PostQuantum => Ratchet::PostQuantum(
            PqRatchetSession::initialize_initiator(
                &SharedSecret(pending.sk),
                &ratchet_key,
                pending.started_secs,
            )
            .map_err(CoreError::Crypto)?,
        ),
    };
    Ok((pending.to, session))
}
