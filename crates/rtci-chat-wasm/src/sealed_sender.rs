//! WASM bindings for RCP-016 Hybrid-PQ Sealed Sender & Blinded Mailbox primitives.
//!
//! Pure Rust (`X25519` + `ML-KEM-1024` + `HKDF-SHA256` + `ChaCha20-Poly1305`), zero C deps,
//! zeroized on drop.

use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::mlkem::ML_KEM_1024_SEED_LEN;
use rtci_chat_crypto::sealed_sender::{
    DeliveryAuthKey, DeliveryKeyPair, DeliveryPublicKey, MailboxKey, SealedEnvelope,
    SenderCertificate, SenderTrustPolicy, derive_blinded_mailbox_id,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

#[derive(Serialize)]
struct GeneratedDeliveryKeyJs {
    delivery_key_id: u32,
    x25519_secret_hex: String,
    ml_kem_seed_hex: String,
    public_key_hex: String,
    bundle_cbor_hex: String,
    mailbox_key_hex: String,
    auth_key_hex: String,
    blinded_id_hex: String,
    auth_token_hex: String,
    verifier_hex: String,
}

#[derive(Serialize)]
struct UnsealedEnvelopeJs {
    sender_peer_id: String,
    sender_device_id: String,
    delivery_key_id: u32,
    mailbox_target: String,
    inner_envelope_hex: String,
}

fn decode_32_hex(s: &str, label: &str) -> Result<[u8; 32], JsError> {
    let bytes = hex::decode(s).map_err(|e| JsError::new(&format!("invalid {label} hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| JsError::new(&format!("{label} must be 32 bytes (64 hex chars)")))
}

fn decode_seed_hex(s: &str) -> Result<[u8; ML_KEM_1024_SEED_LEN], JsError> {
    let bytes =
        hex::decode(s).map_err(|e| JsError::new(&format!("invalid ml_kem_seed hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| JsError::new("ml_kem_seed must be 64 bytes (128 hex chars)"))
}

/// Generate a fresh hybrid `X25519` + `ML-KEM-1024` [`DeliveryKeyPair`], [`MailboxKey`],
/// [`DeliveryAuthKey`], and account-signed `DeliveryKeyBundle` (RCP-016).
#[wasm_bindgen]
pub fn sealed_generate_delivery_key(
    delivery_key_id: u32,
    account_secret_hex: &str,
    not_after_ms: u64,
) -> Result<JsValue, JsError> {
    let mut ak_secret = decode_32_hex(account_secret_hex, "account_secret")?;
    let ak = IdentityKeyPair::from_secret_bytes(&ak_secret);
    ak_secret.zeroize();

    let kp = DeliveryKeyPair::generate(delivery_key_id);
    let mbx_key = MailboxKey::generate();
    let auth_key = DeliveryAuthKey::generate();
    let blinded = mbx_key.derive_mailbox_id(&ak.peer_id());
    let token = auth_key.derive_token(&blinded, 1);
    let verifier = token.verifier();
    let bundle = kp.sign_bundle(&ak, not_after_ms);

    let mut bundle_cbor = Vec::new();
    ciborium::into_writer(&bundle, &mut bundle_cbor)
        .map_err(|e| JsError::new(&format!("CBOR encode DeliveryKeyBundle failed: {e}")))?;

    let js_val = GeneratedDeliveryKeyJs {
        delivery_key_id: kp.delivery_key_id(),
        x25519_secret_hex: hex::encode(*kp.x25519_secret_bytes()),
        ml_kem_seed_hex: hex::encode(kp.ml_kem_seed()),
        public_key_hex: hex::encode(kp.public_key().to_bytes()),
        bundle_cbor_hex: hex::encode(&bundle_cbor),
        mailbox_key_hex: hex::encode(mbx_key.as_bytes()),
        auth_key_hex: hex::encode(auth_key.as_bytes()),
        blinded_id_hex: hex::encode(blinded),
        auth_token_hex: hex::encode(token.as_bytes()),
        verifier_hex: hex::encode(verifier.as_bytes()),
    };
    serde_wasm_bindgen::to_value(&js_val).map_err(|e| JsError::new(&e.to_string()))
}

/// Derive a 32-byte blinded mailbox target ID (hex) from `mailbox_key_hex` and
/// `dest_peer_id_hex` (RCP-016 §7.1).
#[wasm_bindgen]
pub fn sealed_derive_blinded_id(
    mailbox_key_hex: &str,
    dest_peer_id_hex: &str,
) -> Result<String, JsError> {
    let mut mk = decode_32_hex(mailbox_key_hex, "mailbox_key")?;
    let dest = decode_32_hex(dest_peer_id_hex, "dest_peer_id")?;
    let blinded = derive_blinded_mailbox_id(&mk, &dest);
    mk.zeroize();
    Ok(hex::encode(blinded))
}

/// Seal an encrypted inner RCP-001 envelope inside a hybrid-PQ `SealedEnvelope` with a
/// short-lived `SenderCertificate` (`lifetime_ms <= 7d`, RCP-016).
#[wasm_bindgen]
pub fn sealed_seal_envelope(
    recipient_public_key_hex: &str,
    mailbox_target_hex: &str,
    sender_account_secret_hex: &str,
    sender_device_pub_hex: &str,
    inner_envelope: &[u8],
    now_ms: u64,
    lifetime_ms: u64,
) -> Result<Vec<u8>, JsError> {
    let pk_bytes = hex::decode(recipient_public_key_hex)
        .map_err(|e| JsError::new(&format!("invalid recipient_public_key hex: {e}")))?;
    let recipient_pk = DeliveryPublicKey::from_bytes(&pk_bytes)
        .map_err(|e| JsError::new(&format!("invalid DeliveryPublicKey: {e}")))?;
    let target = decode_32_hex(mailbox_target_hex, "mailbox_target")?;
    let mut ak_secret = decode_32_hex(sender_account_secret_hex, "sender_account_secret")?;
    let ak = IdentityKeyPair::from_secret_bytes(&ak_secret);
    ak_secret.zeroize();
    let dk_pub = decode_32_hex(sender_device_pub_hex, "sender_device_pub")?;

    let cert = SenderCertificate::sign(
        &ak,
        &dk_pub,
        1,
        now_ms,
        now_ms.saturating_add(lifetime_ms),
        None,
    )
    .map_err(|e| JsError::new(&format!("SenderCertificate sign failed: {e}")))?;

    let sealed = SealedEnvelope::seal(&recipient_pk, target, &cert, inner_envelope)
        .map_err(|e| JsError::new(&format!("SealedEnvelope::seal failed: {e}")))?;
    Ok(sealed.to_bytes())
}

/// Unseal an incoming raw `SealedEnvelope` using our persisted `DeliveryKeyPair`, verifying
/// outer target binding, bucket padding, and `SenderCertificate` cryptography (RCP-016).
#[wasm_bindgen]
pub fn sealed_unseal_envelope(
    delivery_key_id: u32,
    x25519_secret_hex: &str,
    ml_kem_seed_hex: &str,
    expected_mailbox_target_hex: &str,
    envelope_bytes: &[u8],
    now_ms: u64,
) -> Result<JsValue, JsError> {
    let x25519 = decode_32_hex(x25519_secret_hex, "x25519_secret")?;
    let seed = decode_seed_hex(ml_kem_seed_hex)?;
    let expected_target = decode_32_hex(expected_mailbox_target_hex, "expected_mailbox_target")?;

    let kp = DeliveryKeyPair::from_secrets(delivery_key_id, x25519, seed);
    let env = SealedEnvelope::from_bytes(envelope_bytes)
        .map_err(|e| JsError::new(&format!("invalid SealedEnvelope wire: {e}")))?;
    if env.mailbox_target != expected_target {
        return Err(JsError::new("SealedEnvelope mailbox_target mismatch"));
    }
    let unsealed = env
        .unseal(&kp, now_ms, &SenderTrustPolicy::AnyValidCertificate)
        .map_err(|e| JsError::new(&format!("SealedEnvelope::unseal failed: {e}")))?;

    let js_val = UnsealedEnvelopeJs {
        sender_peer_id: hex::encode(unsealed.sender_cert.sender_peer_id),
        sender_device_id: hex::encode(unsealed.sender_cert.sender_device_id),
        delivery_key_id: unsealed.delivery_key_id,
        mailbox_target: hex::encode(unsealed.mailbox_target),
        inner_envelope_hex: hex::encode(&unsealed.inner_envelope_bytes),
    };
    serde_wasm_bindgen::to_value(&js_val).map_err(|e| JsError::new(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_derive_and_roundtrip_core() {
        let mk = [0x42u8; 32];
        let dest = [0x99u8; 32];
        let blinded_hex = sealed_derive_blinded_id(&hex::encode(mk), &hex::encode(dest)).unwrap();
        assert_eq!(blinded_hex.len(), 64);

        let recip = DeliveryKeyPair::generate(7);
        let target: [u8; 32] = hex::decode(&blinded_hex).unwrap().try_into().unwrap();
        let ak_hex = hex::encode([0x11u8; 32]);
        let dk_hex = hex::encode([0x22u8; 32]);
        let sealed = sealed_seal_envelope(
            &hex::encode(recip.public_key().to_bytes()),
            &blinded_hex,
            &ak_hex,
            &dk_hex,
            b"inner-rcp001-envelope",
            1_796_342_400_000,
            3_600_000,
        )
        .unwrap();
        let env = SealedEnvelope::from_bytes(&sealed).unwrap();
        assert_eq!(env.mailbox_target, target);
        let unsealed = env
            .unseal(
                &recip,
                1_796_342_400_500,
                &SenderTrustPolicy::AnyValidCertificate,
            )
            .unwrap();
        assert_eq!(unsealed.inner_envelope_bytes, b"inner-rcp001-envelope");
    }
}
