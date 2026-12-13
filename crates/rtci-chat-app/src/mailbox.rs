//! RCP-016 Hybrid Post-Quantum Sealed Sender & Hardened Mailbox client manager.
//!
//! Zero schema bump (`SCHEMA_VERSION = 8`): persists own [`DeliveryKeyPair`], [`MailboxKey`],
//! [`DeliveryAuthKey`], and per-contact verified [`DeliveryKeyBundle`] / [`MailboxKey`] /
//! [`DeliveryAuthToken`] inside the SQLCipher-encrypted `kv` settings table via `Op::PutSetting`.

use std::collections::HashMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rtci_chat_core::device::OwnDevice;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::mlkem::ML_KEM_1024_SEED_LEN;
use rtci_chat_crypto::sealed_sender::{
    DeliveryAuthKey, DeliveryAuthToken, DeliveryAuthVerifier, DeliveryKeyBundle, DeliveryKeyPair,
    MailboxKey, SealedEnvelope, SenderCertificate, SenderTrustPolicy, UnsealedMessage,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use crate::engine::Input;
use crate::ice::http_base;
use crate::now_ms;
use crate::signaling::SigHandle;
use crate::store::Store;
use crate::wire::{ClientFrame, MailboxEnvelopeJson};

const OWN_MAILBOX_SETTING: &str = "rcp16_own_mailbox_v1";
const CONTACT_MAILBOXES_SETTING: &str = "rcp16_contact_mailboxes_v1";
const WIRE_BUNDLE_TAG: &str = "sealed_bundle";
const BUNDLE_LIFETIME_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const SENDER_CERT_LIFETIME_MS: u64 = 60 * 60 * 1000; // 1 hour (<= 7d RCP-016-MUST-006)
const MAILBOX_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Persisted own sealed-mailbox secrets (stored inside SQLCipher AES-256 `kv` table).
#[derive(Serialize, Deserialize)]
struct PersistedOwnMailbox {
    delivery_key_id: u32,
    x25519_secret_hex: String,
    ml_kem_seed_hex: String,
    mailbox_key_hex: String,
    auth_key_hex: String,
}

impl Drop for PersistedOwnMailbox {
    fn drop(&mut self) {
        self.x25519_secret_hex.zeroize();
        self.ml_kem_seed_hex.zeroize();
        self.mailbox_key_hex.zeroize();
        self.auth_key_hex.zeroize();
    }
}

/// Persisted per-contact verified sealed-sender delivery credentials.
#[derive(Clone, Serialize, Deserialize)]
struct PersistedContactMailbox {
    bundle_cbor_hex: String,
    mailbox_key_hex: String,
    blinded_id_hex: String,
    auth_token_hex: String,
    updated_ms: u64,
}

/// In-memory verified contact delivery info ready for offline sealing.
#[derive(Clone)]
pub(crate) struct ContactMailbox {
    pub(crate) bundle: DeliveryKeyBundle,
    pub(crate) mailbox_key: [u8; 32],
    pub(crate) blinded_id: [u8; 32],
    pub(crate) auth_token: DeliveryAuthToken,
    pub(crate) updated_ms: u64,
}

/// Wire payload exchanged inside verified 1:1 E2EE sessions (`msg_type::SYSTEM`).
#[derive(Serialize, Deserialize)]
struct WireSealedBundle {
    t: String,
    bundle: DeliveryKeyBundle,
    mailbox_key: Vec<u8>,
    auth_token: Vec<u8>,
}

/// Async mailbox HTTP outcomes posted back into the `Engine` actor loop.
pub(crate) enum MailboxInput {
    Submitted {
        peer_id: String,
        device_id: Option<String>,
        envelope_hex: String,
        message_id: Option<u64>,
        accepted: bool,
    },
    Fetched {
        items: Vec<(u64, Vec<u8>)>,
    },
}

/// Decode base64 `MailboxEnvelopeJson` frames received over WS into `(receipt_id, wire_bytes)`.
pub(crate) fn decode_ws_envelopes(envelopes: Vec<MailboxEnvelopeJson>) -> Vec<(u64, Vec<u8>)> {
    let mut items = Vec::with_capacity(envelopes.len());
    for entry in envelopes {
        if let Ok(raw) = BASE64.decode(entry.envelope_b64.as_bytes()) {
            items.push((entry.id, raw));
        }
    }
    items
}

struct OwnMailboxKeys {
    delivery_key: DeliveryKeyPair,
    mailbox_key: MailboxKey,
    auth_key: DeliveryAuthKey,
}

/// Manages own RCP-016 delivery keys, verified contact bundles, unauthenticated offline sealed
/// submissions, and two-phase mailbox fetch + ACK.
pub(crate) struct SealedMailboxManager {
    relay_url: String,
    http: Option<reqwest::Client>,
    own: Option<OwnMailboxKeys>,
    contacts: HashMap<String, ContactMailbox>,
    /// Contacts to whom we already sent our sealed bundle in this process lifetime.
    sent_bundle_to: HashMap<String, bool>,
}

impl SealedMailboxManager {
    /// Load persisted own delivery keys & contact bundles from SQLCipher `kv` settings if present.
    /// Fresh ML-KEM-1024 delivery key generation and HTTP client initialization are deferred until
    /// first actual RCP-016 mailbox use on an explicit full-profile relay so `Engine::start`
    /// stays fast and write-free on signaling-only / first-boot clients.
    pub(crate) fn boot(relay_url: String, store: &Store) -> Self {
        let own = Self::load_own_if_present(store);
        let contacts = Self::load_contacts(store);
        Self {
            relay_url,
            http: None,
            own,
            contacts,
            sent_bundle_to: HashMap::new(),
        }
    }

    fn http_client(&mut self) -> reqwest::Client {
        self.http
            .get_or_insert_with(|| {
                reqwest::Client::builder()
                    .timeout(MAILBOX_HTTP_TIMEOUT)
                    .build()
                    .unwrap_or_default()
            })
            .clone()
    }

    fn load_own_if_present(store: &Store) -> Option<OwnMailboxKeys> {
        let json = store.load_setting(OWN_MAILBOX_SETTING).ok()??;
        let p = serde_json::from_str::<PersistedOwnMailbox>(&json).ok()?;
        let (Some(x25519), Some(seed), Some(mbx), Some(auth)) = (
            decode_32(&p.x25519_secret_hex),
            decode_seed(&p.ml_kem_seed_hex),
            decode_32(&p.mailbox_key_hex),
            decode_32(&p.auth_key_hex),
        ) else {
            return None;
        };
        Some(OwnMailboxKeys {
            delivery_key: DeliveryKeyPair::from_secrets(p.delivery_key_id, x25519, seed),
            mailbox_key: MailboxKey::from_bytes(mbx),
            auth_key: DeliveryAuthKey::from_bytes(auth),
        })
    }

    fn ensure_own(&mut self, store: &Store) -> &OwnMailboxKeys {
        self.own.get_or_insert_with(|| {
            let dk = DeliveryKeyPair::generate(1);
            let mk = MailboxKey::generate();
            let ak = DeliveryAuthKey::generate();
            let persisted = PersistedOwnMailbox {
                delivery_key_id: dk.delivery_key_id(),
                x25519_secret_hex: hex::encode(*dk.x25519_secret_bytes()),
                ml_kem_seed_hex: hex::encode(dk.ml_kem_seed()),
                mailbox_key_hex: hex::encode(mk.as_bytes()),
                auth_key_hex: hex::encode(ak.as_bytes()),
            };
            if let Ok(json) = serde_json::to_string(&persisted) {
                let _ = store.put_setting(OWN_MAILBOX_SETTING, &json);
            }
            OwnMailboxKeys {
                delivery_key: dk,
                mailbox_key: mk,
                auth_key: ak,
            }
        })
    }

    fn load_contacts(store: &Store) -> HashMap<String, ContactMailbox> {
        let mut out = HashMap::new();
        let Ok(Some(json)) = store.load_setting(CONTACT_MAILBOXES_SETTING) else {
            return out;
        };
        let Ok(map) = serde_json::from_str::<HashMap<String, PersistedContactMailbox>>(&json)
        else {
            return out;
        };
        for (peer_hex, rec) in map {
            let (Ok(bundle_bytes), Some(mbx_key), Some(blinded), Some(tok)) = (
                hex::decode(&rec.bundle_cbor_hex),
                decode_32(&rec.mailbox_key_hex),
                decode_32(&rec.blinded_id_hex),
                decode_32(&rec.auth_token_hex),
            ) else {
                continue;
            };
            let Ok(bundle) = ciborium::from_reader::<DeliveryKeyBundle, _>(bundle_bytes.as_slice())
            else {
                continue;
            };
            out.insert(
                peer_hex,
                ContactMailbox {
                    bundle,
                    mailbox_key: mbx_key,
                    blinded_id: blinded,
                    auth_token: DeliveryAuthToken::from_bytes(tok),
                    updated_ms: rec.updated_ms,
                },
            );
        }
        out
    }

    fn persist_contacts(&self, store: &Store) {
        let mut map: HashMap<String, PersistedContactMailbox> = HashMap::new();
        for (peer_hex, c) in &self.contacts {
            let mut buf = Vec::new();
            if ciborium::into_writer(&c.bundle, &mut buf).is_err() {
                continue;
            }
            map.insert(
                peer_hex.clone(),
                PersistedContactMailbox {
                    bundle_cbor_hex: hex::encode(&buf),
                    mailbox_key_hex: hex::encode(c.mailbox_key),
                    blinded_id_hex: hex::encode(c.blinded_id),
                    auth_token_hex: hex::encode(c.auth_token.as_bytes()),
                    updated_ms: c.updated_ms,
                },
            );
        }
        if let Ok(json) = serde_json::to_string(&map) {
            let _ = store.put_setting(CONTACT_MAILBOXES_SETTING, &json);
        }
    }

    pub(crate) fn wipe(&mut self) {
        self.contacts.clear();
        self.sent_bundle_to.clear();
    }

    /// Derive our 32-byte blinded mailbox target for `own_peer_id`.
    pub(crate) fn own_blinded_id(&mut self, own_peer_id: &[u8; 32], store: &Store) -> [u8; 32] {
        self.ensure_own(store)
            .mailbox_key
            .derive_mailbox_id(own_peer_id)
    }

    /// Derive the active `DeliveryAuthToken` for our blinded mailbox.
    pub(crate) fn own_auth_token(
        &mut self,
        own_peer_id: &[u8; 32],
        store: &Store,
    ) -> DeliveryAuthToken {
        let own = self.ensure_own(store);
        let target = own.mailbox_key.derive_mailbox_id(own_peer_id);
        own.auth_key.derive_token(&target, 1)
    }

    /// Derive the SHA-256 `DeliveryAuthVerifier` registered on the relay for our blinded mailbox.
    pub(crate) fn own_verifier(
        &mut self,
        own_peer_id: &[u8; 32],
        store: &Store,
    ) -> DeliveryAuthVerifier {
        self.own_auth_token(own_peer_id, store).verifier()
    }

    /// Whether we already hold a verified `DeliveryKeyBundle` + blinded ID for `peer_hex`.
    pub(crate) fn has_contact(&self, peer_hex: &str) -> bool {
        self.contacts.contains_key(peer_hex)
    }

    /// Whether we should send our sealed bundle to `peer_hex` on this verified session.
    pub(crate) fn should_send_bundle(&self, peer_hex: &str) -> bool {
        !self.sent_bundle_to.contains_key(peer_hex)
    }

    pub(crate) fn mark_bundle_sent(&mut self, peer_hex: &str) {
        self.sent_bundle_to.insert(peer_hex.to_owned(), true);
    }

    /// Build a CBOR-encoded signed `DeliveryKeyBundle` + `MailboxKey` + `DeliveryAuthToken`
    /// payload to transmit inside an existing verified 1:1 E2EE session (`msg_type::SYSTEM`).
    pub(crate) fn encode_own_wire_bundle(
        &mut self,
        account_key: &IdentityKeyPair,
        store: &Store,
    ) -> Option<Vec<u8>> {
        let own_pid = account_key.peer_id();
        let own = self.ensure_own(store);
        let bundle = own
            .delivery_key
            .sign_bundle(account_key, now_ms().saturating_add(BUNDLE_LIFETIME_MS));
        let target = own.mailbox_key.derive_mailbox_id(&own_pid);
        let token = own.auth_key.derive_token(&target, 1);
        let wire = WireSealedBundle {
            t: WIRE_BUNDLE_TAG.to_owned(),
            bundle,
            mailbox_key: own.mailbox_key.as_bytes().to_vec(),
            auth_token: token.as_bytes().to_vec(),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&wire, &mut buf).ok()?;
        Some(buf)
    }

    /// Try to decode and verify an incoming `sealed_bundle` control message from `peer_hex`.
    /// Returns `true` if `payload` was a `sealed_bundle` (handled), `false` otherwise.
    pub(crate) fn try_handle_wire_bundle(
        &mut self,
        peer_hex: &str,
        payload: &[u8],
        store: &Store,
    ) -> bool {
        let Ok(wire) = ciborium::from_reader::<WireSealedBundle, _>(payload) else {
            return false;
        };
        if wire.t != WIRE_BUNDLE_TAG {
            return false;
        }
        let Some(expected_pid) = decode_32(peer_hex) else {
            return true;
        };
        if wire.bundle.verify(&expected_pid, now_ms()).is_err() {
            tracing::warn!(
                peer = %crate::short_id(peer_hex),
                "rejected invalid RCP-016 DeliveryKeyBundle"
            );
            return true;
        }
        let (Ok(mbx_key), Ok(tok_bytes)) = (
            <[u8; 32]>::try_from(wire.mailbox_key.as_slice()),
            <[u8; 32]>::try_from(wire.auth_token.as_slice()),
        ) else {
            return true;
        };
        let blinded_id = MailboxKey::from_bytes(mbx_key).derive_mailbox_id(&expected_pid);
        self.contacts.insert(
            peer_hex.to_owned(),
            ContactMailbox {
                bundle: wire.bundle,
                mailbox_key: mbx_key,
                blinded_id,
                auth_token: DeliveryAuthToken::from_bytes(tok_bytes),
                updated_ms: now_ms(),
            },
        );
        self.persist_contacts(store);
        tracing::debug!(
            peer = %crate::short_id(peer_hex),
            "stored verified RCP-016 contact delivery bundle"
        );
        true
    }

    /// Register our `DeliveryAuthVerifier` digest on the relay-profile server over the existing
    /// WebSocket (`mailbox_set_verifiers`, zero extra TCP connections on connect).
    pub(crate) fn send_ws_set_verifiers(
        &mut self,
        own_peer_id: &[u8; 32],
        store: &Store,
        sig: &SigHandle,
    ) {
        let blinded_hex = hex::encode(self.own_blinded_id(own_peer_id, store));
        let verifier_hex = hex::encode(self.own_verifier(own_peer_id, store).as_bytes());
        sig.send(ClientFrame::MailboxSetVerifiers {
            mailbox_id: blinded_hex,
            verifiers: vec![verifier_hex],
        });
    }

    /// Seal an already-encrypted RCP-001 inner envelope for an offline contact and submit it
    /// over an **unauthenticated** HTTP `POST /v1/mailbox/{blinded_id}` (zero identity headers).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_seal_and_submit(
        &mut self,
        contact_peer_hex: &str,
        contact_device_id: Option<String>,
        account_key: &IdentityKeyPair,
        own_device: &OwnDevice,
        inner_envelope_bytes: &[u8],
        message_id: Option<u64>,
        input: &mpsc::UnboundedSender<Input>,
    ) -> bool {
        let Some(contact) = self.contacts.get(contact_peer_hex).cloned() else {
            return false;
        };
        let Some(base) = http_base(&self.relay_url) else {
            return false;
        };
        let now = now_ms();
        let cert = match SenderCertificate::sign(
            account_key,
            &own_device.device_key().public_key_bytes(),
            1,
            now,
            now.saturating_add(SENDER_CERT_LIFETIME_MS),
            Some(own_device.certificate().clone()),
        ) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(%e, "SenderCertificate sign failed");
                return false;
            }
        };
        let sealed = match SealedEnvelope::seal(
            &contact.bundle.public_key,
            contact.blinded_id,
            &cert,
            inner_envelope_bytes,
        ) {
            Ok(env) => env.to_bytes(),
            Err(e) => {
                tracing::warn!(%e, "SealedEnvelope::seal failed");
                return false;
            }
        };

        let blinded_hex = hex::encode(contact.blinded_id);
        let auth_tok_hex = hex::encode(contact.auth_token.as_bytes());
        let url = format!("{base}/v1/mailbox/{blinded_hex}");
        let http = self.http_client();
        let tx = input.clone();
        let peer_id = contact_peer_hex.to_owned();
        let envelope_hex = hex::encode(inner_envelope_bytes);

        tokio::spawn(async move {
            // Unauthenticated HTTP POST: ONLY X-Delivery-Auth-Token, ZERO identity headers!
            let accepted = match http
                .post(&url)
                .header("X-Delivery-Auth-Token", auth_tok_hex)
                .body(sealed)
                .send()
                .await
            {
                Ok(resp) if resp.status().as_u16() == 202 => true,
                Ok(resp) => {
                    tracing::warn!(
                        status = resp.status().as_u16(),
                        "sealed mailbox submit rejected"
                    );
                    false
                }
                Err(e) => {
                    tracing::warn!(%e, "sealed mailbox submit HTTP error");
                    false
                }
            };
            let _ = tx.send(Input::Mailbox(MailboxInput::Submitted {
                peer_id,
                device_id: contact_device_id,
                envelope_hex,
                message_id,
                accepted,
            }));
        });
        true
    }

    /// Two-phase receive (step 1): fetch queued sealed envelopes from our blinded mailbox over
    /// the existing WebSocket (`mailbox_fetch`, zero extra TCP connections).
    pub(crate) fn send_ws_fetch(&mut self, own_peer_id: &[u8; 32], store: &Store, sig: &SigHandle) {
        let blinded_hex = hex::encode(self.own_blinded_id(own_peer_id, store));
        sig.send(ClientFrame::MailboxFetch {
            mailbox_id: blinded_hex,
            drain: Some(false),
        });
    }

    /// Two-phase receive (step 2): ACK receipt IDs over the existing WebSocket (`mailbox_ack`)
    /// after decrypting & persisting to SQLCipher.
    pub(crate) fn send_ws_ack(
        &mut self,
        own_peer_id: &[u8; 32],
        store: &Store,
        ids: Vec<u64>,
        sig: &SigHandle,
    ) {
        if ids.is_empty() {
            return;
        }
        let blinded_hex = hex::encode(self.own_blinded_id(own_peer_id, store));
        sig.send(ClientFrame::MailboxAck {
            mailbox_id: blinded_hex,
            receipt_ids: ids,
        });
    }

    /// Unseal a raw `SealedEnvelope` with our persisted `DeliveryKeyPair`, validating outer
    /// target binding, bucket padding, and `SenderCertificate` cryptography.
    pub(crate) fn unseal(
        &mut self,
        own_peer_id: &[u8; 32],
        store: &Store,
        raw_bytes: &[u8],
        now_ms: u64,
    ) -> Option<Zeroizing<UnsealedMessage>> {
        let own = self.ensure_own(store);
        let expected_target = own.mailbox_key.derive_mailbox_id(own_peer_id);
        let env = SealedEnvelope::from_bytes(raw_bytes).ok()?;
        if env.mailbox_target != expected_target {
            return None;
        }
        env.unseal(
            &own.delivery_key,
            now_ms,
            &SenderTrustPolicy::AnyValidCertificate,
        )
        .ok()
    }
}

fn decode_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    hex::decode(hex_str).ok()?.try_into().ok()
}

fn decode_seed(hex_str: &str) -> Option<[u8; ML_KEM_1024_SEED_LEN]> {
    if hex_str.len() != ML_KEM_1024_SEED_LEN * 2 {
        return None;
    }
    hex::decode(hex_str).ok()?.try_into().ok()
}
