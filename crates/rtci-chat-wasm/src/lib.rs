//! # rtci-chat-wasm
//!
//! WASM bindings for RTCI Chat.
//!
//! Exposes the Rust crypto core to a JS/TS PWA shell via `wasm-bindgen`.
//! The crypto runs in the WASM sandbox, not in JS — harder to tamper with.
//!
//! Provides:
//! - Key generation and identity management
//! - Session management (establish, send, has_session, session_count)
//! - Message encryption/decryption (Double Ratchet)
//! - Call signaling (start, answer, reject, hangup, state query)
//! - File transfer (chunked send/receive with SHA-256 integrity)
//! - Decoy mode with unlock code (SHA-256 hashed, constant-time verify)
//! - Envelope encoding/decoding (CBOR)
//! - Bootstrap QR payload generation/parsing
//! - SAS verification string computation
//! - Panic wipe (clear all in-memory state)

pub mod circuit;
pub mod federation;
pub mod mls;
pub mod pairing;
pub mod sealed_sender;
pub mod sframe;
pub mod storage;
pub mod transfer;
pub mod websocket;

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::*;

use rtci_chat_core::RtciChat;
use rtci_chat_core::call::CallManager;
use rtci_chat_core::file_transfer::{FileTransferReceiver, FileTransferSender};
use rtci_chat_protocol::file::FileOffer;
use zeroize::{Zeroize, Zeroizing};

/// Pending bootstrap state from QR generation (presenter side).
struct PendingBootstrap {
    /// The random seed used in the QR payload.
    seed: [u8; 32],
    /// Our X25519 ratchet secret key.
    ratchet_secret: [u8; 32],
}

impl Drop for PendingBootstrap {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.ratchet_secret.zeroize();
    }
}

/// Global state accessible from stateless wasm-bindgen functions.
struct WasmState {
    client: Option<RtciChat>,
    call_manager: CallManager,
    file_senders: HashMap<String, FileTransferSender>,
    file_receivers: HashMap<String, FileTransferReceiver>,
    /// SHA-256 hash of the unlock code, if set.
    unlock_code_hash: Option<[u8; 32]>,
    /// Whether decoy mode is currently active.
    decoy_active: bool,
    /// Pending bootstrap from our QR generation (we are the presenter/responder).
    pending_bootstrap: Option<PendingBootstrap>,
    /// The pairings under way (RCP-003), see [`pairing`].
    pairings: pairing::Pairings,
    /// What a pairing does with a contact whose bundle is classical (RCP-002 §11.7).
    pq_policy: rtci_chat_crypto::pqxdh::PqPolicy,
}

static STATE: LazyLock<Mutex<WasmState>> = LazyLock::new(|| {
    Mutex::new(WasmState {
        client: None,
        call_manager: CallManager::new(),
        file_senders: HashMap::new(),
        file_receivers: HashMap::new(),
        unlock_code_hash: None,
        decoy_active: false,
        pending_bootstrap: None,
        pairings: pairing::Pairings::default(),
        pq_policy: rtci_chat_crypto::pqxdh::PqPolicy::Required,
    })
});

/// The wall clock in Unix seconds: the post-quantum ratchet's schedule and hold timer run on
/// it (RCP-015 §5.2, §6.3).
#[cfg(target_arch = "wasm32")]
fn clock_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

#[cfg(not(target_arch = "wasm32"))]
fn clock_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Set the local `pq_policy` of RCP-002 §11.7 (MUST-060): with `allowed` false (the default,
/// `required`) no session is made with a contact whose bundle offers no post-quantum key;
/// with `allowed` true such a contact gets a classical session, which `session_kind` shows.
#[wasm_bindgen]
pub fn set_pq_policy(allowed: bool) {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.pq_policy = if allowed {
        rtci_chat_crypto::pqxdh::PqPolicy::Allowed
    } else {
        rtci_chat_crypto::pqxdh::PqPolicy::Required
    };
}

/// The kind of the session with a peer (RCP-002-MUST-060, SHOULD-015): `"post-quantum"`,
/// `"classical"`, or `undefined` without a session.
#[wasm_bindgen]
pub fn session_kind(peer_id_hex: &str) -> Option<String> {
    let peer_id = rtci_chat_protocol::address::PeerId(try_decode_32(peer_id_hex).ok()?);
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let kind = state
        .client
        .as_ref()?
        .sessions()
        .session_kind(&rtci_chat_core::session::SessionKey::legacy(peer_id))?;
    Some(
        match kind {
            rtci_chat_crypto::SessionKind::PostQuantum => "post-quantum",
            rtci_chat_crypto::SessionKind::Classical => "classical",
        }
        .to_owned(),
    )
}

/// The peers whose post-quantum session owes an empty CONTROL message now
/// (RCP-015-SHOULD-001 and the repeat of MUST-014): the caller encodes one with
/// `envelope_encode(peer, 0x03, [])` and sends it when nothing else is queued for the peer.
/// Peers whose session cannot send yet are left out.
#[wasm_bindgen]
pub fn pq_due(now_secs: u64) -> Vec<String> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .map(|c| {
            c.sessions()
                .pq_due(now_secs)
                .into_iter()
                .filter(|k| k.is_legacy())
                .map(|k| hex::encode(k.peer_id.0))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a post-quantum session holds a message or owes a repeat: `pq_due` is to be
/// called again after a few seconds.
#[wasm_bindgen]
pub fn pq_attention_wanted() -> bool {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .is_some_and(|c| c.sessions().pq_attention_wanted())
}

/// Initialize the WASM module.
#[wasm_bindgen(start)]
pub fn init() {
    console_error_panic_hook::set_once();
}

// ── Identity ────────────────────────────────────────────────

/// Generate a new identity keypair and return the PeerId (32 bytes, hex-encoded).
#[wasm_bindgen]
pub fn generate_identity() -> String {
    let keypair = rtci_chat_crypto::IdentityKeyPair::generate();
    let peer_id = keypair.peer_id();
    hex::encode(peer_id)
}

/// Generate a new identity and return the public key bytes (hex-encoded).
#[wasm_bindgen]
pub fn generate_keypair() -> JsValue {
    let keypair = rtci_chat_crypto::IdentityKeyPair::generate();
    serde_wasm_bindgen::to_value(&KeypairResult {
        peer_id: hex::encode(keypair.peer_id()),
        public_key: hex::encode(keypair.public_key_bytes()),
    })
    .unwrap_or(JsValue::NULL)
}

#[derive(serde::Serialize)]
struct KeypairResult {
    peer_id: String,
    public_key: String,
}

// ── Initialization ──────────────────────────────────────────

/// Initialize from a saved secret key (hex-encoded 32 bytes).
/// Returns the peer_id as hex.
#[wasm_bindgen]
pub fn initialize_from_key(secret_key_hex: &str) -> Result<String, JsError> {
    let secret_bytes = decode_32(secret_key_hex)?;
    let identity = rtci_chat_crypto::IdentityKeyPair::from_secret_bytes(&secret_bytes);
    let config = rtci_chat_core::RtciChatConfig::default();
    let client = rtci_chat_core::RtciChat::from_identity(config, identity);
    let peer_id = hex::encode(client.peer_id().0);
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.client = Some(client);
    Ok(peer_id)
}

/// Export the current identity's secret key as hex.
/// Used to save the identity to persistent storage.
#[wasm_bindgen]
pub fn export_secret_key() -> Result<String, JsError> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;
    Ok(hex::encode(*client.export_identity_secret()))
}

/// Create a new RTCI Chat instance with default config.
/// Returns the peer_id as hex.
#[wasm_bindgen]
pub fn initialize() -> String {
    let config = rtci_chat_core::RtciChatConfig::default();
    let client = RtciChat::new(config);
    let peer_id = hex::encode(client.peer_id().0);
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.client = Some(client);
    peer_id
}

/// Get the current peer ID (hex). Returns empty string if not initialized.
#[wasm_bindgen]
pub fn get_peer_id() -> String {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .map(|c| hex::encode(c.peer_id().0))
        .unwrap_or_default()
}

/// Get the current public key (hex). Returns empty string if not initialized.
#[wasm_bindgen]
pub fn get_public_key() -> String {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .map(|c| hex::encode(c.public_key()))
        .unwrap_or_default()
}

// ── Identity Rotation (H5, RCP-002 §7) ─────────────────────

/// Rotate the active identity.
///
/// Generates a fresh Ed25519 keypair + PeerId, produces a signed
/// `IdentityRotationPayload`, and wraps the payload in a RCP-001 envelope
/// (`msg_type = 0x13 IDENTITY_ROTATE`) for every contact with an active
/// Double Ratchet session. The new identity is then installed on the client
/// while all session state is preserved.
///
/// Returns an object:
/// ```json
/// {
///   "old_peer_id_hex": "...",
///   "new_peer_id_hex": "...",
///   "new_ed25519_pub_hex": "...",
///   "rotated_at": 1700000000,
///   "grace_expires_at": 1700604800,
///   "per_contact_envelopes": [["<peer_id_hex>", "<envelope_hex>"], ...]
/// }
/// ```
///
/// The caller MUST:
///   1. Deliver each returned envelope to the addressed peer.
///   2. Persist a retired-identity record with `grace_expires_at` so the
///      old Ed25519 secret can be zeroized once the window lapses
///      (RCP-002-MUST-039).
///   3. Save the new identity via the normal identity-persistence path.
#[wasm_bindgen]
pub fn rotate_identity(now_secs: u64) -> Result<JsValue, JsError> {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_mut()
        .ok_or_else(|| JsError::new("not initialized"))?;

    // Snapshot the old secret bytes so we can rebuild an IdentityKeyPair for
    // signing (&current_identity is held through `sessions()` borrow below).
    let old_secret = client.export_identity_secret();
    let old_identity = rtci_chat_crypto::IdentityKeyPair::from_secret_bytes(&old_secret);

    let (new_identity, payload, envelopes) =
        rtci_chat_core::identity_rotation::rotate_identity_for_peers(
            &old_identity,
            client.sessions(),
            now_secs,
        )
        .map_err(|e| JsError::new(&format!("{e}")))?;

    let old_peer_id_hex = hex::encode(payload.old_peer_id);
    let new_peer_id_hex = hex::encode(payload.new_peer_id);
    let new_pub_hex = hex::encode(payload.new_ed25519_pub);
    let per_contact: Vec<(String, String)> = envelopes
        .into_iter()
        .map(|e| (hex::encode(e.peer_id.0), hex::encode(e.envelope_bytes)))
        .collect();

    // Swap in the new identity. Sessions remain intact (keyed by peer, not
    // by our identity). The OLD identity secret is returned to the caller
    // via `retired_identity_secret_hex` so JS can persist it and zeroize at
    // grace-window expiry.
    client.replace_identity_preserving_sessions(new_identity);

    #[derive(serde::Serialize)]
    struct RotateResult {
        old_peer_id_hex: String,
        new_peer_id_hex: String,
        new_ed25519_pub_hex: String,
        rotated_at: u64,
        grace_expires_at: u64,
        retired_identity_secret_hex: String,
        per_contact_envelopes: Vec<(String, String)>,
    }

    let result = RotateResult {
        old_peer_id_hex,
        new_peer_id_hex,
        new_ed25519_pub_hex: new_pub_hex,
        rotated_at: payload.rotated_at,
        grace_expires_at: payload.grace_expires_at,
        retired_identity_secret_hex: hex::encode(old_secret),
        per_contact_envelopes: per_contact,
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Verify a received identity-rotation payload against the stored old pubkey
/// of the source contact and return its remap fields.
///
/// `source_old_ed25519_pub_hex` is the 32-byte Ed25519 public key you stored
/// when you first added the contact (i.e., the contact's old identity).
/// `payload_json` is the UTF-8 JSON string produced by the envelope-decoded
/// IDENTITY_ROTATE plaintext.
///
/// On success returns `{ ok: true, new_peer_id_hex, new_ed25519_pub_hex,
/// grace_expires_at, rotated_at }`. On failure returns `{ ok: false }` so
/// the caller can log & drop without leaking verification failure details.
#[wasm_bindgen]
pub fn handle_identity_rotation(
    source_old_ed25519_pub_hex: &str,
    payload_json: &str,
) -> Result<JsValue, JsError> {
    let old_pub = decode_32(source_old_ed25519_pub_hex)?;

    let json: rtci_chat_core::identity_rotation::PayloadJson =
        serde_json::from_str(payload_json)
            .map_err(|e| JsError::new(&format!("invalid rotation JSON: {e}")))?;

    let payload: rtci_chat_protocol::identity_rotation::IdentityRotationPayload = (&json)
        .try_into()
        .map_err(|e: rtci_chat_core::CoreError| JsError::new(&format!("{e}")))?;

    #[derive(serde::Serialize)]
    struct VerifyOk {
        ok: bool,
        new_peer_id_hex: String,
        new_ed25519_pub_hex: String,
        rotated_at: u64,
        grace_expires_at: u64,
    }

    #[derive(serde::Serialize)]
    struct VerifyFail {
        ok: bool,
    }

    match rtci_chat_protocol::identity_rotation::verify_identity_rotation(&payload, &old_pub) {
        Ok(()) => {
            let out = VerifyOk {
                ok: true,
                new_peer_id_hex: hex::encode(payload.new_peer_id),
                new_ed25519_pub_hex: hex::encode(payload.new_ed25519_pub),
                rotated_at: payload.rotated_at,
                grace_expires_at: payload.grace_expires_at,
            };
            serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
        }
        Err(_) => {
            let out = VerifyFail { ok: false };
            serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
        }
    }
}

/// Sign arbitrary bytes (hex-encoded) with our Ed25519 identity key.
/// Returns the 64-byte signature as hex.
#[wasm_bindgen]
pub fn sign_bytes(data_hex: &str) -> Result<String, JsError> {
    use ed25519_dalek::Signer;
    let data = hex::decode(data_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;
    let secret = client.export_identity_secret();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);
    let sig = signing_key.sign(&data);
    Ok(hex::encode(sig.to_bytes()))
}

/// Sign `message` with the identity key; the copy of the secret is wiped.
fn sign_with_identity(message: &[u8]) -> Result<[u8; 64], JsError> {
    use ed25519_dalek::Signer;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;
    let secret = client.export_identity_secret();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&secret);
    Ok(signing_key.sign(message).to_bytes())
}

/// The canonical name of the relay at `host` and `port` (RCP-001 §10.7):
/// `host:port`, lowercase, the port always present. Pass the `hostname` of
/// the relay URL as the browser's `URL` parser reports it, and the URL's
/// port or its scheme's default (443 for `wss:`, 80 for `ws:`). Throws when
/// the host is not a name a relay can have.
#[wasm_bindgen]
pub fn relay_name(host: &str, port: u16) -> Result<String, JsError> {
    rtci_chat_protocol::relay_auth::RelayName::from_host_port(host, port)
        .map(|n| n.as_str().to_owned())
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Answer a relay's register challenge (RCP-001 §10.7): the Ed25519
/// signature, as hex, over the register message for `nonce_hex` (the 32-byte
/// challenge) and `relay_name` (the canonical name of the relay this client
/// dialed, from [`relay_name`]). The signature is valid at that relay only.
#[wasm_bindgen]
pub fn sign_relay_register(nonce_hex: &str, relay_name: &str) -> Result<String, JsError> {
    use rtci_chat_protocol::relay_auth::{REGISTER_NONCE_LEN, RelayName, register_signable};
    let nonce: [u8; REGISTER_NONCE_LEN] = hex::decode(nonce_hex)
        .map_err(|e| JsError::new(&format!("invalid nonce hex: {e}")))?
        .try_into()
        .map_err(|_| JsError::new("the challenge nonce must be 32 bytes"))?;
    let relay = RelayName::parse(relay_name).map_err(|e| JsError::new(&e.to_string()))?;
    let signature = sign_with_identity(&register_signable(
        rtci_chat_crypto::ED25519,
        &nonce,
        &relay,
        None,
    ))?;
    Ok(hex::encode(signature))
}

/// The `Authorization` header value for `GET /peers/lookup?id=<target>` at
/// the relay named `relay_name` (RCP-008 §10.8), signed with the identity
/// key. `now_secs` is the current Unix time.
#[wasm_bindgen]
pub fn peers_lookup_authorization(
    relay_name: &str,
    target_peer_id_hex: &str,
    now_secs: u64,
) -> Result<String, JsError> {
    use rtci_chat_protocol::relay_auth::{
        PeersAuthorization, PeersRequest, RelayName, peers_request_signable,
    };
    let relay = RelayName::parse(relay_name).map_err(|e| JsError::new(&e.to_string()))?;
    let target: [u8; 32] = hex::decode(target_peer_id_hex)
        .map_err(|e| JsError::new(&format!("invalid peer id hex: {e}")))?
        .try_into()
        .map_err(|_| JsError::new("a peer id must be 32 bytes"))?;
    let request = PeersRequest::Lookup(rtci_chat_protocol::address::PeerId(target));
    let key: [u8; 32] = hex::decode(get_public_key())
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| JsError::new("not initialized"))?;
    let signature = sign_with_identity(&peers_request_signable(request, now_secs, &relay))?;
    Ok(PeersAuthorization {
        key,
        timestamp: now_secs,
        relay,
        signature,
    }
    .to_header())
}

// ── Session Management ──────────────────────────────────────

/// Establish a Double Ratchet session with a peer.
///
/// All arguments are hex-encoded 32-byte values.
#[wasm_bindgen]
pub fn create_session(
    peer_id_hex: &str,
    shared_secret_hex: &str,
    ratchet_key_hex: &str,
) -> Result<(), JsError> {
    let peer_id_bytes = decode_32(peer_id_hex)?;
    let shared_secret_bytes = decode_32(shared_secret_hex)?;
    let ratchet_key_bytes = decode_32(ratchet_key_hex)?;

    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);
    let shared_secret = rtci_chat_crypto::SharedSecret(shared_secret_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized — call initialize() first"))?;

    client
        .establish_session(peer_id, shared_secret, &ratchet_key_bytes, true)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Send an encrypted message within an established session.
///
/// Returns a JS object `{ header_json, ciphertext_hex }`.
#[wasm_bindgen]
pub fn send_message(peer_id_hex: &str, plaintext: &str) -> Result<JsValue, JsError> {
    let peer_id_bytes = decode_32(peer_id_hex)?;
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized — call initialize() first"))?;

    let (header, ciphertext) = client
        .send(&peer_id, plaintext.as_bytes())
        .map_err(|e| JsError::new(&format!("{e}")))?;

    #[derive(serde::Serialize)]
    struct SendResult {
        ratchet_key: String,
        prev_chain_length: u32,
        message_number: u32,
        ciphertext_hex: String,
    }

    let result = SendResult {
        ratchet_key: hex::encode(header.ratchet_key),
        prev_chain_length: header.previous_chain_length,
        message_number: header.message_number,
        ciphertext_hex: hex::encode(&ciphertext),
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Encode a RCP-001 envelope: encrypt `plaintext` for `dest_peer_id_hex`,
/// serialize to CBOR, and pad the final frame to one of the bucket sizes
/// (256 / 1024 / 4096 / 16384 bytes).
///
/// Returns the on-wire envelope as a hex string.
///
/// `source_hint_hex` — optional 32-byte hex-encoded sender IK to embed in the
/// cleartext header. Per RCP-001-SHOULD-003 this SHOULD be omitted (pass
/// `None`) except on the QR scanner's bootstrap-completing first envelope
/// (RCP-001-MUST-063), where it carries the scanner's Ed25519 public key so
/// the presenter can materialize the responder session (§5.3.1).
#[wasm_bindgen]
pub fn envelope_encode(
    dest_peer_id_hex: &str,
    msg_type: u8,
    plaintext: &[u8],
    now_secs: u64,
    source_hint_hex: Option<String>,
) -> Result<String, JsError> {
    let peer_id_bytes = decode_32(dest_peer_id_hex)?;
    let dest_peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let source_hint = match source_hint_hex {
        Some(h) => {
            let b = decode_32(&h)?;
            Some(rtci_chat_protocol::address::PeerId(b))
        }
        None => None,
    };

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized — call initialize() first"))?;

    let bytes = rtci_chat_core::envelope::encrypt_for_peer(
        client.sessions(),
        &dest_peer_id,
        msg_type,
        plaintext,
        now_secs,
        source_hint,
    )
    .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(hex::encode(bytes))
}

/// [`envelope_encode`] with the carrier rule of RCP-015 §5.7, for content (a text): the
/// envelopes to send, in order, as hex. Usually one; two when the session has a post-quantum
/// key or ciphertext due and the message would reach no bucket with it: then the first is an
/// empty CONTROL envelope that carries it, and the second the message without it. Send both,
/// in this order, on the same path.
#[wasm_bindgen]
pub fn envelope_seal(
    dest_peer_id_hex: &str,
    msg_type: u8,
    plaintext: &[u8],
    now_secs: u64,
    source_hint_hex: Option<String>,
) -> Result<Vec<String>, JsError> {
    let dest_peer_id = rtci_chat_protocol::address::PeerId(decode_32(dest_peer_id_hex)?);
    let source_hint = match source_hint_hex {
        Some(h) => Some(rtci_chat_protocol::address::PeerId(decode_32(&h)?)),
        None => None,
    };
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized — call initialize() first"))?;
    let sealed = rtci_chat_core::envelope::seal_for_peer(
        client.sessions(),
        &dest_peer_id,
        msg_type,
        plaintext,
        now_secs,
        source_hint,
    )
    .map_err(|e| JsError::new(&format!("{e}")))?;
    Ok(sealed.in_order().map(hex::encode).collect())
}

/// What `envelope_decode` and `trial_decrypt` return for one envelope.
#[derive(serde::Serialize)]
struct DecodedJs {
    /// Only in a trial decrypt: the peer whose session decrypted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_peer_id: Option<String>,
    source_hint: Option<String>,
    msg_type: u8,
    plaintext_hex: String,
    timestamp: u64,
    /// The 128-bit wire message ID (32 lowercase hex chars); empty when `held`.
    message_id: String,
    /// The envelope is under the next post-quantum epoch and is held in the session until
    /// its key arrives (RCP-015 §6.3): nothing else in the object means anything, and
    /// nothing changed.
    held: bool,
    /// Envelopes a post-quantum session released with this one (RCP-015-MUST-019), in the
    /// order held; each is to be processed as a newly arrived envelope.
    released: Vec<DecodedJs>,
}

impl DecodedJs {
    fn held() -> Self {
        DecodedJs {
            source_peer_id: None,
            source_hint: None,
            msg_type: 0,
            plaintext_hex: String::new(),
            timestamp: 0,
            message_id: String::new(),
            held: true,
            released: Vec::new(),
        }
    }

    fn of(d: &rtci_chat_core::envelope::DecryptedEnvelope) -> Self {
        DecodedJs {
            source_peer_id: None,
            source_hint: d.source_hint.map(|p| hex::encode(p.0)),
            msg_type: d.msg_type,
            plaintext_hex: hex::encode(&d.plaintext),
            timestamp: d.timestamp,
            message_id: hex::encode(d.message_id),
            held: false,
            released: Vec::new(),
        }
    }

    fn from_receipt(receipt: &rtci_chat_core::envelope::EnvelopeReceipt) -> Self {
        use rtci_chat_core::envelope::EnvelopeReceipt;
        match receipt {
            EnvelopeReceipt::Held => Self::held(),
            EnvelopeReceipt::Decrypted { envelope, released } => {
                let mut out = Self::of(envelope);
                out.released = released.iter().map(Self::of).collect();
                out
            }
        }
    }
}

/// Decode a RCP-001 envelope: unpad, CBOR-decode, and decrypt the payload
/// using the session keyed by `source_peer_id_hex`.
///
/// Returns an object `{ source_hint, msg_type, plaintext_hex, timestamp, held, released }`.
/// `source_hint` is either the hex-encoded 32-byte sender hint or `null`. In a post-quantum
/// session `held` says the envelope waits for its epoch key (RCP-015 §6.3) and `released`
/// lists the envelopes this one let through (MUST-019).
#[wasm_bindgen]
pub fn envelope_decode(source_peer_id_hex: &str, envelope_hex: &str) -> Result<JsValue, JsError> {
    let peer_id_bytes = decode_32(source_peer_id_hex)?;
    let source_peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let envelope_bytes =
        hex::decode(envelope_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized — call initialize() first"))?;

    let receipt = rtci_chat_core::envelope::receive_for_peer(
        client.sessions(),
        &source_peer_id,
        &envelope_bytes,
        clock_secs(),
    )
    .map_err(|e| JsError::new(&format!("{e}")))?;

    serde_wasm_bindgen::to_value(&DecodedJs::from_receipt(&receipt))
        .map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Extract the 128-bit wire `message_id` (32 lowercase hex chars) from a sealed RCP-001
/// envelope's cleartext header.
#[wasm_bindgen]
pub fn envelope_message_id(envelope_hex: &str) -> Result<String, JsError> {
    let bytes =
        hex::decode(envelope_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    let header =
        rtci_chat_core::envelope::peek_header(&bytes).map_err(|e| JsError::new(&format!("{e}")))?;
    Ok(hex::encode(header.message_id))
}

/// Encode a `0x01 TEXT` body with optional disappearing-message TTL and 32-char hex
/// `reply_to_id`. Bare UTF-8 when neither is set.
#[wasm_bindgen]
pub fn encode_text_body(
    text: &str,
    expires_in_secs: Option<u32>,
    reply_to_id_hex: Option<String>,
) -> Result<Vec<u8>, JsError> {
    let reply_to_id = match reply_to_id_hex {
        Some(h) => {
            let bytes =
                hex::decode(h.trim()).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
            let arr: [u8; 16] = bytes
                .try_into()
                .map_err(|_| JsError::new("reply_to_id must be 16 bytes (32 hex chars)"))?;
            Some(arr)
        }
        None => None,
    };
    rtci_chat_protocol::envelope::encode_text_body(text, expires_in_secs, reply_to_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

#[derive(serde::Serialize)]
struct DecodedTextJs {
    text: String,
    expires_in_secs: Option<u32>,
    reply_to_id: Option<String>,
}

/// Decode a `0x01 TEXT` body (plain UTF-8 or enriched CBOR).
#[wasm_bindgen]
pub fn decode_text_body(bytes: &[u8]) -> Result<JsValue, JsError> {
    let decoded = rtci_chat_protocol::envelope::decode_text_body(bytes)
        .map_err(|e| JsError::new(&format!("{e}")))?;
    let out = DecodedTextJs {
        text: decoded.text,
        expires_in_secs: decoded.expires_in_secs,
        reply_to_id: decoded.reply_to_id.map(hex::encode),
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Encode an emoji reaction toggle for `0x03 CONTROL`.
#[wasm_bindgen]
pub fn encode_reaction_control(
    target_message_id_hex: &str,
    emoji: &str,
    remove: bool,
) -> Result<Vec<u8>, JsError> {
    let bytes = hex::decode(target_message_id_hex.trim())
        .map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    let target_message_id: [u8; 16] = bytes
        .try_into()
        .map_err(|_| JsError::new("target_message_id must be 16 bytes (32 hex chars)"))?;
    rtci_chat_protocol::envelope::ControlMessage::Reaction(rtci_chat_protocol::envelope::Reaction {
        target_message_id,
        emoji: emoji.to_owned(),
        remove,
    })
    .to_cbor()
    .map_err(|e| JsError::new(&format!("{e}")))
}

/// Encode a per-conversation disappearing-messages timer update for `0x03 CONTROL`.
#[wasm_bindgen]
pub fn encode_ephemeral_timer_control(expires_in_secs: Option<u32>) -> Result<Vec<u8>, JsError> {
    rtci_chat_protocol::envelope::ControlMessage::EphemeralTimerUpdate(
        rtci_chat_protocol::envelope::EphemeralTimerUpdate { expires_in_secs },
    )
    .to_cbor()
    .map_err(|e| JsError::new(&format!("{e}")))
}

#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DecodedControlJs {
    Reaction {
        target_message_id: String,
        emoji: String,
        remove: bool,
    },
    EphemeralTimer {
        expires_in_secs: Option<u32>,
    },
}

/// Decode a `0x03 CONTROL` body. Returns `null` for empty/unrecognized control payloads.
#[wasm_bindgen]
pub fn decode_control_body(bytes: &[u8]) -> Result<JsValue, JsError> {
    use rtci_chat_protocol::envelope::ControlMessage;
    let parsed = ControlMessage::from_cbor(bytes).map_err(|e| JsError::new(&format!("{e}")))?;
    let out = parsed.map(|msg| match msg {
        ControlMessage::Reaction(r) => DecodedControlJs::Reaction {
            target_message_id: hex::encode(r.target_message_id),
            emoji: r.emoji,
            remove: r.remove,
        },
        ControlMessage::EphemeralTimerUpdate(u) => DecodedControlJs::EphemeralTimer {
            expires_in_secs: u.expires_in_secs,
        },
    });
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Sealed-sender trial decrypt: try every committed session on the envelope.
///
/// A pending pairing is not tried here: the scanner's bootstrap envelope goes to
/// `pairing_respond`, which knows the peer it came from.
///
/// Returns `{ source_peer_id, source_hint, msg_type, plaintext_hex, timestamp, held,
/// released }` (see `envelope_decode`).
#[wasm_bindgen]
pub fn trial_decrypt(envelope_hex: &str) -> Result<JsValue, JsError> {
    let envelope_bytes =
        hex::decode(envelope_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;

    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let (peer_id, receipt) =
        trial_decrypt_in(&mut state, &envelope_bytes).map_err(|e| JsError::new(&e))?;
    serialize_trial_result(&peer_id, &receipt)
}

const NOT_INITIALIZED: &str = "not initialized — call initialize() first";

/// Body of [`trial_decrypt`]: `(sender, envelope)`. Errors are plain strings so this runs in
/// native tests (`JsError` exists only on wasm32).
fn trial_decrypt_in(
    state: &mut WasmState,
    envelope_bytes: &[u8],
) -> Result<
    (
        rtci_chat_protocol::address::PeerId,
        rtci_chat_core::envelope::EnvelopeReceipt,
    ),
    String,
> {
    let client = state.client.as_ref().ok_or(NOT_INITIALIZED)?;

    // A session that cannot authenticate the envelope is left exactly as it was
    // (RCP-002-MUST-041), so trying every session is safe. A post-quantum session that holds
    // the envelope for its epoch key (RCP-015 §6.3) has not authenticated it: another session
    // may be the one it belongs to, so the loop goes on and the hold counts only when no
    // session decrypts it (review L-5). The holding session drops its copy when the copy
    // fails to authenticate at its epoch.
    let now = clock_secs();
    let mut held_by = None;
    for pid in client.sessions().peer_ids() {
        match rtci_chat_core::envelope::receive_for_peer(
            client.sessions(),
            &pid,
            envelope_bytes,
            now,
        ) {
            Ok(rtci_chat_core::envelope::EnvelopeReceipt::Held) => {
                held_by.get_or_insert(pid);
            }
            Ok(receipt) => return Ok((pid, receipt)),
            Err(_) => {}
        }
    }
    if let Some(pid) = held_by {
        return Ok((pid, rtci_chat_core::envelope::EnvelopeReceipt::Held));
    }
    Err("no committed session decrypted the envelope".into())
}

fn serialize_trial_result(
    peer_id: &rtci_chat_protocol::address::PeerId,
    receipt: &rtci_chat_core::envelope::EnvelopeReceipt,
) -> Result<JsValue, JsError> {
    let mut out = DecodedJs::from_receipt(receipt);
    out.source_peer_id = Some(hex::encode(peer_id.0));
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// RCP-001 §10.5.1: the CHANNEL_BINDING (`msg_type` 0x14) body this side sends once its
/// data channel is open: the DTLS fingerprints of `local_sdp` (our local description) and
/// `remote_sdp` (the remote description we applied), CBOR-encoded. Throws when either
/// description has no fingerprint.
#[wasm_bindgen]
pub fn channel_binding_body(local_sdp: &str, remote_sdp: &str) -> Result<Vec<u8>, JsError> {
    rtci_chat_protocol::channel_binding::ChannelBinding::from_sdps(local_sdp, remote_sdp)
        .map(|b| b.encode())
        .map_err(|e| JsError::new(&e.to_string()))
}

/// RCP-001 §10.5.1: check the peer's CHANNEL_BINDING body against our view of the same
/// connection. `true` when it matches; `false` on a mismatch or a body that does not decode
/// (both mean: close the connection).
#[wasm_bindgen]
pub fn channel_binding_verify(body: &[u8], local_sdp: &str, remote_sdp: &str) -> bool {
    rtci_chat_protocol::channel_binding::ChannelBinding::decode(body)
        .and_then(|b| b.verify(local_sdp, remote_sdp))
        .is_ok()
}

/// RCP-002 §10: the 60-digit safety number of two PeerIds (hex), symmetric.
#[wasm_bindgen]
pub fn safety_number(peer_a_hex: &str, peer_b_hex: &str) -> Result<String, JsError> {
    let a = decode_32(peer_a_hex)?;
    let b = decode_32(peer_b_hex)?;
    Ok(rtci_chat_protocol::channel_binding::safety_number(&a, &b))
}

/// Check if a session exists for a peer.
#[wasm_bindgen]
pub fn has_session(peer_id_hex: &str) -> bool {
    let Ok(peer_id_bytes) = try_decode_32(peer_id_hex) else {
        return false;
    };
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .map(|c| c.has_session(&peer_id))
        .unwrap_or(false)
}

/// Get the number of active sessions.
#[wasm_bindgen]
pub fn session_count() -> u32 {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .client
        .as_ref()
        .map(|c| c.session_count() as u32)
        .unwrap_or(0)
}

/// Enumerate peer IDs (hex-encoded 32-byte) with an active session.
///
/// Used by the sealed-sender receive path: the outer relay frame no
/// longer carries `from`, so the PWA tries each candidate session until
/// one AEAD-decrypts the envelope (RCP-001-MUST-048).
#[wasm_bindgen]
pub fn list_session_peer_ids() -> JsValue {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let ids: Vec<String> = state
        .client
        .as_ref()
        .map(|c| {
            c.export_sessions()
                .into_iter()
                .map(|(pid, _data)| hex::encode(pid))
                .collect()
        })
        .unwrap_or_default();
    serde_wasm_bindgen::to_value(&ids).unwrap_or(JsValue::NULL)
}

/// Export all Double Ratchet sessions as a JSON string.
///
/// Returns `{"<peer_id_hex>": "<session_bytes_hex>", ...}` or empty string if no sessions.
#[wasm_bindgen]
pub fn export_sessions() -> Result<String, JsError> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let pairs = client.export_sessions();
    if pairs.is_empty() {
        return Ok(String::new());
    }

    let map: std::collections::HashMap<String, String> = pairs
        .into_iter()
        .map(|(pid, data)| (hex::encode(pid), hex::encode(data)))
        .collect();

    serde_json::to_string(&map).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Import sessions from a JSON string previously produced by `export_sessions`.
///
/// Returns the number of sessions restored.
#[wasm_bindgen]
pub fn import_sessions(json_data: &str) -> Result<u32, JsError> {
    if json_data.is_empty() {
        return Ok(0);
    }

    let map: std::collections::HashMap<String, String> =
        serde_json::from_str(json_data).map_err(|e| JsError::new(&format!("parse: {e}")))?;

    let mut pairs = Vec::with_capacity(map.len());
    for (pid_hex, data_hex) in &map {
        let pid = decode_32(pid_hex)?;
        let data = hex::decode(data_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
        pairs.push((pid, data));
    }

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let count = client
        .import_sessions(pairs)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(count as u32)
}

/// Export one Double Ratchet session (hex), or `undefined` without a session for the peer.
///
/// The same bytes as that peer's value in [`export_sessions`], so a client can store the one
/// session a message just changed instead of all of them. Secret key material: store it the
/// way the identity secret is stored.
#[wasm_bindgen]
pub fn export_session(peer_id_hex: &str) -> Option<String> {
    let peer_id = rtci_chat_protocol::address::PeerId(try_decode_32(peer_id_hex).ok()?);
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = state.client.as_ref()?.sessions().export_session(&peer_id)?;
    Some(hex::encode(&*bytes))
}

/// Import one session exported by [`export_session`] (or one value of [`export_sessions`]),
/// replacing any session held for the peer. Throws, changing nothing, when the data does not
/// parse.
#[wasm_bindgen]
pub fn import_session(peer_id_hex: &str, session_hex: &str) -> Result<(), JsError> {
    let peer_id = rtci_chat_protocol::address::PeerId(decode_32(peer_id_hex)?);
    let bytes = Zeroizing::new(
        hex::decode(session_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?,
    );
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;
    client
        .sessions()
        .import_session(peer_id, &bytes)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Remove the session with a peer (its keys are zeroized). Returns whether there was one.
#[wasm_bindgen]
pub fn remove_session(peer_id_hex: &str) -> bool {
    let Ok(peer_id_bytes) = try_decode_32(peer_id_hex) else {
        return false;
    };
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(client) = state.client.as_ref() else {
        return false;
    };
    let had = client.has_session(&peer_id);
    client.sessions().remove_session(&peer_id);
    had
}

// ── Call Management ─────────────────────────────────────────

/// Start an outgoing call to a peer. Returns the call_id as hex.
#[wasm_bindgen]
pub fn start_call(peer_id_hex: &str) -> Result<String, JsError> {
    let peer_id_bytes = decode_32(peer_id_hex)?;
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let call_id = state
        .call_manager
        .start_call(peer_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;
    Ok(hex::encode(call_id))
}

/// Answer an incoming call.
#[wasm_bindgen]
pub fn answer_call(call_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .answer(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Reject an incoming call.
#[wasm_bindgen]
pub fn reject_call(call_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .reject(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Hang up an active call.
#[wasm_bindgen]
pub fn hangup_call(call_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .hangup(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Get the state of a call. Returns one of:
/// "idle", "offering", "ringing", "active", "ended", "rejected", or "unknown".
#[wasm_bindgen]
pub fn get_call_state(call_id_hex: &str) -> Result<String, JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let call_state = state.call_manager.get_state(&call_id);
    let name = match call_state {
        Some(s) => format!("{:?}", s).to_lowercase(),
        None => "unknown".to_string(),
    };
    Ok(name)
}

// ── Screen Sharing ─────────────────────────────────────────

/// Start screen sharing on an active 1:1 call (pauses camera).
#[wasm_bindgen]
pub fn start_screen_share(call_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .start_screen_share(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Stop screen sharing on an active 1:1 call (resumes camera).
#[wasm_bindgen]
pub fn stop_screen_share(call_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .stop_screen_share(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Check if local user is screen sharing on a call.
#[wasm_bindgen]
pub fn is_screen_sharing(call_id_hex: &str) -> Result<bool, JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .is_screen_sharing(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Check if the remote peer is screen sharing on a call.
#[wasm_bindgen]
pub fn is_peer_screen_sharing(call_id_hex: &str) -> Result<bool, JsError> {
    let call_id = decode_16(call_id_hex)?;
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .call_manager
        .is_peer_screen_sharing(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

// ── File Transfer ───────────────────────────────────────────

/// Create a new outgoing file transfer. Returns the file_id as hex.
#[wasm_bindgen]
pub fn create_file_transfer(
    data: &[u8],
    filename: &str,
    mime_type: Option<String>,
) -> Result<String, JsError> {
    let sender = FileTransferSender::new(data.to_vec(), filename.to_string(), mime_type);
    let file_id_hex = hex::encode(sender.offer.file_id);
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.file_senders.insert(file_id_hex.clone(), sender);
    Ok(file_id_hex)
}

/// Get the file offer for an outgoing transfer.
/// Returns `{ file_id, file_name, file_size, chunk_size, total_chunks }`.
#[wasm_bindgen]
pub fn get_file_offer(file_id_hex: &str) -> Result<JsValue, JsError> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let sender = state
        .file_senders
        .get(file_id_hex)
        .ok_or_else(|| JsError::new("file transfer not found"))?;

    #[derive(serde::Serialize)]
    struct OfferJs {
        file_id: String,
        file_name: String,
        file_size: u64,
        chunk_size: u32,
        total_chunks: u32,
    }

    let offer = &sender.offer;
    let result = OfferJs {
        file_id: hex::encode(offer.file_id),
        file_name: offer.file_name.clone(),
        file_size: offer.file_size,
        chunk_size: offer.chunk_size,
        total_chunks: offer.total_chunks(),
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Get the next chunk from an outgoing file transfer.
/// Returns `{ chunk_index, data_hex, is_last }` or null if all chunks are sent.
#[wasm_bindgen]
pub fn get_next_chunk(file_id_hex: &str) -> Result<JsValue, JsError> {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let sender = state
        .file_senders
        .get_mut(file_id_hex)
        .ok_or_else(|| JsError::new("file transfer not found"))?;

    match sender.next() {
        Some((header, data)) => {
            #[derive(serde::Serialize)]
            struct ChunkJs {
                chunk_index: u32,
                data_hex: String,
                is_last: bool,
            }
            let result = ChunkJs {
                chunk_index: header.chunk_index,
                data_hex: hex::encode(&data),
                is_last: header.is_last,
            };
            serde_wasm_bindgen::to_value(&result)
                .map_err(|e| JsError::new(&format!("serialize: {e}")))
        }
        None => Ok(JsValue::NULL),
    }
}

/// Register an incoming file transfer from a received offer.
#[wasm_bindgen]
pub fn receive_file_offer(
    file_id_hex: &str,
    file_name: &str,
    file_size: u64,
    chunk_size: u32,
    sha256_hex: &str,
) -> Result<(), JsError> {
    let file_id = decode_16(file_id_hex)?;
    let sha256 = decode_32(sha256_hex)?;

    let offer = FileOffer {
        file_id,
        file_name: file_name.to_string(),
        file_size,
        chunk_size,
        sha256,
        mime_type: None,
    };

    let receiver = FileTransferReceiver::new(offer).map_err(|e| JsError::new(&e.to_string()))?;
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state
        .file_receivers
        .insert(file_id_hex.to_string(), receiver);
    Ok(())
}

/// Receive a chunk for an incoming file transfer. Returns true if this was the last chunk.
#[wasm_bindgen]
pub fn receive_chunk(
    file_id_hex: &str,
    chunk_index: u32,
    data: &[u8],
    is_last: bool,
) -> Result<bool, JsError> {
    let file_id = decode_16(file_id_hex)?;

    let header = rtci_chat_protocol::file::FileChunkHeader {
        file_id,
        chunk_index,
        chunk_size: data.len() as u16,
        is_last,
    };

    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let receiver = state
        .file_receivers
        .get_mut(file_id_hex)
        .ok_or_else(|| JsError::new("file transfer not found"))?;

    receiver
        .receive_chunk(&header, data.to_vec())
        .map_err(|e| JsError::new(&format!("{e}")))
}

/// Reassemble a completed file transfer and return the raw bytes.
#[wasm_bindgen]
pub fn assemble_file(file_id_hex: &str) -> Result<Vec<u8>, JsError> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let receiver = state
        .file_receivers
        .get(file_id_hex)
        .ok_or_else(|| JsError::new("file transfer not found"))?;

    receiver
        .assemble()
        .map_err(|e| JsError::new(&format!("{e}")))
}

// ── Group Management ───────────────────────────────────────

/// Create a new group. Returns the group_id as hex.
///
/// The caller becomes the admin. `now_secs` is the current Unix timestamp.
#[wasm_bindgen]
pub fn create_group(name: &str, now_secs: u64) -> Result<String, JsError> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let peer_id = client.peer_id();
    let (group_id, _dist) = client
        .group_manager()
        .create_group(name.to_string(), peer_id, now_secs)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(hex::encode(group_id.0))
}

/// Join an existing group.
#[wasm_bindgen]
pub fn join_group(
    group_id_hex: &str,
    name: &str,
    creator_peer_id_hex: &str,
    created_at: u64,
) -> Result<(), JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let creator_bytes = decode_32(creator_peer_id_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);
    let creator_peer_id = rtci_chat_protocol::address::PeerId(creator_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let our_peer_id = client.peer_id();

    // Build metadata with creator as admin and us as member
    let metadata = rtci_chat_protocol::group::GroupMetadataPayload {
        group_id,
        version: 1,
        name: name.to_string(),
        members: vec![
            rtci_chat_protocol::group::GroupMember {
                peer_id: creator_peer_id,
                role: rtci_chat_protocol::group::GroupRole::Admin,
                joined_at: created_at,
            },
            rtci_chat_protocol::group::GroupMember {
                peer_id: our_peer_id,
                role: rtci_chat_protocol::group::GroupRole::Member,
                joined_at: created_at,
            },
        ],
        created_by: creator_peer_id,
        created_at,
        max_members: rtci_chat_protocol::group::MAX_GROUP_MEMBERS,
    };

    client
        .group_manager()
        .join_group(group_id, metadata, our_peer_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Leave a group.
#[wasm_bindgen]
pub fn leave_group(group_id_hex: &str) -> Result<(), JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_manager()
        .leave_group(&group_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Get the members of a group. Returns a JSON array of `{peer_id, role, joined_at}`.
#[wasm_bindgen]
pub fn get_group_members(group_id_hex: &str) -> Result<JsValue, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let members = client
        .group_manager()
        .get_members(&group_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    #[derive(serde::Serialize)]
    struct MemberJs {
        peer_id: String,
        role: String,
        joined_at: u64,
    }

    let result: Vec<MemberJs> = members
        .iter()
        .map(|m| MemberJs {
            peer_id: hex::encode(m.peer_id.0),
            role: format!("{:?}", m.role).to_lowercase(),
            joined_at: m.joined_at,
        })
        .collect();

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Add a member to a group (admin only).
#[wasm_bindgen]
pub fn add_group_member(
    group_id_hex: &str,
    peer_id_hex: &str,
    now_secs: u64,
) -> Result<(), JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let peer_id_bytes = decode_32(peer_id_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);
    let new_member = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let admin_peer_id = client.peer_id();

    client
        .group_manager()
        .add_member(&group_id, &admin_peer_id, new_member, now_secs)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Remove a member from a group (admin only). Rotates sender key.
#[wasm_bindgen]
pub fn remove_group_member(
    group_id_hex: &str,
    peer_id_hex: &str,
    now_secs: u64,
) -> Result<(), JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let peer_id_bytes = decode_32(peer_id_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);
    let target = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let admin_peer_id = client.peer_id();

    client
        .group_manager()
        .remove_member(&group_id, &admin_peer_id, &target, now_secs)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

// ── Group Text ─────────────────────────────────────────────

/// Encrypt a text message for a group using sender keys.
///
/// Returns `{ chain_index, ciphertext_hex, signature_hex }`.
#[wasm_bindgen]
pub fn send_group_text(group_id_hex: &str, plaintext: &str) -> Result<JsValue, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let (_peer_id, msg) = client
        .group_manager()
        .encrypt_group_text(&group_id, plaintext.as_bytes())
        .map_err(|e| JsError::new(&format!("{e}")))?;

    #[derive(serde::Serialize)]
    struct GroupTextResult {
        chain_index: u32,
        ciphertext_hex: String,
        signature_hex: String,
    }

    let result = GroupTextResult {
        chain_index: msg.chain_index,
        ciphertext_hex: hex::encode(&msg.ciphertext),
        signature_hex: hex::encode(&msg.signature),
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Decrypt a group text message from another member.
///
/// Returns the plaintext string.
#[wasm_bindgen]
pub fn recv_group_text(
    group_id_hex: &str,
    sender_peer_id_hex: &str,
    chain_index: u32,
    ciphertext_hex: &str,
    alg: u8,
    signature_hex: &str,
) -> Result<String, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let sender_bytes = decode_32(sender_peer_id_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);
    let sender_peer_id = rtci_chat_protocol::address::PeerId(sender_bytes);

    let ciphertext =
        hex::decode(ciphertext_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    let signature =
        hex::decode(signature_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;

    let msg = rtci_chat_crypto::sender_key::SenderKeyMessage {
        chain_index,
        ciphertext,
        alg,
        signature,
    };

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let plaintext = client
        .group_manager()
        .decrypt_group_text(&group_id, &sender_peer_id, &msg)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    String::from_utf8(plaintext).map_err(|e| JsError::new(&format!("invalid UTF-8: {e}")))
}

/// Process a sender key distribution from another group member.
///
/// This must be called before decrypting messages from that member.
#[wasm_bindgen]
pub fn process_sender_key(
    group_id_hex: &str,
    sender_peer_id_hex: &str,
    chain_key_hex: &str,
    chain_index: u32,
    alg: u8,
    signing_public_key_hex: &str,
) -> Result<(), JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let sender_bytes = decode_32(sender_peer_id_hex)?;
    let chain_key = decode_32(chain_key_hex)?;
    let signing_public_key = decode_32(signing_public_key_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);
    let sender_peer_id = rtci_chat_protocol::address::PeerId(sender_bytes);

    let dist = rtci_chat_crypto::sender_key::SenderKeyDistribution {
        sender_peer_id: sender_bytes,
        chain_key,
        chain_index,
        alg,
        signing_public_key,
    };

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_manager()
        .process_sender_key_distribution(&group_id, sender_peer_id, &dist)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Get our sender key distribution for a group.
///
/// Returns `{ chain_key_hex, chain_index, signing_public_key_hex }`.
#[wasm_bindgen]
pub fn get_sender_key_distribution(group_id_hex: &str) -> Result<JsValue, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let dist = client
        .group_manager()
        .get_our_distribution(&group_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    #[derive(serde::Serialize)]
    struct DistJs {
        chain_key_hex: String,
        chain_index: u32,
        alg: u8,
        signing_public_key_hex: String,
    }

    let result = DistJs {
        chain_key_hex: hex::encode(dist.chain_key),
        chain_index: dist.chain_index,
        alg: dist.alg,
        signing_public_key_hex: hex::encode(dist.signing_public_key),
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

// ── Group Calls ────────────────────────────────────────────

/// Start a new group call. Returns the call_id as hex.
#[wasm_bindgen]
pub fn start_group_call(group_id_hex: &str) -> Result<String, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let our_peer_id = client.peer_id();

    let call_id = client
        .group_call_manager()
        .start_call(group_id, our_peer_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(hex::encode(call_id))
}

/// Join an existing group call.
#[wasm_bindgen]
pub fn join_group_call(call_id_hex: &str, peer_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let peer_id_bytes = decode_32(peer_id_hex)?;
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_call_manager()
        .join_call(&call_id, peer_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Leave an existing group call.
#[wasm_bindgen]
pub fn leave_group_call(call_id_hex: &str, peer_id_hex: &str) -> Result<(), JsError> {
    let call_id = decode_16(call_id_hex)?;
    let peer_id_bytes = decode_32(peer_id_hex)?;
    let peer_id = rtci_chat_protocol::address::PeerId(peer_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_call_manager()
        .leave_call(&call_id, &peer_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(())
}

/// Get participants in a group call. Returns a JSON array of peer_id hex strings.
#[wasm_bindgen]
pub fn get_group_call_participants(call_id_hex: &str) -> Result<JsValue, JsError> {
    let call_id = decode_16(call_id_hex)?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let participants = client
        .group_call_manager()
        .get_participants(&call_id)
        .map_err(|e| JsError::new(&format!("{e}")))?;

    let result: Vec<String> = participants.iter().map(|p| hex::encode(p.0)).collect();

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Get the state of a group call. Returns "idle", "active", or "ended".
#[wasm_bindgen]
pub fn get_group_call_state(call_id_hex: &str) -> Result<String, JsError> {
    let call_id = decode_16(call_id_hex)?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let call_state = client.group_call_manager().get_state(&call_id);
    let name = match call_state {
        Some(s) => format!("{:?}", s).to_lowercase(),
        None => "unknown".to_string(),
    };
    Ok(name)
}

// ── Group File Transfer ────────────────────────────────────

/// Create a new group file transfer. Returns `{ file_id_hex, total_chunks, file_size }`.
#[wasm_bindgen]
pub fn create_group_file_transfer(
    group_id_hex: &str,
    data: &[u8],
    filename: &str,
) -> Result<JsValue, JsError> {
    let group_id_bytes = decode_32(group_id_hex)?;
    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    let (file_id, offer) =
        client
            .group_file_manager()
            .create_send(group_id, filename.to_string(), data.to_vec());

    #[derive(serde::Serialize)]
    struct CreateResult {
        file_id_hex: String,
        total_chunks: u32,
        file_size: u64,
    }

    let result = CreateResult {
        file_id_hex: hex::encode(file_id),
        total_chunks: offer.offer.total_chunks(),
        file_size: offer.offer.file_size,
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Get the next chunk from an outgoing group file transfer.
///
/// Returns `{ chunk_index, data_hex }` or null if all chunks are sent.
#[wasm_bindgen]
pub fn get_group_file_next_chunk(file_id_hex: &str) -> Result<JsValue, JsError> {
    let file_id = decode_16(file_id_hex)?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    match client.group_file_manager().get_next_chunk(&file_id) {
        Some(chunk) => {
            #[derive(serde::Serialize)]
            struct ChunkJs {
                chunk_index: u32,
                data_hex: String,
            }
            let result = ChunkJs {
                chunk_index: chunk.chunk_index,
                data_hex: hex::encode(&chunk.data),
            };
            serde_wasm_bindgen::to_value(&result)
                .map_err(|e| JsError::new(&format!("serialize: {e}")))
        }
        None => Ok(JsValue::NULL),
    }
}

/// Register an incoming group file transfer from a received offer.
#[wasm_bindgen]
pub fn receive_group_file_offer(
    file_id_hex: &str,
    group_id_hex: &str,
    file_name: &str,
    file_size: u64,
    chunk_size: u32,
    sha256_hex: &str,
) -> Result<(), JsError> {
    let file_id = decode_16(file_id_hex)?;
    let group_id_bytes = decode_32(group_id_hex)?;
    let sha256 = decode_32(sha256_hex)?;

    let group_id = rtci_chat_protocol::group::GroupId(group_id_bytes);

    let offer = rtci_chat_protocol::group::GroupFileOffer {
        group_id,
        offer: rtci_chat_protocol::file::FileOffer {
            file_id,
            file_name: file_name.to_string(),
            file_size,
            chunk_size,
            sha256,
            mime_type: None,
        },
    };

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_file_manager()
        .receive_offer(&offer)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(())
}

/// Receive a chunk for an incoming group file transfer. Returns true if complete.
#[wasm_bindgen]
pub fn receive_group_file_chunk(
    file_id_hex: &str,
    chunk_index: u32,
    data: &[u8],
) -> Result<bool, JsError> {
    let file_id = decode_16(file_id_hex)?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_file_manager()
        .receive_chunk(&file_id, chunk_index, data.to_vec())
        .map_err(|e| JsError::new(&format!("{e}")))?;

    Ok(client.group_file_manager().is_recv_complete(&file_id))
}

/// Reassemble a completed group file transfer and return the raw bytes.
#[wasm_bindgen]
pub fn assemble_group_file(file_id_hex: &str) -> Result<Vec<u8>, JsError> {
    let file_id = decode_16(file_id_hex)?;

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let client = state
        .client
        .as_ref()
        .ok_or_else(|| JsError::new("not initialized"))?;

    client
        .group_file_manager()
        .assemble_file(&file_id)
        .map_err(|e| JsError::new(&format!("{e}")))
}

// ── Decoy Mode / Unlock Code ────────────────────────────────

/// Set an unlock code. The code is SHA-256 hashed before storage.
#[wasm_bindgen]
pub fn set_unlock_code(code: &str) -> Result<(), JsError> {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();

    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.unlock_code_hash = Some(hash);
    Ok(())
}

/// Verify an unlock code using constant-time comparison.
#[wasm_bindgen]
pub fn verify_unlock_code(code: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();

    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    match &state.unlock_code_hash {
        Some(stored) => stored.ct_eq(&hash).into(),
        None => false,
    }
}

/// Check if an unlock code has been set (decoy mode is enabled).
#[wasm_bindgen]
pub fn is_decoy_enabled() -> bool {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.unlock_code_hash.is_some()
}

/// Enter decoy mode — the app should switch to a fake UI.
#[wasm_bindgen]
pub fn enter_decoy_mode() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.decoy_active = true;
}

// ── Bootstrap ───────────────────────────────────────────────

// The pairing itself (codes, the handshake, the SAS) is in [`pairing`]; here is only the
// presenter's pending half of a code, so that a code on screen survives a page reload.

/// Version byte of the [`export_pending_bootstrap`] blob.
const PENDING_BOOTSTRAP_V1: u8 = 0x01;

/// Export the pending pairing made by [`pairing::pairing_create_code`] (hex), or `undefined` when
/// there is none, so a pairing code that is on screen survives a page reload.
///
/// The blob is `0x01 || seed(32) || ratchet_secret(32)`: **secret key material**. Whoever
/// reads it can complete the pairing in the presenter's place and read the session that
/// comes out of it. Store it only the way the identity secret is stored (encrypted at rest),
/// and delete the stored copy once the pairing completed or was cancelled.
#[wasm_bindgen]
pub fn export_pending_bootstrap() -> Option<String> {
    let state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let pending = state.pending_bootstrap.as_ref()?;
    let mut blob = Zeroizing::new(Vec::with_capacity(65));
    blob.push(PENDING_BOOTSTRAP_V1);
    blob.extend_from_slice(&pending.seed);
    blob.extend_from_slice(&pending.ratchet_secret);
    Some(hex::encode(&*blob))
}

/// Restore a pending pairing exported by [`export_pending_bootstrap`], replacing any pending
/// one. The pairing code shown before the reload is valid again: it is the caller's job to
/// show the same code (the QR payload itself is not part of the blob). Throws, changing
/// nothing, when the blob is not a version-1 export.
#[wasm_bindgen]
pub fn import_pending_bootstrap(blob_hex: &str) -> Result<(), JsError> {
    let blob = Zeroizing::new(
        hex::decode(blob_hex).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?,
    );
    if blob.len() != 65 || blob[0] != PENDING_BOOTSTRAP_V1 {
        return Err(JsError::new("not a pending-bootstrap export"));
    }
    let mut pending = PendingBootstrap {
        seed: [0u8; 32],
        ratchet_secret: [0u8; 32],
    };
    pending.seed.copy_from_slice(&blob[1..33]);
    pending.ratchet_secret.copy_from_slice(&blob[33..65]);
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.pending_bootstrap = Some(pending);
    Ok(())
}

/// Forget the pending pairing (its seed and ratchet secret are zeroized): the pairing code
/// shown for it stops working.
#[wasm_bindgen]
pub fn clear_pending_bootstrap() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.pending_bootstrap = None;
}

// ── Federation / Directory Verification ────────────────────

/// Verify a CBOR-encoded SignedDirectory against hardcoded authority pubkeys.
/// Returns a JSON object with `{ valid: true, relay_count: N, timestamp: T }` on success,
/// or throws on deserialization/verification error.
#[wasm_bindgen]
pub fn verify_directory(cbor_bytes: &[u8]) -> Result<JsValue, JsError> {
    let dir: federation::SignedDirectory = ciborium::from_reader(cbor_bytes)
        .map_err(|e| JsError::new(&format!("CBOR decode failed: {e}")))?;

    let valid = dir
        .verify(federation::AUTHORITY_PUBKEYS)
        .map_err(|e| JsError::new(&format!("verification error: {e}")))?;

    #[derive(serde::Serialize)]
    struct DirectoryResult {
        valid: bool,
        relay_count: usize,
        timestamp: u64,
    }

    let result = DirectoryResult {
        valid,
        relay_count: dir.descriptors.len(),
        timestamp: dir.timestamp,
    };

    serde_wasm_bindgen::to_value(&result).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Verify a single CBOR-encoded EndorsedDescriptor meets the authority threshold.
/// `now_secs` is the current Unix timestamp (use `Date.now() / 1000` in JS).
/// Returns true if enough valid authority endorsements exist.
#[wasm_bindgen]
pub fn verify_endorsed_descriptor(cbor_bytes: &[u8], now_secs: u64) -> Result<bool, JsError> {
    let desc: federation::EndorsedDescriptor = ciborium::from_reader(cbor_bytes)
        .map_err(|e| JsError::new(&format!("CBOR decode failed: {e}")))?;

    desc.verify_threshold(
        federation::AUTHORITY_PUBKEYS,
        federation::AUTHORITY_THRESHOLD,
        now_secs,
    )
    .map_err(|e| JsError::new(&format!("verification error: {e}")))
}

/// Get the network identity as a hex string.
/// network_id = SHA-256(sorted authority pubkeys).
#[wasm_bindgen]
pub fn get_network_id() -> String {
    hex::encode(federation::network_id())
}

/// Get authority public keys as a JSON array of hex strings.
#[wasm_bindgen]
pub fn get_authority_pubkeys() -> JsValue {
    let keys: Vec<String> = federation::AUTHORITY_PUBKEYS
        .iter()
        .map(hex::encode)
        .collect();
    serde_wasm_bindgen::to_value(&keys).unwrap_or(JsValue::NULL)
}

/// Get the authority endorsement threshold.
#[wasm_bindgen]
pub fn get_authority_threshold() -> usize {
    federation::AUTHORITY_THRESHOLD
}

/// The bytes an authority signs to endorse a relay descriptor
/// (RCP-008-MUST-002), as hex: the label `RCP-008-endorsement-v1`, then the
/// deterministic CBOR of `{alg, authority_pubkey, descriptor}`, where
/// `descriptor` is the descriptor's deterministic CBOR, the relay's own
/// signature included.
///
/// `descriptor` is an object with the descriptor's fields: `peer_id`,
/// `identity_key`, `x25519_key` and `signature` as hex strings, `addr` as
/// `"ip:port"`, `next_pubkey` as a hex string or null, and the numeric
/// fields (`alg` among them) as numbers. `endorsement_alg` and
/// `authority_pubkey_hex` are the endorsement's own `alg` and key. Pair the
/// result with [`verify_authority_signature`].
#[wasm_bindgen]
pub fn descriptor_endorsement_message(
    descriptor: JsValue,
    endorsement_alg: u8,
    authority_pubkey_hex: &str,
) -> Result<String, JsError> {
    #[derive(serde::Deserialize)]
    struct Fields {
        peer_id: String,
        alg: u8,
        identity_key: String,
        x25519_key: String,
        addr: String,
        bandwidth_class: u8,
        uptime_secs: u64,
        timestamp: u64,
        signature: String,
        bandwidth_estimate: u64,
        next_pubkey: Option<String>,
    }
    fn bytes<const N: usize>(name: &str, hex_str: &str) -> Result<[u8; N], JsError> {
        hex::decode(hex_str)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| JsError::new(&format!("{name} must be {N} bytes of hex")))
    }
    let f: Fields = serde_wasm_bindgen::from_value(descriptor)
        .map_err(|e| JsError::new(&format!("invalid descriptor: {e}")))?;
    let descriptor = federation::RelayDescriptor {
        peer_id: rtci_chat_protocol::address::PeerId(bytes("peer_id", &f.peer_id)?),
        alg: f.alg,
        identity_key: bytes("identity_key", &f.identity_key)?,
        x25519_key: bytes("x25519_key", &f.x25519_key)?,
        addr: f
            .addr
            .parse()
            .map_err(|_| JsError::new("addr must be ip:port"))?,
        bandwidth_class: f.bandwidth_class,
        uptime_secs: f.uptime_secs,
        timestamp: f.timestamp,
        signature: bytes("signature", &f.signature)?,
        bandwidth_estimate: f.bandwidth_estimate,
        next_pubkey: f
            .next_pubkey
            .as_deref()
            .map(|k| bytes("next_pubkey", k))
            .transpose()?,
    };
    let authority_pubkey: [u8; 32] = bytes("authority_pubkey", authority_pubkey_hex)?;
    Ok(hex::encode(
        rtci_chat_protocol::federation::endorsement_signing_input(
            endorsement_alg,
            &authority_pubkey,
            &descriptor.descriptor_cbor(),
        ),
    ))
}

/// Verify a raw Ed25519 signature against an authority public key.
///
/// Used by the PWA H12 multi-relay directory-verification path so the
/// client can check each returned relay descriptor's endorsement against
/// the baked-in `AUTHORITY_PUBKEYS` set without having to round-trip a
/// full CBOR blob for every entry.
///
/// - `pubkey_hex`: 64-char hex (32 bytes) Ed25519 pubkey.
/// - `msg_hex`: hex-encoded message bytes that were signed.
/// - `sig_hex`: 128-char hex (64 bytes) signature.
///
/// Returns `true` iff the pubkey is in the authority set AND the
/// signature verifies. Never throws — all failures return `false` so
/// the caller can drop invalid descriptors silently (matches the
/// "silently drop unsigned / insufficiently-signed" RCP-008 rule).
#[wasm_bindgen]
pub fn verify_authority_signature(pubkey_hex: &str, msg_hex: &str, sig_hex: &str) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let Ok(pubkey_bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    if pubkey_bytes.len() != 32 {
        return false;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pubkey_bytes);

    // Authority-set membership check — constant-time comparison against each
    // baked-in key. This is the part that makes the function "authority" vs
    // "plain" Ed25519 verify.
    if !federation::AUTHORITY_PUBKEYS.iter().any(|k| k == &pk) {
        return false;
    }

    let Ok(msg_bytes) = hex::decode(msg_hex) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 64 {
        return false;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);

    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&msg_bytes, &sig).is_ok()
}

/// Plain Ed25519 signature verify — no authority-set membership check.
///
/// Used by the H12 Phase 2 PWA peer-lookup cache: presence / lookup
/// responses are signed by arbitrary home-relay identity keys, which are
/// authority-verified upstream via the `/directory` path. Once the PWA
/// has bound a home relay's pubkey through that path, it verifies each
/// presence signature against that pubkey directly — not against the
/// baked-in authority set.
///
/// - `pubkey_hex`: 64-char hex (32 bytes) Ed25519 pubkey.
/// - `msg_hex`: hex-encoded message bytes that were signed.
/// - `sig_hex`: 128-char hex (64 bytes) signature.
///
/// Returns `true` iff the signature verifies under the pubkey. Never
/// throws — all failures return `false` so the caller can drop invalid
/// answers silently.
#[wasm_bindgen]
pub fn verify_ed25519_signature(pubkey_hex: &str, msg_hex: &str, sig_hex: &str) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let Ok(pubkey_bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    if pubkey_bytes.len() != 32 {
        return false;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pubkey_bytes);

    let Ok(msg_bytes) = hex::decode(msg_hex) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 64 {
        return false;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);

    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(&msg_bytes, &sig).is_ok()
}

/// Emergency: wipe all state from memory.
#[wasm_bindgen]
pub fn panic_wipe() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.client = None;
    state.file_senders.clear();
    state.file_receivers.clear();
    if let Some(ref mut hash) = state.unlock_code_hash {
        hash.zeroize();
    }
    state.unlock_code_hash = None;
    state.decoy_active = false;
    state.pending_bootstrap = None; // Drop impl zeroizes seed + ratchet_secret
    state.pairings.clear();
    // call_manager doesn't have a clear method, but dropping calls is fine
    // The CallManager is behind a Mutex internally; we replace it.
    // Note: we can't easily replace it due to LazyLock, so we prune finished calls.
    state.call_manager.prune_finished();
    mls::wipe_mls_state();
}

/// Argon2id (RFC 9106, version 0x13): stretch a passphrase into `len` bytes of key. The web
/// app's passphrase lock and backup files use it (`docs/web-port/backup.md`); the result is
/// secret and is the caller's to wipe. Throws on parameters out of range
/// (`rtci_chat_crypto::kdf::argon2id`).
#[wasm_bindgen]
pub fn argon2id(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    len: u32,
) -> Result<Vec<u8>, JsError> {
    rtci_chat_crypto::kdf::argon2id(passphrase, salt, memory_kib, passes, lanes, len as usize)
        .map(|key| key.to_vec())
        .map_err(|_| JsError::new("argon2id: parameters out of range"))
}

/// Get the RTCI Chat version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// ── Helpers ─────────────────────────────────────────────────

fn decode_32(hex_str: &str) -> Result<[u8; 32], JsError> {
    let bytes = hex::decode(hex_str).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(JsError::new("expected 32 bytes"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_16(hex_str: &str) -> Result<[u8; 16], JsError> {
    let bytes = hex::decode(hex_str).map_err(|e| JsError::new(&format!("invalid hex: {e}")))?;
    if bytes.len() != 16 {
        return Err(JsError::new("expected 16 bytes"));
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Non-JsError version for functions that return bool.
fn try_decode_32(hex_str: &str) -> Result<[u8; 32], ()> {
    let bytes = hex::decode(hex_str).map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

// ── WebRTC Privacy Config ──────────────────────────────────

/// Returns a JSON string with privacy-safe WebRTC configuration.
/// When `privacy_mode` is true, only relay candidates are permitted.
#[wasm_bindgen]
pub fn get_webrtc_privacy_config(privacy_mode: bool) -> String {
    if privacy_mode {
        r#"{"iceTransportPolicy":"relay"}"#.to_string()
    } else {
        r#"{"iceTransportPolicy":"all"}"#.to_string()
    }
}

// ── Bridge Address Exports ───────────────────────────────────

/// Parse a bridge address from QR/text format.
/// Returns JSON: {"host":"...", "port":N, "front_domain":"...", "fingerprint":"...", "ws_url":"...", "http_url":"..."}
#[wasm_bindgen]
pub fn parse_bridge_address(bridge_str: &str) -> Result<String, JsValue> {
    use rtci_chat_protocol::BridgeAddress;
    let addr =
        BridgeAddress::from_qr_string(bridge_str).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let json = serde_json::json!({
        "host": addr.host,
        "port": addr.port,
        "front_domain": addr.front_domain,
        "fingerprint": addr.fingerprint.map(hex::encode),
        "ws_url": addr.ws_url(),
        "http_url": addr.http_url(),
    });
    Ok(json.to_string())
}

/// Create a bridge address string for QR encoding.
#[wasm_bindgen]
pub fn create_bridge_address(
    host: &str,
    port: u16,
    front_domain: Option<String>,
    fingerprint: Option<String>,
) -> Result<String, JsValue> {
    use rtci_chat_protocol::BridgeAddress;
    let mut addr = BridgeAddress::new(host.to_string(), port);
    if let Some(fd) = front_domain {
        addr = addr.with_front_domain(fd);
    }
    if let Some(fp_hex) = fingerprint {
        let fp_bytes: [u8; 32] = hex::decode(&fp_hex)
            .map_err(|e| JsValue::from_str(&e.to_string()))?
            .try_into()
            .map_err(|_| JsValue::from_str("fingerprint must be 32 bytes"))?;
        addr = addr.with_fingerprint(fp_bytes);
    }
    Ok(addr.to_qr_string())
}

// ── H9 Privacy Pass token client bindings ──────────────────────
//
// These expose the *client* side of the VOPRF issuance / finalize flow from
// `voprf = "0.5"` using the `Ristretto255` ciphersuite (RFC 9497 §4.1
// "ristretto255-SHA512"). The relay issuer side lives in
// `rtci-chat-relay::tokens`; both ends must agree on the ciphersuite — see
// commit 1 of H9.
//
// The per-token client state is two 32-byte values:
//   * `blind`  — the VOPRF blinding scalar (secret; zeroized on drop)
//   * `nonce`  — the VOPRF input the client drew (RFC 9578 Privacy Pass nonce)
//
// `token_prepare_blind` hands back an opaque CBOR-encoded handle carrying
// those two arrays for every token requested, plus the list of blinded
// elements to ship to the relay's `/tokens/issue` endpoint. Once the relay
// returns evaluated elements, `token_unblind` consumes the handle, runs
// `OprfClient::finalize` per entry, and returns CBOR-encoded `Token`
// structs (hex) ready to spend as the `token` field of an outer relay frame.

/// VOPRF ciphersuite pinned to the relay's choice.
///
/// The on-wire label is `"ristretto255-SHA512"` — same string the relay
/// emits in its `TokenIssueResponse.ciphersuite`.
type WasmSuite = voprf::Ristretto255;

/// CBOR handle produced by [`token_prepare_blind`], consumed by
/// [`token_unblind`]. Each index `i` in the response evaluated list maps
/// 1-1 with `blinds[i]` + `nonces[i]` here.
#[derive(serde::Serialize, serde::Deserialize)]
struct TokenBlindHandle {
    /// Per-token 32-byte blinding scalar (compressed Ristretto255 scalar).
    /// Secret: zeroized when the Rust representation drops. Caller MUST
    /// drop the JS handle hex as soon as `token_unblind` consumes it.
    blinds: Vec<serde_bytes::ByteBuf>,
    /// Per-token 32-byte Privacy Pass nonce (the VOPRF input). Not secret.
    nonces: Vec<serde_bytes::ByteBuf>,
}

/// The CBOR `Token` wire format — matches `rtci_chat_relay::tokens::Token`
/// byte-for-byte. Relay verification goes through `parse_outer_token` which
/// CBOR-decodes this exact shape.
#[derive(serde::Serialize)]
struct WasmToken {
    epoch_id: serde_bytes::ByteBuf,
    nonce: serde_bytes::ByteBuf,
    evaluation: serde_bytes::ByteBuf,
}

#[derive(serde::Serialize)]
struct TokenPrepareResult {
    /// Hex-encoded CBOR [`TokenBlindHandle`]. Carries secret blinding
    /// scalars — treat as one-shot material; discard after `token_unblind`.
    handle_hex: String,
    /// Hex-encoded serialized `BlindedElement`s (32 bytes each for
    /// Ristretto255). Feed this list directly into the relay's
    /// `/tokens/issue` request body (`blinded_bytes_list` field).
    blinded_bytes_hex_list: Vec<String>,
}

/// Prepare `count` blinded VOPRF nonces plus client-side secret state.
///
/// Returns `{ handle_hex, blinded_bytes_hex_list }`:
///
/// * `handle_hex` — a hex-encoded CBOR struct carrying the per-token
///   blinding scalars (secret) and nonces (not secret). Pass it back into
///   [`token_unblind`] together with the relay's evaluated list.
/// * `blinded_bytes_hex_list` — the `BlindedElement` bytes to send to the
///   relay (one per requested token).
///
/// # Caller responsibility
///
/// The blinding scalars inside the handle are secret VOPRF material. The
/// Rust-side buffer is zeroized when the handle is consumed by
/// [`token_unblind`]. The JS caller MUST drop every reference to the
/// returned `handle_hex` string as soon as `token_unblind` consumes it —
/// JS strings are not zeroizable.
#[wasm_bindgen]
pub fn token_prepare_blind(count: u32) -> Result<JsValue, JsError> {
    use rand::RngCore;
    use voprf::OprfClient;

    if count == 0 {
        return Err(JsError::new("count must be > 0"));
    }
    if count > 16_384 {
        // Sanity cap: the relay budget is 8192/epoch; anything above 16k
        // is a misuse of this call. Bound the allocation up front.
        return Err(JsError::new("count exceeds sanity cap (16384)"));
    }

    let mut rng = rand::rngs::OsRng;
    let mut blinds: Vec<serde_bytes::ByteBuf> = Vec::with_capacity(count as usize);
    let mut nonces: Vec<serde_bytes::ByteBuf> = Vec::with_capacity(count as usize);
    let mut blinded_hex: Vec<String> = Vec::with_capacity(count as usize);

    for _ in 0..count {
        // Per-token 32-byte nonce. RFC 9578 §2 Privacy Pass nonce.
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        let blind_result = OprfClient::<WasmSuite>::blind(&nonce, &mut rng)
            .map_err(|e| JsError::new(&format!("OprfClient::blind failed: {e}")))?;

        // Serialize the client scalar for the handle (32 bytes compressed
        // Ristretto255 scalar).
        let scalar_bytes = blind_result.state.serialize();
        let mut scalar_buf = vec![0u8; scalar_bytes.len()];
        scalar_buf.copy_from_slice(&scalar_bytes);
        blinds.push(serde_bytes::ByteBuf::from(scalar_buf));
        nonces.push(serde_bytes::ByteBuf::from(nonce.to_vec()));

        let msg_bytes = blind_result.message.serialize();
        blinded_hex.push(hex::encode(msg_bytes));
    }

    let handle = TokenBlindHandle {
        blinds: blinds.clone(),
        nonces,
    };
    let mut handle_cbor = Vec::new();
    ciborium::into_writer(&handle, &mut handle_cbor)
        .map_err(|e| JsError::new(&format!("cbor encode handle: {e}")))?;
    // Scrub the local scalar buffer copy now that it has been serialized.
    // The `handle` still carries them inside the CBOR; that part leaves
    // this function. `blinds` is the local Vec we can wipe.
    for b in blinds.iter_mut() {
        b.as_mut().zeroize();
    }
    drop(blinds);

    let out = TokenPrepareResult {
        handle_hex: hex::encode(handle_cbor),
        blinded_bytes_hex_list: blinded_hex,
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Given the handle produced by [`token_prepare_blind`] and the `evaluated`
/// list from the relay's `POST /tokens/issue` response, unblind into
/// fully-formed `Token` CBOR bytes (hex-encoded) tagged with `epoch_id_hex`
/// (4 bytes hex, from the relay response).
///
/// Returns `string[]` — one hex-encoded CBOR Token per input evaluation.
/// The caller MUST NOT reuse the handle after this call; the secret blinds
/// are consumed and zeroized on our side.
#[wasm_bindgen]
#[allow(clippy::boxed_local)]
pub fn token_unblind(
    handle_hex: &str,
    evaluated_bytes_hex_list: Box<[JsValue]>,
    epoch_id_hex: &str,
) -> Result<JsValue, JsError> {
    use voprf::{EvaluationElement, OprfClient};

    let handle_bytes =
        hex::decode(handle_hex).map_err(|e| JsError::new(&format!("invalid handle hex: {e}")))?;
    let mut handle: TokenBlindHandle = ciborium::from_reader(handle_bytes.as_slice())
        .map_err(|e| JsError::new(&format!("cbor decode handle: {e}")))?;

    let epoch_id = hex::decode(epoch_id_hex)
        .map_err(|e| JsError::new(&format!("invalid epoch_id hex: {e}")))?;
    if epoch_id.len() != 4 {
        return Err(JsError::new("epoch_id must be 4 bytes"));
    }

    if evaluated_bytes_hex_list.len() != handle.blinds.len() {
        return Err(JsError::new(
            "evaluated list length does not match handle length",
        ));
    }

    let mut out: Vec<String> = Vec::with_capacity(handle.blinds.len());
    for (i, eval_js) in evaluated_bytes_hex_list.iter().enumerate() {
        let eval_hex = eval_js
            .as_string()
            .ok_or_else(|| JsError::new(&format!("evaluated[{i}] is not a string")))?;
        let eval_bytes = hex::decode(&eval_hex)
            .map_err(|e| JsError::new(&format!("evaluated[{i}] invalid hex: {e}")))?;

        let eval_elem = EvaluationElement::<WasmSuite>::deserialize(&eval_bytes)
            .map_err(|e| JsError::new(&format!("evaluated[{i}] invalid: {e}")))?;

        let client = OprfClient::<WasmSuite>::deserialize(&handle.blinds[i])
            .map_err(|e| JsError::new(&format!("handle[{i}] invalid: {e}")))?;

        let output = client
            .finalize(&handle.nonces[i], &eval_elem)
            .map_err(|e| JsError::new(&format!("finalize[{i}]: {e}")))?;

        let token = WasmToken {
            epoch_id: serde_bytes::ByteBuf::from(epoch_id.clone()),
            nonce: serde_bytes::ByteBuf::from(handle.nonces[i].to_vec()),
            evaluation: serde_bytes::ByteBuf::from(output.to_vec()),
        };
        let mut token_cbor = Vec::new();
        ciborium::into_writer(&token, &mut token_cbor)
            .map_err(|e| JsError::new(&format!("cbor encode token[{i}]: {e}")))?;
        out.push(hex::encode(token_cbor));
    }

    // Consume-and-zeroize: the secret scalars in the handle are dead.
    for b in handle.blinds.iter_mut() {
        b.as_mut().zeroize();
    }
    drop(handle);

    serde_wasm_bindgen::to_value(&out).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

// Note: `token_spend` from the H9 brief is intentionally not exported. The
// PWA already has a pure-JS pop-queue in `pwa/src/token-pool.js` that
// implements FIFO spend semantics. Adding a WASM round-trip would be dead
// weight — the token hex leaves `token_unblind`, sits in the queue, then
// goes straight onto the outer frame's `token` field.

// ── Native tests of the session and pairing paths ───────────
//
// These go through the `_in` bodies and the exports that return plain values: `JsValue` and
// `JsError` cannot be built off wasm32. They share `STATE`, hence `#[serial]`.
#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_core::envelope::{EnvelopeReceipt, decrypt_from_envelope, encrypt_into_envelope};
    use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
    use rtci_chat_protocol::address::PeerId;
    use serial_test::serial;
    use x25519_dalek::PublicKey;

    const NOW: u64 = 1_700_000_000;

    fn state() -> std::sync::MutexGuard<'static, WasmState> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fresh() -> PeerId {
        panic_wipe();
        PeerId(try_decode_32(&initialize()).unwrap())
    }

    /// Give the wasm client a session with a new peer; returns the peer's end.
    fn add_peer(n: u8) -> (PeerId, DoubleRatchetSession) {
        let sk = rtci_chat_crypto::random_x25519_secret();
        let pk = *PublicKey::from(&sk).as_bytes();
        let theirs = DoubleRatchetSession::initialize_initiator([n; 32], &pk).unwrap();
        let ours = DoubleRatchetSession::initialize_responder([n; 32], sk).unwrap();
        let peer = PeerId([n; 32]);
        state()
            .client
            .as_ref()
            .unwrap()
            .sessions()
            .add_session(peer, ours);
        (peer, theirs)
    }

    fn sorted_sessions() -> Vec<([u8; 32], Vec<u8>)> {
        let mut all: Vec<_> = state()
            .client
            .as_ref()
            .unwrap()
            .export_sessions()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        all.sort();
        all
    }

    /// A post-quantum session at epoch `e` holds any envelope that says `e + 1` before it
    /// can authenticate it (RCP-015 §6.3). An envelope from a peer whose session is at
    /// epoch 1 must not be swallowed by another peer's session at epoch 0 that happens to be
    /// tried first: `trial_decrypt` keeps looking and reports the session that decrypts
    /// (review L-5). Eight decoy sessions in a `HashMap` make "tried first" likely on some
    /// round.
    #[test]
    #[serial]
    fn trial_decrypt_prefers_a_session_that_decrypts_over_one_that_holds() {
        use rtci_chat_core::envelope::{encrypt_for_peer, receive_envelope, receive_for_peer};
        use rtci_chat_core::session::Ratchet;
        use rtci_chat_crypto::SharedSecret;
        use rtci_chat_crypto::pq_ratchet::PqRatchetSession;
        let pq_peer = |n: u8| {
            let sk = rtci_chat_crypto::random_x25519_secret();
            let pk = *PublicKey::from(&sk).as_bytes();
            let secret = SharedSecret([n; 32]);
            let theirs = PqRatchetSession::initialize_initiator(&secret, &pk, NOW).unwrap();
            let ours = PqRatchetSession::initialize_responder(&secret, sk, NOW).unwrap();
            let peer = PeerId([n; 32]);
            state()
                .client
                .as_ref()
                .unwrap()
                .sessions()
                .add_session(peer, Ratchet::PostQuantum(ours));
            (peer, theirs)
        };
        for round in 0..4u8 {
            let me = fresh();
            let _decoys: Vec<_> = (10..18).map(|n| pq_peer(n + round)).collect();
            let (c_pid, mut c) = pq_peer(100 + round);
            // Drive C's session to epoch 1: C (the initiator holds the odd epochs) starts it
            // with a key in its next message, we answer with the ciphertext, C completes it.
            c.request_epoch();
            let with_key = encrypt_into_envelope(&mut c, &me, 0x01, b"key", NOW, None).unwrap();
            {
                let st = state();
                let sessions = st.client.as_ref().unwrap().sessions();
                assert!(matches!(
                    receive_for_peer(sessions, &c_pid, &with_key, NOW).unwrap(),
                    EnvelopeReceipt::Decrypted { .. }
                ));
                let with_ct = encrypt_for_peer(sessions, &c_pid, 0x01, b"ct", NOW, None).unwrap();
                assert!(matches!(
                    receive_envelope(&mut c, &with_ct, NOW).unwrap(),
                    EnvelopeReceipt::Decrypted { .. }
                ));
            }
            assert_eq!(c.epoch(), 1);
            // A message from C under epoch 1: every decoy session (epoch 0) would hold it.
            let env = encrypt_into_envelope(&mut c, &me, 0x01, b"hello", NOW, None).unwrap();
            let (from, receipt) = trial_decrypt_in(&mut state(), &env).unwrap();
            assert_eq!(
                from, c_pid,
                "round {round}: decrypted by C's session, not held"
            );
            match receipt {
                EnvelopeReceipt::Decrypted { envelope, .. } => {
                    assert_eq!(envelope.plaintext, b"hello");
                }
                EnvelopeReceipt::Held => panic!("round {round}: held instead of decrypted"),
            }
        }
    }

    #[test]
    #[serial]
    fn trial_decrypt_leaves_non_matching_sessions_untouched() {
        let me = fresh();
        let mut peers: Vec<_> = (1..=4).map(add_peer).collect();

        // An envelope from an identity we have no session with.
        let stranger_pk = *PublicKey::from(&rtci_chat_crypto::random_x25519_secret()).as_bytes();
        let mut stranger =
            DoubleRatchetSession::initialize_initiator([9; 32], &stranger_pk).unwrap();
        let before = sorted_sessions();
        for _ in 0..3 {
            let env = encrypt_into_envelope(&mut stranger, &me, 0x01, b"?", NOW, None).unwrap();
            assert!(trial_decrypt_in(&mut state(), &env).is_err());
            assert_eq!(sorted_sessions(), before);
        }

        // Every peer still gets through, and only its own session moves.
        for (peer, theirs) in &mut peers {
            let before = sorted_sessions();
            let env = encrypt_into_envelope(theirs, &me, 0x01, b"hello", NOW, None).unwrap();
            let (from, receipt) = trial_decrypt_in(&mut state(), &env).unwrap();
            assert_eq!(from, *peer);
            let EnvelopeReceipt::Decrypted {
                envelope: decoded, ..
            } = receipt
            else {
                panic!("a classical session holds nothing");
            };
            assert_eq!(decoded.plaintext, b"hello");
            for (b, a) in before.iter().zip(sorted_sessions().iter()) {
                assert_eq!(b == a, PeerId(b.0) != *peer);
            }
            let reply = envelope_encode(&hex::encode(peer.0), 0x01, b"ack", NOW, None)
                .ok()
                .unwrap();
            let decoded = decrypt_from_envelope(theirs, &hex::decode(reply).unwrap()).unwrap();
            assert_eq!(decoded.plaintext, b"ack");
        }
    }

    #[test]
    #[serial]
    fn one_session_export_import_and_remove() {
        let me = fresh();
        let (alice, mut alice_end) = add_peer(1);
        let (bob, _) = add_peer(2);
        let alice_hex = hex::encode(alice.0);
        let bob_hex = hex::encode(bob.0);

        assert!(export_session(&hex::encode([9u8; 32])).is_none());
        assert!(export_session("not hex").is_none());
        let blob = export_session(&alice_hex).unwrap();
        let all = sorted_sessions();
        assert!(
            all.iter()
                .any(|(p, b)| *p == alice.0 && hex::encode(b) == blob)
        );

        assert!(remove_session(&alice_hex));
        assert!(!remove_session(&alice_hex));
        assert!(!has_session(&alice_hex));
        assert!(has_session(&bob_hex));
        assert_eq!(session_count(), 1);

        import_session(&alice_hex, &blob).ok().unwrap();
        assert_eq!(sorted_sessions(), all);
        let env = encrypt_into_envelope(&mut alice_end, &me, 0x01, b"back", NOW, None).unwrap();
        let (from, receipt) = trial_decrypt_in(&mut state(), &env).unwrap();
        let EnvelopeReceipt::Decrypted {
            envelope: decoded, ..
        } = receipt
        else {
            panic!("a classical session holds nothing");
        };
        assert_eq!((from, decoded.plaintext.as_slice()), (alice, &b"back"[..]));
    }
}
