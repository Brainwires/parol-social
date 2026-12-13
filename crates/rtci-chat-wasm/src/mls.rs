//! WASM bindings for `rtci-chat-mls` (RCP-012 RFC 9420 MLS groups).
//!
//! Pure-Rust E2EE MLS operations inside the WASM sandbox: device init, single-use KeyPackage
//! pool generation, group creation, member add/remove, Welcome join, Commit processing with
//! fork detection, bucket-padded application encrypt/decrypt, encrypted state export/restore,
//! and RFC 9605 SFrame base key export.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use rtci_chat_mls::{DeviceTrustStore, GroupMember, MlsDevice, MlsGroup};
use serde::Serialize;
use wasm_bindgen::prelude::*;

struct MlsWasmState {
    device: Option<MlsDevice>,
    groups: HashMap<String, MlsGroup>,
}

static MLS_STATE: LazyLock<Mutex<MlsWasmState>> = LazyLock::new(|| {
    Mutex::new(MlsWasmState {
        device: None,
        groups: HashMap::new(),
    })
});

/// Wipe all in-memory MLS device and group state (called by `panic_wipe`).
pub(crate) fn wipe_mls_state() {
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.device = None;
    state.groups.clear();
}

/// Borrow an active MLS group inside `MLS_STATE` by hex `group_id` (used by `sframe.rs`).
pub(crate) fn with_mls_group<R>(
    group_id_hex: &str,
    f: impl FnOnce(&MlsGroup) -> Result<R, JsError>,
) -> Result<R, JsError> {
    let state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get(group_id_hex)
        .ok_or_else(|| JsError::new(&format!("unknown MLS group {group_id_hex}")))?;
    f(group)
}

#[derive(Serialize)]
struct MlsDeviceInfoJs {
    peer_id: String,
    device_id: String,
    device_key_hex: String,
    device_secret_hex: String,
}

#[derive(Serialize)]
struct MlsKeyPackageJs {
    kp_id: String,
    key_package_hex: String,
    secret_hex: String,
}

#[derive(Serialize)]
struct MlsMemberJs {
    leaf_index: u32,
    peer_id: String,
    device_id: String,
    device_key: String,
}

#[derive(Serialize)]
struct MlsGroupSummaryJs {
    group_id: String,
    epoch: u64,
    members: Vec<MlsMemberJs>,
}

#[derive(Serialize)]
struct MlsCommitResultJs {
    group_id: String,
    commit_hex: String,
    welcome_hex: Option<String>,
    epoch_before: u64,
    epoch_after: u64,
    commit_digest_hex: String,
    members: Vec<MlsMemberJs>,
}

#[derive(Serialize)]
struct MlsDecryptedJs {
    epoch: u64,
    sender_leaf_index: u32,
    sender_peer_id: String,
    sender_device_id: String,
    plaintext_hex: String,
}

fn map_members(members: Vec<GroupMember>) -> Vec<MlsMemberJs> {
    members
        .into_iter()
        .map(|m| MlsMemberJs {
            leaf_index: m.leaf_index,
            peer_id: hex::encode(m.peer_id),
            device_id: hex::encode(m.device_id),
            device_key: hex::encode(m.device_key),
        })
        .collect()
}

fn decode_32_hex(s: &str, label: &str) -> Result<[u8; 32], JsError> {
    let bytes = hex::decode(s).map_err(|e| JsError::new(&format!("invalid {label} hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| JsError::new(&format!("{label} must be 32 bytes")))
}

fn to_js<T: Serialize>(v: &T) -> Result<JsValue, JsError> {
    serde_wasm_bindgen::to_value(v).map_err(|e| JsError::new(&format!("serialize: {e}")))
}

/// Initialize the WASM MLS device from the 32-byte account secret (hex) and optional 32-byte
/// device secret (hex). If `device_secret_hex` is omitted, a fresh `DeviceKeyPair` is generated
/// and returned so the web vault can persist it.
#[wasm_bindgen]
pub fn mls_init_device(
    account_secret_hex: &str,
    device_secret_hex: Option<String>,
    now_secs: u64,
) -> Result<JsValue, JsError> {
    let ak_bytes = decode_32_hex(account_secret_hex, "account_secret")?;
    let ak = IdentityKeyPair::from_secret_bytes(&ak_bytes);
    let dk = match device_secret_hex {
        Some(ref s) if !s.is_empty() => {
            let dk_bytes = decode_32_hex(s, "device_secret")?;
            DeviceKeyPair::from_secret_bytes(&dk_bytes)
        }
        _ => DeviceKeyPair::generate(),
    };
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), now_secs);
    let device = MlsDevice::new(&dk, &cert, DeviceTrustStore::new())
        .map_err(|e| JsError::new(&e.to_string()))?;

    let info = MlsDeviceInfoJs {
        peer_id: hex::encode(device.peer_id()),
        device_id: hex::encode(device.device_id()),
        device_key_hex: hex::encode(dk.public_key_bytes()),
        device_secret_hex: hex::encode(*dk.secret_bytes()),
    };

    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    state.device = Some(device);
    state.groups.clear();
    to_js(&info)
}

/// Generate `count` fresh single-use MLS KeyPackages with validity `lifetime_secs`.
#[wasm_bindgen]
pub fn mls_generate_key_packages(
    count: usize,
    now_secs: u64,
    lifetime_secs: u64,
) -> Result<JsValue, JsError> {
    let state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let dev = state
        .device
        .as_ref()
        .ok_or_else(|| JsError::new("MLS device not initialized"))?;
    let pool = dev
        .generate_key_package_pool(count, now_secs, lifetime_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let mut out = Vec::with_capacity(pool.len());
    for kp in pool {
        let kp_id = MlsDevice::key_package_id(&kp).map_err(|e| JsError::new(&e.to_string()))?;
        let secret = dev
            .export_key_package_entry(&kp_id)
            .ok_or_else(|| JsError::new("missing generated KeyPackage secret"))?;
        out.push(MlsKeyPackageJs {
            kp_id: hex::encode(&kp_id),
            key_package_hex: hex::encode(&kp),
            secret_hex: hex::encode(&*secret),
        });
    }
    to_js(&out)
}

/// Create a new MLS group and store it in WASM memory.
#[wasm_bindgen]
pub fn mls_create_group(now_secs: u64) -> Result<JsValue, JsError> {
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let dev = state
        .device
        .as_ref()
        .ok_or_else(|| JsError::new("MLS device not initialized"))?;
    let group = dev
        .create_group(now_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let gid = hex::encode(group.group_id());
    let summary = MlsGroupSummaryJs {
        group_id: gid.clone(),
        epoch: group.epoch(),
        members: map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?),
    };
    state.groups.insert(gid, group);
    to_js(&summary)
}

/// Add members to an MLS group from hex-encoded `MLSMessage(KeyPackage)` entries.
#[wasm_bindgen]
pub fn mls_add_members(
    group_id_hex: &str,
    key_packages_hex: Vec<String>,
    now_secs: u64,
) -> Result<JsValue, JsError> {
    let mut decoded = Vec::with_capacity(key_packages_hex.len());
    for kp_hex in &key_packages_hex {
        decoded.push(
            hex::decode(kp_hex)
                .map_err(|e| JsError::new(&format!("invalid key_package hex: {e}")))?,
        );
    }
    let slices: Vec<&[u8]> = decoded.iter().map(Vec::as_slice).collect();

    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let commit = group
        .add_members(&slices, now_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let members = map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?);
    let out = MlsCommitResultJs {
        group_id: group_id_hex.to_owned(),
        commit_hex: hex::encode(&commit.commit_bytes),
        welcome_hex: commit.welcome_bytes.as_deref().map(hex::encode),
        epoch_before: commit.epoch_before,
        epoch_after: commit.epoch_after,
        commit_digest_hex: hex::encode(commit.commit_digest),
        members,
    };
    to_js(&out)
}

/// Remove all leaves belonging to `peer_id_hex` from `group_id_hex`.
#[wasm_bindgen]
pub fn mls_remove_peer(group_id_hex: &str, peer_id_hex: &str) -> Result<JsValue, JsError> {
    let peer_id = decode_32_hex(peer_id_hex, "peer_id")?;
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let commit = group
        .remove_peer(&peer_id)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let members = map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?);
    let out = MlsCommitResultJs {
        group_id: group_id_hex.to_owned(),
        commit_hex: hex::encode(&commit.commit_bytes),
        welcome_hex: None,
        epoch_before: commit.epoch_before,
        epoch_after: commit.epoch_after,
        commit_digest_hex: hex::encode(commit.commit_digest),
        members,
    };
    to_js(&out)
}

/// Join an MLS group from a hex-encoded `MLSMessage(Welcome)`.
#[wasm_bindgen]
pub fn mls_join_welcome(welcome_hex: &str, now_secs: u64) -> Result<JsValue, JsError> {
    let welcome_bytes =
        hex::decode(welcome_hex).map_err(|e| JsError::new(&format!("invalid welcome hex: {e}")))?;
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let dev = state
        .device
        .as_ref()
        .ok_or_else(|| JsError::new("MLS device not initialized"))?;
    let group = dev
        .join_from_welcome(&welcome_bytes, now_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let gid = hex::encode(group.group_id());
    let summary = MlsGroupSummaryJs {
        group_id: gid.clone(),
        epoch: group.epoch(),
        members: map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?),
    };
    state.groups.insert(gid, group);
    to_js(&summary)
}

/// Process a remote hex-encoded `MLSMessage(PrivateMessage Commit)` for `group_id_hex`.
#[wasm_bindgen]
pub fn mls_process_commit(
    group_id_hex: &str,
    commit_hex: &str,
    now_secs: u64,
) -> Result<JsValue, JsError> {
    let commit_bytes =
        hex::decode(commit_hex).map_err(|e| JsError::new(&format!("invalid commit hex: {e}")))?;
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let epoch = group
        .process_commit(&commit_bytes, now_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let summary = MlsGroupSummaryJs {
        group_id: group_id_hex.to_owned(),
        epoch,
        members: map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?),
    };
    to_js(&summary)
}

/// Encrypt an application plaintext (with RCP-001 bucket padding) for `group_id_hex`.
#[wasm_bindgen]
pub fn mls_encrypt_app(group_id_hex: &str, plaintext: &[u8]) -> Result<String, JsError> {
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let ct = group
        .encrypt_application_message(plaintext)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(hex::encode(ct))
}

/// Decrypt and unpad an incoming hex-encoded MLS application ciphertext for `group_id_hex`.
#[wasm_bindgen]
pub fn mls_decrypt_app(
    group_id_hex: &str,
    ciphertext_hex: &str,
    now_secs: u64,
) -> Result<JsValue, JsError> {
    let ct = hex::decode(ciphertext_hex)
        .map_err(|e| JsError::new(&format!("invalid ciphertext hex: {e}")))?;
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let dec = group
        .decrypt_application_message(&ct, now_secs)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let out = MlsDecryptedJs {
        epoch: dec.epoch,
        sender_leaf_index: dec.sender.leaf_index,
        sender_peer_id: hex::encode(dec.sender.peer_id),
        sender_device_id: hex::encode(dec.sender.device_id),
        plaintext_hex: hex::encode(&*dec.plaintext),
    };
    to_js(&out)
}

/// Export serialized CBOR group state (hex) for encrypted at-rest storage.
#[wasm_bindgen]
pub fn mls_export_state(group_id_hex: &str) -> Result<String, JsError> {
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get_mut(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let blob = group
        .serialize_state()
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(hex::encode(&*blob))
}

/// Restore a persisted hex-encoded CBOR MLS group state into WASM memory.
#[wasm_bindgen]
pub fn mls_restore_state(state_hex: &str) -> Result<JsValue, JsError> {
    let bytes =
        hex::decode(state_hex).map_err(|e| JsError::new(&format!("invalid state hex: {e}")))?;
    let mut state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let dev = state
        .device
        .as_ref()
        .ok_or_else(|| JsError::new("MLS device not initialized"))?;
    let group = dev
        .restore_group(&bytes)
        .map_err(|e| JsError::new(&e.to_string()))?;
    let gid = hex::encode(group.group_id());
    let summary = MlsGroupSummaryJs {
        group_id: gid.clone(),
        epoch: group.epoch(),
        members: map_members(group.members().map_err(|e| JsError::new(&e.to_string()))?),
    };
    state.groups.insert(gid, group);
    to_js(&summary)
}

/// Export RFC 9605 §5.2 SFrame base key (hex) for `group_id_hex` (`key_len` in `16..=64`).
#[wasm_bindgen]
pub fn mls_export_sframe_key(group_id_hex: &str, key_len: usize) -> Result<String, JsError> {
    let state = MLS_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let group = state
        .groups
        .get(group_id_hex)
        .ok_or_else(|| JsError::new("unknown MLS group"))?;
    let key = group
        .export_sframe_base_key(key_len)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(hex::encode(&*key))
}
