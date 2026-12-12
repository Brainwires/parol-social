//! FFI configuration parsing and translation into [`rtci_chat_app::AppConfig`].

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use rtci_chat_app::store::MemoryKeyProvider;
use rtci_chat_app::{AppConfig, KeyStorage, PqPolicy};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::FfiError;
use crate::key_provider::{
    DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PASSES, MIN_ARGON2_MEMORY_KIB, MIN_ARGON2_PASSES,
    PlatformKeyProvider,
};

/// JSON configuration accepted by `rtci_chat_open`.
///
/// Sensitive key material (`store_key_hex`, `store_key_base64`, `passphrase`) is automatically
/// wiped from memory when dropped.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct FfiConfig {
    /// Platform-private directory where the encrypted SQLCipher database is stored.
    #[zeroize(skip)]
    pub(crate) data_dir: String,
    /// Home relay WebSocket URL (for example `"wss://rtci.chat/ws"`).
    #[zeroize(skip)]
    pub(crate) relay_url: String,
    /// 64-character hex-encoded 256-bit key supplied by iOS Keychain or Android Keystore.
    #[serde(default)]
    pub(crate) store_key_hex: Option<String>,
    /// Standard base64-encoded 256-bit key supplied by iOS Keychain or Android Keystore.
    #[serde(default)]
    pub(crate) store_key_base64: Option<String>,
    /// User passphrase stretched with Argon2id to wrap the SQLCipher database key.
    #[serde(default)]
    pub(crate) passphrase: Option<String>,
    /// Explicit key storage mode: `"platform"`, `"file"`, or `"memory"`.
    /// When omitted, selects `"platform"` if any key/passphrase is given, otherwise `"file"`.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) key_storage: Option<String>,
    /// Enable decoy mode (plausible deniability): isolates storage into `<data_dir>/decoy`
    /// so the real encrypted database is never opened or touched.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) decoy_mode: bool,
    /// Optional STUN server URLs. `None` fetches from the relay; `Some([])` uses host-only ICE.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) stun_servers: Option<Vec<String>>,
    /// Optional directory for received file transfers (RCP-010).
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) downloads_dir: Option<String>,
    /// Optional default display name for newly paired contacts.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) default_contact_name: Option<String>,
    /// Request SAS verification during pairing (default `true`).
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) request_sas: Option<bool>,
    /// Post-quantum session policy: `"required"` (default) or `"allowed"`.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) pq_policy: Option<String>,
    /// Require hybrid post-quantum DTLS for calls with PQ-capable peers (default `true`).
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) require_pq_calls: Option<bool>,
    /// Enable ICE restart and mid-call video renegotiation (default `true`).
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) renegotiation: Option<bool>,
    /// Number of Tokio worker threads inside the embedded runtime (default `2`, clamped `1..=8`).
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) worker_threads: Option<usize>,
    /// Optional Argon2id memory cost in KiB when `passphrase` is used.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) argon2_memory_kib: Option<u32>,
    /// Optional Argon2id pass count when `passphrase` is used.
    #[serde(default)]
    #[zeroize(skip)]
    pub(crate) argon2_passes: Option<u32>,
}

pub(crate) struct ResolvedConfig {
    pub(crate) app: AppConfig,
    pub(crate) worker_threads: usize,
    pub(crate) decoy_mode: bool,
}

impl FfiConfig {
    pub(crate) fn into_resolved(mut self) -> Result<ResolvedConfig, FfiError> {
        if self.data_dir.trim().is_empty() {
            return Err(FfiError::InvalidJson("data_dir must not be empty".into()));
        }
        if self.relay_url.trim().is_empty() {
            return Err(FfiError::InvalidJson("relay_url must not be empty".into()));
        }

        let base_dir = PathBuf::from(&self.data_dir);
        let effective_dir = if self.decoy_mode {
            base_dir.join("decoy")
        } else {
            base_dir
        };

        let secret_sources = usize::from(self.store_key_hex.is_some())
            + usize::from(self.store_key_base64.is_some())
            + usize::from(self.passphrase.is_some());
        if secret_sources > 1 {
            return Err(FfiError::InvalidJson(
                "specify at most one of store_key_hex, store_key_base64, or passphrase".into(),
            ));
        }

        let key_storage = match self.key_storage.as_deref() {
            Some("file") => {
                if secret_sources > 0 {
                    return Err(FfiError::InvalidJson(
                        "key_storage=\"file\" cannot be combined with a platform key or passphrase"
                            .into(),
                    ));
                }
                KeyStorage::File
            }
            Some("memory") => {
                if secret_sources > 0 {
                    return Err(FfiError::InvalidJson(
                        "key_storage=\"memory\" cannot be combined with a platform key or passphrase"
                            .into(),
                    ));
                }
                KeyStorage::Provider(Arc::new(MemoryKeyProvider::new()))
            }
            Some("platform") => self.build_platform_key_storage(&effective_dir)?,
            None if secret_sources > 0 => self.build_platform_key_storage(&effective_dir)?,
            None => KeyStorage::File,
            Some(other) => {
                return Err(FfiError::InvalidJson(format!(
                    "unsupported key_storage {other:?}; expected \"platform\", \"file\", or \"memory\""
                )));
            }
        };

        let mut app = AppConfig::new(&effective_dir, &self.relay_url);
        app.key_storage = key_storage;
        app.stun_servers = self.stun_servers.take();
        app.downloads_dir = self.downloads_dir.take().map(PathBuf::from);
        app.default_contact_name = self.default_contact_name.take();
        if let Some(request_sas) = self.request_sas {
            app.request_sas = request_sas;
        }
        if let Some(policy) = self.pq_policy.as_deref() {
            app.pq_policy = parse_pq_policy(policy)?;
        }
        if let Some(require_pq_calls) = self.require_pq_calls {
            app.require_pq_calls = require_pq_calls;
        }
        if let Some(renegotiation) = self.renegotiation {
            app.renegotiation = renegotiation;
        }

        let worker_threads = self.worker_threads.unwrap_or(2).clamp(1, 8);
        let decoy_mode = self.decoy_mode;

        Ok(ResolvedConfig {
            app,
            worker_threads,
            decoy_mode,
        })
    }

    fn build_platform_key_storage(
        &mut self,
        data_dir: &std::path::Path,
    ) -> Result<KeyStorage, FfiError> {
        if let Some(mut hex_str) = self.store_key_hex.take() {
            let trimmed = hex_str.trim();
            let mut raw = [0u8; 32];
            let res = hex::decode_to_slice(trimmed, &mut raw);
            hex_str.zeroize();
            res.map_err(|_| {
                raw.zeroize();
                FfiError::InvalidJson(
                    "store_key_hex must be exactly 64 hexadecimal characters (32 bytes)".into(),
                )
            })?;
            let provider = PlatformKeyProvider::from_raw_key(data_dir, raw);
            raw.zeroize();
            return Ok(KeyStorage::Provider(Arc::new(provider)));
        }

        if let Some(mut b64_str) = self.store_key_base64.take() {
            let decoded = base64::engine::general_purpose::STANDARD.decode(b64_str.trim());
            b64_str.zeroize();
            let mut bytes = decoded.map_err(|_| {
                FfiError::InvalidJson("store_key_base64 must be valid base64".into())
            })?;
            if bytes.len() != 32 {
                bytes.zeroize();
                return Err(FfiError::InvalidJson(
                    "store_key_base64 must decode to exactly 32 bytes".into(),
                ));
            }
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&bytes);
            bytes.zeroize();
            let provider = PlatformKeyProvider::from_raw_key(data_dir, raw);
            raw.zeroize();
            return Ok(KeyStorage::Provider(Arc::new(provider)));
        }

        if let Some(passphrase) = self.passphrase.take() {
            if passphrase.is_empty() {
                return Err(FfiError::InvalidJson("passphrase must not be empty".into()));
            }
            let memory_kib = self.argon2_memory_kib.unwrap_or(DEFAULT_ARGON2_MEMORY_KIB);
            let passes = self.argon2_passes.unwrap_or(DEFAULT_ARGON2_PASSES);
            if !(MIN_ARGON2_MEMORY_KIB..=rtci_chat_crypto::kdf::ARGON2ID_MAX_MEMORY_KIB)
                .contains(&memory_kib)
            {
                return Err(FfiError::InvalidJson(format!(
                    "argon2_memory_kib must be between {MIN_ARGON2_MEMORY_KIB} and {}",
                    rtci_chat_crypto::kdf::ARGON2ID_MAX_MEMORY_KIB
                )));
            }
            if !(MIN_ARGON2_PASSES..=rtci_chat_crypto::kdf::ARGON2ID_MAX_PASSES).contains(&passes) {
                return Err(FfiError::InvalidJson(format!(
                    "argon2_passes must be between {MIN_ARGON2_PASSES} and {}",
                    rtci_chat_crypto::kdf::ARGON2ID_MAX_PASSES
                )));
            }
            let provider =
                PlatformKeyProvider::from_passphrase(data_dir, passphrase, memory_kib, passes);
            return Ok(KeyStorage::Provider(Arc::new(provider)));
        }

        Err(FfiError::InvalidJson(
            "key_storage=\"platform\" requires store_key_hex, store_key_base64, or passphrase"
                .into(),
        ))
    }
}

pub(crate) fn parse_pq_policy(s: &str) -> Result<PqPolicy, FfiError> {
    match s.to_ascii_lowercase().as_str() {
        "required" => Ok(PqPolicy::Required),
        "allowed" => Ok(PqPolicy::Allowed),
        other => Err(FfiError::InvalidJson(format!(
            "unsupported pq_policy {other:?}; expected \"required\" or \"allowed\""
        ))),
    }
}
