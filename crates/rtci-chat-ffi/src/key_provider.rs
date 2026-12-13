//! Platform key-wrapping [`KeyProvider`] for iOS Keychain, Android Keystore, and passphrases.
//!
//! `rtci-chat-store` generates a random 256-bit SQLCipher [`StoreKey`] on first open and hands
//! it to [`KeyProvider::store`]. On mobile platforms, the host app owns the hardware-backed
//! secret (iOS Keychain / Secure Enclave, Android Keystore) or a user passphrase and passes it
//! across FFI in `rtci_chat_open`.
//!
//! [`PlatformKeyProvider`] wraps the SQLCipher [`StoreKey`] with ChaCha20-Poly1305 under a
//! wrapping key derived from the host's secret:
//! - **Raw 32-byte key** (`store_key_hex` or `store_key_base64`): HKDF-SHA-256 with the random
//!   per-store `key_id` as salt and a fixed domain separator.
//! - **Passphrase** (`passphrase`): Argon2id (RFC 9106) with a fresh 16-byte random salt stored
//!   alongside the wrapped ciphertext in `store.key.enc`.
//!
//! All secret material implements `Zeroize` + `ZeroizeOnDrop`, and error messages never include
//! key bytes or passphrases.

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore as _;
use rtci_chat_crypto::kdf::{argon2id, hkdf_sha256_fixed};
use rtci_chat_store::{KeyError, KeyProvider, StoreKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Filename of the encrypted wrapped SQLCipher key inside the store's data directory.
pub(crate) const WRAPPED_KEY_FILE: &str = "store.key.enc";

const BLOB_MAGIC: &[u8; 4] = b"RCKW";
const BLOB_VERSION: u8 = 1;
const MODE_RAW_KEY: u8 = 1;
const MODE_PASSPHRASE: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HKDF_INFO: &[u8] = b"rtci-chat-ffi/platform-key-wrap/v1";

/// Default OWASP-aligned Argon2id parameters for mobile passphrase wrapping.
pub(crate) const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19_456;
pub(crate) const DEFAULT_ARGON2_PASSES: u32 = 2;
pub(crate) const DEFAULT_ARGON2_LANES: u32 = 1;

/// Minimum Argon2id parameters accepted to avoid trivially weak configurations.
pub(crate) const MIN_ARGON2_MEMORY_KIB: u32 = 64;
pub(crate) const MIN_ARGON2_PASSES: u32 = 1;

/// Host-supplied wrapping secret; wiped automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) enum PlatformSecret {
    /// 32-byte key retrieved from iOS Keychain or Android Keystore.
    RawKey([u8; 32]),
    /// User passphrase stretched with Argon2id.
    Passphrase {
        bytes: Vec<u8>,
        memory_kib: u32,
        passes: u32,
    },
}

/// [`KeyProvider`] backed by a mobile platform Keychain/Keystore key or user passphrase.
pub(crate) struct PlatformKeyProvider {
    path: PathBuf,
    secret: PlatformSecret,
}

impl PlatformKeyProvider {
    pub(crate) fn from_raw_key(data_dir: &Path, key: [u8; 32]) -> Self {
        Self {
            path: data_dir.join(WRAPPED_KEY_FILE),
            secret: PlatformSecret::RawKey(key),
        }
    }

    pub(crate) fn from_passphrase(
        data_dir: &Path,
        passphrase: String,
        memory_kib: u32,
        passes: u32,
    ) -> Self {
        Self {
            path: data_dir.join(WRAPPED_KEY_FILE),
            secret: PlatformSecret::Passphrase {
                bytes: passphrase.into_bytes(),
                memory_kib,
                passes,
            },
        }
    }

    fn derive_wrap_key(
        &self,
        key_id: &str,
        salt: &[u8; SALT_LEN],
        expected_mode: u8,
        stored_memory_kib: u32,
        stored_passes: u32,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        match &self.secret {
            PlatformSecret::RawKey(raw) => {
                if expected_mode != MODE_RAW_KEY {
                    return Err(KeyError::Other(
                        "store key was wrapped with a passphrase, not a raw platform key".into(),
                    ));
                }
                let mut combined_salt = Vec::with_capacity(SALT_LEN + key_id.len());
                combined_salt.extend_from_slice(salt);
                combined_salt.extend_from_slice(key_id.as_bytes());
                let derived = hkdf_sha256_fixed::<32>(&combined_salt, raw, HKDF_INFO)
                    .map_err(|_| KeyError::Other("key derivation failed".into()))?;
                Ok(Zeroizing::new(derived))
            }
            PlatformSecret::Passphrase { bytes, .. } => {
                if expected_mode != MODE_PASSPHRASE {
                    return Err(KeyError::Other(
                        "store key was wrapped with a raw platform key, not a passphrase".into(),
                    ));
                }
                let derived = argon2id(
                    bytes,
                    salt,
                    stored_memory_kib,
                    stored_passes,
                    DEFAULT_ARGON2_LANES,
                    32,
                )
                .map_err(|_| KeyError::Other("passphrase key derivation failed".into()))?;
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&derived);
                Ok(key)
            }
        }
    }
}

impl fmt::Debug for PlatformKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformKeyProvider")
            .field("path", &self.path)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl KeyProvider for PlatformKeyProvider {
    fn kind(&self) -> &'static str {
        "platform"
    }

    fn load(&self, key_id: &str) -> Result<Option<StoreKey>, KeyError> {
        let blob = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(KeyError::Io(e)),
        };

        // Header layout:
        // [0..4]   magic "RCKW"
        // [4]      version (1)
        // [5]      mode (1 = raw key, 2 = passphrase)
        // [6..10]  argon2 memory_kib (BE u32; 0 for raw key)
        // [10..14] argon2 passes (BE u32; 0 for raw key)
        // [14..30] salt (16 bytes)
        // [30..42] nonce (12 bytes)
        // [42..]   ChaCha20-Poly1305 ciphertext (32 + 16 = 48 bytes)
        const HEADER_LEN: usize = 4 + 1 + 1 + 4 + 4 + SALT_LEN + NONCE_LEN;
        if blob.len() != HEADER_LEN + 32 + 16 {
            return Err(KeyError::Malformed);
        }
        if &blob[0..4] != BLOB_MAGIC || blob[4] != BLOB_VERSION {
            return Err(KeyError::Malformed);
        }

        let mode = blob[5];
        let memory_kib =
            u32::from_be_bytes(blob[6..10].try_into().map_err(|_| KeyError::Malformed)?);
        let passes = u32::from_be_bytes(blob[10..14].try_into().map_err(|_| KeyError::Malformed)?);
        let salt: [u8; SALT_LEN] = blob[14..30].try_into().map_err(|_| KeyError::Malformed)?;
        let nonce_bytes: [u8; NONCE_LEN] =
            blob[30..42].try_into().map_err(|_| KeyError::Malformed)?;
        let ciphertext = &blob[HEADER_LEN..];

        let wrap_key = self.derive_wrap_key(key_id, &salt, mode, memory_kib, passes)?;
        let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &blob[0..HEADER_LEN],
                },
            )
            .map_err(|_| KeyError::Other("invalid storage key or passphrase".into()))?;
        let plaintext = Zeroizing::new(plaintext);

        StoreKey::from_slice(&plaintext)
            .map(Some)
            .ok_or(KeyError::Malformed)
    }

    fn store(&self, key_id: &str, key: &StoreKey) -> Result<(), KeyError> {
        let (mode, memory_kib, passes) = match &self.secret {
            PlatformSecret::RawKey(_) => (MODE_RAW_KEY, 0u32, 0u32),
            PlatformSecret::Passphrase {
                memory_kib, passes, ..
            } => (MODE_PASSPHRASE, *memory_kib, *passes),
        };

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let mut header = Vec::with_capacity(4 + 1 + 1 + 4 + 4 + SALT_LEN + NONCE_LEN);
        header.extend_from_slice(BLOB_MAGIC);
        header.push(BLOB_VERSION);
        header.push(mode);
        header.extend_from_slice(&memory_kib.to_be_bytes());
        header.extend_from_slice(&passes.to_be_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_bytes);

        let wrap_key = self.derive_wrap_key(key_id, &salt, mode, memory_kib, passes)?;
        let cipher = ChaCha20Poly1305::new(wrap_key.as_ref().into());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: key.as_bytes(),
                    aad: &header,
                },
            )
            .map_err(|_| KeyError::Other("failed to encrypt storage key".into()))?;

        let mut blob = header;
        blob.extend_from_slice(&ciphertext);

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_private_atomic(&self.path, &blob)?;
        Ok(())
    }

    fn delete(&self, _key_id: &str) -> Result<(), KeyError> {
        match fs::metadata(&self.path) {
            Ok(meta) => {
                let len = meta.len() as usize;
                if let Ok(mut file) = fs::OpenOptions::new().write(true).open(&self.path) {
                    let zeros = vec![0u8; len];
                    let _ = file.write_all(&zeros);
                    let _ = file.sync_all();
                }
                fs::remove_file(&self.path)?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyError::Io(e)),
        }
    }
}

fn write_private_atomic(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let tmp = path.with_extension("enc.tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}
