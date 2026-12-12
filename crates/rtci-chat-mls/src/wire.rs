//! RCP-012 wire constants, group ID derivation, and CBOR message bodies (§5.1, §5.4, §7, §9).

use crate::MlsError;
use rand::RngCore;
use rtci_chat_protocol::det_cbor::to_deterministic_cbor;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

/// Mandatory-to-implement RFC 9420 ciphersuite (`0x0003`):
/// `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (RCP-012 §3.1).
pub const MLS_CIPHER_SUITE_ID: u16 = 0x0003;

/// RFC 9420 protocol version `mls10` (`0x0001`).
pub const MLS_PROTOCOL_VERSION: u16 = 0x0001;

/// Domain-separation label for MLS group ID derivation (RCP-012 §5.1): 19 ASCII bytes.
pub const GROUP_ID_LABEL: &[u8; 19] = b"RCP-012-group-id-v1";

/// Required byte length of every RTCI Chat MLS group ID (RCP-012-MUST-010).
pub const GROUP_ID_LEN: usize = 32;

/// RFC 9605 §5.2 SFrame base-key exporter label (matching `rtci-sframe::MLS_EXPORTER_LABEL`).
pub const SFRAME_EXPORTER_LABEL: &str = "SFrame 1.0 Base Key";

/// Minimum allowed SFrame exported base key length in bytes (RCP-012-MUST-022).
pub const MIN_SFRAME_KEY_LEN: usize = 16;

/// Maximum allowed SFrame exported base key length in bytes (RCP-012-MUST-022).
pub const MAX_SFRAME_KEY_LEN: usize = 64;

/// Maximum active leaf nodes in an MLS group (RCP-012-MUST-013).
pub const MAX_GROUP_MEMBERS: usize = 256;

/// Maximum queued pending proposals per group (RCP-012-MUST-013).
pub const MAX_PENDING_PROPOSALS: usize = 64;

/// Maximum active KeyPackages stored per device (RCP-012-MUST-013).
pub const MAX_KEY_PACKAGES_PER_DEVICE: usize = 64;

/// Recommended default KeyPackage pool size per device (RCP-012-SHOULD-001).
pub const DEFAULT_KEY_PACKAGE_POOL_SIZE: usize = 16;

/// Maximum KeyPackage validity window: 30 days in seconds (RCP-012-MUST-011, MUST-013).
pub const MAX_KEY_PACKAGE_LIFETIME_SECS: u64 = 2_592_000;

/// Maximum accepted commit digests retained per group for fork detection (RCP-012-MUST-013, MUST-015).
pub const MAX_RETAINED_EPOCH_HASHES: usize = 64;

/// Maximum serialized byte length of an inner RFC 9420 `MLSMessage` (RCP-012-MUST-013, MUST-018).
pub const MAX_MLS_MESSAGE_BYTES: usize = 65_536;

/// Wire schema version for RCP-012 CBOR bodies and credentials.
pub const WIRE_VERSION: u8 = 1;

/// Derive a 32-byte MLS `group_id` from 32 bytes of CSPRNG entropy (RCP-012-MUST-010):
///
/// `group_id = SHA-256("RCP-012-group-id-v1" || entropy)`
pub fn derive_group_id(entropy: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(GROUP_ID_LABEL);
    h.update(entropy);
    h.finalize().into()
}

/// Generate a fresh domain-separated 32-byte MLS `group_id` from OS/CSPRNG randomness
/// (RCP-012-MUST-010).
pub fn generate_group_id() -> [u8; 32] {
    let mut entropy = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut entropy);
    derive_group_id(&entropy)
}

/// CBOR wire body for `MLS_WELCOME` (`0x19`), `MLS_COMMIT` (`0x1A`), `MLS_APP` (`0x1B`), and
/// `MLS_PROPOSAL` (`0x1C`) messages (RCP-012 §7.2, MUST-018).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsGroupMessageBody {
    /// Wire format version (MUST be `1`).
    pub v: u8,
    /// 32-byte group identifier.
    pub group_id: [u8; 32],
    /// Group epoch number.
    pub epoch: u64,
    /// Opaque RFC 9420 TLS-encoded `MLSMessage` bytes (`<= MAX_MLS_MESSAGE_BYTES`).
    pub mls: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireMlsGroupMessageBody {
    v: u8,
    mls: ByteBuf,
    epoch: u64,
    group_id: ByteBuf,
}

impl MlsGroupMessageBody {
    /// Construct a version-1 group message body, enforcing `MAX_MLS_MESSAGE_BYTES`.
    pub fn new(group_id: [u8; 32], epoch: u64, mls: Vec<u8>) -> Result<Self, MlsError> {
        if mls.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: mls.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(Self {
            v: WIRE_VERSION,
            group_id,
            epoch,
            mls,
        })
    }

    /// Encode to deterministic CBOR (RFC 8949 §4.2.1; RCP-012 §7.2).
    pub fn to_cbor(&self) -> Result<Vec<u8>, MlsError> {
        if self.v != WIRE_VERSION {
            return Err(MlsError::InvalidWireBody(format!(
                "unsupported wire version {}",
                self.v
            )));
        }
        if self.mls.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: self.mls.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        let wire = WireMlsGroupMessageBody {
            v: self.v,
            mls: ByteBuf::from(self.mls.clone()),
            epoch: self.epoch,
            group_id: ByteBuf::from(self.group_id.to_vec()),
        };
        Ok(to_deterministic_cbor(&wire)?)
    }

    /// Decode from CBOR, validating version, 32-byte `group_id`, and `MAX_MLS_MESSAGE_BYTES`
    /// (RCP-012-MUST-018).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, MlsError> {
        let wire: WireMlsGroupMessageBody = ciborium::from_reader(bytes)
            .map_err(|e| MlsError::InvalidWireBody(format!("CBOR decode failed: {e}")))?;
        if wire.v != WIRE_VERSION {
            return Err(MlsError::InvalidWireBody(format!(
                "unsupported MlsGroupMessageBody version {}",
                wire.v
            )));
        }
        let group_id: [u8; 32] = wire
            .group_id
            .as_slice()
            .try_into()
            .map_err(|_| MlsError::InvalidGroupIdLength(wire.group_id.len()))?;
        let mls = wire.mls.into_vec();
        if mls.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: mls.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(Self {
            v: wire.v,
            group_id,
            epoch: wire.epoch,
            mls,
        })
    }
}

/// CBOR wire body for `MLS_KEY_PACKAGE` (`0x1D`) messages (RCP-012 §7.2, MUST-018).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsKeyPackageBody {
    /// Wire format version (MUST be `1`).
    pub v: u8,
    /// RFC 9420 TLS-encoded `MLSMessage(KeyPackage)` bytes (`<= MAX_MLS_MESSAGE_BYTES`).
    pub key_package: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct WireMlsKeyPackageBody {
    v: u8,
    key_package: ByteBuf,
}

impl MlsKeyPackageBody {
    /// Construct a version-1 KeyPackage body, enforcing `MAX_MLS_MESSAGE_BYTES`.
    pub fn new(key_package: Vec<u8>) -> Result<Self, MlsError> {
        if key_package.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_package_bytes",
                actual: key_package.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(Self {
            v: WIRE_VERSION,
            key_package,
        })
    }

    /// Encode to deterministic CBOR (RFC 8949 §4.2.1).
    pub fn to_cbor(&self) -> Result<Vec<u8>, MlsError> {
        if self.v != WIRE_VERSION {
            return Err(MlsError::InvalidWireBody(format!(
                "unsupported wire version {}",
                self.v
            )));
        }
        if self.key_package.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_package_bytes",
                actual: self.key_package.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        let wire = WireMlsKeyPackageBody {
            v: self.v,
            key_package: ByteBuf::from(self.key_package.clone()),
        };
        Ok(to_deterministic_cbor(&wire)?)
    }

    /// Decode from CBOR, validating version and `MAX_MLS_MESSAGE_BYTES` (RCP-012-MUST-018).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, MlsError> {
        let wire: WireMlsKeyPackageBody = ciborium::from_reader(bytes)
            .map_err(|e| MlsError::InvalidWireBody(format!("CBOR decode failed: {e}")))?;
        if wire.v != WIRE_VERSION {
            return Err(MlsError::InvalidWireBody(format!(
                "unsupported MlsKeyPackageBody version {}",
                wire.v
            )));
        }
        let key_package = wire.key_package.into_vec();
        if key_package.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_package_bytes",
                actual: key_package.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(Self {
            v: wire.v,
            key_package,
        })
    }
}
