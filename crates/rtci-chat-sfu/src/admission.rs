//! Zero-identifying SFU room IDs, authorized MLS roster snapshots (public identity only, zero
//! media keys), and Ed25519-signed `RoomAdmissionToken`s (RCP-013 §8).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use rtci_chat_crypto::alg::ED25519;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair, device_id};
use rtci_chat_mls::{GroupMember, MlsGroup};
use rtci_chat_protocol::det_cbor::to_deterministic_cbor;
use rtci_chat_protocol::device::{decode_device_certificate, encode_device_certificate};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::SfuError;

/// Domain separation label for SFU room ID derivation (22 ASCII bytes, RCP-013-MUST-017).
pub const ROOM_ID_LABEL: &[u8; 22] = b"RCP-013-sfu-room-id-v1";

/// Domain separation label for `RoomAdmissionToken` signing (25 ASCII bytes, RCP-013-MUST-018).
pub const ADMISSION_TOKEN_LABEL: &[u8; 25] = b"RCP-013-room-admission-v1";

/// Wire format version for `RoomAdmissionToken` (RCP-013 §8.2).
pub const ADMISSION_TOKEN_VERSION: u8 = 1;

/// Recommended default `RoomAdmissionToken` lifetime (5 minutes, RCP-013-SHOULD-004).
pub const DEFAULT_ADMISSION_TOKEN_TTL_SECS: u64 = 300;

/// Maximum permitted `RoomAdmissionToken` lifetime (1 hour, RCP-013-MUST-019, MUST-021).
pub const MAX_ADMISSION_TOKEN_TTL_SECS: u64 = 3_600;

/// Exclusive upper bound on MLS leaf indices fitting canonical `S = 8` bits (`256`).
pub const MAX_LEAF_INDEX: u32 = 256;

/// Maximum concurrent admitted participants per SFU room (RCP-013-MUST-021).
pub const MAX_ROOM_PARTICIPANTS: usize = 64;

/// Maximum concurrent published tracks per participant (RCP-013-MUST-021).
pub const MAX_TRACKS_PER_PARTICIPANT: usize = 8;

/// Maximum consumed admission nonces retained per room (RCP-013-MUST-021).
pub const MAX_ADMISSION_NONCE_CACHE: usize = 4_096;

/// Derive a 32-byte zero-identifying SFU room identifier from an MLS `group_id` and 16-byte
/// `call_id` (RCP-013-MUST-017):
///
/// ```text
/// room_id = SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)
/// ```
#[must_use]
pub fn derive_room_id(group_id: &[u8; 32], call_id: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ROOM_ID_LABEL);
    h.update(group_id);
    h.update(call_id);
    h.finalize().into()
}

/// Public identity of one authorized MLS group member leaf (contains ZERO secret key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedMember {
    /// MLS ratchet-tree leaf index (`< 256`).
    pub leaf_index: u32,
    /// Account `PeerId = SHA-256(AK_pub)`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`.
    pub device_id: [u8; 32],
    /// Certified Ed25519 device public key (`DK_pub`).
    pub device_key: [u8; 32],
}

impl From<GroupMember> for AuthorizedMember {
    fn from(m: GroupMember) -> Self {
        Self {
            leaf_index: m.leaf_index,
            peer_id: m.peer_id,
            device_id: m.device_id,
            device_key: m.device_key,
        }
    }
}

/// Public MLS group membership snapshot handed to an SFU room for admission control and
/// epoch-bound eviction (RCP-013-MUST-019, MUST-020).
///
/// Contains strictly public identifiers (`group_id`, `epoch`, and member public credentials) —
/// NEVER any MLS secret, exporter secret, or SFrame key (RCP-013-MUST-014).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedRoster {
    /// 32-byte RCP-012 MLS `group_id`.
    pub group_id: [u8; 32],
    /// MLS epoch for which this membership roster is authoritative.
    pub epoch: u64,
    /// Authorized device leaves in this epoch.
    pub members: Vec<AuthorizedMember>,
}

impl AuthorizedRoster {
    /// Extract a zero-secret [`AuthorizedRoster`] from an active RCP-012 [`MlsGroup`].
    pub fn from_mls_group(group: &MlsGroup) -> Result<Self, SfuError> {
        let members = group
            .members()?
            .into_iter()
            .map(AuthorizedMember::from)
            .collect();
        Ok(Self {
            group_id: group.group_id(),
            epoch: group.epoch(),
            members,
        })
    }

    /// Check whether `(leaf_index, peer_id, device_id, device_key)` is authorized in this roster
    /// using constant-time comparisons.
    #[must_use]
    pub fn contains_member(
        &self,
        leaf_index: u32,
        peer_id: &[u8; 32],
        device_id: &[u8; 32],
        device_key: &[u8; 32],
    ) -> bool {
        self.members.iter().any(|m| {
            m.leaf_index == leaf_index
                && bool::from(m.peer_id.ct_eq(peer_id))
                && bool::from(m.device_id.ct_eq(device_id))
                && bool::from(m.device_key.ct_eq(device_key))
        })
    }

    /// Check whether `(peer_id, device_id)` remains a member in this roster.
    #[must_use]
    pub fn contains_device(&self, peer_id: &[u8; 32], device_id: &[u8; 32]) -> bool {
        self.members.iter().any(|m| {
            bool::from(m.peer_id.ct_eq(peer_id)) && bool::from(m.device_id.ct_eq(device_id))
        })
    }
}

/// Verified participant identity admitted to an SFU room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedParticipant {
    /// Canonical zero-identifying SFU participant ID (`hex(device_id)`).
    pub participant_id: String,
    /// MLS leaf index (`< 256`).
    pub leaf_index: u32,
    /// Account `PeerId`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId`.
    pub device_id: [u8; 32],
    /// Certified Ed25519 device public key (`DK_pub`).
    pub device_key: [u8; 32],
    /// MLS epoch attested in the admission token.
    pub epoch: u64,
}

/// Deterministic CBOR Ed25519-signed SFU room admission credential (RCP-013 §8.2).
///
/// Proves to an untrusted SFU that the presenter owns a certified RCP-014 device key bound to a
/// specific `(room_id, group_id, epoch, leaf_index)` without ever sharing any MLS or SFrame
/// media decryption key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomAdmissionToken {
    /// Wire version (`1`).
    pub v: u8,
    /// Signature algorithm (`0x01` = Ed25519, per RCP-002 §12).
    pub alg: u8,
    /// 32-byte derived SFU room ID (§8.1).
    pub room_id: [u8; 32],
    /// 32-byte MLS `group_id` (RCP-012 §5.1).
    pub group_id: [u8; 32],
    /// MLS epoch at token issuance.
    pub epoch: u64,
    /// Sender's MLS leaf index (`< 256`).
    pub leaf_index: u32,
    /// Account `PeerId = SHA-256(cert.ak)`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || cert.dk)`.
    pub device_id: [u8; 32],
    /// Deterministic CBOR-encoded RCP-014 §3.2 `DeviceCertificate`.
    pub device_cert: Vec<u8>,
    /// Token issuance timestamp (Unix seconds).
    pub issued_at: u64,
    /// Token expiration timestamp (Unix seconds).
    pub expires_at: u64,
    /// 16-byte random anti-replay nonce.
    pub nonce: [u8; 16],
    /// 64-byte Ed25519 signature by `cert.dk` over `ADMISSION_TOKEN_LABEL || det_cbor(unsigned)`.
    pub sig: [u8; 64],
}

#[derive(Serialize)]
struct UnsignedWireToken<'a> {
    v: u8,
    alg: u8,
    room_id: &'a serde_bytes::Bytes,
    group_id: &'a serde_bytes::Bytes,
    epoch: u64,
    leaf_index: u32,
    peer_id: &'a serde_bytes::Bytes,
    device_id: &'a serde_bytes::Bytes,
    device_cert: &'a serde_bytes::Bytes,
    issued_at: u64,
    expires_at: u64,
    nonce: &'a serde_bytes::Bytes,
}

#[derive(Serialize, Deserialize)]
struct SignedWireToken {
    v: u8,
    alg: u8,
    room_id: ByteBuf,
    group_id: ByteBuf,
    epoch: u64,
    leaf_index: u32,
    peer_id: ByteBuf,
    device_id: ByteBuf,
    device_cert: ByteBuf,
    issued_at: u64,
    expires_at: u64,
    nonce: ByteBuf,
    sig: ByteBuf,
}

impl RoomAdmissionToken {
    /// Mint and sign a [`RoomAdmissionToken`] for an active RCP-012 [`MlsGroup`] using a fresh
    /// CSPRNG 16-byte nonce (RCP-013-MUST-018, SHOULD-004).
    pub fn sign_for_mls_group(
        group: &MlsGroup,
        device_key: &DeviceKeyPair,
        device_cert: &DeviceCertificate,
        room_id: [u8; 32],
        issued_at: u64,
        ttl_secs: u64,
    ) -> Result<Self, SfuError> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        Self::sign_with_nonce(
            room_id,
            group.group_id(),
            group.epoch(),
            group.own_leaf_index(),
            device_key,
            device_cert,
            issued_at,
            ttl_secs,
            nonce,
        )
    }

    /// Mint and sign a [`RoomAdmissionToken`] with an explicit 16-byte `nonce` (deterministic
    /// helper for KATs and tests).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_nonce(
        room_id: [u8; 32],
        group_id: [u8; 32],
        epoch: u64,
        leaf_index: u32,
        device_key: &DeviceKeyPair,
        device_cert: &DeviceCertificate,
        issued_at: u64,
        ttl_secs: u64,
        nonce: [u8; 16],
    ) -> Result<Self, SfuError> {
        if leaf_index >= MAX_LEAF_INDEX {
            return Err(SfuError::InvalidToken(format!(
                "leaf_index {leaf_index} >= {MAX_LEAF_INDEX}"
            )));
        }
        if ttl_secs > MAX_ADMISSION_TOKEN_TTL_SECS {
            return Err(SfuError::TokenTtlExceeded {
                ttl: ttl_secs,
                max: MAX_ADMISSION_TOKEN_TTL_SECS,
            });
        }
        let dk_pub = device_key.public_key_bytes();
        if !bool::from(dk_pub.ct_eq(&device_cert.dk)) {
            return Err(SfuError::InvalidDeviceCertificate(
                "device_key does not match device_cert.dk".into(),
            ));
        }
        let peer_id: [u8; 32] = Sha256::digest(device_cert.ak).into();
        let dev_id = device_id(&device_cert.dk);
        let cert_cbor = encode_device_certificate(device_cert)?;
        let expires_at = issued_at.saturating_add(ttl_secs);

        let mut token = Self {
            v: ADMISSION_TOKEN_VERSION,
            alg: ED25519,
            room_id,
            group_id,
            epoch,
            leaf_index,
            peer_id,
            device_id: dev_id,
            device_cert: cert_cbor,
            issued_at,
            expires_at,
            nonce,
            sig: [0u8; 64],
        };
        let input = token.signing_input()?;
        token.sig = device_key.sign(&input);
        Ok(token)
    }

    /// Construct the domain-separated signing input:
    /// `"RCP-013-room-admission-v1" || deterministic_cbor(map_without_sig)` (RCP-013-MUST-018).
    pub fn signing_input(&self) -> Result<Vec<u8>, SfuError> {
        let unsigned = UnsignedWireToken {
            v: self.v,
            alg: self.alg,
            room_id: serde_bytes::Bytes::new(&self.room_id),
            group_id: serde_bytes::Bytes::new(&self.group_id),
            epoch: self.epoch,
            leaf_index: self.leaf_index,
            peer_id: serde_bytes::Bytes::new(&self.peer_id),
            device_id: serde_bytes::Bytes::new(&self.device_id),
            device_cert: serde_bytes::Bytes::new(&self.device_cert),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            nonce: serde_bytes::Bytes::new(&self.nonce),
        };
        let cbor = to_deterministic_cbor(&unsigned)?;
        let mut out = Vec::with_capacity(ADMISSION_TOKEN_LABEL.len() + cbor.len());
        out.extend_from_slice(ADMISSION_TOKEN_LABEL);
        out.extend_from_slice(&cbor);
        Ok(out)
    }

    /// Encode this token to deterministic CBOR (RFC 8949 §4.2.1, RCP-013-MUST-018).
    pub fn to_cbor(&self) -> Result<Vec<u8>, SfuError> {
        let wire = SignedWireToken {
            v: self.v,
            alg: self.alg,
            room_id: ByteBuf::from(self.room_id.to_vec()),
            group_id: ByteBuf::from(self.group_id.to_vec()),
            epoch: self.epoch,
            leaf_index: self.leaf_index,
            peer_id: ByteBuf::from(self.peer_id.to_vec()),
            device_id: ByteBuf::from(self.device_id.to_vec()),
            device_cert: ByteBuf::from(self.device_cert.clone()),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            nonce: ByteBuf::from(self.nonce.to_vec()),
            sig: ByteBuf::from(self.sig.to_vec()),
        };
        Ok(to_deterministic_cbor(&wire)?)
    }

    /// Decode a [`RoomAdmissionToken`] from CBOR bytes, validating exact fixed field lengths.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SfuError> {
        let wire: SignedWireToken = ciborium::from_reader(bytes)
            .map_err(|e| SfuError::InvalidToken(format!("CBOR decode failed: {e}")))?;
        let fixed32 = |buf: &ByteBuf, name: &str| -> Result<[u8; 32], SfuError> {
            buf.as_slice().try_into().map_err(|_| {
                SfuError::InvalidToken(format!("{name} must be 32 bytes, got {}", buf.len()))
            })
        };
        let nonce: [u8; 16] = wire.nonce.as_slice().try_into().map_err(|_| {
            SfuError::InvalidToken(format!("nonce must be 16 bytes, got {}", wire.nonce.len()))
        })?;
        let sig: [u8; 64] = wire.sig.as_slice().try_into().map_err(|_| {
            SfuError::InvalidToken(format!("sig must be 64 bytes, got {}", wire.sig.len()))
        })?;
        Ok(Self {
            v: wire.v,
            alg: wire.alg,
            room_id: fixed32(&wire.room_id, "room_id")?,
            group_id: fixed32(&wire.group_id, "group_id")?,
            epoch: wire.epoch,
            leaf_index: wire.leaf_index,
            peer_id: fixed32(&wire.peer_id, "peer_id")?,
            device_id: fixed32(&wire.device_id, "device_id")?,
            device_cert: wire.device_cert.into_vec(),
            issued_at: wire.issued_at,
            expires_at: wire.expires_at,
            nonce,
            sig,
        })
    }

    /// Verify all cryptographic, structural, temporal, and roster-membership invariants of this
    /// admission token (RCP-013-MUST-019).
    pub fn verify(
        &self,
        expected_room_id: &[u8; 32],
        expected_group_id: &[u8; 32],
        roster: Option<&AuthorizedRoster>,
        now_secs: u64,
    ) -> Result<VerifiedParticipant, SfuError> {
        // 1. Version, algorithm (before crypto, RCP-002-MUST-064), and leaf index bounds.
        if self.v != ADMISSION_TOKEN_VERSION {
            return Err(SfuError::InvalidToken(format!(
                "unsupported token version {}",
                self.v
            )));
        }
        if self.alg != ED25519 {
            return Err(SfuError::UnsupportedAlgorithm(self.alg));
        }
        if self.leaf_index >= MAX_LEAF_INDEX {
            return Err(SfuError::InvalidToken(format!(
                "leaf_index {} >= {}",
                self.leaf_index, MAX_LEAF_INDEX
            )));
        }

        // 2. Temporal validity and TTL bound.
        if self.expires_at < self.issued_at {
            return Err(SfuError::InvalidToken("expires_at < issued_at".into()));
        }
        let ttl = self.expires_at - self.issued_at;
        if ttl > MAX_ADMISSION_TOKEN_TTL_SECS {
            return Err(SfuError::TokenTtlExceeded {
                ttl,
                max: MAX_ADMISSION_TOKEN_TTL_SECS,
            });
        }
        if now_secs < self.issued_at {
            return Err(SfuError::TokenNotYetValid {
                now: now_secs,
                issued_at: self.issued_at,
            });
        }
        if now_secs > self.expires_at {
            return Err(SfuError::TokenExpired {
                now: now_secs,
                expires_at: self.expires_at,
            });
        }

        // 3. Room and group binding (constant time).
        if !bool::from(self.room_id.ct_eq(expected_room_id)) {
            return Err(SfuError::RoomMismatch);
        }
        if !bool::from(self.group_id.ct_eq(expected_group_id)) {
            return Err(SfuError::GroupMismatch);
        }

        // 4. Decode and verify RCP-014 DeviceCertificate and peer_id / device_id bindings.
        let cert = decode_device_certificate(&self.device_cert)
            .map_err(|e| SfuError::InvalidDeviceCertificate(e.to_string()))?;
        cert.verify(&self.peer_id)
            .map_err(|e| SfuError::InvalidDeviceCertificate(e.to_string()))?;
        let derived_peer_id: [u8; 32] = Sha256::digest(cert.ak).into();
        if !bool::from(derived_peer_id.ct_eq(&self.peer_id)) {
            return Err(SfuError::InvalidDeviceCertificate(
                "peer_id does not match SHA-256(cert.ak)".into(),
            ));
        }
        let derived_device_id = device_id(&cert.dk);
        if !bool::from(derived_device_id.ct_eq(&self.device_id)) {
            return Err(SfuError::InvalidDeviceCertificate(
                "device_id does not match SHA-256(label || cert.dk)".into(),
            ));
        }

        // 5. Verify Ed25519 signature by cert.dk over domain-separated signing input.
        let vk = VerifyingKey::from_bytes(&cert.dk).map_err(|_| SfuError::InvalidSignature)?;
        let signature = Signature::from_bytes(&self.sig);
        let input = self.signing_input()?;
        vk.verify(&input, &signature)
            .map_err(|_| SfuError::InvalidSignature)?;

        // 6. Verify MLS roster membership & minimum epoch when a roster is configured.
        if let Some(roster) = roster {
            if !bool::from(roster.group_id.ct_eq(expected_group_id)) {
                return Err(SfuError::GroupMismatch);
            }
            if self.epoch < roster.epoch {
                return Err(SfuError::StaleEpoch {
                    got: self.epoch,
                    min_epoch: roster.epoch,
                });
            }
            if !roster.contains_member(self.leaf_index, &self.peer_id, &self.device_id, &cert.dk) {
                return Err(SfuError::UnauthorizedMember);
            }
        }

        Ok(VerifiedParticipant {
            participant_id: hex::encode(self.device_id),
            leaf_index: self.leaf_index,
            peer_id: self.peer_id,
            device_id: self.device_id,
            device_key: cert.dk,
            epoch: self.epoch,
        })
    }
}
