//! RCP-014 device leaf credentials and `IdentityProvider` verification (RCP-012 §4).

use crate::{MlsError, wire::WIRE_VERSION};
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::{Credential, CredentialType, SigningIdentity};
use mls_rs::{ExtensionList, IdentityProvider};
use mls_rs_core::identity::MemberValidationContext;
use mls_rs_core::time::MlsTime;
use rtci_chat_crypto::device::{DeviceCertificate, device_id};
use rtci_chat_protocol::det_cbor::to_deterministic_cbor;
use rtci_chat_protocol::device::{
    DeviceList, decode_device_certificate, encode_device_certificate,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

/// Verified identity of a RTCI Chat MLS leaf device (RCP-012 §4.1, MUST-004).
///
/// Contains strictly cryptographic identifiers — no username, email, phone, or label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceIdentity {
    /// Account `PeerId = SHA-256(AK_pub)`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`.
    pub device_id: [u8; 32],
    /// Account Ed25519 public key (`AK_pub`).
    pub account_key: [u8; 32],
    /// Device Ed25519 public key (`DK_pub`), which is also the MLS leaf signing key.
    pub device_key: [u8; 32],
}

/// Deterministic CBOR leaf credential carried inside an RFC 9420 `BasicCredential`
/// (RCP-012 §4.2, MUST-005).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsDeviceCredential {
    /// Credential version (MUST be `1`).
    pub v: u8,
    /// RCP-014 §3.2 CBOR-encoded `DeviceCertificate`.
    pub cert: Vec<u8>,
    /// Account `PeerId = SHA-256(cert.ak)`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || cert.dk)`.
    pub device_id: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct WireMlsDeviceCredential {
    v: u8,
    cert: ByteBuf,
    peer_id: ByteBuf,
    device_id: ByteBuf,
}

impl MlsDeviceCredential {
    /// Build a credential from a verified RCP-014 [`DeviceCertificate`].
    pub fn from_certificate(cert: &DeviceCertificate) -> Result<Self, MlsError> {
        let peer_id = cert.peer_id();
        cert.verify(&peer_id)
            .map_err(|e| MlsError::InvalidDeviceCertificate(e.to_string()))?;
        let cert_cbor = encode_device_certificate(cert)?;
        Ok(Self {
            v: WIRE_VERSION,
            cert: cert_cbor,
            peer_id,
            device_id: cert.device_id(),
        })
    }

    /// Encode to deterministic CBOR (RFC 8949 §4.2.1; RCP-012-MUST-005).
    pub fn to_cbor(&self) -> Result<Vec<u8>, MlsError> {
        let wire = WireMlsDeviceCredential {
            v: self.v,
            cert: ByteBuf::from(self.cert.clone()),
            peer_id: ByteBuf::from(self.peer_id.to_vec()),
            device_id: ByteBuf::from(self.device_id.to_vec()),
        };
        Ok(to_deterministic_cbor(&wire)?)
    }

    /// Decode from CBOR (without cryptographic verification — call [`Self::verify_binding`]).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, MlsError> {
        let wire: WireMlsDeviceCredential = ciborium::from_reader(bytes)
            .map_err(|e| MlsError::InvalidCredential(format!("CBOR decode failed: {e}")))?;
        if wire.v != WIRE_VERSION {
            return Err(MlsError::InvalidCredential(format!(
                "unsupported credential version {}",
                wire.v
            )));
        }
        let peer_id: [u8; 32] = wire.peer_id.as_slice().try_into().map_err(|_| {
            MlsError::InvalidCredential(format!(
                "peer_id must be 32 bytes, got {}",
                wire.peer_id.len()
            ))
        })?;
        let device_id: [u8; 32] = wire.device_id.as_slice().try_into().map_err(|_| {
            MlsError::InvalidCredential(format!(
                "device_id must be 32 bytes, got {}",
                wire.device_id.len()
            ))
        })?;
        Ok(Self {
            v: wire.v,
            cert: wire.cert.into_vec(),
            peer_id,
            device_id,
        })
    }

    /// Wrap into an RFC 9420 `BasicCredential` (`credential_type = 0x0001`).
    pub fn to_mls_credential(&self) -> Result<Credential, MlsError> {
        Ok(BasicCredential::new(self.to_cbor()?).into_credential())
    }

    /// Extract from an RFC 9420 `Credential` (rejecting non-Basic credentials).
    pub fn from_mls_credential(cred: &Credential) -> Result<Self, MlsError> {
        let Credential::Basic(basic) = cred else {
            return Err(MlsError::InvalidCredential(
                "MLS leaf credential must be BasicCredential (0x0001)".into(),
            ));
        };
        Self::from_cbor(&basic.identifier)
    }

    /// Perform cryptographic verification of the credential and its binding to an MLS
    /// `signature_key` (RCP-012-MUST-006, MUST-007).
    pub fn verify_binding(&self, signature_key: &[u8]) -> Result<DeviceIdentity, MlsError> {
        if self.v != WIRE_VERSION {
            return Err(MlsError::InvalidCredential(format!(
                "unsupported credential version {}",
                self.v
            )));
        }
        let cert = decode_device_certificate(&self.cert)
            .map_err(|e| MlsError::InvalidDeviceCertificate(e.to_string()))?;

        // Check PeerId = SHA-256(cert.ak) in constant time.
        let derived_peer_id: [u8; 32] = Sha256::digest(cert.ak).into();
        if !bool::from(derived_peer_id.ct_eq(&self.peer_id)) {
            return Err(MlsError::InvalidDeviceCertificate(
                "credential peer_id does not match SHA-256(cert.ak)".into(),
            ));
        }

        // Check DeviceId = SHA-256("RCP-014-device-id-v1" || cert.dk) in constant time.
        let derived_device_id = device_id(&cert.dk);
        if !bool::from(derived_device_id.ct_eq(&self.device_id)) {
            return Err(MlsError::InvalidDeviceCertificate(
                "credential device_id does not match derived device_id(cert.dk)".into(),
            ));
        }

        // Verify RCP-014 DeviceCertificate algorithms and Ed25519 signature.
        cert.verify(&self.peer_id)
            .map_err(|e| MlsError::InvalidDeviceCertificate(e.to_string()))?;

        // Bind MLS leaf signing key == cert.dk in constant time (MUST-006).
        if signature_key.len() != 32 || !bool::from(signature_key.ct_eq(&cert.dk)) {
            return Err(MlsError::SignatureKeyMismatch);
        }

        Ok(DeviceIdentity {
            peer_id: self.peer_id,
            device_id: self.device_id,
            account_key: cert.ak,
            device_key: cert.dk,
        })
    }
}

/// Interior trust policy shared between an [`crate::MlsDevice`] and its [`crate::MlsGroup`]s.
#[derive(Default, Debug)]
struct TrustInner {
    /// Known trusted account keys (`PeerId -> AK_pub`).
    trusted_accounts: BTreeMap<[u8; 32], [u8; 32]>,
    /// Accepted RCP-014 device lists (`PeerId -> DeviceList`).
    device_lists: BTreeMap<[u8; 32], DeviceList>,
    /// Explicitly revoked device IDs.
    revoked_devices: BTreeSet<[u8; 32]>,
    /// When true, reject any PeerId not explicitly present in `trusted_accounts` or `device_lists`.
    require_known_account: bool,
}

/// Contact trust anchor, RCP-014 `DeviceList` registry, and revocation set enforced on every
/// MLS Welcome, Add, Update, Commit, and KeyPackage (RCP-012-MUST-008).
///
/// Cloning shares the underlying store via `Arc`, so updating a contact's `DeviceList` or
/// revoking a device immediately takes effect for every active group on the device.
#[derive(Clone, Default, Debug)]
pub struct DeviceTrustStore {
    inner: Arc<Mutex<TrustInner>>,
}

impl DeviceTrustStore {
    /// Create an empty trust store (self-certified credentials verified cryptographically;
    /// any registered contact `AK` or `DeviceList` is enforced when present).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a strict trust store that ALSO rejects any account whose `PeerId` has not been
    /// explicitly registered via [`Self::trust_account`] or [`Self::set_device_list`].
    pub fn strict() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TrustInner {
                require_known_account: true,
                ..TrustInner::default()
            })),
        }
    }

    /// Register a trusted account key (`AK_pub`) for `PeerId = SHA-256(AK_pub)`.
    pub fn trust_account(&self, account_key: [u8; 32]) -> [u8; 32] {
        let peer_id: [u8; 32] = Sha256::digest(account_key).into();
        let mut guard = self.inner.lock().expect("trust store lock poisoned");
        guard.trusted_accounts.insert(peer_id, account_key);
        peer_id
    }

    /// Install an accepted RCP-014 `DeviceList` for `account_key` (verifying the list signature
    /// first!). Also registers `account_key` as the trusted account key for its `PeerId`.
    pub fn set_device_list(
        &self,
        account_key: [u8; 32],
        list: DeviceList,
    ) -> Result<[u8; 32], MlsError> {
        list.verify(&account_key)
            .map_err(|e| MlsError::InvalidDeviceCertificate(format!("device list invalid: {e}")))?;
        let peer_id: [u8; 32] = Sha256::digest(account_key).into();
        let mut guard = self.inner.lock().expect("trust store lock poisoned");
        guard.trusted_accounts.insert(peer_id, account_key);
        guard.device_lists.insert(peer_id, list);
        Ok(peer_id)
    }

    /// Mark a device ID as revoked; any subsequent credential verification for this device fails.
    pub fn revoke_device(&self, device_id: [u8; 32]) {
        let mut guard = self.inner.lock().expect("trust store lock poisoned");
        guard.revoked_devices.insert(device_id);
    }

    /// Verify a `SigningIdentity` against RCP-012 MUST-006, MUST-007, and MUST-008.
    pub fn verify_signing_identity(
        &self,
        signing_identity: &SigningIdentity,
    ) -> Result<DeviceIdentity, MlsError> {
        let cred = MlsDeviceCredential::from_mls_credential(&signing_identity.credential)?;
        let identity = cred.verify_binding(signing_identity.signature_key.as_ref())?;

        let guard = self.inner.lock().expect("trust store lock poisoned");

        // Check revocation list first.
        if guard.revoked_devices.contains(&identity.device_id) {
            return Err(MlsError::DeviceRevoked);
        }

        // Check strict known-account requirement if enabled.
        if guard.require_known_account
            && !guard.trusted_accounts.contains_key(&identity.peer_id)
            && !guard.device_lists.contains_key(&identity.peer_id)
        {
            return Err(MlsError::UntrustedAccountKey);
        }

        // If we hold a trusted AK for this PeerId, enforce constant-time equality.
        if let Some(expected_ak) = guard.trusted_accounts.get(&identity.peer_id)
            && !bool::from(expected_ak.ct_eq(&identity.account_key))
        {
            return Err(MlsError::UntrustedAccountKey);
        }

        // If we hold an accepted RCP-014 DeviceList for this PeerId, require `(device_id, dk)`
        // to be an active member of that list.
        if let Some(list) = guard.device_lists.get(&identity.peer_id) {
            let found = list.devices.iter().any(|entry| {
                bool::from(entry.id.ct_eq(&identity.device_id))
                    && bool::from(entry.dk.ct_eq(&identity.device_key))
            });
            if !found {
                return Err(MlsError::DeviceNotInDeviceList);
            }
        }

        Ok(identity)
    }
}

/// `mls-rs` [`IdentityProvider`] enforcing RCP-012 §4 (`DeviceCertificate`, `PeerId`,
/// `DeviceList`, revocation, and update continuity) on every MLS operation.
#[derive(Clone, Debug)]
pub struct RtciChatIdentityProvider {
    trust: DeviceTrustStore,
}

impl RtciChatIdentityProvider {
    pub fn new(trust: DeviceTrustStore) -> Self {
        Self { trust }
    }

    pub fn trust_store(&self) -> &DeviceTrustStore {
        &self.trust
    }

    /// Check RCP-012-MUST-009 leaf update continuity directly on two `(credential, signing_key)`
    /// pairs without exposing `mls-rs` internal types.
    pub fn is_valid_successor(
        &self,
        predecessor: &MlsDeviceCredential,
        predecessor_sig_key: &[u8; 32],
        successor: &MlsDeviceCredential,
        successor_sig_key: &[u8; 32],
    ) -> Result<bool, MlsError> {
        let old_si = SigningIdentity::new(
            predecessor.to_mls_credential()?,
            mls_rs_core::crypto::SignaturePublicKey::new(predecessor_sig_key.to_vec()),
        );
        let new_si = SigningIdentity::new(
            successor.to_mls_credential()?,
            mls_rs_core::crypto::SignaturePublicKey::new(successor_sig_key.to_vec()),
        );
        self.valid_successor(&old_si, &new_si, &ExtensionList::default())
    }
}

impl IdentityProvider for RtciChatIdentityProvider {
    type Error = MlsError;

    fn validate_member(
        &self,
        signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> Result<(), Self::Error> {
        self.trust.verify_signing_identity(signing_identity)?;
        Ok(())
    }

    fn validate_external_sender(
        &self,
        signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> Result<(), Self::Error> {
        self.trust.verify_signing_identity(signing_identity)?;
        Ok(())
    }

    /// Unique canonical identity bytes per device leaf: `peer_id (32) || device_id (32)`.
    ///
    /// Checks cryptographic credential binding (not the live revocation/device-list filter) so an
    /// already-revoked or unlinked leaf can still be identified and removed from an active group.
    fn identity(
        &self,
        signing_identity: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<Vec<u8>, Self::Error> {
        let cred = MlsDeviceCredential::from_mls_credential(&signing_identity.credential)?;
        let id = cred.verify_binding(signing_identity.signature_key.as_ref())?;
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&id.peer_id);
        out.extend_from_slice(&id.device_id);
        Ok(out)
    }

    /// Enforce RCP-012-MUST-009: an in-place leaf Update MUST preserve `(peer_id, device_id)`
    /// and pass full credential verification.
    fn valid_successor(
        &self,
        predecessor: &SigningIdentity,
        successor: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<bool, Self::Error> {
        let old = self.trust.verify_signing_identity(predecessor)?;
        let new = self.trust.verify_signing_identity(successor)?;
        let same_peer = bool::from(old.peer_id.ct_eq(&new.peer_id));
        let same_device = bool::from(old.device_id.ct_eq(&new.device_id));
        Ok(same_peer && same_device)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::BASIC]
    }
}
