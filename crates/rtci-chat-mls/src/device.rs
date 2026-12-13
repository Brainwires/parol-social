//! RTCI Chat MLS device (`MlsDevice`): KeyPackage lifecycle, group creation, Welcome joining,
//! and persisted group restoration (RCP-012 §3, §4, §5, §10.3).

use crate::MlsError;
use crate::credential::{
    DeviceIdentity, DeviceTrustStore, MlsDeviceCredential, RtciChatIdentityProvider,
};
use crate::group::{MlsGroup, PersistedMlsGroup};
use crate::rules::RtciChatMlsRules;
use crate::wire::{
    GROUP_ID_LEN, MAX_KEY_PACKAGE_LIFETIME_SECS, MAX_KEY_PACKAGES_PER_DEVICE,
    MAX_MLS_MESSAGE_BYTES, MLS_CIPHER_SUITE_ID, WIRE_VERSION, generate_group_id,
};
use mls_rs::client_builder::{
    BaseConfig, ClientBuilder, WithCryptoProvider, WithGroupStateStorage, WithIdentityProvider,
    WithKeyPackageRepo, WithMlsRules,
};
use mls_rs::identity::SigningIdentity;
use mls_rs::storage_provider::in_memory::{InMemoryGroupStateStorage, InMemoryKeyPackageStorage};
use mls_rs::{CipherSuite, Client, CryptoProvider, ExtensionList, MlsMessage, ProtocolVersion};
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::crypto::{SignaturePublicKey, SignatureSecretKey};
use mls_rs_core::group::{GroupState, GroupStateStorage};
use mls_rs_core::key_package::KeyPackageData;
use mls_rs_core::time::MlsTime;
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Concrete `mls-rs` configuration type used by [`MlsDevice`] and [`MlsGroup`].
pub(crate) type RtciChatMlsConfig = WithKeyPackageRepo<
    InMemoryKeyPackageStorage,
    WithGroupStateStorage<
        InMemoryGroupStateStorage,
        WithMlsRules<
            RtciChatMlsRules,
            WithIdentityProvider<
                RtciChatIdentityProvider,
                WithCryptoProvider<RustCryptoProvider, BaseConfig>,
            >,
        >,
    >,
>;

/// A RTCI Chat device participating in MLS groups (RCP-012 §4, §5).
///
/// Holds the device's certified RCP-014 `DeviceKeyPair` (`DK`, zeroized on drop), its
/// `MlsDeviceCredential` wrapping the RCP-014 `DeviceCertificate`, its `DeviceTrustStore`,
/// and its in-memory KeyPackage & group-state storage.
pub struct MlsDevice {
    client: Client<RtciChatMlsConfig>,
    identity: DeviceIdentity,
    signing_secret: ZeroizedSigningSecret,
    trust: DeviceTrustStore,
    group_storage: InMemoryGroupStateStorage,
    key_package_storage: InMemoryKeyPackageStorage,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizedSigningSecret([u8; 64]);

impl MlsDevice {
    /// Construct a new MLS device from a RCP-014 [`DeviceKeyPair`] and its [`DeviceCertificate`].
    ///
    /// Verifies that `cert` is cryptographically valid and certifies `device_key`, and pins the
    /// MLS crypto provider exclusively to ciphersuite `0x0003`
    /// (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`, RCP-012-MUST-001).
    pub fn new(
        device_key: &DeviceKeyPair,
        cert: &DeviceCertificate,
        trust: DeviceTrustStore,
    ) -> Result<Self, MlsError> {
        // Verify cert binds this exact device key before constructing the client.
        let dk_pub = device_key.public_key_bytes();
        if !bool::from(cert.dk.ct_eq(&dk_pub)) {
            return Err(MlsError::SignatureKeyMismatch);
        }
        let cred = MlsDeviceCredential::from_certificate(cert)?;
        let identity = cred.verify_binding(&dk_pub)?;

        // Register our own account key as trusted if not already restricted to another key.
        // Build mls-rs Ed25519 keypair bytes (seed || public_key) in a zeroizing buffer.
        let mut kp_bytes = [0u8; 64];
        {
            let seed = device_key.secret_bytes();
            kp_bytes[..32].copy_from_slice(&*seed);
            kp_bytes[32..].copy_from_slice(&dk_pub);
        }
        let signing_secret = ZeroizedSigningSecret(kp_bytes);
        let sig_secret = SignatureSecretKey::new(signing_secret.0.to_vec());
        let sig_pub = SignaturePublicKey::new(dk_pub.to_vec());
        let signing_identity = SigningIdentity::new(cred.to_mls_credential()?, sig_pub);

        let group_storage = InMemoryGroupStateStorage::new();
        let key_package_storage = InMemoryKeyPackageStorage::new();

        // Restrict strictly to ciphersuite 0x0003 (RCP-012-MUST-001).
        let crypto =
            RustCryptoProvider::with_enabled_cipher_suites(vec![CipherSuite::CURVE25519_CHACHA]);

        let client = ClientBuilder::new()
            .crypto_provider(crypto)
            .identity_provider(RtciChatIdentityProvider::new(trust.clone()))
            .mls_rules(RtciChatMlsRules)
            .group_state_storage(group_storage.clone())
            .key_package_repo(key_package_storage.clone())
            .key_package_lifetime(Duration::from_secs(MAX_KEY_PACKAGE_LIFETIME_SECS))
            .signing_identity(signing_identity, sig_secret, CipherSuite::CURVE25519_CHACHA)
            .build();

        Ok(Self {
            client,
            identity,
            signing_secret,
            trust,
            group_storage,
            key_package_storage,
        })
    }

    /// Verified cryptographic identity of this device `(PeerId, DeviceId, AK_pub, DK_pub)`.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Account `PeerId = SHA-256(AK_pub)`.
    pub fn peer_id(&self) -> [u8; 32] {
        self.identity.peer_id
    }

    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`.
    pub fn device_id(&self) -> [u8; 32] {
        self.identity.device_id
    }

    /// Shared [`DeviceTrustStore`] used by this device and every group it creates or joins.
    pub fn trust_store(&self) -> &DeviceTrustStore {
        &self.trust
    }

    /// Number of currently stored (unconsumed) KeyPackages on this device.
    pub fn active_key_package_count(&self) -> usize {
        self.key_package_storage.key_packages().len()
    }

    /// Identifiers (`KeyPackageRef` bytes) of all currently stored unconsumed KeyPackages.
    pub fn active_key_package_ids(&self) -> Vec<Vec<u8>> {
        self.key_package_storage
            .key_packages()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    /// Delete an unconsumed KeyPackage secret entry from this device's in-memory storage.
    pub fn delete_key_package(&self, kp_id: &[u8]) {
        self.key_package_storage.delete(kp_id);
    }

    /// Compute the RFC 9420 `KeyPackageRef` storage identifier (`kp_id`) of a serialized
    /// `MLSMessage(KeyPackage)`.
    pub fn key_package_id(kp_bytes: &[u8]) -> Result<Vec<u8>, MlsError> {
        if kp_bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_package_bytes",
                actual: kp_bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        let msg = MlsMessage::from_bytes(kp_bytes)?;
        let kp = msg
            .as_key_package()
            .ok_or_else(|| MlsError::InvalidWireBody("MLSMessage is not a KeyPackage".into()))?;
        let cs = u16::from(kp.cipher_suite());
        if cs != MLS_CIPHER_SUITE_ID {
            return Err(MlsError::UnsupportedCipherSuite(cs));
        }
        let crypto =
            RustCryptoProvider::with_enabled_cipher_suites(vec![CipherSuite::CURVE25519_CHACHA]);
        let provider = crypto
            .cipher_suite_provider(CipherSuite::CURVE25519_CHACHA)
            .ok_or(MlsError::UnsupportedCipherSuite(MLS_CIPHER_SUITE_ID))?;
        let kp_ref = kp.to_reference(&provider).map_err(map_mls_error)?;
        Ok(kp_ref.to_vec())
    }

    /// Export the serialized secret entry (init key + leaf node key + metadata) for an unconsumed
    /// KeyPackage so it can be persisted in encrypted storage across restarts (RCP-012-MUST-002,
    /// MUST-011).
    pub fn export_key_package_entry(&self, kp_id: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let data = self.key_package_storage.get(kp_id)?;
        let encoded = data.mls_encode_to_vec().ok()?;
        let mut out = Zeroizing::new(Vec::with_capacity(1 + encoded.len()));
        out.push(WIRE_VERSION);
        out.extend_from_slice(&encoded);
        Some(out)
    }

    /// Restore an unconsumed KeyPackage secret entry exported by
    /// [`Self::export_key_package_entry`] back into this device's KeyPackage storage.
    pub fn import_key_package_entry(
        &self,
        kp_id: Vec<u8>,
        secret_blob: &[u8],
    ) -> Result<(), MlsError> {
        if kp_id.is_empty() {
            return Err(MlsError::InvalidPersistedState(
                "empty KeyPackage id".into(),
            ));
        }
        let already_present = self.key_package_storage.get(&kp_id).is_some();
        if !already_present {
            let active = self.active_key_package_count();
            if active >= MAX_KEY_PACKAGES_PER_DEVICE {
                return Err(MlsError::ResourceLimitExceeded {
                    what: "key_packages_per_device",
                    actual: active + 1,
                    max: MAX_KEY_PACKAGES_PER_DEVICE,
                });
            }
        }
        let (&version, mut rest) = secret_blob.split_first().ok_or_else(|| {
            MlsError::InvalidPersistedState("empty KeyPackage secret blob".into())
        })?;
        if version != WIRE_VERSION {
            return Err(MlsError::InvalidPersistedState(format!(
                "unsupported KeyPackage secret blob version {version}"
            )));
        }
        let data = KeyPackageData::mls_decode(&mut rest).map_err(|e| {
            MlsError::InvalidPersistedState(format!("KeyPackageData decode failed: {e}"))
        })?;
        if !rest.is_empty() {
            return Err(MlsError::InvalidPersistedState(
                "trailing bytes in KeyPackage secret blob".into(),
            ));
        }
        self.key_package_storage.insert(kp_id, data);
        Ok(())
    }

    /// Generate a single-use RFC 9420 `KeyPackage` encoded as `MLSMessage` bytes
    /// (RCP-012-MUST-011, MUST-013).
    ///
    /// Enforces `0 < lifetime_secs <= MAX_KEY_PACKAGE_LIFETIME_SECS` (30 days) and
    /// `active_key_package_count() < MAX_KEY_PACKAGES_PER_DEVICE` (64).
    pub fn generate_key_package(
        &self,
        now_secs: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<u8>, MlsError> {
        if lifetime_secs == 0 || lifetime_secs > MAX_KEY_PACKAGE_LIFETIME_SECS {
            return Err(MlsError::InvalidKeyPackageLifetime {
                not_before: now_secs,
                not_after: now_secs.saturating_add(lifetime_secs),
                now: now_secs,
            });
        }
        let active = self.active_key_package_count();
        if active >= MAX_KEY_PACKAGES_PER_DEVICE {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_packages_per_device",
                actual: active + 1,
                max: MAX_KEY_PACKAGES_PER_DEVICE,
            });
        }

        // Build a lightweight client clone with the caller's exact `lifetime_secs` while sharing
        // the exact same `key_package_storage` so the private init key is stored for Welcome join.
        let kp_client = self.client_with_lifetime(lifetime_secs)?;
        let msg = kp_client.generate_key_package_message(
            ExtensionList::default(),
            ExtensionList::default(),
            Some(MlsTime::from(now_secs)),
        )?;
        let bytes = msg.to_bytes()?;
        if bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_package_bytes",
                actual: bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Generate a pool of `count` fresh KeyPackages (RCP-012-SHOULD-001, MUST-013).
    pub fn generate_key_package_pool(
        &self,
        count: usize,
        now_secs: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<Vec<u8>>, MlsError> {
        let active = self.active_key_package_count();
        if active.saturating_add(count) > MAX_KEY_PACKAGES_PER_DEVICE {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_packages_per_device",
                actual: active.saturating_add(count),
                max: MAX_KEY_PACKAGES_PER_DEVICE,
            });
        }
        let mut pool = Vec::with_capacity(count);
        for _ in 0..count {
            pool.push(self.generate_key_package(now_secs, lifetime_secs)?);
        }
        Ok(pool)
    }

    /// Clear all unused stored KeyPackages and generate `count` fresh replacements
    /// (RCP-012-SHOULD-001).
    pub fn rotate_key_packages(
        &self,
        count: usize,
        now_secs: u64,
        lifetime_secs: u64,
    ) -> Result<Vec<Vec<u8>>, MlsError> {
        if count > MAX_KEY_PACKAGES_PER_DEVICE {
            return Err(MlsError::ResourceLimitExceeded {
                what: "key_packages_per_device",
                actual: count,
                max: MAX_KEY_PACKAGES_PER_DEVICE,
            });
        }
        for (id, _) in self.key_package_storage.key_packages() {
            self.key_package_storage.delete(&id);
        }
        self.generate_key_package_pool(count, now_secs, lifetime_secs)
    }

    /// Validate an incoming KeyPackage's size, protocol version, ciphersuite (`0x0003`),
    /// lifetime bounds at `now_secs`, and RCP-014 `DeviceCertificate` + trust store
    /// (RCP-012-MUST-001, MUST-007, MUST-008, MUST-011, MUST-013).
    pub fn validate_key_package(
        &self,
        kp_bytes: &[u8],
        now_secs: u64,
    ) -> Result<DeviceIdentity, MlsError> {
        validate_key_package_bytes(kp_bytes, now_secs, &self.trust)
    }

    /// Create a new MLS group with a freshly generated domain-separated 32-byte `group_id`
    /// (RCP-012-MUST-001, MUST-010).
    pub fn create_group(&self, now_secs: u64) -> Result<MlsGroup, MlsError> {
        self.create_group_with_id(generate_group_id(), now_secs)
    }

    /// Create a new MLS group with a caller-supplied 32-byte `group_id` (RCP-012-MUST-010).
    pub fn create_group_with_id(
        &self,
        group_id: [u8; 32],
        now_secs: u64,
    ) -> Result<MlsGroup, MlsError> {
        let mut group = self.client.create_group_with_id(
            group_id.to_vec(),
            ExtensionList::default(),
            ExtensionList::default(),
            Some(MlsTime::from(now_secs)),
        )?;
        group.write_to_storage()?;
        Ok(MlsGroup::new(
            group,
            group_id,
            self.group_storage.clone(),
            self.trust.clone(),
        ))
    }

    /// Join an existing MLS group from a serialized RFC 9420 `Welcome` message
    /// (RCP-012-MUST-001, MUST-007, MUST-008, MUST-010, MUST-011, MUST-019).
    ///
    /// Verifies the Welcome's ciphersuite, all leaf credentials in the ratchet tree against
    /// [`DeviceTrustStore`], 32-byte `group_id`, and deletes the consumed KeyPackage from local
    /// storage so it cannot be reused.
    pub fn join_from_welcome(
        &self,
        welcome_bytes: &[u8],
        now_secs: u64,
    ) -> Result<MlsGroup, MlsError> {
        if welcome_bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: welcome_bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }

        let welcome = MlsMessage::from_bytes(welcome_bytes)?;
        if let Some(cs) = welcome.cipher_suite()
            && u16::from(cs) != MLS_CIPHER_SUITE_ID
        {
            return Err(MlsError::UnsupportedCipherSuite(u16::from(cs)));
        }

        let (mut group, _info) = self
            .client
            .join_group(None, &welcome, Some(MlsTime::from(now_secs)))
            .map_err(map_mls_error)?;

        let cs = u16::from(group.cipher_suite());
        if cs != MLS_CIPHER_SUITE_ID {
            return Err(MlsError::UnsupportedCipherSuite(cs));
        }

        let gid_slice = group.group_id();
        let group_id: [u8; 32] = gid_slice
            .try_into()
            .map_err(|_| MlsError::InvalidGroupIdLength(gid_slice.len()))?;

        // Enforce MAX_GROUP_MEMBERS on the joined ratchet tree (MUST-013).
        let member_count = group.roster().members_iter().count();
        if member_count > crate::wire::MAX_GROUP_MEMBERS {
            return Err(MlsError::ResourceLimitExceeded {
                what: "group_members",
                actual: member_count,
                max: crate::wire::MAX_GROUP_MEMBERS,
            });
        }

        // Persist immediately — this also deletes the consumed KeyPackage from
        // `key_package_storage` (RCP-012-MUST-011).
        group.write_to_storage()?;

        Ok(MlsGroup::new(
            group,
            group_id,
            self.group_storage.clone(),
            self.trust.clone(),
        ))
    }

    /// Restore an [`MlsGroup`] from a persisted CBOR state blob created by
    /// [`MlsGroup::serialize_state`] (RCP-012-MUST-026).
    pub fn restore_group(&self, persisted_bytes: &[u8]) -> Result<MlsGroup, MlsError> {
        let persisted = PersistedMlsGroup::from_cbor(persisted_bytes)?;
        let mut storage = self.group_storage.clone();
        storage
            .write(
                GroupState {
                    id: persisted.group_id.to_vec(),
                    data: Zeroizing::new(persisted.snapshot.clone()),
                },
                Vec::new(),
                Vec::new(),
            )
            .map_err(|e| MlsError::InvalidPersistedState(e.to_string()))?;

        let group = self
            .client
            .load_group(&persisted.group_id)
            .map_err(|e| MlsError::InvalidPersistedState(e.to_string()))?;

        let cs = u16::from(group.cipher_suite());
        if cs != MLS_CIPHER_SUITE_ID {
            return Err(MlsError::UnsupportedCipherSuite(cs));
        }
        if group.group_id().len() != GROUP_ID_LEN {
            return Err(MlsError::InvalidGroupIdLength(group.group_id().len()));
        }

        Ok(MlsGroup::with_commit_history(
            group,
            persisted.group_id,
            self.group_storage.clone(),
            self.trust.clone(),
            persisted.accepted_commits.clone(),
        ))
    }

    fn client_with_lifetime(
        &self,
        lifetime_secs: u64,
    ) -> Result<Client<RtciChatMlsConfig>, MlsError> {
        let (signing_identity, _) = self.client.signing_identity()?;
        let sig_secret = SignatureSecretKey::new(self.signing_secret.0.to_vec());
        let crypto =
            RustCryptoProvider::with_enabled_cipher_suites(vec![CipherSuite::CURVE25519_CHACHA]);

        Ok(ClientBuilder::new()
            .crypto_provider(crypto)
            .identity_provider(RtciChatIdentityProvider::new(self.trust.clone()))
            .mls_rules(RtciChatMlsRules)
            .group_state_storage(self.group_storage.clone())
            .key_package_repo(self.key_package_storage.clone())
            .key_package_lifetime(Duration::from_secs(lifetime_secs))
            .signing_identity(
                signing_identity.clone(),
                sig_secret,
                CipherSuite::CURVE25519_CHACHA,
            )
            .build())
    }
}

/// Validate raw serialized `MLSMessage(KeyPackage)` bytes against all RCP-012 rules
/// (size, version, ciphersuite `0x0003`, lifetime window, and RCP-014 credential + trust store).
pub(crate) fn validate_key_package_bytes(
    kp_bytes: &[u8],
    now_secs: u64,
    trust: &DeviceTrustStore,
) -> Result<DeviceIdentity, MlsError> {
    if kp_bytes.len() > MAX_MLS_MESSAGE_BYTES {
        return Err(MlsError::ResourceLimitExceeded {
            what: "key_package_bytes",
            actual: kp_bytes.len(),
            max: MAX_MLS_MESSAGE_BYTES,
        });
    }

    let msg = MlsMessage::from_bytes(kp_bytes)?;
    let kp = msg
        .as_key_package()
        .ok_or_else(|| MlsError::InvalidWireBody("MLSMessage is not a KeyPackage".into()))?;

    if kp.version() != ProtocolVersion::MLS_10 {
        return Err(MlsError::UnsupportedProtocolVersion(u16::from(
            kp.version(),
        )));
    }

    let cs = u16::from(kp.cipher_suite());
    if cs != MLS_CIPHER_SUITE_ID {
        return Err(MlsError::UnsupportedCipherSuite(cs));
    }

    // Enforce bounded KeyPackage lifetime (RCP-012-MUST-011).
    let expected_na = kp
        .expiration()
        .map_err(|_| MlsError::InvalidKeyPackageLifetime {
            not_before: 0,
            not_after: 0,
            now: now_secs,
        })?
        .seconds_since_epoch();
    let (nb, na) = extract_key_package_lifetime(kp_bytes).unwrap_or((0, expected_na));
    if na != expected_na
        || na < nb
        || na - nb > MAX_KEY_PACKAGE_LIFETIME_SECS
        || now_secs < nb
        || now_secs > na
    {
        return Err(MlsError::InvalidKeyPackageLifetime {
            not_before: nb,
            not_after: na,
            now: now_secs,
        });
    }

    // Enforce RCP-014 DeviceCertificate & trust store checks (MUST-006, MUST-007, MUST-008).
    trust.verify_signing_identity(kp.signing_identity())
}

/// Extract `(not_before, not_after)` from an RFC 9420 TLS-encoded `MLSMessage(KeyPackage)`.
fn extract_key_package_lifetime(kp_bytes: &[u8]) -> Result<(u64, u64), MlsError> {
    let mut r = kp_bytes;
    // MLSMessage header: version (u16), wire_format (u16 = 0x0005 KeyPackage)
    let _msg_ver = u16::mls_decode(&mut r)?;
    let _wire_fmt = u16::mls_decode(&mut r)?;
    // KeyPackage: version (u16), cipher_suite (u16), init_key<V>
    let _kp_ver = u16::mls_decode(&mut r)?;
    let _cs = u16::mls_decode(&mut r)?;
    let _init_key: Vec<u8> = mls_rs_codec::byte_vec::mls_decode(&mut r)?;
    // LeafNode: encryption_key<V>, signature_key<V>
    let _enc_key: Vec<u8> = mls_rs_codec::byte_vec::mls_decode(&mut r)?;
    let _sig_key: Vec<u8> = mls_rs_codec::byte_vec::mls_decode(&mut r)?;
    // Credential: credential_type (u16 = 1 Basic), identity<V>
    let cred_type = u16::mls_decode(&mut r)?;
    if cred_type != 1 {
        return Err(MlsError::InvalidCredential(format!(
            "unsupported credential type {cred_type}"
        )));
    }
    let _ident: Vec<u8> = mls_rs_codec::byte_vec::mls_decode(&mut r)?;
    // Capabilities: 5 variable-length vectors (versions, ciphersuites, extensions, proposals, credentials)
    for _ in 0..5 {
        let _cap: Vec<u8> = mls_rs_codec::byte_vec::mls_decode(&mut r)?;
    }
    // leaf_node_source: 1u8 = key_package, followed by Lifetime { not_before: u64, not_after: u64 }
    let source = u8::mls_decode(&mut r)?;
    if source != 1 {
        return Err(MlsError::InvalidWireBody(format!(
            "KeyPackage leaf_node_source must be 1, got {source}"
        )));
    }
    let not_before = u64::mls_decode(&mut r)?;
    let not_after = u64::mls_decode(&mut r)?;
    Ok((not_before, not_after))
}

/// Map `mls_rs::error::MlsError` into typed [`MlsError`] variants when an identity or
/// ciphersuite error bubbled through the engine.
pub(crate) fn map_mls_error(err: mls_rs::error::MlsError) -> MlsError {
    match err {
        mls_rs::error::MlsError::UnsupportedCipherSuite(cs) => {
            MlsError::UnsupportedCipherSuite(u16::from(cs))
        }
        mls_rs::error::MlsError::UnsupportedProtocolVersion(v) => {
            MlsError::UnsupportedProtocolVersion(u16::from(v))
        }
        mls_rs::error::MlsError::IdentityProviderError(any) => {
            if let Some(inner) = any.inner_dyn_error().downcast_ref::<MlsError>() {
                match inner {
                    MlsError::InvalidCredential(s) => MlsError::InvalidCredential(s.clone()),
                    MlsError::InvalidDeviceCertificate(s) => {
                        MlsError::InvalidDeviceCertificate(s.clone())
                    }
                    MlsError::SignatureKeyMismatch => MlsError::SignatureKeyMismatch,
                    MlsError::UntrustedAccountKey => MlsError::UntrustedAccountKey,
                    MlsError::DeviceNotInDeviceList => MlsError::DeviceNotInDeviceList,
                    MlsError::DeviceRevoked => MlsError::DeviceRevoked,
                    other => MlsError::Engine(other.to_string()),
                }
            } else {
                MlsError::InvalidCredential(any.to_string())
            }
        }
        mls_rs::error::MlsError::MlsRulesError(any) => {
            if let Some(MlsError::ResourceLimitExceeded { what, actual, max }) =
                any.inner_dyn_error().downcast_ref::<MlsError>()
            {
                MlsError::ResourceLimitExceeded {
                    what,
                    actual: *actual,
                    max: *max,
                }
            } else {
                MlsError::Engine(any.to_string())
            }
        }
        other => MlsError::Engine(other.to_string()),
    }
}
