//! This device's identity under RCP-014 (§3.1, §3.2, §3.4, §5.1).
//!
//! An account is an Ed25519 key, the **account key**; its PeerId is unchanged from RCP-002.
//! Each device holds a **device key** of its own, a certificate the account key signed over
//! it, and its own pre-keys, signed by the device key. The account key itself is on
//! link-capable devices only (RCP-014-MUST-003).
//!
//! The pre-keys are post-quantum (RCP-002 §11.1, RCP-014 §3.4 v0.2): an ML-KEM-1024 last-resort
//! pre-key signed together with the SPK (RCP-002-MUST-050) and a pool of signed one-time PQ
//! pre-keys (MUST-051), all by the device key (§11.8). Their secrets are the 64-byte seeds
//! (RCP-015-MAY-002), stored with the classical pre-key secrets and zeroized in memory
//! (RCP-002-MUST-062). The device's list entry says `pq` (RCP-014-MUST-111).
//!
//! The signed pre-keys rotate (RCP-002 §6.4, §11.9): a *generation* is an SPK and the PQSPK
//! signed with it. [`OwnDevice::rotate_signed_prekeys`] makes a new generation once the
//! current one is a rotation period old ([`SPK_ROTATION_SECS`], SHOULD-005), keeps the one
//! before it for one more period so that a handshake already under way against it still
//! completes (SHOULD-002, SHOULD-006, MUST-057), and deletes (zeroizes) a generation once it
//! is two periods old (MUST-031; its PQSPK with it, MUST-062).

use rand::RngCore;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle};
use rtci_chat_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use rtci_chat_crypto::mlkem::{KEM_ID, ML_KEM_1024_SEED_LEN};
use rtci_chat_crypto::pqxdh::{
    DevicePreKeyBundleKind, MAX_PQOPKS_PER_BUNDLE, PqDevicePreKeyBundle, PqOneTimePreKeyPair,
    PqPreKeys, PqSignedPreKey,
};
use rtci_chat_crypto::{IdentityKeyPair, OneTimePreKey};
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::device::{DeviceEntry, DeviceList, DeviceListError};
use rtci_chat_protocol::device::{decode_device_certificate, encode_device_certificate};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CoreError;
use crate::session::DeviceId;

/// How many one-time pre-keys a device keeps in its bundle.
pub const ONE_TIME_PREKEYS: usize = 8;
/// How many one-time PQ pre-keys a device keeps in its bundle: as many as a bundle may carry
/// (RCP-002-MUST-049).
pub const PQ_ONE_TIME_PREKEYS: usize = MAX_PQOPKS_PER_BUNDLE;
/// Whether this device publishes post-quantum bundles (RCP-002 §11.8): every device of this
/// revision does. The constant exists so that a test build can be made to publish classical
/// bundles and show that the post-quantum checks fail it.
const PUBLISH_PQ: bool = true;
/// How long a signed pre-key generation is current (RCP-002-SHOULD-005: 7 to 30 days). The
/// generation before it is kept for one more period (SHOULD-006) and a generation is deleted
/// once it is two periods old (MUST-031).
pub const SPK_ROTATION_SECS: u64 = 7 * 24 * 60 * 60;
/// The longest rotation period RCP-002-SHOULD-005 allows; a longer one asked for is clamped.
pub const SPK_ROTATION_MAX_SECS: u64 = 30 * 24 * 60 * 60;

/// One signed pre-key generation (RCP-002 §6.4): the SPK and, in a post-quantum generation,
/// the last-resort PQ pre-key signed together with it (RCP-002-MUST-050; §11.9: the two
/// rotate together and are deleted together). Secrets zeroize on drop.
struct Generation {
    spk: SignedPreKey,
    pqspk: Option<PqSignedPreKey>,
    /// When the generation became current (Unix seconds); `None` until the first rotation
    /// check stamps it (a device made without a clock, a store written before rotation).
    created: Option<u64>,
}

impl Generation {
    fn is_post_quantum(&self) -> bool {
        self.pqspk.is_some()
    }
}

/// A signed pre-key generation a `HandshakeInit` named (RCP-002 §5.3 step 1, §11.6 rule 9):
/// copies of its secrets for one handshake, zeroized on drop.
pub struct NamedGeneration {
    /// The SPK's secret.
    pub spk_secret: x25519_dalek::StaticSecret,
    /// The generation's last-resort PQ pre-key; `None` for a classical generation.
    pub pqspk: Option<PqSignedPreKey>,
}

/// The device's own RCP-014 identity: its account's key (the secret only when link-capable),
/// its device key, its certificate and its pre-keys.
pub struct OwnDevice {
    /// The account key's secret: held by link-capable devices only (RCP-014-MUST-003).
    account: Option<IdentityKeyPair>,
    account_public: [u8; 32],
    peer_id: PeerId,
    device: DeviceKeyPair,
    cert: DeviceCertificate,
    /// The signed pre-key generation in the bundle: the SPK and the last-resort PQ pre-key
    /// (PQSPK) signed with it (`None` in a build that publishes classical bundles).
    current: Generation,
    /// The generation before it, kept for one rotation period so that a handshake against
    /// it still completes (RCP-002-SHOULD-002, SHOULD-006, MUST-057), then deleted (MUST-031).
    previous: Option<Generation>,
    opks: Vec<OneTimePreKeyPair>,
    next_opk_id: u32,
    /// The one-time PQ pre-keys (PQOPK), each used once.
    pqopks: Vec<PqOneTimePreKeyPair>,
    next_pqopk_id: u32,
}

/// The parts of an [`OwnDevice`] a store keeps (the account key's secret is stored where the
/// identity always was). Secrets are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StoredDevice {
    pub device_secret: [u8; 32],
    #[zeroize(skip)]
    pub account_public: [u8; 32],
    /// The certificate as the CBOR map of RCP-014 §3.2.
    #[zeroize(skip)]
    pub certificate: Vec<u8>,
    /// The pre-key secrets, CBOR.
    pub prekeys: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPreKeys {
    spk_id: u32,
    spk_secret: [u8; 32],
    spk_sig: Vec<u8>,
    opks: Vec<StoredOpk>,
    next_opk_id: u32,
    /// The PQSPK as its id and 64-byte seed `d || z` (RCP-015-MAY-002); absent in a store
    /// written before post-quantum pre-keys, which then gets new pre-keys.
    #[serde(default)]
    pqspk: Option<StoredPqKey>,
    #[serde(default)]
    pqopks: Vec<StoredPqKey>,
    #[serde(default)]
    next_pqopk_id: u32,
    /// When the current generation became current; absent in a store written before
    /// rotation, whose generation is then stamped at the first rotation check.
    #[serde(default)]
    spk_created: Option<u64>,
    /// The previous generation (RCP-002-SHOULD-006), until it is deleted (MUST-031).
    #[serde(default)]
    previous: Option<StoredGeneration>,
    /// The `kem_id` (RCP-002 §11.2) the PQ seeds above are for. Absent in a store written
    /// under RCP-002 v0.11 or earlier, whose seeds are ML-KEM-768 keys: such a store is refused
    /// ([`rtci_chat_crypto::CryptoError::RetiredKemState`]), since a 64-byte seed is also a
    /// valid ML-KEM-1024 seed and would silently become a different key than the one signed
    /// and published.
    #[serde(default)]
    pq_kem_id: Option<u8>,
}

impl StoredPreKeys {
    fn has_pq_keys(&self) -> bool {
        self.pqspk.is_some()
            || !self.pqopks.is_empty()
            || self.previous.as_ref().is_some_and(|g| g.pqspk.is_some())
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredGeneration {
    spk_id: u32,
    spk_secret: [u8; 32],
    spk_sig: Vec<u8>,
    pqspk: Option<StoredPqKey>,
    created: Option<u64>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredOpk {
    id: u32,
    secret: [u8; 32],
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPqKey {
    id: u32,
    /// The 64-byte seed; the key material itself (RCP-002-MUST-062).
    #[serde(with = "serde_bytes")]
    seed: Vec<u8>,
}

fn seed_of(bytes: &[u8]) -> Result<[u8; ML_KEM_1024_SEED_LEN], CoreError> {
    bytes
        .try_into()
        .map_err(|_| CoreError::SessionError("stored PQ pre-key seed".into()))
}

fn stored_spk(id: u32, secret: [u8; 32], sig: &[u8]) -> Result<SignedPreKey, CoreError> {
    let signature: [u8; 64] = sig
        .try_into()
        .map_err(|_| CoreError::SessionError("stored pre-key signature".into()))?;
    let secret = x25519_dalek::StaticSecret::from(secret);
    Ok(SignedPreKey {
        id,
        public_key: x25519_dalek::PublicKey::from(&secret),
        private_key: secret,
        signature,
    })
}

fn stored_pqspk(stored: &Option<StoredPqKey>) -> Result<Option<PqSignedPreKey>, CoreError> {
    stored
        .as_ref()
        .map(|k| Ok(PqSignedPreKey::from_seed(k.id, &seed_of(&k.seed)?)))
        .transpose()
}

fn store_pqspk(key: &Option<PqSignedPreKey>) -> Option<StoredPqKey> {
    key.as_ref().map(|k| StoredPqKey {
        id: k.id,
        seed: k.secret.seed().to_vec(),
    })
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    u32::from_be_bytes(b)
}

fn clone_identity(identity: &IdentityKeyPair) -> IdentityKeyPair {
    let mut secret = identity.secret_bytes();
    let copy = IdentityKeyPair::from_secret_bytes(&secret);
    secret.zeroize();
    copy
}

impl OwnDevice {
    /// A new account on its first device (RCP-014-MUST-016): a new account key and a new
    /// device key, the certificate, and the version 1 list naming this device alone with
    /// `link` true. The device is link-capable.
    pub fn create_account(
        now_secs: u64,
        label: Option<String>,
    ) -> Result<(Self, DeviceList), CoreError> {
        Self::adopt_identity(IdentityKeyPair::generate(), now_secs, label)
    }

    /// A single-device install becomes a RCP-014 account (the implementation note of
    /// RCP-014): its identity key is the account key as it is (RCP-014-MUST-001: the PeerId
    /// does not change), a new device key is made (MUST-002), certified, and the version 1
    /// list is issued with this device alone (MUST-016). The device is link-capable.
    pub fn adopt_identity(
        identity: IdentityKeyPair,
        now_secs: u64,
        label: Option<String>,
    ) -> Result<(Self, DeviceList), CoreError> {
        let device = DeviceKeyPair::generate();
        let cert = DeviceCertificate::sign(&identity, &device.public_key_bytes(), now_secs);
        // RCP-014-MUST-111: the entry says what this device publishes.
        let entry =
            DeviceEntry::new(device.public_key_bytes(), label, now_secs, true).with_pq(PUBLISH_PQ);
        let list = DeviceList::first(&identity, now_secs, entry).map_err(CoreError::DeviceList)?;
        let own = Self::assemble(Some(identity), cert, device)?;
        Ok((own, list))
    }

    /// A device that was linked (RCP-014 §6.5): its device key, the certificate the linker
    /// signed, and the account key's secret when the linker made it link-capable. The
    /// certificate must be for this device key and verify under the account it names.
    pub fn from_grant(
        device: DeviceKeyPair,
        cert: DeviceCertificate,
        account_secret: Option<&[u8; 32]>,
    ) -> Result<Self, CoreError> {
        if cert.dk != device.public_key_bytes() {
            return Err(CoreError::Crypto(
                rtci_chat_crypto::CryptoError::InvalidDeviceCertificate {
                    reason: "certificate is for another device key".into(),
                },
            ));
        }
        cert.verify(&cert.peer_id()).map_err(CoreError::Crypto)?;
        let account = account_secret.map(IdentityKeyPair::from_secret_bytes);
        if let Some(ak) = &account
            && ak.public_key_bytes() != cert.ak
        {
            return Err(CoreError::Crypto(
                rtci_chat_crypto::CryptoError::InvalidDeviceCertificate {
                    reason: "account secret does not match the certificate's account".into(),
                },
            ));
        }
        Self::assemble(account, cert, device)
    }

    fn assemble(
        account: Option<IdentityKeyPair>,
        cert: DeviceCertificate,
        device: DeviceKeyPair,
    ) -> Result<Self, CoreError> {
        let current = Self::fresh_generation(&device, PUBLISH_PQ, None)?;
        let next_opk_id = random_u32();
        let next_pqopk_id = random_u32();
        let mut own = Self {
            account_public: cert.ak,
            peer_id: PeerId(cert.peer_id()),
            account,
            device,
            cert,
            current,
            previous: None,
            opks: Vec::new(),
            next_opk_id,
            pqopks: Vec::new(),
            next_pqopk_id,
        };
        own.replenish_one_time_prekeys();
        Ok(own)
    }

    /// A new generation: a new SPK and, when `post_quantum`, a new PQSPK signed with it
    /// (RCP-002-MUST-050; fresh `ML-KEM.KeyGen`, MUST-062; the two rotate together, §11.9).
    fn fresh_generation(
        device: &DeviceKeyPair,
        post_quantum: bool,
        created: Option<u64>,
    ) -> Result<Generation, CoreError> {
        let spk_id = random_u32();
        let (spk, pqspk) = if post_quantum {
            let pqspk = PqSignedPreKey::generate(random_u32());
            let spk = SignedPreKey::generate_with_pq_for_device(spk_id, device, &pqspk)
                .map_err(CoreError::Crypto)?;
            (spk, Some(pqspk))
        } else {
            let spk =
                SignedPreKey::generate_for_device(spk_id, device).map_err(CoreError::Crypto)?;
            (spk, None)
        };
        Ok(Generation {
            spk,
            pqspk,
            created,
        })
    }

    /// Restore from the stored parts, with the account key's secret when this device holds
    /// it. The certificate is verified again: a store that holds one for another key is
    /// corrupt.
    pub fn restore(
        stored: &StoredDevice,
        account_secret: Option<&[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let device = DeviceKeyPair::from_secret_bytes(&stored.device_secret);
        let cert = decode_device_certificate(&stored.certificate).map_err(CoreError::Protocol)?;
        if cert.ak != stored.account_public {
            return Err(CoreError::SessionError(
                "stored certificate is not the stored account's".into(),
            ));
        }
        let mut own = Self::from_grant(device, cert, account_secret)?;
        let prekeys: StoredPreKeys = ciborium::from_reader(stored.prekeys.as_slice())
            .map_err(|e| CoreError::SessionError(format!("stored pre-keys: {e}")))?;
        if prekeys.has_pq_keys() && prekeys.pq_kem_id != Some(KEM_ID) {
            return Err(CoreError::Crypto(
                rtci_chat_crypto::CryptoError::RetiredKemState {
                    what: "post-quantum pre-keys",
                },
            ));
        }
        // The stored generations come back as they were, of whichever kind: a classical one
        // (a store written by a build that published classical bundles) is replaced at the
        // next rotation check, which [`Self::rotate_signed_prekeys`] makes due at once for a
        // classical generation whose age is not known.
        own.current = Generation {
            spk: stored_spk(prekeys.spk_id, prekeys.spk_secret, &prekeys.spk_sig)?,
            pqspk: stored_pqspk(&prekeys.pqspk)?,
            created: prekeys.spk_created,
        };
        own.previous = prekeys
            .previous
            .as_ref()
            .map(|g| {
                Ok::<_, CoreError>(Generation {
                    spk: stored_spk(g.spk_id, g.spk_secret, &g.spk_sig)?,
                    pqspk: stored_pqspk(&g.pqspk)?,
                    created: g.created,
                })
            })
            .transpose()?;
        own.opks = prekeys
            .opks
            .iter()
            .map(|o| {
                let secret = x25519_dalek::StaticSecret::from(o.secret);
                OneTimePreKeyPair {
                    id: o.id,
                    public_key: x25519_dalek::PublicKey::from(&secret),
                    private_key: secret,
                }
            })
            .collect();
        own.next_opk_id = prekeys.next_opk_id;
        own.pqopks = prekeys
            .pqopks
            .iter()
            .map(|o| {
                Ok(PqOneTimePreKeyPair::from_seed_for_device(
                    o.id,
                    &seed_of(&o.seed)?,
                    &own.device,
                ))
            })
            .collect::<Result<Vec<_>, CoreError>>()?;
        own.next_pqopk_id = prekeys.next_pqopk_id;
        own.replenish_one_time_prekeys();
        Ok(own)
    }

    /// The parts a store keeps. The account key's secret is not among them: see
    /// [`Self::account_key`].
    pub fn to_stored(&self) -> Result<StoredDevice, CoreError> {
        let prekeys = StoredPreKeys {
            spk_id: self.current.spk.id,
            spk_secret: self.current.spk.private_key.to_bytes(),
            spk_sig: self.current.spk.signature.to_vec(),
            opks: self
                .opks
                .iter()
                .map(|o| StoredOpk {
                    id: o.id,
                    secret: o.private_key.to_bytes(),
                })
                .collect(),
            next_opk_id: self.next_opk_id,
            pqspk: store_pqspk(&self.current.pqspk),
            pqopks: self
                .pqopks
                .iter()
                .map(|o| StoredPqKey {
                    id: o.id,
                    seed: o.secret.seed().to_vec(),
                })
                .collect(),
            next_pqopk_id: self.next_pqopk_id,
            spk_created: self.current.created,
            previous: self.previous.as_ref().map(|g| StoredGeneration {
                spk_id: g.spk.id,
                spk_secret: g.spk.private_key.to_bytes(),
                spk_sig: g.spk.signature.to_vec(),
                pqspk: store_pqspk(&g.pqspk),
                created: g.created,
            }),
            pq_kem_id: Some(KEM_ID),
        };
        let mut bytes = Zeroizing::new(Vec::new());
        ciborium::into_writer(&prekeys, &mut *bytes)
            .map_err(|e| CoreError::SessionError(format!("pre-keys: {e}")))?;
        Ok(StoredDevice {
            device_secret: *self.device.secret_bytes(),
            account_public: self.account_public,
            certificate: encode_device_certificate(&self.cert).map_err(CoreError::Protocol)?,
            prekeys: bytes.to_vec(),
        })
    }

    /// The account's PeerId (RCP-014-MUST-001).
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The account's Ed25519 public key.
    pub fn account_public(&self) -> [u8; 32] {
        self.account_public
    }

    /// The account key, when this device is link-capable.
    pub fn account_key(&self) -> Option<&IdentityKeyPair> {
        self.account.as_ref()
    }

    /// Whether this device holds the account key and so may issue lists (RCP-014-MUST-015).
    pub fn is_link_capable(&self) -> bool {
        self.account.is_some()
    }

    /// This device's id (RCP-014 §3.1).
    pub fn device_id(&self) -> DeviceId {
        self.device.device_id()
    }

    /// This device's key.
    pub fn device_key(&self) -> &DeviceKeyPair {
        &self.device
    }

    /// This device's certificate.
    pub fn certificate(&self) -> &DeviceCertificate {
        &self.cert
    }

    /// This device's entry for a list it is added to, with `pq` saying what it publishes
    /// (RCP-014-MUST-111).
    pub fn entry(&self, label: Option<String>, added: u64, link: bool) -> DeviceEntry {
        DeviceEntry::new(self.device.public_key_bytes(), label, added, link)
            .with_pq(self.publishes_post_quantum())
    }

    /// Whether this device's bundles carry post-quantum pre-keys (RCP-002 §11.1).
    pub fn publishes_post_quantum(&self) -> bool {
        self.current.is_post_quantum()
    }

    fn one_time_prekeys(&self) -> Vec<OneTimePreKey> {
        self.opks
            .iter()
            .map(|o| OneTimePreKey {
                id: o.id,
                key: *o.public_key.as_bytes(),
            })
            .collect()
    }

    /// The current pre-key bundle (RCP-014 §3.4): pre-keys signed by the device key, the
    /// certificate inside (RCP-014-MUST-009); post-quantum (RCP-002 §11.1, RCP-014 v0.2)
    /// unless this build publishes classical bundles.
    pub fn bundle(&self) -> DevicePreKeyBundleKind {
        let spk = &self.current.spk;
        match &self.current.pqspk {
            Some(pqspk) => DevicePreKeyBundleKind::PostQuantum(PqDevicePreKeyBundle {
                device_key: self.device.public_key_bytes(),
                signed_prekey: *spk.public_key.as_bytes(),
                signed_prekey_id: spk.id,
                signed_prekey_sig: spk.signature,
                one_time_prekeys: self.one_time_prekeys(),
                pq: PqPreKeys {
                    kem_id: KEM_ID,
                    pqspk: pqspk.public.clone(),
                    pqspk_id: pqspk.id,
                    pqopks: self.pqopks.iter().map(|o| o.published()).collect(),
                },
                cert: self.cert.clone(),
            }),
            None => DevicePreKeyBundleKind::Classical(DevicePreKeyBundle {
                device_key: self.device.public_key_bytes(),
                signed_prekey: *spk.public_key.as_bytes(),
                signed_prekey_id: spk.id,
                signed_prekey_sig: spk.signature,
                one_time_prekeys: self.one_time_prekeys(),
                cert: self.cert.clone(),
            }),
        }
    }

    /// The signed pre-key of the current generation (the one in the bundle).
    pub fn signed_prekey(&self) -> &SignedPreKey {
        &self.current.spk
    }

    /// The last-resort PQ pre-key (RCP-002 §11.1) of the current generation, when this
    /// device publishes one.
    pub fn pq_signed_prekey(&self) -> Option<&PqSignedPreKey> {
        self.current.pqspk.as_ref()
    }

    /// The SPK id of the previous generation, while it is kept (RCP-002-SHOULD-006).
    pub fn previous_signed_prekey_id(&self) -> Option<u32> {
        self.previous.as_ref().map(|g| g.spk.id)
    }

    /// The generation whose SPK is `spk_id`: the current one or the one of the previous
    /// rotation period (RCP-002-MUST-012, SHOULD-002; for the PQSPK MUST-057). `None` for any
    /// other id, a deleted generation's among them (MUST-031). The secrets are copies for
    /// one handshake.
    pub fn signed_generation(&self, spk_id: u32) -> Option<NamedGeneration> {
        let generation = std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|g| g.spk.id == spk_id)?;
        Some(NamedGeneration {
            spk_secret: generation.spk.private_key.clone(),
            pqspk: generation
                .pqspk
                .as_ref()
                .map(|k| PqSignedPreKey::from_seed(k.id, k.secret.seed())),
        })
    }

    /// Rotate the signed pre-keys when they are due (RCP-002 §6.4, §11.9): once the current
    /// generation is `period_secs` old (clamped to [`SPK_ROTATION_MAX_SECS`]; the client's
    /// period is [`SPK_ROTATION_SECS`], SHOULD-005) a new one is made, post-quantum
    /// (MUST-050), and the current one becomes the previous; a previous generation two
    /// periods old is deleted, its PQSPK with it (MUST-031, MUST-062), and so is one the new
    /// rotation pushes out. A classical generation whose age is not known (a store written
    /// before rotation) is due at once. The pools of one-time pre-keys are refilled. Returns
    /// whether anything changed: the caller then stores the device and its bundle is new.
    pub fn rotate_signed_prekeys(
        &mut self,
        now_secs: u64,
        period_secs: u64,
    ) -> Result<bool, CoreError> {
        let period = period_secs.clamp(1, SPK_ROTATION_MAX_SECS);
        let mut changed = false;
        let due = match self.current.created {
            Some(created) => now_secs.saturating_sub(created) >= period,
            None if !self.current.is_post_quantum() && PUBLISH_PQ => true,
            None => {
                self.current.created = Some(now_secs);
                changed = true;
                false
            }
        };
        if due {
            let fresh = Self::fresh_generation(&self.device, PUBLISH_PQ, Some(now_secs))?;
            // The generation before the current one goes (zeroized on drop).
            let mut outgoing = std::mem::replace(&mut self.current, fresh);
            // One of unknown age is taken as a period old now that it was due: it is kept
            // for one more period like any other (SHOULD-006), not dropped at once.
            outgoing
                .created
                .get_or_insert(now_secs.saturating_sub(period));
            self.previous = Some(outgoing);
            changed = true;
        }
        // RCP-002-MUST-031: nothing two periods old is kept. A previous generation of unknown
        // age (only one stored by a build that did not record it) has had its period.
        if self.previous.as_ref().is_some_and(|g| {
            g.created
                .is_none_or(|c| now_secs.saturating_sub(c) >= 2 * period)
        }) {
            self.previous = None;
            changed = true;
        }
        if self.replenish_one_time_prekeys() > 0 {
            changed = true;
        }
        Ok(changed)
    }

    /// Replace the current signed pre-keys with a classical generation made `now_secs`, as
    /// a device of an earlier revision publishes (RCP-002 §11.7). For interoperability tests
    /// only (the counterpart of `PairingOptions::classical_bundle`): the next rotation makes a
    /// post-quantum generation again, which is how such a device's bundle turns post-quantum
    /// mid-run (RCP-002-SHOULD-014).
    #[doc(hidden)]
    pub fn use_classical_prekeys_for_interop_tests(
        &mut self,
        now_secs: u64,
    ) -> Result<(), CoreError> {
        self.current = Self::fresh_generation(&self.device, false, Some(now_secs))?;
        self.pqopks.clear();
        Ok(())
    }

    /// Take the one-time pre-key `id` out of the pool: it is used for one handshake and
    /// deleted with it (RCP-002 §5.3).
    /// The one-time pre-key `id`, still in the pool: what a `HandshakeInit` naming it is
    /// computed with before it verifies (RCP-002-MUST-063); [`Self::take_one_time_prekey`]
    /// spends it once the init has.
    pub fn one_time_prekey(&self, id: u32) -> Option<&OneTimePreKeyPair> {
        self.opks.iter().find(|o| o.id == id)
    }

    /// The one-time PQ pre-key `id`, still in the pool (see [`Self::one_time_prekey`]).
    pub fn pq_one_time_prekey(&self, id: u32) -> Option<&PqOneTimePreKeyPair> {
        self.pqopks.iter().find(|o| o.id == id)
    }

    pub fn take_one_time_prekey(&mut self, id: u32) -> Option<OneTimePreKeyPair> {
        let at = self.opks.iter().position(|o| o.id == id)?;
        Some(self.opks.remove(at))
    }

    /// Take the one-time PQ pre-key `id` out of the pool: used for one handshake, its
    /// decapsulation key deleted with it (RCP-002-MUST-057, MUST-062).
    pub fn take_pq_one_time_prekey(&mut self, id: u32) -> Option<PqOneTimePreKeyPair> {
        let at = self.pqopks.iter().position(|o| o.id == id)?;
        Some(self.pqopks.remove(at))
    }

    /// Bring the pools of one-time pre-keys back to [`ONE_TIME_PREKEYS`] classical and
    /// [`PQ_ONE_TIME_PREKEYS`] post-quantum ones (RCP-002-MUST-062: fresh `ML-KEM.KeyGen`).
    /// Returns how many were added.
    pub fn replenish_one_time_prekeys(&mut self) -> usize {
        let mut added = 0;
        while self.opks.len() < ONE_TIME_PREKEYS {
            self.opks
                .push(OneTimePreKeyPair::generate(self.next_opk_id));
            self.next_opk_id = self.next_opk_id.wrapping_add(1);
            added += 1;
        }
        if self.current.is_post_quantum() {
            while self.pqopks.len() < PQ_ONE_TIME_PREKEYS {
                self.pqopks.push(PqOneTimePreKeyPair::generate_for_device(
                    self.next_pqopk_id,
                    &self.device,
                ));
                self.next_pqopk_id = self.next_pqopk_id.wrapping_add(1);
                added += 1;
            }
        }
        added
    }

    /// Replace the account key after an identity rotation (RCP-014 §13): the new key, this
    /// device's new certificate under it. Only a device that held the old key rotates.
    pub(crate) fn rotate_to(&mut self, new_account: IdentityKeyPair, cert: DeviceCertificate) {
        self.account_public = new_account.public_key_bytes();
        self.peer_id = PeerId(new_account.peer_id());
        self.cert = cert;
        self.account = Some(new_account);
    }

    /// Install a new certificate from the account (a sibling re-certified this device after
    /// a rotation, RCP-014 §13). It must be for this device key.
    pub fn install_certificate(&mut self, cert: DeviceCertificate) -> Result<(), CoreError> {
        if cert.dk != self.device.public_key_bytes() {
            return Err(CoreError::Crypto(
                rtci_chat_crypto::CryptoError::InvalidDeviceCertificate {
                    reason: "certificate is for another device key".into(),
                },
            ));
        }
        cert.verify(&cert.peer_id()).map_err(CoreError::Crypto)?;
        self.account_public = cert.ak;
        self.peer_id = PeerId(cert.peer_id());
        if self
            .account
            .as_ref()
            .is_some_and(|ak| ak.public_key_bytes() != cert.ak)
        {
            // The account key this device held signed nothing of the new account.
            self.account = None;
        }
        self.cert = cert;
        Ok(())
    }

    /// A copy of the account key (for the caller that holds the client's identity).
    pub fn account_key_copy(&self) -> Option<IdentityKeyPair> {
        self.account.as_ref().map(clone_identity)
    }

    /// Issue the list that follows `newest` with `devices` (RCP-014-MUST-015); refused
    /// without the account key.
    pub fn issue_next(
        &self,
        newest: &DeviceList,
        now_secs: u64,
        devices: Vec<DeviceEntry>,
    ) -> Result<DeviceList, CoreError> {
        let ak = self.account.as_ref().ok_or(CoreError::NotLinkCapable)?;
        newest
            .next(ak, now_secs, devices)
            .map_err(CoreError::DeviceList)
    }
}

impl Drop for OwnDevice {
    fn drop(&mut self) {
        // The device key, the account key and the pre-keys zeroize themselves; the public
        // parts need not.
        self.opks.clear();
        self.pqopks.clear();
    }
}

impl From<DeviceListError> for CoreError {
    fn from(e: DeviceListError) -> Self {
        CoreError::DeviceList(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adopting_an_identity_keeps_the_peer_id_and_issues_version_one() {
        let identity = IdentityKeyPair::from_secret_bytes(&[0x11; 32]);
        let peer_id = PeerId(identity.peer_id());
        let (own, list) =
            OwnDevice::adopt_identity(identity, 1_700_000_000, Some("Laptop".into())).unwrap();
        assert_eq!(own.peer_id(), peer_id);
        assert!(own.is_link_capable());
        assert_eq!(list.version, 1);
        assert_eq!(list.devices.len(), 1);
        assert_eq!(list.devices[0].id, own.device_id());
        assert!(list.devices[0].link);
        assert_eq!(list.devices[0].label.as_deref(), Some("Laptop"));
        list.verify(&own.account_public()).unwrap();
        // RCP-014-MUST-111: the entry says the device publishes post-quantum bundles.
        assert!(list.devices[0].pq);
        let DevicePreKeyBundleKind::PostQuantum(bundle) = own.bundle() else {
            panic!("a device of this revision publishes post-quantum bundles");
        };
        bundle.verify(&own.account_public()).unwrap();
        assert_eq!(bundle.one_time_prekeys.len(), ONE_TIME_PREKEYS);
        assert_eq!(bundle.pq.pqopks.len(), PQ_ONE_TIME_PREKEYS);
    }

    fn pq_bundle(own: &OwnDevice) -> PqDevicePreKeyBundle {
        match own.bundle() {
            DevicePreKeyBundleKind::PostQuantum(b) => b,
            DevicePreKeyBundleKind::Classical(_) => panic!("classical bundle"),
        }
    }

    #[test]
    fn stored_parts_restore_the_same_device_and_pre_keys() {
        let (mut own, _) = OwnDevice::create_account(1, None).unwrap();
        let taken = pq_bundle(&own).one_time_prekeys[0].id;
        assert!(own.take_one_time_prekey(taken).is_some());
        assert!(own.take_one_time_prekey(taken).is_none());
        // A used one-time PQ pre-key is gone with its seed (RCP-002-MUST-062).
        let pq_taken = pq_bundle(&own).pq.pqopks[0].id;
        assert!(own.take_pq_one_time_prekey(pq_taken).is_some());
        assert!(own.take_pq_one_time_prekey(pq_taken).is_none());
        let stored = own.to_stored().unwrap();
        let secret = own.account_key().unwrap().secret_bytes();

        let restored = OwnDevice::restore(&stored, Some(&secret)).unwrap();
        assert_eq!(restored.device_id(), own.device_id());
        assert_eq!(restored.peer_id(), own.peer_id());
        assert!(restored.is_link_capable());
        let (a, b) = (pq_bundle(&own), pq_bundle(&restored));
        assert_eq!(a.signed_prekey, b.signed_prekey);
        assert_eq!(a.signed_prekey_id, b.signed_prekey_id);
        assert_eq!(a.signed_prekey_sig, b.signed_prekey_sig);
        // The classical pool comes back less the key used, and is refilled at restore like
        // the PQ pool below (RCP-002-SHOULD-004: the pool is kept full).
        assert_eq!(a.one_time_prekeys.len(), ONE_TIME_PREKEYS - 1);
        assert_eq!(b.one_time_prekeys.len(), ONE_TIME_PREKEYS);
        assert_eq!(
            a.one_time_prekeys,
            b.one_time_prekeys[..ONE_TIME_PREKEYS - 1]
        );
        assert!(!b.one_time_prekeys.iter().any(|o| o.id == taken));
        // The PQ pre-keys come back from their seeds: the same last-resort key and id, the
        // same one-time keys with the same signatures (less the one used), and the pool is
        // refilled on restore.
        assert_eq!(a.pq.pqspk, b.pq.pqspk);
        assert_eq!(a.pq.pqspk_id, b.pq.pqspk_id);
        assert_eq!(a.pq.pqopks.len(), PQ_ONE_TIME_PREKEYS - 1);
        assert_eq!(b.pq.pqopks.len(), PQ_ONE_TIME_PREKEYS);
        assert_eq!(a.pq.pqopks, b.pq.pqopks[..PQ_ONE_TIME_PREKEYS - 1]);
        assert!(!b.pq.pqopks.iter().any(|o| o.id == pq_taken));
        b.verify(&own.account_public()).unwrap();
        assert_eq!(
            restored.signed_prekey().private_key.to_bytes(),
            own.signed_prekey().private_key.to_bytes()
        );
        assert_eq!(
            restored.pq_signed_prekey().unwrap().secret.seed(),
            own.pq_signed_prekey().unwrap().secret.seed()
        );

        // Without the account secret the device is not link-capable.
        let plain = OwnDevice::restore(&stored, None).unwrap();
        assert!(!plain.is_link_capable());
        assert!(plain.account_key().is_none());

        // Another account's secret does not match the certificate.
        assert!(OwnDevice::restore(&stored, Some(&[0x55; 32])).is_err());
    }

    /// Pre-keys stored under RCP-002 v0.11 (ML-KEM-768 seeds, no `pq_kem_id`) or under any
    /// other `kem_id` are refused by name, not read as ML-KEM-1024 seeds; a store with no PQ
    /// pre-keys at all (before post-quantum bundles) still restores.
    #[test]
    fn stored_pre_keys_of_another_kem_are_refused() {
        let (own, _) = OwnDevice::create_account(1, None).unwrap();
        let stored = own.to_stored().unwrap();
        let reencode = |edit: &dyn Fn(&mut StoredPreKeys)| -> StoredDevice {
            let mut prekeys: StoredPreKeys =
                ciborium::from_reader(stored.prekeys.as_slice()).unwrap();
            assert_eq!(prekeys.pq_kem_id, Some(KEM_ID));
            edit(&mut prekeys);
            let mut bytes = Vec::new();
            ciborium::into_writer(&prekeys, &mut bytes).unwrap();
            StoredDevice {
                device_secret: stored.device_secret,
                account_public: stored.account_public,
                certificate: stored.certificate.clone(),
                prekeys: bytes,
            }
        };
        for kem in [
            None,
            Some(rtci_chat_crypto::mlkem::RETIRED_KEM_ID_ML_KEM_768),
            Some(0x7f),
        ] {
            let old = reencode(&|p| p.pq_kem_id = kem);
            assert!(
                matches!(
                    OwnDevice::restore(&old, None),
                    Err(CoreError::Crypto(
                        rtci_chat_crypto::CryptoError::RetiredKemState { .. }
                    ))
                ),
                "kem_id {kem:?}"
            );
        }
        let classical = reencode(&|p| {
            p.pq_kem_id = None;
            p.pqspk = None;
            p.pqopks.clear();
            p.previous = None;
        });
        assert!(OwnDevice::restore(&classical, None).is_ok());
    }

    #[test]
    fn a_classical_generation_of_unknown_age_is_rotated_at_the_first_check() {
        let (mut own, _) = OwnDevice::create_account(1, None).unwrap();
        own.use_classical_prekeys_for_interop_tests(1).unwrap();
        own.current.created = None; // a store written before rotation
        let stored = own.to_stored().unwrap();
        let secret = own.account_key().unwrap().secret_bytes();
        let mut restored = OwnDevice::restore(&stored, Some(&secret)).unwrap();
        assert!(
            !restored.publishes_post_quantum(),
            "restored as it was stored"
        );
        assert!(
            restored
                .rotate_signed_prekeys(2, SPK_ROTATION_SECS)
                .unwrap()
        );
        assert!(restored.publishes_post_quantum());
        assert_eq!(
            restored.previous_signed_prekey_id(),
            Some(own.signed_prekey().id),
            "kept as the previous generation (SHOULD-006)"
        );
        // One period later it is two periods old by the age given it, and goes (MUST-031).
        restored
            .rotate_signed_prekeys(2 + SPK_ROTATION_SECS, SPK_ROTATION_SECS)
            .unwrap();
        assert_ne!(
            restored.previous_signed_prekey_id(),
            Some(own.signed_prekey().id)
        );
        // A post-quantum generation of unknown age is stamped, not rotated.
        let (mut fresh, _) = OwnDevice::create_account(1, None).unwrap();
        let id = fresh.signed_prekey().id;
        assert!(fresh.rotate_signed_prekeys(5, SPK_ROTATION_SECS).unwrap());
        assert_eq!(fresh.signed_prekey().id, id);
        assert_eq!(fresh.current.created, Some(5));
    }
}
