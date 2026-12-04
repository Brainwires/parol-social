//! This device's identity under PNP-014 (§3.1, §3.2, §3.4, §5.1).
//!
//! An account is an Ed25519 key, the **account key**; its PeerId is unchanged from PNP-002.
//! Each device holds a **device key** of its own, a certificate the account key signed over
//! it, and its own pre-keys, signed by the device key. The account key itself is on
//! link-capable devices only (PNP-014-MUST-003).

use parolnet_crypto::device::{DeviceCertificate, DeviceKeyPair, DevicePreKeyBundle};
use parolnet_crypto::identity::{OneTimePreKeyPair, SignedPreKey};
use parolnet_crypto::{IdentityKeyPair, OneTimePreKey};
use parolnet_protocol::address::PeerId;
use parolnet_protocol::device::{DeviceEntry, DeviceList, DeviceListError};
use parolnet_protocol::device::{decode_device_certificate, encode_device_certificate};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CoreError;
use crate::session::DeviceId;

/// How many one-time pre-keys a device keeps in its bundle.
pub const ONE_TIME_PREKEYS: usize = 8;

/// The device's own PNP-014 identity: its account's key (the secret only when link-capable),
/// its device key, its certificate and its pre-keys.
pub struct OwnDevice {
    /// The account key's secret: held by link-capable devices only (PNP-014-MUST-003).
    account: Option<IdentityKeyPair>,
    account_public: [u8; 32],
    peer_id: PeerId,
    device: DeviceKeyPair,
    cert: DeviceCertificate,
    spk: SignedPreKey,
    opks: Vec<OneTimePreKeyPair>,
    next_opk_id: u32,
}

/// The parts of an [`OwnDevice`] a store keeps (the account key's secret is stored where the
/// identity always was). Secrets are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StoredDevice {
    pub device_secret: [u8; 32],
    #[zeroize(skip)]
    pub account_public: [u8; 32],
    /// The certificate as the CBOR map of PNP-014 §3.2.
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
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredOpk {
    id: u32,
    secret: [u8; 32],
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
    /// A new account on its first device (PNP-014-MUST-016): a new account key and a new
    /// device key, the certificate, and the version 1 list naming this device alone with
    /// `link` true. The device is link-capable.
    pub fn create_account(
        now_secs: u64,
        label: Option<String>,
    ) -> Result<(Self, DeviceList), CoreError> {
        Self::adopt_identity(IdentityKeyPair::generate(), now_secs, label)
    }

    /// A single-device install becomes a PNP-014 account (the implementation note of
    /// PNP-014): its identity key is the account key as it is (PNP-014-MUST-001: the PeerId
    /// does not change), a new device key is made (MUST-002), certified, and the version 1
    /// list is issued with this device alone (MUST-016). The device is link-capable.
    pub fn adopt_identity(
        identity: IdentityKeyPair,
        now_secs: u64,
        label: Option<String>,
    ) -> Result<(Self, DeviceList), CoreError> {
        let device = DeviceKeyPair::generate();
        let cert = DeviceCertificate::sign(&identity, &device.public_key_bytes(), now_secs);
        let entry = DeviceEntry::new(device.public_key_bytes(), label, now_secs, true);
        let list = DeviceList::first(&identity, now_secs, entry).map_err(CoreError::DeviceList)?;
        let own = Self::assemble(Some(identity), cert, device)?;
        Ok((own, list))
    }

    /// A device that was linked (PNP-014 §6.5): its device key, the certificate the linker
    /// signed, and the account key's secret when the linker made it link-capable. The
    /// certificate must be for this device key and verify under the account it names.
    pub fn from_grant(
        device: DeviceKeyPair,
        cert: DeviceCertificate,
        account_secret: Option<&[u8; 32]>,
    ) -> Result<Self, CoreError> {
        if cert.dk != device.public_key_bytes() {
            return Err(CoreError::Crypto(
                parolnet_crypto::CryptoError::InvalidDeviceCertificate {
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
                parolnet_crypto::CryptoError::InvalidDeviceCertificate {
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
        let spk =
            SignedPreKey::generate_for_device(random_u32(), &device).map_err(CoreError::Crypto)?;
        let next_opk_id = random_u32();
        let mut own = Self {
            account_public: cert.ak,
            peer_id: PeerId(cert.peer_id()),
            account,
            device,
            cert,
            spk,
            opks: Vec::new(),
            next_opk_id,
        };
        own.replenish_one_time_prekeys();
        Ok(own)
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
        let sig: [u8; 64] = prekeys
            .spk_sig
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::SessionError("stored pre-key signature".into()))?;
        let secret = x25519_dalek::StaticSecret::from(prekeys.spk_secret);
        own.spk = SignedPreKey {
            id: prekeys.spk_id,
            public_key: x25519_dalek::PublicKey::from(&secret),
            private_key: secret,
            signature: sig,
        };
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
        Ok(own)
    }

    /// The parts a store keeps. The account key's secret is not among them: see
    /// [`Self::account_key`].
    pub fn to_stored(&self) -> Result<StoredDevice, CoreError> {
        let prekeys = StoredPreKeys {
            spk_id: self.spk.id,
            spk_secret: self.spk.private_key.to_bytes(),
            spk_sig: self.spk.signature.to_vec(),
            opks: self
                .opks
                .iter()
                .map(|o| StoredOpk {
                    id: o.id,
                    secret: o.private_key.to_bytes(),
                })
                .collect(),
            next_opk_id: self.next_opk_id,
        };
        let mut bytes = Zeroizing::new(Vec::new());
        ciborium::into_writer(&prekeys, &mut *bytes)
            .map_err(|e| CoreError::SessionError(format!("pre-keys: {e}")))?;
        Ok(StoredDevice {
            device_secret: self.device.secret_bytes(),
            account_public: self.account_public,
            certificate: encode_device_certificate(&self.cert).map_err(CoreError::Protocol)?,
            prekeys: bytes.to_vec(),
        })
    }

    /// The account's PeerId (PNP-014-MUST-001).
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

    /// Whether this device holds the account key and so may issue lists (PNP-014-MUST-015).
    pub fn is_link_capable(&self) -> bool {
        self.account.is_some()
    }

    /// This device's id (PNP-014 §3.1).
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

    /// This device's entry for a list it is added to.
    pub fn entry(&self, label: Option<String>, added: u64, link: bool) -> DeviceEntry {
        DeviceEntry::new(self.device.public_key_bytes(), label, added, link)
    }

    /// The current pre-key bundle (PNP-014 §3.4): pre-keys signed by the device key, the
    /// certificate inside (PNP-014-MUST-009).
    pub fn bundle(&self) -> DevicePreKeyBundle {
        DevicePreKeyBundle {
            device_key: self.device.public_key_bytes(),
            signed_prekey: *self.spk.public_key.as_bytes(),
            signed_prekey_id: self.spk.id,
            signed_prekey_sig: self.spk.signature,
            one_time_prekeys: self
                .opks
                .iter()
                .map(|o| OneTimePreKey {
                    id: o.id,
                    key: *o.public_key.as_bytes(),
                })
                .collect(),
            cert: self.cert.clone(),
        }
    }

    /// The signed pre-key.
    pub fn signed_prekey(&self) -> &SignedPreKey {
        &self.spk
    }

    /// Take the one-time pre-key `id` out of the pool: it is used for one handshake and
    /// deleted with it (PNP-002 §5.3).
    pub fn take_one_time_prekey(&mut self, id: u32) -> Option<OneTimePreKeyPair> {
        let at = self.opks.iter().position(|o| o.id == id)?;
        Some(self.opks.remove(at))
    }

    /// Bring the pool of one-time pre-keys back to [`ONE_TIME_PREKEYS`]. Returns how many
    /// were added.
    pub fn replenish_one_time_prekeys(&mut self) -> usize {
        let mut added = 0;
        while self.opks.len() < ONE_TIME_PREKEYS {
            self.opks
                .push(OneTimePreKeyPair::generate(self.next_opk_id));
            self.next_opk_id = self.next_opk_id.wrapping_add(1);
            added += 1;
        }
        added
    }

    /// Replace the account key after an identity rotation (PNP-014 §13): the new key, this
    /// device's new certificate under it. Only a device that held the old key rotates.
    pub(crate) fn rotate_to(&mut self, new_account: IdentityKeyPair, cert: DeviceCertificate) {
        self.account_public = new_account.public_key_bytes();
        self.peer_id = PeerId(new_account.peer_id());
        self.cert = cert;
        self.account = Some(new_account);
    }

    /// Install a new certificate from the account (a sibling re-certified this device after
    /// a rotation, PNP-014 §13). It must be for this device key.
    pub fn install_certificate(&mut self, cert: DeviceCertificate) -> Result<(), CoreError> {
        if cert.dk != self.device.public_key_bytes() {
            return Err(CoreError::Crypto(
                parolnet_crypto::CryptoError::InvalidDeviceCertificate {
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

    /// Issue the list that follows `newest` with `devices` (PNP-014-MUST-015); refused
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
        own.bundle().verify(&own.account_public()).unwrap();
        assert_eq!(own.bundle().one_time_prekeys.len(), ONE_TIME_PREKEYS);
    }

    #[test]
    fn stored_parts_restore_the_same_device_and_pre_keys() {
        let (mut own, _) = OwnDevice::create_account(1, None).unwrap();
        let taken = own.bundle().one_time_prekeys[0].id;
        assert!(own.take_one_time_prekey(taken).is_some());
        assert!(own.take_one_time_prekey(taken).is_none());
        let stored = own.to_stored().unwrap();
        let secret = own.account_key().unwrap().secret_bytes();

        let restored = OwnDevice::restore(&stored, Some(&secret)).unwrap();
        assert_eq!(restored.device_id(), own.device_id());
        assert_eq!(restored.peer_id(), own.peer_id());
        assert!(restored.is_link_capable());
        let (a, b) = (own.bundle(), restored.bundle());
        assert_eq!(a.signed_prekey, b.signed_prekey);
        assert_eq!(a.signed_prekey_id, b.signed_prekey_id);
        assert_eq!(a.signed_prekey_sig, b.signed_prekey_sig);
        assert_eq!(a.one_time_prekeys, b.one_time_prekeys);
        assert_eq!(a.one_time_prekeys.len(), ONE_TIME_PREKEYS - 1);
        assert_eq!(
            restored.signed_prekey().private_key.to_bytes(),
            own.signed_prekey().private_key.to_bytes()
        );

        // Without the account secret the device is not link-capable.
        let plain = OwnDevice::restore(&stored, None).unwrap();
        assert!(!plain.is_link_capable());
        assert!(plain.account_key().is_none());

        // Another account's secret does not match the certificate.
        assert!(OwnDevice::restore(&stored, Some(&[0x55; 32])).is_err());
    }
}
