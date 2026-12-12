//! The device list (RCP-014 §3.3): the account key's signed, versioned set of an account's
//! devices.
//!
//! The signature is over a fixed-layout byte string ([`DeviceList::signing_input`]), not over
//! the CBOR; the CBOR map ([`DeviceList::to_cbor`]) carries the fields with its keys in the
//! order the specification gives. A verifier rebuilds the signing input from the fields as
//! received, sorting nothing (RCP-014-MUST-007).

use super::{fixed, from_cbor, to_cbor};
use crate::ProtocolError;
use ed25519_dalek::{Signer, Verifier};
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::alg::{ED25519, check_sig_alg};
use rtci_chat_crypto::device::device_id;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

/// `MAX_DEVICES` (RCP-014 §17): entries on a list, devices of an account.
pub const MAX_DEVICES: usize = 8;
/// `MAX_LIST_VERSION` = 2^53 − 1 (RCP-014-MUST-006).
pub const MAX_LIST_VERSION: u64 = (1 << 53) - 1;
/// A label is 1 to 64 bytes of UTF-8 (RCP-014-MUST-008).
pub const MAX_LABEL_BYTES: usize = 64;
/// `supersedes` names at least this many branches (RCP-014-MUST-091).
pub const MIN_SUPERSEDES: usize = 2;
/// `supersedes` names at most this many branches (RCP-014-MUST-091).
pub const MAX_SUPERSEDES: usize = 8;
/// Label of the signing input (RCP-014 §3.3, v0.7): 22 ASCII bytes.
pub const DEVICE_LIST_LABEL: &[u8; 22] = b"RCP-014-device-list-v2";
/// The `v` of every device list (RCP-014 v0.7: 2, with the algorithm identifiers).
pub const LIST_FORMAT_VERSION: u8 = 2;

/// Why a device list is invalid or does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceListError {
    /// 1 to 8 entries (RCP-014-MUST-005).
    #[error("a device list has 1 to {MAX_DEVICES} entries; this one has {0}")]
    DeviceCount(usize),
    /// Entries are listed in strictly ascending order of id (RCP-014-MUST-005, MUST-007).
    #[error("device entries are not in strictly ascending order of id")]
    EntryOrder,
    /// `id` is `SHA-256("RCP-014-device-id-v1" || dk)` (RCP-014-MUST-005).
    #[error("a device id is not the hash of its device key")]
    DeviceId,
    /// At least one entry has `link` true (RCP-014-MUST-005).
    #[error("no link-capable device")]
    NoLinkCapable,
    /// A label is 1 to 64 bytes (RCP-014-MUST-008).
    #[error("a label is empty or longer than {MAX_LABEL_BYTES} bytes")]
    Label,
    /// `version` is 1 to 2^53 − 1 (RCP-014-MUST-006).
    #[error("version {0} is outside 1..=2^53-1")]
    Version(u64),
    /// `prev_hash` is null exactly for version 1 (RCP-014-MUST-006).
    #[error("prev_hash must be null for version 1 and present above it")]
    PrevHash,
    /// `supersedes`, when present, holds 2 to 8 distinct hashes, ascending
    /// (RCP-014-MUST-091).
    #[error(
        "supersedes must hold {MIN_SUPERSEDES} to {MAX_SUPERSEDES} distinct hashes in ascending order"
    )]
    Supersedes,
    /// `peer_id` is not the hash of the account key the verifier holds (RCP-014-MUST-017).
    #[error("the list is not the expected account's")]
    WrongAccount,
    /// The signature does not verify under the account key (RCP-014-MUST-007).
    #[error("the signature does not verify under the account key")]
    BadSignature,
    /// The account key is not a valid Ed25519 public key.
    #[error("the account key is not a valid Ed25519 public key")]
    BadAccountKey,
    /// The list's `alg` or an entry's `alg` is not one this version defines (RCP-002 §12,
    /// RCP-002-MUST-064; RCP-014-MUST-005, MUST-007).
    #[error("unknown algorithm identifier {0:#04x} in a device list")]
    UnknownAlgorithm(u8),
}

/// One device on a list (RCP-014 §3.3, `DeviceEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The device id (§3.1).
    pub id: [u8; 32],
    /// `alg` (RCP-002 §12) of `dk`: [`ED25519`] for every device this version lists.
    pub alg: u8,
    /// The device's public key.
    pub dk: [u8; 32],
    /// What the user named the device: 1 to 64 bytes of UTF-8, untrusted text.
    pub label: Option<String>,
    /// Unix seconds the device was added (for display only).
    pub added: u64,
    /// Link-capable: the device holds the account key.
    pub link: bool,
    /// The device publishes post-quantum bundles (RCP-002 §11; OPTIONAL on the wire, absent
    /// means false). Set by the issuer from the device's newest bundle (RCP-014-MUST-111);
    /// bit 1 of the entry's `flags` byte in the signing input.
    pub pq: bool,
}

impl DeviceEntry {
    /// An entry for an Ed25519 `dk`, with the id derived and `pq` false.
    pub fn new(dk: [u8; 32], label: Option<String>, added: u64, link: bool) -> Self {
        Self {
            id: device_id(&dk),
            alg: ED25519,
            dk,
            label,
            added,
            link,
            pq: false,
        }
    }

    /// The entry with `pq` set: the device's newest bundle carries post-quantum pre-keys
    /// (RCP-014-MUST-111).
    pub fn with_pq(mut self, pq: bool) -> Self {
        self.pq = pq;
        self
    }

    /// The `flags` byte of the signing input (RCP-014 §3.3): bit 0 `link`, bit 1 `pq`.
    pub fn flags(&self) -> u8 {
        u8::from(self.link) | (u8::from(self.pq) << 1)
    }

    /// The label to show: the device's, or "unnamed device" (RCP-014-MUST-020).
    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or("unnamed device")
    }

    fn validate(&self) -> Result<(), DeviceListError> {
        check_sig_alg(self.alg, "device entry alg")
            .map_err(|_| DeviceListError::UnknownAlgorithm(self.alg))?;
        if self.id != device_id(&self.dk) {
            return Err(DeviceListError::DeviceId);
        }
        if let Some(label) = &self.label
            && (label.is_empty() || label.len() > MAX_LABEL_BYTES)
        {
            return Err(DeviceListError::Label);
        }
        Ok(())
    }
}

/// A signed device list (RCP-014 §3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    /// `alg` (RCP-002 §12) of the account key, and so of `sig`: [`ED25519`] for every list
    /// this version issues.
    pub alg: u8,
    /// The account: `SHA-256(AK public key)`.
    pub peer_id: [u8; 32],
    /// 1 for the first list; grows by at least 1 per list.
    pub version: u64,
    /// Unix seconds at signing (for display only).
    pub created: u64,
    /// SHA-256 of the previous list's signing input; `None` when `version` = 1.
    pub prev_hash: Option<[u8; 32]>,
    /// Only on a merge (§5.6): the signing-input hashes of the same-version lists it
    /// resolves, ascending, 2 to 8 of them.
    pub supersedes: Option<Vec<[u8; 32]>>,
    /// 1 to 8 entries, ascending by id.
    pub devices: Vec<DeviceEntry>,
    /// Ed25519 signature by the account key over [`DeviceList::signing_input`].
    pub sig: [u8; 64],
}

impl DeviceList {
    /// Issue a list: sort the entries (and `supersedes`) ascending, validate the structure
    /// (RCP-014-MUST-005, MUST-006, MUST-091) and sign it with the account key.
    pub fn issue(
        account_key: &IdentityKeyPair,
        version: u64,
        created: u64,
        prev_hash: Option<[u8; 32]>,
        supersedes: Option<Vec<[u8; 32]>>,
        mut devices: Vec<DeviceEntry>,
    ) -> Result<Self, DeviceListError> {
        devices.sort_by(|a, b| a.id.cmp(&b.id));
        let supersedes = supersedes.map(|mut s| {
            s.sort_unstable();
            s
        });
        let mut list = Self {
            alg: ED25519,
            peer_id: account_key.peer_id(),
            version,
            created,
            prev_hash,
            supersedes,
            devices,
            sig: [0u8; 64],
        };
        list.validate()?;
        let input = list.signing_input()?;
        list.sig = account_key.signing_key.sign(&input).to_bytes();
        Ok(list)
    }

    /// The first list of a new account: version 1, the first device alone, `link` true
    /// (RCP-014-MUST-016).
    pub fn first(
        account_key: &IdentityKeyPair,
        created: u64,
        mut own: DeviceEntry,
    ) -> Result<Self, DeviceListError> {
        own.link = true;
        Self::issue(account_key, 1, created, None, None, vec![own])
    }

    /// The list that replaces this one (RCP-014-MUST-015): `version` + 1, `prev_hash` the
    /// hash of this list's signing input, with `devices` as given.
    pub fn next(
        &self,
        account_key: &IdentityKeyPair,
        created: u64,
        devices: Vec<DeviceEntry>,
    ) -> Result<Self, DeviceListError> {
        let version = self
            .version
            .checked_add(1)
            .ok_or(DeviceListError::Version(u64::MAX))?;
        Self::issue(
            account_key,
            version,
            created,
            Some(self.hash()?),
            None,
            devices,
        )
    }

    /// [`DeviceList::next`] with `entry` added (RCP-014 §6.5). Refused when the list already
    /// has `MAX_DEVICES` entries (RCP-014-MUST-046).
    pub fn adding(
        &self,
        account_key: &IdentityKeyPair,
        created: u64,
        entry: DeviceEntry,
    ) -> Result<Self, DeviceListError> {
        if self.devices.len() >= MAX_DEVICES {
            return Err(DeviceListError::DeviceCount(self.devices.len() + 1));
        }
        let mut devices = self.devices.clone();
        devices.push(entry);
        self.next(account_key, created, devices)
    }

    /// [`DeviceList::next`] without the device `id` (RCP-014 §7.1). Refused when the device
    /// is the last link-capable one (RCP-014-MUST-048).
    pub fn removing(
        &self,
        account_key: &IdentityKeyPair,
        created: u64,
        id: &[u8; 32],
    ) -> Result<Self, DeviceListError> {
        let devices: Vec<DeviceEntry> = self
            .devices
            .iter()
            .filter(|d| &d.id != id)
            .cloned()
            .collect();
        if !devices.iter().any(|d| d.link) {
            return Err(DeviceListError::NoLinkCapable);
        }
        self.next(account_key, created, devices)
    }

    /// Check rules 1, 2 and 4 of §3.3 (RCP-014-MUST-005, MUST-006, MUST-091) and the label
    /// bound (MUST-008) on the fields as they are, sorting nothing.
    pub fn validate(&self) -> Result<(), DeviceListError> {
        // RCP-002-MUST-064: an algorithm this version does not define is refused first.
        check_sig_alg(self.alg, "device list alg")
            .map_err(|_| DeviceListError::UnknownAlgorithm(self.alg))?;
        if self.version < 1 || self.version > MAX_LIST_VERSION {
            return Err(DeviceListError::Version(self.version));
        }
        if (self.version == 1) != self.prev_hash.is_none() {
            return Err(DeviceListError::PrevHash);
        }
        if self.devices.is_empty() || self.devices.len() > MAX_DEVICES {
            return Err(DeviceListError::DeviceCount(self.devices.len()));
        }
        if self.devices.windows(2).any(|w| w[0].id >= w[1].id) {
            return Err(DeviceListError::EntryOrder);
        }
        for d in &self.devices {
            d.validate()?;
        }
        if !self.devices.iter().any(|d| d.link) {
            return Err(DeviceListError::NoLinkCapable);
        }
        if let Some(s) = &self.supersedes
            && (s.len() < MIN_SUPERSEDES
                || s.len() > MAX_SUPERSEDES
                || s.windows(2).any(|w| w[0] >= w[1]))
        {
            return Err(DeviceListError::Supersedes);
        }
        Ok(())
    }

    /// `device_list_signing_input` (RCP-014 §3.3), from the fields as they are.
    ///
    /// Fails only where the layout cannot hold a field (a label over 255 bytes, more than
    /// 255 entries or hashes), which [`DeviceList::validate`] refuses first.
    pub fn signing_input(&self) -> Result<Vec<u8>, DeviceListError> {
        let count = u8::try_from(self.devices.len())
            .map_err(|_| DeviceListError::DeviceCount(self.devices.len()))?;
        let sup = self.supersedes.as_deref().unwrap_or(&[]);
        let sup_count = u8::try_from(sup.len()).map_err(|_| DeviceListError::Supersedes)?;
        let mut out =
            Vec::with_capacity(22 + 1 + 32 + 8 + 8 + 32 + 1 + self.devices.len() * 141 + 1);
        out.extend_from_slice(DEVICE_LIST_LABEL);
        out.push(self.alg);
        out.extend_from_slice(&self.peer_id);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.created.to_be_bytes());
        out.extend_from_slice(&self.prev_hash.unwrap_or([0u8; 32]));
        out.push(count);
        for d in &self.devices {
            out.extend_from_slice(&d.id);
            out.push(d.alg);
            out.extend_from_slice(&d.dk);
            out.extend_from_slice(&d.added.to_be_bytes());
            out.push(d.flags());
            match &d.label {
                Some(label) => {
                    let len = u8::try_from(label.len()).map_err(|_| DeviceListError::Label)?;
                    out.push(len);
                    out.extend_from_slice(label.as_bytes());
                }
                None => out.push(0),
            }
        }
        out.push(sup_count);
        for h in sup {
            out.extend_from_slice(h);
        }
        Ok(out)
    }

    /// SHA-256 of the signing input: what `prev_hash` and `supersedes` name.
    pub fn hash(&self) -> Result<[u8; 32], DeviceListError> {
        Ok(Sha256::digest(self.signing_input()?).into())
    }

    /// Verify the list under the account key the verifier holds for its account
    /// (RCP-014-MUST-007, MUST-017): the structure (rules 1, 2, 4), `peer_id` =
    /// `SHA-256(account_key)`, and `sig` under `account_key` over the rebuilt input.
    pub fn verify(&self, account_key: &[u8; 32]) -> Result<(), DeviceListError> {
        self.validate()?;
        let expected: [u8; 32] = Sha256::digest(account_key).into();
        if !bool::from(expected.ct_eq(&self.peer_id)) {
            return Err(DeviceListError::WrongAccount);
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(account_key)
            .map_err(|_| DeviceListError::BadAccountKey)?;
        let sig = ed25519_dalek::Signature::from_bytes(&self.sig);
        key.verify(&self.signing_input()?, &sig)
            .map_err(|_| DeviceListError::BadSignature)
    }

    /// Whether this is a merge (§5.6): it carries `supersedes`.
    pub fn is_merge(&self) -> bool {
        self.supersedes.is_some()
    }

    /// The ids of the devices on the list.
    pub fn device_ids(&self) -> BTreeSet<[u8; 32]> {
        self.devices.iter().map(|d| d.id).collect()
    }

    /// The entry of device `id`, if the list names it.
    pub fn entry(&self, id: &[u8; 32]) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| &d.id == id)
    }

    /// Whether the list names device `id`.
    pub fn names(&self, id: &[u8; 32]) -> bool {
        self.entry(id).is_some()
    }

    /// Encode as the CBOR map of §3.3, keys in the specified order.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(&WireDeviceList::from(self))
    }

    /// Decode the CBOR map of §3.3. Unknown keys are ignored; the result is not verified
    /// (see [`DeviceList::verify`]).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_cbor::<WireDeviceList>(bytes)?.try_into()
    }
}

/// The wire form of a [`DeviceEntry`]: keys `id`, `alg`, `dk`, `label` (optional), `added`,
/// `link`, `pq` (optional, written only when true).
#[derive(Serialize, Deserialize)]
pub(crate) struct WireDeviceEntry {
    id: ByteBuf,
    alg: u8,
    dk: ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    added: u64,
    link: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pq: bool,
}

/// The wire form of a [`DeviceList`]: keys `v`, `alg`, `peer_id`, `version`, `created`,
/// `prev_hash`, `supersedes` (optional), `devices`, `sig`.
#[derive(Serialize, Deserialize)]
pub(crate) struct WireDeviceList {
    v: u8,
    alg: u8,
    peer_id: ByteBuf,
    version: u64,
    created: u64,
    prev_hash: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supersedes: Option<Vec<ByteBuf>>,
    devices: Vec<WireDeviceEntry>,
    sig: ByteBuf,
}

impl From<&DeviceList> for WireDeviceList {
    fn from(l: &DeviceList) -> Self {
        Self {
            v: LIST_FORMAT_VERSION,
            alg: l.alg,
            peer_id: ByteBuf::from(l.peer_id.to_vec()),
            version: l.version,
            created: l.created,
            prev_hash: l.prev_hash.map(|h| ByteBuf::from(h.to_vec())),
            supersedes: l
                .supersedes
                .as_ref()
                .map(|s| s.iter().map(|h| ByteBuf::from(h.to_vec())).collect()),
            devices: l
                .devices
                .iter()
                .map(|d| WireDeviceEntry {
                    id: ByteBuf::from(d.id.to_vec()),
                    alg: d.alg,
                    dk: ByteBuf::from(d.dk.to_vec()),
                    label: d.label.clone(),
                    added: d.added,
                    link: d.link,
                    pq: d.pq,
                })
                .collect(),
            sig: ByteBuf::from(l.sig.to_vec()),
        }
    }
}

impl TryFrom<WireDeviceList> for DeviceList {
    type Error = ProtocolError;
    fn try_from(w: WireDeviceList) -> Result<Self, ProtocolError> {
        if w.v != LIST_FORMAT_VERSION {
            return Err(ProtocolError::InvalidVersion {
                expected: LIST_FORMAT_VERSION,
                got: w.v,
            });
        }
        let prev_hash = match w.prev_hash {
            Some(h) => Some(fixed::<32>(&h, "prev_hash")?),
            None => None,
        };
        let supersedes = match w.supersedes {
            Some(s) => Some(
                s.iter()
                    .map(|h| fixed::<32>(h, "supersedes"))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => None,
        };
        let devices = w
            .devices
            .into_iter()
            .map(|d| {
                Ok(DeviceEntry {
                    id: fixed::<32>(&d.id, "device id")?,
                    alg: d.alg,
                    dk: fixed::<32>(&d.dk, "dk")?,
                    label: d.label,
                    added: d.added,
                    link: d.link,
                    pq: d.pq,
                })
            })
            .collect::<Result<Vec<_>, ProtocolError>>()?;
        Ok(Self {
            alg: w.alg,
            peer_id: fixed::<32>(&w.peer_id, "peer_id")?,
            version: w.version,
            created: w.created,
            prev_hash,
            supersedes,
            devices,
            sig: fixed::<64>(&w.sig, "sig")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::DeviceKeyPair;

    fn ak() -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&[1; 32])
    }

    fn entry(seed: u8, label: Option<&str>, link: bool) -> DeviceEntry {
        let dk = DeviceKeyPair::from_secret_bytes(&[seed; 32]);
        DeviceEntry::new(dk.public_key_bytes(), label.map(str::to_owned), 100, link)
    }

    #[test]
    fn first_and_next_chain_by_hash_and_version() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 10, entry(2, Some("Studio desktop"), false)).unwrap();
        assert_eq!(v1.version, 1);
        assert!(v1.devices[0].link, "the first device is link-capable");
        assert!(v1.prev_hash.is_none());
        v1.verify(&ak.public_key_bytes()).unwrap();

        let v2 = v1.adding(&ak, 20, entry(3, None, false)).unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.prev_hash, Some(v1.hash().unwrap()));
        assert_eq!(v2.devices.len(), 2);
        assert!(v2.devices[0].id < v2.devices[1].id, "sorted on issue");
        v2.verify(&ak.public_key_bytes()).unwrap();

        let non_link_id = v2.devices.iter().find(|d| !d.link).unwrap().id;
        let v3 = v2.removing(&ak, 30, &non_link_id).unwrap();
        assert_eq!(v3.devices.len(), 1);
        // The last link-capable device cannot be removed.
        let link_id = v3.devices.iter().find(|d| d.link).unwrap().id;
        assert_eq!(
            v3.removing(&ak, 40, &link_id).unwrap_err(),
            DeviceListError::NoLinkCapable
        );
    }

    #[test]
    fn structure_rules_are_enforced_on_the_fields_as_received() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 10, entry(2, None, true)).unwrap();
        let mut v2 = v1.adding(&ak, 20, entry(3, None, false)).unwrap();
        v2.verify(&ak.public_key_bytes()).unwrap();

        // Unsorted entries are rejected, not sorted (MUST-007).
        v2.devices.swap(0, 1);
        assert_eq!(v2.validate(), Err(DeviceListError::EntryOrder));
        v2.devices.swap(0, 1);

        // Bad signature; wrong account.
        let mut bad = v2.clone();
        bad.sig[1] ^= 1;
        assert_eq!(
            bad.verify(&ak.public_key_bytes()),
            Err(DeviceListError::BadSignature)
        );
        let other = IdentityKeyPair::from_secret_bytes(&[9; 32]);
        assert_eq!(
            v2.verify(&other.public_key_bytes()),
            Err(DeviceListError::WrongAccount)
        );

        // Version 1 with a prev_hash, version 2 without.
        let mut bad = v1.clone();
        bad.prev_hash = Some([0; 32]);
        assert_eq!(bad.validate(), Err(DeviceListError::PrevHash));
        let mut bad = v2.clone();
        bad.prev_hash = None;
        assert_eq!(bad.validate(), Err(DeviceListError::PrevHash));
        let mut bad = v2.clone();
        bad.version = MAX_LIST_VERSION + 1;
        assert_eq!(
            bad.validate(),
            Err(DeviceListError::Version(MAX_LIST_VERSION + 1))
        );

        // No link-capable device; an id that is not the key's hash; a long label.
        let mut bad = v2.clone();
        bad.devices.iter_mut().for_each(|d| d.link = false);
        assert_eq!(bad.validate(), Err(DeviceListError::NoLinkCapable));
        let mut bad = v2.clone();
        bad.devices[0].dk[0] ^= 1;
        assert_eq!(bad.validate(), Err(DeviceListError::DeviceId));
        let mut bad = v2.clone();
        bad.devices[0].label = Some("x".repeat(65));
        assert_eq!(bad.validate(), Err(DeviceListError::Label));
        let mut bad = v2.clone();
        bad.devices[0].label = Some(String::new());
        assert_eq!(bad.validate(), Err(DeviceListError::Label));

        // Nine devices.
        let nine: Vec<DeviceEntry> = (2..11).map(|s| entry(s, None, true)).collect();
        assert_eq!(
            DeviceList::issue(&ak, 1, 0, None, None, nine).unwrap_err(),
            DeviceListError::DeviceCount(9)
        );
        let eight: Vec<DeviceEntry> = (2..10).map(|s| entry(s, None, true)).collect();
        let full = DeviceList::issue(&ak, 1, 0, None, None, eight).unwrap();
        assert_eq!(
            full.adding(&ak, 1, entry(11, None, false)).unwrap_err(),
            DeviceListError::DeviceCount(9)
        );
    }

    #[test]
    fn supersedes_is_validated_and_signed() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 10, entry(2, None, true)).unwrap();
        let sup = |hashes: Vec<[u8; 32]>| {
            DeviceList::issue(
                &ak,
                2,
                20,
                Some(v1.hash().unwrap()),
                Some(hashes),
                v1.devices.clone(),
            )
        };
        assert_eq!(
            sup(vec![[1; 32]]).unwrap_err(),
            DeviceListError::Supersedes,
            "one hash"
        );
        assert_eq!(
            sup(vec![[1; 32], [1; 32]]).unwrap_err(),
            DeviceListError::Supersedes,
            "repeated"
        );
        assert_eq!(
            sup((0..9).map(|i| [i; 32]).collect()).unwrap_err(),
            DeviceListError::Supersedes,
            "nine"
        );
        let merge = sup(vec![[2; 32], [1; 32]]).unwrap();
        assert_eq!(
            merge.supersedes,
            Some(vec![[1; 32], [2; 32]]),
            "sorted on issue"
        );
        merge.verify(&ak.public_key_bytes()).unwrap();
        // A verifier rebuilds the trailer as received: reordering breaks the signature's
        // input and is refused as unsorted.
        let mut bad = merge.clone();
        bad.supersedes = Some(vec![[2; 32], [1; 32]]);
        assert_eq!(bad.validate(), Err(DeviceListError::Supersedes));
        // Dropping the field changes the signing input (the trailer count), so the
        // signature fails.
        let mut bad = merge.clone();
        bad.supersedes = None;
        assert_eq!(
            bad.verify(&ak.public_key_bytes()),
            Err(DeviceListError::BadSignature)
        );
        // An empty supersedes is refused.
        let mut bad = merge.clone();
        bad.supersedes = Some(vec![]);
        assert_eq!(bad.validate(), Err(DeviceListError::Supersedes));
    }

    #[test]
    fn cbor_round_trip_ignores_unknown_keys_and_checks_lengths() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 10, entry(2, Some("Studio desktop"), true)).unwrap();
        let bytes = v1.to_cbor().unwrap();
        assert_eq!(
            bytes[0], 0xa8,
            "eight keys without supersedes (v, alg, ...)"
        );
        let back = DeviceList::from_cbor(&bytes).unwrap();
        assert_eq!(back, v1);

        // An unknown key is ignored (RCP-001 §3.8).
        let mut value: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut value {
            m.push((
                ciborium::Value::Text("future".into()),
                ciborium::Value::Integer(7.into()),
            ));
        }
        let mut with_extra = Vec::new();
        ciborium::into_writer(&value, &mut with_extra).unwrap();
        assert_eq!(DeviceList::from_cbor(&with_extra).unwrap(), v1);

        // A 31-byte peer_id is refused at decode time.
        let mut value: ciborium::Value = ciborium::from_reader(&bytes[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut value {
            m[1].1 = ciborium::Value::Bytes(vec![0; 31]);
        }
        let mut short = Vec::new();
        ciborium::into_writer(&value, &mut short).unwrap();
        assert!(DeviceList::from_cbor(&short).is_err());
    }
}
