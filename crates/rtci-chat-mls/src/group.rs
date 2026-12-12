//! RTCI Chat MLS group state machine (`MlsGroup`): membership changes, multi-device contact
//! add/remove, Commit staging & processing with fork refusal, bucket-padded application
//! encryption/decryption, SFrame key export, and state persistence (RCP-012 §5–§10).

use crate::MlsError;
use crate::credential::{DeviceTrustStore, MlsDeviceCredential};
use crate::device::{RtciChatMlsConfig, map_mls_error, validate_key_package_bytes};
use crate::wire::{
    MAX_GROUP_MEMBERS, MAX_MLS_MESSAGE_BYTES, MAX_PENDING_PROPOSALS, MAX_RETAINED_EPOCH_HASHES,
    MAX_SFRAME_KEY_LEN, MIN_SFRAME_KEY_LEN, SFRAME_EXPORTER_LABEL, WIRE_VERSION,
};
use mls_rs::group::{Group, ReceivedMessage};
use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
use mls_rs::{MlsMessage, WireFormat};
use mls_rs_core::group::GroupStateStorage;
use mls_rs_core::time::MlsTime;
use rtci_chat_protocol::det_cbor::to_deterministic_cbor;
use rtci_chat_protocol::device::DeviceList;
use rtci_chat_protocol::padding::BucketPadding;
use rtci_chat_protocol::{BUCKET_SIZES, PaddingStrategy};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A verified member leaf in an MLS group's ratchet tree (RCP-012 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    /// MLS ratchet-tree leaf index.
    pub leaf_index: u32,
    /// Account `PeerId = SHA-256(AK_pub)`.
    pub peer_id: [u8; 32],
    /// Device `DeviceId = SHA-256("RCP-014-device-id-v1" || DK_pub)`.
    pub device_id: [u8; 32],
    /// Certified Ed25519 device public key (`DK_pub`).
    pub device_key: [u8; 32],
}

/// Output of building (or applying) an MLS Commit.
#[derive(Clone, Debug)]
pub struct CommitResult {
    /// Serialized RFC 9420 `MLSMessage` (`PrivateMessage` Commit) to send via DS.
    pub commit_bytes: Vec<u8>,
    /// Optional serialized RFC 9420 `MLSMessage` (`Welcome` with embedded ratchet tree) when
    /// one or more new members were added.
    pub welcome_bytes: Option<Vec<u8>>,
    /// Epoch the commit advanced from.
    pub epoch_before: u64,
    /// Target epoch after applying this commit (`epoch_before + 1`).
    pub epoch_after: u64,
    /// `SHA-256(commit_bytes)` recorded for client-side fork detection.
    pub commit_digest: [u8; 32],
}

/// Decrypted and unpadded MLS application message (RCP-012 §8.2).
///
/// The `plaintext` buffer is wrapped in [`Zeroizing`] and wiped on drop (Invariant 2).
#[derive(Debug)]
pub struct DecryptedMessage {
    /// Verified sender leaf identity `(leaf_index, PeerId, DeviceId, DK_pub)`.
    pub sender: GroupMember,
    /// Group epoch in which this message was encrypted.
    pub epoch: u64,
    /// Unpadded application plaintext, zeroized on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// Versioned, zeroize-on-drop persisted MLS group state (RCP-012-MUST-026).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct PersistedMlsGroup {
    pub(crate) v: u8,
    pub(crate) group_id: [u8; 32],
    pub(crate) snapshot: Vec<u8>,
    pub(crate) accepted_commits: Vec<(u64, [u8; 32])>,
}

#[derive(Serialize, Deserialize)]
struct WirePersistedMlsGroup {
    v: u8,
    group_id: ByteBuf,
    snapshot: ByteBuf,
    accepted_commits: Vec<(u64, ByteBuf)>,
}

impl PersistedMlsGroup {
    pub(crate) fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        let wire = WirePersistedMlsGroup {
            v: self.v,
            group_id: ByteBuf::from(self.group_id.to_vec()),
            snapshot: ByteBuf::from(self.snapshot.clone()),
            accepted_commits: self
                .accepted_commits
                .iter()
                .map(|(e, h)| (*e, ByteBuf::from(h.to_vec())))
                .collect(),
        };
        Ok(Zeroizing::new(to_deterministic_cbor(&wire)?))
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, MlsError> {
        let wire: WirePersistedMlsGroup = ciborium::from_reader(bytes)
            .map_err(|e| MlsError::InvalidPersistedState(format!("CBOR decode failed: {e}")))?;
        if wire.v != WIRE_VERSION {
            return Err(MlsError::InvalidPersistedState(format!(
                "unsupported persisted state version {}",
                wire.v
            )));
        }
        let group_id: [u8; 32] = wire
            .group_id
            .as_slice()
            .try_into()
            .map_err(|_| MlsError::InvalidGroupIdLength(wire.group_id.len()))?;
        if wire.accepted_commits.len() > MAX_RETAINED_EPOCH_HASHES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "retained_epoch_hashes",
                actual: wire.accepted_commits.len(),
                max: MAX_RETAINED_EPOCH_HASHES,
            });
        }
        let mut accepted_commits = Vec::with_capacity(wire.accepted_commits.len());
        for (epoch, hash) in wire.accepted_commits {
            let digest: [u8; 32] = hash.as_slice().try_into().map_err(|_| {
                MlsError::InvalidPersistedState("commit digest must be 32 bytes".into())
            })?;
            accepted_commits.push((epoch, digest));
        }
        Ok(Self {
            v: wire.v,
            group_id,
            snapshot: wire.snapshot.into_vec(),
            accepted_commits,
        })
    }
}

/// Active MLS group state for one RTCI Chat device (RCP-012).
///
/// Alias [`MlsGroupState`] is also exported for ergonomics.
pub struct MlsGroup {
    inner: Group<RtciChatMlsConfig>,
    group_id: [u8; 32],
    storage: InMemoryGroupStateStorage,
    trust: DeviceTrustStore,
    /// Bounded history of `(epoch_before, sha256(commit_bytes))` for fork detection (MUST-015).
    accepted_commits: VecDeque<(u64, [u8; 32])>,
    /// Staged (not yet applied) local commit metadata `(epoch_before, commit_digest)`.
    staged_commit: Option<(u64, [u8; 32])>,
    /// Count of locally/remotely queued proposals since the last commit (MUST-013).
    pending_proposal_count: usize,
}

/// Ergonomic alias for [`MlsGroup`].
pub type MlsGroupState = MlsGroup;

impl MlsGroup {
    pub(crate) fn new(
        inner: Group<RtciChatMlsConfig>,
        group_id: [u8; 32],
        storage: InMemoryGroupStateStorage,
        trust: DeviceTrustStore,
    ) -> Self {
        Self {
            inner,
            group_id,
            storage,
            trust,
            accepted_commits: VecDeque::new(),
            staged_commit: None,
            pending_proposal_count: 0,
        }
    }

    pub(crate) fn with_commit_history(
        inner: Group<RtciChatMlsConfig>,
        group_id: [u8; 32],
        storage: InMemoryGroupStateStorage,
        trust: DeviceTrustStore,
        history: Vec<(u64, [u8; 32])>,
    ) -> Self {
        Self {
            inner,
            group_id,
            storage,
            trust,
            accepted_commits: VecDeque::from(history),
            staged_commit: None,
            pending_proposal_count: 0,
        }
    }

    /// 32-byte domain-separated group identifier (RCP-012-MUST-010).
    pub fn group_id(&self) -> [u8; 32] {
        self.group_id
    }

    /// Current MLS epoch number (starts at 0 and increments by 1 per accepted Commit).
    pub fn epoch(&self) -> u64 {
        self.inner.current_epoch()
    }

    /// This device's own leaf index in the group's ratchet tree.
    pub fn own_leaf_index(&self) -> u32 {
        self.inner.current_member_index()
    }

    /// Enumerate all active members of the group, mapping each leaf index to its verified
    /// `(PeerId, DeviceId, DK_pub)`.
    pub fn members(&self) -> Result<Vec<GroupMember>, MlsError> {
        let mut out = Vec::new();
        for member in self.inner.roster().members_iter() {
            let cred =
                MlsDeviceCredential::from_mls_credential(&member.signing_identity.credential)?;
            let id = cred.verify_binding(member.signing_identity.signature_key.as_ref())?;
            out.push(GroupMember {
                leaf_index: member.index,
                peer_id: id.peer_id,
                device_id: id.device_id,
                device_key: id.device_key,
            });
        }
        Ok(out)
    }

    /// Return all active leaf members belonging to a given account `PeerId`.
    pub fn members_for_peer(&self, peer_id: &[u8; 32]) -> Result<Vec<GroupMember>, MlsError> {
        Ok(self
            .members()?
            .into_iter()
            .filter(|m| bool::from(m.peer_id.ct_eq(peer_id)))
            .collect())
    }

    /// Accepted commit digest history `(epoch_before, sha256(commit_bytes))`.
    pub fn accepted_commit_history(&self) -> &VecDeque<(u64, [u8; 32])> {
        &self.accepted_commits
    }

    /// Stage a Commit adding one or more verified device KeyPackages without applying locally yet
    /// (for two-phase Delivery Service sequencing).
    pub fn stage_add_members(
        &mut self,
        key_packages: &[&[u8]],
        now_secs: u64,
    ) -> Result<CommitResult, MlsError> {
        if key_packages.is_empty() {
            return Err(MlsError::InvalidWireBody(
                "add_members requires at least one KeyPackage".into(),
            ));
        }
        let current_len = self.inner.roster().members_iter().count();
        if current_len.saturating_add(key_packages.len()) > MAX_GROUP_MEMBERS {
            return Err(MlsError::ResourceLimitExceeded {
                what: "group_members",
                actual: current_len.saturating_add(key_packages.len()),
                max: MAX_GROUP_MEMBERS,
            });
        }

        let mut parsed = Vec::with_capacity(key_packages.len());
        for kp_bytes in key_packages {
            validate_key_package_bytes(kp_bytes, now_secs, &self.trust)?;
            parsed.push(MlsMessage::from_bytes(kp_bytes)?);
        }

        let epoch_before = self.epoch();
        let mut builder = self
            .inner
            .commit_builder()
            .commit_time(MlsTime::from(now_secs));
        for kp in parsed {
            builder = builder.add_member(kp).map_err(map_mls_error)?;
        }
        let output = builder.build().map_err(map_mls_error)?;
        self.finalize_staged_commit(epoch_before, output)
    }

    /// Add one or more verified device KeyPackages and immediately apply the Commit locally.
    pub fn add_members(
        &mut self,
        key_packages: &[&[u8]],
        now_secs: u64,
    ) -> Result<CommitResult, MlsError> {
        let res = self.stage_add_members(key_packages, now_secs)?;
        self.apply_pending_commit()?;
        Ok(res)
    }

    /// Add all active devices of a contact account from its accepted RCP-014 [`DeviceList`]
    /// (RCP-012-MUST-008, MUST-012).
    ///
    /// Verifies `contact_list` under `contact_account_key`, registers it in this device's
    /// [`DeviceTrustStore`], verifies every supplied KeyPackage belongs to an active device on
    /// `contact_list`, and commits all of them atomically.
    pub fn add_contact_devices(
        &mut self,
        contact_account_key: [u8; 32],
        contact_list: DeviceList,
        key_packages: &[&[u8]],
        now_secs: u64,
    ) -> Result<CommitResult, MlsError> {
        let expected_peer_id = self
            .trust
            .set_device_list(contact_account_key, contact_list)?;
        for kp_bytes in key_packages {
            let id = validate_key_package_bytes(kp_bytes, now_secs, &self.trust)?;
            if !bool::from(id.peer_id.ct_eq(&expected_peer_id)) {
                return Err(MlsError::UntrustedAccountKey);
            }
        }
        self.add_members(key_packages, now_secs)
    }

    /// Stage a Commit removing specific leaf indices (refreshing path secrets for PCS,
    /// RCP-012-MUST-025).
    pub fn stage_remove_members(&mut self, leaf_indices: &[u32]) -> Result<CommitResult, MlsError> {
        if leaf_indices.is_empty() {
            return Err(MlsError::MemberNotFound);
        }
        let epoch_before = self.epoch();
        let mut builder = self.inner.commit_builder();
        for &idx in leaf_indices {
            builder = builder.remove_member(idx).map_err(map_mls_error)?;
        }
        let output = builder.build().map_err(map_mls_error)?;
        self.finalize_staged_commit(epoch_before, output)
    }

    /// Remove specific leaf indices and immediately apply the Commit locally (RCP-012-MUST-025).
    pub fn remove_members(&mut self, leaf_indices: &[u32]) -> Result<CommitResult, MlsError> {
        let res = self.stage_remove_members(leaf_indices)?;
        self.apply_pending_commit()?;
        Ok(res)
    }

    /// Remove ALL leaves belonging to a contact account `PeerId` in a single atomic Commit
    /// (RCP-012-MUST-012, MUST-025).
    pub fn remove_peer(&mut self, peer_id: &[u8; 32]) -> Result<CommitResult, MlsError> {
        let leaves: Vec<u32> = self
            .members_for_peer(peer_id)?
            .into_iter()
            .map(|m| m.leaf_index)
            .collect();
        if leaves.is_empty() {
            return Err(MlsError::MemberNotFound);
        }
        self.remove_members(&leaves)
    }

    /// Stage a leaf self-update Commit rotating this device's HPKE leaf keypair and direct-path
    /// secrets for post-compromise security (RCP-012-MUST-025, SHOULD-004).
    pub fn stage_self_update(&mut self) -> Result<CommitResult, MlsError> {
        let epoch_before = self.epoch();
        // RtciChatMlsRules sets `path_required = true`, so an empty commit rotates our leaf
        // HPKE keypair and direct-path secrets.
        let output = self.inner.commit_builder().build().map_err(map_mls_error)?;
        self.finalize_staged_commit(epoch_before, output)
    }

    /// Perform a leaf self-update and immediately apply it locally (RCP-012-MUST-025).
    pub fn self_update(&mut self) -> Result<CommitResult, MlsError> {
        let res = self.stage_self_update()?;
        self.apply_pending_commit()?;
        Ok(res)
    }

    /// Create an encrypted `PrivateMessage` Add proposal (RCP-012-MUST-003).
    pub fn propose_add(&mut self, kp_bytes: &[u8], now_secs: u64) -> Result<Vec<u8>, MlsError> {
        self.check_proposal_capacity()?;
        validate_key_package_bytes(kp_bytes, now_secs, &self.trust)?;
        let kp = MlsMessage::from_bytes(kp_bytes)?;
        let msg = self
            .inner
            .propose_add(kp, Vec::new())
            .map_err(map_mls_error)?;
        self.pending_proposal_count += 1;
        Ok(msg.to_bytes()?)
    }

    /// Create an encrypted `PrivateMessage` Remove proposal (RCP-012-MUST-003).
    pub fn propose_remove(&mut self, leaf_index: u32) -> Result<Vec<u8>, MlsError> {
        self.check_proposal_capacity()?;
        let msg = self
            .inner
            .propose_remove(leaf_index, Vec::new())
            .map_err(map_mls_error)?;
        self.pending_proposal_count += 1;
        Ok(msg.to_bytes()?)
    }

    /// Create an encrypted `PrivateMessage` Update proposal rotating this device's leaf key
    /// (RCP-012-MUST-003, MUST-009).
    pub fn propose_update(&mut self) -> Result<Vec<u8>, MlsError> {
        self.check_proposal_capacity()?;
        let msg = self
            .inner
            .propose_update(Vec::new())
            .map_err(map_mls_error)?;
        self.pending_proposal_count += 1;
        Ok(msg.to_bytes()?)
    }

    /// Process an incoming encrypted `PrivateMessage` Proposal (RCP-012-MUST-003, MUST-013, MUST-014).
    pub fn process_proposal(
        &mut self,
        proposal_bytes: &[u8],
        now_secs: u64,
    ) -> Result<(), MlsError> {
        self.check_proposal_capacity()?;
        let msg = self.parse_and_check_private_message(proposal_bytes)?;
        let msg_epoch = msg.epoch().ok_or_else(|| {
            MlsError::InvalidWireBody("MLS proposal message missing epoch".into())
        })?;
        if msg_epoch != self.epoch() {
            return Err(MlsError::EpochMismatch {
                expected: self.epoch(),
                actual: msg_epoch,
            });
        }

        let event = self
            .inner
            .process_incoming_message_with_time(msg, MlsTime::from(now_secs))
            .map_err(map_mls_error)?;
        match event {
            ReceivedMessage::Proposal(_) => {
                self.pending_proposal_count += 1;
                Ok(())
            }
            _ => Err(MlsError::InvalidWireBody(
                "expected MLS Proposal message".into(),
            )),
        }
    }

    /// Stage a Commit covering all queued pending proposals.
    pub fn stage_commit_pending(&mut self) -> Result<CommitResult, MlsError> {
        let epoch_before = self.epoch();
        let output = self.inner.commit_builder().build().map_err(map_mls_error)?;
        self.finalize_staged_commit(epoch_before, output)
    }

    /// Commit all queued pending proposals and immediately apply locally.
    pub fn commit_pending(&mut self) -> Result<CommitResult, MlsError> {
        let res = self.stage_commit_pending()?;
        self.apply_pending_commit()?;
        Ok(res)
    }

    /// Apply the currently staged local Commit after Delivery Service confirmation, recording its
    /// digest in the fork-detection history and persisting the snapshot.
    pub fn apply_pending_commit(&mut self) -> Result<u64, MlsError> {
        let Some((epoch_before, digest)) = self.staged_commit.take() else {
            return Err(MlsError::PendingCommitState(
                "no staged commit to apply".into(),
            ));
        };
        self.inner.apply_pending_commit().map_err(map_mls_error)?;
        self.record_accepted_commit(epoch_before, digest);
        self.pending_proposal_count = 0;
        self.inner.write_to_storage()?;
        Ok(self.epoch())
    }

    /// Discard an unconfirmed staged local Commit (e.g., when a competing Commit won at the DS).
    pub fn clear_pending_commit(&mut self) {
        self.staged_commit = None;
        self.inner.clear_pending_commit();
    }

    /// Process an incoming Commit from the Delivery Service, enforcing:
    /// - `MAX_MLS_MESSAGE_BYTES` (MUST-013),
    /// - `PrivateMessage` framing (MUST-003),
    /// - matching `group_id` (MUST-018),
    /// - **fork detection & refusal** against recorded commit digests (MUST-015),
    /// - **strict monotonic epoch** `msg.epoch == local_epoch` (MUST-014),
    /// - full RCP-014 credential & trust verification on any new/updated leaves (MUST-007/008/009).
    ///
    /// Returns the new epoch (`local_epoch + 1`) on success. On any error, group state is
    /// untouched.
    pub fn process_commit(&mut self, commit_bytes: &[u8], now_secs: u64) -> Result<u64, MlsError> {
        let msg = self.parse_and_check_private_message(commit_bytes)?;
        let msg_epoch = msg
            .epoch()
            .ok_or_else(|| MlsError::InvalidWireBody("MLS commit message missing epoch".into()))?;
        let digest: [u8; 32] = Sha256::digest(commit_bytes).into();

        // Fork detection (RCP-012-MUST-015): check whether we already accepted a different commit
        // for `msg_epoch`.
        if let Some((_, recorded_digest)) =
            self.accepted_commits.iter().find(|(e, _)| *e == msg_epoch)
        {
            if !bool::from(recorded_digest.ct_eq(&digest)) {
                return Err(MlsError::ForkDetected { epoch: msg_epoch });
            }
            // Identical commit replayed for an already-accepted epoch -> stale epoch error.
            return Err(MlsError::EpochMismatch {
                expected: self.epoch(),
                actual: msg_epoch,
            });
        }

        // Strict monotonic epoch check (RCP-012-MUST-014).
        if msg_epoch != self.epoch() {
            return Err(MlsError::EpochMismatch {
                expected: self.epoch(),
                actual: msg_epoch,
            });
        }

        // If we had an unconfirmed local staged commit at this epoch, clear it before applying
        // the canonical DS commit.
        if self.staged_commit.is_some() {
            self.clear_pending_commit();
        }

        let event = self
            .inner
            .process_incoming_message_with_time(msg, MlsTime::from(now_secs))
            .map_err(map_mls_error)?;
        match event {
            ReceivedMessage::Commit(_) => {
                self.record_accepted_commit(msg_epoch, digest);
                self.pending_proposal_count = 0;
                self.inner.write_to_storage()?;
                Ok(self.epoch())
            }
            _ => Err(MlsError::InvalidWireBody(
                "expected MLS Commit message".into(),
            )),
        }
    }

    /// Encrypt an application message, applying mandatory RCP-001 §3.6 `BucketPadding` inside
    /// the MLS `PrivateMessage` AEAD ciphertext (RCP-012-MUST-003, MUST-020).
    ///
    /// Rejects plaintexts exceeding `16380` bytes (`16384 - 4`).
    pub fn encrypt_application_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let padded = Zeroizing::new(
            BucketPadding
                .pad(plaintext)
                .map_err(|e| MlsError::PaddingError(e.to_string()))?,
        );
        let msg = self
            .inner
            .encrypt_application_message(&padded, Vec::new())
            .map_err(map_mls_error)?;
        let bytes = msg.to_bytes()?;
        if bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Encrypt an application message WITHOUT RTCI Chat bucket padding (test-only helper for
    /// verifying RCP-012-MUST-021 receiver rejection of unpadded MLS ciphertexts).
    #[doc(hidden)]
    pub fn encrypt_unpadded_for_testing(
        &mut self,
        raw_payload: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let msg = self
            .inner
            .encrypt_application_message(raw_payload, Vec::new())
            .map_err(map_mls_error)?;
        Ok(msg.to_bytes()?)
    }

    /// Decrypt and unpad an incoming MLS application `PrivateMessage`
    /// (RCP-012-MUST-003, MUST-021, MUST-024).
    ///
    /// Enforces:
    /// - `PrivateMessage` framing and matching `group_id`,
    /// - `msg_epoch == self.epoch()` (strict forward secrecy: old-epoch ciphertext rejected),
    /// - decrypted payload length is an exact member of `BUCKET_SIZES`,
    /// - valid `BucketPadding::unpad` length prefix,
    /// - returned plaintext wrapped in `Zeroizing<Vec<u8>>`.
    pub fn decrypt_application_message(
        &mut self,
        ciphertext: &[u8],
        now_secs: u64,
    ) -> Result<DecryptedMessage, MlsError> {
        let msg = self.parse_and_check_private_message(ciphertext)?;
        let msg_epoch = msg.epoch().ok_or_else(|| {
            MlsError::InvalidWireBody("MLS application message missing epoch".into())
        })?;
        if msg_epoch != self.epoch() {
            return Err(MlsError::EpochMismatch {
                expected: self.epoch(),
                actual: msg_epoch,
            });
        }

        let event = self
            .inner
            .process_incoming_message_with_time(msg, MlsTime::from(now_secs))
            .map_err(map_mls_error)?;
        let ReceivedMessage::ApplicationMessage(app) = event else {
            return Err(MlsError::InvalidWireBody(
                "expected MLS ApplicationMessage".into(),
            ));
        };

        let raw_padded = Zeroizing::new(app.data().to_vec());
        if !BUCKET_SIZES.contains(&raw_padded.len()) {
            return Err(MlsError::PaddingError(format!(
                "decrypted MLS application payload length {} is not a valid RCP-001 bucket size",
                raw_padded.len()
            )));
        }
        let unpadded = BucketPadding
            .unpad(&raw_padded)
            .map_err(|e| MlsError::PaddingError(e.to_string()))?;

        let sender = self
            .members()?
            .into_iter()
            .find(|m| m.leaf_index == app.sender_index)
            .ok_or(MlsError::MemberNotFound)?;

        Ok(DecryptedMessage {
            sender,
            epoch: msg_epoch,
            plaintext: Zeroizing::new(unpadded),
        })
    }

    /// Export the current epoch's RFC 9605 §5.2 SFrame base key via
    /// `MLS-Exporter("SFrame 1.0 Base Key", b"", cipher_suite_key_len)`
    /// (RCP-012-MUST-022, MUST-023).
    ///
    /// Matches `rtci-sframe::MLS_EXPORTER_LABEL`. Returns the key in `Zeroizing<Vec<u8>>`.
    pub fn export_sframe_base_key(
        &self,
        cipher_suite_key_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        if !(MIN_SFRAME_KEY_LEN..=MAX_SFRAME_KEY_LEN).contains(&cipher_suite_key_len) {
            return Err(MlsError::InvalidSFrameKeyLength(cipher_suite_key_len));
        }
        let secret = self
            .inner
            .export_secret(SFRAME_EXPORTER_LABEL.as_bytes(), b"", cipher_suite_key_len)
            .map_err(map_mls_error)?;
        Ok(Zeroizing::new(secret.to_vec()))
    }

    /// Export the current ratchet tree bytes (optional diagnostic / out-of-band path,
    /// RCP-012-MAY-002).
    pub fn export_tree(&self) -> Result<Vec<u8>, MlsError> {
        Ok(self.inner.export_tree().to_bytes()?)
    }

    /// Serialize the complete MLS group state (snapshot + fork-detection commit history) into a
    /// versioned deterministic CBOR blob wrapped in `Zeroizing<Vec<u8>>` for encrypted at-rest
    /// persistence (RCP-012-MUST-026).
    pub fn serialize_state(&mut self) -> Result<Zeroizing<Vec<u8>>, MlsError> {
        self.inner.write_to_storage()?;
        let snapshot = self
            .storage
            .state(&self.group_id)
            .map_err(|e| MlsError::InvalidPersistedState(e.to_string()))?
            .ok_or_else(|| {
                MlsError::InvalidPersistedState("missing stored group snapshot".into())
            })?;
        let persisted = PersistedMlsGroup {
            v: WIRE_VERSION,
            group_id: self.group_id,
            snapshot: snapshot.to_vec(),
            accepted_commits: self.accepted_commits.iter().copied().collect(),
        };
        persisted.to_cbor()
    }

    fn check_proposal_capacity(&self) -> Result<(), MlsError> {
        if self.pending_proposal_count >= MAX_PENDING_PROPOSALS {
            return Err(MlsError::ResourceLimitExceeded {
                what: "pending_proposals",
                actual: self.pending_proposal_count + 1,
                max: MAX_PENDING_PROPOSALS,
            });
        }
        Ok(())
    }

    fn parse_and_check_private_message(&self, bytes: &[u8]) -> Result<MlsMessage, MlsError> {
        if bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        let msg = MlsMessage::from_bytes(bytes)?;
        if msg.wire_format() != WireFormat::PrivateMessage {
            let kind = match msg.wire_format() {
                WireFormat::PublicMessage => "PublicMessage",
                WireFormat::Welcome => "Welcome",
                WireFormat::GroupInfo => "GroupInfo",
                WireFormat::KeyPackage => "KeyPackage",
                _ => "Unknown",
            };
            return Err(MlsError::NonPrivateMessage(kind));
        }
        let gid = msg
            .group_id()
            .ok_or_else(|| MlsError::InvalidWireBody("MLS message missing group_id".into()))?;
        if gid.len() != 32 {
            return Err(MlsError::InvalidGroupIdLength(gid.len()));
        }
        if !bool::from(gid.ct_eq(&self.group_id)) {
            return Err(MlsError::GroupIdMismatch);
        }
        Ok(msg)
    }

    fn finalize_staged_commit(
        &mut self,
        epoch_before: u64,
        output: mls_rs::group::CommitOutput,
    ) -> Result<CommitResult, MlsError> {
        let commit_bytes = output.commit_message.to_bytes()?;
        if commit_bytes.len() > MAX_MLS_MESSAGE_BYTES {
            self.inner.clear_pending_commit();
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: commit_bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }
        let welcome_bytes = match output.welcome_messages.first() {
            Some(w) => {
                let wb = w.to_bytes()?;
                if wb.len() > MAX_MLS_MESSAGE_BYTES {
                    self.inner.clear_pending_commit();
                    return Err(MlsError::ResourceLimitExceeded {
                        what: "mls_message_bytes",
                        actual: wb.len(),
                        max: MAX_MLS_MESSAGE_BYTES,
                    });
                }
                Some(wb)
            }
            None => None,
        };
        let commit_digest: [u8; 32] = Sha256::digest(&commit_bytes).into();
        self.staged_commit = Some((epoch_before, commit_digest));

        Ok(CommitResult {
            commit_bytes,
            welcome_bytes,
            epoch_before,
            epoch_after: epoch_before + 1,
            commit_digest,
        })
    }

    fn record_accepted_commit(&mut self, epoch_before: u64, digest: [u8; 32]) {
        self.accepted_commits.push_back((epoch_before, digest));
        while self.accepted_commits.len() > MAX_RETAINED_EPOCH_HASHES {
            self.accepted_commits.pop_front();
        }
    }
}
