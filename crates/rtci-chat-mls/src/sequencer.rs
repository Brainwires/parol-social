//! Sans-I/O Delivery Service (DS) commit sequencer (RCP-012 §6.3, §6.4).
//!
//! Strictly opaque: the sequencer never decrypts or holds group secrets, and enforces atomic
//! monotonic epoch numbering (`epoch -> epoch + 1`) with first-writer-wins conflict refusal.

use crate::MlsError;
use crate::wire::MAX_MLS_MESSAGE_BYTES;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Outcome of submitting an opaque Commit to a Delivery Service sequencer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencedCommit {
    /// 32-byte group identifier.
    pub group_id: [u8; 32],
    /// Epoch the commit advanced from.
    pub epoch_before: u64,
    /// Canonical new epoch (`epoch_before + 1`).
    pub epoch_after: u64,
    /// `SHA-256(commit_bytes)` of the winning commit.
    pub commit_digest: [u8; 32],
}

#[derive(Clone, Debug)]
struct GroupTrack {
    current_epoch: u64,
    /// Accepted commits indexed by `epoch_before` -> `(commit_digest, opaque_bytes)`.
    commits: BTreeMap<u64, ([u8; 32], Vec<u8>)>,
}

/// Pure-Rust, sans-I/O Delivery Service commit sequencer implementing RCP-012 §6.3 and §6.4.
///
/// Designed for reuse by `rtci-chat-relay-server` (PR 1d) and conformance testing.
#[derive(Clone, Debug, Default)]
pub struct DeliveryServiceSequencer {
    groups: BTreeMap<[u8; 32], GroupTrack>,
}

impl DeliveryServiceSequencer {
    /// Create an empty Delivery Service sequencer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current canonical epoch for `group_id` (0 if newly observed).
    pub fn current_epoch(&self, group_id: &[u8; 32]) -> u64 {
        self.groups
            .get(group_id)
            .map(|g| g.current_epoch)
            .unwrap_or(0)
    }

    /// Seed a fallback Delivery Service with a group's current epoch during relay failover
    /// (RCP-012-SHOULD-003). Refuses to lower an already-known epoch.
    pub fn seed_failover(
        &mut self,
        group_id: [u8; 32],
        current_epoch: u64,
    ) -> Result<(), MlsError> {
        if let Some(existing) = self.groups.get(&group_id)
            && current_epoch < existing.current_epoch
        {
            return Err(MlsError::EpochMismatch {
                expected: existing.current_epoch,
                actual: current_epoch,
            });
        }
        self.groups
            .entry(group_id)
            .and_modify(|g| g.current_epoch = g.current_epoch.max(current_epoch))
            .or_insert_with(|| GroupTrack {
                current_epoch,
                commits: BTreeMap::new(),
            });
        Ok(())
    }

    /// Atomically submit an opaque Commit advancing `(group_id, expected_epoch) -> expected_epoch + 1`
    /// (RCP-012-MUST-016).
    ///
    /// First-writer-wins: at most one Commit is accepted for any `(group_id, expected_epoch)`.
    /// Any competing or stale Commit is rejected with [`MlsError::SequencerConflict`].
    pub fn submit_commit(
        &mut self,
        group_id: [u8; 32],
        expected_epoch: u64,
        commit_bytes: Vec<u8>,
    ) -> Result<SequencedCommit, MlsError> {
        if commit_bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsError::ResourceLimitExceeded {
                what: "mls_message_bytes",
                actual: commit_bytes.len(),
                max: MAX_MLS_MESSAGE_BYTES,
            });
        }

        let track = self.groups.entry(group_id).or_insert_with(|| GroupTrack {
            current_epoch: 0,
            commits: BTreeMap::new(),
        });

        if expected_epoch != track.current_epoch {
            return Err(MlsError::SequencerConflict {
                epoch: expected_epoch,
                current_epoch: track.current_epoch,
            });
        }

        let next_epoch = expected_epoch
            .checked_add(1)
            .ok_or(MlsError::EpochMismatch {
                expected: expected_epoch,
                actual: u64::MAX,
            })?;
        let digest: [u8; 32] = Sha256::digest(&commit_bytes).into();
        track.commits.insert(expected_epoch, (digest, commit_bytes));
        track.current_epoch = next_epoch;

        Ok(SequencedCommit {
            group_id,
            epoch_before: expected_epoch,
            epoch_after: next_epoch,
            commit_digest: digest,
        })
    }

    /// Retrieve the canonical opaque Commit bytes accepted for `(group_id, epoch_before)`.
    pub fn commit_at(&self, group_id: &[u8; 32], epoch_before: u64) -> Option<&[u8]> {
        self.groups
            .get(group_id)
            .and_then(|g| g.commits.get(&epoch_before))
            .map(|(_, bytes)| bytes.as_slice())
    }
}
