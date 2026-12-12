//! RTCI Chat `mls-rs` [`MlsRules`] enforcing PrivateMessage framing, PCS commit paths,
//! Welcome ratchet trees, and resource bounds (RCP-012 §3.3, §5.4, §7.3, §10.2).

use crate::{
    MlsError,
    wire::{MAX_GROUP_MEMBERS, MAX_PENDING_PROPOSALS},
};
use mls_rs::MlsRules;
use mls_rs::client_builder::PaddingMode;
use mls_rs::group::{GroupContext, Roster};
use mls_rs::mls_rules::{
    CommitDirection, CommitOptions, CommitSource, EncryptionOptions, ProposalBundle,
};

/// RTCI Chat normative MLS rules (RCP-012).
#[derive(Clone, Copy, Debug, Default)]
pub struct RtciChatMlsRules;

impl MlsRules for RtciChatMlsRules {
    type Error = MlsError;

    fn filter_proposals(
        &self,
        _direction: CommitDirection,
        _source: CommitSource,
        current_roster: &Roster,
        _current_context: &GroupContext,
        proposals: ProposalBundle,
    ) -> Result<ProposalBundle, Self::Error> {
        let proposal_count = proposals.length();
        if proposal_count > MAX_PENDING_PROPOSALS {
            return Err(MlsError::ResourceLimitExceeded {
                what: "pending_proposals",
                actual: proposal_count,
                max: MAX_PENDING_PROPOSALS,
            });
        }

        let current_len = current_roster.members_iter().count();
        let adds = proposals.add_proposals().len();
        let removes = proposals.remove_proposals().len();
        let projected = current_len.saturating_add(adds).saturating_sub(removes);
        if projected > MAX_GROUP_MEMBERS {
            return Err(MlsError::ResourceLimitExceeded {
                what: "group_members",
                actual: projected,
                max: MAX_GROUP_MEMBERS,
            });
        }

        Ok(proposals)
    }

    /// Enforce RCP-012-MUST-019 (`ratchet_tree_extension = true`) and RCP-012-MUST-025
    /// (`path_required = true` so removals and updates always refresh direct-path secrets).
    fn commit_options(
        &self,
        _current_roster: &Roster,
        _current_context: &GroupContext,
        _proposals: &ProposalBundle,
    ) -> Result<CommitOptions, Self::Error> {
        Ok(CommitOptions::new()
            .with_path_required(true)
            .with_ratchet_tree_extension(true)
            .with_single_welcome_message(true)
            .with_allow_external_commit(false))
    }

    /// Enforce RCP-012-MUST-003: encrypt ALL Proposals and Commits as `PrivateMessage` so the
    /// Delivery Service sees strictly opaque ciphertext. Application payloads are bucket-padded
    /// by RTCI Chat's `BucketPadding` before entering MLS (RCP-012-MUST-020).
    fn encryption_options(
        &self,
        _current_roster: &Roster,
        _current_context: &GroupContext,
    ) -> Result<EncryptionOptions, Self::Error> {
        Ok(EncryptionOptions::new(true, PaddingMode::None))
    }
}
