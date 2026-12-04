//! Accepting device lists and resolving forks (PNP-014 §5.2, §5.6), as pure decisions.
//!
//! [`AccountLists`] is what a device holds for one account: the newest list it accepted, or
//! the branches of a fork at one version, and the list those replaced (the common parent a
//! merge is checked against). [`AccountLists::receive`] says what to do with an incoming
//! list; [`AccountLists::plan_merge`] says what a link-capable device should issue to resolve
//! a fork, or that the user has to decide first. Nothing here sends, stores or shows
//! anything.

use super::list::{DeviceEntry, DeviceList, DeviceListError, MAX_DEVICES, MAX_LIST_VERSION};
use parolnet_crypto::IdentityKeyPair;
use std::collections::BTreeSet;

/// Why an incoming list was not accepted (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `version` is lower than the one held: a rolled-back list, however validly signed
    /// (PNP-014-MUST-018).
    Rollback { held: u64, offered: u64 },
    /// The same version and the same signing input as a branch already held: nothing new.
    AlreadyHeld,
    /// The signature does not verify under the account key held for the PeerId
    /// (PNP-014-MUST-017).
    BadSignature,
    /// The list's `peer_id` is not the account whose key the holder has (PNP-014-MUST-017).
    WrongAccount,
    /// The list breaks a rule of §3.3 (PNP-014-MUST-005, MUST-006, MUST-007, MUST-091).
    Invalid(DeviceListError),
    /// A merge whose `devices` differ from the set the holder computes from the common parent
    /// and the branches it names (PNP-014-MUST-092).
    MergeMismatch {
        expected: BTreeSet<[u8; 32]>,
        got: BTreeSet<[u8; 32]>,
    },
}

/// A list was accepted as the newest (PNP-014-MUST-019).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Devices on the new list that were on no list held before: start fanning out to them,
    /// and tell the user (PNP-014-MUST-020).
    pub added: Vec<DeviceEntry>,
    /// Devices on a list held before that the new list does not name: stop sending to them.
    pub removed: Vec<DeviceEntry>,
    /// `prev_hash` does not name any list held: the holder missed a list (PNP-014-MAY-001).
    pub gap: bool,
    /// The holder held a fork, which this list resolves (§5.6 rule 3).
    pub resolved_fork: bool,
}

/// A second (or further) branch of the version held was recorded (PNP-014-MUST-089).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fork {
    /// How many branches are held now.
    pub branches: usize,
    /// Devices on a held branch that the new branch does not name: removed for sending.
    pub now_absent: Vec<DeviceEntry>,
    /// The devices present on every branch held: the only ones to send new content to.
    pub intersection: BTreeSet<[u8; 32]>,
}

/// What [`AccountLists::receive`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted(Accepted),
    ForkRecorded(Fork),
    Refused(Refusal),
}

/// The lists a device holds for one account (§5.2, §5.6).
#[derive(Clone, Debug)]
pub struct AccountLists {
    account_key: [u8; 32],
    /// The newest list accepted (one), or the branches of a fork (several, same version), in
    /// the order they arrived. Empty until a first list is accepted.
    branches: Vec<DeviceList>,
    /// The list the current one replaced (PNP-014-MUST-090: a link-capable device keeps it so
    /// that it holds the common parent of a fork).
    parent: Option<DeviceList>,
}

impl AccountLists {
    /// Hold lists for the account whose Ed25519 public key is `account_key`. The key comes
    /// from pairing (or is the device's own account's); never from a list (PNP-014-MUST-017).
    pub fn new(account_key: [u8; 32]) -> Self {
        Self {
            account_key,
            branches: Vec::new(),
            parent: None,
        }
    }

    /// Rebuild the held state from storage: the `branches` held at the current version (one,
    /// or those of a fork) and the `parent` they replaced, each verified under `account_key`
    /// again (PNP-014-MUST-017: nothing is trusted that the key does not sign). Refused when
    /// the branches are not all of one version, or the parent is not below it.
    pub fn from_parts(
        account_key: [u8; 32],
        branches: Vec<DeviceList>,
        parent: Option<DeviceList>,
    ) -> Result<Self, DeviceListError> {
        for b in &branches {
            b.verify(&account_key)?;
        }
        if let Some(first) = branches.first()
            && branches.iter().any(|b| b.version != first.version)
        {
            return Err(DeviceListError::Version(first.version));
        }
        if let Some(p) = &parent {
            p.verify(&account_key)?;
            match branches.first() {
                Some(first) if p.version < first.version => {}
                _ => return Err(DeviceListError::Version(p.version)),
            }
        }
        Ok(Self {
            account_key,
            branches,
            parent,
        })
    }

    /// The account key these lists are verified under.
    pub fn account_key(&self) -> &[u8; 32] {
        &self.account_key
    }

    /// The version held, if any.
    pub fn version(&self) -> Option<u64> {
        self.branches.first().map(|l| l.version)
    }

    /// The list(s) held at the current version: one, or the branches of a fork (every one
    /// is forwarded, PNP-014-MUST-089, and answers a `request`, MUST-022).
    pub fn branches(&self) -> &[DeviceList] {
        &self.branches
    }

    /// The branch this device held first (the issuer's own, when it merges).
    pub fn held(&self) -> Option<&DeviceList> {
        self.branches.first()
    }

    /// The list the current one(s) replaced.
    pub fn parent(&self) -> Option<&DeviceList> {
        self.parent.as_ref()
    }

    /// Whether several branches of one version are held.
    pub fn is_forked(&self) -> bool {
        self.branches.len() > 1
    }

    /// The devices to send new content to: those on every branch held (PNP-014-MUST-089);
    /// the accepted list's devices when there is no fork; `None` when nothing is held. An
    /// empty set with lists held is §5.6 rule 6: send nothing new, keep the queues, tell the
    /// user (PNP-014-MUST-094).
    pub fn sending_set(&self) -> Option<BTreeSet<[u8; 32]>> {
        if self.branches.is_empty() {
            return None;
        }
        Some(fork_intersection(&self.branches))
    }

    /// Whether device `id` is on every branch held. For the device's own account, `false`
    /// means it acts as removed (PNP-014-MUST-019, MUST-089, MUST-094).
    pub fn names_on_every_branch(&self, id: &[u8; 32]) -> bool {
        !self.branches.is_empty() && self.branches.iter().all(|b| b.names(id))
    }

    /// Every device named on any branch held, by first appearance.
    fn union(&self) -> Vec<DeviceEntry> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for b in &self.branches {
            for d in &b.devices {
                if seen.insert(d.id) {
                    out.push(d.clone());
                }
            }
        }
        out
    }

    /// Decide on an incoming list of this account (§5.2 steps 1 to 3, §5.6 rules 1 and 3).
    ///
    /// The list is verified under the held account key first (PNP-014-MUST-017); a lower
    /// version is refused (MUST-018); the same version with another signing input is a fork
    /// branch (MUST-089); a higher version is accepted (MUST-019), after the merge check of
    /// MUST-092 when it is a merge the holder can check. The caller acts on the outcome:
    /// sessions, queues, the user's notice (MUST-020) and, for its own account, the wipe
    /// (§7.2).
    pub fn receive(&mut self, list: DeviceList) -> Outcome {
        if let Err(e) = list.verify(&self.account_key) {
            return Outcome::Refused(match e {
                DeviceListError::WrongAccount => Refusal::WrongAccount,
                DeviceListError::BadSignature | DeviceListError::BadAccountKey => {
                    Refusal::BadSignature
                }
                other => Refusal::Invalid(other),
            });
        }
        let hash = match list.hash() {
            Ok(h) => h,
            Err(e) => return Outcome::Refused(Refusal::Invalid(e)),
        };

        let Some(held) = self.version() else {
            let added = list.devices.clone();
            self.branches = vec![list];
            return Outcome::Accepted(Accepted {
                added,
                removed: Vec::new(),
                gap: false,
                resolved_fork: false,
            });
        };

        if list.version < held {
            return Outcome::Refused(Refusal::Rollback {
                held,
                offered: list.version,
            });
        }

        if list.version == held {
            if self.branches.iter().any(|b| b.hash().ok() == Some(hash)) {
                return Outcome::Refused(Refusal::AlreadyHeld);
            }
            let now_absent: Vec<DeviceEntry> = self
                .union()
                .into_iter()
                .filter(|d| !list.names(&d.id))
                .collect();
            self.branches.push(list);
            return Outcome::ForkRecorded(Fork {
                branches: self.branches.len(),
                now_absent,
                intersection: fork_intersection(&self.branches),
            });
        }

        // A higher version. A merge the holder can check is checked (MUST-092).
        if let Some(sup) = &list.supersedes {
            let named: Vec<&DeviceList> = self
                .branches
                .iter()
                .filter(|b| b.hash().map(|h| sup.contains(&h)).unwrap_or(false))
                .collect();
            let parent = self.parent.as_ref().filter(|p| {
                let ph = p.hash().ok();
                named.iter().all(|b| b.prev_hash == ph)
            });
            if let (Some(parent), true) = (parent, named.len() == sup.len())
                && let Err(mismatch) = check_merge(&list, parent, &named)
            {
                return Outcome::Refused(mismatch);
            }
        }

        let before = self.union();
        let before_ids: BTreeSet<[u8; 32]> = before.iter().map(|d| d.id).collect();
        let added = list
            .devices
            .iter()
            .filter(|d| !before_ids.contains(&d.id))
            .cloned()
            .collect();
        let removed = before.into_iter().filter(|d| !list.names(&d.id)).collect();
        let gap = !self
            .branches
            .iter()
            .any(|b| b.hash().ok() == list.prev_hash);
        let resolved_fork = self.is_forked();

        // The parent of the new list: the branch its prev_hash names, else the first held.
        let branches = std::mem::take(&mut self.branches);
        let parent = branches
            .iter()
            .position(|b| b.hash().ok() == list.prev_hash)
            .unwrap_or(0);
        self.parent = branches.into_iter().nth(parent);
        self.branches = vec![list];

        Outcome::Accepted(Accepted {
            added,
            removed,
            gap,
            resolved_fork,
        })
    }

    /// What a link-capable device of this account should issue to resolve the fork it holds
    /// (§5.6 rules 2, 4 to 7). `own_device_id` is the issuing device's.
    pub fn plan_merge(&self, own_device_id: &[u8; 32]) -> Result<MergeOutcome, MergeError> {
        if self.branches.len() < 2 {
            return Err(MergeError::NoFork);
        }
        let held = &self.branches[0];
        let others: Vec<&DeviceList> = self.branches[1..].iter().collect();
        let parent = self.parent.as_ref().filter(|p| {
            let ph = p.hash().ok();
            self.branches.iter().all(|b| b.prev_hash == ph)
        });
        plan_merge(parent, held, &others, own_device_id)
    }
}

/// The devices present on every one of `branches` (PNP-014-MUST-089): the only set that no
/// branch removed. Empty when `branches` is empty.
pub fn fork_intersection(branches: &[DeviceList]) -> BTreeSet<[u8; 32]> {
    let mut iter = branches.iter();
    let Some(first) = iter.next() else {
        return BTreeSet::new();
    };
    let mut set = first.device_ids();
    for b in iter {
        set = set.intersection(&b.device_ids()).copied().collect();
    }
    set
}

/// The merged device set of §5.6 rule 2 (PNP-014-MUST-090), as entries:
/// `(c ∩ A ∩ B ∩ …) ∪ (A ∖ c) ∪ (B ∖ c) ∪ …` relative to the common parent `c`, so that a
/// device removed on any branch stays removed and a device added on a branch is kept. Each
/// entry is taken as the branch that holds it has it, the `held` branch first. Without the
/// parent the merged set is the intersection of the branches.
pub fn merge_entries(
    parent: Option<&DeviceList>,
    held: &DeviceList,
    others: &[&DeviceList],
) -> Vec<DeviceEntry> {
    let branches: Vec<&DeviceList> = std::iter::once(held)
        .chain(others.iter().copied())
        .collect();
    let ids = merge_ids(parent, &branches);
    let mut out: Vec<DeviceEntry> = ids
        .iter()
        .filter_map(|id| branches.iter().find_map(|b| b.entry(id)).cloned())
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// The ids of the merged set (rule 2) over `branches`, relative to `parent` when known.
fn merge_ids(parent: Option<&DeviceList>, branches: &[&DeviceList]) -> BTreeSet<[u8; 32]> {
    merge_sets(parent, branches).1
}

/// `(c ∩ A ∩ B ∩ …, the rule-2 set)`; without the parent both are the intersection of the
/// branches.
fn merge_sets(
    parent: Option<&DeviceList>,
    branches: &[&DeviceList],
) -> (BTreeSet<[u8; 32]>, BTreeSet<[u8; 32]>) {
    let mut intersection: Option<BTreeSet<[u8; 32]>> = None;
    for b in branches {
        let ids = b.device_ids();
        intersection = Some(match intersection {
            None => ids,
            Some(acc) => acc.intersection(&ids).copied().collect(),
        });
    }
    let intersection = intersection.unwrap_or_default();
    match parent {
        None => (intersection.clone(), intersection),
        Some(c) => {
            let c_ids = c.device_ids();
            let common: BTreeSet<[u8; 32]> = intersection.intersection(&c_ids).copied().collect();
            let mut out = common.clone();
            for b in branches {
                out.extend(b.device_ids().difference(&c_ids));
            }
            (common, out)
        }
    }
}

/// A receiver's check of a merge it can check (PNP-014-MUST-092): it holds the common
/// `parent` and every branch the merge names, computes the merged set itself and refuses the
/// merge when `devices` differ from it, labels, `added` and `link` aside.
///
/// Two merges the specification itself prescribes differ from the rule-2 set, and are
/// accepted too, since otherwise no receiver (the issuer included) could accept them:
///
/// - a merge issued after the user's confirmation (§5.6 rule 5, PNP-014-MUST-093) is the
///   rule-2 set with the merging device added back: the one device over the rule-2 set must
///   be on the branch the merge's `prev_hash` names (the issuer's) and link-capable there;
///   §15 ("Freezing an account by mutual removal") relies on such merges being accepted;
/// - a merge of a rule-2 set over `MAX_DEVICES` (§5.6 rule 7, PNP-014-MUST-095) keeps every
///   device of `c ∩ A ∩ B` and some of the additions: it must be a subset of the rule-2 set
///   (so nothing removed on a branch comes back) that holds the common devices, within the
///   limit.
///
/// In both cases what MUST-092 protects, a removal, is protected: no device absent from the
/// rule-2 set is accepted except the issuer itself under rule 5.
pub fn check_merge(
    merge: &DeviceList,
    parent: &DeviceList,
    branches: &[&DeviceList],
) -> Result<(), Refusal> {
    let (common, expected) = merge_sets(Some(parent), branches);
    let got = merge.device_ids();
    if got == expected {
        return Ok(());
    }
    // Rule 5: the issuer added back.
    let extra: Vec<&[u8; 32]> = got.difference(&expected).collect();
    if extra.len() == 1 && expected.is_subset(&got) {
        let d = extra[0];
        let issuers = branches.iter().find(|b| b.hash().ok() == merge.prev_hash);
        if let Some(b) = issuers
            && b.entry(d).is_some_and(|e| e.link)
        {
            return Ok(());
        }
    }
    // Rule 7: a choice among the additions.
    if expected.len() > MAX_DEVICES
        && got.len() <= MAX_DEVICES
        && got.is_subset(&expected)
        && common.is_subset(&got)
    {
        return Ok(());
    }
    Err(Refusal::MergeMismatch { expected, got })
}

/// Why no merge can be planned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MergeError {
    /// Fewer than two branches are held.
    #[error("no fork is held")]
    NoFork,
    /// The issuing device is on no branch, so it cannot be kept (rule 5).
    #[error("the issuing device is on no branch of the fork")]
    IssuerNotOnAnyBranch,
    /// The next version would pass `MAX_LIST_VERSION`.
    #[error("the next version would exceed MAX_LIST_VERSION")]
    VersionExhausted,
}

/// What a merge will be: the fields of the list to issue (§5.6 rule 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergePlan {
    /// The branches' version + 1.
    pub version: u64,
    /// The hash of the branch the issuer holds.
    pub prev_hash: [u8; 32],
    /// The signing-input hashes of every branch, ascending.
    pub supersedes: Vec<[u8; 32]>,
    /// The merged devices, ascending by id.
    pub devices: Vec<DeviceEntry>,
}

impl MergePlan {
    /// Sign the merge with the account key at `created`.
    pub fn issue(
        &self,
        account_key: &IdentityKeyPair,
        created: u64,
    ) -> Result<DeviceList, DeviceListError> {
        DeviceList::issue(
            account_key,
            self.version,
            created,
            Some(self.prev_hash),
            Some(self.supersedes.clone()),
            self.devices.clone(),
        )
    }

    /// The same merge with another device set (the user's choice under rule 7).
    pub fn with_devices(&self, devices: Vec<DeviceEntry>) -> Self {
        Self {
            devices,
            ..self.clone()
        }
    }
}

/// What a link-capable device should do about a fork it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Issue this merge (rule 2, PNP-014-MUST-090).
    Ready(MergePlan),
    /// Every branch has the same devices: no merge is needed; the branches are left to the
    /// next ordinary list (PNP-014-SHOULD-010).
    NotNeeded,
    /// Mutual removal (rule 5, PNP-014-MUST-093): the rule-2 set would hold no link-capable
    /// device, or not the merging device. Nothing is issued until the user, shown both
    /// branches, confirms keeping this device; `confirmed` is then the merge to issue.
    NeedsUserConfirmation {
        /// The rule-2 set, which is not issued.
        automatic: Vec<DeviceEntry>,
        /// The rule-2 set with the merging device added back, as its branch has it.
        confirmed: MergePlan,
    },
    /// The rule-2 set would exceed `MAX_DEVICES` (rule 7, PNP-014-MUST-095). `kept` (the
    /// devices on the parent and every branch) stays; the user chooses which of `additions`
    /// (per branch, the issuer's first, in each branch's order) to keep, making no choice for
    /// them; `unattended` is the merge for a device that cannot ask: the issuer's branch's
    /// additions up to the limit, the other branches' dropped.
    OverLimit {
        kept: Vec<DeviceEntry>,
        additions: Vec<Vec<DeviceEntry>>,
        unattended: MergePlan,
    },
}

/// Plan the merge of a fork (§5.6 rules 2, 4 to 7) from the issuer's `held` branch, the
/// `others` and, when the issuer holds it, the common `parent`. See
/// [`AccountLists::plan_merge`].
pub fn plan_merge(
    parent: Option<&DeviceList>,
    held: &DeviceList,
    others: &[&DeviceList],
    own_device_id: &[u8; 32],
) -> Result<MergeOutcome, MergeError> {
    let branches: Vec<&DeviceList> = std::iter::once(held)
        .chain(others.iter().copied())
        .collect();

    // Rule 4: branches with the same devices need no merge.
    let first_ids = held.device_ids();
    if others.iter().all(|b| b.device_ids() == first_ids) {
        return Ok(MergeOutcome::NotNeeded);
    }

    let version = held
        .version
        .checked_add(1)
        .filter(|v| *v <= MAX_LIST_VERSION)
        .ok_or(MergeError::VersionExhausted)?;
    let prev_hash = held.hash().map_err(|_| MergeError::NoFork)?;
    let mut supersedes: Vec<[u8; 32]> = branches.iter().filter_map(|b| b.hash().ok()).collect();
    supersedes.sort_unstable();
    supersedes.dedup();

    let merged = merge_entries(parent, held, others);
    let plan = |devices: Vec<DeviceEntry>| MergePlan {
        version,
        prev_hash,
        supersedes: supersedes.clone(),
        devices,
    };

    // Rule 5: mutual removal.
    let has_link = merged.iter().any(|d| d.link);
    let has_self = merged.iter().any(|d| &d.id == own_device_id);
    if !has_link || !has_self {
        let own = branches
            .iter()
            .find_map(|b| b.entry(own_device_id))
            .cloned()
            .ok_or(MergeError::IssuerNotOnAnyBranch)?;
        let mut confirmed = merged.clone();
        if !has_self {
            confirmed.push(own);
            confirmed.sort_by(|a, b| a.id.cmp(&b.id));
        }
        return Ok(MergeOutcome::NeedsUserConfirmation {
            automatic: merged,
            confirmed: plan(confirmed),
        });
    }

    // Rule 7: over the limit.
    if merged.len() > MAX_DEVICES {
        let c_ids = parent.map(|c| c.device_ids()).unwrap_or_default();
        let kept: Vec<DeviceEntry> = merged
            .iter()
            .filter(|d| c_ids.contains(&d.id))
            .cloned()
            .collect();
        let additions: Vec<Vec<DeviceEntry>> = branches
            .iter()
            .map(|b| {
                b.devices
                    .iter()
                    .filter(|d| !c_ids.contains(&d.id))
                    .cloned()
                    .collect()
            })
            .collect();
        let mut unattended = kept.clone();
        for d in &additions[0] {
            if unattended.len() >= MAX_DEVICES {
                break;
            }
            unattended.push(d.clone());
        }
        unattended.sort_by(|a, b| a.id.cmp(&b.id));
        return Ok(MergeOutcome::OverLimit {
            kept,
            additions,
            unattended: plan(unattended),
        });
    }

    Ok(MergeOutcome::Ready(plan(merged)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parolnet_crypto::DeviceKeyPair;

    fn ak() -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(&[1; 32])
    }

    fn entry(seed: u8, link: bool) -> DeviceEntry {
        let dk = DeviceKeyPair::from_secret_bytes(&[seed; 32]);
        DeviceEntry::new(dk.public_key_bytes(), None, 100, link)
    }

    fn id(seed: u8) -> [u8; 32] {
        entry(seed, false).id
    }

    #[test]
    fn accept_rollback_fork_and_resolution() {
        let ak = ak();
        let mut lists = AccountLists::new(ak.public_key_bytes());
        assert_eq!(lists.sending_set(), None);

        let v1 = DeviceList::first(&ak, 1, entry(2, true)).unwrap();
        let v2 = v1.adding(&ak, 2, entry(3, false)).unwrap();
        let Outcome::Accepted(a) = lists.receive(v2.clone()) else {
            panic!()
        };
        assert_eq!(a.added.len(), 2);
        assert!(!a.gap);
        assert_eq!(
            lists.receive(v1.clone()),
            Outcome::Refused(Refusal::Rollback {
                held: 2,
                offered: 1
            })
        );
        assert_eq!(
            lists.receive(v2.clone()),
            Outcome::Refused(Refusal::AlreadyHeld)
        );

        // A fork at version 3: A removes D3, B adds D4 (keeping D3).
        let a3 = v2.removing(&ak, 3, &id(3)).unwrap();
        let b3 = v2.adding(&ak, 3, entry(4, true)).unwrap();
        let Outcome::Accepted(acc) = lists.receive(a3.clone()) else {
            panic!()
        };
        assert_eq!(
            acc.removed.iter().map(|d| d.id).collect::<Vec<_>>(),
            [id(3)]
        );
        let Outcome::ForkRecorded(f) = lists.receive(b3.clone()) else {
            panic!()
        };
        assert_eq!(f.branches, 2);
        assert!(f.now_absent.is_empty(), "B names everything A has");
        assert_eq!(f.intersection, BTreeSet::from([id(2)]));
        assert!(lists.is_forked());
        assert_eq!(lists.sending_set(), Some(BTreeSet::from([id(2)])));
        assert!(!lists.names_on_every_branch(&id(3)));
        assert!(!lists.names_on_every_branch(&id(4)));
        assert_eq!(lists.parent().unwrap(), &v2);

        // The holder of A plans the merge: {D2, D4}; D3 stays removed.
        let MergeOutcome::Ready(plan) = lists.plan_merge(&id(2)).unwrap() else {
            panic!()
        };
        assert_eq!(plan.version, 4);
        assert_eq!(plan.prev_hash, a3.hash().unwrap());
        let mut sup = vec![a3.hash().unwrap(), b3.hash().unwrap()];
        sup.sort_unstable();
        assert_eq!(plan.supersedes, sup);
        assert_eq!(
            plan.devices.iter().map(|d| d.id).collect::<BTreeSet<_>>(),
            BTreeSet::from([id(2), id(4)])
        );
        let merge = plan.issue(&ak, 4).unwrap();

        // A merge that resurrects D3 is refused by a holder that can check it.
        let bad = DeviceList::issue(
            &ak,
            4,
            4,
            Some(a3.hash().unwrap()),
            Some(sup.clone()),
            vec![entry(2, true), entry(3, false), entry(4, true)],
        )
        .unwrap();
        assert!(matches!(
            lists.receive(bad),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ));
        // The right merge is accepted and the fork forgotten.
        let Outcome::Accepted(acc) = lists.receive(merge.clone()) else {
            panic!()
        };
        assert!(acc.resolved_fork);
        assert_eq!(acc.added.len(), 0, "D4 was already on branch B");
        assert_eq!(
            acc.removed.iter().map(|d| d.id).collect::<Vec<_>>(),
            [id(3)]
        );
        assert!(!lists.is_forked());
        assert_eq!(lists.version(), Some(4));
        assert_eq!(lists.parent().unwrap(), &a3, "the branch prev_hash names");

        // A holder that lacks the parent accepts a merge as signed.
        let mut fresh = AccountLists::new(ak.public_key_bytes());
        fresh.receive(a3.clone());
        fresh.receive(b3.clone());
        assert!(fresh.parent().is_none());
        let bad = DeviceList::issue(
            &ak,
            4,
            4,
            Some(a3.hash().unwrap()),
            Some(sup),
            vec![entry(2, true), entry(3, false), entry(4, true)],
        )
        .unwrap();
        assert!(matches!(fresh.receive(bad), Outcome::Accepted(_)));
    }

    #[test]
    fn wrong_account_and_bad_signature_are_refused() {
        let ak = ak();
        let other = IdentityKeyPair::from_secret_bytes(&[9; 32]);
        let mut lists = AccountLists::new(ak.public_key_bytes());
        let impostor = DeviceList::first(&other, 1, entry(2, true)).unwrap();
        assert_eq!(
            lists.receive(impostor),
            Outcome::Refused(Refusal::WrongAccount)
        );
        let mut forged = DeviceList::first(&other, 1, entry(2, true)).unwrap();
        forged.peer_id = ak.peer_id();
        assert_eq!(
            lists.receive(forged),
            Outcome::Refused(Refusal::BadSignature)
        );
        assert_eq!(lists.version(), None);
    }

    #[test]
    fn mutual_removal_needs_the_user_and_the_confirmed_merge_passes_the_check() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 1, entry(2, true)).unwrap();
        let v2 = v1.adding(&ak, 2, entry(4, true)).unwrap();
        let a3 = v2.removing(&ak, 3, &id(4)).unwrap(); // D2 removes D4
        let b3 = v2.removing(&ak, 3, &id(2)).unwrap(); // D4 removes D2

        let mut on_d2 = AccountLists::new(ak.public_key_bytes());
        on_d2.receive(v2.clone());
        on_d2.receive(a3.clone());
        on_d2.receive(b3.clone());
        assert_eq!(
            on_d2.sending_set(),
            Some(BTreeSet::new()),
            "empty intersection"
        );
        assert!(!on_d2.names_on_every_branch(&id(2)));

        let MergeOutcome::NeedsUserConfirmation {
            automatic,
            confirmed,
        } = on_d2.plan_merge(&id(2)).unwrap()
        else {
            panic!()
        };
        assert!(automatic.is_empty());
        assert_eq!(
            confirmed.devices.iter().map(|d| d.id).collect::<Vec<_>>(),
            [id(2)]
        );
        let merge = confirmed.issue(&ak, 4).unwrap();
        // The issuer, who holds the parent and both branches, accepts its own merge.
        assert!(matches!(on_d2.receive(merge.clone()), Outcome::Accepted(_)));
        // A merge that keeps a device that is NOT the issuer's (D4 with prev_hash = A) is
        // refused by a checker.
        let mut other = AccountLists::new(ak.public_key_bytes());
        other.receive(v2.clone());
        other.receive(a3.clone());
        other.receive(b3.clone());
        let mut sup = vec![a3.hash().unwrap(), b3.hash().unwrap()];
        sup.sort_unstable();
        let resurrect = DeviceList::issue(
            &ak,
            4,
            4,
            Some(a3.hash().unwrap()),
            Some(sup.clone()),
            vec![entry(4, true)],
        )
        .unwrap();
        assert!(matches!(
            other.receive(resurrect),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ));
        // Both devices back is refused too.
        let both = DeviceList::issue(
            &ak,
            4,
            4,
            Some(a3.hash().unwrap()),
            Some(sup),
            vec![entry(2, true), entry(4, true)],
        )
        .unwrap();
        assert!(matches!(
            other.receive(both),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ));
        assert!(matches!(other.receive(merge), Outcome::Accepted(_)));
    }

    #[test]
    fn over_the_limit_asks_the_user_and_has_an_unattended_fallback() {
        let ak = ak();
        // Parent: 6 devices. A adds two, B adds two: 10 > 8.
        let base: Vec<DeviceEntry> = (2..8).map(|s| entry(s, s == 2)).collect();
        let parent = DeviceList::issue(&ak, 1, 1, None, None, base.clone()).unwrap();
        let mut a_devs = base.clone();
        a_devs.extend([entry(20, false), entry(21, false)]);
        let a = parent.next(&ak, 2, a_devs).unwrap();
        let mut b_devs = base.clone();
        b_devs.extend([entry(30, false), entry(31, false)]);
        let b = parent.next(&ak, 2, b_devs).unwrap();

        let mut lists = AccountLists::new(ak.public_key_bytes());
        lists.receive(parent.clone());
        lists.receive(a.clone());
        lists.receive(b.clone());
        let MergeOutcome::OverLimit {
            kept,
            additions,
            unattended,
        } = lists.plan_merge(&id(2)).unwrap()
        else {
            panic!()
        };
        assert_eq!(kept.len(), 6);
        assert_eq!(additions.len(), 2);
        assert_eq!(
            additions[0].iter().map(|d| d.id).collect::<BTreeSet<_>>(),
            BTreeSet::from([id(20), id(21)]),
            "the held branch's additions first"
        );
        assert_eq!(unattended.devices.len(), 8);
        assert!(unattended.devices.iter().any(|d| d.id == id(20)));
        assert!(!unattended.devices.iter().any(|d| d.id == id(30)));
        unattended.issue(&ak, 3).unwrap();
        // The user's choice: one of each.
        let mut chosen = kept.clone();
        chosen.push(entry(20, false));
        chosen.push(entry(31, false));
        let merge = unattended.with_devices(chosen).issue(&ak, 3).unwrap();
        assert_eq!(merge.devices.len(), 8);
        // A checker accepts the user's choice (a subset of the rule-2 set holding every
        // common device) and the unattended merge, but not one that drops a common device
        // or brings in a device no branch added.
        assert!(matches!(lists.clone().receive(merge), Outcome::Accepted(_)));
        assert!(matches!(
            lists.clone().receive(unattended.issue(&ak, 3).unwrap()),
            Outcome::Accepted(_)
        ));
        let mut dropping = kept.clone();
        dropping.remove(1);
        dropping.extend([entry(20, false), entry(21, false), entry(30, false)]);
        assert!(matches!(
            lists
                .clone()
                .receive(unattended.with_devices(dropping).issue(&ak, 3).unwrap()),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ));
        let mut foreign = kept.clone();
        foreign.extend([entry(20, false), entry(40, false)]);
        assert!(matches!(
            lists
                .clone()
                .receive(unattended.with_devices(foreign).issue(&ak, 3).unwrap()),
            Outcome::Refused(Refusal::MergeMismatch { .. })
        ));
    }

    #[test]
    fn same_devices_on_every_branch_need_no_merge_and_no_parent_means_intersection() {
        let ak = ak();
        let v1 = DeviceList::first(&ak, 1, entry(2, true)).unwrap();
        let v2 = v1.adding(&ak, 2, entry(3, false)).unwrap();
        let a = v2.next(&ak, 3, v2.devices.clone()).unwrap();
        let b = v2.next(&ak, 4, v2.devices.clone()).unwrap();
        assert_ne!(a.hash().unwrap(), b.hash().unwrap());
        assert_eq!(
            plan_merge(Some(&v2), &a, &[&b], &id(2)).unwrap(),
            MergeOutcome::NotNeeded
        );
        // Without the parent, the merged set is the intersection.
        let a = v2.removing(&ak, 3, &id(3)).unwrap();
        let b = v2.adding(&ak, 3, entry(4, false)).unwrap();
        let merged = merge_entries(None, &a, &[&b]);
        assert_eq!(merged.iter().map(|d| d.id).collect::<Vec<_>>(), [id(2)]);
        assert_eq!(
            plan_merge(None, &a, &[&b], &[0; 32]).unwrap_err(),
            MergeError::IssuerNotOnAnyBranch
        );
    }
}
