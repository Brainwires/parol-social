//! Opaque MLS Delivery Service (DS) for `rtci-chat-relay-server` (RCP-012 §6.3, §6.4).
//!
//! Strictly opaque: the relay NEVER decrypts, inspects, or logs MLS message payloads,
//! credentials, or group secrets. It stores single-use opaque KeyPackages per `(peer_id, device_id)`,
//! sequences opaque Commits atomically via [`DeliveryServiceSequencer`] (first-writer-wins
//! compare-and-swap on `(group_id, epoch)`), keeps a bounded sequenced commit log for catch-up,
//! maintains a per-group WebSocket subscriber registry, and buffers opaque welcomes/frames for
//! offline target devices.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rtci_chat_mls::{
    DeliveryServiceSequencer, MAX_KEY_PACKAGES_PER_DEVICE, MAX_MLS_MESSAGE_BYTES, MlsError,
    SequencedCommit,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Maximum sequenced opaque commits retained per group for catch-up queries.
pub const MAX_COMMITS_PER_GROUP: usize = 1024;

/// Maximum distinct groups tracked by the Delivery Service.
pub const MAX_TRACKED_GROUPS: usize = 4096;

/// Maximum distinct accounts holding KeyPackages in the Delivery Service pool.
pub const MAX_KEY_PACKAGE_ACCOUNTS: usize = 16_384;

/// Maximum devices tracked per account in the KeyPackage pool.
pub const MAX_DEVICES_PER_ACCOUNT: usize = 32;

/// Maximum offline opaque MLS frames buffered per `(peer_id, device_id)` target.
pub const MAX_OFFLINE_FRAMES_PER_TARGET: usize = 256;

/// A registered WebSocket subscriber listening for opaque MLS traffic on a group.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Subscriber {
    pub peer_id: String,
    pub device_id: Option<String>,
    pub conn: u64,
}

/// One single-use opaque KeyPackage popped from the pool for a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoppedKeyPackage {
    pub device_id: String,
    pub key_package: Vec<u8>,
}

/// One sequenced opaque commit kept in the bounded catch-up log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCommit {
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub commit_digest: [u8; 32],
    pub commit_bytes: Vec<u8>,
}

/// Errors produced by [`MlsDeliveryService`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsDsError {
    /// Malformed identifier or empty input.
    BadRequest(&'static str),
    /// Payload exceeded `MAX_MLS_MESSAGE_BYTES` or batch exceeded `MAX_KEY_PACKAGES_PER_DEVICE`.
    PayloadTooLarge(&'static str),
    /// Server-wide resource bound reached.
    CapacityReached(&'static str),
    /// Atomic compare-and-swap conflict: DS is already at `current_epoch`.
    Conflict { epoch: u64, current_epoch: u64 },
}

/// JSON request body for `POST /v1/mls/key-packages`.
#[derive(Debug, Deserialize, Serialize)]
pub struct UploadKeyPackagesRequest {
    pub peer_id: String,
    pub device_id: String,
    /// Base64-encoded opaque RFC 9420 `MLSMessage(KeyPackage)` blobs.
    pub key_packages: Vec<String>,
}

/// JSON response body for `POST /v1/mls/key-packages`.
#[derive(Debug, Deserialize, Serialize)]
pub struct UploadKeyPackagesResponse {
    pub stored: usize,
}

/// One KeyPackage entry in `GET /v1/mls/key-packages/{peer_id}`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct KeyPackageEntryJson {
    pub device_id: String,
    /// Base64-encoded opaque RFC 9420 `MLSMessage(KeyPackage)` bytes.
    pub key_package: String,
}

/// JSON response body for `GET /v1/mls/key-packages/{peer_id}`.
#[derive(Debug, Deserialize, Serialize)]
pub struct FetchKeyPackagesResponse {
    pub peer_id: String,
    pub key_packages: Vec<KeyPackageEntryJson>,
}

/// JSON request body for `POST /v1/mls/groups/{group_id}/commit`.
#[derive(Debug, Deserialize, Serialize)]
pub struct SubmitCommitRequest {
    pub epoch: u64,
    /// Base64-encoded opaque RFC 9420 `MLSMessage(PrivateMessage Commit)`.
    pub commit: String,
    /// Optional base64-encoded opaque `MLSMessage(Welcome)` for newly added members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<String>,
    /// Target recipients for `welcome`.
    #[serde(default)]
    pub welcome_targets: Vec<crate::frames::MlsWelcomeTarget>,
}

/// JSON response body for `POST /v1/mls/groups/{group_id}/commit` on `200 OK`.
#[derive(Debug, Deserialize, Serialize)]
pub struct SubmitCommitResponse {
    pub group_id: String,
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub commit_digest: String,
}

/// JSON response body for `POST /v1/mls/groups/{group_id}/commit` on `409 Conflict`.
#[derive(Debug, Deserialize, Serialize)]
pub struct CommitConflictResponse {
    pub error: String,
    pub current_epoch: u64,
}

/// One commit entry in `GET /v1/mls/groups/{group_id}/commits?since_epoch=N`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct CommitEntryJson {
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub commit_digest: String,
    /// Base64-encoded opaque RFC 9420 `MLSMessage(PrivateMessage Commit)`.
    pub commit: String,
}

/// JSON response body for `GET /v1/mls/groups/{group_id}/commits?since_epoch=N`.
#[derive(Debug, Deserialize, Serialize)]
pub struct FetchCommitsResponse {
    pub group_id: String,
    pub current_epoch: u64,
    pub commits: Vec<CommitEntryJson>,
}

/// Parse a 32-byte lowercase hex identifier (`group_id`, `peer_id`, `device_id`).
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes: [u8; 32] = hex::decode(s).ok()?.try_into().ok()?;
    (hex::encode(bytes) == s).then_some(bytes)
}

/// Decode base64 opaque MLS bytes and enforce `1..=MAX_MLS_MESSAGE_BYTES`.
pub fn decode_opaque_mls_b64(encoded: &str) -> Result<Vec<u8>, MlsDsError> {
    // Upper bound on base64 length for MAX_MLS_MESSAGE_BYTES (ceil(65536/3)*4 = 87384).
    if encoded.is_empty() {
        return Err(MlsDsError::BadRequest("empty MLS payload"));
    }
    if encoded.len() > MAX_MLS_MESSAGE_BYTES.div_ceil(3) * 4 + 4 {
        return Err(MlsDsError::PayloadTooLarge("MLS message exceeds 64 KiB"));
    }
    let bytes = BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| MlsDsError::BadRequest("invalid base64 MLS payload"))?;
    if bytes.is_empty() {
        return Err(MlsDsError::BadRequest("empty MLS payload"));
    }
    if bytes.len() > MAX_MLS_MESSAGE_BYTES {
        return Err(MlsDsError::PayloadTooLarge("MLS message exceeds 64 KiB"));
    }
    Ok(bytes)
}

/// Encode opaque bytes to standard base64.
pub fn encode_opaque_mls_b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// In-memory opaque MLS Delivery Service state.
#[derive(Default)]
pub struct MlsDeliveryService {
    sequencer: DeliveryServiceSequencer,
    /// `peer_id -> (device_id -> FIFO queue of opaque KeyPackage bytes)`.
    key_packages: HashMap<String, HashMap<String, VecDeque<Vec<u8>>>>,
    /// `group_id -> set of active WS subscribers`.
    subscribers: HashMap<[u8; 32], HashSet<Subscriber>>,
    /// Reverse index `conn -> subscribed group_ids` for O(k) cleanup on disconnect.
    conn_groups: HashMap<u64, HashSet<[u8; 32]>>,
    /// Bounded sequenced opaque commit log per group for catch-up.
    commits: HashMap<[u8; 32], BTreeMap<u64, StoredCommit>>,
    /// Bounded offline frame buffer keyed by `(peer_id, Option<device_id>)`.
    offline_frames: HashMap<(String, Option<String>), VecDeque<String>>,
}

impl MlsDeliveryService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Upload opaque single-use KeyPackages for `(peer_id, device_id)`.
    ///
    /// Caps the per-device pool at `MAX_KEY_PACKAGES_PER_DEVICE` (64), evicting the oldest
    /// entries when replenished so fresh KeyPackages always succeed.
    pub fn upload_key_packages(
        &mut self,
        peer_id: &str,
        device_id: &str,
        packages: Vec<Vec<u8>>,
    ) -> Result<usize, MlsDsError> {
        if parse_hex32(peer_id).is_none() {
            return Err(MlsDsError::BadRequest("invalid peer_id"));
        }
        if parse_hex32(device_id).is_none() {
            return Err(MlsDsError::BadRequest("invalid device_id"));
        }
        if packages.is_empty() {
            return Err(MlsDsError::BadRequest("key_packages must not be empty"));
        }
        if packages.len() > MAX_KEY_PACKAGES_PER_DEVICE {
            return Err(MlsDsError::PayloadTooLarge(
                "batch exceeds MAX_KEY_PACKAGES_PER_DEVICE",
            ));
        }
        for kp in &packages {
            if kp.is_empty() {
                return Err(MlsDsError::BadRequest("empty key package"));
            }
            if kp.len() > MAX_MLS_MESSAGE_BYTES {
                return Err(MlsDsError::PayloadTooLarge("key package exceeds 64 KiB"));
            }
        }
        if !self.key_packages.contains_key(peer_id)
            && self.key_packages.len() >= MAX_KEY_PACKAGE_ACCOUNTS
        {
            return Err(MlsDsError::CapacityReached("key package account pool full"));
        }
        let by_device = self.key_packages.entry(peer_id.to_owned()).or_default();
        if !by_device.contains_key(device_id) && by_device.len() >= MAX_DEVICES_PER_ACCOUNT {
            return Err(MlsDsError::CapacityReached(
                "too many devices in key package pool for account",
            ));
        }
        let queue = by_device.entry(device_id.to_owned()).or_default();
        for kp in packages {
            while queue.len() >= MAX_KEY_PACKAGES_PER_DEVICE {
                queue.pop_front();
            }
            queue.push_back(kp);
        }
        Ok(queue.len())
    }

    /// Atomically pop one single-use KeyPackage for each active device of `peer_id`
    /// (enforcing RCP-012-MUST-011 single-use semantics).
    pub fn pop_key_packages_for_peer(&mut self, peer_id: &str) -> Vec<PoppedKeyPackage> {
        let Some(by_device) = self.key_packages.get_mut(peer_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut empty_devices = Vec::new();
        let mut device_ids: Vec<String> = by_device.keys().cloned().collect();
        device_ids.sort();
        for dev_id in device_ids {
            if let Some(q) = by_device.get_mut(&dev_id) {
                if let Some(kp) = q.pop_front() {
                    out.push(PoppedKeyPackage {
                        device_id: dev_id.clone(),
                        key_package: kp,
                    });
                }
                if q.is_empty() {
                    empty_devices.push(dev_id);
                }
            }
        }
        for dev_id in empty_devices {
            by_device.remove(&dev_id);
        }
        if by_device.is_empty() {
            self.key_packages.remove(peer_id);
        }
        out
    }

    /// Atomically sequence an opaque MLS Commit for `(group_id, expected_epoch)`.
    ///
    /// First-writer-wins: returns `Ok(SequencedCommit)` on exact epoch match and records it in
    /// the bounded catch-up log; returns `Err(MlsDsError::Conflict)` on stale or competing epoch.
    pub fn submit_commit(
        &mut self,
        group_id: [u8; 32],
        expected_epoch: u64,
        commit_bytes: Vec<u8>,
    ) -> Result<SequencedCommit, MlsDsError> {
        if commit_bytes.is_empty() {
            return Err(MlsDsError::BadRequest("empty commit"));
        }
        if commit_bytes.len() > MAX_MLS_MESSAGE_BYTES {
            return Err(MlsDsError::PayloadTooLarge("commit exceeds 64 KiB"));
        }
        if !self.commits.contains_key(&group_id) && self.commits.len() >= MAX_TRACKED_GROUPS {
            return Err(MlsDsError::CapacityReached(
                "tracked MLS groups cap reached",
            ));
        }
        let seq = self
            .sequencer
            .submit_commit(group_id, expected_epoch, commit_bytes.clone())
            .map_err(|e| match e {
                MlsError::SequencerConflict {
                    epoch,
                    current_epoch,
                } => MlsDsError::Conflict {
                    epoch,
                    current_epoch,
                },
                MlsError::ResourceLimitExceeded { .. } => {
                    MlsDsError::PayloadTooLarge("commit exceeds 64 KiB")
                }
                _ => MlsDsError::BadRequest("invalid commit submission"),
            })?;

        let log = self.commits.entry(group_id).or_default();
        log.insert(
            seq.epoch_before,
            StoredCommit {
                epoch_before: seq.epoch_before,
                epoch_after: seq.epoch_after,
                commit_digest: seq.commit_digest,
                commit_bytes,
            },
        );
        while log.len() > MAX_COMMITS_PER_GROUP {
            if let Some(oldest) = log.keys().next().copied() {
                log.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(seq)
    }

    /// Current canonical epoch for `group_id` (0 if not yet committed).
    pub fn current_epoch(&self, group_id: &[u8; 32]) -> u64 {
        self.sequencer.current_epoch(group_id)
    }

    /// Fetch sequenced opaque commits with `epoch_before >= since_epoch` in ascending order.
    pub fn commits_since(&self, group_id: &[u8; 32], since_epoch: u64) -> Vec<StoredCommit> {
        self.commits
            .get(group_id)
            .map(|log| {
                log.range(since_epoch..)
                    .map(|(_, entry)| entry.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Subscribe a registered WebSocket connection to opaque traffic for `group_id`.
    pub fn subscribe(
        &mut self,
        group_id: [u8; 32],
        peer_id: String,
        device_id: Option<String>,
        conn: u64,
    ) {
        self.subscribers
            .entry(group_id)
            .or_default()
            .insert(Subscriber {
                peer_id,
                device_id,
                conn,
            });
        self.conn_groups.entry(conn).or_default().insert(group_id);
    }

    /// Remove all group subscriptions belonging to a disconnected WebSocket connection.
    pub fn unsubscribe_conn(&mut self, conn: u64) {
        let Some(groups) = self.conn_groups.remove(&conn) else {
            return;
        };
        for gid in groups {
            if let Some(subs) = self.subscribers.get_mut(&gid) {
                subs.retain(|s| s.conn != conn);
                if subs.is_empty() {
                    self.subscribers.remove(&gid);
                }
            }
        }
    }

    /// All currently subscribed WebSocket endpoints for `group_id`.
    pub fn subscribers_for(&self, group_id: &[u8; 32]) -> Vec<Subscriber> {
        self.subscribers
            .get(group_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Queue an opaque serialized WS JSON frame for an offline `(peer_id, device_id)` target.
    pub fn queue_offline(
        &mut self,
        peer_id: String,
        device_id: Option<String>,
        frame_json: String,
    ) {
        let q = self.offline_frames.entry((peer_id, device_id)).or_default();
        while q.len() >= MAX_OFFLINE_FRAMES_PER_TARGET {
            q.pop_front();
        }
        q.push_back(frame_json);
    }

    /// Drain buffered opaque MLS frames addressed to `(peer_id, None)` and `(peer_id, device_id)`.
    pub fn drain_offline(&mut self, peer_id: &str, device_id: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(q) = self.offline_frames.remove(&(peer_id.to_owned(), None)) {
            out.extend(q);
        }
        if let Some(dev) = device_id
            && let Some(q) = self
                .offline_frames
                .remove(&(peer_id.to_owned(), Some(dev.to_owned())))
        {
            out.extend(q);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(b: u8) -> String {
        hex::encode([b; 32])
    }

    #[test]
    fn key_packages_are_single_use_per_device_and_bounded() {
        let mut ds = MlsDeliveryService::new();
        let peer = hex32(0x11);
        let dev1 = hex32(0x21);
        let dev2 = hex32(0x22);

        assert_eq!(
            ds.upload_key_packages(&peer, &dev1, vec![vec![1], vec![2]])
                .unwrap(),
            2
        );
        assert_eq!(
            ds.upload_key_packages(&peer, &dev2, vec![vec![9]]).unwrap(),
            1
        );

        // First pop returns one KeyPackage per active device.
        let first = ds.pop_key_packages_for_peer(&peer);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].device_id, dev1);
        assert_eq!(first[0].key_package, vec![1]);
        assert_eq!(first[1].device_id, dev2);
        assert_eq!(first[1].key_package, vec![9]);

        // Second pop returns only dev1's remaining KeyPackage (dev2 is exhausted).
        let second = ds.pop_key_packages_for_peer(&peer);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].device_id, dev1);
        assert_eq!(second[0].key_package, vec![2]);

        // Third pop is empty: single-use strictly enforced.
        assert!(ds.pop_key_packages_for_peer(&peer).is_empty());

        // Oversize KeyPackage rejected.
        assert_eq!(
            ds.upload_key_packages(&peer, &dev1, vec![vec![0u8; MAX_MLS_MESSAGE_BYTES + 1]]),
            Err(MlsDsError::PayloadTooLarge("key package exceeds 64 KiB"))
        );

        // Batch exceeding MAX_KEY_PACKAGES_PER_DEVICE rejected.
        let too_many = vec![vec![7u8]; MAX_KEY_PACKAGES_PER_DEVICE + 1];
        assert_eq!(
            ds.upload_key_packages(&peer, &dev1, too_many),
            Err(MlsDsError::PayloadTooLarge(
                "batch exceeds MAX_KEY_PACKAGES_PER_DEVICE"
            ))
        );
    }

    #[test]
    fn commit_sequencing_is_first_writer_wins_with_catch_up_log() {
        let mut ds = MlsDeliveryService::new();
        let gid = [0xaa; 32];

        let c0 = ds
            .submit_commit(gid, 0, b"opaque-commit-0".to_vec())
            .unwrap();
        assert_eq!(c0.epoch_before, 0);
        assert_eq!(c0.epoch_after, 1);

        // Competing commit at epoch 0 -> Conflict with current_epoch = 1.
        assert_eq!(
            ds.submit_commit(gid, 0, b"competing-commit-0".to_vec()),
            Err(MlsDsError::Conflict {
                epoch: 0,
                current_epoch: 1
            })
        );

        // Advance to epoch 2.
        let c1 = ds
            .submit_commit(gid, 1, b"opaque-commit-1".to_vec())
            .unwrap();
        assert_eq!(c1.epoch_after, 2);
        assert_eq!(ds.current_epoch(&gid), 2);

        // Catch-up query from epoch 0 returns both commits; from epoch 1 returns only commit 1.
        let all = ds.commits_since(&gid, 0);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].commit_bytes, b"opaque-commit-0");
        assert_eq!(all[1].commit_bytes, b"opaque-commit-1");

        let since_1 = ds.commits_since(&gid, 1);
        assert_eq!(since_1.len(), 1);
        assert_eq!(since_1[0].epoch_before, 1);
    }

    #[test]
    fn subscribers_and_offline_drain_clean_up() {
        let mut ds = MlsDeliveryService::new();
        let gid = [0xbb; 32];
        let peer = hex32(0x33);
        let dev = hex32(0x44);

        ds.subscribe(gid, peer.clone(), Some(dev.clone()), 7);
        assert_eq!(ds.subscribers_for(&gid).len(), 1);
        ds.unsubscribe_conn(7);
        assert!(ds.subscribers_for(&gid).is_empty());

        ds.queue_offline(peer.clone(), None, "{\"type\":\"mls_welcome\"}".into());
        ds.queue_offline(
            peer.clone(),
            Some(dev.clone()),
            "{\"type\":\"mls_commit\"}".into(),
        );
        let drained = ds.drain_offline(&peer, Some(&dev));
        assert_eq!(drained.len(), 2);
        assert!(ds.drain_offline(&peer, Some(&dev)).is_empty());
    }
}
