//! End-to-end RFC 9420 MLS group manager for `rtci-chat-app` (RCP-012).
//!
//! Manages the local [`MlsDevice`], restart-safe KeyPackage persistence & Delivery Service
//! replenishment, two-phase DS commit sequencing with `409 Conflict` catch-up + retry,
//! client-side fork refusal (`AppEvent::GroupForkDetected`), encrypted group metadata & message
//! framing, and SQLCipher persistence via [`Store`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore as _;
use rtci_chat_core::device::OwnDevice;
use rtci_chat_mls::{
    DEFAULT_KEY_PACKAGE_POOL_SIZE, DeviceTrustStore, MAX_KEY_PACKAGE_LIFETIME_SECS, MlsDevice,
    MlsError, MlsGroup,
};
use rtci_chat_store::{
    MlsGroupMemberRecord, MlsGroupRecord, MlsKeyPackageRecord, MlsMessageRecord, Op,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::engine::Input;
use crate::ice::http_base;
use crate::signaling::SigHandle;
use crate::store::Store;
use crate::wire::{ClientFrame, MlsWelcomeTarget, ServerFrame};
use crate::{
    AppError, AppEvent, DeliveryState, Direction, GroupMemberView, GroupMessage, GroupView,
    check_text_len, now_ms,
};

const MAX_COMMIT_RETRIES: u8 = 3;
const MAX_PENDING_APPS_PER_GROUP: usize = 32;
const DS_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn now_secs() -> u64 {
    now_ms() / 1000
}

/// Encrypted application payload carried inside MLS `PrivateMessage` (and RCP-001 bucket padding).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
enum MlsAppPayload {
    Text {
        t: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl: Option<u32>,
    },
    Meta {
        name: String,
    },
}

impl MlsAppPayload {
    fn to_cbor(&self) -> Result<Vec<u8>, AppError> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| AppError::Group(format!("encode MLS app payload: {e}")))?;
        Ok(buf)
    }

    fn from_cbor(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
}

pub(crate) type CommitRetry = (
    PendingCommitOp,
    u8,
    Option<oneshot::Sender<Result<GroupView, AppError>>>,
);

/// Async results posted back into the `Engine` actor loop by background DS HTTP tasks.
pub(crate) enum MlsInput {
    KeyPackagesUploaded {
        kp_ids: Vec<String>,
    },
    PeerKeyPackagesFetched {
        group_id: String,
        fetched: Result<Vec<FetchedKeyPackage>, String>,
        send_meta_name: bool,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    },
    CommitSubmitted {
        group_id: String,
        outcome: CommitHttpOutcome,
        op: PendingCommitOp,
        attempts: u8,
        reply: Option<oneshot::Sender<Result<GroupView, AppError>>>,
    },
    CommitsFetched {
        group_id: String,
        commits: Result<Vec<FetchedCommit>, String>,
        retry: Option<CommitRetry>,
    },
}

pub(crate) struct FetchedKeyPackage {
    pub(crate) peer_id: String,
    pub(crate) device_id: String,
    pub(crate) key_package: Vec<u8>,
}

pub(crate) struct FetchedCommit {
    pub(crate) epoch_before: u64,
    pub(crate) commit_bytes: Vec<u8>,
}

pub(crate) enum CommitHttpOutcome {
    Accepted,
    Conflict,
    Error(String),
}

#[derive(Clone)]
pub(crate) enum PendingCommitOp {
    AddMembers {
        /// `(peer_id_hex, device_id_hex, key_package_bytes)`
        entries: Vec<(String, String, Vec<u8>)>,
        send_meta_name: bool,
    },
    RemovePeer {
        peer_id: [u8; 32],
    },
    RotateKeys,
}

struct StoredKpMeta {
    key_package: Vec<u8>,
    uploaded: bool,
    expires_secs: u64,
}

struct ActiveGroup {
    group: MlsGroup,
    group_id: String,
    name: String,
    created_ms: u64,
    updated_ms: u64,
    fork_detected: bool,
    commit_in_flight: bool,
    staged_commit_digest: Option<[u8; 32]>,
    messages: Vec<GroupMessage>,
    next_msg_id: u64,
    pending_apps: VecDeque<(u64, Vec<u8>)>,
}

impl ActiveGroup {
    fn view(&self) -> GroupView {
        let members = self
            .group
            .members()
            .unwrap_or_default()
            .into_iter()
            .map(|m| GroupMemberView {
                leaf_index: m.leaf_index,
                peer_id: hex::encode(m.peer_id),
                device_id: hex::encode(m.device_id),
                device_key: hex::encode(m.device_key),
            })
            .collect();
        GroupView {
            group_id: self.group_id.clone(),
            name: self.name.clone(),
            epoch: self.group.epoch(),
            members,
            fork_detected: self.fork_detected,
            created_ms: self.created_ms,
            updated_ms: self.updated_ms,
        }
    }

    fn persist_ops(&mut self) -> Result<Vec<Op>, AppError> {
        let state = self
            .group
            .serialize_state()
            .map_err(|e| AppError::Group(format!("serialize group state: {e}")))?;
        let members = self
            .group
            .members()
            .unwrap_or_default()
            .into_iter()
            .map(|m| MlsGroupMemberRecord {
                group_id: self.group_id.clone(),
                leaf_index: m.leaf_index,
                peer_id: hex::encode(m.peer_id),
                device_id: hex::encode(m.device_id),
                device_key: hex::encode(m.device_key),
            })
            .collect();
        Ok(vec![
            Op::PutMlsGroup(MlsGroupRecord {
                group_id: self.group_id.clone(),
                name: self.name.clone(),
                epoch: self.group.epoch(),
                state,
                created_ms: self.created_ms,
                updated_ms: self.updated_ms,
            }),
            Op::ReplaceMlsGroupMembers {
                group_id: self.group_id.clone(),
                members,
            },
        ])
    }

    fn push_message(&mut self, msg: GroupMessage) -> Op {
        let rec = to_store_msg(&msg);
        self.messages.push(msg);
        Op::PutMlsMessage(rec)
    }

    fn alloc_msg_id(&mut self) -> u64 {
        self.next_msg_id += 1;
        self.next_msg_id
    }
}

pub(crate) struct MlsEngine {
    device: MlsDevice,
    me_peer_id: String,
    me_device_id: String,
    relay_http_base: Option<String>,
    relay_trust_anchors: Vec<Vec<u8>>,
    groups: BTreeMap<String, ActiveGroup>,
    stored_kps: BTreeMap<String, StoredKpMeta>,
    kp_upload_in_flight: bool,
}

impl MlsEngine {
    /// Boot the MLS device and restore persisted KeyPackages, groups, and group messages from
    /// SQLCipher.
    pub(crate) fn boot(
        own: &OwnDevice,
        store: &Store,
        relay_ws_url: &str,
        relay_trust_anchors: &[Vec<u8>],
    ) -> Result<Self, AppError> {
        let trust = DeviceTrustStore::new();
        let device = MlsDevice::new(own.device_key(), own.certificate(), trust)
            .map_err(|e| AppError::Group(format!("init MLS device: {e}")))?;

        let now = now_secs();
        let mut stored_kps = BTreeMap::new();
        let mut prune_expired = false;
        for kp in store.load_mls_key_packages()? {
            if kp.expires_secs <= now {
                prune_expired = true;
                continue;
            }
            if let Ok(kp_id_bytes) = hex::decode(&kp.kp_id)
                && device
                    .import_key_package_entry(kp_id_bytes, &kp.secret)
                    .is_ok()
            {
                stored_kps.insert(
                    kp.kp_id,
                    StoredKpMeta {
                        key_package: kp.key_package,
                        uploaded: kp.uploaded,
                        expires_secs: kp.expires_secs,
                    },
                );
            }
        }
        if prune_expired {
            let _ = store.submit_ops(vec![Op::PruneExpiredMlsKeyPackages { now_secs: now }]);
        }

        let mut msgs_by_group: BTreeMap<String, Vec<GroupMessage>> = BTreeMap::new();
        for rec in store.load_mls_messages()? {
            msgs_by_group
                .entry(rec.group_id.clone())
                .or_default()
                .push(from_store_msg(rec));
        }

        let mut groups = BTreeMap::new();
        for rec in store.load_mls_groups()? {
            match device.restore_group(&rec.state) {
                Ok(group) => {
                    let messages = msgs_by_group.remove(&rec.group_id).unwrap_or_default();
                    let next_msg_id = messages.iter().map(|m| m.id).max().unwrap_or(0);
                    groups.insert(
                        rec.group_id.clone(),
                        ActiveGroup {
                            group,
                            group_id: rec.group_id,
                            name: rec.name,
                            created_ms: rec.created_ms,
                            updated_ms: rec.updated_ms,
                            fork_detected: false,
                            commit_in_flight: false,
                            staged_commit_digest: None,
                            messages,
                            next_msg_id,
                            pending_apps: VecDeque::new(),
                        },
                    );
                }
                Err(e) => {
                    tracing::warn!(%e, "skipping unreadable persisted MLS group");
                }
            }
        }

        Ok(Self {
            device,
            me_peer_id: hex::encode(own.peer_id().0),
            me_device_id: hex::encode(own.device_id()),
            relay_http_base: http_base(relay_ws_url),
            relay_trust_anchors: relay_trust_anchors.to_vec(),
            groups,
            stored_kps,
            kp_upload_in_flight: false,
        })
    }

    /// Update identity after account rotation or device link.
    pub(crate) fn rebind_device(&mut self, own: &OwnDevice) {
        let trust = self.device.trust_store().clone();
        if let Ok(new_dev) = MlsDevice::new(own.device_key(), own.certificate(), trust) {
            self.device = new_dev;
            self.me_peer_id = hex::encode(own.peer_id().0);
            self.me_device_id = hex::encode(own.device_id());
            self.stored_kps.clear();
        }
    }

    /// Clear all in-memory MLS state (device removed / wipe).
    pub(crate) fn wipe(&mut self) {
        self.groups.clear();
        self.stored_kps.clear();
        self.kp_upload_in_flight = false;
    }

    /// All active MLS groups for `Snapshot` / `AppHandle::groups`.
    pub(crate) fn groups(&self) -> Vec<GroupView> {
        self.groups.values().map(ActiveGroup::view).collect()
    }

    /// Stored chat history for one MLS group.
    pub(crate) fn group_messages(&self, group_id: &str) -> Vec<GroupMessage> {
        self.groups
            .get(group_id)
            .map(|g| g.messages.clone())
            .unwrap_or_default()
    }

    /// Called whenever the relay WebSocket completes registration.
    pub(crate) fn on_relay_registered(
        &mut self,
        profile: &str,
        store: &Store,
        sig: &SigHandle,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        // Only talk to MLS Delivery Service endpoints when the relay runs the relay profile.
        if profile != "relay" {
            return;
        }
        self.replenish_and_upload_key_packages(store, input);
        let group_ids: Vec<String> = self.groups.keys().cloned().collect();
        if !group_ids.is_empty() {
            sig.send(ClientFrame::MlsSubscribe {
                group_ids: group_ids.clone(),
            });
            for gid in group_ids {
                if let Some(g) = self.groups.get(&gid) {
                    self.spawn_fetch_commits(&gid, g.group.epoch(), None, input);
                }
            }
        }
    }

    /// Ensure we hold `DEFAULT_KEY_PACKAGE_POOL_SIZE` fresh KeyPackages persisted in SQLCipher
    /// and upload any not yet uploaded to the relay DS.
    fn replenish_and_upload_key_packages(
        &mut self,
        store: &Store,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        let now = now_secs();
        let expired_ids: Vec<String> = self
            .stored_kps
            .iter()
            .filter(|(_, m)| m.expires_secs <= now)
            .map(|(k, _)| k.clone())
            .collect();
        if !expired_ids.is_empty() {
            for k in &expired_ids {
                self.stored_kps.remove(k);
                if let Ok(raw) = hex::decode(k) {
                    self.device.delete_key_package(&raw);
                }
            }
            let _ = store.submit_ops(vec![Op::PruneExpiredMlsKeyPackages { now_secs: now }]);
        }

        let target = DEFAULT_KEY_PACKAGE_POOL_SIZE;
        let active = self.stored_kps.len();
        if active < target {
            let need = target - active;
            let mut ops = Vec::with_capacity(need);
            let lifetime = MAX_KEY_PACKAGE_LIFETIME_SECS;
            for _ in 0..need {
                match self.device.generate_key_package(now, lifetime) {
                    Ok(kp_bytes) => {
                        let Ok(kp_id) = MlsDevice::key_package_id(&kp_bytes) else {
                            continue;
                        };
                        let Some(secret) = self.device.export_key_package_entry(&kp_id) else {
                            continue;
                        };
                        let kp_id_hex = hex::encode(&kp_id);
                        let expires_secs = now.saturating_add(lifetime);
                        ops.push(Op::PutMlsKeyPackage(MlsKeyPackageRecord {
                            kp_id: kp_id_hex.clone(),
                            key_package: kp_bytes.clone(),
                            secret,
                            created_secs: now,
                            expires_secs,
                            uploaded: false,
                        }));
                        self.stored_kps.insert(
                            kp_id_hex,
                            StoredKpMeta {
                                key_package: kp_bytes,
                                uploaded: false,
                                expires_secs,
                            },
                        );
                    }
                    Err(e) => {
                        tracing::warn!(%e, "failed to generate MLS KeyPackage");
                        break;
                    }
                }
            }
            if !ops.is_empty() {
                let _ = store.submit_ops(ops);
            }
        }

        if self.kp_upload_in_flight {
            return;
        }
        let to_upload: Vec<(String, Vec<u8>)> = self
            .stored_kps
            .iter()
            .filter(|(_, m)| !m.uploaded)
            .map(|(id, m)| (id.clone(), m.key_package.clone()))
            .collect();
        if to_upload.is_empty() {
            return;
        }
        let Some(base) = self.relay_http_base.clone() else {
            return;
        };
        self.kp_upload_in_flight = true;
        let peer_id = self.me_peer_id.clone();
        let device_id = self.me_device_id.clone();
        let anchors = self.relay_trust_anchors.clone();
        let input = input.clone();
        let kp_ids: Vec<String> = to_upload.iter().map(|(id, _)| id.clone()).collect();
        let kp_b64s: Vec<String> = to_upload
            .iter()
            .map(|(_, bytes)| BASE64.encode(bytes))
            .collect();

        tokio::spawn(async move {
            let Ok(client) = build_http_client(&anchors) else {
                let _ = input.send(Input::Mls(MlsInput::KeyPackagesUploaded {
                    kp_ids: Vec::new(),
                }));
                return;
            };
            let url = format!("{base}/v1/mls/key-packages");
            let body = serde_json::json!({
                "peer_id": peer_id,
                "device_id": device_id,
                "key_packages": kp_b64s,
            });
            let ok = match client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
                .send()
                .await
            {
                Ok(resp) => resp.status().is_success(),
                Err(e) => {
                    tracing::debug!(%e, "MLS KeyPackage upload failed");
                    false
                }
            };
            let _ = input.send(Input::Mls(MlsInput::KeyPackagesUploaded {
                kp_ids: if ok { kp_ids } else { Vec::new() },
            }));
        });
    }

    /// Create a new MLS group and (optionally) fetch KeyPackages + commit initial members.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_group(
        &mut self,
        name: String,
        member_peer_ids: Vec<String>,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    ) {
        let name = name.trim().to_owned();
        if name.is_empty() {
            let _ = reply.send(Err(AppError::Group("group name cannot be empty".into())));
            return;
        }
        let now_s = now_secs();
        let now_m = now_ms();
        let group = match self.device.create_group(now_s) {
            Ok(g) => g,
            Err(e) => {
                let _ = reply.send(Err(AppError::Group(e.to_string())));
                return;
            }
        };
        let group_id = hex::encode(group.group_id());
        let mut active = ActiveGroup {
            group,
            group_id: group_id.clone(),
            name,
            created_ms: now_m,
            updated_ms: now_m,
            fork_detected: false,
            commit_in_flight: false,
            staged_commit_digest: None,
            messages: Vec::new(),
            next_msg_id: 0,
            pending_apps: VecDeque::new(),
        };
        if let Err(e) = active.persist_ops().and_then(|ops| store.submit_ops(ops)) {
            let _ = reply.send(Err(e));
            return;
        }
        let view = active.view();
        self.groups.insert(group_id.clone(), active);
        sig.send(ClientFrame::MlsSubscribe {
            group_ids: vec![group_id.clone()],
        });
        let _ = events.send(AppEvent::GroupCreated(view.clone()));

        let unique_peers: Vec<String> = member_peer_ids
            .into_iter()
            .filter(|p| p != &self.me_peer_id)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if unique_peers.is_empty() {
            let _ = reply.send(Ok(view));
            return;
        }

        self.spawn_fetch_peer_key_packages(group_id, unique_peers, true, input, reply);
    }

    /// Add all active devices of `peer_id` to `group_id`.
    pub(crate) fn add_group_member(
        &mut self,
        group_id: &str,
        peer_id: &str,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    ) {
        let Some(g) = self.groups.get(group_id) else {
            let _ = reply.send(Err(AppError::UnknownGroup(group_id.to_owned())));
            return;
        };
        if g.fork_detected {
            let _ = reply.send(Err(AppError::Group(
                "group is halted due to a detected fork".into(),
            )));
            return;
        }
        if g.commit_in_flight {
            let _ = reply.send(Err(AppError::Group(
                "another group change is already in progress".into(),
            )));
            return;
        }
        self.spawn_fetch_peer_key_packages(
            group_id.to_owned(),
            vec![peer_id.to_owned()],
            true,
            input,
            reply,
        );
    }

    /// Remove all leaves of `peer_id` from `group_id` via a two-phase PCS Commit.
    pub(crate) fn remove_group_member(
        &mut self,
        group_id: &str,
        peer_id_hex: &str,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    ) {
        let Some(peer_bytes) = decode_32(peer_id_hex) else {
            let _ = reply.send(Err(AppError::Group("invalid peer_id".into())));
            return;
        };
        let Some(g) = self.groups.get(group_id) else {
            let _ = reply.send(Err(AppError::UnknownGroup(group_id.to_owned())));
            return;
        };
        if g.fork_detected {
            let _ = reply.send(Err(AppError::Group(
                "group is halted due to a detected fork".into(),
            )));
            return;
        }
        if g.commit_in_flight {
            let _ = reply.send(Err(AppError::Group(
                "another group change is already in progress".into(),
            )));
            return;
        }
        self.stage_and_submit_op(
            group_id,
            PendingCommitOp::RemovePeer {
                peer_id: peer_bytes,
            },
            0,
            input,
            Some(reply),
        );
    }

    /// Perform a PCS leaf self-update Commit (RCP-012-MUST-025).
    pub(crate) fn rotate_group_keys(
        &mut self,
        group_id: &str,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    ) {
        let Some(g) = self.groups.get(group_id) else {
            let _ = reply.send(Err(AppError::UnknownGroup(group_id.to_owned())));
            return;
        };
        if g.fork_detected {
            let _ = reply.send(Err(AppError::Group(
                "group is halted due to a detected fork".into(),
            )));
            return;
        }
        if g.commit_in_flight {
            let _ = reply.send(Err(AppError::Group(
                "another group change is already in progress".into(),
            )));
            return;
        }
        self.stage_and_submit_op(group_id, PendingCommitOp::RotateKeys, 0, input, Some(reply));
    }

    /// Leave an MLS group: broadcast a Remove proposal for our own leaf if other members exist,
    /// and erase local group state from memory and SQLCipher.
    pub(crate) fn leave_group(
        &mut self,
        group_id: &str,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) -> Result<(), AppError> {
        let Some(mut g) = self.groups.remove(group_id) else {
            return Err(AppError::UnknownGroup(group_id.to_owned()));
        };
        let member_count = g.group.members().map(|m| m.len()).unwrap_or(0);
        if member_count > 1 && !g.fork_detected {
            let own_leaf = g.group.own_leaf_index();
            if let Ok(prop) = g.group.propose_remove(own_leaf) {
                sig.send(ClientFrame::MlsProposal {
                    group_id: group_id.to_owned(),
                    epoch: g.group.epoch(),
                    payload: BASE64.encode(prop),
                });
            }
        }
        store.submit_ops(vec![Op::DeleteMlsGroup {
            group_id: group_id.to_owned(),
        }])?;
        let _ = events.send(AppEvent::GroupRemoved {
            group_id: group_id.to_owned(),
        });
        Ok(())
    }

    /// Encrypt and broadcast a text message in an MLS group.
    pub(crate) fn send_group_message(
        &mut self,
        group_id: &str,
        text: &str,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) -> Result<GroupMessage, AppError> {
        check_text_len(text)?;
        let Some(g) = self.groups.get_mut(group_id) else {
            return Err(AppError::UnknownGroup(group_id.to_owned()));
        };
        if g.fork_detected {
            return Err(AppError::Group(
                "cannot send: group fork detected (RCP-012-MUST-015)".into(),
            ));
        }

        let mut wire_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut wire_bytes);
        let wire_id = hex::encode(wire_bytes);

        let payload = MlsAppPayload::Text {
            t: text.to_owned(),
            id: Some(wire_id.clone()),
            reply: None,
            ttl: None,
        }
        .to_cbor()?;

        let epoch = g.group.epoch();
        let ct = g
            .group
            .encrypt_application_message(&payload)
            .map_err(|e| AppError::Group(format!("encrypt MLS message: {e}")))?;

        let now_m = now_ms();
        g.updated_ms = now_m;
        let msg = GroupMessage {
            id: g.alloc_msg_id(),
            group_id: group_id.to_owned(),
            epoch,
            sender_peer_id: self.me_peer_id.clone(),
            sender_device_id: self.me_device_id.clone(),
            direction: Direction::Sent,
            text: text.to_owned(),
            timestamp_ms: now_m,
            state: DeliveryState::Sent,
            wire_id: Some(wire_id),
            expires_at_ms: None,
            reply_to_id: None,
        };

        let mut ops = g.persist_ops()?;
        ops.push(g.push_message(msg.clone()));
        store.submit_ops(ops)?;

        sig.send(ClientFrame::MlsApp {
            group_id: group_id.to_owned(),
            epoch,
            payload: BASE64.encode(&ct),
        });
        let _ = events.send(AppEvent::GroupMessage(msg.clone()));
        Ok(msg)
    }

    /// Handle incoming `ServerFrame::Mls*` frames delivered over the relay WebSocket.
    pub(crate) fn on_server_frame(
        &mut self,
        frame: ServerFrame,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        match frame {
            ServerFrame::MlsWelcome {
                group_id, payload, ..
            } => {
                self.on_welcome(&group_id, &payload, store, sig, events, input);
            }
            ServerFrame::MlsCommit {
                group_id,
                epoch,
                payload,
                ..
            } => {
                self.on_commit(&group_id, epoch, &payload, store, events, input);
            }
            ServerFrame::MlsApp {
                group_id,
                epoch,
                payload,
            } => {
                self.on_app(&group_id, epoch, &payload, store, events, input);
            }
            ServerFrame::MlsProposal {
                group_id, payload, ..
            } => {
                if let Some(g) = self.groups.get_mut(&group_id)
                    && let Ok(bytes) = BASE64.decode(payload.as_bytes())
                {
                    let _ = g.group.process_proposal(&bytes, now_secs());
                }
            }
            ServerFrame::MlsCommitAck { .. } | ServerFrame::MlsCommitConflict { .. } => {}
            _ => {}
        }
    }

    /// Handle async DS HTTP task completions (`Input::Mls`).
    pub(crate) fn on_input(
        &mut self,
        msg: MlsInput,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        match msg {
            MlsInput::KeyPackagesUploaded { kp_ids } => {
                self.kp_upload_in_flight = false;
                if !kp_ids.is_empty() {
                    let mut ops = Vec::with_capacity(kp_ids.len());
                    for id in kp_ids {
                        if let Some(meta) = self.stored_kps.get_mut(&id) {
                            meta.uploaded = true;
                        }
                        ops.push(Op::MarkMlsKeyPackageUploaded { kp_id: id });
                    }
                    let _ = store.submit_ops(ops);
                }
            }
            MlsInput::PeerKeyPackagesFetched {
                group_id,
                fetched,
                send_meta_name,
                reply,
            } => match fetched {
                Ok(entries) if !entries.is_empty() => {
                    let op = PendingCommitOp::AddMembers {
                        entries: entries
                            .into_iter()
                            .map(|e| (e.peer_id, e.device_id, e.key_package))
                            .collect(),
                        send_meta_name,
                    };
                    self.stage_and_submit_op(&group_id, op, 0, input, Some(reply));
                }
                Ok(_) => {
                    let _ = reply.send(Err(AppError::Group(
                        "no KeyPackages available on relay for requested member(s)".into(),
                    )));
                }
                Err(e) => {
                    let _ = reply.send(Err(AppError::Group(e)));
                }
            },
            MlsInput::CommitSubmitted {
                group_id,
                outcome,
                op,
                attempts,
                reply,
            } => match outcome {
                CommitHttpOutcome::Accepted => {
                    let Some(g) = self.groups.get_mut(&group_id) else {
                        if let Some(r) = reply {
                            let _ = r.send(Err(AppError::UnknownGroup(group_id)));
                        }
                        return;
                    };
                    g.commit_in_flight = false;
                    g.staged_commit_digest = None;
                    if let Err(e) = g.group.apply_pending_commit() {
                        g.group.clear_pending_commit();
                        if let Some(r) = reply {
                            let _ = r.send(Err(AppError::Group(e.to_string())));
                        }
                        return;
                    }
                    g.updated_ms = now_ms();
                    if let Err(e) = g.persist_ops().and_then(|ops| store.submit_ops(ops)) {
                        if let Some(r) = reply {
                            let _ = r.send(Err(e));
                        }
                        return;
                    }
                    let view = g.view();
                    let _ = events.send(AppEvent::GroupUpdated(view.clone()));

                    // Send encrypted group name metadata to newly added members if applicable.
                    if let PendingCommitOp::AddMembers {
                        send_meta_name: true,
                        ..
                    } = op
                    {
                        self.send_encrypted_meta(&group_id, store, sig);
                    }
                    if let Some(r) = reply {
                        let _ = r.send(Ok(view));
                    }
                }
                CommitHttpOutcome::Conflict => {
                    let local_epoch = match self.groups.get_mut(&group_id) {
                        Some(g) => {
                            g.group.clear_pending_commit();
                            g.commit_in_flight = false;
                            g.staged_commit_digest = None;
                            g.group.epoch()
                        }
                        None => {
                            if let Some(r) = reply {
                                let _ = r.send(Err(AppError::UnknownGroup(group_id)));
                            }
                            return;
                        }
                    };
                    if attempts >= MAX_COMMIT_RETRIES {
                        if let Some(r) = reply {
                            let _ = r.send(Err(AppError::Group(
                                "commit conflict persisted after retries".into(),
                            )));
                        }
                        return;
                    }
                    self.spawn_fetch_commits(
                        &group_id,
                        local_epoch,
                        Some((op, attempts + 1, reply)),
                        input,
                    );
                }
                CommitHttpOutcome::Error(err) => {
                    if let Some(g) = self.groups.get_mut(&group_id) {
                        g.group.clear_pending_commit();
                        g.commit_in_flight = false;
                        g.staged_commit_digest = None;
                    }
                    if let Some(r) = reply {
                        let _ = r.send(Err(AppError::Group(err)));
                    }
                }
            },
            MlsInput::CommitsFetched {
                group_id,
                commits,
                retry,
            } => match commits {
                Ok(list) => {
                    for item in list {
                        self.apply_remote_commit_bytes(
                            &group_id,
                            item.epoch_before,
                            &item.commit_bytes,
                            store,
                            events,
                        );
                    }
                    if let Some((op, attempts, reply)) = retry {
                        let forked = self
                            .groups
                            .get(&group_id)
                            .map(|g| g.fork_detected)
                            .unwrap_or(true);
                        if forked {
                            if let Some(r) = reply {
                                let _ = r.send(Err(AppError::Group(
                                    "group halted due to fork or removal".into(),
                                )));
                            }
                        } else {
                            self.stage_and_submit_op(&group_id, op, attempts, input, reply);
                        }
                    }
                }
                Err(e) => {
                    if let Some((_, _, Some(r))) = retry {
                        let _ = r.send(Err(AppError::Group(format!(
                            "catch-up commits failed: {e}"
                        ))));
                    }
                }
            },
        }
    }

    fn send_encrypted_meta(&mut self, group_id: &str, store: &Store, sig: &SigHandle) {
        let Some(g) = self.groups.get_mut(group_id) else {
            return;
        };
        if g.fork_detected {
            return;
        }
        let Ok(payload) = MlsAppPayload::Meta {
            name: g.name.clone(),
        }
        .to_cbor() else {
            return;
        };
        let epoch = g.group.epoch();
        if let Ok(ct) = g.group.encrypt_application_message(&payload) {
            if let Ok(ops) = g.persist_ops() {
                let _ = store.submit_ops(ops);
            }
            sig.send(ClientFrame::MlsApp {
                group_id: group_id.to_owned(),
                epoch,
                payload: BASE64.encode(ct),
            });
        }
    }

    fn stage_and_submit_op(
        &mut self,
        group_id: &str,
        op: PendingCommitOp,
        attempts: u8,
        input: &mpsc::UnboundedSender<Input>,
        reply: Option<oneshot::Sender<Result<GroupView, AppError>>>,
    ) {
        let Some(base) = self.relay_http_base.clone() else {
            if let Some(r) = reply {
                let _ = r.send(Err(AppError::Group("invalid relay HTTP base URL".into())));
            }
            return;
        };
        let Some(g) = self.groups.get_mut(group_id) else {
            if let Some(r) = reply {
                let _ = r.send(Err(AppError::UnknownGroup(group_id.to_owned())));
            }
            return;
        };
        if g.fork_detected {
            if let Some(r) = reply {
                let _ = r.send(Err(AppError::Group(
                    "group is halted due to a detected fork".into(),
                )));
            }
            return;
        }

        let now = now_secs();
        let (staged, welcome_targets) = match &op {
            PendingCommitOp::AddMembers { entries, .. } => {
                let slices: Vec<&[u8]> = entries.iter().map(|(_, _, kp)| kp.as_slice()).collect();
                let targets: Vec<MlsWelcomeTarget> = entries
                    .iter()
                    .map(|(peer, dev, _)| MlsWelcomeTarget {
                        peer_id: peer.clone(),
                        device_id: Some(dev.clone()),
                    })
                    .collect();
                (g.group.stage_add_members(&slices, now), targets)
            }
            PendingCommitOp::RemovePeer { peer_id } => {
                let leaves: Vec<u32> = match g.group.members_for_peer(peer_id) {
                    Ok(ms) => ms.into_iter().map(|m| m.leaf_index).collect(),
                    Err(e) => {
                        if let Some(r) = reply {
                            let _ = r.send(Err(AppError::Group(e.to_string())));
                        }
                        return;
                    }
                };
                if leaves.is_empty() {
                    if let Some(r) = reply {
                        let _ =
                            r.send(Err(AppError::Group("peer is not a member of group".into())));
                    }
                    return;
                }
                (g.group.stage_remove_members(&leaves), Vec::new())
            }
            PendingCommitOp::RotateKeys => (g.group.stage_self_update(), Vec::new()),
        };

        let commit = match staged {
            Ok(c) => c,
            Err(e) => {
                if let Some(r) = reply {
                    let _ = r.send(Err(AppError::Group(e.to_string())));
                }
                return;
            }
        };
        g.commit_in_flight = true;
        g.staged_commit_digest = Some(commit.commit_digest);

        let gid = group_id.to_owned();
        let anchors = self.relay_trust_anchors.clone();
        let input = input.clone();
        let commit_b64 = BASE64.encode(&commit.commit_bytes);
        let welcome_b64 = commit.welcome_bytes.as_deref().map(|w| BASE64.encode(w));
        let epoch_before = commit.epoch_before;

        tokio::spawn(async move {
            let outcome = match build_http_client(&anchors) {
                Err(e) => CommitHttpOutcome::Error(e),
                Ok(client) => {
                    let url = format!("{base}/v1/mls/groups/{gid}/commit");
                    let body = serde_json::json!({
                        "epoch": epoch_before,
                        "commit": commit_b64,
                        "welcome": welcome_b64,
                        "welcome_targets": welcome_targets,
                    });
                    match client
                        .post(&url)
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body(body.to_string())
                        .send()
                        .await
                    {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            if status == 200 {
                                CommitHttpOutcome::Accepted
                            } else if status == 409 {
                                CommitHttpOutcome::Conflict
                            } else {
                                CommitHttpOutcome::Error(format!(
                                    "DS rejected commit with HTTP {status}"
                                ))
                            }
                        }
                        Err(e) => CommitHttpOutcome::Error(format!("DS commit HTTP error: {e}")),
                    }
                }
            };
            let _ = input.send(Input::Mls(MlsInput::CommitSubmitted {
                group_id: gid,
                outcome,
                op,
                attempts,
                reply,
            }));
        });
    }

    fn spawn_fetch_peer_key_packages(
        &self,
        group_id: String,
        peer_ids: Vec<String>,
        send_meta_name: bool,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupView, AppError>>,
    ) {
        let Some(base) = self.relay_http_base.clone() else {
            let _ = reply.send(Err(AppError::Group("invalid relay HTTP base URL".into())));
            return;
        };
        let anchors = self.relay_trust_anchors.clone();
        let input = input.clone();
        tokio::spawn(async move {
            let res = async {
                let client = build_http_client(&anchors)?;
                let mut out = Vec::new();
                for pid in peer_ids {
                    let url = format!("{base}/v1/mls/key-packages/{pid}");
                    let resp = client
                        .get(&url)
                        .send()
                        .await
                        .map_err(|e| format!("fetch key packages: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!(
                            "DS returned HTTP {} fetching key packages",
                            resp.status()
                        ));
                    }
                    let text = resp
                        .text()
                        .await
                        .map_err(|e| format!("read key packages response: {e}"))?;
                    let val: serde_json::Value = serde_json::from_str(&text)
                        .map_err(|e| format!("parse key packages JSON: {e}"))?;
                    if let Some(arr) = val["key_packages"].as_array() {
                        for item in arr {
                            let Some(dev_id) = item["device_id"].as_str() else {
                                continue;
                            };
                            let Some(kp_b64) = item["key_package"].as_str() else {
                                continue;
                            };
                            if let Ok(kp_bytes) = BASE64.decode(kp_b64.as_bytes()) {
                                out.push(FetchedKeyPackage {
                                    peer_id: pid.clone(),
                                    device_id: dev_id.to_owned(),
                                    key_package: kp_bytes,
                                });
                            }
                        }
                    }
                }
                Ok(out)
            }
            .await;

            let _ = input.send(Input::Mls(MlsInput::PeerKeyPackagesFetched {
                group_id,
                fetched: res,
                send_meta_name,
                reply,
            }));
        });
    }

    fn spawn_fetch_commits(
        &self,
        group_id: &str,
        since_epoch: u64,
        retry: Option<CommitRetry>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        let Some(base) = self.relay_http_base.clone() else {
            return;
        };
        let gid = group_id.to_owned();
        let anchors = self.relay_trust_anchors.clone();
        let input = input.clone();
        tokio::spawn(async move {
            let res = async {
                let client = build_http_client(&anchors)?;
                let url = format!("{base}/v1/mls/groups/{gid}/commits?since_epoch={since_epoch}");
                let resp = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| format!("fetch commits: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("DS returned HTTP {}", resp.status()));
                }
                let text = resp
                    .text()
                    .await
                    .map_err(|e| format!("read commits body: {e}"))?;
                let val: serde_json::Value =
                    serde_json::from_str(&text).map_err(|e| format!("parse commits JSON: {e}"))?;
                let mut out = Vec::new();
                if let Some(arr) = val["commits"].as_array() {
                    for item in arr {
                        let Some(epoch_before) = item["epoch_before"].as_u64() else {
                            continue;
                        };
                        let Some(c_b64) = item["commit"].as_str() else {
                            continue;
                        };
                        if let Ok(bytes) = BASE64.decode(c_b64.as_bytes()) {
                            out.push(FetchedCommit {
                                epoch_before,
                                commit_bytes: bytes,
                            });
                        }
                    }
                }
                Ok(out)
            }
            .await;

            let _ = input.send(Input::Mls(MlsInput::CommitsFetched {
                group_id: gid,
                commits: res,
                retry,
            }));
        });
    }

    fn on_welcome(
        &mut self,
        group_id_hint: &str,
        welcome_b64: &str,
        store: &Store,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        if self.groups.contains_key(group_id_hint) {
            return;
        }
        let Ok(welcome_bytes) = BASE64.decode(welcome_b64.as_bytes()) else {
            return;
        };
        let group = match self.device.join_from_welcome(&welcome_bytes, now_secs()) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(%e, "failed to join MLS group from Welcome");
                return;
            }
        };

        // Reconcile single-use KeyPackages: delete whichever KeyPackage was consumed by join_from_welcome.
        let still_active: HashSet<String> = self
            .device
            .active_key_package_ids()
            .into_iter()
            .map(hex::encode)
            .collect();
        let consumed: Vec<String> = self
            .stored_kps
            .keys()
            .filter(|id| !still_active.contains(*id))
            .cloned()
            .collect();
        let mut ops = Vec::new();
        for kp_id in consumed {
            self.stored_kps.remove(&kp_id);
            ops.push(Op::DeleteMlsKeyPackage { kp_id });
        }

        let gid = hex::encode(group.group_id());
        if self.groups.contains_key(&gid) {
            if !ops.is_empty() {
                let _ = store.submit_ops(ops);
            }
            return;
        }
        let now_m = now_ms();
        let epoch = group.epoch();
        let mut active = ActiveGroup {
            group,
            group_id: gid.clone(),
            name: format!("Group {}", crate::short_id(&gid)),
            created_ms: now_m,
            updated_ms: now_m,
            fork_detected: false,
            commit_in_flight: false,
            staged_commit_digest: None,
            messages: Vec::new(),
            next_msg_id: 0,
            pending_apps: VecDeque::new(),
        };
        if let Ok(persist) = active.persist_ops() {
            ops.extend(persist);
        }
        let _ = store.submit_ops(ops);
        let view = active.view();
        self.groups.insert(gid.clone(), active);

        sig.send(ClientFrame::MlsSubscribe {
            group_ids: vec![gid.clone()],
        });
        let _ = events.send(AppEvent::GroupCreated(view));

        // Catch up in case commits landed between Welcome generation and our join.
        self.spawn_fetch_commits(&gid, epoch, None, input);

        // Replenish KeyPackage pool when below half capacity (RCP-012-SHOULD-001).
        if self.stored_kps.len() < DEFAULT_KEY_PACKAGE_POOL_SIZE / 2 {
            self.replenish_and_upload_key_packages(store, input);
        }
    }

    fn on_commit(
        &mut self,
        group_id: &str,
        epoch: u64,
        commit_b64: &str,
        store: &Store,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        let Ok(commit_bytes) = BASE64.decode(commit_b64.as_bytes()) else {
            return;
        };
        if let Some(g) = self.groups.get(group_id)
            && epoch > g.group.epoch()
        {
            self.spawn_fetch_commits(group_id, g.group.epoch(), None, input);
            return;
        }
        self.apply_remote_commit_bytes(group_id, epoch, &commit_bytes, store, events);
    }

    fn apply_remote_commit_bytes(
        &mut self,
        group_id: &str,
        _epoch_hint: u64,
        commit_bytes: &[u8],
        store: &Store,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) {
        let Some(g) = self.groups.get_mut(group_id) else {
            return;
        };
        if g.fork_detected {
            return;
        }
        // Ignore our own staged commit echoed back by the Delivery Service over WS; our HTTP
        // submit response calls `apply_pending_commit()` cleanly.
        let digest: [u8; 32] = Sha256::digest(commit_bytes).into();
        if g.staged_commit_digest == Some(digest) {
            return;
        }
        match g.group.process_commit(commit_bytes, now_secs()) {
            Ok(new_epoch) => {
                // Check if this device's leaf is still present in the ratchet tree.
                let still_member = g
                    .group
                    .members()
                    .map(|ms| {
                        ms.iter()
                            .any(|m| hex::encode(m.device_id) == self.me_device_id)
                    })
                    .unwrap_or(false);
                if !still_member {
                    self.groups.remove(group_id);
                    let _ = store.submit_ops(vec![Op::DeleteMlsGroup {
                        group_id: group_id.to_owned(),
                    }]);
                    let _ = events.send(AppEvent::GroupRemoved {
                        group_id: group_id.to_owned(),
                    });
                    return;
                }
                g.updated_ms = now_ms();
                if let Ok(ops) = g.persist_ops() {
                    let _ = store.submit_ops(ops);
                }
                let view = g.view();
                let _ = events.send(AppEvent::GroupUpdated(view));

                // Drain any buffered application messages for `new_epoch`.
                self.drain_pending_apps(group_id, new_epoch, store, events);
            }
            Err(MlsError::ForkDetected { epoch }) => {
                g.fork_detected = true;
                let _ = events.send(AppEvent::GroupForkDetected {
                    group_id: group_id.to_owned(),
                    epoch,
                });
            }
            Err(MlsError::EpochMismatch { .. }) => {
                // Duplicate or stale commit already applied.
            }
            Err(e) => {
                // In mls-rs, processing a Commit that removes our own leaf can return an error
                // (e.g., "SelfRemoved" / member removed). Detect self-removal cleanly.
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("self") && msg.contains("remov") {
                    self.groups.remove(group_id);
                    let _ = store.submit_ops(vec![Op::DeleteMlsGroup {
                        group_id: group_id.to_owned(),
                    }]);
                    let _ = events.send(AppEvent::GroupRemoved {
                        group_id: group_id.to_owned(),
                    });
                } else {
                    tracing::warn!(%e, "MLS commit processing failed");
                }
            }
        }
    }

    fn on_app(
        &mut self,
        group_id: &str,
        epoch: u64,
        payload_b64: &str,
        store: &Store,
        events: &mpsc::UnboundedSender<AppEvent>,
        input: &mpsc::UnboundedSender<Input>,
    ) {
        let Ok(ct) = BASE64.decode(payload_b64.as_bytes()) else {
            return;
        };
        let Some(g) = self.groups.get_mut(group_id) else {
            return;
        };
        if g.fork_detected {
            return;
        }
        let local_epoch = g.group.epoch();
        if epoch > local_epoch {
            if g.pending_apps.len() < MAX_PENDING_APPS_PER_GROUP {
                g.pending_apps.push_back((epoch, ct));
            }
            self.spawn_fetch_commits(group_id, local_epoch, None, input);
            return;
        }
        self.decrypt_and_handle_app(group_id, &ct, store, events);
    }

    fn drain_pending_apps(
        &mut self,
        group_id: &str,
        current_epoch: u64,
        store: &Store,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) {
        let ready: Vec<Vec<u8>> = {
            let Some(g) = self.groups.get_mut(group_id) else {
                return;
            };
            let mut due = Vec::new();
            let mut keep = VecDeque::new();
            while let Some((ep, ct)) = g.pending_apps.pop_front() {
                if ep == current_epoch {
                    due.push(ct);
                } else if ep > current_epoch {
                    keep.push_back((ep, ct));
                }
            }
            g.pending_apps = keep;
            due
        };
        for ct in ready {
            self.decrypt_and_handle_app(group_id, &ct, store, events);
        }
    }

    fn decrypt_and_handle_app(
        &mut self,
        group_id: &str,
        ct: &[u8],
        store: &Store,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) {
        let Some(g) = self.groups.get_mut(group_id) else {
            return;
        };
        let dec = match g.group.decrypt_application_message(ct, now_secs()) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(%e, "MLS application message rejected");
                return;
            }
        };
        let Some(parsed) = MlsAppPayload::from_cbor(&dec.plaintext) else {
            return;
        };
        match parsed {
            MlsAppPayload::Text { t, id, reply, ttl } => {
                let now_m = now_ms();
                g.updated_ms = now_m;
                let expires_at_ms = ttl.map(|s| now_m.saturating_add(u64::from(s) * 1000));
                let sender_peer_id = hex::encode(dec.sender.peer_id);
                let sender_device_id = hex::encode(dec.sender.device_id);
                let direction = if sender_peer_id == self.me_peer_id {
                    Direction::Sent
                } else {
                    Direction::Received
                };
                let msg = GroupMessage {
                    id: g.alloc_msg_id(),
                    group_id: group_id.to_owned(),
                    epoch: dec.epoch,
                    sender_peer_id,
                    sender_device_id,
                    direction,
                    text: t,
                    timestamp_ms: now_m,
                    state: DeliveryState::Received,
                    wire_id: id,
                    expires_at_ms,
                    reply_to_id: reply,
                };
                let mut ops = g.persist_ops().unwrap_or_default();
                ops.push(g.push_message(msg.clone()));
                let _ = store.submit_ops(ops);
                let _ = events.send(AppEvent::GroupMessage(msg));
            }
            MlsAppPayload::Meta { name } => {
                let trimmed = name.trim();
                if !trimmed.is_empty() && g.name != trimmed {
                    g.name = trimmed.to_owned();
                    g.updated_ms = now_ms();
                    if let Ok(ops) = g.persist_ops() {
                        let _ = store.submit_ops(ops);
                    }
                    let _ = events.send(AppEvent::GroupUpdated(g.view()));
                }
            }
        }
    }
}

fn build_http_client(trust_anchors: &[Vec<u8>]) -> Result<reqwest::Client, String> {
    crate::install_crypto_provider();
    let mut builder = reqwest::Client::builder().timeout(DS_HTTP_TIMEOUT);
    for der in trust_anchors {
        let cert = reqwest::Certificate::from_der(der)
            .map_err(|e| format!("invalid relay trust anchor: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| format!("build HTTP client: {e}"))
}

fn decode_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

fn to_store_msg(m: &GroupMessage) -> MlsMessageRecord {
    MlsMessageRecord {
        group_id: m.group_id.clone(),
        id: m.id,
        epoch: m.epoch,
        sender_peer_id: m.sender_peer_id.clone(),
        sender_device_id: m.sender_device_id.clone(),
        direction: match m.direction {
            Direction::Sent => rtci_chat_store::Direction::Sent,
            Direction::Received => rtci_chat_store::Direction::Received,
        },
        state: match m.state {
            DeliveryState::Queued => rtci_chat_store::DeliveryState::Queued,
            DeliveryState::Sent => rtci_chat_store::DeliveryState::Sent,
            DeliveryState::Received => rtci_chat_store::DeliveryState::Received,
            DeliveryState::Dropped => rtci_chat_store::DeliveryState::Dropped,
        },
        timestamp_ms: m.timestamp_ms,
        text: m.text.clone(),
        wire_id: m.wire_id.clone(),
        expires_at_ms: m.expires_at_ms,
        reply_to_id: m.reply_to_id.clone(),
    }
}

fn from_store_msg(r: MlsMessageRecord) -> GroupMessage {
    GroupMessage {
        id: r.id,
        group_id: r.group_id,
        epoch: r.epoch,
        sender_peer_id: r.sender_peer_id,
        sender_device_id: r.sender_device_id,
        direction: match r.direction {
            rtci_chat_store::Direction::Sent => Direction::Sent,
            rtci_chat_store::Direction::Received => Direction::Received,
        },
        text: r.text,
        timestamp_ms: r.timestamp_ms,
        state: match r.state {
            rtci_chat_store::DeliveryState::Queued => DeliveryState::Queued,
            rtci_chat_store::DeliveryState::Sent => DeliveryState::Sent,
            rtci_chat_store::DeliveryState::Received => DeliveryState::Received,
            rtci_chat_store::DeliveryState::Dropped => DeliveryState::Dropped,
        },
        wire_id: r.wire_id,
        expires_at_ms: r.expires_at_ms,
        reply_to_id: r.reply_to_id,
    }
}
