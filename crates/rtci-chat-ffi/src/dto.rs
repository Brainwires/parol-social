//! Stable ABI v1 JSON data-transfer objects for `rtci-chat-app` types.
//!
//! Having dedicated FFI DTOs decouples the C-ABI JSON wire contract from internal Rust
//! struct evolution in `rtci-chat-app`, and serializes types that do not derive `Serialize`
//! in `rtci-chat-app` (`Snapshot`, `ContactView`, `TransferInfo`, `CallQuality`, `AppEvent`).

use rtci_chat_app::{
    BandwidthMode, CallQuality, CancelReason, CandidateKind, ConnectionQuality, Contact,
    ContactView, DeviceView, Direction, GroupView, PathRoute, PathState, PqPolicy, RelayState,
    SessionView, Snapshot, TransferInfo, TransferState, VideoChange, Weakness,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FfiContactView {
    pub(crate) contact: Contact,
    pub(crate) path: PathState,
    pub(crate) route: Option<PathRoute>,
    pub(crate) queued: usize,
    pub(crate) ice_restarts: u32,
    pub(crate) devices: Vec<DeviceView>,
    pub(crate) read_only_via_sibling: bool,
    pub(crate) sessions: Vec<SessionView>,
    pub(crate) classical_session: bool,
    pub(crate) below_policy: bool,
    pub(crate) connected_devices: Vec<String>,
}

impl From<ContactView> for FfiContactView {
    fn from(v: ContactView) -> Self {
        Self {
            contact: v.contact,
            path: v.path,
            route: v.route,
            queued: v.queued,
            ice_restarts: v.ice_restarts,
            devices: v.devices,
            read_only_via_sibling: v.read_only_via_sibling,
            sessions: v.sessions,
            classical_session: v.classical_session,
            below_policy: v.below_policy,
            connected_devices: v.connected_devices,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FfiSnapshot {
    pub(crate) peer_id: String,
    pub(crate) device_id: String,
    pub(crate) decoy_mode: bool,
    pub(crate) devices: Vec<DeviceView>,
    pub(crate) connected_siblings: Vec<String>,
    pub(crate) relay: RelayState,
    pub(crate) contacts: Vec<FfiContactView>,
    pub(crate) groups: Vec<GroupView>,
    pub(crate) pairing_open: bool,
    pub(crate) pairing_code: Option<String>,
    pub(crate) pairing_expires_ms: Option<u64>,
    pub(crate) turn_configured: bool,
    pub(crate) relay_only: bool,
    pub(crate) bandwidth_mode: &'static str,
    pub(crate) pq_policy: &'static str,
}

impl FfiSnapshot {
    pub(crate) fn from_snapshot(s: Snapshot, decoy_mode: bool) -> Self {
        Self {
            peer_id: s.peer_id,
            device_id: s.device_id,
            decoy_mode,
            devices: s.devices,
            connected_siblings: s.connected_siblings,
            relay: s.relay,
            contacts: s.contacts.into_iter().map(FfiContactView::from).collect(),
            groups: s.groups,
            pairing_open: s.pairing_open,
            pairing_code: s.pairing_code,
            pairing_expires_ms: s.pairing_expires_ms,
            turn_configured: s.turn_configured,
            relay_only: s.relay_only,
            bandwidth_mode: bandwidth_mode_str(s.bandwidth_mode),
            pq_policy: pq_policy_str(s.pq_policy),
        }
    }
}

pub(crate) fn bandwidth_mode_str(mode: BandwidthMode) -> &'static str {
    match mode {
        BandwidthMode::Low => "low",
        BandwidthMode::Normal => "normal",
        BandwidthMode::High => "high",
        BandwidthMode::MediaCall => "media_call",
    }
}

pub(crate) fn pq_policy_str(policy: PqPolicy) -> &'static str {
    match policy {
        PqPolicy::Required => "required",
        PqPolicy::Allowed => "allowed",
    }
}

pub(crate) fn video_change_str(change: VideoChange) -> &'static str {
    match change {
        VideoChange::Renegotiating => "renegotiating",
        VideoChange::Unchanged => "unchanged",
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum FfiTransferState {
    Offered,
    Waiting,
    Active,
    Complete,
    Declined,
    Cancelled {
        by_peer: bool,
        reason: &'static str,
        reason_code: u8,
    },
}

impl From<TransferState> for FfiTransferState {
    fn from(s: TransferState) -> Self {
        match s {
            TransferState::Offered => Self::Offered,
            TransferState::Waiting => Self::Waiting,
            TransferState::Active => Self::Active,
            TransferState::Complete => Self::Complete,
            TransferState::Declined => Self::Declined,
            TransferState::Cancelled { by_peer, reason } => Self::Cancelled {
                by_peer,
                reason: cancel_reason_str(reason),
                reason_code: reason.code(),
            },
        }
    }
}

fn cancel_reason_str(reason: CancelReason) -> &'static str {
    match reason {
        CancelReason::User => "user",
        CancelReason::Unavailable => "unavailable",
        CancelReason::Integrity => "integrity",
        CancelReason::Storage => "storage",
        CancelReason::Limit => "limit",
        CancelReason::Other(_) => "other",
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FfiTransferInfo {
    pub(crate) id: String,
    pub(crate) peer_id: String,
    pub(crate) direction: Direction,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) mime: String,
    #[serde(flatten)]
    pub(crate) state: FfiTransferState,
    pub(crate) bytes_done: u64,
    pub(crate) pending: bool,
    pub(crate) path: Option<String>,
    pub(crate) created_ms: u64,
}

impl From<TransferInfo> for FfiTransferInfo {
    fn from(t: TransferInfo) -> Self {
        Self {
            id: t.id,
            peer_id: t.peer_id,
            direction: t.direction,
            name: t.name,
            size: t.size,
            mime: t.mime,
            state: t.state.into(),
            bytes_done: t.bytes_done,
            pending: t.pending,
            path: t.path.map(|p| p.to_string_lossy().into_owned()),
            created_ms: t.created_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FfiConnectionQuality {
    pub(crate) rtt_ms: Option<u32>,
    pub(crate) loss_sent: Option<f32>,
    pub(crate) loss_received: Option<f32>,
    pub(crate) send_bps: u32,
    pub(crate) recv_bps: u32,
    pub(crate) available_bps: Option<u32>,
    pub(crate) local_candidate: Option<&'static str>,
    pub(crate) remote_candidate: Option<&'static str>,
    pub(crate) path_changes: u32,
}

impl From<ConnectionQuality> for FfiConnectionQuality {
    fn from(q: ConnectionQuality) -> Self {
        Self {
            rtt_ms: q.rtt_ms,
            loss_sent: q.loss_sent,
            loss_received: q.loss_received,
            send_bps: q.send_bps,
            recv_bps: q.recv_bps,
            available_bps: q.available_bps,
            local_candidate: q.local_candidate.map(candidate_kind_str),
            remote_candidate: q.remote_candidate.map(candidate_kind_str),
            path_changes: q.path_changes,
        }
    }
}

fn candidate_kind_str(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::Host => "host",
        CandidateKind::ServerReflexive => "server_reflexive",
        CandidateKind::PeerReflexive => "peer_reflexive",
        CandidateKind::Relay => "relay",
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FfiCallQuality {
    pub(crate) stats: FfiConnectionQuality,
    pub(crate) weak: Vec<Weakness>,
}

impl From<CallQuality> for FfiCallQuality {
    fn from(q: CallQuality) -> Self {
        Self {
            stats: q.stats.into(),
            weak: q.weak,
        }
    }
}
