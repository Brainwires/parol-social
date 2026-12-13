//! Opt-in zero-plaintext Selective Forwarding Unit (SFU) HTTP + WebSocket service (RCP-013).
//!
//! Mounted ONLY when the operator explicitly opts in via `--sfu` or `RELAY_SFU=1`
//! (`RelayPolicy::sfu_enabled == true`). Never holds MLS or SFrame media keys; enforces
//! cryptographic [`RoomAdmissionToken`] verification with anti-replay nonce caching,
//! immediate eviction on MLS roster removal (`RCP-013-MUST-020`), and strict zero-plaintext
//! SFrame ciphertext immutability (`CodecRewriter::None` or
//! `CodecRewriter::DependencyDescriptor` only).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use rtci::rtp;
use rtci::shared::marshal::{Marshal, Unmarshal};
use rtci_chat_sfu::{
    AuthorizedMember, AuthorizedRoster, Layer, RoomAdmissionToken, RoomConfig, RoomEvent,
    RtciChatSfuManager, SfuError, TrackPriority, sframe_audio_track, sframe_video_track,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// Maximum serialized `RoomAdmissionToken` CBOR bytes accepted by `/v1/sfu/rooms/{id}/join`.
pub const MAX_ADMISSION_TOKEN_BYTES: usize = 4_096;

/// Maximum RTP packet size accepted over SFU WS media forwarding.
pub const MAX_SFU_RTP_PACKET_BYTES: usize = 65_535;

/// Public identity of one authorized MLS group member leaf (zero media keys).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedMemberJson {
    /// MLS ratchet-tree leaf index (`< 256`).
    pub leaf_index: u32,
    /// Account `PeerId` (64 lowercase hex chars).
    pub peer_id: String,
    /// Device `DeviceId` (64 lowercase hex chars).
    pub device_id: String,
    /// Certified Ed25519 device public key (64 lowercase hex chars).
    pub device_key: String,
}

impl AuthorizedMemberJson {
    /// Convert from an `rtci-chat-sfu` [`AuthorizedMember`].
    #[must_use]
    pub fn from_member(m: &AuthorizedMember) -> Self {
        Self {
            leaf_index: m.leaf_index,
            peer_id: hex::encode(m.peer_id),
            device_id: hex::encode(m.device_id),
            device_key: hex::encode(m.device_key),
        }
    }

    /// Parse and validate fixed 32-byte hex fields into an [`AuthorizedMember`].
    pub fn to_member(&self) -> Result<AuthorizedMember, SfuServiceError> {
        Ok(AuthorizedMember {
            leaf_index: self.leaf_index,
            peer_id: parse_hex32(&self.peer_id)
                .ok_or(SfuServiceError::BadRequest("invalid member peer_id"))?,
            device_id: parse_hex32(&self.device_id)
                .ok_or(SfuServiceError::BadRequest("invalid member device_id"))?,
            device_key: parse_hex32(&self.device_key)
                .ok_or(SfuServiceError::BadRequest("invalid member device_key"))?,
        })
    }
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/roster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuRosterRequest {
    /// 32-byte MLS `group_id` (64 hex chars).
    pub group_id: String,
    /// Authoritative MLS epoch for this roster snapshot.
    pub epoch: u64,
    /// Authorized device leaves in this epoch (public keys only; zero media secrets).
    pub members: Vec<AuthorizedMemberJson>,
}

impl SfuRosterRequest {
    /// Construct a wire request from a zero-secret [`AuthorizedRoster`].
    #[must_use]
    pub fn from_roster(roster: &AuthorizedRoster) -> Self {
        Self {
            group_id: hex::encode(roster.group_id),
            epoch: roster.epoch,
            members: roster
                .members
                .iter()
                .map(AuthorizedMemberJson::from_member)
                .collect(),
        }
    }

    /// Validate and decode into an [`AuthorizedRoster`].
    pub fn to_roster(&self) -> Result<AuthorizedRoster, SfuServiceError> {
        let group_id =
            parse_hex32(&self.group_id).ok_or(SfuServiceError::BadRequest("invalid group_id"))?;
        let mut members = Vec::with_capacity(self.members.len());
        for m in &self.members {
            members.push(m.to_member()?);
        }
        Ok(AuthorizedRoster {
            group_id,
            epoch: self.epoch,
            members,
        })
    }
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/roster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuRosterResponse {
    pub room_id: String,
    pub epoch: u64,
    pub evicted: Vec<String>,
}

/// Track publication descriptor supplied during room join.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuTrackSpec {
    pub track_id: String,
    /// `"audio"` or `"video"`.
    pub kind: String,
    /// Optional 1-byte RTP header extension ID for AOM `DependencyDescriptor` routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dd_ext_id: Option<u8>,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuJoinRequest {
    /// Base64-encoded deterministic CBOR [`RoomAdmissionToken`].
    pub token_cbor_b64: String,
    /// Optional tracks to publish immediately upon admission.
    #[serde(default)]
    pub tracks: Vec<SfuTrackSpec>,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuJoinResponse {
    pub room_id: String,
    pub participant_id: String,
    pub leaf_index: u32,
    pub epoch: u64,
    pub participants: Vec<String>,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/leave`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLeaveRequest {
    pub participant_id: String,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/leave`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLeaveResponse {
    pub left: bool,
}

/// Simulcast/SVC layer description for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayerSpec {
    pub rid: String,
    pub bitrate_bps: f64,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayersRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_id: Option<String>,
    #[serde(default)]
    pub layers: Vec<SfuLayerSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscriber_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bwe_bps: Option<f64>,
}

/// Computed layer allocation entry returned by `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuAllocationJson {
    pub track_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    pub allocated_bps: f64,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayersResponse {
    pub updated: bool,
    pub allocations: Vec<SfuAllocationJson>,
}

/// Outcome of forwarding one SFrame-encrypted RTP packet through the SFU.
#[derive(Debug, Clone)]
pub struct SfuForwardResult {
    /// `(subscriber_participant_id, conn_id_if_ws, marshaled_rtp_bytes)`
    pub forwarded: Vec<(String, Option<u64>, Vec<u8>)>,
    /// Dominant active speaker participant ID if RFC 6464 `AudioLevelExtension` caused a change.
    pub dominant_speaker: Option<String>,
}

/// Errors produced by [`SfuService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuServiceError {
    BadRequest(&'static str),
    Unauthorized(String),
    NotFound(&'static str),
    Conflict(String),
    PayloadTooLarge(&'static str),
    TooManyRequests(&'static str),
}

impl From<SfuError> for SfuServiceError {
    fn from(err: SfuError) -> Self {
        match err {
            SfuError::RoomMismatch => Self::NotFound("unknown SFU room"),
            SfuError::StaleEpoch { got, min_epoch } => {
                Self::Conflict(format!("stale epoch {got} < {min_epoch}"))
            }
            SfuError::ResourceLimitExceeded { what, .. } => Self::TooManyRequests(what),
            SfuError::ForbiddenPayloadRewriter(codec) => Self::BadRequest(match codec {
                "Vp8" => "forbidden payload-mutating rewriter Vp8",
                "Vp9" => "forbidden payload-mutating rewriter Vp9",
                _ => "forbidden payload-mutating rewriter",
            }),
            other => Self::Unauthorized(other.to_string()),
        }
    }
}

/// Stateful zero-plaintext SFU service managing rooms, admissions, WS participant routing,
/// and SFrame-opaque RTP packet forwarding.
pub struct SfuService {
    manager: RtciChatSfuManager,
    /// `room_id -> (participant_id -> ws_conn_id)` for WS-connected participants.
    ws_participants: HashMap<[u8; 32], HashMap<String, u64>>,
    /// `room_id -> published track_ids` so joiners subscribe to peers' tracks.
    room_tracks: HashMap<[u8; 32], HashMap<String, String>>,
    /// `room_id -> participant_id -> track_ids` for cleanup on leave/evict.
    participant_tracks: HashMap<[u8; 32], HashMap<String, HashSet<String>>>,
}

impl Default for SfuService {
    fn default() -> Self {
        Self::new()
    }
}

impl SfuService {
    /// Create a new SFU service with default `rtci-sfu` [`RoomConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            manager: RtciChatSfuManager::new(RoomConfig::default()),
            ws_participants: HashMap::new(),
            room_tracks: HashMap::new(),
            participant_tracks: HashMap::new(),
        }
    }

    /// Borrow the underlying [`RtciChatSfuManager`].
    #[must_use]
    pub fn manager(&self) -> &RtciChatSfuManager {
        &self.manager
    }

    /// Create an SFU room or advance its authorized MLS roster to a newer epoch, immediately
    /// evicting any removed participants (`RCP-013-MUST-020`).
    ///
    /// Returns `(response, evicted_ws_conn_ids)` so the caller can notify evicted WS sockets.
    pub fn upsert_roster(
        &mut self,
        room_id: [u8; 32],
        req: SfuRosterRequest,
    ) -> Result<(SfuRosterResponse, Vec<(String, u64)>), SfuServiceError> {
        let roster = req.to_roster()?;
        let epoch = roster.epoch;
        let evicted = if let Some(policy) = self.manager.policy(&room_id) {
            if policy.group_id() != roster.group_id {
                return Err(SfuServiceError::Unauthorized("group_id mismatch".into()));
            }
            if roster.epoch == policy.epoch() {
                // Idempotent same-epoch roster push.
                Vec::new()
            } else {
                self.manager
                    .update_roster(&room_id, roster, Instant::now())?
            }
        } else {
            self.manager.create_room(room_id, roster);
            Vec::new()
        };

        let mut evicted_conns = Vec::new();
        for pid in &evicted {
            if let Some(conns) = self.ws_participants.get_mut(&room_id)
                && let Some(cid) = conns.remove(pid)
            {
                evicted_conns.push((pid.clone(), cid));
            }
            self.cleanup_participant_tracks(&room_id, pid);
        }

        Ok((
            SfuRosterResponse {
                room_id: hex::encode(room_id),
                epoch,
                evicted,
            },
            evicted_conns,
        ))
    }

    /// Verify a CBOR-encoded [`RoomAdmissionToken`], admit the participant, publish any
    /// requested SFrame-safe tracks, and cross-subscribe room participants.
    pub fn join(
        &mut self,
        room_id: [u8; 32],
        req: SfuJoinRequest,
        now_secs: u64,
        conn_id: Option<u64>,
    ) -> Result<SfuJoinResponse, SfuServiceError> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(req.token_cbor_b64.as_bytes())
            .map_err(|_| SfuServiceError::BadRequest("invalid base64 token"))?;
        if raw.len() > MAX_ADMISSION_TOKEN_BYTES {
            return Err(SfuServiceError::PayloadTooLarge(
                "admission token exceeds size limit",
            ));
        }
        let token = RoomAdmissionToken::from_cbor(&raw)?;
        let verified = self.manager.admit_participant(&room_id, &token, now_secs)?;

        if let Some(cid) = conn_id {
            self.ws_participants
                .entry(room_id)
                .or_default()
                .insert(verified.participant_id.clone(), cid);
        }

        // Publish requested tracks using strictly SFrame-safe rewriters (NEVER Vp8/Vp9).
        let mut new_track_ids = Vec::new();
        for spec in &req.tracks {
            if spec.track_id.is_empty() || spec.track_id.len() > 128 {
                return Err(SfuServiceError::BadRequest("invalid track_id"));
            }
            let published = match spec.kind.as_str() {
                "audio" => sframe_audio_track(&spec.track_id, &verified.participant_id),
                "video" => {
                    sframe_video_track(&spec.track_id, &verified.participant_id, spec.dd_ext_id)
                }
                _ => {
                    return Err(SfuServiceError::BadRequest(
                        "track kind must be audio|video",
                    ));
                }
            };
            self.manager.publish_track(&room_id, published)?;
            self.room_tracks
                .entry(room_id)
                .or_default()
                .insert(spec.track_id.clone(), verified.participant_id.clone());
            self.participant_tracks
                .entry(room_id)
                .or_default()
                .entry(verified.participant_id.clone())
                .or_default()
                .insert(spec.track_id.clone());
            new_track_ids.push(spec.track_id.clone());
        }

        // Subscribe the joining participant to all existing tracks from other participants.
        let existing_tracks: Vec<(String, String)> = self
            .room_tracks
            .get(&room_id)
            .map(|m| m.iter().map(|(t, p)| (t.clone(), p.clone())).collect())
            .unwrap_or_default();
        for (tid, owner) in &existing_tracks {
            if owner != &verified.participant_id {
                let _ = self.manager.subscribe(
                    &room_id,
                    &verified.participant_id,
                    tid,
                    TrackPriority::Normal,
                );
            }
        }

        // Subscribe other already-admitted participants to this participant's newly published tracks.
        let all_participants: Vec<String> = self
            .manager
            .policy(&room_id)
            .map(|p| p.admitted_participants().keys().cloned().collect())
            .unwrap_or_default();
        for other in &all_participants {
            if other != &verified.participant_id {
                for tid in &new_track_ids {
                    let _ = self
                        .manager
                        .subscribe(&room_id, other, tid, TrackPriority::Normal);
                }
            }
        }

        Ok(SfuJoinResponse {
            room_id: hex::encode(room_id),
            participant_id: verified.participant_id,
            leaf_index: verified.leaf_index,
            epoch: verified.epoch,
            participants: all_participants,
        })
    }

    /// Gracefully remove a participant from an SFU room.
    pub fn leave(&mut self, room_id: [u8; 32], participant_id: &str) -> bool {
        if let Some(conns) = self.ws_participants.get_mut(&room_id) {
            conns.remove(participant_id);
        }
        self.cleanup_participant_tracks(&room_id, participant_id);
        self.manager
            .leave_participant(&room_id, participant_id, Instant::now())
    }

    /// Update published track simulcast/SVC layer rates or subscriber BWE allocations.
    pub fn update_layers(
        &mut self,
        room_id: [u8; 32],
        req: SfuLayersRequest,
    ) -> Result<SfuLayersResponse, SfuServiceError> {
        if self.manager.policy(&room_id).is_none() {
            return Err(SfuServiceError::NotFound("unknown SFU room"));
        }
        let mut updated = false;
        if let Some(ref tid) = req.track_id {
            let layers = req
                .layers
                .into_iter()
                .map(|l| Layer {
                    rid: l.rid,
                    bitrate_bps: l.bitrate_bps,
                })
                .collect();
            updated = self.manager.set_track_layers(&room_id, tid, layers);
        }
        let mut allocations = Vec::new();
        if let (Some(sub_id), Some(bwe_bps)) = (req.subscriber_id.as_deref(), req.bwe_bps) {
            let allocs =
                self.manager
                    .update_subscriber_bwe(&room_id, sub_id, Instant::now(), bwe_bps);
            for a in allocs {
                allocations.push(SfuAllocationJson {
                    track_id: a.track_id,
                    rid: a.selected_rid,
                    allocated_bps: a.allocated_bps,
                });
            }
            updated = true;
        }
        Ok(SfuLayersResponse {
            updated,
            allocations,
        })
    }

    /// Forward an inbound SFrame-encrypted RTP packet through the SFU room without touching
    /// ciphertext bytes, returning marshaled packets for each eligible subscriber and any
    /// active-speaker change inferred from cleartext RFC 6464 `AudioLevelExtension`.
    pub fn ingest_rtp_bytes(
        &mut self,
        room_id: [u8; 32],
        track_id: &str,
        rid: &str,
        keyframe_start: bool,
        raw_rtp: &[u8],
    ) -> Result<SfuForwardResult, SfuServiceError> {
        if raw_rtp.len() > MAX_SFU_RTP_PACKET_BYTES {
            return Err(SfuServiceError::PayloadTooLarge("RTP packet too large"));
        }
        if self.manager.policy(&room_id).is_none() {
            return Err(SfuServiceError::NotFound("unknown SFU room"));
        }
        let mut slice = raw_rtp;
        let pkt = rtp::Packet::unmarshal(&mut slice)
            .map_err(|_| SfuServiceError::BadRequest("malformed RTP packet"))?;
        let orig_payload = pkt.payload.clone();

        let now = Instant::now();
        let (fwd, _) = self
            .manager
            .ingest_rtp(&room_id, now, track_id, rid, keyframe_start, &pkt);
        let events = self.manager.drain_events(&room_id);
        let dominant_speaker = events.into_iter().rev().find_map(|ev| match ev {
            RoomEvent::ActiveSpeakerChanged { change, .. } => change.dominant,
            _ => None,
        });

        let ws_map = self.ws_participants.get(&room_id);
        let mut out = Vec::with_capacity(fwd.len());
        for f in fwd {
            // Hard runtime invariant: SFU never mutates SFrame ciphertext payload bytes!
            debug_assert_eq!(f.packet.payload, orig_payload);
            let Ok(bytes) = f.packet.marshal() else {
                continue;
            };
            let conn = ws_map.and_then(|m| m.get(&f.subscriber_id).copied());
            out.push((f.subscriber_id, conn, Bytes::from(bytes).to_vec()));
        }

        Ok(SfuForwardResult {
            forwarded: out,
            dominant_speaker,
        })
    }

    /// Return `(participant_id, conn_id)` pairs for all WS participants in `room_id`.
    #[must_use]
    pub fn ws_connections_in_room(&self, room_id: &[u8; 32]) -> Vec<(String, u64)> {
        self.ws_participants
            .get(room_id)
            .map(|m| m.iter().map(|(p, &c)| (p.clone(), c)).collect())
            .unwrap_or_default()
    }

    /// Clean up any SFU rooms a disconnected WebSocket connection was participating in.
    pub fn disconnect_ws(&mut self, conn_id: u64) {
        let now = Instant::now();
        let mut to_leave: Vec<([u8; 32], String)> = Vec::new();
        for (room_id, map) in &self.ws_participants {
            for (pid, &cid) in map {
                if cid == conn_id {
                    to_leave.push((*room_id, pid.clone()));
                }
            }
        }
        for (room_id, pid) in to_leave {
            if let Some(map) = self.ws_participants.get_mut(&room_id) {
                map.remove(&pid);
            }
            self.cleanup_participant_tracks(&room_id, &pid);
            self.manager.leave_participant(&room_id, &pid, now);
        }
    }

    fn cleanup_participant_tracks(&mut self, room_id: &[u8; 32], participant_id: &str) {
        if let Some(by_p) = self.participant_tracks.get_mut(room_id)
            && let Some(tracks) = by_p.remove(participant_id)
            && let Some(rt) = self.room_tracks.get_mut(room_id)
        {
            for tid in tracks {
                rt.remove(&tid);
            }
        }
    }
}

/// Build the opt-in SFU HTTP router (`/v1/sfu/rooms/{room_id}/*`).
///
/// MUST only be merged when `RelayPolicy::sfu_enabled` is true.
pub fn sfu_router(sfu: Arc<Mutex<SfuService>>) -> Router {
    Router::new()
        .route(
            "/v1/sfu/rooms/{room_id}/roster",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuRosterRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_roster(sfu, room_id, body).await }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/join",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuJoinRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_join(sfu, room_id, body).await }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/leave",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuLeaveRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_leave(sfu, room_id, body).await }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/layers",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuLayersRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_layers(sfu, room_id, body).await }
                }
            }),
        )
}

async fn handle_sfu_roster(
    sfu: Arc<Mutex<SfuService>>,
    room_id_hex: String,
    body: SfuRosterRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let res = sfu.lock().await.upsert_roster(room_id, body);
    match res {
        Ok((resp, _)) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

async fn handle_sfu_join(
    sfu: Arc<Mutex<SfuService>>,
    room_id_hex: String,
    body: SfuJoinRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let now_secs = unix_now_secs();
    let res = sfu.lock().await.join(room_id, body, now_secs, None);
    match res {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

async fn handle_sfu_leave(
    sfu: Arc<Mutex<SfuService>>,
    room_id_hex: String,
    body: SfuLeaveRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let left = sfu.lock().await.leave(room_id, &body.participant_id);
    (StatusCode::OK, Json(SfuLeaveResponse { left })).into_response()
}

async fn handle_sfu_layers(
    sfu: Arc<Mutex<SfuService>>,
    room_id_hex: String,
    body: SfuLayersRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let res = sfu.lock().await.update_layers(room_id, body);
    match res {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

fn sfu_error_response(err: SfuServiceError) -> Response {
    let (status, code, message) = match err {
        SfuServiceError::BadRequest(msg) => {
            (StatusCode::BAD_REQUEST, "bad_request", msg.to_owned())
        }
        SfuServiceError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg),
        SfuServiceError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.to_owned()),
        SfuServiceError::Conflict(msg) => (StatusCode::CONFLICT, "epoch_conflict", msg),
        SfuServiceError::PayloadTooLarge(msg) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            msg.to_owned(),
        ),
        SfuServiceError::TooManyRequests(msg) => (
            StatusCode::TOO_MANY_REQUESTS,
            "resource_limit",
            msg.to_owned(),
        ),
    };
    (
        status,
        Json(serde_json::json!({ "code": code, "message": message })),
    )
        .into_response()
}

pub(crate) fn parse_hex32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
