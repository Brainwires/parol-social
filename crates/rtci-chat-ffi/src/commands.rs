//! JSON command parsing and dispatch onto [`rtci_chat_app::AppHandle`].

use rtci_chat_app::{
    AppHandle, BandwidthMode, TurnSettings, link_code_for_copying, pairing_code_text,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::parse_pq_policy;
use crate::dto::{FfiContactView, FfiSnapshot, FfiTransferInfo, video_change_str};
use crate::error::FfiError;

/// Internally tagged JSON command accepted by `rtci_chat_send_command_json`.
#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub(crate) enum FfiCommand {
    Snapshot,
    ListContacts,
    CreatePairingCode,
    PairWithCode {
        code: String,
    },
    CancelPairingCode,
    ConfirmSas {
        peer_id: String,
    },
    RejectSas {
        peer_id: String,
    },
    SendText {
        peer_id: String,
        text: String,
    },
    Messages {
        peer_id: String,
    },
    RenameContact {
        peer_id: String,
        name: String,
    },
    Connect {
        peer_id: String,
    },
    Disconnect {
        peer_id: String,
    },
    StartCall {
        peer_id: String,
        #[serde(default)]
        video: bool,
    },
    AcceptCall {
        call_id: String,
    },
    RejectCall {
        call_id: String,
    },
    HangupCall {
        call_id: String,
    },
    SetCallVideo {
        call_id: String,
        enabled: bool,
    },
    NetworkChanged,
    TurnSettings,
    SetTurnSettings {
        settings: Option<TurnSettings>,
    },
    SetBandwidthMode {
        mode: String,
    },
    SetPqPolicy {
        policy: String,
    },
    OfferFile {
        peer_id: String,
        path: String,
    },
    AcceptTransfer {
        transfer_id: String,
    },
    DeclineTransfer {
        transfer_id: String,
    },
    CancelTransfer {
        transfer_id: String,
    },
    Transfers {
        #[serde(default)]
        peer_id: Option<String>,
    },
    RotateAccount,
    StartDeviceLink,
    LinkDevice {
        code: String,
    },
    ConfirmLinkSas {
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        link_capable: bool,
    },
    CancelLink,
    SafetyNumber {
        peer_id: String,
    },
    CreateGroup {
        name: String,
        #[serde(default)]
        member_peer_ids: Vec<String>,
    },
    AddGroupMember {
        group_id: String,
        peer_id: String,
    },
    RemoveGroupMember {
        group_id: String,
        peer_id: String,
    },
    LeaveGroup {
        group_id: String,
    },
    SendGroupMessage {
        group_id: String,
        text: String,
    },
    GroupMessages {
        group_id: String,
    },
    Groups,
    RotateGroupKeys {
        group_id: String,
    },
    StartGroupCall {
        group_id: String,
        #[serde(default)]
        video: bool,
    },
    JoinGroupCall {
        group_id: String,
        call_id: String,
        #[serde(default)]
        video: bool,
    },
    LeaveGroupCall {
        call_id: String,
    },
    PollSealedMailbox,
    HasSealedBundle {
        peer_id: String,
    },
    Shutdown,
}

/// Outcome of executing an [`FfiCommand`].
pub(crate) struct CommandOutput {
    pub(crate) result_json: String,
    pub(crate) did_shutdown: bool,
}

pub(crate) async fn dispatch_command(
    app: &AppHandle,
    decoy_mode: bool,
    cmd: FfiCommand,
) -> Result<CommandOutput, FfiError> {
    let mut did_shutdown = false;
    let value: Value = match cmd {
        FfiCommand::Snapshot => {
            let snap = app.snapshot().await?;
            serde_json::to_value(FfiSnapshot::from_snapshot(snap, decoy_mode))
                .map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::ListContacts => {
            let snap = app.snapshot().await?;
            let contacts: Vec<FfiContactView> = snap
                .contacts
                .into_iter()
                .map(FfiContactView::from)
                .collect();
            serde_json::to_value(contacts).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::CreatePairingCode => {
            let code = app.create_pairing_code().await?;
            let copy_text = pairing_code_text(&code);
            json!({ "code": code, "copy_text": copy_text })
        }
        FfiCommand::PairWithCode { code } => {
            let contact = app.pair_with_code(&code).await?;
            serde_json::to_value(contact).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::CancelPairingCode => {
            app.cancel_pairing_code();
            json!({ "ok": true })
        }
        FfiCommand::ConfirmSas { peer_id } => {
            app.confirm_sas(&peer_id).await?;
            json!({ "ok": true })
        }
        FfiCommand::RejectSas { peer_id } => {
            app.reject_sas(&peer_id);
            json!({ "ok": true })
        }
        FfiCommand::SendText { peer_id, text } => {
            let msg = app.send_text(&peer_id, &text).await?;
            serde_json::to_value(msg).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::Messages { peer_id } => {
            let msgs = app.messages(&peer_id).await?;
            serde_json::to_value(msgs).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::RenameContact { peer_id, name } => {
            let contact = app.rename_contact(&peer_id, &name).await?;
            serde_json::to_value(contact).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::Connect { peer_id } => {
            app.connect(&peer_id);
            json!({ "ok": true })
        }
        FfiCommand::Disconnect { peer_id } => {
            app.disconnect(&peer_id);
            json!({ "ok": true })
        }
        FfiCommand::StartCall { peer_id, video } => {
            let info = app.start_call(&peer_id, video).await?;
            serde_json::to_value(info).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::AcceptCall { call_id } => {
            let info = app.accept_call(&call_id).await?;
            serde_json::to_value(info).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::RejectCall { call_id } => {
            app.reject_call(&call_id);
            json!({ "ok": true })
        }
        FfiCommand::HangupCall { call_id } => {
            app.hangup(&call_id);
            json!({ "ok": true })
        }
        FfiCommand::SetCallVideo { call_id, enabled } => {
            let change = app.set_call_video(&call_id, enabled).await?;
            json!({ "change": video_change_str(change) })
        }
        FfiCommand::NetworkChanged => {
            app.network_changed();
            json!({ "ok": true })
        }
        FfiCommand::TurnSettings => {
            let settings = app.turn_settings().await?;
            serde_json::to_value(settings).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::SetTurnSettings { settings } => {
            match settings {
                Some(s) => app.set_turn_settings(s).await?,
                None => app.clear_turn_settings().await?,
            }
            json!({ "ok": true })
        }
        FfiCommand::SetBandwidthMode { mode } => {
            let parsed = parse_bandwidth_mode(&mode)?;
            let warning = app.set_bandwidth_mode(parsed).await?;
            json!({ "warning": warning })
        }
        FfiCommand::SetPqPolicy { policy } => {
            let parsed = parse_pq_policy(&policy)?;
            app.set_pq_policy(parsed).await?;
            json!({ "ok": true })
        }
        FfiCommand::OfferFile { peer_id, path } => {
            let info = app.offer_file(&peer_id, path).await?;
            serde_json::to_value(FfiTransferInfo::from(info))
                .map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::AcceptTransfer { transfer_id } => {
            let info = app.accept_transfer(&transfer_id).await?;
            serde_json::to_value(FfiTransferInfo::from(info))
                .map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::DeclineTransfer { transfer_id } => {
            let info = app.decline_transfer(&transfer_id).await?;
            serde_json::to_value(FfiTransferInfo::from(info))
                .map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::CancelTransfer { transfer_id } => {
            let info = app.cancel_transfer(&transfer_id).await?;
            serde_json::to_value(FfiTransferInfo::from(info))
                .map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::Transfers { peer_id } => {
            let infos = app.transfers(peer_id.as_deref()).await?;
            let dtos: Vec<FfiTransferInfo> = infos.into_iter().map(FfiTransferInfo::from).collect();
            serde_json::to_value(dtos).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::RotateAccount => {
            let peer_id = app.rotate_account().await?;
            json!({ "peer_id": peer_id })
        }
        FfiCommand::StartDeviceLink => {
            let code = app.start_device_link().await?;
            let copy_text = link_code_for_copying(&code);
            json!({ "code": code, "copy_text": copy_text })
        }
        FfiCommand::LinkDevice { code } => {
            app.link_device(&code).await?;
            json!({ "ok": true })
        }
        FfiCommand::ConfirmLinkSas {
            label,
            link_capable,
        } => {
            app.confirm_link_sas(label, link_capable).await?;
            json!({ "ok": true })
        }
        FfiCommand::CancelLink => {
            app.cancel_link();
            json!({ "ok": true })
        }
        FfiCommand::SafetyNumber { peer_id } => {
            let number = app.safety_number(&peer_id);
            json!({ "safety_number": number })
        }
        FfiCommand::CreateGroup {
            name,
            member_peer_ids,
        } => {
            let group = app.create_group(&name, &member_peer_ids).await?;
            serde_json::to_value(group).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::AddGroupMember { group_id, peer_id } => {
            let group = app.add_group_member(&group_id, &peer_id).await?;
            serde_json::to_value(group).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::RemoveGroupMember { group_id, peer_id } => {
            let group = app.remove_group_member(&group_id, &peer_id).await?;
            serde_json::to_value(group).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::LeaveGroup { group_id } => {
            app.leave_group(&group_id).await?;
            json!({ "ok": true })
        }
        FfiCommand::SendGroupMessage { group_id, text } => {
            let msg = app.send_group_message(&group_id, &text).await?;
            serde_json::to_value(msg).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::GroupMessages { group_id } => {
            let msgs = app.group_messages(&group_id).await?;
            serde_json::to_value(msgs).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::Groups => {
            let groups = app.groups().await?;
            serde_json::to_value(groups).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::RotateGroupKeys { group_id } => {
            let group = app.rotate_group_keys(&group_id).await?;
            serde_json::to_value(group).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::StartGroupCall { group_id, video } => {
            let info = app.start_group_call(&group_id, video).await?;
            serde_json::to_value(info).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::JoinGroupCall {
            group_id,
            call_id,
            video,
        } => {
            let info = app.join_group_call(&group_id, &call_id, video).await?;
            serde_json::to_value(info).map_err(|e| FfiError::Runtime(e.to_string()))?
        }
        FfiCommand::LeaveGroupCall { call_id } => {
            app.leave_group_call(&call_id).await?;
            json!({ "ok": true })
        }
        FfiCommand::PollSealedMailbox => {
            app.poll_sealed_mailbox().await?;
            json!({ "ok": true })
        }
        FfiCommand::HasSealedBundle { peer_id } => {
            let ready = app.has_sealed_bundle(&peer_id).await?;
            json!({ "ready": ready })
        }
        FfiCommand::Shutdown => {
            app.shutdown().await;
            did_shutdown = true;
            json!({ "ok": true })
        }
    };

    let result_json =
        serde_json::to_string(&value).map_err(|e| FfiError::Runtime(e.to_string()))?;
    Ok(CommandOutput {
        result_json,
        did_shutdown,
    })
}

fn parse_bandwidth_mode(s: &str) -> Result<BandwidthMode, FfiError> {
    match s.to_ascii_lowercase().as_str() {
        "low" => Ok(BandwidthMode::Low),
        "normal" => Ok(BandwidthMode::Normal),
        "high" => Ok(BandwidthMode::High),
        other => Err(FfiError::InvalidJson(format!(
            "unsupported bandwidth mode {other:?}; expected \"low\", \"normal\", or \"high\""
        ))),
    }
}
