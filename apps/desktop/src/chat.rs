//! Desktop UI v0 (M1, first slice): contact list, pairing, 1:1 chat and the direct-path
//! status of each contact, over `rtci-chat-app`.
//!
//! One process: GPUI's foreground executor owns the views; a tokio runtime on worker
//! threads owns `rtci-chat-app` (relay socket, WebRTC connections, crypto, storage). The
//! bridge is the app's command handle (down) and its event channel (up); both are plain
//! channels, so the GPUI side awaits them without a tokio context. No protocol logic lives
//! here.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use gpui::{
    App, Bounds, ClipboardItem, Context, Entity, ExternalPaths, FontWeight, IntoElement,
    PathPromptOptions, Render, SharedString, Window, WindowBounds, WindowOptions, div, prelude::*,
    px, rgb, size,
};
use gpui_component::Root;
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::checkbox::Checkbox;
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::progress::Progress;
use rtci_chat_app::KeyStorage;
use rtci_chat_app::{
    AppConfig, AppEvent, AppHandle, CallEnd, CallInfo, CallMedia, CallState, ChatMessage, Contact,
    DeliveryState, DeviceView, Direction, EphemeralPreset, GroupCallInfo, GroupCallState,
    GroupMessage, GroupView, LINK_DEVICE_WARNING, PathRoute, PathState, Reaction, RelayState,
    TransferInfo, link_code_for_copying, pairing_code_text,
};

use crate::call::{CallSession, DeviceLists, MediaOptions};
use crate::devices;
use crate::settings::SettingsView;
use crate::transfer::{self, Action, TimelineItem};
use crate::ui::VideoView;
use tokio::sync::mpsc::UnboundedReceiver;

/// The public relay. Signaling only: no message, file or call traffic passes through it.
pub const DEFAULT_RELAY: &str = "wss://rtci.chat/ws";

pub struct Options {
    pub relay_url: String,
    pub data_dir: PathBuf,
    /// Where the key of the encrypted store is kept: the OS keychain unless
    /// `--key-storage file` asks for the (weaker) key file in the data directory.
    pub key_storage: KeyStorage,
}

/// `rtci-chat-desktop [--relay wss://host/ws] [--data-dir DIR] [--key-storage keychain|file]`
pub fn parse_args(raw: &[String]) -> anyhow::Result<Options> {
    let mut opts = Options {
        relay_url: DEFAULT_RELAY.to_owned(),
        data_dir: default_data_dir(),
        key_storage: KeyStorage::Keychain,
    };
    let mut it = raw.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().with_context(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--relay" => opts.relay_url = value()?.clone(),
            "--data-dir" => opts.data_dir = PathBuf::from(value()?),
            "--key-storage" => {
                opts.key_storage = match value()?.as_str() {
                    "keychain" => KeyStorage::Keychain,
                    "file" => KeyStorage::File,
                    other => bail!("--key-storage is keychain or file, not {other}"),
                }
            }
            "-h" | "--help" => {
                println!(
                    "rtci-chat-desktop [--relay wss://host/ws] [--data-dir DIR] \
                     [--key-storage keychain|file]\n\
                     rtci-chat-desktop --spike [spike flags]   (the M0 video spike)"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(opts)
}

/// Where the identity and state live: the platform's per-user data directory.
pub fn default_data_dir() -> PathBuf {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(target_os = "macos") {
        if let Some(home) = env("HOME") {
            return home.join("Library/Application Support/RTCI Chat");
        }
    } else if cfg!(target_os = "windows") {
        if let Some(appdata) = env("APPDATA") {
            return appdata.join("RTCI Chat");
        }
    } else if let Some(xdg) = env("XDG_DATA_HOME") {
        return xdg.join("rtci-chat");
    } else if let Some(home) = env("HOME") {
        return home.join(".local/share/rtci-chat");
    }
    PathBuf::from("rtci-chat-data")
}

/// The line under a contact's name in the chat header. `route` is how a `Direct` path runs,
/// once the connection has reported its candidate pair: the words say when it goes through a
/// TURN server instead of between the devices.
pub fn path_text(path: PathState, route: Option<PathRoute>, name: &str, queued: usize) -> String {
    let waiting = match queued {
        0 => String::new(),
        1 => " (1 message waiting)".to_owned(),
        n => format!(" ({n} messages waiting)"),
    };
    match path {
        PathState::Direct => match route {
            Some(PathRoute::OwnTurn) => {
                "Connected through your TURN server, end-to-end encrypted and verified".to_owned()
            }
            Some(PathRoute::PeerTurn) => {
                "Connected through their TURN server, end-to-end encrypted and verified".to_owned()
            }
            Some(PathRoute::Direct) | None => {
                "Direct connection, end-to-end encrypted and verified".to_owned()
            }
        },
        PathState::Connecting => format!("Connecting to {name}…{waiting}"),
        PathState::Offline => format!("Waiting for {name} to come online{waiting}"),
        PathState::Unknown => format!("Not connected{waiting}"),
        PathState::NoDirectPath => format!(
            "No direct path to {name}. Either side can add a TURN server in Settings.{waiting}"
        ),
        PathState::BindingFailed => format!(
            "The direct connection to {name} failed its end-to-end check; something between \
             you (such as the relay) may be interfering. Retrying.{waiting}"
        ),
    }
}

/// The safety number in two lines of three groups, as it is read aloud.
pub fn safety_lines(number: &str) -> (String, String) {
    let groups: Vec<&str> = number.split(' ').collect();
    let mid = groups.len().div_ceil(2);
    (groups[..mid].join(" "), groups[mid..].join(" "))
}

/// The call panel's line.
pub fn call_status_text(call: &CallInfo, name: &str) -> String {
    let kind = if call.video { "video call" } else { "call" };
    match &call.state {
        CallState::Outgoing => format!("Calling {name} ({kind})…"),
        CallState::Incoming => format!("{name} is calling you ({kind})"),
        CallState::Connecting => format!("Connecting the {kind} with {name}…"),
        CallState::Active => format!("In a {kind} with {name}, end-to-end encrypted"),
        CallState::Ended(why) => call_end_text(why, name),
    }
}

/// Whether the call panel has a camera button: a call with video has one, and an audio call
/// has one when the contact's app can add video to it.
pub fn camera_button(session_has_video: bool, call: &CallInfo) -> bool {
    session_has_video || call.video || (call.renegotiable && call.state == CallState::Active)
}

/// (microphone muted, camera off) of a running call.
fn muted_or_off(session: &CallSession) -> (bool, bool) {
    (
        session.muted(),
        session.has_video() && !session.camera_enabled(),
    )
}

/// The call panel's device line: what is captured and played, and what is muted.
pub fn media_status_text(
    status: &crate::call::MediaStatus,
    (muted, camera_off): (bool, bool),
) -> String {
    let mut parts = Vec::new();
    let or = |s: &str| {
        if s.is_empty() {
            "starting…".to_owned()
        } else {
            s.to_owned()
        }
    };
    if !status.camera.is_empty() || camera_off {
        let camera = if camera_off {
            "off".to_owned()
        } else {
            or(&status.camera)
        };
        parts.push(format!("Camera: {camera}"));
    }
    let mic = or(&status.microphone);
    parts.push(if muted {
        format!("Microphone: {mic} (muted)")
    } else {
        format!("Microphone: {mic}")
    });
    parts.push(format!("Speaker: {}", or(&status.speaker)));
    parts.join("  ·  ")
}

/// Why a call ended, for the notice line.
pub fn call_end_text(why: &CallEnd, name: &str) -> String {
    match why {
        CallEnd::HungUp => "Call ended.".to_owned(),
        CallEnd::RemoteHungUp => format!("{name} ended the call."),
        CallEnd::Declined => "You declined the call.".to_owned(),
        CallEnd::Rejected => format!("{name} declined the call (or is busy)."),
        CallEnd::NoAnswer => format!("No answer from {name}."),
        CallEnd::Failed(e) => format!("The call failed: {e}"),
        // RCP-014 §10; the device's name is shown by phase 4d.
        CallEnd::AnsweredElsewhere { .. } => "Answered on another device.".to_owned(),
    }
}

/// A short badge for the contact list.
pub fn path_badge(path: PathState) -> (&'static str, u32) {
    match path {
        PathState::Direct => ("direct", 0x3fb950),
        PathState::Connecting => ("connecting", 0xd29922),
        PathState::Offline => ("offline", 0x8b949e),
        PathState::Unknown => ("", 0x8b949e),
        PathState::NoDirectPath => ("no path", 0xf85149),
        PathState::BindingFailed => ("check failed", 0xf85149),
    }
}

pub fn relay_text(relay: &RelayState) -> String {
    match relay {
        RelayState::Connecting => "Relay: connecting…".to_owned(),
        RelayState::Registered { profile } => format!("Relay: online ({profile})"),
        RelayState::Disconnected { reason } => format!("Relay: offline ({reason})"),
    }
}

/// A QR code as rows of runs (dark?, length in modules), quiet zone included. Runs keep the
/// element count small.
pub struct QrRows {
    pub rows: Vec<Vec<(bool, usize)>>,
    pub width: usize,
}

pub fn qr_rows(data: &str) -> Option<QrRows> {
    // Error correction level M (RCP-003-MUST-008), from the core.
    let code = rtci_chat_app::qr::pairing_qr(data)?;
    let w = code.width;
    const QUIET: usize = 4;
    let full = w + 2 * QUIET;
    let mut rows = Vec::with_capacity(full);
    for _ in 0..QUIET {
        rows.push(vec![(false, full)]);
    }
    for y in 0..w {
        let mut runs: Vec<(bool, usize)> = vec![(false, QUIET)];
        for x in 0..w {
            let dark = code.is_dark(y, x);
            match runs.last_mut() {
                Some((d, n)) if *d == dark => *n += 1,
                _ => runs.push((dark, 1)),
            }
        }
        match runs.last_mut() {
            Some((false, n)) => *n += QUIET,
            _ => runs.push((false, QUIET)),
        }
        rows.push(runs);
    }
    for _ in 0..QUIET {
        rows.push(vec![(false, full)]);
    }
    Some(QrRows { rows, width: full })
}

enum Pane {
    Welcome,
    Pair,
    Chat,
    NewGroup,
    Group,
    Devices,
    Settings,
}

/// The call the window shows (one at a time).
struct UiCall {
    info: CallInfo,
    /// One line of words while the connection is weak.
    quality: Option<String>,
    session: Option<CallSession>,
    video: Option<Entity<VideoView>>,
    /// What we send (video calls).
    self_view: Option<Entity<VideoView>>,
    /// The device menus are open.
    show_devices: bool,
}

/// Which kind of device a menu row selects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceKind {
    Camera,
    Microphone,
    Speaker,
}

struct ContactRow {
    contact: Contact,
    path: PathState,
    /// How a `Direct` path runs (through a TURN server or not), once reported.
    route: Option<PathRoute>,
    /// A session with one of the contact's devices is classical, not post-quantum
    /// (RCP-002-MUST-060, SHOULD-015): the conversation says so.
    classical: bool,
    /// The contact's linked devices (RCP-014 §5.2).
    devices: Vec<DeviceView>,
    /// Signal-style device-change or conflict notice shown in the conversation banner.
    device_notice: Option<String>,
    /// Whether the contact's device lists forked with no common device (RCP-014-MUST-094).
    devices_in_conflict: bool,
    /// Per-conversation disappearing-messages timer in seconds (`None` = off).
    ephemeral_secs: Option<u32>,
}

/// Quick-reaction emojis offered in the message reaction picker.
const QUICK_REACTIONS: &[&str] = &["👍", "❤️", "😂", "😮", "😢", "🔥"];

/// Compact label for the disappearing-messages button in the chat header.
pub fn timer_button_label(secs: Option<u32>) -> String {
    match EphemeralPreset::from_secs(secs) {
        Ok(EphemeralPreset::Off) | Err(_) => "Timer: Off".to_owned(),
        Ok(preset) => format!("Timer: {}", preset.label()),
    }
}

/// Truncated single-line preview of a message for reply quotes.
pub fn reply_snippet(text: &str) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.chars().count() <= 60 {
        line.to_owned()
    } else {
        let mut s: String = line.chars().take(59).collect();
        s.push('…');
        s
    }
}

/// Aggregated reaction chips for a message: `(emoji, count, reacted_by_me)`.
pub fn aggregate_reactions(
    reactions: &[Reaction],
    message_id: &str,
    my_peer_id: &str,
) -> Vec<(String, usize, bool)> {
    let mut out: Vec<(String, usize, bool)> = Vec::new();
    for r in reactions.iter().filter(|r| r.message_id == message_id) {
        if let Some(entry) = out.iter_mut().find(|(e, _, _)| e == &r.emoji) {
            entry.1 += 1;
            if r.sender_peer_id == my_peer_id {
                entry.2 = true;
            }
        } else {
            out.push((r.emoji.clone(), 1, r.sender_peer_id == my_peer_id));
        }
    }
    out
}

/// The marker on a conversation whose session is classical (RCP-002-SHOULD-015).
const CLASSICAL_SESSION_TEXT: &str = "This conversation is not post-quantum protected.";

/// How long a pairing code is shown (the core's default pairing window).
const PAIRING_CODE_MINUTES: u64 = 10;

/// The Short Authentication String of a pairing, for the user to compare (RCP-003 §5.5).
struct SasPrompt {
    peer_id: String,
    digits: String,
    emoji: String,
    /// The user confirmed; the contact's confirmation is awaited.
    confirmed: bool,
}

/// The Short Authentication String of a device-link exchange (RCP-014 §6.4).
struct LinkSasPrompt {
    digits: String,
    emoji: String,
    confirmed: bool,
    /// True when this device scanned the new device's code (linker role).
    is_linker: bool,
}

/// A file being read for its hash before `offer_file` returns.
struct Preparing {
    token: u64,
    peer: String,
    path: PathBuf,
}

pub struct ChatView {
    app: AppHandle,
    relay: RelayState,
    contacts: Vec<ContactRow>,
    selected: Option<String>,
    messages: HashMap<String, Vec<ChatMessage>>,
    /// Emoji reactions grouped by conversation `peer_id`.
    reactions: HashMap<String, Vec<Reaction>>,
    /// Active reply target `(peer_id, wire_id, snippet)`.
    reply_to: Option<(String, String, String)>,
    /// Message `wire_id` whose quick-reaction picker is currently open.
    reacting_to: Option<String>,
    /// Whether the disappearing-timer preset bar is expanded in the chat header.
    show_timer_picker: bool,
    /// Each conversation's file transfers, oldest first (`transfer.rs`).
    transfers: HashMap<String, Vec<TransferInfo>>,
    /// Files being prepared for an offer, in the order they were picked.
    preparing: Vec<Preparing>,
    next_token: u64,
    pane: Pane,
    pairing_code: Option<String>,
    qr: Option<QrRows>,
    /// When the code on display expires (RCP-003-SHOULD-001).
    pairing_expires: Option<std::time::Instant>,
    /// A pairing waiting for the user to compare its Short Authentication String.
    sas: Option<SasPrompt>,
    /// Own account's linked devices (RCP-014 §3.3).
    own_devices: Vec<DeviceView>,
    /// Own account's device lists forked: `(on_every_branch, needs_user)` (RCP-014 §5.6).
    own_devices_forked: Option<(bool, bool)>,
    /// This device was remotely unlinked from its account (RCP-014-MUST-049).
    own_device_removed: bool,
    /// Current `rclink:` code shown while linking this device to an existing account.
    link_code: Option<String>,
    link_qr: Option<QrRows>,
    /// Active device-link SAS confirmation prompt (RCP-014 §6.4).
    link_sas: Option<LinkSasPrompt>,
    /// Whether the current link exchange was started in the linker role.
    link_role_is_linker: bool,
    /// Input for pasting a new device's `rclink:` code (linker role).
    link_code_input: Entity<InputState>,
    /// Optional human-readable label for a newly linked device (linker role).
    link_label_input: Entity<InputState>,
    /// Whether the newly linked device should receive the account key (default: false).
    link_capable_new: bool,
    notice: Option<String>,
    code_input: Entity<InputState>,
    composer: Entity<InputState>,
    name_input: Entity<InputState>,
    /// The chat header shows the safety number (RCP-002 §10).
    show_safety: bool,
    /// Where call media tasks run.
    runtime: tokio::runtime::Handle,
    call: Option<UiCall>,
    /// The settings pane (`settings.rs`).
    settings: Entity<SettingsView>,
    /// The devices calls use (the choice outlives a call; `None` is the system default).
    call_media: MediaOptions,
    /// The devices to choose from, once the menus were opened.
    call_devices: Option<DeviceLists>,
    /// Active RFC 9420 MLS groups (RCP-012).
    groups: Vec<GroupView>,
    selected_group: Option<String>,
    group_messages: HashMap<String, Vec<GroupMessage>>,
    group_fork_epoch: HashMap<String, u64>,
    group_name_input: Entity<InputState>,
    group_composer: Entity<InputState>,
    group_add_peer_input: Entity<InputState>,
    new_group_members: BTreeSet<String>,
    show_group_members: bool,
    /// Active RCP-013 SFrame + SFU group calls keyed by `group_id`.
    active_group_calls: HashMap<String, GroupCallInfo>,
    /// Last reported active speaker (`call_id -> peer_id`) from RFC 6464 audio level.
    group_call_speaker: HashMap<String, String>,
}

impl ChatView {
    fn new(
        app: AppHandle,
        mut events: UnboundedReceiver<AppEvent>,
        runtime: tokio::runtime::Handle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let code_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Paste your contact's code"));
        let composer = cx.new(|cx| InputState::new(window, cx).placeholder("Message"));
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Contact name"));
        let link_code_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Paste rclink: code"));
        let link_label_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Optional device label (e.g. Laptop)")
        });
        let group_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Group name"));
        let group_composer = cx.new(|cx| InputState::new(window, cx).placeholder("Message group"));
        let group_add_peer_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Member PeerId (hex)"));
        cx.subscribe_in(
            &group_composer,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    this.send_group_message(window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(&composer, window, |this, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.send(window, cx);
            }
        })
        .detach();
        cx.subscribe_in(
            &code_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    this.pair(window, cx);
                }
            },
        )
        .detach();
        cx.subscribe_in(
            &name_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    this.rename(window, cx);
                }
            },
        )
        .detach();

        let settings = cx.new(|cx| SettingsView::new(app.clone(), window, cx));

        // Events up from the core.
        cx.spawn(async move |this, cx| {
            while let Some(ev) = events.recv().await {
                if this.update(cx, |view, cx| view.on_event(ev, cx)).is_err() {
                    break;
                }
            }
        })
        .detach();

        // Initial state.
        let app2 = app.clone();
        cx.spawn(async move |this, cx| {
            let Ok(snapshot) = app2.snapshot().await else {
                return;
            };
            let mut loaded = HashMap::new();
            let mut loaded_reactions = HashMap::new();
            for c in &snapshot.contacts {
                if let Ok(list) = app2.messages(&c.contact.peer_id).await {
                    loaded.insert(c.contact.peer_id.clone(), list);
                }
                if let Ok(list) = app2.reactions(&c.contact.peer_id).await {
                    loaded_reactions.insert(c.contact.peer_id.clone(), list);
                }
            }
            let mut files: HashMap<String, Vec<TransferInfo>> = HashMap::new();
            for t in app2.transfers(None).await.unwrap_or_default() {
                files.entry(t.peer_id.clone()).or_default().push(t);
            }
            let mut loaded_group_msgs = HashMap::new();
            for g in &snapshot.groups {
                if let Ok(list) = app2.group_messages(&g.group_id).await {
                    loaded_group_msgs.insert(g.group_id.clone(), list);
                }
            }
            let _ = this.update(cx, |view, cx| {
                view.relay = snapshot.relay;
                view.own_devices = snapshot.devices;
                view.groups = snapshot.groups;
                view.group_messages = loaded_group_msgs;
                view.contacts = snapshot
                    .contacts
                    .into_iter()
                    .map(|c| ContactRow {
                        classical: c.classical_session,
                        contact: c.contact,
                        path: c.path,
                        route: c.route,
                        devices: c.devices,
                        device_notice: None,
                        devices_in_conflict: false,
                        ephemeral_secs: c.ephemeral_secs,
                    })
                    .collect();
                view.messages = loaded;
                view.reactions = loaded_reactions;
                for (peer, list) in files {
                    transfer::merge_loaded(view.transfers.entry(peer).or_default(), list);
                }
                cx.notify();
            });
        })
        .detach();

        ChatView {
            app,
            relay: RelayState::Connecting,
            contacts: Vec::new(),
            selected: None,
            messages: HashMap::new(),
            reactions: HashMap::new(),
            reply_to: None,
            reacting_to: None,
            show_timer_picker: false,
            transfers: HashMap::new(),
            preparing: Vec::new(),
            next_token: 0,
            pane: Pane::Welcome,
            pairing_code: None,
            qr: None,
            pairing_expires: None,
            sas: None,
            own_devices: Vec::new(),
            own_devices_forked: None,
            own_device_removed: false,
            link_code: None,
            link_qr: None,
            link_sas: None,
            link_role_is_linker: false,
            link_code_input,
            link_label_input,
            link_capable_new: false,
            notice: None,
            show_safety: false,
            runtime,
            call: None,
            settings,
            call_media: MediaOptions {
                synthetic: crate::call::synthetic_from_env(),
                ..Default::default()
            },
            call_devices: None,
            code_input,
            composer,
            name_input,
            groups: Vec::new(),
            selected_group: None,
            group_messages: HashMap::new(),
            group_fork_epoch: HashMap::new(),
            group_name_input,
            group_composer,
            group_add_peer_input,
            new_group_members: BTreeSet::new(),
            show_group_members: false,
            active_group_calls: HashMap::new(),
            group_call_speaker: HashMap::new(),
        }
    }

    fn on_event(&mut self, ev: AppEvent, cx: &mut Context<Self>) {
        match ev {
            AppEvent::Relay(r) => self.relay = r,
            AppEvent::ContactAdded(c) | AppEvent::ContactUpdated(c) => {
                match self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == c.peer_id)
                {
                    Some(row) => row.contact = c,
                    None => {
                        let peer = c.peer_id.clone();
                        self.contacts.push(ContactRow {
                            contact: c,
                            path: PathState::Unknown,
                            route: None,
                            classical: false,
                            devices: Vec::new(),
                            device_notice: None,
                            devices_in_conflict: false,
                            ephemeral_secs: None,
                        });
                        // A contact who just scanned our code: open the chat.
                        if matches!(self.pane, Pane::Pair) {
                            self.selected = Some(peer);
                            self.pane = Pane::Chat;
                        }
                    }
                }
            }
            AppEvent::PathRoute { peer_id, route } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.route = route;
                }
                cx.notify();
            }
            AppEvent::Path { peer_id, state } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.path = state;
                    if state != PathState::Direct {
                        row.route = None;
                    }
                }
                // A new connection may come with a new session (RCP-002-SHOULD-014 replaces a
                // classical one when the device's bundle turned post-quantum).
                self.refresh_session_kinds(cx);
            }
            AppEvent::Call(info) => {
                self.on_call(info);
                self.sync_call_video(cx);
            }
            AppEvent::CallQuality { call_id, quality } => {
                if let Some(call) = self.call.as_mut().filter(|c| c.info.call_id == call_id) {
                    call.quality = quality.summary();
                }
            }
            AppEvent::Message(m) => {
                let list = self.messages.entry(m.peer_id.clone()).or_default();
                if !list.iter().any(|x| x.id == m.id) {
                    list.push(m);
                }
            }
            AppEvent::MessageState { peer_id, id, state } => {
                if let Some(m) = self
                    .messages
                    .get_mut(&peer_id)
                    .and_then(|l| l.iter_mut().find(|m| m.id == id))
                {
                    m.state = state;
                }
            }
            AppEvent::ReactionUpdated {
                peer_id,
                message_id,
                sender_peer_id,
                emoji,
                remove,
                timestamp_ms,
            } => {
                let list = self.reactions.entry(peer_id).or_default();
                list.retain(|r| {
                    !(r.message_id == message_id
                        && r.sender_peer_id == sender_peer_id
                        && r.emoji == emoji)
                });
                if !remove {
                    list.push(Reaction {
                        message_id,
                        sender_peer_id,
                        emoji,
                        timestamp_ms,
                    });
                }
            }
            AppEvent::EphemeralTimerChanged {
                peer_id,
                expires_in_secs,
            } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.ephemeral_secs = expires_in_secs;
                }
            }
            AppEvent::MessagesExpired {
                peer_id,
                message_ids,
            } => {
                let mut expired_wires = Vec::new();
                if let Some(list) = self.messages.get_mut(&peer_id) {
                    list.retain(|m| {
                        let gone = message_ids.contains(&m.id);
                        if gone && let Some(wid) = &m.wire_id {
                            expired_wires.push(wid.clone());
                        }
                        !gone
                    });
                }
                if !expired_wires.is_empty()
                    && let Some(rlist) = self.reactions.get_mut(&peer_id)
                {
                    rlist.retain(|r| !expired_wires.contains(&r.message_id));
                }
            }
            AppEvent::Notice(n) => self.notice = Some(n),
            // RCP-003-MUST-009 / -MUST-048: the code and its QR code leave the display as
            // soon as a contact used it, it expired or it was cancelled.
            AppEvent::PairingCodeClosed => self.clear_pairing_code(),
            AppEvent::ContactRemoved { peer_id } => {
                self.contacts.retain(|r| r.contact.peer_id != peer_id);
                if self.selected.as_deref() == Some(peer_id.as_str()) {
                    self.selected = None;
                    self.pane = Pane::Welcome;
                }
            }
            // RCP-003-MUST-026: show the SAS.
            AppEvent::SasVerification {
                peer_id,
                digits,
                emoji,
            } => {
                self.sas = Some(SasPrompt {
                    peer_id,
                    digits,
                    emoji,
                    confirmed: false,
                })
            }
            AppEvent::PairingComplete {
                peer_id,
                sas_verified,
            } => {
                if self.sas.as_ref().is_some_and(|s| s.peer_id == peer_id) {
                    self.sas = None;
                }
                self.refresh_session_kinds(cx);
                if sas_verified {
                    self.notice = Some("Verification code confirmed on both devices.".into());
                }
            }
            AppEvent::PairingFailed { peer_id, .. } => {
                if self.sas.as_ref().is_some_and(|s| s.peer_id == peer_id) {
                    self.sas = None;
                }
                // The kinds of the sessions that remain (SHOULD-014 may have replaced one).
                self.refresh_session_kinds(cx);
            }
            // RCP-002-MUST-060 / SHOULD-015: a classical session was established with one of
            // the contact's devices (`pq_policy` allowed); the conversation shows it.
            AppEvent::ClassicalSession { peer_id, device_id } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.classical = true;
                }
                tracing::info!(peer = %rtci_chat_app::short_id(&peer_id), device = ?device_id, "classical session");
            }
            // RCP-002-MUST-060 (`pq_policy` required) or MUST-061: no session was made with a
            // device that offers no post-quantum key. A pairing that ran into it fails: its
            // SAS goes, as for PairingFailed, and the user is told why.
            AppEvent::NoPostQuantumKey { peer_id, device_id } => {
                if self.sas.as_ref().is_some_and(|s| s.peer_id == peer_id) {
                    self.sas = None;
                }
                let name = self
                    .contacts
                    .iter()
                    .find(|r| r.contact.peer_id == peer_id)
                    .map(|r| r.contact.name.clone())
                    .unwrap_or_else(|| rtci_chat_app::short_id(&peer_id));
                self.notice = Some(match device_id {
                    Some(_) => format!(
                        "No secure session with a device of {name}: it offers no post-quantum key, and this app requires one."
                    ),
                    None => format!(
                        "Pairing with {name} failed: their app offers no post-quantum key, and this app requires one."
                    ),
                });
            }
            AppEvent::Transfer(t) => self.on_transfer(t),
            // Phase 4d: Multi-Device (RCP-014) events wired to live state & UI.
            AppEvent::OwnDevices { devices, .. } => {
                self.own_devices = devices;
                self.own_devices_forked = None;
            }
            AppEvent::OwnDevicesForked {
                on_every_branch,
                needs_user,
            } => {
                self.own_devices_forked = Some((on_every_branch, needs_user));
                self.notice = Some(devices::fork_warning_text(on_every_branch, needs_user));
            }
            AppEvent::OwnDeviceRemoved => {
                self.own_device_removed = true;
                self.own_devices.clear();
                self.own_devices_forked = None;
                self.contacts.clear();
                self.messages.clear();
                self.transfers.clear();
                self.selected = None;
                self.link_code = None;
                self.link_qr = None;
                self.link_sas = None;
                self.pane = Pane::Devices;
                self.notice = Some(
                    "This device was removed from the account. All local data was erased.".into(),
                );
            }
            AppEvent::ContactDevices {
                peer_id, devices, ..
            } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.devices = devices;
                    row.devices_in_conflict = false;
                }
            }
            AppEvent::ContactDeviceAdded { peer_id, device } => {
                let name = self.name_of(&peer_id);
                let banner = devices::contact_device_added_banner(&name, &device);
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    if !row.devices.iter().any(|d| d.device_id == device.device_id) {
                        row.devices.push(device);
                    }
                    row.device_notice = Some(banner);
                }
            }
            AppEvent::ContactDeviceRemoved { peer_id, device } => {
                let name = self.name_of(&peer_id);
                let banner = devices::contact_device_removed_banner(&name, &device);
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.devices.retain(|d| d.device_id != device.device_id);
                    row.device_notice = Some(banner);
                }
            }
            AppEvent::ContactDevicesInConflict { peer_id } => {
                let name = self.name_of(&peer_id);
                let banner = devices::contact_conflict_banner(&name);
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == peer_id)
                {
                    row.devices_in_conflict = true;
                    row.device_notice = Some(banner);
                }
            }
            AppEvent::LinkSas { digits, emoji } => {
                self.link_sas = Some(LinkSasPrompt {
                    digits,
                    emoji,
                    confirmed: false,
                    is_linker: self.link_role_is_linker,
                });
            }
            AppEvent::LinkFailed { reason } => {
                self.link_code = None;
                self.link_qr = None;
                self.link_sas = None;
                self.notice = Some(format!("Device linking stopped: {reason}"));
            }
            AppEvent::DeviceLinked {
                peer_id,
                device_id,
                link_capable,
            } => {
                self.link_code = None;
                self.link_qr = None;
                self.link_sas = None;
                self.own_device_removed = false;
                let role = if link_capable {
                    "link-capable"
                } else {
                    "linked"
                };
                self.notice = Some(format!(
                    "Linked to account {} as {} device {}.",
                    rtci_chat_app::short_id(&peer_id),
                    role,
                    rtci_chat_app::short_id(&device_id),
                ));
                self.reload_snapshot(cx);
            }
            AppEvent::LinkComplete {
                device_id,
                confirmed,
            } => {
                self.link_sas = None;
                self.notice = Some(if confirmed {
                    format!(
                        "Device {} linked and confirmed.",
                        rtci_chat_app::short_id(&device_id)
                    )
                } else {
                    format!(
                        "Device {} added to your account (confirmation timed out).",
                        rtci_chat_app::short_id(&device_id)
                    )
                });
            }
            AppEvent::PairingNeedsLinkCapableDevice { peer_id } => {
                let name = self.name_of(&peer_id);
                self.notice = Some(format!(
                    "{name} uses a single-device client: pair with them from a link-capable device."
                ));
            }
            AppEvent::AccountRotated { peer_id } => {
                self.notice = Some(format!(
                    "Account key rotated to {}.",
                    rtci_chat_app::short_id(&peer_id)
                ));
                self.reload_snapshot(cx);
            }
            AppEvent::ContactRotated {
                old_peer_id,
                new_peer_id,
            } => {
                if let Some(row) = self
                    .contacts
                    .iter_mut()
                    .find(|r| r.contact.peer_id == old_peer_id)
                {
                    let name = row.contact.name.clone();
                    row.contact.peer_id = new_peer_id.clone();
                    row.device_notice = Some(format!(
                        "{name} rotated their account key. Verify their new safety number."
                    ));
                }
                if let Some(msgs) = self.messages.remove(&old_peer_id) {
                    self.messages.insert(new_peer_id.clone(), msgs);
                }
                if let Some(xfers) = self.transfers.remove(&old_peer_id) {
                    self.transfers.insert(new_peer_id.clone(), xfers);
                }
                if self.selected.as_deref() == Some(old_peer_id.as_str()) {
                    self.selected = Some(new_peer_id);
                }
            }
            AppEvent::CallElsewhere {
                peer_id,
                device_id,
                held,
                ..
            } => {
                let short = rtci_chat_app::short_id(&device_id);
                if held {
                    let who = peer_id
                        .as_deref()
                        .map(|p| self.name_of(p))
                        .unwrap_or_else(|| "a contact".to_owned());
                    self.notice = Some(format!("Call with {who} is active on device {short}."));
                }
            }
            AppEvent::GroupCreated(g) | AppEvent::GroupUpdated(g) => {
                match self.groups.iter_mut().find(|x| x.group_id == g.group_id) {
                    Some(existing) => *existing = g,
                    None => self.groups.push(g),
                }
            }
            AppEvent::GroupRemoved { group_id } => {
                self.groups.retain(|g| g.group_id != group_id);
                self.group_messages.remove(&group_id);
                self.group_fork_epoch.remove(&group_id);
                if self.selected_group.as_deref() == Some(group_id.as_str()) {
                    self.selected_group = None;
                    if matches!(self.pane, Pane::Group) {
                        self.pane = Pane::Welcome;
                    }
                }
            }
            AppEvent::GroupMessage(m) => {
                let list = self.group_messages.entry(m.group_id.clone()).or_default();
                if !list.iter().any(|x| x.id == m.id) {
                    list.push(m);
                }
            }
            AppEvent::GroupForkDetected { group_id, epoch } => {
                if let Some(g) = self.groups.iter_mut().find(|g| g.group_id == group_id) {
                    g.fork_detected = true;
                }
                self.group_fork_epoch.insert(group_id.clone(), epoch);
                self.notice = Some(format!(
                    "Security warning: fork detected in group {} at epoch {epoch}. Sending halted.",
                    rtci_chat_app::short_id(&group_id)
                ));
            }
            AppEvent::GroupCall(info) => {
                if info.state == GroupCallState::Ended {
                    self.active_group_calls.remove(&info.group_id);
                    self.group_call_speaker.remove(&info.call_id);
                } else {
                    self.active_group_calls.insert(info.group_id.clone(), info);
                }
            }
            AppEvent::GroupCallSpeaker { call_id, peer_id } => {
                self.group_call_speaker.insert(call_id, peer_id);
            }
        }
        cx.notify();
    }

    /// Reload contacts, messages and own devices from the core (after linking or rotation).
    fn reload_snapshot(&mut self, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let Ok(snapshot) = app.snapshot().await else {
                return;
            };
            let mut loaded = HashMap::new();
            let mut loaded_reactions = HashMap::new();
            for c in &snapshot.contacts {
                if let Ok(list) = app.messages(&c.contact.peer_id).await {
                    loaded.insert(c.contact.peer_id.clone(), list);
                }
                if let Ok(list) = app.reactions(&c.contact.peer_id).await {
                    loaded_reactions.insert(c.contact.peer_id.clone(), list);
                }
            }
            let mut loaded_group_msgs = HashMap::new();
            for g in &snapshot.groups {
                if let Ok(list) = app.group_messages(&g.group_id).await {
                    loaded_group_msgs.insert(g.group_id.clone(), list);
                }
            }
            let _ = this.update(cx, |view, cx| {
                view.relay = snapshot.relay;
                view.own_devices = snapshot.devices;
                view.groups = snapshot.groups;
                view.group_messages = loaded_group_msgs;
                view.contacts = snapshot
                    .contacts
                    .into_iter()
                    .map(|c| ContactRow {
                        classical: c.classical_session,
                        contact: c.contact,
                        path: c.path,
                        route: c.route,
                        devices: c.devices,
                        device_notice: None,
                        devices_in_conflict: false,
                        ephemeral_secs: c.ephemeral_secs,
                    })
                    .collect();
                view.messages = loaded;
                view.reactions = loaded_reactions;
                cx.notify();
            });
        })
        .detach();
    }

    fn unlink_device(&mut self, device_id: String, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = app.remove_device(&device_id).await;
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(()) => {
                        view.notice = Some(format!(
                            "Device {} unlinked and revoked.",
                            rtci_chat_app::short_id(&device_id)
                        ));
                    }
                    Err(e) => view.notice = Some(format!("Could not unlink device: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn merge_fork(&mut self, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = app.merge_fork().await;
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(()) => {
                        view.own_devices_forked = None;
                        view.notice = Some("Device lists merged.".into());
                    }
                    Err(e) => view.notice = Some(format!("Could not merge device lists: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn start_device_link(&mut self, cx: &mut Context<Self>) {
        self.link_role_is_linker = false;
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = app.start_device_link().await;
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(code) => {
                        view.link_qr = qr_rows(&code);
                        view.link_code = Some(code);
                    }
                    Err(e) => view.notice = Some(format!("Could not start device link: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn link_device(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let code = self.link_code_input.read(cx).value().trim().to_owned();
        if code.is_empty() {
            return;
        }
        self.link_role_is_linker = true;
        let app = self.app.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = app.link_device(&code).await;
            let _ = this.update_in(cx, |view, window, cx| {
                match result {
                    Ok(()) => {
                        view.link_code_input
                            .update(cx, |s, cx| s.set_value("", window, cx));
                        view.notice = Some("Connecting to the new device…".into());
                    }
                    Err(e) => view.notice = Some(format!("Could not link device: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn confirm_link_sas(&mut self, cx: &mut Context<Self>) {
        let is_linker = self.link_sas.as_ref().is_some_and(|s| s.is_linker);
        if let Some(sas) = self.link_sas.as_mut() {
            sas.confirmed = true;
        }
        let label = if is_linker {
            let raw = self.link_label_input.read(cx).value().trim().to_owned();
            (!raw.is_empty()).then_some(raw)
        } else {
            None
        };
        let link_capable = is_linker && self.link_capable_new;
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.confirm_link_sas(label, link_capable).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Could not confirm device link: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    /// Read from the core which contacts hold a classical session (RCP-002-SHOULD-015): the
    /// mark comes off when a post-quantum session replaced it (SHOULD-014).
    fn refresh_session_kinds(&mut self, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let Ok(snapshot) = app.snapshot().await else {
                return;
            };
            let _ = this.update(cx, |view, cx| {
                for c in snapshot.contacts {
                    if let Some(row) = view
                        .contacts
                        .iter_mut()
                        .find(|r| r.contact.peer_id == c.contact.peer_id)
                    {
                        row.classical = c.classical_session;
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn queued(&self, peer: &str) -> usize {
        self.messages
            .get(peer)
            .map(|l| {
                l.iter()
                    .filter(|m| m.state == DeliveryState::Queued)
                    .count()
            })
            .unwrap_or(0)
    }

    fn select(&mut self, peer: String, window: &mut Window, cx: &mut Context<Self>) {
        self.app.connect(&peer);
        let name = self
            .contacts
            .iter()
            .find(|r| r.contact.peer_id == peer)
            .map(|r| r.contact.name.clone())
            .unwrap_or_default();
        self.name_input
            .update(cx, |s, cx| s.set_value(name, window, cx));
        self.selected = Some(peer.clone());
        self.pane = Pane::Chat;
        self.notice = None;
        self.reacting_to = None;
        self.show_timer_picker = false;
        if self.reply_to.as_ref().is_some_and(|(p, _, _)| p != &peer) {
            self.reply_to = None;
        }
        self.load_transfers(peer, cx);
        cx.notify();
    }

    fn on_transfer(&mut self, t: TransferInfo) {
        transfer::upsert(self.transfers.entry(t.peer_id.clone()).or_default(), t);
    }

    /// Reload a conversation's transfers from the core (when it opens).
    fn load_transfers(&mut self, peer: String, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let Ok(list) = app.transfers(Some(&peer)).await else {
                return;
            };
            let _ = this.update(cx, |view, cx| {
                transfer::merge_loaded(view.transfers.entry(peer).or_default(), list);
                cx.notify();
            });
        })
        .detach();
    }

    /// Offer files (picked or dropped) to a contact; folders are refused with a line.
    fn offer_paths(&mut self, peer: String, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let (files, folders) = transfer::split_folders(&paths, |p| p.is_dir());
        if let Some(line) = transfer::folders_refused_text(&folders) {
            self.notice = Some(line);
        }
        for path in files {
            self.offer(peer.clone(), path, cx);
        }
        cx.notify();
    }

    /// `offer_file` reads the whole file for its hash before it returns: the bubble says
    /// "Preparing …" meanwhile, and the UI thread only awaits.
    fn offer(&mut self, peer: String, path: PathBuf, cx: &mut Context<Self>) {
        let token = self.next_token;
        self.next_token += 1;
        self.preparing.push(Preparing {
            token,
            peer: peer.clone(),
            path: path.clone(),
        });
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = app.offer_file(&peer, path.clone()).await;
            let _ = this.update(cx, |view, cx| {
                view.preparing.retain(|p| p.token != token);
                match result {
                    Ok(info) => view.on_transfer(info),
                    Err(e) => {
                        view.notice =
                            Some(format!("Not sent: {}: {e}", transfer::display_name(&path)))
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// The attach button: the system's file picker, then an offer per file.
    fn attach(&mut self, cx: &mut Context<Self>) {
        let Some(peer) = self.selected.clone() else {
            return;
        };
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Send".into()),
        });
        cx.spawn(async move |this, cx| {
            let paths = match picked.await {
                Ok(Ok(Some(paths))) => paths,
                Ok(Ok(None)) | Err(_) => return, // dismissed
                Ok(Err(e)) => {
                    let _ = this.update(cx, |view, cx| {
                        view.notice = Some(format!("Could not open the file picker: {e}"));
                        cx.notify();
                    });
                    return;
                }
            };
            let _ = this.update(cx, |view, cx| view.offer_paths(peer, paths, cx));
        })
        .detach();
    }

    /// A transfer bubble's button.
    fn transfer_action(&mut self, t: &TransferInfo, action: Action, cx: &mut Context<Self>) {
        match action {
            Action::Open | Action::Reveal => {
                let Some(path) = t.path.as_deref() else {
                    return;
                };
                if !path.exists() {
                    self.notice = Some(format!("{} is no longer at {}", t.name, path.display()));
                    cx.notify();
                    return;
                }
                // The system's default handler (or the file manager): the app never runs a
                // received file itself.
                if action == Action::Open {
                    cx.open_with_system(path);
                } else {
                    cx.reveal_path(path);
                }
            }
            Action::Accept | Action::Decline | Action::Cancel => {
                let (app, id, name) = (self.app.clone(), t.id.clone(), t.name.clone());
                cx.spawn(async move |this, cx| {
                    let result = match action {
                        Action::Accept => app.accept_transfer(&id).await,
                        Action::Decline => app.decline_transfer(&id).await,
                        _ => app.cancel_transfer(&id).await,
                    };
                    let _ = this.update(cx, |view, cx| {
                        match result {
                            Ok(info) => view.on_transfer(info),
                            Err(e) => {
                                view.notice =
                                    Some(transfer::action_error(action, &name, &e.to_string()))
                            }
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
        }
    }

    fn name_of(&self, peer: &str) -> String {
        self.contacts
            .iter()
            .find(|r| r.contact.peer_id == peer)
            .map(|r| r.contact.name.clone())
            .unwrap_or_else(|| rtci_chat_app::short_id(peer))
    }

    fn on_call(&mut self, info: CallInfo) {
        if let CallState::Ended(why) = &info.state {
            if self
                .call
                .as_ref()
                .is_some_and(|c| c.info.call_id == info.call_id)
            {
                self.call = None; // drops the session: capture and playback stop
            }
            self.notice = Some(call_end_text(why, &self.name_of(&info.peer_id)));
            return;
        }
        match self.call.as_mut() {
            Some(c) if c.info.call_id == info.call_id => c.info = info,
            Some(_) => {} // the core refuses a second call; ignore
            None => {
                if info.state == CallState::Incoming {
                    self.selected = Some(info.peer_id.clone());
                    self.pane = Pane::Chat;
                }
                self.call = Some(UiCall {
                    info,
                    quality: None,
                    session: None,
                    video: None,
                    self_view: None,
                    show_devices: false,
                });
            }
        }
    }

    /// The call gained video after its media started (the contact turned a camera on, or we
    /// did): give it its tiles.
    fn sync_call_video(&mut self, cx: &mut Context<Self>) {
        let Some(call) = self.call.as_mut() else {
            return;
        };
        let Some(session) = call.session.as_mut() else {
            return;
        };
        if !call.info.video || call.video.is_some() {
            return;
        }
        session.mark_video();
        session.set_renegotiated(call.info.renegotiable);
        // Our own camera stays off until the user turns it on.
        if !session.sends_video() {
            session.set_camera_enabled(false);
        }
        let (slot, stats) = (session.slot.clone(), session.stats.video.clone());
        call.video = Some(cx.new(|cx| VideoView::new(slot, stats, None, cx)));
        let self_slot = session.self_slot.clone();
        call.self_view = Some(cx.new(|cx| VideoView::preview(self_slot, cx)));
    }

    /// The camera button: turn our video on or off. With a contact whose app renegotiates
    /// the stream is started or stopped (an audio call gains video this way); with any
    /// other the stream stays and black is sent while the camera is off.
    fn toggle_camera(&mut self, cx: &mut Context<Self>) {
        let Some(call) = self.call.as_mut() else {
            return;
        };
        let Some(session) = call.session.as_mut() else {
            return;
        };
        let turn_on = !(session.sends_video() && session.camera_enabled());
        let (app, call_id) = (self.app.clone(), call.info.call_id.clone());
        cx.spawn(async move |this, cx| {
            let result = app.set_call_video(&call_id, turn_on).await;
            let _ = this.update(cx, |view, cx| {
                let Some(call) = view.call.as_mut().filter(|c| c.info.call_id == call_id) else {
                    return;
                };
                let Some(session) = call.session.as_mut() else {
                    return;
                };
                match result {
                    Ok(change) => {
                        session
                            .set_renegotiated(change == rtci_chat_app::VideoChange::Renegotiating);
                        if turn_on {
                            session.start_video();
                        }
                        session.set_camera_enabled(turn_on);
                    }
                    Err(e) => view.notice = Some(format!("The camera stays off: {e}.")),
                }
                view.sync_call_video(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Start the call's media and its video tile.
    fn attach_media(&mut self, call_id: &str, media: CallMedia, cx: &mut Context<Self>) {
        let Some(call) = self.call.as_mut().filter(|c| c.info.call_id == call_id) else {
            return; // ended meanwhile; dropping `media` is enough
        };
        let session = CallSession::start(
            media,
            call.info.video,
            self.call_media.clone(),
            &self.runtime,
        );
        session.set_renegotiated(call.info.renegotiable);
        if call.info.video {
            let (slot, stats) = (session.slot.clone(), session.stats.video.clone());
            call.video = Some(cx.new(|cx| VideoView::new(slot, stats, None, cx)));
            let self_slot = session.self_slot.clone();
            call.self_view = Some(cx.new(|cx| VideoView::preview(self_slot, cx)));
        }
        call.session = Some(session);
        // The device lines (which microphone, a device that went away) change without an
        // event from the core: repaint the panel twice a second while this call is shown.
        let id = call_id.to_owned();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(500))
                    .await;
                let shown = this.update(cx, |view, cx| {
                    let shown = view.call.as_ref().is_some_and(|c| c.info.call_id == id);
                    if shown {
                        cx.notify();
                    }
                    shown
                });
                if !matches!(shown, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    /// Open or close the device menus; the lists load off the UI thread.
    fn toggle_devices(&mut self, cx: &mut Context<Self>) {
        let Some(call) = self.call.as_mut() else {
            return;
        };
        call.show_devices = !call.show_devices;
        if !call.show_devices || self.call_media.synthetic {
            return;
        }
        cx.spawn(async move |this, cx| {
            let lists = cx
                .background_executor()
                .spawn(async { crate::call::list_devices() })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.call_devices = Some(lists);
                cx.notify();
            });
        })
        .detach();
    }

    /// Use another device, in this call and the next ones (`None`: the system default).
    fn select_device(&mut self, kind: DeviceKind, id: Option<String>) {
        let session = self.call.as_ref().and_then(|c| c.session.as_ref());
        match kind {
            DeviceKind::Camera => {
                if let Some(s) = session {
                    s.select_camera(id.clone());
                }
                self.call_media.camera = id;
            }
            DeviceKind::Microphone => {
                if let Some(s) = session {
                    s.select_microphone(id.clone());
                }
                self.call_media.microphone = id;
            }
            DeviceKind::Speaker => {
                if let Some(s) = session {
                    s.select_speaker(id.clone());
                }
                self.call_media.speaker = id;
            }
        }
    }

    /// One device menu: the system default, then every device; the one in use is marked.
    fn render_device_menu(
        &self,
        kind: DeviceKind,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let (title, key, selected, devices) = match kind {
            DeviceKind::Camera => (
                "Camera",
                "cam",
                &self.call_media.camera,
                self.call_devices.as_ref().map(|d| &d.cameras),
            ),
            DeviceKind::Microphone => (
                "Microphone",
                "mic",
                &self.call_media.microphone,
                self.call_devices.as_ref().map(|d| &d.microphones),
            ),
            DeviceKind::Speaker => (
                "Speaker",
                "spk",
                &self.call_media.speaker,
                self.call_devices.as_ref().map(|d| &d.speakers),
            ),
        };
        let mut row = div().flex().flex_wrap().items_center().gap_2().child(
            div()
                .w(px(90.))
                .text_xs()
                .text_color(rgb(0x8b949e))
                .child(title),
        );
        let Some(devices) = devices else {
            return row.child(
                div()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child("Looking for devices…"),
            );
        };
        let mut default = Button::new(SharedString::from(format!("{key}-default")))
            .label("System default")
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_device(kind, None);
                cx.notify();
            }));
        if selected.is_none() {
            default = default.primary();
        }
        row = row.child(default);
        for (i, device) in devices.iter().enumerate() {
            let id = device.id.clone();
            let mut button = Button::new(SharedString::from(format!("{key}-{i}")))
                .label(device.name.clone())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_device(kind, Some(id.clone()));
                    cx.notify();
                }));
            if selected.as_deref() == Some(device.id.as_str()) {
                button = button.primary();
            }
            row = row.child(button);
        }
        if devices.is_empty() {
            row = row.child(
                div()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child("none found"),
            );
        }
        row
    }

    fn start_call(&mut self, peer: String, video: bool, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = match app.start_call(&peer, video).await {
                Ok(info) => app
                    .take_call_media(&info.call_id)
                    .await
                    .map(|media| (info, media)),
                Err(e) => Err(e),
            };
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok((info, media)) => {
                        let id = info.call_id.clone();
                        view.on_call(info);
                        view.attach_media(&id, media, cx);
                    }
                    Err(e) => view.notice = Some(format!("Could not call: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn accept_call(&mut self, call_id: String, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = match app.accept_call(&call_id).await {
                Ok(_) => app.take_call_media(&call_id).await,
                Err(e) => Err(e),
            };
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(media) => view.attach_media(&call_id, media, cx),
                    Err(e) => view.notice = Some(format!("Could not answer: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn render_call(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let call = self.call.as_ref()?;
        let name = self.name_of(&call.info.peer_id);
        let id = call.info.call_id.clone();
        let mut controls = div().flex().gap_2();
        if call.info.state == CallState::Incoming {
            let (accept_id, decline_id) = (id.clone(), id.clone());
            controls =
                controls
                    .child(
                        Button::new("accept-call")
                            .label("Accept")
                            .primary()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.accept_call(accept_id.clone(), cx)
                            })),
                    )
                    .child(Button::new("decline-call").label("Decline").on_click(
                        cx.listener(move |this, _, _, _| this.app.reject_call(&decline_id)),
                    ));
        } else {
            let muted = call.session.as_ref().is_some_and(CallSession::muted);
            controls = controls.child(
                Button::new("mute")
                    .label(if muted { "Unmute" } else { "Mute" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(s) = this.call.as_ref().and_then(|c| c.session.as_ref()) {
                            s.set_muted(!s.muted());
                        }
                        cx.notify();
                    })),
            );
            // A video call has the button; an audio call has it when the contact's app can
            // add video to a call that is under way.
            if let Some(session) = call
                .session
                .as_ref()
                .filter(|s| camera_button(s.has_video(), &call.info))
            {
                let on = session.sends_video() && session.camera_enabled();
                controls = controls.child(
                    Button::new("camera")
                        .label(if on { "Camera off" } else { "Camera on" })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_camera(cx);
                            cx.notify();
                        })),
                );
            }
            if call.session.is_some() {
                controls = controls.child(
                    Button::new("devices")
                        .label(if call.show_devices {
                            "Hide devices"
                        } else {
                            "Devices"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.toggle_devices(cx);
                            cx.notify();
                        })),
                );
            }
            controls = controls.child(
                Button::new("hang-up")
                    .label("Hang up")
                    .on_click(cx.listener(move |this, _, _, _| this.app.hangup(&id))),
            );
        }
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .border_b_1()
            .border_color(rgb(0x30363d))
            .bg(rgb(0x161b22))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex_1()
                            .text_color(rgb(0xe6edf3))
                            .child(call_status_text(&call.info, &name)),
                    )
                    .child(controls),
            );
        if let Some(session) = &call.session {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child(media_status_text(&session.status(), muted_or_off(session))),
            );
        }
        // One line while the connection is weak, nothing while it is fine.
        if let Some(weak) = call
            .quality
            .as_ref()
            .filter(|_| call.info.state == CallState::Active)
        {
            panel = panel.child(
                div()
                    .text_xs()
                    .text_color(rgb(0xd29922))
                    .child(weak.clone()),
            );
        }
        if call.show_devices && call.session.is_some() {
            if self.call_media.synthetic {
                panel = panel.child(div().text_xs().text_color(rgb(0x8b949e)).child(
                    "Synthetic media is selected (RTCI_CHAT_SYNTHETIC_MEDIA): no devices are used.",
                ));
            } else {
                if call.info.video {
                    panel = panel.child(self.render_device_menu(DeviceKind::Camera, cx));
                }
                panel = panel
                    .child(self.render_device_menu(DeviceKind::Microphone, cx))
                    .child(self.render_device_menu(DeviceKind::Speaker, cx));
            }
        }
        if let Some(video) = &call.video {
            let mut tiles = div()
                .h(px(300.))
                .flex()
                .gap_2()
                .child(div().flex_1().h_full().child(video.clone()));
            if let Some(self_view) = &call.self_view {
                tiles = tiles.child(
                    div()
                        .w(px(200.))
                        .h(px(113.))
                        .border_1()
                        .border_color(rgb(0x30363d))
                        .child(self_view.clone()),
                );
            }
            panel = panel.child(tiles);
        }
        Some(panel)
    }

    fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(peer) = self.selected.clone() else {
            return;
        };
        let text = self.composer.read(cx).value().trim().to_owned();
        if text.is_empty() {
            return;
        }
        let reply_to_id = self
            .reply_to
            .take()
            .filter(|(p, _, _)| p == &peer)
            .map(|(_, wid, _)| wid);
        self.composer
            .update(cx, |s, cx| s.set_value("", window, cx));
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.send_message(&peer, &text, reply_to_id.as_deref()).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Not sent: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn select_group(&mut self, group_id: String, cx: &mut Context<Self>) {
        self.selected_group = Some(group_id.clone());
        self.selected = None;
        self.pane = Pane::Group;
        self.notice = None;
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Ok(msgs) = app.group_messages(&group_id).await {
                let _ = this.update(cx, |view, cx| {
                    view.group_messages.insert(group_id, msgs);
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn create_group(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.group_name_input.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.notice = Some("Enter a group name.".into());
            cx.notify();
            return;
        }
        let members: Vec<String> = self.new_group_members.iter().cloned().collect();
        self.group_name_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.new_group_members.clear();
        let app = self.app.clone();
        cx.spawn(
            async move |this, cx| match app.create_group(&name, &members).await {
                Ok(g) => {
                    let gid = g.group_id.clone();
                    let _ = this.update(cx, |view, cx| {
                        if let Some(slot) = view.groups.iter_mut().find(|x| x.group_id == gid) {
                            *slot = g;
                        } else {
                            view.groups.push(g);
                        }
                        view.selected_group = Some(gid);
                        view.selected = None;
                        view.pane = Pane::Group;
                        view.notice = None;
                        cx.notify();
                    });
                }
                Err(e) => {
                    let _ = this.update(cx, |view, cx| {
                        view.notice = Some(format!("Create group failed: {e}"));
                        cx.notify();
                    });
                }
            },
        )
        .detach();
    }

    fn send_group_message(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(group_id) = self.selected_group.clone() else {
            return;
        };
        if self
            .groups
            .iter()
            .find(|g| g.group_id == group_id)
            .is_some_and(|g| g.fork_detected)
        {
            self.notice = Some("Sending halted: fork detected in this group.".into());
            cx.notify();
            return;
        }
        let text = self.group_composer.read(cx).value().trim().to_owned();
        if text.is_empty() {
            return;
        }
        self.group_composer
            .update(cx, |s, cx| s.set_value("", window, cx));
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.send_group_message(&group_id, &text).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Group send failed: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn add_group_member_peer(&mut self, group_id: String, peer_id: String, cx: &mut Context<Self>) {
        let peer_id = peer_id.trim().to_owned();
        if peer_id.is_empty() {
            return;
        }
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.add_group_member(&group_id, &peer_id).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Add member failed: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn remove_group_member_peer(
        &mut self,
        group_id: String,
        peer_id: String,
        cx: &mut Context<Self>,
    ) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.remove_group_member(&group_id, &peer_id).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Remove member failed: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn rotate_group_keys(&mut self, group_id: String, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.rotate_group_keys(&group_id).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Key rotation failed: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn leave_group(&mut self, group_id: String, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.leave_group(&group_id).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Leave group failed: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn toggle_reaction(
        &mut self,
        peer: String,
        target_message_id: String,
        emoji: String,
        remove: bool,
        cx: &mut Context<Self>,
    ) {
        self.reacting_to = None;
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app
                .send_reaction(&peer, &target_message_id, &emoji, remove)
                .await
            {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Reaction not sent: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn set_ephemeral_timer(
        &mut self,
        peer: String,
        expires_in_secs: Option<u32>,
        cx: &mut Context<Self>,
    ) {
        self.show_timer_picker = false;
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.set_ephemeral_timer(&peer, expires_in_secs).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Could not update disappearing timer: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn clear_pairing_code(&mut self) {
        self.pairing_code = None;
        self.qr = None;
        self.pairing_expires = None;
    }

    fn generate_code(&mut self, cx: &mut Context<Self>) {
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            let result = app.create_pairing_code().await;
            let _ = this.update(cx, |view, cx| {
                match result {
                    Ok(code) => {
                        view.qr = qr_rows(&code);
                        view.pairing_code = Some(code);
                        view.pairing_expires = Some(
                            std::time::Instant::now()
                                + std::time::Duration::from_secs(60 * PAIRING_CODE_MINUTES),
                        );
                    }
                    Err(e) => view.notice = Some(format!("Could not make a code: {e}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn pair(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let code = self.code_input.read(cx).value().to_string();
        if code.trim().is_empty() {
            return;
        }
        let app = self.app.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = app.pair_with_code(&code).await;
            let _ = this.update_in(cx, |view, window, cx| match result {
                Ok(contact) => {
                    view.code_input
                        .update(cx, |s, cx| s.set_value("", window, cx));
                    view.select(contact.peer_id, window, cx);
                }
                Err(e) => {
                    view.notice = Some(format!("Pairing failed: {e}"));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// The verification step of a pairing (RCP-003 §5.5): the SAS as digits and as emoji,
    /// what to do with it, and the two answers.
    fn render_sas(&self, sas: &SasPrompt, cx: &mut Context<Self>) -> impl IntoElement {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .border_1()
            .border_color(rgb(0xd29922))
            .rounded_md()
            .child(heading("Verify your contact"))
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .child(sas_spaced(&sas.digits)),
            )
            .child(div().text_2xl().child(sas.emoji.clone()))
            .child(muted(SAS_INSTRUCTIONS));
        if sas.confirmed {
            panel = panel.child(muted(
                "Waiting for your contact to confirm on their device.",
            ));
        } else {
            let (confirm_peer, reject_peer) = (sas.peer_id.clone(), sas.peer_id.clone());
            panel = panel
                .child(
                    Button::new("sas-confirm")
                        .label("The codes match")
                        .primary()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.confirm_sas(confirm_peer.clone(), cx)
                        })),
                )
                .child(
                    Button::new("sas-reject")
                        .label("They do not match")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.app.reject_sas(&reject_peer);
                            this.sas = None;
                            cx.notify();
                        })),
                );
        }
        panel
    }

    fn confirm_sas(&mut self, peer: String, cx: &mut Context<Self>) {
        if let Some(sas) = self.sas.as_mut() {
            sas.confirmed = true;
        }
        let app = self.app.clone();
        cx.spawn(async move |this, cx| {
            if let Err(e) = app.confirm_sas(&peer).await {
                let _ = this.update(cx, |view, cx| {
                    view.notice = Some(format!("Could not confirm: {e}"));
                    cx.notify();
                });
            }
        })
        .detach();
        cx.notify();
    }

    fn rename(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(peer) = self.selected.clone() else {
            return;
        };
        let name = self.name_input.read(cx).value().trim().to_owned();
        if name.is_empty() {
            return;
        }
        let app = self.app.clone();
        cx.spawn(async move |_, _| {
            let _ = app.rename_contact(&peer, &name).await;
        })
        .detach();
    }

    // ── Rendering ─────────────────────────────────────────────────

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let me = rtci_chat_app::short_id(self.app.peer_id());
        let mut list = div().flex().flex_col().gap_1();
        for row in &self.contacts {
            let peer = row.contact.peer_id.clone();
            let selected = self.selected.as_deref() == Some(peer.as_str());
            let (badge, color) = path_badge(row.path);
            let queued = self.queued(&peer);
            list =
                list.child(
                    div()
                        .id(SharedString::from(format!("contact-{peer}")))
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .cursor_pointer()
                        .when(selected, |d| d.bg(rgb(0x2d333b)))
                        .hover(|d| d.bg(rgb(0x262c33)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.select(peer.clone(), window, cx)
                        }))
                        .child(
                            div()
                                .flex()
                                .justify_between()
                                .child(
                                    div()
                                        .text_color(rgb(0xe6edf3))
                                        .child(row.contact.name.clone()),
                                )
                                .child(div().text_xs().text_color(rgb(color)).child(badge)),
                        )
                        .when(queued > 0, |d| {
                            d.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(0x8b949e))
                                    .child(format!("{queued} waiting")),
                            )
                        }),
                );
        }
        let mut group_list = div().flex().flex_col().gap_1();
        for g in &self.groups {
            let gid = g.group_id.clone();
            let selected = matches!(self.pane, Pane::Group)
                && self.selected_group.as_deref() == Some(gid.as_str());
            let subtitle = if g.fork_detected {
                "FORK DETECTED".to_owned()
            } else {
                format!("{} members · ep {}", g.members.len(), g.epoch)
            };
            let sub_color = if g.fork_detected { 0xf85149 } else { 0x8b949e };
            group_list = group_list.child(
                div()
                    .id(SharedString::from(format!("group-{gid}")))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .when(selected, |d| d.bg(rgb(0x2d333b)))
                    .hover(|d| d.bg(rgb(0x262c33)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_group(gid.clone(), cx);
                    }))
                    .child(div().text_color(rgb(0xe6edf3)).child(g.name.clone()))
                    .child(div().text_xs().text_color(rgb(sub_color)).child(subtitle)),
            );
        }
        div()
            .w(px(260.))
            .h_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_3()
            .bg(rgb(0x161b22))
            .border_r_1()
            .border_color(rgb(0x30363d))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xe6edf3))
                            .child("RTCI Chat"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(0x8b949e))
                            .child(format!("You: {me}")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(0x8b949e))
                            .child(relay_text(&self.relay)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("add-contact")
                            .label("Add contact")
                            .primary()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pane = Pane::Pair;
                                this.notice = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("new-group")
                            .label("New group")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.pane = Pane::NewGroup;
                                this.notice = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .id("contacts")
                    .flex_1()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(list)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(0x8b949e))
                                    .child(format!("GROUPS ({})", self.groups.len())),
                            )
                            .child(group_list),
                    ),
            )
            .child(
                Button::new("linked-devices")
                    .label(devices::linked_devices_button_label(
                        self.own_devices.len(),
                        self.own_devices_forked.is_some(),
                    ))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Devices;
                        this.notice = None;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("settings")
                    .label("Settings")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Settings;
                        this.notice = None;
                        cx.notify();
                    })),
            )
    }

    /// The verification step of a device link (RCP-014 §6.4): shown above any pane while
    /// both screens compare their Short Authentication String.
    fn render_link_sas(&self, sas: &LinkSasPrompt, cx: &mut Context<Self>) -> impl IntoElement {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .border_1()
            .border_color(rgb(0xd29922))
            .rounded_md()
            .bg(rgb(0x161b22))
            .child(heading("Confirm linked device"))
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(0xe6edf3))
                    .child(sas_spaced(&sas.digits)),
            )
            .child(div().text_2xl().child(sas.emoji.clone()))
            .child(muted(
                "Compare this code with the other device you are linking. Confirm on both \
                 screens only if they match.",
            ));
        if sas.confirmed {
            panel = panel.child(muted("Waiting for the other device to confirm."));
        } else {
            panel = panel.child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("link-sas-confirm")
                            .label("The codes match")
                            .primary()
                            .on_click(cx.listener(|this, _, _, cx| this.confirm_link_sas(cx))),
                    )
                    .child(
                        Button::new("link-sas-reject")
                            .label("They do not match")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.app.cancel_link();
                                this.link_sas = None;
                                cx.notify();
                            })),
                    ),
            );
        }
        panel
    }

    /// Phase 4d: Linked Devices management panel (RCP-014 §3.3, §5.6, §6, §7.1).
    fn render_devices(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let link_capable = devices::is_this_device_link_capable(&self.own_devices);
        let mut page = div()
            .id("linked-devices-pane")
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_4()
            .child(heading("Linked devices"))
            .child(muted(
                "Each device holds its own keys and sessions. Only link-capable devices hold \
                 the account key and can add or unlink other devices.",
            ));

        if self.own_device_removed {
            page = page.child(
                div()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(0xf85149))
                    .bg(rgb(0x3d1d1d))
                    .text_sm()
                    .text_color(rgb(0xffa198))
                    .child(
                        "This device was removed from its account and all local data was erased.",
                    ),
            );
        }

        if let Some((on_every_branch, needs_user)) = self.own_devices_forked {
            let mut banner = div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded_md()
                .border_1()
                .border_color(rgb(0xd29922))
                .bg(rgb(0x2b2210))
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0xd29922))
                        .child("Device list conflict detected"),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xe6edf3))
                        .child(devices::fork_warning_text(on_every_branch, needs_user)),
                );
            if link_capable {
                banner = banner.child(
                    Button::new("merge-device-fork")
                        .label("Merge device lists")
                        .primary()
                        .on_click(cx.listener(|this, _, _, cx| this.merge_fork(cx))),
                );
            }
            page = page.child(banner);
        }

        let mut list = div().flex().flex_col().gap_2().max_w(px(620.));
        if self.own_devices.is_empty() {
            list = list.child(muted("No linked devices loaded yet."));
        } else {
            for dev in &self.own_devices {
                let label = devices::device_display_label(dev);
                let short = rtci_chat_app::short_id(&dev.device_id);
                let mut badges = div().flex().gap_2();
                if dev.this_device {
                    badges = badges.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(0x1f6feb))
                            .text_xs()
                            .text_color(rgb(0xffffff))
                            .child("This device"),
                    );
                }
                if dev.link_capable {
                    badges = badges.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(0x238636))
                            .text_xs()
                            .text_color(rgb(0xffffff))
                            .child("Link-capable"),
                    );
                }
                if dev.post_quantum {
                    badges = badges.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(0x30363d))
                            .text_xs()
                            .text_color(rgb(0xc9d1d9))
                            .child("PQ"),
                    );
                }

                let mut row = div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(rgb(0x30363d))
                    .bg(rgb(0x161b22))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xe6edf3))
                                            .child(label),
                                    )
                                    .child(badges),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_family("monospace")
                                    .text_color(rgb(0x8b949e))
                                    .child(format!("ID: {short}")),
                            ),
                    );
                if devices::can_unlink_device(&self.own_devices, dev) {
                    let target_id = dev.device_id.clone();
                    row = row.child(
                        Button::new(SharedString::from(format!("unlink-{short}")))
                            .label("Unlink")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.unlink_device(target_id.clone(), cx)
                            })),
                    );
                }
                list = list.child(row);
            }
        }
        page = page.child(list);

        if link_capable {
            let link_section = div()
                .flex()
                .flex_col()
                .gap_2()
                .max_w(px(560.))
                .pt_2()
                .border_t_1()
                .border_color(rgb(0x30363d))
                .child(heading("Link a new device"))
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xd29922))
                        .child(LINK_DEVICE_WARNING),
                )
                .child(Input::new(&self.link_code_input))
                .child(Input::new(&self.link_label_input))
                .child(
                    Checkbox::new("link-capable-new")
                        .label("Allow this device to link and unlink other devices (copies account key)")
                        .checked(self.link_capable_new)
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.link_capable_new = *checked;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("link-new-device")
                        .label("Link device")
                        .primary()
                        .on_click(cx.listener(|this, _, window, cx| this.link_device(window, cx))),
                );
            page = page.child(link_section);
        }

        if self.contacts.is_empty() && self.own_devices.len() <= 1 {
            let mut join_section = div()
                .flex()
                .flex_col()
                .gap_2()
                .max_w(px(560.))
                .pt_2()
                .border_t_1()
                .border_color(rgb(0x30363d))
                .child(heading("Link this device to an existing account"))
                .child(muted(
                    "Show a link code here and paste or scan it on a link-capable device of your \
                     existing account. Only fresh devices without contacts can join an account.",
                ))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("show-link-code")
                                .label(if self.link_code.is_some() {
                                    "Make a new link code"
                                } else {
                                    "Show link code"
                                })
                                .on_click(cx.listener(|this, _, _, cx| this.start_device_link(cx))),
                        )
                        .when(self.link_code.is_some(), |d| {
                            d.child(Button::new("cancel-link-code").label("Cancel").on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.app.cancel_link();
                                    this.link_code = None;
                                    this.link_qr = None;
                                    cx.notify();
                                }),
                            ))
                        }),
                );
            if let Some(qr) = &self.link_qr {
                join_section = join_section.child(render_qr(qr));
            }
            if let Some(code) = self.link_code.as_deref().map(link_code_for_copying) {
                join_section = join_section
                    .child(
                        div()
                            .max_w(px(560.))
                            .text_xs()
                            .font_family("monospace")
                            .text_color(rgb(0x8b949e))
                            .child(code.clone()),
                    )
                    .child(
                        Button::new("copy-link-code")
                            .label("Copy link code")
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(code.clone()))
                            })),
                    );
            }
            page = page.child(join_section);
        }

        page
    }

    fn render_pair(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut show = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Show my code"))
            .child(muted(
                "Your contact scans this QR code (or pastes the text) in their RTCI Chat app. \
                 It is shown for 10 minutes and works for one contact. After pairing, both \
                 devices show a verification code to compare.",
            ))
            .child(
                Button::new("make-code")
                    .label(if self.pairing_code.is_some() {
                        "Make a new code"
                    } else {
                        "Make a code"
                    })
                    .on_click(cx.listener(|this, _, _, cx| this.generate_code(cx))),
            );
        if let Some(qr) = &self.qr {
            show = show.child(render_qr(qr));
        }
        // RCP-003-SHOULD-001: the expiry indicator.
        if let Some(expires) = self.pairing_expires {
            let left = expires.saturating_duration_since(std::time::Instant::now());
            show = show.child(
                div()
                    .text_sm()
                    .text_color(rgb(0xd29922))
                    .child(expiry_label(left)),
            );
        }
        // As text, the code is shown in its form for copying (no blanks to lose).
        if let Some(code) = self.pairing_code.as_deref().map(pairing_code_text) {
            show = show
                .child(
                    div()
                        .max_w(px(560.))
                        .text_xs()
                        .text_color(rgb(0x8b949e))
                        .child(code.clone()),
                )
                .child(
                    Button::new("copy-code")
                        .label("Copy code")
                        .on_click(cx.listener(move |_, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(code.clone()))
                        })),
                );
        }
        let enter = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Enter a code"))
            .child(muted("Paste the code your contact's app shows."))
            .child(Input::new(&self.code_input))
            .child(
                Button::new("pair")
                    .label("Pair")
                    .primary()
                    .on_click(cx.listener(|this, _, window, cx| this.pair(window, cx))),
            );
        let page = div()
            .id("pair")
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_6();
        page.child(show).child(enter).child(muted(
            "Connections go directly between your devices. A contact you connect to can see \
                 your IP address; strangers never can. To hide it, add your own TURN server in \
                 Settings.",
        ))
    }

    fn render_chat(&self, peer: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let row = self.contacts.iter().find(|r| r.contact.peer_id == peer);
        let name = row
            .map(|r| r.contact.name.clone())
            .unwrap_or_else(|| rtci_chat_app::short_id(peer));
        let path = row.map(|r| r.path).unwrap_or(PathState::Unknown);
        let route = row.and_then(|r| r.route);
        let classical = row.is_some_and(|r| r.classical);
        let contact_device_count = row.map(|r| r.devices.len()).unwrap_or(0);
        let device_notice = row.and_then(|r| r.device_notice.clone());
        let devices_in_conflict = row.is_some_and(|r| r.devices_in_conflict);
        let ephemeral_secs = row.and_then(|r| r.ephemeral_secs);
        let status = path_text(path, route, &name, self.queued(peer));
        let peer_owned = peer.to_owned();

        let mut header = div()
            .flex()
            .items_center()
            .gap_3()
            .p_3()
            .border_b_1()
            .border_color(rgb(0x30363d))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .child(
                        div()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xe6edf3))
                            .child(name.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(path_badge(path).1))
                            .child(status),
                    )
                    .when(contact_device_count > 1, |c| {
                        c.child(
                            div()
                                .text_xs()
                                .text_color(rgb(0x8b949e))
                                .child(format!("{contact_device_count} linked devices")),
                        )
                    })
                    .when(classical, |c| {
                        c.child(
                            div()
                                .text_xs()
                                .text_color(rgb(0xd29922))
                                .child(CLASSICAL_SESSION_TEXT),
                        )
                    }),
            )
            .child(div().w(px(180.)).child(Input::new(&self.name_input)))
            .child(
                Button::new("rename")
                    .label("Rename")
                    .on_click(cx.listener(|this, _, window, cx| this.rename(window, cx))),
            )
            .when(path == PathState::Direct && self.call.is_none(), |h| {
                let (a, v) = (peer.to_owned(), peer.to_owned());
                h.child(Button::new("call").label("Call").on_click(
                    cx.listener(move |this, _, _, cx| this.start_call(a.clone(), false, cx)),
                ))
                .child(Button::new("video-call").label("Video call").on_click(
                    cx.listener(move |this, _, _, cx| this.start_call(v.clone(), true, cx)),
                ))
            })
            .child(
                Button::new("ephemeral-timer")
                    .label(timer_button_label(ephemeral_secs))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.show_timer_picker = !this.show_timer_picker;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("verify")
                    .label(if self.show_safety {
                        "Hide number"
                    } else {
                        "Verify"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.show_safety = !this.show_safety;
                        cx.notify();
                    })),
            );
        if matches!(
            path,
            PathState::NoDirectPath
                | PathState::Unknown
                | PathState::Offline
                | PathState::BindingFailed
        ) {
            header = header.child(
                Button::new("retry")
                    .label("Retry")
                    .on_click(cx.listener(move |this, _, _, _| this.app.connect(&peer_owned))),
            );
        }

        let device_banner = device_notice.map(|msg| {
            let dismiss_peer = peer.to_owned();
            let border = if devices_in_conflict {
                0xf85149
            } else {
                0xd29922
            };
            let bg = if devices_in_conflict {
                0x3d1d1d
            } else {
                0x2b2210
            };
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .px_3()
                .py_2()
                .border_b_1()
                .border_color(rgb(border))
                .bg(rgb(bg))
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .text_color(rgb(0xe6edf3))
                        .child(msg),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("device-banner-verify")
                                .label("Verify safety number")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_safety = true;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("device-banner-dismiss")
                                .label("Dismiss")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(r) = this
                                        .contacts
                                        .iter_mut()
                                        .find(|r| r.contact.peer_id == dismiss_peer)
                                    {
                                        r.device_notice = None;
                                    }
                                    cx.notify();
                                })),
                        ),
                )
        });

        let timer_bar = self.show_timer_picker.then(|| {
            let mut presets = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .px_3()
                .py_2()
                .border_b_1()
                .border_color(rgb(0x30363d))
                .bg(rgb(0x161b22))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(0x8b949e))
                        .child("Disappearing messages:"),
                );
            for preset in EphemeralPreset::PRESETS {
                let secs = preset.as_secs();
                let target_peer = peer.to_owned();
                let mut btn = Button::new(SharedString::from(format!(
                    "timer-preset-{}",
                    preset.label()
                )))
                .label(preset.label())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_ephemeral_timer(target_peer.clone(), secs, cx)
                }));
                if ephemeral_secs == secs {
                    btn = btn.primary();
                }
                presets = presets.child(btn);
            }
            presets
        });

        let safety = self
            .show_safety
            .then(|| self.app.safety_number(peer))
            .flatten()
            .map(|number| {
                let (first, second) = safety_lines(&number);
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .p_3()
                    .border_b_1()
                    .border_color(rgb(0x30363d))
                    .bg(rgb(0x161b22))
                    .child(div().text_xs().text_color(rgb(0x8b949e)).child(format!(
                        "Safety number with {name}. Compare it with their screen through a \
                         channel you trust (in person, a call); in the web app it is under the \
                         shield. The same digits mean no one swapped keys when you paired."
                    )))
                    .child(
                        div()
                            .font_family("monospace")
                            .text_color(rgb(0xe6edf3))
                            .child(first),
                    )
                    .child(
                        div()
                            .font_family("monospace")
                            .text_color(rgb(0xe6edf3))
                            .child(second),
                    )
            });

        let (no_msgs, no_files, no_reactions) = (Vec::new(), Vec::new(), Vec::new());
        let msgs = self.messages.get(peer).unwrap_or(&no_msgs);
        let files = self.transfers.get(peer).unwrap_or(&no_files);
        let peer_reactions = self.reactions.get(peer).unwrap_or(&no_reactions);
        let my_peer_id = self.app.peer_id();
        let mut list = div().flex().flex_col().gap_2().p_3();
        for item in transfer::timeline(msgs, files, 300) {
            let m = match item {
                TimelineItem::Message(m) => m,
                TimelineItem::Transfer(t) => {
                    list = list.child(self.render_transfer(t, cx));
                    continue;
                }
            };
            let sent = m.direction == Direction::Sent;
            let state = match (m.direction, m.state) {
                (Direction::Sent, DeliveryState::Queued) => " · waiting",
                (Direction::Sent, DeliveryState::Dropped) => " · not sent",
                _ => "",
            };
            let reply_quote = m.reply_to_id.as_deref().map(|target_id| {
                let quoted = msgs
                    .iter()
                    .find(|orig| orig.wire_id.as_deref() == Some(target_id))
                    .map(|orig| reply_snippet(&orig.text))
                    .unwrap_or_else(|| "Original message expired".to_owned());
                div()
                    .px_2()
                    .py_1()
                    .mb_1()
                    .rounded_sm()
                    .border_l_2()
                    .border_color(rgb(0x8b949e))
                    .bg(rgb(if sent { 0x1857bd } else { 0x21262d }))
                    .text_xs()
                    .text_color(rgb(0xc9d1d9))
                    .child(quoted)
            });

            let mut bubble = div()
                .max_w(px(520.))
                .px_3()
                .py_2()
                .rounded_lg()
                .bg(rgb(if sent { 0x1f6feb } else { 0x30363d }))
                .text_color(rgb(0xffffff))
                .children(reply_quote)
                .child(m.text.clone());

            let mut meta = div().flex().items_center().gap_2();
            if m.expires_at_ms.is_some() {
                meta = meta.child(
                    div()
                        .text_xs()
                        .text_color(rgb(0xc9d1d9))
                        .child("⏱ disappearing"),
                );
            }
            if !state.is_empty() {
                meta = meta.child(div().text_xs().text_color(rgb(0xc9d1d9)).child(state));
            }
            if m.expires_at_ms.is_some() || !state.is_empty() {
                bubble = bubble.child(meta);
            }

            let mut col = div()
                .flex()
                .flex_col()
                .gap_1()
                .when(sent, |d| d.items_end())
                .child(bubble);

            if let Some(wid) = m.wire_id.as_ref() {
                let chips = aggregate_reactions(peer_reactions, wid, my_peer_id);
                if !chips.is_empty() {
                    let mut chip_row = div().flex().flex_wrap().gap_1();
                    for (emoji, count, mine) in chips {
                        let p = peer.to_owned();
                        let w = wid.clone();
                        let em = emoji.clone();
                        let mut btn =
                            Button::new(SharedString::from(format!("react-chip-{}-{emoji}", m.id)))
                                .label(format!("{emoji} {count}"))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.toggle_reaction(p.clone(), w.clone(), em.clone(), mine, cx)
                                }));
                        if mine {
                            btn = btn.primary();
                        }
                        chip_row = chip_row.child(btn);
                    }
                    col = col.child(chip_row);
                }

                let mut actions_row = div().flex().gap_1();
                let reply_peer = peer.to_owned();
                let reply_wid = wid.clone();
                let reply_preview = reply_snippet(&m.text);
                actions_row = actions_row.child(
                    Button::new(SharedString::from(format!("reply-btn-{}", m.id)))
                        .label("Reply")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reply_to = Some((
                                reply_peer.clone(),
                                reply_wid.clone(),
                                reply_preview.clone(),
                            ));
                            cx.notify();
                        })),
                );
                let picker_wid = wid.clone();
                let picker_open = self.reacting_to.as_deref() == Some(wid.as_str());
                actions_row = actions_row.child(
                    Button::new(SharedString::from(format!("react-btn-{}", m.id)))
                        .label(if picker_open { "Close" } else { "React" })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.reacting_to.as_deref() == Some(picker_wid.as_str()) {
                                this.reacting_to = None;
                            } else {
                                this.reacting_to = Some(picker_wid.clone());
                            }
                            cx.notify();
                        })),
                );
                col = col.child(actions_row);

                if picker_open {
                    let mut picker = div().flex().gap_1();
                    for &emoji in QUICK_REACTIONS {
                        let mine = peer_reactions.iter().any(|r| {
                            r.message_id == *wid
                                && r.sender_peer_id == my_peer_id
                                && r.emoji == emoji
                        });
                        let p = peer.to_owned();
                        let w = wid.clone();
                        let em = emoji.to_owned();
                        picker = picker.child(
                            Button::new(SharedString::from(format!("pick-{}-{emoji}", m.id)))
                                .label(emoji)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.toggle_reaction(p.clone(), w.clone(), em.clone(), mine, cx)
                                })),
                        );
                    }
                    col = col.child(picker);
                }
            }

            list = list.child(div().flex().when(sent, |d| d.justify_end()).child(col));
        }
        for p in self.preparing.iter().filter(|p| p.peer == peer) {
            list = list.child(
                div().flex().justify_end().child(
                    div()
                        .max_w(px(520.))
                        .px_3()
                        .py_2()
                        .rounded_lg()
                        .border_1()
                        .border_color(rgb(0x1f6feb))
                        .text_sm()
                        .text_color(rgb(0xc9d1d9))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis_middle()
                        .child(transfer::preparing_text(&p.path)),
                ),
            );
        }

        let reply_bar =
            self.reply_to
                .as_ref()
                .filter(|(p, _, _)| p == peer)
                .map(|(_, _, snippet)| {
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_3()
                        .py_1()
                        .border_t_1()
                        .border_color(rgb(0x30363d))
                        .bg(rgb(0x161b22))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(0xc9d1d9))
                                .child(format!("Replying to: {snippet}")),
                        )
                        .child(
                            Button::new("cancel-reply")
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.reply_to = None;
                                    cx.notify();
                                })),
                        )
                });

        let drop_peer = peer.to_owned();
        div()
            .id("conversation")
            .size_full()
            .flex()
            .flex_col()
            .drag_over::<ExternalPaths>(|style, _, _, _| style.bg(rgb(0x161b22)))
            .on_drop(cx.listener(move |this, paths: &ExternalPaths, _, cx| {
                this.offer_paths(drop_peer.clone(), paths.paths().to_vec(), cx)
            }))
            .child(header)
            .children(timer_bar)
            .children(device_banner)
            .children(safety)
            .child(
                div()
                    .id("messages")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(list),
            )
            .children(reply_bar)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .p_3()
                    .border_t_1()
                    .border_color(rgb(0x30363d))
                    .child(
                        Button::new("attach")
                            .label("Attach")
                            .on_click(cx.listener(|this, _, _, cx| this.attach(cx))),
                    )
                    .child(div().flex_1().child(Input::new(&self.composer)))
                    .child(
                        Button::new("send")
                            .label("Send")
                            .primary()
                            .on_click(cx.listener(|this, _, window, cx| this.send(window, cx))),
                    ),
            )
    }
}

/// What the user is asked to do with the verification code (RCP-003-SHOULD-002).
pub const SAS_INSTRUCTIONS: &str = "Compare this code with the one on your contact's device, \
     by voice or in person, not by message. If the codes differ, someone may be \
     intercepting the pairing: choose \"They do not match\".";

/// The 6-digit code in two groups of three.
pub fn sas_spaced(digits: &str) -> String {
    match digits.len() {
        6 => format!("{} {}", &digits[..3], &digits[3..]),
        _ => digits.to_owned(),
    }
}

/// The text of the expiry indicator under a pairing code.
pub fn expiry_label(left: std::time::Duration) -> String {
    let secs = left.as_secs();
    if secs == 0 {
        "This code has expired. Make a new one.".to_owned()
    } else if secs < 60 {
        "Expires in less than a minute".to_owned()
    } else {
        let minutes = secs.div_ceil(60);
        format!(
            "Expires in {minutes} minute{}",
            if minutes == 1 { "" } else { "s" }
        )
    }
}

impl ChatView {
    /// A file's bubble: aligned like a text bubble, outlined until the file is on the other
    /// device (filled once complete), with the name, size, status in words and buttons.
    fn render_transfer(&self, t: &TransferInfo, cx: &mut Context<Self>) -> impl IntoElement {
        let sent = t.direction == Direction::Sent;
        let color = if sent { 0x1f6feb } else { 0x30363d };
        let filled = transfer::filled(t);
        let mut buttons = div().flex().flex_wrap().gap_2();
        for action in transfer::actions(t) {
            let info = t.clone();
            let mut button =
                Button::new(SharedString::from(format!("transfer-{}-{action:?}", t.id)))
                    .label(action.label())
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.transfer_action(&info, action, cx)),
                    );
            if action == Action::Accept {
                button = button.primary();
            }
            buttons = buttons.child(button);
        }
        let mut bubble = div()
            .max_w(px(520.))
            .min_w(px(220.))
            .px_3()
            .py_2()
            .rounded_lg()
            .flex()
            .flex_col()
            .gap_1()
            .border_1()
            .border_color(rgb(color))
            .when(filled, |d| d.bg(rgb(color)))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis_middle()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xffffff))
                            .child(t.name.clone()),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xc9d1d9))
                            .child(transfer::human_size(t.size)),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0xc9d1d9))
                    .child(transfer::status_text(t)),
            );
        if let Some(percent) = transfer::progress_percent(t) {
            bubble = bubble.child(
                Progress::new(SharedString::from(format!("transfer-progress-{}", t.id)))
                    .value(percent),
            );
        }
        div()
            .flex()
            .when(sent, |d| d.justify_end())
            .child(bubble.child(buttons))
    }

    fn render_new_group(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut picker = div().flex().flex_col().gap_1();
        for row in &self.contacts {
            let peer = row.contact.peer_id.clone();
            let checked = self.new_group_members.contains(&peer);
            let label = format!(
                "{} ({})",
                row.contact.name,
                rtci_chat_app::short_id(&row.contact.peer_id)
            );
            picker = picker.child(
                Checkbox::new(SharedString::from(format!("new-group-member-{peer}")))
                    .label(label)
                    .checked(checked)
                    .on_click(cx.listener(move |this, is_checked: &bool, _, cx| {
                        if *is_checked {
                            this.new_group_members.insert(peer.clone());
                        } else {
                            this.new_group_members.remove(&peer);
                        }
                        cx.notify();
                    })),
            );
        }
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(heading("New MLS group (RCP-012)"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(0x8b949e))
                    .child("End-to-end encrypted group chat with RFC 9420 MLS forward secrecy and post-compromise security."),
            )
            .child(Input::new(&self.group_name_input))
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(0x8b949e))
                    .child("Select initial contacts (optional)"),
            )
            .child(picker)
            .child(
                Button::new("create-mls-group")
                    .label("Create group")
                    .primary()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.create_group(window, cx);
                    })),
            )
    }

    fn render_group(&self, group_id: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(group) = self.groups.iter().find(|g| g.group_id == group_id) else {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(0x8b949e))
                .child("Group no longer available.")
                .into_any_element();
        };

        let gid = group.group_id.clone();
        let gid_rot = gid.clone();
        let gid_leave = gid.clone();
        let my_peer = self.app.peer_id().to_owned();

        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .p_3()
            .border_b_1()
            .border_color(rgb(0x30363d))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xe6edf3))
                            .child(group.name.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(0x8b949e)).child(format!(
                        "MLS group {} · epoch {} · {} members",
                        rtci_chat_app::short_id(&group.group_id),
                        group.epoch,
                        group.members.len()
                    ))),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("toggle-group-members")
                            .label(if self.show_group_members {
                                "Hide members"
                            } else {
                                "Members"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_group_members = !this.show_group_members;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("rotate-group-keys")
                            .label("Rotate keys")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.rotate_group_keys(gid_rot.clone(), cx);
                            })),
                    )
                    .child(
                        Button::new("leave-group")
                            .label("Leave")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.leave_group(gid_leave.clone(), cx);
                            })),
                    ),
            );

        let fork_banner = group.fork_detected.then(|| {
            let ep = self
                .group_fork_epoch
                .get(&group.group_id)
                .copied()
                .unwrap_or(group.epoch);
            div()
                .px_3()
                .py_2()
                .bg(rgb(0x3d1d1d))
                .border_b_1()
                .border_color(rgb(0xf85149))
                .text_sm()
                .text_color(rgb(0xffa198))
                .child(format!(
                    "Fork detected at epoch {ep} (RCP-012-MUST-015): conflicting commits observed. Sending is halted."
                ))
        });

        let roster_panel = self.show_group_members.then(|| {
            let mut rows = div().flex().flex_col().gap_1();
            let member_peers: BTreeSet<String> =
                group.members.iter().map(|m| m.peer_id.clone()).collect();
            for peer_id in &member_peers {
                let label = if *peer_id == my_peer {
                    format!("You ({})", rtci_chat_app::short_id(peer_id))
                } else {
                    format!(
                        "{} ({})",
                        self.name_of(peer_id),
                        rtci_chat_app::short_id(peer_id)
                    )
                };
                let gid_rem = gid.clone();
                let pid_rem = peer_id.clone();
                let mut row_el = div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_sm()
                    .text_color(rgb(0xe6edf3))
                    .child(label);
                if *peer_id != my_peer && !group.fork_detected {
                    row_el = row_el.child(
                        Button::new(SharedString::from(format!("rm-member-{peer_id}")))
                            .label("Remove")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.remove_group_member_peer(gid_rem.clone(), pid_rem.clone(), cx);
                            })),
                    );
                }
                rows = rows.child(row_el);
            }
            let gid_add = gid.clone();
            div()
                .p_3()
                .bg(rgb(0x161b22))
                .border_b_1()
                .border_color(rgb(0x30363d))
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0x8b949e))
                        .child("Group members"),
                )
                .child(rows)
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(div().flex_1().child(Input::new(&self.group_add_peer_input)))
                        .child(
                            Button::new("add-group-member-btn")
                                .label("Add member")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let pid = this
                                        .group_add_peer_input
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .to_owned();
                                    this.group_add_peer_input
                                        .update(cx, |s, cx| s.set_value("", window, cx));
                                    this.add_group_member_peer(gid_add.clone(), pid, cx);
                                })),
                        ),
                )
        });

        let mut thread = div().flex().flex_col().gap_2().p_3();
        if let Some(msgs) = self.group_messages.get(group_id) {
            for m in msgs {
                let is_sent = m.direction == Direction::Sent;
                let sender_label = if is_sent {
                    "You".to_owned()
                } else {
                    self.name_of(&m.sender_peer_id)
                };
                thread = thread.child(
                    div()
                        .flex()
                        .flex_col()
                        .when(is_sent, |d| d.items_end())
                        .child(
                            div()
                                .max_w(px(520.))
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(if is_sent {
                                    rgb(0x1f6feb)
                                } else {
                                    rgb(0x21262d)
                                })
                                .text_color(rgb(0xe6edf3))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(0xc9d1d9))
                                        .child(format!("{sender_label} · ep {}", m.epoch)),
                                )
                                .child(m.text.clone()),
                        ),
                );
            }
        }

        let composer_bar = div()
            .flex()
            .gap_2()
            .p_3()
            .border_t_1()
            .border_color(rgb(0x30363d))
            .child(div().flex_1().child(Input::new(&self.group_composer)))
            .child(
                Button::new("send-group-msg")
                    .label("Send")
                    .primary()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.send_group_message(window, cx);
                    })),
            );

        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .children(fork_banner)
            .children(roster_panel)
            .child(
                div()
                    .id("group-thread")
                    .flex_1()
                    .overflow_y_scroll()
                    .child(thread),
            )
            .child(composer_bar)
            .into_any_element()
    }
}

fn heading(text: &'static str) -> impl IntoElement {
    div()
        .text_lg()
        .font_weight(FontWeight::BOLD)
        .text_color(rgb(0xe6edf3))
        .child(text)
}

fn muted(text: &'static str) -> impl IntoElement {
    div()
        .max_w(px(560.))
        .text_sm()
        .text_color(rgb(0x8b949e))
        .child(text)
}

fn render_qr(qr: &QrRows) -> impl IntoElement {
    let module = (240.0 / qr.width as f32).clamp(2.0, 6.0).floor();
    let mut col = div()
        .flex()
        .flex_col()
        .bg(rgb(0xffffff))
        .w(px(module * qr.width as f32));
    for runs in &qr.rows {
        let mut row = div().flex().h(px(module));
        for &(dark, n) in runs {
            row = row.child(div().h_full().w(px(module * n as f32)).bg(rgb(if dark {
                0x000000
            } else {
                0xffffff
            })));
        }
        col = col.child(row);
    }
    col
}

impl Render for ChatView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let main = match (
            &self.pane,
            self.selected.clone(),
            self.selected_group.clone(),
        ) {
            (Pane::Pair, _, _) => self.render_pair(cx).into_any_element(),
            (Pane::NewGroup, _, _) => self.render_new_group(cx).into_any_element(),
            (Pane::Group, _, Some(gid)) => self.render_group(&gid, cx).into_any_element(),
            (Pane::Devices, _, _) => self.render_devices(cx).into_any_element(),
            (Pane::Settings, _, _) => self.settings.clone().into_any_element(),
            (Pane::Chat, Some(peer), _) => self.render_chat(&peer, cx).into_any_element(),
            _ => div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb(0x8b949e))
                .child("Pick a contact or group, or create one.")
                .into_any_element(),
        };
        // RCP-003-MUST-042: while a pairing waits for it, the verification step is on top
        // of whatever pane is open.
        let sas = self.sas.as_ref().map(|sas| {
            div()
                .p_3()
                .child(self.render_sas(sas, cx))
                .into_any_element()
        });
        let link_sas = self.link_sas.as_ref().map(|sas| {
            div()
                .p_3()
                .child(self.render_link_sas(sas, cx))
                .into_any_element()
        });
        let call = self.render_call(cx);
        let mut right = div()
            .flex_1()
            .h_full()
            .flex()
            .flex_col()
            .children(call)
            .children(sas)
            .children(link_sas)
            .child(div().flex_1().min_h_0().child(main));
        if let Some(n) = &self.notice {
            right = right.child(
                div()
                    .px_3()
                    .py_1()
                    .bg(rgb(0x3d1d1d))
                    .text_sm()
                    .text_color(rgb(0xffa198))
                    .child(n.clone()),
            );
        }
        div()
            .size_full()
            .flex()
            .bg(rgb(0x0d1117))
            .child(self.render_sidebar(cx))
            .child(right)
    }
}

/// Start the core on a tokio runtime and open the window.
pub fn main(raw: &[String]) -> anyhow::Result<()> {
    let opts = parse_args(raw)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut config = AppConfig::new(opts.data_dir.clone(), opts.relay_url.clone());
    config.key_storage = opts.key_storage.clone();
    // RCP-003-SHOULD-006: every pairing made here asks for the verification code (the
    // core's default, stated here because the interface below depends on it).
    config.request_sas = true;
    config.pairing_window = std::time::Duration::from_secs(60 * PAIRING_CODE_MINUTES);
    // Received files go to Downloads/RTCI Chat (the core's default is inside the data dir).
    config.downloads_dir = transfer::default_downloads_dir();
    let (app, events) = runtime
        .block_on(rtci_chat_app::start(config))
        .with_context(|| {
            format!(
                "starting with data in {} (the store's key is kept in the OS keychain; on a \
                 machine without one, a new data directory can use --key-storage file)",
                opts.data_dir.display()
            )
        })?;
    eprintln!(
        "rtci-chat-desktop: peer {} relay {} data {}",
        app.peer_id(),
        opts.relay_url,
        opts.data_dir.display()
    );
    run_window(app, events, runtime.handle().clone());
    drop(runtime);
    Ok(())
}

fn run_window(
    app: AppHandle,
    events: UnboundedReceiver<AppEvent>,
    runtime: tokio::runtime::Handle,
) {
    let mut events = Some(events);
    gpui_platform::application().run(move |cx: &mut App| {
        gpui_component::init(cx);
        let bounds = Bounds::centered(None, size(px(1000.), px(680.)), cx);
        let app = app.clone();
        let events = events.take().expect("the window opens once");
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |window, cx| {
                let view = cx.new(|cx| ChatView::new(app, events, runtime, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            },
        )
        .expect("open the RTCI Chat window");
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        assert_eq!(
            path_text(PathState::Offline, None, "Pat", 2),
            "Waiting for Pat to come online (2 messages waiting)"
        );
        assert_eq!(
            path_text(PathState::NoDirectPath, None, "Pat", 0),
            "No direct path to Pat. Either side can add a TURN server in Settings."
        );
        assert_eq!(
            path_text(PathState::Connecting, None, "Pat", 1),
            "Connecting to Pat… (1 message waiting)"
        );
        assert!(path_text(PathState::Direct, None, "Pat", 0).starts_with("Direct"));
        assert!(
            path_text(PathState::Direct, Some(PathRoute::Direct), "Pat", 0).starts_with("Direct")
        );
        // A relayed path is never called direct (the header said "Direct connection" for a
        // connection through a TURN server before).
        assert_eq!(
            path_text(PathState::Direct, Some(PathRoute::OwnTurn), "Pat", 0),
            "Connected through your TURN server, end-to-end encrypted and verified"
        );
        assert!(
            path_text(PathState::Direct, Some(PathRoute::PeerTurn), "Pat", 0)
                .starts_with("Connected through their TURN server")
        );
        assert_eq!(path_badge(PathState::NoDirectPath).0, "no path");
        assert!(path_text(PathState::BindingFailed, None, "Pat", 0).contains("end-to-end check"));
        assert_eq!(path_badge(PathState::BindingFailed).0, "check failed");
    }

    #[test]
    fn media_status_lines() {
        let mut status = crate::call::MediaStatus::default();
        assert_eq!(
            media_status_text(&status, (false, false)),
            "Microphone: starting…  ·  Speaker: starting…"
        );
        status.camera = "FaceTime HD Camera".into();
        status.microphone = "MacBook Pro Microphone".into();
        status.speaker = "No speakers".into();
        assert_eq!(
            media_status_text(&status, (true, false)),
            "Camera: FaceTime HD Camera  ·  Microphone: MacBook Pro Microphone (muted)  ·  \
             Speaker: No speakers"
        );
        assert!(media_status_text(&status, (false, true)).starts_with("Camera: off  ·  "));
    }

    #[test]
    fn call_lines() {
        let mut c = CallInfo {
            call_id: "ab".into(),
            peer_id: "cd".into(),
            video: true,
            incoming: true,
            state: CallState::Incoming,
            local_video: true,
            remote_video: true,
            renegotiable: false,
            remote_device: None,
        };
        assert!(camera_button(false, &c), "a video call has the button");
        assert_eq!(
            call_status_text(&c, "Pat"),
            "Pat is calling you (video call)"
        );
        c.state = CallState::Active;
        assert!(call_status_text(&c, "Pat").starts_with("In a video call with Pat"));
        c.video = false;
        c.state = CallState::Outgoing;
        assert_eq!(call_status_text(&c, "Pat"), "Calling Pat (call)…");
        // An audio call: no camera button with a contact that cannot add video, one with a
        // contact that can once the call is active, and always once the session has video.
        c.state = CallState::Active;
        assert!(!camera_button(false, &c));
        c.renegotiable = true;
        assert!(camera_button(false, &c));
        c.state = CallState::Connecting;
        assert!(!camera_button(false, &c));
        assert!(camera_button(true, &c));
        assert_eq!(
            call_end_text(&CallEnd::RemoteHungUp, "Pat"),
            "Pat ended the call."
        );
        assert!(call_end_text(&CallEnd::Failed("x".into()), "Pat").contains('x'));
    }

    #[test]
    fn safety_number_reads_in_two_lines() {
        let me = "11".repeat(32);
        let them = "22".repeat(32);
        let number = rtci_chat_app::safety_number(&me, &them).unwrap();
        // RCP-002 §10 vector (specs/vectors/RCP-002/safety_number.json), as the PWA shows it.
        assert_eq!(
            number,
            "0203903273 2487506436 7022175877 9751782849 2461095953 2148788959"
        );
        let (a, b) = safety_lines(&number);
        assert_eq!(a, "0203903273 2487506436 7022175877");
        assert_eq!(b, "9751782849 2461095953 2148788959");
    }

    #[test]
    fn relay_lines() {
        assert_eq!(
            relay_text(&RelayState::Registered {
                profile: "signaling-only".into()
            }),
            "Relay: online (signaling-only)"
        );
    }

    // RCP-003-MUST-008: error correction level M or higher. 114 alphanumeric characters
    // fill version 4 at level L (33 modules); at level M version 4 holds 90, so the code
    // shown must be version 5 (37 modules).
    #[test]
    fn qr_code_uses_error_correction_level_m() {
        let text = "A".repeat(114);
        let shown = qr_rows(&text).unwrap();
        assert_eq!(shown.width - 8, 37, "not error correction level M");
    }

    #[test]
    fn expiry_indicator_counts_down() {
        use std::time::Duration;
        assert_eq!(
            expiry_label(Duration::from_secs(600)),
            "Expires in 10 minutes"
        );
        assert_eq!(
            expiry_label(Duration::from_secs(61)),
            "Expires in 2 minutes"
        );
        assert_eq!(expiry_label(Duration::from_secs(60)), "Expires in 1 minute");
        assert_eq!(
            expiry_label(Duration::from_secs(5)),
            "Expires in less than a minute"
        );
        assert!(expiry_label(Duration::ZERO).contains("expired"));
    }

    #[test]
    fn sas_prompt_text() {
        assert_eq!(sas_spaced("448362"), "448 362");
        assert!(SAS_INSTRUCTIONS.contains("by voice or in person"));
    }

    #[test]
    fn qr_rows_are_square_with_quiet_zone() {
        let code = "a1".repeat(130); // the size of a real pairing code
        let qr = qr_rows(&code).expect("encodes");
        assert_eq!(qr.rows.len(), qr.width);
        for row in &qr.rows {
            assert_eq!(row.iter().map(|(_, n)| n).sum::<usize>(), qr.width);
        }
        assert!(qr.rows[0].iter().all(|(dark, _)| !dark));
        // The finder pattern's top-left corner is dark right after the quiet zone.
        assert_eq!(qr.rows[4][0], (false, 4));
        assert!(qr.rows[4][1].0);
    }

    #[test]
    fn args() {
        let o = parse_args(&[
            "--relay".into(),
            "ws://h/ws".into(),
            "--data-dir".into(),
            "/tmp/x".into(),
        ])
        .unwrap();
        assert_eq!(o.relay_url, "ws://h/ws");
        assert_eq!(o.data_dir, PathBuf::from("/tmp/x"));
        assert!(parse_args(&["--bogus".into()]).is_err());
        assert_eq!(parse_args(&[]).unwrap().relay_url, DEFAULT_RELAY);
        // The keychain unless asked otherwise.
        assert!(matches!(o.key_storage, KeyStorage::Keychain));
        let o = parse_args(&["--key-storage".into(), "file".into()]).unwrap();
        assert!(matches!(o.key_storage, KeyStorage::File));
        assert!(parse_args(&["--key-storage".into(), "none".into()]).is_err());
    }

    #[test]
    fn messaging_ux_helpers_format_timers_replies_and_reactions() {
        assert_eq!(timer_button_label(None), "Timer: Off");
        assert_eq!(timer_button_label(Some(300)), "Timer: 5m");
        assert_eq!(timer_button_label(Some(86_400)), "Timer: 24h");

        assert_eq!(reply_snippet("  hello\nsecond line  "), "hello");
        let long = "a".repeat(80);
        assert_eq!(reply_snippet(&long).chars().count(), 60);
        assert!(reply_snippet(&long).ends_with('…'));

        let reactions = vec![
            Reaction {
                message_id: "m1".into(),
                sender_peer_id: "me".into(),
                emoji: "👍".into(),
                timestamp_ms: 1,
            },
            Reaction {
                message_id: "m1".into(),
                sender_peer_id: "peer".into(),
                emoji: "👍".into(),
                timestamp_ms: 2,
            },
            Reaction {
                message_id: "m1".into(),
                sender_peer_id: "peer".into(),
                emoji: "🔥".into(),
                timestamp_ms: 3,
            },
            Reaction {
                message_id: "other".into(),
                sender_peer_id: "me".into(),
                emoji: "❤️".into(),
                timestamp_ms: 4,
            },
        ];
        assert_eq!(
            aggregate_reactions(&reactions, "m1", "me"),
            vec![("👍".into(), 2, true), ("🔥".into(), 1, false)]
        );
    }
}
