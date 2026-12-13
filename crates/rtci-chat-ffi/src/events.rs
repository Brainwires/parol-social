//! Event serialization and multi-mode delivery (poll, blocking wait, and C callback).

use std::collections::VecDeque;
use std::ffi::{CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use rtci_chat_app::{
    AppEvent, CallInfo, ChatMessage, Contact, DeliveryState, DeviceView, GroupCallInfo,
    GroupMessage, GroupView, PathRoute, PathState, RelayState,
};
use serde::Serialize;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::dto::{FfiCallQuality, FfiTransferInfo};

/// Maximum queued JSON events kept in memory when polling without a registered callback.
const MAX_QUEUED_EVENTS: usize = 4096;

/// C callback invoked when an event is delivered by the core event pump.
///
/// `event_json` is a borrowed NUL-terminated UTF-8 JSON string valid only for the duration of
/// the callback invocation; callers that need to retain it must copy it immediately.
pub type RtciChatEventCallback =
    Option<extern "C" fn(event_json: *const c_char, userdata: *mut c_void)>;

/// Internally tagged JSON representation of [`rtci_chat_app::AppEvent`].
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum FfiEvent {
    Relay {
        state: RelayState,
    },
    ContactAdded {
        contact: Contact,
    },
    ContactUpdated {
        contact: Contact,
    },
    PairingCodeClosed,
    ContactRemoved {
        peer_id: String,
    },
    SasVerification {
        peer_id: String,
        digits: String,
        emoji: String,
    },
    PairingComplete {
        peer_id: String,
        sas_verified: bool,
    },
    PairingFailed {
        peer_id: String,
        reason: String,
    },
    LinkSas {
        digits: String,
        emoji: String,
    },
    LinkFailed {
        reason: String,
    },
    DeviceLinked {
        peer_id: String,
        device_id: String,
        link_capable: bool,
    },
    LinkComplete {
        device_id: String,
        confirmed: bool,
    },
    PairingNeedsLinkCapableDevice {
        peer_id: String,
    },
    Path {
        peer_id: String,
        state: PathState,
    },
    PathRoute {
        peer_id: String,
        route: Option<PathRoute>,
    },
    Message {
        message: ChatMessage,
    },
    MessageState {
        peer_id: String,
        id: u64,
        state: DeliveryState,
    },
    ReactionUpdated {
        peer_id: String,
        message_id: String,
        sender_peer_id: String,
        emoji: String,
        remove: bool,
        timestamp_ms: u64,
    },
    EphemeralTimerChanged {
        peer_id: String,
        expires_in_secs: Option<u32>,
    },
    MessagesExpired {
        peer_id: String,
        message_ids: Vec<u64>,
    },
    Notice {
        message: String,
    },
    Call {
        call: CallInfo,
    },
    CallElsewhere {
        call_id: String,
        device_id: String,
        peer_id: Option<String>,
        held: bool,
    },
    Transfer {
        transfer: FfiTransferInfo,
    },
    CallQuality {
        call_id: String,
        quality: FfiCallQuality,
    },
    ContactDeviceAdded {
        peer_id: String,
        device: DeviceView,
    },
    ContactDeviceRemoved {
        peer_id: String,
        device: DeviceView,
    },
    ContactDevices {
        peer_id: String,
        version: u64,
        devices: Vec<DeviceView>,
    },
    ContactDevicesInConflict {
        peer_id: String,
    },
    OwnDevices {
        version: u64,
        devices: Vec<DeviceView>,
    },
    OwnDevicesForked {
        on_every_branch: bool,
        needs_user: bool,
    },
    OwnDeviceRemoved,
    AccountRotated {
        peer_id: String,
    },
    ContactRotated {
        old_peer_id: String,
        new_peer_id: String,
    },
    ClassicalSession {
        peer_id: String,
        device_id: Option<String>,
    },
    NoPostQuantumKey {
        peer_id: String,
        device_id: Option<String>,
    },
    GroupCreated {
        group: GroupView,
    },
    GroupUpdated {
        group: GroupView,
    },
    GroupRemoved {
        group_id: String,
    },
    GroupMessage {
        message: GroupMessage,
    },
    GroupForkDetected {
        group_id: String,
        epoch: u64,
    },
    GroupCall {
        call: GroupCallInfo,
    },
    GroupCallSpeaker {
        call_id: String,
        peer_id: String,
    },
}

impl From<AppEvent> for FfiEvent {
    fn from(event: AppEvent) -> Self {
        match event {
            AppEvent::Relay(state) => Self::Relay { state },
            AppEvent::ContactAdded(contact) => Self::ContactAdded { contact },
            AppEvent::ContactUpdated(contact) => Self::ContactUpdated { contact },
            AppEvent::PairingCodeClosed => Self::PairingCodeClosed,
            AppEvent::ContactRemoved { peer_id } => Self::ContactRemoved { peer_id },
            AppEvent::SasVerification {
                peer_id,
                digits,
                emoji,
            } => Self::SasVerification {
                peer_id,
                digits,
                emoji,
            },
            AppEvent::PairingComplete {
                peer_id,
                sas_verified,
            } => Self::PairingComplete {
                peer_id,
                sas_verified,
            },
            AppEvent::PairingFailed { peer_id, reason } => Self::PairingFailed { peer_id, reason },
            AppEvent::LinkSas { digits, emoji } => Self::LinkSas { digits, emoji },
            AppEvent::LinkFailed { reason } => Self::LinkFailed { reason },
            AppEvent::DeviceLinked {
                peer_id,
                device_id,
                link_capable,
            } => Self::DeviceLinked {
                peer_id,
                device_id,
                link_capable,
            },
            AppEvent::LinkComplete {
                device_id,
                confirmed,
            } => Self::LinkComplete {
                device_id,
                confirmed,
            },
            AppEvent::PairingNeedsLinkCapableDevice { peer_id } => {
                Self::PairingNeedsLinkCapableDevice { peer_id }
            }
            AppEvent::Path { peer_id, state } => Self::Path { peer_id, state },
            AppEvent::PathRoute { peer_id, route } => Self::PathRoute { peer_id, route },
            AppEvent::Message(message) => Self::Message { message },
            AppEvent::MessageState { peer_id, id, state } => {
                Self::MessageState { peer_id, id, state }
            }
            AppEvent::ReactionUpdated {
                peer_id,
                message_id,
                sender_peer_id,
                emoji,
                remove,
                timestamp_ms,
            } => Self::ReactionUpdated {
                peer_id,
                message_id,
                sender_peer_id,
                emoji,
                remove,
                timestamp_ms,
            },
            AppEvent::EphemeralTimerChanged {
                peer_id,
                expires_in_secs,
            } => Self::EphemeralTimerChanged {
                peer_id,
                expires_in_secs,
            },
            AppEvent::MessagesExpired {
                peer_id,
                message_ids,
            } => Self::MessagesExpired {
                peer_id,
                message_ids,
            },
            AppEvent::Notice(message) => Self::Notice { message },
            AppEvent::Call(call) => Self::Call { call },
            AppEvent::CallElsewhere {
                call_id,
                device_id,
                peer_id,
                held,
            } => Self::CallElsewhere {
                call_id,
                device_id,
                peer_id,
                held,
            },
            AppEvent::Transfer(transfer) => Self::Transfer {
                transfer: transfer.into(),
            },
            AppEvent::CallQuality { call_id, quality } => Self::CallQuality {
                call_id,
                quality: quality.into(),
            },
            AppEvent::ContactDeviceAdded { peer_id, device } => {
                Self::ContactDeviceAdded { peer_id, device }
            }
            AppEvent::ContactDeviceRemoved { peer_id, device } => {
                Self::ContactDeviceRemoved { peer_id, device }
            }
            AppEvent::ContactDevices {
                peer_id,
                version,
                devices,
            } => Self::ContactDevices {
                peer_id,
                version,
                devices,
            },
            AppEvent::ContactDevicesInConflict { peer_id } => {
                Self::ContactDevicesInConflict { peer_id }
            }
            AppEvent::OwnDevices { version, devices } => Self::OwnDevices { version, devices },
            AppEvent::OwnDevicesForked {
                on_every_branch,
                needs_user,
            } => Self::OwnDevicesForked {
                on_every_branch,
                needs_user,
            },
            AppEvent::OwnDeviceRemoved => Self::OwnDeviceRemoved,
            AppEvent::AccountRotated { peer_id } => Self::AccountRotated { peer_id },
            AppEvent::ContactRotated {
                old_peer_id,
                new_peer_id,
            } => Self::ContactRotated {
                old_peer_id,
                new_peer_id,
            },
            AppEvent::ClassicalSession { peer_id, device_id } => {
                Self::ClassicalSession { peer_id, device_id }
            }
            AppEvent::NoPostQuantumKey { peer_id, device_id } => {
                Self::NoPostQuantumKey { peer_id, device_id }
            }
            AppEvent::GroupCreated(group) => Self::GroupCreated { group },
            AppEvent::GroupUpdated(group) => Self::GroupUpdated { group },
            AppEvent::GroupRemoved { group_id } => Self::GroupRemoved { group_id },
            AppEvent::GroupMessage(message) => Self::GroupMessage { message },
            AppEvent::GroupForkDetected { group_id, epoch } => {
                Self::GroupForkDetected { group_id, epoch }
            }
            AppEvent::GroupCall(call) => Self::GroupCall { call },
            AppEvent::GroupCallSpeaker { call_id, peer_id } => {
                Self::GroupCallSpeaker { call_id, peer_id }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct CallbackRegistration {
    cb: extern "C" fn(event_json: *const c_char, userdata: *mut c_void),
    userdata: usize,
}

struct EventHubState {
    queue: VecDeque<String>,
    closed: bool,
    callback: Option<CallbackRegistration>,
    callback_in_flight: Option<ThreadId>,
}

/// Thread-safe event queue + callback dispatcher shared between the Tokio pump and FFI calls.
pub(crate) struct EventHub {
    state: Mutex<EventHubState>,
    cv: Condvar,
    callback_notify: Notify,
}

pub(crate) enum PollOutcome {
    Event(String),
    Empty,
    Closed,
}

impl EventHub {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(EventHubState {
                queue: VecDeque::new(),
                closed: false,
                callback: None,
                callback_in_flight: None,
            }),
            cv: Condvar::new(),
            callback_notify: Notify::new(),
        })
    }

    /// Register or clear the event callback.
    ///
    /// When clearing (`callback == None`) from a thread other than the callback thread itself,
    /// this waits until any in-flight callback invocation finishes so the caller can safely
    /// destroy `userdata` immediately upon return.
    pub(crate) fn set_callback(&self, callback: RtciChatEventCallback, userdata: *mut c_void) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.callback = callback.map(|cb| CallbackRegistration {
            cb,
            userdata: userdata as usize,
        });

        if state.callback.is_none() {
            let current = std::thread::current().id();
            while matches!(state.callback_in_flight, Some(tid) if tid != current) {
                state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        } else {
            // Wake the event pump so any previously buffered events drain to the new callback.
            self.callback_notify.notify_one();
        }
    }

    pub(crate) fn mark_closed(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        self.cv.notify_all();
        self.callback_notify.notify_waiters();
    }

    pub(crate) fn poll(&self) -> PollOutcome {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ev) = state.queue.pop_front() {
            PollOutcome::Event(ev)
        } else if state.closed {
            PollOutcome::Closed
        } else {
            PollOutcome::Empty
        }
    }

    pub(crate) fn wait(&self, timeout: Duration) -> PollOutcome {
        if timeout.is_zero() {
            return self.poll();
        }
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(ev) = state.queue.pop_front() {
                return PollOutcome::Event(ev);
            }
            if state.closed {
                return PollOutcome::Closed;
            }
            let now = Instant::now();
            if now >= deadline {
                return PollOutcome::Empty;
            }
            let remaining = deadline - now;
            let (guard, timeout_res) = self
                .cv
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
            if timeout_res.timed_out() {
                if let Some(ev) = state.queue.pop_front() {
                    return PollOutcome::Event(ev);
                }
                return if state.closed {
                    PollOutcome::Closed
                } else {
                    PollOutcome::Empty
                };
            }
        }
    }

    fn push_or_dispatch(&self, json: String) {
        let dispatch = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(reg) = state.callback {
                state.callback_in_flight = Some(std::thread::current().id());
                Some((reg, json))
            } else {
                if state.queue.len() >= MAX_QUEUED_EVENTS {
                    state.queue.pop_front();
                }
                state.queue.push_back(json);
                self.cv.notify_one();
                None
            }
        };

        if let Some((reg, json)) = dispatch {
            self.invoke_callback(reg, &json);
        }
    }

    fn drain_buffered_to_callback(&self) {
        loop {
            let next = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match (state.callback, state.queue.pop_front()) {
                    (Some(reg), Some(ev)) => {
                        state.callback_in_flight = Some(std::thread::current().id());
                        Some((reg, ev))
                    }
                    _ => None,
                }
            };
            match next {
                Some((reg, ev)) => self.invoke_callback(reg, &ev),
                None => break,
            }
        }
    }

    fn invoke_callback(&self, reg: CallbackRegistration, json: &str) {
        let sanitized = json.replace('\0', " ");
        if let Ok(cstr) = CString::new(sanitized) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                (reg.cb)(cstr.as_ptr(), reg.userdata as *mut c_void);
            }));
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.callback_in_flight = None;
        self.cv.notify_all();
    }
}

/// Spawn the background Tokio event pump that translates [`AppEvent`]s into JSON and delivers
/// them into [`EventHub`].
///
/// Signals `ready` once the pump task is running on the Tokio runtime so callers never observe
/// startup starvation before the first event wait.
pub(crate) fn spawn_event_pump(
    handle: &tokio::runtime::Handle,
    mut rx: mpsc::UnboundedReceiver<AppEvent>,
    hub: Arc<EventHub>,
    ready: oneshot::Sender<()>,
) -> tokio::task::JoinHandle<()> {
    handle.spawn(async move {
        let _ = ready.send(());
        let forward = |hub: &EventHub, event: AppEvent| {
            let ffi_event = FfiEvent::from(event);
            if let Ok(json) = serde_json::to_string(&ffi_event) {
                hub.drain_buffered_to_callback();
                hub.push_or_dispatch(json);
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = hub.callback_notify.notified() => {
                    hub.drain_buffered_to_callback();
                }
                maybe_event = rx.recv() => {
                    match maybe_event {
                        Some(event) => {
                            forward(&hub, event);
                            while let Ok(next) = rx.try_recv() {
                                forward(&hub, next);
                            }
                        }
                        None => {
                            hub.mark_closed();
                            break;
                        }
                    }
                }
            }
        }
    })
}
