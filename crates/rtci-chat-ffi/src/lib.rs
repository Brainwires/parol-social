//! # rtci-chat-ffi
//!
//! Hardened ABI v1 C-ABI boundary (`cdylib` + `staticlib` + `rlib`) for hosting the RTCI Chat
//! client core (`rtci-chat-app`) inside iOS (Swift) and Android (Kotlin/JNA/JNI) apps.
//!
//! ## ABI v1 Guarantees
//! - Every fallible entrypoint returns [`RtciChatStatus`] and records human-readable context
//!   in the calling thread's last-error buffer ([`rtci_chat_last_error`]).
//! - Every `extern "C"` entrypoint wraps its body in `std::panic::catch_unwind` so Rust panics
//!   never unwind across FFI (caught panics return [`RtciChatStatus::ErrPanic`]).
//! - All heap strings returned through `char **` out-parameters MUST be released with
//!   [`rtci_chat_string_free`], which zeroizes string bytes before freeing.
//! - Zero MPL-2.0 / GPL / LGPL dependencies (`MIT OR Apache-2.0`).

mod commands;
mod config;
mod dto;
mod error;
mod events;
mod key_provider;

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rtci_chat_app::AppHandle;
use zeroize::Zeroize as _;

use crate::commands::{FfiCommand, dispatch_command};
use crate::config::FfiConfig;
use crate::dto::FfiContactView;
use crate::error::{FfiError, ffi_guard, last_error_ptr};
use crate::events::{EventHub, PollOutcome, spawn_event_pump};

pub use crate::error::RtciChatStatus;
pub use crate::events::RtciChatEventCallback;

/// C-ABI version constant. Callers should verify `rtci_chat_abi_version() == RTCI_CHAT_ABI_VERSION`.
pub const RTCI_CHAT_ABI_VERSION: u32 = 1;

struct LiveCore {
    app: AppHandle,
    pump_task: tokio::task::JoinHandle<()>,
}

/// Opaque client handle owning an embedded Tokio runtime, an active [`AppHandle`], and its
/// event pump bridge.
///
/// Created by [`rtci_chat_open`] and destroyed by [`rtci_chat_close`]. Thread-safe for
/// concurrent command dispatch and event polling; [`rtci_chat_close`] requires exclusive
/// ownership (no concurrent calls on the same handle).
pub struct RtciChatHandle {
    runtime: tokio::runtime::Runtime,
    decoy_mode: bool,
    hub: Arc<EventHub>,
    live: Mutex<Option<LiveCore>>,
}

impl RtciChatHandle {
    fn clone_app(&self) -> Result<AppHandle, FfiError> {
        let guard = self.live.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(|live| live.app.clone())
            .ok_or(FfiError::Closed)
    }

    fn shutdown_core(&self) {
        let live = {
            let mut guard = self.live.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(live) = live {
            self.runtime.block_on(async move {
                live.app.shutdown().await;
                let _ = live.pump_task.await;
            });
        }
        self.hub.mark_closed();
    }
}

/// Return the compiled C-ABI version (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn rtci_chat_abi_version() -> u32 {
    RTCI_CHAT_ABI_VERSION
}

/// Return a borrowed pointer to the last error message on the calling thread, or `NULL` if
/// the last `rtci_chat_*` call on this thread succeeded.
///
/// The returned pointer remains valid until the next `rtci_chat_*` call on the same thread.
/// Do NOT pass this pointer to [`rtci_chat_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn rtci_chat_last_error() -> *const c_char {
    match catch_unwind(AssertUnwindSafe(last_error_ptr)) {
        Ok(ptr) => ptr,
        Err(_) => ptr::null(),
    }
}

/// Zeroize and free a NUL-terminated UTF-8 string returned by an `rtci_chat_*` function.
///
/// Passing `NULL` is a safe no-op.
///
/// # Safety
/// `ptr` must be either `NULL` or a pointer previously written by this library into a `char **`
/// out-parameter, and must not be freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: Caller guarantees `ptr` came from `into_raw_c_string`.
            let mut bytes = unsafe { CString::from_raw(ptr) }.into_bytes_with_nul();
            bytes.zeroize();
        }
    }));
}

/// Open a new RTCI Chat mobile core instance from a JSON configuration string.
///
/// On success, writes a non-null handle into `*out_handle` and returns [`RtciChatStatus::Ok`].
/// On failure, writes `NULL` into `*out_handle` (when non-null) and records details in
/// [`rtci_chat_last_error`].
///
/// # Safety
/// - `config_json` must point to a valid NUL-terminated UTF-8 C string.
/// - `out_handle` must be a valid, writable pointer to `*mut RtciChatHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_open(
    config_json: *const c_char,
    out_handle: *mut *mut RtciChatHandle,
) -> RtciChatStatus {
    ffi_guard(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullArg("out_handle"));
        }
        // SAFETY: Checked non-null above.
        unsafe {
            *out_handle = ptr::null_mut();
        }

        let cfg_str = read_c_str(config_json, "config_json")?;
        let ffi_cfg: FfiConfig =
            serde_json::from_str(cfg_str).map_err(|e| FfiError::InvalidJson(e.to_string()))?;
        let resolved = ffi_cfg.into_resolved()?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(resolved.worker_threads)
            .thread_name("rtci-chat-ffi")
            .enable_all()
            .build()
            .map_err(|e| FfiError::Runtime(format!("failed to create Tokio runtime: {e}")))?;

        let (app, event_rx) = runtime.block_on(rtci_chat_app::start(resolved.app))?;
        let hub = EventHub::new();
        let (pump_ready_tx, pump_ready_rx) = tokio::sync::oneshot::channel();
        let pump_task =
            spawn_event_pump(runtime.handle(), event_rx, Arc::clone(&hub), pump_ready_tx);
        let _ = runtime.block_on(pump_ready_rx);

        let boxed = Box::new(RtciChatHandle {
            runtime,
            decoy_mode: resolved.decoy_mode,
            hub,
            live: Mutex::new(Some(LiveCore { app, pump_task })),
        });

        // SAFETY: `out_handle` was checked non-null above.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        Ok(())
    })
}

/// Gracefully shut down the core without freeing the handle memory yet.
///
/// Subsequent command calls on `handle` will return [`RtciChatStatus::ErrClosed`] until
/// [`rtci_chat_close`] releases the handle. Safe to call more than once.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`rtci_chat_open`] that has not been passed
/// to [`rtci_chat_close`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_shutdown(handle: *mut RtciChatHandle) -> RtciChatStatus {
    ffi_guard(|| {
        let h = borrow_handle(handle)?;
        h.shutdown_core();
        Ok(())
    })
}

/// Shut down the core (if still running), stop the embedded runtime, and free `handle`.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`rtci_chat_open`], must not be used after
/// this call, and must not have concurrent calls in flight on other threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_close(handle: *mut RtciChatHandle) -> RtciChatStatus {
    ffi_guard(|| {
        if handle.is_null() {
            return Err(FfiError::NullArg("handle"));
        }
        // SAFETY: Caller transfers exclusive ownership of `handle`.
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.hub.set_callback(None, ptr::null_mut());
        boxed.shutdown_core();
        drop(boxed);
        Ok(())
    })
}

/// Dispatch an arbitrary JSON command to the core.
///
/// `out_result_json` is optional: when non-null, a newly allocated JSON response string is
/// written to `*out_result_json` and must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid open handle from [`rtci_chat_open`].
/// - `cmd_json` must be a valid NUL-terminated UTF-8 string.
/// - `out_result_json`, if non-null, must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_send_command_json(
    handle: *mut RtciChatHandle,
    cmd_json: *const c_char,
    out_result_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        init_out_ptr(out_result_json);
        let h = borrow_handle(handle)?;
        let cmd_str = read_c_str(cmd_json, "cmd_json")?;
        let cmd: FfiCommand =
            serde_json::from_str(cmd_str).map_err(|e| FfiError::InvalidJson(e.to_string()))?;

        let app = h.clone_app()?;
        let outcome = h
            .runtime
            .block_on(dispatch_command(&app, h.decoy_mode, cmd))?;

        if outcome.did_shutdown {
            h.shutdown_core();
        }
        write_optional_out_string(out_result_json, outcome.result_json)?;
        Ok(())
    })
}

/// Return this account's hex `PeerId` (`SHA-256(Ed25519_pubkey)`).
///
/// The returned string must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_peer_id` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_peer_id(
    handle: *const RtciChatHandle,
    out_peer_id: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_peer_id, "out_peer_id")?;
        let h = borrow_handle(handle)?;
        let app = h.clone_app()?;
        write_required_out_string(out_peer_id, app.peer_id().to_owned())
    })
}

/// Return this device's hex device ID (RCP-014 §3.1).
///
/// The returned string must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_device_id` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_device_id(
    handle: *const RtciChatHandle,
    out_device_id: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_device_id, "out_device_id")?;
        let h = borrow_handle(handle)?;
        let app = h.clone_app()?;
        write_required_out_string(out_device_id, app.device_id().to_owned())
    })
}

/// Query whether this handle was opened in decoy mode.
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_decoy` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_is_decoy_mode(
    handle: *const RtciChatHandle,
    out_decoy: *mut bool,
) -> RtciChatStatus {
    ffi_guard(|| {
        if out_decoy.is_null() {
            return Err(FfiError::NullArg("out_decoy"));
        }
        let h = borrow_handle(handle)?;
        // SAFETY: Checked non-null above.
        unsafe {
            *out_decoy = h.decoy_mode;
        }
        Ok(())
    })
}

/// Send an encrypted text message to `peer_id`.
///
/// `out_message_json` is optional: when non-null, writes the serialized `ChatMessage` JSON
/// (must be freed with [`rtci_chat_string_free`]).
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `peer_id` and `text` must be valid NUL-terminated UTF-8 strings.
/// - `out_message_json`, if non-null, must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_send_message(
    handle: *mut RtciChatHandle,
    peer_id: *const c_char,
    text: *const c_char,
    out_message_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        init_out_ptr(out_message_json);
        let h = borrow_handle(handle)?;
        let peer_id = read_c_str(peer_id, "peer_id")?;
        let text = read_c_str(text, "text")?;
        let app = h.clone_app()?;
        let msg = h.runtime.block_on(app.send_text(peer_id, text))?;
        let json = serde_json::to_string(&msg).map_err(|e| FfiError::Runtime(e.to_string()))?;
        write_optional_out_string(out_message_json, json)
    })
}

/// List all paired contacts with their live connection and session state as a JSON array.
///
/// The returned string must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_contacts_json` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_list_contacts(
    handle: *mut RtciChatHandle,
    out_contacts_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_contacts_json, "out_contacts_json")?;
        let h = borrow_handle(handle)?;
        let app = h.clone_app()?;
        let snap = h.runtime.block_on(app.snapshot())?;
        let contacts: Vec<FfiContactView> = snap
            .contacts
            .into_iter()
            .map(FfiContactView::from)
            .collect();
        let json =
            serde_json::to_string(&contacts).map_err(|e| FfiError::Runtime(e.to_string()))?;
        write_required_out_string(out_contacts_json, json)
    })
}

/// Start an end-to-end encrypted 1:1 audio or video call with `peer_id`.
///
/// `out_call_json` is optional: when non-null, writes the serialized `CallInfo` JSON
/// (must be freed with [`rtci_chat_string_free`]).
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `peer_id` must be a valid NUL-terminated UTF-8 string.
/// - `out_call_json`, if non-null, must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_start_call(
    handle: *mut RtciChatHandle,
    peer_id: *const c_char,
    video: bool,
    out_call_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        init_out_ptr(out_call_json);
        let h = borrow_handle(handle)?;
        let peer_id = read_c_str(peer_id, "peer_id")?;
        let app = h.clone_app()?;
        let info = h.runtime.block_on(app.start_call(peer_id, video))?;
        let json = serde_json::to_string(&info).map_err(|e| FfiError::Runtime(e.to_string()))?;
        write_optional_out_string(out_call_json, json)
    })
}

/// Hang up an outgoing, connecting, or active call.
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `call_id` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_hangup_call(
    handle: *mut RtciChatHandle,
    call_id: *const c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        let h = borrow_handle(handle)?;
        let call_id = read_c_str(call_id, "call_id")?;
        let app = h.clone_app()?;
        app.hangup(call_id);
        Ok(())
    })
}

/// Generate a multi-device link code (RCP-014 §6) for linking this device to an existing
/// account.
///
/// The returned string must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_code` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_generate_link_code(
    handle: *mut RtciChatHandle,
    out_code: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_code, "out_code")?;
        let h = borrow_handle(handle)?;
        let app = h.clone_app()?;
        let code = h.runtime.block_on(app.start_device_link())?;
        write_required_out_string(out_code, code)
    })
}

/// Generate a contact pairing code (RCP-003 base45 QR payload).
///
/// The returned string must be freed with [`rtci_chat_string_free`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_code` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_create_pairing_code(
    handle: *mut RtciChatHandle,
    out_code: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_code, "out_code")?;
        let h = borrow_handle(handle)?;
        let app = h.clone_app()?;
        let code = h.runtime.block_on(app.create_pairing_code())?;
        write_required_out_string(out_code, code)
    })
}

/// Non-blocking poll for the next queued event JSON.
///
/// - If an event is available: writes a heap-allocated JSON string to `*out_json` (free with
///   [`rtci_chat_string_free`]) and returns [`RtciChatStatus::Ok`].
/// - If no event is queued and the handle is still open: writes `NULL` to `*out_json` and
///   returns [`RtciChatStatus::Ok`].
/// - If the handle is closed and the queue is drained: writes `NULL` to `*out_json` and
///   returns [`RtciChatStatus::ErrClosed`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_json` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_poll_event_json(
    handle: *mut RtciChatHandle,
    out_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_json, "out_json")?;
        let h = borrow_handle(handle)?;
        match h.hub.poll() {
            PollOutcome::Event(json) => write_required_out_string(out_json, json),
            PollOutcome::Empty => Ok(()),
            PollOutcome::Closed => Err(FfiError::Closed),
        }
    })
}

/// Wait up to `timeout_ms` milliseconds for the next queued event JSON.
///
/// Semantics on event / timeout / closed match [`rtci_chat_poll_event_json`].
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `out_json` must be non-null and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_wait_event_json(
    handle: *mut RtciChatHandle,
    timeout_ms: u32,
    out_json: *mut *mut c_char,
) -> RtciChatStatus {
    ffi_guard(|| {
        require_out_ptr(out_json, "out_json")?;
        let h = borrow_handle(handle)?;
        match h.hub.wait(Duration::from_millis(u64::from(timeout_ms))) {
            PollOutcome::Event(json) => write_required_out_string(out_json, json),
            PollOutcome::Empty => Ok(()),
            PollOutcome::Closed => Err(FfiError::Closed),
        }
    })
}

/// Register (or clear by passing `NULL`) a C callback for push-based event delivery.
///
/// When registered, buffered events are drained in FIFO order to `callback` and future events
/// are pushed directly instead of accumulating in the poll queue. Passing `NULL` restores
/// queue-based polling and waits for any in-flight callback invocation on another thread to
/// complete before returning.
///
/// # Safety
/// - `handle` must be a valid handle from [`rtci_chat_open`].
/// - `userdata` must remain valid for as long as `callback` is registered (until cleared or
///   [`rtci_chat_close`] completes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtci_chat_set_event_callback(
    handle: *mut RtciChatHandle,
    callback: RtciChatEventCallback,
    userdata: *mut c_void,
) -> RtciChatStatus {
    ffi_guard(|| {
        let h = borrow_handle(handle)?;
        h.hub.set_callback(callback, userdata);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Internal FFI pointer / string helpers
// ---------------------------------------------------------------------------

fn borrow_handle<'a>(handle: *const RtciChatHandle) -> Result<&'a RtciChatHandle, FfiError> {
    if handle.is_null() {
        return Err(FfiError::NullArg("handle"));
    }
    // SAFETY: Caller guarantees `handle` is a live `RtciChatHandle`.
    Ok(unsafe { &*handle })
}

fn read_c_str<'a>(ptr: *const c_char, name: &'static str) -> Result<&'a str, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::NullArg(name));
    }
    // SAFETY: Caller guarantees `ptr` points to a NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map_err(|e| FfiError::InvalidUtf8(name, e.to_string()))
}

fn init_out_ptr(out: *mut *mut c_char) {
    if !out.is_null() {
        // SAFETY: Checked non-null above.
        unsafe {
            *out = ptr::null_mut();
        }
    }
}

fn require_out_ptr(out: *mut *mut c_char, name: &'static str) -> Result<(), FfiError> {
    if out.is_null() {
        return Err(FfiError::NullArg(name));
    }
    // SAFETY: Checked non-null above.
    unsafe {
        *out = ptr::null_mut();
    }
    Ok(())
}

fn into_raw_c_string(mut value: String) -> Result<*mut c_char, FfiError> {
    if value.contains('\0') {
        let sanitized = value.replace('\0', " ");
        value.zeroize();
        value = sanitized;
    }
    let cstr = CString::new(value).map_err(|e| FfiError::Runtime(e.to_string()))?;
    Ok(cstr.into_raw())
}

fn write_required_out_string(out: *mut *mut c_char, value: String) -> Result<(), FfiError> {
    let raw = into_raw_c_string(value)?;
    // SAFETY: Caller already validated `out` is non-null.
    unsafe {
        *out = raw;
    }
    Ok(())
}

fn write_optional_out_string(out: *mut *mut c_char, value: String) -> Result<(), FfiError> {
    if out.is_null() {
        let mut v = value;
        v.zeroize();
        return Ok(());
    }
    write_required_out_string(out, value)
}

#[cfg(test)]
mod panic_boundary_tests {
    use super::*;

    #[test]
    fn ffi_guard_contains_panics_and_sets_last_error() {
        let status = ffi_guard(|| -> Result<(), FfiError> {
            panic!("synthetic panic across ffi");
        });
        assert_eq!(status, RtciChatStatus::ErrPanic);
        let err_ptr = rtci_chat_last_error();
        assert!(!err_ptr.is_null());
        let err = unsafe { CStr::from_ptr(err_ptr) }.to_str().unwrap();
        assert!(err.contains("synthetic panic across ffi"), "got: {err}");
    }

    #[test]
    fn ffi_guard_contains_non_string_panic_payload() {
        let status = ffi_guard(|| -> Result<(), FfiError> {
            std::panic::panic_any(42u32);
        });
        assert_eq!(status, RtciChatStatus::ErrPanic);
        let err_ptr = rtci_chat_last_error();
        assert!(!err_ptr.is_null());
        let err = unsafe { CStr::from_ptr(err_ptr) }.to_str().unwrap();
        assert!(err.contains("panic caught"), "got: {err}");
    }
}
