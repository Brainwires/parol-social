//! End-to-end integration tests for the `rtci-chat-ffi` C-ABI v1 surface.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use rtci_chat_ffi::{
    RTCI_CHAT_ABI_VERSION, RtciChatHandle, RtciChatStatus, rtci_chat_abi_version, rtci_chat_close,
    rtci_chat_create_pairing_code, rtci_chat_device_id, rtci_chat_generate_link_code,
    rtci_chat_hangup_call, rtci_chat_is_decoy_mode, rtci_chat_last_error, rtci_chat_list_contacts,
    rtci_chat_open, rtci_chat_peer_id, rtci_chat_poll_event_json, rtci_chat_send_command_json,
    rtci_chat_send_message, rtci_chat_set_event_callback, rtci_chat_shutdown, rtci_chat_start_call,
    rtci_chat_string_free, rtci_chat_wait_event_json,
};
use serde_json::{Value, json};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rtci-chat-ffi-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path_str(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn c_str(s: &str) -> CString {
    CString::new(s).unwrap()
}

unsafe fn take_owned_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null FFI string");
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    unsafe { rtci_chat_string_free(ptr) };
    text
}

fn last_error_string() -> Option<String> {
    let ptr = rtci_chat_last_error();
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned())
    }
}

fn open_handle(cfg: Value) -> *mut RtciChatHandle {
    let cfg_c = c_str(&cfg.to_string());
    let mut handle: *mut RtciChatHandle = ptr::null_mut();
    let status = unsafe { rtci_chat_open(cfg_c.as_ptr(), &mut handle) };
    assert_eq!(
        status,
        RtciChatStatus::Ok,
        "rtci_chat_open failed: {:?}",
        last_error_string()
    );
    assert!(!handle.is_null());
    assert!(last_error_string().is_none());
    handle
}

#[test]
fn abi_version_is_v1() {
    assert_eq!(rtci_chat_abi_version(), 1);
    assert_eq!(rtci_chat_abi_version(), RTCI_CHAT_ABI_VERSION);
}

#[test]
fn null_pointer_and_utf8_and_json_validation() {
    // Freeing NULL is a safe no-op.
    unsafe { rtci_chat_string_free(ptr::null_mut()) };

    // Null config / out_handle checks.
    let mut out_handle: *mut RtciChatHandle = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_open(ptr::null(), &mut out_handle) },
        RtciChatStatus::ErrNullArg
    );
    assert!(last_error_string().unwrap().contains("config_json"));

    let valid_cfg = c_str("{}");
    assert_eq!(
        unsafe { rtci_chat_open(valid_cfg.as_ptr(), ptr::null_mut()) },
        RtciChatStatus::ErrNullArg
    );
    assert!(last_error_string().unwrap().contains("out_handle"));

    // Invalid UTF-8 bytes in config_json.
    let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
    assert_eq!(
        unsafe { rtci_chat_open(bad_utf8.as_ptr().cast(), &mut out_handle) },
        RtciChatStatus::ErrInvalidUtf8
    );
    assert!(out_handle.is_null());
    assert!(last_error_string().unwrap().contains("UTF-8"));

    // Malformed JSON.
    let bad_json = c_str("{not valid json");
    assert_eq!(
        unsafe { rtci_chat_open(bad_json.as_ptr(), &mut out_handle) },
        RtciChatStatus::ErrInvalidJson
    );
    assert!(out_handle.is_null());

    // Conflicting key sources rejected cleanly.
    let conflict = c_str(
        &json!({
            "data_dir": "/tmp/unused",
            "relay_url": "wss://127.0.0.1:1/ws",
            "store_key_hex": "00".repeat(32),
            "passphrase": "secret"
        })
        .to_string(),
    );
    assert_eq!(
        unsafe { rtci_chat_open(conflict.as_ptr(), &mut out_handle) },
        RtciChatStatus::ErrInvalidJson
    );

    // Wrong key hex length rejected cleanly.
    let bad_key = c_str(
        &json!({
            "data_dir": "/tmp/unused",
            "relay_url": "wss://127.0.0.1:1/ws",
            "store_key_hex": "abcd"
        })
        .to_string(),
    );
    assert_eq!(
        unsafe { rtci_chat_open(bad_key.as_ptr(), &mut out_handle) },
        RtciChatStatus::ErrInvalidJson
    );

    // Null handle checks across the API.
    let mut out_str: *mut c_char = ptr::null_mut();
    let mut out_bool = false;
    let dummy = c_str("x");
    assert_eq!(
        unsafe { rtci_chat_close(ptr::null_mut()) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_shutdown(ptr::null_mut()) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_peer_id(ptr::null(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_device_id(ptr::null(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_is_decoy_mode(ptr::null(), &mut out_bool) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_send_command_json(ptr::null_mut(), dummy.as_ptr(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe {
            rtci_chat_send_message(
                ptr::null_mut(),
                dummy.as_ptr(),
                dummy.as_ptr(),
                &mut out_str,
            )
        },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_list_contacts(ptr::null_mut(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_start_call(ptr::null_mut(), dummy.as_ptr(), false, &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_hangup_call(ptr::null_mut(), dummy.as_ptr()) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_generate_link_code(ptr::null_mut(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_create_pairing_code(ptr::null_mut(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_poll_event_json(ptr::null_mut(), &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_wait_event_json(ptr::null_mut(), 10, &mut out_str) },
        RtciChatStatus::ErrNullArg
    );
    assert_eq!(
        unsafe { rtci_chat_set_event_callback(ptr::null_mut(), None, ptr::null_mut()) },
        RtciChatStatus::ErrNullArg
    );
}

#[test]
fn full_lifecycle_commands_and_poll_wait_events() {
    let dir = TempDir::new("lifecycle");
    let handle = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "stun_servers": [],
        "worker_threads": 1
    }));

    // Peer ID & Device ID.
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_peer_id(handle, &mut out) },
        RtciChatStatus::Ok
    );
    let peer_id = unsafe { take_owned_string(out) };
    assert_eq!(peer_id.len(), 64);

    assert_eq!(
        unsafe { rtci_chat_device_id(handle, &mut out) },
        RtciChatStatus::Ok
    );
    let device_id = unsafe { take_owned_string(out) };
    assert_eq!(device_id.len(), 64);

    let mut is_decoy = true;
    assert_eq!(
        unsafe { rtci_chat_is_decoy_mode(handle, &mut is_decoy) },
        RtciChatStatus::Ok
    );
    assert!(!is_decoy);

    // Contacts list is initially empty.
    assert_eq!(
        unsafe { rtci_chat_list_contacts(handle, &mut out) },
        RtciChatStatus::Ok
    );
    let contacts: Value = serde_json::from_str(&unsafe { take_owned_string(out) }).unwrap();
    assert_eq!(contacts, json!([]));

    // Pairing code & device link code.
    assert_eq!(
        unsafe { rtci_chat_create_pairing_code(handle, &mut out) },
        RtciChatStatus::Ok
    );
    let pairing_code = unsafe { take_owned_string(out) };
    assert!(!pairing_code.is_empty());

    assert_eq!(
        unsafe { rtci_chat_generate_link_code(handle, &mut out) },
        RtciChatStatus::Ok
    );
    let link_code = unsafe { take_owned_string(out) };
    assert!(!link_code.is_empty());

    // Generic JSON command dispatch: snapshot + set_bandwidth_mode (emits Notice event).
    let snap_cmd = c_str(r#"{"cmd":"snapshot"}"#);
    assert_eq!(
        unsafe { rtci_chat_send_command_json(handle, snap_cmd.as_ptr(), &mut out) },
        RtciChatStatus::Ok
    );
    let snap: Value = serde_json::from_str(&unsafe { take_owned_string(out) }).unwrap();
    assert_eq!(snap["peer_id"], peer_id);
    assert_eq!(snap["device_id"], device_id);
    assert_eq!(snap["decoy_mode"], false);
    assert_eq!(snap["bandwidth_mode"], "normal");

    let bw_cmd = c_str(r#"{"cmd":"set_bandwidth_mode","mode":"low"}"#);
    assert_eq!(
        unsafe { rtci_chat_send_command_json(handle, bw_cmd.as_ptr(), &mut out) },
        RtciChatStatus::Ok
    );
    let bw_res: Value = serde_json::from_str(&unsafe { take_owned_string(out) }).unwrap();
    assert!(bw_res["warning"].as_str().is_some_and(|s| !s.is_empty()));

    // Sending a message or starting a call to an unknown peer returns ErrRuntime.
    let unknown_peer = c_str(&"ab".repeat(32));
    let hello = c_str("hello");
    assert_eq!(
        unsafe { rtci_chat_send_message(handle, unknown_peer.as_ptr(), hello.as_ptr(), &mut out) },
        RtciChatStatus::ErrRuntime
    );
    assert!(out.is_null());
    let send_err = last_error_string().unwrap();
    assert!(
        send_err.contains("no secure session") || send_err.contains("unknown contact"),
        "unexpected send_message error: {send_err}"
    );

    assert_eq!(
        unsafe { rtci_chat_start_call(handle, unknown_peer.as_ptr(), false, &mut out) },
        RtciChatStatus::ErrRuntime
    );
    assert!(out.is_null());

    // Hangup for an unknown call_id is an async fire-and-forget command -> Ok.
    let fake_call = c_str("00000000000000000000000000000000");
    assert_eq!(
        unsafe { rtci_chat_hangup_call(handle, fake_call.as_ptr()) },
        RtciChatStatus::Ok
    );

    // Wait/poll events and confirm we observe the Notice event from set_bandwidth_mode.
    let mut saw_notice = false;
    let mut seen_types = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_notice {
        let mut ev_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { rtci_chat_wait_event_json(handle, 250, &mut ev_ptr) },
            RtciChatStatus::Ok
        );
        if !ev_ptr.is_null() {
            let ev: Value = serde_json::from_str(&unsafe { take_owned_string(ev_ptr) }).unwrap();
            if let Some(ty) = ev["type"].as_str() {
                seen_types.push(ty.to_owned());
            }
            if ev["type"] == "notice" {
                saw_notice = true;
            }
        }
    }
    assert!(
        saw_notice,
        "expected a notice event from set_bandwidth_mode (saw: {seen_types:?})"
    );

    // Drain any remaining events via non-blocking poll, then check empty poll returns Ok + NULL.
    for _ in 0..32 {
        let mut ev_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe { rtci_chat_poll_event_json(handle, &mut ev_ptr) },
            RtciChatStatus::Ok
        );
        if ev_ptr.is_null() {
            break;
        }
        unsafe { rtci_chat_string_free(ev_ptr) };
    }

    // Shutdown transitions handle into Closed state before rtci_chat_close frees it.
    assert_eq!(unsafe { rtci_chat_shutdown(handle) }, RtciChatStatus::Ok);
    assert_eq!(
        unsafe { rtci_chat_peer_id(handle, &mut out) },
        RtciChatStatus::ErrClosed
    );
    assert_eq!(
        unsafe { rtci_chat_list_contacts(handle, &mut out) },
        RtciChatStatus::ErrClosed
    );

    // Drain any remaining queued events until ErrClosed is returned.
    loop {
        let mut ev_ptr: *mut c_char = ptr::null_mut();
        let st = unsafe { rtci_chat_poll_event_json(handle, &mut ev_ptr) };
        if !ev_ptr.is_null() {
            unsafe { rtci_chat_string_free(ev_ptr) };
            continue;
        }
        assert_eq!(st, RtciChatStatus::ErrClosed);
        break;
    }

    assert_eq!(unsafe { rtci_chat_close(handle) }, RtciChatStatus::Ok);
}

struct CallbackSink {
    events: Mutex<Vec<Value>>,
    cv: Condvar,
}

extern "C" fn test_event_callback(event_json: *const c_char, userdata: *mut c_void) {
    if event_json.is_null() || userdata.is_null() {
        return;
    }
    let sink = unsafe { &*(userdata as *const CallbackSink) };
    let text = unsafe { CStr::from_ptr(event_json) }.to_str().unwrap();
    let val: Value = serde_json::from_str(text).unwrap();
    let mut guard = sink.events.lock().unwrap();
    guard.push(val);
    sink.cv.notify_all();
}

#[test]
fn event_callback_receives_events_and_clears_cleanly() {
    let dir = TempDir::new("callback");
    let handle = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "stun_servers": [],
        "worker_threads": 1
    }));

    let sink = Box::new(CallbackSink {
        events: Mutex::new(Vec::new()),
        cv: Condvar::new(),
    });
    let sink_ptr = (&*sink as *const CallbackSink) as *mut c_void;

    assert_eq!(
        unsafe { rtci_chat_set_event_callback(handle, Some(test_event_callback), sink_ptr) },
        RtciChatStatus::Ok
    );

    // Emit a Notice event through set_bandwidth_mode.
    let cmd = c_str(r#"{"cmd":"set_bandwidth_mode","mode":"high"}"#);
    assert_eq!(
        unsafe { rtci_chat_send_command_json(handle, cmd.as_ptr(), ptr::null_mut()) },
        RtciChatStatus::Ok
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut guard = sink.events.lock().unwrap();
    while !guard.iter().any(|v| v["type"] == "notice") {
        let now = Instant::now();
        assert!(
            now < deadline,
            "timed out waiting for callback notice event"
        );
        let (g, _) = sink.cv.wait_timeout(guard, deadline - now).unwrap();
        guard = g;
    }
    drop(guard);

    // Clear callback before dropping `sink` and closing handle.
    assert_eq!(
        unsafe { rtci_chat_set_event_callback(handle, None, ptr::null_mut()) },
        RtciChatStatus::Ok
    );
    drop(sink);
    assert_eq!(unsafe { rtci_chat_close(handle) }, RtciChatStatus::Ok);
}

#[test]
fn platform_key_hex_and_base64_persist_and_reject_wrong_key() {
    let dir = TempDir::new("platform-key-hex");
    let key_hex = "11".repeat(32);
    let wrong_key_hex = "22".repeat(32);

    // First open creates the SQLCipher store and wraps its key under `key_hex`.
    let h1 = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "store_key_hex": key_hex,
        "stun_servers": [],
        "worker_threads": 1
    }));
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_peer_id(h1, &mut out) },
        RtciChatStatus::Ok
    );
    let peer_id_1 = unsafe { take_owned_string(out) };
    assert_eq!(unsafe { rtci_chat_close(h1) }, RtciChatStatus::Ok);

    // Reopening with the exact same key preserves the identity.
    let h2 = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "store_key_hex": key_hex,
        "stun_servers": [],
        "worker_threads": 1
    }));
    assert_eq!(
        unsafe { rtci_chat_peer_id(h2, &mut out) },
        RtciChatStatus::Ok
    );
    let peer_id_2 = unsafe { take_owned_string(out) };
    assert_eq!(peer_id_1, peer_id_2);
    assert_eq!(unsafe { rtci_chat_close(h2) }, RtciChatStatus::Ok);

    // Reopening with the same 32 bytes encoded as base64 also succeeds.
    let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    let h3 = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "store_key_base64": key_b64,
        "stun_servers": [],
        "worker_threads": 1
    }));
    assert_eq!(
        unsafe { rtci_chat_peer_id(h3, &mut out) },
        RtciChatStatus::Ok
    );
    assert_eq!(unsafe { take_owned_string(out) }, peer_id_1);
    assert_eq!(unsafe { rtci_chat_close(h3) }, RtciChatStatus::Ok);

    // Reopening with a wrong key fails cleanly without leaking key material.
    let wrong_cfg = c_str(
        &json!({
            "data_dir": dir.path_str(),
            "relay_url": "wss://127.0.0.1:1/ws",
            "store_key_hex": wrong_key_hex,
            "stun_servers": [],
            "worker_threads": 1
        })
        .to_string(),
    );
    let mut bad_handle: *mut RtciChatHandle = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_open(wrong_cfg.as_ptr(), &mut bad_handle) },
        RtciChatStatus::ErrRuntime
    );
    assert!(bad_handle.is_null());
    let err = last_error_string().unwrap();
    assert!(!err.contains(&wrong_key_hex));
}

#[test]
fn passphrase_argon2id_persists_and_rejects_wrong_passphrase() {
    let dir = TempDir::new("passphrase");

    let h1 = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "passphrase": "correct-horse-battery-staple",
        "argon2_memory_kib": 256,
        "argon2_passes": 1,
        "stun_servers": [],
        "worker_threads": 1
    }));
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_peer_id(h1, &mut out) },
        RtciChatStatus::Ok
    );
    let peer_id_1 = unsafe { take_owned_string(out) };
    assert_eq!(unsafe { rtci_chat_close(h1) }, RtciChatStatus::Ok);

    // Same passphrase opens the same identity.
    let h2 = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "passphrase": "correct-horse-battery-staple",
        "argon2_memory_kib": 256,
        "argon2_passes": 1,
        "stun_servers": [],
        "worker_threads": 1
    }));
    assert_eq!(
        unsafe { rtci_chat_peer_id(h2, &mut out) },
        RtciChatStatus::Ok
    );
    assert_eq!(unsafe { take_owned_string(out) }, peer_id_1);
    assert_eq!(unsafe { rtci_chat_close(h2) }, RtciChatStatus::Ok);

    // Wrong passphrase is rejected.
    let wrong_cfg = c_str(
        &json!({
            "data_dir": dir.path_str(),
            "relay_url": "wss://127.0.0.1:1/ws",
            "passphrase": "wrong-passphrase",
            "argon2_memory_kib": 256,
            "argon2_passes": 1,
            "stun_servers": [],
            "worker_threads": 1
        })
        .to_string(),
    );
    let mut bad_handle: *mut RtciChatHandle = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_open(wrong_cfg.as_ptr(), &mut bad_handle) },
        RtciChatStatus::ErrRuntime
    );
    assert!(bad_handle.is_null());
}

#[test]
fn decoy_mode_isolates_store_from_real_identity() {
    let dir = TempDir::new("decoy");

    // Create real store.
    let real = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "decoy_mode": false,
        "stun_servers": [],
        "worker_threads": 1
    }));
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { rtci_chat_peer_id(real, &mut out) },
        RtciChatStatus::Ok
    );
    let real_peer_id = unsafe { take_owned_string(out) };
    assert_eq!(unsafe { rtci_chat_close(real) }, RtciChatStatus::Ok);

    // Open decoy store in the same base data_dir.
    let decoy = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "decoy_mode": true,
        "stun_servers": [],
        "worker_threads": 1
    }));
    let mut is_decoy = false;
    assert_eq!(
        unsafe { rtci_chat_is_decoy_mode(decoy, &mut is_decoy) },
        RtciChatStatus::Ok
    );
    assert!(is_decoy);

    assert_eq!(
        unsafe { rtci_chat_peer_id(decoy, &mut out) },
        RtciChatStatus::Ok
    );
    let decoy_peer_id = unsafe { take_owned_string(out) };
    assert_ne!(decoy_peer_id, real_peer_id);

    let snap_cmd = c_str(r#"{"cmd":"snapshot"}"#);
    assert_eq!(
        unsafe { rtci_chat_send_command_json(decoy, snap_cmd.as_ptr(), &mut out) },
        RtciChatStatus::Ok
    );
    let snap: Value = serde_json::from_str(&unsafe { take_owned_string(out) }).unwrap();
    assert_eq!(snap["decoy_mode"], true);
    assert_eq!(unsafe { rtci_chat_close(decoy) }, RtciChatStatus::Ok);

    // Reopen real store and confirm it was untouched.
    let real_again = open_handle(json!({
        "data_dir": dir.path_str(),
        "relay_url": "wss://127.0.0.1:1/ws",
        "decoy_mode": false,
        "stun_servers": [],
        "worker_threads": 1
    }));
    assert_eq!(
        unsafe { rtci_chat_peer_id(real_again, &mut out) },
        RtciChatStatus::Ok
    );
    assert_eq!(unsafe { take_owned_string(out) }, real_peer_id);
    assert_eq!(unsafe { rtci_chat_close(real_again) }, RtciChatStatus::Ok);
}
