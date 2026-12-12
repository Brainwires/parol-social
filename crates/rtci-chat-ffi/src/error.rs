//! FFI status codes, error mapping, thread-local last-error storage, and panic containment.

use std::cell::RefCell;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use rtci_chat_app::AppError;

/// C-ABI status codes returned by every fallible `rtci_chat_*` entrypoint (ABI v1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtciChatStatus {
    /// Operation succeeded.
    Ok = 0,
    /// A required pointer argument was `NULL`.
    ErrNullArg = 1,
    /// A C string argument was not valid UTF-8.
    ErrInvalidUtf8 = 2,
    /// A JSON input string failed parsing or schema validation.
    ErrInvalidJson = 3,
    /// A runtime, storage, cryptographic, or protocol operation failed.
    ErrRuntime = 4,
    /// The handle has already been shut down or closed.
    ErrClosed = 5,
    /// An unexpected Rust panic was caught at the FFI boundary.
    ErrPanic = 6,
}

/// Internal error type mapped into [`RtciChatStatus`] + thread-local error message.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FfiError {
    #[error("null pointer argument: {0}")]
    NullArg(&'static str),
    #[error("invalid UTF-8 in {0}: {1}")]
    InvalidUtf8(&'static str, String),
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("{0}")]
    Runtime(String),
    #[error("handle is closed")]
    Closed,
}

impl FfiError {
    pub(crate) fn status(&self) -> RtciChatStatus {
        match self {
            FfiError::NullArg(_) => RtciChatStatus::ErrNullArg,
            FfiError::InvalidUtf8(_, _) => RtciChatStatus::ErrInvalidUtf8,
            FfiError::InvalidJson(_) => RtciChatStatus::ErrInvalidJson,
            FfiError::Runtime(_) => RtciChatStatus::ErrRuntime,
            FfiError::Closed => RtciChatStatus::ErrClosed,
        }
    }
}

impl From<AppError> for FfiError {
    fn from(err: AppError) -> Self {
        match err {
            AppError::Stopped => FfiError::Closed,
            other => FfiError::Runtime(other.to_string()),
        }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Clear the calling thread's last-error slot.
pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

/// Store an error message in the calling thread's last-error slot.
///
/// Interior NUL bytes (if any) are replaced with `' '` so conversion to `CString` never fails.
pub(crate) fn set_last_error(message: impl AsRef<str>) {
    let sanitized = message.as_ref().replace('\0', " ");
    let cstr = CString::new(sanitized).unwrap_or_else(|_| {
        // Unreachable after replacing NUL, but keeps panic-safety airtight.
        CString::new("ffi error").expect("static string has no NUL")
    });
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = Some(cstr);
    });
}

/// Borrow the calling thread's last error pointer, or `NULL` if no error is recorded.
pub(crate) fn last_error_ptr() -> *const c_char {
    LAST_ERROR.with(|slot| match &*slot.borrow() {
        Some(cstr) => cstr.as_ptr(),
        None => ptr::null(),
    })
}

/// Execute an FFI body with guaranteed panic containment and last-error bookkeeping.
///
/// No Rust panic may ever unwind across an `extern "C"` boundary; any caught panic is
/// recorded in the thread-local error buffer and converted into [`RtciChatStatus::ErrPanic`].
pub(crate) fn ffi_guard<F>(f: F) -> RtciChatStatus
where
    F: FnOnce() -> Result<(), FfiError>,
{
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => RtciChatStatus::Ok,
        Ok(Err(err)) => {
            let status = err.status();
            set_last_error(err.to_string());
            status
        }
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("panic caught across FFI boundary: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("panic caught across FFI boundary: {s}")
            } else {
                "panic caught across FFI boundary".to_owned()
            };
            set_last_error(msg);
            RtciChatStatus::ErrPanic
        }
    }
}
