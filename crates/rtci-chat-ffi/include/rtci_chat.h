/*
 * RTCI Chat Mobile Core C-ABI (ABI v1)
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * This header is C11-clean and C++-compatible. Every fallible function returns
 * an `RtciChatStatus` code and records error details on the calling thread
 * (retrievable via `rtci_chat_last_error()`).
 *
 * Memory contract:
 *   - Every heap string written to a `char **` out-parameter MUST be released
 *     with `rtci_chat_string_free()`, which zeroizes the string buffer before
 *     deallocating it.
 *   - Borrowed `const char *` pointers returned by `rtci_chat_last_error()` or
 *     passed to `RtciChatEventCallback` MUST NOT be freed.
 *
 * Panic contract:
 *   - Rust panics never unwind across the C ABI boundary. Any unexpected panic
 *     is caught and reported as `RTCI_CHAT_STATUS_ERR_PANIC`.
 */

#ifndef RTCI_CHAT_H
#define RTCI_CHAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Compile-time C-ABI version expected by this header. */
#define RTCI_CHAT_ABI_VERSION 1u

/** Status codes returned by fallible `rtci_chat_*` entrypoints. */
typedef enum RtciChatStatus {
    RTCI_CHAT_STATUS_OK = 0,
    RTCI_CHAT_STATUS_ERR_NULL_ARG = 1,
    RTCI_CHAT_STATUS_ERR_INVALID_UTF8 = 2,
    RTCI_CHAT_STATUS_ERR_INVALID_JSON = 3,
    RTCI_CHAT_STATUS_ERR_RUNTIME = 4,
    RTCI_CHAT_STATUS_ERR_CLOSED = 5,
    RTCI_CHAT_STATUS_ERR_PANIC = 6
} RtciChatStatus;

/** Opaque handle owning the embedded Tokio runtime and RTCI Chat core actor. */
typedef struct RtciChatHandle RtciChatHandle;

/**
 * Push callback for asynchronous core events.
 *
 * `event_json` is a borrowed NUL-terminated UTF-8 JSON string valid only for
 * the duration of the callback call; copy it before returning if needed.
 */
typedef void (*RtciChatEventCallback)(const char *event_json, void *userdata);

/**
 * Return the runtime C-ABI version compiled into the library.
 * Callers should verify `rtci_chat_abi_version() == RTCI_CHAT_ABI_VERSION`.
 */
uint32_t rtci_chat_abi_version(void);

/**
 * Return a borrowed NUL-terminated UTF-8 string describing the last error on
 * the calling thread, or `NULL` if the last `rtci_chat_*` call succeeded.
 *
 * Valid until the next `rtci_chat_*` call on the same thread. Do NOT free.
 */
const char *rtci_chat_last_error(void);

/**
 * Zeroize and free a string previously allocated by an `rtci_chat_*` call.
 * Passing `NULL` is a safe no-op.
 */
void rtci_chat_string_free(char *ptr);

/**
 * Open a new RTCI Chat mobile core instance from a UTF-8 JSON configuration.
 *
 * Required JSON fields:
 *   - `data_dir`: platform-private directory for the encrypted SQLCipher store
 *   - `relay_url`: home relay WebSocket URL (e.g. `"wss://rtci.chat/ws"`)
 *
 * Optional JSON fields:
 *   - `store_key_hex`: 64-char hex 256-bit key from iOS Keychain / Android Keystore
 *   - `store_key_base64`: base64-encoded 256-bit key (alternative to hex)
 *   - `passphrase`: user passphrase stretched via Argon2id
 *   - `key_storage`: `"platform"`, `"file"`, or `"memory"`
 *   - `decoy_mode`: boolean (default `false`); isolates store to `<data_dir>/decoy`
 *   - `stun_servers`, `downloads_dir`, `default_contact_name`, `request_sas`,
 *     `pq_policy` (`"required"` | `"allowed"`), `require_pq_calls`,
 *     `renegotiation`, `worker_threads` (1..=8)
 */
RtciChatStatus rtci_chat_open(const char *config_json, RtciChatHandle **out_handle);

/**
 * Gracefully shut down the core without freeing `handle` yet.
 * Subsequent calls on `handle` return `RTCI_CHAT_STATUS_ERR_CLOSED`.
 */
RtciChatStatus rtci_chat_shutdown(RtciChatHandle *handle);

/**
 * Shut down the core (if still running), stop the embedded runtime, and free `handle`.
 * Requires exclusive ownership of `handle` (no concurrent calls on other threads).
 */
RtciChatStatus rtci_chat_close(RtciChatHandle *handle);

/**
 * Dispatch an internally-tagged JSON command (`{"cmd": "...", ...}`).
 *
 * `out_result_json` is optional (`NULL` discards the JSON result). When non-NULL
 * and the call succeeds, `*out_result_json` must be freed with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_send_command_json(
    RtciChatHandle *handle,
    const char *cmd_json,
    char **out_result_json
);

/**
 * Retrieve this account's hex PeerId (`SHA-256(Ed25519_pubkey)`).
 * Free `*out_peer_id` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_peer_id(const RtciChatHandle *handle, char **out_peer_id);

/**
 * Retrieve this device's hex DeviceId (RCP-014).
 * Free `*out_device_id` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_device_id(const RtciChatHandle *handle, char **out_device_id);

/**
 * Query whether `handle` was opened in decoy mode.
 */
RtciChatStatus rtci_chat_is_decoy_mode(const RtciChatHandle *handle, bool *out_decoy);

/**
 * Send an encrypted text message to `peer_id`.
 *
 * `out_message_json` is optional (`NULL` discards the returned `ChatMessage` JSON).
 * When non-NULL and the call succeeds, free `*out_message_json` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_send_message(
    RtciChatHandle *handle,
    const char *peer_id,
    const char *text,
    char **out_message_json
);

/**
 * List all paired contacts with live path and session state as a JSON array.
 * Free `*out_contacts_json` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_list_contacts(RtciChatHandle *handle, char **out_contacts_json);

/**
 * Start an end-to-end encrypted 1:1 audio (`video == false`) or video (`video == true`) call.
 *
 * `out_call_json` is optional (`NULL` discards the returned `CallInfo` JSON).
 * When non-NULL and the call succeeds, free `*out_call_json` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_start_call(
    RtciChatHandle *handle,
    const char *peer_id,
    bool video,
    char **out_call_json
);

/**
 * Hang up an outgoing, connecting, or active call identified by `call_id`.
 */
RtciChatStatus rtci_chat_hangup_call(RtciChatHandle *handle, const char *call_id);

/**
 * Generate a multi-device link code (RCP-014) for linking this device to an account.
 * Free `*out_code` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_generate_link_code(RtciChatHandle *handle, char **out_code);

/**
 * Generate a contact pairing code (RCP-003 base45 QR payload).
 * Free `*out_code` with `rtci_chat_string_free()`.
 */
RtciChatStatus rtci_chat_create_pairing_code(RtciChatHandle *handle, char **out_code);

/**
 * Non-blocking poll for the next queued event JSON.
 *
 * - Event ready: `*out_json` is non-NULL (free with `rtci_chat_string_free()`), returns OK.
 * - Queue empty & handle open: `*out_json` is `NULL`, returns OK.
 * - Queue empty & handle closed: `*out_json` is `NULL`, returns `RTCI_CHAT_STATUS_ERR_CLOSED`.
 */
RtciChatStatus rtci_chat_poll_event_json(RtciChatHandle *handle, char **out_json);

/**
 * Blocking wait (up to `timeout_ms` milliseconds) for the next queued event JSON.
 * Semantics on event / timeout / closed match `rtci_chat_poll_event_json()`.
 */
RtciChatStatus rtci_chat_wait_event_json(
    RtciChatHandle *handle,
    uint32_t timeout_ms,
    char **out_json
);

/**
 * Register (or clear by passing `NULL`) a push event callback.
 *
 * Clearing (`callback == NULL`) waits for any in-flight callback invocation on
 * another thread to finish before returning, so `userdata` may be freed safely.
 */
RtciChatStatus rtci_chat_set_event_callback(
    RtciChatHandle *handle,
    RtciChatEventCallback callback,
    void *userdata
);

#ifdef __cplusplus
}
#endif

#endif /* RTCI_CHAT_H */
