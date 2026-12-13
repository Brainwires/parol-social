// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Idiomatic Kotlin wrapper around the RTCI Chat Mobile Core C-ABI (`rtci_chat.h`)
// using JNA (`net.java.dev.jna:jna`) and Kotlin Coroutines (`kotlinx.coroutines.flow`).
//
// Android packaging:
//   - Place compiled `librtci_chat_ffi.so` under `app/src/main/jniLibs/<abi>/`
//     (e.g. `arm64-v8a/librtci_chat_ffi.so`, `x86_64/librtci_chat_ffi.so`).
//   - Add `implementation("net.java.dev.jna:jna:5.15.0@aar")` and
//     `implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")`.

package dev.brainwires.rtcichat.ffi

import com.sun.jna.Callback
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.ByteByReference
import com.sun.jna.ptr.PointerByReference
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.Closeable
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Expected C-ABI version (`RTCI_CHAT_ABI_VERSION`). */
const val RTCI_CHAT_ABI_VERSION: Int = 1

/** Status codes mirroring `enum RtciChatStatus` in `rtci_chat.h`. */
object RtciChatStatus {
    const val OK: Int = 0
    const val ERR_NULL_ARG: Int = 1
    const val ERR_INVALID_UTF8: Int = 2
    const val ERR_INVALID_JSON: Int = 3
    const val ERR_RUNTIME: Int = 4
    const val ERR_CLOSED: Int = 5
    const val ERR_PANIC: Int = 6
}

/** Exception thrown when a native `rtci_chat_*` call returns a non-zero status. */
class RtciChatException(
    val statusCode: Int,
    message: String,
) : RuntimeException(message)

/** Configuration passed to [RtciChatClient.open]. */
data class RtciChatConfig(
    val dataDir: String,
    val relayUrl: String,
    val storeKeyHex: String? = null,
    val storeKeyBase64: String? = null,
    val passphrase: String? = null,
    val keyStorage: String? = null,
    val decoyMode: Boolean = false,
    val stunServers: List<String>? = null,
    val downloadsDir: String? = null,
    val defaultContactName: String? = null,
    val requestSas: Boolean? = null,
    val pqPolicy: String? = null,
    val requirePqCalls: Boolean? = null,
    val renegotiation: Boolean? = null,
    val workerThreads: Int? = null,
) {
    fun toJson(): String {
        val obj = JSONObject()
        obj.put("data_dir", dataDir)
        obj.put("relay_url", relayUrl)
        storeKeyHex?.let { obj.put("store_key_hex", it) }
        storeKeyBase64?.let { obj.put("store_key_base64", it) }
        passphrase?.let { obj.put("passphrase", it) }
        keyStorage?.let { obj.put("key_storage", it) }
        obj.put("decoy_mode", decoyMode)
        stunServers?.let { obj.put("stun_servers", JSONArray(it)) }
        downloadsDir?.let { obj.put("downloads_dir", it) }
        defaultContactName?.let { obj.put("default_contact_name", it) }
        requestSas?.let { obj.put("request_sas", it) }
        pqPolicy?.let { obj.put("pq_policy", it) }
        requirePqCalls?.let { obj.put("require_pq_calls", it) }
        renegotiation?.let { obj.put("renegotiation", it) }
        workerThreads?.let { obj.put("worker_threads", it) }
        return obj.toString()
    }
}

/** Event emitted by [RtciChatClient.events]. */
data class RtciChatEvent(
    val type: String,
    val rawJson: String,
) {
    fun asJsonObject(): JSONObject = JSONObject(rawJson)
}

/** JNA binding matching `crates/rtci-chat-ffi/include/rtci_chat.h`. */
interface RtciChatNative : Library {
    interface EventCallback : Callback {
        fun invoke(eventJson: String?, userdata: Pointer?)
    }

    fun rtci_chat_abi_version(): Int
    fun rtci_chat_last_error(): String?
    fun rtci_chat_string_free(ptr: Pointer?)

    fun rtci_chat_open(configJson: String, outHandle: PointerByReference): Int
    fun rtci_chat_shutdown(handle: Pointer): Int
    fun rtci_chat_close(handle: Pointer): Int

    fun rtci_chat_send_command_json(
        handle: Pointer,
        cmdJson: String,
        outResultJson: PointerByReference?,
    ): Int

    fun rtci_chat_peer_id(handle: Pointer, outPeerId: PointerByReference): Int
    fun rtci_chat_device_id(handle: Pointer, outDeviceId: PointerByReference): Int
    fun rtci_chat_is_decoy_mode(handle: Pointer, outDecoy: ByteByReference): Int

    fun rtci_chat_send_message(
        handle: Pointer,
        peerId: String,
        text: String,
        outMessageJson: PointerByReference?,
    ): Int

    fun rtci_chat_list_contacts(handle: Pointer, outContactsJson: PointerByReference): Int

    fun rtci_chat_start_call(
        handle: Pointer,
        peerId: String,
        video: Boolean,
        outCallJson: PointerByReference?,
    ): Int

    fun rtci_chat_hangup_call(handle: Pointer, callId: String): Int
    fun rtci_chat_generate_link_code(handle: Pointer, outCode: PointerByReference): Int
    fun rtci_chat_create_pairing_code(handle: Pointer, outCode: PointerByReference): Int

    fun rtci_chat_poll_event_json(handle: Pointer, outJson: PointerByReference): Int
    fun rtci_chat_wait_event_json(
        handle: Pointer,
        timeoutMs: Int,
        outJson: PointerByReference,
    ): Int

    fun rtci_chat_set_event_callback(
        handle: Pointer,
        callback: EventCallback?,
        userdata: Pointer?,
    ): Int

    companion object {
        val INSTANCE: RtciChatNative by lazy {
            Native.load("rtci_chat_ffi", RtciChatNative::class.java)
        }
    }
}

/**
 * Android Keystore key-wrapping helper.
 *
 * Keeps a hardware-backed AES-256-GCM master key in `"AndroidKeyStore"` and uses it to seal
 * a random 256-bit SQLCipher wrapping key into app-private storage (e.g. EncryptedSharedPreferences
 * or a private file). The caller persists `wrappedBlob` and passes the unwrapped 64-char hex key
 * into [RtciChatConfig.storeKeyHex].
 */
object AndroidKeystoreHelper {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128

    /** Generate a random 32-byte key and encrypt it under the Android Keystore alias. */
    fun generateAndWrapStoreKey(
        alias: String,
        createMasterKey: (String) -> SecretKey,
    ): Pair<String, ByteArray> {
        val master = loadOrCreateMasterKey(alias, createMasterKey)
        val rawKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, master)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(rawKey)
        val wrapped = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, wrapped, 0, iv.size)
        System.arraycopy(ciphertext, 0, wrapped, iv.size, ciphertext.size)
        val hex = rawKey.toHexString()
        rawKey.fill(0)
        return hex to wrapped
    }

    /** Unwrap a previously sealed 32-byte key using the Android Keystore master key. */
    fun unwrapStoreKeyHex(alias: String, wrappedBlob: ByteArray): String {
        require(wrappedBlob.size > GCM_IV_LEN) { "wrapped key blob is truncated" }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val master = ks.getKey(alias, null) as? SecretKey
            ?: error("Android Keystore alias '$alias' not found")
        val iv = wrappedBlob.copyOfRange(0, GCM_IV_LEN)
        val ciphertext = wrappedBlob.copyOfRange(GCM_IV_LEN, wrappedBlob.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, master, GCMParameterSpec(GCM_TAG_BITS, iv))
        val rawKey = cipher.doFinal(ciphertext)
        return try {
            require(rawKey.size == 32) { "unwrapped store key is not 32 bytes" }
            rawKey.toHexString()
        } finally {
            rawKey.fill(0)
        }
    }

    private fun loadOrCreateMasterKey(
        alias: String,
        createMasterKey: (String) -> SecretKey,
    ): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return (ks.getKey(alias, null) as? SecretKey) ?: createMasterKey(alias)
    }

    private fun ByteArray.toHexString(): String =
        joinToString(separator = "") { b -> "%02x".format(b.toInt() and 0xff) }
}

/**
 * High-level Kotlin client wrapping an opaque `RtciChatHandle`.
 *
 * Implements [Closeable] / [AutoCloseable]; call [close] when the app tears down the session.
 */
class RtciChatClient private constructor(
    private val native: RtciChatNative,
    initialHandle: Pointer,
) : Closeable {

    private val handleRef = AtomicReference<Pointer?>(initialHandle)
    private val activeCallback = AtomicReference<RtciChatNative.EventCallback?>(null)

    companion object {
        /** Open a new RTCI Chat mobile core instance. */
        fun open(
            config: RtciChatConfig,
            native: RtciChatNative = RtciChatNative.INSTANCE,
        ): RtciChatClient {
            val abi = native.rtci_chat_abi_version()
            if (abi != RTCI_CHAT_ABI_VERSION) {
                throw RtciChatException(
                    RtciChatStatus.ERR_RUNTIME,
                    "RTCI Chat ABI mismatch: expected v$RTCI_CHAT_ABI_VERSION, got v$abi",
                )
            }
            val outHandle = PointerByReference()
            checkStatus(native, native.rtci_chat_open(config.toJson(), outHandle))
            val ptr = outHandle.value
                ?: throw RtciChatException(RtciChatStatus.ERR_RUNTIME, "rtci_chat_open returned null handle")
            return RtciChatClient(native, ptr)
        }

        private fun checkStatus(native: RtciChatNative, status: Int) {
            if (status != RtciChatStatus.OK) {
                val msg = native.rtci_chat_last_error() ?: "rtci-chat-ffi error status=$status"
                throw RtciChatException(status, msg)
            }
        }
    }

    /** This account's hex PeerId (`SHA-256(Ed25519_pubkey)`). */
    fun peerId(): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_peer_id(h, out))
        takeOwnedString(out)
    }

    /** This device's hex DeviceId (RCP-014). */
    fun deviceId(): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_device_id(h, out))
        takeOwnedString(out)
    }

    /** Whether this handle was opened in decoy mode. */
    fun isDecoyMode(): Boolean = withHandle { h ->
        val out = ByteByReference()
        checkStatus(native, native.rtci_chat_is_decoy_mode(h, out))
        out.value.toInt() != 0
    }

    /** Dispatch a JSON command (`{"cmd": "...", ...}`) and return the JSON response. */
    fun sendCommandJson(cmdJson: String): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_send_command_json(h, cmdJson, out))
        takeOwnedString(out)
    }

    /** Send an encrypted text message to [peerId]. Returns serialized `ChatMessage` JSON. */
    fun sendMessage(peerId: String, text: String): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_send_message(h, peerId, text, out))
        takeOwnedString(out)
    }

    /** List all paired contacts with live path and session status as a JSON array string. */
    fun listContactsJson(): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_list_contacts(h, out))
        takeOwnedString(out)
    }

    /** Start an end-to-end encrypted 1:1 audio or video call. Returns `CallInfo` JSON. */
    fun startCall(peerId: String, video: Boolean = false): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_start_call(h, peerId, video, out))
        takeOwnedString(out)
    }

    /** Hang up an outgoing, connecting, or active call. */
    fun hangupCall(callId: String) = withHandle { h ->
        checkStatus(native, native.rtci_chat_hangup_call(h, callId))
    }

    /** Generate a multi-device link code (RCP-014) for linking this device to an account. */
    fun generateLinkCode(): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_generate_link_code(h, out))
        takeOwnedString(out)
    }

    /** Generate a contact pairing code (RCP-003 base45 QR payload). */
    fun createPairingCode(): String = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_create_pairing_code(h, out))
        takeOwnedString(out)
    }

    /** Non-blocking poll for one event JSON, or `null` when the queue is currently empty. */
    fun pollEvent(): RtciChatEvent? = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_poll_event_json(h, out))
        takeOptionalString(out)?.let(::parseEvent)
    }

    /** Wait up to [timeoutMs] milliseconds for one event JSON, or `null` on timeout. */
    fun waitEvent(timeoutMs: Int): RtciChatEvent? = withHandle { h ->
        val out = PointerByReference()
        checkStatus(native, native.rtci_chat_wait_event_json(h, timeoutMs, out))
        takeOptionalString(out)?.let(::parseEvent)
    }

    /**
     * Cold [Flow] backed by `rtci_chat_set_event_callback`.
     *
     * Retains a strong reference to the JNA callback object for the lifetime of the collection
     * so GC cannot reclaim it while native threads invoke it, and clears the native callback
     * cleanly when collection cancels.
     */
    fun events(): Flow<RtciChatEvent> = callbackFlow {
        val h = requireHandle()
        val cb = object : RtciChatNative.EventCallback {
            override fun invoke(eventJson: String?, userdata: Pointer?) {
                if (eventJson != null) {
                    trySend(parseEvent(eventJson))
                }
            }
        }
        activeCallback.set(cb)
        checkStatus(native, native.rtci_chat_set_event_callback(h, cb, null))

        awaitClose {
            val current = handleRef.get()
            if (current != null && activeCallback.compareAndSet(cb, null)) {
                native.rtci_chat_set_event_callback(current, null, null)
            }
        }
    }

    /** Shut down the core and release the native handle. Idempotent. */
    override fun close() {
        val h = handleRef.getAndSet(null) ?: return
        activeCallback.set(null)
        native.rtci_chat_set_event_callback(h, null, null)
        native.rtci_chat_close(h)
    }

    private fun requireHandle(): Pointer =
        handleRef.get() ?: throw RtciChatException(RtciChatStatus.ERR_CLOSED, "client handle is closed")

    private inline fun <T> withHandle(block: (Pointer) -> T): T = block(requireHandle())

    private fun takeOwnedString(ref: PointerByReference): String =
        takeOptionalString(ref)
            ?: throw RtciChatException(RtciChatStatus.ERR_RUNTIME, "FFI call returned a null string pointer")

    private fun takeOptionalString(ref: PointerByReference): String? {
        val ptr = ref.value ?: return null
        return try {
            ptr.getString(0, "UTF-8")
        } finally {
            native.rtci_chat_string_free(ptr)
        }
    }

    private fun parseEvent(rawJson: String): RtciChatEvent {
        val type = runCatching { JSONObject(rawJson).optString("type", "unknown") }.getOrDefault("unknown")
        return RtciChatEvent(type = type, rawJson = rawJson)
    }
}
