// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Idiomatic Swift wrapper around the RTCI Chat Mobile Core C-ABI (`rtci_chat.h`).
//
// Integration:
//   1. Add `RtciChatFFI.xcframework` (exposing `include/rtci_chat.h` via a modulemap
//      named `CRtciChat`) to your iOS/macOS target.
//   2. Include this file in your Swift target.

import Foundation
#if canImport(Security)
import Security
#endif
#if canImport(CRtciChat)
import CRtciChat
#endif

/// Errors surfaced from the Rust C-ABI boundary (`RtciChatStatus`).
public enum RtciChatError: Error, LocalizedError, Sendable {
    case abiMismatch(expected: UInt32, actual: UInt32)
    case nullArgument(String)
    case invalidUtf8(String)
    case invalidJson(String)
    case runtime(String)
    case closed(String)
    case panic(String)
    case keychainError(Int32)

    public var errorDescription: String? {
        switch self {
        case let .abiMismatch(expected, actual):
            return "RTCI Chat ABI mismatch: expected v\(expected), got v\(actual)"
        case let .nullArgument(msg),
             let .invalidUtf8(msg),
             let .invalidJson(msg),
             let .runtime(msg),
             let .closed(msg),
             let .panic(msg):
            return msg
        case let .keychainError(status):
            return "iOS Keychain operation failed with OSStatus \(status)"
        }
    }
}

/// Configuration for opening an ``RtciChatClient`` instance.
public struct RtciChatConfig: Codable, Sendable {
    public var dataDir: String
    public var relayUrl: String
    public var storeKeyHex: String?
    public var storeKeyBase64: String?
    public var passphrase: String?
    public var keyStorage: String?
    public var decoyMode: Bool
    public var stunServers: [String]?
    public var downloadsDir: String?
    public var defaultContactName: String?
    public var requestSas: Bool?
    public var pqPolicy: String?
    public var requirePqCalls: Bool?
    public var renegotiation: Bool?
    public var workerThreads: Int?

    public init(
        dataDir: String,
        relayUrl: String,
        storeKeyHex: String? = nil,
        storeKeyBase64: String? = nil,
        passphrase: String? = nil,
        keyStorage: String? = nil,
        decoyMode: Bool = false,
        stunServers: [String]? = nil,
        downloadsDir: String? = nil,
        defaultContactName: String? = nil,
        requestSas: Bool? = nil,
        pqPolicy: String? = nil,
        requirePqCalls: Bool? = nil,
        renegotiation: Bool? = nil,
        workerThreads: Int? = nil
    ) {
        self.dataDir = dataDir
        self.relayUrl = relayUrl
        self.storeKeyHex = storeKeyHex
        self.storeKeyBase64 = storeKeyBase64
        self.passphrase = passphrase
        self.keyStorage = keyStorage
        self.decoyMode = decoyMode
        self.stunServers = stunServers
        self.downloadsDir = downloadsDir
        self.defaultContactName = defaultContactName
        self.requestSas = requestSas
        self.pqPolicy = pqPolicy
        self.requirePqCalls = requirePqCalls
        self.renegotiation = renegotiation
        self.workerThreads = workerThreads
    }

    enum CodingKeys: String, CodingKey {
        case dataDir = "data_dir"
        case relayUrl = "relay_url"
        case storeKeyHex = "store_key_hex"
        case storeKeyBase64 = "store_key_base64"
        case passphrase
        case keyStorage = "key_storage"
        case decoyMode = "decoy_mode"
        case stunServers = "stun_servers"
        case downloadsDir = "downloads_dir"
        case defaultContactName = "default_contact_name"
        case requestSas = "request_sas"
        case pqPolicy = "pq_policy"
        case requirePqCalls = "require_pq_calls"
        case renegotiation
        case workerThreads = "worker_threads"
    }
}

/// Core event envelope emitted by ``RtciChatClient/events()``.
///
/// The `type` field identifies the `AppEvent` variant (for example `"relay"`, `"message"`,
/// `"call"`, `"sas_verification"`, `"pairing_complete"`), and `rawJson` preserves the full
/// JSON payload for typed decoding of variant-specific fields.
public struct RtciChatEvent: Sendable {
    public let type: String
    public let rawJson: String

    public func decode<T: Decodable>(_ model: T.Type) throws -> T {
        guard let data = rawJson.data(using: .utf8) else {
            throw RtciChatError.invalidUtf8("event payload is not valid UTF-8")
        }
        return try JSONDecoder().decode(model, from: data)
    }
}

private struct EventTypeHeader: Decodable {
    let type: String
}

/// Minimal paired-contact model matching `FfiContactView`.
public struct RtciChatContact: Codable, Sendable {
    public struct Inner: Codable, Sendable {
        public let peerId: String
        public let name: String
        public let identityKey: String?
        public let addedMs: UInt64
        public let sasVerified: Bool

        enum CodingKeys: String, CodingKey {
            case peerId = "peer_id"
            case name
            case identityKey = "identity_key"
            case addedMs = "added_ms"
            case sasVerified = "sas_verified"
        }
    }

    public let contact: Inner
    public let path: String
    public let queued: Int
    public let classicalSession: Bool

    enum CodingKeys: String, CodingKey {
        case contact
        case path
        case queued
        case classicalSession = "classical_session"
    }
}

#if canImport(Security)
/// Hook for loading or generating a hardware-protected 256-bit SQLCipher wrapping key
/// stored in the Apple Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
public enum RtciChatKeychain {
    public static let defaultService = "dev.brainwires.RtciChat.mobile"

    /// Retrieve an existing 32-byte key as 64 hex characters, or create and persist one.
    public static func loadOrCreateStoreKeyHex(
        service: String = defaultService,
        account: String = "store-wrap-key"
    ) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data, data.count == 32 {
            return data.map { String(format: "%02x", $0) }.joined()
        }
        if status != errSecItemNotFound {
            throw RtciChatError.keychainError(status)
        }

        var raw = Data(count: 32)
        let rndStatus = raw.withUnsafeMutableBytes { buf -> Int32 in
            guard let base = buf.baseAddress else { return errSecAllocate }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard rndStatus == errSecSuccess else {
            throw RtciChatError.keychainError(rndStatus)
        }

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: raw,
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw RtciChatError.keychainError(addStatus)
        }

        return raw.map { String(format: "%02x", $0) }.joined()
    }
}
#endif

/// Thread-safe bridge box retained while an `AsyncThrowingStream` callback is active.
private final class EventStreamBox: @unchecked Sendable {
    let continuation: AsyncThrowingStream<RtciChatEvent, Error>.Continuation

    init(continuation: AsyncThrowingStream<RtciChatEvent, Error>.Continuation) {
        self.continuation = continuation
    }
}

private let rtciChatEventTrampoline: RtciChatEventCallback = { eventPtr, userdata in
    guard let eventPtr, let userdata else { return }
    let box = Unmanaged<EventStreamBox>.fromOpaque(userdata).takeUnretainedValue()
    let rawJson = String(cString: eventPtr)
    let eventType = (try? JSONDecoder().decode(EventTypeHeader.self, from: Data(rawJson.utf8)))?.type ?? "unknown"
    box.continuation.yield(RtciChatEvent(type: eventType, rawJson: rawJson))
}

/// High-level Swift client wrapping an opaque `RtciChatHandle`.
public final class RtciChatClient: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?
    private var activeStreamBox: Unmanaged<EventStreamBox>?

    /// Open a new RTCI Chat mobile core instance.
    public init(config: RtciChatConfig) throws {
        let abi = rtci_chat_abi_version()
        guard abi == UInt32(RTCI_CHAT_ABI_VERSION) else {
            throw RtciChatError.abiMismatch(expected: UInt32(RTCI_CHAT_ABI_VERSION), actual: abi)
        }

        let data = try JSONEncoder().encode(config)
        guard let configJson = String(data: data, encoding: .utf8) else {
            throw RtciChatError.invalidUtf8("failed to encode config as UTF-8")
        }

        var rawHandle: OpaquePointer?
        let status = configJson.withCString { cStr in
            rtci_chat_open(cStr, &rawHandle)
        }
        try Self.check(status)
        guard let opened = rawHandle else {
            throw RtciChatError.runtime("rtci_chat_open succeeded without returning a handle")
        }
        self.handle = opened
    }

    deinit {
        close()
    }

    /// Close the handle and release all native resources. Idempotent.
    public func close() {
        lock.lock()
        let rawHandle = handle
        let box = activeStreamBox
        handle = nil
        activeStreamBox = nil
        lock.unlock()

        if let rawHandle {
            _ = rtci_chat_set_event_callback(rawHandle, nil, nil)
            if let box {
                box.takeUnretainedValue().continuation.finish()
                box.release()
            }
            _ = rtci_chat_close(rawHandle)
        } else if let box {
            box.takeUnretainedValue().continuation.finish()
            box.release()
        }
    }

    /// This account's hex PeerId (`SHA-256(Ed25519_pubkey)`).
    public func peerId() throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            try Self.check(rtci_chat_peer_id(rawHandle, &outPtr))
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// This device's hex DeviceId (RCP-014).
    public func deviceId() throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            try Self.check(rtci_chat_device_id(rawHandle, &outPtr))
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Whether this instance was opened in decoy mode.
    public func isDecoyMode() throws -> Bool {
        try withHandle { rawHandle in
            var decoy = false
            try Self.check(rtci_chat_is_decoy_mode(rawHandle, &decoy))
            return decoy
        }
    }

    /// Dispatch a raw JSON command (`{"cmd": "...", ...}`) and return the JSON response.
    public func sendCommandJson(_ cmdJson: String) throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            let status = cmdJson.withCString { cCmd in
                rtci_chat_send_command_json(rawHandle, cCmd, &outPtr)
            }
            try Self.check(status)
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Send an encrypted text message to `peerId` and return the serialized `ChatMessage` JSON.
    @discardableResult
    public func sendMessage(to peerId: String, text: String) throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            let status = peerId.withCString { cPeer in
                text.withCString { cText in
                    rtci_chat_send_message(rawHandle, cPeer, cText, &outPtr)
                }
            }
            try Self.check(status)
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Return all paired contacts with live path and session status.
    public func listContacts() throws -> [RtciChatContact] {
        let json = try withHandle { rawHandle -> String in
            var outPtr: UnsafeMutablePointer<CChar>?
            try Self.check(rtci_chat_list_contacts(rawHandle, &outPtr))
            return try Self.takeOwnedString(outPtr)
        }
        return try JSONDecoder().decode([RtciChatContact].self, from: Data(json.utf8))
    }

    /// Start an end-to-end encrypted 1:1 voice or video call. Returns `CallInfo` JSON.
    @discardableResult
    public func startCall(peerId: String, video: Bool = false) throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            let status = peerId.withCString { cPeer in
                rtci_chat_start_call(rawHandle, cPeer, video, &outPtr)
            }
            try Self.check(status)
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Hang up an outgoing, connecting, or active call.
    public func hangupCall(callId: String) throws {
        try withHandle { rawHandle in
            let status = callId.withCString { cCall in
                rtci_chat_hangup_call(rawHandle, cCall)
            }
            try Self.check(status)
        }
    }

    /// Generate a multi-device link code (RCP-014) for linking this device to an account.
    public func generateLinkCode() throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            try Self.check(rtci_chat_generate_link_code(rawHandle, &outPtr))
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Generate a contact pairing code (RCP-003 base45 QR payload).
    public func createPairingCode() throws -> String {
        try withHandle { rawHandle in
            var outPtr: UnsafeMutablePointer<CChar>?
            try Self.check(rtci_chat_create_pairing_code(rawHandle, &outPtr))
            return try Self.takeOwnedString(outPtr)
        }
    }

    /// Stream asynchronous core events via Swift Concurrency (`AsyncThrowingStream`).
    ///
    /// Registering a new stream replaces any previous callback registration on this client.
    public func events() -> AsyncThrowingStream<RtciChatEvent, Error> {
        AsyncThrowingStream { continuation in
            let box = EventStreamBox(continuation: continuation)
            let unmanaged = Unmanaged.passRetained(box)

            self.lock.lock()
            guard let rawHandle = self.handle else {
                self.lock.unlock()
                unmanaged.release()
                continuation.finish(throwing: RtciChatError.closed("client handle is closed"))
                return
            }
            let previousBox = self.activeStreamBox
            self.activeStreamBox = unmanaged
            self.lock.unlock()

            let status = rtci_chat_set_event_callback(
                rawHandle,
                rtciChatEventTrampoline,
                unmanaged.toOpaque()
            )
            if let previousBox {
                previousBox.takeUnretainedValue().continuation.finish()
                previousBox.release()
            }

            if status != RTCI_CHAT_STATUS_OK {
                let err = Self.makeError(status)
                self.lock.lock()
                if self.activeStreamBox?.toOpaque() == unmanaged.toOpaque() {
                    self.activeStreamBox = nil
                }
                self.lock.unlock()
                unmanaged.release()
                continuation.finish(throwing: err)
                return
            }

            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                let isCurrent = self.activeStreamBox?.toOpaque() == unmanaged.toOpaque()
                let currentHandle = self.handle
                if isCurrent {
                    self.activeStreamBox = nil
                }
                self.lock.unlock()

                if isCurrent {
                    if let currentHandle {
                        _ = rtci_chat_set_event_callback(currentHandle, nil, nil)
                    }
                    unmanaged.release()
                }
            }
        }
    }

    // MARK: - Private helpers

    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        guard let rawHandle = handle else {
            lock.unlock()
            throw RtciChatError.closed("client handle is closed")
        }
        lock.unlock()
        return try body(rawHandle)
    }

    private static func takeOwnedString(_ ptr: UnsafeMutablePointer<CChar>?) throws -> String {
        guard let ptr else {
            throw RtciChatError.runtime("FFI call returned a null string pointer")
        }
        defer { rtci_chat_string_free(ptr) }
        return String(cString: ptr)
    }

    private static func check(_ status: RtciChatStatus) throws {
        if status != RTCI_CHAT_STATUS_OK {
            throw makeError(status)
        }
    }

    private static func makeError(_ status: RtciChatStatus) -> RtciChatError {
        let msg: String
        if let errPtr = rtci_chat_last_error() {
            msg = String(cString: errPtr)
        } else {
            msg = "rtci-chat-ffi error code \(status.rawValue)"
        }
        switch status {
        case RTCI_CHAT_STATUS_ERR_NULL_ARG:
            return .nullArgument(msg)
        case RTCI_CHAT_STATUS_ERR_INVALID_UTF8:
            return .invalidUtf8(msg)
        case RTCI_CHAT_STATUS_ERR_INVALID_JSON:
            return .invalidJson(msg)
        case RTCI_CHAT_STATUS_ERR_CLOSED:
            return .closed(msg)
        case RTCI_CHAT_STATUS_ERR_PANIC:
            return .panic(msg)
        default:
            return .runtime(msg)
        }
    }
}
