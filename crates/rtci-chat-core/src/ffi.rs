//! C FFI boundary pointer for mobile integration (iOS and Android).
//!
//! The hardened ABI v1 C-ABI implementation (`cdylib` + `staticlib` + `rlib`),
//! C11 header (`include/rtci_chat.h`), and Swift/Kotlin wrappers live in the
//! dedicated `rtci-chat-ffi` workspace crate (`crates/rtci-chat-ffi`).
//!
//! Keeping the FFI boundary in its own crate avoids coupling `rtci-chat-core`
//! (which also compiles for `wasm32`) to native C-ABI exports, Tokio runtime
//! hosting, or SQLCipher storage providers.
