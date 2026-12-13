//! WASM bindings for `rtci-chat-sframe` (RCP-013 RFC 9605 SFrame end-to-end media cipher).
//!
//! Pure-Rust SFrame encryption/decryption keyed from RCP-012 MLS groups for browser WebRTC
//! `RTCRtpScriptTransform` / `createEncodedStreams` workers.

use rtci_chat_sframe::{GroupMediaCipher, SFrameSuite};
use wasm_bindgen::prelude::*;

use crate::mls::with_mls_group;

/// RFC 9605 SFrame group media cipher exposed to JavaScript / Web Workers (RCP-013).
#[wasm_bindgen]
pub struct WasmSFrameCipher {
    inner: GroupMediaCipher,
}

#[wasm_bindgen]
impl WasmSFrameCipher {
    /// Construct a [`WasmSFrameCipher`] directly from an active WASM MLS group (`group_id_hex`),
    /// exporting its SFrame base key via `MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`.
    ///
    /// `suite_id`: `0x0004` (`AES_128_GCM_SHA256_128`) or `0x0005` (`AES_256_GCM_SHA512_128`,
    /// default when omitted).
    #[wasm_bindgen(js_name = new_from_mls_group)]
    pub fn new_from_mls_group(
        group_id_hex: &str,
        suite_id: Option<u16>,
    ) -> Result<WasmSFrameCipher, JsError> {
        let suite = match suite_id {
            Some(id) => SFrameSuite::from_id(id)
                .map_err(|e| JsError::new(&format!("invalid SFrame suite: {e}")))?,
            None => SFrameSuite::Aes256GcmSha512_128,
        };
        let inner = with_mls_group(group_id_hex, |group| {
            GroupMediaCipher::from_mls_group(group, suite)
                .map_err(|e| JsError::new(&format!("SFrame init failed: {e}")))
        })?;
        Ok(Self { inner })
    }

    /// Construct a [`WasmSFrameCipher`] from an explicit `(suite_id, sender_leaf_index, epoch,
    /// base_key)` tuple (used inside dedicated `RTCRtpScriptTransform` workers).
    #[wasm_bindgen(js_name = new_with_base_key)]
    pub fn new_with_base_key(
        suite_id: u16,
        sender_leaf_index: u32,
        epoch: u64,
        base_key: &[u8],
    ) -> Result<WasmSFrameCipher, JsError> {
        let suite = SFrameSuite::from_id(suite_id)
            .map_err(|e| JsError::new(&format!("invalid SFrame suite: {e}")))?;
        let inner = GroupMediaCipher::new_with_base_key(suite, sender_leaf_index, epoch, base_key)
            .map_err(|e| JsError::new(&format!("SFrame init failed: {e}")))?;
        Ok(Self { inner })
    }

    /// Install a strictly newer MLS `epoch` and its exported `base_key`.
    pub fn advance_epoch(&mut self, epoch: u64, base_key: &[u8]) -> Result<(), JsError> {
        self.inner
            .advance_epoch(epoch, base_key)
            .map_err(|e| JsError::new(&format!("SFrame advance_epoch failed: {e}")))
    }

    /// Advance this cipher directly from the active WASM MLS group `group_id_hex`.
    pub fn advance_epoch_from_mls(&mut self, group_id_hex: &str) -> Result<u64, JsError> {
        with_mls_group(group_id_hex, |group| {
            self.inner
                .advance_epoch_from_mls(group)
                .map_err(|e| JsError::new(&format!("SFrame advance_epoch_from_mls failed: {e}")))
        })
    }

    /// Immediately retire and zeroize all epochs strictly older than the active epoch
    /// (recommended right after an MLS member-removal Commit, `RCP-013-SHOULD-001`).
    pub fn retire_prior_epochs(&mut self) {
        self.inner.retire_prior_epochs();
    }

    /// Encrypt an encoded media frame under the active epoch and `context_id`.
    pub fn encrypt_frame(
        &mut self,
        context_id: u64,
        metadata: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt_frame(context_id, metadata, plaintext)
            .map_err(|e| JsError::new(&format!("SFrame encrypt_frame failed: {e}")))
    }

    /// Decrypt and authenticate an incoming SFrame media frame.
    pub fn decrypt_frame(
        &mut self,
        metadata: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let dec = self
            .inner
            .decrypt_frame(metadata, ciphertext)
            .map_err(|e| JsError::new(&format!("SFrame decrypt_frame failed: {e}")))?;
        Ok(dec.plaintext.to_vec())
    }

    /// Active outbound encryption epoch, if installed.
    pub fn active_epoch(&self) -> Option<u64> {
        self.inner.active_epoch()
    }

    /// This sender's MLS leaf index (`0..256`).
    pub fn sender_leaf_index(&self) -> u32 {
        self.inner.sender_leaf_index()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_sframe::AUDIO_CONTEXT_ID;

    #[test]
    fn wasm_sframe_cipher_roundtrips_and_rotates_epoch() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let mut tx = WasmSFrameCipher::new_with_base_key(0x0005, 0, 1, &k1).unwrap();
        let mut rx = WasmSFrameCipher::new_with_base_key(0x0005, 1, 1, &k1).unwrap();

        let ct = tx
            .encrypt_frame(AUDIO_CONTEXT_ID, b"", b"opus-frame")
            .unwrap();
        assert_ne!(ct.as_slice(), b"opus-frame");
        let pt = rx.decrypt_frame(b"", &ct).unwrap();
        assert_eq!(pt, b"opus-frame");

        tx.advance_epoch(2, &k2).unwrap();
        rx.advance_epoch(2, &k2).unwrap();
        tx.retire_prior_epochs();
        rx.retire_prior_epochs();

        let ct2 = tx.encrypt_frame(AUDIO_CONTEXT_ID, b"", b"epoch-2").unwrap();
        let pt2 = rx.decrypt_frame(b"", &ct2).unwrap();
        assert_eq!(pt2, b"epoch-2");
    }
}
