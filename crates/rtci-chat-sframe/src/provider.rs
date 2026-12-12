//! Pure-Rust, WASM-compatible `RTCCryptoProvider` for `rtci-sframe` (RCP-013-MUST-002).
//!
//! Backs `rtci_sframe` exclusively with audited pure-Rust RustCrypto crates (`aes-gcm`, `hmac`,
//! `sha2`, `subtle`, `zeroize`) — zero C dependencies (`ring`, `aws-lc-rs`, `openssl`), zero
//! `tokio`, zero `web-time`.

use std::sync::{Arc, OnceLock};

use aes_gcm::aead::{AeadInPlace, KeyInit as AeadKeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacTrait};
use rand_core::{OsRng, RngCore};
use rtci_sframe::crypto::{
    AeadAlgorithm, AeadCipher, CryptoAlgorithm, CryptoError, HmacAlgorithm, Mac, RTCCrypto,
    RTCCryptoProvider, RTCRandom,
};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

/// Pure-Rust `RTCCryptoProvider` implementing AES-128-GCM, AES-256-GCM, HMAC-SHA-256,
/// HMAC-SHA-512, and OS CSPRNG randomness for `rtci-sframe` (CLAUDE.md Invariant 6).
#[derive(Debug, Default)]
pub struct RtciChatSFrameCryptoProvider {
    crypto: PureRustSFrameCrypto,
    random: PureRustOsRandom,
}

impl RtciChatSFrameCryptoProvider {
    /// Construct a new pure-Rust SFrame crypto provider.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            crypto: PureRustSFrameCrypto,
            random: PureRustOsRandom,
        }
    }

    /// Return a shared singleton instance of [`RtciChatSFrameCryptoProvider`].
    #[must_use]
    pub fn shared() -> Arc<dyn RTCCryptoProvider> {
        static PROVIDER: OnceLock<Arc<dyn RTCCryptoProvider>> = OnceLock::new();
        Arc::clone(PROVIDER.get_or_init(|| Arc::new(Self::new())))
    }
}

impl RTCCryptoProvider for RtciChatSFrameCryptoProvider {
    fn name(&self) -> &'static str {
        "rtci-chat-sframe-pure-rust"
    }

    fn crypto(&self) -> &dyn RTCCrypto {
        &self.crypto
    }

    fn random(&self) -> &dyn RTCRandom {
        &self.random
    }
}

#[derive(Debug, Default)]
struct PureRustOsRandom;

impl RTCRandom for PureRustOsRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        OsRng
            .try_fill_bytes(output)
            .map_err(|_| CryptoError::RandomnessFailed)
    }
}

#[derive(Debug, Default)]
struct PureRustSFrameCrypto;

impl RTCCrypto for PureRustSFrameCrypto {
    fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
        matches!(
            algorithm,
            CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm)
                | CryptoAlgorithm::Hmac(HmacAlgorithm::Sha256 | HmacAlgorithm::Sha512)
        )
    }

    fn new_hmac(&self, algorithm: HmacAlgorithm, key: &[u8]) -> Result<Box<dyn Mac>, CryptoError> {
        match algorithm {
            HmacAlgorithm::Sha256 => {
                let state = Hmac::<Sha256>::new_from_slice(key).map_err(|_| {
                    CryptoError::InvalidKeyLength {
                        expected: 32,
                        actual: key.len(),
                    }
                })?;
                Ok(Box::new(RustCryptoHmac::Sha256(state)))
            }
            HmacAlgorithm::Sha512 => {
                let state = Hmac::<Sha512>::new_from_slice(key).map_err(|_| {
                    CryptoError::InvalidKeyLength {
                        expected: 64,
                        actual: key.len(),
                    }
                })?;
                Ok(Box::new(RustCryptoHmac::Sha512(state)))
            }
            other => Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Hmac(
                other,
            ))),
        }
    }

    fn new_aead(
        &self,
        algorithm: AeadAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn AeadCipher>, CryptoError> {
        match algorithm {
            AeadAlgorithm::Aes128Gcm => {
                if key.len() != 16 {
                    return Err(CryptoError::InvalidKeyLength {
                        expected: 16,
                        actual: key.len(),
                    });
                }
                let cipher =
                    Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength {
                        expected: 16,
                        actual: key.len(),
                    })?;
                Ok(Box::new(RustCryptoGcm::Aes128(Box::new(cipher))))
            }
            AeadAlgorithm::Aes256Gcm => {
                if key.len() != 32 {
                    return Err(CryptoError::InvalidKeyLength {
                        expected: 32,
                        actual: key.len(),
                    });
                }
                let cipher =
                    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength {
                        expected: 32,
                        actual: key.len(),
                    })?;
                Ok(Box::new(RustCryptoGcm::Aes256(Box::new(cipher))))
            }
            other => Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Aead(
                other,
            ))),
        }
    }
}

enum RustCryptoHmac {
    Sha256(Hmac<Sha256>),
    Sha512(Hmac<Sha512>),
}

impl Mac for RustCryptoHmac {
    fn output_len(&self) -> usize {
        match self {
            Self::Sha256(_) => 32,
            Self::Sha512(_) => 64,
        }
    }

    fn sign(&mut self, input: &[&[u8]], output: &mut [u8]) -> Result<(), CryptoError> {
        let expected = self.output_len();
        if output.len() != expected {
            return Err(CryptoError::InvalidTagLength {
                expected,
                actual: output.len(),
            });
        }
        match self {
            Self::Sha256(base) => {
                let mut ctx = base.clone();
                for chunk in input {
                    ctx.update(chunk);
                }
                let tag = ctx.finalize().into_bytes();
                output.copy_from_slice(tag.as_slice());
            }
            Self::Sha512(base) => {
                let mut ctx = base.clone();
                for chunk in input {
                    ctx.update(chunk);
                }
                let tag = ctx.finalize().into_bytes();
                output.copy_from_slice(tag.as_slice());
            }
        }
        Ok(())
    }

    fn verify(&mut self, input: &[&[u8]], expected: &[u8]) -> Result<(), CryptoError> {
        let out_len = self.output_len();
        if expected.len() != out_len {
            return Err(CryptoError::InvalidTagLength {
                expected: out_len,
                actual: expected.len(),
            });
        }
        let mut computed = [0u8; 64];
        self.sign(input, &mut computed[..out_len])?;
        let eq = bool::from(computed[..out_len].ct_eq(expected));
        computed.zeroize();
        if eq {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

enum RustCryptoGcm {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}

impl AeadCipher for RustCryptoGcm {
    fn tag_len(&self) -> usize {
        GCM_TAG_LEN
    }

    fn seal_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        plaintext_and_ciphertext: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if nonce.len() != GCM_NONCE_LEN {
            return Err(CryptoError::InvalidNonceLength {
                expected: GCM_NONCE_LEN,
                actual: nonce.len(),
            });
        }
        if tag_out.len() != GCM_TAG_LEN {
            return Err(CryptoError::InvalidTagLength {
                expected: GCM_TAG_LEN,
                actual: tag_out.len(),
            });
        }
        let nonce = Nonce::from_slice(nonce);
        let tag = match self {
            Self::Aes128(c) => c.encrypt_in_place_detached(nonce, aad, plaintext_and_ciphertext),
            Self::Aes256(c) => c.encrypt_in_place_detached(nonce, aad, plaintext_and_ciphertext),
        }
        .map_err(|_| CryptoError::AuthenticationFailed)?;
        tag_out.copy_from_slice(tag.as_slice());
        Ok(())
    }

    fn open_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_plaintext: &mut [u8],
        tag: &[u8],
    ) -> Result<(), CryptoError> {
        if nonce.len() != GCM_NONCE_LEN {
            return Err(CryptoError::InvalidNonceLength {
                expected: GCM_NONCE_LEN,
                actual: nonce.len(),
            });
        }
        if tag.len() != GCM_TAG_LEN {
            return Err(CryptoError::InvalidTagLength {
                expected: GCM_TAG_LEN,
                actual: tag.len(),
            });
        }
        let nonce = Nonce::from_slice(nonce);
        let tag = Tag::from_slice(tag);
        let res = match self {
            Self::Aes128(c) => {
                c.decrypt_in_place_detached(nonce, aad, ciphertext_and_plaintext, tag)
            }
            Self::Aes256(c) => {
                c.decrypt_in_place_detached(nonce, aad, ciphertext_and_plaintext, tag)
            }
        };
        if res.is_err() {
            ciphertext_and_plaintext.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(())
    }
}
