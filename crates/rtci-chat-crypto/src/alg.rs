//! Algorithm identifiers (RCP-002 §12).
//!
//! Every signature RTCI Chat makes is Ed25519 and every key encapsulation is ML-KEM-1024; the
//! formats that carry a key, a signature or a KEM ciphertext say so with a one-byte identifier,
//! under the signature or the associated data of the object that carries it, so that a later
//! version can add an algorithm without a new format per object (RCP-002-MUST-064). Nothing
//! is negotiated: a verifier either knows the value or refuses the object before any
//! cryptographic operation on it.
//!
//! The KEM identifiers live with the KEM ([`crate::mlkem::KEM_ID`], [`crate::mlkem::check_kem_id`]).

use crate::CryptoError;

/// `alg` of Ed25519 (RFC 8032): 32-byte public key, 64-byte signature. The only signature
/// algorithm this version defines.
pub const ED25519: u8 = 0x01;

/// Refuse a signature algorithm identifier this version does not define
/// (RCP-002-MUST-064). `what` names the field for the error.
pub fn check_sig_alg(alg: u8, what: &'static str) -> Result<(), CryptoError> {
    if alg == ED25519 {
        Ok(())
    } else {
        Err(CryptoError::UnknownAlgorithm { what, id: alg })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ed25519_is_known() {
        check_sig_alg(ED25519, "alg").unwrap();
        for id in [0x00u8, 0x02, 0x03, 0x7f, 0xff] {
            assert!(matches!(
                check_sig_alg(id, "alg"),
                Err(CryptoError::UnknownAlgorithm { what: "alg", id: got }) if got == id
            ));
        }
    }
}
