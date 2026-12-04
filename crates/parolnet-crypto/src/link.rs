//! The cryptography of linking a device (PNP-014 §6.3, §6.4).
//!
//! Linking reuses the shape of PNP-003's bootstrap (a secret shown on one screen, HMAC proofs
//! carrying each side's keys and nonce, a short authentication string) with labels of its
//! own, so that nothing computed in a pairing is valid in a link exchange or the reverse
//! (PNP-014 §15, "Replay and reflection in linking").
//!
//! Everything here is pure: the state machines of §6.7 and any I/O belong to the client.

use crate::{CryptoError, kdf::hkdf_sha256_fixed};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// HKDF salt of the link secret (PNP-014 §6.3).
pub const LINK_SALT: &[u8; 16] = b"ParolNet_link_v1";
/// Label of a link proof (PNP-014 §6.3): 21 ASCII bytes.
pub const LINK_PROOF_LABEL: &[u8; 21] = b"PNP-014-link-proof-v1";
/// HKDF info of the link SAS (PNP-014 §6.4).
pub const LINK_SAS_INFO: &[u8; 20] = b"ParolNet_link_SAS_v1";
/// Label of a SAS confirmation MAC (PNP-014 §6.4): 27 ASCII bytes.
pub const LINK_SAS_CONFIRM_LABEL: &[u8; 27] = b"PNP-014-link-sas-confirm-v1";
/// Length of [`link_proof_input`]: label, role, dk, ek, nonce.
pub const LINK_PROOF_INPUT_LEN: usize = 21 + 1 + 32 + 32 + 16;

/// The two roles of a link exchange, as the byte each one's proofs carry (PNP-014 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LinkRole {
    /// The device being added (`N`); sends `LINK_RESP`.
    NewDevice = 0x01,
    /// The link-capable device adding it (`L`); sends `LINK_INIT`.
    Linker = 0x02,
}

impl LinkRole {
    /// The role byte.
    pub fn byte(self) -> u8 {
        self as u8
    }

    /// The other side's role.
    pub fn peer(self) -> Self {
        match self {
            Self::NewDevice => Self::Linker,
            Self::Linker => Self::NewDevice,
        }
    }
}

/// The 32 random bytes `ls` of a link payload (PNP-014 §6.1): new for every attempt,
/// discarded when the new device stops showing the code (PNP-014-MUST-027).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LinkSeed(pub [u8; 32]);

impl LinkSeed {
    /// A new seed from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl core::fmt::Debug for LinkSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkSeed([redacted])")
    }
}

/// The derived link secret `LS` (PNP-014 §6.3), the key of both proofs, the SAS and both
/// confirmations. Erased when an attempt ends (PNP-014-MUST-034, MUST-037, MUST-040).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LinkSecret(pub [u8; 32]);

impl core::fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkSecret([redacted])")
    }
}

/// `LS = HKDF-SHA-256(salt = "ParolNet_link_v1", ikm = ls, info = dk_new || dk_linker, 32)`.
///
/// The info is in fixed role order, not sorted: the roles are not interchangeable.
pub fn derive_link_secret(
    seed: &LinkSeed,
    dk_new: &[u8; 32],
    dk_linker: &[u8; 32],
) -> Result<LinkSecret, CryptoError> {
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(dk_new);
    info[32..].copy_from_slice(dk_linker);
    Ok(LinkSecret(hkdf_sha256_fixed::<32>(
        LINK_SALT, &seed.0, &info,
    )?))
}

/// The bytes a link proof authenticates (PNP-014 §6.3):
/// `"PNP-014-link-proof-v1" || role || dk || ek || nonce`.
pub fn link_proof_input(
    role: LinkRole,
    dk: &[u8; 32],
    ek: &[u8; 32],
    nonce: &[u8; 16],
) -> [u8; LINK_PROOF_INPUT_LEN] {
    let mut out = [0u8; LINK_PROOF_INPUT_LEN];
    out[..21].copy_from_slice(LINK_PROOF_LABEL);
    out[21] = role.byte();
    out[22..54].copy_from_slice(dk);
    out[54..86].copy_from_slice(ek);
    out[86..].copy_from_slice(nonce);
    out
}

fn hmac(key: &LinkSecret, message: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).map_err(|_| CryptoError::KdfFailed)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().into())
}

/// `proof = HMAC-SHA-256(LS, link_proof_input(role, dk, ek, nonce))`, with the sender's own
/// role byte (PNP-014-MUST-034).
pub fn link_proof(
    ls: &LinkSecret,
    role: LinkRole,
    dk: &[u8; 32],
    ek: &[u8; 32],
    nonce: &[u8; 16],
) -> Result<[u8; 32], CryptoError> {
    hmac(ls, &link_proof_input(role, dk, ek, nonce))
}

/// Verify a peer's proof with the peer's role byte, in constant time (PNP-014-MUST-034).
pub fn verify_link_proof(
    ls: &LinkSecret,
    peer_role: LinkRole,
    dk: &[u8; 32],
    ek: &[u8; 32],
    nonce: &[u8; 16],
    proof: &[u8; 32],
) -> bool {
    match link_proof(ls, peer_role, dk, ek, nonce) {
        Ok(expected) => bool::from(expected.ct_eq(proof)),
        Err(_) => false,
    }
}

/// `sas_material = HKDF-SHA-256(salt = LS, ikm = dk_new || dk_linker || ek_new || ek_linker,
/// info = "ParolNet_link_SAS_v1", 5)` (PNP-014 §6.4).
///
/// The five bytes are also the emoji indices (`sas_emoji`, into the table of
/// PNP-003-MUST-027).
pub fn link_sas_material(
    ls: &LinkSecret,
    dk_new: &[u8; 32],
    dk_linker: &[u8; 32],
    ek_new: &[u8; 32],
    ek_linker: &[u8; 32],
) -> Result<[u8; 5], CryptoError> {
    let mut ikm = [0u8; 128];
    ikm[..32].copy_from_slice(dk_new);
    ikm[32..64].copy_from_slice(dk_linker);
    ikm[64..96].copy_from_slice(ek_new);
    ikm[96..].copy_from_slice(ek_linker);
    hkdf_sha256_fixed::<5>(&ls.0, &ikm, LINK_SAS_INFO)
}

/// `sas_digits = decimal(uint40_be(sas_material) mod 1000000)`, zero-padded to 6 digits.
pub fn link_sas_digits(material: &[u8; 5]) -> String {
    let value = material
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    format!("{:06}", value % 1_000_000)
}

/// The bytes a SAS confirmation authenticates (PNP-014 §6.4):
/// `"PNP-014-link-sas-confirm-v1" || role || sas_digits` (the six ASCII digits).
pub fn link_sas_confirm_input(role: LinkRole, sas_digits: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(27 + 1 + sas_digits.len());
    out.extend_from_slice(LINK_SAS_CONFIRM_LABEL);
    out.push(role.byte());
    out.extend_from_slice(sas_digits.as_bytes());
    out
}

/// `sas_mac = HMAC-SHA-256(LS, link_sas_confirm_input(role, sas_digits))`, with the sender's
/// own role byte (PNP-014-MUST-039).
pub fn link_sas_confirm_mac(
    ls: &LinkSecret,
    role: LinkRole,
    sas_digits: &str,
) -> Result<[u8; 32], CryptoError> {
    hmac(ls, &link_sas_confirm_input(role, sas_digits))
}

/// Verify a peer's `sas_mac` with the peer's role byte, in constant time (PNP-014-MUST-039).
pub fn verify_link_sas_confirm_mac(
    ls: &LinkSecret,
    peer_role: LinkRole,
    sas_digits: &str,
    sas_mac: &[u8; 32],
) -> bool {
    match link_sas_confirm_mac(ls, peer_role, sas_digits) {
        Ok(expected) => bool::from(expected.ct_eq(sas_mac)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_not_interchangeable() {
        let ls = LinkSecret([7; 32]);
        let dk = [1; 32];
        let ek = [2; 32];
        let nonce = [3; 16];
        let as_new = link_proof(&ls, LinkRole::NewDevice, &dk, &ek, &nonce).unwrap();
        let as_linker = link_proof(&ls, LinkRole::Linker, &dk, &ek, &nonce).unwrap();
        assert_ne!(as_new, as_linker);
        assert!(verify_link_proof(
            &ls,
            LinkRole::NewDevice,
            &dk,
            &ek,
            &nonce,
            &as_new
        ));
        // A LINK_INIT reflected as a LINK_RESP fails: the role byte differs.
        assert!(!verify_link_proof(
            &ls,
            LinkRole::NewDevice,
            &dk,
            &ek,
            &nonce,
            &as_linker
        ));
        assert_eq!(LinkRole::NewDevice.peer(), LinkRole::Linker);
        assert_eq!(LinkRole::Linker.peer(), LinkRole::NewDevice);
    }

    #[test]
    fn the_link_secret_depends_on_the_role_order() {
        let seed = LinkSeed([0x4c; 32]);
        let a = derive_link_secret(&seed, &[1; 32], &[2; 32]).unwrap();
        let b = derive_link_secret(&seed, &[2; 32], &[1; 32]).unwrap();
        assert_ne!(a.0, b.0);
    }

    #[test]
    fn sas_digits_are_six_zero_padded() {
        assert_eq!(link_sas_digits(&[0, 0, 0, 0, 7]), "000007");
        assert_eq!(link_sas_digits(&[0x27, 0xc3, 0xc7, 0x77, 0xb3]), "353971");
    }

    #[test]
    fn sas_confirmation_binds_the_digits_and_the_role() {
        let ls = LinkSecret([9; 32]);
        let m = link_sas_confirm_mac(&ls, LinkRole::Linker, "353971").unwrap();
        assert!(verify_link_sas_confirm_mac(
            &ls,
            LinkRole::Linker,
            "353971",
            &m
        ));
        assert!(!verify_link_sas_confirm_mac(
            &ls,
            LinkRole::NewDevice,
            "353971",
            &m
        ));
        assert!(!verify_link_sas_confirm_mac(
            &ls,
            LinkRole::Linker,
            "353972",
            &m
        ));
    }

    #[test]
    fn secrets_are_zeroized_in_place_and_not_printed() {
        let mut seed = LinkSeed([0x4c; 32]);
        seed.zeroize();
        assert_eq!(seed.0, [0; 32]);
        let mut ls = LinkSecret([0x4c; 32]);
        ls.zeroize();
        assert_eq!(ls.0, [0; 32]);
        assert_eq!(format!("{:?}", LinkSeed([1; 32])), "LinkSeed([redacted])");
        assert_eq!(
            format!("{:?}", LinkSecret([1; 32])),
            "LinkSecret([redacted])"
        );
    }
}
