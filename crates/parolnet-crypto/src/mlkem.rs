//! ML-KEM-1024 (FIPS 203) for PQXDH (PNP-002 §11) and the post-quantum ratchet (PNP-015).
//!
//! A thin, typed layer over RustCrypto `ml-kem` (pure Rust; CLAUDE.md invariant 6):
//!
//! - [`MlKemDecapsulationKey`] holds a decapsulation key as its 64-byte seed `d || z`
//!   (FIPS 203 §7.1; PNP-002 §11.9, PNP-015-MAY-002), zeroized on drop. The expanded key is
//!   derived when it is needed and zeroized again when the operation ends.
//! - [`MlKemEncapsulationKey::encapsulate`] runs the encapsulation key check of FIPS 203 §7.2
//!   (type check and modulus check) before `ML-KEM.Encaps` (Algorithm 20) with fresh randomness
//!   from the operating system (PNP-002-MUST-054, PNP-015-MUST-011).
//! - [`MlKemDecapsulationKey::decapsulate`] runs the decapsulation input check of FIPS 203 §7.3
//!   (the ciphertext's length; the key is this side's own) and `ML-KEM.Decaps` (Algorithm 21).
//!   Decapsulation never fails: a ciphertext made for another key yields an unrelated secret by
//!   implicit rejection (Algorithm 18), and the AEAD that uses the derived key is the check.
//! - [`KemSharedSecret`] is the 32-byte shared secret, zeroized on drop; callers derive from it
//!   and let it go at once (PNP-002-MUST-054, PNP-015-MUST-005).

use crate::CryptoError;
use core::convert::Infallible;
#[cfg(any(test, feature = "test-hooks"))]
use ml_kem::B32;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024, Seed};
use rand_core::RngCore as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `kem_id` of ML-KEM-1024 (PNP-002 §11.2, v0.12): the only value this version defines.
/// `0x01` was ML-KEM-768 (PNP-002 v0.9 to v0.11) and is no longer accepted anywhere.
pub const KEM_ID: u8 = 0x02;
/// `kem_id` of ML-KEM-768 under PNP-002 v0.9 to v0.11; retired. Kept only so that state
/// written under it can be recognised and refused.
pub const RETIRED_KEM_ID_ML_KEM_768: u8 = 0x01;
/// Refuse a KEM identifier this version does not define (PNP-002 §12, PNP-002-MUST-064):
/// anything but [`KEM_ID`], the retired ML-KEM-768 id included. `what` names the field.
pub fn check_kem_id(kem_id: u8, what: &'static str) -> Result<(), CryptoError> {
    if kem_id == KEM_ID {
        Ok(())
    } else {
        Err(CryptoError::UnknownAlgorithm { what, id: kem_id })
    }
}

/// Length of an ML-KEM-1024 encapsulation key (FIPS 203 Table 3).
pub const ML_KEM_1024_EK_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext (FIPS 203 Table 3).
pub const ML_KEM_1024_CT_LEN: usize = 1568;
/// Length of the seed `d || z` that stands for a decapsulation key (FIPS 203 §7.1).
pub const ML_KEM_1024_SEED_LEN: usize = 64;
/// Length of the shared secret.
pub const ML_KEM_1024_SS_LEN: usize = 32;

/// The crate's operating-system RNG (`rand` 0.8, `getrandom` 0.2, with `js` on WASM) seen
/// through the RNG traits `ml-kem` 0.3 encapsulates and generates with (`rand_core` 0.10).
/// Infallible like the rest of this crate's use of `OsRng`: a failed generator is a panic, not
/// a predictable key.
struct OsRng010;

impl rand_core_010::TryRng for OsRng010 {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for OsRng010 {}

/// An ML-KEM-1024 encapsulation key: 1568 public bytes.
///
/// Holding one says nothing about its validity; [`Self::encapsulate`] runs the FIPS 203 §7.2
/// check first, and [`Self::check`] runs it alone. Zeroizable so that a session's pending key
/// is wiped with the rest of its state (PNP-015-MUST-006).
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct MlKemEncapsulationKey(pub [u8; ML_KEM_1024_EK_LEN]);

impl core::fmt::Debug for MlKemEncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "MlKemEncapsulationKey({:02x}{:02x}..)",
            self.0[0], self.0[1]
        )
    }
}

impl MlKemEncapsulationKey {
    /// The type check alone (FIPS 203 §7.2 step 1): exactly 1568 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ML_KEM_1024_EK_LEN] =
            bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: ML_KEM_1024_EK_LEN,
                    got: bytes.len(),
                })?;
        Ok(Self(arr))
    }

    /// The key bytes.
    pub fn as_bytes(&self) -> &[u8; ML_KEM_1024_EK_LEN] {
        &self.0
    }

    /// The encapsulation key check of FIPS 203 §7.2: type check (the length is the type's)
    /// and modulus check (`ByteEncode12(ByteDecode12(ek[0..1536])) == ek[0..1536]`).
    pub fn check(&self) -> Result<(), CryptoError> {
        self.parsed().map(|_| ())
    }

    fn parsed(&self) -> Result<EncapsulationKey<MlKem1024>, CryptoError> {
        EncapsulationKey::<MlKem1024>::new(&self.0.into())
            .map_err(|_| CryptoError::InvalidEncapsulationKey)
    }

    /// `ML-KEM.Encaps` (FIPS 203 Algorithm 20) with fresh randomness, after the §7.2 check.
    pub fn encapsulate(&self) -> Result<(MlKemCiphertext, KemSharedSecret), CryptoError> {
        let ek = self.parsed()?;
        let (ct, ss) = ek.encapsulate_with_rng(&mut OsRng010);
        Ok(Self::outputs(ct, ss))
    }

    /// `ML-KEM.Encaps_internal` (FIPS 203 Algorithm 17) with the given `m`, after the §7.2
    /// check. For reproducing the specification's vectors and the NIST ACVP known answers
    /// only: `m` must never repeat.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn encapsulate_with_m(
        &self,
        m: &[u8; 32],
    ) -> Result<(MlKemCiphertext, KemSharedSecret), CryptoError> {
        let ek = self.parsed()?;
        let (ct, ss) = ek.encapsulate_deterministic(&B32::from(*m));
        Ok(Self::outputs(ct, ss))
    }

    fn outputs(
        ct: ml_kem::kem::Ciphertext<MlKem1024>,
        mut ss: ml_kem::SharedKey,
    ) -> (MlKemCiphertext, KemSharedSecret) {
        let mut ct_bytes = [0u8; ML_KEM_1024_CT_LEN];
        ct_bytes.copy_from_slice(ct.as_slice());
        let mut secret = KemSharedSecret([0u8; ML_KEM_1024_SS_LEN]);
        secret.0.copy_from_slice(ss.as_slice());
        AsMut::<[u8]>::as_mut(&mut ss).zeroize();
        (MlKemCiphertext(ct_bytes), secret)
    }
}

/// An ML-KEM-1024 ciphertext: 1568 bytes. Public, but a session's pending ciphertext is wiped
/// with its state (PNP-015-MUST-006), so it zeroizes.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct MlKemCiphertext(pub [u8; ML_KEM_1024_CT_LEN]);

impl core::fmt::Debug for MlKemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlKemCiphertext({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

impl MlKemCiphertext {
    /// The decapsulation input check on the ciphertext (FIPS 203 §7.3): exactly 1568 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; ML_KEM_1024_CT_LEN] =
            bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: ML_KEM_1024_CT_LEN,
                    got: bytes.len(),
                })?;
        Ok(Self(arr))
    }

    /// The ciphertext bytes.
    pub fn as_bytes(&self) -> &[u8; ML_KEM_1024_CT_LEN] {
        &self.0
    }
}

/// The 32-byte shared secret of an encapsulation or decapsulation. Zeroized on drop; derive
/// from it and drop it.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemSharedSecret(pub [u8; ML_KEM_1024_SS_LEN]);

impl core::fmt::Debug for KemSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSharedSecret(..)")
    }
}

/// An ML-KEM-1024 decapsulation key, held as the 64-byte seed `d || z` (FIPS 203 §7.1,
/// PNP-015-MAY-002). The seed is key material (PNP-002-MUST-062): zeroized on drop, never
/// logged, never in a backup.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemDecapsulationKey {
    seed: [u8; ML_KEM_1024_SEED_LEN],
}

impl core::fmt::Debug for MlKemDecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKemDecapsulationKey(..)")
    }
}

impl MlKemDecapsulationKey {
    /// `ML-KEM.KeyGen` (FIPS 203 Algorithm 19): a fresh `d || z` from the operating system's
    /// generator (PNP-002-MUST-062, PNP-015-MUST-008).
    pub fn generate() -> Self {
        let mut seed = [0u8; ML_KEM_1024_SEED_LEN];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self { seed }
    }

    /// The key of a stored seed (`ML-KEM.KeyGen_internal(d, z)`, FIPS 203 Algorithm 16).
    pub fn from_seed(seed: &[u8; ML_KEM_1024_SEED_LEN]) -> Self {
        Self { seed: *seed }
    }

    /// The seed `d || z`, for persistence. SECURITY: store it encrypted; it is the key.
    pub fn seed(&self) -> &[u8; ML_KEM_1024_SEED_LEN] {
        &self.seed
    }

    fn expanded(&self) -> DecapsulationKey<MlKem1024> {
        // `Seed` is consumed by `from_seed`, which boxes `d` and `z`; the expanded key
        // zeroizes itself on drop (`ml-kem/zeroize`).
        DecapsulationKey::<MlKem1024>::from_seed(Seed::from(self.seed))
    }

    /// The matching encapsulation key.
    pub fn encapsulation_key(&self) -> MlKemEncapsulationKey {
        let dk = self.expanded();
        let bytes = dk.encapsulation_key().to_bytes();
        let mut out = [0u8; ML_KEM_1024_EK_LEN];
        out.copy_from_slice(bytes.as_slice());
        MlKemEncapsulationKey(out)
    }

    /// `ML-KEM.Decaps` (FIPS 203 Algorithm 21). Never fails: a ciphertext made for another key
    /// gives an unrelated secret (implicit rejection, Algorithm 18); the AEAD under the
    /// derived key is the check (PNP-002-MUST-054, PNP-015-MUST-013).
    pub fn decapsulate(&self, ct: &MlKemCiphertext) -> KemSharedSecret {
        let dk = self.expanded();
        let mut ss = dk.decapsulate(&ct.0.into());
        let mut secret = KemSharedSecret([0u8; ML_KEM_1024_SS_LEN]);
        secret.0.copy_from_slice(ss.as_slice());
        AsMut::<[u8]>::as_mut(&mut ss).zeroize();
        secret
    }
}

/// A fixed-length byte string in a CBOR / serde byte string.
macro_rules! bytes_serde {
    ($ty:ident, $len:expr, $what:literal) => {
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_bytes(&self.0)
            }
        }

        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = $ty;
                    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                        write!(f, "{} bytes ({})", $len, $what)
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<$ty, E> {
                        let arr: [u8; $len] = v
                            .try_into()
                            .map_err(|_| E::invalid_length(v.len(), &self))?;
                        Ok($ty(arr))
                    }
                    fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<$ty, E> {
                        self.visit_bytes(&v)
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<$ty, A::Error> {
                        let mut v = Vec::with_capacity($len);
                        while let Some(b) = seq.next_element::<u8>()? {
                            if v.len() == $len {
                                return Err(serde::de::Error::invalid_length(v.len() + 1, &self));
                            }
                            v.push(b);
                        }
                        self.visit_bytes(&v)
                    }
                }
                d.deserialize_bytes(V)
            }
        }
    };
}

bytes_serde!(
    MlKemEncapsulationKey,
    ML_KEM_1024_EK_LEN,
    "an ML-KEM-1024 encapsulation key"
);
bytes_serde!(
    MlKemCiphertext,
    ML_KEM_1024_CT_LEN,
    "an ML-KEM-1024 ciphertext"
);

/// A secret that is zeroized when the scope ends.
pub(crate) type Secret32 = Zeroizing<[u8; 32]>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_implicit_rejection() {
        let dk = MlKemDecapsulationKey::generate();
        let ek = dk.encapsulation_key();
        ek.check().unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        assert_eq!(dk.decapsulate(&ct).0, ss.0);

        // Another key's ciphertext decapsulates to something else, never to an error.
        let other = MlKemDecapsulationKey::generate();
        assert_ne!(other.decapsulate(&ct).0, ss.0);
        // The same seed gives the same key.
        let again = MlKemDecapsulationKey::from_seed(dk.seed());
        assert_eq!(again.encapsulation_key(), ek);
        assert_eq!(again.decapsulate(&ct).0, ss.0);
    }

    #[test]
    fn modulus_check_refuses_a_coefficient_at_or_above_q() {
        let dk = MlKemDecapsulationKey::generate();
        let mut ek = dk.encapsulation_key();
        // The first 12-bit coefficient is bytes 0 and the low nibble of byte 1 (little-endian
        // packing); 0xFFF = 4095 >= q = 3329.
        ek.0[0] = 0xFF;
        ek.0[1] |= 0x0F;
        assert!(matches!(
            ek.check(),
            Err(CryptoError::InvalidEncapsulationKey)
        ));
        assert!(ek.encapsulate().is_err());
    }

    #[test]
    fn lengths_are_checked() {
        assert!(MlKemEncapsulationKey::from_slice(&[0u8; 1567]).is_err());
        assert!(MlKemEncapsulationKey::from_slice(&[0u8; 1569]).is_err());
        assert!(MlKemEncapsulationKey::from_slice(&[0u8; 1568]).is_ok());
        assert!(MlKemCiphertext::from_slice(&[0u8; 1567]).is_err());
        assert!(MlKemCiphertext::from_slice(&[0u8; 1568]).is_ok());
        // The ML-KEM-768 sizes of PNP-002 v0.11 are refused (FIPS 203 §7.2, §7.3 type checks).
        assert!(MlKemEncapsulationKey::from_slice(&[0u8; 1184]).is_err());
        assert!(MlKemCiphertext::from_slice(&[0u8; 1088]).is_err());
    }

    /// NIST ACVP ML-KEM-1024 known answers (FIPS 203 final; `src/mlkem_acvp_kat.rs`, scripted
    /// from the raw ACVP-Server JSON): `ML-KEM.KeyGen_internal(d, z)` gives the whole `ek`, and
    /// the whole expanded `dk` (by its SHA-256), through this module's seed form.
    #[test]
    fn acvp_keygen_known_answers() {
        use crate::mlkem_acvp_kat::KEYGEN;
        #[allow(deprecated)]
        use ml_kem::ExpandedKeyEncoding as _;
        use sha2::{Digest, Sha256};
        assert!(!KEYGEN.is_empty());
        for t in KEYGEN {
            let mut seed = [0u8; ML_KEM_1024_SEED_LEN];
            seed[..32].copy_from_slice(&hex::decode(t.d).unwrap());
            seed[32..].copy_from_slice(&hex::decode(t.z).unwrap());
            let dk = MlKemDecapsulationKey::from_seed(&seed);
            assert_eq!(
                dk.encapsulation_key().as_bytes().to_vec(),
                hex::decode(t.ek).unwrap(),
                "tcId {}: ek",
                t.tc_id
            );
            #[allow(deprecated)]
            let expanded = dk.expanded().to_expanded_bytes();
            assert_eq!(expanded.len(), 3168, "tcId {}", t.tc_id);
            assert_eq!(
                hex::encode(Sha256::digest(expanded.as_slice())),
                t.dk_sha256,
                "tcId {}: dk",
                t.tc_id
            );
        }
    }

    /// ACVP encapsulation: `ML-KEM.Encaps_internal(ek, m)` gives the whole ciphertext and the
    /// shared secret, after this module's FIPS 203 §7.2 check.
    #[test]
    fn acvp_encapsulation_known_answers() {
        use crate::mlkem_acvp_kat::ENCAP;
        assert!(!ENCAP.is_empty());
        for t in ENCAP {
            let ek = MlKemEncapsulationKey::from_slice(&hex::decode(t.ek).unwrap()).unwrap();
            let m: [u8; 32] = hex::decode(t.m).unwrap().try_into().unwrap();
            let (ct, ss) = ek.encapsulate_with_m(&m).unwrap();
            assert_eq!(
                ct.as_bytes().to_vec(),
                hex::decode(t.c).unwrap(),
                "tcId {}: c",
                t.tc_id
            );
            assert_eq!(
                ss.0.to_vec(),
                hex::decode(t.k).unwrap(),
                "tcId {}: k",
                t.tc_id
            );
        }
    }

    /// ACVP decapsulation, valid and modified ciphertexts: the shared secret, or for a modified
    /// ciphertext the implicit-rejection key (FIPS 203 Algorithm 18), never an error. ACVP gives
    /// the decapsulation key in its expanded form only, which this module never stores; the
    /// test parses it with the library and decapsulates through the module's ciphertext type.
    #[test]
    fn acvp_decapsulation_known_answers() {
        use crate::mlkem_acvp_kat::DECAP;
        #[allow(deprecated)]
        use ml_kem::ExpandedKeyEncoding as _;
        assert!(DECAP.iter().any(|t| t.valid) && DECAP.iter().any(|t| !t.valid));
        for t in DECAP {
            let dk_bytes = hex::decode(t.dk).unwrap();
            let arr: [u8; 3168] = dk_bytes.as_slice().try_into().unwrap();
            #[allow(deprecated)]
            let dk = DecapsulationKey::<MlKem1024>::from_expanded_bytes(&arr.into()).unwrap();
            let ct = MlKemCiphertext::from_slice(&hex::decode(t.c).unwrap()).unwrap();
            let ss = dk.decapsulate(&ct.0.into());
            assert_eq!(
                ss.as_slice().to_vec(),
                hex::decode(t.k).unwrap(),
                "tcId {} (valid: {})",
                t.tc_id,
                t.valid
            );
        }
    }

    /// ACVP encapsulationKeyCheck: this module's FIPS 203 §7.2 check agrees with NIST on every
    /// case, refusing the keys with a coefficient at or above q.
    #[test]
    fn acvp_encapsulation_key_check_known_answers() {
        use crate::mlkem_acvp_kat::EK_CHECK;
        assert!(EK_CHECK.iter().any(|t| t.passed) && EK_CHECK.iter().any(|t| !t.passed));
        for t in EK_CHECK {
            let ok = MlKemEncapsulationKey::from_slice(&hex::decode(t.ek).unwrap())
                .and_then(|ek| ek.check())
                .is_ok();
            assert_eq!(ok, t.passed, "tcId {}", t.tc_id);
        }
    }

    #[test]
    fn seed_zeroizes() {
        let mut dk = MlKemDecapsulationKey::from_seed(&[0x5a; 64]);
        dk.zeroize();
        assert_eq!(dk.seed, [0u8; 64]);
        let mut ss = KemSharedSecret([7u8; 32]);
        ss.zeroize();
        assert_eq!(ss.0, [0u8; 32]);
    }
}
