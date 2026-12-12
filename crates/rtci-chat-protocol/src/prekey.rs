//! The pre-key bundle and `HandshakeInit` of RCP-002 §3.1 and §3.2 as CBOR maps, with the
//! post-quantum fields of §11.1 and §11.3.
//!
//! A bundle or init either carries all four post-quantum fields or none (RCP-002-MUST-049,
//! MUST-056); [`WirePreKeyBundle::into_kind`] and [`WireHandshakeInit::pq`] make that
//! decision and refuse anything in between, and refuse a `kem_id` this version does not
//! define before reading the keys (RCP-002 §12, MUST-064). Nothing here verifies a signature: the result is
//! handed to [`rtci_chat_crypto::x3dh`] or [`rtci_chat_crypto::pqxdh`], which do.

use crate::ProtocolError;
use rtci_chat_crypto::mlkem::{ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, check_kem_id};
use rtci_chat_crypto::pqxdh::{
    MAX_PQOPKS_PER_BUNDLE, PqOneTimePreKey, PqPreKeyBundle, PqPreKeyRef, PqPreKeys, PqxdhHeader,
    PreKeyBundleKind,
};
use rtci_chat_crypto::{
    MlKemCiphertext, MlKemEncapsulationKey, OneTimePreKey, PreKeyBundle, X3dhHeader,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_bytes::ByteBuf;

fn to_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

fn from_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtocolError> {
    ciborium::from_reader(bytes).map_err(|e| ProtocolError::CborDecode(e.to_string()))
}

fn malformed(what: &str) -> ProtocolError {
    ProtocolError::CborDecode(what.to_string())
}

fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], ProtocolError> {
    <[u8; N]>::try_from(bytes).map_err(|_| malformed(&format!("{what} must be {N} bytes")))
}

/// `null` and absent apart: absent gives `None` (through `#[serde(default)]`), `null` gives
/// `Some(None)`, a value `Some(Some(v))`.
fn some<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

// ── The post-quantum fields (§11.1), shared by the RCP-002 and RCP-014 bundles ───

/// One `pqopks[i]` (RCP-002 §11.1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct WirePqOpk {
    pub(crate) id: u32,
    pub(crate) key: ByteBuf,
    pub(crate) sig: ByteBuf,
}

/// The four fields as they are written.
pub(crate) struct WirePqFields {
    pub(crate) kem_id: u8,
    pub(crate) pqspk: ByteBuf,
    pub(crate) pqspk_id: u32,
    pub(crate) pqopks: Vec<WirePqOpk>,
}

impl From<&PqPreKeys> for WirePqFields {
    fn from(pq: &PqPreKeys) -> Self {
        Self {
            kem_id: pq.kem_id,
            pqspk: ByteBuf::from(pq.pqspk.as_bytes().to_vec()),
            pqspk_id: pq.pqspk_id,
            pqopks: pq
                .pqopks
                .iter()
                .map(|o| WirePqOpk {
                    id: o.id,
                    key: ByteBuf::from(o.key.as_bytes().to_vec()),
                    sig: ByteBuf::from(o.sig.to_vec()),
                })
                .collect(),
        }
    }
}

/// The four fields as received: all present and well-formed (RCP-002-MUST-049), or none
/// (a classical bundle); anything else is malformed. `kem_id` is checked first: a value this
/// version does not define is refused before the keys are read (RCP-002-MUST-064).
pub(crate) fn pq_fields(
    kem_id: Option<u8>,
    pqspk: Option<ByteBuf>,
    pqspk_id: Option<u32>,
    pqopks: Option<Vec<WirePqOpk>>,
) -> Result<Option<PqPreKeys>, ProtocolError> {
    match (kem_id, pqspk, pqspk_id, pqopks) {
        (None, None, None, None) => Ok(None),
        (Some(kem_id), Some(pqspk), Some(pqspk_id), Some(pqopks)) => {
            check_kem_id(kem_id, "bundle kem_id").map_err(|_| ProtocolError::UnknownAlgorithm {
                what: "bundle kem_id",
                id: kem_id,
            })?;
            if pqopks.len() > MAX_PQOPKS_PER_BUNDLE {
                return Err(malformed(&format!(
                    "pqopks has {} entries; at most {MAX_PQOPKS_PER_BUNDLE}",
                    pqopks.len()
                )));
            }
            let pqspk = MlKemEncapsulationKey::from_slice(&pqspk)
                .map_err(|_| malformed(&format!("pqspk must be {ML_KEM_1024_EK_LEN} bytes")))?;
            let pqopks = pqopks
                .into_iter()
                .map(|o| {
                    Ok(PqOneTimePreKey {
                        id: o.id,
                        key: MlKemEncapsulationKey::from_slice(&o.key).map_err(|_| {
                            malformed(&format!("pqopks[].key must be {ML_KEM_1024_EK_LEN} bytes"))
                        })?,
                        sig: fixed::<64>(&o.sig, "pqopks[].sig")?,
                    })
                })
                .collect::<Result<Vec<_>, ProtocolError>>()?;
            Ok(Some(PqPreKeys {
                kem_id,
                pqspk,
                pqspk_id,
                pqopks,
            }))
        }
        _ => Err(malformed(
            "a bundle carries all four of kem_id, pqspk, pqspk_id and pqopks, or none",
        )),
    }
}

// ── PreKeyBundle (§3.1, §11.1) ────────────────────────────────────────────────

/// `opks[i]` of a bundle.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireOpk {
    id: u32,
    key: ByteBuf,
}

/// The pre-key bundle of RCP-002 §3.1 as its CBOR map: keys `ik`, `spk`, `spk_id`, `spk_sig`,
/// `opks`, and in a post-quantum bundle `kem_id`, `pqspk`, `pqspk_id`, `pqopks` (§11.1), in
/// this order.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WirePreKeyBundle {
    pub ik: ByteBuf,
    pub spk: ByteBuf,
    pub spk_id: u32,
    pub spk_sig: ByteBuf,
    opks: Vec<WireOpk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem_id: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqspk: Option<ByteBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqspk_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pqopks: Option<Vec<WirePqOpk>>,
}

impl WirePreKeyBundle {
    fn base(
        ik: &[u8; 32],
        spk: &[u8; 32],
        spk_id: u32,
        spk_sig: &[u8],
        opks: &[OneTimePreKey],
    ) -> Self {
        Self {
            ik: ByteBuf::from(ik.to_vec()),
            spk: ByteBuf::from(spk.to_vec()),
            spk_id,
            spk_sig: ByteBuf::from(spk_sig.to_vec()),
            opks: opks
                .iter()
                .map(|o| WireOpk {
                    id: o.id,
                    key: ByteBuf::from(o.key.to_vec()),
                })
                .collect(),
            kem_id: None,
            pqspk: None,
            pqspk_id: None,
            pqopks: None,
        }
    }

    /// A classical bundle.
    pub fn from_classical(b: &PreKeyBundle) -> Self {
        Self::base(
            &b.identity_key,
            &b.signed_prekey,
            b.signed_prekey_id,
            &b.signed_prekey_sig,
            &b.one_time_prekeys,
        )
    }

    /// A post-quantum bundle (RCP-002-MUST-049).
    pub fn from_post_quantum(b: &PqPreKeyBundle) -> Self {
        let mut w = Self::base(
            &b.identity_key,
            &b.signed_prekey,
            b.signed_prekey_id,
            &b.signed_prekey_sig,
            &b.one_time_prekeys,
        );
        let pq = WirePqFields::from(&b.pq);
        w.kem_id = Some(pq.kem_id);
        w.pqspk = Some(pq.pqspk);
        w.pqspk_id = Some(pq.pqspk_id);
        w.pqopks = Some(pq.pqopks);
        w
    }

    /// Either kind.
    pub fn from_kind(b: &PreKeyBundleKind) -> Self {
        match b {
            PreKeyBundleKind::Classical(b) => Self::from_classical(b),
            PreKeyBundleKind::PostQuantum(b) => Self::from_post_quantum(b),
        }
    }

    /// Whether the bundle carries the post-quantum fields (all four; a bundle with some is
    /// malformed, which [`Self::into_kind`] reports).
    pub fn is_post_quantum(&self) -> bool {
        self.kem_id.is_some()
            && self.pqspk.is_some()
            && self.pqspk_id.is_some()
            && self.pqopks.is_some()
    }

    /// The bundle as one of the two kinds, its lengths checked (RCP-002-MUST-049); not
    /// verified (the key agreement does that).
    pub fn into_kind(self) -> Result<PreKeyBundleKind, ProtocolError> {
        let identity_key = fixed::<32>(&self.ik, "ik")?;
        let signed_prekey = fixed::<32>(&self.spk, "spk")?;
        let signed_prekey_sig = fixed::<64>(&self.spk_sig, "spk_sig")?;
        let one_time_prekeys = self
            .opks
            .iter()
            .map(|o| {
                Ok(OneTimePreKey {
                    id: o.id,
                    key: fixed::<32>(&o.key, "opks[].key")?,
                })
            })
            .collect::<Result<Vec<_>, ProtocolError>>()?;
        match pq_fields(self.kem_id, self.pqspk, self.pqspk_id, self.pqopks)? {
            None => Ok(PreKeyBundleKind::Classical(PreKeyBundle {
                identity_key,
                signed_prekey,
                signed_prekey_id: self.spk_id,
                signed_prekey_sig: signed_prekey_sig.to_vec(),
                one_time_prekeys,
            })),
            Some(pq) => Ok(PreKeyBundleKind::PostQuantum(PqPreKeyBundle {
                identity_key,
                signed_prekey,
                signed_prekey_id: self.spk_id,
                signed_prekey_sig,
                one_time_prekeys,
                pq,
            })),
        }
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_cbor(bytes)
    }
}

// ── HandshakeInit (§3.2, §11.3) ───────────────────────────────────────────────

/// `type` of a `HandshakeInit`.
pub const HANDSHAKE_INIT_TYPE: u8 = 0x01;

/// The `HandshakeInit` of RCP-002 §3.2 as its CBOR map, with the post-quantum fields of §11.3
/// (`kem_id`, `pqspk_id_b`, `pqopk_id_b`, `pq_ct`) after `aead_algo` when the handshake is
/// PQXDH. `aead_algo` and `kem_id` are bound into the handshake's associated data (§11.5).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireHandshakeInit {
    #[serde(rename = "type")]
    pub msg_type: u8,
    pub ik_a: ByteBuf,
    pub ek_a: ByteBuf,
    pub spk_id_b: u32,
    pub opk_id_b: Option<u32>,
    pub nonce: ByteBuf,
    pub ciphertext: ByteBuf,
    #[serde(default)]
    pub aead_algo: u8,
    /// Absent in a classical init; the bundle's `kem_id` in a post-quantum one (§11.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem_id: Option<u8>,
    /// Absent in a classical init; `null` or an id in a post-quantum one.
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pqspk_id_b: Option<Option<u32>>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pqopk_id_b: Option<Option<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_ct: Option<ByteBuf>,
}

impl WireHandshakeInit {
    fn base(h: &X3dhHeader, nonce: &[u8; 16], ciphertext: &[u8], aead_algo: u8) -> Self {
        Self {
            msg_type: HANDSHAKE_INIT_TYPE,
            ik_a: ByteBuf::from(h.identity_key.to_vec()),
            ek_a: ByteBuf::from(h.ephemeral_key.to_vec()),
            spk_id_b: h.signed_prekey_id,
            opk_id_b: h.one_time_prekey_id,
            nonce: ByteBuf::from(nonce.to_vec()),
            ciphertext: ByteBuf::from(ciphertext.to_vec()),
            aead_algo,
            kem_id: None,
            pqspk_id_b: None,
            pqopk_id_b: None,
            pq_ct: None,
        }
    }

    /// A classical init (§3.2).
    pub fn classical(h: &X3dhHeader, nonce: &[u8; 16], ciphertext: &[u8], aead_algo: u8) -> Self {
        Self::base(h, nonce, ciphertext, aead_algo)
    }

    /// A post-quantum init (§11.3, RCP-002-MUST-056).
    pub fn post_quantum(
        h: &PqxdhHeader,
        nonce: &[u8; 16],
        ciphertext: &[u8],
        aead_algo: u8,
    ) -> Self {
        let mut w = Self::base(&h.x3dh, nonce, ciphertext, aead_algo);
        w.kem_id = Some(h.kem_id);
        w.pqspk_id_b = Some(h.pq_prekey.pqspk_id_b());
        w.pqopk_id_b = Some(h.pq_prekey.pqopk_id_b());
        w.pq_ct = Some(ByteBuf::from(h.pq_ciphertext.as_bytes().to_vec()));
        w
    }

    /// The classical header fields.
    pub fn x3dh_header(&self) -> Result<X3dhHeader, ProtocolError> {
        Ok(X3dhHeader {
            identity_key: fixed::<32>(&self.ik_a, "ik_a")?,
            ephemeral_key: fixed::<32>(&self.ek_a, "ek_a")?,
            signed_prekey_id: self.spk_id_b,
            one_time_prekey_id: self.opk_id_b,
        })
    }

    /// The post-quantum fields (RCP-002-MUST-056): `None` for a classical init (none of the
    /// four present); the `kem_id`, the pre-key named and the ciphertext for a post-quantum
    /// one (all four present, the `kem_id` one this version defines, exactly one id non-null,
    /// the ciphertext 1568 bytes); an error for anything else.
    pub fn pq(&self) -> Result<Option<(u8, PqPreKeyRef, MlKemCiphertext)>, ProtocolError> {
        match (
            &self.kem_id,
            &self.pqspk_id_b,
            &self.pqopk_id_b,
            &self.pq_ct,
        ) {
            (None, None, None, None) => Ok(None),
            (Some(kem_id), Some(pqspk), Some(pqopk), Some(ct)) => {
                check_kem_id(*kem_id, "HandshakeInit kem_id").map_err(|_| {
                    ProtocolError::UnknownAlgorithm {
                        what: "HandshakeInit kem_id",
                        id: *kem_id,
                    }
                })?;
                let which = PqPreKeyRef::from_ids(*pqspk, *pqopk)
                    .map_err(|e| malformed(&e.to_string()))?
                    .ok_or_else(|| malformed("pqspk_id_b and pqopk_id_b are both null"))?;
                let ct = MlKemCiphertext::from_slice(ct)
                    .map_err(|_| malformed(&format!("pq_ct must be {ML_KEM_1024_CT_LEN} bytes")))?;
                Ok(Some((*kem_id, which, ct)))
            }
            _ => Err(malformed(
                "a HandshakeInit carries all four of kem_id, pqspk_id_b, pqopk_id_b and pq_ct, or none",
            )),
        }
    }

    /// The post-quantum header, if the init is one (see [`Self::pq`]).
    pub fn pqxdh_header(&self) -> Result<Option<PqxdhHeader>, ProtocolError> {
        Ok(self
            .pq()?
            .map(|(kem_id, pq_prekey, pq_ciphertext)| PqxdhHeader {
                x3dh: self.x3dh_header().expect("checked by pq()"),
                kem_id,
                pq_prekey,
                pq_ciphertext,
            }))
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        to_cbor(self)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        from_cbor(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_pq_fields_are_malformed() {
        let w = WirePreKeyBundle {
            ik: ByteBuf::from(vec![1; 32]),
            spk: ByteBuf::from(vec![2; 32]),
            spk_id: 1,
            spk_sig: ByteBuf::from(vec![3; 64]),
            opks: vec![],
            kem_id: Some(rtci_chat_crypto::KEM_ID),
            pqspk: Some(ByteBuf::from(vec![0; 1568])),
            pqspk_id: None,
            pqopks: Some(vec![]),
        };
        let bytes = w.to_cbor().unwrap();
        assert!(
            WirePreKeyBundle::from_cbor(&bytes)
                .unwrap()
                .into_kind()
                .is_err()
        );
        let mut w = w;
        w.pqspk_id = Some(5);
        assert!(w.clone().into_kind().unwrap().is_post_quantum());
        let mut short = w.clone();
        short.pqspk = Some(ByteBuf::from(vec![0; 1567]));
        assert!(short.into_kind().is_err());
        // The ML-KEM-768 size of RCP-002 v0.11 is refused (MUST-049: exactly 1568 bytes).
        let mut v11 = w.clone();
        v11.pqspk = Some(ByteBuf::from(vec![0; 1184]));
        assert!(v11.into_kind().is_err());
        // A kem_id this version does not define is refused before the keys are read
        // (RCP-002-MUST-064): the retired ML-KEM-768 id and an unassigned one alike.
        for id in [0x01u8, 0x03, 0xff] {
            let mut other = w.clone();
            other.kem_id = Some(id);
            assert!(matches!(
                other.into_kind(),
                Err(ProtocolError::UnknownAlgorithm { what: "bundle kem_id", id: got }) if got == id
            ));
        }
    }

    #[test]
    fn init_null_and_absent_are_told_apart() {
        let h = X3dhHeader {
            identity_key: [1; 32],
            ephemeral_key: [2; 32],
            signed_prekey_id: 7,
            one_time_prekey_id: None,
        };
        let classical = WireHandshakeInit::classical(&h, &[0; 16], &[0; 16], 1);
        let decoded = WireHandshakeInit::from_cbor(&classical.to_cbor().unwrap()).unwrap();
        assert!(decoded.pq().unwrap().is_none());

        let pq = PqxdhHeader {
            x3dh: h,
            kem_id: rtci_chat_crypto::KEM_ID,
            pq_prekey: PqPreKeyRef::LastResort(3),
            pq_ciphertext: MlKemCiphertext([9; 1568]),
        };
        let init = WireHandshakeInit::post_quantum(&pq, &[0; 16], &[0; 16], 1);
        let decoded = WireHandshakeInit::from_cbor(&init.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded.pqspk_id_b, Some(Some(3)));
        assert_eq!(decoded.pqopk_id_b, Some(None));
        let (kem_id, which, ct) = decoded.pq().unwrap().unwrap();
        assert_eq!(kem_id, rtci_chat_crypto::KEM_ID);
        assert_eq!(which, PqPreKeyRef::LastResort(3));
        assert_eq!(ct.0, [9; 1568]);
        // An unknown kem_id is refused (RCP-002-MUST-064).
        let mut other = init.clone();
        other.kem_id = Some(0x01);
        assert!(matches!(
            other.pq(),
            Err(ProtocolError::UnknownAlgorithm {
                what: "HandshakeInit kem_id",
                id: 0x01
            })
        ));

        // Both ids set, or both null: malformed.
        let mut both = init.clone();
        both.pqopk_id_b = Some(Some(11));
        assert!(both.pq().is_err());
        let mut none = init.clone();
        none.pqspk_id_b = Some(None);
        assert!(none.pq().is_err());
        // Some but not all of the fields.
        let mut partial = init;
        partial.pq_ct = None;
        assert!(partial.pq().is_err());
    }
}
