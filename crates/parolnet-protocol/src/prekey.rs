//! The pre-key bundle and `HandshakeInit` of PNP-002 §3.1 and §3.2 as CBOR maps, with the
//! post-quantum fields of §11.1 and §11.3.
//!
//! A bundle or init either carries all three post-quantum fields or none (PNP-002-MUST-049,
//! MUST-056); [`WirePreKeyBundle::into_kind`] and [`WireHandshakeInit::pq`] make that
//! decision and refuse anything in between. Nothing here verifies a signature: the result is
//! handed to [`parolnet_crypto::x3dh`] or [`parolnet_crypto::pqxdh`], which do.

use crate::ProtocolError;
use parolnet_crypto::mlkem::{ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN};
use parolnet_crypto::pqxdh::{
    MAX_PQOPKS_PER_BUNDLE, PqOneTimePreKey, PqPreKeyBundle, PqPreKeyRef, PqPreKeys, PqxdhHeader,
    PreKeyBundleKind,
};
use parolnet_crypto::{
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

// ── The post-quantum fields (§11.1), shared by the PNP-002 and PNP-014 bundles ───

/// One `pqopks[i]` (PNP-002 §11.1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct WirePqOpk {
    pub(crate) id: u32,
    pub(crate) key: ByteBuf,
    pub(crate) sig: ByteBuf,
}

/// The three fields as they are written.
pub(crate) struct WirePqFields {
    pub(crate) pqspk: ByteBuf,
    pub(crate) pqspk_id: u32,
    pub(crate) pqopks: Vec<WirePqOpk>,
}

impl From<&PqPreKeys> for WirePqFields {
    fn from(pq: &PqPreKeys) -> Self {
        Self {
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

/// The three fields as received: all present and well-formed (PNP-002-MUST-049), or none
/// (a classical bundle); anything else is malformed.
pub(crate) fn pq_fields(
    pqspk: Option<ByteBuf>,
    pqspk_id: Option<u32>,
    pqopks: Option<Vec<WirePqOpk>>,
) -> Result<Option<PqPreKeys>, ProtocolError> {
    match (pqspk, pqspk_id, pqopks) {
        (None, None, None) => Ok(None),
        (Some(pqspk), Some(pqspk_id), Some(pqopks)) => {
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
                pqspk,
                pqspk_id,
                pqopks,
            }))
        }
        _ => Err(malformed(
            "a bundle carries all three of pqspk, pqspk_id and pqopks, or none",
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

/// The pre-key bundle of PNP-002 §3.1 as its CBOR map: keys `ik`, `spk`, `spk_id`, `spk_sig`,
/// `opks`, and in a post-quantum bundle `pqspk`, `pqspk_id`, `pqopks` (§11.1), in this order.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WirePreKeyBundle {
    pub ik: ByteBuf,
    pub spk: ByteBuf,
    pub spk_id: u32,
    pub spk_sig: ByteBuf,
    opks: Vec<WireOpk>,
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

    /// A post-quantum bundle (PNP-002-MUST-049).
    pub fn from_post_quantum(b: &PqPreKeyBundle) -> Self {
        let mut w = Self::base(
            &b.identity_key,
            &b.signed_prekey,
            b.signed_prekey_id,
            &b.signed_prekey_sig,
            &b.one_time_prekeys,
        );
        let pq = WirePqFields::from(&b.pq);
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

    /// Whether the bundle carries the post-quantum fields (all three; a bundle with some is
    /// malformed, which [`Self::into_kind`] reports).
    pub fn is_post_quantum(&self) -> bool {
        self.pqspk.is_some() && self.pqspk_id.is_some() && self.pqopks.is_some()
    }

    /// The bundle as one of the two kinds, its lengths checked (PNP-002-MUST-049); not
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
        match pq_fields(self.pqspk, self.pqspk_id, self.pqopks)? {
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

/// The `HandshakeInit` of PNP-002 §3.2 as its CBOR map, with the post-quantum fields of §11.3
/// (`pqspk_id_b`, `pqopk_id_b`, `pq_ct`) after `aead_algo` when the handshake is PQXDH.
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
            pqspk_id_b: None,
            pqopk_id_b: None,
            pq_ct: None,
        }
    }

    /// A classical init (§3.2).
    pub fn classical(h: &X3dhHeader, nonce: &[u8; 16], ciphertext: &[u8], aead_algo: u8) -> Self {
        Self::base(h, nonce, ciphertext, aead_algo)
    }

    /// A post-quantum init (§11.3, PNP-002-MUST-056).
    pub fn post_quantum(
        h: &PqxdhHeader,
        nonce: &[u8; 16],
        ciphertext: &[u8],
        aead_algo: u8,
    ) -> Self {
        let mut w = Self::base(&h.x3dh, nonce, ciphertext, aead_algo);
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

    /// The post-quantum fields (PNP-002-MUST-056): `None` for a classical init (none of the
    /// three present); the pre-key named and the ciphertext for a post-quantum one (all three
    /// present, exactly one id non-null, the ciphertext 1568 bytes); an error for anything
    /// else.
    pub fn pq(&self) -> Result<Option<(PqPreKeyRef, MlKemCiphertext)>, ProtocolError> {
        match (&self.pqspk_id_b, &self.pqopk_id_b, &self.pq_ct) {
            (None, None, None) => Ok(None),
            (Some(pqspk), Some(pqopk), Some(ct)) => {
                let which = PqPreKeyRef::from_ids(*pqspk, *pqopk)
                    .map_err(|e| malformed(&e.to_string()))?
                    .ok_or_else(|| malformed("pqspk_id_b and pqopk_id_b are both null"))?;
                let ct = MlKemCiphertext::from_slice(ct)
                    .map_err(|_| malformed(&format!("pq_ct must be {ML_KEM_1024_CT_LEN} bytes")))?;
                Ok(Some((which, ct)))
            }
            _ => Err(malformed(
                "a HandshakeInit carries all three of pqspk_id_b, pqopk_id_b and pq_ct, or none",
            )),
        }
    }

    /// The post-quantum header, if the init is one (see [`Self::pq`]).
    pub fn pqxdh_header(&self) -> Result<Option<PqxdhHeader>, ProtocolError> {
        Ok(self.pq()?.map(|(pq_prekey, pq_ciphertext)| PqxdhHeader {
            x3dh: self.x3dh_header().expect("checked by pq()"),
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
        // The ML-KEM-768 size of PNP-002 v0.11 is refused (MUST-049: exactly 1568 bytes).
        w.pqspk = Some(ByteBuf::from(vec![0; 1184]));
        assert!(w.into_kind().is_err());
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
            pq_prekey: PqPreKeyRef::LastResort(3),
            pq_ciphertext: MlKemCiphertext([9; 1568]),
        };
        let init = WireHandshakeInit::post_quantum(&pq, &[0; 16], &[0; 16], 1);
        let decoded = WireHandshakeInit::from_cbor(&init.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded.pqspk_id_b, Some(Some(3)));
        assert_eq!(decoded.pqopk_id_b, Some(None));
        let (which, ct) = decoded.pq().unwrap().unwrap();
        assert_eq!(which, PqPreKeyRef::LastResort(3));
        assert_eq!(ct.0, [9; 1568]);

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
