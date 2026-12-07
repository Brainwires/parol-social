//! Deterministic CBOR (RFC 8949 §4.2.1) of any serializable value.
//!
//! Signatures that are specified "over the deterministic CBOR encoding" of a
//! structure (PNP-008-MUST-002) must not depend on the order in which an
//! implementation happens to declare or emit its fields. The encoding here is
//! the structure's ordinary CBOR data model with
//!
//! * every map's entries sorted by the bytewise order of their encoded keys
//!   (for the text keys of a struct: shorter names first, then alphabetical),
//! * definite lengths throughout, and
//! * every integer and length in its shortest form.

use crate::ProtocolError;
use ciborium::Value;
use serde::Serialize;

/// Encode `value` as deterministic CBOR.
pub fn to_deterministic_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let value = Value::serialized(value).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    encode(&canonicalize(value)?)
}

fn encode(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

fn canonicalize(value: Value) -> Result<Value, ProtocolError> {
    Ok(match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(canonicalize)
                .collect::<Result<_, _>>()?,
        ),
        Value::Tag(tag, inner) => Value::Tag(tag, Box::new(canonicalize(*inner)?)),
        Value::Map(entries) => {
            let mut keyed = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let k = canonicalize(k)?;
                keyed.push((encode(&k)?, k, canonicalize(v)?));
            }
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err(ProtocolError::DuplicateMapKey);
            }
            Value::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct Declared {
        zebra: u8,
        ab: u8,
        b: u8,
        nested: Inner,
    }

    #[derive(Serialize)]
    struct Reordered {
        nested: InnerReordered,
        b: u8,
        zebra: u8,
        ab: u8,
    }

    #[derive(Serialize)]
    struct Inner {
        y: u64,
        x: Vec<u8>,
    }

    #[derive(Serialize)]
    struct InnerReordered {
        x: Vec<u8>,
        y: u64,
    }

    #[test]
    fn field_order_does_not_change_the_encoding() {
        let a = to_deterministic_cbor(&Declared {
            zebra: 1,
            ab: 2,
            b: 3,
            nested: Inner {
                y: 500,
                x: vec![1, 2],
            },
        })
        .unwrap();
        let b = to_deterministic_cbor(&Reordered {
            nested: InnerReordered {
                x: vec![1, 2],
                y: 500,
            },
            b: 3,
            zebra: 1,
            ab: 2,
        })
        .unwrap();
        assert_eq!(a, b);
    }

    /// RFC 8949 §4.2.1 (core deterministic encoding): integers and lengths in their shortest
    /// form, each at the boundary where the form changes; map keys sorted by their encoded
    /// bytes (length first, since a longer encoding has a larger first byte or more of them).
    #[test]
    fn rfc_8949_known_answers() {
        let enc = |v: &Value| hex::encode(to_deterministic_cbor(v).unwrap());
        let int = |i: i128| Value::Integer(i.try_into().unwrap());
        // Integers: 0..=23 in one byte, 24..=255 with 0x18, ..=65535 with 0x19,
        // ..=2^32-1 with 0x1a, above with 0x1b; negatives mirror them.
        assert_eq!(enc(&int(0)), "00");
        assert_eq!(enc(&int(23)), "17");
        assert_eq!(enc(&int(24)), "1818");
        assert_eq!(enc(&int(255)), "18ff");
        assert_eq!(enc(&int(256)), "190100");
        assert_eq!(enc(&int(65535)), "19ffff");
        assert_eq!(enc(&int(65536)), "1a00010000");
        assert_eq!(enc(&int(4_294_967_295)), "1affffffff");
        assert_eq!(enc(&int(4_294_967_296)), "1b0000000100000000");
        assert_eq!(enc(&int(-1)), "20");
        assert_eq!(enc(&int(-24)), "37");
        assert_eq!(enc(&int(-25)), "3818");
        assert_eq!(enc(&int(-256)), "38ff");
        assert_eq!(enc(&int(-257)), "390100");
        // Lengths: 23 bytes in one byte, 24 with 0x58, 256 with 0x59; strings likewise.
        assert_eq!(&enc(&Value::Bytes(vec![0; 23]))[..2], "57");
        assert_eq!(&enc(&Value::Bytes(vec![0; 24]))[..4], "5818");
        assert_eq!(&enc(&Value::Bytes(vec![0; 256]))[..6], "590100");
        assert_eq!(enc(&Value::Text("a".into())), "6161");
        assert_eq!(&enc(&Value::Text("x".repeat(24)))[..4], "7818");
        // Arrays and maps: definite lengths.
        assert_eq!(enc(&Value::Array(vec![int(1), int(2)])), "820102");
        assert_eq!(enc(&Value::Array(vec![])), "80");
        assert_eq!(enc(&Value::Map(vec![])), "a0");
        // Key order (RFC 8949 §4.2.1): by the encoded key bytes; "aa" (6261 61) after "b"
        // (6162), 10 (0a) before -1 (20) before "a" (6161) before h'00' (4100)? No: by the
        // bytes, 0x0a < 0x20 < 0x41 < 0x61.
        let m = Value::Map(vec![
            (Value::Text("aa".into()), int(1)),
            (Value::Bytes(vec![0]), int(2)),
            (Value::Text("b".into()), int(3)),
            (int(-1), int(4)),
            (int(10), int(5)),
        ]);
        assert_eq!(enc(&m), "a50a052004410002616203626161 01".replace(' ', ""));
        // Duplicate keys are refused, not kept or merged.
        let dup = Value::Map(vec![
            (Value::Text("a".into()), int(1)),
            (Value::Text("a".into()), int(2)),
        ]);
        assert!(matches!(
            to_deterministic_cbor(&dup),
            Err(ProtocolError::DuplicateMapKey)
        ));
    }

    /// The deterministic encoding is a fixed point: what it writes, decoded and encoded
    /// again, is the same bytes, whatever the input's own order or form; and a non-canonical
    /// encoding of the same value (unsorted keys, a non-minimal integer, an indefinite
    /// length) re-encodes to the canonical bytes, so a signature over the canonical form
    /// holds for the value and a comparison of bytes tells canonical from not.
    #[test]
    fn deterministic_encoding_is_a_fixed_point_and_non_canonical_input_is_told_apart() {
        let int = |i: i64| Value::Integer(i.into());
        let value = Value::Map(vec![
            (Value::Text("zebra".into()), int(300)),
            (
                Value::Text("list".into()),
                Value::Array(vec![int(0), Value::Bytes(vec![1, 2, 3]), Value::Null]),
            ),
            (Value::Text("b".into()), Value::Bool(true)),
        ]);
        let canonical = to_deterministic_cbor(&value).unwrap();
        let decoded: Value = ciborium::from_reader(&canonical[..]).unwrap();
        assert_eq!(to_deterministic_cbor(&decoded).unwrap(), canonical);

        // Non-canonical forms of the same value, written by hand.
        // (a) Unsorted keys, as ciborium writes the map in declaration order.
        let mut unsorted = Vec::new();
        ciborium::into_writer(&value, &mut unsorted).unwrap();
        assert_ne!(unsorted, canonical);
        let v: Value = ciborium::from_reader(&unsorted[..]).unwrap();
        assert_eq!(to_deterministic_cbor(&v).unwrap(), canonical);
        // (b) A non-minimal integer: 1 as 0x18 0x01 (two bytes where one is enough).
        let non_minimal = [0x18u8, 0x01];
        let v: Value = ciborium::from_reader(&non_minimal[..]).unwrap();
        assert_eq!(to_deterministic_cbor(&v).unwrap(), [0x01]);
        // (c) An indefinite-length array [1, 2] (0x9f ... 0xff).
        let indefinite = [0x9fu8, 0x01, 0x02, 0xff];
        let v: Value = ciborium::from_reader(&indefinite[..]).unwrap();
        assert_eq!(to_deterministic_cbor(&v).unwrap(), [0x82, 0x01, 0x02]);
        // (d) A non-minimal length: a 3-byte string with a 0x78 0x03 head.
        let long_head = [0x78u8, 0x03, b'a', b'b', b'c'];
        let v: Value = ciborium::from_reader(&long_head[..]).unwrap();
        assert_eq!(to_deterministic_cbor(&v).unwrap(), [0x63, b'a', b'b', b'c']);
    }

    #[test]
    fn keys_are_sorted_shorter_first_then_bytewise() {
        let bytes = to_deterministic_cbor(&Declared {
            zebra: 1,
            ab: 2,
            b: 3,
            nested: Inner { y: 0, x: vec![] },
        })
        .unwrap();
        // {"b":3,"ab":2,"zebra":1,"nested":{"x":[],"y":0}}
        assert_eq!(
            hex::encode(bytes),
            "a461620362616202657a6562726101666e6573746564a2617880617900"
        );
    }
}
