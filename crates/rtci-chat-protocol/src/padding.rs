//! Message padding (RCP-001 §3.6).
//!
//! The padding is inside the AEAD: the plaintext is framed as a 4-byte big-endian length,
//! the plaintext, then random bytes, and the framed plaintext is what the session AEAD
//! encrypts. [`envelope_payload_length`] is the arithmetic of §3.6 steps 4 and 5: from the
//! length of an envelope with an empty `encrypted_payload` and the plaintext length, the
//! bucket and the ciphertext length that lands the serialized envelope exactly on it.
//! [`BucketPadding::pad_to`] frames the plaintext to the length that ciphertext requires, and
//! [`PaddingStrategy::unpad`] reads the frame back after the AEAD verified (RCP-001-MUST-091).
//!
//! [`PaddingStrategy::pad`] is the plain bucket padder (the frame, then random bytes up to the
//! next bucket of [`BUCKET_SIZES`]), which group payloads and size checks use.

use crate::{BUCKET_SIZES, PaddingStrategy, ProtocolError};
use rand::RngCore;

/// The length-prefix framing of RCP-001 §3.6.
///
/// # Examples
///
/// ```
/// use rtci_chat_protocol::padding::BucketPadding;
/// use rtci_chat_protocol::{PaddingStrategy, BUCKET_SIZES};
///
/// let payload = b"hello";
/// let padded = BucketPadding.pad(payload).unwrap();
/// assert!(BUCKET_SIZES.contains(&padded.len()));
/// assert_eq!(BucketPadding.unpad(&padded).unwrap(), payload);
///
/// let framed = BucketPadding.pad_to(payload, 40).unwrap();
/// assert_eq!(framed.len(), 40);
/// assert_eq!(BucketPadding.unpad(&framed).unwrap(), payload);
/// ```
pub struct BucketPadding;

/// Overhead: 4 bytes for the length prefix.
pub const LENGTH_PREFIX_SIZE: usize = 4;

/// The AEAD tag the session layer appends to the padded plaintext (RCP-001 §3.5).
pub const AEAD_TAG_SIZE: usize = 16;

impl BucketPadding {
    /// Frame `plaintext` as `len || plaintext || random` of exactly `padded_len` bytes
    /// (RCP-001 §3.6, MUST-012). Fails when `padded_len` is too small for the frame.
    pub fn pad_to(&self, plaintext: &[u8], padded_len: usize) -> Result<Vec<u8>, ProtocolError> {
        let needed = plaintext.len() + LENGTH_PREFIX_SIZE;
        if padded_len < needed {
            return Err(ProtocolError::PaddingError(format!(
                "padded length {padded_len} is below the {needed} bytes the frame needs"
            )));
        }
        let len = u32::try_from(plaintext.len()).map_err(|_| {
            ProtocolError::PaddingError("plaintext longer than the length prefix holds".into())
        })?;
        let mut output = Vec::with_capacity(padded_len);
        output.extend_from_slice(&len.to_be_bytes());
        output.extend_from_slice(plaintext);
        let pad_len = padded_len - output.len();
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            rand::thread_rng().fill_bytes(&mut pad);
            output.extend_from_slice(&pad);
        }
        debug_assert_eq!(output.len(), padded_len);
        Ok(output)
    }
}

impl PaddingStrategy for BucketPadding {
    fn pad(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let needed = plaintext.len() + LENGTH_PREFIX_SIZE;
        let max_bucket = *BUCKET_SIZES.last().unwrap();
        let bucket = match select_bucket(needed) {
            Some(b) => b,
            None => {
                return Err(ProtocolError::MessageTooLarge {
                    size: plaintext.len(),
                    max: max_bucket - LENGTH_PREFIX_SIZE,
                });
            }
        };
        self.pad_to(plaintext, bucket)
    }

    /// The plaintext of a frame (RCP-001-MUST-091): the prefix must fit, the bytes after the
    /// plaintext are ignored. Called after the AEAD verified, so a bad prefix means a
    /// malformed sender.
    fn unpad(&self, padded: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if padded.len() < LENGTH_PREFIX_SIZE {
            return Err(ProtocolError::PaddingError(
                "data too short for length prefix".into(),
            ));
        }

        let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;

        if LENGTH_PREFIX_SIZE + len > padded.len() {
            return Err(ProtocolError::PaddingError(format!(
                "length prefix {} exceeds padded data size {}",
                len,
                padded.len()
            )));
        }

        Ok(padded[LENGTH_PREFIX_SIZE..LENGTH_PREFIX_SIZE + len].to_vec())
    }
}

/// Select the smallest bucket size that can contain the given data length.
///
/// # Examples
///
/// ```
/// use rtci_chat_protocol::padding::select_bucket;
///
/// assert_eq!(select_bucket(1), Some(256));
/// assert_eq!(select_bucket(256), Some(256));
/// assert_eq!(select_bucket(257), Some(1024));
/// assert_eq!(select_bucket(16384), Some(16384));
/// assert_eq!(select_bucket(16385), None);
/// ```
pub fn select_bucket(data_len: usize) -> Option<usize> {
    BUCKET_SIZES.iter().copied().find(|&size| size >= data_len)
}

/// The number of bytes a CBOR byte string of `len` bytes takes before its content: the
/// initial byte and the argument (RFC 8949 §3).
pub fn cbor_bstr_header_size(len: usize) -> usize {
    match len {
        0..=23 => 1,
        24..=0xFF => 2,
        0x100..=0xFFFF => 3,
        0x1_0000..=0xFFFF_FFFF => 5,
        _ => 9,
    }
}

/// The `encrypted_payload` length that makes an envelope measured at `base_len` bytes with
/// an empty `encrypted_payload` exactly `delta` bytes longer, or `None` when no length does
/// (RCP-001 §3.6 step 4).
///
/// `base_len` counts the empty bstr (one byte, `0x40`). A payload of `c` bytes replaces it
/// with `c` plus a prefix of 1 byte (`c <= 23`), 2 (`c <= 255`), 3 (`c <= 65535`) or 5, so the
/// envelope grows by `c + prefix(c) - 1`, which takes every value but 24, 257, 65538 and 65539:
/// at each tier boundary the prefix gains a byte that the one-byte-longer payload would have
/// filled. Those four deltas are unreachable.
///
/// # Examples
///
/// ```
/// use rtci_chat_protocol::padding::payload_len_for;
///
/// assert_eq!(payload_len_for(23), Some(23));
/// assert_eq!(payload_len_for(24), None);
/// assert_eq!(payload_len_for(25), Some(24));
/// assert_eq!(payload_len_for(257), None);
/// ```
pub fn payload_len_for(delta: usize) -> Option<usize> {
    match delta {
        0..=23 => Some(delta),
        24 => None,
        25..=256 => Some(delta - 1),
        257 => None,
        258..=65_537 => Some(delta - 2),
        65_538 | 65_539 => None,
        _ => Some(delta - 4),
    }
}

/// RCP-001 §3.6 steps 4 and 5 (MUST-011, MUST-012): for an envelope measured at `base_len`
/// bytes with an empty `encrypted_payload` and a plaintext of `plaintext_len` bytes, the
/// smallest bucket the envelope can land on exactly and the ciphertext length (tag included)
/// that lands it there; `None` when no bucket can hold the message (it is fragmented or
/// refused, §3.9). The plaintext is then framed to `ciphertext_len - 16` bytes
/// ([`BucketPadding::pad_to`]).
///
/// # Examples
///
/// ```
/// use rtci_chat_protocol::padding::envelope_payload_length;
///
/// // A 110-byte envelope skeleton and a 5-byte plaintext land in the 256 bucket: the
/// // ciphertext is 256 - 110 + 1 - 2 = 145 bytes (a 2-byte bstr prefix).
/// assert_eq!(envelope_payload_length(110, 5), Some((256, 145)));
/// // The same skeleton with a 16000-byte plaintext fits no bucket.
/// assert_eq!(envelope_payload_length(110, 16_300), None);
/// ```
pub fn envelope_payload_length(base_len: usize, plaintext_len: usize) -> Option<(usize, usize)> {
    let c_min = plaintext_len.checked_add(LENGTH_PREFIX_SIZE + AEAD_TAG_SIZE)?;
    let min_len = base_len
        .checked_sub(1)?
        .checked_add(cbor_bstr_header_size(c_min))?
        .checked_add(c_min)?;
    BUCKET_SIZES
        .iter()
        .copied()
        .filter(|&b| b >= min_len)
        .find_map(|b| payload_len_for(b - base_len).map(|c| (b, c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_length_is_at_least_the_frame_and_the_envelope_lands_on_the_bucket() {
        for base_len in [60usize, 110, 150, 230, 240, 255, 1_000, 1_700, 3_300] {
            for plaintext_len in (0..1_200).chain(3_800..4_200).chain(15_900..16_400) {
                let Some((bucket, c)) = envelope_payload_length(base_len, plaintext_len) else {
                    // No bucket: the frame would not fit the largest one from this skeleton.
                    let c_min = plaintext_len + LENGTH_PREFIX_SIZE + AEAD_TAG_SIZE;
                    assert!(
                        base_len - 1 + cbor_bstr_header_size(c_min) + c_min
                            > *BUCKET_SIZES.last().unwrap()
                            || matches!(
                                BUCKET_SIZES.last().unwrap() - base_len,
                                24 | 257 | 65_538 | 65_539
                            )
                    );
                    continue;
                };
                assert!(c >= plaintext_len + LENGTH_PREFIX_SIZE + AEAD_TAG_SIZE);
                assert_eq!(base_len - 1 + cbor_bstr_header_size(c) + c, bucket);
                // Smallest: the bucket below (if any) cannot be reached or cannot hold it.
                if let Some(below) = BUCKET_SIZES.iter().copied().filter(|b| *b < bucket).max()
                    && below >= base_len
                    && let Some(c_below) = payload_len_for(below - base_len)
                {
                    assert!(c_below < plaintext_len + LENGTH_PREFIX_SIZE + AEAD_TAG_SIZE);
                }
            }
        }
    }

    #[test]
    fn unreachable_distances_take_the_next_bucket() {
        assert_eq!(payload_len_for(0), Some(0));
        assert_eq!(payload_len_for(23), Some(23));
        assert_eq!(payload_len_for(24), None);
        assert_eq!(payload_len_for(25), Some(24));
        assert_eq!(payload_len_for(256), Some(255));
        assert_eq!(payload_len_for(257), None);
        assert_eq!(payload_len_for(258), Some(256));
        assert_eq!(payload_len_for(65_537), Some(65_535));
        assert_eq!(payload_len_for(65_538), None);
        assert_eq!(payload_len_for(65_539), None);
        assert_eq!(payload_len_for(65_540), Some(65_536));
        // A skeleton 24 below the 256 bucket with a tiny plaintext lands in the 1024 one.
        assert_eq!(envelope_payload_length(256 - 24, 1), Some((1024, 790)));
        assert_eq!(envelope_payload_length(256 - 25, 1), Some((256, 24)));
    }

    #[test]
    fn pad_to_frames_exactly_and_unpad_reads_it_back() {
        let framed = BucketPadding.pad_to(b"abc", 7).unwrap();
        assert_eq!(framed.len(), 7);
        assert_eq!(&framed[..7], &[0, 0, 0, 3, b'a', b'b', b'c']);
        assert_eq!(BucketPadding.unpad(&framed).unwrap(), b"abc");
        assert!(BucketPadding.pad_to(b"abc", 6).is_err());
        let framed = BucketPadding.pad_to(b"", 100).unwrap();
        assert_eq!(framed.len(), 100);
        assert_eq!(BucketPadding.unpad(&framed).unwrap(), b"");
    }

    #[test]
    fn unpad_refuses_a_prefix_past_the_end() {
        let mut framed = BucketPadding.pad_to(b"abc", 40).unwrap();
        framed[..4].copy_from_slice(&37u32.to_be_bytes());
        assert!(BucketPadding.unpad(&framed).is_err());
        framed[..4].copy_from_slice(&36u32.to_be_bytes());
        assert_eq!(BucketPadding.unpad(&framed).unwrap().len(), 36);
        assert!(BucketPadding.unpad(&[0, 0, 1]).is_err());
    }
}
