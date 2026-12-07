//! File transfer protocol types (PNP-007).

use crate::ProtocolError;
use serde::{Deserialize, Serialize};

/// File transfer offer — sent by the sender to propose a file transfer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileOffer {
    #[serde(with = "serde_bytes")]
    pub file_id: [u8; 16],
    pub file_name: String,
    pub file_size: u64,
    pub chunk_size: u32,
    #[serde(with = "serde_bytes")]
    pub sha256: [u8; 32],
    pub mime_type: Option<String>,
}

/// Header for each file chunk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileChunkHeader {
    #[serde(with = "serde_bytes")]
    pub file_id: [u8; 16],
    pub chunk_index: u32,
    pub chunk_size: u16,
    pub is_last: bool,
}

/// File transfer control actions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum FileAction {
    Accept,
    Reject,
    Cancel,
    Pause,
    Resume,
}

/// File transfer control message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileControl {
    #[serde(with = "serde_bytes")]
    pub file_id: [u8; 16],
    pub action: FileAction,
    pub resume_from: Option<u32>,
}

/// Default chunk size (fits in 4096-byte envelope bucket).
pub const DEFAULT_CHUNK_SIZE: u32 = 4096;

/// Largest `file_size` a receiver accepts on this legacy path (PNP-010 supersedes it; its
/// records are validated there). Bounds what an offer can make a receiver allocate.
pub const MAX_LEGACY_FILE_SIZE: u64 = 256 * 1024 * 1024;

impl FileOffer {
    /// Whether the offer's sizes are ones a receiver can act on: a `chunk_size` of at least
    /// one byte (zero divided every chunk count), a `file_size` within
    /// [`MAX_LEGACY_FILE_SIZE`], and a chunk count that fits the 32-bit chunk index. An
    /// offer comes from the peer: checked before anything is computed from it.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chunk_size == 0 {
            return Err(ProtocolError::PaddingError(
                "file offer: chunk_size must be at least 1".into(),
            ));
        }
        if self.file_size > MAX_LEGACY_FILE_SIZE {
            return Err(ProtocolError::MessageTooLarge {
                size: usize::try_from(self.file_size).unwrap_or(usize::MAX),
                max: MAX_LEGACY_FILE_SIZE as usize,
            });
        }
        if u32::try_from(self.file_size.div_ceil(u64::from(self.chunk_size))).is_err() {
            return Err(ProtocolError::PaddingError(
                "file offer: too many chunks".into(),
            ));
        }
        Ok(())
    }

    /// Calculate the total number of chunks for this file. Never panics: a `chunk_size` of
    /// zero (refused by [`Self::validate`]) counts as one byte, and the count saturates at
    /// `u32::MAX`.
    pub fn total_chunks(&self) -> u32 {
        if self.file_size == 0 {
            return 1; // empty file is 1 chunk
        }
        u32::try_from(self.file_size.div_ceil(u64::from(self.chunk_size.max(1))))
            .unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(file_size: u64, chunk_size: u32) -> FileOffer {
        FileOffer {
            file_id: [1; 16],
            file_name: "f".into(),
            file_size,
            chunk_size,
            sha256: [2; 32],
            mime_type: None,
        }
    }

    #[test]
    fn a_zero_chunk_size_is_refused_and_never_divides() {
        assert!(offer(10, 0).validate().is_err());
        assert_eq!(
            offer(10, 0).total_chunks(),
            10,
            "no panic: counted as 1-byte chunks"
        );
        assert_eq!(offer(0, 0).total_chunks(), 1);
        assert!(offer(10, 1).validate().is_ok());
        assert_eq!(offer(10, 4).total_chunks(), 3);
        assert!(offer(MAX_LEGACY_FILE_SIZE + 1, 4096).validate().is_err());
        assert!(offer(MAX_LEGACY_FILE_SIZE, 4096).validate().is_ok());
        assert_eq!(offer(u64::MAX, 1).total_chunks(), u32::MAX, "saturates");
        assert!(offer(u64::MAX, 1).validate().is_err());
    }
}
