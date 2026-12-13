//! Ephemeral (disappearing) message timers and expiry calculation helpers.
//!
//! Pure Rust and `wasm32-unknown-unknown` compatible (no async runtime or OS clock
//! dependencies — callers supply timestamps explicitly).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum allowed non-zero disappearing-message TTL (5 seconds).
pub const MIN_TTL_SECS: u32 = 5;
/// Maximum allowed disappearing-message TTL (30 days).
pub const MAX_TTL_SECS: u32 = 30 * 24 * 60 * 60;

/// Standard TTL presets in seconds.
pub const TTL_30_SECS: u32 = 30;
pub const TTL_5_MINS: u32 = 5 * 60;
pub const TTL_1_HOUR: u32 = 60 * 60;
pub const TTL_24_HOURS: u32 = 24 * 60 * 60;
pub const TTL_7_DAYS: u32 = 7 * 24 * 60 * 60;

/// Validation error for disappearing-message TTL values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum EphemeralError {
    #[error("ephemeral timer {secs}s is shorter than the minimum ({min}s)")]
    TooShort { secs: u32, min: u32 },
    #[error("ephemeral timer {secs}s exceeds the maximum ({max}s)")]
    TooLong { secs: u32, max: u32 },
}

/// Validated disappearing-message timer presets (off, 30s, 5m, 1h, 24h, 7d, or bounded custom).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EphemeralPreset {
    #[default]
    Off,
    Seconds30,
    Minutes5,
    Hours1,
    Hours24,
    Days7,
    Custom(u32),
}

impl EphemeralPreset {
    /// Standard presets offered in client UIs, in ascending order.
    pub const PRESETS: &'static [EphemeralPreset] = &[
        EphemeralPreset::Off,
        EphemeralPreset::Seconds30,
        EphemeralPreset::Minutes5,
        EphemeralPreset::Hours1,
        EphemeralPreset::Hours24,
        EphemeralPreset::Days7,
    ];

    /// Construct and validate a preset from an optional TTL in seconds (`None` = `Off`).
    pub fn from_secs(secs: Option<u32>) -> Result<Self, EphemeralError> {
        let Some(s) = validate_ttl_secs(secs)? else {
            return Ok(Self::Off);
        };
        Ok(match s {
            TTL_30_SECS => Self::Seconds30,
            TTL_5_MINS => Self::Minutes5,
            TTL_1_HOUR => Self::Hours1,
            TTL_24_HOURS => Self::Hours24,
            TTL_7_DAYS => Self::Days7,
            other => Self::Custom(other),
        })
    }

    /// Construct and validate a custom TTL in seconds.
    pub fn custom(secs: u32) -> Result<Self, EphemeralError> {
        Self::from_secs(Some(secs))
    }

    /// Return the TTL in seconds, or `None` when `Off`.
    pub const fn as_secs(self) -> Option<u32> {
        match self {
            Self::Off => None,
            Self::Seconds30 => Some(TTL_30_SECS),
            Self::Minutes5 => Some(TTL_5_MINS),
            Self::Hours1 => Some(TTL_1_HOUR),
            Self::Hours24 => Some(TTL_24_HOURS),
            Self::Days7 => Some(TTL_7_DAYS),
            Self::Custom(s) => Some(s),
        }
    }

    /// Return the TTL as a [`Duration`], or `None` when `Off`.
    pub fn as_duration(self) -> Option<Duration> {
        self.as_secs().map(|s| Duration::from_secs(u64::from(s)))
    }

    /// Short human-readable label for UI display.
    pub fn label(self) -> String {
        match self {
            Self::Off => "Off".to_owned(),
            Self::Seconds30 => "30s".to_owned(),
            Self::Minutes5 => "5m".to_owned(),
            Self::Hours1 => "1h".to_owned(),
            Self::Hours24 => "24h".to_owned(),
            Self::Days7 => "7d".to_owned(),
            Self::Custom(s) => format_ttl_secs(s),
        }
    }
}

/// Format an arbitrary TTL in seconds for compact UI display.
pub fn format_ttl_secs(secs: u32) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Validate an optional disappearing-message TTL in seconds.
///
/// `None` is always valid (disappearing messages disabled). `Some(secs)` MUST be in
/// `MIN_TTL_SECS..=MAX_TTL_SECS` (5 seconds to 30 days).
pub fn validate_ttl_secs(secs: Option<u32>) -> Result<Option<u32>, EphemeralError> {
    let Some(s) = secs else {
        return Ok(None);
    };
    if s < MIN_TTL_SECS {
        return Err(EphemeralError::TooShort {
            secs: s,
            min: MIN_TTL_SECS,
        });
    }
    if s > MAX_TTL_SECS {
        return Err(EphemeralError::TooLong {
            secs: s,
            max: MAX_TTL_SECS,
        });
    }
    Ok(Some(s))
}

/// Compute the Unix-millisecond expiration timestamp for a message created at `created_ms`
/// with an optional `expires_in_secs` TTL. Returns `None` when `expires_in_secs` is `None`
/// or `Some(0)`.
pub fn expires_at_ms(created_ms: u64, expires_in_secs: Option<u32>) -> Option<u64> {
    let secs = expires_in_secs.filter(|&s| s > 0)?;
    Some(created_ms.saturating_add(u64::from(secs).saturating_mul(1000)))
}

/// Whether a message with `expires_at_ms` has expired at `now_ms`.
pub fn is_expired(expires_at_ms: Option<u64>, now_ms: u64) -> bool {
    expires_at_ms.is_some_and(|exp| now_ms >= exp)
}

/// Remaining lifetime in milliseconds until expiry, or `None` if the message does not expire.
pub fn remaining_ms(expires_at_ms: Option<u64>, now_ms: u64) -> Option<u64> {
    expires_at_ms.map(|exp| exp.saturating_sub(now_ms))
}

/// Configuration for ephemeral (auto-destructing) messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EphemeralConfig {
    /// Time after which the message should be deleted by the recipient.
    pub auto_destruct_after: Option<Duration>,
    /// Whether the message should be deleted after being read.
    pub delete_on_read: bool,
}

impl EphemeralConfig {
    /// Build a configuration from a validated [`EphemeralPreset`].
    pub fn from_preset(preset: EphemeralPreset) -> Self {
        Self {
            auto_destruct_after: preset.as_duration(),
            delete_on_read: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_round_trip_and_validate_bounds() {
        assert_eq!(
            EphemeralPreset::from_secs(None).unwrap(),
            EphemeralPreset::Off
        );
        assert_eq!(EphemeralPreset::Off.as_secs(), None);
        assert_eq!(EphemeralPreset::Off.label(), "Off");

        let expected = [
            (TTL_30_SECS, EphemeralPreset::Seconds30, "30s"),
            (TTL_5_MINS, EphemeralPreset::Minutes5, "5m"),
            (TTL_1_HOUR, EphemeralPreset::Hours1, "1h"),
            (TTL_24_HOURS, EphemeralPreset::Hours24, "24h"),
            (TTL_7_DAYS, EphemeralPreset::Days7, "7d"),
        ];
        for (secs, preset, label) in expected {
            assert_eq!(EphemeralPreset::from_secs(Some(secs)).unwrap(), preset);
            assert_eq!(preset.as_secs(), Some(secs));
            assert_eq!(
                preset.as_duration(),
                Some(Duration::from_secs(u64::from(secs)))
            );
            assert_eq!(preset.label(), label);
        }

        // Custom bounded TTLs.
        let custom = EphemeralPreset::custom(90).unwrap();
        assert_eq!(custom, EphemeralPreset::Custom(90));
        assert_eq!(custom.as_secs(), Some(90));
        assert_eq!(custom.label(), "90s");
        assert_eq!(EphemeralPreset::custom(120).unwrap().label(), "2m");
        assert_eq!(
            EphemeralPreset::custom(MIN_TTL_SECS).unwrap().as_secs(),
            Some(MIN_TTL_SECS)
        );
        assert_eq!(
            EphemeralPreset::custom(MAX_TTL_SECS).unwrap().as_secs(),
            Some(MAX_TTL_SECS)
        );

        // Out-of-bounds TTLs are rejected.
        assert_eq!(
            EphemeralPreset::from_secs(Some(0)),
            Err(EphemeralError::TooShort {
                secs: 0,
                min: MIN_TTL_SECS
            })
        );
        assert_eq!(
            EphemeralPreset::from_secs(Some(MIN_TTL_SECS - 1)),
            Err(EphemeralError::TooShort {
                secs: MIN_TTL_SECS - 1,
                min: MIN_TTL_SECS,
            })
        );
        assert_eq!(
            EphemeralPreset::from_secs(Some(MAX_TTL_SECS + 1)),
            Err(EphemeralError::TooLong {
                secs: MAX_TTL_SECS + 1,
                max: MAX_TTL_SECS,
            })
        );
    }

    #[test]
    fn expiry_calculations_handle_edges() {
        assert_eq!(expires_at_ms(1_000, None), None);
        assert_eq!(expires_at_ms(1_000, Some(0)), None);
        assert_eq!(expires_at_ms(1_000, Some(30)), Some(31_000));
        assert_eq!(expires_at_ms(u64::MAX - 10, Some(30)), Some(u64::MAX));

        assert!(!is_expired(None, u64::MAX));
        assert!(!is_expired(Some(31_000), 30_999));
        assert!(is_expired(Some(31_000), 31_000));
        assert!(is_expired(Some(31_000), 40_000));

        assert_eq!(remaining_ms(None, 5_000), None);
        assert_eq!(remaining_ms(Some(31_000), 10_000), Some(21_000));
        assert_eq!(remaining_ms(Some(31_000), 35_000), Some(0));
    }
}
