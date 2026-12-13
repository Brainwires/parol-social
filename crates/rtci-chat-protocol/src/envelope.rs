//! Envelope — the wire-level message unit (RCP-001 Section 3.1).

use crate::address::PeerId;
use crate::ephemeral::validate_ttl_secs;
use crate::message::MessageFlags;
use rtci_chat_crypto::{MlKemCiphertext, MlKemEncapsulationKey, PqHeader, RatchetHeader};
use serde::{Deserialize, Serialize};

/// 128-bit wire / logical message identifier (RCP-001 §3.2, RCP-014 §4.4).
pub type MessageId = [u8; 16];

/// Maximum UTF-8 byte length for an emoji reaction (accommodates ZWJ sequences & skin tones
/// while preventing oversized reaction payloads).
pub const MAX_REACTION_EMOJI_BYTES: usize = 32;

/// Non-UTF-8 sentinel prefix (`[0xFF, 0x01]`) that marks an enriched `0x01 TEXT` body
/// carrying optional disappearing-message TTL and/or reply reference in deterministic CBOR.
/// Plain text messages without either field remain bare UTF-8 bytes for full backward
/// compatibility with single-device clients.
pub const RICH_TEXT_PREFIX: [u8; 2] = [0xFF, 0x01];

/// Validate an emoji reaction string: non-empty, no whitespace-only or control characters,
/// and at most [`MAX_REACTION_EMOJI_BYTES`] UTF-8 bytes.
pub fn validate_reaction_emoji(emoji: &str) -> Result<(), crate::ProtocolError> {
    if emoji.is_empty() || emoji.trim().is_empty() {
        return Err(crate::ProtocolError::InvalidPayload(
            "reaction emoji must not be empty".into(),
        ));
    }
    if emoji.len() > MAX_REACTION_EMOJI_BYTES {
        return Err(crate::ProtocolError::InvalidPayload(format!(
            "reaction emoji exceeds {MAX_REACTION_EMOJI_BYTES} UTF-8 bytes ({} bytes)",
            emoji.len()
        )));
    }
    if emoji.chars().any(|c| c.is_control()) {
        return Err(crate::ProtocolError::InvalidPayload(
            "reaction emoji must not contain control characters".into(),
        ));
    }
    Ok(())
}

mod message_id_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &[u8; 16], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 16], D::Error> {
        let buf: serde_bytes::ByteBuf = serde::Deserialize::deserialize(de)?;
        buf.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("message_id must be 16 bytes"))
    }
}

mod opt_message_id_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &Option<[u8; 16]>, ser: S) -> Result<S::Ok, S::Error> {
        match id {
            Some(bytes) => ser.serialize_some(serde_bytes::Bytes::new(bytes)),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<[u8; 16]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = serde::Deserialize::deserialize(de)?;
        match opt {
            None => Ok(None),
            Some(buf) => buf
                .as_slice()
                .try_into()
                .map(Some)
                .map_err(|_| serde::de::Error::custom("reply_to_id must be 16 bytes")),
        }
    }
}

/// Emoji reaction payload (carried inside the AEAD ciphertext, never in cleartext).
///
/// Field order is lexicographic per RCP-001-MUST-023: `emoji`, `remove`, `target_message_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    /// Reaction emoji (1..=32 UTF-8 bytes).
    pub emoji: String,
    /// `true` removes the sender's prior reaction with `emoji`; `false` adds it.
    pub remove: bool,
    /// Logical 128-bit ID of the message being reacted to (CBOR `bstr(16)`).
    #[serde(with = "message_id_bytes")]
    pub target_message_id: MessageId,
}

impl Reaction {
    /// Validate the reaction payload (bounded UTF-8 emoji length, no control chars).
    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        validate_reaction_emoji(&self.emoji)
    }
}

/// Per-conversation disappearing-messages timer update (carried inside the AEAD ciphertext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTimerUpdate {
    /// New per-conversation disappearing timer in seconds, or `None` to disable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u32>,
}

impl EphemeralTimerUpdate {
    /// Validate the timer update bounds (`None` or `MIN_TTL_SECS..=MAX_TTL_SECS`).
    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        validate_ttl_secs(self.expires_in_secs)
            .map(|_| ())
            .map_err(|e| crate::ProtocolError::InvalidPayload(e.to_string()))
    }
}

/// Decoded contents of a `0x01 TEXT` body (either bare UTF-8 or enriched CBOR).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedTextBody {
    pub text: String,
    pub expires_in_secs: Option<u32>,
    pub reply_to_id: Option<MessageId>,
}

/// Deterministic CBOR body for enriched `0x01 TEXT` messages (prefixed with
/// [`RICH_TEXT_PREFIX`]). Keys in lexicographic order: `expires_in_secs`, `reply_to_id`, `text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RichTextBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_message_id_bytes"
    )]
    reply_to_id: Option<MessageId>,
    text: String,
}

/// Encode a `0x01 TEXT` body with optional disappearing TTL and reply reference.
///
/// When both `expires_in_secs` and `reply_to_id` are `None`, emits plain UTF-8 bytes so
/// single-device and legacy peers decode it unchanged.
pub fn encode_text_body(
    text: &str,
    expires_in_secs: Option<u32>,
    reply_to_id: Option<MessageId>,
) -> Result<Vec<u8>, crate::ProtocolError> {
    validate_ttl_secs(expires_in_secs)
        .map_err(|e| crate::ProtocolError::InvalidPayload(e.to_string()))?;
    if expires_in_secs.is_none() && reply_to_id.is_none() {
        return Ok(text.as_bytes().to_vec());
    }
    let rich = RichTextBody {
        expires_in_secs,
        reply_to_id,
        text: text.to_owned(),
    };
    let mut out = Vec::with_capacity(2 + text.len() + 48);
    out.extend_from_slice(&RICH_TEXT_PREFIX);
    ciborium::into_writer(&rich, &mut out)
        .map_err(|e| crate::ProtocolError::CborEncode(e.to_string()))?;
    Ok(out)
}

/// Decode a `0x01 TEXT` body (plain UTF-8 or [`RICH_TEXT_PREFIX`] + CBOR).
pub fn decode_text_body(bytes: &[u8]) -> Result<DecodedTextBody, crate::ProtocolError> {
    if let Some(rest) = bytes.strip_prefix(&RICH_TEXT_PREFIX) {
        let rich: RichTextBody = ciborium::from_reader(rest)
            .map_err(|e| crate::ProtocolError::CborDecode(e.to_string()))?;
        validate_ttl_secs(rich.expires_in_secs)
            .map_err(|e| crate::ProtocolError::InvalidPayload(e.to_string()))?;
        Ok(DecodedTextBody {
            text: rich.text,
            expires_in_secs: rich.expires_in_secs,
            reply_to_id: rich.reply_to_id,
        })
    } else {
        Ok(DecodedTextBody {
            text: String::from_utf8_lossy(bytes).into_owned(),
            expires_in_secs: None,
            reply_to_id: None,
        })
    }
}

/// Application-level control messages carried inside encrypted `0x03 CONTROL` envelopes
/// (non-empty body; empty `0x03 CONTROL` remains the session first message / PQ carrier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlMessage {
    Reaction(Reaction),
    EphemeralTimerUpdate(EphemeralTimerUpdate),
}

impl ControlMessage {
    /// Validate the control message payload.
    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        match self {
            Self::Reaction(r) => r.validate(),
            Self::EphemeralTimerUpdate(u) => u.validate(),
        }
    }

    /// Encode as a deterministic CBOR map (keys in lexicographic order).
    pub fn to_cbor(&self) -> Result<Vec<u8>, crate::ProtocolError> {
        self.validate()?;
        let mut out = Vec::new();
        match self {
            Self::Reaction(r) => {
                #[derive(Serialize)]
                struct WireReaction<'a> {
                    emoji: &'a str,
                    remove: bool,
                    t: &'static str,
                    #[serde(with = "message_id_bytes")]
                    target_message_id: &'a MessageId,
                    v: u8,
                }
                ciborium::into_writer(
                    &WireReaction {
                        emoji: &r.emoji,
                        remove: r.remove,
                        t: "reaction",
                        target_message_id: &r.target_message_id,
                        v: 1,
                    },
                    &mut out,
                )
            }
            Self::EphemeralTimerUpdate(u) => {
                #[derive(Serialize)]
                struct WireTimer {
                    #[serde(skip_serializing_if = "Option::is_none")]
                    expires_in_secs: Option<u32>,
                    t: &'static str,
                    v: u8,
                }
                ciborium::into_writer(
                    &WireTimer {
                        expires_in_secs: u.expires_in_secs,
                        t: "ephemeral_timer",
                        v: 1,
                    },
                    &mut out,
                )
            }
        }
        .map_err(|e| crate::ProtocolError::CborEncode(e.to_string()))?;
        Ok(out)
    }

    /// Decode a `0x03 CONTROL` body.
    ///
    /// Returns `Ok(None)` for an empty body (session first message or RCP-015 §5.7 PQ carrier)
    /// or an unrecognized control kind (forward compatibility per RCP-001-MUST-025).
    /// Returns `Err` when a recognized control kind is malformed or fails validation.
    pub fn from_cbor(bytes: &[u8]) -> Result<Option<Self>, crate::ProtocolError> {
        if bytes.is_empty() {
            return Ok(None);
        }
        #[derive(Deserialize)]
        struct RawControl {
            #[serde(default)]
            v: Option<u8>,
            #[serde(default)]
            t: Option<String>,
            #[serde(default)]
            emoji: Option<String>,
            #[serde(default)]
            remove: Option<bool>,
            #[serde(default, with = "opt_message_id_bytes")]
            target_message_id: Option<MessageId>,
            #[serde(default)]
            expires_in_secs: Option<u32>,
        }
        let raw: RawControl = ciborium::from_reader(bytes)
            .map_err(|e| crate::ProtocolError::CborDecode(e.to_string()))?;
        if raw.v != Some(1) {
            return Ok(None);
        }
        match raw.t.as_deref() {
            Some("reaction") => {
                let reaction = Reaction {
                    emoji: raw.emoji.ok_or_else(|| {
                        crate::ProtocolError::InvalidPayload("reaction missing emoji".into())
                    })?,
                    remove: raw.remove.unwrap_or(false),
                    target_message_id: raw.target_message_id.ok_or_else(|| {
                        crate::ProtocolError::InvalidPayload(
                            "reaction missing target_message_id".into(),
                        )
                    })?,
                };
                reaction.validate()?;
                Ok(Some(Self::Reaction(reaction)))
            }
            Some("ephemeral_timer") => {
                let update = EphemeralTimerUpdate {
                    expires_in_secs: raw.expires_in_secs,
                };
                update.validate()?;
                Ok(Some(Self::EphemeralTimerUpdate(update)))
            }
            _ => Ok(None),
        }
    }
}

/// Cleartext header visible to relays (RCP-001 Section 3.2).
///
/// Serialized as a definite-length CBOR array (RCP-001-MUST-002) with fields
/// in the order: `[version, msg_type, dest_peer_id, message_id, timestamp,
/// ttl_and_hops, source_hint]`, plus an OPTIONAL eighth element `dest_device_id`
/// (RCP-014 §4.6) that is written only when set, so an envelope to a single-device
/// peer encodes exactly as before. Being part of the header bytes, it is covered by
/// the AEAD like every other field (RCP-001-MUST-007).
#[derive(Clone, Debug)]
pub struct CleartextHeader {
    pub version: u8,
    pub msg_type: u8,
    pub dest_peer_id: PeerId,
    pub message_id: [u8; 16],
    /// Coarsened timestamp: `floor(unix_epoch_seconds / 300) * 300`
    pub timestamp: u64,
    /// Upper 8 bits: TTL, lower 8 bits: hop count.
    pub ttl_and_hops: u16,
    /// Optional source PeerId hint (None for anonymous messages).
    pub source_hint: Option<PeerId>,
    /// The device of the destination account the envelope is for (RCP-014-MUST-014).
    /// `None` for a peer that does not implement RCP-014 (§9.7).
    pub dest_device_id: Option<[u8; 32]>,
}

impl Serialize for CleartextHeader {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let src_hint_bytes = self.source_hint.map(|p| p.0.to_vec());
        let len = if self.dest_device_id.is_some() { 8 } else { 7 };
        let mut t = ser.serialize_tuple(len)?;
        t.serialize_element(&self.version)?;
        t.serialize_element(&self.msg_type)?;
        t.serialize_element(serde_bytes::Bytes::new(&self.dest_peer_id.0))?;
        t.serialize_element(serde_bytes::Bytes::new(&self.message_id))?;
        t.serialize_element(&self.timestamp)?;
        t.serialize_element(&self.ttl_and_hops)?;
        match src_hint_bytes {
            Some(ref v) => t.serialize_element(serde_bytes::Bytes::new(v))?,
            None => t.serialize_element(&Option::<&serde_bytes::Bytes>::None)?,
        }
        if let Some(d) = &self.dest_device_id {
            t.serialize_element(serde_bytes::Bytes::new(d))?;
        }
        t.end()
    }
}

impl<'de> Deserialize<'de> for CleartextHeader {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = CleartextHeader;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a cleartext header array of 7 or 8 elements")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                fn missing<E: Error>(what: &str) -> E {
                    E::custom(format!("cleartext header is missing {what}"))
                }
                let version: u8 = seq.next_element()?.ok_or_else(|| missing("version"))?;
                let msg_type: u8 = seq.next_element()?.ok_or_else(|| missing("msg_type"))?;
                let dest_vec: serde_bytes::ByteBuf =
                    seq.next_element()?.ok_or_else(|| missing("dest_peer_id"))?;
                let mid_vec: serde_bytes::ByteBuf =
                    seq.next_element()?.ok_or_else(|| missing("message_id"))?;
                let timestamp: u64 = seq.next_element()?.ok_or_else(|| missing("timestamp"))?;
                let ttl_and_hops: u16 =
                    seq.next_element()?.ok_or_else(|| missing("ttl_and_hops"))?;
                let source_vec: Option<serde_bytes::ByteBuf> =
                    seq.next_element()?.ok_or_else(|| missing("source_hint"))?;
                // The OPTIONAL eighth element (RCP-014 §4.6): absent, null, or 32 bytes.
                let device_vec: Option<Option<serde_bytes::ByteBuf>> = seq.next_element()?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom(
                        "cleartext header has more than 8 elements",
                    ));
                }

                let dest: [u8; 32] = dest_vec
                    .as_ref()
                    .try_into()
                    .map_err(|_| A::Error::custom("dest_peer_id must be 32 bytes"))?;
                let mid: [u8; 16] = mid_vec
                    .as_ref()
                    .try_into()
                    .map_err(|_| A::Error::custom("message_id must be 16 bytes"))?;
                let source_hint = match source_vec {
                    Some(v) => {
                        Some(PeerId(v.as_ref().try_into().map_err(|_| {
                            A::Error::custom("source_hint must be 32 bytes")
                        })?))
                    }
                    None => None,
                };
                let dest_device_id = match device_vec.flatten() {
                    Some(v) => Some(
                        v.as_ref()
                            .try_into()
                            .map_err(|_| A::Error::custom("dest_device_id must be 32 bytes"))?,
                    ),
                    None => None,
                };
                Ok(CleartextHeader {
                    version,
                    msg_type,
                    dest_peer_id: PeerId(dest),
                    message_id: mid,
                    timestamp,
                    ttl_and_hops,
                    source_hint,
                    dest_device_id,
                })
            }
        }

        de.deserialize_seq(Visitor)
    }
}

impl CleartextHeader {
    /// Create a new CleartextHeader with an automatically coarsened timestamp.
    ///
    /// The timestamp is rounded down to the nearest 5-minute (300s) boundary
    /// to prevent timing correlation attacks. This is the preferred constructor
    /// and should be used instead of setting fields directly.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci_chat_protocol::{envelope::CleartextHeader, PeerId};
    ///
    /// let h = CleartextHeader::new(1, 0x01, PeerId([0u8; 32]), [0u8; 16], 1_700_000_001, 7, None);
    /// assert!(h.is_timestamp_coarsened());
    /// assert_eq!(h.timestamp % 300, 0);
    /// assert_eq!(h.ttl(), 7);
    /// assert_eq!(h.hop_count(), 0);
    /// ```
    pub fn new(
        version: u8,
        msg_type: u8,
        dest_peer_id: PeerId,
        message_id: [u8; 16],
        unix_secs: u64,
        ttl: u8,
        source_hint: Option<PeerId>,
    ) -> Self {
        Self {
            version,
            msg_type,
            dest_peer_id,
            message_id,
            timestamp: Self::coarsen_timestamp(unix_secs),
            ttl_and_hops: (ttl as u16) << 8,
            source_hint,
            dest_device_id: None,
        }
    }

    /// The header with `dest_device_id` set: the envelope is for that device of the
    /// destination account (RCP-014-MUST-014).
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci_chat_protocol::{envelope::CleartextHeader, PeerId};
    ///
    /// let h = CleartextHeader::new(1, 0x01, PeerId([0u8; 32]), [0u8; 16], 0, 7, None)
    ///     .with_dest_device([9u8; 32]);
    /// assert_eq!(h.dest_device_id, Some([9u8; 32]));
    /// ```
    pub fn with_dest_device(mut self, device_id: [u8; 32]) -> Self {
        self.dest_device_id = Some(device_id);
        self
    }

    pub fn ttl(&self) -> u8 {
        (self.ttl_and_hops >> 8) as u8
    }

    pub fn hop_count(&self) -> u8 {
        (self.ttl_and_hops & 0xFF) as u8
    }

    /// Increment hop count, saturating at 255.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci_chat_protocol::{envelope::CleartextHeader, PeerId};
    ///
    /// let mut h = CleartextHeader::new(1, 0x01, PeerId([0u8; 32]), [0u8; 16], 0, 7, None);
    /// h.increment_hop();
    /// assert_eq!(h.hop_count(), 1);
    /// assert_eq!(h.ttl(), 7, "TTL unchanged by hop increment");
    /// ```
    pub fn increment_hop(&mut self) {
        let hops = self.hop_count().saturating_add(1);
        self.ttl_and_hops = (self.ttl_and_hops & 0xFF00) | (hops as u16);
    }

    /// Create a coarsened timestamp from current time.
    pub fn coarsen_timestamp(unix_secs: u64) -> u64 {
        (unix_secs / 300) * 300
    }

    /// Check whether the timestamp is properly coarsened (divisible by 300).
    pub fn is_timestamp_coarsened(&self) -> bool {
        self.timestamp.is_multiple_of(300)
    }
}

/// Encrypted payload content (RCP-001 Section 3.3).
/// This is what's inside the encrypted portion of the envelope.
///
/// Field order is lexicographic per RCP-001-MUST-023 (deterministic CBOR): `body`, `chain`,
/// `dlv` (when present), `ephemeral_timer_update` (when present), `expires_in_secs` (when
/// present), `flags`, `pad`, `reaction` (when present), `reply_to_id` (when present), `seq`.
///
/// All optional messaging metadata (`expires_in_secs`, `reply_to_id`, `reaction`,
/// `ephemeral_timer_update`) lives strictly inside the AEAD ciphertext and is covered by
/// Invariant 3 bucket padding — zero cleartext metadata leak and zero compression.
///
/// Note: the `pad` key is never written. The RCP-001 §3.6 padding is the length-prefixed
/// frame around the whole plaintext, inside the AEAD (`rtci_chat_protocol::padding`), not a
/// key of this map.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PayloadContent {
    /// `bstr` (RCP-001 §3.3): a CBOR byte string, never an array of integers.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub chain: u32,
    /// OPTIONAL (RCP-014 §4.6, SHOULD-001): the version of the *recipient account's* device
    /// list the sender used to decide which devices to send to, up to 2^53 − 1. A receiver
    /// whose own list is newer answers with its list (RCP-014-MUST-024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlv: Option<u64>,
    /// OPTIONAL: per-conversation disappearing-messages timer update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_timer_update: Option<EphemeralTimerUpdate>,
    /// OPTIONAL: disappearing-message TTL in seconds for this text/media message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<u32>,
    pub flags: MessageFlags,
    /// Never written (RCP-001 §3.3: the padding is the §3.6 frame around the plaintext, not a
    /// key of the map); accepted empty or absent on decode.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub pad: Vec<u8>,
    /// OPTIONAL: emoji reaction payload targeting an earlier message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reaction: Option<Reaction>,
    /// OPTIONAL: 128-bit logical message ID that this message replies to (CBOR `bstr(16)`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_message_id_bytes"
    )]
    pub reply_to_id: Option<MessageId>,
    pub seq: u64,
}

impl PayloadContent {
    /// Validate optional messaging fields inside the encrypted payload.
    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        validate_ttl_secs(self.expires_in_secs)
            .map_err(|e| crate::ProtocolError::InvalidPayload(e.to_string()))?;
        if let Some(ref reaction) = self.reaction {
            reaction.validate()?;
        }
        if let Some(ref update) = self.ephemeral_timer_update {
            update.validate()?;
        }
        Ok(())
    }
}

/// The complete envelope as transmitted on the wire (RCP-001 §3.1).
///
/// Serialized as a 3-element CBOR array (definite length) with fields in the
/// order below. An array (not map) is used to keep the outer envelope compact
/// so small messages can still fit in the 256-byte bucket after accounting
/// for the cleartext header and AEAD overhead.
///
/// ```text
/// [0] cleartext_header    : CBOR array (see RCP-001 §3.2)
/// [1] ratchet_header      : CBOR array [ratchet_key(32B), pn, n]; six elements in a
///                           post-quantum session (RCP-015 §3.1: pq_epoch, pq_ek, pq_ct)
/// [2] encrypted_payload   : bstr — ciphertext including 16B AEAD tag; the bucket
///                           padding is inside it (RCP-001 §3.6)
/// ```
///
/// The AEAD tag is the last 16 bytes of `encrypted_payload` (in-place, produced
/// by ChaCha20-Poly1305 / AES-256-GCM). There is no separate `mac` field — the
/// tag rides inside `encrypted_payload`.
///
/// There is no padding element (RCP-001-MUST-090): the plaintext is framed and padded
/// before encryption so that the ciphertext makes the CBOR-encoded envelope land on exactly
/// one of the four bucket sizes (256 / 1024 / 4096 / 16384), and a relay, which sees the two
/// headers anyway, learns nothing from the ciphertext length but the bucket.
#[derive(Clone, Debug)]
pub struct Envelope {
    /// Cleartext header (visible to relays).
    pub cleartext_header: CleartextHeader,
    /// Ratchet header carrying the sender's current ratchet public key +
    /// message/chain counters. Needed by the receiver to advance its Double
    /// Ratchet state before decrypting.
    pub ratchet_header: RatchetHeader,
    /// AEAD-encrypted payload, including the 16-byte authentication tag.
    pub encrypted_payload: Vec<u8>,
}

// Custom CBOR (de)serialization using array-tuple form so no map-key names
// sit on the wire. The inner helpers are the structs that ciborium sees.

/// The ratchet header as the CBOR array of RCP-001 §3.1: `[ratchet_key, pn, n]` in a classical
/// session and, in a post-quantum one, `[ratchet_key, pn, n, pq_epoch, pq_ek / null,
/// pq_ct / null]` (RCP-015 §3.1). Any other element count, or a key or ciphertext of another
/// length, is rejected (RCP-015-MUST-001).
struct WireRatchetHeader<'a>(&'a RatchetHeader);

impl Serialize for WireRatchetHeader<'_> {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let h = self.0;
        let mut t = ser.serialize_tuple(if h.pq.is_some() { 6 } else { 3 })?;
        t.serialize_element(serde_bytes::Bytes::new(&h.ratchet_key))?;
        t.serialize_element(&h.previous_chain_length)?;
        t.serialize_element(&h.message_number)?;
        if let Some(pq) = &h.pq {
            t.serialize_element(&pq.epoch)?;
            t.serialize_element(
                &pq.ek
                    .as_ref()
                    .map(|k| serde_bytes::Bytes::new(k.as_bytes())),
            )?;
            t.serialize_element(
                &pq.ct
                    .as_ref()
                    .map(|c| serde_bytes::Bytes::new(c.as_bytes())),
            )?;
        }
        t.end()
    }
}

/// The decoded form of [`WireRatchetHeader`].
struct OwnedRatchetHeader(RatchetHeader);

impl<'de> Deserialize<'de> for OwnedRatchetHeader {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = OwnedRatchetHeader;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a ratchet header array of 3 or 6 elements")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                fn missing<E: Error>(what: &str) -> E {
                    E::custom(format!("ratchet header is missing {what}"))
                }
                let key: serde_bytes::ByteBuf =
                    seq.next_element()?.ok_or_else(|| missing("ratchet_key"))?;
                let previous_chain_length: u32 = seq
                    .next_element()?
                    .ok_or_else(|| missing("previous_chain_length"))?;
                let message_number: u32 = seq
                    .next_element()?
                    .ok_or_else(|| missing("message_number"))?;
                let ratchet_key: [u8; 32] = key
                    .as_ref()
                    .try_into()
                    .map_err(|_| A::Error::custom("ratchet_key must be 32 bytes"))?;

                // Elements [3] to [5] of a post-quantum session: all or none.
                let pq = match seq.next_element::<u32>()? {
                    None => None,
                    Some(epoch) => {
                        let ek: Option<serde_bytes::ByteBuf> =
                            seq.next_element()?.ok_or_else(|| missing("pq_ek"))?;
                        let ct: Option<serde_bytes::ByteBuf> =
                            seq.next_element()?.ok_or_else(|| missing("pq_ct"))?;
                        let ek = match ek {
                            Some(b) => {
                                Some(MlKemEncapsulationKey::from_slice(&b).map_err(|_| {
                                    A::Error::custom("pq_ek must be null or 1568 bytes")
                                })?)
                            }
                            None => None,
                        };
                        let ct = match ct {
                            Some(b) => Some(MlKemCiphertext::from_slice(&b).map_err(|_| {
                                A::Error::custom("pq_ct must be null or 1568 bytes")
                            })?),
                            None => None,
                        };
                        Some(PqHeader { epoch, ek, ct })
                    }
                };
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom("ratchet header has more than 6 elements"));
                }
                Ok(OwnedRatchetHeader(RatchetHeader {
                    ratchet_key,
                    previous_chain_length,
                    message_number,
                    pq,
                }))
            }
        }

        de.deserialize_seq(Visitor)
    }
}

/// Encode a ratchet header as its CBOR array (RCP-001 §3.1; RCP-015 §3.1 in a post-quantum
/// session): the `[1]` element of an envelope, alone.
pub fn encode_ratchet_header(header: &RatchetHeader) -> Result<Vec<u8>, crate::ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(&WireRatchetHeader(header), &mut buf)
        .map_err(|e| crate::ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

/// Decode a ratchet header from its CBOR array (see [`encode_ratchet_header`]). Three or six
/// elements, the key and ciphertext of their exact lengths or null (RCP-015-MUST-001).
pub fn decode_ratchet_header(bytes: &[u8]) -> Result<RatchetHeader, crate::ProtocolError> {
    ciborium::from_reader::<OwnedRatchetHeader, _>(bytes)
        .map(|h| h.0)
        .map_err(|e| crate::ProtocolError::CborDecode(e.to_string()))
}

impl Serialize for Envelope {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = ser.serialize_tuple(3)?;
        t.serialize_element(&self.cleartext_header)?;
        t.serialize_element(&WireRatchetHeader(&self.ratchet_header))?;
        t.serialize_element(serde_bytes::Bytes::new(&self.encrypted_payload))?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        // A three-element array exactly (RCP-001 §3.1): the four-element form of earlier
        // revisions, with its padding beside the ciphertext, is refused (RCP-001-MUST-090).
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Envelope;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an envelope array of 3 elements")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                fn missing<E: Error>(what: &str) -> E {
                    E::custom(format!("envelope is missing {what}"))
                }
                let cleartext_header: CleartextHeader = seq
                    .next_element()?
                    .ok_or_else(|| missing("cleartext_header"))?;
                let OwnedRatchetHeader(ratchet_header) = seq
                    .next_element()?
                    .ok_or_else(|| missing("ratchet_header"))?;
                let encrypted_payload: serde_bytes::ByteBuf = seq
                    .next_element()?
                    .ok_or_else(|| missing("encrypted_payload"))?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom("envelope has more than 3 elements"));
                }
                Ok(Envelope {
                    cleartext_header,
                    ratchet_header,
                    encrypted_payload: encrypted_payload.into_vec(),
                })
            }
        }

        de.deserialize_seq(Visitor)
    }
}

impl Envelope {
    /// Verify that the total envelope size matches a valid bucket size.
    pub fn is_valid_size_for_wire(wire_len: usize) -> bool {
        crate::BUCKET_SIZES.contains(&wire_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ephemeral::{MAX_TTL_SECS, MIN_TTL_SECS, TTL_5_MINS};

    #[test]
    fn payload_content_keeps_lexicographic_keys_and_byte_strings() {
        let p = PayloadContent {
            body: b"hello".to_vec(),
            chain: 1,
            dlv: Some(3),
            ephemeral_timer_update: Some(EphemeralTimerUpdate {
                expires_in_secs: Some(TTL_5_MINS),
            }),
            expires_in_secs: Some(TTL_5_MINS),
            flags: MessageFlags(0),
            pad: Vec::new(),
            reaction: Some(Reaction {
                emoji: "🔥".into(),
                remove: false,
                target_message_id: [0xAB; 16],
            }),
            reply_to_id: Some([0xCD; 16]),
            seq: 9,
        };
        p.validate().unwrap();
        let mut buf = Vec::new();
        ciborium::into_writer(&p, &mut buf).unwrap();
        let val: ciborium::Value = ciborium::from_reader(buf.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let keys: Vec<&str> = map.iter().map(|(k, _)| k.as_text().unwrap()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "CBOR map keys must stay lexicographic");
        assert_eq!(
            keys,
            [
                "body",
                "chain",
                "dlv",
                "ephemeral_timer_update",
                "expires_in_secs",
                "flags",
                "reaction",
                "reply_to_id",
                "seq"
            ]
        );
        // `reply_to_id` and `reaction.target_message_id` must encode as CBOR byte strings.
        let reply_val = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("reply_to_id"))
            .unwrap()
            .1
            .as_bytes()
            .expect("reply_to_id must be bstr");
        assert_eq!(reply_val, &[0xCD; 16]);
        let reaction_map = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("reaction"))
            .unwrap()
            .1
            .as_map()
            .unwrap();
        let target_val = reaction_map
            .iter()
            .find(|(k, _)| k.as_text() == Some("target_message_id"))
            .unwrap()
            .1
            .as_bytes()
            .expect("target_message_id must be bstr");
        assert_eq!(target_val, &[0xAB; 16]);

        let back: PayloadContent = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back.expires_in_secs, Some(TTL_5_MINS));
        assert_eq!(back.reply_to_id, Some([0xCD; 16]));
        assert_eq!(back.reaction.unwrap().emoji, "🔥");
        assert_eq!(
            back.ephemeral_timer_update.unwrap().expires_in_secs,
            Some(TTL_5_MINS)
        );
    }

    #[test]
    fn reaction_emoji_validation_enforces_bounds() {
        assert!(validate_reaction_emoji("👍").is_ok());
        assert!(validate_reaction_emoji("👨‍👩‍👧‍👦").is_ok()); // 25 UTF-8 bytes
        assert!(validate_reaction_emoji("").is_err());
        assert!(validate_reaction_emoji("   ").is_err());
        assert!(validate_reaction_emoji("a\nb").is_err());
        let too_long = "👍".repeat(9); // 36 bytes > 32
        assert!(validate_reaction_emoji(&too_long).is_err());
    }

    #[test]
    fn text_body_plain_and_rich_roundtrip() {
        // Plain text remains bare UTF-8 bytes.
        let plain = encode_text_body("hello world", None, None).unwrap();
        assert_eq!(plain, b"hello world");
        let decoded = decode_text_body(&plain).unwrap();
        assert_eq!(
            decoded,
            DecodedTextBody {
                text: "hello world".into(),
                expires_in_secs: None,
                reply_to_id: None,
            }
        );

        // Rich text with reply + timer round-trips cleanly.
        let rich = encode_text_body("secret reply", Some(30), Some([0x42; 16])).unwrap();
        assert!(rich.starts_with(&RICH_TEXT_PREFIX));
        let decoded = decode_text_body(&rich).unwrap();
        assert_eq!(
            decoded,
            DecodedTextBody {
                text: "secret reply".into(),
                expires_in_secs: Some(30),
                reply_to_id: Some([0x42; 16]),
            }
        );

        // Out-of-bounds TTL rejected.
        assert!(encode_text_body("bad", Some(MIN_TTL_SECS - 1), None).is_err());
        assert!(encode_text_body("bad", Some(MAX_TTL_SECS + 1), None).is_err());
    }

    #[test]
    fn control_messages_roundtrip_and_preserve_empty_carrier() {
        assert_eq!(ControlMessage::from_cbor(&[]).unwrap(), None);

        let react = ControlMessage::Reaction(Reaction {
            target_message_id: [0x11; 16],
            emoji: "❤️".into(),
            remove: false,
        });
        let bytes = react.to_cbor().unwrap();
        assert_eq!(ControlMessage::from_cbor(&bytes).unwrap(), Some(react));

        let timer = ControlMessage::EphemeralTimerUpdate(EphemeralTimerUpdate {
            expires_in_secs: Some(3600),
        });
        let bytes = timer.to_cbor().unwrap();
        assert_eq!(ControlMessage::from_cbor(&bytes).unwrap(), Some(timer));

        let timer_off = ControlMessage::EphemeralTimerUpdate(EphemeralTimerUpdate {
            expires_in_secs: None,
        });
        let bytes = timer_off.to_cbor().unwrap();
        assert_eq!(ControlMessage::from_cbor(&bytes).unwrap(), Some(timer_off));

        // Invalid emoji fails encode.
        let bad = ControlMessage::Reaction(Reaction {
            target_message_id: [0x11; 16],
            emoji: "😀".repeat(10),
            remove: false,
        });
        assert!(bad.to_cbor().is_err());
    }
}
