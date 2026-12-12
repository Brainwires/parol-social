//! RCP-001 envelope encode / decode helpers.
//!
//! Composes the pieces in `rtci-chat-crypto` (Double Ratchet AEAD) and
//! `rtci-chat-protocol` (CBOR codec, bucket padding) into a single high-level
//! API that hands the PWA / transport layer a fully wire-ready byte frame.
//!
//! ## Padding inside the AEAD (RCP-001 §3.6)
//!
//! The plaintext is framed (`uint32 length || plaintext || random`) and padded *before*
//! encryption so that the ciphertext makes the serialized CBOR envelope land exactly on a
//! bucket; the envelope has no padding element (RCP-001-MUST-090), so a relay, which sees the
//! two headers anyway, learns nothing from the ciphertext length but the bucket.
//!
//! Concretely, for each outgoing message:
//!
//! 1. Build the `CleartextHeader` (version 1, coarsened timestamp, random
//!    message_id, TTL=7).
//! 2. Serialize it via `codec::encode_header` — these bytes are passed to
//!    the session as `extra_aad` so the AEAD tag binds the header (RCP-001-MUST-007).
//! 3. Ask the session for the ratchet header it will put on this message
//!    (`EnvelopeSession::next_header`) and measure the envelope with an empty
//!    `encrypted_payload`: `L0` of §3.6 step 3.
//! 4. `envelope_payload_length(L0, len(plaintext))` gives the smallest bucket the envelope
//!    can land on and the ciphertext length that lands it there (steps 4 and 5); a message
//!    that reaches no bucket is refused here, with the session untouched.
//! 5. Frame and pad the plaintext to `ciphertext length - 16` bytes, encrypt, serialize;
//!    the length is the bucket by construction, and checked.
//!
//! Decode is the inverse: CBOR-decode the envelope, pass the re-encoded cleartext header
//! bytes to the session as AAD, verify and decrypt, then read the frame back
//! (RCP-001-MUST-091).
//!
//! ## Envelopes to a device (RCP-014 §4.6)
//!
//! An envelope to a device of a RCP-014 account carries the device's id in the OPTIONAL
//! eighth header element `dest_device_id` (RCP-014-MUST-014), and its plaintext is the
//! RCP-001 §3.3 map (`body`, `chain`, `dlv`, `flags`, `pad`, `seq`) so that `dlv`, the
//! version of the recipient account's device list the sender used (RCP-014-SHOULD-001), has a
//! place. An envelope without `dest_device_id` (to a peer of the single-device kind, §9.7,
//! and every envelope made before RCP-014) carries the raw body as plaintext, as before. The
//! header says which form the plaintext takes, and the header is under the AEAD.

use rand::RngCore;
use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
use rtci_chat_crypto::{RatchetHeader, RatchetSession};
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::codec::{CborCodec, decode_header, encode_header};
use rtci_chat_protocol::envelope::{CleartextHeader, Envelope, PayloadContent};
use rtci_chat_protocol::message::MessageFlags;
use rtci_chat_protocol::padding::{AEAD_TAG_SIZE, BucketPadding, envelope_payload_length};
use rtci_chat_protocol::{BUCKET_SIZES, PaddingStrategy, ProtocolCodec};

use crate::session::{DeviceId, EnvelopeSession, RatchetReceipt, SessionKey};
use crate::{CoreError, session::SessionManager};

/// Default TTL for outbound envelopes per RCP-001-SHOULD-002.
const DEFAULT_TTL: u8 = 7;

/// Result of decoding + decrypting an envelope.
#[derive(Clone, Debug)]
pub struct DecryptedEnvelope {
    /// Optional source PeerId hint from the cleartext header. Most envelopes
    /// omit this for sender anonymity (RCP-001-SHOULD-003).
    pub source_hint: Option<PeerId>,
    /// Application message type code (RCP-001 §3.4).
    pub msg_type: u8,
    /// Decrypted plaintext bytes (the original message bytes passed to
    /// `encrypt_into_envelope`; for an envelope to a device, the `body` of its plaintext map).
    pub plaintext: Vec<u8>,
    /// Coarsened timestamp from the cleartext header.
    pub timestamp: u64,
    /// The random `message_id` of the cleartext header.
    pub message_id: [u8; 16],
    /// The device the envelope was for (RCP-014 §4.6), when the sender named one.
    pub dest_device_id: Option<DeviceId>,
    /// The version of the receiver's device list the sender used (RCP-014 §4.6, `dlv`), when
    /// the plaintext map carried it.
    pub dlv: Option<u64>,
}

/// The cleartext header of an envelope, decoded without decrypting anything: what a
/// receiver reads to tell whether the envelope is for it (RCP-014-MUST-014) and which session
/// to try. Nothing in it is authenticated until the envelope decrypts.
pub fn peek_header(envelope_bytes: &[u8]) -> Result<CleartextHeader, CoreError> {
    if !BUCKET_SIZES.contains(&envelope_bytes.len()) {
        return Err(CoreError::Protocol(
            rtci_chat_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
        ));
    }
    let envelope: Envelope = CborCodec.decode(envelope_bytes)?;
    Ok(envelope.cleartext_header)
}

/// The RCP-001 §3.3 plaintext map of an envelope to a device: `body` and `dlv`. The counters
/// (`chain`, `seq`) are the ratchet header's, which the AEAD authenticates (RCP-001 v0.17
/// changelog: the map's copies described no implementation), so they are written as 0.
fn encode_device_plaintext(body: &[u8], dlv: Option<u64>) -> Result<Vec<u8>, CoreError> {
    let content = PayloadContent {
        body: body.to_vec(),
        chain: 0,
        dlv,
        flags: MessageFlags::default(),
        pad: Vec::new(), // never written: RCP-001 §3.3
        seq: 0,
        ..PayloadContent::default()
    };
    let mut out = Vec::with_capacity(body.len() + 24);
    ciborium::into_writer(&content, &mut out).map_err(|e| {
        CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborEncode(e.to_string()))
    })?;
    Ok(out)
}

fn decode_device_plaintext(plaintext: &[u8]) -> Result<(Vec<u8>, Option<u64>), CoreError> {
    let content: PayloadContent = ciborium::from_reader(plaintext).map_err(|e| {
        CoreError::Protocol(rtci_chat_protocol::ProtocolError::CborDecode(e.to_string()))
    })?;
    Ok((content.body, content.dlv))
}

/// Encrypt `plaintext` into a fully padded RCP-001 wire envelope for
/// transmission to `dest_peer_id` using the given Double Ratchet session.
///
/// Returns the on-wire CBOR bytes; the length is guaranteed to equal exactly
/// one of the bucket sizes (256, 1024, 4096, or 16384). Callers should treat
/// the returned buffer as opaque bytes for transport.
///
/// `msg_type` MUST be one of the codes in the RCP-001 §3.4 registry.
/// `now_secs` is the current wall-clock Unix timestamp; it is coarsened
/// internally.
///
/// `source_hint` is the sender's PeerId to carry in the cleartext header. Per
/// RCP-001-SHOULD-003 this SHOULD be `None` on every envelope except the
/// scanner's bootstrap-completing first frame (RCP-001-MUST-063), where it
/// carries the scanner's 32-byte Ed25519 identity public key packed as a
/// PeerId so the presenter can materialize the responder session (§5.3.1).
pub fn encrypt_into_envelope(
    session: &mut impl EnvelopeSession,
    dest_peer_id: &PeerId,
    msg_type: u8,
    plaintext: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
) -> Result<Vec<u8>, CoreError> {
    encrypt_into_device_envelope(
        session,
        dest_peer_id,
        None,
        msg_type,
        plaintext,
        now_secs,
        source_hint,
        None,
    )
    .map(|(bytes, _)| bytes)
}

/// [`encrypt_into_envelope`] for a device of a RCP-014 account: with `dest_device_id`
/// set the header names the device (RCP-014-MUST-014) and the plaintext is the §3.3 map
/// carrying `body` and `dlv` (RCP-014-SHOULD-001); with `None` it is exactly
/// [`encrypt_into_envelope`] (the §9.7 legacy form). Returns the wire bytes and the
/// envelope's `message_id`, which the sender's own devices learn in a DEVICE_SYNC.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_into_device_envelope(
    session: &mut impl EnvelopeSession,
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    body: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
    dlv: Option<u64>,
) -> Result<(Vec<u8>, [u8; 16]), CoreError> {
    // 1. Cleartext header.
    let mut message_id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut message_id);
    let cleartext_header = cleartext_header_for(
        dest_peer_id,
        dest_device_id,
        msg_type,
        message_id,
        now_secs,
        source_hint,
    );
    let device_plaintext;
    let plaintext: &[u8] = match dest_device_id {
        Some(_) => {
            device_plaintext = encode_device_plaintext(body, dlv)?;
            &device_plaintext
        }
        None => body,
    };

    // 2. Serialize cleartext header for AAD binding.
    let header_bytes = encode_header(&cleartext_header)?;

    // 3. Measure before encrypting (RCP-001 §3.6 steps 3 to 5): the ratchet header the
    //    session will produce is known in advance (a RCP-015 key or ciphertext has a fixed
    //    length), so the envelope with an empty `encrypted_payload` is `L0`, and the bucket
    //    and the ciphertext length follow from it and the plaintext length. A message that
    //    reaches no bucket is refused here, with the session untouched (RCP-002-MUST-048,
    //    RCP-001 §3.9). A session that cannot send has no next header; `encrypt_at` reports
    //    why.
    // A session without a next header reports the error `encrypt_at` would (a chain at its
    // limit as `SendChainExhausted`, RCP-002-MUST-045), the session untouched.
    let next = session
        .next_header(now_secs)
        .ok_or_else(|| CoreError::Crypto(session.cannot_send(now_secs)))?;
    let base_len = measure_envelope(
        dest_peer_id,
        dest_device_id,
        msg_type,
        now_secs,
        source_hint,
        next,
    )?;
    let (bucket, ciphertext_len) =
        envelope_payload_length(base_len, plaintext.len()).ok_or_else(|| too_large(base_len))?;

    // 4. Frame and pad the plaintext to the length the bucket requires (MUST-012), then
    //    AEAD-encrypt with the header bytes bound as extra AAD. In a post-quantum session the
    //    ratchet header also carries the RCP-015 elements this session is due to send
    //    (RCP-015-MUST-022: those of this session and no other).
    let padded = BucketPadding.pad_to(plaintext, ciphertext_len - AEAD_TAG_SIZE)?;
    let (ratchet_header, ciphertext) = session
        .encrypt_at(&padded, &header_bytes, now_secs)
        .map_err(CoreError::Crypto)?;

    // 5. Serialize once: the length is the bucket by construction (RCP-001-MUST-013); the
    //    check is a guard against a session whose header differs from its preview, which
    //    would otherwise put an envelope of a telling length on the wire.
    let envelope = Envelope {
        cleartext_header,
        ratchet_header,
        encrypted_payload: ciphertext,
    };
    let bytes = CborCodec.encode(&envelope)?;
    if bytes.len() != bucket {
        return Err(CoreError::SessionError(format!(
            "envelope padding failed to hit bucket {}: got {} bytes",
            bucket,
            bytes.len()
        )));
    }
    Ok((bytes, message_id))
}

/// The cleartext header of an envelope (RCP-001 §3.2), naming the device under RCP-014.
fn cleartext_header_for(
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    message_id: [u8; 16],
    now_secs: u64,
    source_hint: Option<PeerId>,
) -> CleartextHeader {
    let header = CleartextHeader::new(
        1,
        msg_type,
        *dest_peer_id,
        message_id,
        now_secs,
        DEFAULT_TTL,
        source_hint,
    );
    match dest_device_id {
        Some(device) => header.with_dest_device(device),
        None => header,
    }
}

/// RCP-001 §3.9: an envelope of `size` bytes reaches no bucket.
fn too_large(size: usize) -> CoreError {
    CoreError::Protocol(rtci_chat_protocol::ProtocolError::MessageTooLarge {
        size,
        max: *BUCKET_SIZES.last().unwrap(),
    })
}

/// The length of the envelope with an empty `encrypted_payload` under `ratchet_header`:
/// `L0` of RCP-001 §3.6 step 3, found before anything is encrypted. The `message_id` is
/// random but of fixed length.
fn measure_envelope(
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    now_secs: u64,
    source_hint: Option<PeerId>,
    ratchet_header: RatchetHeader,
) -> Result<usize, CoreError> {
    let envelope = Envelope {
        cleartext_header: cleartext_header_for(
            dest_peer_id,
            dest_device_id,
            msg_type,
            [0u8; 16],
            now_secs,
            source_hint,
        ),
        ratchet_header,
        encrypted_payload: Vec::new(),
    };
    Ok(CborCodec.encode(&envelope)?.len())
}

/// `msg_type` of an empty CONTROL message (RCP-001 §3.4): the carrier of RCP-015 §5.7.
pub const CARRIER_MSG_TYPE: u8 = 0x03;

/// What [`seal_device_envelope`] produced: the envelope of the message and, when the carrier
/// rule of RCP-015 §5.7 applied, the empty CONTROL envelope that carries the due key or
/// ciphertext and goes on the wire first, on the same path, to the same device.
#[derive(Clone, Debug)]
pub struct Sealed {
    /// Send this first, when present.
    pub carrier: Option<Vec<u8>>,
    /// The message's own envelope.
    pub envelope: Vec<u8>,
    /// The message's `message_id`.
    pub message_id: [u8; 16],
}

impl Sealed {
    /// The envelopes in the order they go on the wire.
    pub fn in_order(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.carrier.iter().chain(std::iter::once(&self.envelope))
    }
}

/// The carrier rule of RCP-015 §5.7: whether the message about to be encrypted would carry a
/// RCP-015 key or ciphertext, would reach no bucket of RCP-001 §3.6 with them, and would
/// reach one without them. Decided from lengths alone, before anything is encrypted.
#[allow(clippy::too_many_arguments)]
fn needs_carrier(
    session: &impl EnvelopeSession,
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    body: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
    dlv: Option<u64>,
) -> Result<bool, CoreError> {
    let Some((with, without)) = session.carrier_preview(now_secs) else {
        return Ok(false);
    };
    if msg_type == CARRIER_MSG_TYPE && body.is_empty() {
        // An empty CONTROL message is a carrier itself; with at most 3146 bytes of elements it
        // is in the 4096 bucket.
        return Ok(false);
    }
    let plaintext_len = match dest_device_id {
        Some(_) => encode_device_plaintext(body, dlv)?.len(),
        None => body.len(),
    };
    let fits = |ratchet_header: RatchetHeader| -> Result<bool, CoreError> {
        let base_len = measure_envelope(
            dest_peer_id,
            dest_device_id,
            msg_type,
            now_secs,
            source_hint,
            ratchet_header,
        )?;
        Ok(envelope_payload_length(base_len, plaintext_len).is_some())
    };
    // After the carrier the message goes one further along the chain: its `message_number`
    // is one more, which CBOR may write a byte longer (at 24, 256, 65536). Measured there, so
    // a message that would fit only before the carrier gets no carrier and is refused before
    // anything is encrypted (RCP-002-MUST-048).
    let mut without = without;
    without.message_number = match without.message_number.checked_add(1) {
        Some(n) => n,
        None => return Ok(false),
    };
    Ok(!fits(with)? && fits(without)?)
}

/// [`encrypt_into_device_envelope`] with the carrier rule of RCP-015 §5.7: when the message
/// would carry a due RCP-015 key or ciphertext and could not be padded to a bucket with it, an
/// empty CONTROL message is encrypted first and takes the key or ciphertext, and the message
/// follows without it. Every path that sends content uses this; the carrier is sent before
/// the message (see [`Sealed::in_order`]).
#[allow(clippy::too_many_arguments)]
pub fn seal_device_envelope(
    session: &mut impl EnvelopeSession,
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    body: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
    dlv: Option<u64>,
) -> Result<Sealed, CoreError> {
    let carrier = if needs_carrier(
        session,
        dest_peer_id,
        dest_device_id,
        msg_type,
        body,
        now_secs,
        source_hint,
        dlv,
    )? {
        let (carrier, _) = encrypt_into_device_envelope(
            session,
            dest_peer_id,
            dest_device_id,
            CARRIER_MSG_TYPE,
            &[],
            now_secs,
            None,
            dlv,
        )?;
        Some(carrier)
    } else {
        None
    };
    let (envelope, message_id) = encrypt_into_device_envelope(
        session,
        dest_peer_id,
        dest_device_id,
        msg_type,
        body,
        now_secs,
        source_hint,
        dlv,
    )?;
    Ok(Sealed {
        carrier,
        envelope,
        message_id,
    })
}

/// What receiving one envelope gave ([`receive_envelope`]).
#[derive(Debug)]
pub enum EnvelopeReceipt {
    /// The envelope decrypted. `released` holds the envelopes of a post-quantum session that
    /// waited for the epoch this one completed (RCP-015-MUST-019), in the order held; empty
    /// for a classical session.
    Decrypted {
        envelope: DecryptedEnvelope,
        released: Vec<DecryptedEnvelope>,
    },
    /// The envelope is under the next post-quantum epoch and its key does not exist yet: the
    /// session holds it (RCP-015 §6.3) and nothing changed.
    Held,
}

/// Decrypt and unpack a RCP-001 envelope previously produced by `encrypt_into_envelope`,
/// at `now_secs` (the caller's clock, Unix seconds; a post-quantum session's schedule and
/// hold timer run on it).
///
/// The caller MUST verify that `envelope_bytes.len()` equals one of the bucket sizes
/// *before* calling this function (RCP-001-MUST-036). The helper re-checks in debug mode but
/// does not enforce in release; length-based rejection is a transport-layer responsibility.
pub fn receive_envelope(
    session: &mut impl EnvelopeSession,
    envelope_bytes: &[u8],
    now_secs: u64,
) -> Result<EnvelopeReceipt, CoreError> {
    if !BUCKET_SIZES.contains(&envelope_bytes.len()) {
        return Err(CoreError::Protocol(
            rtci_chat_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
        ));
    }

    let envelope = CborCodec.decode(envelope_bytes)?;

    // Re-serialize the cleartext header to reconstruct the AAD bytes that
    // the sender bound into the AEAD tag.
    let header_bytes = encode_header(&envelope.cleartext_header)?;

    let receipt = session
        .decrypt_at(
            &envelope.ratchet_header,
            &envelope.encrypted_payload,
            &header_bytes,
            now_secs,
        )
        .map_err(CoreError::Crypto)?;
    match receipt {
        RatchetReceipt::Held => Ok(EnvelopeReceipt::Held),
        RatchetReceipt::Plaintext {
            plaintext,
            released,
        } => {
            let envelope = decoded(&envelope.cleartext_header, plaintext)?;
            // A held message was kept with the AAD it arrived with: the encoded cleartext
            // header of its envelope, which is read back here.
            let released = released
                .into_iter()
                .map(|r| {
                    let header = decode_header(&r.extra_aad)?;
                    decoded(&header, r.plaintext)
                })
                .collect::<Result<Vec<_>, CoreError>>()?;
            Ok(EnvelopeReceipt::Decrypted { envelope, released })
        }
    }
}

/// [`receive_envelope`] at the current time, for a session that holds nothing: the one
/// envelope, or [`CoreError::HeldForEpoch`] when a post-quantum session held it instead.
/// Envelopes a post-quantum session releases are not returned here; a receiver of such a
/// session uses [`receive_envelope`].
pub fn decrypt_from_envelope(
    session: &mut impl EnvelopeSession,
    envelope_bytes: &[u8],
) -> Result<DecryptedEnvelope, CoreError> {
    match receive_envelope(
        session,
        envelope_bytes,
        crate::time_compat::now_epoch_secs(),
    )? {
        EnvelopeReceipt::Decrypted { envelope, released } => {
            debug_assert!(
                released.is_empty(),
                "a session that held messages is read with receive_envelope"
            );
            Ok(envelope)
        }
        EnvelopeReceipt::Held => Err(CoreError::HeldForEpoch),
    }
}

/// The decrypted envelope: the §3.6 frame is read back first (RCP-001-MUST-091), then an
/// envelope to a device carries the §3.3 map, every other one the raw body (see the module
/// documentation).
fn decoded(header: &CleartextHeader, padded: Vec<u8>) -> Result<DecryptedEnvelope, CoreError> {
    let plaintext = BucketPadding.unpad(&padded)?;
    let (plaintext, dlv) = match header.dest_device_id {
        Some(_) => decode_device_plaintext(&plaintext)?,
        None => (plaintext, None),
    };
    Ok(DecryptedEnvelope {
        source_hint: header.source_hint,
        msg_type: header.msg_type,
        plaintext,
        timestamp: header.timestamp,
        message_id: header.message_id,
        dest_device_id: header.dest_device_id,
        dlv,
    })
}

/// Envelope variant that operates against a `SessionManager` handle keyed by
/// destination PeerId. Thin wrapper for the WASM bindings; native callers can
/// use `encrypt_into_envelope` directly.
pub fn encrypt_for_peer(
    sessions: &SessionManager,
    dest_peer_id: &PeerId,
    msg_type: u8,
    plaintext: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
) -> Result<Vec<u8>, CoreError> {
    sessions.with_session_mut(dest_peer_id, |ratchet| {
        encrypt_into_envelope(
            ratchet,
            dest_peer_id,
            msg_type,
            plaintext,
            now_secs,
            source_hint,
        )
    })
}

/// [`encrypt_for_peer`] with the carrier rule of RCP-015 §5.7 ([`seal_device_envelope`]):
/// the web client's content path (the single-device form, RCP-014 §9.7).
pub fn seal_for_peer(
    sessions: &SessionManager,
    dest_peer_id: &PeerId,
    msg_type: u8,
    plaintext: &[u8],
    now_secs: u64,
    source_hint: Option<PeerId>,
) -> Result<Sealed, CoreError> {
    sessions.with_session_mut(dest_peer_id, |ratchet| {
        seal_device_envelope(
            ratchet,
            dest_peer_id,
            None,
            msg_type,
            plaintext,
            now_secs,
            source_hint,
            None,
        )
    })
}

/// Session-manager variant of `decrypt_from_envelope` keyed by source peer.
pub fn decrypt_for_peer(
    sessions: &SessionManager,
    source_peer_id: &PeerId,
    envelope_bytes: &[u8],
) -> Result<DecryptedEnvelope, CoreError> {
    sessions.with_session_mut(source_peer_id, |ratchet| {
        decrypt_from_envelope(ratchet, envelope_bytes)
    })
}

/// Session-manager variant of [`receive_envelope`] keyed by source peer (the §9.7 legacy
/// session): the envelope, the envelopes it released, or that it is held.
pub fn receive_for_peer(
    sessions: &SessionManager,
    source_peer_id: &PeerId,
    envelope_bytes: &[u8],
    now_secs: u64,
) -> Result<EnvelopeReceipt, CoreError> {
    sessions.with_session_mut(source_peer_id, |ratchet| {
        receive_envelope(ratchet, envelope_bytes, now_secs)
    })
}

/// Encrypt for the session under `key` (RCP-014-MUST-066): a device session gets the
/// device's id in `dest_device_id` and `dlv` in its plaintext map, a legacy session the
/// legacy form. Returns the wire bytes and the `message_id`.
pub fn encrypt_for_key(
    sessions: &SessionManager,
    key: &SessionKey,
    msg_type: u8,
    body: &[u8],
    now_secs: u64,
    dlv: Option<u64>,
) -> Result<(Vec<u8>, [u8; 16]), CoreError> {
    sessions.with_session_keyed_mut(key, |ratchet| {
        encrypt_into_device_envelope(
            ratchet,
            &key.peer_id,
            key.device_id,
            msg_type,
            body,
            now_secs,
            None,
            dlv,
        )
    })
}

/// [`encrypt_for_key`] with the carrier rule of RCP-015 §5.7 ([`seal_device_envelope`]).
pub fn seal_for_key(
    sessions: &SessionManager,
    key: &SessionKey,
    msg_type: u8,
    body: &[u8],
    now_secs: u64,
    dlv: Option<u64>,
) -> Result<Sealed, CoreError> {
    sessions.with_session_keyed_mut(key, |ratchet| {
        seal_device_envelope(
            ratchet,
            &key.peer_id,
            key.device_id,
            msg_type,
            body,
            now_secs,
            None,
            dlv,
        )
    })
}

/// Decrypt with the session under `key` at `now_secs` ([`receive_envelope`]).
pub fn decrypt_for_key(
    sessions: &SessionManager,
    key: &SessionKey,
    envelope_bytes: &[u8],
    now_secs: u64,
) -> Result<EnvelopeReceipt, CoreError> {
    sessions.with_session_keyed_mut(key, |ratchet| {
        receive_envelope(ratchet, envelope_bytes, now_secs)
    })
}

/// RCP-001 §5.3.1 — materialize a responder Double Ratchet session from the
/// envelope's cleartext `source_hint` and decrypt the envelope atomically.
///
/// Called on the QR-presenter receive path when normal trial-decrypt has
/// exhausted every committed session. Derives the bootstrap shared secret per
/// RCP-003 §5.1 step 7, constructs a **candidate** responder session, and
/// attempts AEAD decryption under it. Only on AEAD success is the candidate
/// session committed to `sessions` keyed by the scanner's PeerId.
///
/// Pins **RCP-001-MUST-064**: AEAD verification precedes session commit, so a
/// forged `source_hint` cannot poison the session manager — the attacker
/// would need the out-of-band `seed` to produce a session whose tag verifies.
///
/// # Arguments
/// - `our_ik` — the presenter's 32-byte Ed25519 identity public key (same
///   value embedded in their QR payload).
/// - `seed` — the 32-byte QR seed from `generate_qr_payload_with_ratchet`.
/// - `our_ratchet_secret` — the X25519 ratchet secret paired to the ratchet
///   public key that was advertised in the QR payload.
///
/// Returns the decrypted envelope on success. On failure, `sessions` and the
/// caller's pending-bootstrap state are untouched — the caller retains the
/// ability to process a subsequent legitimate first-envelope.
pub fn try_bootstrap_and_decrypt(
    sessions: &SessionManager,
    envelope_bytes: &[u8],
    our_ik: &[u8; 32],
    seed: &[u8; 32],
    our_ratchet_secret: &[u8; 32],
) -> Result<DecryptedEnvelope, CoreError> {
    bootstrap_and_decrypt(
        sessions,
        envelope_bytes,
        None,
        our_ik,
        seed,
        our_ratchet_secret,
    )
    .map(|(_, decoded)| decoded)
}

/// [`try_bootstrap_and_decrypt`] bound to one expected sender.
///
/// For a receiver that already knows which peer the envelope came from (the peer at the
/// other end of the connection it arrived on): the envelope is refused, before any key is
/// derived, unless the identity key in its cleartext `source_hint` hashes to
/// `expected_sender`. Returns that identity key with the decrypted envelope.
///
/// As with [`try_bootstrap_and_decrypt`], the session is committed only once the AEAD tag
/// has verified; on any failure `sessions` (a session already held for the sender included)
/// is untouched.
pub fn try_bootstrap_and_decrypt_from(
    sessions: &SessionManager,
    envelope_bytes: &[u8],
    expected_sender: &PeerId,
    our_ik: &[u8; 32],
    seed: &[u8; 32],
    our_ratchet_secret: &[u8; 32],
) -> Result<([u8; 32], DecryptedEnvelope), CoreError> {
    bootstrap_and_decrypt(
        sessions,
        envelope_bytes,
        Some(expected_sender),
        our_ik,
        seed,
        our_ratchet_secret,
    )
}

/// Shared body of the bootstrap decrypts: returns the sender's identity key and the
/// decrypted envelope, and commits the responder session only after the AEAD tag verified.
fn bootstrap_and_decrypt(
    sessions: &SessionManager,
    envelope_bytes: &[u8],
    expected_sender: Option<&PeerId>,
    our_ik: &[u8; 32],
    seed: &[u8; 32],
    our_ratchet_secret: &[u8; 32],
) -> Result<([u8; 32], DecryptedEnvelope), CoreError> {
    use x25519_dalek::StaticSecret;

    if !BUCKET_SIZES.contains(&envelope_bytes.len()) {
        return Err(CoreError::Protocol(
            rtci_chat_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
        ));
    }

    let envelope = CborCodec.decode(envelope_bytes)?;

    // source_hint carries the scanner's 32-byte Ed25519 IK on the bootstrap
    // envelope. Missing = not a bootstrap frame; caller's pending state stays
    // intact.
    let their_ik_peer = envelope.cleartext_header.source_hint.ok_or_else(|| {
        CoreError::BootstrapFailed("envelope has no source_hint; cannot bootstrap".into())
    })?;
    let their_ik = their_ik_peer.0;
    let scanner_peer_id = PeerId::from_public_key(&their_ik);
    if expected_sender.is_some_and(|expected| *expected != scanner_peer_id) {
        return Err(CoreError::BootstrapFailed(
            "bootstrap envelope is not from the expected sender".into(),
        ));
    }

    let mut bs = crate::bootstrap::derive_bootstrap_secret(seed, our_ik, &their_ik)?;

    // Candidate session — held on the stack, not yet in the session manager.
    let ratchet_sk = StaticSecret::from(*our_ratchet_secret);
    let candidate = DoubleRatchetSession::initialize_responder(bs, ratchet_sk);
    // The session holds its own copy as root key; ours is erased here.
    zeroize::Zeroize::zeroize(&mut bs);
    let mut candidate = candidate.map_err(CoreError::Crypto)?;

    let header_bytes = encode_header(&envelope.cleartext_header)?;
    let plaintext = candidate
        .decrypt(
            &envelope.ratchet_header,
            &envelope.encrypted_payload,
            &header_bytes,
        )
        .map_err(CoreError::Crypto)?;

    // AEAD verified → commit session keyed by PeerId(SHA-256(their_ik)). Under RCP-014 the
    // caller re-keys it to (PeerId, device_id) once it has read the device id from the bundle
    // in the handshake this envelope carries (RCP-014-MUST-066, `SessionManager::rekey`).
    sessions.add_session(scanner_peer_id, candidate);

    let mut d = decoded(&envelope.cleartext_header, plaintext)?;
    d.source_hint = Some(scanner_peer_id);
    Ok((their_ik, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::double_ratchet::DoubleRatchetSession;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn session_pair() -> (DoubleRatchetSession, DoubleRatchetSession) {
        let bob_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let bob_pub = *PublicKey::from(&bob_sk).as_bytes();
        let alice = DoubleRatchetSession::initialize_initiator([0x42u8; 32], &bob_pub).unwrap();
        let bob = DoubleRatchetSession::initialize_responder([0x42u8; 32], bob_sk).unwrap();
        (alice, bob)
    }

    #[test]
    fn round_trip_small_plaintext() {
        let (mut alice, mut bob) = session_pair();
        let dest = PeerId([0x11u8; 32]);
        let env = encrypt_into_envelope(&mut alice, &dest, 0x01, b"hello bob", 1_700_000_000, None)
            .unwrap();
        assert!(BUCKET_SIZES.contains(&env.len()));
        let decoded = decrypt_from_envelope(&mut bob, &env).unwrap();
        assert_eq!(decoded.plaintext, b"hello bob");
        assert_eq!(decoded.msg_type, 0x01);
        assert_eq!(decoded.timestamp, 1_700_000_000 / 300 * 300);
    }

    #[test]
    fn tampered_cleartext_header_fails_aead() {
        let (mut alice, mut bob) = session_pair();
        let dest = PeerId([0x11u8; 32]);
        let mut env =
            encrypt_into_envelope(&mut alice, &dest, 0x01, b"secret", 1_700_000_000, None).unwrap();
        // Flip a byte in the middle — statistically touches the cleartext
        // header (it sits at the front of the CBOR encoding).
        env[10] ^= 0x01;
        assert!(decrypt_from_envelope(&mut bob, &env).is_err());
    }

    // ── A failed decrypt leaves every session as it was (RCP-002-MUST-041) ──

    const NOW: u64 = 1_700_000_000;

    fn pid(n: u8) -> PeerId {
        PeerId([n; 32])
    }

    /// Our session manager holding one session per peer, and each peer's own end.
    fn manager_with_peers(peers: &[u8]) -> (SessionManager, Vec<(PeerId, DoubleRatchetSession)>) {
        let sessions = SessionManager::new();
        let mut remote = Vec::new();
        for &n in peers {
            let (theirs, ours) = session_pair();
            sessions.add_session(pid(n), ours);
            remote.push((pid(n), theirs));
        }
        (sessions, remote)
    }

    /// The same envelope with one bit of its ciphertext flipped.
    fn corrupt_payload(envelope_bytes: &[u8]) -> Vec<u8> {
        let mut envelope = CborCodec.decode(envelope_bytes).unwrap();
        envelope.encrypted_payload[0] ^= 0x01;
        CborCodec.encode(&envelope).unwrap()
    }

    fn sorted_export(sessions: &SessionManager) -> Vec<([u8; 32], Vec<u8>)> {
        let mut all: Vec<_> = sessions
            .export_all()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        all.sort();
        all
    }

    /// One message each way between us and `peer`.
    fn assert_round_trip(
        sessions: &SessionManager,
        peer: &PeerId,
        theirs: &mut DoubleRatchetSession,
    ) {
        let me = pid(0xEE);
        let env = encrypt_into_envelope(theirs, &me, 0x01, b"to us", NOW, None).unwrap();
        assert_eq!(
            decrypt_for_peer(sessions, peer, &env).unwrap().plaintext,
            b"to us"
        );
        let env = encrypt_for_peer(sessions, peer, 0x01, b"to them", NOW, None).unwrap();
        assert_eq!(
            decrypt_from_envelope(theirs, &env).unwrap().plaintext,
            b"to them"
        );
    }

    #[test]
    fn envelope_from_a_third_identity_leaves_the_session_working() {
        let (sessions, mut remote) = manager_with_peers(&[0xB0]);
        let (bob, bob_session) = &mut remote[0];
        assert_round_trip(&sessions, bob, bob_session);

        // Carol has her own session with us under another key, and her envelopes get
        // delivered as if they were Bob's.
        let (mut carol, _) = session_pair();
        let before = sorted_export(&sessions);
        for i in 0..5u8 {
            let env =
                encrypt_into_envelope(&mut carol, &pid(0xEE), 0x01, &[i; 40], NOW, None).unwrap();
            assert!(decrypt_for_peer(&sessions, bob, &env).is_err());
            assert_eq!(sorted_export(&sessions), before);
        }
        // A genuine envelope of Bob's, corrupted in transit.
        let genuine =
            encrypt_into_envelope(bob_session, &pid(0xEE), 0x01, b"hello", NOW, None).unwrap();
        let corrupted = corrupt_payload(&genuine);
        assert!(decrypt_for_peer(&sessions, bob, &corrupted).is_err());
        assert_eq!(sorted_export(&sessions), before);

        assert_eq!(
            decrypt_for_peer(&sessions, bob, &genuine)
                .unwrap()
                .plaintext,
            b"hello"
        );
        for _ in 0..3 {
            assert_round_trip(&sessions, bob, bob_session);
        }
    }

    #[test]
    fn trial_decrypt_leaves_the_other_sessions_untouched() {
        let (sessions, mut remote) = manager_with_peers(&[1, 2, 3, 4]);
        for (peer, theirs) in remote.iter_mut() {
            assert_round_trip(&sessions, peer, theirs);
        }

        // Sealed-sender receive: try the envelope against every session.
        let trial = |env: &[u8]| {
            let mut hit = None;
            for (peer, _) in sorted_export(&sessions) {
                if let Ok(d) = decrypt_for_peer(&sessions, &PeerId(peer), env) {
                    assert!(hit.is_none(), "one envelope decrypted under two sessions");
                    hit = Some((PeerId(peer), d));
                }
            }
            hit
        };

        // An envelope no session of ours can open changes none of them.
        let (mut stranger, _) = session_pair();
        let before = sorted_export(&sessions);
        let env = encrypt_into_envelope(&mut stranger, &pid(0xEE), 0x01, b"?", NOW, None).unwrap();
        assert!(trial(&env).is_none());
        assert_eq!(sorted_export(&sessions), before);

        // An envelope from one peer changes only that peer's session.
        for round in 0..3u8 {
            for (i, (peer, theirs)) in remote.iter_mut().enumerate() {
                let before = sorted_export(&sessions);
                let env =
                    encrypt_into_envelope(theirs, &pid(0xEE), 0x01, &[round, i as u8], NOW, None)
                        .unwrap();
                let (from, d) = trial(&env).expect("the sender's session decrypts");
                assert_eq!(from, *peer);
                assert_eq!(d.plaintext, [round, i as u8]);
                for (b, a) in before.iter().zip(sorted_export(&sessions).iter()) {
                    assert_eq!(b == a, PeerId(b.0) != *peer);
                }
                // Our reply moves the peer to a new sending chain for the next round.
                let reply = encrypt_for_peer(&sessions, peer, 0x01, b"ack", NOW, None).unwrap();
                decrypt_from_envelope(theirs, &reply).unwrap();
            }
        }
    }

    /// A presenter's pending pairing and the scanner's side of it.
    struct Pairing {
        our_ik: [u8; 32],
        seed: [u8; 32],
        ratchet_secret: [u8; 32],
        scanner_ik: [u8; 32],
        scanner: DoubleRatchetSession,
    }

    fn pairing() -> Pairing {
        let our_ik = [0x0A; 32];
        let scanner_ik = [0x0B; 32];
        let qr = crate::bootstrap::generate_qr_payload_with_ratchet(&our_ik, None).unwrap();
        let rk = *PublicKey::from(&StaticSecret::from(qr.ratchet_secret)).as_bytes();
        let bs = crate::bootstrap::derive_bootstrap_secret(&qr.seed, &our_ik, &scanner_ik).unwrap();
        Pairing {
            our_ik,
            seed: qr.seed,
            ratchet_secret: qr.ratchet_secret,
            scanner_ik,
            scanner: DoubleRatchetSession::initialize_initiator(bs, &rk).unwrap(),
        }
    }

    fn bootstrap_envelope(p: &mut Pairing) -> Vec<u8> {
        let hint = Some(PeerId(p.scanner_ik));
        encrypt_into_envelope(&mut p.scanner, &pid(0xEE), 0x01, b"paired", NOW, hint).unwrap()
    }

    #[test]
    fn bootstrap_bound_to_the_sender_returns_its_identity_key() {
        let mut p = pairing();
        let scanner = PeerId::from_public_key(&p.scanner_ik);
        let env = bootstrap_envelope(&mut p);
        let sessions = SessionManager::new();

        // Not the peer we expect: refused, nothing created.
        let err = try_bootstrap_and_decrypt_from(
            &sessions,
            &env,
            &pid(0x33),
            &p.our_ik,
            &p.seed,
            &p.ratchet_secret,
        );
        assert!(matches!(err, Err(CoreError::BootstrapFailed(_))));
        assert_eq!(sessions.session_count(), 0);

        let (ik, decoded) = try_bootstrap_and_decrypt_from(
            &sessions,
            &env,
            &scanner,
            &p.our_ik,
            &p.seed,
            &p.ratchet_secret,
        )
        .unwrap();
        assert_eq!(ik, p.scanner_ik);
        assert_eq!(decoded.plaintext, b"paired");
        assert_eq!(decoded.source_hint, Some(scanner));
        assert!(sessions.has_session(&scanner));
        assert_round_trip(&sessions, &scanner, &mut p.scanner);
    }

    #[test]
    fn failed_bootstrap_does_not_replace_a_good_session() {
        let mut p = pairing();
        let scanner = PeerId::from_public_key(&p.scanner_ik);
        // We already hold a working session with the scanner's identity.
        let sessions = SessionManager::new();
        let (mut theirs, ours) = session_pair();
        sessions.add_session(scanner, ours);
        assert_round_trip(&sessions, &scanner, &mut theirs);
        let before = sorted_export(&sessions);

        // A bootstrap envelope naming that identity that does not authenticate: made for
        // another pairing code, or corrupted.
        let wrong_seed = [0x5E; 32];
        let genuine = bootstrap_envelope(&mut p);
        let corrupted = corrupt_payload(&genuine);
        for (env, seed) in [(&genuine, &wrong_seed), (&corrupted, &p.seed)] {
            assert!(
                try_bootstrap_and_decrypt(&sessions, env, &p.our_ik, seed, &p.ratchet_secret)
                    .is_err()
            );
            assert!(
                try_bootstrap_and_decrypt_from(
                    &sessions,
                    env,
                    &scanner,
                    &p.our_ik,
                    seed,
                    &p.ratchet_secret
                )
                .is_err()
            );
            assert_eq!(sorted_export(&sessions), before);
        }
        assert_round_trip(&sessions, &scanner, &mut theirs);

        // The pending pairing is still good for the genuine envelope.
        try_bootstrap_and_decrypt(&sessions, &genuine, &p.our_ik, &p.seed, &p.ratchet_secret)
            .unwrap();
        assert_round_trip(&sessions, &scanner, &mut p.scanner);
    }

    /// The length of `wire` with its `encrypted_payload` emptied (`L0` of RCP-001 §3.6 step
    /// 3) and the ciphertext length.
    fn skeleton_len(wire: &[u8]) -> (usize, usize) {
        let mut envelope: Envelope = CborCodec.decode(wire).unwrap();
        let ciphertext_len = envelope.encrypted_payload.len();
        envelope.encrypted_payload.clear();
        (CborCodec.encode(&envelope).unwrap().len(), ciphertext_len)
    }

    /// RCP-001 §3.6 steps 4 and 5: the ciphertext is exactly as long as the bucket requires
    /// given the headers (MUST-090), so for a fixed header its length is the same for every
    /// body that lands in the bucket, and a body one byte longer than the largest that fits
    /// takes the next bucket. Deterministic: fresh sessions, so the ratchet header is the
    /// same for every try.
    #[test]
    fn the_ciphertext_length_is_a_function_of_the_bucket_and_the_headers() {
        let dest = pid(0x11);
        let sizes = |len: usize, device: Option<[u8; 32]>| {
            let (mut a, _) = session_pair();
            let (wire, _) = encrypt_into_device_envelope(
                &mut a,
                &dest,
                device,
                0x01,
                &vec![0u8; len],
                NOW,
                None,
                Some(7),
            )
            .unwrap();
            let (l0, c) = skeleton_len(&wire);
            (l0, c, wire.len())
        };
        for device in [None, Some([0x22; 32])] {
            let mut per_bucket: std::collections::BTreeMap<
                usize,
                std::collections::BTreeSet<usize>,
            > = Default::default();
            let mut l0s = std::collections::BTreeSet::new();
            for len in 0..1_200 {
                let (l0, c, bucket) = sizes(len, device);
                l0s.insert(l0);
                per_bucket.entry(bucket).or_default().insert(c);
                // The plaintext of a device envelope is the §3.3 map around the body.
                let plaintext_len = match device {
                    Some(_) => encode_device_plaintext(&vec![0u8; len], Some(7))
                        .unwrap()
                        .len(),
                    None => len,
                };
                let (expected_bucket, expected_c) =
                    rtci_chat_protocol::padding::envelope_payload_length(l0, plaintext_len)
                        .unwrap();
                assert_eq!((bucket, c), (expected_bucket, expected_c), "body {len}");
            }
            // One header shape here (the device map adds a few bytes but the skeleton does
            // not depend on the body), so one skeleton length...
            assert_eq!(l0s.len(), 1, "{l0s:?}");
            // ...and exactly one ciphertext length per bucket.
            assert_eq!(
                per_bucket.keys().copied().collect::<Vec<_>>(),
                [256, 1024, 4096]
            );
            for (bucket, lens) in &per_bucket {
                assert_eq!(lens.len(), 1, "bucket {bucket}: {lens:?}");
            }
        }
    }

    #[test]
    fn one_session_export_import_round_trip() {
        let (sessions, mut remote) = manager_with_peers(&[1, 2]);
        let (peer, theirs) = &mut remote[0];
        assert_round_trip(&sessions, peer, theirs);
        assert!(sessions.export_session(&pid(9)).is_none());

        let blob = sessions.export_session(peer).unwrap();
        let other = sorted_export(&sessions)[1].clone();
        let restored = SessionManager::new();
        restored.import_session(*peer, &blob).unwrap();
        assert!(restored.import_session(pid(9), &blob[..40]).is_err());
        assert_eq!(restored.session_count(), 1);
        assert_round_trip(&restored, peer, theirs);
        // The other session was not involved.
        assert_eq!(sorted_export(&sessions)[1], other);
    }
}
