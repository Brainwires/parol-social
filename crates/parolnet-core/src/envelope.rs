//! PNP-001 envelope encode / decode helpers.
//!
//! Composes the pieces in `parolnet-crypto` (Double Ratchet AEAD) and
//! `parolnet-protocol` (CBOR codec, bucket padding) into a single high-level
//! API that hands the PWA / transport layer a fully wire-ready byte frame.
//!
//! ## Wire-level padding strategy
//!
//! This module uses strategy (b) from the H1 design note: the envelope's own
//! `padding` field is sized so that the serialized CBOR envelope lands exactly
//! on a bucket boundary.
//!
//! Concretely, for each outgoing message:
//!
//! 1. Build the `CleartextHeader` (version 1, coarsened timestamp, random
//!    message_id, TTL=7).
//! 2. Serialize it via `codec::encode_header` — these bytes are passed to
//!    `DoubleRatchetSession::encrypt_with_aad` as `extra_aad` so the AEAD
//!    tag binds the header (PNP-001-MUST-007).
//! 3. Encrypt the plaintext, producing a `RatchetHeader` + ciphertext.
//! 4. Construct an `Envelope` with `padding = vec![]` and measure its CBOR
//!    length.
//! 5. Pick the smallest bucket B that fits. Compute the padding length so
//!    that `len(serialized_envelope_with_padding) == B`. Because varying the
//!    padding length also varies the CBOR size-prefix of the `padding` bstr,
//!    we account for this analytically by iterating at most twice.
//!
//! Decode is the inverse: CBOR-decode the envelope, then pass the serialized
//! cleartext header bytes (re-encoded from the decoded struct) to
//! `DoubleRatchetSession::decrypt_with_aad` to verify the tag binding.
//!
//! ## Envelopes to a device (PNP-014 §4.6)
//!
//! An envelope to a device of a PNP-014 account carries the device's id in the OPTIONAL
//! eighth header element `dest_device_id` (PNP-014-MUST-014), and its plaintext is the
//! PNP-001 §3.3 map (`body`, `chain`, `dlv`, `flags`, `pad`, `seq`) so that `dlv`, the
//! version of the recipient account's device list the sender used (PNP-014-SHOULD-001), has a
//! place. An envelope without `dest_device_id` (to a peer of the single-device kind, §9.7,
//! and every envelope made before PNP-014) carries the raw body as plaintext, as before. The
//! header says which form the plaintext takes, and the header is under the AEAD.

use parolnet_crypto::double_ratchet::DoubleRatchetSession;
use parolnet_crypto::{RatchetHeader, RatchetSession};
use parolnet_protocol::address::PeerId;
use parolnet_protocol::codec::{CborCodec, decode_header, encode_header};
use parolnet_protocol::envelope::{CleartextHeader, Envelope, PayloadContent};
use parolnet_protocol::message::MessageFlags;
use parolnet_protocol::{BUCKET_SIZES, ProtocolCodec};
use rand::RngCore;

use crate::session::{DeviceId, EnvelopeSession, RatchetReceipt, SessionKey};
use crate::{CoreError, session::SessionManager};

/// Default TTL for outbound envelopes per PNP-001-SHOULD-002.
const DEFAULT_TTL: u8 = 7;

/// Result of decoding + decrypting an envelope.
#[derive(Clone, Debug)]
pub struct DecryptedEnvelope {
    /// Optional source PeerId hint from the cleartext header. Most envelopes
    /// omit this for sender anonymity (PNP-001-SHOULD-003).
    pub source_hint: Option<PeerId>,
    /// Application message type code (PNP-001 §3.4).
    pub msg_type: u8,
    /// Decrypted plaintext bytes (the original message bytes passed to
    /// `encrypt_into_envelope`; for an envelope to a device, the `body` of its plaintext map).
    pub plaintext: Vec<u8>,
    /// Coarsened timestamp from the cleartext header.
    pub timestamp: u64,
    /// The random `message_id` of the cleartext header.
    pub message_id: [u8; 16],
    /// The device the envelope was for (PNP-014 §4.6), when the sender named one.
    pub dest_device_id: Option<DeviceId>,
    /// The version of the receiver's device list the sender used (PNP-014 §4.6, `dlv`), when
    /// the plaintext map carried it.
    pub dlv: Option<u64>,
}

/// The cleartext header of an envelope, decoded without decrypting anything: what a
/// receiver reads to tell whether the envelope is for it (PNP-014-MUST-014) and which session
/// to try. Nothing in it is authenticated until the envelope decrypts.
pub fn peek_header(envelope_bytes: &[u8]) -> Result<CleartextHeader, CoreError> {
    if !BUCKET_SIZES.contains(&envelope_bytes.len()) {
        return Err(CoreError::Protocol(
            parolnet_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
        ));
    }
    let envelope: Envelope = CborCodec.decode(envelope_bytes)?;
    Ok(envelope.cleartext_header)
}

/// The PNP-001 §3.3 plaintext map of an envelope to a device: `body` and `dlv`. The counters
/// (`chain`, `seq`) are the ratchet header's, which the AEAD authenticates (PNP-001 v0.17
/// changelog: the map's copies described no implementation), so they are written as 0.
fn encode_device_plaintext(body: &[u8], dlv: Option<u64>) -> Result<Vec<u8>, CoreError> {
    let content = PayloadContent {
        body: body.to_vec(),
        chain: 0,
        dlv,
        flags: MessageFlags::default(),
        pad: Vec::new(), // never written: PNP-001 §3.3
        seq: 0,
    };
    let mut out = Vec::with_capacity(body.len() + 24);
    ciborium::into_writer(&content, &mut out).map_err(|e| {
        CoreError::Protocol(parolnet_protocol::ProtocolError::CborEncode(e.to_string()))
    })?;
    Ok(out)
}

fn decode_device_plaintext(plaintext: &[u8]) -> Result<(Vec<u8>, Option<u64>), CoreError> {
    let content: PayloadContent = ciborium::from_reader(plaintext).map_err(|e| {
        CoreError::Protocol(parolnet_protocol::ProtocolError::CborDecode(e.to_string()))
    })?;
    Ok((content.body, content.dlv))
}

/// Encrypt `plaintext` into a fully padded PNP-001 wire envelope for
/// transmission to `dest_peer_id` using the given Double Ratchet session.
///
/// Returns the on-wire CBOR bytes; the length is guaranteed to equal exactly
/// one of the bucket sizes (256, 1024, 4096, or 16384). Callers should treat
/// the returned buffer as opaque bytes for transport.
///
/// `msg_type` MUST be one of the codes in the PNP-001 §3.4 registry.
/// `now_secs` is the current wall-clock Unix timestamp; it is coarsened
/// internally.
///
/// `source_hint` is the sender's PeerId to carry in the cleartext header. Per
/// PNP-001-SHOULD-003 this SHOULD be `None` on every envelope except the
/// scanner's bootstrap-completing first frame (PNP-001-MUST-063), where it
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

/// [`encrypt_into_envelope`] for a device of a PNP-014 account: with `dest_device_id`
/// set the header names the device (PNP-014-MUST-014) and the plaintext is the §3.3 map
/// carrying `body` and `dlv` (PNP-014-SHOULD-001); with `None` it is exactly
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

    // 2a. Measure before encrypting: a message that reaches no bucket is refused here, with
    //     the session untouched (PNP-002-MUST-048, PNP-001 §3.9). The ratchet header the
    //     session will produce is known in advance and the AEAD adds a fixed tag, so the
    //     measured length is the one step 4 finds. A session that cannot send has no next
    //     header; `encrypt_at` reports why.
    if let Some(next) = session.next_header(now_secs) {
        let measured = measure_envelope(
            dest_peer_id,
            dest_device_id,
            msg_type,
            plaintext.len(),
            now_secs,
            source_hint,
            next,
        )?;
        if pick_bucket(measured).is_none() {
            return Err(too_large(measured));
        }
    }

    // 3. AEAD-encrypt with header bytes bound as extra AAD. In a post-quantum session the
    //    ratchet header also carries the PNP-015 elements this session is due to send
    //    (PNP-015-MUST-022: those of this session and no other).
    let (ratchet_header, ciphertext) = session
        .encrypt_at(plaintext, &header_bytes, now_secs)
        .map_err(CoreError::Crypto)?;

    // 4. Assemble envelope with zero padding and measure.
    let mut envelope = Envelope {
        cleartext_header,
        ratchet_header,
        encrypted_payload: ciphertext,
        padding: Vec::new(),
    };

    let zero_pad_bytes = CborCodec.encode(&envelope)?;
    let base_len = zero_pad_bytes.len();

    // 5. Pick the smallest bucket the padding can reach (PNP-001-MUST-010, MUST-011): the
    //    `padding` bstr's length prefix grows by a byte at 24, 256 and 65536 bytes, so four
    //    gaps above `base_len` cannot be hit exactly by any pad length (`pad_len_for`); such a
    //    bucket does not accommodate the envelope and the next one is taken. Step 2a already
    //    refused a message that reaches none; this is a guard against a measurement that
    //    differs, not a path a send takes.
    let (bucket, pad_len) = pick_bucket(base_len).ok_or_else(|| too_large(base_len))?;

    // 6. Pad and serialize once: the length is exact by construction (PNP-001-MUST-013);
    //    the check below is a guard against a codec change, not an iteration.
    envelope.padding = vec![0u8; pad_len];
    rand::thread_rng().fill_bytes(&mut envelope.padding);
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

/// The cleartext header of an envelope (PNP-001 §3.2), naming the device under PNP-014.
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

/// PNP-001 §3.9: an envelope of `size` bytes reaches no bucket.
fn too_large(size: usize) -> CoreError {
    CoreError::Protocol(parolnet_protocol::ProtocolError::MessageTooLarge {
        size,
        max: *BUCKET_SIZES.last().unwrap(),
    })
}

/// The length of the envelope, with an empty `padding`, that a plaintext of `plaintext_len`
/// bytes makes under `ratchet_header`: what step 4 of [`encrypt_into_device_envelope`]
/// measures, found before anything is encrypted. The `message_id` is random but of fixed
/// length, and the AEAD adds its 16-byte tag (ChaCha20-Poly1305, PNP-001 §3.3).
fn measure_envelope(
    dest_peer_id: &PeerId,
    dest_device_id: Option<DeviceId>,
    msg_type: u8,
    plaintext_len: usize,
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
        encrypted_payload: vec![0u8; plaintext_len + 16],
        padding: Vec::new(),
    };
    Ok(CborCodec.encode(&envelope)?.len())
}

/// The smallest bucket an envelope measured at `base_len` bytes with an empty `padding` can
/// be padded to exactly, and the padding length (PNP-001 §3.6 steps 4 and 5, MUST-011); `None`
/// when no bucket can be reached.
fn pick_bucket(base_len: usize) -> Option<(usize, usize)> {
    BUCKET_SIZES
        .iter()
        .filter(|&&b| b >= base_len)
        .find_map(|&b| pad_len_for(b - base_len).map(|n| (b, n)))
}

/// `msg_type` of an empty CONTROL message (PNP-001 §3.4): the carrier of PNP-015 §5.7.
pub const CARRIER_MSG_TYPE: u8 = 0x03;

/// What [`seal_device_envelope`] produced: the envelope of the message and, when the carrier
/// rule of PNP-015 §5.7 applied, the empty CONTROL envelope that carries the due key or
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

/// The carrier rule of PNP-015 §5.7: whether the message about to be encrypted would carry a
/// PNP-015 key or ciphertext, would reach no bucket of PNP-001 §3.6 with them, and would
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
    let measure = |ratchet_header: RatchetHeader| {
        measure_envelope(
            dest_peer_id,
            dest_device_id,
            msg_type,
            plaintext_len,
            now_secs,
            source_hint,
            ratchet_header,
        )
    };
    // After the carrier the message goes one further along the chain: its `message_number`
    // is one more, which CBOR may write a byte longer (at 24, 256, 65536). Measured there, so
    // a message that would fit only before the carrier gets no carrier and is refused before
    // anything is encrypted (PNP-002-MUST-048).
    let mut without = without;
    without.message_number = match without.message_number.checked_add(1) {
        Some(n) => n,
        None => return Ok(false),
    };
    Ok(pick_bucket(measure(with)?).is_none() && pick_bucket(measure(without)?).is_some())
}

/// [`encrypt_into_device_envelope`] with the carrier rule of PNP-015 §5.7: when the message
/// would carry a due PNP-015 key or ciphertext and could not be padded to a bucket with it, an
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

/// The `padding` length that makes an envelope measured at `base_len` bytes with an empty
/// `padding` exactly `delta` bytes longer, or `None` when no length does.
///
/// `base_len` counts the empty bstr (one byte, `0x40`). A padding of `n` bytes replaces it
/// with `n` plus a prefix of 1 byte (`n <= 23`), 2 (`n <= 255`), 3 (`n <= 65535`) or 5, so the
/// envelope grows by `n + prefix(n) - 1`, which takes every value but 24, 257, 65538 and 65539:
/// at each tier boundary the prefix gains a byte that the one-byte-longer padding would have
/// filled. Those four deltas are unreachable (PNP-001 §3.6 step 4).
fn pad_len_for(delta: usize) -> Option<usize> {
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

/// What receiving one envelope gave ([`receive_envelope`]).
#[derive(Debug)]
pub enum EnvelopeReceipt {
    /// The envelope decrypted. `released` holds the envelopes of a post-quantum session that
    /// waited for the epoch this one completed (PNP-015-MUST-019), in the order held; empty
    /// for a classical session.
    Decrypted {
        envelope: DecryptedEnvelope,
        released: Vec<DecryptedEnvelope>,
    },
    /// The envelope is under the next post-quantum epoch and its key does not exist yet: the
    /// session holds it (PNP-015 §6.3) and nothing changed.
    Held,
}

/// Decrypt and unpack a PNP-001 envelope previously produced by `encrypt_into_envelope`,
/// at `now_secs` (the caller's clock, Unix seconds; a post-quantum session's schedule and
/// hold timer run on it).
///
/// The caller MUST verify that `envelope_bytes.len()` equals one of the bucket sizes
/// *before* calling this function (PNP-001-MUST-036). The helper re-checks in debug mode but
/// does not enforce in release; length-based rejection is a transport-layer responsibility.
pub fn receive_envelope(
    session: &mut impl EnvelopeSession,
    envelope_bytes: &[u8],
    now_secs: u64,
) -> Result<EnvelopeReceipt, CoreError> {
    if !BUCKET_SIZES.contains(&envelope_bytes.len()) {
        return Err(CoreError::Protocol(
            parolnet_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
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

/// The decrypted envelope: an envelope to a device carries the §3.3 map, every other one
/// the raw body (see the module documentation).
fn decoded(header: &CleartextHeader, plaintext: Vec<u8>) -> Result<DecryptedEnvelope, CoreError> {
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

/// [`encrypt_for_peer`] with the carrier rule of PNP-015 §5.7 ([`seal_device_envelope`]):
/// the web client's content path (the single-device form, PNP-014 §9.7).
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

/// Encrypt for the session under `key` (PNP-014-MUST-066): a device session gets the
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

/// [`encrypt_for_key`] with the carrier rule of PNP-015 §5.7 ([`seal_device_envelope`]).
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

/// PNP-001 §5.3.1 — materialize a responder Double Ratchet session from the
/// envelope's cleartext `source_hint` and decrypt the envelope atomically.
///
/// Called on the QR-presenter receive path when normal trial-decrypt has
/// exhausted every committed session. Derives the bootstrap shared secret per
/// PNP-003 §5.1 step 7, constructs a **candidate** responder session, and
/// attempts AEAD decryption under it. Only on AEAD success is the candidate
/// session committed to `sessions` keyed by the scanner's PeerId.
///
/// Pins **PNP-001-MUST-064**: AEAD verification precedes session commit, so a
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
            parolnet_protocol::ProtocolError::InvalidEnvelopeLength(envelope_bytes.len()),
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

    // AEAD verified → commit session keyed by PeerId(SHA-256(their_ik)). Under PNP-014 the
    // caller re-keys it to (PeerId, device_id) once it has read the device id from the bundle
    // in the handshake this envelope carries (PNP-014-MUST-066, `SessionManager::rekey`).
    sessions.add_session(scanner_peer_id, candidate);

    let mut d = decoded(&envelope.cleartext_header, plaintext)?;
    d.source_hint = Some(scanner_peer_id);
    Ok((their_ik, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parolnet_crypto::double_ratchet::DoubleRatchetSession;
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

    // ── A failed decrypt leaves every session as it was (PNP-002-MUST-041) ──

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
        let mut all = sessions.export_all();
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

    /// The length of `wire` with its padding emptied (`L0` of PNP-001 §3.6).
    fn unpadded_len(wire: &[u8]) -> usize {
        let mut envelope: Envelope = CborCodec.decode(wire).unwrap();
        envelope.padding.clear();
        CborCodec.encode(&envelope).unwrap().len()
    }

    /// PNP-001 §3.6 step 4: an envelope exactly 24 or 257 bytes below a bucket cannot be
    /// padded to it (no pad length grows it by exactly that much) and takes the next bucket;
    /// one byte more or less and the bucket is hit. Deterministic: fresh sessions, so the
    /// ratchet header is the same for every try, and `L0` grows one byte per body byte here.
    #[test]
    fn an_envelope_a_gap_below_a_bucket_takes_the_next_bucket() {
        assert_eq!(pad_len_for(0), Some(0));
        assert_eq!(pad_len_for(23), Some(23));
        assert_eq!(pad_len_for(24), None);
        assert_eq!(pad_len_for(25), Some(24));
        assert_eq!(pad_len_for(256), Some(255));
        assert_eq!(pad_len_for(257), None);
        assert_eq!(pad_len_for(258), Some(256));
        assert_eq!(pad_len_for(65_537), Some(65_535));
        assert_eq!(pad_len_for(65_538), None);
        assert_eq!(pad_len_for(65_539), None);
        assert_eq!(pad_len_for(65_540), Some(65_536));

        let dest = pid(0x11);
        let l0_of = |len: usize, device: Option<[u8; 32]>| {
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
            (unpadded_len(&wire), wire.len())
        };
        for (bucket, gap, next) in [
            (256usize, 24usize, 1024usize),
            (1024, 24, 4096),
            (1024, 257, 4096),
        ] {
            for device in [None, Some([0x22; 32])] {
                // Find the body length whose unpadded envelope is `gap` below `bucket`.
                let len = (0..1200)
                    .find(|&len| l0_of(len, device).0 == bucket - gap)
                    .unwrap_or_else(|| panic!("no body length gives L0 = {}", bucket - gap));
                assert_eq!(
                    l0_of(len, device).1,
                    next,
                    "L0 = {bucket} - {gap}: unreachable"
                );
                assert_eq!(l0_of(len - 1, device).1, bucket, "one byte less: reachable");
                if gap == 24 {
                    assert_eq!(l0_of(len + 1, device).1, bucket, "one byte more: reachable");
                }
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
