//! Signed pre-key rotation (RCP-002 §6.4, §11.9) on a RCP-014 device's own pre-keys
//! (`rtci_chat_core::device::OwnDevice`), and the pairing bundle's pre-keys (RCP-003, whose
//! bundle is made for one pairing and erased with it).
//!
//! A *generation* is an SPK and the last-resort PQ pre-key signed with it (RCP-002-MUST-050).
//! The device rotates it once a period ([`SPK_ROTATION_SECS`], SHOULD-005), keeps the one
//! before for one more period and answers a handshake against it (SHOULD-002, SHOULD-006,
//! MUST-012, MUST-057), deletes a generation two periods old with its PQSPK (MUST-031,
//! MUST-062), and refills its one-time PQ pre-keys with fresh ones (MUST-062). The rotation
//! state is in the stored pre-keys (`OwnDeviceRecord.prekeys`) and survives a restart.

use rtci_chat_clause::clause;
use rtci_chat_core::bootstrap::pairing::{
    HandshakeInit, Pairing, PairingError, PairingOptions, PairingState, Role,
    SECRET_SHARED_TIMEOUT_MS,
};
use rtci_chat_core::device::handshake::initiate;
use rtci_chat_core::device::{
    OwnDevice, SPK_ROTATION_MAX_SECS, SPK_ROTATION_SECS, complete, respond,
};
use rtci_chat_core::session::SessionKey;
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::SessionKind;
use rtci_chat_crypto::pqxdh::{DevicePreKeyBundleKind, PqPolicy, PqPreKeyRef};

const T0: u64 = 1_800_000_000;
const P: u64 = SPK_ROTATION_SECS;

fn key_of(own: &OwnDevice) -> SessionKey {
    SessionKey::device(own.peer_id(), own.device_id())
}

/// `a` opens a session on `bundle`, a bundle `b` published (now or earlier); `b` answers
/// with whatever pre-keys it still holds. `Ok` with both sides' sessions when `b` accepted.
fn handshake(
    a: &OwnDevice,
    b: &mut OwnDevice,
    bundle: &DevicePreKeyBundleKind,
    policy: PqPolicy,
    now: u64,
) -> Result<(SessionKind, HandshakeInit), String> {
    let (pending, init) = initiate(a, key_of(b), bundle, &b.account_public(), policy, None, now)
        .map_err(|e| format!("initiate: {e}"))?;
    let parsed = HandshakeInit::from_cbor(&init).expect("the init parses");
    let (b_session, resp) =
        respond(b, key_of(a), &init, now).map_err(|e| format!("respond: {e}"))?;
    let (key, a_session) = complete(pending, &resp).map_err(|e| format!("complete: {e}"))?;
    assert_eq!(key, key_of(b));
    assert_eq!(
        a_session.kind(),
        b_session.kind(),
        "both sides agree on the kind"
    );
    Ok((b_session.kind(), parsed))
}

/// `bundle` without its one-time pre-keys, classical and PQ, so that the initiator uses the
/// generation's signed pre-keys alone: X3DH without DH4, and the encapsulation to the
/// last-resort PQ pre-key (the one-time keys are signed one by one, so the bundle still
/// verifies). Without the classical ones too, a bundle whose first one-time pre-key an
/// earlier handshake used would be refused for that key, not tested for the PQSPK.
fn last_resort_only(bundle: &DevicePreKeyBundleKind) -> DevicePreKeyBundleKind {
    match bundle.clone() {
        DevicePreKeyBundleKind::PostQuantum(mut b) => {
            b.pq.pqopks.clear();
            b.one_time_prekeys.clear();
            DevicePreKeyBundleKind::PostQuantum(b)
        }
        DevicePreKeyBundleKind::Classical(mut b) => {
            b.one_time_prekeys.clear();
            DevicePreKeyBundleKind::Classical(b)
        }
    }
}

fn spk_id(bundle: &DevicePreKeyBundleKind) -> u32 {
    match bundle {
        DevicePreKeyBundleKind::PostQuantum(b) => b.signed_prekey_id,
        DevicePreKeyBundleKind::Classical(b) => b.signed_prekey_id,
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn devices() -> (OwnDevice, OwnDevice) {
    let (a, _) = OwnDevice::create_account(T0, None).unwrap();
    let (mut b, _) = OwnDevice::create_account(T0, None).unwrap();
    // The first check stamps the generation's age; nothing rotates.
    assert!(b.rotate_signed_prekeys(T0, P).unwrap());
    (a, b)
}

// The SPK and the PQSPK rotate together once a period (7 days, within SHOULD-005's 7 to 30),
// and not before; the generation before is answered for one more period, by its SPK and by
// its last-resort PQ pre-key as well as with a one-time PQ pre-key (SHOULD-002, SHOULD-006,
// MUST-012, MUST-057), and the session is post-quantum.
#[clause(
    "RCP-002-SHOULD-005",
    "RCP-002-SHOULD-006",
    "RCP-002-SHOULD-002",
    "RCP-002-MUST-012",
    "RCP-002-MUST-057"
)]
#[test]
fn the_signed_prekeys_rotate_each_period_and_the_previous_generation_still_answers() {
    const { assert!(P >= 7 * 24 * 3600 && P <= 30 * 24 * 3600) };
    const { assert!(SPK_ROTATION_MAX_SECS == 30 * 24 * 3600) };
    let (a, mut b) = devices();
    let old = b.bundle();
    let old_pqspk = b.pq_signed_prekey().unwrap().id;
    assert!(
        !b.rotate_signed_prekeys(T0 + P - 1, P).unwrap(),
        "not due yet"
    );
    assert_eq!(spk_id(&b.bundle()), spk_id(&old));

    assert!(
        b.rotate_signed_prekeys(T0 + P, P).unwrap(),
        "due after one period"
    );
    let new = b.bundle();
    assert_ne!(spk_id(&new), spk_id(&old), "a new SPK");
    assert_ne!(
        b.pq_signed_prekey().unwrap().id,
        old_pqspk,
        "a new PQSPK with it"
    );
    assert_eq!(b.previous_signed_prekey_id(), Some(spk_id(&old)));
    let DevicePreKeyBundleKind::PostQuantum(new_pq) = &new else {
        panic!("the new generation is post-quantum (MUST-050)");
    };
    new_pq
        .verify(&b.account_public())
        .expect("signed by the device key");

    // An initiator that fetched the bundle before the rotation: answered, with the one-time
    // PQ pre-key, and with the old generation's last-resort PQ pre-key.
    let (s, init) = handshake(&a, &mut b, &old, PqPolicy::Required, T0 + P + 60).unwrap();
    assert_eq!(s, SessionKind::PostQuantum);
    assert!(matches!(
        init.pq().unwrap(),
        Some((_, PqPreKeyRef::OneTime(_), _))
    ));
    let (s, init) = handshake(
        &a,
        &mut b,
        &last_resort_only(&old),
        PqPolicy::Required,
        T0 + P + 60,
    )
    .unwrap();
    assert_eq!(s, SessionKind::PostQuantum);
    assert!(
        matches!(init.pq().unwrap(), Some((_, PqPreKeyRef::LastResort(id), _)) if id == old_pqspk),
        "the previous period's PQSPK (MUST-057)"
    );
    // And the current bundle, of course.
    handshake(
        &a,
        &mut b,
        &last_resort_only(&new),
        PqPolicy::Required,
        T0 + P + 60,
    )
    .unwrap();
    // The one-time pre-keys are not part of a generation: the handshakes above used the
    // first ones `new` names, so the bundle is taken again, as an initiator would.
    let now = b.bundle();
    assert_eq!(spk_id(&now), spk_id(&new));
    handshake(&a, &mut b, &now, PqPolicy::Required, T0 + P + 60).unwrap();
}

// A generation two periods old is deleted, its PQSPK with it (MUST-031, MUST-062): a
// handshake that names it is refused, and the stored pre-keys no longer hold its secrets. A
// device that was off for longer than two periods keeps nothing of the old generation.
#[clause(
    "RCP-002-MUST-031",
    "RCP-002-MUST-062",
    "RCP-002-MUST-012",
    "RCP-002-MUST-057"
)]
#[test]
fn a_generation_two_periods_old_is_deleted_with_its_pq_prekey() {
    let (a, mut b) = devices();
    let gen0 = b.bundle();
    let gen0_seed = *b.pq_signed_prekey().unwrap().secret.seed();
    assert!(contains(&b.to_stored().unwrap().prekeys, &gen0_seed));

    b.rotate_signed_prekeys(T0 + P, P).unwrap();
    let gen1 = b.bundle();
    // Still previous: kept, stored, answered.
    let stored = b.to_stored().unwrap();
    assert!(contains(&stored.prekeys, &gen0_seed));

    b.rotate_signed_prekeys(T0 + 2 * P, P).unwrap();
    assert_eq!(b.previous_signed_prekey_id(), Some(spk_id(&gen1)));
    let err = handshake(&a, &mut b, &gen0, PqPolicy::Required, T0 + 2 * P).expect_err("refused");
    assert!(err.contains("unknown signed pre-key"), "{err}");
    let err = handshake(
        &a,
        &mut b,
        &last_resort_only(&gen0),
        PqPolicy::Required,
        T0 + 2 * P,
    )
    .expect_err("refused");
    assert!(err.contains("unknown signed pre-key"), "{err}");
    let stored = b.to_stored().unwrap();
    assert!(
        !contains(&stored.prekeys, &gen0_seed),
        "the PQSPK's seed is gone"
    );
    assert_eq!(
        b.previous_signed_prekey_id(),
        Some(spk_id(&gen1)),
        "the SPK went with it"
    );
    handshake(&a, &mut b, &gen1, PqPolicy::Required, T0 + 2 * P).unwrap();

    // Off for three periods: the rotation at the next start leaves no generation two
    // periods old, the one that was current included.
    let (_, mut c) = devices();
    let stale = c.bundle();
    let stale_seed = *c.pq_signed_prekey().unwrap().secret.seed();
    c.rotate_signed_prekeys(T0 + 3 * P, P).unwrap();
    assert_eq!(c.previous_signed_prekey_id(), None);
    assert!(handshake(&a, &mut c, &stale, PqPolicy::Required, T0 + 3 * P).is_err());
    assert!(!contains(&c.to_stored().unwrap().prekeys, &stale_seed));
}

// The rotation state is part of the stored pre-keys: after a restart the previous generation
// still answers, the age of the current one is kept (no early rotation), and the deletion
// happens on schedule.
#[clause("RCP-002-SHOULD-006", "RCP-002-MUST-031")]
#[test]
fn rotation_state_survives_a_restart() {
    let (a, mut b) = devices();
    let gen0 = b.bundle();
    b.rotate_signed_prekeys(T0 + P, P).unwrap();
    let gen1 = b.bundle();
    let secret = b.account_key().unwrap().secret_bytes();
    let mut restored = OwnDevice::restore(&b.to_stored().unwrap(), Some(&secret)).unwrap();
    assert_eq!(spk_id(&restored.bundle()), spk_id(&gen1));
    assert_eq!(restored.previous_signed_prekey_id(), Some(spk_id(&gen0)));
    assert!(!restored.rotate_signed_prekeys(T0 + 2 * P - 1, P).unwrap());
    handshake(&a, &mut restored, &gen0, PqPolicy::Required, T0 + 2 * P - 1).unwrap();
    assert!(restored.rotate_signed_prekeys(T0 + 2 * P, P).unwrap());
    assert!(handshake(&a, &mut restored, &gen0, PqPolicy::Required, T0 + 2 * P).is_err());
}

// One-time PQ pre-keys are used once and replaced by fresh ones (`ML-KEM.KeyGen`, new ids):
// a used one is refused when named again, and the pool is full after the next check.
#[clause("RCP-002-MUST-062", "RCP-002-MUST-057")]
#[test]
fn one_time_pq_prekeys_are_used_once_and_replenished() {
    let (a, mut b) = devices();
    let bundle = b.bundle();
    let DevicePreKeyBundleKind::PostQuantum(before) = &bundle else {
        panic!("post-quantum");
    };
    let full = before.pq.pqopks.len();
    let (_, init) = handshake(&a, &mut b, &bundle, PqPolicy::Required, T0).unwrap();
    let Some((_, PqPreKeyRef::OneTime(used), _)) = init.pq().unwrap() else {
        panic!("a one-time PQ pre-key was in the bundle");
    };
    let used_opk = init
        .x3dh_header()
        .unwrap()
        .one_time_prekey_id
        .expect("a classical one-time pre-key was in the bundle");
    // A bundle that offers only the used keys (an initiator takes one of those offered at
    // random, security review I-5, so the bundle as published might name a fresh one): the
    // used classical key is refused ...
    let mut used_only = bundle.clone();
    if let DevicePreKeyBundleKind::PostQuantum(b) = &mut used_only {
        b.one_time_prekeys.retain(|o| o.id == used_opk);
        b.pq.pqopks.retain(|o| o.id == used);
    }
    let err = handshake(&a, &mut b, &used_only, PqPolicy::Required, T0).expect_err("refused");
    assert!(err.contains("unknown one-time"), "{err}");
    // ... and so is the used PQOPK named alone (the classical one left out).
    let mut pq_only = used_only.clone();
    if let DevicePreKeyBundleKind::PostQuantum(b) = &mut pq_only {
        b.one_time_prekeys.clear();
    }
    let err = handshake(&a, &mut b, &pq_only, PqPolicy::Required, T0).expect_err("refused");
    assert!(err.contains("unknown one-time PQ pre-key"), "{err}");
    // Drain the pool, then the check refills it with new keys.
    let DevicePreKeyBundleKind::PostQuantum(now) = b.bundle() else {
        panic!("post-quantum");
    };
    for k in &now.pq.pqopks {
        assert!(b.take_pq_one_time_prekey(k.id).is_some());
    }
    b.rotate_signed_prekeys(T0 + 1, P).unwrap();
    let DevicePreKeyBundleKind::PostQuantum(after) = b.bundle() else {
        panic!("post-quantum");
    };
    assert_eq!(after.pq.pqopks.len(), full);
    assert!(after.pq.pqopks.iter().all(|k| k.id != used));
    assert!(
        after
            .pq
            .pqopks
            .iter()
            .all(|k| !now.pq.pqopks.iter().any(|o| o.key == k.key)),
        "no PQOPK is reused"
    );
    after.verify(&b.account_public()).unwrap();
}

// A device whose generation is classical (as a device of an earlier revision publishes)
// rotates to a post-quantum one; the classical generation is still answered for a period,
// by a classical init only (MUST-057, MUST-058), and the new one by PQXDH only.
#[clause("RCP-002-MUST-057", "RCP-002-MUST-058", "RCP-002-SHOULD-002")]
#[test]
fn a_classical_generation_rotates_to_a_post_quantum_one() {
    let (a, mut b) = devices();
    b.use_classical_prekeys_for_interop_tests(T0).unwrap();
    assert!(!b.publishes_post_quantum());
    let classical = b.bundle();
    assert!(matches!(classical, DevicePreKeyBundleKind::Classical(_)));
    b.rotate_signed_prekeys(T0 + P, P).unwrap();
    assert!(b.publishes_post_quantum());
    let (s, _) = handshake(&a, &mut b, &classical, PqPolicy::Allowed, T0 + P).unwrap();
    assert_eq!(s, SessionKind::Classical);
    let current = b.bundle();
    let (s, _) = handshake(&a, &mut b, &current, PqPolicy::Required, T0 + P).unwrap();
    assert_eq!(s, SessionKind::PostQuantum);
}

fn identities() -> (IdentityKeyPair, IdentityKeyPair) {
    (IdentityKeyPair::generate(), IdentityKeyPair::generate())
}

// The pairing bundle (RCP-003 §3.3) is a generation of its own: made for one pairing and
// erased when the pairing ends (it lives at most the pairing's
// timeouts, far less than a rotation period), whether it ended by timeout or by abort, so no
// pairing pre-key outlives its period (MUST-031, MUST-062).
#[clause("RCP-002-MUST-031", "RCP-002-MUST-062")]
#[test]
fn a_pairing_bundle_lives_for_its_pairing_only() {
    let (alice, bob) = identities();
    let mut bs = [7u8; 32];
    let (mut first, _) = Pairing::initiate_with_options(
        &alice,
        &mut bs,
        bob.public_key_bytes(),
        PairingOptions::sas(false),
        0,
    )
    .unwrap();
    let mut bs = [7u8; 32];
    let (mut second, _) = Pairing::initiate_with_options(
        &alice,
        &mut bs,
        bob.public_key_bytes(),
        PairingOptions::sas(false),
        0,
    )
    .unwrap();
    assert_eq!(first.role(), Role::Initiator);
    assert!(first.holds_prekeys() && second.holds_prekeys());
    const { assert!(SECRET_SHARED_TIMEOUT_MS / 1000 < P) };
    assert_eq!(
        first.check_timeout(SECRET_SHARED_TIMEOUT_MS),
        Err(PairingError::Timeout)
    );
    assert_eq!(first.state(), PairingState::Aborted);
    assert!(!first.holds_prekeys(), "erased at the timeout");
    second.abort();
    assert!(!second.holds_prekeys(), "erased at the abort");
}

// A HandshakeInit that names a one-time pre-key (classical and PQ) and then fails to verify
// spends nothing: the keys it named are still in the pools and the genuine init that names
// them succeeds afterwards (RCP-002 v0.13; security review M-4).
#[clause("RCP-002-MUST-063", "RCP-002-MUST-013", "RCP-002-MUST-057")]
#[test]
fn a_failing_init_does_not_spend_the_one_time_prekeys_it_names() {
    let (a, mut b) = devices();
    let bundle = b.bundle();
    let (pending, init) = initiate(
        &a,
        key_of(&b),
        &bundle,
        &b.account_public(),
        PqPolicy::Required,
        None,
        T0,
    )
    .unwrap();
    let parsed = HandshakeInit::from_cbor(&init).unwrap();
    let opk_id = parsed
        .x3dh_header()
        .unwrap()
        .one_time_prekey_id
        .expect("the init names a classical one-time pre-key");
    let Some((_, PqPreKeyRef::OneTime(pqopk_id), _)) = parsed.pq().unwrap() else {
        panic!("the init names a one-time PQ pre-key");
    };
    assert!(b.one_time_prekey(opk_id).is_some());
    assert!(b.pq_one_time_prekey(pqopk_id).is_some());

    // The same init with one ciphertext bit flipped: every lookup passes, the AEAD fails.
    let mut forged = HandshakeInit::from_cbor(&init).unwrap();
    forged.ciphertext[0] ^= 0x01;
    let err = match respond(&mut b, key_of(&a), &forged.to_cbor().unwrap(), T0) {
        Err(e) => e,
        Ok(_) => panic!("a forged init is refused"),
    };
    assert!(err.to_string().contains("does not verify"), "{err}");
    assert!(
        b.one_time_prekey(opk_id).is_some(),
        "the classical one-time pre-key is still there"
    );
    assert!(
        b.pq_one_time_prekey(pqopk_id).is_some(),
        "the one-time PQ pre-key is still there"
    );
    // Many such inits, the ids of the whole published pool: nothing is spent.
    for _ in 0..8 {
        let mut forged = HandshakeInit::from_cbor(&init).unwrap();
        forged.ciphertext[3] ^= 0x80;
        assert!(respond(&mut b, key_of(&a), &forged.to_cbor().unwrap(), T0).is_err());
    }
    assert!(b.one_time_prekey(opk_id).is_some());
    assert!(b.pq_one_time_prekey(pqopk_id).is_some());

    // The genuine init with the same ids succeeds, and only then are they spent.
    let (session, resp) = respond(&mut b, key_of(&a), &init, T0).unwrap();
    assert_eq!(session.kind(), SessionKind::PostQuantum);
    assert!(
        b.one_time_prekey(opk_id).is_none(),
        "spent by the handshake"
    );
    assert!(
        b.pq_one_time_prekey(pqopk_id).is_none(),
        "spent by the handshake"
    );
    let (_, a_session) = complete(pending, &resp).unwrap();
    assert_eq!(a_session.kind(), SessionKind::PostQuantum);
    // Replayed now, the genuine init names spent keys and is refused (MUST-013, MUST-057).
    assert!(respond(&mut b, key_of(&a), &init, T0).is_err());
}
