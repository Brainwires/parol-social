//! RCP-014 conformance: linking a device (§6), the sans-I/O state machines of
//! `rtci_chat_core::device::link` (phase 4b).
//!
//! Both roles run here in one process: the new device ([`NewDeviceLink`]) and the
//! link-capable device ([`Linker`]); the test carries every `link` frame and every envelope
//! between them. The end-to-end flow on the real relay, with a contact, is in
//! `rcp_014_app.rs`.

use rtci_chat_clause::clause;
use rtci_chat_core::bootstrap::{NonceTracker, generate_qr_payload_with_ratchet};
use rtci_chat_core::device::{
    DeviceEngine, Granted, LinkError, LinkOutput, LinkSas, Linker, LinkerState, LinkerTimeout,
    NewDeviceLink, NewDeviceState, OwnDevice,
};
use rtci_chat_core::envelope::{EnvelopeReceipt, decrypt_for_key, encrypt_for_key};
use rtci_chat_core::session::{SessionKey, SessionManager};
use rtci_chat_crypto::IdentityKeyPair;
use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair, device_id};
use rtci_chat_crypto::link::LinkSeed;
use rtci_chat_crypto::pqxdh::PqPolicy;
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::device::{
    AccountKeySecret, DeviceEntry, DeviceLinkGrant, DeviceLinkMessage, DeviceList, LinkCodeError,
    LinkHandshake, LinkPayload, LinkSasConfirm, StateKind, decode_link_code, encode_link_code,
};
use rtci_chat_protocol::message::MessageType;

const NOW: u64 = 1_796_342_400;
const NOW_MS: u64 = NOW * 1000;
const MIN_MS: u64 = 60 * 1000;
const CHANNEL_BINDING: u8 = 0x14;
const DEVICE_LINK: u8 = MessageType::DeviceLink as u8;
const CONTACTS: &[u8] = &[0x80];
const SETTINGS: &[u8] = &[0xa0];

fn sends(outputs: Vec<LinkOutput>) -> Vec<Vec<u8>> {
    outputs
        .into_iter()
        .filter_map(|o| match o {
            LinkOutput::Send(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn shown_sas(outputs: &[LinkOutput]) -> Option<LinkSas> {
    outputs.iter().find_map(|o| match o {
        LinkOutput::ShowSas(s) => Some(s.clone()),
        _ => None,
    })
}

/// One link attempt between an account's first device (the linker) and a new device, with
/// each side's replay window.
struct Run {
    own: OwnDevice,
    list: DeviceList,
    new: NewDeviceLink,
    linker: Linker,
    init: Vec<u8>,
    nonces_new: NonceTracker,
    nonces_linker: NonceTracker,
}

/// The new device shows its code and the linker takes it.
fn scanned() -> Run {
    let (own, list) = OwnDevice::create_account(NOW, Some("one".into())).unwrap();
    let new = NewDeviceLink::start(None, 0x01, PqPolicy::Required, NOW, NOW_MS).unwrap();
    let code = new.code().unwrap();
    let (linker, init) = Linker::scan(&code, &own, &list, NOW, NOW_MS).unwrap();
    Run {
        own,
        list,
        new,
        linker,
        init,
        nonces_new: NonceTracker::default(),
        nonces_linker: NonceTracker::default(),
    }
}

impl Run {
    /// LINK_INIT and LINK_RESP: both sides at SAS_PENDING. Returns the LINK_RESP and both
    /// SAS.
    fn reach_sas(&mut self) -> (Vec<u8>, LinkSas, LinkSas) {
        let out = self
            .new
            .on_message(&self.init, &mut self.nonces_new, NOW, NOW_MS)
            .unwrap();
        let sas_new = shown_sas(&out).expect("the new device shows the SAS");
        let resp = sends(out).remove(0);
        let out = self
            .linker
            .on_message(&resp, &mut self.nonces_linker, NOW, NOW_MS)
            .unwrap();
        let sas_linker = shown_sas(&out).expect("the linker shows the SAS");
        (resp, sas_new, sas_linker)
    }

    /// Both users confirm (reaching SAS_PENDING first unless a test already did); returns
    /// the new device's HandshakeInit.
    fn confirmed(&mut self) -> Vec<u8> {
        if self.new.state() == NewDeviceState::Showing {
            self.reach_sas();
        }
        let mut from_new = sends(self.new.confirm_sas(NOW, NOW_MS).unwrap());
        let from_linker = sends(self.linker.confirm_sas(NOW_MS).unwrap());
        assert_eq!(from_new.len(), 1, "the new device's LINK_SAS_CONFIRM");
        assert!(
            self.linker
                .on_message(&from_new.remove(0), &mut self.nonces_linker, NOW, NOW_MS)
                .unwrap()
                .is_empty()
        );
        let mut init = sends(
            self.new
                .on_message(&from_linker[0], &mut self.nonces_new, NOW, NOW_MS)
                .unwrap(),
        );
        assert_eq!(self.linker.state(), LinkerState::Confirmed);
        assert_eq!(self.new.state(), NewDeviceState::Opening);
        init.remove(0)
    }

    /// The own-device session (MUST-112): each side's session manager holds it.
    fn session(&mut self) -> (SessionManager, SessionManager, SessionKey, SessionKey) {
        let init = self.confirmed();
        let (lkey, lratchet, response) = self
            .linker
            .on_handshake_init(&mut self.own, &init, NOW, NOW_MS)
            .unwrap();
        let out = self
            .new
            .on_message(&response, &mut self.nonces_new, NOW, NOW_MS)
            .unwrap();
        let (nkey, nratchet) = out
            .into_iter()
            .find_map(|o| match o {
                LinkOutput::Session { key, ratchet } => Some((key, ratchet)),
                _ => None,
            })
            .expect("the new device's session");
        let linker_sessions = SessionManager::new();
        linker_sessions.add_session_keyed(lkey, lratchet);
        let new_sessions = SessionManager::new();
        new_sessions.add_session_keyed(nkey, *nratchet);
        (new_sessions, linker_sessions, nkey, lkey)
    }

    /// Up to the grant: the session, the new device's binding read by the linker.
    fn bound(&mut self) -> (SessionManager, SessionManager, SessionKey, SessionKey) {
        let (ns, ls, nkey, lkey) = self.session();
        let (binding, _) = encrypt_for_key(&ns, &nkey, CHANNEL_BINDING, b"binding", NOW, None)
            .expect("the new device's first message");
        match decrypt_for_key(&ls, &lkey, &binding, NOW).unwrap() {
            EnvelopeReceipt::Decrypted { envelope, .. } => {
                assert_eq!(envelope.msg_type, CHANNEL_BINDING)
            }
            _ => panic!("the binding decrypts under the linker's session"),
        }
        self.linker.binding_verified();
        (ns, ls, nkey, lkey)
    }

    /// The linker's grant as DEVICE_LINK bodies, with the list issued by its engine.
    fn grant(&mut self, link_capable: bool) -> (Vec<Vec<u8>>, DeviceList) {
        let cert = self.linker.certify(&self.own, NOW).unwrap();
        let entry = self.linker.entry(Some("two".into()), link_capable, NOW);
        let list = self
            .list
            .adding(self.own.account_key().unwrap(), NOW, entry)
            .unwrap();
        let bodies = self
            .linker
            .grant(&self.own, cert, &list, CONTACTS, SETTINGS, None, NOW_MS)
            .unwrap();
        (bodies, list)
    }
}

fn feed_grant(new: &mut NewDeviceLink, bodies: &[Vec<u8>]) -> Result<Option<Granted>, LinkError> {
    let mut last = None;
    for body in bodies {
        last = new.on_link_message(DeviceLinkMessage::from_cbor(body).unwrap())?;
    }
    Ok(last)
}

// The whole exchange: code, LINK_INIT, LINK_RESP, the SAS shown alike on both screens, both
// confirmations, the own-device session opened by the new device on the linker's certified
// bundle, the binding in it, the grant and the state, and `Done`.
#[clause(
    "RCP-014-MUST-002",
    "RCP-014-MUST-027",
    "RCP-014-MUST-033",
    "RCP-014-MUST-038",
    "RCP-014-MUST-039",
    "RCP-014-MUST-041",
    "RCP-014-MUST-043",
    "RCP-014-MUST-044",
    "RCP-014-MUST-111",
    "RCP-014-MUST-112"
)]
#[test]
fn a_link_exchange_runs_from_the_code_to_the_grant() {
    let mut run = scanned();
    // MUST-002 / MUST-027: every attempt makes a new device key and link secret.
    let other = NewDeviceLink::start(None, 0x01, PqPolicy::Required, NOW, NOW_MS).unwrap();
    assert_ne!(other.device_public(), run.new.device_public());
    let a = decode_link_code(&run.new.code().unwrap()).unwrap();
    let b = decode_link_code(&other.code().unwrap()).unwrap();
    assert_ne!(a.ls.0, b.ls.0);
    assert_eq!(a.dk, run.new.device_public());
    assert_eq!(
        run.linker.provisional_peer_id(),
        PeerId::from_public_key(&run.new.device_public())
    );

    let (resp, sas_new, sas_linker) = run.reach_sas();
    // MUST-038: the same digits and emoji on both screens.
    assert_eq!(sas_new, sas_linker);
    assert_eq!(sas_new.digits.len(), 6);
    let resp = LinkHandshake::from_cbor(&resp).unwrap();
    assert!(resp.bundle.cert.is_none(), "N has no certificate yet");
    assert_eq!(run.new.account(), Some(run.own.peer_id()));

    let (ns, ls, nkey, lkey) = run.bound();
    // MUST-112: the session is keyed by the devices the SAS authenticated.
    assert_eq!(
        nkey,
        SessionKey::device(run.own.peer_id(), run.own.device_id())
    );
    assert_eq!(
        lkey,
        SessionKey::device(run.own.peer_id(), device_id(&run.new.device_public()))
    );

    let (bodies, list) = run.grant(false);
    // MUST-041: Grant first, then the state; MUST-043: contacts and settings, no history.
    let kinds: Vec<_> = bodies
        .iter()
        .map(|b| DeviceLinkMessage::from_cbor(b).unwrap())
        .collect();
    assert!(matches!(&kinds[0], DeviceLinkMessage::Grant(g) if g.chunks == 2 && g.ak.is_none()));
    assert!(matches!(
        &kinds[1],
        DeviceLinkMessage::State {
            seq: 0,
            kind: StateKind::Contacts,
            ..
        }
    ));
    assert!(matches!(
        &kinds[2],
        DeviceLinkMessage::State {
            seq: 1,
            kind: StateKind::Settings,
            ..
        }
    ));
    // MUST-111: N publishes post-quantum pre-keys and its entry says so.
    assert!(list.entry(&device_id(&run.new.device_public())).unwrap().pq);

    // The bodies travel in the session.
    let mut delivered = Vec::new();
    for body in &bodies {
        let (env, _) = encrypt_for_key(&ls, &lkey, DEVICE_LINK, body, NOW, None).unwrap();
        match decrypt_for_key(&ns, &nkey, &env, NOW).unwrap() {
            EnvelopeReceipt::Decrypted { envelope, .. } => delivered.push(envelope.plaintext),
            _ => panic!("a grant body did not decrypt"),
        }
    }
    let granted = feed_grant(&mut run.new, &delivered)
        .unwrap()
        .expect("the grant is complete");
    assert_eq!(run.new.state(), NewDeviceState::Linked);
    assert_eq!(granted.own.peer_id(), run.own.peer_id());
    assert_eq!(granted.own.device_id(), device_id(&run.new.device_public()));
    assert!(!granted.own.is_link_capable());
    assert_eq!(granted.list, list);
    assert_eq!(granted.contacts, CONTACTS);
    assert_eq!(granted.settings, SETTINGS);
    assert!(granted.history.is_none());
    // The new device is a device of the account now.
    let engine = DeviceEngine::new(granted.own, granted.list).unwrap();
    assert_eq!(engine.own_list().unwrap().devices.len(), 2);

    // §6.6: Done, and the linker is done.
    let done = DeviceLinkMessage::from_cbor(&run.new.done_message().unwrap()).unwrap();
    let DeviceLinkMessage::Done { device_id: d } = done else {
        panic!("not a Done")
    };
    run.linker.on_done(&d).unwrap();
    assert_eq!(run.linker.state(), LinkerState::Done);
}

// MUST-042: the account secret crosses exactly to a device the user made link-capable, and
// the device holds it then.
#[clause("RCP-014-MUST-042", "RCP-014-MUST-003")]
#[test]
fn the_account_key_goes_only_to_a_link_capable_device() {
    let mut run = scanned();
    run.bound();
    let (bodies, _) = run.grant(true);
    let DeviceLinkMessage::Grant(grant) = DeviceLinkMessage::from_cbor(&bodies[0]).unwrap() else {
        panic!("not a Grant")
    };
    assert_eq!(
        grant
            .ak
            .as_ref()
            .map(|k| k.to_identity().public_key_bytes()),
        Some(run.own.account_public())
    );
    let granted = feed_grant(&mut run.new, &bodies).unwrap().unwrap();
    assert!(granted.own.is_link_capable());
    assert_eq!(granted.own.account_public(), run.own.account_public());
}

// MUST-028 / MUST-097: a contact code is not a link code; MUST-029: a code more than 30
// minutes from now either way is refused; MUST-046 / MUST-015: only a link-capable device
// with room on its list links.
#[clause(
    "RCP-014-MUST-028",
    "RCP-014-MUST-029",
    "RCP-014-MUST-046",
    "RCP-014-MUST-097"
)]
#[test]
fn a_code_is_refused_when_it_is_not_a_fresh_link_code_or_the_linker_cannot_link() {
    let (own, list) = OwnDevice::create_account(NOW, None).unwrap();
    let contact = IdentityKeyPair::generate();
    let qr = generate_qr_payload_with_ratchet(&contact.public_key_bytes(), None).unwrap();
    assert!(matches!(
        Linker::scan(&qr.text, &own, &list, NOW, NOW_MS),
        Err(LinkError::Code(LinkCodeError::MissingPrefix))
    ));
    let made = NewDeviceLink::start(None, 0x01, PqPolicy::Required, NOW, NOW_MS).unwrap();
    let code = made.code().unwrap();
    for now in [NOW + 31 * 60 + 300, NOW - 31 * 60 - 300] {
        assert!(matches!(
            Linker::scan(&code, &own, &list, now, now * 1000),
            Err(LinkError::Code(LinkCodeError::Expired))
        ));
    }
    // Within the 30 minutes it is taken.
    assert!(Linker::scan(&code, &own, &list, NOW + 25 * 60, NOW_MS).is_ok());

    // A device without the account key.
    let ak = own.account_key_copy().unwrap();
    let dk = DeviceKeyPair::generate();
    let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), NOW);
    let plain = OwnDevice::from_grant(dk, cert, None).unwrap();
    assert!(matches!(
        Linker::scan(&code, &plain, &list, NOW, NOW_MS),
        Err(LinkError::NotLinkCapable)
    ));
    // An account of 8 devices.
    let mut full = list.clone();
    for i in 0..7 {
        let d = DeviceKeyPair::from_secret_bytes(&[i + 10; 32]);
        full = full
            .adding(
                &ak,
                NOW,
                DeviceEntry::new(d.public_key_bytes(), None, NOW, false),
            )
            .unwrap();
    }
    assert_eq!(full.devices.len(), 8);
    assert!(matches!(
        Linker::scan(&code, &own, &full, NOW, NOW_MS),
        Err(LinkError::ListFull)
    ));
    // A code naming this very device, or a device already on the list (a device key is
    // never used twice, MUST-002), is refused.
    let code_for = |dk: [u8; 32]| {
        encode_link_code(&LinkPayload::new(dk, LinkSeed::generate(), None, NOW, 0x01)).unwrap()
    };
    let own_dk = own.device_key().public_key_bytes();
    assert!(matches!(
        Linker::scan(&code_for(own_dk), &own, &list, NOW, NOW_MS),
        Err(LinkError::OwnCode)
    ));
    let listed = DeviceKeyPair::from_secret_bytes(&[10; 32]).public_key_bytes();
    let two = list
        .adding(&ak, NOW, DeviceEntry::new(listed, None, NOW, false))
        .unwrap();
    assert!(matches!(
        Linker::scan(&code_for(listed), &own, &two, NOW, NOW_MS),
        Err(LinkError::AlreadyListed)
    ));
}

// MUST-034: a proof that does not verify aborts the attempt and erases the secrets; the
// code no longer works (MUST-027).
#[clause("RCP-014-MUST-034", "RCP-014-MUST-027")]
#[test]
fn a_forged_proof_aborts_the_attempt() {
    let mut run = scanned();
    let mut init = LinkHandshake::from_cbor(&run.init).unwrap();
    init.proof[0] ^= 1;
    let forged = init.to_cbor().unwrap();
    assert_eq!(
        run.new
            .on_message(&forged, &mut run.nonces_new, NOW, NOW_MS)
            .err(),
        Some(LinkError::ProofFailed)
    );
    assert_eq!(run.new.state(), NewDeviceState::Aborted);
    assert!(run.new.code().is_err(), "the code is gone with the attempt");
    // The nonce of a LINK_INIT whose proof failed is not recorded (security review L-10):
    // the proof is checked first, so a corrupted copy delivered ahead of the genuine frame
    // does not make the genuine one a replay.
    assert!(
        run.nonces_new.check_and_record(&init.nonce, NOW),
        "the forged frame's nonce was not recorded"
    );

    // And on the linker's side, a LINK_RESP whose proof fails.
    let mut run = scanned();
    let out = run
        .new
        .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
        .unwrap();
    let mut resp = LinkHandshake::from_cbor(&sends(out)[0]).unwrap();
    resp.proof[31] ^= 0x80;
    assert_eq!(
        run.linker
            .on_message(
                &resp.to_cbor().unwrap(),
                &mut run.nonces_linker,
                NOW,
                NOW_MS
            )
            .err(),
        Some(LinkError::ProofFailed)
    );
    assert_eq!(run.linker.state(), LinkerState::Aborted);
}

// MUST-035: the LINK_RESP's device key is the one in the code, and one LINK_RESP per code;
// MUST-098: the new device takes one authenticating LINK_INIT per code.
#[clause("RCP-014-MUST-035", "RCP-014-MUST-098")]
#[test]
fn one_answer_per_code_from_the_device_in_the_code() {
    let mut run = scanned();
    let out = run
        .new
        .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
        .unwrap();
    let resp = sends(out).remove(0);
    let mut other = LinkHandshake::from_cbor(&resp).unwrap();
    other.dk = DeviceKeyPair::generate().public_key_bytes();
    let mut fresh = scanned();
    // A LINK_RESP naming another device key: refused, the attempt ends.
    let out = fresh
        .new
        .on_message(&fresh.init, &mut fresh.nonces_new, NOW, NOW_MS)
        .unwrap();
    let mut wrong = LinkHandshake::from_cbor(&sends(out)[0]).unwrap();
    wrong.dk = other.dk;
    assert_eq!(
        fresh
            .linker
            .on_message(
                &wrong.to_cbor().unwrap(),
                &mut fresh.nonces_linker,
                NOW,
                NOW_MS
            )
            .err(),
        Some(LinkError::WrongDevice)
    );
    assert_eq!(fresh.linker.state(), LinkerState::Aborted);

    // The right one is taken once; a second is refused and changes nothing.
    run.linker
        .on_message(&resp, &mut run.nonces_linker, NOW, NOW_MS)
        .unwrap();
    assert_eq!(
        run.linker
            .on_message(&resp, &mut run.nonces_linker, NOW, NOW_MS)
            .err(),
        Some(LinkError::AlreadyAnswered)
    );
    assert_eq!(run.linker.state(), LinkerState::SasPending);
    // The new device's code is spent: no new code, and a second LINK_INIT is not taken.
    assert!(run.new.code().is_err());
    assert_eq!(
        run.new
            .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
            .err(),
        Some(LinkError::WrongState)
    );
}

// MUST-036: a nonce seen in the last 60 minutes is refused. The proof is checked before the
// nonce is recorded (security review L-10), so an accepted LINK_INIT spends its nonce in the
// device's tracker, and the same frame shown to another attempt fails on its proof (it was
// made for another link secret) before the nonce is even looked at; a replay to the attempt
// that accepted it is refused by its state (MUST-098: one authenticating LINK_INIT per code).
#[clause("RCP-014-MUST-036", "RCP-014-MUST-098")]
#[test]
fn a_replayed_link_handshake_is_refused() {
    let mut run = scanned();
    run.new
        .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
        .unwrap();
    let init = LinkHandshake::from_cbor(&run.init).unwrap();
    assert!(
        !run.nonces_new.check_and_record(&init.nonce, NOW),
        "the accepted frame's nonce is spent"
    );
    assert_eq!(
        run.new
            .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
            .err(),
        Some(LinkError::WrongState)
    );
    // The same LINK_INIT shown to another attempt of the same device's window.
    let mut again = NewDeviceLink::start(None, 0x01, PqPolicy::Required, NOW, NOW_MS).unwrap();
    assert_eq!(
        again
            .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
            .err(),
        Some(LinkError::ProofFailed)
    );
    assert_eq!(again.state(), NewDeviceState::Aborted);
}

// MUST-039: a SAS confirmation that does not verify aborts; MUST-040: so does the user's
// report of a mismatch, erasing everything.
#[clause("RCP-014-MUST-039", "RCP-014-MUST-040")]
#[test]
fn a_bad_sas_confirmation_or_a_reported_mismatch_aborts() {
    let mut run = scanned();
    run.reach_sas();
    let mut confirm = sends(run.new.confirm_sas(NOW, NOW_MS).unwrap()).remove(0);
    let mut c = LinkSasConfirm::from_cbor(&confirm).unwrap();
    c.sas_mac[0] ^= 1;
    confirm = c.to_cbor().unwrap();
    assert_eq!(
        run.linker
            .on_message(&confirm, &mut run.nonces_linker, NOW, NOW_MS)
            .err(),
        Some(LinkError::SasMismatch)
    );
    assert_eq!(run.linker.state(), LinkerState::Aborted);

    let mut run = scanned();
    run.reach_sas();
    run.new.reject_sas();
    assert_eq!(run.new.state(), NewDeviceState::Aborted);
    assert!(run.new.confirm_sas(NOW, NOW_MS).is_err());
    run.linker.reject_sas();
    assert_eq!(run.linker.state(), LinkerState::Aborted);
}

// MUST-112: the linker takes a HandshakeInit only after both confirmations and only from the
// device in the code, and grants nothing before the new device's binding has verified in
// that session.
#[clause("RCP-014-MUST-112")]
#[test]
fn the_grant_waits_for_the_confirmed_session_and_its_binding() {
    let mut run = scanned();
    let init = run.confirmed();
    // Not before both confirmations: a fresh attempt at SAS_PENDING refuses the same init.
    let mut early = scanned();
    early.reach_sas();
    assert_eq!(
        early
            .linker
            .on_handshake_init(&mut early.own, &init, NOW, NOW_MS)
            .err(),
        Some(LinkError::WrongState)
    );
    // Not from another device: an init made by another key against the linker's bundle.
    let stranger = DeviceKeyPair::generate();
    let bundle = rtci_chat_protocol::device::LinkBundle::from(&run.own.bundle())
        .certified_kind()
        .unwrap();
    let (_, foreign) = rtci_chat_core::device::initiate_with_key(
        &stranger,
        SessionKey::device(run.own.peer_id(), run.own.device_id()),
        &bundle,
        &run.own.account_public(),
        PqPolicy::Required,
        None,
        NOW,
    )
    .unwrap();
    let mut other = scanned();
    other.confirmed();
    assert_eq!(
        other
            .linker
            .on_handshake_init(&mut other.own, &foreign, NOW, NOW_MS)
            .err(),
        Some(LinkError::WrongDevice)
    );
    assert_eq!(other.linker.state(), LinkerState::Aborted);

    // The session opens; until the binding verified, no certificate and no grant.
    let (lkey, _, _) = run
        .linker
        .on_handshake_init(&mut run.own, &init, NOW, NOW_MS)
        .unwrap();
    assert_eq!(run.linker.session_key(), Some(lkey));
    assert!(!run.linker.ready_to_grant());
    assert_eq!(
        run.linker.certify(&run.own, NOW).err(),
        Some(LinkError::WrongState)
    );
    let cert = DeviceCertificate::sign(
        run.own.account_key().unwrap(),
        &run.new.device_public(),
        NOW,
    );
    assert_eq!(
        run.linker
            .grant(&run.own, cert, &run.list, CONTACTS, SETTINGS, None, NOW_MS)
            .err(),
        Some(LinkError::WrongState)
    );
    run.linker.binding_verified();
    assert!(run.linker.ready_to_grant());
}

// MUST-044: the new device refuses a grant whose certificate is not for its key, is for
// another account than the one the exchange showed, whose list does not name it, whose
// `ak` disagrees with its entry, or whose state lacks the contacts or settings; any failure
// discards everything.
#[clause("RCP-014-MUST-044", "RCP-014-MUST-042", "RCP-014-MUST-043")]
#[test]
fn the_new_device_refuses_a_grant_that_does_not_verify() {
    let at_grant = || {
        let mut run = scanned();
        run.bound();
        run
    };
    let bad = |run: &mut Run, grant: DeviceLinkGrant, states: &[(StateKind, &[u8])]| {
        let mut bodies = vec![DeviceLinkMessage::Grant(grant).to_cbor().unwrap()];
        for (seq, (kind, data)) in states.iter().enumerate() {
            bodies.push(
                DeviceLinkMessage::State {
                    seq: seq as u64,
                    kind: *kind,
                    data: data.to_vec(),
                }
                .to_cbor()
                .unwrap(),
            );
        }
        let result = feed_grant(&mut run.new, &bodies);
        assert!(
            matches!(result, Err(LinkError::Grant(_))),
            "refused: {:?}",
            result.err()
        );
        assert_eq!(run.new.state(), NewDeviceState::Aborted);
    };
    let both: &[(StateKind, &[u8])] = &[
        (StateKind::Contacts, CONTACTS),
        (StateKind::Settings, SETTINGS),
    ];

    // A certificate for another device key.
    let mut run = at_grant();
    let ak = run.own.account_key_copy().unwrap();
    let other_dk = DeviceKeyPair::generate().public_key_bytes();
    let entry = DeviceEntry::new(run.new.device_public(), None, NOW, false);
    let list = run.list.adding(&ak, NOW, entry.clone()).unwrap();
    let grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&ak, &other_dk, NOW),
        list: list.clone(),
        ak: None,
        chunks: 2,
    };
    bad(&mut run, grant, both);

    // Another account (a valid grant of an account the exchange did not show).
    let mut run = at_grant();
    let (stranger, slist) = OwnDevice::create_account(NOW, None).unwrap();
    let sak = stranger.account_key_copy().unwrap();
    let slist = slist
        .adding(
            &sak,
            NOW,
            DeviceEntry::new(run.new.device_public(), None, NOW, false),
        )
        .unwrap();
    let grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&sak, &run.new.device_public(), NOW),
        list: slist,
        ak: None,
        chunks: 2,
    };
    bad(&mut run, grant, both);

    // A list that does not name the new device.
    let mut run = at_grant();
    let grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&ak_of(&run), &run.new.device_public(), NOW),
        list: run.list.clone(),
        ak: None,
        chunks: 2,
    };
    bad(&mut run, grant, both);

    // The account key with an entry that is not link-capable.
    let mut run = at_grant();
    let ak = ak_of(&run);
    let list = run
        .list
        .adding(
            &ak,
            NOW,
            DeviceEntry::new(run.new.device_public(), None, NOW, false),
        )
        .unwrap();
    let grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&ak, &run.new.device_public(), NOW),
        list,
        ak: Some(AccountKeySecret(*ak.secret_bytes())),
        chunks: 2,
    };
    bad(&mut run, grant, both);

    // A state without the settings.
    let mut run = at_grant();
    let ak = ak_of(&run);
    let list = run
        .list
        .adding(
            &ak,
            NOW,
            DeviceEntry::new(run.new.device_public(), None, NOW, false),
        )
        .unwrap();
    let grant = DeviceLinkGrant {
        cert: DeviceCertificate::sign(&ak, &run.new.device_public(), NOW),
        list,
        ak: None,
        chunks: 1,
    };
    bad(&mut run, grant, &[(StateKind::Contacts, CONTACTS)]);
}

fn ak_of(run: &Run) -> IdentityKeyPair {
    run.own.account_key_copy().unwrap()
}

// MUST-037: no SAS_PENDING within 5 minutes of the scan ends the attempt; MUST-040: 10
// minutes in SAS_PENDING do; MUST-045: 10 minutes after the grant without `Done` the linker
// finishes and says so.
#[clause("RCP-014-MUST-037", "RCP-014-MUST-040", "RCP-014-MUST-045")]
#[test]
fn the_link_timeouts_end_the_attempt() {
    let mut run = scanned();
    assert_eq!(run.linker.check_timeout(NOW_MS + 4 * MIN_MS), Ok(None));
    assert_eq!(
        run.linker.check_timeout(NOW_MS + 5 * MIN_MS + 1),
        Err(LinkError::Timeout)
    );
    assert_eq!(run.linker.state(), LinkerState::Aborted);
    // A LINK_RESP after the 5 minutes is refused too.
    let mut run = scanned();
    let out = run
        .new
        .on_message(&run.init, &mut run.nonces_new, NOW, NOW_MS)
        .unwrap();
    let resp = sends(out).remove(0);
    assert_eq!(
        run.linker
            .on_message(&resp, &mut run.nonces_linker, NOW, NOW_MS + 6 * MIN_MS)
            .err(),
        Some(LinkError::Timeout)
    );

    let mut run = scanned();
    run.reach_sas();
    assert_eq!(
        run.new.check_timeout(NOW_MS + 10 * MIN_MS + 1),
        Err(LinkError::Timeout)
    );
    assert_eq!(run.new.state(), NewDeviceState::Aborted);

    let mut run = scanned();
    run.bound();
    run.grant(false);
    assert_eq!(run.linker.state(), LinkerState::Granting);
    assert_eq!(run.linker.check_timeout(NOW_MS + 9 * MIN_MS), Ok(None));
    assert_eq!(
        run.linker.check_timeout(NOW_MS + 10 * MIN_MS + 1),
        Ok(Some(LinkerTimeout::DoneMissing))
    );
    assert_eq!(run.linker.state(), LinkerState::Done);
}
