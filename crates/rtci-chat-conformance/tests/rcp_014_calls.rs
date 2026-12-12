//! RCP-014 §10 "Calls": the decisions `rtci-chat-app`'s core takes for a call between
//! multi-device accounts (which devices a caller's signals go to, which answer wins, what a
//! decline does, what `answeredElsewhere` does to a device, when the account is busy) and the
//! three signals that keep an account's devices in step.
//!
//! These are the functions the core calls. The end-to-end behaviour on the real relay (a
//! contact calling a two-device account) is in `rcp_014_app.rs`.

use std::time::{Duration, Instant};

use rtci_chat_app::CallEnd;
use rtci_chat_app::call::{
    AnswerOutcome, CallSignal, CallState, ElsewhereDecision, EndOutcome, Legs, OfferDecision,
    SIBLING_CALL_STALE, SiblingCalls, admits, on_answered_elsewhere, on_offer,
};
use rtci_chat_clause::clause;
use serde_json::{Value, json};

const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const D3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const PEER: &str = "abababababababababababababababababababababababababababababababab";

fn legs(devices: &[&'static str]) -> Legs<&'static str> {
    let mut l = Legs::default();
    l.offer_to(devices.to_vec());
    l
}

// ── Signals ─────────────────────────────────────────────────────────────────────────────

#[clause("RCP-014-MUST-079")]
#[test]
fn the_three_signals_have_their_members_and_cross_accounts_only_as_the_spec_says() {
    let answered = CallSignal::AnsweredElsewhere {
        call_id: "ab".into(),
        device_id: D2.into(),
    };
    let started = CallSignal::StartedElsewhere {
        call_id: "ab".into(),
        device_id: D1.into(),
        peer_id: PEER.into(),
    };
    let ended = CallSignal::EndedElsewhere {
        call_id: "ab".into(),
    };
    assert_eq!(
        serde_json::from_str::<Value>(&answered.to_json()).unwrap(),
        json!({"action": "answeredElsewhere", "callId": "ab", "deviceId": D2})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&started.to_json()).unwrap(),
        json!({"action": "startedElsewhere", "callId": "ab", "deviceId": D1, "peerId": PEER})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&ended.to_json()).unwrap(),
        json!({"action": "endedElsewhere", "callId": "ab"})
    );
    for s in [&answered, &started, &ended] {
        assert_eq!(CallSignal::parse(s.to_json().as_bytes()).as_ref(), Some(s));
        assert!(s.is_elsewhere());
    }
    // Without its identifiers a signal is malformed and ignored.
    for bad in [
        r#"{"action":"answeredElsewhere","callId":"ab"}"#,
        r#"{"action":"answeredElsewhere","callId":"ab","deviceId":"12"}"#,
        r#"{"action":"startedElsewhere","callId":"ab","deviceId":"1111111111111111111111111111111111111111111111111111111111111111"}"#,
    ] {
        assert_eq!(CallSignal::parse(bad.as_bytes()), None, "{bad}");
    }

    // MUST-079: `startedElsewhere` and `endedElsewhere` only from the account's own devices;
    // `answeredElsewhere` from a sibling or from the caller; the call itself only from
    // another account.
    assert!(admits(true, &started) && !admits(false, &started));
    assert!(admits(true, &ended) && !admits(false, &ended));
    assert!(admits(true, &answered) && admits(false, &answered));
    let hangup = CallSignal::Hangup {
        call_id: "ab".into(),
    };
    assert!(admits(false, &hangup) && !admits(true, &hangup));
}

// ── The caller (items 1, 2, 2a, 5) ─────────────────────────────────────────────────────

#[clause("RCP-014-MUST-075", "RCP-014-SHOULD-008")]
#[test]
fn until_an_answer_the_callers_signals_go_to_every_device_offered_to() {
    let l = legs(&[D1, D2, D3]);
    assert_eq!(l.offered(), &[D1, D2, D3]);
    // The offer, the early `ice`, a `hangup` (also the 60-second timeout's): every device.
    assert_eq!(l.targets(), vec![D1, D2, D3]);
    assert_eq!(l.answered(), None);
}

#[clause("RCP-014-MUST-076")]
#[test]
fn the_first_answer_wins_and_the_others_are_told() {
    let mut l = legs(&[D1, D2, D3]);
    assert_eq!(
        l.on_answer(&D2),
        AnswerOutcome::Won {
            others: vec![D1, D3]
        }
    );
    assert_eq!(l.answered(), Some(&D2));
    // The call goes on with that device alone.
    assert_eq!(l.targets(), vec![D2]);
    assert!(l.is_answerer(&D2) && !l.is_answerer(&D1));
    // Later answers are ignored, and so is one from a device the offer did not go to.
    assert_eq!(l.on_answer(&D1), AnswerOutcome::Ignore);
    assert_eq!(l.on_answer(&D2), AnswerOutcome::Ignore);
    let mut l = legs(&[D1]);
    assert_eq!(l.on_answer(&D3), AnswerOutcome::Ignore);
    assert_eq!(l.answered(), None);
}

#[clause("RCP-014-MUST-113")]
#[test]
fn a_decline_before_an_answer_ends_the_call_and_stops_the_others() {
    let l = legs(&[D1, D2, D3]);
    assert_eq!(
        l.on_end(&D1),
        EndOutcome::End {
            others: vec![D2, D3]
        }
    );
    // From a device the offer did not go to: not this call's.
    let l = legs(&[D1, D2]);
    assert_eq!(l.on_end(&D3), EndOutcome::Ignore);
}

#[clause("RCP-014-MUST-113")]
#[test]
fn after_an_answer_only_the_answering_devices_end_counts() {
    let mut l = legs(&[D1, D2, D3]);
    let _ = l.on_answer(&D2);
    assert_eq!(l.on_end(&D1), EndOutcome::Ignore);
    assert_eq!(l.on_end(&D3), EndOutcome::Ignore);
    assert_eq!(l.on_end(&D2), EndOutcome::End { others: vec![] });
}

// ── The callee's devices (items 3, 4) ───────────────────────────────────────────────────

#[clause("RCP-014-MUST-077")]
#[test]
fn answered_elsewhere_stops_a_ringing_device_and_ends_a_late_answer() {
    assert_eq!(
        on_answered_elsewhere(&CallState::Incoming, true, D2, D1),
        ElsewhereDecision::StopRinging
    );
    for state in [CallState::Connecting, CallState::Active] {
        assert_eq!(
            on_answered_elsewhere(&state, true, D2, D1),
            ElsewhereDecision::EndConnection
        );
    }
    // Naming this device: it is the one that took the call.
    assert_eq!(
        on_answered_elsewhere(&CallState::Active, true, D1, D1),
        ElsewhereDecision::Ignore
    );
    assert_eq!(
        on_answered_elsewhere(&CallState::Incoming, true, &D1.to_uppercase(), D1),
        ElsewhereDecision::Ignore
    );
    // A call this device placed is not one it was called for.
    assert_eq!(
        on_answered_elsewhere(&CallState::Outgoing, false, D2, D1),
        ElsewhereDecision::Ignore
    );
    // Recorded as answered on that device, not as missed.
    let end = CallEnd::AnsweredElsewhere {
        device_id: D2.into(),
    };
    assert_ne!(end, CallEnd::NoAnswer);
}

#[clause("RCP-014-MUST-114")]
#[test]
fn an_offer_for_a_call_answered_elsewhere_is_neither_rung_for_nor_rejected() {
    let mut s = SiblingCalls::default();
    let now = Instant::now();
    // The sibling's `answeredElsewhere` came first: the account is busy with that call...
    s.hold(D2, "ab", None, now);
    s.settle("ab");
    assert!(s.busy(now, |_| false));
    assert!(s.is_settled("ab"));
    // ...and its offer, arriving now, is the same call: ignored, not answered with `reject`.
    let known = s.is_settled("ab");
    assert_eq!(
        on_offer(known, s.busy(now, |_| false)),
        OfferDecision::Duplicate
    );
    // Another call's offer while the sibling holds this one is busy (MUST-078).
    assert_eq!(
        on_offer(s.is_settled("cd"), s.busy(now, |_| false)),
        OfferDecision::Busy
    );
    // The memory stays bounded and keeps the newest.
    for i in 0..200 {
        s.settle(&format!("c{i}"));
    }
    assert!(s.is_settled("c199"));
    assert!(!s.is_settled("ab"));
}

#[clause("RCP-014-MUST-078")]
#[test]
fn busy_is_per_account_until_the_sibling_says_its_call_ended() {
    let mut s = SiblingCalls::default();
    let now = Instant::now();
    assert!(!s.busy(now, |_| false));
    assert!(s.hold(D2, "ab", Some(PEER.into()), now), "a new call");
    assert!(!s.hold(D2, "ab", None, now), "the same call again");
    assert!(s.busy(now, |_| false));
    let (device, call, held) = s.held().next().unwrap();
    assert_eq!((device, call), (D2, "ab"));
    assert_eq!(held.peer_id.as_deref(), Some(PEER), "the peer is kept");
    // Another sibling's `endedElsewhere` for that call id is not this sibling's.
    assert_eq!(s.end(D3, "ab"), None);
    assert!(s.busy(now, |_| false));
    assert!(s.end(D2, "ab").is_some());
    assert!(!s.busy(now, |_| false));
}

#[clause("RCP-014-SHOULD-007")]
#[test]
fn a_siblings_call_stops_counting_after_two_minutes_without_word_unless_connected() {
    assert_eq!(SIBLING_CALL_STALE, Duration::from_secs(120));
    let mut s = SiblingCalls::default();
    let t0 = Instant::now();
    s.hold(D2, "ab", None, t0);
    let later = t0 + SIBLING_CALL_STALE + Duration::from_secs(1);
    // With a verified connection to the sibling it is heard from: still busy.
    assert!(s.busy(later, |d| d == D2));
    assert!(s.expire(later, |d| d == D2).is_empty());
    // Heard from in between: still busy.
    s.heard_from(D2, t0 + Duration::from_secs(90));
    assert!(s.busy(later, |_| false));
    // Nothing for two minutes and no connection: no longer counted, and forgotten.
    let much_later = t0 + Duration::from_secs(90) + SIBLING_CALL_STALE;
    assert!(!s.busy(much_later, |_| false));
    let gone = s.expire(much_later, |_| false);
    assert_eq!(gone.len(), 1);
    assert_eq!((gone[0].0.as_str(), gone[0].1.as_str()), (D2, "ab"));
    assert!(s.held().next().is_none());
}
