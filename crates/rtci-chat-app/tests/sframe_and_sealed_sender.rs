//! End-to-end integration tests for M2 PR B:
//! 1. RCP-016 Hybrid-PQ Sealed Sender + Hardened Mailbox offline roundtrip across full shutdown
//!    and SQLCipher restart.
//! 2. RCP-013 3-peer MLS + SFrame group call admission, SFrame media forwarding through opt-in
//!    `--sfu` / `RELAY_SFU=1`, active-speaker detection, automatic MLS epoch rotation, and
//!    immediate SFU eviction on member removal.

mod support;

use std::time::Duration;

use rtci_chat_app::{AppEvent, DeliveryState, GroupCallState};
use support::{
    config, init_tracing, paired_pair, registered, start, start_relay_with_envs, unique_dir,
    wait_for,
};

#[tokio::test]
async fn offline_sealed_sender_roundtrip_while_bob_is_shut_down() {
    init_tracing();
    let relay = start_relay_with_envs(&[("SIGNALING_ONLY", "0")]).await;
    let dir = unique_dir("sealed-e2e");

    // 1. Pair Alice and Bob over the relay-profile server and wait for verified 1:1 E2EE path.
    let ((alice, mut alice_rx), (bob, _bob_rx)) = paired_pair(&relay, &dir, |_, _| {}).await;
    let alice_pid = alice.peer_id().to_owned();
    let bob_pid = bob.peer_id().to_owned();

    // 2. Wait for automatic RCP-016 DeliveryKeyBundle + MailboxKey + DeliveryAuthToken exchange
    //    inside the verified 1:1 E2EE session (persisted in SQLCipher kv settings, schema v8).
    let bundle_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let a_has = alice.has_sealed_bundle(&bob_pid).await.unwrap();
        let b_has = bob.has_sealed_bundle(&alice_pid).await.unwrap();
        if a_has && b_has {
            break;
        }
        assert!(
            tokio::time::Instant::now() < bundle_deadline,
            "timed out waiting for automatic RCP-016 bundle exchange (a={a_has}, b={b_has})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Completely shut down Bob so he is offline when Alice sends her message.
    bob.shutdown().await;
    // Allow Alice to observe Bob's disconnect / channel closure.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 4. Alice sends a message while Bob is completely shut down.
    let sent = alice
        .send_message(&bob_pid, "hello offline bob via sealed mailbox", None)
        .await
        .expect("alice send_message while bob offline");

    // Wait for unauthenticated POST /v1/mailbox/{blinded_id} -> 202 Accepted -> DeliveryState::Sent.
    wait_for(
        &mut alice_rx,
        "alice sealed mailbox delivery accepted",
        15,
        |ev| {
            matches!(
                ev,
                AppEvent::MessageState {
                    peer_id,
                    id,
                    state: DeliveryState::Sent,
                } if peer_id == &bob_pid && *id == sent.id
            )
        },
    )
    .await;

    // 5. Shut down Alice too so Bob CANNOT possibly receive the message over direct WebRTC —
    //    it MUST come exclusively from the hardened RCP-016 sealed mailbox!
    alice.shutdown().await;

    // 6. Restart Bob from SQLCipher, reconnect to the relay, fetch from blinded mailbox,
    //    unseal with persisted DeliveryKeyPair, verify Alice's SenderCertificate, decrypt inner
    //    Double Ratchet envelope, persist, and ACK.
    let (bob2, mut bob2_rx) = start(config(&dir, &relay, "bob")).await;
    registered(&mut bob2_rx).await;

    let msg_ev = wait_for(
        &mut bob2_rx,
        "bob receives sealed offline message after restart",
        15,
        |ev| {
            matches!(
                ev,
                AppEvent::Message(m)
                    if m.peer_id == alice_pid && m.text == "hello offline bob via sealed mailbox"
            )
        },
    )
    .await;
    assert!(matches!(msg_ev, AppEvent::Message(_)));

    // Allow two-phase POST /v1/mailbox/{blinded_id}/ack to complete, then poll again and verify
    // the mailbox is empty (no duplicate delivery).
    tokio::time::sleep(Duration::from_millis(400)).await;
    bob2.poll_sealed_mailbox().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let history = bob2.messages(&alice_pid).await.unwrap();
    let matches: Vec<_> = history
        .iter()
        .filter(|m| m.text == "hello offline bob via sealed mailbox")
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "message must be delivered exactly once and cleared by mailbox ACK"
    );

    bob2.shutdown().await;
}

#[tokio::test]
async fn three_peer_mls_sframe_group_call_admission_rotation_and_eviction() {
    init_tracing();
    let relay = start_relay_with_envs(&[("SIGNALING_ONLY", "0"), ("RELAY_SFU", "1")]).await;
    let dir = unique_dir("sframe-sfu-e2e");

    let (alice, mut alice_rx) = start(config(&dir, &relay, "alice")).await;
    let (bob, mut bob_rx) = start(config(&dir, &relay, "bob")).await;
    let (carol, mut carol_rx) = start(config(&dir, &relay, "carol")).await;

    registered(&mut alice_rx).await;
    registered(&mut bob_rx).await;
    registered(&mut carol_rx).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let alice_pid = alice.peer_id().to_owned();
    let bob_pid = bob.peer_id().to_owned();
    let carol_pid = carol.peer_id().to_owned();

    // 1. Form 3-member MLS group (Alice, Bob, Carol).
    let group = alice
        .create_group("Calls Team", &[bob_pid.clone(), carol_pid.clone()])
        .await
        .expect("alice create_group");
    let gid = group.group_id.clone();
    assert_eq!(group.epoch, 1);

    wait_for(
        &mut bob_rx,
        "bob joins MLS group",
        10,
        |ev| matches!(ev, AppEvent::GroupCreated(g) if g.group_id == gid),
    )
    .await;
    wait_for(
        &mut carol_rx,
        "carol joins MLS group",
        10,
        |ev| matches!(ev, AppEvent::GroupCreated(g) if g.group_id == gid),
    )
    .await;

    // 2. Alice starts an SFrame + SFU group call; Bob and Carol join via RoomAdmissionToken.
    let call_a = alice
        .start_group_call(&gid, true)
        .await
        .expect("alice start_group_call");
    let call_id = call_a.call_id.clone();
    assert_eq!(call_a.epoch, 1);

    wait_for(&mut alice_rx, "alice sfu active", 10, |ev| {
        matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.state == GroupCallState::Active)
    })
    .await;

    let call_b = bob
        .join_group_call(&gid, &call_id, true)
        .await
        .expect("bob join_group_call");
    assert_eq!(call_b.room_id, call_a.room_id);
    wait_for(&mut bob_rx, "bob sfu active", 10, |ev| {
        matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.state == GroupCallState::Active)
    })
    .await;

    let call_c = carol
        .join_group_call(&gid, &call_id, true)
        .await
        .expect("carol join_group_call");
    assert_eq!(call_c.room_id, call_a.room_id);
    wait_for(&mut carol_rx, "carol sfu active", 10, |ev| {
        matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.state == GroupCallState::Active)
    })
    .await;

    // 3. Alice sends an SFrame-encrypted audio frame with RFC 6464 audio level through the SFU.
    alice
        .send_group_call_frame(&call_id, false, b"epoch-1-opus-frame".to_vec())
        .await
        .expect("alice send_group_call_frame");

    wait_for(&mut bob_rx, "bob sees alice as active speaker", 10, |ev| {
        matches!(ev, AppEvent::GroupCallSpeaker { call_id: cid, peer_id } if cid == &call_id && peer_id == &alice_pid)
    })
    .await;
    wait_for(&mut carol_rx, "carol sees alice as active speaker", 10, |ev| {
        matches!(ev, AppEvent::GroupCallSpeaker { call_id: cid, peer_id } if cid == &call_id && peer_id == &alice_pid)
    })
    .await;

    let (bob_ep1, bob_dec1, bob_rej1) = bob.group_call_stats(&call_id).await.unwrap().unwrap();
    assert_eq!(bob_ep1, 1);
    assert!(bob_dec1 >= 1, "Bob must decrypt Alice's SFrame frame");
    assert_eq!(bob_rej1, 0);

    // 4. PCS key rotation (MLS self-update epoch 1 -> 2): SFrame cipher rotates automatically!
    let rotated = alice
        .rotate_group_keys(&gid)
        .await
        .expect("alice rotate_group_keys");
    assert_eq!(rotated.epoch, 2);

    wait_for(
        &mut alice_rx,
        "alice group call rotates to epoch 2",
        10,
        |ev| matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.epoch == 2),
    )
    .await;
    wait_for(
        &mut bob_rx,
        "bob group call rotates to epoch 2",
        10,
        |ev| matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.epoch == 2),
    )
    .await;

    // 5. Alice removes Carol (epoch 2 -> 3): SFrame advances + retires prior epochs AND SFU
    //    immediately evicts Carol!
    let after_rm = alice
        .remove_group_member(&gid, &carol_pid)
        .await
        .expect("alice remove carol");
    assert_eq!(after_rm.epoch, 3);

    wait_for(
        &mut bob_rx,
        "bob group call advances to epoch 3",
        10,
        |ev| matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.epoch == 3),
    )
    .await;
    wait_for(&mut carol_rx, "carol evicted from group call", 10, |ev| {
        matches!(ev, AppEvent::GroupCall(c) if c.call_id == call_id && c.state == GroupCallState::Ended)
    })
    .await;

    // Post-removal epoch-3 frame from Alice still decrypts cleanly at Bob!
    alice
        .send_group_call_frame(&call_id, false, b"epoch-3-post-removal-frame".to_vec())
        .await
        .expect("alice send post-removal frame");
    let dec_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (ep, dec, rej) = bob.group_call_stats(&call_id).await.unwrap().unwrap();
        if ep == 3 && dec > bob_dec1 {
            assert_eq!(rej, 0);
            break;
        }
        assert!(
            tokio::time::Instant::now() < dec_deadline,
            "Bob did not decrypt post-removal epoch-3 SFrame frame (ep={ep}, dec={dec})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    alice.leave_group_call(&call_id).await.unwrap();
    bob.leave_group_call(&call_id).await.unwrap();
    alice.shutdown().await;
    bob.shutdown().await;
    carol.shutdown().await;
}
