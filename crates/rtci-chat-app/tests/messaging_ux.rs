//! End-to-end integration tests for disappearing messages, emoji reactions, and replies
//! across two paired `rtci-chat-app` peers over a real relay and direct WebRTC data channel.

mod support;

use rtci_chat_app::{AppEvent, Direction};
use support::{paired_pair, start_relay, unique_dir, wait_for};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_reactions_and_disappearing_messages_roundtrip_and_expire() {
    support::init_tracing();
    let relay = start_relay().await;
    let dir = unique_dir("messaging-ux");
    let ((alice, mut alice_rx), (bob, mut bob_rx)) = paired_pair(&relay, &dir, |_, _| {}).await;
    let alice_id = alice.peer_id().to_owned();
    let bob_id = bob.peer_id().to_owned();

    // 1. Plain message from Alice -> Bob gets wire_id.
    let first = alice.send_text(&bob_id, "hello bob").await.unwrap();
    let first_wire_id = first.wire_id.clone().expect("sent message has wire_id");

    let ev = wait_for(&mut bob_rx, "Bob receives first message", 30, |e| {
        matches!(e, AppEvent::Message(m) if m.direction == Direction::Received && m.text == "hello bob")
    })
    .await;
    let AppEvent::Message(bob_first) = ev else {
        unreachable!()
    };
    assert_eq!(bob_first.wire_id.as_deref(), Some(first_wire_id.as_str()));
    assert_eq!(bob_first.reply_to_id, None);
    assert_eq!(bob_first.expires_at_ms, None);

    // 2. Bob replies to Alice's first message.
    let reply = bob
        .send_message(&alice_id, "replying to you!", Some(&first_wire_id))
        .await
        .unwrap();
    assert_eq!(reply.reply_to_id.as_deref(), Some(first_wire_id.as_str()));

    let ev = wait_for(&mut alice_rx, "Alice receives reply", 30, |e| {
        matches!(e, AppEvent::Message(m) if m.direction == Direction::Received && m.text == "replying to you!")
    })
    .await;
    let AppEvent::Message(alice_reply) = ev else {
        unreachable!()
    };
    assert_eq!(
        alice_reply.reply_to_id.as_deref(),
        Some(first_wire_id.as_str())
    );

    // 3. Emoji reactions: Bob adds "🔥" to Alice's first message, Alice receives it, then Bob removes it.
    bob.send_reaction(&alice_id, &first_wire_id, "🔥", false)
        .await
        .unwrap();
    wait_for(&mut alice_rx, "Alice receives add reaction", 30, |e| {
        matches!(
            e,
            AppEvent::ReactionUpdated {
                message_id,
                sender_peer_id,
                emoji,
                remove: false,
                ..
            } if message_id == &first_wire_id && sender_peer_id == &bob_id && emoji == "🔥"
        )
    })
    .await;
    let alice_reactions = alice.reactions(&bob_id).await.unwrap();
    assert_eq!(alice_reactions.len(), 1);
    assert_eq!(alice_reactions[0].emoji, "🔥");

    // Validation rejects oversized emoji (> 32 UTF-8 bytes).
    assert!(
        bob.send_reaction(&alice_id, &first_wire_id, &"🔥".repeat(10), false)
            .await
            .is_err()
    );

    bob.send_reaction(&alice_id, &first_wire_id, "🔥", true)
        .await
        .unwrap();
    wait_for(&mut alice_rx, "Alice receives remove reaction", 30, |e| {
        matches!(
            e,
            AppEvent::ReactionUpdated {
                message_id,
                emoji,
                remove: true,
                ..
            } if message_id == &first_wire_id && emoji == "🔥"
        )
    })
    .await;
    assert!(alice.reactions(&bob_id).await.unwrap().is_empty());

    // 4. Disappearing messages: Alice sets a 5-second timer, Bob receives EphemeralTimerChanged,
    //    Alice sends a disappearing message, both sides expire & purge it automatically!
    alice.set_ephemeral_timer(&bob_id, Some(5)).await.unwrap();
    wait_for(&mut bob_rx, "Bob receives timer update", 30, |e| {
        matches!(
            e,
            AppEvent::EphemeralTimerChanged {
                peer_id,
                expires_in_secs: Some(5)
            } if peer_id == &alice_id
        )
    })
    .await;
    let bob_snap = bob.snapshot().await.unwrap();
    assert_eq!(bob_snap.contacts[0].ephemeral_secs, Some(5));

    let secret = alice.send_text(&bob_id, "burn after 5s").await.unwrap();
    assert!(secret.expires_at_ms.is_some());

    let ev = wait_for(&mut bob_rx, "Bob receives disappearing message", 30, |e| {
        matches!(e, AppEvent::Message(m) if m.direction == Direction::Received && m.text == "burn after 5s")
    })
    .await;
    let AppEvent::Message(bob_secret) = ev else {
        unreachable!()
    };
    assert!(bob_secret.expires_at_ms.is_some());

    // Both Alice and Bob automatically purge the expired message after ~5s.
    wait_for(&mut alice_rx, "Alice expires secret message", 15, |e| {
        matches!(e, AppEvent::MessagesExpired { message_ids, .. } if message_ids.contains(&secret.id))
    })
    .await;
    wait_for(&mut bob_rx, "Bob expires secret message", 15, |e| {
        matches!(e, AppEvent::MessagesExpired { message_ids, .. } if message_ids.contains(&bob_secret.id))
    })
    .await;

    // Permanent earlier messages remain intact while the disappearing message is gone.
    let alice_msgs = alice.messages(&bob_id).await.unwrap();
    assert!(alice_msgs.iter().any(|m| m.text == "hello bob"));
    assert!(!alice_msgs.iter().any(|m| m.text == "burn after 5s"));

    let bob_msgs = bob.messages(&alice_id).await.unwrap();
    assert!(bob_msgs.iter().any(|m| m.text == "hello bob"));
    assert!(!bob_msgs.iter().any(|m| m.text == "burn after 5s"));

    alice.shutdown().await;
    bob.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
