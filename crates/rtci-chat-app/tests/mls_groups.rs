//! End-to-end integration test for RCP-012 MLS groups across 3 real peers (Alice, Bob, Carol)
//! over a local `rtci-chat-relay-server` running in relay profile (`SIGNALING_ONLY=0`).

mod support;

use std::time::Duration;

use rtci_chat_app::AppEvent;
use support::{
    config, init_tracing, registered, start, start_relay_with_envs, unique_dir, wait_for,
};

#[tokio::test]
async fn three_peers_mls_group_lifecycle_restart_removal_and_pcs_rotation() {
    init_tracing();
    let relay = start_relay_with_envs(&[("SIGNALING_ONLY", "0")]).await;
    let dir = unique_dir("mls-e2e");

    let (alice, mut alice_rx) = start(config(&dir, &relay, "alice")).await;
    let (bob, mut bob_rx) = start(config(&dir, &relay, "bob")).await;
    let (carol, mut carol_rx) = start(config(&dir, &relay, "carol")).await;

    registered(&mut alice_rx).await;
    registered(&mut bob_rx).await;
    registered(&mut carol_rx).await;

    // Allow background KeyPackage HTTP uploads triggered on Registered to complete.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let alice_pid = alice.peer_id().to_owned();
    let bob_pid = bob.peer_id().to_owned();
    let carol_pid = carol.peer_id().to_owned();

    // 1. Alice creates group "Team Alpha" with Bob.
    let group = alice
        .create_group("Team Alpha", std::slice::from_ref(&bob_pid))
        .await
        .expect("alice create_group with bob");
    let gid = group.group_id.clone();
    assert_eq!(group.name, "Team Alpha");
    assert_eq!(group.epoch, 1);
    assert_eq!(group.members.len(), 2);

    // Bob joins via Welcome and receives encrypted group name metadata.
    wait_for(
        &mut bob_rx,
        "bob GroupCreated",
        10,
        |ev| matches!(ev, AppEvent::GroupCreated(g) if g.group_id == gid),
    )
    .await;
    wait_for(
        &mut bob_rx,
        "bob encrypted group name",
        10,
        |ev| matches!(ev, AppEvent::GroupUpdated(g) if g.group_id == gid && g.name == "Team Alpha"),
    )
    .await;

    // 2. Exchange encrypted messages between Alice and Bob.
    alice
        .send_group_message(&gid, "hello bob")
        .await
        .expect("alice send_group_message");
    let ev = wait_for(
        &mut bob_rx,
        "bob receives hello bob",
        10,
        |ev| matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "hello bob"),
    )
    .await;
    if let AppEvent::GroupMessage(m) = ev {
        assert_eq!(m.sender_peer_id, alice_pid);
        assert_eq!(m.epoch, 1);
    }

    bob.send_group_message(&gid, "hi alice")
        .await
        .expect("bob send_group_message");
    wait_for(&mut alice_rx, "alice receives hi alice", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "hi alice" && m.sender_peer_id == bob_pid)
    })
    .await;

    // 3. Alice adds Carol -> epoch advances to 2, 3 members.
    let updated = alice
        .add_group_member(&gid, &carol_pid)
        .await
        .expect("alice add carol");
    assert_eq!(updated.epoch, 2);
    assert_eq!(updated.members.len(), 3);

    wait_for(&mut bob_rx, "bob sees epoch 2 with carol", 10, |ev| {
        matches!(ev, AppEvent::GroupUpdated(g) if g.group_id == gid && g.epoch == 2 && g.members.len() == 3)
    })
    .await;
    wait_for(&mut carol_rx, "carol joins group", 10, |ev| {
        matches!(ev, AppEvent::GroupCreated(g) if g.group_id == gid && g.epoch == 2 && g.members.len() == 3)
    })
    .await;
    // Let Carol's WS mls_subscribe land before sending.
    tokio::time::sleep(Duration::from_millis(100)).await;

    carol
        .send_group_message(&gid, "hello everyone")
        .await
        .expect("carol send_group_message");
    wait_for(&mut alice_rx, "alice receives carol", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "hello everyone" && m.sender_peer_id == carol_pid)
    })
    .await;
    wait_for(&mut bob_rx, "bob receives carol", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "hello everyone" && m.sender_peer_id == carol_pid)
    })
    .await;

    // 4. Restart Bob from SQLCipher and verify group state + messages persist and Bob decrypts new messages.
    bob.shutdown().await;
    let (bob, mut bob_rx) = start(config(&dir, &relay, "bob")).await;
    let restored_groups = bob.groups().await.expect("bob restored groups");
    assert_eq!(restored_groups.len(), 1);
    assert_eq!(restored_groups[0].group_id, gid);
    assert_eq!(restored_groups[0].name, "Team Alpha");
    assert_eq!(restored_groups[0].epoch, 2);
    assert_eq!(restored_groups[0].members.len(), 3);

    let restored_msgs = bob
        .group_messages(&gid)
        .await
        .expect("bob restored messages");
    let texts: Vec<&str> = restored_msgs.iter().map(|m| m.text.as_str()).collect();
    assert_eq!(texts, vec!["hello bob", "hi alice", "hello everyone"]);

    registered(&mut bob_rx).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    alice
        .send_group_message(&gid, "after bob restart")
        .await
        .expect("alice sends after bob restart");
    wait_for(&mut bob_rx, "restarted bob decrypts new message", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "after bob restart")
    })
    .await;

    // 5. Alice removes Carol -> epoch advances to 3; Carol cannot decrypt post-removal messages.
    let after_remove = alice
        .remove_group_member(&gid, &carol_pid)
        .await
        .expect("alice removes carol");
    assert_eq!(after_remove.epoch, 3);
    assert_eq!(after_remove.members.len(), 2);

    wait_for(&mut bob_rx, "bob sees epoch 3 after carol removed", 10, |ev| {
        matches!(ev, AppEvent::GroupUpdated(g) if g.group_id == gid && g.epoch == 3 && g.members.len() == 2)
    })
    .await;

    alice
        .send_group_message(&gid, "secret after carol removed")
        .await
        .expect("alice sends post-removal secret");
    wait_for(&mut bob_rx, "bob decrypts post-removal secret", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "secret after carol removed" && m.epoch == 3)
    })
    .await;

    // Drain Carol's events briefly and verify she NEVER decrypts the post-removal message.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, carol_rx.recv()).await {
        if let AppEvent::GroupMessage(m) = ev {
            assert_ne!(
                m.text, "secret after carol removed",
                "removed member Carol must never decrypt post-removal messages"
            );
        }
    }

    // 6. PCS key rotation via rotate_group_keys -> epoch advances to 4 on both Bob and Alice.
    let rotated = bob
        .rotate_group_keys(&gid)
        .await
        .expect("bob rotate_group_keys");
    assert_eq!(rotated.epoch, 4);

    wait_for(
        &mut alice_rx,
        "alice sees epoch 4 after rotation",
        10,
        |ev| matches!(ev, AppEvent::GroupUpdated(g) if g.group_id == gid && g.epoch == 4),
    )
    .await;

    bob.send_group_message(&gid, "post-pcs message")
        .await
        .expect("bob sends post-pcs message");
    wait_for(&mut alice_rx, "alice decrypts post-pcs message", 10, |ev| {
        matches!(ev, AppEvent::GroupMessage(m) if m.group_id == gid && m.text == "post-pcs message" && m.epoch == 4)
    })
    .await;

    alice.shutdown().await;
    bob.shutdown().await;
    carol.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
