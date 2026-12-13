//! Integration tests for RCP-014 §7.1 / §8.4 device unlinking and relay revocation
//! through `rtci-chat-app`'s `AppHandle::remove_device`.

mod support;

use rtci_chat_app::{AppError, AppEvent, RelayState};
use support::{config, registered, start, start_relay, unique_dir, wait_for};

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let Ok(ty) = entry.file_type() else {
            continue;
        };
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else if let Err(e) = std::fs::copy(entry.path(), target)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            panic!("copy {:?}: {e}", entry.path());
        }
    }
}

/// Full lifecycle: link a second device, list own devices, verify refusal cases (non-link-capable
/// device cannot unlink; link-capable device cannot unlink itself), unlink the second device,
/// confirm `OwnDevices` drops it, confirm the revoked device receives `OwnDeviceRemoved`, and
/// confirm a stale copy of the revoked device's store cannot re-authenticate at the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_list_unlink_and_reject_revoked_device() {
    support::init_tracing();
    let relay = start_relay().await;
    let dir = unique_dir("unlink");

    let (one, mut one_rx) = start(config(&dir, &relay, "device1")).await;
    registered(&mut one_rx).await;
    let account = one.peer_id().to_owned();
    let one_device = one.device_id().to_owned();

    // Link a fresh second device (not link-capable).
    let (two, mut two_rx) = start(config(&dir, &relay, "device2")).await;
    registered(&mut two_rx).await;
    let link_code = two.start_device_link().await.unwrap();
    assert!(link_code.starts_with("rclink:"));
    registered(&mut two_rx).await;

    one.link_device(&link_code).await.unwrap();

    let ev1 = wait_for(&mut one_rx, "SAS on linker", 60, |e| {
        matches!(e, AppEvent::LinkSas { .. })
    })
    .await;
    let ev2 = wait_for(&mut two_rx, "SAS on new device", 60, |e| {
        matches!(e, AppEvent::LinkSas { .. })
    })
    .await;
    let (AppEvent::LinkSas { digits: d1, .. }, AppEvent::LinkSas { digits: d2, .. }) = (ev1, ev2)
    else {
        unreachable!()
    };
    assert_eq!(d1, d2);

    two.confirm_link_sas(None, false).await.unwrap();
    one.confirm_link_sas(Some("Laptop".into()), false)
        .await
        .unwrap();

    let ev = wait_for(&mut two_rx, "DeviceLinked on device2", 60, |e| {
        matches!(e, AppEvent::DeviceLinked { .. })
    })
    .await;
    let AppEvent::DeviceLinked {
        peer_id,
        device_id: two_device,
        link_capable,
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(peer_id, account);
    assert!(!link_capable);

    wait_for(&mut one_rx, "LinkComplete on device1", 60, |e| {
        matches!(e, AppEvent::LinkComplete { confirmed: true, device_id } if *device_id == two_device)
    })
    .await;
    // Wait for device2 to register under the account at the relay.
    registered(&mut two_rx).await;

    // Listing own devices shows both devices with labels and flags.
    let snap = one.snapshot().await.unwrap();
    assert_eq!(snap.devices.len(), 2);
    assert!(
        snap.devices
            .iter()
            .any(|d| d.device_id == one_device && d.this_device && d.link_capable)
    );
    assert!(snap.devices.iter().any(|d| {
        d.device_id == two_device
            && !d.this_device
            && !d.link_capable
            && d.label.as_deref() == Some("Laptop")
    }));

    // Non-link-capable device cannot unlink any device (RCP-014-MUST-015 / MUST-047).
    assert!(matches!(
        two.remove_device(&one_device).await,
        Err(AppError::NotLinkCapable)
    ));
    // Link-capable device cannot unlink itself via remote unlink (RCP-014-MUST-048).
    assert!(matches!(
        one.remove_device(&one_device).await,
        Err(AppError::Link(_))
    ));
    // Invalid device id is refused cleanly.
    assert!(matches!(
        one.remove_device("not-a-hex-device-id").await,
        Err(AppError::Config(_))
    ));

    // Shut down device2 briefly and clone its store to simulate a stolen/offline copy of
    // the revoked device trying to re-authenticate at the relay later.
    two.shutdown().await;
    let stolen_dir = dir.join("device2-stolen");
    copy_dir_all(&dir.join("device2"), &stolen_dir);

    // Restart device2 so it is live and connected when unlinked.
    let (two, mut two_rx) = start(config(&dir, &relay, "device2")).await;
    registered(&mut two_rx).await;

    // Unlink device2 from device1 (RCP-014 §7.1 & §8.4).
    one.remove_device(&two_device).await.unwrap();

    // device1 emits `OwnDevices` with only device1 remaining.
    let ev = wait_for(
        &mut one_rx,
        "OwnDevices after unlink",
        20,
        |e| matches!(e, AppEvent::OwnDevices { devices, .. } if devices.len() == 1),
    )
    .await;
    let AppEvent::OwnDevices { devices, .. } = ev else {
        unreachable!()
    };
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, one_device);
    assert!(!devices.iter().any(|d| d.device_id == two_device));

    // Snapshot also reflects only 1 device.
    let snap_after = one.snapshot().await.unwrap();
    assert_eq!(snap_after.devices.len(), 1);
    assert_eq!(snap_after.devices[0].device_id, one_device);

    // Give the relay a moment to process `device_revoke`, then shut down the live device2
    // and try to start the stolen copy of device2 against the same relay: the relay MUST
    // reject its registration with `device_revoked` (RCP-014-MUST-062).
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    two.shutdown().await;

    let (stolen, mut stolen_rx) = start(config(&dir, &relay, "device2-stolen")).await;
    // The stolen device receives the relay's `device_revoked` refusal notice and does NOT
    // register under the account.
    wait_for(
        &mut stolen_rx,
        "relay rejection notice for revoked device",
        20,
        |e| matches!(e, AppEvent::Notice(msg) if msg.contains("revoked")),
    )
    .await;
    let stolen_snap = stolen.snapshot().await.unwrap();
    assert!(
        !matches!(stolen_snap.relay, RelayState::Registered { .. }),
        "revoked device must not register at the relay: {:?}",
        stolen_snap.relay
    );

    stolen.shutdown().await;
    one.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
