//! Pure state helpers and text formatting for the Phase 4d Linked Devices UI (RCP-014).

use rtci_chat_app::DeviceView;

/// Untrusted device label formatted for display (RCP-014-MUST-008).
pub fn device_display_label(device: &DeviceView) -> String {
    match device.label.as_deref().map(str::trim) {
        Some(label) if !label.is_empty() => label.to_owned(),
        _ => "Unnamed device".to_owned(),
    }
}

/// Whether this device holds the account key and may link or unlink devices (RCP-014 §5.1).
pub fn is_this_device_link_capable(own_devices: &[DeviceView]) -> bool {
    own_devices.iter().any(|d| d.this_device && d.link_capable)
}

/// Whether `target` may be remotely unlinked from this device (RCP-014 §7.1, MUST-048):
/// - this device must be link-capable,
/// - `target` must not be this device itself,
/// - removing `target` must leave at least one link-capable device on the list.
pub fn can_unlink_device(own_devices: &[DeviceView], target: &DeviceView) -> bool {
    if !is_this_device_link_capable(own_devices) || target.this_device {
        return false;
    }
    if target.link_capable {
        let link_capable_count = own_devices.iter().filter(|d| d.link_capable).count();
        return link_capable_count > 1;
    }
    true
}

/// Sidebar button label for Linked Devices.
pub fn linked_devices_button_label(count: usize, forked: bool) -> String {
    if forked {
        format!("Linked devices ({count} · conflict)")
    } else if count > 0 {
        format!("Linked devices ({count})")
    } else {
        "Linked devices".to_owned()
    }
}

/// Warning banner text when this account's device lists forked (RCP-014 §5.6).
pub fn fork_warning_text(on_every_branch: bool, needs_user: bool) -> String {
    if !on_every_branch {
        "Your account's device lists conflict and this device is missing from one branch. \
         Sending is paused until a link-capable device merges the lists."
            .to_owned()
    } else if needs_user {
        "Your account's device lists conflict and need manual resolution. Merge the device \
         lists to resume normal syncing across all devices."
            .to_owned()
    } else {
        "Your account's device lists temporarily diverged. Sending is restricted to devices \
         present on every branch until merged."
            .to_owned()
    }
}

/// In-conversation banner when a contact adds a device (RCP-014-MUST-020).
pub fn contact_device_added_banner(name: &str, device: &DeviceView) -> String {
    let label = device_display_label(device);
    let short = rtci_chat_app::short_id(&device.device_id);
    format!(
        "{name}'s linked devices changed: added \"{label}\" ({short}). Verify their safety \
         number if unexpected."
    )
}

/// In-conversation banner when a contact removes a device (RCP-014-MUST-020).
pub fn contact_device_removed_banner(name: &str, device: &DeviceView) -> String {
    let label = device_display_label(device);
    let short = rtci_chat_app::short_id(&device.device_id);
    format!("{name}'s linked devices changed: removed \"{label}\" ({short}).")
}

/// In-conversation banner when a contact's device lists fork with no device in common
/// (RCP-014-MUST-094).
pub fn contact_conflict_banner(name: &str) -> String {
    format!(
        "{name}'s linked devices are in conflict: new messages are held until their devices \
         agree. Verify their safety number if this persists."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, label: Option<&str>, link_capable: bool, this_device: bool) -> DeviceView {
        DeviceView {
            device_id: id.repeat(32),
            label: label.map(str::to_owned),
            added_secs: 1_700_000_000,
            link_capable,
            this_device,
            post_quantum: true,
        }
    }

    #[test]
    fn unlink_permissions_enforce_rcp_014_must_048() {
        let primary = dev("aa", Some("Desktop"), true, true);
        let tablet = dev("bb", Some("Tablet"), false, false);
        let backup = dev("cc", None, true, false);

        // Link-capable primary can unlink non-link-capable tablet, never itself.
        let two = vec![primary.clone(), tablet.clone()];
        assert!(is_this_device_link_capable(&two));
        assert!(can_unlink_device(&two, &tablet));
        assert!(!can_unlink_device(&two, &primary));

        // Non-link-capable device cannot unlink anything.
        let as_tablet = vec![
            dev("aa", Some("Desktop"), true, false),
            dev("bb", Some("Tablet"), false, true),
        ];
        assert!(!is_this_device_link_capable(&as_tablet));
        assert!(!can_unlink_device(&as_tablet, &as_tablet[0]));
        assert!(!can_unlink_device(&as_tablet, &as_tablet[1]));

        // With two link-capable devices, primary may unlink the other link-capable device.
        let three = vec![primary.clone(), tablet.clone(), backup.clone()];
        assert!(can_unlink_device(&three, &backup));
    }

    #[test]
    fn labels_and_banners_are_clear() {
        let unnamed = dev("ab", Some("   "), false, false);
        assert_eq!(device_display_label(&unnamed), "Unnamed device");

        let named = dev("ab", Some("Work Laptop"), false, false);
        assert_eq!(device_display_label(&named), "Work Laptop");

        let added = contact_device_added_banner("Pat", &named);
        assert!(added.contains("Pat") && added.contains("Work Laptop") && added.contains("safety"));

        let removed = contact_device_removed_banner("Pat", &named);
        assert!(removed.contains("removed") && removed.contains("Work Laptop"));

        let conflict = contact_conflict_banner("Pat");
        assert!(conflict.contains("conflict") && conflict.contains("held"));

        assert!(fork_warning_text(false, false).contains("paused"));
        assert!(fork_warning_text(true, true).contains("manual resolution"));
        assert_eq!(linked_devices_button_label(2, false), "Linked devices (2)");
        assert_eq!(
            linked_devices_button_label(2, true),
            "Linked devices (2 · conflict)"
        );
    }
}
