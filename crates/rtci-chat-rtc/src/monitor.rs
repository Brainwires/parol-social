//! When the set of usable local addresses changed (an ICE restart is due).
//!
//! The connection's sockets are the `rtci-stream-driver` `PeerDriver`'s, bound on the
//! addresses [`crate::interface_selection`] picks from the runtime's interface list at every
//! gathering. The driver's own interface monitor is off (`interface_check_interval` `None`): it
//! would restart ICE behind this crate's negotiation, and when to restart is the
//! application's call (`rtci-chat-app` restarts a call or a data connection by its own rules).
//! [`NetworkMonitor`] tells the application instead, with the same selection.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rtci_stream_driver::runtime::Runtime;
use tokio::sync::mpsc;

/// How often [`NetworkMonitor`] looks at the interface list.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// The addresses a connection with [`crate::Gather::Interfaces`] gathers on, on `runtime`'s
/// host right now (empty when the interfaces cannot be listed).
pub fn local_addresses(runtime: &dyn Runtime) -> Vec<IpAddr> {
    crate::interface_selection()
        .select(runtime, &[])
        .unwrap_or_default()
}

/// Reports when the set of usable local addresses changed.
///
/// It polls: every `interval` it lists the interfaces and compares the addresses the
/// connections would gather on ([`local_addresses`]) with the last set. A push notification
/// would be earlier by up to one interval, but there is no portable one: the route socket
/// (macOS, BSD), netlink (Linux) and `NotifyIpInterfaceChange` (Windows) are three
/// implementations to keep correct. Listing the interfaces is one system call, and the
/// monitor only runs while its receiver is alive.
///
/// A change is reported once it has been seen on two consecutive polls with the same result
/// (an interface that is coming up gets its addresses one at a time), so the notification
/// trails the change by one to two intervals.
pub struct NetworkMonitor {
    changes: mpsc::UnboundedReceiver<Vec<IpAddr>>,
}

impl NetworkMonitor {
    /// Start watching the interfaces of `runtime`'s host, on `runtime`.
    pub fn start(runtime: Arc<dyn Runtime>, interval: Duration) -> NetworkMonitor {
        let (tx, rx) = mpsc::unbounded_channel();
        let task_runtime = runtime.clone();
        let task = async move {
            let mut detector = ChangeDetector::new(local_addresses(runtime.as_ref()));
            let mut next = runtime.now() + interval;
            loop {
                let tick = runtime.sleep_until(next);
                tokio::select! {
                    biased;
                    _ = tick => {}
                    _ = tx.closed() => return,
                }
                next = (next + interval).max(runtime.now());
                let seen = local_addresses(runtime.as_ref());
                if let Some(changed) = detector.observe(seen)
                    && tx.send(changed).is_err()
                {
                    return;
                }
            }
        };
        // Dropping the handle detaches the task; it ends with the receiver.
        drop(task_runtime.spawn(Box::pin(task)));
        NetworkMonitor { changes: rx }
    }

    /// The next change: the usable addresses after it. `None` when the monitor stopped.
    pub async fn changed(&mut self) -> Option<Vec<IpAddr>> {
        self.changes.recv().await
    }
}

/// The debounce behind [`NetworkMonitor`]: a new address set counts once two consecutive
/// observations agree on it.
#[derive(Debug)]
pub struct ChangeDetector {
    current: BTreeSet<IpAddr>,
    candidate: Option<BTreeSet<IpAddr>>,
}

impl ChangeDetector {
    /// A detector that starts from the addresses `initial`.
    pub fn new(initial: Vec<IpAddr>) -> Self {
        ChangeDetector {
            current: initial.into_iter().collect(),
            candidate: None,
        }
    }

    /// Feed one observation; returns the new address set when a change has settled.
    pub fn observe(&mut self, seen: Vec<IpAddr>) -> Option<Vec<IpAddr>> {
        let ordered = seen.clone();
        let seen: BTreeSet<IpAddr> = seen.into_iter().collect();
        if seen == self.current {
            self.candidate = None;
            return None;
        }
        if self.candidate.as_ref() == Some(&seen) {
            self.current = seen;
            self.candidate = None;
            return Some(ordered);
        }
        self.candidate = Some(seen);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_stream_driver::runtime::{LocalInterface, MockRuntime};

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn a_change_is_reported_once_it_has_settled() {
        let mut d = ChangeDetector::new(ips(&["192.168.1.20"]));
        assert_eq!(d.observe(ips(&["192.168.1.20"])), None);
        // Wi-Fi goes away: seen once, not reported yet.
        assert_eq!(d.observe(ips(&[])), None);
        // The new network's addresses arrive one at a time.
        assert_eq!(d.observe(ips(&["10.20.0.5"])), None);
        assert_eq!(d.observe(ips(&["2a01:db9::5", "10.20.0.5"])), None);
        assert_eq!(
            d.observe(ips(&["2a01:db9::5", "10.20.0.5"])),
            Some(ips(&["2a01:db9::5", "10.20.0.5"]))
        );
        assert_eq!(d.observe(ips(&["10.20.0.5", "2a01:db9::5"])), None);
        // A blip that reverts is never reported.
        assert_eq!(d.observe(ips(&["10.20.0.5"])), None);
        assert_eq!(d.observe(ips(&["2a01:db9::5", "10.20.0.5"])), None);
        assert_eq!(d.observe(ips(&["2a01:db9::5", "10.20.0.5"])), None);
    }

    /// The monitor on a virtual clock: a host that moves is reported two polls later, with
    /// the addresses a connection would gather on there.
    #[test]
    fn the_monitor_reports_a_move_on_the_runtime_clock() {
        let rt = MockRuntime::new();
        let net = rt.net();
        net.set_interfaces(vec![
            LocalInterface::new("en0", "192.168.1.20".parse().unwrap()).with_prefix_len(24),
        ]);
        let runtime: Arc<dyn Runtime> = Arc::new(rt.clone());
        let clock = rt.clock();
        rt.run(async move {
            let mut monitor = NetworkMonitor::start(runtime.clone(), DEFAULT_POLL_INTERVAL);
            rtci_stream_driver::runtime::sleep(runtime.as_ref(), Duration::from_secs(5)).await;
            net.set_interfaces(vec![
                LocalInterface::new("en0", "10.20.0.5".parse().unwrap()).with_prefix_len(24),
            ]);
            let moved = clock.elapsed();
            let changed = monitor.changed().await;
            assert_eq!(changed, Some(ips(&["10.20.0.5"])));
            let after = clock.elapsed() - moved;
            assert!(
                after > DEFAULT_POLL_INTERVAL && after <= DEFAULT_POLL_INTERVAL * 2,
                "{after:?}"
            );
        });
    }
}
