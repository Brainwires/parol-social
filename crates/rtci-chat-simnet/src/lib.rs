//! # rtci-chat-simnet
//!
//! RTCI Chat's RCP-011 call scenarios running over `rtci-simnet` (`rtci`'s deterministic
//! virtual-time network simulator). The simulator core (`SimNet`, `SimHost`, `LinkProfile`,
//! `LinkStats`, `run`, `run_seeded`, `Sent`, `SentFate`, `Wire`, `RTX_PAYLOAD_TYPE`) is
//! re-exported directly from `rtci_simnet`.

pub mod call;

pub use rtci_simnet::*;
