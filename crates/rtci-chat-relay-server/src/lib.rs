//! RTCI Chat relay server library surface.
//!
//! Exposes items that integration tests and downstream tooling need.
//! Application glue lives in `main.rs`.

pub mod authority_keys;
pub mod challenge;
pub mod client_ip;
pub mod devices;
pub mod federation;
pub mod frames;
pub mod identity;
pub mod mailbox;
pub mod mls_ds;
pub mod outbound;
pub mod peers_auth;
pub mod policy;
pub mod rate_limit;
pub mod sfu;
pub mod storage;
pub mod telemetry;
pub mod turn;
pub mod ws_conn;
