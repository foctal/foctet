#![cfg_attr(docsrs, feature(doc_cfg))]
//! Top-level public API for the Foctet workspace.
//!
//! This crate re-exports:
//!
//! - `core` for framing, handshake/rekey, and replay protection
//! - `archive` for encrypted single-file and split archives
//! - `transport` for optional authenticated channel builders over stream
//!   transports
//!
//! Use `foctet::transport` for the easiest transport E2EE path, `foctet::core`
//! for low-level protocol control, and `foctet::archive` for encrypted file
//! packaging.

pub use foctet_archive as archive;
/// Experimental pinned BLE message channels.
#[cfg(all(feature = "ble", not(target_arch = "wasm32")))]
pub use foctet_ble as ble;
pub use foctet_core as core;
/// Experimental pinned Wi-Fi Aware channels.
#[cfg(all(feature = "nan", not(target_arch = "wasm32")))]
pub use foctet_nan as nan;
#[cfg(feature = "transport")]
pub use foctet_transport as transport;

/// Native direct connectivity and authenticated signaling.
#[cfg(all(feature = "p2p", not(target_arch = "wasm32")))]
pub use foctet_p2p as p2p;
/// Real-time relay clients and bounded forwarding.
#[cfg(all(feature = "relay", not(target_arch = "wasm32")))]
pub use foctet_relay as relay;
/// Driver-free signed TEXT records and Worker SQL plans.
#[cfg(feature = "storage-wire")]
pub use foctet_storage_wire as storage_wire;
/// Portable encrypted delivery and offline synchronization.
#[cfg(feature = "sync")]
pub use foctet_sync as sync;
/// Experimental pinned channels over temporary Wi-Fi links.
#[cfg(all(feature = "wifi", not(target_arch = "wasm32")))]
pub use foctet_wifi as wifi;
pub mod routing;
