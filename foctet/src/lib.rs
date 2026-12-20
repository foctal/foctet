#![cfg_attr(docsrs, feature(doc_cfg))]
//! Foctet provides [session and framing APIs](core), [encrypted archives](archive)
//! and [routing policies](routing) by default.
//!
//! Enable `runtime-tokio` or `runtime-futures` for stream builders in `transport`.
//! The `storage-wire` and `sync` features add portable records and offline delivery.
//! Native targets also support `p2p`, `relay` and the experimental `ble`, `nan`
//! and `wifi` adapters. Use `wifi-ble` for Wi-Fi provisioning over BLE.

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
