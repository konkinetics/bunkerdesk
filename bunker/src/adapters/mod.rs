//! Narrow adapter modules for IPC socket communication, WireGuard config parsing,
//! application profile isolation, and isolated process execution.

pub mod app_isolation;
pub mod ipc_client;
pub mod netns_exec;
pub mod snap_dbus_proxy;
pub mod snap_dbus_wire;
pub mod sni_dbus_bridge;
