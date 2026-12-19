//! Adapter module wrapping Linux Netlink route socket for event-driven network topology monitoring.
//!
//! Subscribes to kernel multicast route notifications (`RTMGRP_LINK`, `RTMGRP_IPV4_IFADDR`,
//! `RTMGRP_IPV4_ROUTE`) across all network namespaces via `NETLINK_LISTEN_ALL_NSID` (Linux 4.2+),
//! signaling the daemon status coordinator immediately upon interface state changes.

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

/// Spawns an asynchronous Netlink route socket listener that sends a trigger when
/// network links, IP addresses, or routes change in any network namespace.
///
/// # Arguments
///
/// * `trigger_tx` - Channel sender alerting the status coordinator to re-inspect tunnels.
///
/// # Errors
///
/// Returns an error if opening, binding, or registering the Netlink route socket fails.
pub fn spawn_netlink_monitor(trigger_tx: mpsc::Sender<()>) -> Result<()> {
    let mut socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_ROUTE)
        .context("Failed to create Netlink route socket")?;
    socket
        .set_non_blocking(true)
        .context("Failed to set Netlink socket non-blocking")?;

    let groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;
    let addr = netlink_sys::SocketAddr::new(0, groups);
    socket
        .bind(&addr)
        .context("Failed to bind Netlink route socket to multicast groups")?;

    // Enable multi-namespace listening if supported by the kernel (Linux 4.2+)
    let _ = socket.set_listen_all_namespaces(true);

    // SAFETY: The Netlink route socket is uniquely owned by this adapter, is configured
    // non-blocking, and remains open for the entire lifetime of the `async_fd` handle.
    let async_fd = Arc::new(unsafe {
        AsyncFd::register_with_interest(socket, tokio::io::Interest::READABLE)
            .context("Failed to register Netlink socket with Tokio runtime")?
    });

    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            let Ok(mut guard) = async_fd.readable().await else {
                break;
            };

            // Drain all pending datagrams until WouldBlock
            loop {
                let mut slice = &mut buf[..];
                match async_fd.get_ref().recv(&mut slice, 0) {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }

            guard.clear_ready();
            let _ = trigger_tx.try_send(());
        }
    });

    Ok(())
}
