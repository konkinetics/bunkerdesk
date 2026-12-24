//! Adapter module for Linux kernel network namespace (`setns`), Netlink (`rtnetlink`),
//! and raw ICMP/TCP reachability probing.
//!
//! Strictly encapsulates all `libc`, `rtnetlink`, and `netlink-packet-route` dependencies,
//! translating low-level kernel state into pure `bunker_ipc::BunkerInstance` domain types.

use crate::adapters::tunnel_manager::validate_identifier;
use anyhow::{Context, Result};
use bunker_ipc::{BunkerInstance, DEFAULT_PROBE_TARGET, DEFAULT_WG_IFACE};
use futures::stream::TryStreamExt;
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlag};
use std::fs::{self, File, OpenOptions};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// Global shared Tokio runtime used for non-blocking rtnetlink queries.
///
/// Lean IT: Prevents wasteful thread-churning and runtime re-initialization on every 3-second polling tick.
static INSPECTOR_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// Returns a reference to the shared Tokio runtime, initializing it once on first call.
fn get_inspector_runtime() -> &'static tokio::runtime::Runtime {
    INSPECTOR_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize static Tokio runtime for rtnetlink inspection")
    })
}

/// Resolves the target IPv4 address to probe for online connectivity inside `netns_name`.
///
/// Checks `BUNKER_PROBE_TARGET` environment variable first, then parses the first `nameserver`
/// entry in `/etc/netns/<netns_name>/resolv.conf`, and falls back to `DEFAULT_PROBE_TARGET`.
///
/// # Arguments
///
/// * `netns_name` - Name of the network namespace (e.g., `"vpn"` or `"vpn-relay"`).
///
/// # Returns
///
/// Target IPv4 address string (e.g., `"10.128.0.1"`).
pub fn resolve_probe_target(netns_name: &str) -> String {
    if let Ok(env_target) = std::env::var("BUNKER_PROBE_TARGET") {
        let trimmed = env_target.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let resolv_path = format!("/etc/netns/{}/resolv.conf", netns_name);
    let can_read_resolv = fs::symlink_metadata(&resolv_path)
        .map(|meta| !meta.file_type().is_symlink() && meta.is_file())
        .unwrap_or(false);
    if can_read_resolv {
        if let Ok(content) = fs::read_to_string(&resolv_path) {
            for line in content.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("nameserver") {
                    let candidate = rest.trim();
                    if candidate.parse::<Ipv4Addr>().is_ok() {
                        return candidate.to_string();
                    }
                }
            }
        }
    }

    DEFAULT_PROBE_TARGET.to_string()
}

/// Computes the standard RFC 1071 16-bit one's complement checksum for an ICMP packet.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, rem) = data.as_chunks::<2>();
    for &pair in pairs {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    if let &[last] = rem {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Sends a single native ICMPv4 Echo Request inside the currently active network namespace.
///
/// Executes entirely in-process via `libc::socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` with a
/// 450ms timeout, avoiding any external `ping` subprocess overhead.
fn probe_icmp_echo(target_ip: Ipv4Addr) -> bool {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
        if fd < 0 {
            return false;
        }

        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 450_000, // 450 ms
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );

        let ident = (std::process::id() & 0xffff) as u16;
        let mut packet = [0u8; 16];
        packet[0] = 8; // ICMP Echo Request (Type 8, Code 0)
        packet[4..6].copy_from_slice(&ident.to_be_bytes());
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet[8..16].copy_from_slice(b"BUNKEROK");
        let csum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&csum.to_be_bytes());

        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from_ne_bytes(target_ip.octets());

        let sent = libc::sendto(
            fd,
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );

        let mut online = false;
        if sent == packet.len() as isize {
            let mut recv_buf = [0u8; 128];
            let n = libc::recv(fd, recv_buf.as_mut_ptr().cast(), recv_buf.len(), 0);
            if n >= 28 {
                let ihl = ((recv_buf[0] & 0x0f) as usize) * 4;
                if n as usize >= ihl + 8 {
                    let icmp_type = recv_buf[ihl];
                    let recv_id = u16::from_be_bytes([recv_buf[ihl + 4], recv_buf[ihl + 5]]);
                    if icmp_type == 0 && recv_id == ident {
                        online = true;
                    }
                }
            }
        }

        libc::close(fd);
        online
    }
}

/// Verifies whether `target_str` is reachable inside the currently active network namespace.
///
/// Attempts a lightweight native ICMP Echo probe first, falling back to a 400ms TCP handshake
/// on port 53 (DNS) if raw sockets are restricted.
fn probe_reachability_in_current_ns(target_str: &str) -> bool {
    let Ok(target_ip) = target_str.parse::<Ipv4Addr>() else {
        return false;
    };

    if probe_icmp_echo(target_ip) {
        return true;
    }

    let sock_addr = SocketAddr::new(IpAddr::V4(target_ip), 53);
    TcpStream::connect_timeout(&sock_addr, Duration::from_millis(400)).is_ok()
}

/// Summary of network interfaces inside an inspected network namespace.
struct NsLinkSummary {
    interface_name: String,
    interface_exists: bool,
    interface_up: bool,
    is_air_gapped: bool,
    assigned_ip: Option<String>,
}

/// Discovers the primary non-loopback tunnel interface inside the current network namespace,
/// or classifies the namespace as Air-Gapped (`lo`-only) if no non-loopback interface exists.
fn query_tunnel_in_current_ns(preferred_iface: Option<&str>) -> Result<NsLinkSummary> {
    let rt = get_inspector_runtime();

    rt.block_on(async {
        let (connection, handle, _) =
            rtnetlink::new_connection().context("Failed to open Netlink route socket")?;
        tokio::spawn(connection);

        let mut links = handle.link().get().execute();
        let mut chosen_link: Option<(u32, String, bool)> = None;
        let mut lo_up = false;

        while let Ok(Some(link)) = links.try_next().await {
            let mut if_name = None;
            for attr in &link.attributes {
                if let LinkAttribute::IfName(name) = attr {
                    if_name = Some(name.clone());
                    break;
                }
            }
            let Some(name) = if_name else {
                continue;
            };
            let is_up = link.header.flags.contains(&LinkFlag::Up);
            if name == "lo" {
                lo_up = is_up;
                continue;
            }

            let index = link.header.index;

            if preferred_iface == Some(name.as_str()) {
                chosen_link = Some((index, name, is_up));
                break;
            }
            if name.starts_with("wg") || chosen_link.is_none() {
                chosen_link = Some((index, name, is_up));
            }
        }

        let Some((index, iface_name, is_up)) = chosen_link else {
            return Ok(NsLinkSummary {
                interface_name: "lo".to_string(),
                interface_exists: true,
                interface_up: lo_up,
                is_air_gapped: true,
                assigned_ip: Some("127.0.0.1".to_string()),
            });
        };

        let mut addrs = handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();

        let mut assigned_ip = None;
        while let Ok(Some(addr_msg)) = addrs.try_next().await {
            for attr in addr_msg.attributes {
                if let AddressAttribute::Address(IpAddr::V4(ipv4)) = attr {
                    assigned_ip = Some(ipv4.to_string());
                    break;
                }
            }
            if assigned_ip.is_some() {
                break;
            }
        }

        Ok(NsLinkSummary {
            interface_name: iface_name,
            interface_exists: true,
            interface_up: is_up,
            is_air_gapped: false,
            assigned_ip,
        })
    })
}

/// Inspects a single network namespace (`netns_name`) and returns its `BunkerInstance` telemetry.
///
/// Temporarily switches the calling thread's network namespace to `/run/netns/<netns_name>`,
/// queries the Linux kernel via a Netlink route socket, verifies tunnel reachability, and
/// deterministically restores the original host network namespace (`root netns`).
///
/// # Arguments
///
/// * `netns_name` - Target network namespace name (e.g., `"vpn"` or `"vpn-relay"`).
/// * `preferred_iface` - Optional preferred tunnel interface name (e.g., `Some("wg_vpn")`).
///
/// # Returns
///
/// Populated `BunkerInstance` structure reflecting the current state of the namespace.
///
/// # Errors
///
/// Returns an error if saving, entering, or restoring the network namespace fails.
pub fn inspect_single_netns(
    netns_name: &str,
    preferred_iface: Option<&str>,
) -> Result<BunkerInstance> {
    let netns_path = format!("/run/netns/{}", netns_name);
    let probe_target = resolve_probe_target(netns_name);
    let default_iface = preferred_iface.unwrap_or(DEFAULT_WG_IFACE).to_string();

    match fs::symlink_metadata(&netns_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "Security violation: namespace path {} is a symlink",
                    netns_path
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BunkerInstance {
                netns_name: netns_name.to_string(),
                alias: String::new(),
                interface_name: default_iface,
                netns_exists: false,
                interface_exists: false,
                interface_up: false,
                is_air_gapped: false,
                assigned_ip: None,
                external_ip: None,
                is_online: false,
                probe_target: Some(probe_target),
                health_hint: None,
                is_managed: false,
                has_preshared_key: false,
                processes: Vec::new(),
            });
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to inspect namespace path {}", netns_path));
        }
    }

    let orig_ns =
        File::open("/proc/self/ns/net").context("Failed to open host /proc/self/ns/net")?;
    let target_ns = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&netns_path)
        .with_context(|| format!("Failed to open target namespace file {}", netns_path))?;

    let enter_res = unsafe { libc::setns(target_ns.as_raw_fd(), libc::CLONE_NEWNET) };
    if enter_res != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!(
            "Failed to enter network namespace '{}' (setns): {}. Daemon must run as root.",
            netns_name,
            err
        );
    }

    let query_result = query_tunnel_in_current_ns(preferred_iface);
    let is_online = match &query_result {
        Ok(summary)
            if !summary.is_air_gapped
                && summary.interface_exists
                && summary.interface_up
                && summary.assigned_ip.is_some() =>
        {
            probe_reachability_in_current_ns(&probe_target)
        }
        _ => false,
    };

    let restore_res = unsafe { libc::setns(orig_ns.as_raw_fd(), libc::CLONE_NEWNET) };
    if restore_res != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!(
            "CRITICAL: failed to restore host root netns via setns: {}; aborting.",
            err
        );
        std::process::abort();
    }

    let summary = query_result?;

    Ok(BunkerInstance {
        netns_name: netns_name.to_string(),
        alias: String::new(),
        interface_name: summary.interface_name,
        netns_exists: true,
        interface_exists: summary.interface_exists,
        interface_up: summary.interface_up,
        is_air_gapped: summary.is_air_gapped,
        assigned_ip: summary.assigned_ip,
        external_ip: None,
        is_online,
        probe_target: if summary.is_air_gapped {
            None
        } else {
            Some(probe_target)
        },
        health_hint: None,
        is_managed: false,
        has_preshared_key: false,
        processes: Vec::new(),
    })
}

/// Discovers all network namespaces in `/run/netns/`, ensuring `primary_netns` is always included
/// as the first entry, sorted deterministically thereafter.
///
/// # Arguments
///
/// * `primary_netns` - Name of the primary network namespace (e.g., `"vpn"`).
///
/// # Returns
///
/// Ordered vector of namespace names to inspect.
pub fn discover_netns_names(primary_netns: &str) -> Vec<String> {
    let mut names = vec![primary_netns.to_string()];

    if let Ok(entries) = fs::read_dir("/run/netns") {
        let mut extras: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| {
                fs::symlink_metadata(e.path())
                    .map(|m| !m.file_type().is_symlink())
                    .unwrap_or(false)
            })
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| {
                name != primary_netns
                    && !name.starts_with('.')
                    && validate_identifier("netns_name", name).is_ok()
            })
            .collect();
        extras.sort();
        names.extend(extras);
    }

    names
}

/// Compares the `(dev, ino)` pair of two network namespace files to determine whether they refer
/// to the same kernel network namespace.
pub fn compare_netns_inodes(self_path: &Path, init_path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let self_meta = fs::metadata(self_path)
        .with_context(|| format!("Failed to read metadata of {:?}", self_path))?;
    let init_meta = fs::metadata(init_path)
        .with_context(|| format!("Failed to read metadata of {:?}", init_path))?;

    Ok(self_meta.dev() == init_meta.dev() && self_meta.ino() == init_meta.ino())
}

/// Returns `true` if the current process is executing in the host's initial network namespace
/// by comparing `/proc/self/ns/net` against `/proc/1/ns/net`.
pub fn is_in_host_netns() -> Result<bool> {
    compare_netns_inodes(Path::new("/proc/self/ns/net"), Path::new("/proc/1/ns/net"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_netns_inodes_same_different_and_missing() {
        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_netns_ino_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let file_a = temp_dir.join("ns_a");
        let file_b = temp_dir.join("ns_b");
        fs::write(&file_a, b"a").unwrap();
        fs::write(&file_b, b"b").unwrap();

        assert!(
            compare_netns_inodes(&file_a, &file_a).expect("Comparing identical paths must succeed")
        );
        assert!(!compare_netns_inodes(&file_a, &file_b)
            .expect("Comparing distinct files must return false"));
        assert!(compare_netns_inodes(&file_a, &temp_dir.join("missing")).is_err());

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
