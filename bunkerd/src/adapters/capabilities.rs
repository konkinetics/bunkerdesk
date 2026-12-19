//! Adapter module for inspecting Linux process capabilities (`/proc/self/status`)
//! and logging `bunkerd` privilege posture at startup.

use anyhow::{Context, Result};
use std::fs;

/// Linux capability bit for `CAP_KILL` (signal processes in isolated namespaces).
pub const CAP_KILL: u32 = 5;
/// Linux capability bit for `CAP_NET_BIND_SERVICE` (bind in-bunker DNS forwarder on privileged port 53).
pub const CAP_NET_BIND_SERVICE: u32 = 10;
/// Linux capability bit for `CAP_NET_ADMIN` (create netns, WireGuard interfaces, and routes).
pub const CAP_NET_ADMIN: u32 = 12;
/// Linux capability bit for `CAP_NET_RAW` (ICMP reachability probes inside netns).
pub const CAP_NET_RAW: u32 = 13;
/// Linux capability bit for `CAP_SYS_PTRACE` (inspect `/proc/<pid>/ns/net` of user processes).
pub const CAP_SYS_PTRACE: u32 = 19;
/// Linux capability bit for `CAP_SYS_ADMIN` (`setns(2)` into network namespaces).
pub const CAP_SYS_ADMIN: u32 = 21;

const REQUIRED_CAPS: &[(&str, u32)] = &[
    ("CAP_KILL", CAP_KILL),
    ("CAP_NET_BIND_SERVICE", CAP_NET_BIND_SERVICE),
    ("CAP_NET_ADMIN", CAP_NET_ADMIN),
    ("CAP_NET_RAW", CAP_NET_RAW),
    ("CAP_SYS_PTRACE", CAP_SYS_PTRACE),
    ("CAP_SYS_ADMIN", CAP_SYS_ADMIN),
];

/// Parses the effective capability bitmask (`CapEff:`) from `/proc/self/status` text.
pub fn parse_cap_eff_from_proc_status(status_text: &str) -> Result<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if hex.is_empty() {
                anyhow::bail!("Empty CapEff value in /proc/self/status");
            }
            return u64::from_str_radix(hex, 16)
                .with_context(|| format!("Invalid hexadecimal CapEff value '{}'", hex));
        }
    }
    anyhow::bail!("CapEff line not found in /proc/self/status");
}

/// Returns the list of required Linux capability names missing from `cap_eff`.
pub fn missing_required_capabilities(cap_eff: u64) -> Vec<&'static str> {
    REQUIRED_CAPS
        .iter()
        .filter_map(|&(name, bit)| {
            if (cap_eff & (1u64 << bit)) == 0 {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

/// Logs the daemon's privilege posture (UID 0 vs. unprivileged service UID with ambient capabilities)
/// and warns on `stderr` if any required capability is missing from `CapEff`.
pub fn log_daemon_privilege_posture() {
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };

    if euid == 0 {
        println!(
            "🔐 [bunkerd] Privilege posture: running as root (UID 0, GID {}).",
            egid
        );
    } else {
        println!(
            "🔐 [bunkerd] Privilege posture: running unprivileged as service UID {} (GID {}) with capability-based isolation.",
            euid, egid
        );
    }

    match fs::read_to_string("/proc/self/status")
        .context("Failed to read /proc/self/status")
        .and_then(|text| parse_cap_eff_from_proc_status(&text))
    {
        Ok(cap_eff) => {
            let missing = missing_required_capabilities(cap_eff);
            if !missing.is_empty() {
                eprintln!(
                    "⚠️  [bunkerd] Missing required effective capabilities in CapEff ({:#018x}): {}. Tunnel or netns operations may fail.",
                    cap_eff,
                    missing.join(", ")
                );
            }
        }
        Err(err) => {
            eprintln!(
                "⚠️  [bunkerd] Failed to inspect process capabilities: {:#}",
                err
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cap_eff_from_proc_status_valid_and_invalid() {
        let sample = concat!(
            "Name:\tbunkerd\n",
            "Uid:\t999\t999\t999\t999\n",
            "CapPrm:\t0000000000283420\n",
            "CapEff:\t0000000000283420\n",
        );
        let mask = parse_cap_eff_from_proc_status(sample).expect("Valid CapEff must parse");
        assert_eq!(mask, 0x0000_0000_0028_3420);
        assert!(missing_required_capabilities(mask).is_empty());

        assert!(parse_cap_eff_from_proc_status("Name:\tbunkerd\n").is_err());
        assert!(parse_cap_eff_from_proc_status("CapEff:\t   \n").is_err());
        assert!(parse_cap_eff_from_proc_status("CapEff:\tzzzz\n").is_err());
    }

    #[test]
    fn test_missing_required_capabilities_masks() {
        let full_mask = (1u64 << CAP_KILL)
            | (1u64 << CAP_NET_BIND_SERVICE)
            | (1u64 << CAP_NET_ADMIN)
            | (1u64 << CAP_NET_RAW)
            | (1u64 << CAP_SYS_PTRACE)
            | (1u64 << CAP_SYS_ADMIN);
        assert!(missing_required_capabilities(full_mask).is_empty());

        let partial_mask = (1u64 << CAP_NET_ADMIN) | (1u64 << CAP_SYS_ADMIN);
        assert_eq!(
            missing_required_capabilities(partial_mask),
            vec![
                "CAP_KILL",
                "CAP_NET_BIND_SERVICE",
                "CAP_NET_RAW",
                "CAP_SYS_PTRACE"
            ]
        );

        assert_eq!(
            missing_required_capabilities(0),
            vec![
                "CAP_KILL",
                "CAP_NET_BIND_SERVICE",
                "CAP_NET_ADMIN",
                "CAP_NET_RAW",
                "CAP_SYS_PTRACE",
                "CAP_SYS_ADMIN"
            ]
        );
    }
}
