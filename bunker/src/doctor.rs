//! First-run readiness diagnostics (`bunker doctor [--fix]`).
//!
//! Evaluates 6 host prerequisites in a clean, non-failing report:
//! 1. Host network tools (`ip`, `wg`, `sysctl`)
//! 2. `bunkerdesk` service group & active session membership
//! 3. Daemon Unix socket & `bunkerd` live `Ping`/`Pong` health
//! 4. Passwordless execution gateway (`bunker exec`)
//! 5. Secret & license storage permissions (`0600`/`0700`)
//! 6. Host NSS/DNS IPC socket isolation

use crate::adapters::ipc_client::query_daemon;
use crate::adapters::netns_exec::{
    detect_active_bunker_netns, detect_live_host_dns_sockets, is_gateway_configured,
    is_in_host_netns,
};
use anyhow::Result;
use bunker_ipc::{IpcRequest, IpcResponse, DEFAULT_SOCKET_PATH};
use bunker_store::{audit_secret_permissions, fix_secret_permissions};
use std::ffi::{CStr, OsStr};
use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

const STANDARD_TOOL_DIRS: &[&str] = &[
    "/run/current-system/sw/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostToolsCheck {
    pub missing: Vec<&'static str>,
}

fn is_executable_file(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

pub(crate) fn check_host_tools_with(
    path_env: Option<&OsStr>,
    extra_dirs: &[&str],
) -> HostToolsCheck {
    let required = ["ip", "wg", "sysctl"];
    let mut search_dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Some(p) = path_env {
        search_dirs.extend(std::env::split_paths(p));
    }
    for d in extra_dirs {
        let pb = std::path::PathBuf::from(d);
        if !search_dirs.contains(&pb) {
            search_dirs.push(pb);
        }
    }

    let mut missing = Vec::new();
    for tool in required {
        let found = search_dirs
            .iter()
            .any(|dir| is_executable_file(&dir.join(tool)));
        if !found {
            missing.push(tool);
        }
    }
    HostToolsCheck { missing }
}

fn format_host_tools_report(check: &HostToolsCheck) -> String {
    if check.missing.is_empty() {
        "🟢 [1/6] Host tools (ip, wg, sysctl) are installed and executable.".to_string()
    } else {
        format!(
            concat!(
                "🔴 [1/6] Missing required host tool(s): {}.\n",
                "   💡 Install them for your distribution:\n",
                "      • Debian/Ubuntu: sudo apt install iproute2 wireguard-tools procps\n",
                "      • Fedora/RHEL:   sudo dnf install iproute wireguard-tools procps-ng\n",
                "      • Arch Linux:    sudo pacman -S iproute2 wireguard-tools procps-ng",
                "\n      • Void Linux:    sudo xbps-install -S iproute2 wireguard-tools procps-ng",
            ),
            check.missing.join(", ")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroupCheckState {
    Active { gid: u32 },
    PendingRelogin { user: String },
    NotMember { user: String },
    GroupAbsent,
}

pub(crate) fn classify_group_membership(
    euid: u32,
    username: &str,
    group_info: Option<(u32, Vec<String>)>,
    active_gids: &[u32],
) -> GroupCheckState {
    let Some((gid, members)) = group_info else {
        return GroupCheckState::GroupAbsent;
    };

    if active_gids.contains(&gid) {
        return GroupCheckState::Active { gid };
    }

    if members.iter().any(|m| m == username) {
        return GroupCheckState::PendingRelogin {
            user: username.to_string(),
        };
    }

    if euid == 0 {
        return GroupCheckState::Active { gid };
    }

    GroupCheckState::NotMember {
        user: username.to_string(),
    }
}

fn format_group_report(state: &GroupCheckState) -> String {
    match state {
        GroupCheckState::Active { gid } => format!(
            "🟢 [2/6] Group 'bunkerdesk' (GID {}) is active in your current session.",
            gid
        ),
        GroupCheckState::PendingRelogin { user } => format!(
            concat!(
                "🟡 [2/6] User '{}' is added to group 'bunkerdesk', but your current login session has not reloaded groups yet.\n",
                "   💡 Log out of your desktop session and log back in (or run 'newgrp bunkerdesk' in this shell).",
            ),
            user
        ),
        GroupCheckState::NotMember { user } => format!(
            concat!(
                "🟡 [2/6] User '{}' is not a member of group 'bunkerdesk'.\n",
                "   💡 Run: sudo usermod -aG bunkerdesk {} (then log out and log back in).",
            ),
            user, user
        ),
        GroupCheckState::GroupAbsent => {
            "ℹ️  [2/6] Dedicated 'bunkerdesk' group not present (using fallback socket group mode)."
                .to_string()
        }
    }
}

fn resolve_bunkerdesk_group_info() -> Option<(u32, Vec<String>)> {
    if let Ok(content) = fs::read_to_string("/etc/group") {
        if let Some(parsed) = parse_group_entry_from_etc_group(&content, "bunkerdesk") {
            return Some(parsed);
        }
    }
    unsafe {
        let grp = libc::getgrnam(c"bunkerdesk".as_ptr());
        if grp.is_null() {
            return None;
        }
        let gid = (*grp).gr_gid;
        let mut members = Vec::new();
        let mut ptr = (*grp).gr_mem;
        while !ptr.is_null() && !(*ptr).is_null() {
            if let Ok(name) = CStr::from_ptr(*ptr).to_str() {
                if !name.is_empty() {
                    members.push(name.to_string());
                }
            }
            ptr = ptr.add(1);
        }
        Some((gid, members))
    }
}

pub(crate) fn parse_group_entry_from_etc_group(
    etc_group: &str,
    group_name: &str,
) -> Option<(u32, Vec<String>)> {
    for line in etc_group.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() >= 4 && parts[0] == group_name {
            let gid = parts[2].trim().parse::<u32>().ok()?;
            let members = parts[3]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            return Some((gid, members));
        }
    }
    None
}

fn current_active_gids() -> Vec<u32> {
    let mut gids = vec![unsafe { libc::getegid() }];
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count > 0 {
        let mut buf = vec![0 as libc::gid_t; count as usize];
        let actual = unsafe { libc::getgroups(count, buf.as_mut_ptr()) };
        if actual > 0 {
            for &g in &buf[..actual as usize] {
                if !gids.contains(&g) {
                    gids.push(g);
                }
            }
        }
    }
    gids
}

fn current_username(uid: u32) -> String {
    unsafe {
        let pwd = libc::getpwuid(uid);
        if !pwd.is_null() && !(*pwd).pw_name.is_null() {
            if let Ok(name) = CStr::from_ptr((*pwd).pw_name).to_str() {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| uid.to_string())
}

fn is_permission_denied_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitSupervisor {
    Systemd,
    Runit,
    SysVOrOpenRc,
}

fn detect_init_supervisor() -> InitSupervisor {
    if Path::new("/run/systemd/system").is_dir() {
        InitSupervisor::Systemd
    } else if Path::new("/run/runit").exists()
        || Path::new("/var/service").exists()
        || Path::new("/etc/sv").exists()
    {
        InitSupervisor::Runit
    } else {
        InitSupervisor::SysVOrOpenRc
    }
}

pub(crate) fn inspect_daemon_socket_and_liveness_for<F>(
    socket_path: &Path,
    sup: InitSupervisor,
    ping_fn: F,
) -> String
where
    F: FnOnce(&Path) -> Result<IpcResponse>,
{
    let (start_hint, restart_hint) = match sup {
        InitSupervisor::Systemd => (
            "sudo systemctl enable --now bunkerd.service",
            "sudo systemctl restart bunkerd.service",
        ),
        InitSupervisor::Runit => (
            "sudo ln -s /etc/sv/bunkerd /var/service/ && sudo sv start bunkerd",
            "sudo sv restart bunkerd",
        ),
        InitSupervisor::SysVOrOpenRc => {
            ("sudo service bunkerd start", "sudo service bunkerd restart")
        }
    };

    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return format!(
                    "🔴 [3/6] Daemon socket {} is a symbolic link (security violation).",
                    socket_path.display()
                );
            }
            if !ft.is_socket() {
                return format!(
                    "🔴 [3/6] Daemon socket path {} is not a Unix domain socket.",
                    socket_path.display()
                );
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o660 {
                return format!(
                    "🟡 [3/6] Daemon socket {} has mode {:04o} (expected 0660).",
                    socket_path.display(),
                    mode
                );
            }

            match ping_fn(socket_path) {
                Ok(IpcResponse::Pong) => format!(
                    "🟢 [3/6] Daemon socket {} (0660) is healthy and bunkerd responded PONG.",
                    socket_path.display()
                ),
                Ok(other) => format!(
                    "🟡 [3/6] Daemon socket {} responded unexpectedly: {:?}",
                    socket_path.display(),
                    other
                ),
                Err(err) if is_permission_denied_error(&err) => format!(
                    concat!(
                        "🟡 [3/6] Cannot connect to daemon socket {}: permission denied for current session.\n",
                        "   💡 See Check [2/6]: log out and log back in (or run 'newgrp bunkerdesk') to activate group 'bunkerdesk'.",
                    ),
                    socket_path.display()
                ),
                Err(err) => format!(
                    concat!(
                        "🔴 [3/6] Daemon socket {} exists, but bunkerd did not respond ({:#}).\n",
                        "   💡 Run: {}",
                    ),
                    socket_path.display(),
                    err,
                    restart_hint
                ),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            let parent = socket_path
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/run/bunkerdesk".to_string());
            format!(
                concat!(
                    "🟡 [3/6] Cannot traverse {} (mode 0750): permission denied for current session.\n",
                    "   💡 See Check [2/6]: log out and log back in (or run 'newgrp bunkerdesk') to activate group 'bunkerdesk'.",
                ),
                parent
            )
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => format!(
            concat!(
                "🔴 [3/6] Daemon socket {} does not exist (bunkerd is not running).\n",
                "   💡 Run: {}",
            ),
            socket_path.display(),
            start_hint
        ),
        Err(err) => format!(
            "🔴 [3/6] Failed to inspect daemon socket {}: {}",
            socket_path.display(),
            err
        ),
    }
}

#[cfg(test)]
pub(crate) fn inspect_daemon_socket_and_liveness_with<F>(socket_path: &Path, ping_fn: F) -> String
where
    F: FnOnce(&Path) -> Result<IpcResponse>,
{
    inspect_daemon_socket_and_liveness_for(socket_path, InitSupervisor::Systemd, ping_fn)
}

fn format_gateway_report(configured: bool, is_nixos: bool) -> String {
    if configured {
        "🟢 [4/6] Passwordless execution gateway ('bunker exec') is configured.".to_string()
    } else if is_nixos {
        concat!(
            "🟡 [4/6] Passwordless execution gateway is not configured yet.\n",
            "   💡 Enable the declarative NixOS module: services.bunkerdesk.enable = true;",
        )
        .to_string()
    } else {
        concat!(
            "🟡 [4/6] Passwordless execution gateway is not configured yet.\n",
            "   💡 Run: sudo bunker setup",
        )
        .to_string()
    }
}

pub(crate) fn parse_nscd_unpreserved_runtime_dir(out: &str) -> bool {
    let mut active = false;
    let mut has_nscd_runtime_dir = false;
    let mut preserved_value = "";

    for line in out.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "ActiveState" => active = val == "active",
            "RuntimeDirectory" => {
                has_nscd_runtime_dir = val.split_whitespace().any(|tok| tok == "nscd");
            }
            "RuntimeDirectoryPreserve" => preserved_value = val,
            _ => {}
        }
    }

    let not_preserved = preserved_value.is_empty() || preserved_value == "no";
    active && has_nscd_runtime_dir && not_preserved
}

fn detect_nscd_unpreserved_runtime_dir() -> bool {
    let Ok(output) = std::process::Command::new("systemctl")
        .args([
            "show",
            "--no-pager",
            "-p",
            "ActiveState",
            "-p",
            "RuntimeDirectory",
            "-p",
            "RuntimeDirectoryPreserve",
            "nscd.service",
        ])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    parse_nscd_unpreserved_runtime_dir(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(test)]
pub(crate) fn format_dns_socket_isolation_report(
    in_host_netns: bool,
    active_bunker: Option<&str>,
    live_sockets: &[PathBuf],
) -> String {
    format_dns_socket_isolation_report_with(in_host_netns, active_bunker, live_sockets, false)
}

pub(crate) fn format_dns_socket_isolation_report_with(
    in_host_netns: bool,
    active_bunker: Option<&str>,
    live_sockets: &[PathBuf],
    nscd_unpreserved: bool,
) -> String {
    let list: Vec<String> = live_sockets
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let in_bunker = !in_host_netns || active_bunker.is_some();
    if in_bunker {
        let scope = match active_bunker {
            Some(name) => format!("bunker namespace '{}'", name),
            None => "this bunker namespace".to_string(),
        };
        if live_sockets.is_empty() {
            format!(
                "🟢 [6/6] No unmasked host NSS/DNS IPC sockets detected in {}.",
                scope
            )
        } else {
            format!(
                concat!(
                    "🔴 [6/6] Unmasked host NSS/DNS IPC socket(s) visible inside {}: {}.\n",
                    "   💡 Re-enter via 'bunker exec' (masks host DNS socket directories automatically) or add InaccessiblePaths= to custom systemd units.",
                ),
                scope,
                list.join(", ")
            )
        }
    } else if nscd_unpreserved {
        if live_sockets.is_empty() {
            concat!(
                "🟡 [6/6] nscd.service is active with RuntimeDirectory=nscd and RuntimeDirectoryPreserve=no.\n",
                "   💡 'bunker exec' is immune via private /run; custom systemd InaccessiblePaths= units need RuntimeDirectoryPreserve=yes on nscd.service.",
            )
            .to_string()
        } else {
            format!(
                concat!(
                    "🟡 [6/6] Detected host NSS/DNS IPC socket(s): {} (nscd.service has RuntimeDirectoryPreserve=no).\n",
                    "   💡 'bunker exec' is immune via private /run; custom systemd InaccessiblePaths= units need RuntimeDirectoryPreserve=yes on nscd.service.",
                ),
                list.join(", ")
            )
        }
    } else if live_sockets.is_empty() {
        "🟢 [6/6] No host NSS/DNS IPC sockets detected on this host.".to_string()
    } else {
        format!(
            concat!(
                "🟢 [6/6] Detected host NSS/DNS IPC socket(s): {}.\n",
                "   💡 'bunker exec' masks host DNS socket directories automatically; add InaccessiblePaths= for custom systemd units.",
            ),
            list.join(", ")
        )
    }
}

/// Handles `bunker doctor [--fix]`.
pub fn handle_doctor_cmd(args: &[String]) -> Result<()> {
    let mut fix = false;
    for arg in args {
        match arg.as_str() {
            "--fix" => fix = true,
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker doctor'. Usage: bunker doctor [--fix]",
                    other
                );
            }
        }
    }

    // [1/6] Host Tools
    let path_env = std::env::var_os("PATH");
    let tools_check = check_host_tools_with(path_env.as_deref(), STANDARD_TOOL_DIRS);
    println!("{}", format_host_tools_report(&tools_check));

    // [2/6] Service Group & Desktop Session Membership
    let euid = unsafe { libc::geteuid() };
    let uid = unsafe { libc::getuid() };
    let username = current_username(uid);
    let group_info = resolve_bunkerdesk_group_info();
    let active_gids = current_active_gids();
    let group_state = classify_group_membership(euid, &username, group_info, &active_gids);
    println!("{}", format_group_report(&group_state));

    // [3/6] Daemon Socket & bunkerd Liveness
    let socket_path =
        std::env::var("BUNKER_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());
    let init_supervisor = detect_init_supervisor();
    let sock_report =
        inspect_daemon_socket_and_liveness_for(Path::new(&socket_path), init_supervisor, |p| {
            let s = p.to_string_lossy();
            query_daemon(&s, &IpcRequest::Ping)
        });
    println!("{}", sock_report);

    // [4/6] Passwordless Execution Gateway
    let gateway_ok =
        is_gateway_configured() || Path::new("/run/current-system/sw/bin/bunker-gate").exists();
    let is_nixos = Path::new("/etc/NIXOS").exists();
    println!("{}", format_gateway_report(gateway_ok, is_nixos));

    // [5/6] Secret & License Storage Permissions
    let issues = audit_secret_permissions();
    if issues.is_empty() {
        println!("🟢 [5/6] All secret and license paths have strict permissions (0600/0700).");
    } else if fix {
        let fixed_count = fix_secret_permissions(&issues)?;
        println!(
            "🟢 [5/6] Remediated permissions on {} path(s) to strict 0600/0700.",
            fixed_count
        );
    } else {
        println!(
            "🟡 [5/6] Found {} secret permission issue(s):",
            issues.len()
        );
        for issue in &issues {
            println!(
                "   - {} (current: {:04o}, expected: {:04o})",
                issue.path.display(),
                issue.current_mode,
                issue.expected_mode
            );
        }
        println!("   💡 Run 'bunker doctor --fix' to remediate.");
    }

    // [6/6] Host NSS/DNS IPC Socket Isolation
    let in_host_netns = is_in_host_netns().unwrap_or(true);
    let active_bunker = detect_active_bunker_netns();
    let live_dns_sockets = detect_live_host_dns_sockets();
    let nscd_unpreserved = if in_host_netns && active_bunker.is_none() {
        detect_nscd_unpreserved_runtime_dir()
    } else {
        false
    };
    println!(
        "{}",
        format_dns_socket_isolation_report_with(
            in_host_netns,
            active_bunker.as_deref(),
            &live_dns_sockets,
            nscd_unpreserved,
        )
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_check_host_tools_with_missing_and_present() {
        let tmp = std::env::temp_dir().join(format!(
            "bunker-doctor-tools-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        // Missing all 3
        let empty = check_host_tools_with(Some(tmp.as_os_str()), &[]);
        assert_eq!(empty.missing, vec!["ip", "wg", "sysctl"]);
        let report = format_host_tools_report(&empty);
        assert!(report.contains("🔴 [1/6]"));
        assert!(report.contains("wireguard-tools"));

        // Create executable ip, wg, sysctl
        for tool in ["ip", "wg", "sysctl"] {
            let p = tmp.join(tool);
            fs::write(
                &p,
                "#!/bin/sh
exit 0
",
            )
            .unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ok = check_host_tools_with(Some(tmp.as_os_str()), &[]);
        assert!(ok.missing.is_empty());
        assert!(format_host_tools_report(&ok).contains("🟢 [1/6]"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_classify_group_membership_states() {
        // Absent
        assert_eq!(
            classify_group_membership(1000, "alice", None, &[1000]),
            GroupCheckState::GroupAbsent
        );

        // Active in current session
        assert_eq!(
            classify_group_membership(
                1000,
                "alice",
                Some((988, vec!["alice".into()])),
                &[1000, 988]
            ),
            GroupCheckState::Active { gid: 988 }
        );

        // Listed in /etc/group, but session has not re-logged in yet
        let pending = classify_group_membership(
            1000,
            "alice",
            Some((988, vec!["bob".into(), "alice".into()])),
            &[1000],
        );
        assert_eq!(
            pending,
            GroupCheckState::PendingRelogin {
                user: "alice".into()
            }
        );
        assert!(format_group_report(&pending).contains("newgrp bunkerdesk"));

        // Not a member at all
        let not_member =
            classify_group_membership(1000, "alice", Some((988, vec!["bob".into()])), &[1000]);
        assert_eq!(
            not_member,
            GroupCheckState::NotMember {
                user: "alice".into()
            }
        );
        assert!(format_group_report(&not_member).contains("usermod -aG bunkerdesk alice"));
    }

    #[test]
    fn test_parse_group_entry_from_etc_group() {
        let sample = "root:x:0:
bunkerdesk:x:992:alice,bob
users:x:100:
";
        let parsed = parse_group_entry_from_etc_group(sample, "bunkerdesk").unwrap();
        assert_eq!(parsed.0, 992);
        assert_eq!(parsed.1, vec!["alice".to_string(), "bob".to_string()]);
        assert_eq!(parse_group_entry_from_etc_group(sample, "missing"), None);
    }

    #[test]
    fn test_inspect_daemon_socket_and_liveness() {
        let missing = Path::new("/tmp/bunkerdesk-nonexistent-doctor-test.sock");
        let missing_msg = inspect_daemon_socket_and_liveness_with(missing, |_| {
            panic!("ping must not be called when socket is missing")
        });
        assert!(missing_msg.contains("🔴 [3/6]"));
        assert!(missing_msg.contains("does not exist"));

        let tmp = std::env::temp_dir().join(format!(
            "bunker-doctor-sock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let sock_path = tmp.join("daemon.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660)).unwrap();

        let ok_msg = inspect_daemon_socket_and_liveness_with(&sock_path, |_| Ok(IpcResponse::Pong));
        assert!(ok_msg.contains("🟢 [3/6]"));
        assert!(ok_msg.contains("PONG"));

        let perm_err_msg = inspect_daemon_socket_and_liveness_with(&sock_path, |_| {
            Err(anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "permission denied",
            )))
        });
        assert!(perm_err_msg.contains("🟡 [3/6]"));
        assert!(perm_err_msg.contains("Check [2/6]"));

        let dead_msg = inspect_daemon_socket_and_liveness_with(&sock_path, |_| {
            Err(anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection refused",
            )))
        });
        assert!(dead_msg.contains("🔴 [3/6]"));
        assert!(dead_msg.contains("systemctl restart bunkerd.service"));

        let runit_missing =
            inspect_daemon_socket_and_liveness_for(missing, InitSupervisor::Runit, |_| {
                panic!("ping must not be called when socket is missing")
            });
        assert!(runit_missing
            .contains("sudo ln -s /etc/sv/bunkerd /var/service/ && sudo sv start bunkerd"));

        let runit_dead =
            inspect_daemon_socket_and_liveness_for(&sock_path, InitSupervisor::Runit, |_| {
                Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "connection refused",
                )))
            });
        assert!(runit_dead.contains("sudo sv restart bunkerd"));

        let sysv_missing =
            inspect_daemon_socket_and_liveness_for(missing, InitSupervisor::SysVOrOpenRc, |_| {
                panic!("ping must not be called when socket is missing")
            });
        assert!(sysv_missing.contains("sudo service bunkerd start"));

        let sysv_dead = inspect_daemon_socket_and_liveness_for(
            &sock_path,
            InitSupervisor::SysVOrOpenRc,
            |_| {
                Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "connection refused",
                )))
            },
        );
        assert!(sysv_dead.contains("sudo service bunkerd restart"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_format_dns_socket_isolation_report_states() {
        let sockets = vec![
            PathBuf::from("/run/nscd/socket"),
            PathBuf::from("/run/avahi-daemon/socket"),
        ];

        // Inside unnamed bunker, clean
        let bunker_clean = format_dns_socket_isolation_report(false, None, &[]);
        assert!(bunker_clean.contains("🟢 [6/6]"));
        assert!(bunker_clean.contains("this bunker namespace"));

        // Named bunker detected even if in_host_netns fell back to true, clean
        let named_clean = format_dns_socket_isolation_report(true, Some("vpn"), &[]);
        assert!(named_clean.contains("🟢 [6/6]"));
        assert!(named_clean.contains("bunker namespace 'vpn'"));

        // Inside bunker, unmasked sockets exposed
        let bunker_leaked = format_dns_socket_isolation_report(false, None, &sockets);
        assert!(bunker_leaked.contains("🔴 [6/6]"));
        assert!(bunker_leaked.contains("this bunker namespace"));
        assert!(bunker_leaked.contains("/run/nscd/socket"));
        assert!(bunker_leaked.contains("/run/avahi-daemon/socket"));
        assert!(bunker_leaked.contains("bunker exec"));
        assert!(bunker_leaked.contains("InaccessiblePaths="));

        // Named bunker, unmasked sockets exposed
        let named_leaked = format_dns_socket_isolation_report(true, Some("vpn"), &sockets);
        assert!(named_leaked.contains("🔴 [6/6]"));
        assert!(named_leaked.contains("bunker namespace 'vpn'"));
        assert!(named_leaked.contains("/run/nscd/socket"));

        // On host, no sockets
        let host_clean = format_dns_socket_isolation_report(true, None, &[]);
        assert!(host_clean.contains("🟢 [6/6]"));
        assert!(host_clean.contains("No host NSS/DNS IPC sockets"));

        // On host, sockets present (informational green)
        let host_with_sockets = format_dns_socket_isolation_report(true, None, &sockets);
        assert!(host_with_sockets.contains("🟢 [6/6]"));
        assert!(host_with_sockets.contains("/run/nscd/socket"));
        assert!(host_with_sockets.contains("/run/avahi-daemon/socket"));
        assert!(host_with_sockets.contains("bunker exec"));
        assert!(host_with_sockets.contains("InaccessiblePaths="));

        // On host, nscd active with unpreserved RuntimeDirectory=nscd -> yellow warning
        let host_nscd_warn = format_dns_socket_isolation_report_with(true, None, &sockets, true);
        assert!(host_nscd_warn.contains("🟡 [6/6]"));
        assert!(host_nscd_warn.contains("bunker exec"));
        assert!(host_nscd_warn.contains("private /run"));
        assert!(host_nscd_warn.contains("RuntimeDirectoryPreserve=yes"));
        assert!(host_nscd_warn.contains("InaccessiblePaths="));
    }

    #[test]
    fn test_parse_nscd_unpreserved_runtime_dir() {
        assert!(parse_nscd_unpreserved_runtime_dir(
            "ActiveState=active\nRuntimeDirectory=nscd\nRuntimeDirectoryPreserve=no\n"
        ));
        assert!(parse_nscd_unpreserved_runtime_dir(
            "ActiveState=active\nRuntimeDirectory=foo nscd bar\nRuntimeDirectoryPreserve=\n"
        ));
        assert!(!parse_nscd_unpreserved_runtime_dir(
            "ActiveState=active\nRuntimeDirectory=nscd\nRuntimeDirectoryPreserve=yes\n"
        ));
        assert!(!parse_nscd_unpreserved_runtime_dir(
            "ActiveState=inactive\nRuntimeDirectory=nscd\nRuntimeDirectoryPreserve=no\n"
        ));
        assert!(!parse_nscd_unpreserved_runtime_dir(
            "ActiveState=active\nRuntimeDirectory=nscd-other\nRuntimeDirectoryPreserve=no\n"
        ));
    }
}
