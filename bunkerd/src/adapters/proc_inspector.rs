//! Adapter module for zero-overhead Linux `/proc` process inspection and
//! Zero-Trust signal control (`SIGSTOP`, `SIGCONT`, `SIGKILL`) scoped to
//! isolated network namespaces (`/run/netns/<name>`).
//!
//! Matches processes strictly by kernel namespace inode `(dev, ino)` rather than
//! IP addresses so concurrent bunkers with identical internal tunnel IPs never collide.

use crate::adapters::tunnel_manager::validate_identifier;
use anyhow::{Context, Result};
use bunker_ipc::{ProcessInfo, ProcessState};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Maximum byte length for `/proc/<pid>/cmdline` in `ProcessInfo` to protect the 64 KB IPC frame limit.
const MAX_CMDLINE_BYTES: usize = 256;

/// Kernel namespace identity `(st_dev, st_ino)` for `/run/netns/<name>` and `/proc/<pid>/ns/net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NetnsId {
    dev: u64,
    ino: u64,
}

impl NetnsId {
    fn from_proc_ns_path(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)
            .with_context(|| format!("Failed to read namespace metadata for {}", path.display()))?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    fn from_bunker_netns_file(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("Failed to inspect bunker namespace {}", path.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "Security violation: bunker namespace path {} is a symlink",
                path.display()
            );
        }
        let id = Self {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        for host_ns in ["/proc/self/ns/net", "/proc/1/ns/net"] {
            if let Ok(host_id) = Self::from_proc_ns_path(Path::new(host_ns)) {
                if id == host_id {
                    anyhow::bail!(
                        "Security violation: bunker namespace {} matches host {}",
                        path.display(),
                        host_ns
                    );
                }
            }
        }
        Ok(id)
    }
}

/// Truncates `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Parses raw `/proc/<pid>/cmdline` bytes by replacing NUL separators with spaces,
/// trimming whitespace, falling back to `fallback_comm` when empty, and truncating
/// safely on a UTF-8 boundary to `MAX_CMDLINE_BYTES` (256 bytes).
pub fn parse_cmdline(raw: &[u8], fallback_comm: &str) -> String {
    let normalized: Vec<u8> = raw.iter().map(|&b| if b == 0 { b' ' } else { b }).collect();
    let decoded = String::from_utf8_lossy(&normalized);
    let trimmed = decoded.trim();
    let selected = if trimmed.is_empty() {
        fallback_comm.trim()
    } else {
        trimmed
    };
    truncate_utf8_bytes(selected, MAX_CMDLINE_BYTES)
}

/// Parses `/proc/<pid>/stat` content to extract the process execution state.
///
/// Locates the **last** `')'` character so process names containing spaces or
/// parentheses (e.g. `(Web Content)` or `(foo)bar)`) are handled safely, then
/// maps `'T'` and `'t'` to `ProcessState::Paused` and all other states to
/// `ProcessState::Running`.
pub fn parse_proc_stat_state(stat_content: &str) -> ProcessState {
    let Some(close_idx) = stat_content.rfind(')') else {
        return ProcessState::Running;
    };
    let after_comm = stat_content[close_idx + 1..].trim_start();
    match after_comm.chars().next() {
        Some('T') | Some('t') => ProcessState::Paused,
        _ => ProcessState::Running,
    }
}

/// Returns `true` if `/proc/<pid>/stat` represents a zombie (`'Z'`) or dead (`'X'`) process.
///
/// Locates the **last** `')'` character so process names containing spaces or
/// parentheses are parsed safely.
pub(crate) fn is_proc_stat_zombie(stat: &str) -> bool {
    let Some(close_idx) = stat.rfind(')') else {
        return false;
    };
    let after_comm = stat[close_idx + 1..].trim_start();
    matches!(after_comm.chars().next(), Some('Z') | Some('X'))
}

/// Validates that `target_pid` is safe to signal under Zero-Trust rules.
///
/// Rejects PID `0` (process group), PID `1` (init/systemd), and `std::process::id()` (self).
pub fn validate_target_pid(target_pid: u32) -> Result<()> {
    if target_pid == 0 || target_pid == 1 || target_pid == std::process::id() {
        anyhow::bail!(
            "Refusing to signal protected PID {} (zero-trust safety guard)",
            target_pid
        );
    }
    Ok(())
}

/// Collects running/paused processes for all requested bunker namespaces in a single `/proc` pass.
///
/// Returns a map from `netns_name` to a `Vec<ProcessInfo>` sorted ascending by `pid`.
pub fn collect_processes_by_netns(netns_names: &[String]) -> HashMap<String, Vec<ProcessInfo>> {
    let mut id_to_name: HashMap<NetnsId, String> = HashMap::new();
    let mut result: HashMap<String, Vec<ProcessInfo>> = HashMap::new();

    for name in netns_names {
        if validate_identifier("netns_name", name).is_err() {
            continue;
        }
        let path_str = format!("/run/netns/{}", name);
        if let Ok(ns_id) = NetnsId::from_bunker_netns_file(Path::new(&path_str)) {
            id_to_name.insert(ns_id, name.clone());
            result.entry(name.clone()).or_default();
        }
    }

    if id_to_name.is_empty() {
        return result;
    }

    let Ok(entries) = fs::read_dir("/proc") else {
        return result;
    };

    for entry in entries.flatten() {
        let Ok(name_os) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name_os.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }

        let ns_path = format!("/proc/{}/ns/net", pid);
        let Ok(proc_ns_id) = NetnsId::from_proc_ns_path(Path::new(&ns_path)) else {
            continue;
        };

        let Some(netns_name) = id_to_name.get(&proc_ns_id) else {
            continue;
        };

        let comm_path = format!("/proc/{}/comm", pid);
        let Ok(comm_raw) = fs::read_to_string(&comm_path) else {
            continue;
        };
        let comm = comm_raw.trim().to_string();

        let cmdline_path = format!("/proc/{}/cmdline", pid);
        let cmdline = match fs::read(&cmdline_path) {
            Ok(bytes) => parse_cmdline(&bytes, &comm),
            Err(_) => truncate_utf8_bytes(&comm, MAX_CMDLINE_BYTES),
        };

        let stat_path = format!("/proc/{}/stat", pid);
        let Ok(stat_raw) = fs::read_to_string(&stat_path) else {
            continue;
        };
        let state = parse_proc_stat_state(&stat_raw);

        if let Some(list) = result.get_mut(netns_name) {
            list.push(ProcessInfo {
                pid,
                comm,
                cmdline,
                state,
            });
        }
    }

    for list in result.values_mut() {
        list.sort_by_key(|p| p.pid);
    }

    result
}

/// Returns a human-readable label for a POSIX signal number.
fn signal_label(signal: libc::c_int) -> &'static str {
    match signal {
        libc::SIGSTOP => "SIGSTOP",
        libc::SIGCONT => "SIGCONT",
        libc::SIGTERM => "SIGTERM",
        libc::SIGKILL => "SIGKILL",
        _ => "SIGNAL",
    }
}

/// Verifies that `target_pid` currently belongs to `expected_ns_id` and sends `signal`.
fn verify_and_kill_pid(
    target_pid: u32,
    expected_ns_id: NetnsId,
    netns: &str,
    signal: libc::c_int,
) -> Result<()> {
    validate_target_pid(target_pid)?;

    let proc_ns_path = format!("/proc/{}/ns/net", target_pid);
    let proc_ns_id = NetnsId::from_proc_ns_path(Path::new(&proc_ns_path)).with_context(|| {
        format!(
            "PID {} is not accessible or exited before signaling in bunker '{}'",
            target_pid, netns
        )
    })?;

    if proc_ns_id != expected_ns_id {
        anyhow::bail!(
            "PID {} does not belong to bunker namespace '{}' (namespace mismatch)",
            target_pid,
            netns
        );
    }

    let rc = unsafe { libc::kill(target_pid as libc::pid_t, signal) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!(
            "Failed to send {} to PID {} in bunker '{}': {}",
            signal_label(signal),
            target_pid,
            netns,
            err
        );
    }

    Ok(())
}

/// Sends a POSIX signal (`SIGSTOP`, `SIGCONT`, or `SIGKILL`) to a specific PID or all
/// processes inside the isolated bunker namespace `netns`.
///
/// Enforces Zero-Trust safety guards:
/// - Validates `netns` identifier and verifies `/run/netns/<netns>` exists.
/// - Refuses to signal PID `0`, PID `1`, or the daemon's own PID.
/// - Re-verifies `/proc/<pid>/ns/net` `(dev, ino)` equality immediately before `libc::kill`
///   to prevent PID-reuse races and cross-namespace signaling.
pub fn signal_bunker_target(netns: &str, pid: Option<u32>, signal: libc::c_int) -> Result<String> {
    validate_identifier("netns_name", netns)?;

    let netns_path = format!("/run/netns/{}", netns);
    if fs::symlink_metadata(&netns_path).is_err() {
        anyhow::bail!("Bunker namespace '{}' does not exist", netns);
    }
    let expected_ns_id = NetnsId::from_bunker_netns_file(Path::new(&netns_path))?;

    if let Some(target_pid) = pid {
        verify_and_kill_pid(target_pid, expected_ns_id, netns, signal)?;
        return Ok(format!(
            "Sent {} to PID {} in bunker '{}'",
            signal_label(signal),
            target_pid,
            netns
        ));
    }

    let netns_list = vec![netns.to_string()];
    let mut by_ns = collect_processes_by_netns(&netns_list);
    let procs = by_ns.remove(netns).unwrap_or_default();

    let mut signaled_count = 0usize;
    for proc_info in procs {
        if validate_target_pid(proc_info.pid).is_err() {
            continue;
        }
        let proc_ns_path = format!("/proc/{}/ns/net", proc_info.pid);
        let Ok(proc_ns_id) = NetnsId::from_proc_ns_path(Path::new(&proc_ns_path)) else {
            continue;
        };
        if proc_ns_id != expected_ns_id {
            continue;
        }

        let rc = unsafe { libc::kill(proc_info.pid as libc::pid_t, signal) };
        if rc == 0 {
            signaled_count += 1;
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            anyhow::bail!(
                "Failed to send {} to PID {} in bunker '{}': {}",
                signal_label(signal),
                proc_info.pid,
                netns,
                err
            );
        }
    }

    Ok(format!(
        "Sent {} to {} process(es) in bunker '{}'",
        signal_label(signal),
        signaled_count,
        netns
    ))
}

/// Checks whether `target_pid` is still alive in `expected_ns_id` and not a zombie/dead process.
fn is_pid_alive_in_netns(target_pid: u32, expected_ns_id: NetnsId) -> bool {
    let proc_ns_path = format!("/proc/{}/ns/net", target_pid);
    let Ok(proc_ns_id) = NetnsId::from_proc_ns_path(Path::new(&proc_ns_path)) else {
        return false;
    };
    if proc_ns_id != expected_ns_id {
        return false;
    }
    let stat_path = format!("/proc/{}/stat", target_pid);
    let Ok(stat_raw) = fs::read_to_string(&stat_path) else {
        return false;
    };
    !is_proc_stat_zombie(&stat_raw)
}

/// Maximum number of polling intervals while waiting for processes to exit after `SIGTERM`.
const GRACEFUL_POLL_ATTEMPTS: usize = 20;

/// Delay between polling intervals during graceful shutdown (`20 * 150ms = 3s`).
const GRACEFUL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);

/// Performs graceful `SIGTERM` -> optional `SIGCONT` -> poll -> `SIGKILL` escalation using injected hooks.
fn terminate_bunker_target_with<SendSig, IsAlive, Sleep>(
    netns: &str,
    targets: &[(u32, ProcessState)],
    mut send_signal: SendSig,
    mut is_alive: IsAlive,
    mut sleep_fn: Sleep,
) -> Result<String>
where
    SendSig: FnMut(u32, libc::c_int) -> Result<bool>,
    IsAlive: FnMut(u32) -> bool,
    Sleep: FnMut(std::time::Duration),
{
    if targets.is_empty() {
        return Ok(format!(
            "No active processes to terminate in bunker '{}'",
            netns
        ));
    }

    let mut remaining: Vec<u32> = Vec::with_capacity(targets.len());
    let mut termed_count = 0usize;

    for &(target_pid, state) in targets {
        if send_signal(target_pid, libc::SIGTERM)? {
            termed_count += 1;
            remaining.push(target_pid);
            if state == ProcessState::Paused {
                let _ = send_signal(target_pid, libc::SIGCONT)?;
            }
        }
    }

    if remaining.is_empty() {
        return Ok(format!(
            "No active processes to terminate in bunker '{}'",
            netns
        ));
    }

    for _ in 0..GRACEFUL_POLL_ATTEMPTS {
        remaining.retain(|&p| is_alive(p));
        if remaining.is_empty() {
            return Ok(format!(
                "Gracefully terminated {} process(es) with SIGTERM in bunker '{}'",
                termed_count, netns
            ));
        }
        sleep_fn(GRACEFUL_POLL_INTERVAL);
    }

    remaining.retain(|&p| is_alive(p));
    if remaining.is_empty() {
        return Ok(format!(
            "Gracefully terminated {} process(es) with SIGTERM in bunker '{}'",
            termed_count, netns
        ));
    }

    let mut killed_count = 0usize;
    for target_pid in remaining {
        if send_signal(target_pid, libc::SIGKILL)? {
            killed_count += 1;
        }
    }

    Ok(format!(
        "Sent SIGTERM to {} process(es) and escalated SIGKILL to {} remaining process(es) in bunker '{}'",
        termed_count, killed_count, netns
    ))
}

/// Terminates a specific PID or all processes inside the isolated bunker namespace `netns`.
///
/// When `force` is `true`, delegates directly to [`signal_bunker_target`] with `SIGKILL`.
/// Otherwise sends `SIGTERM` (plus `SIGCONT` for paused processes), polls up to 20 x 150 ms
/// (3 seconds) while ignoring `'Z'`/`'X'` zombies, and escalates any surviving processes to
/// `SIGKILL` after re-verifying `(dev, ino)` namespace identity.
///
/// # Arguments
///
/// * `netns` - Target bunker namespace name.
/// * `pid` - Optional specific process ID; `None` targets all processes in the namespace.
/// * `force` - When `true`, skips graceful `SIGTERM` and immediately sends `SIGKILL`.
///
/// # Errors
///
/// Returns an error if `netns` is invalid, missing, a symlink, matches the host namespace,
/// or if signaling a target PID fails with an error other than `ESRCH`.
pub fn terminate_bunker_target(netns: &str, pid: Option<u32>, force: bool) -> Result<String> {
    if force {
        return signal_bunker_target(netns, pid, libc::SIGKILL);
    }

    validate_identifier("netns_name", netns)?;

    let netns_path = format!("/run/netns/{}", netns);
    if fs::symlink_metadata(&netns_path).is_err() {
        anyhow::bail!("Bunker namespace '{}' does not exist", netns);
    }
    let expected_ns_id = NetnsId::from_bunker_netns_file(Path::new(&netns_path))?;

    let targets: Vec<(u32, ProcessState)> = if let Some(target_pid) = pid {
        validate_target_pid(target_pid)?;
        let proc_ns_path = format!("/proc/{}/ns/net", target_pid);
        let proc_ns_id =
            NetnsId::from_proc_ns_path(Path::new(&proc_ns_path)).with_context(|| {
                format!(
                    "PID {} is not accessible or exited before signaling in bunker '{}'",
                    target_pid, netns
                )
            })?;
        if proc_ns_id != expected_ns_id {
            anyhow::bail!(
                "PID {} does not belong to bunker namespace '{}' (namespace mismatch)",
                target_pid,
                netns
            );
        }
        let stat_path = format!("/proc/{}/stat", target_pid);
        let state = fs::read_to_string(&stat_path)
            .map(|s| parse_proc_stat_state(&s))
            .unwrap_or(ProcessState::Running);
        vec![(target_pid, state)]
    } else {
        let netns_list = vec![netns.to_string()];
        let mut by_ns = collect_processes_by_netns(&netns_list);
        by_ns
            .remove(netns)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| validate_target_pid(p.pid).is_ok())
            .map(|p| (p.pid, p.state))
            .collect()
    };

    terminate_bunker_target_with(
        netns,
        &targets,
        |target_pid, signal| {
            if validate_target_pid(target_pid).is_err() {
                return Ok(false);
            }
            let proc_ns_path = format!("/proc/{}/ns/net", target_pid);
            let Ok(proc_ns_id) = NetnsId::from_proc_ns_path(Path::new(&proc_ns_path)) else {
                return Ok(false);
            };
            if proc_ns_id != expected_ns_id {
                return Ok(false);
            }
            let rc = unsafe { libc::kill(target_pid as libc::pid_t, signal) };
            if rc == 0 {
                Ok(true)
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    Ok(false)
                } else {
                    anyhow::bail!(
                        "Failed to send {} to PID {} in bunker '{}': {}",
                        signal_label(signal),
                        target_pid,
                        netns,
                        err
                    );
                }
            }
        },
        |target_pid| is_pid_alive_in_netns(target_pid, expected_ns_id),
        std::thread::sleep,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_stat_state_variants() {
        let normal_r = "1234 (bash) R 1000 1234 1234 0 -1 4194304 100 0 0 0 1 0 0 20 0 1 0";
        assert_eq!(parse_proc_stat_state(normal_r), ProcessState::Running);

        let spaces_s = "5678 (Web Content) S 1234 5678 5678 0 -1 4194304 100 0 0 0 1 0 0 20 0 1 0";
        assert_eq!(parse_proc_stat_state(spaces_s), ProcessState::Running);

        let parens_t_upper =
            "9012 ((foo)bar) T 1234 9012 9012 0 -1 4194304 100 0 0 0 1 0 0 20 0 1 0";
        assert_eq!(parse_proc_stat_state(parens_t_upper), ProcessState::Paused);

        let parens_t_lower =
            "9013 (gdb (target)) t 1234 9013 9013 0 -1 4194304 100 0 0 0 1 0 0 20 0 1 0";
        assert_eq!(parse_proc_stat_state(parens_t_lower), ProcessState::Paused);
    }

    #[test]
    fn test_parse_cmdline_nul_splitting_and_utf8_truncation() {
        let raw = b"/usr/bin/firefox\0--no-remote\0--profile\0/tmp/prof\0";
        assert_eq!(
            parse_cmdline(raw, "firefox"),
            "/usr/bin/firefox --no-remote --profile /tmp/prof"
        );

        // Empty cmdline falls back to comm
        assert_eq!(parse_cmdline(b"\0\0", "kworker"), "kworker");

        // Multi-byte UTF-8 string exceeding 256 bytes must truncate cleanly on char boundary
        let multibyte = "é".repeat(200); // 400 bytes (2 bytes per char)
        let truncated = parse_cmdline(multibyte.as_bytes(), "fallback");
        assert!(truncated.len() <= MAX_CMDLINE_BYTES);
        assert_eq!(truncated.len(), 256);
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());

        // Odd boundary: 1 ASCII byte + 150 2-byte chars = 301 bytes -> max 255 bytes
        let mixed = format!("a{}", "ö".repeat(150));
        let truncated_mixed = parse_cmdline(mixed.as_bytes(), "fallback");
        assert!(truncated_mixed.len() <= MAX_CMDLINE_BYTES);
        assert_eq!(truncated_mixed.len(), 255);
    }

    #[test]
    fn test_signal_safety_guards_reject_protected_pids_and_invalid_netns() {
        assert!(validate_target_pid(0).is_err());
        assert!(validate_target_pid(1).is_err());
        assert!(validate_target_pid(std::process::id()).is_err());
        assert!(validate_target_pid(999_999).is_ok());

        let err_pid0 = signal_bunker_target("vpn", Some(0), libc::SIGSTOP)
            .expect_err("PID 0 must be rejected");
        assert!(
            err_pid0.to_string().contains("does not exist")
                || err_pid0.to_string().contains("protected PID")
        );

        let err_invalid_ns = signal_bunker_target("../etc", Some(1234), libc::SIGSTOP)
            .expect_err("Invalid netns must be rejected");
        assert!(err_invalid_ns.to_string().contains("Invalid netns_name"));
    }

    #[test]
    fn test_netns_id_from_bunker_netns_file_rejects_symlink() {
        let temp_dir = std::env::temp_dir().join(format!(
            "bunkerdesk_proc_inspector_symlink_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let real_file = temp_dir.join("real_ns");
        let link_file = temp_dir.join("link_ns");
        fs::write(&real_file, b"stub").unwrap();
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

        let err = NetnsId::from_bunker_netns_file(&link_file)
            .expect_err("symlinked netns file must be rejected");
        assert!(err.to_string().contains("symlink"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_is_proc_stat_zombie_variants() {
        assert!(!is_proc_stat_zombie("123 (bash) S 1 123 123"));
        assert!(!is_proc_stat_zombie("124 (Web Content) R 1 124 124"));
        assert!(is_proc_stat_zombie("125 (defunct) Z 1 125 125"));
        assert!(is_proc_stat_zombie("126 ((foo)bar) X 1 126 126"));
        assert!(!is_proc_stat_zombie("127 ((foo)bar) T 1 127 127"));
        assert!(!is_proc_stat_zombie("malformed-stat-line"));
    }

    #[test]
    fn test_terminate_helper_zero_processes_returns_without_sleep() {
        let mut slept = 0usize;
        let mut signals = Vec::new();
        let msg = terminate_bunker_target_with(
            "vpn",
            &[],
            |pid, sig| {
                signals.push((pid, sig));
                Ok(true)
            },
            |_| true,
            |_| slept += 1,
        )
        .unwrap();
        assert!(msg.contains("No active processes"));
        assert_eq!(slept, 0);
        assert!(signals.is_empty());
    }

    #[test]
    fn test_terminate_helper_graceful_and_paused_sigcont() {
        let mut signals = Vec::new();
        let mut polls = 0usize;
        let mut sleeps = 0usize;

        let msg = terminate_bunker_target_with(
            "vpn",
            &[(4001, ProcessState::Running), (4002, ProcessState::Paused)],
            |pid, sig| {
                signals.push((pid, sig));
                Ok(true)
            },
            |_| {
                polls += 1;
                // Both exit after the first sleep.
                polls <= 2
            },
            |_| sleeps += 1,
        )
        .unwrap();

        assert!(msg.contains("Gracefully terminated 2"));
        assert_eq!(sleeps, 1);
        assert_eq!(
            signals,
            vec![
                (4001, libc::SIGTERM),
                (4002, libc::SIGTERM),
                (4002, libc::SIGCONT),
            ]
        );
    }

    #[test]
    fn test_terminate_helper_escalates_to_sigkill_after_timeout() {
        let mut signals = Vec::new();
        let mut sleeps = 0usize;

        let msg = terminate_bunker_target_with(
            "vpn",
            &[(5001, ProcessState::Running)],
            |pid, sig| {
                signals.push((pid, sig));
                Ok(true)
            },
            |_| true,
            |_| sleeps += 1,
        )
        .unwrap();

        assert!(msg.contains("escalated SIGKILL to 1"));
        assert_eq!(sleeps, GRACEFUL_POLL_ATTEMPTS);
        assert_eq!(signals, vec![(5001, libc::SIGTERM), (5001, libc::SIGKILL)]);
    }
}
