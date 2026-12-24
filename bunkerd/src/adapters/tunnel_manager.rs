//! Adapter module for managing the lifecycle of isolated WireGuard network namespaces
//! (`UpBunker` and `DownBunker` operations).
//!
//! Supports both desktop (`vpn`) and headless (`vpn-relay`) bunker modes, disables IPv6 inside
//! the namespace to prevent leaks, configures `/etc/netns/<name>/resolv.conf`, launches an
//! in-bunker UDP/TCP DNS forwarder on `127.0.0.53:53` for Snap compatibility, and sets up
//! the WireGuard interface and routing table.

use crate::adapters::dns_forwarder::{
    start_dns_forwarder, stop_dns_forwarder, validate_upstream_dns_ipv4,
};
use crate::adapters::event_log::record_tunnel_event;
use anyhow::{Context, Result};
pub use bunker_ipc::resolve_endpoint_to_ipv4;
use bunker_ipc::{BunkerInstance, BunkerMode, BunkerUpRequest, TunnelEventKind};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Non-secret operational metadata persisted in volatile `/run` storage across `bunkerd` restarts.
///
/// Cryptographic keys (`private_key`, `preshared_key`) are strictly excluded.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct PersistedManagedTunnel {
    pub interface_name: String,
    pub endpoint_raw: String,
    pub peer_public_key: String,
    pub persistent_keepalive: u16,
    pub dns_ipv4: String,
    #[serde(default)]
    pub has_preshared_key: bool,
}

/// In-memory metadata for a WireGuard tunnel actively managed by `bunkerd`.
///
/// External system bunkers (not created via `bring_up_bunker`) are intentionally absent
/// from this registry and remain strictly read-only.
#[derive(Debug, Clone)]
pub(crate) struct ManagedTunnelEntry {
    pub interface_name: String,
    pub endpoint_raw: String,
    pub peer_public_key: String,
    pub persistent_keepalive: u16,
    pub dns_ipv4: String,
    pub has_preshared_key: bool,
    pub consecutive_failures: u32,
    pub heal_attempts: u32,
    pub next_retry_at: Option<Instant>,
    pub last_hint: Option<String>,
}

static MANAGED_TUNNELS: OnceLock<Mutex<HashMap<String, ManagedTunnelEntry>>> = OnceLock::new();
static MANAGED_REGISTRY_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static PSK_CACHE: OnceLock<Mutex<HashMap<(String, String), bool>>> = OnceLock::new();

fn managed_registry() -> &'static Mutex<HashMap<String, ManagedTunnelEntry>> {
    MANAGED_TUNNELS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn psk_cache() -> &'static Mutex<HashMap<(String, String), bool>> {
    PSK_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prune_psk_cache_for_netns(netns_name: &str) {
    if let Ok(mut guard) = psk_cache().lock() {
        guard.retain(|(ns, _), _| ns != netns_name);
    }
}

/// Returns `true` if `wg show <iface>` output indicates a configured preshared key.
///
/// Strictly parses human-readable `wg show <iface>` output (which redacts secret bytes
/// as `(hidden)`); callers must never invoke `wg show dump` or `preshared-keys`.
pub(crate) fn parse_wg_show_has_psk(out: &str) -> bool {
    out.lines()
        .any(|line| line.trim().starts_with("preshared key:"))
}

fn query_wg_show_output(netns: &str, iface: &str) -> Option<String> {
    if validate_identifier("netns_name", netns).is_err()
        || validate_identifier("interface_name", iface).is_err()
    {
        return None;
    }
    let output = Command::new("ip")
        .args(["netns", "exec", netns, "wg", "show", iface])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn tunnel_has_preshared_key_with<F>(
    netns: &str,
    iface: &str,
    registry: &HashMap<String, ManagedTunnelEntry>,
    cache: &mut HashMap<(String, String), bool>,
    probe_fn: F,
) -> bool
where
    F: FnOnce(&str, &str) -> Option<String>,
{
    if let Some(entry) = registry.get(netns) {
        return entry.has_preshared_key;
    }
    let key = (netns.to_string(), iface.to_string());
    if let Some(&cached) = cache.get(&key) {
        return cached;
    }
    let detected = probe_fn(netns, iface).is_some_and(|out| parse_wg_show_has_psk(&out));
    cache.insert(key, detected);
    detected
}

/// Reports whether a WireGuard tunnel peer has a post-quantum preshared key (PSK) configured.
///
/// Returns `false` for Air-Gapped or inactive namespaces. Managed tunnels are answered in O(1)
/// from the in-memory registry; unmanaged external tunnels are probed once via
/// `ip netns exec <netns> wg show <iface>` and cached per `(netns, iface)`.
pub fn tunnel_has_preshared_key(
    netns: &str,
    iface: &str,
    is_air_gapped: bool,
    netns_exists: bool,
    iface_exists: bool,
) -> bool {
    if is_air_gapped || !netns_exists || !iface_exists {
        return false;
    }
    let Ok(reg) = managed_registry().lock() else {
        return false;
    };
    let Ok(mut cache) = psk_cache().lock() else {
        return false;
    };
    tunnel_has_preshared_key_with(netns, iface, &reg, &mut cache, query_wg_show_output)
}

fn managed_registry_path_store() -> &'static Mutex<Option<PathBuf>> {
    MANAGED_REGISTRY_PATH.get_or_init(|| Mutex::new(None))
}

/// Derives the volatile RAM registry path from the active daemon socket path.
pub fn derive_managed_registry_path(socket_path: &str) -> PathBuf {
    if socket_path == bunker_ipc::DEFAULT_SOCKET_PATH {
        PathBuf::from("/run/bunkerdesk/managed_tunnels.bin")
    } else {
        PathBuf::from(format!("{}.managed", socket_path))
    }
}

/// Configures the volatile RAM registry path from the active daemon socket path.
pub fn set_managed_registry_path_from_socket(socket_path: &str) {
    let path = derive_managed_registry_path(socket_path);
    if let Ok(mut guard) = managed_registry_path_store().lock() {
        *guard = Some(path);
    }
}

fn current_managed_registry_path() -> Option<PathBuf> {
    managed_registry_path_store()
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "Security violation: refusing symlink at volatile registry path {}",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "Failed to inspect metadata of volatile registry path {}",
                path.display()
            )
        }),
    }
}

pub(crate) fn save_persisted_registry(
    path: &Path,
    registry: &HashMap<String, ManagedTunnelEntry>,
) -> Result<()> {
    reject_if_symlink(path)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create parent directory {} for volatile registry",
                    parent.display()
                )
            })?;
        }
    }

    let persisted: HashMap<String, PersistedManagedTunnel> = registry
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                PersistedManagedTunnel {
                    interface_name: v.interface_name.clone(),
                    endpoint_raw: v.endpoint_raw.clone(),
                    peer_public_key: v.peer_public_key.clone(),
                    persistent_keepalive: v.persistent_keepalive,
                    dns_ipv4: v.dns_ipv4.clone(),
                    has_preshared_key: v.has_preshared_key,
                },
            )
        })
        .collect();

    let payload =
        bincode::serialize(&persisted).context("Failed to serialize managed tunnel registry")?;
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    reject_if_symlink(&tmp_path)?;

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| {
                format!(
                    "Failed to open temp volatile registry {} with mode 0600",
                    tmp_path.display()
                )
            })?;
        file.write_all(&payload)
            .context("Failed to write volatile registry payload")?;
        file.sync_all()
            .context("Failed to sync volatile registry temp file")?;
    }

    if unsafe { libc::geteuid() } == 0 && path.starts_with("/run/bunkerdesk") {
        if let Some((svc_uid, svc_gid)) = crate::adapters::unix_socket::resolve_bunkerdesk_uid_gid()
        {
            let _ = std::os::unix::fs::lchown(&tmp_path, Some(svc_uid), Some(svc_gid));
        }
    }

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "Failed to atomically rename {} -> {}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

fn save_persisted_registry_if_configured(registry: &HashMap<String, ManagedTunnelEntry>) {
    if let Some(path) = current_managed_registry_path() {
        if let Err(err) = save_persisted_registry(&path, registry) {
            eprintln!(
                "⚠️  [bunkerd] Failed to persist volatile managed tunnel registry: {:#}",
                err
            );
        }
    }
}

fn register_managed_tunnel(netns_name: &str, entry: ManagedTunnelEntry) {
    prune_psk_cache_for_netns(netns_name);
    let snapshot = if let Ok(mut guard) = managed_registry().lock() {
        guard.insert(netns_name.to_string(), entry);
        Some(guard.clone())
    } else {
        None
    };
    if let Some(reg) = snapshot {
        save_persisted_registry_if_configured(&reg);
    }
}

fn unregister_managed_tunnel(netns_name: &str) {
    prune_psk_cache_for_netns(netns_name);
    let snapshot = if let Ok(mut guard) = managed_registry().lock() {
        guard.remove(netns_name);
        Some(guard.clone())
    } else {
        None
    };
    if let Some(reg) = snapshot {
        save_persisted_registry_if_configured(&reg);
    }
}

/// Returns `true` if `netns_name` is currently tracked as a `bunkerd`-managed tunnel.
pub fn is_managed_tunnel(netns_name: &str) -> bool {
    managed_registry()
        .lock()
        .ok()
        .is_some_and(|guard| guard.contains_key(netns_name))
}

pub(crate) fn restore_managed_tunnels_from_path_with<F>(
    registry_path: &Path,
    netns_root: &Path,
    registry: &mut HashMap<String, ManagedTunnelEntry>,
    mut start_dns_fn: F,
) where
    F: FnMut(&str, &str) -> Result<()>,
{
    if let Err(err) = reject_if_symlink(registry_path) {
        eprintln!("⚠️  [bunkerd] {}", err);
        return;
    }

    let bytes = match fs::read(registry_path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            eprintln!(
                "⚠️  [bunkerd] Failed to read volatile managed tunnel registry {}: {}",
                registry_path.display(),
                err
            );
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                let _ = fs::remove_file(registry_path);
            }
            return;
        }
    };

    let persisted: HashMap<String, PersistedManagedTunnel> = match bincode::deserialize(&bytes) {
        Ok(map) => map,
        Err(err) => {
            eprintln!(
                "⚠️  [bunkerd] Corrupt volatile managed tunnel registry {}: {}",
                registry_path.display(),
                err
            );
            return;
        }
    };

    for (netns_name, item) in persisted {
        if !netns_root.join(&netns_name).exists() {
            continue;
        }
        if let Err(err) = start_dns_fn(&netns_name, &item.dns_ipv4) {
            eprintln!(
                "⚠️  [bunkerd] Non-fatal warning restarting DNS forwarder for '{}': {:#}",
                netns_name, err
            );
        }
        registry.insert(
            netns_name,
            ManagedTunnelEntry {
                interface_name: item.interface_name,
                endpoint_raw: item.endpoint_raw,
                peer_public_key: item.peer_public_key,
                persistent_keepalive: item.persistent_keepalive,
                dns_ipv4: item.dns_ipv4,
                has_preshared_key: item.has_preshared_key,
                consecutive_failures: 0,
                heal_attempts: 0,
                next_retry_at: None,
                last_hint: None,
            },
        );
    }

    if let Err(err) = save_persisted_registry(registry_path, registry) {
        eprintln!(
            "⚠️  [bunkerd] Failed to save pruned volatile managed tunnel registry: {:#}",
            err
        );
    }
}

/// Restores `bunkerd`-managed WireGuard tunnel metadata from volatile `/run` storage on daemon startup.
pub fn restore_managed_tunnels_on_startup(socket_path: &str) {
    set_managed_registry_path_from_socket(socket_path);
    let Some(registry_path) = current_managed_registry_path() else {
        return;
    };
    if let Ok(mut guard) = managed_registry().lock() {
        restore_managed_tunnels_from_path_with(
            &registry_path,
            Path::new("/run/netns"),
            &mut guard,
            start_dns_forwarder,
        );
    }
}

/// Returns `true` if any `bunkerd`-managed WireGuard tunnel is currently experiencing failures.
pub fn has_degraded_managed_bunkers() -> bool {
    if let Ok(guard) = managed_registry().lock() {
        return guard
            .values()
            .any(|entry| entry.consecutive_failures > 0 || entry.last_hint.is_some());
    }
    false
}

/// Computes the exponential L2 self-healing backoff duration (`5s -> 15s -> 30s -> 60s`).
pub fn compute_heal_backoff(attempt: u32) -> Duration {
    match attempt {
        0 | 1 => Duration::from_secs(5),
        2 => Duration::from_secs(15),
        3 => Duration::from_secs(30),
        _ => Duration::from_secs(60),
    }
}

/// Re-resolves the peer endpoint on the host and applies `wg set` inside `netns_name`
/// without tearing down the network namespace or touching the private key.
fn refresh_wg_endpoint(netns_name: &str, entry: &ManagedTunnelEntry) -> Result<String> {
    let resolved_endpoint = resolve_endpoint_to_ipv4(&entry.endpoint_raw)?;
    let keepalive_str = entry.persistent_keepalive.to_string();
    run_cmd(
        "ip",
        &[
            "netns",
            "exec",
            netns_name,
            "wg",
            "set",
            &entry.interface_name,
            "peer",
            &entry.peer_public_key,
            "endpoint",
            &resolved_endpoint,
            "persistent-keepalive",
            &keepalive_str,
        ],
    )?;
    Ok(resolved_endpoint)
}

/// Evaluates L2 self-healing state for all managed bunkers using an injectable heal callback.
pub(crate) fn evaluate_and_heal_registry_with<F>(
    registry: &mut HashMap<String, ManagedTunnelEntry>,
    instances: &mut [BunkerInstance],
    now: Instant,
    mut heal_fn: F,
) where
    F: FnMut(&str, &ManagedTunnelEntry) -> Result<String>,
{
    for inst in instances.iter_mut() {
        let Some(entry) = registry.get_mut(&inst.netns_name) else {
            continue;
        };

        if inst.is_online {
            entry.consecutive_failures = 0;
            entry.heal_attempts = 0;
            entry.next_retry_at = None;
            entry.last_hint = None;
            inst.health_hint = None;
            continue;
        }

        if inst.netns_exists && !inst.is_air_gapped {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            let due = entry.next_retry_at.is_none_or(|t| now >= t);

            if entry.consecutive_failures >= 2 && due {
                entry.heal_attempts = entry.heal_attempts.saturating_add(1);
                if entry.consecutive_failures == 2 && entry.heal_attempts == 1 {
                    record_tunnel_event(
                        &inst.netns_name,
                        TunnelEventKind::Degraded,
                        "Tunnel unreachable for 2 consecutive checks; starting L2 self-heal",
                    );
                }
                let heal_res = heal_fn(&inst.netns_name, entry);
                if heal_res.is_ok() {
                    record_tunnel_event(
                        &inst.netns_name,
                        TunnelEventKind::L2Healed,
                        format!(
                            "L2 self-healing refreshed endpoint (attempt {})",
                            entry.heal_attempts
                        ),
                    );
                }
                entry.next_retry_at = Some(now + compute_heal_backoff(entry.heal_attempts));

                entry.last_hint = if entry.heal_attempts >= 3 {
                    Some(format!(
                        "L2 self-heal exhausted ({} attempts); check host network or run 'bunker reconnect {}'",
                        entry.heal_attempts, inst.netns_name
                    ))
                } else {
                    match heal_res {
                        Ok(_) => Some(format!(
                            "L2 self-healing: refreshed endpoint (attempt {})",
                            entry.heal_attempts
                        )),
                        Err(err) => Some(format!(
                            "L2 self-healing attempt {} failed: {}",
                            entry.heal_attempts, err
                        )),
                    }
                };
            }

            inst.health_hint = entry.last_hint.clone();
        }
    }
}

/// Evaluates L2 self-healing for all active `bunkerd`-managed WireGuard tunnels.
pub fn evaluate_and_heal_managed_bunkers(instances: &mut [BunkerInstance]) {
    if let Ok(mut guard) = managed_registry().lock() {
        evaluate_and_heal_registry_with(&mut guard, instances, Instant::now(), refresh_wg_endpoint);
    }
}

/// Manually refreshes a `bunkerd`-managed WireGuard tunnel (L3 recovery) without tearing down its netns.
pub fn reconnect_bunker(netns_name: &str) -> Result<String> {
    validate_identifier("netns_name", netns_name)?;

    let netns_path = format!("/run/netns/{}", netns_name);
    let entry_opt = managed_registry()
        .lock()
        .ok()
        .and_then(|guard| guard.get(netns_name).cloned());

    let Some(entry) = entry_opt else {
        anyhow::bail!(
            "Bunker '{}' is not an active bunkerd-managed WireGuard tunnel (use 'bunker up {}' if saved in sessions.json).",
            netns_name,
            netns_name
        );
    };

    if !Path::new(&netns_path).exists() {
        unregister_managed_tunnel(netns_name);
        anyhow::bail!(
            "Bunker '{}' is not an active bunkerd-managed WireGuard tunnel (use 'bunker up {}' if saved in sessions.json).",
            netns_name,
            netns_name
        );
    }

    let resolved_endpoint = refresh_wg_endpoint(netns_name, &entry)?;
    stop_dns_forwarder(netns_name);
    start_dns_forwarder(netns_name, &entry.dns_ipv4).with_context(|| {
        format!(
            "Failed to restart in-bunker DNS forwarder (127.0.0.53:53 -> {}:53) for '{}'",
            entry.dns_ipv4, netns_name
        )
    })?;

    if let Ok(mut guard) = managed_registry().lock() {
        if let Some(stored) = guard.get_mut(netns_name) {
            stored.consecutive_failures = 0;
            stored.heal_attempts = 0;
            stored.next_retry_at = None;
            stored.last_hint = None;
        }
    }

    record_tunnel_event(
        netns_name,
        TunnelEventKind::L3Reconnected,
        format!(
            "Reconnected via '{}' (endpoint: {})",
            entry.interface_name, resolved_endpoint
        ),
    );

    Ok(format!(
        "Bunker '{}' reconnected via '{}' (endpoint: {})",
        netns_name, entry.interface_name, resolved_endpoint
    ))
}

/// Validates that an identifier (`netns_name` or `interface_name`) is safe for kernel use.
pub fn validate_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 15
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!(
            "Invalid {} '{}': must be 1..=15 characters of [a-zA-Z0-9_-]",
            label,
            value
        );
    }
    Ok(())
}

/// Runs a system command (`ip` or `wg`) and returns an error if it exits with a non-zero status.
fn run_cmd(prog: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("Failed to execute '{}' with args {:?}", prog, args))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("Command '{} {:?}' failed: {}", prog, args, stderr.trim());
    }
    Ok(())
}

fn reject_symlink_if_present(path: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "Security violation: {} {:?} is a symbolic link",
                    label,
                    path
                );
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("Failed to inspect {} {:?}", label, path)),
    }
}

fn write_resolv_conf_in_place(p: &Path, path: &str, content: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .with_context(|| format!("Failed to open {} with O_NOFOLLOW", path))?;
    file.write_all(content.as_bytes())
        .with_context(|| format!("Failed to write {}", path))?;
    file.sync_all()
        .with_context(|| format!("Failed to sync {}", path))?;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    Ok(())
}

fn write_resolv_conf_safe(path: &str, content: &str) -> Result<()> {
    let p = Path::new(path);
    match fs::symlink_metadata(p) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                anyhow::bail!(
                    "Security violation: refusing to write resolv.conf {:?} (symlink or non-regular file)",
                    p
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Failed to inspect {:?}", p)),
    }

    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".resolv.conf.tmp.{}", std::process::id()));

    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return write_resolv_conf_in_place(p, path, content);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to create temp resolv.conf {:?}", tmp_path));
        }
    };

    if let Err(e) = (|| -> Result<()> {
        file.write_all(content.as_bytes())
            .with_context(|| format!("Failed to write temp resolv.conf {:?}", tmp_path))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync temp resolv.conf {:?}", tmp_path))?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("Failed to chmod temp resolv.conf {:?}", tmp_path))?;
        Ok(())
    })() {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, p) {
        let _ = fs::remove_file(&tmp_path);
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            return write_resolv_conf_in_place(p, path, content);
        }
        return Err(e).with_context(|| format!("Failed to rename {:?} onto {:?}", tmp_path, p));
    }
    Ok(())
}

fn is_host_iface_down(iface: &str) -> bool {
    let flags_path = format!("/sys/class/net/{}/flags", iface);
    let Ok(raw) = fs::read_to_string(flags_path) else {
        return false;
    };
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let Ok(flags) = u32::from_str_radix(hex, 16) else {
        return false;
    };
    (flags & 0x1) == 0
}

/// Ensures the target network namespace exists, stops any previous DNS forwarder,
/// hard-disables IPv6 inside the namespace, brings up `lo`, and ensures `/etc/netns/<name>` exists.
fn prepare_isolated_netns(netns_name: &str) -> Result<String> {
    let netns_path = format!("/run/netns/{}", netns_name);
    let already_exists = reject_symlink_if_present(Path::new(&netns_path), "netns path")?;

    if already_exists {
        stop_dns_forwarder(netns_name);
    } else {
        run_cmd("ip", &["netns", "add", netns_name])?;
    }

    // Hard-disable IPv6 inside the isolated network namespace via /proc/sys/net/ipv6/conf
    let _ = Command::new("ip")
        .args([
            "netns",
            "exec",
            netns_name,
            "sysctl",
            "-w",
            "net.ipv6.conf.all.disable_ipv6=1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("ip")
        .args([
            "netns",
            "exec",
            netns_name,
            "sysctl",
            "-w",
            "net.ipv6.conf.default.disable_ipv6=1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // Bring up loopback inside the bunker
    run_cmd("ip", &["-n", netns_name, "link", "set", "dev", "lo", "up"])?;

    let netns_etc = format!("/etc/netns/{}", netns_name);
    if reject_symlink_if_present(Path::new(&netns_etc), "netns etc dir")? {
        let meta = fs::symlink_metadata(&netns_etc)
            .with_context(|| format!("Failed to inspect directory {}", netns_etc))?;
        if !meta.is_dir() {
            anyhow::bail!(
                "Security violation: netns etc path {} is not a directory",
                netns_etc
            );
        }
    } else {
        fs::create_dir_all(&netns_etc)
            .with_context(|| format!("Failed to create directory {}", netns_etc))?;
    }
    let _ = fs::set_permissions(&netns_etc, fs::Permissions::from_mode(0o755));

    let resolv_path = format!("{}/resolv.conf", netns_etc);
    reject_symlink_if_present(Path::new(&resolv_path), "netns resolv.conf")?;
    Ok(resolv_path)
}

/// Removes any non-loopback interfaces inside `netns_name` when provisioning Air-Gapped mode.
fn remove_non_lo_interfaces(netns_name: &str, preferred_iface: &str) {
    let _ = Command::new("ip")
        .args(["-n", netns_name, "link", "del", preferred_iface])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if let Ok(output) = Command::new("ip")
        .args(["-n", netns_name, "-o", "link", "show"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if let Some(raw_if) = line.split_whitespace().nth(1) {
                    let iface = raw_if.trim_end_matches(':').split('@').next().unwrap_or("");
                    if !iface.is_empty() && iface != "lo" {
                        let _ = Command::new("ip")
                            .args(["-n", netns_name, "link", "del", iface])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                }
            }
        }
    }
}

/// Validates WireGuard endpoint syntax (`host:port`) without requiring host DNS availability.
pub(crate) fn validate_endpoint_syntax(endpoint: &str) -> Result<()> {
    let trimmed = endpoint.trim();
    let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid WireGuard endpoint '{}': expected 'host:port'",
            endpoint
        )
    })?;

    if host.is_empty() || host.chars().any(char::is_whitespace) {
        anyhow::bail!(
            "Invalid WireGuard endpoint '{}': host part cannot be empty or contain whitespace",
            endpoint
        );
    }

    let port: u16 = port_str.parse().map_err(|_| {
        anyhow::anyhow!(
            "Invalid WireGuard endpoint '{}': port must be a valid integer (1..=65535)",
            endpoint
        )
    })?;
    if port == 0 {
        anyhow::bail!(
            "Invalid WireGuard endpoint '{}': port must be greater than 0",
            endpoint
        );
    }

    Ok(())
}

/// Provisions or updates an isolated WireGuard or Air-Gapped (`lo`-only) bunker namespace (`UpBunker`).
pub fn bring_up_bunker(req: &BunkerUpRequest) -> Result<String> {
    validate_identifier("netns_name", &req.netns_name)?;
    validate_identifier("interface_name", &req.interface_name)?;

    let mode_label = if req.headless { "headless" } else { "desktop" };

    let wg_config = match &req.mode {
        BunkerMode::AirGapped => {
            let resolv_path = prepare_isolated_netns(&req.netns_name)?;
            remove_non_lo_interfaces(&req.netns_name, &req.interface_name);
            write_resolv_conf_safe(
                &resolv_path,
                "# BunkerDesk Air-Gapped mode: no external DNS\n",
            )?;

            unregister_managed_tunnel(&req.netns_name);
            record_tunnel_event(
                &req.netns_name,
                TunnelEventKind::Up,
                "Air-Gapped bunker is UP (lo-only)",
            );

            return Ok(format!(
                "Bunker '{}' ({}) is UP in Air-Gapped mode (lo-only, no external network)",
                req.netns_name, mode_label
            ));
        }
        BunkerMode::Clearnet => {
            anyhow::bail!(
                "BunkerMode::Clearnet is reserved for BunkerDesk v2.0.0 and is not enabled in v1.1.0."
            );
        }
        BunkerMode::WireGuard(cfg) => {
            if req.interface_name == "lo" {
                anyhow::bail!("Refusing to use reserved loopback interface 'lo' for WireGuard");
            }
            cfg
        }
    };

    // Validate upstream DNS and endpoint syntax strictly before touching network namespaces.
    let _ = validate_upstream_dns_ipv4(&wg_config.dns_ipv4)?;
    validate_endpoint_syntax(&wg_config.endpoint)?;

    // Resolve peer endpoint softly on the host network before entering the isolated netns.
    // If the host is offline at boot and DNS is temporarily unavailable, the interface, keys,
    // fail-closed route, and DNS forwarder still come up cleanly while L2 self-healing attaches
    // the endpoint once connectivity arrives.
    let resolved_endpoint_opt = resolve_endpoint_to_ipv4(&wg_config.endpoint).ok();

    let resolv_path = prepare_isolated_netns(&req.netns_name)?;
    write_resolv_conf_safe(
        &resolv_path,
        &format!("nameserver {}\n", wg_config.dns_ipv4),
    )?;

    // Recreate WireGuard interface cleanly inside the target namespace without blind host deletion.
    let _ = Command::new("ip")
        .args(["-n", &req.netns_name, "link", "del", &req.interface_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    if let Err(add_err) = run_cmd(
        "ip",
        &["link", "add", &req.interface_name, "type", "wireguard"],
    ) {
        if is_host_iface_down(&req.interface_name) {
            let _ = Command::new("ip")
                .args(["link", "del", &req.interface_name, "type", "wireguard"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            run_cmd(
                "ip",
                &["link", "add", &req.interface_name, "type", "wireguard"],
            )?;
        } else {
            return Err(add_err);
        }
    }
    if let Err(move_err) = run_cmd(
        "ip",
        &["link", "set", &req.interface_name, "netns", &req.netns_name],
    ) {
        let _ = Command::new("ip")
            .args(["link", "del", &req.interface_name, "type", "wireguard"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return Err(move_err);
    }

    let mtu_str = wg_config.mtu.to_string();
    run_cmd(
        "ip",
        &[
            "-n",
            &req.netns_name,
            "link",
            "set",
            &req.interface_name,
            "mtu",
            &mtu_str,
        ],
    )?;

    let cidr_addr = format!("{}/32", wg_config.address_ipv4);
    run_cmd(
        "ip",
        &[
            "-n",
            &req.netns_name,
            "addr",
            "add",
            &cidr_addr,
            "dev",
            &req.interface_name,
        ],
    )?;

    // Configure WireGuard cryptographic keys and peer inside the namespace via stdin pipes
    configure_wg_device(
        &req.netns_name,
        &req.interface_name,
        wg_config,
        resolved_endpoint_opt.as_deref(),
    )?;

    run_cmd(
        "ip",
        &[
            "-n",
            &req.netns_name,
            "link",
            "set",
            &req.interface_name,
            "up",
        ],
    )?;
    run_cmd(
        "ip",
        &[
            "-n",
            &req.netns_name,
            "route",
            "replace",
            "default",
            "dev",
            &req.interface_name,
        ],
    )?;

    start_dns_forwarder(&req.netns_name, &wg_config.dns_ipv4).with_context(|| {
        format!(
            "Failed to start in-bunker DNS forwarder (127.0.0.53:53 -> {}:53) for '{}'",
            wg_config.dns_ipv4, req.netns_name
        )
    })?;

    let last_hint = if resolved_endpoint_opt.is_some() {
        None
    } else {
        Some("Waiting for host DNS to resolve endpoint; L2 self-healing queued.".to_string())
    };

    let has_preshared_key = wg_config
        .preshared_key
        .as_ref()
        .is_some_and(|k| !k.trim().is_empty());

    register_managed_tunnel(
        &req.netns_name,
        ManagedTunnelEntry {
            interface_name: req.interface_name.clone(),
            endpoint_raw: wg_config.endpoint.clone(),
            peer_public_key: wg_config.peer_public_key.clone(),
            persistent_keepalive: wg_config.persistent_keepalive,
            dns_ipv4: wg_config.dns_ipv4.clone(),
            has_preshared_key,
            consecutive_failures: 0,
            heal_attempts: 0,
            next_retry_at: None,
            last_hint,
        },
    );

    let mode_label = if req.headless { "headless" } else { "desktop" };
    let endpoint_display = match &resolved_endpoint_opt {
        Some(resolved) if wg_config.endpoint == *resolved => resolved.clone(),
        Some(resolved) => format!("{} [{}]", wg_config.endpoint, resolved),
        None => format!("{} [deferred: offline DNS]", wg_config.endpoint),
    };
    record_tunnel_event(
        &req.netns_name,
        TunnelEventKind::Up,
        format!(
            "WireGuard interface '{}' is UP (endpoint: {})",
            req.interface_name, endpoint_display
        ),
    );
    Ok(format!(
        "Bunker '{}' ({}) is UP with interface '{}' (IP: {}/32, DNS: {}, Endpoint: {})",
        req.netns_name,
        mode_label,
        req.interface_name,
        wg_config.address_ipv4,
        wg_config.dns_ipv4,
        endpoint_display
    ))
}

/// Applies private key, peer public key, optional preshared key, optional endpoint, and keepalive
/// to `interface_name` inside `netns_name` by streaming secrets directly into `wg set`
/// via `/dev/stdin` pipes.
///
/// Zero-Trust Security: Cryptographic secrets are never persisted to the filesystem,
/// leaving zero forensic traces in tmpfs or VFS.
fn configure_wg_device(
    netns_name: &str,
    interface_name: &str,
    cfg: &bunker_ipc::WireGuardConfig,
    resolved_endpoint: Option<&str>,
) -> Result<()> {
    let keepalive_str = cfg.persistent_keepalive.to_string();

    let mut wg_args = vec![
        "netns",
        "exec",
        netns_name,
        "wg",
        "set",
        interface_name,
        "private-key",
        "/dev/stdin",
        "peer",
        &cfg.peer_public_key,
    ];
    if let Some(ep) = resolved_endpoint {
        wg_args.push("endpoint");
        wg_args.push(ep);
    }
    wg_args.extend([
        "allowed-ips",
        "0.0.0.0/0",
        "persistent-keepalive",
        &keepalive_str,
    ]);

    // 1. Stream private key into 'wg set <iface> private-key /dev/stdin ...'
    let mut child = Command::new("ip")
        .args(&wg_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to spawn 'ip netns exec <ns> wg set' for private key")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.private_key.trim().as_bytes())
            .context("Failed to stream private key into wg stdin")?;
        stdin
            .write_all(b"\n")
            .context("Failed to write newline into wg stdin")?;
        let _ = stdin.flush();
    }

    let output = child
        .wait_with_output()
        .context("Failed to wait on 'wg set private-key' process")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("WireGuard 'wg set private-key' failed: {}", stderr.trim());
    }

    // 2. If present, stream preshared key into 'wg set <iface> peer <pubkey> preshared-key /dev/stdin'
    if let Some(psk) = &cfg.preshared_key {
        let trimmed_psk = psk.trim();
        if !trimmed_psk.is_empty() {
            let mut psk_child = Command::new("ip")
                .args([
                    "netns",
                    "exec",
                    netns_name,
                    "wg",
                    "set",
                    interface_name,
                    "peer",
                    &cfg.peer_public_key,
                    "preshared-key",
                    "/dev/stdin",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("Failed to spawn 'ip netns exec <ns> wg set' for preshared key")?;

            if let Some(mut stdin) = psk_child.stdin.take() {
                stdin
                    .write_all(trimmed_psk.as_bytes())
                    .context("Failed to stream preshared key into wg stdin")?;
                stdin
                    .write_all(b"\n")
                    .context("Failed to write newline into wg stdin")?;
                let _ = stdin.flush();
            }

            let psk_output = psk_child
                .wait_with_output()
                .context("Failed to wait on 'wg set preshared-key' process")?;

            if !psk_output.status.success() {
                let stderr = String::from_utf8_lossy(&psk_output.stderr);
                anyhow::bail!("WireGuard 'wg set preshared-key' failed: {}", stderr.trim());
            }
        }
    }

    Ok(())
}

/// Safely removes `/etc/netns/<netns_name>` (or `base_dir/<netns_name>`) while rejecting symlinks.
pub(crate) fn cleanup_netns_etc_dir(base_dir: &Path, netns_name: &str) -> Result<()> {
    validate_identifier("netns_name", netns_name)?;
    let target = base_dir.join(netns_name);

    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to inspect netns dir {:?}", target));
        }
    };

    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: refusing to remove symlinked netns config directory {:?}",
            target
        );
    }

    if meta.is_dir() {
        fs::remove_dir_all(&target)
            .with_context(|| format!("Failed to remove netns config directory {:?}", target))?;
    }

    Ok(())
}

/// Tears down an isolated bunker namespace (`DownBunker`).
pub fn tear_down_bunker(netns_name: &str) -> Result<String> {
    validate_identifier("netns_name", netns_name)?;
    unregister_managed_tunnel(netns_name);
    stop_dns_forwarder(netns_name);

    let netns_path = format!("/run/netns/{}", netns_name);
    if !reject_symlink_if_present(Path::new(&netns_path), "netns path")? {
        cleanup_netns_etc_dir(Path::new("/etc/netns"), netns_name)?;
        return Ok(format!(
            "Bunker namespace '{}' is already stopped.",
            netns_name
        ));
    }

    let _ = crate::adapters::proc_inspector::terminate_bunker_target(netns_name, None, false);

    run_cmd("ip", &["netns", "del", netns_name])?;
    cleanup_netns_etc_dir(Path::new("/etc/netns"), netns_name)?;
    record_tunnel_event(
        netns_name,
        TunnelEventKind::Down,
        "Bunker namespace torn down cleanly",
    );
    Ok(format!(
        "Bunker namespace '{}' has been torn down cleanly.",
        netns_name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_identifier_valid() {
        assert!(validate_identifier("netns", "vpn").is_ok());
        assert!(validate_identifier("netns", "vpn-relay").is_ok());
        assert!(validate_identifier("netns", "vpn_123").is_ok());
        assert!(validate_identifier("interface", "wg_vpn").is_ok());
    }

    #[test]
    fn test_validate_identifier_invalid() {
        assert!(validate_identifier("netns", "").is_err());
        assert!(validate_identifier("netns", "vpn/traversal").is_err());
        assert!(validate_identifier("netns", "vpn.dots").is_err());
        assert!(
            validate_identifier("netns", "this_identifier_is_way_too_long_for_kernel").is_err()
        );
    }

    #[test]
    fn test_tunnel_manager_resolves_endpoint_ipv4() {
        let res = resolve_endpoint_to_ipv4("198.51.100.1:51820")
            .expect("Valid IPv4 endpoint must resolve");
        assert_eq!(res, "198.51.100.1:51820");
    }

    #[test]
    fn test_tunnel_manager_resolves_endpoint_fqdn() {
        let res = resolve_endpoint_to_ipv4("localhost:51820")
            .expect("localhost must resolve to 127.0.0.1");
        assert_eq!(res, "127.0.0.1:51820");
    }

    #[test]
    fn test_tunnel_manager_rejects_missing_port() {
        let err = resolve_endpoint_to_ipv4("198.51.100.1").expect_err("Missing port must fail");
        assert!(err.to_string().contains("Failed to resolve"));
    }

    #[test]
    fn test_validate_endpoint_syntax() {
        assert!(validate_endpoint_syntax("198.51.100.1:51820").is_ok());
        assert!(validate_endpoint_syntax("vpn.example.com:51820").is_ok());
        assert!(validate_endpoint_syntax(" 198.51.100.1:443 ").is_ok());

        assert!(validate_endpoint_syntax("198.51.100.1").is_err());
        assert!(validate_endpoint_syntax("vpn.example.com:0").is_err());
        assert!(validate_endpoint_syntax(":51820").is_err());
        assert!(validate_endpoint_syntax("bad host:51820").is_err());
        assert!(validate_endpoint_syntax("vpn.example.com:notaport").is_err());
    }

    #[test]
    fn test_bring_up_bunker_rejects_stub_self_loop_dns() {
        let req = BunkerUpRequest {
            netns_name: "vpn-test".to_string(),
            interface_name: "wg_test".to_string(),
            headless: false,
            mode: BunkerMode::WireGuard(bunker_ipc::WireGuardConfig {
                address_ipv4: "10.128.0.2".to_string(),
                private_key: bunker_ipc::SecretString::from("test-key"),
                mtu: 1320,
                dns_ipv4: "127.0.0.53".to_string(),
                peer_public_key: "test-pub".to_string(),
                preshared_key: None,
                endpoint: "198.51.100.1:51820".to_string(),
                persistent_keepalive: 15,
            }),
        };
        let err = bring_up_bunker(&req).expect_err("127.0.0.53 upstream DNS must be rejected");
        assert!(err.to_string().contains("forwarding loop"));
    }

    #[test]
    fn test_bring_up_bunker_rejects_clearnet_in_v1() {
        let req = BunkerUpRequest {
            netns_name: "vpn-test".to_string(),
            interface_name: "wg_test".to_string(),
            headless: false,
            mode: BunkerMode::Clearnet,
        };
        let err = bring_up_bunker(&req).expect_err("Clearnet must be rejected in v1.1.0");
        assert!(err.to_string().contains("v2.0.0"));
    }

    #[test]
    fn test_cleanup_netns_etc_dir_handles_normal_missing_and_symlink() {
        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_etc_cleanup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        // 1. Missing directory returns Ok(())
        cleanup_netns_etc_dir(&temp_dir, "missing-ns").expect("Missing dir must succeed");

        // 2. Normal directory with resolv.conf is removed cleanly
        let normal_dir = temp_dir.join("vpn-old");
        fs::create_dir_all(&normal_dir).unwrap();
        fs::write(normal_dir.join("resolv.conf"), "nameserver 9.9.9.10\n").unwrap();
        cleanup_netns_etc_dir(&temp_dir, "vpn-old").expect("Normal dir cleanup must succeed");
        assert!(!normal_dir.exists(), "Normal directory must be deleted");

        // 3. Symlink is rejected without deleting target
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_target = temp_dir.join("real-target");
            fs::create_dir_all(&real_target).unwrap();
            let marker = real_target.join("keep.txt");
            fs::write(&marker, "do-not-delete").unwrap();

            let link_path = temp_dir.join("evil-ns");
            symlink(&real_target, &link_path).unwrap();

            let err = cleanup_netns_etc_dir(&temp_dir, "evil-ns")
                .expect_err("Symlinked netns dir must be rejected");
            assert!(err.to_string().contains("symlink"));
            assert!(marker.exists(), "Symlink target must remain intact");
        }

        let _ = fs::remove_dir_all(&temp_dir);
    }

    fn make_test_instance(name: &str, is_online: bool) -> BunkerInstance {
        BunkerInstance {
            netns_name: name.to_string(),
            alias: String::new(),
            interface_name: format!("wg_{}", name),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            is_air_gapped: false,
            assigned_ip: Some("10.128.0.2".to_string()),
            external_ip: None,
            is_online,
            probe_target: Some("9.9.9.10".to_string()),
            health_hint: None,
            is_managed: false,
            has_preshared_key: false,
            processes: Vec::new(),
        }
    }

    fn make_test_entry(iface: &str) -> ManagedTunnelEntry {
        ManagedTunnelEntry {
            interface_name: iface.to_string(),
            endpoint_raw: "vpn.example.org:51820".to_string(),
            peer_public_key: "test-peer-key".to_string(),
            persistent_keepalive: 15,
            dns_ipv4: "10.128.0.1".to_string(),
            has_preshared_key: false,
            consecutive_failures: 0,
            heal_attempts: 0,
            next_retry_at: None,
            last_hint: None,
        }
    }

    #[test]
    fn test_parse_wg_show_has_psk() {
        let with_psk = "\
interface: wg_vpn
  public key: abc=
  private key: (hidden)
  listening port: 51820

peer: def=
  preshared key: (hidden)
  endpoint: 198.51.100.1:51820
";
        assert!(parse_wg_show_has_psk(with_psk));

        let without_psk = "\
interface: wg_vpn
  public key: abc=
  private key: (hidden)

peer: def=
  endpoint: 198.51.100.1:51820
";
        assert!(!parse_wg_show_has_psk(without_psk));
        assert!(!parse_wg_show_has_psk(""));
    }

    #[test]
    fn test_tunnel_has_preshared_key_with_registry_and_cache() {
        let mut registry = HashMap::new();
        let mut entry = make_test_entry("wg_managed");
        entry.has_preshared_key = true;
        registry.insert("vpn-managed".to_string(), entry);

        let mut cache = HashMap::new();
        let mut probe_calls = 0usize;

        // Air-gapped and inactive tunnels return false immediately via tunnel_has_preshared_key.
        assert!(!tunnel_has_preshared_key("vault", "lo", true, true, true));
        assert!(!tunnel_has_preshared_key(
            "vpn-ext", "wg_ext", false, false, true
        ));
        assert!(!tunnel_has_preshared_key(
            "vpn-ext", "wg_ext", false, true, false
        ));

        // Managed tunnel resolves O(1) from registry without probing.
        assert!(tunnel_has_preshared_key_with(
            "vpn-managed",
            "wg_managed",
            &registry,
            &mut cache,
            |_, _| {
                probe_calls += 1;
                None
            }
        ));
        assert_eq!(probe_calls, 0);

        // Unmanaged tunnel probes once and caches result.
        assert!(tunnel_has_preshared_key_with(
            "vpn-ext",
            "wg_ext",
            &registry,
            &mut cache,
            |_, _| {
                probe_calls += 1;
                Some("peer: x\n  preshared key: (hidden)\n".to_string())
            }
        ));
        assert!(tunnel_has_preshared_key_with(
            "vpn-ext",
            "wg_ext",
            &registry,
            &mut cache,
            |_, _| {
                probe_calls += 1;
                None
            }
        ));
        assert_eq!(probe_calls, 1);

        // Pruning global cache removes only matching namespace entries.
        {
            let mut global_cache = psk_cache().lock().unwrap();
            global_cache.insert(("vpn-prune-a".to_string(), "wg_a".to_string()), true);
            global_cache.insert(("vpn-prune-b".to_string(), "wg_b".to_string()), true);
        }
        prune_psk_cache_for_netns("vpn-prune-a");
        {
            let mut global_cache = psk_cache().lock().unwrap();
            assert!(!global_cache.contains_key(&("vpn-prune-a".to_string(), "wg_a".to_string())));
            assert!(global_cache.contains_key(&("vpn-prune-b".to_string(), "wg_b".to_string())));
            global_cache.remove(&("vpn-prune-b".to_string(), "wg_b".to_string()));
        }
    }

    #[test]
    fn test_compute_heal_backoff_progression() {
        assert_eq!(compute_heal_backoff(0), Duration::from_secs(5));
        assert_eq!(compute_heal_backoff(1), Duration::from_secs(5));
        assert_eq!(compute_heal_backoff(2), Duration::from_secs(15));
        assert_eq!(compute_heal_backoff(3), Duration::from_secs(30));
        assert_eq!(compute_heal_backoff(4), Duration::from_secs(60));
        assert_eq!(compute_heal_backoff(10), Duration::from_secs(60));
    }

    #[test]
    fn test_l2_self_healing_state_machine_and_unmanaged_isolation() {
        let mut registry = HashMap::new();
        registry.insert("vpn-managed".to_string(), make_test_entry("wg_managed"));

        let base_time = Instant::now();
        let mut heal_calls = 0u32;

        // 1. Single transient flap (consecutive_failures == 1) -> should NOT trigger heal yet
        let mut instances = vec![
            make_test_instance("vpn-managed", false),
            make_test_instance("vpn-external", false),
        ];
        evaluate_and_heal_registry_with(&mut registry, &mut instances, base_time, |_, _| {
            heal_calls += 1;
            Ok("198.51.100.10:51820".to_string())
        });
        assert_eq!(heal_calls, 0);
        assert_eq!(registry["vpn-managed"].consecutive_failures, 1);
        assert!(instances[0].health_hint.is_none());
        assert!(instances[1].health_hint.is_none());

        // 2. Second consecutive failure -> triggers L2 attempt 1 (5s backoff)
        let t1 = base_time + Duration::from_secs(1);
        evaluate_and_heal_registry_with(&mut registry, &mut instances, t1, |_, _| {
            heal_calls += 1;
            Ok("198.51.100.10:51820".to_string())
        });
        assert_eq!(heal_calls, 1);
        assert_eq!(registry["vpn-managed"].heal_attempts, 1);
        assert!(instances[0]
            .health_hint
            .as_deref()
            .unwrap()
            .contains("attempt 1"));
        assert!(instances[1].health_hint.is_none());

        // 3. Before 5s backoff expires -> no heal call
        let t_too_soon = t1 + Duration::from_secs(2);
        evaluate_and_heal_registry_with(&mut registry, &mut instances, t_too_soon, |_, _| {
            heal_calls += 1;
            Ok("198.51.100.10:51820".to_string())
        });
        assert_eq!(heal_calls, 1);

        // 4. After 5s backoff -> triggers L2 attempt 2 (15s backoff)
        let t2 = t1 + Duration::from_secs(5);
        evaluate_and_heal_registry_with(&mut registry, &mut instances, t2, |_, _| {
            heal_calls += 1;
            Ok("198.51.100.10:51820".to_string())
        });
        assert_eq!(heal_calls, 2);
        assert!(instances[0]
            .health_hint
            .as_deref()
            .unwrap()
            .contains("attempt 2"));

        // 5. After 15s backoff -> triggers L2 attempt 3 -> escalates to L3 hint
        let t3 = t2 + Duration::from_secs(15);
        evaluate_and_heal_registry_with(&mut registry, &mut instances, t3, |_, _| {
            heal_calls += 1;
            Ok("198.51.100.10:51820".to_string())
        });
        assert_eq!(heal_calls, 3);
        let hint3 = instances[0].health_hint.as_deref().unwrap();
        assert!(hint3.contains("L2 self-heal exhausted"));
        assert!(hint3.contains("bunker reconnect vpn-managed"));

        // 6. Tunnel comes back online -> full reset
        instances[0].is_online = true;
        evaluate_and_heal_registry_with(
            &mut registry,
            &mut instances,
            t3 + Duration::from_secs(1),
            |_, _| {
                heal_calls += 1;
                Ok("198.51.100.10:51820".to_string())
            },
        );
        assert_eq!(heal_calls, 3);
        assert_eq!(registry["vpn-managed"].consecutive_failures, 0);
        assert_eq!(registry["vpn-managed"].heal_attempts, 0);
        assert!(registry["vpn-managed"].next_retry_at.is_none());
        assert!(instances[0].health_hint.is_none());
    }

    #[test]
    fn test_reconnect_bunker_rejects_unmanaged_or_missing_bunker() {
        let err = reconnect_bunker("vpn-unmanaged")
            .expect_err("Unmanaged bunker must not be touched by reconnect_bunker");
        assert!(err
            .to_string()
            .contains("not an active bunkerd-managed WireGuard tunnel"));
    }

    #[test]
    fn test_volatile_registry_persistence_roundtrip_permissions_symlink_and_pruning() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let base_dir =
            std::env::temp_dir().join(format!("bunkerd-volatile-reg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let netns_root = base_dir.join("netns");
        fs::create_dir_all(&netns_root).unwrap();
        // Only "vpn-alive" exists on disk; "vpn-dead" does not
        fs::write(netns_root.join("vpn-alive"), b"").unwrap();

        let reg_path = base_dir.join("test.sock.managed");
        assert_eq!(
            derive_managed_registry_path(bunker_ipc::DEFAULT_SOCKET_PATH),
            PathBuf::from("/run/bunkerdesk/managed_tunnels.bin")
        );
        assert_eq!(
            derive_managed_registry_path("/tmp/custom.sock"),
            PathBuf::from("/tmp/custom.sock.managed")
        );

        let mut initial = HashMap::new();
        initial.insert("vpn-alive".to_string(), make_test_entry("wg_alive"));
        initial.insert("vpn-dead".to_string(), make_test_entry("wg_dead"));

        save_persisted_registry(&reg_path, &initial).expect("Save volatile registry must succeed");
        let mode = fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Volatile registry file must have mode 0600");

        let mut restored = HashMap::new();
        let mut dns_restarted = Vec::new();
        restore_managed_tunnels_from_path_with(&reg_path, &netns_root, &mut restored, |ns, dns| {
            dns_restarted.push((ns.to_string(), dns.to_string()));
            Ok(())
        });

        assert_eq!(restored.len(), 1);
        assert!(restored.contains_key("vpn-alive"));
        assert!(!restored.contains_key("vpn-dead"));
        assert_eq!(
            dns_restarted,
            vec![("vpn-alive".to_string(), "10.128.0.1".to_string())]
        );

        // Verify pruned registry on disk only retains vpn-alive
        let pruned_bytes = fs::read(&reg_path).unwrap();
        let pruned_map: HashMap<String, PersistedManagedTunnel> =
            bincode::deserialize(&pruned_bytes).unwrap();
        assert_eq!(pruned_map.len(), 1);
        assert!(pruned_map.contains_key("vpn-alive"));

        // Verify symlink rejection
        let target_file = base_dir.join("real-target.bin");
        fs::write(&target_file, b"keep").unwrap();
        let symlink_path = base_dir.join("evil.managed");
        symlink(&target_file, &symlink_path).unwrap();
        let err = save_persisted_registry(&symlink_path, &restored)
            .expect_err("Symlinked volatile registry must be rejected");
        assert!(err.to_string().contains("symlink"));

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_write_resolv_conf_safe_replaces_0775_with_0644_and_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let base_dir =
            std::env::temp_dir().join(format!("bunker-resolv-safe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();

        let resolv_path = base_dir.join("resolv.conf");
        fs::write(&resolv_path, "nameserver 8.8.8.8\n").unwrap();
        fs::set_permissions(&resolv_path, fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            fs::symlink_metadata(&resolv_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775
        );

        write_resolv_conf_safe(resolv_path.to_str().unwrap(), "nameserver 1.1.1.1\n")
            .expect("atomic resolv.conf replacement must succeed");
        assert_eq!(
            fs::read_to_string(&resolv_path).unwrap(),
            "nameserver 1.1.1.1\n"
        );
        assert_eq!(
            fs::symlink_metadata(&resolv_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let tmp_sibling = base_dir.join(format!(".resolv.conf.tmp.{}", std::process::id()));
        assert!(!tmp_sibling.exists());

        let target_file = base_dir.join("target.conf");
        fs::write(&target_file, "keep-me\n").unwrap();
        let link_path = base_dir.join("resolv.link");
        symlink(&target_file, &link_path).unwrap();
        let err = write_resolv_conf_safe(link_path.to_str().unwrap(), "nameserver 9.9.9.9\n")
            .expect_err("symlink resolv.conf must be rejected");
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read_to_string(&target_file).unwrap(), "keep-me\n");

        let _ = fs::remove_dir_all(&base_dir);
    }
}
