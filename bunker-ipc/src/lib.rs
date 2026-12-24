//! Shared Inter-Process Communication (IPC) crate for BunkerDesk.
//!
//! Defines the binary message protocol (`bincode`) transmitted over a
//! Unix Domain Socket between unprivileged user-space clients (`bunker`, `bunker-ui`)
//! and the privileged system daemon (`bunkerd`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub mod snap_detect;
pub mod wg_config;
pub use snap_detect::is_snap_path;
pub use wg_config::resolve_endpoint_to_ipv4;

const MAX_SNAP_WRAPPER_BYTES: usize = 8192;

fn is_ubuntu_snap_wrapper(path: &Path, snap_bin_dir: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_SNAP_WRAPPER_BYTES as u64 {
        return false;
    }

    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take((MAX_SNAP_WRAPPER_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    if buf.len() > MAX_SNAP_WRAPPER_BYTES || buf.starts_with(b"\x7fELF") {
        return false;
    }

    let content = String::from_utf8_lossy(&buf);
    if !content.contains("/snap/bin/") {
        return false;
    }

    let Some(basename) = path.file_name() else {
        return false;
    };
    snap_bin_dir.join(basename).exists()
}

/// Inspects a command string to determine if it resolves to a Canonical Snap binary
/// or an Ubuntu `/usr/bin/*` wrapper script targeting `<snap_bin_dir>/<basename>`.
pub fn is_snap_binary_with(
    cmd: &str,
    path_env: Option<&std::ffi::OsStr>,
    snap_bin_dir: &Path,
) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "snap" {
        return true;
    }

    let p = Path::new(trimmed);
    if trimmed.contains('/') || p.is_absolute() {
        return is_snap_path(p) || is_ubuntu_snap_wrapper(p, snap_bin_dir);
    }

    if let Some(path_os) = path_env {
        for dir in std::env::split_paths(path_os) {
            let candidate = dir.join(trimmed);
            if candidate.symlink_metadata().is_ok()
                && (is_snap_path(&candidate) || is_ubuntu_snap_wrapper(&candidate, snap_bin_dir))
            {
                return true;
            }
        }
    }

    false
}

/// Inspects a command string to determine if it resolves to a Canonical Snap binary.
pub fn is_snap_binary(command: &str) -> bool {
    is_snap_binary_with(
        command,
        std::env::var_os("PATH").as_deref(),
        Path::new("/snap/bin"),
    )
}

/// Default filesystem path to the BunkerDesk daemon Unix Domain Socket.
pub const DEFAULT_SOCKET_PATH: &str = "/run/bunkerdesk/daemon.sock";

/// Returns the effective UID of the current process.
pub fn current_euid() -> u32 {
    fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0)
}

/// Returns `true` iff `path` exists as a non-symlink directory owned by `uid` with `0700` permissions.
pub fn is_secure_user_runtime_dir(path: &Path, uid: u32) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.is_dir()
                && meta.uid() == uid
                && (meta.permissions().mode() & 0o777) == 0o700
        }
        Err(_) => false,
    }
}

/// Ensures `dir` exists as a private (`0700`), non-symlink directory owned by `uid`.
pub fn ensure_private_user_dir(dir: &Path, uid: u32) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("Failed to create runtime directory {:?}", dir))?;

    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to inspect runtime directory {:?}", dir))?;

    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: runtime directory {:?} is a symlink",
            dir
        );
    }
    if !meta.is_dir() {
        anyhow::bail!("Runtime path {:?} is not a directory", dir);
    }
    if meta.uid() != uid {
        anyhow::bail!(
            "Security violation: runtime directory {:?} is owned by UID {}, expected {}",
            dir,
            meta.uid(),
            uid
        );
    }

    fs::set_permissions(dir, Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set permissions on runtime directory {:?}", dir))?;

    Ok(())
}

/// Searches for an existing secure user runtime directory in `xdg_runtime_dir` or `/run/user/<uid>`.
pub fn find_live_user_runtime_dir(xdg_runtime_dir: Option<&str>, uid: u32) -> Option<PathBuf> {
    let fallback_str = format!("/tmp/bunkerdesk-{}", uid);

    if let Some(raw) = xdg_runtime_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let normalized = if trimmed == "/" {
                "/"
            } else {
                let s = trimmed.trim_end_matches('/');
                if s.is_empty() {
                    "/"
                } else {
                    s
                }
            };
            if normalized != fallback_str && is_secure_user_runtime_dir(Path::new(normalized), uid)
            {
                return Some(PathBuf::from(normalized));
            }
        }
    }

    let run_user = PathBuf::from(format!("/run/user/{}", uid));
    if is_secure_user_runtime_dir(&run_user, uid) {
        return Some(run_user);
    }

    None
}

/// Ensures the fallback `/tmp/bunkerdesk-<uid>` directory exists with `0700` permissions.
pub fn ensure_fallback_user_runtime_dir(uid: u32) -> Result<PathBuf> {
    let dir = PathBuf::from(format!("/tmp/bunkerdesk-{}", uid));
    ensure_private_user_dir(&dir, uid)?;
    Ok(dir)
}

/// Returns the default user-scoped Unix Domain Socket path for controlling a running `bunker-ui` instance.
///
/// Uses a verified `$XDG_RUNTIME_DIR` or `/run/user/<uid>` if available, falling back to
/// `/tmp/bunkerdesk-<uid>/bunkerdesk-ui.sock`.
pub fn default_ui_socket_path() -> String {
    let uid = current_euid();
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    if let Some(dir) = find_live_user_runtime_dir(xdg.as_deref(), uid) {
        return format!("{}/bunkerdesk-ui.sock", dir.display());
    }
    if let Ok(dir) = ensure_fallback_user_runtime_dir(uid) {
        return format!("{}/bunkerdesk-ui.sock", dir.display());
    }
    format!("/tmp/bunkerdesk-{}/bunkerdesk-ui.sock", uid)
}

/// Control command sent from `bunker` CLI (or a second `bunker-ui` launch) to the active `bunker-ui` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiControlCommand {
    /// Restore and focus the hidden `bunker-ui` dashboard window.
    ShowWindow,
    /// Terminate the running `bunker-ui` process cleanly.
    QuitUi,
    /// Restore or spawn the dashboard window carrying an optional Wayland activation token.
    ShowWindowWithToken(Option<String>),
    /// Trigger an immediate synchronous poll of `bunkerd`.
    RefreshNow,
}

/// A securely zeroized string wrapper for sensitive cryptographic credentials (e.g., WireGuard keys).
///
/// Wraps an internal heap buffer in `zeroize::Zeroizing` to ensure that its memory is
/// securely wiped with zeros upon drop, deallocation, or reallocation.
///
/// To prevent accidental leakage in log files, panic traces, or console outputs,
/// its `Debug` implementation redacts the secret content (`SecretString([REDACTED])`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Creates a new `SecretString` wrapping the provided sensitive text.
    pub fn new(val: String) -> Self {
        Self(Zeroizing::new(val))
    }

    /// Exposes the inner secret as an immutable string slice.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns a string slice of the secret contents.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the length in bytes of the underlying secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns true if the secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretString([REDACTED])")
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s.to_string())
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl std::convert::AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_str() == *other
    }
}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        self.0.as_str() == other
    }
}

impl PartialEq<String> for SecretString {
    fn eq(&self, other: &String) -> bool {
        self.0.as_str() == other.as_str()
    }
}

/// Default name of the primary isolated network namespace (`netns`).
pub const DEFAULT_NETNS_NAME: &str = "vpn";

/// Default name of the WireGuard interface inside the primary bunker namespace.
pub const DEFAULT_WG_IFACE: &str = "wg_vpn";

/// Derives a kernel-safe WireGuard interface name (`<= 15` chars) from a bunker namespace name.
///
/// # Arguments
///
/// * `netns_name` - Target bunker network namespace name (e.g., `"vpn"`, `"vpn-relay"`).
/// * `explicit_iface` - Optional user-supplied interface override.
///
/// # Returns
///
/// Sanitized WireGuard interface name respecting Linux `IFNAMSIZ` (15 characters max).
pub fn derive_wg_iface(netns_name: &str, explicit_iface: Option<&str>) -> String {
    if let Some(explicit) = explicit_iface.map(str::trim).filter(|s| !s.is_empty()) {
        return explicit.to_string();
    }
    if netns_name == DEFAULT_NETNS_NAME {
        return DEFAULT_WG_IFACE.to_string();
    }
    let raw = netns_name.strip_prefix("vpn-").unwrap_or(netns_name);
    let suffix: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(12)
        .collect();
    if suffix.is_empty() {
        DEFAULT_WG_IFACE.to_string()
    } else {
        format!("wg_{}", suffix)
    }
}

/// Default target IPv4 address used for online reachability probing.
///
/// Uses Quad9 unfiltered anycast resolver (`9.9.9.10`) without ECS or blocklists.
pub const DEFAULT_PROBE_TARGET: &str = "9.9.9.10";

/// Normalized, IPv4-only WireGuard tunnel configuration suitable for Zero-Trust bunker creation.
///
/// Can be parsed from either a standard `wg-quick` / AirVPN `.conf` file or a BunkerDesk `.env` file.
/// All sensitive cryptographic keys (`private_key`, `preshared_key`) are wrapped in `SecretString`
/// to guarantee zeroization on drop and prevent exposure in debug logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    /// Interface IPv4 address (without CIDR suffix, e.g., `"10.64.0.2"`).
    pub address_ipv4: String,
    /// Interface Base64 private key (`PrivateKey` / `MY_KEY`), securely zeroized on drop.
    pub private_key: SecretString,
    /// Interface MTU (`MTU` / `WG_MTU`, defaults to `1320` for AirVPN).
    pub mtu: u16,
    /// Tunnel-internal DNS server IPv4 address (`DNS` / `DNS_IP`, e.g., `"10.128.0.1"`).
    pub dns_ipv4: String,
    /// Peer Base64 public key (`PublicKey` / `PEER_KEY`).
    pub peer_public_key: String,
    /// Optional Peer Base64 preshared key (`PresharedKey` / `MY_PSK`), securely zeroized on drop.
    pub preshared_key: Option<SecretString>,
    /// Peer endpoint `host:port` or `ip:port` (`Endpoint` / `PEER_ENDPOINT_RAW`).
    pub endpoint: String,
    /// Persistent keepalive interval in seconds (`PersistentKeepalive` / `KEEPALIVE`, default `15`).
    pub persistent_keepalive: u16,
}

/// Execution state of a process running inside an isolated bunker namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProcessState {
    /// Process is actively running or runnable.
    #[default]
    Running,
    /// Process is frozen via `SIGSTOP`.
    Paused,
}

/// Metadata describing an individual process inside a bunker namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Host PID of the process.
    pub pid: u32,
    /// Short executable name (`/proc/<pid>/comm`).
    pub comm: String,
    /// Full command line (`/proc/<pid>/cmdline`).
    pub cmdline: String,
    /// Current execution state (`Running` or `Paused`).
    pub state: ProcessState,
}

/// Maximum number of tunnel lifecycle events retained in the daemon ring buffer.
pub const MAX_TUNNEL_EVENTS: usize = 128;

/// Kind of lifecycle or recovery event observed for a bunker tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelEventKind {
    /// Tunnel transitioned to the healthy up state.
    Up,
    /// Tunnel went down or was stopped.
    Down,
    /// Tunnel connectivity became degraded.
    Degraded,
    /// L2 self-healing refreshed degraded WireGuard endpoint.
    L2Healed,
    /// L3 recovery reconnected tunnel and DNS forwarder.
    L3Reconnected,
}

impl TunnelEventKind {
    /// Returns the canonical uppercase wire label for this tunnel event kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Up => "UP",
            Self::Down => "DOWN",
            Self::Degraded => "DEGRADED",
            Self::L2Healed => "L2_HEALED",
            Self::L3Reconnected => "L3_RECONNECTED",
        }
    }
}

/// Structured tunnel lifecycle event emitted by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelEvent {
    /// Unix timestamp in seconds when the event occurred.
    pub timestamp_unix: u64,
    /// Network namespace name associated with the event.
    pub netns_name: String,
    /// Classification of the tunnel event.
    pub kind: TunnelEventKind,
    /// Human-readable diagnostic detail for the event.
    pub detail: String,
}

/// Network isolation mode for a bunker namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BunkerMode {
    /// Encrypted WireGuard tunnel with dedicated virtual interface and in-bunker DNS forwarder.
    WireGuard(WireGuardConfig),
    /// Fully offline (`lo`-only) network namespace with no external network connectivity.
    AirGapped,
    /// Reserved for future clearnet namespace isolation (not enabled in v1.1.0).
    Clearnet,
}

impl BunkerMode {
    /// Returns `true` if the bunker mode is [`BunkerMode::AirGapped`].
    pub fn is_air_gapped(&self) -> bool {
        matches!(self, Self::AirGapped)
    }

    /// Returns a reference to the inner [`WireGuardConfig`] if the mode is [`BunkerMode::WireGuard`].
    pub fn wg_config(&self) -> Option<&WireGuardConfig> {
        match self {
            Self::WireGuard(cfg) => Some(cfg),
            Self::AirGapped | Self::Clearnet => None,
        }
    }

    /// Returns a mutable reference to the inner [`WireGuardConfig`] if the mode is [`BunkerMode::WireGuard`].
    pub fn wg_config_mut(&mut self) -> Option<&mut WireGuardConfig> {
        match self {
            Self::WireGuard(cfg) => Some(cfg),
            Self::AirGapped | Self::Clearnet => None,
        }
    }
}

/// Specification for bringing up a desktop or headless bunker namespace via `bunkerd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerUpRequest {
    /// Target network namespace name (e.g., `"vpn"` or `"vpn-relay"`).
    pub netns_name: String,
    /// Target WireGuard interface name (e.g., `"wg_vpn"` or `"wg_relay"`).
    pub interface_name: String,
    /// Whether this bunker operates in headless daemon mode (no X11/Wayland desktop session needed).
    pub headless: bool,
    /// Network isolation mode (`WireGuard`, `AirGapped`, or `Clearnet`).
    pub mode: BunkerMode,
}

/// Request sent from a client application (`bunker` or `bunker-ui`) to the daemon (`bunkerd`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Lightweight liveness check (Heartbeat).
    Ping,
    /// Queries detailed status of all isolated network namespaces and tunnel interfaces.
    GetStatus,
    /// Subscribes to real-time, event-driven telemetry status updates pushed by the daemon.
    SubscribeStatus,
    /// Creates and configures an isolated WireGuard or Air-Gapped bunker namespace (`netns`).
    UpBunker(BunkerUpRequest),
    /// Destroys an isolated bunker namespace (`netns`) and its virtual interface.
    DownBunker {
        /// Name of the bunker namespace to tear down (e.g., `"vpn"` or `"vpn-relay"`).
        netns_name: String,
    },
    /// Re-resolves peer endpoint and refreshes an active managed WireGuard bunker without tearing down its netns.
    ReconnectBunker {
        /// Name of the managed bunker namespace to reconnect (e.g., `"vpn"`).
        netns_name: String,
    },
    /// Queries the active process tree grouped by bunker namespaces.
    GetProcessTree,
    /// Suspends (`SIGSTOP`) a specific PID or all processes within a bunker namespace.
    StopTarget {
        /// Target bunker namespace name.
        netns: String,
        /// Optional target PID; when `None`, applies to all processes in `netns`.
        pid: Option<u32>,
    },
    /// Resumes (`SIGCONT`) a specific PID or all suspended processes within a bunker namespace.
    ResumeTarget {
        /// Target bunker namespace name.
        netns: String,
        /// Optional target PID; when `None`, applies to all processes in `netns`.
        pid: Option<u32>,
    },
    /// Terminates a specific PID or all processes within a bunker namespace gracefully (`SIGTERM` -> `SIGKILL`).
    KillTarget {
        /// Target bunker namespace name.
        netns: String,
        /// Optional target PID; when `None`, applies to all processes in `netns`.
        pid: Option<u32>,
    },
    /// Force-terminates (`SIGKILL`) a specific PID or all processes within a bunker namespace.
    ForceKillTarget {
        /// Target bunker namespace name.
        netns: String,
        /// Optional target PID; when `None`, applies to all processes in `netns`.
        pid: Option<u32>,
    },
    /// Queries recent tunnel lifecycle events from the daemon RAM ring buffer.
    GetEvents {
        /// Optional namespace filter; when `None`, returns events for all namespaces.
        netns_name: Option<String>,
        /// Optional maximum number of most recent matching events to return.
        limit: Option<usize>,
    },
}

/// Telemetry snapshot for a single isolated network namespace (`netns`) and its tunnel interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerInstance {
    /// Name of the inspected network namespace (e.g., `"vpn"` or `"vpn-relay"`).
    pub netns_name: String,
    /// Human-readable alias for the bunker (empty string if unset).
    pub alias: String,
    /// Name of the inspected tunnel interface inside the namespace (e.g., `"wg_vpn"` or `"wg_relay"`).
    pub interface_name: String,
    /// Whether the network namespace file exists at `/run/netns/<netns_name>`.
    pub netns_exists: bool,
    /// Whether the tunnel interface was found inside the network namespace.
    pub interface_exists: bool,
    /// Whether the tunnel interface has the `IFF_UP` flag set.
    pub interface_up: bool,
    /// Whether this bunker runs in Air-Gapped (`lo`-only) mode without a tunnel interface.
    pub is_air_gapped: bool,
    /// Assigned IPv4 address on the tunnel interface, if present.
    pub assigned_ip: Option<String>,
    /// Observed external exit IPv4 address, if known.
    pub external_ip: Option<String>,
    /// Whether the tunnel has verified end-to-end reachability to its target gateway/endpoint.
    pub is_online: bool,
    /// Target IPv4 address used to verify online connectivity (e.g., `"9.9.9.10"`).
    pub probe_target: Option<String>,
    /// Brief diagnostic hint from L2/L3 self-healing for degraded tunnels, or `None` when healthy.
    #[serde(default)]
    pub health_hint: Option<String>,
    /// Whether this namespace is actively managed by `bunkerd` (vs read-only external namespace).
    #[serde(default)]
    pub is_managed: bool,
    /// Whether the WireGuard tunnel peer is configured with a post-quantum preshared key (PSK).
    #[serde(default)]
    pub has_preshared_key: bool,
    /// Processes currently executing inside this bunker namespace.
    pub processes: Vec<ProcessInfo>,
}

impl BunkerInstance {
    /// Returns `true` if the bunker namespace and tunnel interface are locally active (`UP`).
    ///
    /// # Returns
    ///
    /// Boolean indicating that the namespace exists and the tunnel interface is up.
    pub fn is_active(&self) -> bool {
        self.netns_exists && self.interface_exists && self.interface_up
    }

    /// Returns `true` if the bunker is both locally active (`UP`) and reachable online.
    ///
    /// # Returns
    ///
    /// Boolean indicating full tunnel isolation and verified target reachability.
    pub fn is_secure(&self) -> bool {
        self.is_active() && self.is_online
    }

    /// Returns `true` if an existing non-Air-Gapped bunker has lost interface state or online reachability.
    ///
    /// Air-Gapped bunkers (`is_air_gapped == true`) are intentionally offline and are never considered degraded.
    pub fn is_degraded(&self) -> bool {
        self.netns_exists && !self.is_air_gapped && !self.is_secure()
    }
}

/// Detailed telemetry report of the isolated network namespace(s) and tunnel interface(s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerStatus {
    /// Name of the primary inspected network namespace (e.g., `"vpn"`).
    pub netns_name: String,
    /// Name of the primary inspected tunnel interface (e.g., `"wg_vpn"`).
    pub interface_name: String,
    /// Whether the primary network namespace file exists at `/run/netns/<netns_name>`.
    pub netns_exists: bool,
    /// Whether the primary tunnel interface was found inside the network namespace.
    pub interface_exists: bool,
    /// Whether the primary tunnel interface has the `IFF_UP` flag set.
    pub interface_up: bool,
    /// Assigned IPv4 address on the primary tunnel interface, if present.
    pub assigned_ip: Option<String>,
    /// Whether the primary tunnel has verified end-to-end reachability to its target gateway.
    pub is_online: bool,
    /// Target IPv4 address used to verify online connectivity on the primary bunker.
    pub probe_target: Option<String>,
    /// Total number of active (interface UP) non-Air-Gapped VPN bunker namespaces detected across the host.
    pub active_bunkers: u32,
    /// Total number of active non-Air-Gapped VPN bunker namespaces that have verified online connectivity.
    pub online_bunkers: u32,
    /// Total number of active Air-Gapped (`lo`-only) bunker namespaces detected across the host.
    pub air_gapped_bunkers: u32,
    /// Sorted list of namespace names (`netns_name`) of degraded non-Air-Gapped bunkers.
    pub degraded_bunkers: Vec<String>,
    /// Individual telemetry records for all discovered bunker namespaces (e.g., `vpn`, `vpn-relay`).
    pub instances: Vec<BunkerInstance>,
}

impl BunkerStatus {
    /// Returns `true` if at least one bunker is active and the primary bunker is locally `UP`.
    ///
    /// # Returns
    ///
    /// Boolean indicating that the primary namespace exists and its WireGuard interface is up.
    pub fn is_active(&self) -> bool {
        self.netns_exists && self.interface_exists && self.interface_up
    }

    /// Returns `true` if there are no degraded bunkers and either all active VPN tunnels are online
    /// or at least one Air-Gapped bunker is operating autonomously.
    ///
    /// # Returns
    ///
    /// Boolean indicating healthy, non-degraded bunker operation.
    pub fn is_secure(&self) -> bool {
        if !self.degraded_bunkers.is_empty() || self.active_bunkers != self.online_bunkers {
            return false;
        }
        if self.active_bunkers > 0 {
            return true;
        }
        self.air_gapped_bunkers > 0
    }
}

/// Response returned by `bunkerd` to a client application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    /// Reply to `IpcRequest::Ping`.
    Pong,
    /// Current telemetry status of the bunker(s).
    Status(BunkerStatus),
    /// Confirmation message for a lifecycle operation (`UpBunker` / `DownBunker`).
    OperationSuccess(String),
    /// Error description if the request failed on the daemon side.
    Error(String),
    /// Tunnel lifecycle events returned in reply to `IpcRequest::GetEvents`.
    Events(Vec<TunnelEvent>),
}

/// Sends a length-prefixed (4-byte Big-Endian) `bincode` message over a Unix stream.
///
/// # Arguments
///
/// * `stream` - Active `UnixStream` connection.
/// * `msg` - Serializable payload (`IpcRequest` or `IpcResponse`).
///
/// # Errors
///
/// Returns an error if `bincode` serialization fails or writing to the socket fails.
pub fn send_message<T: Serialize>(stream: &mut UnixStream, msg: &T) -> Result<()> {
    let payload = bincode::serialize(msg).context("Failed to serialize bincode message")?;
    let len = u32::try_from(payload.len()).context("IPC message payload exceeds u32 maximum")?;
    stream
        .write_all(&len.to_be_bytes())
        .context("Failed to write message length header to Unix socket")?;
    stream
        .write_all(&payload)
        .context("Failed to write message payload to Unix socket")?;
    stream
        .flush()
        .context("Failed to flush Unix socket buffer")?;
    Ok(())
}

/// Reads a length-prefixed (4-byte Big-Endian) `bincode` message from a Unix stream.
///
/// # Arguments
///
/// * `stream` - Active `UnixStream` connection.
///
/// # Returns
///
/// Deserialized message instance of type `T` (`IpcRequest` or `IpcResponse`).
///
/// # Errors
///
/// Returns an error if the connection is closed, the payload exceeds the 64 KB safety limit,
/// or `bincode` deserialization fails.
pub fn recv_message<T: for<'de> Deserialize<'de>>(stream: &mut UnixStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .context("Failed to read message length header from Unix socket")?;
    let len = u32::from_be_bytes(len_buf) as usize;

    // Zero Trust memory exhaustion guard: 64 KB maximum per IPC frame
    if len > 65_536 {
        anyhow::bail!(
            "IPC frame size exceeds maximum allowed limit: {} bytes",
            len
        );
    }

    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .context("Failed to read message payload from Unix socket")?;

    let msg = bincode::deserialize(&payload).context("Failed to deserialize bincode payload")?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_roundtrip() {
        let (mut client, mut server) =
            UnixStream::pair().expect("Failed to create UnixStream pair");

        send_message(&mut client, &IpcRequest::GetStatus).expect("Failed to send request");
        let req: IpcRequest = recv_message(&mut server).expect("Failed to receive request");
        assert_eq!(req, IpcRequest::GetStatus);

        let inst_vpn = BunkerInstance {
            netns_name: "vpn".to_string(),
            alias: "Main VPN".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            is_air_gapped: false,
            assigned_ip: Some("10.128.0.2".to_string()),
            external_ip: Some("198.51.100.1".to_string()),
            is_online: true,
            probe_target: Some(DEFAULT_PROBE_TARGET.to_string()),
            health_hint: None,
            is_managed: false,
            has_preshared_key: false,
            processes: vec![ProcessInfo {
                pid: 4242,
                comm: "firefox".to_string(),
                cmdline: "firefox --no-remote".to_string(),
                state: ProcessState::Running,
            }],
        };
        let inst_sf = BunkerInstance {
            netns_name: "vpn-relay".to_string(),
            alias: String::new(),
            interface_name: "wg_relay".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            is_air_gapped: false,
            assigned_ip: Some("10.128.0.3".to_string()),
            external_ip: None,
            is_online: true,
            probe_target: Some(DEFAULT_PROBE_TARGET.to_string()),
            health_hint: None,
            is_managed: false,
            has_preshared_key: false,
            processes: Vec::new(),
        };

        let status = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("10.128.0.2".to_string()),
            is_online: true,
            probe_target: Some(DEFAULT_PROBE_TARGET.to_string()),
            active_bunkers: 2,
            online_bunkers: 2,
            air_gapped_bunkers: 0,
            degraded_bunkers: Vec::new(),
            instances: vec![inst_vpn, inst_sf],
        };
        assert!(status.is_active());
        assert!(status.is_secure());

        send_message(&mut server, &IpcResponse::Status(status.clone()))
            .expect("Failed to send response");
        let resp: IpcResponse = recv_message(&mut client).expect("Failed to receive response");
        assert_eq!(resp, IpcResponse::Status(status));
    }

    #[test]
    fn test_default_probe_target_is_neutral_quad9() {
        assert_eq!(DEFAULT_PROBE_TARGET, "9.9.9.10");
    }

    #[test]
    fn test_extended_ipc_requests_and_process_types_roundtrip() {
        let requests = vec![
            IpcRequest::GetProcessTree,
            IpcRequest::StopTarget {
                netns: "vpn".to_string(),
                pid: Some(1234),
            },
            IpcRequest::ResumeTarget {
                netns: "vpn".to_string(),
                pid: None,
            },
            IpcRequest::KillTarget {
                netns: "vpn-air".to_string(),
                pid: Some(5678),
            },
            IpcRequest::UpBunker(BunkerUpRequest {
                netns_name: "vpn-air".to_string(),
                interface_name: "lo".to_string(),
                headless: true,
                mode: BunkerMode::AirGapped,
            }),
            IpcRequest::UpBunker(BunkerUpRequest {
                netns_name: "vpn".to_string(),
                interface_name: "wg_vpn".to_string(),
                headless: false,
                mode: BunkerMode::WireGuard(WireGuardConfig {
                    address_ipv4: "10.128.0.2".to_string(),
                    private_key: SecretString::from("testkey"),
                    mtu: 1320,
                    dns_ipv4: DEFAULT_PROBE_TARGET.to_string(),
                    peer_public_key: "peerkey".to_string(),
                    preshared_key: None,
                    endpoint: "198.51.100.1:51820".to_string(),
                    persistent_keepalive: 15,
                }),
            }),
        ];

        for req in requests {
            let encoded = bincode::serialize(&req).expect("Serialize IpcRequest");
            let decoded: IpcRequest =
                bincode::deserialize(&encoded).expect("Deserialize IpcRequest");
            assert_eq!(decoded, req);
        }

        let proc_info = ProcessInfo {
            pid: 999,
            comm: "transmission-gt".to_string(),
            cmdline: "transmission-gtk".to_string(),
            state: ProcessState::Paused,
        };
        let encoded_proc = bincode::serialize(&proc_info).expect("Serialize ProcessInfo");
        let decoded_proc: ProcessInfo =
            bincode::deserialize(&encoded_proc).expect("Deserialize ProcessInfo");
        assert_eq!(decoded_proc, proc_info);
    }

    #[test]
    fn test_secret_string_redaction_and_zeroize() {
        let secret = SecretString::new("SuperSecretKey123".to_string());
        assert_eq!(secret.expose_secret(), "SuperSecretKey123");
        assert_eq!(&*secret, "SuperSecretKey123");
        assert_eq!(secret, "SuperSecretKey123");

        // Verify Debug output redacts the actual secret
        let debug_str = format!("{:?}", secret);
        assert_eq!(debug_str, "SecretString([REDACTED])");
        assert!(!debug_str.contains("SuperSecretKey123"));

        // Verify transparent serde serialization
        let encoded = bincode::serialize(&secret).expect("Serialization must succeed");
        let decoded: SecretString =
            bincode::deserialize(&encoded).expect("Deserialization must succeed");
        assert_eq!(decoded, "SuperSecretKey123");
    }

    #[test]
    fn test_wireguard_config_secret_masking_and_ipc_roundtrip() {
        let cfg = WireGuardConfig {
            address_ipv4: "10.128.0.2".to_string(),
            private_key: SecretString::from("SGVsbG9Xb3JsZFNlY3JldEtleUZvclRlc3RpbmdPbmx5Cg=="),
            mtu: 1320,
            dns_ipv4: "10.128.0.1".to_string(),
            peer_public_key: "UGVlclB1YmxpY0tleUZvclRlc3RpbmdPbmx5Cg==".to_string(),
            preshared_key: Some(SecretString::from("UHJlc2hhcmVkS2V5Rm9yVGVzdGluZ09ubHkK")),
            endpoint: "198.51.100.1:51820".to_string(),
            persistent_keepalive: 15,
        };

        // Ensure Debug formatting of WireGuardConfig never leaks private_key or preshared_key
        let debug_cfg = format!("{:?}", cfg);
        assert!(
            debug_cfg.contains("[REDACTED]"),
            "WireGuardConfig Debug must redact secrets"
        );
        assert!(
            !debug_cfg.contains("SGVsbG9Xb3JsZFNlY3JldEtleUZvclRlc3RpbmdPbmx5Cg=="),
            "Debug output must not leak private_key"
        );
        assert!(
            !debug_cfg.contains("UHJlc2hhcmVkS2V5Rm9yVGVzdGluZ09ubHkK"),
            "Debug output must not leak preshared_key"
        );

        // Verify IPC serialization roundtrip
        let encoded = bincode::serialize(&cfg).expect("Serialization must succeed");
        let decoded: WireGuardConfig =
            bincode::deserialize(&encoded).expect("Deserialization must succeed");
        assert_eq!(decoded.private_key, cfg.private_key);
        assert_eq!(decoded.preshared_key, cfg.preshared_key);
    }

    #[test]
    fn test_bunker_mode_helpers() {
        let mut wg_mode = BunkerMode::WireGuard(WireGuardConfig {
            address_ipv4: "10.128.0.2".to_string(),
            private_key: SecretString::from("priv"),
            mtu: 1320,
            dns_ipv4: DEFAULT_PROBE_TARGET.to_string(),
            peer_public_key: "pub".to_string(),
            preshared_key: None,
            endpoint: "198.51.100.1:51820".to_string(),
            persistent_keepalive: 15,
        });
        assert!(!wg_mode.is_air_gapped());
        assert!(wg_mode.wg_config().is_some());
        if let Some(cfg) = wg_mode.wg_config_mut() {
            cfg.mtu = 1420;
        }
        assert_eq!(wg_mode.wg_config().unwrap().mtu, 1420);

        let air = BunkerMode::AirGapped;
        assert!(air.is_air_gapped());
        assert!(air.wg_config().is_none());

        let clearnet = BunkerMode::Clearnet;
        assert!(!clearnet.is_air_gapped());
        assert!(clearnet.wg_config().is_none());
    }

    fn make_instance(
        name: &str,
        netns_exists: bool,
        interface_up: bool,
        is_air_gapped: bool,
        is_online: bool,
    ) -> BunkerInstance {
        BunkerInstance {
            netns_name: name.to_string(),
            alias: String::new(),
            interface_name: if is_air_gapped {
                "lo".to_string()
            } else {
                format!("wg_{}", name)
            },
            netns_exists,
            interface_exists: netns_exists,
            interface_up,
            is_air_gapped,
            assigned_ip: if netns_exists {
                Some(if is_air_gapped {
                    "127.0.0.1".to_string()
                } else {
                    "10.128.0.2".to_string()
                })
            } else {
                None
            },
            external_ip: None,
            is_online,
            probe_target: if is_air_gapped {
                None
            } else {
                Some(DEFAULT_PROBE_TARGET.to_string())
            },
            health_hint: None,
            is_managed: false,
            has_preshared_key: false,
            processes: Vec::new(),
        }
    }

    #[test]
    fn test_reconnect_bunker_and_health_hint_roundtrip() {
        let (mut client, mut server) =
            UnixStream::pair().expect("Failed to create UnixStream pair");

        let req = IpcRequest::ReconnectBunker {
            netns_name: "vpn-de".to_string(),
        };
        send_message(&mut client, &req).expect("Failed to send ReconnectBunker");
        let decoded: IpcRequest =
            recv_message(&mut server).expect("Failed to receive ReconnectBunker");
        assert_eq!(decoded, req);

        let mut inst = make_instance("vpn-de", true, true, false, false);
        inst.health_hint = Some("L2 self-healing: refreshed endpoint (attempt 1)".to_string());
        let encoded = bincode::serialize(&inst).expect("Failed to serialize BunkerInstance");
        let parsed: BunkerInstance =
            bincode::deserialize(&encoded).expect("Failed to deserialize BunkerInstance");
        assert_eq!(
            parsed.health_hint.as_deref(),
            Some("L2 self-healing: refreshed endpoint (attempt 1)")
        );
    }

    #[test]
    fn test_bunker_status_honest_degradation_and_airgap_scenarios() {
        // Scenario 1: 3 VPN online + 1 Air-Gap -> secure, 0 degraded
        let s1_instances = vec![
            make_instance("vpn", true, true, false, true),
            make_instance("vpn-1", true, true, false, true),
            make_instance("vpn-2", true, true, false, true),
            make_instance("vault", true, true, true, false),
        ];
        assert!(s1_instances.iter().all(|i| !i.is_degraded()));
        let s1 = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("10.128.0.2".to_string()),
            is_online: true,
            probe_target: Some(DEFAULT_PROBE_TARGET.to_string()),
            active_bunkers: 3,
            online_bunkers: 3,
            air_gapped_bunkers: 1,
            degraded_bunkers: Vec::new(),
            instances: s1_instances,
        };
        assert!(s1.is_secure());

        // Scenario 2: 0 VPN + 1 Air-Gap -> secure (autonomous Air-Gap without false alarm)
        let air_only = make_instance("vault", true, true, true, false);
        assert!(!air_only.is_degraded());
        let s2 = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: false,
            interface_exists: false,
            interface_up: false,
            assigned_ip: None,
            is_online: false,
            probe_target: None,
            active_bunkers: 0,
            online_bunkers: 0,
            air_gapped_bunkers: 1,
            degraded_bunkers: Vec::new(),
            instances: vec![air_only],
        };
        assert!(s2.is_secure());

        // Scenario 3: 2 VPN (1 offline) + 1 Air-Gap -> NOT secure, 1 degraded VPN
        let vpn_ok = make_instance("vpn", true, true, false, true);
        let vpn_down = make_instance("vpn-de", true, true, false, false);
        let vault = make_instance("vault", true, true, true, false);
        assert!(!vpn_ok.is_degraded());
        assert!(vpn_down.is_degraded());
        assert!(!vault.is_degraded());
        let s3 = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("10.128.0.2".to_string()),
            is_online: true,
            probe_target: Some(DEFAULT_PROBE_TARGET.to_string()),
            active_bunkers: 2,
            online_bunkers: 1,
            air_gapped_bunkers: 1,
            degraded_bunkers: vec!["vpn-de".to_string()],
            instances: vec![vpn_ok, vpn_down, vault],
        };
        assert!(!s3.is_secure());

        // Scenario 4: 0 VPN + 0 Air-Gap -> NOT secure
        let s4 = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: false,
            interface_exists: false,
            interface_up: false,
            assigned_ip: None,
            is_online: false,
            probe_target: None,
            active_bunkers: 0,
            online_bunkers: 0,
            air_gapped_bunkers: 0,
            degraded_bunkers: Vec::new(),
            instances: Vec::new(),
        };
        assert!(!s4.is_secure());
    }

    #[test]
    fn test_derive_wg_iface_rules_and_truncation() {
        assert_eq!(derive_wg_iface("vpn", None), "wg_vpn");
        assert_eq!(derive_wg_iface("vpn-relay", None), "wg_relay");
        assert_eq!(derive_wg_iface("vpn-de", None), "wg_de");
        assert_eq!(derive_wg_iface("wg-test", None), "wg_wg-test");
        assert_eq!(
            derive_wg_iface("vpn-verylongnamesuffix1234", None),
            "wg_verylongname"
        );
        assert_eq!(
            derive_wg_iface("vpn-verylongnamesuffix1234", None).len(),
            15
        );
        assert_eq!(derive_wg_iface("vpn", Some("  wg_custom  ")), "wg_custom");
        assert_eq!(derive_wg_iface("vpn-de", Some("   ")), "wg_de");
    }

    #[test]
    fn test_live_and_fallback_user_runtime_dir() {
        let uid = current_euid();
        let test_root =
            std::env::temp_dir().join(format!("bunkerdesk-rt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_root);
        fs::create_dir_all(&test_root).expect("create temp test root");

        let valid_dir = test_root.join("valid");
        ensure_private_user_dir(&valid_dir, uid).expect("ensure_private_user_dir should succeed");
        let valid_dir_str = valid_dir.to_str().expect("valid utf-8 path");
        assert_eq!(
            find_live_user_runtime_dir(Some(valid_dir_str), uid),
            Some(valid_dir.clone())
        );

        let insecure_dir = test_root.join("insecure");
        fs::create_dir_all(&insecure_dir).expect("create insecure dir");
        fs::set_permissions(&insecure_dir, Permissions::from_mode(0o755))
            .expect("set 0755 permissions");
        assert!(!is_secure_user_runtime_dir(&insecure_dir, uid));

        let symlink_path = test_root.join("symlink_dir");
        std::os::unix::fs::symlink(&valid_dir, &symlink_path).expect("create symlink");
        assert!(!is_secure_user_runtime_dir(&symlink_path, uid));
        assert!(ensure_private_user_dir(&symlink_path, uid).is_err());

        let fake_uid = uid.saturating_add(99_999);
        assert_eq!(
            find_live_user_runtime_dir(Some("/nonexistent/bunkerdesk-rt"), fake_uid),
            None
        );

        let _ = fs::remove_dir_all(&test_root);
    }

    #[test]
    fn test_is_snap_binary_with_ubuntu_wrapper() {
        let test_root = std::env::temp_dir().join(format!(
            "bunkerdesk_snap_wrapper_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_root);
        let bin_dir = test_root.join("bin");
        let snap_bin_dir = test_root.join("snap_bin");
        fs::create_dir_all(&bin_dir).expect("create bin dir");
        fs::create_dir_all(&snap_bin_dir).expect("create snap_bin dir");

        // Regular non-shebang wrapper script whose target exists in snap_bin_dir
        let wrapper = bin_dir.join("firefox");
        fs::write(&wrapper, b"# wrapper\nexec /snap/bin/firefox \"$@\"\n").expect("write wrapper");
        let snap_target = snap_bin_dir.join("firefox");
        fs::write(&snap_target, b"stub").expect("write snap target");

        assert!(is_snap_binary_with(
            "firefox",
            Some(bin_dir.as_os_str()),
            &snap_bin_dir
        ));
        assert!(is_snap_binary_with(
            wrapper.to_str().unwrap(),
            None,
            &snap_bin_dir
        ));

        // Missing target in snap_bin_dir must return false for non-shebang wrapper
        let no_target = bin_dir.join("chromium-browser");
        fs::write(&no_target, b"exec /snap/bin/chromium-browser\n").expect("write no_target");
        assert!(!is_snap_binary_with(
            "chromium-browser",
            Some(bin_dir.as_os_str()),
            &snap_bin_dir
        ));

        // ELF binary mentioning /snap/bin/ must be rejected even if target exists
        let elf_bin = bin_dir.join("fakeelf");
        fs::write(&elf_bin, b"\x7fELF\x00/snap/bin/fakeelf\x00").expect("write fakeelf");
        fs::write(snap_bin_dir.join("fakeelf"), b"stub").expect("write fakeelf target");
        assert!(!is_snap_binary_with(
            "fakeelf",
            Some(bin_dir.as_os_str()),
            &snap_bin_dir
        ));

        // Oversized file (> 8192 bytes) must be rejected
        let big = bin_dir.join("bigapp");
        let mut big_bytes = b"exec /snap/bin/bigapp\n".to_vec();
        big_bytes.resize(8193, b' ');
        fs::write(&big, &big_bytes).expect("write bigapp");
        fs::write(snap_bin_dir.join("bigapp"), b"stub").expect("write bigapp target");
        assert!(!is_snap_binary_with(
            "bigapp",
            Some(bin_dir.as_os_str()),
            &snap_bin_dir
        ));

        let _ = fs::remove_dir_all(&test_root);
    }

    #[test]
    fn test_tunnel_event_roundtrip_and_labels() {
        let cases = [
            (TunnelEventKind::Up, "UP"),
            (TunnelEventKind::Down, "DOWN"),
            (TunnelEventKind::Degraded, "DEGRADED"),
            (TunnelEventKind::L2Healed, "L2_HEALED"),
            (TunnelEventKind::L3Reconnected, "L3_RECONNECTED"),
        ];

        for (kind, expected_label) in cases {
            assert_eq!(kind.as_str(), expected_label);

            let event = TunnelEvent {
                timestamp_unix: 1_766_390_400,
                netns_name: "vpn-alpha".to_string(),
                kind,
                detail: format!("transitioned to {}", expected_label),
            };

            let encoded = bincode::serialize(&event).expect("serialize TunnelEvent");
            let decoded: TunnelEvent =
                bincode::deserialize(&encoded).expect("deserialize TunnelEvent");
            assert_eq!(decoded, event);
        }

        assert_eq!(MAX_TUNNEL_EVENTS, 128);

        let force_kill = IpcRequest::ForceKillTarget {
            netns: "vpn-alpha".to_string(),
            pid: Some(4242),
        };
        let encoded_fk = bincode::serialize(&force_kill).expect("serialize ForceKillTarget");
        let decoded_fk: IpcRequest =
            bincode::deserialize(&encoded_fk).expect("deserialize ForceKillTarget");
        assert_eq!(decoded_fk, force_kill);

        let get_events = IpcRequest::GetEvents {
            netns_name: Some("vpn-alpha".to_string()),
            limit: Some(10),
        };
        let encoded_ge = bincode::serialize(&get_events).expect("serialize GetEvents");
        let decoded_ge: IpcRequest =
            bincode::deserialize(&encoded_ge).expect("deserialize GetEvents");
        assert_eq!(decoded_ge, get_events);

        let events_resp = IpcResponse::Events(vec![TunnelEvent {
            timestamp_unix: 1_766_390_401,
            netns_name: "vpn-alpha".to_string(),
            kind: TunnelEventKind::L2Healed,
            detail: "endpoint refreshed".to_string(),
        }]);
        let encoded_resp = bincode::serialize(&events_resp).expect("serialize IpcResponse::Events");
        let decoded_resp: IpcResponse =
            bincode::deserialize(&encoded_resp).expect("deserialize IpcResponse::Events");
        assert_eq!(decoded_resp, events_resp);

        let mut inst = make_instance("vpn-pq", true, true, false, true);
        inst.has_preshared_key = true;
        let encoded_inst = bincode::serialize(&inst).expect("serialize BunkerInstance");
        let decoded_inst: BunkerInstance =
            bincode::deserialize(&encoded_inst).expect("deserialize BunkerInstance");
        assert!(decoded_inst.has_preshared_key);
    }
}
