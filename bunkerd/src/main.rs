//! Privileged system daemon (`bunkerd`).
//!
//! Binds a permission-restricted Unix Domain Socket (`/run/bunkerdesk/daemon.sock` with mode `0660`),
//! inspects all isolated bunker network namespaces in `/run/netns/` (such as `vpn` and `vpn-relay`)
//! via the dedicated kernel/Netlink adapter layer, and pushes event-driven telemetry status updates
//! to connected GUI monitors without battery-draining continuous polling.

mod adapters;

use adapters::capabilities::log_daemon_privilege_posture;
use adapters::event_log::{observe_status_transitions, query_tunnel_events};
use adapters::netlink_events::spawn_netlink_monitor;
use adapters::netns_inspector::{discover_netns_names, inspect_single_netns, is_in_host_netns};
use adapters::proc_inspector::{
    collect_processes_by_netns, signal_bunker_target, terminate_bunker_target,
};
use adapters::tunnel_manager::{
    bring_up_bunker, evaluate_and_heal_managed_bunkers, has_degraded_managed_bunkers,
    is_managed_tunnel, reconnect_bunker, restore_managed_tunnels_on_startup, tear_down_bunker,
    tunnel_has_preshared_key,
};
use adapters::unix_socket::{acquire_daemon_lock, bind_secure_socket};
use anyhow::{Context, Result};
use bunker_ipc::{
    recv_message, send_message, BunkerInstance, BunkerStatus, IpcRequest, IpcResponse,
    DEFAULT_NETNS_NAME, DEFAULT_SOCKET_PATH, DEFAULT_WG_IFACE,
};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, RwLock};

/// Inspects all bunker network namespaces on the host and aggregates their telemetry into `BunkerStatus`.
///
/// Always evaluates `primary_netns` (e.g., `"vpn"`) first, followed by any additional namespaces
/// present in `/run/netns/` (such as headless `"vpn-relay"`).
///
/// # Arguments
///
/// * `primary_netns` - Name of the primary network namespace (e.g., `"vpn"`).
/// * `primary_iface` - Name of the primary WireGuard interface (e.g., `"wg_vpn"`).
///
/// # Returns
///
/// Aggregated `BunkerStatus` containing both primary bunker details and the full `instances` list.
///
/// # Errors
///
/// Returns an error if entering or restoring a kernel network namespace fails.
pub fn inspect_all_bunkers(primary_netns: &str, primary_iface: &str) -> Result<BunkerStatus> {
    let netns_names = discover_netns_names(primary_netns);
    let mut processes_by_ns = collect_processes_by_netns(&netns_names);
    let mut instances: Vec<BunkerInstance> = Vec::with_capacity(netns_names.len());

    for name in &netns_names {
        let preferred = if name == primary_netns {
            Some(primary_iface)
        } else {
            None
        };
        let mut instance = inspect_single_netns(name, preferred)?;
        instance.is_managed = is_managed_tunnel(name);
        instance.has_preshared_key = tunnel_has_preshared_key(
            name,
            &instance.interface_name,
            instance.is_air_gapped,
            instance.netns_exists,
            instance.interface_exists,
        );
        instance.processes = processes_by_ns.remove(name).unwrap_or_default();
        instances.push(instance);
    }

    evaluate_and_heal_managed_bunkers(&mut instances);

    let active_bunkers = instances
        .iter()
        .filter(|i| !i.is_air_gapped && i.is_active())
        .count() as u32;
    let online_bunkers = instances
        .iter()
        .filter(|i| !i.is_air_gapped && i.is_secure())
        .count() as u32;
    let air_gapped_bunkers = instances
        .iter()
        .filter(|i| i.is_air_gapped && i.netns_exists && i.interface_up)
        .count() as u32;
    let mut degraded_bunkers: Vec<String> = instances
        .iter()
        .filter(|i| i.is_degraded())
        .map(|i| i.netns_name.clone())
        .collect();
    degraded_bunkers.sort();

    let primary = instances
        .first()
        .cloned()
        .unwrap_or_else(|| BunkerInstance {
            netns_name: primary_netns.to_string(),
            alias: String::new(),
            interface_name: primary_iface.to_string(),
            netns_exists: false,
            interface_exists: false,
            interface_up: false,
            is_air_gapped: false,
            assigned_ip: None,
            external_ip: None,
            is_online: false,
            probe_target: None,
            health_hint: None,
            is_managed: false,
            has_preshared_key: false,
            processes: Vec::new(),
        });

    Ok(BunkerStatus {
        netns_name: primary.netns_name,
        interface_name: primary.interface_name,
        netns_exists: primary.netns_exists,
        interface_exists: primary.interface_exists,
        interface_up: primary.interface_up,
        assigned_ip: primary.assigned_ip,
        is_online: primary.is_online,
        probe_target: primary.probe_target,
        active_bunkers,
        online_bunkers,
        air_gapped_bunkers,
        degraded_bunkers,
        instances,
    })
}

/// Asynchronously sends a bincode-serialized message over a Tokio UnixStream.
pub async fn send_async_message<T: serde::Serialize>(
    stream: &mut tokio::net::UnixStream,
    msg: &T,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = bincode::serialize(msg).context("Failed to serialize bincode message")?;
    let len = u32::try_from(payload.len()).context("IPC message payload exceeds u32 maximum")?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .context("Failed to write length header to async socket")?;
    stream
        .write_all(&payload)
        .await
        .context("Failed to write payload to async socket")?;
    stream
        .flush()
        .await
        .context("Failed to flush async socket buffer")?;
    Ok(())
}

/// Asynchronously reads a bincode-serialized message from a Tokio UnixStream.
pub async fn recv_async_message<T: for<'de> serde::Deserialize<'de>>(
    stream: &mut tokio::net::UnixStream,
) -> Result<T> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("Failed to read length header from async socket")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 65_536 {
        anyhow::bail!(
            "IPC frame size exceeds maximum allowed limit: {} bytes",
            len
        );
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .context("Failed to read payload from async socket")?;
    let msg = bincode::deserialize(&payload).context("Failed to deserialize bincode payload")?;
    Ok(msg)
}

/// Handles a single synchronous client connection (primarily for testing and legacy invocations).
pub fn handle_client(mut stream: UnixStream) -> Result<()> {
    let request: IpcRequest = recv_message(&mut stream)?;

    let response = match request {
        IpcRequest::Ping => IpcResponse::Pong,
        IpcRequest::GetStatus | IpcRequest::SubscribeStatus | IpcRequest::GetProcessTree => {
            match inspect_all_bunkers(DEFAULT_NETNS_NAME, DEFAULT_WG_IFACE) {
                Ok(status) => IpcResponse::Status(status),
                Err(err) => IpcResponse::Error(format!("{:#}", err)),
            }
        }
        IpcRequest::UpBunker(ref spec) => match bring_up_bunker(spec) {
            Ok(msg) => IpcResponse::OperationSuccess(msg),
            Err(err) => IpcResponse::Error(format!("{:#}", err)),
        },
        IpcRequest::DownBunker { ref netns_name } => match tear_down_bunker(netns_name) {
            Ok(msg) => IpcResponse::OperationSuccess(msg),
            Err(err) => IpcResponse::Error(format!("{:#}", err)),
        },
        IpcRequest::ReconnectBunker { ref netns_name } => match reconnect_bunker(netns_name) {
            Ok(msg) => IpcResponse::OperationSuccess(msg),
            Err(err) => IpcResponse::Error(format!("{:#}", err)),
        },
        IpcRequest::StopTarget { ref netns, pid } => {
            match signal_bunker_target(netns, pid, libc::SIGSTOP) {
                Ok(msg) => IpcResponse::OperationSuccess(msg),
                Err(err) => IpcResponse::Error(format!("{:#}", err)),
            }
        }
        IpcRequest::ResumeTarget { ref netns, pid } => {
            match signal_bunker_target(netns, pid, libc::SIGCONT) {
                Ok(msg) => IpcResponse::OperationSuccess(msg),
                Err(err) => IpcResponse::Error(format!("{:#}", err)),
            }
        }
        IpcRequest::KillTarget { ref netns, pid } => {
            match terminate_bunker_target(netns, pid, false) {
                Ok(msg) => IpcResponse::OperationSuccess(msg),
                Err(err) => IpcResponse::Error(format!("{:#}", err)),
            }
        }
        IpcRequest::ForceKillTarget { ref netns, pid } => {
            match terminate_bunker_target(netns, pid, true) {
                Ok(msg) => IpcResponse::OperationSuccess(msg),
                Err(err) => IpcResponse::Error(format!("{:#}", err)),
            }
        }
        IpcRequest::GetEvents {
            ref netns_name,
            limit,
        } => IpcResponse::Events(query_tunnel_events(netns_name.as_deref(), limit)),
    };

    send_message(&mut stream, &response)?;
    Ok(())
}

/// Shared, serialized telemetry cache and broadcast coordinator state.
///
/// Serializes kernel namespace inspections via `inspect_lock` so concurrent
/// synchronous refreshes (`UpBunker` / `DownBunker`) and background Netlink
/// coordinator updates can never overwrite newer telemetry with stale snapshots.
#[derive(Clone)]
pub struct TelemetryState {
    /// Cached latest `BunkerStatus` snapshot served to `GetStatus` clients.
    pub cached_status: Arc<RwLock<BunkerStatus>>,
    /// Broadcast channel for pushing real-time status changes to `SubscribeStatus` clients.
    pub broadcast_tx: broadcast::Sender<BunkerStatus>,
    /// Mutex serializing inspection and cache writes to prevent out-of-order overwrites.
    inspect_lock: Arc<tokio::sync::Mutex<()>>,
}

impl TelemetryState {
    /// Creates a new `TelemetryState` seeded with `initial_status`.
    ///
    /// # Arguments
    ///
    /// * `initial_status` - Initial bunker telemetry snapshot collected at daemon startup.
    ///
    /// # Returns
    ///
    /// A newly initialized `TelemetryState` with a capacity-32 broadcast channel.
    pub fn new(initial_status: BunkerStatus) -> Self {
        let empty = BunkerStatus {
            netns_name: initial_status.netns_name.clone(),
            interface_name: initial_status.interface_name.clone(),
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
        observe_status_transitions(&empty, &initial_status);
        let (broadcast_tx, _) = broadcast::channel::<BunkerStatus>(32);
        Self {
            cached_status: Arc::new(RwLock::new(initial_status)),
            broadcast_tx,
            inspect_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Synchronously inspects all bunkers and refreshes the cached telemetry snapshot.
    ///
    /// Broadcasts the new snapshot to `SubscribeStatus` subscribers if the state changed.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the cached status changed and was broadcast, `Ok(false)` otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if the blocking inspection task panics or `inspect_all_bunkers` fails.
    pub async fn refresh(&self) -> Result<bool> {
        self.refresh_with(|| inspect_all_bunkers(DEFAULT_NETNS_NAME, DEFAULT_WG_IFACE))
            .await
    }

    /// Runs `inspector` on a blocking worker while holding `inspect_lock` and updates the cache.
    async fn refresh_with<F>(&self, inspector: F) -> Result<bool>
    where
        F: FnOnce() -> Result<BunkerStatus> + Send + 'static,
    {
        let _guard = self.inspect_lock.lock().await;
        let new_status = tokio::task::spawn_blocking(inspector)
            .await
            .context("Status inspection task panicked")??;

        let mut state_changed = false;
        let prev_status = {
            let mut lock = self.cached_status.write().await;
            if *lock != new_status {
                let prev = lock.clone();
                *lock = new_status.clone();
                state_changed = true;
                Some(prev)
            } else {
                None
            }
        };
        if state_changed {
            if let Some(prev) = prev_status {
                observe_status_transitions(&prev, &new_status);
            }
            let _ = self.broadcast_tx.send(new_status);
        }
        Ok(state_changed)
    }
}

/// Handles an incoming client connection asynchronously, supporting real-time subscriptions.
///
/// For lifecycle mutations (`UpBunker` and `DownBunker`), synchronously refreshes `telemetry`
/// before returning `IpcResponse::OperationSuccess` to eliminate status race conditions.
///
/// # Arguments
///
/// * `stream` - Accepted asynchronous Unix domain socket connection.
/// * `telemetry` - Shared `TelemetryState` cache and broadcast coordinator.
/// * `trigger_tx` - Channel used to wake the background status coordinator.
///
/// # Errors
///
/// Returns an error if IPC framing fails or a blocking lifecycle task panics.
pub async fn handle_async_client(
    stream: tokio::net::UnixStream,
    telemetry: TelemetryState,
    trigger_tx: mpsc::Sender<()>,
) -> Result<()> {
    handle_async_client_with(
        stream,
        telemetry,
        trigger_tx,
        bring_up_bunker,
        tear_down_bunker,
        reconnect_bunker,
        || inspect_all_bunkers(DEFAULT_NETNS_NAME, DEFAULT_WG_IFACE),
        signal_bunker_target,
        terminate_bunker_target,
    )
    .await
}

/// Executes an asynchronous client session with injectable lifecycle, inspection, and signal callbacks.
#[allow(clippy::too_many_arguments)]
async fn handle_async_client_with<FUp, FDown, FReconnect, FInspect, FSignal, FTerminate>(
    mut stream: tokio::net::UnixStream,
    telemetry: TelemetryState,
    trigger_tx: mpsc::Sender<()>,
    up_fn: FUp,
    down_fn: FDown,
    reconnect_fn: FReconnect,
    inspect_fn: FInspect,
    signal_fn: FSignal,
    terminate_fn: FTerminate,
) -> Result<()>
where
    FUp: FnOnce(&bunker_ipc::BunkerUpRequest) -> Result<String> + Send + 'static,
    FDown: FnOnce(&str) -> Result<String> + Send + 'static,
    FReconnect: FnOnce(&str) -> Result<String> + Send + 'static,
    FInspect: FnOnce() -> Result<BunkerStatus> + Send + 'static,
    FSignal: FnOnce(&str, Option<u32>, libc::c_int) -> Result<String> + Send + 'static,
    FTerminate: FnOnce(&str, Option<u32>, bool) -> Result<String> + Send + 'static,
{
    let request: IpcRequest = recv_async_message(&mut stream).await?;

    match request {
        IpcRequest::Ping => {
            send_async_message(&mut stream, &IpcResponse::Pong).await?;
        }
        IpcRequest::GetStatus => {
            let status = telemetry.cached_status.read().await.clone();
            send_async_message(&mut stream, &IpcResponse::Status(status)).await?;
        }
        IpcRequest::GetProcessTree => match telemetry.refresh_with(inspect_fn).await {
            Ok(_) => {
                let status = telemetry.cached_status.read().await.clone();
                send_async_message(&mut stream, &IpcResponse::Status(status)).await?;
            }
            Err(err) => {
                send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err))).await?;
            }
        },
        IpcRequest::StopTarget { ref netns, pid } => {
            let netns_clone = netns.clone();
            let res =
                tokio::task::spawn_blocking(move || signal_fn(&netns_clone, pid, libc::SIGSTOP))
                    .await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-StopTarget telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::ResumeTarget { ref netns, pid } => {
            let netns_clone = netns.clone();
            let res =
                tokio::task::spawn_blocking(move || signal_fn(&netns_clone, pid, libc::SIGCONT))
                    .await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-ResumeTarget telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::KillTarget { ref netns, pid } => {
            let netns_clone = netns.clone();
            let res =
                tokio::task::spawn_blocking(move || terminate_fn(&netns_clone, pid, false)).await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-KillTarget telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::ForceKillTarget { ref netns, pid } => {
            let netns_clone = netns.clone();
            let res =
                tokio::task::spawn_blocking(move || terminate_fn(&netns_clone, pid, true)).await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-ForceKillTarget telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::GetEvents {
            ref netns_name,
            limit,
        } => {
            let events = query_tunnel_events(netns_name.as_deref(), limit);
            send_async_message(&mut stream, &IpcResponse::Events(events)).await?;
        }
        IpcRequest::UpBunker(ref spec) => {
            let spec_clone = spec.clone();
            let res = tokio::task::spawn_blocking(move || up_fn(&spec_clone)).await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-UpBunker telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::DownBunker { ref netns_name } => {
            let netns_clone = netns_name.clone();
            let res = tokio::task::spawn_blocking(move || down_fn(&netns_clone)).await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-DownBunker telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::ReconnectBunker { ref netns_name } => {
            let netns_clone = netns_name.clone();
            let res = tokio::task::spawn_blocking(move || reconnect_fn(&netns_clone)).await?;
            match res {
                Ok(msg) => {
                    if let Err(err) = telemetry.refresh_with(inspect_fn).await {
                        eprintln!(
                            "⚠️  [bunkerd] Post-ReconnectBunker telemetry refresh warning: {:#}",
                            err
                        );
                    }
                    let _ = trigger_tx.try_send(());
                    send_async_message(&mut stream, &IpcResponse::OperationSuccess(msg)).await?;
                }
                Err(err) => {
                    send_async_message(&mut stream, &IpcResponse::Error(format!("{:#}", err)))
                        .await?;
                }
            }
        }
        IpcRequest::SubscribeStatus => {
            // 1. Immediately push current telemetry snapshot
            let initial = telemetry.cached_status.read().await.clone();
            send_async_message(&mut stream, &IpcResponse::Status(initial)).await?;

            // 2. Stream real-time status updates whenever network topology changes
            let mut sub_rx = telemetry.broadcast_tx.subscribe();
            loop {
                tokio::select! {
                    msg = sub_rx.recv() => {
                        match msg {
                            Ok(new_status) => {
                                if send_async_message(&mut stream, &IpcResponse::Status(new_status)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let current = telemetry.cached_status.read().await.clone();
                                if send_async_message(&mut stream, &IpcResponse::Status(current)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = stream.readable() => {
                        let mut buf = [0u8; 1];
                        match stream.try_read(&mut buf) {
                            Ok(0) => break,
                            Err(ref e) if e.kind() != std::io::ErrorKind::WouldBlock => break,
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

const FAST_STABILIZATION_INTERVAL: Duration = Duration::from_secs(3);
const STEADY_ACTIVE_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_SLEEP_INTERVAL: Duration = Duration::from_secs(3600);
const FAST_STABILIZATION_PROBES: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoordinatorPollState {
    fast_probes_remaining: u8,
    was_degraded: bool,
}

impl CoordinatorPollState {
    fn new(active_bunkers: u32, is_degraded: bool) -> Self {
        if active_bunkers > 0 && is_degraded {
            Self {
                fast_probes_remaining: FAST_STABILIZATION_PROBES,
                was_degraded: true,
            }
        } else {
            Self {
                fast_probes_remaining: 0,
                was_degraded: false,
            }
        }
    }

    fn next_timeout(&self, active_bunkers: u32) -> Duration {
        if active_bunkers == 0 {
            IDLE_SLEEP_INTERVAL
        } else if self.fast_probes_remaining > 0 {
            FAST_STABILIZATION_INTERVAL
        } else {
            STEADY_ACTIVE_INTERVAL
        }
    }

    fn on_post_refresh(&mut self, woke_by_trigger: bool, active_bunkers: u32, is_degraded: bool) {
        if active_bunkers == 0 || !is_degraded {
            self.fast_probes_remaining = 0;
            self.was_degraded = false;
        } else if woke_by_trigger || !self.was_degraded {
            self.fast_probes_remaining = FAST_STABILIZATION_PROBES;
            self.was_degraded = true;
        } else {
            self.fast_probes_remaining = self.fast_probes_remaining.saturating_sub(1);
        }
    }
}

async fn read_coordinator_health_with<FManaged>(
    telemetry: &TelemetryState,
    mut managed_degraded_fn: FManaged,
) -> (u32, bool)
where
    FManaged: FnMut() -> bool,
{
    let (active_bunkers, cached_degraded) = {
        let lock = telemetry.cached_status.read().await;
        (lock.active_bunkers, !lock.degraded_bunkers.is_empty())
    };
    let is_degraded = cached_degraded || managed_degraded_fn();
    (active_bunkers, is_degraded)
}

#[allow(dead_code)]
async fn read_coordinator_health(telemetry: &TelemetryState) -> (u32, bool) {
    read_coordinator_health_with(telemetry, has_degraded_managed_bunkers).await
}

/// Background coordinator managing status caching, debounced re-inspections, and broadcasts.
async fn run_status_coordinator(telemetry: TelemetryState, trigger_rx: mpsc::Receiver<()>) {
    run_status_coordinator_with(
        telemetry,
        trigger_rx,
        || || inspect_all_bunkers(DEFAULT_NETNS_NAME, DEFAULT_WG_IFACE),
        has_degraded_managed_bunkers,
        |dur| dur,
    )
    .await;
}

async fn run_status_coordinator_with<FMakeInspect, FInspect, FManaged, FMapTimeout>(
    telemetry: TelemetryState,
    mut trigger_rx: mpsc::Receiver<()>,
    mut make_inspector: FMakeInspect,
    mut managed_degraded_fn: FManaged,
    mut map_timeout: FMapTimeout,
) where
    FMakeInspect: FnMut() -> FInspect,
    FInspect: FnOnce() -> Result<BunkerStatus> + Send + 'static,
    FManaged: FnMut() -> bool,
    FMapTimeout: FnMut(Duration) -> Duration,
{
    let (init_active, init_degraded) =
        read_coordinator_health_with(&telemetry, &mut managed_degraded_fn).await;
    let mut poll_state = CoordinatorPollState::new(init_active, init_degraded);

    loop {
        let (active_count, _) =
            read_coordinator_health_with(&telemetry, &mut managed_degraded_fn).await;
        let timeout_dur = map_timeout(poll_state.next_timeout(active_count));

        let woke_by_trigger = tokio::select! {
            msg = trigger_rx.recv() => {
                if msg.is_none() {
                    break;
                }
                // Debounce rapid bursts of Netlink events (e.g. carrier up followed by IP assignment)
                tokio::time::sleep(Duration::from_millis(150)).await;
                while trigger_rx.try_recv().is_ok() {}
                true
            }
            _ = tokio::time::sleep(timeout_dur) => false,
        };

        let _ = telemetry.refresh_with(make_inspector()).await;
        let (post_active, post_degraded) =
            read_coordinator_health_with(&telemetry, &mut managed_degraded_fn).await;
        poll_state.on_post_refresh(woke_by_trigger, post_active, post_degraded);
    }
}

/// Returns `true` if `err` (or any cause in its chain) represents a normal client disconnect
/// (`BrokenPipe`, `ConnectionReset`, or `UnexpectedEof`).
///
/// # Arguments
///
/// * `err` - Error returned by [`handle_async_client`].
pub fn is_benign_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BunkerdCliAction {
    Run { once_mode: bool },
    PrintHelp,
    PrintVersion,
}

pub(crate) fn format_bunkerd_version() -> String {
    format!("bunkerd {}", env!("CARGO_PKG_VERSION"))
}

pub(crate) fn format_bunkerd_help() -> &'static str {
    concat!(
        "bunkerd — BunkerDesk Topological Network Isolation Daemon\n\n",
        "USAGE:\n",
        "  bunkerd [OPTIONS]\n\n",
        "OPTIONS:\n",
        "  --once          Serve a single IPC request and exit cleanly (testing/diagnostics)\n",
        "  -h, --help      Print this help message and exit\n",
        "  -V, --version   Print version information and exit\n\n",
        "CAPABILITIES:\n",
        "  Requires CAP_NET_BIND_SERVICE, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_ADMIN,\n",
        "  CAP_SYS_PTRACE, and CAP_KILL (or root) to manage kernel network namespaces,\n",
        "  WireGuard interfaces, DNS forwarders, and process signaling.\n\n",
        "RUNTIME PATHS & ENVIRONMENT:\n",
        "  BUNKER_SOCKET   Override IPC Unix socket path (default: /run/bunkerdesk/daemon.sock)\n",
        "  /run/bunkerdesk/daemon.sock        0660 IPC socket (group-accessible)\n",
        "  /run/bunkerdesk/daemon.sock.lock   Exclusive flock single-instance guard\n",
        "  /run/netns/<name>                  Kernel network namespace bind mounts\n",
        "  /etc/netns/<name>/resolv.conf      Per-namespace DNS resolver configuration\n"
    )
}

pub(crate) fn parse_bunkerd_args<I, S>(args: I) -> Result<BunkerdCliAction>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut once_mode = false;
    for arg in args.into_iter().skip(1) {
        match arg.as_ref() {
            "-h" | "--help" => return Ok(BunkerdCliAction::PrintHelp),
            "-V" | "--version" => return Ok(BunkerdCliAction::PrintVersion),
            "--once" => once_mode = true,
            other => anyhow::bail!(
                "Unknown option '{}'. Run 'bunkerd --help' for usage.",
                other
            ),
        }
    }
    Ok(BunkerdCliAction::Run { once_mode })
}

#[tokio::main]
async fn main() -> Result<()> {
    let once_mode = match parse_bunkerd_args(std::env::args())? {
        BunkerdCliAction::PrintHelp => {
            println!("{}", format_bunkerd_help());
            return Ok(());
        }
        BunkerdCliAction::PrintVersion => {
            println!("{}", format_bunkerd_version());
            return Ok(());
        }
        BunkerdCliAction::Run { once_mode } => once_mode,
    };

    log_daemon_privilege_posture();

    let socket_path =
        std::env::var("BUNKER_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());

    match is_in_host_netns() {
        Ok(true) => {}
        Ok(false) => {
            eprintln!(
                "⚠️  [bunkerd] WARNING: Daemon is NOT running in the host initial network namespace (/proc/1/ns/net). Tunnel creation and Netlink monitoring may fail."
            );
        }
        Err(err) => {
            eprintln!(
                "⚠️  [bunkerd] Failed to verify host network namespace context: {:#}",
                err
            );
        }
    }

    let _instance_lock = acquire_daemon_lock(&socket_path)?;
    let std_listener = bind_secure_socket(&socket_path)?;
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;
    println!("🛡️  [bunkerd] Listening on secure socket: {}", socket_path);

    restore_managed_tunnels_on_startup(&socket_path);

    // Initial inspection to populate cache
    let initial_status =
        tokio::task::spawn_blocking(|| inspect_all_bunkers(DEFAULT_NETNS_NAME, DEFAULT_WG_IFACE))
            .await?
            .unwrap_or_else(|_| BunkerStatus {
                netns_name: DEFAULT_NETNS_NAME.to_string(),
                interface_name: DEFAULT_WG_IFACE.to_string(),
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
            });

    let telemetry = TelemetryState::new(initial_status);
    let (trigger_tx, trigger_rx) = mpsc::channel::<()>(32);

    // Spawn event-driven Netlink route socket monitor
    if let Err(err) = spawn_netlink_monitor(trigger_tx.clone()) {
        eprintln!("⚠️  [bunkerd] Netlink route monitor warning: {:#}", err);
    }

    // Spawn status coordinator
    tokio::spawn(run_status_coordinator(telemetry.clone(), trigger_rx));

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let client_telemetry = telemetry.clone();
                let client_trigger = trigger_tx.clone();

                if once_mode {
                    if let Err(err) =
                        handle_async_client(stream, client_telemetry, client_trigger).await
                    {
                        if !is_benign_disconnect(&err) {
                            eprintln!("⚠️  [bunkerd] Client handler error: {:#}", err);
                        }
                    }
                    break;
                }

                tokio::spawn(async move {
                    if let Err(err) =
                        handle_async_client(stream, client_telemetry, client_trigger).await
                    {
                        if !is_benign_disconnect(&err) {
                            eprintln!("⚠️  [bunkerd] Client handler error: {:#}", err);
                        }
                    }
                });
            }
            Err(err) => {
                eprintln!("⚠️  [bunkerd] Connection accept error: {}", err);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapters::netns_inspector::icmp_checksum;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    #[test]
    fn test_icmp_checksum_calculation() {
        let mut pkt = [0u8; 8];
        pkt[0] = 8; // Echo Request
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(icmp_checksum(&pkt), 0);
    }

    #[test]
    fn test_socket_permissions_and_ping() {
        let tmp_sock = std::env::temp_dir()
            .join(format!("bunkerdesk-test-{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");

        let mode = fs::metadata(&tmp_sock)
            .expect("Socket metadata unavailable")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660, "Socket permissions must be strictly 0660");

        let sock_clone = tmp_sock.clone();
        let server_handle = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("Accept failed");
            handle_client(stream).expect("handle_client failed");
        });

        let mut client = UnixStream::connect(&sock_clone).expect("Client connect failed");
        send_message(&mut client, &IpcRequest::Ping).expect("Failed to send Ping");
        let resp: IpcResponse = recv_message(&mut client).expect("Failed to receive response");
        assert_eq!(resp, IpcResponse::Pong);

        server_handle.join().expect("Server thread panicked");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[tokio::test]
    async fn test_async_subscribe_status_broadcast() {
        let tmp_sock = std::env::temp_dir()
            .join(format!("bunkerdesk-test-async-{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let initial_status = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("10.128.0.2".to_string()),
            is_online: true,
            probe_target: Some("10.128.0.1".to_string()),
            active_bunkers: 1,
            online_bunkers: 1,
            air_gapped_bunkers: 0,
            degraded_bunkers: Vec::new(),
            instances: Vec::new(),
        };

        let telemetry = TelemetryState::new(initial_status.clone());
        let (trigger_tx, _trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_clone = telemetry.clone();
        let trig_clone = trigger_tx.clone();

        let server_handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = handle_async_client(stream, telemetry_clone, trig_clone).await;
            }
        });

        let sock_clone = tmp_sock.clone();
        let client_task = tokio::spawn(async move {
            let mut client = tokio::net::UnixStream::connect(&sock_clone)
                .await
                .expect("Client connect failed");

            send_async_message(&mut client, &IpcRequest::SubscribeStatus)
                .await
                .expect("Failed to send SubscribeStatus");

            // 1. Initial status received
            let initial_resp: IpcResponse = recv_async_message(&mut client)
                .await
                .expect("Failed to receive initial status");
            assert!(matches!(initial_resp, IpcResponse::Status(_)));

            // 2. Next broadcast status received
            let broadcast_resp: IpcResponse = recv_async_message(&mut client)
                .await
                .expect("Failed to receive broadcast status");
            match broadcast_resp {
                IpcResponse::Status(st) => {
                    assert_eq!(st.active_bunkers, 2);
                }
                other => panic!("Expected Status response, got {:?}", other),
            }
        });

        // Small yield to let client subscribe
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Broadcast a simulated status change
        let mut updated_status = initial_status;
        updated_status.active_bunkers = 2;
        telemetry.broadcast_tx.send(updated_status).unwrap();

        client_task.await.expect("Client task failed");
        server_handle.abort();
        let _ = fs::remove_file(&tmp_sock);
    }

    fn make_sample_status(online: bool, ip: Option<&str>) -> BunkerStatus {
        let active_count = if online { 1 } else { 0 };
        BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: online,
            interface_exists: online,
            interface_up: online,
            assigned_ip: ip.map(ToString::to_string),
            is_online: online,
            probe_target: Some("9.9.9.10".to_string()),
            active_bunkers: active_count,
            online_bunkers: active_count,
            air_gapped_bunkers: 0,
            degraded_bunkers: Vec::new(),
            instances: vec![BunkerInstance {
                netns_name: "vpn".to_string(),
                alias: String::new(),
                interface_name: "wg_vpn".to_string(),
                netns_exists: online,
                interface_exists: online,
                interface_up: online,
                is_air_gapped: false,
                assigned_ip: ip.map(ToString::to_string),
                external_ip: None,
                is_online: online,
                probe_target: Some("9.9.9.10".to_string()),
                health_hint: None,
                is_managed: false,
                has_preshared_key: false,
                processes: Vec::new(),
            }],
        }
    }

    fn make_sample_up_request() -> bunker_ipc::BunkerUpRequest {
        bunker_ipc::BunkerUpRequest {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            headless: false,
            mode: bunker_ipc::BunkerMode::WireGuard(bunker_ipc::WireGuardConfig {
                address_ipv4: "10.128.0.2".to_string(),
                private_key: bunker_ipc::SecretString::from("test-private-key"),
                mtu: 1320,
                dns_ipv4: "10.128.0.1".to_string(),
                peer_public_key: "test-peer-pub".to_string(),
                preshared_key: None,
                endpoint: "198.51.100.1:51820".to_string(),
                persistent_keepalive: 15,
            }),
        }
    }

    #[tokio::test]
    async fn test_telemetry_state_refresh_updates_and_deduplicates() {
        let offline = make_sample_status(false, None);
        let online = make_sample_status(true, Some("10.128.0.2"));
        let telemetry = TelemetryState::new(offline);
        let mut sub_rx = telemetry.broadcast_tx.subscribe();

        let online_clone = online.clone();
        let changed = telemetry
            .refresh_with(move || Ok(online_clone))
            .await
            .expect("First refresh must succeed");
        assert!(changed);
        assert_eq!(*telemetry.cached_status.read().await, online);
        assert_eq!(sub_rx.try_recv().expect("Broadcast expected"), online);

        // Identical snapshot must not trigger a duplicate broadcast
        let online_dup = online.clone();
        let changed_again = telemetry
            .refresh_with(move || Ok(online_dup))
            .await
            .expect("Second refresh must succeed");
        assert!(!changed_again);
        assert!(sub_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_up_bunker_updates_cached_status_synchronously_before_reply() {
        let tmp_sock = std::env::temp_dir()
            .join(format!(
                "bunkerdesk-test-up-sync-{}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let telemetry = TelemetryState::new(make_sample_status(false, None));
        let mut sub_rx = telemetry.broadcast_tx.subscribe();
        let (trigger_tx, mut trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_srv = telemetry.clone();
        let server_handle = tokio::spawn(async move {
            // Handle 2 sequential requests without any background run_status_coordinator
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("Accept failed");
                let online_snapshot = make_sample_status(true, Some("10.128.0.2"));
                handle_async_client_with(
                    stream,
                    telemetry_srv.clone(),
                    trigger_tx.clone(),
                    |spec| Ok(format!("Bunker '{}' is UP", spec.netns_name)),
                    |_netns| Ok("torn down".to_string()),
                    |_netns| Ok("reconnected".to_string()),
                    move || Ok(online_snapshot),
                    |_netns, _pid, _sig| Ok("signaled".to_string()),
                    |_netns, _pid, _force| Ok("terminated".to_string()),
                )
                .await
                .expect("Client session failed");
            }
        });

        // 1. Call UpBunker
        let mut up_client = tokio::net::UnixStream::connect(&tmp_sock)
            .await
            .expect("Connect for UpBunker failed");
        send_async_message(
            &mut up_client,
            &IpcRequest::UpBunker(make_sample_up_request()),
        )
        .await
        .expect("Send UpBunker failed");
        let up_resp: IpcResponse = recv_async_message(&mut up_client)
            .await
            .expect("Recv UpBunker reply failed");
        assert!(matches!(up_resp, IpcResponse::OperationSuccess(_)));

        // Broadcast and coordinator wake trigger must already have occurred before OperationSuccess
        let pushed = sub_rx
            .try_recv()
            .expect("Subscriber must receive ONLINE status before OperationSuccess");
        assert!(pushed.is_secure());
        assert!(trigger_rx.try_recv().is_ok());

        // 2. Immediately call GetStatus (simulating `bunker up && bunker status`)
        let mut status_client = tokio::net::UnixStream::connect(&tmp_sock)
            .await
            .expect("Connect for GetStatus failed");
        send_async_message(&mut status_client, &IpcRequest::GetStatus)
            .await
            .expect("Send GetStatus failed");
        let status_resp: IpcResponse = recv_async_message(&mut status_client)
            .await
            .expect("Recv GetStatus failed");

        match status_resp {
            IpcResponse::Status(st) => {
                assert!(st.is_secure(), "Status must immediately be ONLINE");
                assert_eq!(st.active_bunkers, 1);
                assert_eq!(st.online_bunkers, 1);
                assert_eq!(st.assigned_ip.as_deref(), Some("10.128.0.2"));
            }
            other => panic!("Expected Status response, got {:?}", other),
        }

        server_handle.await.expect("Server task failed");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[tokio::test]
    async fn test_down_bunker_updates_cached_status_synchronously_before_reply() {
        let tmp_sock = std::env::temp_dir()
            .join(format!(
                "bunkerdesk-test-down-sync-{}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let telemetry = TelemetryState::new(make_sample_status(true, Some("10.128.0.2")));
        let mut sub_rx = telemetry.broadcast_tx.subscribe();
        let (trigger_tx, mut trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_srv = telemetry.clone();
        let server_handle = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("Accept failed");
                let offline_snapshot = make_sample_status(false, None);
                handle_async_client_with(
                    stream,
                    telemetry_srv.clone(),
                    trigger_tx.clone(),
                    |_spec| Ok("up".to_string()),
                    |netns| Ok(format!("Bunker '{}' torn down", netns)),
                    |_netns| Ok("reconnected".to_string()),
                    move || Ok(offline_snapshot),
                    |_netns, _pid, _sig| Ok("signaled".to_string()),
                    |_netns, _pid, _force| Ok("terminated".to_string()),
                )
                .await
                .expect("Client session failed");
            }
        });

        // 1. Call DownBunker
        let mut down_client = tokio::net::UnixStream::connect(&tmp_sock)
            .await
            .expect("Connect for DownBunker failed");
        send_async_message(
            &mut down_client,
            &IpcRequest::DownBunker {
                netns_name: "vpn".to_string(),
            },
        )
        .await
        .expect("Send DownBunker failed");
        let down_resp: IpcResponse = recv_async_message(&mut down_client)
            .await
            .expect("Recv DownBunker reply failed");
        assert!(matches!(down_resp, IpcResponse::OperationSuccess(_)));

        let pushed = sub_rx
            .try_recv()
            .expect("Subscriber must receive OFFLINE status before OperationSuccess");
        assert!(!pushed.is_active());
        assert!(trigger_rx.try_recv().is_ok());

        // 2. Immediately call GetStatus (simulating `bunker down && bunker status`)
        let mut status_client = tokio::net::UnixStream::connect(&tmp_sock)
            .await
            .expect("Connect for GetStatus failed");
        send_async_message(&mut status_client, &IpcRequest::GetStatus)
            .await
            .expect("Send GetStatus failed");
        let status_resp: IpcResponse = recv_async_message(&mut status_client)
            .await
            .expect("Recv GetStatus failed");

        match status_resp {
            IpcResponse::Status(st) => {
                assert!(!st.is_active(), "Status must immediately be OFFLINE");
                assert_eq!(st.active_bunkers, 0);
                assert_eq!(st.online_bunkers, 0);
                assert_eq!(st.assigned_ip, None);
            }
            other => panic!("Expected Status response, got {:?}", other),
        }

        server_handle.await.expect("Server task failed");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[test]
    fn test_is_benign_disconnect() {
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let io_err = std::io::Error::new(kind, "client closed");
            let wrapped =
                anyhow::Error::new(io_err).context("Failed to write length header to async socket");
            assert!(
                is_benign_disconnect(&wrapped),
                "Expected {:?} to be classified as benign disconnect",
                kind
            );
        }

        let perm_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ))
        .context("Socket error");
        assert!(!is_benign_disconnect(&perm_err));

        let generic_err = anyhow::anyhow!("protocol mismatch");
        assert!(!is_benign_disconnect(&generic_err));
    }

    #[tokio::test]
    async fn test_get_process_tree_and_signal_handlers_refresh_telemetry() {
        use bunker_ipc::{ProcessInfo, ProcessState};

        let tmp_sock = std::env::temp_dir()
            .join(format!(
                "bunkerdesk-test-proc-tree-{}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let initial_proc = ProcessInfo {
            pid: 4242,
            comm: "firefox".to_string(),
            cmdline: "/usr/bin/firefox --no-remote".to_string(),
            state: ProcessState::Running,
        };
        let mut initial_status = make_sample_status(true, Some("10.128.0.2"));
        initial_status.instances[0].processes = vec![initial_proc.clone()];

        let telemetry = TelemetryState::new(initial_status.clone());
        let mut sub_rx = telemetry.broadcast_tx.subscribe();
        let (trigger_tx, mut trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_srv = telemetry.clone();
        let server_handle = tokio::spawn(async move {
            for step in 0..4 {
                let (stream, _) = listener.accept().await.expect("Accept failed");
                let mut snapshot = make_sample_status(true, Some("10.128.0.2"));
                snapshot.instances[0].processes = match step {
                    0 => vec![initial_proc.clone()],
                    1 => vec![ProcessInfo {
                        state: ProcessState::Paused,
                        ..initial_proc.clone()
                    }],
                    2 => vec![initial_proc.clone()],
                    _ => Vec::new(),
                };
                handle_async_client_with(
                    stream,
                    telemetry_srv.clone(),
                    trigger_tx.clone(),
                    |_spec| Ok("up".to_string()),
                    |_netns| Ok("down".to_string()),
                    |_netns| Ok("reconnected".to_string()),
                    move || Ok(snapshot),
                    |netns, pid, sig| {
                        Ok(format!("Sent signal {} to {:?} in '{}'", sig, pid, netns))
                    },
                    |netns, pid, force| {
                        Ok(format!(
                            "Terminated {:?} in '{}' (force={})",
                            pid, netns, force
                        ))
                    },
                )
                .await
                .expect("Client session failed");
            }
        });

        // 1. GetProcessTree
        let mut c1 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(&mut c1, &IpcRequest::GetProcessTree)
            .await
            .unwrap();
        let resp1: IpcResponse = recv_async_message(&mut c1).await.unwrap();
        match resp1 {
            IpcResponse::Status(st) => {
                assert_eq!(st.instances[0].processes.len(), 1);
                assert_eq!(st.instances[0].processes[0].pid, 4242);
                assert_eq!(st.instances[0].processes[0].state, ProcessState::Running);
            }
            other => panic!("Expected Status from GetProcessTree, got {:?}", other),
        }

        // 2. StopTarget (SIGSTOP)
        let mut c2 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c2,
            &IpcRequest::StopTarget {
                netns: "vpn".to_string(),
                pid: Some(4242),
            },
        )
        .await
        .unwrap();
        let resp2: IpcResponse = recv_async_message(&mut c2).await.unwrap();
        assert!(matches!(resp2, IpcResponse::OperationSuccess(ref m) if m.contains("vpn")));
        let pushed_paused = sub_rx.try_recv().expect("Paused broadcast expected");
        assert_eq!(
            pushed_paused.instances[0].processes[0].state,
            ProcessState::Paused
        );
        assert!(trigger_rx.try_recv().is_ok());

        // 3. ResumeTarget (SIGCONT)
        let mut c3 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c3,
            &IpcRequest::ResumeTarget {
                netns: "vpn".to_string(),
                pid: Some(4242),
            },
        )
        .await
        .unwrap();
        let resp3: IpcResponse = recv_async_message(&mut c3).await.unwrap();
        assert!(matches!(resp3, IpcResponse::OperationSuccess(_)));
        let pushed_resumed = sub_rx.try_recv().expect("Running broadcast expected");
        assert_eq!(
            pushed_resumed.instances[0].processes[0].state,
            ProcessState::Running
        );

        // 4. KillTarget (SIGKILL)
        let mut c4 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c4,
            &IpcRequest::KillTarget {
                netns: "vpn".to_string(),
                pid: None,
            },
        )
        .await
        .unwrap();
        let resp4: IpcResponse = recv_async_message(&mut c4).await.unwrap();
        assert!(matches!(resp4, IpcResponse::OperationSuccess(_)));
        let pushed_killed = sub_rx.try_recv().expect("Killed broadcast expected");
        assert!(pushed_killed.instances[0].processes.is_empty());

        server_handle.await.expect("Server task failed");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[tokio::test]
    async fn test_reconnect_bunker_updates_cached_status_synchronously_before_reply() {
        let tmp_sock = std::env::temp_dir()
            .join(format!(
                "bunkerdesk-test-reconnect-sync-{}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let telemetry = TelemetryState::new(make_sample_status(false, Some("10.128.0.2")));
        let mut sub_rx = telemetry.broadcast_tx.subscribe();
        let (trigger_tx, mut trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_srv = telemetry.clone();
        let server_handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("Accept failed");
            let online_snapshot = make_sample_status(true, Some("10.128.0.2"));
            handle_async_client_with(
                stream,
                telemetry_srv,
                trigger_tx,
                |_spec| Ok("up".to_string()),
                |_netns| Ok("down".to_string()),
                |netns| Ok(format!("Bunker '{}' reconnected", netns)),
                move || Ok(online_snapshot),
                |_netns, _pid, _sig| Ok("signaled".to_string()),
                |_netns, _pid, _force| Ok("terminated".to_string()),
            )
            .await
            .expect("Client session failed");
        });

        let mut client = tokio::net::UnixStream::connect(&tmp_sock)
            .await
            .expect("Connect for ReconnectBunker failed");
        send_async_message(
            &mut client,
            &IpcRequest::ReconnectBunker {
                netns_name: "vpn".to_string(),
            },
        )
        .await
        .expect("Send ReconnectBunker failed");
        let resp: IpcResponse = recv_async_message(&mut client)
            .await
            .expect("Recv ReconnectBunker reply failed");
        assert!(matches!(resp, IpcResponse::OperationSuccess(ref m) if m.contains("reconnected")));

        let pushed = sub_rx
            .try_recv()
            .expect("Subscriber must receive refreshed ONLINE status before OperationSuccess");
        assert!(pushed.is_secure());
        assert!(trigger_rx.try_recv().is_ok());

        server_handle.await.expect("Server task failed");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[tokio::test]
    async fn test_kill_force_kill_and_get_events_async_handlers() {
        let tmp_sock = std::env::temp_dir()
            .join(format!(
                "bunkerdesk-test-kill-events-{}.sock",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let std_listener = bind_secure_socket(&tmp_sock).expect("Failed to bind test socket");
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();

        let telemetry = TelemetryState::new(make_sample_status(true, Some("10.128.0.2")));
        let (trigger_tx, _trigger_rx) = mpsc::channel::<()>(16);

        let telemetry_srv = telemetry.clone();
        let server_handle = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.expect("Accept failed");
                let snap = make_sample_status(true, Some("10.128.0.2"));
                handle_async_client_with(
                    stream,
                    telemetry_srv.clone(),
                    trigger_tx.clone(),
                    |_spec| Ok("up".to_string()),
                    |_netns| Ok("down".to_string()),
                    |_netns| Ok("reconnected".to_string()),
                    move || Ok(snap),
                    |_netns, _pid, _sig| Ok("signaled".to_string()),
                    |netns, pid, force| {
                        Ok(format!(
                            "Terminated {:?} in '{}' (force={})",
                            pid, netns, force
                        ))
                    },
                )
                .await
                .expect("Client session failed");
            }
        });

        // 1. KillTarget must pass force=false
        let mut c1 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c1,
            &IpcRequest::KillTarget {
                netns: "vpn".to_string(),
                pid: Some(1234),
            },
        )
        .await
        .unwrap();
        let r1: IpcResponse = recv_async_message(&mut c1).await.unwrap();
        assert!(matches!(r1, IpcResponse::OperationSuccess(ref m) if m.contains("force=false")));

        // 2. ForceKillTarget must pass force=true
        let mut c2 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c2,
            &IpcRequest::ForceKillTarget {
                netns: "vpn".to_string(),
                pid: Some(5678),
            },
        )
        .await
        .unwrap();
        let r2: IpcResponse = recv_async_message(&mut c2).await.unwrap();
        assert!(matches!(r2, IpcResponse::OperationSuccess(ref m) if m.contains("force=true")));

        // 3. GetEvents must return the boot Up event recorded by TelemetryState::new
        let mut c3 = tokio::net::UnixStream::connect(&tmp_sock).await.unwrap();
        send_async_message(
            &mut c3,
            &IpcRequest::GetEvents {
                netns_name: Some("vpn".to_string()),
                limit: Some(5),
            },
        )
        .await
        .unwrap();
        let r3: IpcResponse = recv_async_message(&mut c3).await.unwrap();
        match r3 {
            IpcResponse::Events(events) => {
                assert!(!events.is_empty(), "Expected at least one Up event");
                assert!(events.iter().all(|e| e.netns_name == "vpn"));
            }
            other => panic!("Expected IpcResponse::Events, got {:?}", other),
        }

        server_handle.await.expect("Server task failed");
        let _ = fs::remove_file(&tmp_sock);
    }

    #[test]
    fn test_parse_bunkerd_args_flags_and_rejection() {
        assert_eq!(
            parse_bunkerd_args(["bunkerd"]).unwrap(),
            BunkerdCliAction::Run { once_mode: false }
        );
        assert_eq!(
            parse_bunkerd_args(["bunkerd", "--once"]).unwrap(),
            BunkerdCliAction::Run { once_mode: true }
        );
        assert_eq!(
            parse_bunkerd_args(["bunkerd", "--help"]).unwrap(),
            BunkerdCliAction::PrintHelp
        );
        assert_eq!(
            parse_bunkerd_args(["bunkerd", "-h"]).unwrap(),
            BunkerdCliAction::PrintHelp
        );
        assert_eq!(
            parse_bunkerd_args(["bunkerd", "--version"]).unwrap(),
            BunkerdCliAction::PrintVersion
        );
        assert_eq!(
            parse_bunkerd_args(["bunkerd", "-V"]).unwrap(),
            BunkerdCliAction::PrintVersion
        );
        assert!(parse_bunkerd_args(["bunkerd", "--unknown-flag"]).is_err());
        assert!(format_bunkerd_help().contains("CAP_NET_ADMIN"));
        assert!(format_bunkerd_version().starts_with("bunkerd "));
    }

    #[test]
    fn test_coordinator_poll_state_fast_stabilization_and_backoff() {
        // 1. Idle (active_bunkers == 0) always sleeps 3600s even if degraded flag is set
        let mut idle_state = CoordinatorPollState::new(0, true);
        assert_eq!(idle_state.next_timeout(0), IDLE_SLEEP_INTERVAL);
        idle_state.on_post_refresh(true, 0, true);
        assert_eq!(idle_state.fast_probes_remaining, 0);
        assert_eq!(idle_state.next_timeout(0), IDLE_SLEEP_INTERVAL);

        // 2. Trigger wake with degraded bunker (0/1) yields 3s, then immediately drops to 30s on 1/1
        let mut recovery_state = CoordinatorPollState::new(0, false);
        recovery_state.on_post_refresh(true, 1, true);
        assert_eq!(
            recovery_state.fast_probes_remaining,
            FAST_STABILIZATION_PROBES
        );
        assert_eq!(recovery_state.next_timeout(1), FAST_STABILIZATION_INTERVAL);
        recovery_state.on_post_refresh(false, 1, false);
        assert_eq!(recovery_state.fast_probes_remaining, 0);
        assert!(!recovery_state.was_degraded);
        assert_eq!(recovery_state.next_timeout(1), STEADY_ACTIVE_INTERVAL);

        // 3. Trigger wake when already online (1/1) keeps 0 fast probes and 30s timeout
        let mut healthy_state = CoordinatorPollState::new(1, false);
        assert_eq!(healthy_state.next_timeout(1), STEADY_ACTIVE_INTERVAL);
        healthy_state.on_post_refresh(true, 1, false);
        assert_eq!(healthy_state.fast_probes_remaining, 0);
        assert_eq!(healthy_state.next_timeout(1), STEADY_ACTIVE_INTERVAL);

        // 4. Persistent offline outage executes exactly 6 3s intervals then settles to 30s
        let mut outage_state = CoordinatorPollState::new(1, true);
        for expected_remaining in (1..=FAST_STABILIZATION_PROBES).rev() {
            assert_eq!(outage_state.fast_probes_remaining, expected_remaining);
            assert_eq!(outage_state.next_timeout(1), FAST_STABILIZATION_INTERVAL);
            outage_state.on_post_refresh(false, 1, true);
        }
        assert_eq!(outage_state.fast_probes_remaining, 0);
        assert!(outage_state.was_degraded);
        assert_eq!(outage_state.next_timeout(1), STEADY_ACTIVE_INTERVAL);

        // Remains at 30s on subsequent scheduled timer ticks until a new trigger arrives
        outage_state.on_post_refresh(false, 1, true);
        assert_eq!(outage_state.fast_probes_remaining, 0);
        assert_eq!(outage_state.next_timeout(1), STEADY_ACTIVE_INTERVAL);

        outage_state.on_post_refresh(true, 1, true);
        assert_eq!(
            outage_state.fast_probes_remaining,
            FAST_STABILIZATION_PROBES
        );
        assert_eq!(outage_state.next_timeout(1), FAST_STABILIZATION_INTERVAL);
    }

    #[tokio::test]
    async fn test_run_status_coordinator_recovers_degraded_bunker_on_fast_tick() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut degraded_status = make_sample_status(true, Some("10.128.0.2"));
        degraded_status.online_bunkers = 0;
        degraded_status.is_online = false;
        degraded_status.degraded_bunkers = vec!["vpn".to_string()];
        degraded_status.instances[0].is_online = false;

        let healthy_status = make_sample_status(true, Some("10.128.0.2"));

        let telemetry = TelemetryState::new(degraded_status);
        let mut sub_rx = telemetry.broadcast_tx.subscribe();
        let (trigger_tx, trigger_rx) = mpsc::channel::<()>(8);

        let observed_timeouts = Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let observed_timeouts_clone = Arc::clone(&observed_timeouts);
        let inspect_calls = Arc::new(AtomicUsize::new(0));
        let inspect_calls_clone = Arc::clone(&inspect_calls);

        let telemetry_coord = telemetry.clone();
        let coord_handle = tokio::spawn(async move {
            run_status_coordinator_with(
                telemetry_coord,
                trigger_rx,
                move || {
                    let call_idx = inspect_calls_clone.fetch_add(1, Ordering::SeqCst);
                    let snap = healthy_status.clone();
                    move || {
                        let _ = call_idx;
                        Ok(snap)
                    }
                },
                || false,
                move |dur| {
                    observed_timeouts_clone.lock().unwrap().push(dur);
                    Duration::from_millis(15)
                },
            )
            .await;
        });

        let updated = tokio::time::timeout(Duration::from_secs(1), sub_rx.recv())
            .await
            .expect("Coordinator should broadcast recovery quickly on fast tick")
            .expect("Broadcast channel should remain open");

        assert_eq!(updated.active_bunkers, 1);
        assert_eq!(updated.online_bunkers, 1);
        assert!(updated.degraded_bunkers.is_empty());

        // Allow the loop to compute the next post-recovery steady timeout before shutting down
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(trigger_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), coord_handle).await;

        let timeouts = observed_timeouts.lock().unwrap();
        assert!(
            timeouts.len() >= 2,
            "Expected at least 2 scheduled timeouts, got {:?}",
            *timeouts
        );
        assert_eq!(timeouts[0], FAST_STABILIZATION_INTERVAL);
        assert_eq!(timeouts[1], STEADY_ACTIVE_INTERVAL);
    }
}
