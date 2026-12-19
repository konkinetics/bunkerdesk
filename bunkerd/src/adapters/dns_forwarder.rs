//! Adapter module for running an in-bunker UDP and TCP DNS forwarder on `127.0.0.53:53`.
//!
//! Resolves Canonical Snap compatibility issues on distributions using `systemd-resolved`
//! (e.g., Ubuntu 26.04), where `snap-confine` discards `CLONE_NEWNS` `/etc/resolv.conf`
//! bind-mounts and forces Snap processes to query `127.0.0.53:53` inside the isolated
//! bunker network namespace (`CLONE_NEWNET`).
//!
//! Security & Zero-Leak Guarantee:
//! Each forwarder runs on a dedicated OS thread that calls `libc::setns` into the target
//! bunker namespace before building a `current_thread` Tokio runtime. Consequently, every
//! listening and upstream socket is kernel-bound to the bunker namespace, making DNS leaks
//! onto the host routing table impossible.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{mpsc as std_mpsc, Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

/// Loopback stub-resolver IPv4 address used by `systemd-resolved` inside Snap mount namespaces.
pub const SNAP_STUB_DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 53);

/// Standard DNS service port.
pub const DNS_PORT: u16 = 53;

/// Maximum UDP DNS datagram buffer size (accommodates EDNS0 payloads).
const MAX_UDP_PACKET_SIZE: usize = 8192;

/// Timeout for receiving an upstream UDP DNS response or establishing an upstream TCP connection.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum idle/session duration for a proxied TCP DNS connection.
const TCP_SESSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of concurrent in-flight UDP DNS queries per bunker forwarder.
const MAX_CONCURRENT_UDP_QUERIES: usize = 256;

/// Maximum number of concurrent proxied TCP DNS connections per bunker forwarder.
const MAX_CONCURRENT_TCP_CONNS: usize = 128;

/// Internal handle tracking an active per-bunker DNS forwarder thread.
struct ForwarderEntry {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
    #[cfg(test)]
    udp_addr: SocketAddr,
    #[cfg(test)]
    tcp_addr: SocketAddr,
}

/// Thread-safe registry managing the lifecycle of active per-bunker DNS forwarders.
///
/// Maps each bunker network namespace name (e.g., `"vpn"`) to its running forwarder thread
/// and shutdown channel, guaranteeing deterministic teardown with zero leaked sockets or threads.
pub struct DnsForwarderRegistry {
    forwarders: Mutex<HashMap<String, ForwarderEntry>>,
}

impl DnsForwarderRegistry {
    /// Creates an empty `DnsForwarderRegistry`.
    ///
    /// # Returns
    ///
    /// Newly initialized registry with no active forwarders.
    pub fn new() -> Self {
        Self {
            forwarders: Mutex::new(HashMap::new()),
        }
    }

    /// Starts (or replaces) the production `127.0.0.53:53` DNS forwarder inside `netns_name`.
    ///
    /// # Arguments
    ///
    /// * `netns_name` - Name of the active network namespace (e.g., `"vpn"`).
    /// * `dns_ipv4` - Target upstream tunnel DNS IPv4 address (e.g., `"10.128.0.1"`).
    ///
    /// # Errors
    ///
    /// Returns an error if `dns_ipv4` is invalid, would create a self-forwarding loop,
    /// entering `/run/netns/<netns_name>` fails, or binding `127.0.0.53:53` fails.
    pub fn start(&self, netns_name: &str, dns_ipv4: &str) -> Result<()> {
        let upstream_ip = validate_upstream_dns_ipv4(dns_ipv4)?;
        let listen_addr = SocketAddr::V4(SocketAddrV4::new(SNAP_STUB_DNS_IP, DNS_PORT));
        let upstream_addr = SocketAddr::V4(SocketAddrV4::new(upstream_ip, DNS_PORT));
        let netns_path = PathBuf::from(format!("/run/netns/{}", netns_name));

        let _ = self.start_with_addrs(
            netns_name,
            listen_addr,
            listen_addr,
            upstream_addr,
            Some(netns_path),
        )?;
        Ok(())
    }

    /// Starts (or replaces) a DNS forwarder with explicit listen/upstream addresses and optional `netns`.
    ///
    /// Primarily exposed for deterministic unprivileged unit/integration testing using
    /// ephemeral loopback ports (`127.0.0.1:0`) and `netns_path = None`.
    ///
    /// # Arguments
    ///
    /// * `key` - Registry key (typically the `netns_name`).
    /// * `listen_udp_addr` - Local socket address for UDP DNS listening.
    /// * `listen_tcp_addr` - Local socket address for TCP DNS listening.
    /// * `upstream_addr` - Upstream DNS server socket address.
    /// * `netns_path` - Optional `/run/netns/<name>` path to enter via `setns` on the forwarder thread.
    ///
    /// # Returns
    ///
    /// Tuple of `(bound_udp_addr, bound_tcp_addr)` actually bound by the forwarder.
    ///
    /// # Errors
    ///
    /// Returns an error if `upstream_addr` matches a listen address, entering the namespace fails,
    /// spawning the worker thread fails, or binding either socket fails.
    pub fn start_with_addrs(
        &self,
        key: &str,
        listen_udp_addr: SocketAddr,
        listen_tcp_addr: SocketAddr,
        upstream_addr: SocketAddr,
        netns_path: Option<PathBuf>,
    ) -> Result<(SocketAddr, SocketAddr)> {
        if upstream_addr == listen_udp_addr || upstream_addr == listen_tcp_addr {
            anyhow::bail!(
                "Refusing to start DNS forwarder for '{}': upstream {} would create a forwarding loop",
                key,
                upstream_addr
            );
        }

        let mut guard = self
            .forwarders
            .lock()
            .expect("DNS forwarder registry mutex poisoned");

        // Stop any existing forwarder for this bunker before binding a new one
        if let Some(old_entry) = guard.remove(key) {
            stop_entry(old_entry);
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (startup_tx, startup_rx) =
            std_mpsc::sync_channel::<Result<(SocketAddr, SocketAddr)>>(1);

        let key_owned = key.to_string();
        let join_handle = thread::Builder::new()
            .name(format!("dns-fwd-{}", key_owned))
            .spawn(move || {
                run_forwarder_thread(
                    &key_owned,
                    listen_udp_addr,
                    listen_tcp_addr,
                    upstream_addr,
                    netns_path,
                    shutdown_rx,
                    startup_tx,
                );
            })
            .with_context(|| format!("Failed to spawn DNS forwarder thread for '{}'", key))?;

        let bound_addrs = match startup_rx.recv() {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(err)) => {
                let _ = join_handle.join();
                return Err(err);
            }
            Err(_) => {
                let _ = join_handle.join();
                anyhow::bail!(
                    "DNS forwarder thread for '{}' terminated unexpectedly during startup",
                    key
                );
            }
        };

        guard.insert(
            key.to_string(),
            ForwarderEntry {
                shutdown_tx,
                join_handle,
                #[cfg(test)]
                udp_addr: bound_addrs.0,
                #[cfg(test)]
                tcp_addr: bound_addrs.1,
            },
        );

        Ok(bound_addrs)
    }

    /// Stops and joins the DNS forwarder associated with `key`, if one is running.
    ///
    /// # Arguments
    ///
    /// * `key` - Registry key (typically the `netns_name`).
    pub fn stop(&self, key: &str) {
        let entry = {
            let mut guard = self
                .forwarders
                .lock()
                .expect("DNS forwarder registry mutex poisoned");
            guard.remove(key)
        };

        if let Some(entry) = entry {
            stop_entry(entry);
        }
    }

    /// Returns `true` if a DNS forwarder is currently registered for `key`.
    ///
    /// # Arguments
    ///
    /// * `key` - Registry key (typically the `netns_name`).
    ///
    /// # Returns
    ///
    /// Boolean indicating whether an active forwarder entry exists.
    #[cfg(test)]
    pub fn is_running(&self, key: &str) -> bool {
        let guard = self
            .forwarders
            .lock()
            .expect("DNS forwarder registry mutex poisoned");
        guard.contains_key(key)
    }

    /// Returns the bound `(udp_addr, tcp_addr)` for an active forwarder, if registered.
    ///
    /// # Arguments
    ///
    /// * `key` - Registry key (typically the `netns_name`).
    ///
    /// # Returns
    ///
    /// `Some((udp_addr, tcp_addr))` when running, or `None` otherwise.
    #[cfg(test)]
    pub fn bound_addrs(&self, key: &str) -> Option<(SocketAddr, SocketAddr)> {
        let guard = self
            .forwarders
            .lock()
            .expect("DNS forwarder registry mutex poisoned");
        guard.get(key).map(|e| (e.udp_addr, e.tcp_addr))
    }
}

impl Default for DnsForwarderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DnsForwarderRegistry {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.forwarders.lock() {
            let entries: Vec<ForwarderEntry> = guard.drain().map(|(_, v)| v).collect();
            for entry in entries {
                stop_entry(entry);
            }
        }
    }
}

/// Signals shutdown and waits for the forwarder OS thread to terminate cleanly.
fn stop_entry(entry: ForwarderEntry) {
    let _ = entry.shutdown_tx.send(true);
    let _ = entry.join_handle.join();
}

/// Global singleton registry managing all live bunker DNS forwarders in `bunkerd`.
static GLOBAL_DNS_REGISTRY: OnceLock<DnsForwarderRegistry> = OnceLock::new();

/// Returns a reference to the global `DnsForwarderRegistry` singleton.
pub fn global_dns_registry() -> &'static DnsForwarderRegistry {
    GLOBAL_DNS_REGISTRY.get_or_init(DnsForwarderRegistry::new)
}

/// Starts the in-bunker `127.0.0.53:53` DNS forwarder for `netns_name` targeting `dns_ipv4`.
///
/// # Arguments
///
/// * `netns_name` - Name of the active network namespace (e.g., `"vpn"`).
/// * `dns_ipv4` - Target upstream tunnel DNS IPv4 address (e.g., `"10.128.0.1"`).
///
/// # Errors
///
/// Returns an error if validation, namespace entry, or socket binding fails.
pub fn start_dns_forwarder(netns_name: &str, dns_ipv4: &str) -> Result<()> {
    global_dns_registry().start(netns_name, dns_ipv4)
}

/// Stops the in-bunker DNS forwarder associated with `netns_name`, if active.
///
/// # Arguments
///
/// * `netns_name` - Name of the network namespace being torn down.
pub fn stop_dns_forwarder(netns_name: &str) {
    global_dns_registry().stop(netns_name);
}

/// Validates that `dns_ipv4` is a concrete, non-unspecified IPv4 address distinct from `127.0.0.53`.
///
/// # Arguments
///
/// * `dns_ipv4` - Candidate IPv4 string from `WireGuardConfig::dns_ipv4`.
///
/// # Returns
///
/// Parsed `Ipv4Addr` suitable as an upstream DNS forwarding target.
///
/// # Errors
///
/// Returns an error if the string is not a valid IPv4 address, is `0.0.0.0`, or is `127.0.0.53`.
pub fn validate_upstream_dns_ipv4(dns_ipv4: &str) -> Result<Ipv4Addr> {
    let trimmed = dns_ipv4.trim();
    let ip: Ipv4Addr = trimmed
        .parse()
        .with_context(|| format!("Invalid upstream DNS IPv4 address '{}'", trimmed))?;

    if ip.is_unspecified() {
        anyhow::bail!("Upstream DNS IPv4 address cannot be 0.0.0.0");
    }
    if ip == SNAP_STUB_DNS_IP {
        anyhow::bail!(
            "Upstream DNS IPv4 address cannot be {} (would create a forwarding loop)",
            SNAP_STUB_DNS_IP
        );
    }

    Ok(ip)
}

/// Entrypoint executed on the dedicated per-bunker forwarder OS thread.
fn run_forwarder_thread(
    key: &str,
    listen_udp_addr: SocketAddr,
    listen_tcp_addr: SocketAddr,
    upstream_addr: SocketAddr,
    netns_path: Option<PathBuf>,
    shutdown_rx: watch::Receiver<bool>,
    startup_tx: std_mpsc::SyncSender<Result<(SocketAddr, SocketAddr)>>,
) {
    if let Some(ref path) = netns_path {
        if let Err(err) = enter_network_namespace(path) {
            let _ = startup_tx.send(Err(err));
            return;
        }
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = startup_tx.send(Err(anyhow::anyhow!(
                "Failed to build Tokio current_thread runtime for DNS forwarder '{}': {}",
                key,
                err
            )));
            return;
        }
    };

    rt.block_on(async move {
        let udp_sock = match UdpSocket::bind(listen_udp_addr).await {
            Ok(sock) => Arc::new(sock),
            Err(err) => {
                let _ = startup_tx.send(Err(anyhow::anyhow!(
                    "Failed to bind UDP DNS forwarder socket {} for '{}': {}",
                    listen_udp_addr,
                    key,
                    err
                )));
                return;
            }
        };

        let tcp_listener = match bind_tcp_listener(listen_tcp_addr) {
            Ok(listener) => listener,
            Err(err) => {
                let _ = startup_tx.send(Err(anyhow::anyhow!(
                    "Failed to bind TCP DNS forwarder socket {} for '{}': {:#}",
                    listen_tcp_addr,
                    key,
                    err
                )));
                return;
            }
        };

        let bound_udp = match udp_sock.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                let _ = startup_tx.send(Err(err.into()));
                return;
            }
        };
        let bound_tcp = match tcp_listener.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                let _ = startup_tx.send(Err(err.into()));
                return;
            }
        };

        if startup_tx.send(Ok((bound_udp, bound_tcp))).is_err() {
            return;
        }

        serve_dns_forwarder(udp_sock, tcp_listener, upstream_addr, shutdown_rx).await;
    });
}

/// Switches the calling OS thread into the target network namespace via `setns(CLONE_NEWNET)`.
fn enter_network_namespace(netns_path: &PathBuf) -> Result<()> {
    let ns_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(netns_path)
        .with_context(|| format!("Failed to open network namespace {:?}", netns_path))?;

    let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!(
            "Failed to enter network namespace {:?} via setns: {}",
            netns_path,
            err
        );
    }

    Ok(())
}

/// Creates and binds a non-blocking TCP DNS listener with `SO_REUSEADDR`.
fn bind_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    let listener = socket.listen(128)?;
    Ok(listener)
}

/// Runs the multiplexed UDP and TCP DNS forwarding loop until `shutdown_rx` signals `true`.
async fn serve_dns_forwarder(
    udp_sock: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    upstream_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let udp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_QUERIES));
    let tcp_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNS));
    let mut udp_buf = [0u8; MAX_UDP_PACKET_SIZE];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = udp_sock.recv_from(&mut udp_buf) => {
                match recv_res {
                    Ok((len, client_addr)) if len > 0 => {
                        if let Ok(permit) = udp_sem.clone().try_acquire_owned() {
                            let query = udp_buf[..len].to_vec();
                            let sock_clone = Arc::clone(&udp_sock);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = forward_udp_query(sock_clone, client_addr, query, upstream_addr).await;
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            accept_res = tcp_listener.accept() => {
                match accept_res {
                    Ok((client_stream, _client_addr)) => {
                        if let Ok(permit) = tcp_sem.clone().try_acquire_owned() {
                            let task_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = forward_tcp_connection(client_stream, upstream_addr, task_shutdown).await;
                            });
                        }
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }
}

/// Relays a single UDP DNS query to `upstream_addr` and sends the reply back to `client_addr`.
async fn forward_udp_query(
    client_sock: Arc<UdpSocket>,
    client_addr: SocketAddr,
    query: Vec<u8>,
    upstream_addr: SocketAddr,
) -> Result<()> {
    let bind_addr = match upstream_addr {
        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            0,
            0,
            0,
        )),
    };

    let upstream = UdpSocket::bind(bind_addr).await?;
    upstream.connect(upstream_addr).await?;
    upstream.send(&query).await?;

    let mut resp_buf = [0u8; MAX_UDP_PACKET_SIZE];
    let resp_len = tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.recv(&mut resp_buf))
        .await
        .context("Upstream UDP DNS query timed out")??;

    if resp_len > 0 {
        client_sock
            .send_to(&resp_buf[..resp_len], client_addr)
            .await?;
    }

    Ok(())
}

/// Transparently proxies a TCP DNS stream between `client_stream` and `upstream_addr`.
async fn forward_tcp_connection(
    mut client_stream: TcpStream,
    upstream_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _ = client_stream.set_nodelay(true);

    let mut upstream_stream = tokio::select! {
        res = tokio::time::timeout(UPSTREAM_TIMEOUT, TcpStream::connect(upstream_addr)) => {
            res.context("Upstream TCP DNS connect timed out")??
        }
        _ = shutdown_rx.changed() => {
            return Ok(());
        }
    };
    let _ = upstream_stream.set_nodelay(true);

    tokio::select! {
        res = tokio::time::timeout(
            TCP_SESSION_TIMEOUT,
            copy_bidirectional(&mut client_stream, &mut upstream_stream),
        ) => {
            let _ = res.context("TCP DNS proxy session timed out")??;
        }
        _ = shutdown_rx.changed() => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};

    #[test]
    fn test_validate_upstream_dns_ipv4() {
        assert_eq!(
            validate_upstream_dns_ipv4("10.128.0.1").expect("Valid tunnel DNS"),
            Ipv4Addr::new(10, 128, 0, 1)
        );
        assert_eq!(
            validate_upstream_dns_ipv4(" 1.1.1.1 ").expect("Trimmed valid IPv4"),
            Ipv4Addr::new(1, 1, 1, 1)
        );
        assert!(validate_upstream_dns_ipv4("").is_err());
        assert!(validate_upstream_dns_ipv4("dns.quad9.net").is_err());
        assert!(validate_upstream_dns_ipv4("0.0.0.0").is_err());
        assert!(validate_upstream_dns_ipv4("127.0.0.53").is_err());
        assert!(validate_upstream_dns_ipv4("::1").is_err());
    }

    #[test]
    fn test_dns_forwarder_udp_and_tcp_relay_and_clean_stop() {
        // 1. Spawn mock upstream UDP + TCP DNS server on ephemeral localhost ports
        let mock_udp = StdUdpSocket::bind("127.0.0.1:0").expect("Bind mock upstream UDP");
        mock_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mock_udp_addr = mock_udp.local_addr().unwrap();

        let mock_tcp = StdTcpListener::bind("127.0.0.1:0").expect("Bind mock upstream TCP");
        let mock_tcp_addr = mock_tcp.local_addr().unwrap();

        // Mock UDP responder: echoes back query with QR response bit (0x80) set in header flags
        let udp_server = thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_udp.recv_from(&mut buf) {
                let mut reply = buf[..n].to_vec();
                if reply.len() >= 3 {
                    reply[2] |= 0x80;
                }
                let _ = mock_udp.send_to(&reply, peer);
            }
        });

        // Mock TCP responder: reads 2-byte length-prefixed DNS frames and echoes with QR bit set
        let tcp_server = thread::spawn(move || {
            if let Ok((mut stream, _)) = mock_tcp.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                for _ in 0..2 {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).is_err() {
                        break;
                    }
                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                    let mut msg = vec![0u8; msg_len];
                    if stream.read_exact(&mut msg).is_err() {
                        break;
                    }
                    if msg.len() >= 3 {
                        msg[2] |= 0x80;
                    }
                    let _ = stream.write_all(&len_buf);
                    let _ = stream.write_all(&msg);
                    let _ = stream.flush();
                }
            }
        });

        let registry = DnsForwarderRegistry::new();
        let local_ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // Start forwarder for UDP relay test
        let (fwd_udp, _) = registry
            .start_with_addrs(
                "test-udp",
                local_ephemeral,
                local_ephemeral,
                mock_udp_addr,
                None,
            )
            .expect("Start UDP forwarder");
        assert!(registry.is_running("test-udp"));

        // Send UDP DNS query (minimal 12-byte DNS header + question bytes)
        let client_udp = StdUdpSocket::bind("127.0.0.1:0").expect("Bind UDP client");
        client_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let dns_query: [u8; 16] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'a',
            b'b', b'c',
        ];
        client_udp
            .send_to(&dns_query, fwd_udp)
            .expect("Send UDP query");

        let mut resp_buf = [0u8; 64];
        let (resp_len, _) = client_udp
            .recv_from(&mut resp_buf)
            .expect("Receive UDP DNS response");
        assert_eq!(resp_len, dns_query.len());
        assert_eq!(resp_buf[0..2], [0x12, 0x34]);
        assert_eq!(resp_buf[2], 0x81);

        // Start forwarder for TCP relay test (pipelined 2 queries)
        let (_, fwd_tcp) = registry
            .start_with_addrs(
                "test-tcp",
                local_ephemeral,
                local_ephemeral,
                mock_tcp_addr,
                None,
            )
            .expect("Start TCP forwarder");

        let mut client_tcp =
            std::net::TcpStream::connect(fwd_tcp).expect("Connect to TCP DNS forwarder");
        client_tcp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        for tx_id in [0xAAu8, 0xBBu8] {
            let mut msg = dns_query;
            msg[0] = tx_id;
            let len_hdr = (msg.len() as u16).to_be_bytes();
            client_tcp.write_all(&len_hdr).unwrap();
            client_tcp.write_all(&msg).unwrap();
            client_tcp.flush().unwrap();

            let mut r_len_buf = [0u8; 2];
            client_tcp.read_exact(&mut r_len_buf).unwrap();
            assert_eq!(u16::from_be_bytes(r_len_buf) as usize, msg.len());

            let mut r_msg = vec![0u8; msg.len()];
            client_tcp.read_exact(&mut r_msg).unwrap();
            assert_eq!(r_msg[0], tx_id);
            assert_eq!(r_msg[2], 0x81);
        }
        drop(client_tcp);

        // Clean shutdown verification
        registry.stop("test-udp");
        registry.stop("test-tcp");
        assert!(!registry.is_running("test-udp"));
        assert!(!registry.is_running("test-tcp"));
        assert!(registry.bound_addrs("test-udp").is_none());

        // Subsequent TCP connection must fail since listener socket is closed
        assert!(std::net::TcpStream::connect(fwd_tcp).is_err());

        udp_server.join().unwrap();
        tcp_server.join().unwrap();
    }

    #[test]
    fn test_dns_forwarder_replacement_on_same_netns_stops_previous() {
        let registry = DnsForwarderRegistry::new();
        let local_ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let upstream: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        let (udp1, tcp1) = registry
            .start_with_addrs("vpn", local_ephemeral, local_ephemeral, upstream, None)
            .expect("First start must succeed");
        assert_eq!(registry.bound_addrs("vpn"), Some((udp1, tcp1)));

        let (udp2, tcp2) = registry
            .start_with_addrs("vpn", local_ephemeral, local_ephemeral, upstream, None)
            .expect("Second start on same key must replace cleanly");
        assert_eq!(registry.bound_addrs("vpn"), Some((udp2, tcp2)));
        assert_ne!(tcp1, tcp2);

        // Previous listener must be closed
        assert!(std::net::TcpStream::connect(tcp1).is_err());

        registry.stop("vpn");
        assert!(!registry.is_running("vpn"));
    }

    #[test]
    fn test_dns_forwarder_rejects_self_loop() {
        let registry = DnsForwarderRegistry::new();
        let addr: SocketAddr = "127.0.0.53:53".parse().unwrap();
        let err = registry
            .start_with_addrs("vpn", addr, addr, addr, None)
            .expect_err("Self-forwarding loop must be rejected");
        assert!(err.to_string().contains("forwarding loop"));
    }

    #[test]
    fn test_dns_forwarder_missing_netns_fails_cleanly() {
        let registry = DnsForwarderRegistry::new();
        let local_ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let upstream: SocketAddr = "10.128.0.1:53".parse().unwrap();
        let missing_ns = PathBuf::from("/run/netns/bunkerdesk-nonexistent-ns-99999");

        let err = registry
            .start_with_addrs(
                "missing-ns",
                local_ephemeral,
                local_ephemeral,
                upstream,
                Some(missing_ns),
            )
            .expect_err("Missing network namespace must fail cleanly");
        assert!(err.to_string().contains("Failed to open network namespace"));
        assert!(!registry.is_running("missing-ns"));
    }
}
