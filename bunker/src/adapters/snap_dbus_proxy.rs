//! Runtime D-Bus proxy on a Linux abstract Unix socket for Snap-confined applications.
//!
//! Mediates session D-Bus traffic between sandboxed applications inside a bunker network
//! namespace and the host session bus:
//! - Relays SASL authentication and D-Bus wire frames (including `SCM_RIGHTS` file descriptors).
//! - Intercepts `org.freedesktop.portal.OpenURI.OpenURI` for `http://`/`https://` URIs and
//!   routes them to the bunker's own browser via `bunker exec`.
//! - Blocks non-HTTP(S) `OpenURI` calls with a synthetic `METHOD_RETURN` + `Response(1)`
//!   cancellation signal (preventing Qt `snapctl user-open` fallback), and blocks malformed
//!   `OpenURI` calls with `org.freedesktop.DBus.Error.AccessDenied`.
//! - Blocks direct cross-bunker D-Bus calls to browser bus names not owned inside this bunker.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};

use super::netns_exec::{
    resolve_bunker_browser_binary, strip_bunker_shim_bins_from_path, validate_netns_name,
    BLOCKED_DBUS_ADDRESS,
};
use super::snap_dbus_wire::{
    build_dbus_error_reply, build_open_uri_reply, build_portal_request_path,
    build_portal_response_signal, classify_client_message, parse_frame_sizes, parse_message_header,
    parse_request_name_body, parse_single_string_body, parse_single_u32_body, DbusMessageHeader,
    SnapDbusDecision, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL, MSG_TYPE_METHOD_RETURN,
    MSG_TYPE_SIGNAL,
};

const MAX_SASL_LINE_BYTES: usize = 4096;
const SASL_TIMEOUT_SECS: u64 = 10;
const IDLE_EXIT_SECS: u64 = 60;
const MAX_SCM_FDS: usize = 64;
const SYNTHETIC_SERIAL_START: u32 = 0x8000_0001;

type UrlLaunchHandler = Arc<dyn Fn(&str, Option<&str>) -> bool + Send + Sync>;

/// Returns the abstract socket name for the Snap D-Bus proxy (`/tmp/dbus-bd-<uid>-<netns>`).
pub fn snap_dbus_abstract_name(uid: u32, netns: &str) -> String {
    format!("/tmp/dbus-bd-{uid}-{netns}")
}

/// Returns the `DBUS_SESSION_BUS_ADDRESS` string for the Snap D-Bus proxy.
pub fn snap_dbus_address(uid: u32, netns: &str) -> String {
    format!("unix:abstract={}", snap_dbus_abstract_name(uid, netns))
}

/// Extracts and validates the host D-Bus Unix socket path from an optional
/// `DBUS_SESSION_BUS_ADDRESS` string, falling back to `/run/user/<uid>/bus`
/// when owned by `uid`.
///
/// Rejects `/dev/null` and BunkerDesk's own `abstract=/tmp/dbus-bd-...` addresses
/// to prevent proxy loops.
pub fn extract_host_dbus_socket_path(addr_opt: Option<&str>, uid: u32) -> Option<PathBuf> {
    if let Some(addr) = addr_opt.map(str::trim).filter(|s| !s.is_empty()) {
        for entry in addr.split(';') {
            let Some(rest) = entry.trim().strip_prefix("unix:") else {
                continue;
            };
            let mut is_own_abstract = false;
            let mut candidate_path: Option<&str> = None;

            for kv in rest.split(',') {
                if let Some(abs) = kv.strip_prefix("abstract=") {
                    if abs.starts_with("/tmp/dbus-bd-") {
                        is_own_abstract = true;
                        break;
                    }
                } else if let Some(path) = kv.strip_prefix("path=") {
                    candidate_path = Some(path);
                }
            }

            if is_own_abstract {
                continue;
            }
            if let Some(path) = candidate_path {
                if path.is_empty() || path == "/dev/null" {
                    continue;
                }
                let p = PathBuf::from(path);
                if is_user_owned_socket(&p, uid) {
                    return Some(p);
                }
            }
        }
    }

    let fallback = PathBuf::from(format!("/run/user/{uid}/bus"));
    if is_user_owned_socket(&fallback, uid) {
        Some(fallback)
    } else {
        None
    }
}

fn is_user_owned_socket(path: &Path, uid: u32) -> bool {
    fs::metadata(path)
        .map(|m| m.file_type().is_socket() && m.uid() == uid)
        .unwrap_or(false)
}

fn connect_abstract_socket(abstract_name: &str) -> io::Result<UnixStream> {
    let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
    UnixStream::connect_addr(&addr)
}

fn bind_abstract_listener(abstract_name: &str) -> Result<UnixListener> {
    let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())
        .with_context(|| format!("invalid abstract socket name '{abstract_name}'"))?;
    UnixListener::bind_addr(&addr)
        .with_context(|| format!("failed to bind abstract D-Bus proxy socket '{abstract_name}'"))
}

/// Ensures the Snap D-Bus proxy is running for `(uid, netns_name)` and returns its
/// `DBUS_SESSION_BUS_ADDRESS`, or `BLOCKED_DBUS_ADDRESS` on any failure (fail-closed).
pub(crate) fn ensure_snap_dbus_proxy(
    netns_name: &str,
    uid: u32,
    bunker_env: &[(String, String)],
) -> String {
    let env_dbus = bunker_env
        .iter()
        .rev()
        .find(|(k, _)| k == "BUNKERDESK_HOST_DBUS_ADDRESS")
        .or_else(|| {
            bunker_env
                .iter()
                .rev()
                .find(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS")
        })
        .map(|(_, v)| v.as_str());

    let Some(host_bus_path) = extract_host_dbus_socket_path(env_dbus, uid) else {
        return BLOCKED_DBUS_ADDRESS.to_string();
    };

    let abstract_name = snap_dbus_abstract_name(uid, netns_name);
    let proxy_addr = snap_dbus_address(uid, netns_name);

    if connect_abstract_socket(&abstract_name).is_ok() {
        return proxy_addr;
    }

    let Ok(self_exe) = std::env::current_exe() else {
        return BLOCKED_DBUS_ADDRESS.to_string();
    };

    let mut cmd = Command::new(self_exe);
    cmd.arg("snap-dbus-proxy")
        .arg("--netns")
        .arg(netns_name)
        .arg("--host-bus")
        .arg(&host_bus_path);
    for (k, v) in bunker_env {
        if k != "DBUS_SESSION_BUS_ADDRESS" && k != "BUNKERDESK_HOST_DBUS_ADDRESS" {
            cmd.env(k, v);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let Ok(mut child) = cmd.spawn() else {
        return BLOCKED_DBUS_ADDRESS.to_string();
    };

    // Wait up to 1 second for the proxy abstract socket to become connectable.
    for _ in 0..50 {
        if connect_abstract_socket(&abstract_name).is_ok() {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return proxy_addr;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let _ = child.kill();
    let _ = child.wait();
    BLOCKED_DBUS_ADDRESS.to_string()
}

/// CLI entrypoint for `bunker snap-dbus-proxy --netns <ns> --host-bus <path>`.
pub fn handle_snap_dbus_proxy_cmd(args: &[String]) -> Result<()> {
    let mut netns: Option<String> = None;
    let mut host_bus: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--netns" {
            idx += 1;
            let val = args
                .get(idx)
                .ok_or_else(|| anyhow::anyhow!("Missing value after '--netns'"))?;
            netns = Some(val.clone());
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--netns=") {
            netns = Some(val.to_string());
            idx += 1;
        } else if arg == "--host-bus" {
            idx += 1;
            let val = args
                .get(idx)
                .ok_or_else(|| anyhow::anyhow!("Missing value after '--host-bus'"))?;
            host_bus = Some(PathBuf::from(val));
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--host-bus=") {
            host_bus = Some(PathBuf::from(val));
            idx += 1;
        } else {
            bail!(
                "Unknown argument '{}' for 'bunker snap-dbus-proxy'. Usage: bunker snap-dbus-proxy --netns <ns> --host-bus <path>",
                arg
            );
        }
    }

    let netns = netns.ok_or_else(|| anyhow::anyhow!("Missing '--netns <ns>'"))?;
    validate_netns_name(&netns)?;
    let host_bus = host_bus.ok_or_else(|| anyhow::anyhow!("Missing '--host-bus <path>'"))?;

    let uid = unsafe { libc::geteuid() };
    let abstract_name = snap_dbus_abstract_name(uid, &netns);
    let listener = bind_abstract_listener(&abstract_name)?;
    let url_handler = make_bunker_exec_url_handler(netns, host_bus.clone());

    run_proxy_loop(
        listener,
        host_bus,
        uid,
        Duration::from_secs(IDLE_EXIT_SECS),
        None,
        url_handler,
    )
}

fn make_bunker_exec_url_handler(netns: String, host_bus: PathBuf) -> UrlLaunchHandler {
    Arc::new(move |uri: &str, activation_token: Option<&str>| -> bool {
        let raw_path = std::env::var("PATH").unwrap_or_default();
        let clean_path = strip_bunker_shim_bins_from_path(&raw_path);
        let explicit_browser = std::env::var("BUNKERDESK_BROWSER").ok();
        let Some(browser_bin) =
            resolve_bunker_browser_binary(&clean_path, explicit_browser.as_deref())
        else {
            return false;
        };

        let Ok(self_exe) = std::env::current_exe() else {
            return false;
        };

        if activation_token.is_some_and(|tok| tok.contains(['\0', '\n'])) {
            return false;
        }

        let mut cmd = Command::new(self_exe);
        cmd.arg("exec").arg("--netns").arg(&netns);

        if let Some(tok) = activation_token.filter(|s| !s.is_empty()) {
            cmd.arg("-e").arg(format!("XDG_ACTIVATION_TOKEN={tok}"));
        }

        cmd.arg("--")
            .arg(&browser_bin)
            .arg(uri)
            .env("PATH", &clean_path)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", host_bus.display()),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        match cmd.spawn() {
            Ok(mut child) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                true
            }
            Err(_) => false,
        }
    })
}

#[derive(Default)]
struct SharedProxyState {
    next_synthetic_serial: AtomicU32,
    open_uri_seq: AtomicU64,
    next_conn_id: AtomicU64,
    active_clients: AtomicUsize,
    local_owned_names: Mutex<HashMap<String, u64>>,
}

impl SharedProxyState {
    fn new() -> Self {
        Self {
            next_synthetic_serial: AtomicU32::new(SYNTHETIC_SERIAL_START),
            open_uri_seq: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            active_clients: AtomicUsize::new(0),
            local_owned_names: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_serial(&self) -> u32 {
        let s = self.next_synthetic_serial.fetch_add(1, Ordering::Relaxed);
        if s == 0 {
            self.next_synthetic_serial.fetch_add(1, Ordering::Relaxed)
        } else {
            s
        }
    }

    fn owned_names_snapshot(&self) -> HashSet<String> {
        self.local_owned_names
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn add_owned_name(&self, name: String, conn_id: u64) {
        if let Ok(mut map) = self.local_owned_names.lock() {
            map.insert(name, conn_id);
        }
    }

    fn remove_owned_name(&self, name: &str, conn_id: u64) {
        if let Ok(mut map) = self.local_owned_names.lock() {
            if map.get(name) == Some(&conn_id) {
                map.remove(name);
            }
        }
    }

    fn remove_conn_names(&self, conn_id: u64) {
        if let Ok(mut map) = self.local_owned_names.lock() {
            map.retain(|_, owner| *owner != conn_id);
        }
    }
}

struct ActiveClientGuard(Arc<SharedProxyState>);

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

fn run_proxy_loop(
    listener: UnixListener,
    host_bus: PathBuf,
    expected_uid: u32,
    idle_timeout: Duration,
    shutdown_flag: Option<Arc<AtomicBool>>,
    url_handler: UrlLaunchHandler,
) -> Result<()> {
    let state = Arc::new(SharedProxyState::new());
    let mut idle_since: Option<Instant> = None;

    loop {
        if shutdown_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            break;
        }

        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 1000) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll on snap-dbus-proxy listener failed");
        }

        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            idle_since = None;
            match listener.accept() {
                Ok((client, _)) => {
                    if verify_peer_uid(&client, expected_uid).is_err() {
                        continue;
                    }
                    let Ok(upstream) = UnixStream::connect(&host_bus) else {
                        continue;
                    };

                    state.active_clients.fetch_add(1, Ordering::AcqRel);
                    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
                    let st = Arc::clone(&state);
                    let handler = Arc::clone(&url_handler);

                    std::thread::spawn(move || {
                        let _guard = ActiveClientGuard(Arc::clone(&st));
                        let _ = handle_client_connection(client, upstream, conn_id, &st, handler);
                        st.remove_conn_names(conn_id);
                    });
                }
                Err(_) => continue,
            }
        } else if state.active_clients.load(Ordering::Acquire) == 0 {
            let now = Instant::now();
            match idle_since {
                None => idle_since = Some(now),
                Some(since) if now.duration_since(since) >= idle_timeout => break,
                Some(_) => {}
            }
        } else {
            idle_since = None;
        }
    }

    Ok(())
}

fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<()> {
    let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut ucred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    ensure!(
        rc == 0,
        "SO_PEERCRED failed: {}",
        io::Error::last_os_error()
    );
    ensure!(
        ucred.uid == expected_uid,
        "unauthorized client UID {} (expected {})",
        ucred.uid,
        expected_uid
    );
    Ok(())
}

fn recv_with_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((MAX_SCM_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];

    loop {
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        let mut fds = Vec::new();
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { &*cmsg };
            if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                let payload_len = (hdr.cmsg_len as usize).saturating_sub(header_len);
                let count = payload_len / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    let raw = unsafe { std::ptr::read_unaligned(data_ptr.cast::<RawFd>().add(i)) };
                    if raw >= 0 {
                        fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::other("SCM_RIGHTS control data truncated"));
        }

        return Ok((n as usize, fds));
    }
}

fn send_all_with_fds(fd: RawFd, mut data: &[u8], fds: &[OwnedFd]) -> io::Result<()> {
    let mut pending_fds = fds;

    while !data.is_empty() {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: data.len(),
        };

        let mut cmsg_buf = if !pending_fds.is_empty() {
            let bytes_len = pending_fds.len() * std::mem::size_of::<RawFd>();
            let space = unsafe { libc::CMSG_SPACE(bytes_len as u32) } as usize;
            vec![0u8; space]
        } else {
            Vec::new()
        };

        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        if !pending_fds.is_empty() {
            let bytes_len = pending_fds.len() * std::mem::size_of::<RawFd>();
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_buf.len() as _;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(bytes_len as u32) as _;
                let dst = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for (i, owned) in pending_fds.iter().enumerate() {
                    std::ptr::write_unaligned(dst.add(i), owned.as_raw_fd());
                }
            }
        }

        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sendmsg wrote 0 bytes",
            ));
        }

        pending_fds = &[];
        data = &data[n as usize..];
    }

    Ok(())
}

fn read_sasl_line(fd: RawFd, buf: &mut Vec<u8>, fds: &mut VecDeque<OwnedFd>) -> Result<Vec<u8>> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line_end = pos + 2;
            ensure!(
                line_end <= MAX_SASL_LINE_BYTES,
                "SASL line exceeds {} bytes",
                MAX_SASL_LINE_BYTES
            );
            return Ok(buf.drain(..line_end).collect());
        }
        ensure!(
            buf.len() < MAX_SASL_LINE_BYTES,
            "SASL line exceeds {} bytes without CRLF",
            MAX_SASL_LINE_BYTES
        );
        let mut tmp = [0u8; 4096];
        let (n, new_fds) = recv_with_fds(fd, &mut tmp)?;
        ensure!(n > 0, "unexpected EOF during D-Bus SASL handshake");
        buf.extend_from_slice(&tmp[..n]);
        fds.extend(new_fds);
    }
}

struct SaslRelayBuffers {
    client_buf: Vec<u8>,
    client_fds: VecDeque<OwnedFd>,
    upstream_buf: Vec<u8>,
    upstream_fds: VecDeque<OwnedFd>,
}

type DbusFrame = (Vec<u8>, DbusMessageHeader, Vec<OwnedFd>);

fn relay_sasl_phase(client: &UnixStream, upstream: &UnixStream) -> Result<SaslRelayBuffers> {
    let timeout = Some(Duration::from_secs(SASL_TIMEOUT_SECS));
    client.set_read_timeout(timeout)?;
    client.set_write_timeout(timeout)?;
    upstream.set_read_timeout(timeout)?;
    upstream.set_write_timeout(timeout)?;

    let mut client_buf = Vec::new();
    let mut client_fds = VecDeque::new();
    let mut upstream_buf = Vec::new();
    let mut upstream_fds = VecDeque::new();

    // Read leading NUL byte from client.
    while client_buf.is_empty() {
        let mut tmp = [0u8; 4096];
        let (n, new_fds) = recv_with_fds(client.as_raw_fd(), &mut tmp)?;
        ensure!(n > 0, "client closed before sending D-Bus NUL byte");
        client_buf.extend_from_slice(&tmp[..n]);
        client_fds.extend(new_fds);
    }
    ensure!(
        client_buf[0] == 0x00,
        "invalid leading D-Bus SASL byte: 0x{:02x}",
        client_buf[0]
    );
    client_buf.remove(0);
    send_all_with_fds(upstream.as_raw_fd(), &[0x00], &[])?;

    loop {
        let line = read_sasl_line(client.as_raw_fd(), &mut client_buf, &mut client_fds)?;
        send_all_with_fds(upstream.as_raw_fd(), &line, &[])?;
        if line == b"BEGIN\r\n" {
            break;
        }
        let reply = read_sasl_line(upstream.as_raw_fd(), &mut upstream_buf, &mut upstream_fds)?;
        send_all_with_fds(client.as_raw_fd(), &reply, &[])?;
    }

    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    upstream.set_read_timeout(None)?;
    upstream.set_write_timeout(None)?;

    Ok(SaslRelayBuffers {
        client_buf,
        client_fds,
        upstream_buf,
        upstream_fds,
    })
}

struct FrameReader {
    fd: RawFd,
    buf: Vec<u8>,
    fds: VecDeque<OwnedFd>,
}

impl FrameReader {
    fn new(fd: RawFd, initial_buf: Vec<u8>, initial_fds: VecDeque<OwnedFd>) -> Self {
        Self {
            fd,
            buf: initial_buf,
            fds: initial_fds,
        }
    }

    fn fill_until(&mut self, needed: usize) -> Result<bool> {
        let mut tmp = [0u8; 8192];
        while self.buf.len() < needed {
            let (n, new_fds) = recv_with_fds(self.fd, &mut tmp)?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(false);
                }
                bail!("unexpected EOF mid-D-Bus frame");
            }
            self.buf.extend_from_slice(&tmp[..n]);
            self.fds.extend(new_fds);
        }
        Ok(true)
    }

    fn next_frame(&mut self) -> Result<Option<DbusFrame>> {
        if !self.fill_until(16)? {
            return Ok(None);
        }
        let prefix: [u8; 16] = self.buf[..16]
            .try_into()
            .map_err(|_| anyhow::anyhow!("failed to slice 16-byte D-Bus prefix"))?;
        let sizes = parse_frame_sizes(&prefix)?;
        ensure!(
            self.fill_until(sizes.total_len)?,
            "unexpected EOF reading D-Bus frame body"
        );

        let msg: Vec<u8> = self.buf.drain(..sizes.total_len).collect();
        let header = parse_message_header(&msg)?;
        let fd_count = header.unix_fds.unwrap_or(0) as usize;
        ensure!(
            self.fds.len() >= fd_count,
            "D-Bus header specifies {} unix FDs, but only {} received",
            fd_count,
            self.fds.len()
        );
        let msg_fds: Vec<OwnedFd> = self.fds.drain(..fd_count).collect();
        Ok(Some((msg, header, msg_fds)))
    }
}

fn handle_client_connection(
    client: UnixStream,
    upstream: UnixStream,
    conn_id: u64,
    state: &Arc<SharedProxyState>,
    url_handler: UrlLaunchHandler,
) -> Result<()> {
    let SaslRelayBuffers {
        client_buf,
        client_fds,
        upstream_buf,
        upstream_fds,
    } = relay_sasl_phase(&client, &upstream)?;

    let client_reader_stream = client.try_clone()?;
    let upstream_writer_stream = upstream.try_clone()?;

    let client_writer = Arc::new(Mutex::new(client));
    let client_unique_name: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let hello_serial: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
    let pending_request_names: Arc<Mutex<HashMap<u32, String>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let c_writer_up = Arc::clone(&client_writer);
    let c_unique_up = Arc::clone(&client_unique_name);
    let hello_ser_up = Arc::clone(&hello_serial);
    let pending_rn_up = Arc::clone(&pending_request_names);
    let st_up = Arc::clone(state);
    let client_shutdown = client_reader_stream.try_clone()?;
    let upstream_shutdown = upstream.try_clone()?;

    let upstream_thread = std::thread::spawn(move || -> Result<()> {
        let mut reader = FrameReader::new(upstream.as_raw_fd(), upstream_buf, upstream_fds);
        let res = (|| -> Result<()> {
            while let Some((msg, header, msg_fds)) = reader.next_frame()? {
                let from_dbus_daemon = header.sender.as_deref() == Some("org.freedesktop.DBus");

                if from_dbus_daemon && header.frame.msg_type == MSG_TYPE_METHOD_RETURN {
                    if let Some(reply_ser) = header.reply_serial {
                        let is_hello = hello_ser_up
                            .lock()
                            .ok()
                            .and_then(|g| *g)
                            .is_some_and(|s| s == reply_ser);
                        if is_hello {
                            if let Some(unique) = parse_single_string_body(&msg, &header) {
                                if let Ok(mut u) = c_unique_up.lock() {
                                    *u = Some(unique);
                                }
                            }
                        }

                        if let Some(name) = pending_rn_up
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&reply_ser))
                        {
                            if matches!(parse_single_u32_body(&msg, &header), Some(1) | Some(4)) {
                                st_up.add_owned_name(name, conn_id);
                            }
                        }
                    }
                } else if from_dbus_daemon && header.frame.msg_type == MSG_TYPE_ERROR {
                    if let Some(reply_ser) = header.reply_serial {
                        if let Ok(mut m) = pending_rn_up.lock() {
                            m.remove(&reply_ser);
                        }
                    }
                } else if from_dbus_daemon
                    && header.frame.msg_type == MSG_TYPE_SIGNAL
                    && header.member.as_deref() == Some("NameAcquired")
                {
                    if let Some(name) = parse_single_string_body(&msg, &header) {
                        if name.starts_with(':') {
                            if let Ok(mut u) = c_unique_up.lock() {
                                *u = Some(name);
                            }
                        } else {
                            st_up.add_owned_name(name, conn_id);
                        }
                    }
                } else if from_dbus_daemon
                    && header.frame.msg_type == MSG_TYPE_SIGNAL
                    && header.member.as_deref() == Some("NameLost")
                {
                    if let Some(name) = parse_single_string_body(&msg, &header) {
                        if !name.starts_with(':') {
                            st_up.remove_owned_name(&name, conn_id);
                        }
                    }
                }

                let guard = c_writer_up
                    .lock()
                    .map_err(|_| anyhow::anyhow!("client writer mutex poisoned"))?;
                send_all_with_fds(guard.as_raw_fd(), &msg, &msg_fds)?;
            }
            Ok(())
        })();
        let _ = client_shutdown.shutdown(Shutdown::Both);
        res
    });

    let mut client_reader =
        FrameReader::new(client_reader_stream.as_raw_fd(), client_buf, client_fds);
    let client_res = (|| -> Result<()> {
        while let Some((msg, header, msg_fds)) = client_reader.next_frame()? {
            if header.frame.msg_type == MSG_TYPE_METHOD_CALL
                && header.destination.as_deref() == Some("org.freedesktop.DBus")
            {
                match header.member.as_deref() {
                    Some("Hello") => {
                        if let Ok(mut hs) = hello_serial.lock() {
                            *hs = Some(header.frame.serial);
                        }
                    }
                    Some("RequestName") => {
                        if let Ok(name) = parse_request_name_body(&msg, &header) {
                            if let Ok(mut m) = pending_request_names.lock() {
                                m.insert(header.frame.serial, name);
                            }
                        }
                    }
                    _ => {}
                }
            }

            let owned_snapshot = state.owned_names_snapshot();
            match classify_client_message(&msg, &header, &owned_snapshot) {
                SnapDbusDecision::Forward => {
                    send_all_with_fds(upstream_writer_stream.as_raw_fd(), &msg, &msg_fds)?;
                }
                SnapDbusDecision::BlockCrossBunkerBrowser {
                    destination,
                    reply_serial,
                } => {
                    drop(msg_fds);
                    let dest = client_unique_name.lock().ok().and_then(|g| g.clone());
                    let err_msg = build_dbus_error_reply(
                        state.alloc_serial(),
                        reply_serial,
                        dest.as_deref(),
                        "org.freedesktop.DBus.Error.ServiceUnknown",
                        &format!(
                            "Cross-bunker D-Bus call to '{}' blocked by BunkerDesk",
                            destination
                        ),
                    )?;
                    let guard = client_writer
                        .lock()
                        .map_err(|_| anyhow::anyhow!("client writer mutex poisoned"))?;
                    send_all_with_fds(guard.as_raw_fd(), &err_msg, &[])?;
                }
                SnapDbusDecision::InterceptOpenUri {
                    uri,
                    activation_token,
                    handle_token,
                    reply_serial,
                } => {
                    drop(msg_fds);
                    let dest = client_unique_name.lock().ok().and_then(|g| g.clone());
                    let sender = dest.as_deref().unwrap_or(":1.0");
                    let seq = state.open_uri_seq.fetch_add(1, Ordering::Relaxed);
                    let req_path = build_portal_request_path(sender, handle_token.as_deref(), seq);

                    let launched = url_handler(&uri, activation_token.as_deref());
                    let response_code = if launched { 0 } else { 2 };

                    let reply = build_open_uri_reply(
                        state.alloc_serial(),
                        reply_serial,
                        dest.as_deref(),
                        &req_path,
                    )?;
                    let signal = build_portal_response_signal(
                        state.alloc_serial(),
                        dest.as_deref(),
                        &req_path,
                        response_code,
                    )?;

                    let guard = client_writer
                        .lock()
                        .map_err(|_| anyhow::anyhow!("client writer mutex poisoned"))?;
                    send_all_with_fds(guard.as_raw_fd(), &reply, &[])?;
                    send_all_with_fds(guard.as_raw_fd(), &signal, &[])?;
                }
                SnapDbusDecision::BlockOpenUri {
                    scheme,
                    handle_token,
                    malformed,
                    reply_serial,
                } => {
                    drop(msg_fds);
                    let dest = client_unique_name.lock().ok().and_then(|g| g.clone());
                    if !malformed {
                        let sender = dest.as_deref().unwrap_or(":1.0");
                        let seq = state.open_uri_seq.fetch_add(1, Ordering::Relaxed);
                        let req_path =
                            build_portal_request_path(sender, handle_token.as_deref(), seq);

                        let reply = build_open_uri_reply(
                            state.alloc_serial(),
                            reply_serial,
                            dest.as_deref(),
                            &req_path,
                        )?;
                        let signal = build_portal_response_signal(
                            state.alloc_serial(),
                            dest.as_deref(),
                            &req_path,
                            1,
                        )?;

                        let guard = client_writer
                            .lock()
                            .map_err(|_| anyhow::anyhow!("client writer mutex poisoned"))?;
                        send_all_with_fds(guard.as_raw_fd(), &reply, &[])?;
                        send_all_with_fds(guard.as_raw_fd(), &signal, &[])?;
                    } else {
                        let err_msg = build_dbus_error_reply(
                            state.alloc_serial(),
                            reply_serial,
                            dest.as_deref(),
                            "org.freedesktop.DBus.Error.AccessDenied",
                            &format!(
                                "Malformed OpenURI D-Bus call ({}) blocked by BunkerDesk",
                                scheme
                            ),
                        )?;
                        let guard = client_writer
                            .lock()
                            .map_err(|_| anyhow::anyhow!("client writer mutex poisoned"))?;
                        send_all_with_fds(guard.as_raw_fd(), &err_msg, &[])?;
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = upstream_shutdown.shutdown(Shutdown::Both);
    let _ = upstream_thread.join();
    client_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    use crate::adapters::snap_dbus_wire::{
        build_open_uri_reply, parse_open_uri_body, MAX_DBUS_MSG_BYTES,
    };

    fn test_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bunkerdesk-snap-proxy-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_le_msg(msg_type: u8, serial: u32, fields: &[u8], body: &[u8]) -> Vec<u8> {
        let fields_len = fields.len() as u32;
        let header_pad = (8 - (fields.len() % 8)) % 8;
        let mut out = Vec::with_capacity(16 + fields.len() + header_pad + body.len());
        out.push(b'l');
        out.push(msg_type);
        out.push(0);
        out.push(1);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&fields_len.to_le_bytes());
        out.extend_from_slice(fields);
        out.resize(out.len() + header_pad, 0);
        out.extend_from_slice(body);
        assert!(out.len() <= MAX_DBUS_MSG_BYTES);
        out
    }

    fn push_field_str(fields: &mut Vec<u8>, code: u8, sig: &str, val: &str) {
        let rem = fields.len() % 8;
        if rem != 0 {
            fields.resize(fields.len() + (8 - rem), 0);
        }
        fields.push(code);
        fields.push(sig.len() as u8);
        fields.extend_from_slice(sig.as_bytes());
        fields.push(0);
        let r4 = fields.len() % 4;
        if r4 != 0 {
            fields.resize(fields.len() + (4 - r4), 0);
        }
        fields.extend_from_slice(&(val.len() as u32).to_le_bytes());
        fields.extend_from_slice(val.as_bytes());
        fields.push(0);
    }

    fn push_field_u32(fields: &mut Vec<u8>, code: u8, val: u32) {
        let rem = fields.len() % 8;
        if rem != 0 {
            fields.resize(fields.len() + (8 - rem), 0);
        }
        fields.push(code);
        fields.push(1);
        fields.push(b'u');
        fields.push(0);
        let r4 = fields.len() % 4;
        if r4 != 0 {
            fields.resize(fields.len() + (4 - r4), 0);
        }
        fields.extend_from_slice(&val.to_le_bytes());
    }

    fn push_field_sig(fields: &mut Vec<u8>, code: u8, sig_val: &str) {
        let rem = fields.len() % 8;
        if rem != 0 {
            fields.resize(fields.len() + (8 - rem), 0);
        }
        fields.push(code);
        fields.push(1);
        fields.push(b'g');
        fields.push(0);
        fields.push(sig_val.len() as u8);
        fields.extend_from_slice(sig_val.as_bytes());
        fields.push(0);
    }

    fn push_body_str(body: &mut Vec<u8>, val: &str) {
        let r4 = body.len() % 4;
        if r4 != 0 {
            body.resize(body.len() + (4 - r4), 0);
        }
        body.extend_from_slice(&(val.len() as u32).to_le_bytes());
        body.extend_from_slice(val.as_bytes());
        body.push(0);
    }

    fn build_method_call(
        serial: u32,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        push_field_str(&mut fields, 1, "o", path);
        push_field_str(&mut fields, 2, "s", iface);
        push_field_str(&mut fields, 3, "s", member);
        push_field_str(&mut fields, 6, "s", dest);
        if let Some(s) = sig {
            push_field_sig(&mut fields, 8, s);
        }
        build_le_msg(MSG_TYPE_METHOD_CALL, serial, &fields, body)
    }

    fn build_method_call_with_fd(
        serial: u32,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        push_field_str(&mut fields, 1, "o", path);
        push_field_str(&mut fields, 2, "s", iface);
        push_field_str(&mut fields, 3, "s", member);
        push_field_str(&mut fields, 6, "s", dest);
        if let Some(s) = sig {
            push_field_sig(&mut fields, 8, s);
        }
        push_field_u32(&mut fields, 9, 1);
        build_le_msg(MSG_TYPE_METHOD_CALL, serial, &fields, body)
    }

    fn build_method_return_str(serial: u32, reply_serial: u32, sender: &str, val: &str) -> Vec<u8> {
        let mut fields = Vec::new();
        push_field_u32(&mut fields, 5, reply_serial);
        push_field_str(&mut fields, 7, "s", sender);
        push_field_sig(&mut fields, 8, "s");
        let mut body = Vec::new();
        push_body_str(&mut body, val);
        build_le_msg(MSG_TYPE_METHOD_RETURN, serial, &fields, &body)
    }

    fn build_method_return_u32(serial: u32, reply_serial: u32, sender: &str, val: u32) -> Vec<u8> {
        let mut fields = Vec::new();
        push_field_u32(&mut fields, 5, reply_serial);
        push_field_str(&mut fields, 7, "s", sender);
        push_field_sig(&mut fields, 8, "u");
        let body = val.to_le_bytes();
        build_le_msg(MSG_TYPE_METHOD_RETURN, serial, &fields, &body)
    }

    fn build_open_uri_call(
        serial: u32,
        uri: &str,
        activation_token: Option<&str>,
        handle_token: Option<&str>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        push_body_str(&mut body, "");
        push_body_str(&mut body, uri);

        let mut opts = Vec::new();
        for (k, v_opt) in [
            ("activation_token", activation_token),
            ("handle_token", handle_token),
        ] {
            if let Some(v) = v_opt {
                let rem = opts.len() % 8;
                if rem != 0 {
                    opts.resize(opts.len() + (8 - rem), 0);
                }
                push_body_str(&mut opts, k);
                opts.push(1);
                opts.push(b's');
                opts.push(0);
                push_body_str(&mut opts, v);
            }
        }
        body.extend_from_slice(&(opts.len() as u32).to_le_bytes());
        if !opts.is_empty() {
            let rem = body.len() % 8;
            if rem != 0 {
                body.resize(body.len() + (8 - rem), 0);
            }
            body.extend_from_slice(&opts);
        }

        build_method_call(
            serial,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI",
            "OpenURI",
            Some("ssa{sv}"),
            &body,
        )
    }

    fn spawn_test_proxy(
        name: &str,
        upstream_handler: impl FnOnce(UnixListener) + Send + 'static,
        url_handler: UrlLaunchHandler,
    ) -> (
        String,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
        PathBuf,
    ) {
        let dir = test_temp_dir(name);
        let upstream_path = dir.join("upstream.sock");
        let upstream_listener = UnixListener::bind(&upstream_path).unwrap();
        std::thread::spawn(move || upstream_handler(upstream_listener));

        let uid = unsafe { libc::geteuid() };
        let abstract_name = format!("/tmp/dbus-bd-test-{name}-{}", std::process::id());
        let proxy_listener = bind_abstract_listener(&abstract_name).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let host_bus = upstream_path.clone();

        let handle = std::thread::spawn(move || {
            let _ = run_proxy_loop(
                proxy_listener,
                host_bus,
                uid,
                Duration::from_secs(5),
                Some(shutdown_clone),
                url_handler,
            );
        });

        (abstract_name, shutdown, handle, dir)
    }

    fn mock_sasl_server(stream: &UnixStream) -> (Vec<u8>, VecDeque<OwnedFd>) {
        let mut buf = Vec::new();
        let mut fds = VecDeque::new();
        while buf.is_empty() {
            let mut tmp = [0u8; 1024];
            let (n, nf) = recv_with_fds(stream.as_raw_fd(), &mut tmp).unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            fds.extend(nf);
        }
        assert_eq!(buf[0], 0x00);
        buf.remove(0);

        loop {
            let line = read_sasl_line(stream.as_raw_fd(), &mut buf, &mut fds).unwrap();
            if line == b"BEGIN\r\n" {
                break;
            }
            if line.starts_with(b"AUTH ") {
                send_all_with_fds(stream.as_raw_fd(), b"OK 1234567890abcdef\r\n", &[]).unwrap();
            } else if line == b"NEGOTIATE_UNIX_FD\r\n" {
                send_all_with_fds(stream.as_raw_fd(), b"AGREE_UNIX_FD\r\n", &[]).unwrap();
            } else {
                send_all_with_fds(stream.as_raw_fd(), b"ERROR\r\n", &[]).unwrap();
            }
        }
        (buf, fds)
    }

    #[test]
    fn test_extract_host_dbus_socket_path_filters_loop_and_devnull() {
        let uid = unsafe { libc::geteuid() };
        let dir = test_temp_dir("extract");
        let sock_path = dir.join("bus.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let own_abs = format!("unix:abstract=/tmp/dbus-bd-{uid}-vpn");
        // Rejects own abstract and /dev/null; valid socket path is accepted.
        let combined = format!(
            "{own_abs};unix:path=/dev/null;unix:path={},guid=abc",
            sock_path.display()
        );
        let extracted = extract_host_dbus_socket_path(Some(&combined), uid);
        assert_eq!(extracted.as_deref(), Some(sock_path.as_path()));

        // Only own abstract -> does not return own abstract.
        let only_own = extract_host_dbus_socket_path(Some(&own_abs), uid);
        assert!(only_own.as_deref() != Some(Path::new("/dev/null")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_pipelined_sasl_hello_and_systemd1_forward() {
        let url_handler: UrlLaunchHandler = Arc::new(|_, _| true);
        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "sasl-systemd",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);

                let (msg1, hdr1, _) = reader.next_frame().unwrap().unwrap();
                assert_eq!(hdr1.member.as_deref(), Some("Hello"));
                let _ = msg1;
                let reply1 =
                    build_method_return_str(1, hdr1.frame.serial, "org.freedesktop.DBus", ":1.42");
                send_all_with_fds(stream.as_raw_fd(), &reply1, &[]).unwrap();

                let (_msg2, hdr2, _) = reader.next_frame().unwrap().unwrap();
                assert_eq!(
                    hdr2.destination.as_deref(),
                    Some("org.freedesktop.systemd1")
                );
                let reply2 = build_method_return_str(
                    2,
                    hdr2.frame.serial,
                    "org.freedesktop.systemd1",
                    "ok-systemd",
                );
                send_all_with_fds(stream.as_raw_fd(), &reply2, &[]).unwrap();
            },
            url_handler,
        );

        let mut client = connect_abstract_socket(&abs).unwrap();
        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );

        // Pipeline NUL + AUTH + BEGIN + Hello frame in a single write.
        let mut pipelined = Vec::new();
        pipelined.push(0x00);
        pipelined.extend_from_slice(b"AUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        pipelined.extend_from_slice(&hello);
        client.write_all(&pipelined).unwrap();

        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let ok_line = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        assert!(ok_line.starts_with(b"OK "));

        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);
        let (rmsg1, rhdr1, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(rhdr1.reply_serial, Some(1));
        assert_eq!(
            parse_single_string_body(&rmsg1, &rhdr1).as_deref(),
            Some(":1.42")
        );

        let systemd_call = build_method_call(
            2,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &systemd_call, &[]).unwrap();
        let (rmsg2, rhdr2, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(rhdr2.reply_serial, Some(2));
        assert_eq!(
            parse_single_string_body(&rmsg2, &rhdr2).as_deref(),
            Some("ok-systemd")
        );

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_open_uri_intercept_and_portal_response() {
        let captured = Arc::new(Mutex::new(None::<(String, Option<String>)>));
        let cap_clone = Arc::clone(&captured);
        let url_handler: UrlLaunchHandler = Arc::new(move |uri, tok| {
            *cap_clone.lock().unwrap() = Some((uri.to_string(), tok.map(str::to_string)));
            true
        });

        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "openuri",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);
                let (_msg, hdr, _) = reader.next_frame().unwrap().unwrap();
                let reply =
                    build_method_return_str(1, hdr.frame.serial, "org.freedesktop.DBus", ":1.77");
                send_all_with_fds(stream.as_raw_fd(), &reply, &[]).unwrap();
                // Expect no OpenURI call forwarded to upstream.
                assert!(reader.next_frame().unwrap().is_none());
            },
            url_handler,
        );

        let client = connect_abstract_socket(&abs).unwrap();
        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );
        send_all_with_fds(
            client.as_raw_fd(),
            b"\x00AUTH EXTERNAL 31\r\nBEGIN\r\n",
            &[],
        )
        .unwrap();
        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let _ = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        send_all_with_fds(client.as_raw_fd(), &hello, &[]).unwrap();

        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);
        let _ = creader.next_frame().unwrap().unwrap();

        let open_uri = build_open_uri_call(
            2,
            "https://example.org/bunker?ok=1",
            Some("tok-act-9"),
            Some("req_42"),
        );
        // Sanity-check wire builder.
        let parsed =
            parse_open_uri_body(&open_uri, &parse_message_header(&open_uri).unwrap()).unwrap();
        assert_eq!(parsed.uri, "https://example.org/bunker?ok=1");
        send_all_with_fds(client.as_raw_fd(), &open_uri, &[]).unwrap();

        let (reply_msg, reply_hdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(reply_hdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply_hdr.reply_serial, Some(2));
        assert_eq!(reply_hdr.signature.as_deref(), Some("o"));
        let _ = build_open_uri_reply(
            99,
            2,
            Some(":1.77"),
            "/org/freedesktop/portal/desktop/request/1_77/req_42",
        )
        .unwrap();
        let _ = reply_msg;

        let (sig_msg, sig_hdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(sig_hdr.frame.msg_type, MSG_TYPE_SIGNAL);
        assert_eq!(sig_hdr.member.as_deref(), Some("Response"));
        assert_eq!(
            sig_hdr.path.as_deref(),
            Some("/org/freedesktop/portal/desktop/request/1_77/req_42")
        );
        let code = u32::from_le_bytes(
            sig_msg[sig_hdr.frame.body_offset..sig_hdr.frame.body_offset + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(code, 0);

        assert_eq!(
            captured.lock().unwrap().as_ref(),
            Some(&(
                "https://example.org/bunker?ok=1".to_string(),
                Some("tok-act-9".to_string())
            ))
        );

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_blocks_cross_bunker_browser_and_allows_local_request_name() {
        let url_handler: UrlLaunchHandler = Arc::new(|_, _| true);
        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "browser-block",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);

                let (_, h1, _) = reader.next_frame().unwrap().unwrap();
                let r1 =
                    build_method_return_str(1, h1.frame.serial, "org.freedesktop.DBus", ":1.55");
                send_all_with_fds(stream.as_raw_fd(), &r1, &[]).unwrap();

                // RequestName("org.mozilla.firefox.local")
                let (_, h2, _) = reader.next_frame().unwrap().unwrap();
                assert_eq!(h2.member.as_deref(), Some("RequestName"));
                let r2 = build_method_return_u32(2, h2.frame.serial, "org.freedesktop.DBus", 1);
                send_all_with_fds(stream.as_raw_fd(), &r2, &[]).unwrap();

                // Local browser call should be forwarded now.
                let (_, h3, _) = reader.next_frame().unwrap().unwrap();
                assert_eq!(h3.destination.as_deref(), Some("org.mozilla.firefox.local"));
                let r3 = build_method_return_str(
                    3,
                    h3.frame.serial,
                    "org.mozilla.firefox.local",
                    "local-ok",
                );
                send_all_with_fds(stream.as_raw_fd(), &r3, &[]).unwrap();
            },
            url_handler,
        );

        let client = connect_abstract_socket(&abs).unwrap();
        send_all_with_fds(
            client.as_raw_fd(),
            b"\x00AUTH EXTERNAL 31\r\nBEGIN\r\n",
            &[],
        )
        .unwrap();
        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let _ = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);

        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &hello, &[]).unwrap();
        let _ = creader.next_frame().unwrap().unwrap();

        // Cross-bunker browser call -> blocked with ServiceUnknown.
        let blocked = build_method_call(
            2,
            "org.mozilla.firefox.host",
            "/org/mozilla/firefox/Remote",
            "org.mozilla.firefox.Remote",
            "OpenURL",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &blocked, &[]).unwrap();
        let (_bmsg, bhdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(bhdr.frame.msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            bhdr.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.ServiceUnknown")
        );
        assert_eq!(bhdr.reply_serial, Some(2));

        // RequestName("org.mozilla.firefox.local")
        let mut rn_body = Vec::new();
        push_body_str(&mut rn_body, "org.mozilla.firefox.local");
        rn_body.extend_from_slice(&0u32.to_le_bytes());
        let rn = build_method_call(
            3,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some("su"),
            &rn_body,
        );
        send_all_with_fds(client.as_raw_fd(), &rn, &[]).unwrap();
        let _ = creader.next_frame().unwrap().unwrap();

        // Now call to org.mozilla.firefox.local is forwarded!
        let allowed = build_method_call(
            4,
            "org.mozilla.firefox.local",
            "/org/mozilla/firefox/Remote",
            "org.mozilla.firefox.Remote",
            "OpenURL",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &allowed, &[]).unwrap();
        let (amsg, ahdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(ahdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            parse_single_string_body(&amsg, &ahdr).as_deref(),
            Some("local-ok")
        );

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_forwards_scm_rights_fds() {
        let url_handler: UrlLaunchHandler = Arc::new(|_, _| true);
        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "scm-rights",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);

                let (_, hdr, rx_fds) = reader.next_frame().unwrap().unwrap();
                assert_eq!(hdr.unix_fds, Some(1));
                assert_eq!(rx_fds.len(), 1);

                let mut rx_file = std::fs::File::from(rx_fds.into_iter().next().unwrap());
                let mut text = String::new();
                rx_file.read_to_string(&mut text).unwrap();
                assert_eq!(text, "fd-payload");

                let reply = build_method_return_str(
                    1,
                    hdr.frame.serial,
                    "org.freedesktop.portal.Desktop",
                    "fd-ok",
                );
                send_all_with_fds(stream.as_raw_fd(), &reply, &[]).unwrap();
            },
            url_handler,
        );

        let client = connect_abstract_socket(&abs).unwrap();
        send_all_with_fds(
            client.as_raw_fd(),
            b"\x00AUTH EXTERNAL 31\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n",
            &[],
        )
        .unwrap();
        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let l1 = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        assert!(l1.starts_with(b"OK "));
        let l2 = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        assert_eq!(l2, b"AGREE_UNIX_FD\r\n");

        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);

        let mut pipe_fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let read_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let mut write_end = unsafe { std::fs::File::from_raw_fd(pipe_fds[1]) };
        write_end.write_all(b"fd-payload").unwrap();
        drop(write_end);

        let body = 0u32.to_le_bytes();
        let call = build_method_call_with_fd(
            1,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser",
            "OpenFile",
            Some("h"),
            &body,
        );
        let _ = read_end.as_fd();
        send_all_with_fds(client.as_raw_fd(), &call, &[read_end]).unwrap();

        let (rmsg, rhdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(
            parse_single_string_body(&rmsg, &rhdr).as_deref(),
            Some("fd-ok")
        );

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_request_name_exists_code_3_remains_blocked() {
        let url_handler: UrlLaunchHandler = Arc::new(|_, _| true);
        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "rn-exists-3",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);

                let (_, h1, _) = reader.next_frame().unwrap().unwrap();
                let r1 =
                    build_method_return_str(1, h1.frame.serial, "org.freedesktop.DBus", ":1.88");
                send_all_with_fds(stream.as_raw_fd(), &r1, &[]).unwrap();

                // RequestName("org.mozilla.firefox.taken") -> reply code 3 (DBUS_REQUEST_NAME_REPLY_EXISTS)
                let (_, h2, _) = reader.next_frame().unwrap().unwrap();
                assert_eq!(h2.member.as_deref(), Some("RequestName"));
                let r2 = build_method_return_u32(2, h2.frame.serial, "org.freedesktop.DBus", 3);
                send_all_with_fds(stream.as_raw_fd(), &r2, &[]).unwrap();

                // Call to org.mozilla.firefox.taken must NOT reach upstream.
                assert!(reader.next_frame().unwrap().is_none());
            },
            url_handler,
        );

        let client = connect_abstract_socket(&abs).unwrap();
        send_all_with_fds(
            client.as_raw_fd(),
            b"\x00AUTH EXTERNAL 31\r\nBEGIN\r\n",
            &[],
        )
        .unwrap();
        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let _ = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);

        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &hello, &[]).unwrap();
        let _ = creader.next_frame().unwrap().unwrap();

        let mut rn_body = Vec::new();
        push_body_str(&mut rn_body, "org.mozilla.firefox.taken");
        rn_body.extend_from_slice(&0u32.to_le_bytes());
        let rn = build_method_call(
            2,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some("su"),
            &rn_body,
        );
        send_all_with_fds(client.as_raw_fd(), &rn, &[]).unwrap();
        let (rn_msg, rn_hdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(parse_single_u32_body(&rn_msg, &rn_hdr), Some(3));

        let blocked = build_method_call(
            3,
            "org.mozilla.firefox.taken",
            "/org/mozilla/firefox/Remote",
            "org.mozilla.firefox.Remote",
            "OpenURL",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &blocked, &[]).unwrap();
        let (_bmsg, bhdr, _) = creader.next_frame().unwrap().unwrap();
        assert_eq!(bhdr.frame.msg_type, MSG_TYPE_ERROR);
        assert_eq!(
            bhdr.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.ServiceUnknown")
        );
        assert_eq!(bhdr.reply_serial, Some(3));

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_proxy_blocks_non_http_open_uri_to_unique_dest_with_cancel_response() {
        let handler_called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&handler_called);
        let url_handler: UrlLaunchHandler = Arc::new(move |_, _| {
            called_clone.store(true, Ordering::Relaxed);
            true
        });

        let (abs, shutdown, handle, dir) = spawn_test_proxy(
            "block-non-http-openuri",
            |listener| {
                let (stream, _) = listener.accept().unwrap();
                let (buf, fds) = mock_sasl_server(&stream);
                let mut reader = FrameReader::new(stream.as_raw_fd(), buf, fds);

                let (_, h1, _) = reader.next_frame().unwrap().unwrap();
                let r1 =
                    build_method_return_str(1, h1.frame.serial, "org.freedesktop.DBus", ":1.77");
                send_all_with_fds(stream.as_raw_fd(), &r1, &[]).unwrap();

                // Upstream must not receive any blocked OpenURI call.
                assert!(reader.next_frame().unwrap().is_none());
            },
            url_handler,
        );

        let client = connect_abstract_socket(&abs).unwrap();
        send_all_with_fds(
            client.as_raw_fd(),
            b"\x00AUTH EXTERNAL 31\r\nBEGIN\r\n",
            &[],
        )
        .unwrap();
        let mut cbuf = Vec::new();
        let mut cfds = VecDeque::new();
        let _ = read_sasl_line(client.as_raw_fd(), &mut cbuf, &mut cfds).unwrap();
        let mut creader = FrameReader::new(client.as_raw_fd(), cbuf, cfds);

        let hello = build_method_call(
            1,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            None,
            &[],
        );
        send_all_with_fds(client.as_raw_fd(), &hello, &[]).unwrap();
        let _ = creader.next_frame().unwrap().unwrap();

        for (serial, uri, token) in [
            (2, "tg://resolve?domain=bunkerdesk", "tok_tg"),
            (3, "mailto:sec@example.com", "tok_mail"),
        ] {
            let mut body = Vec::new();
            push_body_str(&mut body, "");
            push_body_str(&mut body, uri);
            let mut opts = Vec::new();
            push_body_str(&mut opts, "handle_token");
            opts.push(1);
            opts.push(b's');
            opts.push(0);
            push_body_str(&mut opts, token);
            let r4 = body.len() % 4;
            if r4 != 0 {
                body.resize(body.len() + (4 - r4), 0);
            }
            body.extend_from_slice(&(opts.len() as u32).to_le_bytes());
            let rem = body.len() % 8;
            if rem != 0 {
                body.resize(body.len() + (8 - rem), 0);
            }
            body.extend_from_slice(&opts);

            let open_uri = build_method_call(
                serial,
                ":1.77",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.OpenURI",
                "OpenURI",
                Some("ssa{sv}"),
                &body,
            );
            send_all_with_fds(client.as_raw_fd(), &open_uri, &[]).unwrap();

            let (_reply_msg, reply_hdr, _) = creader.next_frame().unwrap().unwrap();
            assert_eq!(reply_hdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(reply_hdr.reply_serial, Some(serial));
            assert_eq!(reply_hdr.signature.as_deref(), Some("o"));

            let (sig_msg, sig_hdr, _) = creader.next_frame().unwrap().unwrap();
            assert_eq!(sig_hdr.frame.msg_type, MSG_TYPE_SIGNAL);
            assert_eq!(sig_hdr.member.as_deref(), Some("Response"));
            assert_eq!(
                sig_hdr.path.as_deref(),
                Some(format!("/org/freedesktop/portal/desktop/request/1_77/{token}").as_str())
            );
            let code = u32::from_le_bytes(
                sig_msg[sig_hdr.frame.body_offset..sig_hdr.frame.body_offset + 4]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(code, 1);
        }

        assert!(!handler_called.load(Ordering::Relaxed));

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
