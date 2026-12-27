//! Wayland StatusNotifierItem (SNI) D-Bus bridge daemon (`bunker sni-dbus-bridge`).
//!
//! Bridges tray icons from a bunker's private session bus to the host session bus with
//! strict Zero-Trust isolation:
//! - Acquires an exclusive `flock` on `<bunker_bus>.sni.lock`.
//! - Authenticates using SASL `EXTERNAL` without `NEGOTIATE_UNIX_FD`; any received
//!   `SCM_RIGHTS` file descriptors are immediately closed and rejected.
//! - Owns `org.kde.StatusNotifierWatcher` and `org.freedesktop.StatusNotifierWatcher`
//!   on `/StatusNotifierWatcher` inside the bunker mini-bus, answering `Properties.Get`,
//!   `Properties.GetAll`, `Introspect`, and `Peer.Ping` locally and rejecting
//!   `RegisterStatusNotifierHost` with `AccessDenied`.
//! - Verifies bus-name ownership (`GetNameOwner`) before exporting an item, enforces
//!   total (`32`) and per-client (`8`) limits, and opens a dedicated `host_bus`
//!   connection per exported item under `org.kde.StatusNotifierItem-<pid>-<seq>`.
//! - Forwards only allowlisted SNI/DBusMenu calls and signals with zero Unix FDs,
//!   rewriting headers via `rewrite_dbus_frame_header` without re-encoding bodies.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};

use super::netns_exec::validate_netns_name;
use super::snap_dbus_wire::{
    build_dbus_error_reply, build_empty_method_return, build_method_call_le,
    build_sni_watcher_get_all_reply, build_sni_watcher_introspect_reply,
    build_sni_watcher_property_get_reply, classify_sni_host_to_bunker_call,
    encode_request_name_body_le, encode_single_string_body_le,
    is_allowed_sni_bunker_to_host_signal, parse_frame_sizes, parse_message_header,
    parse_name_owner_changed_body, parse_properties_get_body, parse_single_string_body,
    parse_single_u32_body, rewrite_dbus_frame_header, DbusHeaderRewrite, DbusMessageHeader,
    SniHostToBunkerDecision, IFACE_DBUSMENU, IFACE_DBUS_INTROSPECTABLE, IFACE_DBUS_PEER,
    IFACE_DBUS_PROPERTIES, IFACE_FDO_SNI_ITEM, IFACE_FDO_SNI_WATCHER, IFACE_KDE_SNI_ITEM,
    IFACE_KDE_SNI_WATCHER, MAX_DBUS_MSG_BYTES, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN, MSG_TYPE_SIGNAL, SNI_ITEM_PATH, SNI_WATCHER_PATH,
};

const MAX_SNI_ITEMS_TOTAL: usize = 32;
const MAX_SNI_ITEMS_PER_CLIENT: usize = 8;
const MAX_SASL_LINE_BYTES: usize = 4096;
const INTERNAL_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK_BYTES: usize = 8192;
const CMSG_FD_BUF_BYTES: usize = 256;

const DBUS_SERVICE_NAME: &str = "org.freedesktop.DBus";
const DBUS_OBJECT_PATH: &str = "/org/freedesktop/DBus";
const DBUS_REQUEST_NAME_FLAG_DO_NOT_QUEUE: u32 = 4;
const DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER: u32 = 1;
const DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER: u32 = 4;

const DBUS_ERROR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const DBUS_ERROR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const DBUS_ERROR_LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
const DBUS_ERROR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const DBUS_ERROR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const DBUS_ERROR_FAILED: &str = "org.freedesktop.DBus.Error.Failed";

const NAME_OWNER_CHANGED_RULE: &str =
    "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'";
const SNI_MATCH_RULES: &[&str] = &[
    NAME_OWNER_CHANGED_RULE,
    "type='signal',interface='org.kde.StatusNotifierItem'",
    "type='signal',interface='org.freedesktop.StatusNotifierItem'",
    "type='signal',interface='com.canonical.dbusmenu'",
    "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
];

const DAEMONIZE_READY_BYTE: u8 = b'R';
const DAEMONIZE_READY_TIMEOUT_MS: i32 = 1000;

/// Parsed CLI configuration for `bunker sni-dbus-bridge`.
#[derive(Debug, Clone)]
pub struct SniBridgeConfig {
    /// Target bunker network namespace name (validated).
    pub netns: String,
    /// Path (or `@abstract`) of the bunker private session D-Bus socket.
    pub bunker_bus: String,
    /// Path (or `@abstract`) of the host session D-Bus socket.
    pub host_bus: String,
    /// Fork into a detached background session after readiness handshake.
    pub daemonize: bool,
}

/// CLI entrypoint for `bunker sni-dbus-bridge --netns <ns> --bunker-bus <path> --host-bus <path> [--daemonize]`.
///
/// # Errors
///
/// Returns an error if arguments are invalid, the lock is already held, or bridge setup fails.
pub fn run_sni_dbus_bridge_cli(args: &[String]) -> Result<()> {
    let config = parse_cli_args(args)?;
    if config.daemonize {
        daemonize_and_run(&config)
    } else {
        run_sni_dbus_bridge(&config)
    }
}

fn parse_cli_args(args: &[String]) -> Result<SniBridgeConfig> {
    let mut netns: Option<String> = None;
    let mut bunker_bus: Option<String> = None;
    let mut host_bus: Option<String> = None;
    let mut daemonize = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(v) = arg.strip_prefix("--netns=") {
            netns = Some(v.to_string());
        } else if arg == "--netns" {
            i += 1;
            let v = args
                .get(i)
                .ok_or_else(|| anyhow::anyhow!("Missing value for --netns"))?;
            netns = Some(v.clone());
        } else if let Some(v) = arg.strip_prefix("--bunker-bus=") {
            bunker_bus = Some(v.to_string());
        } else if arg == "--bunker-bus" {
            i += 1;
            let v = args
                .get(i)
                .ok_or_else(|| anyhow::anyhow!("Missing value for --bunker-bus"))?;
            bunker_bus = Some(v.clone());
        } else if let Some(v) = arg.strip_prefix("--host-bus=") {
            host_bus = Some(v.to_string());
        } else if arg == "--host-bus" {
            i += 1;
            let v = args
                .get(i)
                .ok_or_else(|| anyhow::anyhow!("Missing value for --host-bus"))?;
            host_bus = Some(v.clone());
        } else if arg == "--daemonize" {
            daemonize = true;
        } else {
            bail!(
                "Unknown argument '{}' for 'bunker sni-dbus-bridge'. Usage: bunker sni-dbus-bridge --netns <ns> --bunker-bus <path> --host-bus <path> [--daemonize]",
                arg
            );
        }
        i += 1;
    }

    let netns = netns.ok_or_else(|| anyhow::anyhow!("Missing required --netns <ns>"))?;
    validate_netns_name(&netns)?;
    let bunker_bus =
        bunker_bus.ok_or_else(|| anyhow::anyhow!("Missing required --bunker-bus <path>"))?;
    let host_bus = host_bus.ok_or_else(|| anyhow::anyhow!("Missing required --host-bus <path>"))?;
    ensure!(!bunker_bus.is_empty(), "--bunker-bus must not be empty");
    ensure!(!host_bus.is_empty(), "--host-bus must not be empty");

    Ok(SniBridgeConfig {
        netns,
        bunker_bus,
        host_bus,
        daemonize,
    })
}

struct FlockGuard {
    file: File,
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_path_for_bunker_bus(bunker_bus: &str) -> PathBuf {
    let trimmed = bunker_bus.trim_start_matches(['@', '\0']);
    let sanitized = if bunker_bus.starts_with('@') || bunker_bus.starts_with('\0') {
        format!("/tmp/bunker-sni-{}.sni.lock", trimmed.replace('/', "_"))
    } else {
        format!("{bunker_bus}.sni.lock")
    };
    PathBuf::from(sanitized)
}

fn acquire_sni_lock(bunker_bus: &str) -> Result<FlockGuard> {
    let path = lock_path_for_bunker_bus(bunker_bus);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create lock directory {}", parent.display()))?;
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("failed to open SNI lock file {}", path.display()))?;

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            bail!("SNI bridge lock already held at {}", path.display());
        }
        return Err(err).with_context(|| format!("flock failed on {}", path.display()));
    }
    Ok(FlockGuard { file })
}

/// Returns `true` if another SNI bridge process currently holds the exclusive lock for
/// `bunker_sock`, or if the lock path is a symlink (fail-closed against symlink attacks).
pub fn is_sni_bridge_locked(bunker_sock: &Path) -> bool {
    let path = lock_path_for_bunker_bus(&bunker_sock.to_string_lossy());
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return true;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    else {
        return false;
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        let err = io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
    }
}

fn daemonize_and_run(config: &SniBridgeConfig) -> Result<()> {
    let mut fds = [0 as RawFd; 2];
    let pipe_rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if pipe_rc != 0 {
        return Err(io::Error::last_os_error()).context("pipe2(O_CLOEXEC) failed");
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error()).context("fork() failed");
    }

    if pid > 0 {
        drop(write_fd);
        let mut pfd = libc::pollfd {
            fd: read_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, DAEMONIZE_READY_TIMEOUT_MS) };
        let mut ready = 0u8;
        let ok = if poll_rc > 0 {
            let n = unsafe {
                libc::read(
                    read_fd.as_raw_fd(),
                    (&mut ready as *mut u8).cast::<libc::c_void>(),
                    1,
                )
            };
            n == 1 && ready == DAEMONIZE_READY_BYTE
        } else {
            false
        };
        drop(read_fd);
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Child process: detach session, enforce PR_SET_NO_NEW_PRIVS, redirect stdio to /dev/null.
    drop(read_fd);
    let _ = unsafe { libc::setsid() };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        drop(write_fd);
        std::process::exit(1);
    }
    if let Ok(devnull) = OpenOptions::new().read(true).write(true).open("/dev/null") {
        let null_fd = devnull.as_raw_fd();
        unsafe {
            libc::dup2(null_fd, libc::STDIN_FILENO);
            libc::dup2(null_fd, libc::STDOUT_FILENO);
            libc::dup2(null_fd, libc::STDERR_FILENO);
        }
    }

    let ok = run_sni_dbus_bridge_inner(config, Some(write_fd)).is_ok();
    std::process::exit(if ok { 0 } else { 1 });
}

fn connect_dbus_socket(address: &str) -> Result<UnixStream> {
    let stream = if let Some(name) = address.strip_prefix('@') {
        let addr = SocketAddr::from_abstract_name(name.as_bytes())
            .with_context(|| format!("invalid abstract socket name '{address}'"))?;
        UnixStream::connect_addr(&addr)
    } else if let Some(name) = address.strip_prefix('\0') {
        let addr = SocketAddr::from_abstract_name(name.as_bytes())
            .context("invalid NUL-prefixed abstract socket name")?;
        UnixStream::connect_addr(&addr)
    } else {
        UnixStream::connect(Path::new(address))
    }
    .with_context(|| format!("failed to connect to D-Bus socket '{address}'"))?;

    Ok(stream)
}

fn hex_encode_ascii(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn send_all_no_fds(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        let rc = unsafe {
            libc::send(
                fd,
                data[written..].as_ptr().cast::<libc::c_void>(),
                data.len() - written,
                libc::MSG_NOSIGNAL,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to D-Bus socket",
            ));
        }
        written += rc as usize;
    }
    Ok(())
}

/// Reads bytes from a Unix socket and immediately closes/rejects any `SCM_RIGHTS` file descriptors.
fn recv_no_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; CMSG_FD_BUF_BYTES];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_buf.len();

    let n = loop {
        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break rc as usize;
    };

    let mut rejected_fd = false;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        unsafe {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let header_len = libc::CMSG_LEN(0) as usize;
                let data_len = (*cmsg).cmsg_len.saturating_sub(header_len);
                let fd_count = data_len / std::mem::size_of::<RawFd>();
                for idx in 0..fd_count {
                    let mut received_fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                        (&mut received_fd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    if received_fd >= 0 {
                        libc::close(received_fd);
                        rejected_fd = true;
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if rejected_fd {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SCM_RIGHTS file descriptors are forbidden on SNI bridge",
        ));
    }

    Ok(n)
}

fn read_sasl_line(fd: RawFd) -> Result<Vec<u8>> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = recv_no_fds(fd, &mut byte).context("failed to read SASL response")?;
        if n == 0 {
            bail!("unexpected EOF during SASL handshake");
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(line);
        }
        ensure!(
            line.len() <= MAX_SASL_LINE_BYTES,
            "SASL line exceeded {MAX_SASL_LINE_BYTES} bytes"
        );
    }
}

/// Performs D-Bus client SASL `EXTERNAL` authentication WITHOUT `NEGOTIATE_UNIX_FD`.
fn sasl_client_external_no_fd(stream: &UnixStream) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let fd = stream.as_raw_fd();
    let uid = unsafe { libc::geteuid() };
    let uid_hex = hex_encode_ascii(uid.to_string().as_bytes());
    let auth_cmd = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
    send_all_no_fds(fd, auth_cmd.as_bytes()).context("failed to send SASL AUTH EXTERNAL")?;

    let resp = read_sasl_line(fd)?;
    if !resp.starts_with(b"OK ") {
        let text = String::from_utf8_lossy(&resp);
        bail!("SASL AUTH EXTERNAL rejected: {}", text.trim());
    }

    // Intentionally do NOT send NEGOTIATE_UNIX_FD.
    send_all_no_fds(fd, b"BEGIN\r\n").context("failed to send SASL BEGIN")?;
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(())
}

struct FrameReader {
    buf: VecDeque<u8>,
    tmp: Vec<u8>,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(READ_CHUNK_BYTES),
            tmp: vec![0u8; READ_CHUNK_BYTES],
        }
    }

    fn read_frame(&mut self, fd: RawFd) -> Result<Option<Vec<u8>>> {
        loop {
            if self.buf.len() >= 16 {
                let mut hdr = [0u8; 16];
                for (i, slot) in hdr.iter_mut().enumerate() {
                    *slot = self.buf[i];
                }
                let sizes = parse_frame_sizes(&hdr)?;
                ensure!(
                    sizes.total_len <= MAX_DBUS_MSG_BYTES,
                    "D-Bus frame exceeds MAX_DBUS_MSG_BYTES"
                );
                if self.buf.len() >= sizes.total_len {
                    let frame: Vec<u8> = self.buf.drain(..sizes.total_len).collect();
                    return Ok(Some(frame));
                }
            }

            let n = recv_no_fds(fd, &mut self.tmp)?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                bail!(
                    "unexpected EOF mid D-Bus frame ({} bytes buffered)",
                    self.buf.len()
                );
            }
            self.buf.extend(&self.tmp[..n]);
        }
    }
}

struct InternalReply {
    msg_type: u8,
    frame: Vec<u8>,
    header: DbusMessageHeader,
}

struct PendingHostCall {
    item_id: u64,
    host_serial: u32,
    host_sender: Option<String>,
}

struct ExportedItem {
    id: u64,
    owner_unique: String,
    app_bus_name: String,
    app_path: String,
    host_writer: Mutex<OwnedFd>,
    host_serial: AtomicU32,
    closed: AtomicBool,
}

impl ExportedItem {
    fn next_host_serial(&self) -> u32 {
        let s = self.host_serial.fetch_add(1, Ordering::Relaxed);
        if s == 0 {
            self.host_serial.fetch_add(1, Ordering::Relaxed)
        } else {
            s
        }
    }

    fn send_to_host(&self, frame: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            bail!("host connection for SNI item {} is closed", self.id);
        }
        let guard = self
            .host_writer
            .lock()
            .map_err(|_| anyhow::anyhow!("host_writer mutex poisoned"))?;
        send_all_no_fds(guard.as_raw_fd(), frame).context("failed writing frame to host_bus")
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(guard) = self.host_writer.lock() {
            unsafe {
                libc::shutdown(guard.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
    }
}

#[derive(Default)]
struct InnerState {
    items: HashMap<u64, Arc<ExportedItem>>,
    pending_internal: HashMap<u32, mpsc::Sender<InternalReply>>,
    pending_host_calls: HashMap<u32, PendingHostCall>,
}

struct BridgeState {
    host_bus: String,
    bunker_writer: Mutex<OwnedFd>,
    bunker_serial: AtomicU32,
    next_item_id: AtomicU64,
    export_seq: AtomicU64,
    inner: Mutex<InnerState>,
}

impl BridgeState {
    fn new(host_bus: String, bunker_writer: OwnedFd) -> Self {
        Self {
            host_bus,
            bunker_writer: Mutex::new(bunker_writer),
            bunker_serial: AtomicU32::new(1),
            next_item_id: AtomicU64::new(1),
            export_seq: AtomicU64::new(1),
            inner: Mutex::new(InnerState::default()),
        }
    }

    fn next_bunker_serial(&self) -> u32 {
        let s = self.bunker_serial.fetch_add(1, Ordering::Relaxed);
        if s == 0 {
            self.bunker_serial.fetch_add(1, Ordering::Relaxed)
        } else {
            s
        }
    }

    fn send_to_bunker(&self, frame: &[u8]) -> Result<()> {
        let guard = self
            .bunker_writer
            .lock()
            .map_err(|_| anyhow::anyhow!("bunker_writer mutex poisoned"))?;
        send_all_no_fds(guard.as_raw_fd(), frame).context("failed writing frame to bunker_bus")
    }

    fn call_bunker_internal(
        &self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: Option<&str>,
        body: &[u8],
    ) -> Result<InternalReply> {
        let serial = self.next_bunker_serial();
        let (tx, rx) = mpsc::channel();
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("bridge inner mutex poisoned"))?;
            inner.pending_internal.insert(serial, tx);
        }
        let msg = build_method_call_le(
            serial,
            destination,
            path,
            interface,
            member,
            signature,
            body,
        )?;
        if let Err(err) = self.send_to_bunker(&msg) {
            if let Ok(mut inner) = self.inner.lock() {
                inner.pending_internal.remove(&serial);
            }
            return Err(err);
        }
        match rx.recv_timeout(INTERNAL_CALL_TIMEOUT) {
            Ok(reply) => Ok(reply),
            Err(err) => {
                if let Ok(mut inner) = self.inner.lock() {
                    inner.pending_internal.remove(&serial);
                }
                Err(anyhow::anyhow!(
                    "timeout waiting for {interface}.{member} reply on bunker_bus: {err}"
                ))
            }
        }
    }

    fn remove_items_for_owner(&self, name: &str, old_owner: &str) {
        let removed: Vec<Arc<ExportedItem>> = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            let ids_to_remove: Vec<u64> = inner
                .items
                .iter()
                .filter(|(_, item)| {
                    item.owner_unique == name
                        || item.app_bus_name == name
                        || (!old_owner.is_empty() && item.owner_unique == old_owner)
                })
                .map(|(id, _)| *id)
                .collect();
            let mut removed = Vec::with_capacity(ids_to_remove.len());
            for id in ids_to_remove {
                if let Some(item) = inner.items.remove(&id) {
                    removed.push(item);
                }
                inner.pending_host_calls.retain(|_, p| p.item_id != id);
            }
            removed
        };
        for item in removed {
            item.shutdown();
        }
    }

    fn shutdown_all_items(&self) {
        let items: Vec<Arc<ExportedItem>> = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            inner.pending_host_calls.clear();
            inner.pending_internal.clear();
            inner.items.drain().map(|(_, v)| v).collect()
        };
        for item in items {
            item.shutdown();
        }
    }
}

fn clone_owned_fd(fd: RawFd) -> Result<OwnedFd> {
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(io::Error::last_os_error()).context("F_DUPFD_CLOEXEC failed");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn send_error_to_bunker(
    state: &BridgeState,
    reply_serial: u32,
    dest: Option<&str>,
    err: &str,
    msg: &str,
) {
    let serial = state.next_bunker_serial();
    if let Ok(frame) = build_dbus_error_reply(serial, reply_serial, dest, err, msg) {
        let _ = state.send_to_bunker(&frame);
    }
}

fn send_error_to_item_host(
    item: &ExportedItem,
    reply_serial: u32,
    dest: Option<&str>,
    err: &str,
    msg: &str,
) {
    let serial = item.next_host_serial();
    if let Ok(frame) = build_dbus_error_reply(serial, reply_serial, dest, err, msg) {
        let _ = item.send_to_host(&frame);
    }
}

/// Runs the Wayland SNI D-Bus bridge until the bunker session bus closes.
///
/// # Errors
///
/// Returns an error if the lock is already held, connection/SASL fails, or claiming
/// the watcher names on the bunker bus fails.
pub fn run_sni_dbus_bridge(config: &SniBridgeConfig) -> Result<()> {
    run_sni_dbus_bridge_inner(config, None)
}

fn run_sni_dbus_bridge_inner(
    config: &SniBridgeConfig,
    ready_pipe_write: Option<OwnedFd>,
) -> Result<()> {
    validate_netns_name(&config.netns)?;
    let _lock = acquire_sni_lock(&config.bunker_bus)?;

    let bunker_stream = connect_dbus_socket(&config.bunker_bus)?;
    sasl_client_external_no_fd(&bunker_stream)?;
    let bunker_reader_fd = clone_owned_fd(bunker_stream.as_raw_fd())?;
    let bunker_writer_fd = OwnedFd::from(bunker_stream);

    let state = Arc::new(BridgeState::new(config.host_bus.clone(), bunker_writer_fd));

    let reader_state = Arc::clone(&state);
    let reader_handle = thread::Builder::new()
        .name("sni-bunker-reader".to_string())
        .spawn(move || bunker_reader_loop(reader_state, bunker_reader_fd))
        .context("failed to spawn sni-bunker-reader thread")?;

    // 1. Hello on bunker_bus
    let hello = state.call_bunker_internal(
        DBUS_SERVICE_NAME,
        DBUS_OBJECT_PATH,
        DBUS_SERVICE_NAME,
        "Hello",
        None,
        &[],
    )?;
    if hello.msg_type != MSG_TYPE_METHOD_RETURN {
        bail!("bunker_bus Hello failed");
    }

    // 2. Claim org.kde.StatusNotifierWatcher and org.freedesktop.StatusNotifierWatcher
    for watcher_name in [IFACE_KDE_SNI_WATCHER, IFACE_FDO_SNI_WATCHER] {
        let body = encode_request_name_body_le(watcher_name, DBUS_REQUEST_NAME_FLAG_DO_NOT_QUEUE);
        let reply = state.call_bunker_internal(
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_SERVICE_NAME,
            "RequestName",
            Some("su"),
            &body,
        )?;
        if reply.msg_type != MSG_TYPE_METHOD_RETURN {
            bail!("RequestName({watcher_name}) failed on bunker_bus");
        }
        let code = parse_single_u32_body(&reply.frame, &reply.header)
            .ok_or_else(|| anyhow::anyhow!("malformed RequestName reply for {watcher_name}"))?;
        ensure!(
            code == DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER
                || code == DBUS_REQUEST_NAME_REPLY_ALREADY_OWNER,
            "could not acquire {watcher_name} on bunker_bus (reply code {code})"
        );
    }

    // 3. Subscribe to NameOwnerChanged and SNI/DBusMenu/PropertiesChanged broadcast signals.
    for rule in SNI_MATCH_RULES {
        let match_body = encode_single_string_body_le(rule);
        let _ = state.call_bunker_internal(
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_SERVICE_NAME,
            "AddMatch",
            Some("s"),
            &match_body,
        );
    }

    // 4. Signal daemonize parent that the bridge is ready.
    if let Some(write_fd) = ready_pipe_write {
        let ready = [DAEMONIZE_READY_BYTE];
        let _ = unsafe {
            libc::write(
                write_fd.as_raw_fd(),
                ready.as_ptr().cast::<libc::c_void>(),
                1,
            )
        };
        drop(write_fd);
    }

    let res = reader_handle
        .join()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("sni-bunker-reader thread panicked")));
    state.shutdown_all_items();
    res
}

fn bunker_reader_loop(state: Arc<BridgeState>, reader_fd: OwnedFd) -> Result<()> {
    let mut reader = FrameReader::new();
    while let Some(frame) = reader.read_frame(reader_fd.as_raw_fd())? {
        let header = match parse_message_header(&frame) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if header.unix_fds.unwrap_or(0) > 0 {
            if header.frame.msg_type == MSG_TYPE_METHOD_CALL {
                send_error_to_bunker(
                    &state,
                    header.frame.serial,
                    header.sender.as_deref(),
                    DBUS_ERROR_ACCESS_DENIED,
                    "Unix file descriptors are not allowed on the SNI bridge",
                );
            }
            continue;
        }

        match header.frame.msg_type {
            MSG_TYPE_METHOD_RETURN | MSG_TYPE_ERROR => {
                handle_bunker_reply(&state, &frame, &header);
            }
            MSG_TYPE_METHOD_CALL => {
                handle_bunker_method_call(&state, frame, header);
            }
            MSG_TYPE_SIGNAL => {
                handle_bunker_signal(&state, &frame, &header);
            }
            _ => {}
        }
    }
    Ok(())
}

fn handle_bunker_reply(state: &BridgeState, frame: &[u8], header: &DbusMessageHeader) {
    let Some(reply_serial) = header.reply_serial else {
        return;
    };

    // Check internal bridge calls first.
    let internal_tx = {
        state
            .inner
            .lock()
            .ok()
            .and_then(|mut inner| inner.pending_internal.remove(&reply_serial))
    };
    if let Some(tx) = internal_tx {
        let _ = tx.send(InternalReply {
            msg_type: header.frame.msg_type,
            frame: frame.to_vec(),
            header: header.clone(),
        });
        return;
    }

    // Otherwise route reply back to the originating host_bus connection.
    let route = state.inner.lock().ok().and_then(|mut inner| {
        let pending = inner.pending_host_calls.remove(&reply_serial)?;
        let item = inner.items.get(&pending.item_id).cloned()?;
        Some((item, pending))
    });

    if let Some((item, pending)) = route {
        let new_serial = item.next_host_serial();
        if let Ok(rewritten) = rewrite_dbus_frame_header(
            frame,
            header,
            DbusHeaderRewrite {
                serial: new_serial,
                path: None,
                reply_serial: Some(pending.host_serial),
                destination: pending.host_sender.as_deref(),
            },
        ) {
            let _ = item.send_to_host(&rewritten);
        }
    }
}

fn handle_bunker_method_call(state: &Arc<BridgeState>, frame: Vec<u8>, header: DbusMessageHeader) {
    let serial = header.frame.serial;
    let sender = header.sender.as_deref();
    let iface = header.interface.as_deref().unwrap_or("");
    let member = header.member.as_deref().unwrap_or("");

    if header.path.as_deref() != Some(SNI_WATCHER_PATH) {
        send_error_to_bunker(
            state,
            serial,
            sender,
            DBUS_ERROR_UNKNOWN_METHOD,
            "Unknown object path on SNI watcher",
        );
        return;
    }

    match (iface, member) {
        (IFACE_DBUS_PEER, "Ping") => {
            if let Ok(reply) =
                build_empty_method_return(state.next_bunker_serial(), serial, sender, None)
            {
                let _ = state.send_to_bunker(&reply);
            }
        }
        (IFACE_DBUS_INTROSPECTABLE, "Introspect") => {
            if let Ok(reply) =
                build_sni_watcher_introspect_reply(state.next_bunker_serial(), serial, sender)
            {
                let _ = state.send_to_bunker(&reply);
            }
        }
        (IFACE_DBUS_PROPERTIES, "Get") => {
            let Some((target_iface, prop)) = parse_properties_get_body(&frame, &header) else {
                send_error_to_bunker(
                    state,
                    serial,
                    sender,
                    DBUS_ERROR_INVALID_ARGS,
                    "Expected (ss) for Properties.Get",
                );
                return;
            };
            if target_iface != IFACE_KDE_SNI_WATCHER && target_iface != IFACE_FDO_SNI_WATCHER {
                send_error_to_bunker(
                    state,
                    serial,
                    sender,
                    DBUS_ERROR_UNKNOWN_PROPERTY,
                    "Unknown StatusNotifierWatcher interface",
                );
                return;
            }
            match build_sni_watcher_property_get_reply(
                state.next_bunker_serial(),
                serial,
                sender,
                &prop,
            ) {
                Ok(Some(reply)) => {
                    let _ = state.send_to_bunker(&reply);
                }
                Ok(None) => send_error_to_bunker(
                    state,
                    serial,
                    sender,
                    DBUS_ERROR_UNKNOWN_PROPERTY,
                    "Unknown StatusNotifierWatcher property",
                ),
                Err(err) => {
                    send_error_to_bunker(state, serial, sender, DBUS_ERROR_FAILED, &err.to_string())
                }
            }
        }
        (IFACE_DBUS_PROPERTIES, "GetAll") => {
            let target_iface = parse_single_string_body(&frame, &header).unwrap_or_default();
            if target_iface != IFACE_KDE_SNI_WATCHER && target_iface != IFACE_FDO_SNI_WATCHER {
                send_error_to_bunker(
                    state,
                    serial,
                    sender,
                    DBUS_ERROR_UNKNOWN_PROPERTY,
                    "Unknown StatusNotifierWatcher interface",
                );
                return;
            }
            if let Ok(reply) =
                build_sni_watcher_get_all_reply(state.next_bunker_serial(), serial, sender)
            {
                let _ = state.send_to_bunker(&reply);
            }
        }
        (IFACE_KDE_SNI_WATCHER | IFACE_FDO_SNI_WATCHER, "RegisterStatusNotifierHost") => {
            send_error_to_bunker(
                state,
                serial,
                sender,
                DBUS_ERROR_ACCESS_DENIED,
                "RegisterStatusNotifierHost is forbidden inside bunker",
            );
        }
        (IFACE_KDE_SNI_WATCHER | IFACE_FDO_SNI_WATCHER, "RegisterStatusNotifierItem") => {
            let worker_state = Arc::clone(state);
            let _ = thread::Builder::new()
                .name("sni-register-worker".to_string())
                .spawn(move || handle_register_item(&worker_state, &frame, &header));
        }
        _ => {
            send_error_to_bunker(
                state,
                serial,
                sender,
                DBUS_ERROR_ACCESS_DENIED,
                "Method not permitted on SNI watcher",
            );
        }
    }
}

fn query_bunker_connection_pid(state: &BridgeState, bus_name: &str) -> Option<u32> {
    let reply = state
        .call_bunker_internal(
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_SERVICE_NAME,
            "GetConnectionUnixProcessID",
            Some("s"),
            &encode_single_string_body_le(bus_name),
        )
        .ok()?;
    if reply.msg_type != MSG_TYPE_METHOD_RETURN {
        return None;
    }
    parse_single_u32_body(&reply.frame, &reply.header).filter(|pid| *pid > 0)
}

fn caller_owns_or_shares_pid(state: &BridgeState, sender: &str, actual_owner: &str) -> bool {
    if actual_owner == sender {
        return true;
    }
    match (
        query_bunker_connection_pid(state, sender),
        query_bunker_connection_pid(state, actual_owner),
    ) {
        (Some(sender_pid), Some(owner_pid)) => sender_pid == owner_pid,
        _ => false,
    }
}

fn handle_register_item(state: &Arc<BridgeState>, frame: &[u8], header: &DbusMessageHeader) {
    let reply_serial = header.frame.serial;
    let Some(sender) = header.sender.as_deref() else {
        return;
    };
    let Some(service) = parse_single_string_body(frame, header) else {
        send_error_to_bunker(
            state,
            reply_serial,
            Some(sender),
            DBUS_ERROR_INVALID_ARGS,
            "Expected single string argument for RegisterStatusNotifierItem",
        );
        return;
    };
    if service.is_empty() {
        send_error_to_bunker(
            state,
            reply_serial,
            Some(sender),
            DBUS_ERROR_INVALID_ARGS,
            "StatusNotifierItem service must not be empty",
        );
        return;
    }

    let (app_bus_name, app_path) = if service.starts_with('/') {
        (sender.to_string(), service.clone())
    } else {
        (service.clone(), SNI_ITEM_PATH.to_string())
    };

    // Verify the caller actually owns `app_bus_name` on bunker_bus.
    let owner_reply = match state.call_bunker_internal(
        DBUS_SERVICE_NAME,
        DBUS_OBJECT_PATH,
        DBUS_SERVICE_NAME,
        "GetNameOwner",
        Some("s"),
        &encode_single_string_body_le(&app_bus_name),
    ) {
        Ok(r) => r,
        Err(err) => {
            send_error_to_bunker(
                state,
                reply_serial,
                Some(sender),
                DBUS_ERROR_ACCESS_DENIED,
                &format!("GetNameOwner failed: {err}"),
            );
            return;
        }
    };
    if owner_reply.msg_type != MSG_TYPE_METHOD_RETURN {
        send_error_to_bunker(
            state,
            reply_serial,
            Some(sender),
            DBUS_ERROR_ACCESS_DENIED,
            "Could not verify ownership of StatusNotifierItem bus name",
        );
        return;
    }
    let Some(actual_owner) = parse_single_string_body(&owner_reply.frame, &owner_reply.header)
    else {
        send_error_to_bunker(
            state,
            reply_serial,
            Some(sender),
            DBUS_ERROR_ACCESS_DENIED,
            "Malformed GetNameOwner reply",
        );
        return;
    };
    if !caller_owns_or_shares_pid(state, sender, &actual_owner) {
        send_error_to_bunker(
            state,
            reply_serial,
            Some(sender),
            DBUS_ERROR_ACCESS_DENIED,
            "Caller does not own the requested StatusNotifierItem bus name",
        );
        return;
    }

    // Idempotent per (owner_unique, app_path) + enforce total (32) and per-client (8) limits.
    {
        let Ok(inner) = state.inner.lock() else {
            return;
        };
        let already_registered = inner.items.values().any(|i| {
            i.owner_unique == actual_owner
                && i.app_path == app_path
                && !i.closed.load(Ordering::Acquire)
        });
        if already_registered {
            drop(inner);
            if let Ok(reply) = build_empty_method_return(
                state.next_bunker_serial(),
                reply_serial,
                Some(sender),
                None,
            ) {
                let _ = state.send_to_bunker(&reply);
            }
            return;
        }
        if inner.items.len() >= MAX_SNI_ITEMS_TOTAL {
            send_error_to_bunker(
                state,
                reply_serial,
                Some(sender),
                DBUS_ERROR_LIMITS_EXCEEDED,
                "Maximum total StatusNotifierItem registrations reached",
            );
            return;
        }
        let per_client = inner
            .items
            .values()
            .filter(|i| i.owner_unique == actual_owner)
            .count();
        if per_client >= MAX_SNI_ITEMS_PER_CLIENT {
            send_error_to_bunker(
                state,
                reply_serial,
                Some(sender),
                DBUS_ERROR_LIMITS_EXCEEDED,
                "Maximum per-client StatusNotifierItem registrations reached",
            );
            return;
        }
    }

    match export_item_to_host(state, actual_owner, app_bus_name, app_path) {
        Ok(()) => {
            if let Ok(reply) = build_empty_method_return(
                state.next_bunker_serial(),
                reply_serial,
                Some(sender),
                None,
            ) {
                let _ = state.send_to_bunker(&reply);
            }
        }
        Err(err) => {
            send_error_to_bunker(
                state,
                reply_serial,
                Some(sender),
                DBUS_ERROR_FAILED,
                &format!("Failed to export StatusNotifierItem to host: {err}"),
            );
        }
    }
}

fn export_item_to_host(
    state: &Arc<BridgeState>,
    owner_unique: String,
    app_bus_name: String,
    app_path: String,
) -> Result<()> {
    let host_stream = connect_dbus_socket(&state.host_bus)?;
    sasl_client_external_no_fd(&host_stream)?;
    let host_reader_fd = clone_owned_fd(host_stream.as_raw_fd())?;
    let host_writer_fd = OwnedFd::from(host_stream);

    let seq = state.export_seq.fetch_add(1, Ordering::Relaxed);
    let exported_name = format!("org.kde.StatusNotifierItem-{}-{seq}", std::process::id());
    let mut reader = FrameReader::new();
    let mut next_serial = 1u32;

    // Hello on host_bus
    let hello = build_method_call_le(
        next_serial,
        DBUS_SERVICE_NAME,
        DBUS_OBJECT_PATH,
        DBUS_SERVICE_NAME,
        "Hello",
        None,
        &[],
    )?;
    next_serial += 1;
    send_all_no_fds(host_writer_fd.as_raw_fd(), &hello)?;
    let hello_reply = read_expected_reply(&mut reader, host_reader_fd.as_raw_fd(), 1)?;
    if hello_reply.frame.msg_type != MSG_TYPE_METHOD_RETURN {
        bail!("host_bus Hello rejected");
    }

    // RequestName on host_bus
    let req_serial = next_serial;
    next_serial += 1;
    let req_body = encode_request_name_body_le(&exported_name, DBUS_REQUEST_NAME_FLAG_DO_NOT_QUEUE);
    let req = build_method_call_le(
        req_serial,
        DBUS_SERVICE_NAME,
        DBUS_OBJECT_PATH,
        DBUS_SERVICE_NAME,
        "RequestName",
        Some("su"),
        &req_body,
    )?;
    send_all_no_fds(host_writer_fd.as_raw_fd(), &req)?;
    let req_reply = read_expected_reply(&mut reader, host_reader_fd.as_raw_fd(), req_serial)?;
    if req_reply.frame.msg_type != MSG_TYPE_METHOD_RETURN {
        bail!("host_bus RequestName({exported_name}) rejected");
    }

    // Register on host StatusNotifierWatcher (KDE first, fallback to freedesktop).
    let mut registered = false;
    let mut last_err = String::new();
    for watcher_iface in [IFACE_KDE_SNI_WATCHER, IFACE_FDO_SNI_WATCHER] {
        let call_serial = next_serial;
        next_serial += 1;
        let reg_body = encode_single_string_body_le(&exported_name);
        let reg_call = build_method_call_le(
            call_serial,
            watcher_iface,
            SNI_WATCHER_PATH,
            watcher_iface,
            "RegisterStatusNotifierItem",
            Some("s"),
            &reg_body,
        )?;
        send_all_no_fds(host_writer_fd.as_raw_fd(), &reg_call)?;
        let reg_reply = read_expected_reply(&mut reader, host_reader_fd.as_raw_fd(), call_serial)?;
        if reg_reply.frame.msg_type == MSG_TYPE_METHOD_RETURN {
            registered = true;
            break;
        }
        last_err = reg_reply
            .error_name
            .unwrap_or_else(|| "unknown error".to_string());
    }
    ensure!(
        registered,
        "host StatusNotifierWatcher rejected registration: {last_err}"
    );

    let item_id = state.next_item_id.fetch_add(1, Ordering::Relaxed);
    let item = Arc::new(ExportedItem {
        id: item_id,
        owner_unique: owner_unique.clone(),
        app_bus_name: app_bus_name.clone(),
        app_path,
        host_writer: Mutex::new(host_writer_fd),
        host_serial: AtomicU32::new(next_serial),
        closed: AtomicBool::new(false),
    });

    {
        let mut inner = state
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("bridge inner mutex poisoned"))?;
        inner.items.insert(item_id, Arc::clone(&item));
    }

    // Re-check ownership after insertion to close the registration race if the owner exited.
    let still_owned = state
        .call_bunker_internal(
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_SERVICE_NAME,
            "GetNameOwner",
            Some("s"),
            &encode_single_string_body_le(&app_bus_name),
        )
        .ok()
        .filter(|r| r.msg_type == MSG_TYPE_METHOD_RETURN)
        .and_then(|r| parse_single_string_body(&r.frame, &r.header))
        .is_some_and(|owner| owner == owner_unique);
    if !still_owned {
        item.shutdown();
        if let Ok(mut inner) = state.inner.lock() {
            inner.items.remove(&item_id);
            inner.pending_host_calls.retain(|_, p| p.item_id != item_id);
        }
        bail!("StatusNotifierItem owner exited during registration");
    }

    let host_state = Arc::clone(state);
    let host_item = Arc::clone(&item);
    thread::Builder::new()
        .name(format!("sni-host-item-{item_id}"))
        .spawn(move || host_item_reader_loop(host_state, host_item, reader, host_reader_fd))
        .context("failed to spawn sni-host-item reader thread")?;

    Ok(())
}

fn read_expected_reply(
    reader: &mut FrameReader,
    fd: RawFd,
    expected_serial: u32,
) -> Result<DbusMessageHeader> {
    loop {
        let Some(frame) = reader.read_frame(fd)? else {
            bail!("unexpected EOF waiting for host_bus reply to serial {expected_serial}");
        };
        let hdr = parse_message_header(&frame)?;
        if (hdr.frame.msg_type == MSG_TYPE_METHOD_RETURN || hdr.frame.msg_type == MSG_TYPE_ERROR)
            && hdr.reply_serial == Some(expected_serial)
        {
            return Ok(hdr);
        }
    }
}

fn host_item_reader_loop(
    state: Arc<BridgeState>,
    item: Arc<ExportedItem>,
    mut reader: FrameReader,
    reader_fd: OwnedFd,
) {
    while !item.closed.load(Ordering::Acquire) {
        let frame = match reader.read_frame(reader_fd.as_raw_fd()) {
            Ok(Some(f)) => f,
            _ => break,
        };
        let header = match parse_message_header(&frame) {
            Ok(h) => h,
            Err(_) => continue,
        };
        if header.frame.msg_type != MSG_TYPE_METHOD_CALL {
            continue;
        }

        match classify_sni_host_to_bunker_call(&frame, &header) {
            SniHostToBunkerDecision::ReplyPing => {
                if let Ok(reply) = build_empty_method_return(
                    item.next_host_serial(),
                    header.frame.serial,
                    header.sender.as_deref(),
                    None,
                ) {
                    let _ = item.send_to_host(&reply);
                }
            }
            SniHostToBunkerDecision::DenyAccess => {
                send_error_to_item_host(
                    &item,
                    header.frame.serial,
                    header.sender.as_deref(),
                    DBUS_ERROR_ACCESS_DENIED,
                    "Method or interface not allowed on SNI bridge",
                );
            }
            SniHostToBunkerDecision::Allow => {
                let bunker_serial = state.next_bunker_serial();
                let mapped_path = if header.path.as_deref() == Some(SNI_ITEM_PATH) {
                    Some(item.app_path.as_str())
                } else {
                    None
                };
                let rewritten = match rewrite_dbus_frame_header(
                    &frame,
                    &header,
                    DbusHeaderRewrite {
                        serial: bunker_serial,
                        path: mapped_path,
                        reply_serial: None,
                        destination: Some(item.owner_unique.as_str()),
                    },
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        send_error_to_item_host(
                            &item,
                            header.frame.serial,
                            header.sender.as_deref(),
                            DBUS_ERROR_FAILED,
                            &err.to_string(),
                        );
                        continue;
                    }
                };

                {
                    let Ok(mut inner) = state.inner.lock() else {
                        break;
                    };
                    inner.pending_host_calls.insert(
                        bunker_serial,
                        PendingHostCall {
                            item_id: item.id,
                            host_serial: header.frame.serial,
                            host_sender: header.sender.clone(),
                        },
                    );
                }
                if state.send_to_bunker(&rewritten).is_err() {
                    if let Ok(mut inner) = state.inner.lock() {
                        inner.pending_host_calls.remove(&bunker_serial);
                    }
                    break;
                }
            }
        }
    }

    item.shutdown();
    if let Ok(mut inner) = state.inner.lock() {
        inner.items.remove(&item.id);
        inner.pending_host_calls.retain(|_, p| p.item_id != item.id);
    }
}

fn handle_bunker_signal(state: &BridgeState, frame: &[u8], header: &DbusMessageHeader) {
    // Handle NameOwnerChanged cleanup.
    if header.interface.as_deref() == Some(DBUS_SERVICE_NAME)
        && header.member.as_deref() == Some("NameOwnerChanged")
    {
        if let Some((name, old_owner, new_owner)) = parse_name_owner_changed_body(frame, header) {
            if new_owner.is_empty() {
                state.remove_items_for_owner(&name, &old_owner);
            }
        }
        return;
    }

    if !is_allowed_sni_bunker_to_host_signal(frame, header) {
        return;
    }
    let Some(sender) = header.sender.as_deref() else {
        return;
    };
    let iface = header.interface.as_deref().unwrap_or("");
    let sig_path = header.path.as_deref().unwrap_or("");

    let targets: Vec<Arc<ExportedItem>> = {
        let Ok(inner) = state.inner.lock() else {
            return;
        };
        inner
            .items
            .values()
            .filter(|item| {
                if item.owner_unique != sender {
                    return false;
                }
                match iface {
                    IFACE_KDE_SNI_ITEM | IFACE_FDO_SNI_ITEM => sig_path == item.app_path,
                    IFACE_DBUSMENU => true,
                    IFACE_DBUS_PROPERTIES => true,
                    _ => false,
                }
            })
            .cloned()
            .collect()
    };

    for item in targets {
        let mapped_path = if matches!(iface, IFACE_KDE_SNI_ITEM | IFACE_FDO_SNI_ITEM)
            && sig_path == item.app_path
        {
            Some(SNI_ITEM_PATH)
        } else {
            None
        };
        let new_serial = item.next_host_serial();
        if let Ok(rewritten) = rewrite_dbus_frame_header(
            frame,
            header,
            DbusHeaderRewrite {
                serial: new_serial,
                path: mapped_path,
                reply_serial: None,
                destination: None,
            },
        ) {
            let _ = item.send_to_host(&rewritten);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::time::SystemTime;

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "bunker-sni-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sasl_server_accept_external_no_fd(stream: &UnixStream) {
        let fd = stream.as_raw_fd();
        let mut nul = [0u8; 1];
        let n = recv_no_fds(fd, &mut nul).unwrap();
        assert_eq!(n, 1);
        assert_eq!(nul[0], 0);
        let auth = read_sasl_line(fd).unwrap();
        assert!(auth.starts_with(b"AUTH EXTERNAL "));
        send_all_no_fds(fd, b"OK deadbeef\r\n").unwrap();
        let begin = read_sasl_line(fd).unwrap();
        // Must NOT receive NEGOTIATE_UNIX_FD.
        assert_eq!(begin, b"BEGIN\r\n");
    }

    #[test]
    fn flock_rejects_second_holder() {
        let dir = unique_tmp_dir("flock");
        let bus = dir.join("bunker.sock");
        assert!(!is_sni_bridge_locked(&bus));
        let g1 = acquire_sni_lock(bus.to_str().unwrap()).unwrap();
        assert!(is_sni_bridge_locked(&bus));
        let err = acquire_sni_lock(bus.to_str().unwrap()).err().unwrap();
        assert!(err.to_string().contains("lock already held"));
        drop(g1);
        assert!(!is_sni_bridge_locked(&bus));

        let sym_bus = dir.join("sym.sock");
        let sym_lock = lock_path_for_bunker_bus(sym_bus.to_str().unwrap());
        std::os::unix::fs::symlink(dir.join("target"), &sym_lock).unwrap();
        assert!(is_sni_bridge_locked(&sym_bus));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_cli_args_accepts_daemonize_flag() {
        let args: Vec<String> = [
            "--netns",
            "vpn",
            "--bunker-bus",
            "/tmp/bunker.sock",
            "--host-bus",
            "/tmp/host.sock",
            "--daemonize",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = parse_cli_args(&args).unwrap();
        assert!(cfg.daemonize);
        assert_eq!(cfg.netns, "vpn");
    }

    #[test]
    fn sasl_external_skips_negotiate_unix_fd() {
        let (client, server) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            sasl_server_accept_external_no_fd(&server);
        });
        sasl_client_external_no_fd(&client).unwrap();
        t.join().unwrap();
    }

    #[test]
    fn recv_no_fds_closes_and_rejects_scm_rights() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (dummy_a, _dummy_b) = UnixStream::pair().unwrap();
        let dummy_fd = dummy_a.as_raw_fd();
        let payload = *b"x";
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: payload.len(),
        };
        let mut cmsg_buf =
            vec![0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize }];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_buf.len();
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
            std::ptr::copy_nonoverlapping(
                (&dummy_fd as *const RawFd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
            assert_eq!(libc::sendmsg(tx.as_raw_fd(), &msg, 0), 1);
        }

        let mut buf = [0u8; 16];
        let err = recv_no_fds(rx.as_raw_fd(), &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn mock_bunker_and_host_watcher_registration_and_cleanup() {
        let dir = unique_tmp_dir("e2e");
        let bunker_sock = dir.join("bunker.sock");
        let host_sock = dir.join("host.sock");

        let bunker_listener = UnixListener::bind(&bunker_sock).unwrap();
        let host_listener = UnixListener::bind(&host_sock).unwrap();

        let (done_tx, done_rx) = mpsc::channel();

        // Mock host bus: accepts one dedicated SNI item connection.
        let host_thread = thread::spawn(move || {
            let (conn, _) = host_listener.accept().unwrap();
            sasl_server_accept_external_no_fd(&conn);
            let mut reader = FrameReader::new();
            let fd = conn.as_raw_fd();

            // 1. Hello
            let f1 = reader.read_frame(fd).unwrap().unwrap();
            let h1 = parse_message_header(&f1).unwrap();
            assert_eq!(h1.member.as_deref(), Some("Hello"));
            let reply1 = build_empty_method_return(1, h1.frame.serial, None, None).unwrap();
            send_all_no_fds(fd, &reply1).unwrap();

            // 2. RequestName
            let f2 = reader.read_frame(fd).unwrap().unwrap();
            let h2 = parse_message_header(&f2).unwrap();
            assert_eq!(h2.member.as_deref(), Some("RequestName"));
            let r2 = build_empty_method_return(2, h2.frame.serial, None, None).unwrap();
            send_all_no_fds(fd, &r2).unwrap();

            // 3. RegisterStatusNotifierItem on host watcher
            let f3 = reader.read_frame(fd).unwrap().unwrap();
            let h3 = parse_message_header(&f3).unwrap();
            assert_eq!(h3.member.as_deref(), Some("RegisterStatusNotifierItem"));
            let exported = parse_single_string_body(&f3, &h3).unwrap();
            assert!(exported.starts_with("org.kde.StatusNotifierItem-"));
            let r3 = build_empty_method_return(3, h3.frame.serial, None, None).unwrap();
            send_all_no_fds(fd, &r3).unwrap();

            // 4. Send a forbidden org.freedesktop.Application call -> expect AccessDenied.
            let bad = build_method_call_le(
                4,
                &exported,
                SNI_ITEM_PATH,
                "org.freedesktop.Application",
                "Activate",
                None,
                &[],
            )
            .unwrap();
            send_all_no_fds(fd, &bad).unwrap();
            let bad_resp = reader.read_frame(fd).unwrap().unwrap();
            let bad_hdr = parse_message_header(&bad_resp).unwrap();
            assert_eq!(bad_hdr.frame.msg_type, MSG_TYPE_ERROR);
            assert_eq!(
                bad_hdr.error_name.as_deref(),
                Some(DBUS_ERROR_ACCESS_DENIED)
            );

            // 5. Send Peer.Ping -> expect empty METHOD_RETURN.
            let ping = build_method_call_le(
                5,
                &exported,
                SNI_ITEM_PATH,
                IFACE_DBUS_PEER,
                "Ping",
                None,
                &[],
            )
            .unwrap();
            send_all_no_fds(fd, &ping).unwrap();
            let ping_resp = reader.read_frame(fd).unwrap().unwrap();
            let ping_hdr = parse_message_header(&ping_resp).unwrap();
            assert_eq!(ping_hdr.frame.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(ping_hdr.reply_serial, Some(5));

            done_tx.send(exported).unwrap();
            // Keep open briefly until bunker side closes.
            let _ = reader.read_frame(fd);
        });

        // Mock bunker bus: handles Hello, RequestName x2, AddMatch, then RegisterStatusNotifierItem.
        let bunker_thread = thread::spawn(move || {
            let (conn, _) = bunker_listener.accept().unwrap();
            sasl_server_accept_external_no_fd(&conn);
            let mut reader = FrameReader::new();
            let fd = conn.as_raw_fd();

            // Hello
            let f = reader.read_frame(fd).unwrap().unwrap();
            let h = parse_message_header(&f).unwrap();
            assert_eq!(h.member.as_deref(), Some("Hello"));
            send_all_no_fds(
                fd,
                &build_empty_method_return(1, h.frame.serial, None, None).unwrap(),
            )
            .unwrap();

            // Two RequestName calls with reply code 1 (PRIMARY_OWNER)
            for idx in 0..2u32 {
                let f = reader.read_frame(fd).unwrap().unwrap();
                let h = parse_message_header(&f).unwrap();
                assert_eq!(h.member.as_deref(), Some("RequestName"));
                let mut reply =
                    build_dbus_error_reply(10 + idx, h.frame.serial, None, "x", "x").unwrap();
                // Replace with proper u32 METHOD_RETURN using a minimal LE frame.
                let mut body = Vec::new();
                body.extend_from_slice(&DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER.to_le_bytes());
                reply.clear();
                reply.extend_from_slice(&[b'l', MSG_TYPE_METHOD_RETURN, 0, 1]);
                reply.extend_from_slice(&(body.len() as u32).to_le_bytes());
                reply.extend_from_slice(&(10 + idx).to_le_bytes());
                // fields: REPLY_SERIAL (5, "u", h.serial) + SIGNATURE (8, "g", "u")
                let mut fbuf = Vec::new();
                fbuf.extend_from_slice(&[5u8, 1, b'u', 0]);
                fbuf.extend_from_slice(&h.frame.serial.to_le_bytes());
                fbuf.extend_from_slice(&[8u8, 1, b'g', 0, 1, b'u', 0]);
                let fpad = (8 - (fbuf.len() % 8)) % 8;
                reply.extend_from_slice(&(fbuf.len() as u32).to_le_bytes());
                reply.extend_from_slice(&fbuf);
                reply.resize(reply.len() + fpad, 0);
                reply.extend_from_slice(&body);
                send_all_no_fds(fd, &reply).unwrap();
            }

            // AddMatch for NameOwnerChanged + SNI/DBusMenu/PropertiesChanged
            for (idx, expected_rule) in SNI_MATCH_RULES.iter().enumerate() {
                let f = reader.read_frame(fd).unwrap().unwrap();
                let h = parse_message_header(&f).unwrap();
                assert_eq!(h.member.as_deref(), Some("AddMatch"));
                assert_eq!(
                    parse_single_string_body(&f, &h).as_deref(),
                    Some(*expected_rule)
                );
                send_all_no_fds(
                    fd,
                    &build_empty_method_return(12 + idx as u32, h.frame.serial, None, None)
                        .unwrap(),
                )
                .unwrap();
            }

            // Client calls RegisterStatusNotifierItem("/org/test/Item") with sender ":1.7".
            let reg_body = encode_single_string_body_le("/org/test/Item");
            let reg = build_method_call_le(
                20,
                IFACE_KDE_SNI_WATCHER,
                SNI_WATCHER_PATH,
                IFACE_KDE_SNI_WATCHER,
                "RegisterStatusNotifierItem",
                Some("s"),
                &reg_body,
            )
            .unwrap();
            // Inject sender ":1.7" by building raw frame with sender header field.
            let mut fbuf = Vec::new();
            let push_hdr_str = |b: &mut Vec<u8>, code: u8, sig: u8, s: &str| {
                while !b.len().is_multiple_of(8) {
                    b.push(0);
                }
                b.push(code);
                b.push(1);
                b.push(sig);
                b.push(0);
                b.extend_from_slice(&(s.len() as u32).to_le_bytes());
                b.extend_from_slice(s.as_bytes());
                b.push(0);
            };
            push_hdr_str(&mut fbuf, 1, b'o', SNI_WATCHER_PATH);
            push_hdr_str(&mut fbuf, 2, b's', IFACE_KDE_SNI_WATCHER);
            push_hdr_str(&mut fbuf, 3, b's', "RegisterStatusNotifierItem");
            push_hdr_str(&mut fbuf, 7, b's', ":1.7");
            while fbuf.len() % 8 != 0 {
                fbuf.push(0);
            }
            fbuf.push(8);
            fbuf.push(1);
            fbuf.push(b'g');
            fbuf.push(0);
            fbuf.push(1);
            fbuf.push(b's');
            fbuf.push(0);
            let mut raw = Vec::new();
            raw.extend_from_slice(&[b'l', MSG_TYPE_METHOD_CALL, 0, 1]);
            raw.extend_from_slice(&(reg_body.len() as u32).to_le_bytes());
            raw.extend_from_slice(&20u32.to_le_bytes());
            raw.extend_from_slice(&(fbuf.len() as u32).to_le_bytes());
            let pad = (8 - (fbuf.len() % 8)) % 8;
            raw.extend_from_slice(&fbuf);
            raw.resize(raw.len() + pad, 0);
            raw.extend_from_slice(&reg_body);
            drop(reg);
            send_all_no_fds(fd, &raw).unwrap();

            // Bridge sends GetNameOwner(":1.7") before and after insert -> reply ":1.7".
            for reply_id in [20u32, 21u32] {
                let gno = reader.read_frame(fd).unwrap().unwrap();
                let gno_h = parse_message_header(&gno).unwrap();
                assert_eq!(gno_h.member.as_deref(), Some("GetNameOwner"));
                let gno_body = encode_single_string_body_le(":1.7");
                let mut gf = Vec::new();
                gf.extend_from_slice(&[5u8, 1, b'u', 0]);
                gf.extend_from_slice(&gno_h.frame.serial.to_le_bytes());
                gf.extend_from_slice(&[8u8, 1, b'g', 0, 1, b's', 0]);
                let gpad = (8 - (gf.len() % 8)) % 8;
                let mut gresp = Vec::new();
                gresp.extend_from_slice(&[b'l', MSG_TYPE_METHOD_RETURN, 0, 1]);
                gresp.extend_from_slice(&(gno_body.len() as u32).to_le_bytes());
                gresp.extend_from_slice(&reply_id.to_le_bytes());
                gresp.extend_from_slice(&(gf.len() as u32).to_le_bytes());
                gresp.extend_from_slice(&gf);
                gresp.resize(gresp.len() + gpad, 0);
                gresp.extend_from_slice(&gno_body);
                send_all_no_fds(fd, &gresp).unwrap();
            }

            // Wait for empty METHOD_RETURN to RegisterStatusNotifierItem (serial 20).
            let reg_resp = reader.read_frame(fd).unwrap().unwrap();
            let reg_rh = parse_message_header(&reg_resp).unwrap();
            assert_eq!(reg_rh.frame.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(reg_rh.reply_serial, Some(20));

            // Wait for host checks to finish, then close bunker_bus cleanly.
            let _exported = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });

        let cfg = SniBridgeConfig {
            netns: "vpn".to_string(),
            bunker_bus: bunker_sock.to_string_lossy().to_string(),
            host_bus: host_sock.to_string_lossy().to_string(),
            daemonize: false,
        };
        run_sni_dbus_bridge(&cfg).unwrap();
        bunker_thread.join().unwrap();
        host_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    fn build_u32_method_return(serial: u32, reply_serial: u32, value: u32) -> Vec<u8> {
        let body = value.to_le_bytes();
        let mut fbuf = Vec::new();
        fbuf.extend_from_slice(&[5u8, 1, b'u', 0]);
        fbuf.extend_from_slice(&reply_serial.to_le_bytes());
        fbuf.extend_from_slice(&[8u8, 1, b'g', 0, 1, b'u', 0]);
        let fpad = (8 - (fbuf.len() % 8)) % 8;
        let mut out = Vec::new();
        out.extend_from_slice(&[b'l', MSG_TYPE_METHOD_RETURN, 0, 1]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&(fbuf.len() as u32).to_le_bytes());
        out.extend_from_slice(&fbuf);
        out.resize(out.len() + fpad, 0);
        out.extend_from_slice(&body);
        out
    }

    fn build_string_method_return(serial: u32, reply_serial: u32, value: &str) -> Vec<u8> {
        let body = encode_single_string_body_le(value);
        let mut fbuf = Vec::new();
        fbuf.extend_from_slice(&[5u8, 1, b'u', 0]);
        fbuf.extend_from_slice(&reply_serial.to_le_bytes());
        fbuf.extend_from_slice(&[8u8, 1, b'g', 0, 1, b's', 0]);
        let fpad = (8 - (fbuf.len() % 8)) % 8;
        let mut out = Vec::new();
        out.extend_from_slice(&[b'l', MSG_TYPE_METHOD_RETURN, 0, 1]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&(fbuf.len() as u32).to_le_bytes());
        out.extend_from_slice(&fbuf);
        out.resize(out.len() + fpad, 0);
        out.extend_from_slice(&body);
        out
    }

    fn build_register_item_call_with_sender(serial: u32, sender: &str, service: &str) -> Vec<u8> {
        let reg_body = encode_single_string_body_le(service);
        let mut fbuf = Vec::new();
        let push_hdr_str = |b: &mut Vec<u8>, code: u8, sig: u8, s: &str| {
            while !b.len().is_multiple_of(8) {
                b.push(0);
            }
            b.push(code);
            b.push(1);
            b.push(sig);
            b.push(0);
            b.extend_from_slice(&(s.len() as u32).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        };
        push_hdr_str(&mut fbuf, 1, b'o', SNI_WATCHER_PATH);
        push_hdr_str(&mut fbuf, 2, b's', IFACE_KDE_SNI_WATCHER);
        push_hdr_str(&mut fbuf, 3, b's', "RegisterStatusNotifierItem");
        push_hdr_str(&mut fbuf, 7, b's', sender);
        while !fbuf.len().is_multiple_of(8) {
            fbuf.push(0);
        }
        fbuf.extend_from_slice(&[8, 1, b'g', 0, 1, b's', 0]);
        let fpad = (8 - (fbuf.len() % 8)) % 8;
        let mut raw = Vec::new();
        raw.extend_from_slice(&[b'l', MSG_TYPE_METHOD_CALL, 0, 1]);
        raw.extend_from_slice(&(reg_body.len() as u32).to_le_bytes());
        raw.extend_from_slice(&serial.to_le_bytes());
        raw.extend_from_slice(&(fbuf.len() as u32).to_le_bytes());
        raw.extend_from_slice(&fbuf);
        raw.resize(raw.len() + fpad, 0);
        raw.extend_from_slice(&reg_body);
        raw
    }

    fn perform_mock_bunker_startup(fd: RawFd, reader: &mut FrameReader) {
        let f = reader.read_frame(fd).unwrap().unwrap();
        let h = parse_message_header(&f).unwrap();
        assert_eq!(h.member.as_deref(), Some("Hello"));
        send_all_no_fds(
            fd,
            &build_empty_method_return(1, h.frame.serial, None, None).unwrap(),
        )
        .unwrap();

        for idx in 0..2u32 {
            let f = reader.read_frame(fd).unwrap().unwrap();
            let h = parse_message_header(&f).unwrap();
            assert_eq!(h.member.as_deref(), Some("RequestName"));
            send_all_no_fds(
                fd,
                &build_u32_method_return(
                    10 + idx,
                    h.frame.serial,
                    DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER,
                ),
            )
            .unwrap();
        }

        for (idx, expected_rule) in SNI_MATCH_RULES.iter().enumerate() {
            let f = reader.read_frame(fd).unwrap().unwrap();
            let h = parse_message_header(&f).unwrap();
            assert_eq!(h.member.as_deref(), Some("AddMatch"));
            assert_eq!(
                parse_single_string_body(&f, &h).as_deref(),
                Some(*expected_rule)
            );
            send_all_no_fds(
                fd,
                &build_empty_method_return(12 + idx as u32, h.frame.serial, None, None).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn same_pid_secondary_connection_registration_succeeds() {
        let dir = unique_tmp_dir("same-pid");
        let bunker_sock = dir.join("bunker.sock");
        let host_sock = dir.join("host.sock");

        let bunker_listener = UnixListener::bind(&bunker_sock).unwrap();
        let host_listener = UnixListener::bind(&host_sock).unwrap();
        let (done_tx, done_rx) = mpsc::channel();

        let host_thread = thread::spawn(move || {
            let (conn, _) = host_listener.accept().unwrap();
            sasl_server_accept_external_no_fd(&conn);
            let mut reader = FrameReader::new();
            let fd = conn.as_raw_fd();

            let f1 = reader.read_frame(fd).unwrap().unwrap();
            let h1 = parse_message_header(&f1).unwrap();
            assert_eq!(h1.member.as_deref(), Some("Hello"));
            send_all_no_fds(
                fd,
                &build_empty_method_return(1, h1.frame.serial, None, None).unwrap(),
            )
            .unwrap();

            let f2 = reader.read_frame(fd).unwrap().unwrap();
            let h2 = parse_message_header(&f2).unwrap();
            assert_eq!(h2.member.as_deref(), Some("RequestName"));
            send_all_no_fds(
                fd,
                &build_empty_method_return(2, h2.frame.serial, None, None).unwrap(),
            )
            .unwrap();

            let f3 = reader.read_frame(fd).unwrap().unwrap();
            let h3 = parse_message_header(&f3).unwrap();
            assert_eq!(h3.member.as_deref(), Some("RegisterStatusNotifierItem"));
            let exported = parse_single_string_body(&f3, &h3).unwrap();
            assert!(exported.starts_with("org.kde.StatusNotifierItem-"));
            send_all_no_fds(
                fd,
                &build_empty_method_return(3, h3.frame.serial, None, None).unwrap(),
            )
            .unwrap();

            done_tx.send(exported).unwrap();
            let _ = reader.read_frame(fd);
        });

        let bunker_thread = thread::spawn(move || {
            let (conn, _) = bunker_listener.accept().unwrap();
            sasl_server_accept_external_no_fd(&conn);
            let mut reader = FrameReader::new();
            let fd = conn.as_raw_fd();

            perform_mock_bunker_startup(fd, &mut reader);

            // Sender ":1.24" registers secondary connection ":1.29" owned by the same PID.
            let reg = build_register_item_call_with_sender(20, ":1.24", ":1.29");
            send_all_no_fds(fd, &reg).unwrap();

            // 1. GetNameOwner(":1.29") -> ":1.29"
            let gno = reader.read_frame(fd).unwrap().unwrap();
            let gno_h = parse_message_header(&gno).unwrap();
            assert_eq!(gno_h.member.as_deref(), Some("GetNameOwner"));
            assert_eq!(
                parse_single_string_body(&gno, &gno_h).as_deref(),
                Some(":1.29")
            );
            send_all_no_fds(
                fd,
                &build_string_method_return(21, gno_h.frame.serial, ":1.29"),
            )
            .unwrap();

            // 2. GetConnectionUnixProcessID(":1.24") -> 4242
            let pid1 = reader.read_frame(fd).unwrap().unwrap();
            let pid1_h = parse_message_header(&pid1).unwrap();
            assert_eq!(pid1_h.member.as_deref(), Some("GetConnectionUnixProcessID"));
            assert_eq!(
                parse_single_string_body(&pid1, &pid1_h).as_deref(),
                Some(":1.24")
            );
            send_all_no_fds(fd, &build_u32_method_return(22, pid1_h.frame.serial, 4242)).unwrap();

            // 3. GetConnectionUnixProcessID(":1.29") -> 4242
            let pid2 = reader.read_frame(fd).unwrap().unwrap();
            let pid2_h = parse_message_header(&pid2).unwrap();
            assert_eq!(pid2_h.member.as_deref(), Some("GetConnectionUnixProcessID"));
            assert_eq!(
                parse_single_string_body(&pid2, &pid2_h).as_deref(),
                Some(":1.29")
            );
            send_all_no_fds(fd, &build_u32_method_return(23, pid2_h.frame.serial, 4242)).unwrap();

            // 4. Re-check GetNameOwner(":1.29") after insert -> ":1.29"
            let gno2 = reader.read_frame(fd).unwrap().unwrap();
            let gno2_h = parse_message_header(&gno2).unwrap();
            assert_eq!(gno2_h.member.as_deref(), Some("GetNameOwner"));
            assert_eq!(
                parse_single_string_body(&gno2, &gno2_h).as_deref(),
                Some(":1.29")
            );
            send_all_no_fds(
                fd,
                &build_string_method_return(24, gno2_h.frame.serial, ":1.29"),
            )
            .unwrap();

            // Expect empty METHOD_RETURN directed to sender ":1.24".
            let reg_resp = reader.read_frame(fd).unwrap().unwrap();
            let reg_rh = parse_message_header(&reg_resp).unwrap();
            assert_eq!(reg_rh.frame.msg_type, MSG_TYPE_METHOD_RETURN);
            assert_eq!(reg_rh.reply_serial, Some(20));
            assert_eq!(reg_rh.destination.as_deref(), Some(":1.24"));

            let _exported = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });

        let cfg = SniBridgeConfig {
            netns: "vpn".to_string(),
            bunker_bus: bunker_sock.to_string_lossy().to_string(),
            host_bus: host_sock.to_string_lossy().to_string(),
            daemonize: false,
        };
        run_sni_dbus_bridge(&cfg).unwrap();
        bunker_thread.join().unwrap();
        host_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_pid_cross_connection_registration_denied() {
        let dir = unique_tmp_dir("diff-pid");
        let bunker_sock = dir.join("bunker.sock");
        let host_sock = dir.join("host.sock");

        let bunker_listener = UnixListener::bind(&bunker_sock).unwrap();
        let host_listener = UnixListener::bind(&host_sock).unwrap();
        host_listener.set_nonblocking(true).unwrap();

        let bunker_thread = thread::spawn(move || {
            let (conn, _) = bunker_listener.accept().unwrap();
            sasl_server_accept_external_no_fd(&conn);
            let mut reader = FrameReader::new();
            let fd = conn.as_raw_fd();

            perform_mock_bunker_startup(fd, &mut reader);

            // Sender ":1.24" tries to register ":1.29" owned by a different PID.
            let reg = build_register_item_call_with_sender(30, ":1.24", ":1.29");
            send_all_no_fds(fd, &reg).unwrap();

            // 1. GetNameOwner(":1.29") -> ":1.29"
            let gno = reader.read_frame(fd).unwrap().unwrap();
            let gno_h = parse_message_header(&gno).unwrap();
            assert_eq!(gno_h.member.as_deref(), Some("GetNameOwner"));
            assert_eq!(
                parse_single_string_body(&gno, &gno_h).as_deref(),
                Some(":1.29")
            );
            send_all_no_fds(
                fd,
                &build_string_method_return(31, gno_h.frame.serial, ":1.29"),
            )
            .unwrap();

            // 2. GetConnectionUnixProcessID(":1.24") -> 4242
            let pid1 = reader.read_frame(fd).unwrap().unwrap();
            let pid1_h = parse_message_header(&pid1).unwrap();
            assert_eq!(pid1_h.member.as_deref(), Some("GetConnectionUnixProcessID"));
            assert_eq!(
                parse_single_string_body(&pid1, &pid1_h).as_deref(),
                Some(":1.24")
            );
            send_all_no_fds(fd, &build_u32_method_return(32, pid1_h.frame.serial, 4242)).unwrap();

            // 3. GetConnectionUnixProcessID(":1.29") -> 9999
            let pid2 = reader.read_frame(fd).unwrap().unwrap();
            let pid2_h = parse_message_header(&pid2).unwrap();
            assert_eq!(pid2_h.member.as_deref(), Some("GetConnectionUnixProcessID"));
            assert_eq!(
                parse_single_string_body(&pid2, &pid2_h).as_deref(),
                Some(":1.29")
            );
            send_all_no_fds(fd, &build_u32_method_return(33, pid2_h.frame.serial, 9999)).unwrap();

            // Expect AccessDenied directed to sender ":1.24".
            let reg_resp = reader.read_frame(fd).unwrap().unwrap();
            let reg_rh = parse_message_header(&reg_resp).unwrap();
            assert_eq!(reg_rh.frame.msg_type, MSG_TYPE_ERROR);
            assert_eq!(reg_rh.reply_serial, Some(30));
            assert_eq!(reg_rh.destination.as_deref(), Some(":1.24"));
            assert_eq!(reg_rh.error_name.as_deref(), Some(DBUS_ERROR_ACCESS_DENIED));
        });

        let cfg = SniBridgeConfig {
            netns: "vpn".to_string(),
            bunker_bus: bunker_sock.to_string_lossy().to_string(),
            host_bus: host_sock.to_string_lossy().to_string(),
            daemonize: false,
        };
        run_sni_dbus_bridge(&cfg).unwrap();
        bunker_thread.join().unwrap();

        match host_listener.accept() {
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("expected no host_bus export, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
