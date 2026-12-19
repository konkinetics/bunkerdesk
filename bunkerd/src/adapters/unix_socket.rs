//! Adapter module for secure Unix Domain Socket binding and permission enforcement.

use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions, Permissions};
use std::os::unix::fs::{lchown, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::Path;

/// Standard `users` group GID on NixOS (grants unprivileged user access to the daemon socket).
const NIXOS_USERS_GID: u32 = 100;

/// Resolves `(uid, gid)` for the dedicated `bunkerdesk` service user if present on the system.
pub fn resolve_bunkerdesk_uid_gid() -> Option<(u32, u32)> {
    unsafe {
        let pwd = libc::getpwnam(c"bunkerdesk".as_ptr());
        if !pwd.is_null() {
            return Some(((*pwd).pw_uid, (*pwd).pw_gid));
        }
    }
    None
}

/// Checks whether a socket parent directory owned by `owner_uid` is trusted for a process
/// running with effective UID `euid` and optional `bunkerdesk` service UID `service_uid`.
pub fn check_dir_owner_allowed(euid: u32, owner_uid: u32, service_uid: Option<u32>) -> bool {
    if euid == 0 {
        owner_uid == 0 || service_uid == Some(owner_uid)
    } else {
        owner_uid == euid || owner_uid == 0
    }
}

/// Resolves the primary group ID (GID) for a given user ID (`uid`) via `getpwuid`.
///
/// Returns `None` if the user does not exist or has primary GID `0` (root).
pub fn resolve_gid_for_uid(uid: u32) -> Option<u32> {
    unsafe {
        let pwd = libc::getpwuid(uid);
        if !pwd.is_null() && (*pwd).pw_gid != 0 {
            return Some((*pwd).pw_gid);
        }
    }
    None
}

/// Discovers the appropriate group ID (GID) for granting unprivileged desktop user access
/// to the BunkerDesk daemon socket across various Linux distributions.
///
/// Priority order:
/// 1. Dedicated `bunkerdesk` group if configured (e.g., DEB/RPM package or manual system group).
/// 2. `SUDO_GID` environment variable if the daemon was started via `sudo bunkerd`,
///    or `PKEXEC_UID` environment variable if started via `pkexec bunkerd`.
/// 3. Declarative NixOS environment (`/etc/NIXOS`), returning GID 100 (`users`).
/// 4. Primary group of initial desktop user (UID 1000) via `getpwuid(1000)` (standard on Ubuntu, Debian, Mint, RHEL).
/// 5. Standard `users` group lookup via `getgrnam("users")`.
/// 6. Fallback GID 100.
pub fn resolve_socket_gid() -> u32 {
    // 1. Check for dedicated 'bunkerdesk' group
    unsafe {
        let grp = libc::getgrnam(c"bunkerdesk".as_ptr());
        if !grp.is_null() {
            return (*grp).gr_gid;
        }
    }

    // 2. Check SUDO_GID if running under sudo
    if let Ok(sudo_gid_str) = std::env::var("SUDO_GID") {
        if let Ok(gid) = sudo_gid_str.trim().parse::<u32>() {
            if gid != 0 {
                return gid;
            }
        }
    }

    // 2b. Check PKEXEC_UID if running under pkexec
    if let Ok(pkexec_uid_str) = std::env::var("PKEXEC_UID") {
        if let Ok(uid) = pkexec_uid_str.trim().parse::<u32>() {
            if uid != 0 {
                if let Some(gid) = resolve_gid_for_uid(uid) {
                    return gid;
                }
            }
        }
    }

    // 3. NixOS standard users group GID is 100
    if Path::new("/etc/NIXOS").exists() {
        return NIXOS_USERS_GID;
    }

    // 4. Primary group of standard desktop user UID 1000 (Debian/Ubuntu/Mint/Fedora UPG model)
    if let Some(gid) = resolve_gid_for_uid(1000) {
        return gid;
    }

    // 5. System 'users' group lookup
    unsafe {
        let grp = libc::getgrnam(c"users".as_ptr());
        if !grp.is_null() {
            return (*grp).gr_gid;
        }
    }

    // 6. Canonical fallback
    NIXOS_USERS_GID
}

/// Verifies that the socket parent directory is secure against symlink race attacks and unauthorized access.
///
/// Inspects the target directory using `symlink_metadata` without following symbolic links.
/// Ensures that:
/// - The path is not a symbolic link.
/// - The path is an actual directory.
/// - When running with root privileges (`euid == 0`), the directory is strictly owned by root (`UID 0`).
/// - When running unprivileged (e.g. during development/tests), the directory is owned by either the caller's UID or root.
/// - The directory is not world-writable without a sticky bit.
///
/// # Arguments
///
/// * `parent` - Path to the directory hosting the Unix domain socket.
/// * `euid` - Effective user ID of the calling process.
///
/// # Errors
///
/// Returns an error if the directory is a symlink, owned by an untrusted user,
/// has insecure world-writable permissions, or if metadata cannot be read.
pub fn verify_parent_dir_security(parent: &Path, euid: u32) -> Result<()> {
    let meta = fs::symlink_metadata(parent)
        .with_context(|| format!("Failed to read metadata for socket directory {:?}", parent))?;

    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: parent directory {:?} is a symbolic link; rejecting untrusted path",
            parent
        );
    }

    if !meta.is_dir() {
        anyhow::bail!("Parent path {:?} is not a directory", parent);
    }

    let owner_uid = meta.uid();
    let service_uid = resolve_bunkerdesk_uid_gid().map(|(uid, _)| uid);
    if !check_dir_owner_allowed(euid, owner_uid, service_uid) {
        anyhow::bail!(
            "Security violation: parent directory {:?} is owned by UID {} (untrusted for euid {}); aborting to prevent privilege escalation",
            parent,
            owner_uid,
            euid
        );
    }

    let mode = meta.permissions().mode();
    if (mode & 0o002 != 0) && (mode & 0o1000 == 0) {
        anyhow::bail!(
            "Security violation: parent directory {:?} is world-writable without sticky bit (mode {:o}); refusing to bind",
            parent,
            mode
        );
    }

    // If owned by current user and not a shared system root dir, enforce strict directory permissions
    if owner_uid == euid
        && parent != Path::new("/tmp")
        && parent != Path::new("/run")
        && parent != Path::new("/")
    {
        let target_mode = if parent == Path::new("/run/bunkerdesk") {
            0o750
        } else {
            0o755
        };
        let _ = fs::set_permissions(parent, Permissions::from_mode(target_mode));
    }

    Ok(())
}

/// Safely inspects and unlinks a stale Unix domain socket at `path` without following symlinks.
///
/// If a file exists at `path`:
/// - Rejects and aborts if it is a symbolic link (preventing symlink race attacks).
/// - Rejects and aborts if it is a regular file or directory (preventing arbitrary file unlinking).
/// - Safely unlinks the path if and only if it is a genuine Unix domain socket (`S_IFSOCK`).
///
/// # Arguments
///
/// * `path` - Filesystem path to the prospective socket.
///
/// # Errors
///
/// Returns an error if the path is a symlink, a non-socket file, or if unlinking fails.
pub fn clean_stale_socket(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                anyhow::bail!(
                    "Security violation: socket path {:?} is a symbolic link; refusing to bind to prevent symlink race attack",
                    path
                );
            }
            if file_type.is_dir() {
                anyhow::bail!(
                    "Socket path {:?} is an existing directory; cannot bind Unix domain socket",
                    path
                );
            }
            if !file_type.is_socket() {
                anyhow::bail!(
                    "Security violation: refusing to overwrite non-socket file at {:?} (expected Unix domain socket)",
                    path
                );
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                anyhow::bail!(
                    "Another bunkerd instance is already active and listening on {:?}",
                    path
                );
            }
            fs::remove_file(path)
                .with_context(|| format!("Failed to remove stale socket file {:?}", path))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Socket does not exist; ready to bind.
        }
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to inspect socket path {:?}", path));
        }
    }
    Ok(())
}

/// Exclusive advisory file lock guard preventing concurrent `bunkerd` instances from
/// competing over the same IPC socket and runtime registry.
pub struct DaemonInstanceLock(#[allow(dead_code)] File);

/// Acquires an exclusive non-blocking `flock` on `<socket_path>.lock` before socket binding.
pub fn acquire_daemon_lock(socket_path: &str) -> Result<DaemonInstanceLock> {
    let lock_path_str = format!("{}.lock", socket_path);
    let lock_path = Path::new(&lock_path_str);
    let parent = lock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create lock parent directory {:?}", parent))?;
    }

    let euid = unsafe { libc::geteuid() };
    verify_parent_dir_security(parent, euid)?;

    if let Ok(meta) = fs::symlink_metadata(lock_path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "Security violation: lock path {:?} is a symbolic link; refusing to lock",
                lock_path
            );
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .with_context(|| format!("Failed to open daemon instance lock {:?}", lock_path))?;

    let target_gid = resolve_socket_gid();
    if euid == 0 {
        let _ = lchown(lock_path, None, Some(target_gid));
        if parent == Path::new("/run/bunkerdesk") {
            if let Some((svc_uid, svc_gid)) = resolve_bunkerdesk_uid_gid() {
                let _ = lchown(lock_path, Some(svc_uid), Some(svc_gid));
            }
        }
    } else if let Ok(meta) = fs::symlink_metadata(lock_path) {
        if meta.gid() != target_gid {
            let _ = lchown(lock_path, None, Some(target_gid));
        }
    }

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        anyhow::bail!(
            "Another bunkerd instance already holds the lock on {:?}",
            lock_path
        );
    }

    Ok(DaemonInstanceLock(file))
}

/// Assigns `target_gid` to the dedicated runtime socket directory (`parent`) without following symlinks.
///
/// When running as root (`euid == 0`) on a dedicated runtime directory (such as `/run/bunkerdesk`),
/// preserves the existing owner UID (`0` or `bunkerdesk`) while updating the group to `target_gid`
/// so unprivileged users in `target_gid` can traverse the `0750` directory.
pub fn ensure_socket_parent_group(
    parent: &Path,
    is_dedicated_runtime_dir: bool,
    euid: u32,
    target_gid: u32,
) -> Result<()> {
    if !is_dedicated_runtime_dir {
        return Ok(());
    }

    if euid == 0 {
        lchown(parent, None, Some(target_gid)).with_context(|| {
            format!(
                "Failed to assign group GID {} to runtime directory {:?}",
                target_gid, parent
            )
        })?;
    } else {
        let meta = fs::symlink_metadata(parent).with_context(|| {
            format!("Failed to read metadata for runtime directory {:?}", parent)
        })?;
        if meta.gid() != target_gid {
            let _ = lchown(parent, None, Some(target_gid));
        }
    }

    Ok(())
}

/// Prepares and binds a Unix Domain Socket with `0660` permissions and cross-distro group ownership.
///
/// Applies strict security validations:
/// 1. Verifies the parent directory is not a symlink, is owned by root (or current user), and is not insecure.
/// 2. Safely removes stale socket files without following symlinks and refusing non-socket files.
/// 3. Binds the listener and verifies the created node is a valid socket.
/// 4. Sets mode `0660` and assigns group ownership via `lchown` (non-following).
///
/// # Arguments
///
/// * `socket_path` - Full filesystem path for the socket to bind.
///
/// # Returns
///
/// Bound `UnixListener` ready to accept incoming client connections.
///
/// # Errors
///
/// Returns an error if directory creation, validation, socket binding, or permission assignment fails.
pub fn bind_secure_socket(socket_path: &str) -> Result<UnixListener> {
    let path = Path::new(socket_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create socket parent directory {:?}", parent))?;
    }

    let euid = unsafe { libc::geteuid() };
    verify_parent_dir_security(parent, euid)?;

    clean_stale_socket(path)?;

    let listener = UnixListener::bind(path)
        .with_context(|| format!("Failed to bind Unix socket at {:?}", path))?;

    let post_meta = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to verify bound socket metadata at {:?}", path))?;
    if post_meta.file_type().is_symlink() || !post_meta.file_type().is_socket() {
        anyhow::bail!(
            "Security violation: bound file at {:?} is not a valid socket node",
            path
        );
    }

    // Enforce strict 0660 (rw-rw----) permissions per security specification
    fs::set_permissions(path, Permissions::from_mode(0o660))
        .context("Failed to set 0660 permissions on Unix socket")?;

    // Assign socket and runtime directory group ownership via lchown (which does not follow symlinks)
    // so unprivileged desktop users can traverse /run/bunkerdesk and communicate with the daemon.
    let target_gid = resolve_socket_gid();
    ensure_socket_parent_group(
        parent,
        parent == Path::new("/run/bunkerdesk"),
        euid,
        target_gid,
    )?;
    if euid == 0 {
        lchown(path, Some(0), Some(target_gid))
            .with_context(|| format!("Failed to assign group GID {} to Unix socket", target_gid))?;
    } else if post_meta.gid() != target_gid {
        let _ = lchown(path, None, Some(target_gid));
    }

    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    struct TestDirGuard {
        path: std::path::PathBuf,
    }

    impl TestDirGuard {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "bunkerdesk-socktest-{}-{}-{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("Failed to create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_clean_stale_socket_removes_old_socket() {
        let guard = TestDirGuard::new("stale");
        let sock_path = guard.path().join("stale.sock");

        let listener = UnixListener::bind(&sock_path).expect("Failed to bind socket");
        drop(listener);
        assert!(
            sock_path.exists(),
            "Socket file must exist after listener drop"
        );

        clean_stale_socket(&sock_path).expect("clean_stale_socket should succeed on Unix socket");
        assert!(
            !sock_path.exists(),
            "Socket file must be removed after clean_stale_socket"
        );
    }

    #[test]
    fn test_clean_stale_socket_rejects_and_preserves_symlink() {
        let guard = TestDirGuard::new("symlink-sock");
        let target_file = guard.path().join("victim.txt");
        let symlink_sock = guard.path().join("malicious.sock");

        let mut f = File::create(&target_file).expect("Failed to create target file");
        writeln!(f, "CRITICAL SYSTEM DATA").expect("Failed to write to target file");
        drop(f);

        symlink(&target_file, &symlink_sock).expect("Failed to create symlink");

        let err = clean_stale_socket(&symlink_sock)
            .expect_err("clean_stale_socket MUST reject symbolic links");
        assert!(
            err.to_string().contains("symbolic link"),
            "Error message should mention symbolic link violation: {err}"
        );

        assert!(
            target_file.exists(),
            "Symlink target file must NEVER be deleted"
        );
        let content = fs::read_to_string(&target_file).expect("Failed to read target file");
        assert!(content.contains("CRITICAL SYSTEM DATA"));

        assert!(
            symlink_sock.symlink_metadata().is_ok(),
            "Symlink itself must be left intact on security abort"
        );
    }

    #[test]
    fn test_clean_stale_socket_rejects_and_preserves_regular_file() {
        let guard = TestDirGuard::new("reg-file");
        let reg_file = guard.path().join("not_a_socket.txt");

        let mut f = File::create(&reg_file).expect("Failed to create regular file");
        writeln!(f, "Important file content").expect("Failed to write file");
        drop(f);

        let err = clean_stale_socket(&reg_file)
            .expect_err("clean_stale_socket MUST refuse to delete regular files");
        assert!(
            err.to_string().contains("refusing to overwrite non-socket"),
            "Error should reject non-socket file: {err}"
        );

        assert!(
            reg_file.exists(),
            "Regular file must not be deleted by clean_stale_socket"
        );
    }

    #[test]
    fn test_verify_parent_dir_security_rejects_symlinked_directory() {
        let guard = TestDirGuard::new("sym-dir");
        let real_dir = guard.path().join("real_folder");
        let sym_dir = guard.path().join("symlinked_folder");

        fs::create_dir_all(&real_dir).expect("Failed to create real folder");
        symlink(&real_dir, &sym_dir).expect("Failed to create directory symlink");

        let euid = unsafe { libc::geteuid() };
        let err = verify_parent_dir_security(&sym_dir, euid)
            .expect_err("verify_parent_dir_security MUST reject symlinked parent directories");
        assert!(
            err.to_string().contains("symbolic link"),
            "Error should reject symbolic link: {err}"
        );
    }

    #[test]
    fn test_verify_parent_dir_security_enforces_root_for_root_process() {
        let guard = TestDirGuard::new("root-enforce");
        let test_dir = guard.path().join("secure_sub");
        fs::create_dir_all(&test_dir).expect("Failed to create directory");

        let current_uid = unsafe { libc::geteuid() };
        if current_uid != 0 {
            // When simulating a root process checking a non-root directory, it must fail
            let err = verify_parent_dir_security(&test_dir, 0)
                .expect_err("Simulating root must fail on user-owned directory");
            assert!(
                err.to_string().contains("owned by UID"),
                "Error should describe ownership violation: {err}"
            );
        }

        // When process UID matches directory owner, validation must succeed
        verify_parent_dir_security(&test_dir, current_uid)
            .expect("Verification must succeed when caller owns the directory");
    }

    #[test]
    fn test_bind_secure_socket_recovery_from_stale_socket() {
        let guard = TestDirGuard::new("bind-recovery");
        let sock_path = guard.path().join("bunkerd.sock");
        let sock_str = sock_path.to_str().expect("Valid UTF-8 path");

        // First bind
        let listener = bind_secure_socket(sock_str).expect("First bind must succeed");
        drop(listener);

        // Stale socket remains on disk; re-binding must seamlessly clean up and succeed
        let second_listener =
            bind_secure_socket(sock_str).expect("Second bind must succeed over stale socket");

        let mode = fs::symlink_metadata(&sock_path)
            .expect("Metadata available")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o660,
            "Re-bound socket must retain strict 0660 permissions"
        );
        drop(second_listener);
    }

    #[test]
    fn test_bind_secure_socket_fails_fast_on_symlink_attack() {
        let guard = TestDirGuard::new("bind-symlink");
        let shadow_file = guard.path().join("shadow.txt");
        let sock_path = guard.path().join("bunkerd.sock");

        let mut f = File::create(&shadow_file).expect("Failed to create victim file");
        writeln!(f, "CRITICAL SYSTEM STATE").expect("Failed to write to victim file");
        drop(f);

        symlink(&shadow_file, &sock_path).expect("Failed to create symlink");

        let sock_str = sock_path.to_str().expect("Valid UTF-8 path");
        let err = bind_secure_socket(sock_str)
            .expect_err("bind_secure_socket MUST abort when socket path is a symlink");
        assert!(
            err.to_string().contains("symbolic link"),
            "Error must identify symlink violation: {err}"
        );

        assert!(
            shadow_file.exists(),
            "Target file must NOT be deleted or overwritten"
        );
    }

    #[test]
    fn test_check_dir_owner_allowed_matrix() {
        // Root (euid == 0): allows root (0) or bunkerdesk service UID, rejects others
        assert!(check_dir_owner_allowed(0, 0, None));
        assert!(check_dir_owner_allowed(0, 0, Some(999)));
        assert!(check_dir_owner_allowed(0, 999, Some(999)));
        assert!(!check_dir_owner_allowed(0, 1000, Some(999)));
        assert!(!check_dir_owner_allowed(0, 1000, None));

        // Unprivileged (euid != 0): allows self (euid) or root (0), rejects other UIDs
        assert!(check_dir_owner_allowed(999, 999, Some(999)));
        assert!(check_dir_owner_allowed(999, 0, Some(999)));
        assert!(!check_dir_owner_allowed(999, 1000, Some(999)));
    }

    #[test]
    fn test_ensure_socket_parent_group_preserves_0750_and_non_symlink() {
        let guard = TestDirGuard::new("parent-group");
        let runtime_dir = guard.path().join("bunkerdesk");
        fs::create_dir_all(&runtime_dir).expect("Failed to create runtime dir");
        fs::set_permissions(&runtime_dir, Permissions::from_mode(0o750))
            .expect("Failed to set 0750 mode");

        let euid = unsafe { libc::geteuid() };
        let current_gid = unsafe { libc::getegid() };

        ensure_socket_parent_group(&runtime_dir, true, euid, current_gid)
            .expect("ensure_socket_parent_group should succeed for dedicated runtime dir");

        let meta = fs::symlink_metadata(&runtime_dir).expect("Metadata must be readable");
        assert!(
            !meta.file_type().is_symlink(),
            "Directory must not be a symlink"
        );
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o750,
            "Dedicated runtime directory must preserve 0750 permissions"
        );
        assert_eq!(
            meta.gid(),
            current_gid,
            "Dedicated runtime directory must retain expected GID"
        );

        // Non-dedicated directory must be a no-op
        ensure_socket_parent_group(&runtime_dir, false, euid, current_gid)
            .expect("ensure_socket_parent_group must be a no-op when not dedicated");
    }

    #[test]
    fn test_pkexec_uid_gid_resolution() {
        let uid = unsafe { libc::getuid() };
        if uid != 0 {
            let expected_gid = unsafe { libc::getgid() };
            let resolved = resolve_gid_for_uid(uid);
            assert_eq!(
                resolved,
                Some(expected_gid),
                "resolve_gid_for_uid must resolve current user's primary GID"
            );
        }

        // Root UID (0) has pw_gid == 0, which must return None so root is never granted as desktop GID
        assert_eq!(resolve_gid_for_uid(0), None);
    }

    #[test]
    fn test_bind_secure_socket_refuses_to_steal_active_listener() {
        let guard = TestDirGuard::new("active-listener");
        let sock_path = guard.path().join("daemon.sock");
        let sock_str = sock_path.to_str().expect("Valid UTF-8 path");

        let active_listener = bind_secure_socket(sock_str).expect("Initial bind must succeed");

        let err = bind_secure_socket(sock_str)
            .expect_err("Second bind must refuse to unlink an active listener socket");
        assert!(
            err.to_string().contains("already active and listening"),
            "Unexpected error message: {err}"
        );

        assert!(
            std::os::unix::net::UnixStream::connect(&sock_path).is_ok(),
            "Original active listener must remain reachable"
        );
        drop(active_listener);
    }

    #[test]
    fn test_acquire_daemon_lock_prevents_concurrent_instance() {
        let guard = TestDirGuard::new("daemon-lock");
        let sock_path = guard.path().join("daemon.sock");
        let sock_str = sock_path.to_str().expect("Valid UTF-8 path");

        let first_lock = acquire_daemon_lock(sock_str).expect("First lock must succeed");

        let second_err = acquire_daemon_lock(sock_str)
            .err()
            .expect("Second concurrent lock must fail");
        assert!(
            second_err.to_string().contains("already holds the lock"),
            "Unexpected lock contention error: {second_err}"
        );

        drop(first_lock);
        let reacquired =
            acquire_daemon_lock(sock_str).expect("Lock must be acquirable after guard drop");
        drop(reacquired);
    }
}
