//! Adapter module for isolated process execution inside a Linux network namespace (`netns`)
//! with deterministic privilege dropping (`initgroups`, `setresgid`, `setresuid`, `PR_SET_NO_NEW_PRIVS`).
//!
//! Supports cross-distribution execution across:
//! 0. NixOS (declarative `security.sudo.extraRules` or `/run/current-system/sw/bin/bunker-gate` compatibility)
//! 1. Ubuntu (`.deb` or Snap confinement)
//! 2. RHEL / Fedora / Rocky
//! 3. Debian / Arch Linux

use crate::adapters::app_isolation::{
    detect_firefox_family, ensure_isolation_dirs, prepare_app_isolation,
};
use anyhow::{Context, Result};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, BufRead, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Host NSS/DNS IPC sockets that can bypass an isolated `/etc/resolv.conf`
/// when visible inside a bunker mount namespace.
pub const HOST_DNS_BYPASS_SOCKETS: &[&str] = &[
    "/run/nscd/socket",
    "/var/run/nscd/socket",
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/systemd/resolve/io.systemd.Resolve.Monitor",
    "/run/avahi-daemon/socket",
];

/// Host NSS/DNS IPC socket directories to mask with read-only empty `tmpfs`
/// inside a bunker mount namespace.
#[allow(dead_code)]
pub const HOST_DNS_BYPASS_DIRS: &[&str] = &["/run/nscd", "/var/run/nscd", "/run/avahi-daemon"];

const MAX_FALLBACK_RESOLV_BYTES: u64 = 65_536;
const MAX_SELINUX_XATTR_BYTES: usize = 512;

/// Returns canonicalized paths of existing directories from `paths`,
/// deduplicated while preserving first-seen order.
#[cfg(test)]
pub(crate) fn collect_existing_canonical_dirs(paths: &[&Path]) -> Result<Vec<PathBuf>> {
    let mut seen = std::collections::HashSet::new();
    let mut dirs = Vec::new();
    for path in paths {
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(path)
            .with_context(|| format!("Failed to canonicalize directory '{}'", path.display()))?;
        if seen.insert(canon.clone()) {
            dirs.push(canon);
        }
    }
    Ok(dirs)
}

/// Inspects the given paths (following symlinks) and returns deduplicated Unix sockets
/// keyed by `(dev, ino)` while preserving first-seen order.
pub(crate) fn detect_live_host_dns_sockets_with(paths: &[&Path]) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut found = Vec::new();
    for path in paths {
        if let Ok(meta) = fs::metadata(path) {
            if meta.file_type().is_socket() && seen.insert((meta.dev(), meta.ino())) {
                found.push((*path).to_path_buf());
            }
        }
    }
    found
}

/// Detects live host NSS/DNS IPC sockets from [`HOST_DNS_BYPASS_SOCKETS`].
pub fn detect_live_host_dns_sockets() -> Vec<PathBuf> {
    let paths: Vec<&Path> = HOST_DNS_BYPASS_SOCKETS.iter().map(Path::new).collect();
    detect_live_host_dns_sockets_with(&paths)
}

fn print_unmasked_dns_sockets_warning(sockets: &[PathBuf]) {
    let list: Vec<String> = sockets.iter().map(|p| p.display().to_string()).collect();
    eprintln!(
        "\x1b[33m⚠️  [BUNKERDESK WARNING] Host NSS/DNS IPC socket(s) remain visible in this namespace ({}). Queries via nscd, systemd-resolved, or avahi may bypass the bunker's /etc/resolv.conf.\x1b[0m",
        list.join(", ")
    );
}

/// Bind-mounts `/dev/null` over every live host NSS/DNS IPC socket inside the
/// current mount namespace so applications cannot bypass the bunker's `/etc/resolv.conf`.
///
/// # Safety
///
/// Must be called after `unshare(CLONE_NEWNS)` and setting `/` to `MS_REC | MS_PRIVATE`
/// while still holding `CAP_SYS_ADMIN`. Fails closed on any mount error.
unsafe fn mask_host_dns_sockets() -> Result<()> {
    let c_dev_null = CString::new("/dev/null").context("CString /dev/null")?;
    for raw_path in HOST_DNS_BYPASS_SOCKETS {
        let Ok(meta) = fs::metadata(raw_path) else {
            continue;
        };
        if !meta.file_type().is_socket() {
            continue;
        }

        let canon = fs::canonicalize(raw_path)
            .with_context(|| format!("Failed to canonicalize DNS socket '{}'", raw_path))?;

        // Re-check without following symlinks: if an alias already masked the same inode
        // (e.g. /run/nscd/socket and /var/run/nscd/socket), canon is now /dev/null.
        let canon_meta = fs::symlink_metadata(&canon).with_context(|| {
            format!(
                "Failed to inspect canonical DNS socket '{}'",
                canon.display()
            )
        })?;
        if !canon_meta.file_type().is_socket() {
            continue;
        }

        let canon_str = canon.to_str().with_context(|| {
            format!("Non-UTF-8 canonical DNS socket path '{}'", canon.display())
        })?;
        let c_target = CString::new(canon_str).context("CString DNS socket target")?;
        if libc::mount(
            c_dev_null.as_ptr(),
            c_target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "Failed to mask host DNS socket '{}' by bind-mounting /dev/null: {}",
                canon.display(),
                err
            );
        }

        let after_meta = fs::metadata(&canon)
            .with_context(|| format!("Failed to verify masked DNS socket '{}'", canon.display()))?;
        if after_meta.file_type().is_socket() {
            anyhow::bail!(
                "CRITICAL SECURITY FAILURE: Host DNS socket '{}' is still a socket after masking!",
                canon.display()
            );
        }
    }
    Ok(())
}

fn read_fallback_resolv_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to inspect fallback '{}'", path.display()));
        }
    };
    if !meta.is_file() || meta.len() > MAX_FALLBACK_RESOLV_BYTES {
        return Ok(None);
    }
    let file = File::open(path)
        .with_context(|| format!("Failed to open fallback '{}'", path.display()))?;
    let mut buf = Vec::new();
    io::Read::read_to_end(
        &mut io::Read::take(file, MAX_FALLBACK_RESOLV_BYTES + 1),
        &mut buf,
    )
    .with_context(|| format!("Failed to read fallback '{}'", path.display()))?;
    if buf.len() as u64 > MAX_FALLBACK_RESOLV_BYTES {
        return Ok(None);
    }
    Ok(Some(buf))
}

fn path_to_cstring(path: &Path, label: &str) -> Result<CString> {
    let s = path
        .to_str()
        .with_context(|| format!("Non-UTF-8 {} path '{}'", label, path.display()))?;
    CString::new(s).with_context(|| format!("Invalid {} path '{}'", label, path.display()))
}

fn is_enoent(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ENOENT)
}

fn path_entry_exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if is_enoent(&e))
}

fn get_selinux_label(path: &Path) -> Option<Vec<u8>> {
    let c_path = path_to_cstring(path, "selinux").ok()?;
    let c_attr = CString::new("security.selinux").ok()?;
    let mut buf = vec![0u8; MAX_SELINUX_XATTR_BYTES];
    let n = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n > 0 {
        buf.truncate(n as usize);
        Some(buf)
    } else {
        None
    }
}

fn set_selinux_label(path: &Path, label: Option<&[u8]>) {
    let Some(bytes) = label else {
        return;
    };
    let (Ok(c_path), Ok(c_attr)) = (
        path_to_cstring(path, "selinux"),
        CString::new("security.selinux"),
    ) else {
        return;
    };
    unsafe {
        let _ = libc::lsetxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
        );
    }
}

/// Bind-mounts `src` onto `dst` and remounts the bind target read-only while
/// preserving existing `ST_NOSUID|ST_NODEV|ST_NOEXEC` and atime mount flags.
///
/// # Safety
///
/// Must be called inside a private mount namespace while holding `CAP_SYS_ADMIN`.
/// Fails closed on any mount or `statvfs` error.
unsafe fn bind_mount_file_readonly(src: &Path, dst: &Path) -> Result<()> {
    let c_src = path_to_cstring(src, "bind src")?;
    let c_dst = path_to_cstring(dst, "bind dst")?;
    if libc::mount(
        c_src.as_ptr(),
        c_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        anyhow::bail!(
            "Failed to bind-mount '{}' over '{}': {}",
            src.display(),
            dst.display(),
            err
        );
    }

    let mut st: libc::statvfs = std::mem::zeroed();
    if libc::statvfs(c_dst.as_ptr(), &mut st) != 0 {
        let err = io::Error::last_os_error();
        anyhow::bail!(
            "Failed to query statvfs on bind-mount '{}': {}",
            dst.display(),
            err
        );
    }

    let mut preserved: libc::c_ulong = 0;
    if (st.f_flag & libc::ST_NOSUID) != 0 {
        preserved |= libc::MS_NOSUID;
    }
    if (st.f_flag & libc::ST_NODEV) != 0 {
        preserved |= libc::MS_NODEV;
    }
    if (st.f_flag & libc::ST_NOEXEC) != 0 {
        preserved |= libc::MS_NOEXEC;
    }
    if (st.f_flag & libc::ST_NOATIME) != 0 {
        preserved |= libc::MS_NOATIME;
    }
    if (st.f_flag & libc::ST_NODIRATIME) != 0 {
        preserved |= libc::MS_NODIRATIME;
    }
    if (st.f_flag & libc::ST_RELATIME) != 0 {
        preserved |= libc::MS_RELATIME;
    }

    if libc::mount(
        std::ptr::null(),
        c_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | preserved,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        anyhow::bail!(
            "Failed to remount bind-mount '{}' read-only: {}",
            dst.display(),
            err
        );
    }
    Ok(())
}

struct DetachMountGuard {
    target: CString,
    active: bool,
}

impl DetachMountGuard {
    fn new(target: CString) -> Self {
        Self {
            target,
            active: true,
        }
    }

    fn detach_now(&mut self) {
        if self.active {
            self.active = false;
            unsafe {
                libc::umount2(self.target.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
}

impl Drop for DetachMountGuard {
    fn drop(&mut self) {
        self.detach_now();
    }
}

unsafe fn bind_mount_entry_ignore_enoent(
    src: &Path,
    dst: &Path,
    flags: libc::c_ulong,
) -> Result<()> {
    let c_src = path_to_cstring(src, "mirror src")?;
    let c_dst = path_to_cstring(dst, "mirror dst")?;
    if libc::mount(
        c_src.as_ptr(),
        c_dst.as_ptr(),
        std::ptr::null(),
        flags,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        if is_enoent(&err) {
            return Ok(());
        }
        anyhow::bail!(
            "Failed to bind-mount '{}' onto '{}': {}",
            src.display(),
            dst.display(),
            err
        );
    }
    Ok(())
}

unsafe fn mirror_runtime_entry(src: &Path, dst: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if is_enoent(&e) => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to inspect '{}'", src.display()));
        }
    };

    if meta.file_type().is_symlink() {
        let target = match fs::read_link(src) {
            Ok(t) => t,
            Err(e) if is_enoent(&e) => return Ok(()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to read symlink '{}'", src.display()));
            }
        };
        std::os::unix::fs::symlink(&target, dst).with_context(|| {
            format!(
                "Failed to recreate symlink '{}' -> '{}'",
                dst.display(),
                target.display()
            )
        })?;
    } else if meta.is_dir() {
        fs::create_dir(dst)
            .with_context(|| format!("Failed to create mirror dir '{}'", dst.display()))?;
        bind_mount_entry_ignore_enoent(src, dst, libc::MS_BIND | libc::MS_REC)?;
    } else {
        File::create(dst)
            .with_context(|| format!("Failed to create mirror mountpoint '{}'", dst.display()))?;
        bind_mount_entry_ignore_enoent(src, dst, libc::MS_BIND)?;
    }
    Ok(())
}

fn create_stub_dir(path: &Path, mode: u32, label: Option<&[u8]>) -> Result<()> {
    fs::create_dir(path)
        .with_context(|| format!("Failed to create stub directory '{}'", path.display()))?;
    set_selinux_label(path, label);
    fs::set_permissions(path, Permissions::from_mode(mode))
        .with_context(|| format!("Failed to chmod stub directory '{}'", path.display()))?;
    Ok(())
}

unsafe fn isolate_runtime_tree(
    target_dir: &Path,
    stage_root: &Path,
    handle_resolved: bool,
    resolv_src_opt: Option<&Path>,
) -> Result<()> {
    let target_label = get_selinux_label(target_dir);
    let resolve_files = ["stub-resolv.conf", "resolv.conf"];
    let mut fallback_contents: Vec<(&str, Option<Vec<u8>>)> = Vec::new();
    if handle_resolved && resolv_src_opt.is_none() {
        let resolve_dir = target_dir.join("systemd").join("resolve");
        for name in resolve_files {
            fallback_contents.push((name, read_fallback_resolv_bytes(&resolve_dir.join(name))?));
        }
    }

    let stage_old = stage_root.join("old");
    let stage_new = stage_root.join("new");
    fs::create_dir(&stage_old)
        .with_context(|| format!("Failed to create staging dir '{}'", stage_old.display()))?;
    fs::create_dir(&stage_new)
        .with_context(|| format!("Failed to create staging dir '{}'", stage_new.display()))?;

    let c_target = path_to_cstring(target_dir, "runtime target")?;
    let c_stage_old = path_to_cstring(&stage_old, "stage old")?;
    let c_stage_new = path_to_cstring(&stage_new, "stage new")?;
    let c_tmpfs = CString::new("tmpfs").context("CString tmpfs")?;
    let c_new_opts =
        CString::new("size=16m,nr_inodes=4096,mode=0755").context("CString runtime tmpfs opts")?;

    if libc::mount(
        c_target.as_ptr(),
        c_stage_old.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        let _ = fs::remove_dir(&stage_new);
        let _ = fs::remove_dir(&stage_old);
        anyhow::bail!(
            "Failed to bind-mount '{}' onto '{}': {}",
            target_dir.display(),
            stage_old.display(),
            err
        );
    }
    let mut old_guard = DetachMountGuard::new(c_stage_old.clone());

    if libc::mount(
        std::ptr::null(),
        c_stage_old.as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        old_guard.detach_now();
        let _ = fs::remove_dir(&stage_new);
        let _ = fs::remove_dir(&stage_old);
        anyhow::bail!(
            "Failed to mark staging mount '{}' private: {}",
            stage_old.display(),
            err
        );
    }

    if libc::mount(
        c_tmpfs.as_ptr(),
        c_stage_new.as_ptr(),
        c_tmpfs.as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c_new_opts.as_ptr().cast(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        old_guard.detach_now();
        let _ = fs::remove_dir(&stage_new);
        let _ = fs::remove_dir(&stage_old);
        anyhow::bail!(
            "Failed to mount staging tmpfs on '{}': {}",
            stage_new.display(),
            err
        );
    }
    let mut new_guard = DetachMountGuard::new(c_stage_new.clone());
    set_selinux_label(&stage_new, target_label.as_deref());

    let entries = fs::read_dir(&stage_old)
        .with_context(|| format!("Failed to read staging dir '{}'", stage_old.display()))?;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) if is_enoent(&e) => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to iterate staging dir '{}'", stage_old.display())
                });
            }
        };
        let name = entry.file_name();
        if name == "nscd" || name == "avahi-daemon" {
            continue;
        }
        let src_entry = stage_old.join(&name);
        let dst_entry = stage_new.join(&name);

        if handle_resolved && name == "systemd" {
            let meta = match fs::symlink_metadata(&src_entry) {
                Ok(m) => m,
                Err(e) if is_enoent(&e) => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("Failed to inspect '{}'", src_entry.display()));
                }
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let systemd_label = get_selinux_label(&src_entry);
                create_stub_dir(&dst_entry, 0o755, systemd_label.as_deref())?;

                let sub_entries = fs::read_dir(&src_entry).with_context(|| {
                    format!("Failed to read staging dir '{}'", src_entry.display())
                })?;
                for sub_res in sub_entries {
                    let sub_entry = match sub_res {
                        Ok(e) => e,
                        Err(e) if is_enoent(&e) => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("Failed to iterate staging dir '{}'", src_entry.display())
                            });
                        }
                    };
                    let sub_name = sub_entry.file_name();
                    if sub_name == "resolve" {
                        continue;
                    }
                    mirror_runtime_entry(&src_entry.join(&sub_name), &dst_entry.join(&sub_name))?;
                }

                let resolve_old = src_entry.join("resolve");
                let resolve_label = get_selinux_label(&resolve_old);
                let resolve_new = dst_entry.join("resolve");
                create_stub_dir(&resolve_new, 0o755, resolve_label.as_deref())?;

                if let Some(resolv_src) = resolv_src_opt {
                    for rf in resolve_files {
                        let dst = resolve_new.join(rf);
                        File::create(&dst).with_context(|| {
                            format!("Failed to create resolv mountpoint '{}'", dst.display())
                        })?;
                        fs::set_permissions(&dst, Permissions::from_mode(0o444)).with_context(
                            || format!("Failed to chmod resolv mountpoint '{}'", dst.display()),
                        )?;
                        bind_mount_file_readonly(resolv_src, &dst)?;
                    }
                } else {
                    for (rf, data) in &fallback_contents {
                        if let Some(bytes) = data {
                            let dst = resolve_new.join(rf);
                            fs::write(&dst, bytes).with_context(|| {
                                format!("Failed to write fallback resolv file '{}'", dst.display())
                            })?;
                            fs::set_permissions(&dst, Permissions::from_mode(0o444)).with_context(
                                || {
                                    format!(
                                        "Failed to chmod fallback resolv file '{}'",
                                        dst.display()
                                    )
                                },
                            )?;
                        }
                    }
                }

                fs::set_permissions(&resolve_new, Permissions::from_mode(0o555)).with_context(
                    || {
                        format!(
                            "Failed to set read-only mode on '{}'",
                            resolve_new.display()
                        )
                    },
                )?;
                fs::set_permissions(&dst_entry, Permissions::from_mode(0o555)).with_context(
                    || format!("Failed to set read-only mode on '{}'", dst_entry.display()),
                )?;
                continue;
            }
        }

        mirror_runtime_entry(&src_entry, &dst_entry)?;
    }

    for stub in ["nscd", "avahi-daemon"] {
        let stub_label = get_selinux_label(&stage_old.join(stub));
        create_stub_dir(&stage_new.join(stub), 0o555, stub_label.as_deref())?;
    }

    if libc::mount(
        std::ptr::null(),
        c_stage_new.as_ptr(),
        std::ptr::null(),
        libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_RDONLY,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        anyhow::bail!(
            "Failed to remount staging tmpfs '{}' read-only: {}",
            stage_new.display(),
            err
        );
    }

    if libc::mount(
        c_stage_new.as_ptr(),
        c_target.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        anyhow::bail!(
            "Failed to install private runtime tree onto '{}': {}",
            target_dir.display(),
            err
        );
    }

    new_guard.detach_now();
    old_guard.detach_now();
    let _ = fs::remove_dir(&stage_new);
    let _ = fs::remove_dir(&stage_old);
    Ok(())
}

/// Isolates host NSS/DNS IPC socket directories and `/etc/resolv.conf` inside
/// the current private mount namespace using a private read-only `/run` tree.
///
/// # Safety
///
/// Must be called after `unshare(CLONE_NEWNS)` and setting `/` to `MS_REC | MS_PRIVATE`
/// while still holding `CAP_SYS_ADMIN`. Fails closed on any mount or verification error.
unsafe fn isolate_mount_ns_dns(netns_name: &str) -> Result<()> {
    let resolv_source = format!("/etc/netns/{}/resolv.conf", netns_name);
    let resolv_source_path = Path::new(&resolv_source);
    let resolv_src_opt = match fs::symlink_metadata(resolv_source_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                anyhow::bail!(
                    "Security violation: '{}' must be a regular non-symlink file before bind-mount",
                    resolv_source
                );
            }
            Some(resolv_source_path)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| {
                format!("Failed to inspect bunker resolv.conf '{}'", resolv_source)
            });
        }
    };

    let c_tmpfs = CString::new("tmpfs").context("CString tmpfs")?;
    let c_sys = CString::new("/sys").context("CString /sys")?;
    let c_stage_opts =
        CString::new("size=256k,mode=0700").context("CString staging tmpfs options")?;
    if libc::mount(
        c_tmpfs.as_ptr(),
        c_sys.as_ptr(),
        c_tmpfs.as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        c_stage_opts.as_ptr().cast(),
    ) != 0
    {
        let err = io::Error::last_os_error();
        anyhow::bail!("Failed to mount staging tmpfs on '/sys': {}", err);
    }
    let stage_guard = DetachMountGuard::new(c_sys);
    let stage_root = Path::new("/sys");

    isolate_runtime_tree(Path::new("/run"), stage_root, true, resolv_src_opt)?;

    if let Ok(meta) = fs::symlink_metadata("/var/run") {
        if !meta.file_type().is_symlink() && meta.is_dir() {
            let var_run_canon =
                fs::canonicalize("/var/run").context("Failed to canonicalize '/var/run'")?;
            if var_run_canon != Path::new("/run") {
                isolate_runtime_tree(Path::new("/var/run"), stage_root, false, resolv_src_opt)?;
            }
        }
    }

    drop(stage_guard);

    for stub in ["/run/nscd", "/run/avahi-daemon"] {
        let stub_path = Path::new(stub);
        if stub_path.is_dir()
            && fs::read_dir(stub_path)
                .with_context(|| format!("Failed to verify masked DNS dir '{}'", stub))?
                .next()
                .is_some()
        {
            anyhow::bail!(
                "CRITICAL SECURITY FAILURE: Host DNS socket directory '{}' is not empty after private /run isolation!",
                stub
            );
        }
    }

    for sock_path in [
        "/run/systemd/resolve/io.systemd.Resolve",
        "/run/systemd/resolve/io.systemd.Resolve.Monitor",
    ] {
        if path_entry_exists(Path::new(sock_path)) {
            anyhow::bail!(
                "CRITICAL SECURITY FAILURE: systemd-resolved socket '{}' is still visible after private /run isolation!",
                sock_path
            );
        }
    }

    if let Some(resolv_src) = resolv_src_opt {
        let etc_resolv = Path::new("/etc/resolv.conf");
        if etc_resolv.exists() {
            let dst_meta =
                fs::metadata(etc_resolv).context("Failed to inspect '/etc/resolv.conf'")?;
            let src_meta = fs::metadata(resolv_src)
                .with_context(|| format!("Failed to inspect '{}'", resolv_source))?;
            if dst_meta.dev() != src_meta.dev() || dst_meta.ino() != src_meta.ino() {
                bind_mount_file_readonly(resolv_src, etc_resolv)?;
            }
        }
    }

    mask_host_dns_sockets()?;
    Ok(())
}

/// Isolation and compatibility options for executing a process inside a bunker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecIsolationOptions {
    /// Enable Canonical Snap / AppArmor compatibility mode (`--compat-snap`).
    pub compat_snap: bool,
    /// Opt-in to share host `DBUS_SESSION_BUS_ADDRESS` inside the bunker (`--share-dbus`).
    pub share_dbus: bool,
    /// Opt-in to completely disable D-Bus (`unix:path=/dev/null`) without spawning a per-bunker daemon (`--no-dbus`).
    pub no_dbus: bool,
    /// Opt-in to disable XDG and browser profile isolation (`--host-profile`).
    pub host_profile: bool,
    /// Opt-in to pass only minimal CLI/service environment variables without desktop/GUI vars (`--minimal-env`).
    pub minimal_env: bool,
}

impl ExecIsolationOptions {
    /// Returns `true` when an isolated per-bunker `dbus-daemon` session bus should be used.
    pub fn uses_isolated_dbus(self) -> bool {
        !self.minimal_env && !self.compat_snap && !self.share_dbus && !self.no_dbus
    }

    /// Returns `true` when the Snap D-Bus proxy on an abstract socket should mediate D-Bus.
    pub fn uses_snap_dbus_proxy(self) -> bool {
        self.compat_snap && !self.minimal_env && !self.share_dbus && !self.no_dbus
    }

    /// Returns `true` when the caller's host `DBUS_SESSION_BUS_ADDRESS` should be forwarded.
    pub fn uses_host_dbus(self) -> bool {
        self.share_dbus
    }
}

/// Null D-Bus address used to hermetically block GLib/GIO fallback to `$XDG_RUNTIME_DIR/bus`.
pub const BLOCKED_DBUS_ADDRESS: &str = "unix:path=/dev/null";

/// Marker file created by the NixOS module or `bunker setup` when passwordless gateway rules are active.
pub const NIXOS_GATEWAY_MARKER: &str = "/etc/bunkerdesk/gateway-ready";

/// Primary sudoers drop-in rule path (`zz-` prefix ensures precedence over earlier drop-ins).
pub const SUDOERS_RULE_PRIMARY: &str = "/etc/sudoers.d/zz-bunkerdesk";

/// Legacy sudoers drop-in rule path.
pub const SUDOERS_RULE_LEGACY: &str = "/etc/sudoers.d/bunkerdesk";

/// NixOS setuid sudo wrapper path.
pub const NIXOS_SUDO_WRAPPER: &str = "/run/wrappers/bin/sudo";

/// Canonical NixOS system profile path for the `bunker` binary.
pub const NIXOS_SYSTEM_BUNKER: &str = "/run/current-system/sw/bin/bunker";

/// Resolves the `sudo` executable path, preferring the NixOS setuid wrapper when present.
pub(crate) fn resolve_sudo_program_with(wrapper_path: &Path) -> PathBuf {
    if wrapper_path.is_file() {
        wrapper_path.to_path_buf()
    } else {
        PathBuf::from("sudo")
    }
}

fn resolve_sudo_program() -> PathBuf {
    resolve_sudo_program_with(Path::new(NIXOS_SUDO_WRAPPER))
}

/// Resolves the `bunker` executable path for `sudo` invocation.
///
/// On NixOS, `/proc/self/exe` resolves into `/nix/store/...`, whereas `sudoers` rules
/// whitelist `/run/current-system/sw/bin/bunker`. Comparing `(dev, ino)` via `fs::metadata`
/// (following symlinks) maps the system binary back to its whitelisted path without
/// colliding with unprivileged dev/test binaries.
pub(crate) fn resolve_gateway_bunker_exe_with(self_exe: &Path, system_bunker: &Path) -> PathBuf {
    if let (Ok(self_meta), Ok(sys_meta)) = (fs::metadata(self_exe), fs::metadata(system_bunker)) {
        if self_meta.dev() == sys_meta.dev() && self_meta.ino() == sys_meta.ino() {
            return system_bunker.to_path_buf();
        }
    }
    self_exe.to_path_buf()
}

fn resolve_gateway_bunker_exe(self_exe: &Path) -> PathBuf {
    resolve_gateway_bunker_exe_with(self_exe, Path::new(NIXOS_SYSTEM_BUNKER))
}

/// Returns `true` when passwordless `bunker` gateway execution is configured on the host.
pub(crate) fn is_gateway_configured_with(
    sudoers_primary: &Path,
    sudoers_legacy: &Path,
    marker: &Path,
) -> bool {
    sudoers_primary.exists() || sudoers_legacy.exists() || marker.exists()
}

pub(crate) fn is_gateway_configured() -> bool {
    is_gateway_configured_with(
        Path::new(SUDOERS_RULE_PRIMARY),
        Path::new(SUDOERS_RULE_LEGACY),
        Path::new(NIXOS_GATEWAY_MARKER),
    )
}

/// Desktop, audio, and locale environment variables preserved across the privilege boundary.
const PASSTHROUGH_ENV_VARS: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "PULSE_SERVER",
    "PIPEWIRE_REMOTE",
    "LANG",
    "LC_ALL",
    "LOCALE_ARCHIVE",
    "TZ",
    "TZDIR",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_TIME",
    "LC_NUMERIC",
    "LC_COLLATE",
    "LC_MONETARY",
    "PATH",
    "TERM",
    "MOZ_NO_REMOTE",
    "MOZ_DISABLE_RDD_SANDBOX",
    "MOZ_X11_EGL",
    "MOZ_DBUS_REMOTE",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
    "DESKTOP_SESSION",
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
    "QT_QPA_PLATFORM",
    "QT_QPA_PLATFORMTHEME",
    "GTK_THEME",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    "LIBVA_DRM_DEVICE",
];

/// Minimal CLI/service environment variables preserved when `--minimal-env` is active.
const MINIMAL_PASSTHROUGH_ENV_VARS: &[&str] = &[
    "PATH",
    "TERM",
    "LANG",
    "LC_ALL",
    "LOCALE_ARCHIVE",
    "TZ",
    "TZDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
];

/// Validates that `netns_name` contains only safe alphanumeric, dash, or underscore characters.
///
/// # Arguments
///
/// * `netns_name` - Candidate network namespace name.
///
/// # Errors
///
/// Returns an error if the name is empty or contains path-traversal characters.
pub fn validate_netns_name(netns_name: &str) -> Result<()> {
    if netns_name.is_empty()
        || !netns_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        anyhow::bail!(
            "Invalid network namespace name '{}': only alphanumeric, '-', and '_' are allowed.",
            netns_name
        );
    }
    Ok(())
}

/// Validates an environment variable name according to POSIX and Linux naming constraints.
///
/// Must be non-empty, start with an ASCII letter or underscore, and consist exclusively
/// of ASCII alphanumeric characters and underscores (`[a-zA-Z_][a-zA-Z0-9_]*`).
///
/// # Arguments
///
/// * `name` - Variable name to validate.
///
/// # Errors
///
/// Returns an error if the name is empty or contains forbidden characters.
pub fn validate_env_var_name(name: &str) -> Result<()> {
    if name.is_empty() {
        anyhow::bail!("Environment variable name cannot be empty");
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphabetic() && first != '_' {
        anyhow::bail!(
            "Invalid environment variable name '{}': must start with an ASCII letter or underscore",
            name
        );
    }
    for c in chars {
        if !c.is_ascii_alphanumeric() && c != '_' {
            anyhow::bail!(
                "Invalid character '{}' in environment variable name '{}': only alphanumeric and '_' are permitted",
                c,
                name
            );
        }
    }
    Ok(())
}

/// Parses an `--env` argument which may be either `KEY=VALUE` or `KEY`.
///
/// If `KEY=VALUE` is supplied, extracts the key and explicit value.
/// If only `KEY` is supplied, fetches the value securely from the host process environment (`std::env::var`).
/// This ensures sensitive credentials never appear in command-line arguments (`/proc/[pid]/cmdline`).
///
/// # Arguments
///
/// * `arg` - Argument string in `KEY=VALUE` or `KEY` format.
///
/// # Returns
///
/// Tuple of `(KEY, VALUE)` strings.
///
/// # Errors
///
/// Returns an error if the variable name is invalid or if a key without `=` is not set in the host environment.
pub fn parse_env_pair_or_import(arg: &str) -> Result<(String, String)> {
    if let Some((k, v)) = arg.split_once('=') {
        let key = k.trim();
        validate_env_var_name(key)?;
        Ok((key.to_string(), v.to_string()))
    } else {
        let key = arg.trim();
        validate_env_var_name(key)?;
        match std::env::var(key) {
            Ok(v) => Ok((key.to_string(), v)),
            Err(_) => anyhow::bail!(
                "Environment variable '{}' requested via --env is not set in host environment",
                key
            ),
        }
    }
}

/// Parses a user-supplied environment file (`--env-file`) into `(KEY, VALUE)` pairs.
///
/// Skips comments (lines starting with `#`) and empty lines. Supports optional `export ` prefix
/// and unquotes values enclosed in double or single quotes.
///
/// # Arguments
///
/// * `path` - Filesystem path to the environment file.
///
/// # Returns
///
/// Vector of parsed `(KEY, VALUE)` pairs.
///
/// # Errors
///
/// Returns an error if the file cannot be read, contains malformed lines without `=`, or has invalid variable names.
pub fn parse_user_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read environment file '{}'", path.display()))?;

    let mut pairs = Vec::new();
    for (line_num, raw_line) in content.lines().enumerate() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let (k, v) = line.split_once('=').with_context(|| {
            format!(
                "Malformed line {} in '{}': expected 'KEY=VALUE', found '{}'",
                line_num + 1,
                path.display(),
                line
            )
        })?;

        let key = k.trim();
        validate_env_var_name(key)?;

        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }

        pairs.push((key.to_string(), val.to_string()));
    }

    Ok(pairs)
}

/// Resolves a secure runtime directory for ephemeral environment files, falling back to
/// `/tmp/bunkerdesk-<uid>` if `XDG_RUNTIME_DIR` and `/run/user/<uid>` are unavailable.
pub(crate) fn resolve_ephemeral_runtime_dir(xdg: Option<&str>, uid: u32) -> Result<PathBuf> {
    if let Some(dir) = bunker_ipc::find_live_user_runtime_dir(xdg, uid) {
        Ok(dir)
    } else {
        bunker_ipc::ensure_fallback_user_runtime_dir(uid)
    }
}

/// RAII guard managing a secure, ephemeral environment file stored in volatile memory (`tmpfs`).
///
/// The file is created with strict `0600` permissions (`-rw-------`) in the user's
/// `XDG_RUNTIME_DIR` or `/run/user/<uid>`, ensuring credentials never touch persistent disk storage
/// and are completely protected against snooping by unprivileged local users.
///
/// The guard automatically unlinks the file on `Drop` unless explicitly disarmed.
#[derive(Debug)]
pub struct EphemeralEnvGuard {
    path: PathBuf,
    active: bool,
}

impl EphemeralEnvGuard {
    /// Creates a new ephemeral environment file and writes null-separated `(KEY, VALUE)` pairs.
    ///
    /// # Arguments
    ///
    /// * `uid` - UID of the current user.
    /// * `env_pairs` - Slice of `(KEY, VALUE)` environment variables to serialize.
    ///
    /// # Returns
    ///
    /// An active `EphemeralEnvGuard` containing the path to the newly created file.
    ///
    /// # Errors
    ///
    /// Returns an error if the runtime directory cannot be resolved or file creation fails.
    pub fn create(uid: u32, env_pairs: &[(String, String)]) -> Result<Self> {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let runtime_dir = resolve_ephemeral_runtime_dir(xdg.as_deref(), uid)?;

        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let file_path = runtime_dir.join(format!("bunkerdesk-exec-{}-{}.env", pid, count));

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file_path)
            .with_context(|| {
                format!(
                    "Failed to create secure ephemeral environment file at '{}'",
                    file_path.display()
                )
            })?;

        use std::io::Write;
        for (k, v) in env_pairs {
            file.write_all(k.as_bytes())?;
            file.write_all(b"\0")?;
            file.write_all(v.as_bytes())?;
            file.write_all(b"\0")?;
        }
        file.flush()?;

        Ok(Self {
            path: file_path,
            active: true,
        })
    }

    /// Returns the filesystem path to the ephemeral environment file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Disarms the RAII guard so that the file is not unlinked upon drop (e.g., when ownership
    /// is transferred to the consuming child process).
    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for EphemeralEnvGuard {
    fn drop(&mut self) {
        if self.active && self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Reads, validates, and immediately unlinks an ephemeral environment file.
///
/// Performs strict security checks:
/// 1. Inspects `symlink_metadata` to guarantee the path is NOT a symbolic link.
/// 2. Verifies file ownership matches `expected_uid` or root (`UID 0`).
/// 3. Ensures permissions do not allow group or world read/write (`mode & 0o077 == 0`).
/// 4. Immediately deletes the file (`fs::remove_file`) to minimize window of exposure.
///
/// # Arguments
///
/// * `path` - Path to the ephemeral environment file.
/// * `expected_uid` - Optional expected owner UID (e.g. current target user).
///
/// # Returns
///
/// Vector of parsed `(KEY, VALUE)` environment variables.
///
/// # Errors
///
/// Returns an error if the path violates security constraints or cannot be parsed.
pub fn read_and_consume_ephemeral_env(
    path: &Path,
    expected_uid: Option<u32>,
) -> Result<Vec<(String, String)>> {
    const MAX_EPHEMERAL_ENV_BYTES: u64 = 1_048_576;

    if expected_uid == Some(0) {
        anyhow::bail!(
            "Security violation: Refusing to consume ephemeral env file '{}' as UID 0",
            path.display()
        );
    }

    let lmeta = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to inspect ephemeral env file '{}'", path.display()))?;

    if lmeta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: Ephemeral env path '{}' is a symbolic link!",
            path.display()
        );
    }

    if !lmeta.is_file() {
        anyhow::bail!(
            "Security violation: Ephemeral env path '{}' is not a regular file!",
            path.display()
        );
    }

    let lmode = lmeta.permissions().mode();
    if lmode & 0o077 != 0 {
        anyhow::bail!(
            "Security violation: Ephemeral env file '{}' has excessive permissions ({:04o}); must be 0600",
            path.display(),
            lmode & 0o777
        );
    }

    if lmeta.nlink() != 1 {
        anyhow::bail!(
            "Security violation: Ephemeral env file '{}' has unexpected hardlink count ({}); must be 1",
            path.display(),
            lmeta.nlink()
        );
    }

    if lmeta.len() > MAX_EPHEMERAL_ENV_BYTES {
        anyhow::bail!(
            "Security violation: Ephemeral env file '{}' exceeds maximum size ({} > {})",
            path.display(),
            lmeta.len(),
            MAX_EPHEMERAL_ENV_BYTES
        );
    }

    let luid = lmeta.uid();
    if let Some(exp_uid) = expected_uid {
        if luid != exp_uid {
            anyhow::bail!(
                "Security violation: Ephemeral env file '{}' is owned by UID {}, expected UID {}",
                path.display(),
                luid,
                exp_uid
            );
        }
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("Failed to open ephemeral env file '{}'", path.display()))?;

    let fmeta = file.metadata().with_context(|| {
        format!(
            "Failed to inspect opened ephemeral env file '{}'",
            path.display()
        )
    })?;

    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        anyhow::bail!(
            "Security violation: Ephemeral env file '{}' changed between metadata check and open",
            path.display()
        );
    }

    if !fmeta.is_file() {
        anyhow::bail!(
            "Security violation: Opened ephemeral env path '{}' is not a regular file!",
            path.display()
        );
    }

    let fmode = fmeta.permissions().mode();
    if fmode & 0o077 != 0 {
        anyhow::bail!(
            "Security violation: Opened ephemeral env file '{}' has excessive permissions ({:04o}); must be 0600",
            path.display(),
            fmode & 0o777
        );
    }

    if fmeta.nlink() != 1 {
        anyhow::bail!(
            "Security violation: Opened ephemeral env file '{}' has unexpected hardlink count ({}); must be 1",
            path.display(),
            fmeta.nlink()
        );
    }

    if fmeta.len() > MAX_EPHEMERAL_ENV_BYTES {
        anyhow::bail!(
            "Security violation: Opened ephemeral env file '{}' exceeds maximum size ({} > {})",
            path.display(),
            fmeta.len(),
            MAX_EPHEMERAL_ENV_BYTES
        );
    }

    let fuid = fmeta.uid();
    if let Some(exp_uid) = expected_uid {
        if fuid != exp_uid {
            anyhow::bail!(
                "Security violation: Opened ephemeral env file '{}' is owned by UID {}, expected UID {}",
                path.display(),
                fuid,
                exp_uid
            );
        }
    }

    let mut bytes = Vec::new();
    io::Read::read_to_end(
        &mut io::Read::take(file, MAX_EPHEMERAL_ENV_BYTES + 1),
        &mut bytes,
    )
    .with_context(|| format!("Failed to read ephemeral env file '{}'", path.display()))?;

    if (bytes.len() as u64) > MAX_EPHEMERAL_ENV_BYTES {
        anyhow::bail!(
            "Security violation: Ephemeral env file '{}' grew past maximum size ({})",
            path.display(),
            MAX_EPHEMERAL_ENV_BYTES
        );
    }

    // Delete immediately after reading into memory
    let _ = fs::remove_file(path);

    let mut pairs = Vec::new();
    let mut chunks = bytes.split(|&b| b == 0);
    while let Some(k_bytes) = chunks.next() {
        if k_bytes.is_empty() {
            break;
        }
        let k = std::str::from_utf8(k_bytes).context("Invalid UTF-8 in ephemeral env key")?;
        let v_bytes = chunks
            .next()
            .context("Missing null-delimited value for ephemeral env key")?;
        let v = std::str::from_utf8(v_bytes).context("Invalid UTF-8 in ephemeral env value")?;
        pairs.push((k.to_string(), v.to_string()));
    }

    Ok(pairs)
}

/// Helper entrypoint invoked inside a namespace or execution gateway to load environment
/// variables from an ephemeral file and replace the current process image with the target command.
///
/// # Arguments
///
/// * `env_file_path` - Path to the ephemeral environment file created by `bunker exec`.
/// * `netns_name` - Target bunker network namespace name.
/// * `command` - Target command binary to execute.
/// * `args` - Arguments passed to `command`.
/// * `isolation` - Isolation options (`--compat-snap`, `--share-dbus`, `--no-dbus`).
///
/// # Errors
///
/// Returns an error if the ephemeral file cannot be securely read or if `execvp` fails.
pub fn exec_runner(
    env_file_path: &Path,
    netns_name: &str,
    command: &str,
    args: &[String],
    isolation: ExecIsolationOptions,
) -> Result<()> {
    let current_uid = unsafe { libc::geteuid() };
    let env_pairs = read_and_consume_ephemeral_env(env_file_path, Some(current_uid))?;

    let mut cmd = Command::new(command);
    cmd.args(args);
    for (k, v) in &env_pairs {
        if k == "BUNKERDESK_HOST_DBUS_ADDRESS" {
            continue;
        }
        cmd.env(k, v);
    }
    cmd.env_remove("BUNKERDESK_HOST_DBUS_ADDRESS");

    if isolation.uses_host_dbus() {
        // Preserves host DBUS_SESSION_BUS_ADDRESS from env_pairs
    } else if isolation.uses_isolated_dbus() {
        let dbus_addr = ensure_bunker_dbus_daemon(netns_name, current_uid, &env_pairs);
        cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr);
    } else if isolation.uses_snap_dbus_proxy() {
        let dbus_addr =
            super::snap_dbus_proxy::ensure_snap_dbus_proxy(netns_name, current_uid, &env_pairs);
        cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr);
    } else {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", BLOCKED_DBUS_ADDRESS);
    }

    if !isolation.compat_snap {
        let live_dns_sockets = detect_live_host_dns_sockets();
        if !live_dns_sockets.is_empty() {
            print_unmasked_dns_sockets_warning(&live_dns_sockets);
        }
    }

    let err = cmd.exec();
    anyhow::bail!("Failed to execute '{}' in bunker: {}", command, err);
}

/// User identity credentials resolved for dropping privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUser {
    /// Linux User ID.
    pub uid: u32,
    /// Linux Primary Group ID.
    pub gid: u32,
    /// Login username.
    pub username: String,
    /// Absolute path to user home directory.
    pub home_dir: String,
}

/// Resolves the target unprivileged user identity (`TargetUser`) to drop into.
///
/// When invoked under `sudo`, inspects `SUDO_UID` / `SUDO_GID` / `SUDO_USER`, falling back
/// to UID 1000 (standard primary desktop user) if running directly as root.
pub fn resolve_target_user(
    explicit_uid: Option<u32>,
    explicit_gid: Option<u32>,
    explicit_user: Option<&str>,
) -> Result<TargetUser> {
    let uid = explicit_uid
        .or_else(|| std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
        .unwrap_or_else(|| {
            let current = unsafe { libc::getuid() };
            if current == 0 {
                1000
            } else {
                current
            }
        });

    let gid = explicit_gid
        .or_else(|| std::env::var("SUDO_GID").ok().and_then(|s| s.parse().ok()))
        .unwrap_or_else(|| {
            let current = unsafe { libc::getgid() };
            if current == 0 {
                100
            } else {
                current
            }
        });

    // Query NSS passwd database for accurate username and home directory
    let (pw_name, pw_home) = unsafe {
        let pwd = libc::getpwuid(uid);
        if !pwd.is_null() {
            let name = std::ffi::CStr::from_ptr((*pwd).pw_name)
                .to_string_lossy()
                .into_owned();
            let dir = std::ffi::CStr::from_ptr((*pwd).pw_dir)
                .to_string_lossy()
                .into_owned();
            (Some(name), Some(dir))
        } else {
            (None, None)
        }
    };

    let username = explicit_user
        .map(ToString::to_string)
        .or_else(|| std::env::var("SUDO_USER").ok())
        .or(pw_name)
        .unwrap_or_else(|| "user".to_string());

    let home_dir = pw_home.unwrap_or_else(|| format!("/home/{}", username));

    if uid == 0 || gid == 0 {
        anyhow::bail!(
            "Security violation: Refusing to resolve privileged target identity (uid={}, gid={})",
            uid,
            gid
        );
    }

    Ok(TargetUser {
        uid,
        gid,
        username,
        home_dir,
    })
}

/// Resolves and authenticates the target user strictly from `SUDO_UID` and NSS `getpwuid`.
///
/// Rejects missing, unparseable, or zero `SUDO_UID`, missing NSS entries, `pw_gid == 0`,
/// and any CLI-supplied `uid`/`gid`/`user` that disagrees with the authoritative NSS record.
pub fn resolve_authenticated_sudo_user_from(
    sudo_uid_raw: Option<&str>,
    cli_uid: Option<u32>,
    cli_gid: Option<u32>,
    cli_user: Option<&str>,
) -> Result<TargetUser> {
    let raw = sudo_uid_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("Security violation: Missing SUDO_UID for internal-enter")
        })?;
    let uid: u32 = raw
        .parse()
        .with_context(|| format!("Security violation: Invalid SUDO_UID '{}'", raw))?;
    if uid == 0 {
        anyhow::bail!("Security violation: SUDO_UID must be non-zero");
    }

    let (pw_gid, pw_name, pw_home) = unsafe {
        let pwd = libc::getpwuid(uid);
        if pwd.is_null() {
            anyhow::bail!(
                "Security violation: No NSS passwd entry found for SUDO_UID {}",
                uid
            );
        }
        let gid = (*pwd).pw_gid;
        if gid == 0 {
            anyhow::bail!(
                "Security violation: NSS primary GID for SUDO_UID {} is 0",
                uid
            );
        }
        if (*pwd).pw_name.is_null() || (*pwd).pw_dir.is_null() {
            anyhow::bail!(
                "Security violation: Incomplete NSS passwd entry for SUDO_UID {}",
                uid
            );
        }
        let name = std::ffi::CStr::from_ptr((*pwd).pw_name)
            .to_string_lossy()
            .into_owned();
        let dir = std::ffi::CStr::from_ptr((*pwd).pw_dir)
            .to_string_lossy()
            .into_owned();
        (gid, name, dir)
    };

    if let Some(u) = cli_uid {
        if u != uid {
            anyhow::bail!(
                "Security violation: CLI --uid ({}) does not match SUDO_UID ({})",
                u,
                uid
            );
        }
    }
    if let Some(g) = cli_gid {
        if g != pw_gid {
            anyhow::bail!(
                "Security violation: CLI --gid ({}) does not match NSS GID ({}) for SUDO_UID {}",
                g,
                pw_gid,
                uid
            );
        }
    }
    if let Some(name) = cli_user {
        if name != pw_name {
            anyhow::bail!(
                "Security violation: CLI --user ('{}') does not match NSS username ('{}') for SUDO_UID {}",
                name,
                pw_name,
                uid
            );
        }
    }

    Ok(TargetUser {
        uid,
        gid: pw_gid,
        username: pw_name,
        home_dir: pw_home,
    })
}

/// Resolves and authenticates the target user from the process `SUDO_UID` environment variable.
pub fn resolve_authenticated_sudo_user(
    cli_uid: Option<u32>,
    cli_gid: Option<u32>,
    cli_user: Option<&str>,
) -> Result<TargetUser> {
    let sudo_uid = std::env::var("SUDO_UID").ok();
    resolve_authenticated_sudo_user_from(sudo_uid.as_deref(), cli_uid, cli_gid, cli_user)
}

/// Collects the caller's desktop, audio, and (optionally) D-Bus environment variables for
/// injection into the bunker.
///
/// By default (`share_dbus = false`), `DBUS_SESSION_BUS_ADDRESS` is NOT forwarded into the
/// bunker to prevent GUI applications from attaching to existing host instances.
///
/// # Arguments
///
/// * `uid` - Target user UID.
/// * `username` - Target username.
/// * `home_dir` - Target user home directory.
/// * `share_dbus` - Opt-in flag to forward `DBUS_SESSION_BUS_ADDRESS`.
///
/// # Returns
///
/// Vector of `(KEY, VALUE)` environment variable pairs.
pub fn collect_desktop_env(
    uid: u32,
    username: &str,
    home_dir: &str,
    share_dbus: bool,
    minimal_env: bool,
) -> Vec<(String, String)> {
    let mut env_pairs = Vec::new();
    let xdg_env = std::env::var("XDG_RUNTIME_DIR").ok();
    let fallback_dir = format!("/tmp/bunkerdesk-{}", uid);
    let runtime_dir =
        if let Some(p) = bunker_ipc::find_live_user_runtime_dir(xdg_env.as_deref(), uid) {
            p.to_string_lossy().into_owned()
        } else if unsafe { libc::geteuid() } == uid {
            bunker_ipc::ensure_fallback_user_runtime_dir(uid)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(fallback_dir)
        } else if bunker_ipc::is_secure_user_runtime_dir(Path::new(&fallback_dir), uid) {
            fallback_dir
        } else {
            format!("/run/user/{}", uid)
        };

    env_pairs.push(("HOME".to_string(), home_dir.to_string()));
    env_pairs.push(("USER".to_string(), username.to_string()));
    env_pairs.push(("LOGNAME".to_string(), username.to_string()));

    if minimal_env {
        if share_dbus {
            env_pairs.push(("XDG_RUNTIME_DIR".to_string(), runtime_dir.clone()));
            let dbus_addr = std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| format!("unix:path={}/bus", runtime_dir));
            env_pairs.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), dbus_addr));
        } else {
            env_pairs.push((
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                BLOCKED_DBUS_ADDRESS.to_string(),
            ));
        }

        for &key in MINIMAL_PASSTHROUGH_ENV_VARS {
            if let Ok(val) = std::env::var(key) {
                if !val.is_empty() {
                    env_pairs.push((key.to_string(), val));
                }
            }
        }

        return env_pairs;
    }

    env_pairs.push(("XDG_RUNTIME_DIR".to_string(), runtime_dir.clone()));

    if share_dbus {
        let dbus_addr = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("unix:path={}/bus", runtime_dir));
        env_pairs.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), dbus_addr));
    } else {
        env_pairs.push((
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            BLOCKED_DBUS_ADDRESS.to_string(),
        ));
        env_pairs.push(("GTK_USE_PORTAL".to_string(), "0".to_string()));
    }

    for &key in PASSTHROUGH_ENV_VARS {
        if key == "XDG_RUNTIME_DIR" || key == "DBUS_SESSION_BUS_ADDRESS" {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() {
                env_pairs.push((key.to_string(), val));
            }
        }
    }

    env_pairs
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

fn ensure_0700_non_symlink_dir(dir: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("Failed to create directory '{}'", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to inspect directory '{}'", dir.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: D-Bus socket directory '{}' is a symlink",
            dir.display()
        );
    }
    if !meta.is_dir() {
        anyhow::bail!("Path '{}' is not a directory", dir.display());
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set 0700 on '{}'", dir.display()))?;
    Ok(())
}

/// Builds a per-bunker D-Bus Unix socket path strictly shorter than 100 bytes.
pub(crate) fn build_dbus_socket_path(
    runtime_dir: Option<&str>,
    uid: u32,
    netns_name: &str,
    netns_ino: u64,
) -> PathBuf {
    let filename = format!("sbus-{}-{}.sock", netns_name, netns_ino);
    if let Some(rt) = runtime_dir.filter(|s| !s.is_empty()) {
        let candidate = Path::new(rt)
            .join("bunkerdesk")
            .join("dbus")
            .join(&filename);
        if candidate.as_os_str().len() < 100 {
            return candidate;
        }
    }
    let fallback_dir = PathBuf::from(format!("/tmp/bunkerdesk-{}/dbus", uid));
    let candidate = fallback_dir.join(&filename);
    if candidate.as_os_str().len() < 100 {
        return candidate;
    }
    // Truncate netns_name if still >= 100 bytes to stay safely below UNIX_PATH_MAX (108)
    let overhead = fallback_dir.as_os_str().len() + 1 + format!("sbus--{}.sock", netns_ino).len();
    let max_ns_len = 99usize.saturating_sub(overhead).max(1);
    let short_ns: String = netns_name.chars().take(max_ns_len).collect();
    fallback_dir.join(format!("sbus-{}-{}.sock", short_ns, netns_ino))
}

fn escape_xml_text(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Builds a minimal sterile `dbus-daemon` XML configuration without any service directories
/// so that host D-Bus-activated services (such as `gvfs*`, portals, or `dconf-service`) are never spawned.
pub(crate) fn build_sterile_dbus_config_xml(sock_path: &Path) -> String {
    let escaped_sock = escape_xml_text(&sock_path.to_string_lossy());
    format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"\n \
         \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
         <busconfig>\n  \
           <type>session</type>\n  \
           <auth>EXTERNAL</auth>\n  \
           <listen>unix:path={}</listen>\n  \
           <policy context=\"default\">\n    \
             <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    \
             <allow eavesdrop=\"true\"/>\n    \
             <allow own=\"*\"/>\n  \
           </policy>\n\
         </busconfig>\n",
        escaped_sock
    )
}

fn write_atomic_0600_non_symlink(path: &Path, content: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("Refusing to overwrite symlink '{}'", path.display());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to inspect '{}'", path.display()));
        }
    }

    let tmp_path = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    match fs::symlink_metadata(&tmp_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "Refusing to write to symlink temp path '{}'",
                tmp_path.display()
            );
        }
        Ok(_) | Err(_) => {}
    }

    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("Failed to create temp file '{}'", tmp_path.display()))?;
    file.write_all(content)
        .with_context(|| format!("Failed to write temp file '{}'", tmp_path.display()))?;
    file.set_permissions(Permissions::from_mode(0o600))
        .with_context(|| format!("Failed to set 0600 on '{}'", tmp_path.display()))?;
    drop(file);

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "Failed to atomically rename '{}' to '{}'",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

fn find_dbus_daemon_binary(bunker_env: &[(String, String)]) -> Option<PathBuf> {
    if let Some((_, path_val)) = bunker_env.iter().rev().find(|(k, _)| k == "PATH") {
        for dir in std::env::split_paths(path_val) {
            let candidate = dir.join("dbus-daemon");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Some(path_val) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_val) {
            let candidate = dir.join("dbus-daemon");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for candidate in [
        "/run/current-system/sw/bin/dbus-daemon",
        "/usr/bin/dbus-daemon",
        "/bin/dbus-daemon",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Determines whether the Wayland SNI D-Bus bridge should be auto-spawned.
///
/// Honors explicit `BUNKERDESK_SNI_BRIDGE` overrides (`1`/`true`/`on`/`yes` -> `true`,
/// `0`/`false`/`off`/`no` -> `false`, case-insensitive). Defaults to `true` iff a non-empty
/// `WAYLAND_DISPLAY` is present in `bunker_env` or the current process environment.
pub(crate) fn should_enable_sni_bridge(bunker_env: &[(String, String)]) -> bool {
    if let Some((_, raw)) = bunker_env
        .iter()
        .rev()
        .find(|(k, _)| k == "BUNKERDESK_SNI_BRIDGE")
    {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => return true,
            "0" | "false" | "off" | "no" => return false,
            _ => {}
        }
    } else if let Ok(raw) = std::env::var("BUNKERDESK_SNI_BRIDGE") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => return true,
            "0" | "false" | "off" | "no" => return false,
            _ => {}
        }
    }

    if let Some((_, val)) = bunker_env
        .iter()
        .rev()
        .find(|(k, _)| k == "WAYLAND_DISPLAY")
    {
        return !val.trim().is_empty();
    }
    std::env::var("WAYLAND_DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

fn maybe_spawn_sni_bridge(
    netns_name: &str,
    uid: u32,
    sock_path: &Path,
    bunker_env: &[(String, String)],
) {
    if !should_enable_sni_bridge(bunker_env) {
        return;
    }
    if super::sni_dbus_bridge::is_sni_bridge_locked(sock_path) {
        return;
    }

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

    let Some(host_bus_path) = super::snap_dbus_proxy::extract_host_dbus_socket_path(env_dbus, uid)
    else {
        return;
    };
    if host_bus_path == sock_path {
        return;
    }
    let Ok(self_exe) = std::env::current_exe() else {
        return;
    };

    let mut bridge_cmd = Command::new(self_exe);
    bridge_cmd
        .arg("sni-dbus-bridge")
        .arg("--netns")
        .arg(netns_name)
        .arg("--bunker-bus")
        .arg(sock_path)
        .arg("--host-bus")
        .arg(&host_bus_path)
        .arg("--daemonize")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear();
    let _ = bridge_cmd.status();
}

/// Ensures a shared per-bunker isolated `dbus-daemon` session bus is running inside the current
/// network namespace and returns its `DBUS_SESSION_BUS_ADDRESS` (`unix:path=...`).
///
/// Falls back gracefully to [`BLOCKED_DBUS_ADDRESS`] if `dbus-daemon` is unavailable or fails to start.
pub(crate) fn ensure_bunker_dbus_daemon(
    netns_name: &str,
    uid: u32,
    bunker_env: &[(String, String)],
) -> String {
    let netns_ino = match fs::metadata("/proc/self/ns/net") {
        Ok(m) => m.ino(),
        Err(_) => return BLOCKED_DBUS_ADDRESS.to_string(),
    };

    let runtime_dir = bunker_env
        .iter()
        .rev()
        .find(|(k, _)| k == "XDG_RUNTIME_DIR")
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var("XDG_RUNTIME_DIR").ok());

    let live_rt = bunker_ipc::find_live_user_runtime_dir(runtime_dir.as_deref(), uid);
    if live_rt.is_none() && bunker_ipc::ensure_fallback_user_runtime_dir(uid).is_err() {
        return BLOCKED_DBUS_ADDRESS.to_string();
    }

    let sock_path = build_dbus_socket_path(
        live_rt.as_deref().and_then(|p| p.to_str()),
        uid,
        netns_name,
        netns_ino,
    );
    let Some(sock_dir) = sock_path.parent() else {
        return BLOCKED_DBUS_ADDRESS.to_string();
    };
    if let Some(parent_bunkerdesk) = sock_dir.parent() {
        if parent_bunkerdesk.file_name().and_then(|n| n.to_str()) == Some("bunkerdesk")
            && ensure_0700_non_symlink_dir(parent_bunkerdesk).is_err()
        {
            return BLOCKED_DBUS_ADDRESS.to_string();
        }
    }
    if ensure_0700_non_symlink_dir(sock_dir).is_err() {
        return BLOCKED_DBUS_ADDRESS.to_string();
    }

    if UnixStream::connect(&sock_path).is_ok() {
        maybe_spawn_sni_bridge(netns_name, uid, &sock_path, bunker_env);
        return format!("unix:path={}", sock_path.display());
    }

    let lock_path = PathBuf::from(format!("{}.lock", sock_path.display()));
    let lock_file = match fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(_) => return BLOCKED_DBUS_ADDRESS.to_string(),
    };

    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return BLOCKED_DBUS_ADDRESS.to_string();
    }
    let _flock_guard = FlockGuard { file: lock_file };

    // Re-check after acquiring lock in case another process started dbus-daemon concurrently
    if UnixStream::connect(&sock_path).is_ok() {
        maybe_spawn_sni_bridge(netns_name, uid, &sock_path, bunker_env);
        return format!("unix:path={}", sock_path.display());
    }

    // Remove stale socket file if present
    if let Ok(meta) = fs::symlink_metadata(&sock_path) {
        if !meta.file_type().is_symlink() {
            let _ = fs::remove_file(&sock_path);
        } else {
            return BLOCKED_DBUS_ADDRESS.to_string();
        }
    }

    let Some(dbus_bin) = find_dbus_daemon_binary(bunker_env) else {
        return BLOCKED_DBUS_ADDRESS.to_string();
    };

    let conf_path = sock_path.with_extension("conf");
    let conf_xml = build_sterile_dbus_config_xml(&sock_path);
    if write_atomic_0600_non_symlink(&conf_path, conf_xml.as_bytes()).is_err() {
        return BLOCKED_DBUS_ADDRESS.to_string();
    }

    let mut cmd = Command::new(&dbus_bin);
    cmd.arg("--fork")
        .arg("--nopidfile")
        .arg("--nosyslog")
        .arg(format!("--config-file={}", conf_path.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear();

    for (k, v) in bunker_env {
        if k != "DBUS_SESSION_BUS_ADDRESS" && k != "BUNKERDESK_HOST_DBUS_ADDRESS" {
            cmd.env(k, v);
        }
    }

    match cmd.status() {
        Ok(status) if status.success() => {
            for _ in 0..50 {
                if UnixStream::connect(&sock_path).is_ok() {
                    maybe_spawn_sni_bridge(netns_name, uid, &sock_path, bunker_env);
                    return format!("unix:path={}", sock_path.display());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            BLOCKED_DBUS_ADDRESS.to_string()
        }
        _ => BLOCKED_DBUS_ADDRESS.to_string(),
    }
}

fn resolve_post_custom_dbus_address<'a>(
    custom_env: &'a [(String, String)],
    resolved_dbus: Option<&'a str>,
) -> Option<&'a str> {
    let explicit_user_dbus = custom_env
        .iter()
        .rev()
        .find(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS")
        .map(|(_, v)| v.as_str())
        .filter(|v| *v != BLOCKED_DBUS_ADDRESS);

    explicit_user_dbus.or(resolved_dbus)
}

pub(crate) fn prepend_xdg_dir_idempotent(
    shim_dir: &Path,
    existing: Option<&str>,
    fhs_default: &str,
) -> String {
    let shim = shim_dir.to_string_lossy();
    match existing {
        None => format!("{}:{}", shim, fhs_default),
        Some(raw) if raw.trim().is_empty() => format!("{}:{}", shim, fhs_default),
        Some(raw) => {
            if raw.split(':').next() == Some(shim.as_ref()) {
                raw.to_string()
            } else {
                format!("{}:{}", shim, raw)
            }
        }
    }
}

pub(crate) fn build_bunker_browser_desktop_entry(
    bunker_exe: &Path,
    netns_name: &str,
    browser_bin: &str,
    display_name: &str,
) -> String {
    format!(
        "[Desktop Entry]\n\
         Version=1.0\n\
         Type=Application\n\
         Name={display_name}\n\
         NoDisplay=true\n\
         Exec=\"{exe}\" exec --netns {netns} -- {browser_bin} %u\n\
         MimeType=x-scheme-handler/http;x-scheme-handler/https;text/html;application/xhtml+xml;\n",
        display_name = display_name,
        exe = bunker_exe.display(),
        netns = netns_name,
        browser_bin = browser_bin,
    )
}

/// Multicall `argv[0]` binary names intercepted by the BunkerDesk desktop web-opener shim.
pub const DESKTOP_OPENER_SHIM_NAMES: &[&str] = &[
    "xdg-open",
    "exo-open",
    "gio",
    "x-www-browser",
    "sensible-browser",
];

/// Returns `true` when `argv0`'s basename matches a known desktop opener shim name.
pub fn is_desktop_opener_shim_argv0(argv0: &str) -> bool {
    Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| DESKTOP_OPENER_SHIM_NAMES.contains(&name))
}

/// Classification result for a desktop opener shim invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpenerAction {
    /// Route web URLs or direct browser wrapper invocations into the bunker browser.
    OpenInBunkerBrowser(Vec<String>),
    /// Block external or malformed URI schemes from escaping to host openers.
    BlockExternalUri { scheme: String },
    /// Delegate safe local file paths, help/version flags, or non-URI commands to the host opener.
    FallbackOpener,
}

/// Validates a single opener target argument against Zero-Trust URI rules.
///
/// Returns `Ok(true)` for valid `http://`/`https://` URIs, `Ok(false)` for allowed local
/// files (including `file:///...`, `file://localhost/...`, or existing local paths with a colon
/// and no `//`), and `Err(scheme)` when the target must be blocked.
fn classify_opener_target(target: &str) -> std::result::Result<bool, String> {
    let trimmed = target.trim();
    let Some(scheme) = super::snap_dbus_wire::extract_uri_scheme(trimmed) else {
        return Ok(false);
    };

    match scheme.as_str() {
        "http" | "https" => {
            if super::snap_dbus_wire::is_http_or_https_uri(trimmed) {
                Ok(true)
            } else {
                Err(scheme)
            }
        }
        "file" => {
            if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
                let rest = &trimmed[7..];
                if rest.starts_with('/')
                    || (rest.len() >= 10 && rest[..10].eq_ignore_ascii_case("localhost/"))
                {
                    return Ok(false);
                }
            }
            Err(scheme)
        }
        _ => {
            if !trimmed.contains("//") && Path::new(trimmed).exists() {
                Ok(false)
            } else {
                Err(scheme)
            }
        }
    }
}

fn classify_url_targets(urls: Vec<String>) -> OpenerAction {
    if urls.is_empty() {
        return OpenerAction::FallbackOpener;
    }

    let mut all_http = true;
    for url in &urls {
        match classify_opener_target(url) {
            Ok(true) => {}
            Ok(false) => all_http = false,
            Err(scheme) => return OpenerAction::BlockExternalUri { scheme },
        }
    }

    if all_http {
        OpenerAction::OpenInBunkerBrowser(urls)
    } else {
        OpenerAction::FallbackOpener
    }
}

fn check_targets_for_blocked_uri(args: &[String]) -> Option<String> {
    for arg in args {
        if let Err(scheme) = classify_opener_target(arg) {
            return Some(scheme);
        }
    }
    None
}

/// Classifies opener invocation arguments to route HTTP(S) calls into the bunker browser,
/// block non-HTTP(S) or malformed URIs, or fall back to the host opener for safe local files.
pub(crate) fn classify_opener_action(opener_name: &str, args: &[String]) -> OpenerAction {
    if matches!(opener_name, "xdg-open" | "exo-open" | "gio")
        && args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| matches!(a.as_str(), "-h" | "--help" | "-v" | "-V" | "--version"))
    {
        return OpenerAction::FallbackOpener;
    }

    match opener_name {
        "x-www-browser" | "sensible-browser" => {
            if let Some(scheme) = check_targets_for_blocked_uri(args) {
                OpenerAction::BlockExternalUri { scheme }
            } else {
                OpenerAction::OpenInBunkerBrowser(args.to_vec())
            }
        }
        "xdg-open" => {
            let mut urls = Vec::new();
            let mut after_double_dash = false;
            for arg in args {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.starts_with('-') {
                    continue;
                }
                urls.push(arg.clone());
            }
            classify_url_targets(urls)
        }
        "exo-open" => {
            let mut launch_cat: Option<&str> = None;
            let mut urls = Vec::new();
            let mut idx = 0;
            let mut after_double_dash = false;

            while idx < args.len() {
                let arg = &args[idx];
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    idx += 1;
                    continue;
                }
                if after_double_dash {
                    urls.push(arg.clone());
                    idx += 1;
                    continue;
                }

                if arg == "--launch" {
                    if let Some(cat) = args.get(idx + 1) {
                        launch_cat = Some(cat.as_str());
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else if let Some(cat) = arg.strip_prefix("--launch=") {
                    launch_cat = Some(cat);
                    idx += 1;
                } else if arg == "--working-directory" {
                    if args.get(idx + 1).is_some() {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else if arg.starts_with("--working-directory=") || arg.starts_with('-') {
                    idx += 1;
                } else {
                    urls.push(arg.clone());
                    idx += 1;
                }
            }

            if let Some(cat) = launch_cat {
                if cat.eq_ignore_ascii_case("MailReader") {
                    OpenerAction::BlockExternalUri {
                        scheme: "mailto".to_string(),
                    }
                } else if cat.eq_ignore_ascii_case("WebBrowser") {
                    if let Some(scheme) = check_targets_for_blocked_uri(&urls) {
                        OpenerAction::BlockExternalUri { scheme }
                    } else {
                        OpenerAction::OpenInBunkerBrowser(urls)
                    }
                } else if let Some(scheme) = check_targets_for_blocked_uri(&urls) {
                    OpenerAction::BlockExternalUri { scheme }
                } else {
                    OpenerAction::FallbackOpener
                }
            } else {
                classify_url_targets(urls)
            }
        }
        "gio" => {
            if args.first().map(String::as_str) != Some("open") {
                return OpenerAction::FallbackOpener;
            }
            let mut urls = Vec::new();
            let mut after_double_dash = false;
            for arg in &args[1..] {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.starts_with('-') {
                    continue;
                }
                urls.push(arg.clone());
            }
            classify_url_targets(urls)
        }
        _ => OpenerAction::FallbackOpener,
    }
}

/// Returns `true` when `path` ends with `.../bunkerdesk/xdg-<something>/bin`.
pub(crate) fn is_bunker_shim_bin_dir(path: &Path) -> bool {
    let Some(bin_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if bin_name != "bin" {
        return false;
    }
    let Some(xdg_dir) = path.parent() else {
        return false;
    };
    let Some(xdg_name) = xdg_dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !xdg_name.starts_with("xdg-") || xdg_name.len() <= 4 {
        return false;
    }
    let Some(bunkerdesk_dir) = xdg_dir.parent() else {
        return false;
    };
    bunkerdesk_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "bunkerdesk" || name.starts_with("bunkerdesk-"))
}

/// Removes all BunkerDesk opener shim `bin` directories from `raw_path`.
pub(crate) fn strip_bunker_shim_bins_from_path(raw_path: &str) -> String {
    let kept: Vec<String> = std::env::split_paths(raw_path)
        .filter(|p| !p.as_os_str().is_empty() && !is_bunker_shim_bin_dir(p))
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if kept.is_empty() {
        "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin".to_string()
    } else {
        kept.join(":")
    }
}

fn extract_netns_from_shim_bin_dir(dir: &Path) -> Option<String> {
    if !is_bunker_shim_bin_dir(dir) {
        return None;
    }
    let xdg_name = dir.parent()?.file_name()?.to_str()?;
    let ns = xdg_name.strip_prefix("xdg-")?;
    if validate_netns_name(ns).is_ok() {
        Some(ns.to_string())
    } else {
        None
    }
}

/// Resolves the target bunker network namespace from `BUNKERDESK_ACTIVE_NETNS`, `argv0`, or `PATH`.
pub(crate) fn resolve_shim_target_netns(
    argv0: &str,
    env_netns: Option<&str>,
    path_env: Option<&str>,
) -> Option<String> {
    if let Some(ns) = env_netns.map(str::trim).filter(|s| !s.is_empty()) {
        if validate_netns_name(ns).is_ok() {
            return Some(ns.to_string());
        }
    }

    if let Some(ns) = Path::new(argv0)
        .parent()
        .and_then(extract_netns_from_shim_bin_dir)
    {
        return Some(ns);
    }

    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            if let Some(ns) = extract_netns_from_shim_bin_dir(&dir) {
                return Some(ns);
            }
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn find_executable_in_path(clean_path: &str, bin_name: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(clean_path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resolves the browser binary to launch inside the bunker when handling a web URL opener call.
pub(crate) fn resolve_bunker_browser_binary(
    clean_path: &str,
    explicit_browser: Option<&str>,
) -> Option<String> {
    if let Some(b) = explicit_browser.map(str::trim).filter(|s| !s.is_empty()) {
        if b.contains('/') {
            if Path::new(b).is_file() {
                return Some(b.to_string());
            }
            return None;
        }
        return find_executable_in_path(clean_path, b).map(|p| p.to_string_lossy().into_owned());
    }

    const BROWSER_CANDIDATES: &[&str] = &[
        "firefox",
        "firefox-esr",
        "librewolf",
        "waterfox",
        "floorp",
        "brave-browser",
        "brave",
        "chromium",
        "chromium-browser",
        "google-chrome-stable",
        "google-chrome",
    ];

    for candidate in BROWSER_CANDIDATES {
        if let Some(found) = find_executable_in_path(clean_path, candidate) {
            return Some(found.to_string_lossy().into_owned());
        }
    }

    for fallback in [
        "/run/current-system/sw/bin/firefox",
        "/usr/bin/firefox",
        "/snap/bin/firefox",
    ] {
        if Path::new(fallback).is_file() {
            return Some(fallback.to_string());
        }
    }

    None
}

/// Multicall entrypoint when `bunker` is invoked as a desktop opener (`xdg-open`, `exo-open`, `gio`, etc.).
pub fn run_desktop_opener_shim(argv0: &str, raw_args: &[String]) -> Result<()> {
    let opener_name = Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(argv0);
    let raw_path = std::env::var("PATH").unwrap_or_default();
    let clean_path = strip_bunker_shim_bins_from_path(&raw_path);

    match classify_opener_action(opener_name, raw_args) {
        OpenerAction::OpenInBunkerBrowser(browser_args) => {
            let env_netns = std::env::var("BUNKERDESK_ACTIVE_NETNS").ok();
            let path_env = std::env::var("PATH").ok();
            let netns = resolve_shim_target_netns(argv0, env_netns.as_deref(), path_env.as_deref())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "BunkerDesk opener shim could not determine target netns for browser launch via '{}'",
                        opener_name
                    )
                })?;
            let explicit_browser = std::env::var("BUNKERDESK_BROWSER").ok();
            let browser_bin =
                resolve_bunker_browser_binary(&clean_path, explicit_browser.as_deref())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "BunkerDesk opener shim could not find any supported browser binary in PATH (or BUNKERDESK_BROWSER) for bunker '{}'",
                            netns
                        )
                    })?;
            return exec_in_bunker(
                &netns,
                &[],
                ExecIsolationOptions::default(),
                &browser_bin,
                &browser_args,
            );
        }
        OpenerAction::BlockExternalUri { scheme } => {
            anyhow::bail!(
                "BunkerDesk opener shim blocked external URI scheme '{}' via '{}' to prevent host opener escape",
                scheme,
                opener_name
            );
        }
        OpenerAction::FallbackOpener => {}
    }

    let real_bin = find_executable_in_path(&clean_path, opener_name).ok_or_else(|| {
        anyhow::anyhow!(
            "Fallback opener '{}' was not found in sanitized PATH '{}'",
            opener_name,
            clean_path
        )
    })?;

    let err = Command::new(&real_bin)
        .args(raw_args)
        .env("PATH", &clean_path)
        .exec();
    anyhow::bail!(
        "Failed to execute fallback opener '{}': {}",
        real_bin.display(),
        err
    )
}

pub(crate) fn create_atomic_symlink(target: &Path, link_path: &Path) -> Result<()> {
    match fs::symlink_metadata(link_path) {
        Ok(meta) if meta.is_dir() => {
            anyhow::bail!(
                "Refusing to overwrite existing directory '{}' with symlink",
                link_path.display()
            );
        }
        Ok(_) | Err(_) => {}
    }

    let tmp_path = PathBuf::from(format!(
        "{}.tmp.{}",
        link_path.display(),
        std::process::id()
    ));
    match fs::symlink_metadata(&tmp_path) {
        Ok(meta) if meta.is_dir() => {
            anyhow::bail!(
                "Refusing to use directory '{}' as temporary symlink path",
                tmp_path.display()
            );
        }
        Ok(_) => {
            let _ = fs::remove_file(&tmp_path);
        }
        Err(_) => {}
    }

    std::os::unix::fs::symlink(target, &tmp_path).with_context(|| {
        format!(
            "Failed to create temporary symlink '{}' -> '{}'",
            tmp_path.display(),
            target.display()
        )
    })?;

    if let Err(err) = fs::rename(&tmp_path, link_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "Failed to atomically rename symlink '{}' to '{}'",
                tmp_path.display(),
                link_path.display()
            )
        });
    }

    Ok(())
}

pub(crate) fn build_xfce_browser_helper_desktop(bunker_exe: &Path, netns_name: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Version=1.0\n\
         Encoding=UTF-8\n\
         Type=X-XFCE-Helper\n\
         Name=BunkerDesk Browser\n\
         NoDisplay=true\n\
         StartupNotify=false\n\
         X-XFCE-Category=WebBrowser\n\
         X-XFCE-Commands=\"{exe}\" exec --netns {netns} -- firefox;\n\
         X-XFCE-CommandsWithParameter=\"{exe}\" exec --netns {netns} -- firefox \"%s\";\n",
        exe = bunker_exe.display(),
        netns = netns_name,
    )
}

fn apply_bunker_browser_xdg_shim(
    netns_name: &str,
    uid: u32,
    bunker_exe: &Path,
    env_pairs: &mut Vec<(String, String)>,
) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let runtime_dir = env_pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "XDG_RUNTIME_DIR")
        .map(|(_, v)| v.clone())
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("XDG_RUNTIME_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });

    let bunkerdesk_root = match bunker_ipc::find_live_user_runtime_dir(runtime_dir.as_deref(), uid)
    {
        Some(rt) => rt.join("bunkerdesk"),
        None => {
            let Ok(dir) = bunker_ipc::ensure_fallback_user_runtime_dir(uid) else {
                return;
            };
            dir
        }
    };
    let xdg_base = bunkerdesk_root.join(format!("xdg-{}", netns_name));
    let bin_dir = xdg_base.join("bin");
    let share_dir = xdg_base.join("share");
    let apps_dir = share_dir.join("applications");
    let xfce_share_dir = share_dir.join("xfce4");
    let xfce_helpers_dir = xfce_share_dir.join("helpers");
    let config_dir = xdg_base.join("config");
    let xfce_config_dir = config_dir.join("xfce4");

    for dir in [
        &bunkerdesk_root,
        &xdg_base,
        &bin_dir,
        &share_dir,
        &apps_dir,
        &xfce_share_dir,
        &xfce_helpers_dir,
        &config_dir,
        &xfce_config_dir,
    ] {
        if ensure_0700_non_symlink_dir(dir).is_err() {
            return;
        }
    }

    for shim_name in DESKTOP_OPENER_SHIM_NAMES {
        if create_atomic_symlink(bunker_exe, &bin_dir.join(shim_name)).is_err() {
            return;
        }
    }

    let firefox_desktop =
        build_bunker_browser_desktop_entry(bunker_exe, netns_name, "firefox", "BunkerDesk Firefox");
    let librewolf_desktop = build_bunker_browser_desktop_entry(
        bunker_exe,
        netns_name,
        "librewolf",
        "BunkerDesk LibreWolf",
    );
    let generic_desktop =
        build_bunker_browser_desktop_entry(bunker_exe, netns_name, "firefox", "BunkerDesk Browser");
    let xfce_helper_desktop = build_xfce_browser_helper_desktop(bunker_exe, netns_name);
    let xfce_helpers_rc = "WebBrowser=bunkerdesk-browser\n";
    let mimeapps = "[Default Applications]\n\
                    x-scheme-handler/http=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    x-scheme-handler/https=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    text/html=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    application/xhtml+xml=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    \n\
                    [Added Associations]\n\
                    x-scheme-handler/http=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    x-scheme-handler/https=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    text/html=firefox.desktop;bunkerdesk-browser.desktop;\n\
                    application/xhtml+xml=firefox.desktop;bunkerdesk-browser.desktop;\n";

    let files = [
        (apps_dir.join("firefox.desktop"), firefox_desktop.as_bytes()),
        (
            apps_dir.join("librewolf.desktop"),
            librewolf_desktop.as_bytes(),
        ),
        (
            apps_dir.join("bunkerdesk-browser.desktop"),
            generic_desktop.as_bytes(),
        ),
        (apps_dir.join("mimeapps.list"), mimeapps.as_bytes()),
        (config_dir.join("mimeapps.list"), mimeapps.as_bytes()),
        (
            xfce_config_dir.join("helpers.rc"),
            xfce_helpers_rc.as_bytes(),
        ),
        (
            xfce_helpers_dir.join("bunkerdesk-browser.desktop"),
            xfce_helper_desktop.as_bytes(),
        ),
    ];

    for (path, content) in files {
        if write_atomic_0600_non_symlink(&path, content).is_err() {
            return;
        }
    }

    let existing_path = env_pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone());
    let updated_path = prepend_xdg_dir_idempotent(
        &bin_dir,
        existing_path.as_deref(),
        "/usr/local/bin:/usr/bin:/bin",
    );
    env_pairs.retain(|(k, _)| k != "PATH");
    env_pairs.push(("PATH".to_string(), updated_path));

    let existing_data = env_pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "XDG_DATA_DIRS")
        .map(|(_, v)| v.clone());
    let updated_data = prepend_xdg_dir_idempotent(
        &share_dir,
        existing_data.as_deref(),
        "/usr/local/share:/usr/share",
    );
    env_pairs.retain(|(k, _)| k != "XDG_DATA_DIRS");
    env_pairs.push(("XDG_DATA_DIRS".to_string(), updated_data));

    let existing_cfg = env_pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "XDG_CONFIG_DIRS")
        .map(|(_, v)| v.clone());
    let updated_cfg = prepend_xdg_dir_idempotent(&config_dir, existing_cfg.as_deref(), "/etc/xdg");
    env_pairs.retain(|(k, _)| k != "XDG_CONFIG_DIRS");
    env_pairs.push(("XDG_CONFIG_DIRS".to_string(), updated_cfg));

    env_pairs.retain(|(k, _)| k != "BUNKERDESK_ACTIVE_NETNS");
    env_pairs.push((
        "BUNKERDESK_ACTIVE_NETNS".to_string(),
        netns_name.to_string(),
    ));
}

/// Enters `/run/netns/<netns_name>`, permanently drops root privileges down to `user`,
/// and replaces the current process image with `command`.
///
/// Under standard Zero-Trust execution (`compat_snap = false`), creates a private Mount Namespace
/// with isolated DNS (`/etc/resolv.conf`) and enforces `PR_SET_NO_NEW_PRIVS`.
///
/// Under Canonical Snap compatibility (`compat_snap = true`), Mount Namespace unshare and
/// `PR_SET_NO_NEW_PRIVS` are skipped to allow `snap-confine` (SUID root) to establish its
/// native AppArmor sandbox without encountering capability denials (`cap_dac_override`), while
/// retaining full network namespace isolation (`CLONE_NEWNET`) and UID/GID dropping.
///
/// Requires `CAP_SYS_ADMIN` / `root` at the moment of invocation.
pub fn enter_netns_and_drop_privs(
    netns_name: &str,
    user: &TargetUser,
    custom_env: &[(String, String)],
    command: &str,
    args: &[String],
    isolation: ExecIsolationOptions,
) -> Result<()> {
    enter_netns_and_drop_privs_with_env_file(
        netns_name, user, custom_env, None, command, args, isolation,
    )
}

/// Enters `/run/netns/<netns_name>`, permanently drops root privileges down to `user`,
/// optionally reads and consumes `ephemeral_env_file` strictly after privilege drop,
/// and replaces the current process image with `command`.
pub fn enter_netns_and_drop_privs_with_env_file(
    netns_name: &str,
    user: &TargetUser,
    custom_env: &[(String, String)],
    ephemeral_env_file: Option<&Path>,
    command: &str,
    args: &[String],
    isolation: ExecIsolationOptions,
) -> Result<()> {
    validate_netns_name(netns_name)?;

    let netns_path = format!("/run/netns/{}", netns_name);
    if !Path::new(&netns_path).exists() {
        anyhow::bail!(
            "CRITICAL: Bunker namespace '{}' (/run/netns/{}) is not active! Refusing to launch '{}' to prevent traffic leaks.",
            netns_name,
            netns_name,
            command
        );
    }

    // 1. Open and enter the target network namespace (file descriptor is closed immediately after setns)
    {
        let ns_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&netns_path)
            .with_context(|| format!("Failed to open network namespace {}", netns_path))?;

        if let (Ok(ns_meta), Ok(init_meta)) = (ns_file.metadata(), fs::metadata("/proc/1/ns/net")) {
            if ns_meta.dev() == init_meta.dev() && ns_meta.ino() == init_meta.ino() {
                anyhow::bail!(
                    "CRITICAL SECURITY FAILURE: Network namespace '{}' matches host /proc/1/ns/net!",
                    netns_name
                );
            }
        }

        let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "Failed to switch into network namespace '{}' (setns): {}",
                netns_name,
                err
            );
        }
    }

    // 2. Under standard mode, unshare Mount Namespace (CLONE_NEWNS) and bind-mount isolated DNS.
    // Zero Trust & Anti-DNS Leak: Ensures processes inside the bunker resolve via the tunnel's DNS,
    // while preventing mount events from escaping into the host mount namespace.
    // In compat_snap mode, this is skipped to delegate filesystem confinement to AppArmor and snap-confine.
    if !isolation.compat_snap {
        unsafe {
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("Failed to unshare mount namespace (CLONE_NEWNS): {}", err);
            }

            let c_none = CString::new("none").context("CString none")?;
            let c_root = CString::new("/").context("CString root")?;
            if libc::mount(
                c_none.as_ptr(),
                c_root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("Failed to set MS_REC | MS_PRIVATE on '/': {}", err);
            }

            isolate_mount_ns_dns(netns_name)?;
        }
    }

    // 3. Irreversibly drop supplementary groups, GID, and UID in strict POSIX security order
    let c_user = CString::new(user.username.as_str()).context("Invalid username for initgroups")?;
    unsafe {
        if libc::initgroups(c_user.as_ptr(), user.gid) != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!(
                "Failed to initialize supplementary groups for '{}' (GID {}): {}",
                user.username,
                user.gid,
                err
            );
        }

        if libc::setresgid(user.gid, user.gid, user.gid) != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Failed to drop GID to {}: {}", user.gid, err);
        }

        if libc::setresuid(user.uid, user.uid, user.uid) != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Failed to drop UID to {}: {}", user.uid, err);
        }

        // Verify privilege drop cannot be undone (Zero-Trust self-check)
        if libc::setuid(0) == 0 {
            anyhow::bail!(
                "CRITICAL SECURITY FAILURE: Process was able to regain UID 0 after privilege drop!"
            );
        }
    }

    let mut effective_custom_env = if let Some(env_file) = ephemeral_env_file {
        read_and_consume_ephemeral_env(env_file, Some(user.uid))?
    } else {
        Vec::new()
    };
    effective_custom_env.extend_from_slice(custom_env);

    // 4. Prepare isolated directories (as unprivileged user), environment, and replace process image (`execvp`)
    let isolated_dbus = isolation.uses_isolated_dbus();
    let mediated_dbus = isolated_dbus || isolation.uses_snap_dbus_proxy();
    let iso_plan = prepare_app_isolation(
        &user.home_dir,
        netns_name,
        command,
        args,
        isolation.host_profile,
        isolation.compat_snap,
        mediated_dbus,
    );
    ensure_isolation_dirs(&iso_plan.dirs_to_create)?;

    let mut env_pairs = collect_desktop_env(
        user.uid,
        &user.username,
        &user.home_dir,
        isolation.uses_host_dbus(),
        isolation.minimal_env,
    );
    if mediated_dbus {
        if let Ok(host_dbus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            if !host_dbus.is_empty() {
                env_pairs.push(("BUNKERDESK_HOST_DBUS_ADDRESS".to_string(), host_dbus));
            }
        }
    }
    if mediated_dbus && !isolation.host_profile && detect_firefox_family(command).is_some() {
        env_pairs.retain(|(k, _)| k != "MOZ_NO_REMOTE");
    }

    let mut merged_env = env_pairs.clone();
    merged_env.extend(iso_plan.env_vars.iter().cloned());
    merged_env.extend_from_slice(&effective_custom_env);

    if !isolation.minimal_env && !isolation.compat_snap && !isolation.share_dbus {
        let gateway_exe = std::env::current_exe()
            .map(|p| resolve_gateway_bunker_exe(&p))
            .unwrap_or_else(|_| PathBuf::from("bunker"));
        apply_bunker_browser_xdg_shim(netns_name, user.uid, &gateway_exe, &mut merged_env);
    }

    let resolved_dbus = if isolation.uses_host_dbus() {
        None
    } else if isolated_dbus {
        Some(ensure_bunker_dbus_daemon(netns_name, user.uid, &merged_env))
    } else if isolation.uses_snap_dbus_proxy() {
        Some(super::snap_dbus_proxy::ensure_snap_dbus_proxy(
            netns_name,
            user.uid,
            &merged_env,
        ))
    } else {
        Some(BLOCKED_DBUS_ADDRESS.to_string())
    };

    let mut final_args = iso_plan.prepend_args;
    final_args.extend_from_slice(args);

    let mut cmd = Command::new(command);
    cmd.args(&final_args);
    for (k, v) in env_pairs {
        if k == "BUNKERDESK_HOST_DBUS_ADDRESS" {
            continue;
        }
        cmd.env(k, v);
    }
    for (k, v) in iso_plan.env_vars {
        cmd.env(k, v);
    }
    for (k, v) in &effective_custom_env {
        if k == "BUNKERDESK_HOST_DBUS_ADDRESS" {
            continue;
        }
        cmd.env(k, v);
    }
    for key in [
        "PATH",
        "XDG_DATA_DIRS",
        "XDG_CONFIG_DIRS",
        "BUNKERDESK_ACTIVE_NETNS",
    ] {
        if let Some((_, val)) = merged_env.iter().rev().find(|(k, _)| k == key) {
            cmd.env(key, val);
        }
    }
    if let Some(dbus_addr) =
        resolve_post_custom_dbus_address(&effective_custom_env, resolved_dbus.as_deref())
    {
        cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr);
    }
    cmd.env_remove("BUNKERDESK_HOST_DBUS_ADDRESS");

    // Enforce PR_SET_NO_NEW_PRIVS right before execvp (after helper spawns like dbus-daemon)
    // unless in compat_snap mode, avoiding SELinux nnp_transition denials on helper children.
    if !isolation.compat_snap {
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                let err = std::io::Error::last_os_error();
                anyhow::bail!("Failed to set PR_SET_NO_NEW_PRIVS: {}", err);
            }
        }
    }

    let exec_err = cmd.exec();
    anyhow::bail!(
        "Failed to execute '{}' inside bunker '{}': {}",
        command,
        netns_name,
        exec_err
    )
}

/// Launches `command` inside `netns_name` from an unprivileged user context.
///
/// Securely passes custom environment variables (`custom_env`) and desktop environment into
/// the bunker using an ephemeral RAM file (`0600` on `tmpfs`) across privilege boundaries,
/// guaranteeing that passwords, secrets, and sensitive tokens never leak into `/proc/[pid]/cmdline`.
///
/// Strategy:
/// 1. If already running as `root` (`geteuid() == 0`), directly enters the namespace and drops privileges.
/// 2. If already running as an unprivileged user inside the target `/run/netns/<netns_name>`,
///    directly prepares isolation and executes `command` without invoking `sudo`.
/// 3. If running as an unprivileged user on the host:
///    - On NixOS where `/run/current-system/sw/bin/bunker-gate` is whitelisted, executes `bunker exec-runner`
///      via `bunker-gate` with `--env-file`, replacing process image with zero CLI credential exposure.
///    - On standard Linux (or NixOS with `bunkerdesk` sudo rule), invokes `sudo -n bunker internal-enter`
///      with `--env-file`.
///    - Otherwise, prints setup instructions and falls back to interactive `sudo bunker internal-enter`.
pub fn exec_in_bunker(
    netns_name: &str,
    custom_env: &[(String, String)],
    isolation: ExecIsolationOptions,
    command: &str,
    args: &[String],
) -> Result<()> {
    validate_netns_name(netns_name)?;

    let netns_path = format!("/run/netns/{}", netns_name);
    if !Path::new(&netns_path).exists() {
        anyhow::bail!(
            "CRITICAL: Bunker namespace '{}' (/run/netns/{}) is not active! Traffic blocked.",
            netns_name,
            netns_name
        );
    }

    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        let user = resolve_target_user(None, None, None)?;
        return enter_netns_and_drop_privs(netns_name, &user, custom_env, command, args, isolation);
    }

    let user = resolve_target_user(None, None, None)?;
    let isolated_dbus = isolation.uses_isolated_dbus();
    let mediated_dbus = isolated_dbus || isolation.uses_snap_dbus_proxy();
    let mut desktop_env = collect_desktop_env(
        user.uid,
        &user.username,
        &user.home_dir,
        isolation.uses_host_dbus(),
        isolation.minimal_env,
    );
    if mediated_dbus {
        if let Ok(host_dbus) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            if !host_dbus.is_empty() {
                desktop_env.push(("BUNKERDESK_HOST_DBUS_ADDRESS".to_string(), host_dbus));
            }
        }
    }
    if mediated_dbus && !isolation.host_profile && detect_firefox_family(command).is_some() {
        desktop_env.retain(|(k, _)| k != "MOZ_NO_REMOTE");
    }

    let iso_plan = prepare_app_isolation(
        &user.home_dir,
        netns_name,
        command,
        args,
        isolation.host_profile,
        isolation.compat_snap,
        mediated_dbus,
    );
    ensure_isolation_dirs(&iso_plan.dirs_to_create)?;

    // Merge desktop environment, isolation XDG/Moz vars, and user-specified custom environment
    let mut all_env = desktop_env;
    all_env.extend(iso_plan.env_vars);
    all_env.extend_from_slice(custom_env);

    let self_exe = std::env::current_exe().context("Failed to determine path to bunker binary")?;
    let gateway_exe = resolve_gateway_bunker_exe(&self_exe);

    if !isolation.minimal_env && !isolation.compat_snap && !isolation.share_dbus {
        apply_bunker_browser_xdg_shim(netns_name, user.uid, &gateway_exe, &mut all_env);
    }

    let mut final_args = iso_plan.prepend_args;
    final_args.extend_from_slice(args);

    let live_dns_sockets = if isolation.compat_snap {
        Vec::new()
    } else {
        detect_live_host_dns_sockets()
    };

    // Direct nested execution when already inside the target network namespace (avoids sudo under PR_SET_NO_NEW_PRIVS)
    let can_direct_nested = if is_in_target_netns(netns_name).unwrap_or(false) {
        if live_dns_sockets.is_empty() {
            true
        } else if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 0 {
            false
        } else {
            print_unmasked_dns_sockets_warning(&live_dns_sockets);
            true
        }
    } else {
        false
    };

    if can_direct_nested {
        let resolved_dbus = if isolation.uses_host_dbus() {
            None
        } else if isolated_dbus {
            Some(ensure_bunker_dbus_daemon(netns_name, user.uid, &all_env))
        } else if isolation.uses_snap_dbus_proxy() {
            Some(super::snap_dbus_proxy::ensure_snap_dbus_proxy(
                netns_name, user.uid, &all_env,
            ))
        } else {
            Some(BLOCKED_DBUS_ADDRESS.to_string())
        };

        let mut cmd = Command::new(command);
        cmd.args(&final_args);
        for (k, v) in all_env {
            if k == "BUNKERDESK_HOST_DBUS_ADDRESS" {
                continue;
            }
            cmd.env(k, v);
        }
        if let Some(dbus_addr) =
            resolve_post_custom_dbus_address(custom_env, resolved_dbus.as_deref())
        {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr);
        }
        cmd.env_remove("BUNKERDESK_HOST_DBUS_ADDRESS");
        let err = cmd.exec();
        anyhow::bail!(
            "Failed to execute '{}' inside bunker '{}': {}",
            command,
            netns_name,
            err
        );
    }

    // Write all environment variables to a secure, ephemeral RAM file (0600 on tmpfs)
    let mut ephem_guard = EphemeralEnvGuard::create(user.uid, &all_env)?;
    let ephem_path = ephem_guard.path().to_path_buf();

    let gateway_ready = is_gateway_configured();
    let sudo_bin = resolve_sudo_program();

    // NixOS compatibility bridge: if declarative gateway is not configured yet and target is "vpn"
    // with /run/current-system/sw/bin/bunker-gate present, use it as legacy fallback.
    let nixos_gate = Path::new("/run/current-system/sw/bin/bunker-gate");
    if !gateway_ready && netns_name == "vpn" && nixos_gate.exists() {
        let mut cmd = Command::new(&sudo_bin);
        cmd.arg("-n")
            .arg(nixos_gate)
            .arg(&self_exe)
            .arg("exec-runner")
            .arg("--netns")
            .arg(netns_name);
        if isolation.compat_snap {
            cmd.arg("--compat-snap");
        }
        if isolation.share_dbus {
            cmd.arg("--share-dbus");
        }
        if isolation.no_dbus {
            cmd.arg("--no-dbus");
        }
        if isolation.minimal_env {
            cmd.arg("--minimal-env");
        }
        cmd.arg("--env-file")
            .arg(&ephem_path)
            .arg("--")
            .arg(command)
            .args(&final_args);

        ephem_guard.disarm(); // ownership transferred to child exec-runner
        let err = cmd.exec();
        anyhow::bail!("Failed to execute via NixOS bunker-gate: {}", err);
    }

    // Check if passwordless sudo is configured for this `bunker` binary (e.g., via /etc/sudoers.d/bunkerdesk or NixOS marker)
    if gateway_ready {
        let mut cmd = Command::new(&sudo_bin);
        cmd.arg("-n")
            .arg(&gateway_exe)
            .arg("internal-enter")
            .arg("--netns")
            .arg(netns_name);
        if isolation.compat_snap {
            cmd.arg("--compat-snap");
        }
        if isolation.share_dbus {
            cmd.arg("--share-dbus");
        }
        if isolation.no_dbus {
            cmd.arg("--no-dbus");
        }
        if isolation.host_profile {
            cmd.arg("--host-profile");
        }
        if isolation.minimal_env {
            cmd.arg("--minimal-env");
        }
        cmd.arg("--uid")
            .arg(user.uid.to_string())
            .arg("--gid")
            .arg(user.gid.to_string())
            .arg("--user")
            .arg(&user.username)
            .arg("--env-file")
            .arg(&ephem_path)
            .arg("--")
            .arg(command)
            .args(&final_args);

        ephem_guard.disarm();
        let err = cmd.exec();
        anyhow::bail!("Failed to invoke sudo bunker gateway: {}", err);
    }

    eprintln!(
        "ℹ️  [bunker] One-time gateway setup has not been run for '{}' yet.",
        gateway_exe.display()
    );
    eprintln!(
        "   To enable passwordless launch in the future, run once: sudo {} setup",
        gateway_exe.display()
    );

    let mut cmd = Command::new(&sudo_bin);
    cmd.arg(&gateway_exe)
        .arg("internal-enter")
        .arg("--netns")
        .arg(netns_name);
    if isolation.compat_snap {
        cmd.arg("--compat-snap");
    }
    if isolation.share_dbus {
        cmd.arg("--share-dbus");
    }
    if isolation.no_dbus {
        cmd.arg("--no-dbus");
    }
    if isolation.host_profile {
        cmd.arg("--host-profile");
    }
    if isolation.minimal_env {
        cmd.arg("--minimal-env");
    }
    cmd.arg("--uid")
        .arg(user.uid.to_string())
        .arg("--gid")
        .arg(user.gid.to_string())
        .arg("--user")
        .arg(&user.username)
        .arg("--env-file")
        .arg(&ephem_path)
        .arg("--")
        .arg(command)
        .args(&final_args);

    ephem_guard.disarm();
    let err = cmd.exec();
    anyhow::bail!("Failed to invoke sudo bunker gateway: {}", err)
}

/// Target file specification for host setup installation.
struct SetupTarget {
    path: PathBuf,
    content: Vec<u8>,
    mode: u32,
}

/// Result of an interactive Poka-Yoke setup installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetupOutcome {
    /// No pre-existing files were found; target files were written cleanly.
    InstalledFresh,
    /// Existing files were backed up (`*.bak.<timestamp>`) before installing new files.
    BackedUpAndInstalled,
    /// User chose to keep existing configuration (or pressed Enter / EOF); no files modified.
    AbortedKeptExisting,
}

/// Builds a non-colliding backup path `<original>.bak.<timestamp>` (appending `.N` if needed).
fn make_backup_path(original: &Path, timestamp: u64) -> PathBuf {
    let mut base = original.as_os_str().to_os_string();
    base.push(format!(".bak.{}", timestamp));
    let candidate = PathBuf::from(&base);
    if fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }
    let mut counter = 1u32;
    loop {
        let mut alt = base.clone();
        alt.push(format!(".{}", counter));
        let alt_path = PathBuf::from(alt);
        if fs::symlink_metadata(&alt_path).is_err() {
            return alt_path;
        }
        counter += 1;
    }
}

/// Installs setup target files with Poka-Yoke overwrite protection.
///
/// Checks whether any target file already exists before writing. If existing files are detected,
/// prompts the user interactively via `writer` / `reader` to either:
/// - `[1]` Keep existing configuration and abort setup (default on Enter or EOF)
/// - `[2]` Back up existing files to `*.bak.<timestamp>` and install the new files
fn install_targets_with_poka_yoke<R: BufRead, W: Write>(
    targets: &[SetupTarget],
    reader: &mut R,
    writer: &mut W,
) -> Result<SetupOutcome> {
    let existing_paths: Vec<&Path> = targets
        .iter()
        .map(|t| t.path.as_path())
        .filter(|p| fs::symlink_metadata(p).is_ok())
        .collect();

    if !existing_paths.is_empty() {
        writeln!(
            writer,
            "⚠️  [BunkerDesk Setup] Existing configuration detected:"
        )?;
        for path in &existing_paths {
            writeln!(writer, "   - {}", path.display())?;
        }
        writeln!(writer, "Choose an action:")?;
        writeln!(
            writer,
            "  [1] Keep existing configuration and abort setup (default)"
        )?;
        writeln!(
            writer,
            "  [2] Backup existing file(s) (*.bak.<timestamp>) and install new configuration"
        )?;

        loop {
            write!(writer, "Enter choice [1/2] (default 1): ")?;
            writer.flush()?;

            let mut input = String::new();
            let bytes_read = reader.read_line(&mut input)?;
            let choice = input.trim();

            if bytes_read == 0 || choice.is_empty() || choice == "1" {
                writeln!(
                    writer,
                    "ℹ️  Keeping existing configuration. Setup aborted without changes."
                )?;
                return Ok(SetupOutcome::AbortedKeptExisting);
            } else if choice == "2" {
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                for path in &existing_paths {
                    let backup_path = make_backup_path(path, timestamp);
                    fs::rename(path, &backup_path).with_context(|| {
                        format!(
                            "Failed to back up '{}' to '{}'",
                            path.display(),
                            backup_path.display()
                        )
                    })?;
                    writeln!(
                        writer,
                        "📦 Backed up '{}' -> '{}'",
                        path.display(),
                        backup_path.display()
                    )?;
                }
                break;
            } else {
                writeln!(writer, "Invalid choice '{}'. Please enter 1 or 2.", choice)?;
            }
        }
    }

    for target in targets {
        fs::write(&target.path, &target.content)
            .with_context(|| format!("Failed to write setup file {:?}", target.path))?;
        fs::set_permissions(&target.path, Permissions::from_mode(target.mode)).with_context(
            || {
                format!(
                    "Failed to set {:04o} permissions on {:?}",
                    target.mode, target.path
                )
            },
        )?;
    }

    if existing_paths.is_empty() {
        Ok(SetupOutcome::InstalledFresh)
    } else {
        Ok(SetupOutcome::BackedUpAndInstalled)
    }
}

pub(crate) fn build_sudoers_rule_content(
    username: &str,
    exe_str: &str,
    has_bunkerdesk_group: bool,
) -> String {
    let mut rule = "# Automatically generated by BunkerDesk one-time setup\n".to_string();
    if has_bunkerdesk_group {
        rule.push_str(&format!(
            "%bunkerdesk ALL=(root) NOPASSWD: {} internal-enter *\n",
            exe_str
        ));
    }
    rule.push_str(&format!(
        "{} ALL=(root) NOPASSWD: {} internal-enter *\n",
        username, exe_str
    ));
    rule
}

fn find_visudo_binary() -> Option<PathBuf> {
    for candidate in ["/usr/sbin/visudo", "/sbin/visudo", "/usr/bin/visudo"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(path_val) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_val) {
            let p = dir.join("visudo");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn validate_sudoers_with_visudo(content: &[u8]) -> Result<()> {
    let Some(visudo) = find_visudo_binary() else {
        return Ok(());
    };
    let tmp_path = std::env::temp_dir().join(format!(
        "bunkerdesk-sudoers-check-{}.tmp",
        std::process::id()
    ));
    fs::write(&tmp_path, content)
        .with_context(|| format!("Failed to write temp sudoers file {:?}", tmp_path))?;
    let _ = fs::set_permissions(&tmp_path, Permissions::from_mode(0o440));
    let output = Command::new(&visudo)
        .arg("-cf")
        .arg(&tmp_path)
        .output()
        .with_context(|| format!("Failed to execute {:?}", visudo))?;
    let _ = fs::remove_file(&tmp_path);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "visudo -cf validation failed for generated sudoers rule: {}",
            stderr.trim()
        );
    }
    Ok(())
}

/// Performs one-time host setup for passwordless `bunker exec` across Linux distributions.
///
/// - On Ubuntu / Debian / RHEL / Fedora / Arch (where `/etc/sudoers.d` is writable and not NixOS):
///   writes `/etc/sudoers.d/zz-bunkerdesk` with mode `0440` and `/etc/bunkerdesk/gateway-ready` with mode `0644`.
///   If the rule file already exists, prompts the user to either keep the existing configuration (default)
///   or back it up to `*.bak.<timestamp>` before installing.
/// - On NixOS (`/etc/NIXOS` exists): prints the exact declarative `security.sudo.extraRules` snippet.
pub fn setup_host_gateway() -> Result<()> {
    let self_exe =
        std::env::current_exe().context("Failed to resolve current bunker binary path")?;
    let gateway_exe = resolve_gateway_bunker_exe(&self_exe);
    let exe_str = gateway_exe.to_string_lossy();
    let target_user = resolve_target_user(None, None, None)?;
    let username = &target_user.username;

    if Path::new("/etc/NIXOS").exists() {
        println!("🛡️  [BunkerDesk Setup — NixOS Detected]");
        println!("NixOS manages /etc/sudoers declaratively. Add this rule to your NixOS system configuration (e.g., /etc/nixos/configuration.nix):\n");
        println!("  security.sudo.extraRules = [");
        println!("    {{");
        println!(r#"      users = [ "{}" ];"#, username);
        println!("      commands = [");
        println!(
            r#"        {{ command = "{} internal-enter *"; options = [ "NOPASSWD" ]; }}"#,
            exe_str
        );
        println!("      ];");
        println!("    }}");
        println!("  ];");
        println!(r#"  environment.etc."bunkerdesk/gateway-ready".text = "1\n";"#);
        println!();
        println!("Note: On this host, 'bunker exec' already works seamlessly without a password");
        println!("for the 'vpn' namespace via your existing /run/current-system/sw/bin/bunker-gate rule!");
        return Ok(());
    }

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!(
            "Host gateway setup requires root privileges. Please run: sudo {} setup",
            exe_str
        );
    }

    let sudoers_dir = Path::new("/etc/sudoers.d");
    if !sudoers_dir.exists() {
        anyhow::bail!("/etc/sudoers.d directory not found on this distribution.");
    }

    let has_bunkerdesk_group = unsafe { !libc::getgrnam(c"bunkerdesk".as_ptr()).is_null() };
    let rule_path = sudoers_dir.join("zz-bunkerdesk");
    let rule_content = build_sudoers_rule_content(username, &exe_str, has_bunkerdesk_group);
    validate_sudoers_with_visudo(rule_content.as_bytes())?;

    let target = SetupTarget {
        path: rule_path.clone(),
        content: rule_content.into_bytes(),
        mode: 0o440,
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let outcome = install_targets_with_poka_yoke(&[target], &mut reader, &mut writer)?;
    match outcome {
        SetupOutcome::InstalledFresh | SetupOutcome::BackedUpAndInstalled => {
            let _ = fs::remove_file(sudoers_dir.join("bunkerdesk"));

            fs::create_dir_all("/etc/bunkerdesk")
                .context("Failed to create /etc/bunkerdesk directory")?;
            let _ = fs::set_permissions("/etc/bunkerdesk", Permissions::from_mode(0o755));
            fs::write(NIXOS_GATEWAY_MARKER, b"1\n").with_context(|| {
                format!("Failed to write gateway marker at {}", NIXOS_GATEWAY_MARKER)
            })?;
            let _ = fs::set_permissions(NIXOS_GATEWAY_MARKER, Permissions::from_mode(0o644));

            for rc in ["/usr/sbin/restorecon", "/sbin/restorecon"] {
                let rc_path = Path::new(rc);
                if rc_path.is_file() {
                    let _ = Command::new(rc_path)
                        .arg(&rule_path)
                        .arg(NIXOS_GATEWAY_MARKER)
                        .status();
                    break;
                }
            }

            println!(
                "🟢 [BunkerDesk Setup] Installed passwordless gateway rule at {:?}",
                rule_path
            );
            println!(
                "   User '{}' can now launch isolated apps via: bunker exec <command>",
                username
            );
        }
        SetupOutcome::AbortedKeptExisting => {}
    }
    Ok(())
}

/// Detects whether `command` is a client CLI for an external host-level daemon or hypervisor
/// whose spawned containers/VMs run in the host network namespace rather than the bunker namespace.
pub fn detect_host_daemon_client(command: &str) -> Option<&'static str> {
    let base = Path::new(command.trim())
        .file_name()
        .and_then(|s| s.to_str())?;

    match base {
        "docker" => Some("docker"),
        "podman" => Some("podman"),
        "nerdctl" => Some("nerdctl"),
        "kubectl" => Some("kubectl"),
        "virsh" => Some("virsh"),
        "virt-manager" => Some("virt-manager"),
        "vboxmanage" => Some("vboxmanage"),
        "VBoxManage" => Some("VBoxManage"),
        "vagrant" => Some("vagrant"),
        _ => None,
    }
}

/// Returns the first sorted valid network namespace name in `netns_dir` whose
/// `(dev, ino)` matches `self_ns`, skipping symlinks and invalid names.
pub(crate) fn detect_active_bunker_netns_with(self_ns: &Path, netns_dir: &Path) -> Option<String> {
    let self_meta = fs::metadata(self_ns).ok()?;
    let self_id = (self_meta.dev(), self_meta.ino());
    let mut names: Vec<String> = fs::read_dir(netns_dir)
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let path = entry.path();
            let sym_meta = fs::symlink_metadata(&path).ok()?;
            if sym_meta.file_type().is_symlink() {
                return None;
            }
            let name = entry.file_name().into_string().ok()?;
            validate_netns_name(&name).ok()?;
            Some(name)
        })
        .collect();
    names.sort();
    for name in names {
        let path = netns_dir.join(&name);
        if let Ok(meta) = fs::metadata(&path) {
            if (meta.dev(), meta.ino()) == self_id {
                return Some(name);
            }
        }
    }
    None
}

/// Detects the active named network namespace in `/run/netns` matching `/proc/self/ns/net`.
pub fn detect_active_bunker_netns() -> Option<String> {
    detect_active_bunker_netns_with(Path::new("/proc/self/ns/net"), Path::new("/run/netns"))
}

/// Returns `true` if the current process is executing in the host's initial network namespace
/// by comparing `(dev, ino)` of `/proc/self/ns/net` against `/proc/1/ns/net`.
///
/// When reading `/proc/1/ns/net` fails with `PermissionDenied` (unprivileged user),
/// falls back to checking whether `/proc/self/ns/net` matches any entry in `/run/netns`.
pub fn is_in_host_netns() -> Result<bool> {
    let self_meta = fs::metadata("/proc/self/ns/net")
        .context("Failed to read metadata of /proc/self/ns/net")?;
    let init_meta = match fs::metadata("/proc/1/ns/net") {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Ok(detect_active_bunker_netns().is_none());
        }
        Err(e) => return Err(e).context("Failed to read metadata of /proc/1/ns/net"),
    };
    Ok(self_meta.dev() == init_meta.dev() && self_meta.ino() == init_meta.ino())
}

/// Returns `true` if the current process is already executing inside `/run/netns/<netns_name>`
/// by comparing `(dev, ino)` of `/proc/self/ns/net` against `/run/netns/<netns_name>`.
pub fn is_in_target_netns(netns_name: &str) -> Result<bool> {
    validate_netns_name(netns_name)?;
    let target_path = format!("/run/netns/{}", netns_name);
    let target_meta = match fs::metadata(&target_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to read metadata of {}", target_path))
        }
    };
    let self_meta = fs::metadata("/proc/self/ns/net")
        .context("Failed to read metadata of /proc/self/ns/net")?;
    Ok(self_meta.dev() == target_meta.dev() && self_meta.ino() == target_meta.ino())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct TestFileGuard {
        path: PathBuf,
    }

    impl Drop for TestFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn test_validate_env_var_name() {
        assert!(validate_env_var_name("A").is_ok());
        assert!(validate_env_var_name("MY_VAR").is_ok());
        assert!(validate_env_var_name("_HIDDEN").is_ok());
        assert!(validate_env_var_name("VAR123").is_ok());
        assert!(validate_env_var_name("_").is_ok());

        assert!(validate_env_var_name("").is_err());
        assert!(validate_env_var_name("1VAR").is_err());
        assert!(validate_env_var_name("MY-VAR").is_err());
        assert!(validate_env_var_name("VAR=1").is_err());
        assert!(validate_env_var_name("VAR 1").is_err());
        assert!(validate_env_var_name("VAR$").is_err());
    }

    #[test]
    fn test_parse_env_pair_or_import() {
        // Explicit KEY=VALUE
        let (k1, v1) = parse_env_pair_or_import("FOO=BAR").expect("Failed to parse explicit pair");
        assert_eq!(k1, "FOO");
        assert_eq!(v1, "BAR");

        // Empty value
        let (k2, v2) = parse_env_pair_or_import("EMPTY=").expect("Failed to parse empty value");
        assert_eq!(k2, "EMPTY");
        assert_eq!(v2, "");

        // Value with equals signs and spaces
        let (k3, v3) = parse_env_pair_or_import("URL=https://example.com?a=1&b=2")
            .expect("Failed to parse URL pair");
        assert_eq!(k3, "URL");
        assert_eq!(v3, "https://example.com?a=1&b=2");

        // Host environment import
        let var_name = "TEST_BUNKER_IMPORT_VAR_12345";
        std::env::set_var(var_name, "topsecret");
        let (k4, v4) = parse_env_pair_or_import(var_name).expect("Failed to import host variable");
        assert_eq!(k4, var_name);
        assert_eq!(v4, "topsecret");
        std::env::remove_var(var_name);

        // Missing host environment variable
        assert!(parse_env_pair_or_import("DEFINITELY_NONEXISTENT_VAR_98765").is_err());

        // Invalid variable name
        assert!(parse_env_pair_or_import("INVALID-KEY=val").is_err());
    }

    #[test]
    fn test_parse_user_env_file() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join(format!(
            "test_user_env_{}.env",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let _guard = TestFileGuard {
            path: file_path.clone(),
        };

        let file_content = r#"
# Comment line to ignore
   # Another comment with spaces

FOO=bar
export BAZ=12345
DOUBLE_QUOTED="hello world"
SINGLE_QUOTED='single quoted value'
URL="https://bunker.test/api?v=1"
EMPTY_VAL=
"#;

        fs::write(&file_path, file_content).expect("Failed to write test env file");
        let parsed = parse_user_env_file(&file_path).expect("Failed to parse user env file");

        let expected = vec![
            ("FOO".to_string(), "bar".to_string()),
            ("BAZ".to_string(), "12345".to_string()),
            ("DOUBLE_QUOTED".to_string(), "hello world".to_string()),
            (
                "SINGLE_QUOTED".to_string(),
                "single quoted value".to_string(),
            ),
            ("URL".to_string(), "https://bunker.test/api?v=1".to_string()),
            ("EMPTY_VAL".to_string(), "".to_string()),
        ];

        assert_eq!(parsed, expected);
    }

    #[test]
    fn test_ephemeral_env_guard_lifecycle_and_security() {
        let pairs = vec![
            ("SECRET_TOKEN".to_string(), "xyz987654".to_string()),
            ("MULTILINE".to_string(), "line1\nline2".to_string()),
            ("SPECIAL".to_string(), "foo=bar;baz".to_string()),
        ];

        let uid = unsafe { libc::geteuid() };
        let guard =
            EphemeralEnvGuard::create(uid, &pairs).expect("Failed to create ephemeral guard");
        let path = guard.path().to_path_buf();

        assert!(path.exists());

        // Verify permissions are strictly 0600
        let meta = fs::symlink_metadata(&path).expect("Metadata failed");
        let mode = meta.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // Read and consume
        let read_pairs = read_and_consume_ephemeral_env(&path, Some(uid))
            .expect("Failed to read and consume ephemeral env");
        assert_eq!(read_pairs, pairs);

        // Verify file was deleted immediately
        assert!(!path.exists());
    }

    #[test]
    fn test_read_and_consume_rejects_symlink() {
        let temp_dir = std::env::temp_dir();
        let target_path = temp_dir.join(format!(
            "test_target_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let symlink_path = temp_dir.join(format!(
            "test_symlink_{}.env",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let _guard_target = TestFileGuard {
            path: target_path.clone(),
        };
        let _guard_symlink = TestFileGuard {
            path: symlink_path.clone(),
        };

        fs::write(&target_path, "real secret data").unwrap();
        std::os::unix::fs::symlink(&target_path, &symlink_path).unwrap();

        let uid = unsafe { libc::geteuid() };
        let result = read_and_consume_ephemeral_env(&symlink_path, Some(uid));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Security violation"));
        assert!(err_msg.contains("symbolic link"));

        // Guarantee target file was not deleted
        assert!(target_path.exists());
    }

    #[test]
    fn test_read_and_consume_rejects_excessive_permissions() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir.join(format!(
            "test_perms_{}.env",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let _guard = TestFileGuard {
            path: file_path.clone(),
        };

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&file_path)
            .unwrap();
        file.write_all(b"KEY\0VAL\0").unwrap();
        drop(file);

        let uid = unsafe { libc::geteuid() };
        let result = read_and_consume_ephemeral_env(&file_path, Some(uid));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("excessive permissions"));
    }

    struct TestDirGuard {
        path: PathBuf,
    }

    impl TestDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "{}_{}_{}",
                prefix,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).expect("Failed to create test directory");
            Self { path: dir }
        }
    }

    impl Drop for TestDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_setup_poka_yoke_fresh_install() {
        let dir = TestDirGuard::new("bunker_setup_fresh");
        let rule_path = dir.path.join("bunkerdesk");
        let target = SetupTarget {
            path: rule_path.clone(),
            content: b"NEW_RULE".to_vec(),
            mode: 0o440,
        };

        let mut reader = io::Cursor::new(b"" as &[u8]);
        let mut writer = Vec::new();
        let outcome = install_targets_with_poka_yoke(&[target], &mut reader, &mut writer)
            .expect("Fresh install failed");

        assert_eq!(outcome, SetupOutcome::InstalledFresh);
        assert!(writer.is_empty());
        assert_eq!(fs::read(&rule_path).unwrap(), b"NEW_RULE");
        let mode = fs::metadata(&rule_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o440);
    }

    #[test]
    fn test_setup_poka_yoke_existing_default_enter_aborts() {
        let dir = TestDirGuard::new("bunker_setup_enter");
        let rule_path = dir.path.join("bunkerdesk");
        fs::write(&rule_path, b"OLD_RULE").unwrap();

        let target = SetupTarget {
            path: rule_path.clone(),
            content: b"NEW_RULE".to_vec(),
            mode: 0o440,
        };

        let mut reader = io::Cursor::new(b"\n" as &[u8]);
        let mut writer = Vec::new();
        let outcome = install_targets_with_poka_yoke(&[target], &mut reader, &mut writer)
            .expect("Setup abort on Enter failed");

        assert_eq!(outcome, SetupOutcome::AbortedKeptExisting);
        assert_eq!(fs::read(&rule_path).unwrap(), b"OLD_RULE");
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);
        let out_str = String::from_utf8(writer).unwrap();
        assert!(out_str.contains("Existing configuration detected"));
        assert!(out_str.contains("Setup aborted without changes"));
    }

    #[test]
    fn test_setup_poka_yoke_existing_choice_1_and_eof_abort() {
        let dir = TestDirGuard::new("bunker_setup_c1_eof");
        let rule_path = dir.path.join("bunkerdesk");
        fs::write(&rule_path, b"OLD_RULE").unwrap();

        let target1 = SetupTarget {
            path: rule_path.clone(),
            content: b"NEW_RULE".to_vec(),
            mode: 0o440,
        };
        let mut reader1 = io::Cursor::new(b"1\n" as &[u8]);
        let mut writer1 = Vec::new();
        let outcome1 = install_targets_with_poka_yoke(&[target1], &mut reader1, &mut writer1)
            .expect("Choice 1 failed");
        assert_eq!(outcome1, SetupOutcome::AbortedKeptExisting);
        assert_eq!(fs::read(&rule_path).unwrap(), b"OLD_RULE");

        let target2 = SetupTarget {
            path: rule_path.clone(),
            content: b"NEW_RULE".to_vec(),
            mode: 0o440,
        };
        let mut reader_eof = io::Cursor::new(b"" as &[u8]);
        let mut writer_eof = Vec::new();
        let outcome2 = install_targets_with_poka_yoke(&[target2], &mut reader_eof, &mut writer_eof)
            .expect("EOF abort failed");
        assert_eq!(outcome2, SetupOutcome::AbortedKeptExisting);
        assert_eq!(fs::read(&rule_path).unwrap(), b"OLD_RULE");
    }

    #[test]
    fn test_setup_poka_yoke_existing_choice_2_backs_up_and_installs() {
        let dir = TestDirGuard::new("bunker_setup_backup");
        let rule_path = dir.path.join("bunkerdesk");
        let bin_path = dir.path.join("bunker");
        fs::write(&rule_path, b"OLD_RULE").unwrap();
        fs::write(&bin_path, b"OLD_BIN").unwrap();

        let targets = vec![
            SetupTarget {
                path: rule_path.clone(),
                content: b"NEW_RULE".to_vec(),
                mode: 0o440,
            },
            SetupTarget {
                path: bin_path.clone(),
                content: b"NEW_BIN".to_vec(),
                mode: 0o755,
            },
        ];

        let mut reader = io::Cursor::new(b"invalid\n2\n" as &[u8]);
        let mut writer = Vec::new();
        let outcome = install_targets_with_poka_yoke(&targets, &mut reader, &mut writer)
            .expect("Choice 2 backup and install failed");

        assert_eq!(outcome, SetupOutcome::BackedUpAndInstalled);
        assert_eq!(fs::read(&rule_path).unwrap(), b"NEW_RULE");
        assert_eq!(fs::read(&bin_path).unwrap(), b"NEW_BIN");
        assert_eq!(
            fs::metadata(&rule_path).unwrap().permissions().mode() & 0o777,
            0o440
        );
        assert_eq!(
            fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let entries: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        let rule_bak = entries
            .iter()
            .find(|name| name.starts_with("bunkerdesk.bak."))
            .expect("Expected bunkerdesk.bak.<timestamp> file");
        let bin_bak = entries
            .iter()
            .find(|name| name.starts_with("bunker.bak."))
            .expect("Expected bunker.bak.<timestamp> file");

        assert_eq!(fs::read(dir.path.join(rule_bak)).unwrap(), b"OLD_RULE");
        assert_eq!(fs::read(dir.path.join(bin_bak)).unwrap(), b"OLD_BIN");

        let out_str = String::from_utf8(writer).unwrap();
        assert!(out_str.contains("Invalid choice 'invalid'"));
        assert!(out_str.contains("Backed up"));
    }

    #[test]
    fn test_collect_desktop_env_dbus_isolation() {
        let prev_dbus = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus");

        let default_env = collect_desktop_env(1000, "alice", "/home/alice", false, false);
        assert!(
            default_env
                .iter()
                .any(|(k, v)| k == "DBUS_SESSION_BUS_ADDRESS" && v == "unix:path=/dev/null"),
            "DBUS_SESSION_BUS_ADDRESS must be set to unix:path=/dev/null by default"
        );

        let shared_env = collect_desktop_env(1000, "alice", "/home/alice", true, false);
        assert!(
            shared_env.iter().any(
                |(k, v)| k == "DBUS_SESSION_BUS_ADDRESS" && v == "unix:path=/run/user/1000/bus"
            ),
            "DBUS_SESSION_BUS_ADDRESS must be present when share_dbus=true"
        );

        match prev_dbus {
            Some(v) => std::env::set_var("DBUS_SESSION_BUS_ADDRESS", v),
            None => std::env::remove_var("DBUS_SESSION_BUS_ADDRESS"),
        }
    }

    #[test]
    fn test_detect_host_daemon_client() {
        assert_eq!(detect_host_daemon_client("docker"), Some("docker"));
        assert_eq!(detect_host_daemon_client("/usr/bin/docker"), Some("docker"));
        assert_eq!(detect_host_daemon_client("podman"), Some("podman"));
        assert_eq!(detect_host_daemon_client("nerdctl"), Some("nerdctl"));
        assert_eq!(detect_host_daemon_client("kubectl"), Some("kubectl"));
        assert_eq!(detect_host_daemon_client("virsh"), Some("virsh"));
        assert_eq!(
            detect_host_daemon_client("/usr/local/bin/virt-manager"),
            Some("virt-manager")
        );
        assert_eq!(detect_host_daemon_client("vboxmanage"), Some("vboxmanage"));
        assert_eq!(
            detect_host_daemon_client("/usr/bin/VBoxManage"),
            Some("VBoxManage")
        );
        assert_eq!(detect_host_daemon_client("vagrant"), Some("vagrant"));

        assert_eq!(detect_host_daemon_client("firefox"), None);
        assert_eq!(detect_host_daemon_client("/usr/bin/curl"), None);
        assert_eq!(detect_host_daemon_client(""), None);
    }

    #[test]
    fn test_resolve_sudo_program_with() {
        let missing = Path::new("/nonexistent/bunkerdesk/wrappers/sudo");
        assert_eq!(resolve_sudo_program_with(missing), PathBuf::from("sudo"));

        let temp_dir = std::env::temp_dir();
        let wrapper_path = temp_dir.join(format!("test_sudo_wrapper_{}", std::process::id()));
        fs::write(&wrapper_path, b"#!/bin/sh\n").unwrap();
        let _guard = TestFileGuard {
            path: wrapper_path.clone(),
        };
        assert_eq!(resolve_sudo_program_with(&wrapper_path), wrapper_path);
    }

    #[test]
    fn test_resolve_gateway_bunker_exe_with() {
        let temp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let real_bin = temp_dir.join(format!("test_bunker_real_{}", pid));
        let other_bin = temp_dir.join(format!("test_bunker_other_{}", pid));
        let symlink_bin = temp_dir.join(format!("test_bunker_link_{}", pid));
        let missing_bin = temp_dir.join(format!("test_bunker_missing_{}", pid));

        fs::write(&real_bin, b"bin1").unwrap();
        fs::write(&other_bin, b"bin2").unwrap();
        let _g1 = TestFileGuard {
            path: real_bin.clone(),
        };
        let _g2 = TestFileGuard {
            path: other_bin.clone(),
        };

        std::os::unix::fs::symlink(&real_bin, &symlink_bin).unwrap();
        let _g3 = TestFileGuard {
            path: symlink_bin.clone(),
        };

        // Same inode via symlink -> returns system_bunker path
        assert_eq!(
            resolve_gateway_bunker_exe_with(&real_bin, &symlink_bin),
            symlink_bin
        );

        // Different inode -> returns self_exe
        assert_eq!(
            resolve_gateway_bunker_exe_with(&other_bin, &symlink_bin),
            other_bin
        );

        // Missing system_bunker -> returns self_exe
        assert_eq!(
            resolve_gateway_bunker_exe_with(&real_bin, &missing_bin),
            real_bin
        );
    }

    #[test]
    fn test_is_gateway_configured_with() {
        let temp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let primary_file = temp_dir.join(format!("test_sudoers_primary_{}", pid));
        let legacy_file = temp_dir.join(format!("test_sudoers_legacy_{}", pid));
        let marker_file = temp_dir.join(format!("test_nixos_marker_{}", pid));
        let missing = temp_dir.join(format!("test_missing_gateway_{}", pid));

        assert!(!is_gateway_configured_with(&missing, &missing, &missing));

        fs::write(&primary_file, b"rule").unwrap();
        let _g1 = TestFileGuard {
            path: primary_file.clone(),
        };
        assert!(is_gateway_configured_with(
            &primary_file,
            &missing,
            &missing
        ));

        fs::write(&legacy_file, b"legacy").unwrap();
        let _g2 = TestFileGuard {
            path: legacy_file.clone(),
        };
        assert!(is_gateway_configured_with(&missing, &legacy_file, &missing));

        fs::write(&marker_file, b"1\n").unwrap();
        let _g3 = TestFileGuard {
            path: marker_file.clone(),
        };
        assert!(is_gateway_configured_with(&missing, &missing, &marker_file));
        assert!(is_gateway_configured_with(
            &primary_file,
            &legacy_file,
            &marker_file
        ));
    }

    #[test]
    fn test_resolve_ephemeral_runtime_dir_fallback_on_broken_xdg() {
        let uid = unsafe { libc::geteuid() };
        let pid = std::process::id();
        let custom_rt = std::env::temp_dir().join(format!("bunker_test_custom_rt_{}", pid));
        let _ = fs::remove_dir_all(&custom_rt);
        fs::create_dir_all(&custom_rt).unwrap();
        fs::set_permissions(&custom_rt, Permissions::from_mode(0o700)).unwrap();

        let resolved_custom =
            resolve_ephemeral_runtime_dir(Some(custom_rt.to_str().unwrap()), uid).unwrap();
        assert_eq!(resolved_custom, custom_rt);
        let _ = fs::remove_dir_all(&custom_rt);

        let resolved_broken =
            resolve_ephemeral_runtime_dir(Some("/nonexistent/broken-void-xdg"), uid).unwrap();
        assert!(bunker_ipc::is_secure_user_runtime_dir(
            &resolved_broken,
            uid
        ));
        let run_user = PathBuf::from(format!("/run/user/{}", uid));
        if bunker_ipc::is_secure_user_runtime_dir(&run_user, uid) {
            assert_eq!(resolved_broken, run_user);
        } else {
            assert_eq!(
                resolved_broken,
                PathBuf::from(format!("/tmp/bunkerdesk-{}", uid))
            );
        }
    }

    #[test]
    fn test_build_sudoers_rule_content_with_and_without_group() {
        let with_group = build_sudoers_rule_content("alice", "/usr/local/bin/bunker", true);
        assert!(!with_group.contains("Defaults!"));
        assert!(!with_group.contains("SETENV"));
        assert!(with_group
            .contains("%bunkerdesk ALL=(root) NOPASSWD: /usr/local/bin/bunker internal-enter *"));
        assert!(with_group
            .contains("alice ALL=(root) NOPASSWD: /usr/local/bin/bunker internal-enter *"));

        let without_group = build_sudoers_rule_content("alice", "/usr/local/bin/bunker", false);
        assert!(!without_group.contains("Defaults!"));
        assert!(!without_group.contains("SETENV"));
        assert!(!without_group.contains("%bunkerdesk"));
        assert!(without_group
            .contains("alice ALL=(root) NOPASSWD: /usr/local/bin/bunker internal-enter *"));
    }

    #[test]
    fn test_resolve_target_user_rejects_uid_or_gid_zero() {
        assert!(resolve_target_user(Some(0), Some(1000), Some("root")).is_err());
        assert!(resolve_target_user(Some(1000), Some(0), Some("alice")).is_err());
    }

    #[test]
    fn test_resolve_authenticated_sudo_user_rejects_spoofed_and_root() {
        assert!(resolve_authenticated_sudo_user_from(None, Some(1000), None, None).is_err());
        assert!(resolve_authenticated_sudo_user_from(Some("0"), Some(0), Some(0), None).is_err());
        assert!(resolve_authenticated_sudo_user_from(Some("abc"), None, None, None).is_err());

        let uid = unsafe { libc::geteuid() };
        if uid != 0 {
            let uid_str = uid.to_string();
            let authed = resolve_authenticated_sudo_user_from(Some(&uid_str), None, None, None)
                .expect("valid non-root SUDO_UID should resolve from NSS");
            assert_eq!(authed.uid, uid);
            assert_ne!(authed.gid, 0);

            assert!(
                resolve_authenticated_sudo_user_from(Some(&uid_str), Some(0), None, None).is_err()
            );
            assert!(resolve_authenticated_sudo_user_from(
                Some(&uid_str),
                Some(uid + 1),
                None,
                None
            )
            .is_err());
            assert!(
                resolve_authenticated_sudo_user_from(Some(&uid_str), None, Some(0), None).is_err()
            );
            assert!(resolve_authenticated_sudo_user_from(
                Some(&uid_str),
                None,
                None,
                Some("nonexistent-spoof-user")
            )
            .is_err());
        }
    }

    #[test]
    fn test_read_and_consume_rejects_expected_uid_zero() {
        let uid = unsafe { libc::geteuid() };
        let guard = EphemeralEnvGuard::create(uid, &[("FOO".to_string(), "BAR".to_string())])
            .expect("create ephemeral guard");
        let path = guard.path().to_path_buf();

        let err = read_and_consume_ephemeral_env(&path, Some(0)).unwrap_err();
        assert!(err.to_string().contains("UID 0"));
        assert!(path.exists());
    }

    #[test]
    fn test_collect_desktop_env_sets_gtk_use_portal_zero_when_not_sharing_dbus() {
        let env = collect_desktop_env(1000, "alice", "/home/alice", false, false);
        assert!(env.iter().any(|(k, v)| k == "GTK_USE_PORTAL" && v == "0"));

        let shared = collect_desktop_env(1000, "alice", "/home/alice", true, false);
        assert!(!shared.iter().any(|(k, _)| k == "GTK_USE_PORTAL"));
    }

    #[test]
    fn test_collect_desktop_env_minimal_env() {
        let prev_display = std::env::var("DISPLAY").ok();
        let prev_xdg_data = std::env::var("XDG_DATA_DIRS").ok();
        let prev_path = std::env::var("PATH").ok();
        std::env::set_var("DISPLAY", ":99");
        std::env::set_var("XDG_DATA_DIRS", "/usr/share");
        std::env::set_var("PATH", "/usr/bin:/bin");

        let min_env = collect_desktop_env(1000, "alice", "/home/alice", false, true);

        match prev_display {
            Some(v) => std::env::set_var("DISPLAY", v),
            None => std::env::remove_var("DISPLAY"),
        }
        match prev_xdg_data {
            Some(v) => std::env::set_var("XDG_DATA_DIRS", v),
            None => std::env::remove_var("XDG_DATA_DIRS"),
        }
        match prev_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }

        assert!(min_env
            .iter()
            .any(|(k, v)| k == "HOME" && v == "/home/alice"));
        assert!(min_env.iter().any(|(k, v)| k == "USER" && v == "alice"));
        assert!(min_env.iter().any(|(k, v)| k == "LOGNAME" && v == "alice"));
        assert!(min_env
            .iter()
            .any(|(k, v)| k == "DBUS_SESSION_BUS_ADDRESS" && v == BLOCKED_DBUS_ADDRESS));
        assert!(min_env.iter().any(|(k, _)| k == "PATH"));
        assert!(!min_env.iter().any(|(k, _)| k == "DISPLAY"));
        assert!(!min_env.iter().any(|(k, _)| k == "XDG_DATA_DIRS"));
        assert!(!min_env.iter().any(|(k, _)| k == "GTK_USE_PORTAL"));
        assert!(!min_env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR"));
    }

    #[test]
    fn test_prepend_xdg_dir_idempotent() {
        let shim = Path::new("/run/user/1000/bunkerdesk/xdg-work/share");
        assert_eq!(
            prepend_xdg_dir_idempotent(shim, None, "/usr/local/share:/usr/share"),
            "/run/user/1000/bunkerdesk/xdg-work/share:/usr/local/share:/usr/share"
        );
        assert_eq!(
            prepend_xdg_dir_idempotent(shim, Some("   "), "/usr/local/share:/usr/share"),
            "/run/user/1000/bunkerdesk/xdg-work/share:/usr/local/share:/usr/share"
        );
        let once = prepend_xdg_dir_idempotent(shim, Some("/opt/share:/usr/share"), "/usr/share");
        assert_eq!(
            once,
            "/run/user/1000/bunkerdesk/xdg-work/share:/opt/share:/usr/share"
        );
        let twice = prepend_xdg_dir_idempotent(shim, Some(&once), "/usr/share");
        assert_eq!(twice, once);
    }

    #[test]
    fn test_build_bunker_browser_desktop_entry() {
        let entry = build_bunker_browser_desktop_entry(
            Path::new("/usr/bin/bunker"),
            "work",
            "firefox",
            "BunkerDesk Firefox",
        );
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Type=Application"));
        assert!(entry.contains("NoDisplay=true"));
        assert!(entry.contains("Exec=\"/usr/bin/bunker\" exec --netns work -- firefox %u"));
        assert!(!entry.contains("--host-profile"));
        assert!(entry.contains("x-scheme-handler/https"));
    }

    #[test]
    fn test_build_dbus_socket_path_stays_under_100_bytes() {
        let normal = build_dbus_socket_path(Some("/run/user/1000"), 1000, "work", 4026532999);
        assert_eq!(
            normal,
            PathBuf::from("/run/user/1000/bunkerdesk/dbus/sbus-work-4026532999.sock")
        );
        assert!(normal.as_os_str().len() < 100);

        let long_runtime =
            "/run/user/1000/very/deep/nested/runtime/directory/path/that/exceeds/limits";
        let fallback = build_dbus_socket_path(
            Some(long_runtime),
            1000,
            "very-long-bunker-name",
            4026532999123456,
        );
        assert!(fallback.as_os_str().len() < 100);
        assert!(fallback
            .to_string_lossy()
            .starts_with("/tmp/bunkerdesk-1000/dbus/sbus-"));
    }

    #[test]
    fn test_build_sterile_dbus_config_xml_has_no_servicedirs() {
        let sock_path = PathBuf::from("/run/user/1000/bunkerdesk/dbus/sbus-work&<\"'>.sock");
        let xml = build_sterile_dbus_config_xml(&sock_path);

        assert!(xml.contains("<auth>EXTERNAL</auth>"));
        assert!(xml.contains(
            "<listen>unix:path=/run/user/1000/bunkerdesk/dbus/sbus-work&amp;&lt;&quot;&apos;&gt;.sock</listen>"
        ));
        assert!(!xml.contains("servicedir"));
        assert!(!xml.contains("standard_session_servicedirs"));
    }

    #[test]
    fn test_exec_isolation_options_uses_isolated_dbus() {
        assert!(ExecIsolationOptions::default().uses_isolated_dbus());
        assert!(!ExecIsolationOptions {
            compat_snap: true,
            ..Default::default()
        }
        .uses_isolated_dbus());
        assert!(!ExecIsolationOptions {
            share_dbus: true,
            ..Default::default()
        }
        .uses_isolated_dbus());
        assert!(!ExecIsolationOptions {
            no_dbus: true,
            ..Default::default()
        }
        .uses_isolated_dbus());
        assert!(!ExecIsolationOptions {
            minimal_env: true,
            ..Default::default()
        }
        .uses_isolated_dbus());
    }

    #[test]
    fn test_exec_isolation_options_uses_host_dbus() {
        assert!(!ExecIsolationOptions::default().uses_host_dbus());
        assert!(!ExecIsolationOptions {
            compat_snap: true,
            ..Default::default()
        }
        .uses_host_dbus());
        assert!(ExecIsolationOptions {
            share_dbus: true,
            ..Default::default()
        }
        .uses_host_dbus());
    }

    #[test]
    fn test_exec_isolation_options_uses_snap_dbus_proxy() {
        assert!(!ExecIsolationOptions::default().uses_snap_dbus_proxy());
        assert!(ExecIsolationOptions {
            compat_snap: true,
            ..Default::default()
        }
        .uses_snap_dbus_proxy());
        assert!(!ExecIsolationOptions {
            compat_snap: true,
            no_dbus: true,
            ..Default::default()
        }
        .uses_snap_dbus_proxy());
        assert!(!ExecIsolationOptions {
            compat_snap: true,
            minimal_env: true,
            ..Default::default()
        }
        .uses_snap_dbus_proxy());
        assert!(!ExecIsolationOptions {
            compat_snap: true,
            share_dbus: true,
            ..Default::default()
        }
        .uses_snap_dbus_proxy());
    }

    #[test]
    fn test_resolve_post_custom_dbus_address_preserves_bunker_bus_over_ephem_default() {
        let bunker_bus = "unix:path=/run/user/1000/bunkerdesk/dbus/bus-work-123.sock";
        let ephem_env = vec![
            ("DISPLAY".to_string(), ":0".to_string()),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                BLOCKED_DBUS_ADDRESS.to_string(),
            ),
        ];
        assert_eq!(
            resolve_post_custom_dbus_address(&ephem_env, Some(bunker_bus)),
            Some(bunker_bus)
        );

        let user_override = vec![
            (
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                BLOCKED_DBUS_ADDRESS.to_string(),
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                "unix:path=/tmp/custom-user.sock".to_string(),
            ),
        ];
        assert_eq!(
            resolve_post_custom_dbus_address(&user_override, Some(bunker_bus)),
            Some("unix:path=/tmp/custom-user.sock")
        );

        assert_eq!(
            resolve_post_custom_dbus_address(&[], Some(BLOCKED_DBUS_ADDRESS)),
            Some(BLOCKED_DBUS_ADDRESS)
        );
        assert_eq!(resolve_post_custom_dbus_address(&[], None), None);
    }

    #[test]
    fn test_find_dbus_daemon_binary_prefers_bunker_env_path() {
        let tmp_dir =
            std::env::temp_dir().join(format!("bunkerdesk-test-dbus-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let fake_bin = tmp_dir.join("dbus-daemon");
        fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").expect("write fake dbus-daemon");

        let bunker_env = vec![("PATH".to_string(), tmp_dir.to_string_lossy().into_owned())];
        let found = find_dbus_daemon_binary(&bunker_env);
        let _ = fs::remove_dir_all(&tmp_dir);

        assert_eq!(found.as_deref(), Some(fake_bin.as_path()));
    }

    #[test]
    fn test_is_desktop_opener_shim_argv0() {
        assert!(is_desktop_opener_shim_argv0("xdg-open"));
        assert!(is_desktop_opener_shim_argv0(
            "/run/user/1000/bunkerdesk/xdg-work/bin/exo-open"
        ));
        assert!(is_desktop_opener_shim_argv0("/usr/bin/gio"));
        assert!(is_desktop_opener_shim_argv0("x-www-browser"));
        assert!(is_desktop_opener_shim_argv0("sensible-browser"));

        assert!(!is_desktop_opener_shim_argv0("bunker"));
        assert!(!is_desktop_opener_shim_argv0("/usr/bin/bunker"));
        assert!(!is_desktop_opener_shim_argv0("firefox"));
        assert!(!is_desktop_opener_shim_argv0(""));
    }

    #[test]
    fn test_classify_opener_action() {
        let s = |v: &str| v.to_string();

        // xdg-open with HTTP/HTTPS vs local PDF/image vs blocked external/malformed URIs
        assert_eq!(
            classify_opener_action("xdg-open", &[s("https://example.com")]),
            OpenerAction::OpenInBunkerBrowser(vec![s("https://example.com")])
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("HTTP://example.org/path")]),
            OpenerAction::OpenInBunkerBrowser(vec![s("HTTP://example.org/path")])
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("https:///bad")]),
            OpenerAction::BlockExternalUri { scheme: s("https") }
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("/home/alice/doc.pdf")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("/home/alice/photo.png")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("file:///home/alice/doc.pdf")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("file://localhost/home/alice/doc.pdf")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("file://attacker.host/share/doc.pdf")]),
            OpenerAction::BlockExternalUri { scheme: s("file") }
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("tg://resolve?domain=bunkerdesk")]),
            OpenerAction::BlockExternalUri { scheme: s("tg") }
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("mailto:user@example.com")]),
            OpenerAction::BlockExternalUri {
                scheme: s("mailto")
            }
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("magnet:?xt=urn:btih:123")]),
            OpenerAction::BlockExternalUri {
                scheme: s("magnet")
            }
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("12:30.png")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("xdg-open", &[s("--help")]),
            OpenerAction::FallbackOpener
        );

        // Existing local file whose name resembles a scheme without `//` is allowed
        let temp_file = std::env::temp_dir().join(format!("note:{}", std::process::id()));
        fs::write(&temp_file, b"ok").unwrap();
        let file_name = temp_file.to_string_lossy().into_owned();
        assert_eq!(
            classify_opener_action("xdg-open", &[file_name]),
            OpenerAction::FallbackOpener
        );
        let _ = fs::remove_file(&temp_file);

        // exo-open cases
        assert_eq!(
            classify_opener_action(
                "exo-open",
                &[
                    s("--working-directory"),
                    s("/home/alice"),
                    s("--launch"),
                    s("WebBrowser"),
                    s("https://example.com"),
                ]
            ),
            OpenerAction::OpenInBunkerBrowser(vec![s("https://example.com")])
        );
        assert_eq!(
            classify_opener_action("exo-open", &[s("--launch"), s("WebBrowser")]),
            OpenerAction::OpenInBunkerBrowser(vec![])
        );
        assert_eq!(
            classify_opener_action("exo-open", &[s("--launch"), s("MailReader")]),
            OpenerAction::BlockExternalUri {
                scheme: s("mailto")
            }
        );
        assert_eq!(
            classify_opener_action(
                "exo-open",
                &[s("--launch"), s("FileManager"), s("/home/alice")]
            ),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("exo-open", &[s("https://example.com")]),
            OpenerAction::OpenInBunkerBrowser(vec![s("https://example.com")])
        );
        assert_eq!(
            classify_opener_action("exo-open", &[s("/home/alice/report.pdf")]),
            OpenerAction::FallbackOpener
        );

        // gio cases
        assert_eq!(
            classify_opener_action("gio", &[s("open"), s("https://example.com")]),
            OpenerAction::OpenInBunkerBrowser(vec![s("https://example.com")])
        );
        assert_eq!(
            classify_opener_action("gio", &[s("open"), s("tg://resolve?domain=bunkerdesk")]),
            OpenerAction::BlockExternalUri { scheme: s("tg") }
        );
        assert_eq!(
            classify_opener_action("gio", &[s("open"), s("/tmp/a.pdf")]),
            OpenerAction::FallbackOpener
        );
        assert_eq!(
            classify_opener_action("gio", &[s("mime"), s("x-scheme-handler/https")]),
            OpenerAction::FallbackOpener
        );

        // Direct browser wrappers
        assert_eq!(
            classify_opener_action("x-www-browser", &[s("https://example.com")]),
            OpenerAction::OpenInBunkerBrowser(vec![s("https://example.com")])
        );
        assert_eq!(
            classify_opener_action("x-www-browser", &[s("tg://resolve?domain=bunkerdesk")]),
            OpenerAction::BlockExternalUri { scheme: s("tg") }
        );
        assert_eq!(
            classify_opener_action("sensible-browser", &[]),
            OpenerAction::OpenInBunkerBrowser(vec![])
        );
    }

    #[test]
    fn test_strip_bunker_shim_bins_from_path_and_resolve_netns() {
        let shim_work = "/run/user/1000/bunkerdesk/xdg-work/bin";
        let shim_vpn = "/tmp/bunkerdesk-1000/xdg-vpn/bin";
        let raw_path = format!("{}:/usr/local/bin:{}:/usr/bin", shim_work, shim_vpn);

        let cleaned = strip_bunker_shim_bins_from_path(&raw_path);
        assert_eq!(cleaned, "/usr/local/bin:/usr/bin");

        assert_eq!(
            strip_bunker_shim_bins_from_path(shim_work),
            "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin"
        );

        // Prefer BUNKERDESK_ACTIVE_NETNS when valid
        assert_eq!(
            resolve_shim_target_netns(
                "/run/user/1000/bunkerdesk/xdg-work/bin/xdg-open",
                Some("vpn"),
                Some(&raw_path)
            ),
            Some("vpn".to_string())
        );

        // Fallback to argv0 parent directory
        assert_eq!(
            resolve_shim_target_netns(
                "/run/user/1000/bunkerdesk/xdg-work/bin/xdg-open",
                None,
                None
            ),
            Some("work".to_string())
        );

        // Fallback to PATH entry
        assert_eq!(
            resolve_shim_target_netns("xdg-open", Some("../bad"), Some(&raw_path)),
            Some("work".to_string())
        );

        // Non-bunker context returns None
        assert_eq!(
            resolve_shim_target_netns("/usr/bin/xdg-open", None, Some("/usr/local/bin:/usr/bin")),
            None
        );
    }

    #[test]
    fn test_resolve_bunker_browser_binary() {
        let dir = TestDirGuard::new("bunker_browser_resolve");
        let firefox_path = dir.path.join("firefox");
        let custom_path = dir.path.join("my-custom-browser");
        fs::write(&firefox_path, "#!/bin/sh\n").unwrap();
        fs::write(&custom_path, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&firefox_path, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&custom_path, Permissions::from_mode(0o755)).unwrap();

        let path_str = dir.path.to_string_lossy().into_owned();
        assert_eq!(
            resolve_bunker_browser_binary(&path_str, None),
            Some(firefox_path.to_string_lossy().into_owned())
        );

        // Explicit binary name in PATH
        assert_eq!(
            resolve_bunker_browser_binary(&path_str, Some("my-custom-browser")),
            Some(custom_path.to_string_lossy().into_owned())
        );

        // Explicit absolute path
        let custom_str = custom_path.to_string_lossy().into_owned();
        assert_eq!(
            resolve_bunker_browser_binary(&path_str, Some(&custom_str)),
            Some(custom_str)
        );
    }

    #[test]
    fn test_create_atomic_symlink_and_build_xfce_helper() {
        let dir = TestDirGuard::new("bunker_atomic_symlink");
        let target1 = dir.path.join("bunker-v1");
        let target2 = dir.path.join("bunker-v2");
        let link_path = dir.path.join("xdg-open");
        fs::write(&target1, "v1").unwrap();
        fs::write(&target2, "v2").unwrap();

        create_atomic_symlink(&target1, &link_path).expect("initial atomic symlink");
        assert_eq!(fs::read_link(&link_path).unwrap(), target1);

        // Overwrite existing symlink atomically
        create_atomic_symlink(&target2, &link_path).expect("overwrite atomic symlink");
        assert_eq!(fs::read_link(&link_path).unwrap(), target2);

        // Refuse to overwrite a real directory
        let real_dir = dir.path.join("real-dir");
        fs::create_dir(&real_dir).unwrap();
        assert!(create_atomic_symlink(&target1, &real_dir).is_err());

        let helper = build_xfce_browser_helper_desktop(Path::new("/usr/bin/bunker"), "work");
        assert!(helper.contains("Type=X-XFCE-Helper"));
        assert!(helper.contains("X-XFCE-Category=WebBrowser"));
        assert!(
            helper.contains("X-XFCE-Commands=\"/usr/bin/bunker\" exec --netns work -- firefox;")
        );
        assert!(helper.contains(
            "X-XFCE-CommandsWithParameter=\"/usr/bin/bunker\" exec --netns work -- firefox \"%s\";"
        ));
    }

    #[test]
    fn test_detect_live_host_dns_sockets_dedup_and_non_socket() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let dir = TestDirGuard::new("bunker_dns_sockets");
        let real_dir = dir.path.join("run");
        let alias_dir = dir.path.join("var-run");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &alias_dir).unwrap();

        let sock_real = real_dir.join("nscd.sock");
        let _listener = UnixListener::bind(&sock_real).unwrap();
        let sock_alias = alias_dir.join("nscd.sock");

        let regular_file = real_dir.join("not-a-socket");
        fs::write(&regular_file, "hello").unwrap();

        let dev_null = Path::new("/dev/null");
        let missing = real_dir.join("missing.sock");

        let detected = detect_live_host_dns_sockets_with(&[
            &sock_real,
            &sock_alias,
            &regular_file,
            dev_null,
            &missing,
        ]);
        assert_eq!(detected, vec![sock_real]);
    }

    #[test]
    fn test_detect_active_bunker_netns_with_inode_match_and_symlink_skip() {
        use std::os::unix::fs::symlink;

        let dir = TestDirGuard::new("bunker_active_netns");
        let self_ns = dir.path.join("self_ns");
        let other_ns = dir.path.join("other_ns");
        let netns_dir = dir.path.join("netns");
        fs::create_dir_all(&netns_dir).unwrap();
        fs::write(&self_ns, "self").unwrap();
        fs::write(&other_ns, "other").unwrap();

        // Symlink pointing to self_ns must be skipped even though it sorts first.
        symlink(&self_ns, netns_dir.join("aaa-link")).unwrap();
        // Non-matching namespace inode.
        fs::hard_link(&other_ns, netns_dir.join("bbb-other")).unwrap();
        // Invalid netns name (contains space) pointing to self_ns must be skipped.
        fs::hard_link(&self_ns, netns_dir.join("000 bad name")).unwrap();

        assert_eq!(detect_active_bunker_netns_with(&self_ns, &netns_dir), None);

        // Two matching hard links: sorted order picks the lexicographically first one.
        fs::hard_link(&self_ns, netns_dir.join("zzz-work")).unwrap();
        fs::hard_link(&self_ns, netns_dir.join("ccc-vpn")).unwrap();

        assert_eq!(
            detect_active_bunker_netns_with(&self_ns, &netns_dir),
            Some("ccc-vpn".to_string())
        );
    }

    #[test]
    fn test_collect_existing_canonical_dirs_dedups_symlink_aliases() {
        use std::os::unix::fs::symlink;

        let dir = TestDirGuard::new("bunker_dns_dirs");
        let real_dir = dir.path.join("nscd");
        let alias_dir = dir.path.join("var-run-nscd");
        let second_dir = dir.path.join("avahi-daemon");
        let regular_file = dir.path.join("not-a-dir");
        let missing = dir.path.join("missing");

        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &alias_dir).unwrap();
        fs::create_dir_all(&second_dir).unwrap();
        fs::write(&regular_file, "file").unwrap();

        let collected = collect_existing_canonical_dirs(&[
            &alias_dir,
            &real_dir,
            &regular_file,
            &missing,
            &second_dir,
        ])
        .expect("collect dirs");

        let expected = vec![
            fs::canonicalize(&real_dir).unwrap(),
            fs::canonicalize(&second_dir).unwrap(),
        ];
        assert_eq!(collected, expected);
    }

    #[test]
    fn test_should_enable_sni_bridge() {
        for truthy in ["1", "true", "TRUE", "on", "yes"] {
            let env = vec![
                ("BUNKERDESK_SNI_BRIDGE".to_string(), truthy.to_string()),
                ("WAYLAND_DISPLAY".to_string(), String::new()),
            ];
            assert!(should_enable_sni_bridge(&env), "truthy={truthy}");
        }

        for falsy in ["0", "false", "FALSE", "off", "no"] {
            let env = vec![
                ("BUNKERDESK_SNI_BRIDGE".to_string(), falsy.to_string()),
                ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
            ];
            assert!(!should_enable_sni_bridge(&env), "falsy={falsy}");
        }

        // Default follows WAYLAND_DISPLAY in bunker_env.
        let wayland_on = vec![("WAYLAND_DISPLAY".to_string(), "wayland-1".to_string())];
        assert!(should_enable_sni_bridge(&wayland_on));

        let wayland_empty = vec![("WAYLAND_DISPLAY".to_string(), "   ".to_string())];
        assert!(!should_enable_sni_bridge(&wayland_empty));

        // Unknown override falls through to WAYLAND_DISPLAY.
        let unknown = vec![
            ("BUNKERDESK_SNI_BRIDGE".to_string(), "maybe".to_string()),
            ("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()),
        ];
        assert!(should_enable_sni_bridge(&unknown));
    }
}
