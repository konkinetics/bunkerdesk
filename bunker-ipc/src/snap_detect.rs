//! Utility module for detecting Canonical Snap applications and confinement binaries.
//!
//! Snap applications on Ubuntu and other distributions run under `snap-confine`,
//! which is a SUID-root binary confined by AppArmor. When executed with
//! `PR_SET_NO_NEW_PRIVS` or inside an unshared private mount namespace,
//! `snap-confine` fails (e.g., AppArmor `cap_dac_override` denials or mount setup errors).
//!
//! This module resolves and inspects binary paths to detect whether a target command
//! points to a Snap binary, enabling BunkerDesk to activate `--compat-snap` mode.

use std::path::Path;

/// Checks if a filesystem path points or resolves to a Canonical Snap binary.
///
/// Inspects:
/// - Paths beginning with `/snap/` or `/var/lib/snapd/snap/`.
/// - Direct references to `/usr/bin/snap` or `/bin/snap`.
/// - Single-level symlink targets via [`std::fs::read_link`].
/// - Fully resolved canonical targets via [`std::fs::canonicalize`] (`readlink -f`).
/// - Shebang (`#!`) Snap wrapper scripts up to 8192 bytes referencing `/snap/bin/` or `/var/lib/snapd/snap/bin/`.
///
/// # Arguments
///
/// * `path` - Candidate path to inspect.
///
/// # Returns
///
/// `true` if the path or its resolved target is associated with Snap.
pub fn is_snap_path(path: &Path) -> bool {
    let path_str = path.to_string_lossy();
    if path_str.starts_with("/snap/") || path_str.starts_with("/var/lib/snapd/snap/") {
        return true;
    }
    if path == Path::new("/usr/bin/snap") || path == Path::new("/bin/snap") {
        return true;
    }

    // Inspect direct symlink target (one level)
    if let Ok(target) = std::fs::read_link(path) {
        let target_str = target.to_string_lossy();
        if target_str.starts_with("/snap/")
            || target_str.starts_with("/var/lib/snapd/snap/")
            || target == Path::new("/usr/bin/snap")
            || target == Path::new("/bin/snap")
        {
            return true;
        }
    }

    // Inspect fully canonicalized target (equivalent to readlink -f)
    if let Ok(canon) = std::fs::canonicalize(path) {
        let canon_str = canon.to_string_lossy();
        if canon_str.starts_with("/snap/")
            || canon_str.starts_with("/var/lib/snapd/snap/")
            || canon == Path::new("/usr/bin/snap")
            || canon == Path::new("/bin/snap")
            || canon.file_name().and_then(|n| n.to_str()) == Some("snap")
        {
            return true;
        }
    }

    is_snap_shell_wrapper(path)
}

fn is_snap_shell_wrapper(path: &Path) -> bool {
    use std::io::Read;

    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || !(2..=8192).contains(&meta.len()) {
        return false;
    }

    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    if f.read_exact(&mut magic).is_err() || &magic != b"#!" {
        return false;
    }

    let mut buf = Vec::new();
    if f.take(8190).read_to_end(&mut buf).is_err() {
        return false;
    }

    let content = String::from_utf8_lossy(&buf);
    content.contains("/snap/bin/") || content.contains("/var/lib/snapd/snap/bin/")
}

/// Inspects a command string to determine if it resolves to a Canonical Snap binary.
///
/// Handles:
/// 1. Exact command name `"snap"`.
/// 2. Explicit paths (containing `/` or absolute paths) via [`is_snap_path`].
/// 3. Command names searched across the host `$PATH` environment variable.
///
/// # Arguments
///
/// * `command` - Executable command or path (e.g., `"firefox"`, `"/snap/bin/firefox"`).
///
/// # Returns
///
/// `true` if the command resolves to a Snap binary, `false` otherwise.
pub fn is_snap_binary(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "snap" {
        return true;
    }

    let p = Path::new(trimmed);
    if trimmed.contains('/') || p.is_absolute() {
        return is_snap_path(p);
    }

    // Search command in host $PATH
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(trimmed);
            if candidate.symlink_metadata().is_ok() && is_snap_path(&candidate) {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};

    #[test]
    fn test_is_snap_path_direct_strings() {
        assert!(is_snap_path(Path::new("/snap/bin/firefox")));
        assert!(is_snap_path(Path::new(
            "/snap/firefox/current/firefox.launcher"
        )));
        assert!(is_snap_path(Path::new("/var/lib/snapd/snap/bin/chromium")));
        assert!(is_snap_path(Path::new("/usr/bin/snap")));
        assert!(is_snap_path(Path::new("/bin/snap")));

        assert!(!is_snap_path(Path::new("/usr/bin/curl")));
        assert!(!is_snap_path(Path::new("/bin/bash")));
        assert!(!is_snap_path(Path::new("/home/user/app")));
    }

    #[test]
    fn test_is_snap_binary_empty_and_literal_snap() {
        assert!(!is_snap_binary(""));
        assert!(!is_snap_binary("   "));
        assert!(is_snap_binary("snap"));
        assert!(is_snap_binary("  snap  "));
        assert!(is_snap_binary("/snap/bin/vlc"));
    }

    #[test]
    fn test_is_snap_path_symlinks() {
        let temp_dir =
            std::env::temp_dir().join(format!("bunker_snap_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);

        let snap_target = temp_dir.join("snap_fake");
        let non_snap_target = temp_dir.join("regular_fake");
        let link_to_snap = temp_dir.join("link_snap");
        let link_to_regular = temp_dir.join("link_regular");

        let _ = File::create(&snap_target);
        let _ = File::create(&non_snap_target);

        // Symlink pointing to /snap/...
        let virtual_snap = Path::new("/snap/bin/dummy_pkg");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(virtual_snap, &link_to_snap);

        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&non_snap_target, &link_to_regular);

        assert!(is_snap_path(&link_to_snap));
        assert!(!is_snap_path(&link_to_regular));

        // Cleanup
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_is_snap_path_shell_wrappers() {
        let temp_dir =
            std::env::temp_dir().join(format!("bunker_snap_wrapper_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let snap_wrapper = temp_dir.join("firefox-wrapper");
        fs::write(&snap_wrapper, b"#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
        assert!(is_snap_path(&snap_wrapper));

        let snapd_wrapper = temp_dir.join("chromium-wrapper");
        fs::write(
            &snapd_wrapper,
            b"#!/bin/sh\nexec /var/lib/snapd/snap/bin/chromium \"$@\"\n",
        )
        .unwrap();
        assert!(is_snap_path(&snapd_wrapper));

        #[cfg(unix)]
        {
            let link_to_wrapper = temp_dir.join("wrapper-symlink");
            std::os::unix::fs::symlink(&snap_wrapper, &link_to_wrapper).unwrap();
            assert!(is_snap_path(&link_to_wrapper));
        }

        let regular_script = temp_dir.join("regular-script");
        fs::write(
            &regular_script,
            b"#!/bin/sh\nexec /usr/bin/firefox \"$@\"\n",
        )
        .unwrap();
        assert!(!is_snap_path(&regular_script));

        let non_shebang = temp_dir.join("elf-binary");
        fs::write(&non_shebang, b"\x7fELF\x00/snap/bin/firefox\x00").unwrap();
        assert!(!is_snap_path(&non_shebang));

        let oversized = temp_dir.join("oversized-wrapper");
        let mut oversized_bytes = b"#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n".to_vec();
        oversized_bytes.resize(8193, b' ');
        fs::write(&oversized, &oversized_bytes).unwrap();
        assert!(!is_snap_path(&oversized));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
