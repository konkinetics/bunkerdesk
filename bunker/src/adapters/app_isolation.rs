//! Adapter module for Zero-Trust application profile and environment isolation.
//!
//! Prevents GUI applications (such as Firefox, Brave, Chromium, Telegram, or qBittorrent)
//! launched inside a bunker namespace from connecting to already-running host instances via
//! shared XDG directories or browser profile lock files.
//!
//! Provides two complementary isolation layers:
//! 1. **XDG Compartmentalization:** Redirects `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and
//!    `XDG_CACHE_HOME` into per-bunker directories under
//!    `$HOME/.local/share/bunkerdesk/env/<netns_name>/` (skipped under Snap confinement).
//! 2. **Firefox-Family Adapter:** Detects Gecko-based browsers (`firefox`, `firefox-esr`,
//!    `librewolf`, `waterfox`, `floorp`), enforces `MOZ_NO_REMOTE=1`, and injects
//!    `--no-remote --new-instance --profile <dir>` unless `--host-profile` or an explicit
//!    profile flag is supplied.

use anyhow::{Context, Result};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Supported Firefox-family browser binary names that bypass XDG directories for profiles.
const FIREFOX_FAMILY_BINARIES: &[&str] =
    &["firefox", "firefox-esr", "librewolf", "waterfox", "floorp"];

/// Computed isolation plan for launching a command inside a bunker namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIsolationPlan {
    /// Directories to create with `0700` permissions as the target unprivileged user.
    pub dirs_to_create: Vec<PathBuf>,
    /// Environment variables to inject (e.g., `XDG_CONFIG_HOME`, `MOZ_NO_REMOTE`).
    pub env_vars: Vec<(String, String)>,
    /// Additional arguments to prepend before user-supplied command arguments.
    pub prepend_args: Vec<String>,
}

/// Returns the per-bunker isolation base directory (`<home_dir>/.local/share/bunkerdesk/env/<netns_name>`).
///
/// # Arguments
///
/// * `home_dir` - Target user's home directory.
/// * `netns_name` - Target bunker network namespace name.
pub fn bunker_env_base_dir(home_dir: &str, netns_name: &str) -> PathBuf {
    Path::new(home_dir)
        .join(".local")
        .join("share")
        .join("bunkerdesk")
        .join("env")
        .join(netns_name)
}

/// Builds isolated XDG environment variables (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`)
/// and their corresponding directory paths for a given bunker namespace.
///
/// Returns an empty vector when `host_profile` or `compat_snap` is `true` (Snap confinement
/// manages XDG paths internally inside `~/snap/<pkg>/` via AppArmor).
///
/// # Arguments
///
/// * `home_dir` - Target user's home directory.
/// * `netns_name` - Target bunker network namespace name.
/// * `host_profile` - Opt-in flag to disable profile isolation and share host XDG directories.
/// * `compat_snap` - Whether Snap confinement compatibility mode is active.
pub fn build_isolated_xdg_env(
    home_dir: &str,
    netns_name: &str,
    host_profile: bool,
    compat_snap: bool,
) -> (Vec<(String, String)>, Vec<PathBuf>) {
    if host_profile || compat_snap {
        return (Vec::new(), Vec::new());
    }

    let base = bunker_env_base_dir(home_dir, netns_name);
    let config_dir = base.join("config");
    let data_dir = base.join("data");
    let cache_dir = base.join("cache");

    let env_vars = vec![
        (
            "XDG_CONFIG_HOME".to_string(),
            config_dir.to_string_lossy().into_owned(),
        ),
        (
            "XDG_DATA_HOME".to_string(),
            data_dir.to_string_lossy().into_owned(),
        ),
        (
            "XDG_CACHE_HOME".to_string(),
            cache_dir.to_string_lossy().into_owned(),
        ),
    ];

    (env_vars, vec![config_dir, data_dir, cache_dir])
}

/// Detects whether `command` refers to a Firefox-family browser and returns its normalized package name.
///
/// # Arguments
///
/// * `command` - Executable name or path (e.g., `"firefox"`, `"/snap/bin/firefox"`, `"librewolf"`).
///
/// # Returns
///
/// `Some(pkg_name)` if the binary basename matches a known Firefox-family browser, `None` otherwise.
pub fn detect_firefox_family(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let file_name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();

    if FIREFOX_FAMILY_BINARIES.contains(&file_name.as_str()) {
        Some(file_name)
    } else {
        None
    }
}

/// Checks whether user-supplied arguments already specify a Firefox profile flag.
///
/// Recognizes `-P`, `-profile`, `--profile`, `--profile=...`, and `-profile=...`.
pub fn has_explicit_firefox_profile_flag(args: &[String]) -> bool {
    args.iter().any(|arg| {
        arg == "-P"
            || arg == "-profile"
            || arg == "--profile"
            || arg.starts_with("--profile=")
            || arg.starts_with("-profile=")
    })
}

/// Computes the complete [`AppIsolationPlan`] (XDG paths + Firefox/Snap profile isolation)
/// for executing `command` inside `netns_name`.
///
/// # Arguments
///
/// * `home_dir` - Target user's home directory.
/// * `netns_name` - Target bunker network namespace name.
/// * `command` - Target executable name or path.
/// * `args` - User-supplied command arguments.
/// * `host_profile` - Opt-in flag to share the host application profile.
/// * `compat_snap` - Whether Snap confinement compatibility mode is active.
/// * `isolated_dbus` - Whether a per-bunker isolated D-Bus session daemon is active.
pub fn prepare_app_isolation(
    home_dir: &str,
    netns_name: &str,
    command: &str,
    args: &[String],
    host_profile: bool,
    compat_snap: bool,
    isolated_dbus: bool,
) -> AppIsolationPlan {
    let (mut env_vars, mut dirs_to_create) =
        build_isolated_xdg_env(home_dir, netns_name, host_profile, compat_snap);
    let mut prepend_args = Vec::new();

    if !host_profile {
        if let Some(pkg_name) = detect_firefox_family(command) {
            if isolated_dbus {
                env_vars.push(("MOZ_DBUS_REMOTE".to_string(), "1".to_string()));
            } else {
                env_vars.push(("MOZ_NO_REMOTE".to_string(), "1".to_string()));
            }

            if !has_explicit_firefox_profile_flag(args) {
                let profile_dir = if compat_snap {
                    // AppArmor Snap confinement only permits profile writes inside ~/snap/<pkg>/common/
                    Path::new(home_dir)
                        .join("snap")
                        .join(&pkg_name)
                        .join("common")
                        .join(format!("bunkerdesk-{}", netns_name))
                } else {
                    bunker_env_base_dir(home_dir, netns_name).join("firefox-profile")
                };

                if !isolated_dbus {
                    prepend_args.push("--no-remote".to_string());
                    prepend_args.push("--new-instance".to_string());
                }
                prepend_args.push("--profile".to_string());
                prepend_args.push(profile_dir.to_string_lossy().into_owned());
                dirs_to_create.push(profile_dir);
            }
        }
    }

    AppIsolationPlan {
        dirs_to_create,
        env_vars,
        prepend_args,
    }
}

/// Enforces `0700` permissions on `path` after verifying it is a real directory (not a symlink).
fn enforce_0700_non_symlink(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("Failed to inspect isolation directory '{}'", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Security violation: isolation directory '{}' is a symbolic link",
            path.display()
        );
    }
    if !meta.is_dir() {
        anyhow::bail!("Isolation path '{}' is not a directory", path.display());
    }
    fs::set_permissions(path, Permissions::from_mode(0o700)).with_context(|| {
        format!(
            "Failed to set 0700 permissions on isolation directory '{}'",
            path.display()
        )
    })
}

fn ensure_firefox_quiet_default_browser_pref(profile_dir: &Path) -> Result<()> {
    let user_js = profile_dir.join("user.js");
    match fs::symlink_metadata(&user_js) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "Security violation: Firefox user.js '{}' is a symbolic link",
                    user_js.display()
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&user_js)
                .with_context(|| {
                    format!("Failed to create Firefox user.js '{}'", user_js.display())
                })?;
            file.write_all(b"user_pref(\"browser.shell.checkDefaultBrowser\", false);\n")
                .with_context(|| {
                    format!("Failed to write Firefox user.js '{}'", user_js.display())
                })?;
            Ok(())
        }
        Err(e) => Err(e)
            .with_context(|| format!("Failed to inspect Firefox user.js '{}'", user_js.display())),
    }
}

/// Creates isolation directories with strict `0700` permissions.
///
/// Uses `DirBuilder::recursive(true).mode(0o700)` and explicitly hardens `dir` as well as
/// `<netns>` and `"env"` ancestor directories (when `dir` sits under `.../env/<netns>/...`)
/// so pre-existing `0755` directories or custom umasks do not trigger security warnings.
///
/// MUST only be invoked when running under the target unprivileged user's UID
/// (either before `sudo` escalation or after `setresuid`), so directories are never
/// created with `root:root` ownership.
///
/// # Arguments
///
/// * `dirs` - Slice of directory paths to create.
///
/// # Errors
///
/// Returns an error if directory creation, symlink validation, or permission assignment fails.
pub fn ensure_isolation_dirs(dirs: &[PathBuf]) -> Result<()> {
    for dir in dirs {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("Failed to create isolation directory '{}'", dir.display()))?;
        enforce_0700_non_symlink(dir)?;
        if dir.file_name().and_then(|n| n.to_str()) == Some("firefox-profile") {
            ensure_firefox_quiet_default_browser_pref(dir)?;
        }
        if let Some(netns_dir) = dir.parent() {
            if let Some(env_dir) = netns_dir.parent() {
                if env_dir.file_name().and_then(|n| n.to_str()) == Some("env") {
                    enforce_0700_non_symlink(netns_dir)?;
                    enforce_0700_non_symlink(env_dir)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_xdg_isolation_paths_and_host_profile_opt_out() {
        let (env, dirs) = build_isolated_xdg_env("/home/alice", "vpn-nl", false, false);
        assert_eq!(
            env,
            vec![
                (
                    "XDG_CONFIG_HOME".to_string(),
                    "/home/alice/.local/share/bunkerdesk/env/vpn-nl/config".to_string()
                ),
                (
                    "XDG_DATA_HOME".to_string(),
                    "/home/alice/.local/share/bunkerdesk/env/vpn-nl/data".to_string()
                ),
                (
                    "XDG_CACHE_HOME".to_string(),
                    "/home/alice/.local/share/bunkerdesk/env/vpn-nl/cache".to_string()
                ),
            ]
        );
        assert_eq!(dirs.len(), 3);

        // Disabled when --host-profile is passed
        let (env_host, dirs_host) = build_isolated_xdg_env("/home/alice", "vpn-nl", true, false);
        assert!(env_host.is_empty());
        assert!(dirs_host.is_empty());

        // Disabled under --compat-snap (Snap AppArmor manages internal XDG)
        let (env_snap, dirs_snap) = build_isolated_xdg_env("/home/alice", "vpn-nl", false, true);
        assert!(env_snap.is_empty());
        assert!(dirs_snap.is_empty());
    }

    #[test]
    fn test_detect_firefox_family() {
        assert_eq!(
            detect_firefox_family("firefox"),
            Some("firefox".to_string())
        );
        assert_eq!(
            detect_firefox_family("/usr/bin/firefox-esr"),
            Some("firefox-esr".to_string())
        );
        assert_eq!(
            detect_firefox_family("/snap/bin/firefox"),
            Some("firefox".to_string())
        );
        assert_eq!(
            detect_firefox_family("librewolf"),
            Some("librewolf".to_string())
        );
        assert_eq!(
            detect_firefox_family("waterfox"),
            Some("waterfox".to_string())
        );
        assert_eq!(detect_firefox_family("floorp"), Some("floorp".to_string()));

        assert_eq!(detect_firefox_family("chromium"), None);
        assert_eq!(detect_firefox_family("curl"), None);
        assert_eq!(detect_firefox_family(""), None);
    }

    #[test]
    fn test_prepare_app_isolation_firefox_native_vs_snap() {
        let user_args = vec!["https://ipinfo.io".to_string()];

        // Native Firefox with isolated per-bunker D-Bus (new-tab support)
        let native_dbus = prepare_app_isolation(
            "/home/alice",
            "vpn",
            "/usr/bin/firefox",
            &user_args,
            false,
            false,
            true,
        );
        assert!(native_dbus
            .env_vars
            .contains(&("MOZ_DBUS_REMOTE".to_string(), "1".to_string())));
        assert!(!native_dbus
            .env_vars
            .iter()
            .any(|(k, _)| k == "MOZ_NO_REMOTE"));
        assert!(native_dbus
            .env_vars
            .iter()
            .any(|(k, _)| k == "XDG_CONFIG_HOME"));
        assert_eq!(
            native_dbus.prepend_args,
            vec![
                "--profile",
                "/home/alice/.local/share/bunkerdesk/env/vpn/firefox-profile",
            ]
        );

        // Native Firefox without isolated D-Bus (--no-dbus / --share-dbus fallback)
        let native_no_dbus = prepare_app_isolation(
            "/home/alice",
            "vpn",
            "/usr/bin/firefox",
            &user_args,
            false,
            false,
            false,
        );
        assert!(native_no_dbus
            .env_vars
            .contains(&("MOZ_NO_REMOTE".to_string(), "1".to_string())));
        assert!(!native_no_dbus
            .env_vars
            .iter()
            .any(|(k, _)| k == "MOZ_DBUS_REMOTE"));
        assert_eq!(
            native_no_dbus.prepend_args,
            vec![
                "--no-remote",
                "--new-instance",
                "--profile",
                "/home/alice/.local/share/bunkerdesk/env/vpn/firefox-profile",
            ]
        );

        // Snap Firefox with --no-dbus (isolated_dbus = false)
        let snap = prepare_app_isolation(
            "/home/alice",
            "vpn-relay",
            "/snap/bin/firefox",
            &user_args,
            false,
            true,
            false,
        );
        assert!(snap
            .env_vars
            .contains(&("MOZ_NO_REMOTE".to_string(), "1".to_string())));
        assert!(!snap.env_vars.iter().any(|(k, _)| k == "XDG_CONFIG_HOME"));
        assert_eq!(
            snap.prepend_args,
            vec![
                "--no-remote",
                "--new-instance",
                "--profile",
                "/home/alice/snap/firefox/common/bunkerdesk-vpn-relay",
            ]
        );

        // Snap Firefox with mediated D-Bus proxy (isolated_dbus = true)
        let snap_mediated = prepare_app_isolation(
            "/home/alice",
            "vpn-relay",
            "/snap/bin/firefox",
            &user_args,
            false,
            true,
            true,
        );
        assert!(snap_mediated
            .env_vars
            .contains(&("MOZ_DBUS_REMOTE".to_string(), "1".to_string())));
        assert!(!snap_mediated
            .env_vars
            .iter()
            .any(|(k, _)| k == "MOZ_NO_REMOTE"));
        assert!(!snap_mediated
            .env_vars
            .iter()
            .any(|(k, _)| k == "XDG_CONFIG_HOME"));
        assert_eq!(
            snap_mediated.prepend_args,
            vec![
                "--profile",
                "/home/alice/snap/firefox/common/bunkerdesk-vpn-relay",
            ]
        );
    }

    #[test]
    fn test_prepare_app_isolation_respects_explicit_profile_and_host_profile() {
        // Explicit --profile keeps MOZ_NO_REMOTE=1 (when isolated_dbus=false) and does not inject duplicate profile flags
        let explicit_args = vec!["--profile".to_string(), "/tmp/my-ff".to_string()];
        let plan_explicit = prepare_app_isolation(
            "/home/alice",
            "vpn",
            "firefox",
            &explicit_args,
            false,
            false,
            false,
        );
        assert!(plan_explicit
            .env_vars
            .contains(&("MOZ_NO_REMOTE".to_string(), "1".to_string())));
        assert!(plan_explicit.prepend_args.is_empty());

        // Explicit --profile with isolated_dbus=true injects MOZ_DBUS_REMOTE=1 without duplicate profile flags
        let plan_explicit_dbus = prepare_app_isolation(
            "/home/alice",
            "vpn",
            "firefox",
            &explicit_args,
            false,
            false,
            true,
        );
        assert!(plan_explicit_dbus
            .env_vars
            .contains(&("MOZ_DBUS_REMOTE".to_string(), "1".to_string())));
        assert!(plan_explicit_dbus.prepend_args.is_empty());

        // Explicit -P flag
        let explicit_p = vec!["-P".to_string(), "work".to_string()];
        let plan_p = prepare_app_isolation(
            "/home/alice",
            "vpn",
            "librewolf",
            &explicit_p,
            false,
            false,
            false,
        );
        assert!(plan_p
            .env_vars
            .contains(&("MOZ_NO_REMOTE".to_string(), "1".to_string())));
        assert!(plan_p.prepend_args.is_empty());

        // --host-profile disables all XDG and Firefox profile isolation
        let plan_host =
            prepare_app_isolation("/home/alice", "vpn", "firefox", &[], true, false, true);
        assert!(plan_host.env_vars.is_empty());
        assert!(plan_host.prepend_args.is_empty());
        assert!(plan_host.dirs_to_create.is_empty());
    }

    #[test]
    fn test_ensure_isolation_dirs_creates_0700() {
        let base = std::env::temp_dir().join(format!(
            "bunker_iso_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let target = base.join("config");
        ensure_isolation_dirs(std::slice::from_ref(&target)).expect("Failed to create dirs");

        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ensure_isolation_dirs_hardens_env_and_netns_ancestors_to_0700() {
        let base = std::env::temp_dir().join(format!(
            "bunker_iso_ancestors_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let env_dir = base.join("bunkerdesk").join("env");
        let netns_dir = env_dir.join("wg-test");
        let config_dir = netns_dir.join("config");

        // Pre-create env and netns with overly permissive 0755 to ensure hardening works
        fs::create_dir_all(&netns_dir).expect("Failed to pre-create netns dir");
        fs::set_permissions(&env_dir, Permissions::from_mode(0o755))
            .expect("Failed to set 0755 on env");
        fs::set_permissions(&netns_dir, Permissions::from_mode(0o755))
            .expect("Failed to set 0755 on netns");

        ensure_isolation_dirs(std::slice::from_ref(&config_dir))
            .expect("ensure_isolation_dirs must succeed");

        let config_mode = fs::symlink_metadata(&config_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let netns_mode = fs::symlink_metadata(&netns_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let env_mode = fs::symlink_metadata(&env_dir).unwrap().permissions().mode() & 0o777;

        assert_eq!(config_mode, 0o700, "config dir must have mode 0700");
        assert_eq!(netns_mode, 0o700, "wg-test dir must have mode 0700");
        assert_eq!(env_mode, 0o700, "env dir must have mode 0700");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_ensure_isolation_dirs_seeds_firefox_user_js_once() {
        let base = std::env::temp_dir().join(format!(
            "bunker_iso_ff_userjs_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let profile_dir = base.join("vault").join("firefox-profile");
        ensure_isolation_dirs(std::slice::from_ref(&profile_dir))
            .expect("ensure_isolation_dirs must succeed");

        let user_js = profile_dir.join("user.js");
        let mode = fs::symlink_metadata(&user_js)
            .expect("user.js must exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "user.js must have mode 0600");

        let seeded = fs::read_to_string(&user_js).expect("read user.js");
        assert!(seeded.contains("browser.shell.checkDefaultBrowser"));

        let custom = "user_pref(\"custom.alice.pref\", true);\n";
        fs::write(&user_js, custom).expect("write custom user.js");

        ensure_isolation_dirs(std::slice::from_ref(&profile_dir))
            .expect("re-running ensure_isolation_dirs must succeed");
        let after = fs::read_to_string(&user_js).expect("re-read user.js");
        assert_eq!(after, custom, "existing user.js must not be overwritten");

        let _ = fs::remove_dir_all(&base);
    }
}
