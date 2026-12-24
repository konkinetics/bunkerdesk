//! Persistent session storage and secret permission auditing for BunkerDesk.
//!
//! # Security & Zero Trust Architecture
//!
//! 1. **XDG State Standards:** Session state is stored in `$XDG_STATE_HOME/bunkerdesk/sessions.json`
//!    (defaulting to `~/.local/state/bunkerdesk/sessions.json`), utilizing lowercase directory naming
//!    and strictly separating runtime state from static configuration.
//! 2. **Strict Filesystem Permissions (`0600` / `0700`):** Storage directories are created with
//!    mode `0700` (`rwx------`), and sensitive files (`sessions.json`, `.vault.key`) are written with
//!    mode `0600` (`rw-------`) via `std::os::unix::fs::OpenOptionsExt` to prevent unauthorized access
//!    by other local system users.
//! 3. **Dual Storage Security Mode (`StorageSecurityMode`):**
//!    - `PortableKeyfile` (default for new stores): Uses a random 32-byte key stored in
//!      `$XDG_STATE_HOME/bunkerdesk/.vault.key` (mode `0600`), allowing transparent decryption when `$HOME` is restored.
//!    - `MachineBound`: Cryptographic secrets (`private_key`, `preshared_key`) are encrypted
//!      using an IETF ChaCha20 stream cipher with a 256-bit key bound to `/etc/machine-id` and UID.
//! 4. **Backward-Compatible Migration:** Legacy session stores found in `~/.config/BunkerDesk/sessions.json`
//!    or `~/.config/bunkerdesk/sessions.json` are automatically detected, migrated to XDG State,
//!    securely encrypted, saved with `0600` permissions, and removed from the legacy location.

use anyhow::{Context, Result};
use bunker_ipc::{BunkerMode, WireGuardConfig};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub mod time_format;

/// Represents an application preset that can be launched inside a bunker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppPreset {
    #[default]
    Firefox,
    Telegram,
    Transmission,
    QBittorrent,
    Terminal,
    Custom,
}

/// Execution environment profile inside the isolated bunker namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BunkerEnvProfile {
    /// Full interactive desktop environment (display, audio, fonts, sterile D-Bus, URL shim).
    #[default]
    DesktopInteractive,
    /// Minimal service/CLI environment without GUI variables or D-Bus daemon.
    MinimalService,
}

/// Key derivation strategy used to protect WireGuard credentials at rest in `sessions.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StorageSecurityMode {
    /// Random 32-byte key stored in `$XDG_STATE_HOME/bunkerdesk/.vault.key` (`0600`).
    /// Default for new stores; survives OS reinstallations if `$HOME` is preserved or restored from backup.
    #[default]
    PortableKeyfile,
    /// Deterministic 256-bit key derived from `/etc/machine-id` and current user UID.
    MachineBound,
}

/// A saved user session linking a bunker namespace, a network isolation mode, and an application preset.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "BunkerSessionWire")]
pub struct BunkerSession {
    /// Unique session identifier (Unix timestamp string).
    pub id: String,
    /// Target network namespace (e.g., `"vpn"`, `"vpn-relay"`).
    pub bunker_name: String,
    /// Whether the session runs headless without desktop display.
    pub headless: bool,
    /// Execution environment profile inside the isolated bunker namespace.
    #[serde(default)]
    pub env_profile: BunkerEnvProfile,
    /// Network isolation mode (`WireGuard`, `AirGapped`, or `Clearnet`).
    pub mode: BunkerMode,
    /// Optional user-defined note or description for this bunker profile.
    #[serde(default)]
    pub note: Option<String>,
    /// Target application preset.
    pub app_preset: AppPreset,
    /// Optional custom command for `Custom` and `Terminal` presets.
    pub custom_cmd: Option<String>,
    /// Optional custom environment variables (`KEY=VALUE` or `KEY`, one per line or semicolon-separated)
    /// passed securely into the bunker without leaking credentials into `/proc/[pid]/cmdline`.
    #[serde(default)]
    pub custom_env: Option<String>,
    /// Last launch timestamp (seconds since Unix epoch).
    pub last_run_unix: u64,
    /// Whether this session is pinned to the top of the UI/CLI list.
    #[serde(default)]
    pub is_pinned: bool,
    /// Whether this bunker should be brought up automatically on startup.
    #[serde(default)]
    pub autoconnect: bool,
    /// Whether the launched application uses an isolated profile inside the bunker.
    #[serde(default)]
    pub isolate_app_profile: bool,
    /// Whether a sterile isolated D-Bus session daemon is spawned for this bunker.
    #[serde(default)]
    pub isolated_dbus: bool,
    /// Whether to share the host D-Bus session bus (reduces isolation).
    #[serde(default)]
    pub share_host_dbus: bool,
    /// Whether to enable Snap compatibility mode.
    #[serde(default)]
    pub compat_snap: bool,
}

/// Internal wire representation supporting transparent migration from legacy `wg_config` JSON entries.
#[derive(Deserialize)]
struct BunkerSessionWire {
    id: String,
    bunker_name: String,
    headless: bool,
    #[serde(default)]
    env_profile: Option<BunkerEnvProfile>,
    #[serde(default)]
    mode: Option<BunkerMode>,
    #[serde(default)]
    wg_config: Option<WireGuardConfig>,
    #[serde(default)]
    note: Option<String>,
    app_preset: AppPreset,
    custom_cmd: Option<String>,
    #[serde(default)]
    custom_env: Option<String>,
    last_run_unix: u64,
    #[serde(default)]
    is_pinned: bool,
    #[serde(default)]
    autoconnect: bool,
    #[serde(default)]
    isolate_app_profile: Option<bool>,
    #[serde(default)]
    isolated_dbus: Option<bool>,
    #[serde(default)]
    share_host_dbus: bool,
    #[serde(default)]
    compat_snap: bool,
}

impl From<BunkerSessionWire> for BunkerSession {
    fn from(wire: BunkerSessionWire) -> Self {
        let mode = if let Some(m) = wire.mode {
            m
        } else if let Some(wg) = wire.wg_config {
            if wg.endpoint.trim().is_empty() && wg.private_key.is_empty() {
                BunkerMode::AirGapped
            } else {
                BunkerMode::WireGuard(wg)
            }
        } else {
            BunkerMode::AirGapped
        };

        let env_profile = wire.env_profile.unwrap_or(if wire.headless {
            BunkerEnvProfile::MinimalService
        } else {
            BunkerEnvProfile::DesktopInteractive
        });
        let isolate_app_profile = wire.isolate_app_profile.unwrap_or(true);
        let default_iso_dbus =
            matches!(env_profile, BunkerEnvProfile::DesktopInteractive) && !wire.share_host_dbus;
        let isolated_dbus = wire.isolated_dbus.unwrap_or(default_iso_dbus);

        Self {
            id: wire.id,
            bunker_name: wire.bunker_name,
            headless: wire.headless,
            env_profile,
            mode,
            note: wire.note,
            app_preset: wire.app_preset,
            custom_cmd: wire.custom_cmd,
            custom_env: wire.custom_env,
            last_run_unix: wire.last_run_unix,
            is_pinned: wire.is_pinned,
            autoconnect: wire.autoconnect,
            isolate_app_profile,
            isolated_dbus,
            share_host_dbus: wire.share_host_dbus,
            compat_snap: wire.compat_snap,
        }
    }
}

/// Maximum number of recently launched applications retained in the primary `Start` menu per bunker.
pub const MAX_RECENT_BUNKER_APPS: usize = 4;

/// Maximum number of evicted applications retained in the per-bunker `Apps` archive.
pub const MAX_ARCHIVED_BUNKER_APPS: usize = 16;

/// Persistent record of an application launched inside a specific bunker namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerAppEntry {
    /// Stable deduplication identifier (e.g., `"desktop:firefox.desktop"` or `"cmd:transmission-gtk"`).
    pub id: String,
    /// Human-readable display label shown in the `Start` menu.
    pub name: String,
    /// Executable binary name or path (without `%u`/`%F` desktop field codes).
    pub exec_cmd: String,
    /// Optional static command-line arguments passed to `exec_cmd`.
    #[serde(default)]
    pub exec_args: Vec<String>,
    /// Optional `.desktop` entry ID if discovered from system desktop files.
    #[serde(default)]
    pub desktop_id: Option<String>,
    /// Optional environment variables (`KEY=VALUE` or `KEY`), ChaCha20-encrypted at rest (`enc:v1:`).
    #[serde(default)]
    pub custom_env: Option<String>,
    /// Execution environment profile (`DesktopInteractive` vs `MinimalService`).
    #[serde(default)]
    pub env_profile: BunkerEnvProfile,
    /// Whether to isolate XDG/browser profile data under `~/.local/share/bunkerdesk/env/<netns>/`.
    #[serde(default)]
    pub isolate_app_profile: bool,
    /// Whether to spawn a local sterile D-Bus daemon inside the bunker.
    #[serde(default)]
    pub isolated_dbus: bool,
    /// Whether to share the host D-Bus session bus (reduces isolation).
    #[serde(default)]
    pub share_host_dbus: bool,
    /// Whether to enable Canonical Snap confinement compatibility (`--compat-snap`).
    #[serde(default)]
    pub compat_snap: bool,
    /// Unix timestamp (seconds) of the last successful launch in this bunker.
    #[serde(default)]
    pub last_run_unix: u64,
}

/// Per-bunker MRU-4 application launch history and overflow archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BunkerAppHistory {
    /// Up to [`MAX_RECENT_BUNKER_APPS`] (4) most recently launched apps in this bunker (newest first).
    #[serde(default)]
    pub recent: Vec<BunkerAppEntry>,
    /// Previously launched apps evicted from `recent` (newest first, capped at [`MAX_ARCHIVED_BUNKER_APPS`]).
    #[serde(default)]
    pub archived: Vec<BunkerAppEntry>,
    /// One-time guard ensuring legacy single-app `BunkerSession::app_preset` migration runs at most once.
    #[serde(default)]
    pub migrated_legacy_preset: bool,
}

fn legacy_missing_security_mode() -> StorageSecurityMode {
    StorageSecurityMode::MachineBound
}

/// Root persistent storage structure for recent sessions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionStore {
    /// Cryptographic key mode used for encrypting/decrypting session secrets.
    #[serde(default = "legacy_missing_security_mode")]
    pub security_mode: StorageSecurityMode,
    /// Ordered list of recent sessions, sorted by `last_run_unix` descending.
    pub sessions: Vec<BunkerSession>,
    /// Per-bunker MRU-4 application launch history keyed by `bunker_name`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub bunker_app_history: std::collections::BTreeMap<String, BunkerAppHistory>,
    /// Standalone user notes keyed by `bunker_name` for ephemeral/system bunkers without a saved `BunkerSession`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub bunker_notes: std::collections::BTreeMap<String, String>,
}

/// Describes a filesystem permission violation on a sensitive BunkerDesk directory or file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionIssue {
    /// Path with overly permissive Unix mode bits.
    pub path: PathBuf,
    /// Current Unix permission bits (masked with `0o777`).
    pub current_mode: u32,
    /// Expected strict Unix permission bits (`0o600` or `0o700`).
    pub expected_mode: u32,
}

/// Summary of records deleted when removing a bunker profile from [`SessionStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemovedProfileSummary {
    /// Number of saved session entries removed for the bunker.
    pub removed_sessions: usize,
    /// Whether per-bunker MRU-4 application history was removed.
    pub removed_app_history: bool,
    /// Whether a standalone note for the bunker was removed.
    pub removed_standalone_note: bool,
}

impl RemovedProfileSummary {
    /// Returns `true` if at least one session, app history record, or standalone note was removed.
    pub fn any_removed(&self) -> bool {
        self.removed_sessions > 0 || self.removed_app_history || self.removed_standalone_note
    }
}

/// Applies 5S sorting and LRU-5 rotation to the session list.
///
/// Pinned sessions (`is_pinned == true`) always remain at the top, sorted by
/// `last_run_unix` descending (tie-breaker: `bunker_name` ascending), and are never evicted.
/// Unpinned sessions (`is_pinned == false`) appear below, sorted by `last_run_unix`
/// descending (tie-breaker: `bunker_name` ascending), and are strictly capped at 5 entries.
///
/// # Arguments
///
/// * `sessions` - Mutable vector of saved bunker sessions to sort and rotate in place.
pub fn apply_5s_sorting_and_lru5(sessions: &mut Vec<BunkerSession>) {
    let mut pinned: Vec<BunkerSession> = Vec::new();
    let mut unpinned: Vec<BunkerSession> = Vec::new();

    for s in sessions.drain(..) {
        if s.is_pinned {
            pinned.push(s);
        } else {
            unpinned.push(s);
        }
    }

    pinned.sort_by(|a, b| {
        b.last_run_unix
            .cmp(&a.last_run_unix)
            .then_with(|| a.bunker_name.cmp(&b.bunker_name))
    });
    unpinned.sort_by(|a, b| {
        b.last_run_unix
            .cmp(&a.last_run_unix)
            .then_with(|| a.bunker_name.cmp(&b.bunker_name))
    });
    unpinned.truncate(5);

    sessions.extend(pinned);
    sessions.extend(unpinned);
}

impl SessionStore {
    /// Resolves the BunkerDesk XDG State directory (`$XDG_STATE_HOME/bunkerdesk` or `~/.local/state/bunkerdesk`).
    pub fn get_state_dir() -> Result<PathBuf> {
        if let Ok(state_home) = std::env::var("XDG_STATE_HOME") {
            let p = PathBuf::from(state_home.trim());
            if !p.as_os_str().is_empty() {
                return Ok(p.join("bunkerdesk"));
            }
        }
        Self::fallback_state_dir()
    }

    /// Resolves the filesystem path to the `sessions.json` file following the XDG State specification.
    pub fn get_store_path() -> Result<PathBuf> {
        Ok(Self::get_state_dir()?.join("sessions.json"))
    }

    /// Resolves the filesystem path to the portable `.vault.key` file inside the XDG State directory.
    pub fn get_vault_key_path() -> Result<PathBuf> {
        Ok(Self::get_state_dir()?.join(".vault.key"))
    }

    /// Fallback directory for XDG state resolution (`~/.local/state/bunkerdesk`).
    fn fallback_state_dir() -> Result<PathBuf> {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home.trim());
            if !p.as_os_str().is_empty() {
                return Ok(p.join(".local").join("state").join("bunkerdesk"));
            }
        }
        if let Some(proj_dirs) = ProjectDirs::from("", "", "bunkerdesk") {
            if let Some(s) = proj_dirs.state_dir() {
                return Ok(s.to_path_buf());
            }
        }
        Ok(PathBuf::from("/tmp/bunkerdesk"))
    }

    /// Resolves potential legacy storage locations for backward-compatible migration.
    fn get_legacy_store_path() -> Option<PathBuf> {
        // 1. ~/.config/BunkerDesk/sessions.json (or ~/.config/BunkerDesk/BunkerDesk/sessions.json)
        if let Some(proj_dirs) = ProjectDirs::from("com", "BunkerDesk", "BunkerDesk") {
            let p = proj_dirs.config_dir().join("sessions.json");
            if p.exists() {
                return Some(p);
            }
        }
        // 2. ~/.config/bunkerdesk/sessions.json
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home)
                .join(".config")
                .join("bunkerdesk")
                .join("sessions.json");
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    /// Loads the session store from disk with automatic legacy migration and key decryption.
    pub fn load() -> Result<Self> {
        let path = Self::get_store_path()?;
        let content = if path.exists() {
            fs::read_to_string(&path)
                .with_context(|| format!("Failed to read session store at {:?}", path))?
        } else {
            // Check legacy migration path
            if let Some(legacy_path) = Self::get_legacy_store_path() {
                if legacy_path.exists() {
                    if let Ok(old_content) = fs::read_to_string(&legacy_path) {
                        if let Ok(mut old_store) =
                            serde_json::from_str::<SessionStore>(&old_content)
                        {
                            old_store.migrate_legacy_session_presets();
                            // Save into new XDG state path with 0600 permissions and encryption
                            let _ = old_store.save();
                            // Clean up legacy insecure file
                            let _ = fs::remove_file(&legacy_path);
                            return Ok(old_store);
                        }
                    }
                }
            }
            return Ok(Self::default());
        };

        let mut store: SessionStore = serde_json::from_str(&content)
            .with_context(|| "Failed to deserialize session store JSON")?;

        // Decrypt session keys in memory according to store.security_mode
        store.decrypt_keys()?;

        store.migrate_legacy_session_presets();

        apply_5s_sorting_and_lru5(&mut store.sessions);

        Ok(store)
    }

    /// Saves the session store to disk with 0600 file permissions and ChaCha20 key encryption.
    pub fn save(&mut self) -> Result<()> {
        let path = Self::get_store_path()?;

        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }

        apply_5s_sorting_and_lru5(&mut self.sessions);

        // Prepare an encrypted clone exclusively for disk serialization
        let mut encrypted_store = self.clone();
        encrypted_store.encrypt_keys()?;

        let content = serde_json::to_string_pretty(&encrypted_store)
            .context("Failed to serialize session store to JSON")?;

        write_private_file(&path, content.as_bytes())?;

        Ok(())
    }

    /// Resolves the 256-bit ChaCha20 key for the store's configured `StorageSecurityMode`.
    fn resolve_key(&self) -> Result<[u8; 32]> {
        match self.security_mode {
            StorageSecurityMode::MachineBound => Ok(derive_storage_key()),
            StorageSecurityMode::PortableKeyfile => {
                let state_dir = Self::get_state_dir()?;
                load_or_create_vault_key(&state_dir)
            }
        }
    }

    /// Encrypts cryptographic keys across all sessions before serializing to disk.
    fn encrypt_keys(&mut self) -> Result<()> {
        let key = self.resolve_key()?;
        for session in &mut self.sessions {
            if let BunkerMode::WireGuard(wg) = &mut session.mode {
                // Encrypt WireGuard private key
                let priv_raw = wg.private_key.expose_secret();
                if !priv_raw.is_empty() && !priv_raw.starts_with("enc:v1:") {
                    let enc = encrypt_secret(&key, priv_raw);
                    wg.private_key = enc.into();
                }
                // Encrypt preshared key if present
                if let Some(psk) = &wg.preshared_key {
                    let psk_raw = psk.expose_secret();
                    if !psk_raw.is_empty() && !psk_raw.starts_with("enc:v1:") {
                        let enc = encrypt_secret(&key, psk_raw);
                        wg.preshared_key = Some(enc.into());
                    }
                }
            }
        }
        for hist in self.bunker_app_history.values_mut() {
            for entry in hist.recent.iter_mut().chain(hist.archived.iter_mut()) {
                if let Some(env_raw) = &entry.custom_env {
                    if !env_raw.is_empty() && !env_raw.starts_with("enc:v1:") {
                        entry.custom_env = Some(encrypt_secret(&key, env_raw));
                    }
                }
            }
        }
        Ok(())
    }

    /// Decrypts cryptographic keys across all sessions after deserializing from disk.
    fn decrypt_keys(&mut self) -> Result<()> {
        let key = self.resolve_key()?;
        for session in &mut self.sessions {
            if let BunkerMode::WireGuard(wg) = &mut session.mode {
                // Decrypt WireGuard private key
                let priv_raw = wg.private_key.expose_secret();
                if priv_raw.starts_with("enc:v1:") {
                    let decrypted = decrypt_secret(&key, priv_raw).unwrap_or_default();
                    wg.private_key = decrypted.into();
                }
                // Decrypt preshared key if present
                if let Some(psk) = &wg.preshared_key {
                    let psk_raw = psk.expose_secret();
                    if psk_raw.starts_with("enc:v1:") {
                        let decrypted = decrypt_secret(&key, psk_raw).unwrap_or_default();
                        wg.preshared_key = Some(decrypted.into());
                    }
                }
            }
        }
        for hist in self.bunker_app_history.values_mut() {
            for entry in hist.recent.iter_mut().chain(hist.archived.iter_mut()) {
                if let Some(env_raw) = &entry.custom_env {
                    if env_raw.starts_with("enc:v1:") {
                        entry.custom_env = Some(decrypt_secret(&key, env_raw).unwrap_or_default());
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns the most recently launched applications for `bunker_name` (up to [`MAX_RECENT_BUNKER_APPS`]).
    pub fn recent_apps(&self, bunker_name: &str) -> &[BunkerAppEntry] {
        self.bunker_app_history
            .get(bunker_name)
            .map(|h| h.recent.as_slice())
            .unwrap_or(&[])
    }

    /// Returns archived (evicted) applications for `bunker_name` (up to [`MAX_ARCHIVED_BUNKER_APPS`]).
    pub fn archived_apps(&self, bunker_name: &str) -> &[BunkerAppEntry] {
        self.bunker_app_history
            .get(bunker_name)
            .map(|h| h.archived.as_slice())
            .unwrap_or(&[])
    }

    /// Records a successful application launch in `bunker_name`, maintaining MRU-4 ordering and archive eviction.
    pub fn record_successful_app_launch(&mut self, bunker_name: &str, mut entry: BunkerAppEntry) {
        let bunker_name = bunker_name.trim();
        entry.id = entry.id.trim().to_string();
        if bunker_name.is_empty() || entry.id.is_empty() || entry.exec_cmd.trim().is_empty() {
            return;
        }
        entry.custom_env = entry
            .custom_env
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let hist = self
            .bunker_app_history
            .entry(bunker_name.to_string())
            .or_default();
        hist.recent.retain(|item| item.id != entry.id);
        hist.archived.retain(|item| item.id != entry.id);
        hist.recent.insert(0, entry);

        while hist.recent.len() > MAX_RECENT_BUNKER_APPS {
            if let Some(evicted) = hist.recent.pop() {
                hist.archived.retain(|item| item.id != evicted.id);
                hist.archived.insert(0, evicted);
                hist.archived.truncate(MAX_ARCHIVED_BUNKER_APPS);
            }
        }

        hist.migrated_legacy_preset = true;
    }

    /// Removes the entire application launch history for `bunker_name`, returning `true` if it existed.
    pub fn remove_bunker_app_history(&mut self, bunker_name: &str) -> bool {
        self.bunker_app_history.remove(bunker_name).is_some()
    }

    /// Returns the effective non-empty trimmed note for `bunker_name`, checking saved sessions first
    /// and falling back to standalone `bunker_notes`.
    pub fn effective_note(&self, bunker_name: &str) -> Option<&str> {
        self.sessions
            .iter()
            .find(|s| s.bunker_name == bunker_name)
            .and_then(|s| s.note.as_deref())
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .or_else(|| {
                self.bunker_notes
                    .get(bunker_name)
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
            })
    }

    /// Sets or clears the user note for `bunker_name` (updating a saved `BunkerSession` if present,
    /// or storing in standalone `bunker_notes` for ephemeral/system bunkers).
    pub fn set_bunker_note(&mut self, bunker_name: &str, note: Option<String>) {
        let bunker_name = bunker_name.trim();
        if bunker_name.is_empty() {
            return;
        }
        let normalized = note.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

        if let Some(session) = self
            .sessions
            .iter_mut()
            .find(|s| s.bunker_name == bunker_name)
        {
            session.note = normalized;
            self.bunker_notes.remove(bunker_name);
        } else if let Some(text) = normalized {
            self.bunker_notes.insert(bunker_name.to_string(), text);
        } else {
            self.bunker_notes.remove(bunker_name);
        }
    }

    /// Removes any standalone note for `bunker_name`, returning `true` if one existed.
    pub fn remove_bunker_note(&mut self, bunker_name: &str) -> bool {
        self.bunker_notes.remove(bunker_name).is_some()
    }

    /// Removes all persisted records associated with `bunker_name` (saved sessions,
    /// MRU-4 application history, and any standalone note).
    pub fn remove_bunker_profile(&mut self, bunker_name: &str) -> RemovedProfileSummary {
        let trimmed = bunker_name.trim();
        if trimmed.is_empty() {
            return RemovedProfileSummary::default();
        }

        let before = self.sessions.len();
        self.sessions.retain(|s| s.bunker_name != trimmed);
        let removed_sessions = before - self.sessions.len();
        let removed_app_history = self.remove_bunker_app_history(trimmed);
        let removed_standalone_note = self.remove_bunker_note(trimmed);

        RemovedProfileSummary {
            removed_sessions,
            removed_app_history,
            removed_standalone_note,
        }
    }

    /// Updates an existing shortcut entry matching `target_id` in place within `recent` or `archived`
    /// for `bunker_name`, preserving its slot position and `last_run_unix` when `updated.last_run_unix == 0`.
    pub fn update_app_entry_in_place(
        &mut self,
        bunker_name: &str,
        target_id: &str,
        mut updated: BunkerAppEntry,
    ) -> bool {
        let bunker_name = bunker_name.trim();
        updated.id = updated.id.trim().to_string();
        if bunker_name.is_empty()
            || target_id.trim().is_empty()
            || updated.id.is_empty()
            || updated.exec_cmd.trim().is_empty()
        {
            return false;
        }
        updated.custom_env = updated
            .custom_env
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let Some(hist) = self.bunker_app_history.get_mut(bunker_name) else {
            return false;
        };

        if let Some(idx) = hist.recent.iter().position(|item| item.id == target_id) {
            if updated.last_run_unix == 0 {
                updated.last_run_unix = hist.recent[idx].last_run_unix;
            }
            let new_id = updated.id.clone();
            hist.recent[idx] = updated;
            if new_id != target_id {
                let mut current_idx = 0;
                hist.recent.retain(|item| {
                    let keep = current_idx == idx || item.id != new_id;
                    current_idx += 1;
                    keep
                });
                hist.archived.retain(|item| item.id != new_id);
            }
            return true;
        }

        if let Some(idx) = hist.archived.iter().position(|item| item.id == target_id) {
            if updated.last_run_unix == 0 {
                updated.last_run_unix = hist.archived[idx].last_run_unix;
            }
            let new_id = updated.id.clone();
            hist.archived[idx] = updated;
            if new_id != target_id {
                hist.recent.retain(|item| item.id != new_id);
                let mut current_idx = 0;
                hist.archived.retain(|item| {
                    let keep = current_idx == idx || item.id != new_id;
                    current_idx += 1;
                    keep
                });
            }
            return true;
        }

        false
    }

    /// Removes any shortcut entry with `id == target_id` from both `recent` and `archived` for `bunker_name`.
    pub fn remove_app_entry(&mut self, bunker_name: &str, target_id: &str) -> bool {
        let Some(hist) = self.bunker_app_history.get_mut(bunker_name.trim()) else {
            return false;
        };
        let before_recent = hist.recent.len();
        let before_archived = hist.archived.len();
        hist.recent.retain(|item| item.id != target_id);
        hist.archived.retain(|item| item.id != target_id);
        hist.recent.len() != before_recent || hist.archived.len() != before_archived
    }

    /// Migrates legacy single-app `BunkerSession::app_preset` entries into `bunker_app_history` at most once per bunker.
    pub fn migrate_legacy_session_presets(&mut self) {
        for session in &self.sessions {
            let hist = self
                .bunker_app_history
                .entry(session.bunker_name.clone())
                .or_default();
            if hist.migrated_legacy_preset {
                continue;
            }
            hist.migrated_legacy_preset = true;
            if !hist.recent.is_empty() {
                continue;
            }

            let cmd_trimmed = session.custom_cmd.as_deref().map(str::trim);
            let mapped: Option<(String, String, String, Vec<String>)> =
                match (&session.app_preset, cmd_trimmed) {
                    (AppPreset::Firefox, _) => Some((
                        "preset:firefox".to_string(),
                        "Firefox".to_string(),
                        "firefox".to_string(),
                        vec![],
                    )),
                    (AppPreset::Telegram, _) => Some((
                        "preset:telegram".to_string(),
                        "Telegram".to_string(),
                        "Telegram".to_string(),
                        vec![],
                    )),
                    (AppPreset::Transmission, _) => Some((
                        "preset:transmission".to_string(),
                        "Transmission".to_string(),
                        "transmission-gtk".to_string(),
                        vec![],
                    )),
                    (AppPreset::QBittorrent, _) => Some((
                        "preset:qbittorrent".to_string(),
                        "qBittorrent".to_string(),
                        "qbittorrent".to_string(),
                        vec![],
                    )),
                    (AppPreset::Custom, Some(cmd_line)) | (AppPreset::Terminal, Some(cmd_line))
                        if !cmd_line.is_empty() =>
                    {
                        let mut parts = cmd_line.split_whitespace();
                        if let Some(base) = parts.next() {
                            let args: Vec<String> = parts.map(str::to_string).collect();
                            let name = Path::new(base)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .filter(|n| !n.is_empty())
                                .unwrap_or(base)
                                .to_string();
                            Some((format!("cmd:{}", cmd_line), name, base.to_string(), args))
                        } else {
                            None
                        }
                    }
                    (AppPreset::Terminal, _) | (AppPreset::Custom, _) => None,
                };

            if let Some((id, name, exec_cmd, exec_args)) = mapped {
                let custom_env = session
                    .custom_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                hist.recent.push(BunkerAppEntry {
                    id,
                    name,
                    exec_cmd,
                    exec_args,
                    desktop_id: None,
                    custom_env,
                    env_profile: session.env_profile,
                    isolate_app_profile: session.isolate_app_profile,
                    isolated_dbus: session.isolated_dbus,
                    share_host_dbus: session.share_host_dbus,
                    compat_snap: session.compat_snap,
                    last_run_unix: session.last_run_unix,
                });
            }
        }
    }
}

/// Ensures a directory exists with strict `0700` permissions on Unix.
fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        builder.mode(0o700);
        if builder.create(dir).is_err() {
            fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create state dir {:?}", dir))?;
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).with_context(|| format!("Failed to create state dir {:?}", dir))?;
    }
    Ok(())
}

/// Writes a file with strict `0600` permissions on Unix.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::path::PathBuf;

        // Linux O_NOFOLLOW (no extra crate dependency on libc in bunker-store).
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0x0100;

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    anyhow::bail!(
                        "Security violation: refusing to write private file {:?} (symlink or non-regular file)",
                        path
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed to inspect private file {:?}", path));
            }
        }

        let mut tmp_name = OsString::from(path.as_os_str());
        tmp_name.push(format!(".tmp.{}", std::process::id()));
        let tmp_path = PathBuf::from(tmp_name);

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp_path)
            .with_context(|| format!("Failed to open temp file {:?} with mode 0600", tmp_path))?;

        if let Err(e) = (|| -> Result<()> {
            file.write_all(bytes)
                .with_context(|| format!("Failed to write temp file {:?}", tmp_path))?;
            file.sync_all()
                .with_context(|| format!("Failed to sync temp file {:?}", tmp_path))?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("Failed to set mode 0600 on {:?}", tmp_path))?;
            Ok(())
        })() {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        drop(file);

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e)
                .with_context(|| format!("Failed to rename {:?} onto {:?}", tmp_path, path));
        }
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).with_context(|| format!("Failed to write file {:?}", path))?;
    }
    Ok(())
}

/// Loads the 32-byte portable vault key from `<state_dir>/.vault.key`, or generates a new random
/// 32-byte key from `/dev/urandom` with strict `0600` permissions if absent.
fn load_or_create_vault_key(state_dir: &Path) -> Result<[u8; 32]> {
    let key_path = state_dir.join(".vault.key");
    if key_path.exists() {
        let meta = fs::symlink_metadata(&key_path)
            .with_context(|| format!("Failed to stat vault key {:?}", key_path))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "Refusing to load portable vault key from symlink {:?}",
                key_path
            );
        }
        let raw = fs::read(&key_path)
            .with_context(|| format!("Failed to read vault key {:?}", key_path))?;
        if raw.len() != 32 {
            anyhow::bail!(
                "Invalid portable vault key length in {:?}: expected 32 bytes, got {}",
                key_path,
                raw.len()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }

    ensure_private_dir(state_dir)?;

    let mut key = [0u8; 32];
    {
        use std::io::Read;
        let mut urandom = fs::File::open("/dev/urandom")
            .context("Failed to open /dev/urandom to generate portable vault key")?;
        urandom
            .read_exact(&mut key)
            .context("Failed to read 32 random bytes from /dev/urandom")?;
    }

    write_private_file(&key_path, &key)?;
    Ok(key)
}

/// Audits Unix permission bits (`mode & 0o077 != 0`) across BunkerDesk secret directories and files.
///
/// Inspects existing paths only:
/// - `$XDG_STATE_HOME/bunkerdesk` (expected `0o700`)
/// - `$XDG_STATE_HOME/bunkerdesk/sessions.json` (expected `0o600`)
/// - `$XDG_STATE_HOME/bunkerdesk/.vault.key` (expected `0o600`)
/// - `~/.local/share/bunkerdesk/env` and its immediate per-bunker subdirectories (expected `0o700`)
/// - `~/.config/bunkerdesk/pro.lic` (expected `0o600`) and its parent config dir (expected `0o700`) when present
pub fn audit_secret_permissions() -> Vec<PermissionIssue> {
    let state_dir = SessionStore::get_state_dir().ok();
    let env_dir = resolve_xdg_data_env_dir();
    let config_dir = resolve_user_config_dir();
    audit_secret_permissions_in(
        state_dir.as_deref(),
        env_dir.as_deref(),
        config_dir.as_deref(),
    )
}

/// Resolves the user config directory (`$XDG_CONFIG_HOME/bunkerdesk` or `~/.config/bunkerdesk`).
pub fn resolve_user_config_dir() -> Option<PathBuf> {
    if let Ok(config_home) = std::env::var("XDG_CONFIG_HOME") {
        let p = PathBuf::from(config_home.trim());
        if !p.as_os_str().is_empty() {
            return Some(p.join("bunkerdesk"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home.trim());
        if !p.as_os_str().is_empty() {
            return Some(p.join(".config").join("bunkerdesk"));
        }
    }
    None
}

/// Resolves `~/.local/share/bunkerdesk/env` (respecting `$XDG_DATA_HOME` if set).
fn resolve_xdg_data_env_dir() -> Option<PathBuf> {
    if let Ok(data_home) = std::env::var("XDG_DATA_HOME") {
        let p = PathBuf::from(data_home.trim());
        if !p.as_os_str().is_empty() {
            return Some(p.join("bunkerdesk").join("env"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home.trim());
        if !p.as_os_str().is_empty() {
            return Some(
                p.join(".local")
                    .join("share")
                    .join("bunkerdesk")
                    .join("env"),
            );
        }
    }
    None
}

/// Internal permission auditor parameterized over explicit directories for deterministic testing.
fn audit_secret_permissions_in(
    state_dir: Option<&Path>,
    env_dir: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<PermissionIssue> {
    let mut issues = Vec::new();

    if let Some(dir) = state_dir {
        check_path_mode(dir, 0o700, &mut issues);
        check_path_mode(&dir.join("sessions.json"), 0o600, &mut issues);
        check_path_mode(&dir.join(".vault.key"), 0o600, &mut issues);
    }

    if let Some(env_root) = env_dir {
        check_path_mode(env_root, 0o700, &mut issues);
        if let Ok(entries) = fs::read_dir(env_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if !meta.file_type().is_symlink() && meta.is_dir() {
                        check_path_mode(&p, 0o700, &mut issues);
                    }
                }
            }
        }
    }

    if let Some(cfg) = config_dir {
        let lic_file = cfg.join("pro.lic");
        if let Ok(meta) = fs::symlink_metadata(&lic_file) {
            if !meta.file_type().is_symlink() {
                check_path_mode(cfg, 0o700, &mut issues);
                check_path_mode(&lic_file, 0o600, &mut issues);
            }
        }
    }

    issues
}

/// Checks a single path if it exists and records a `PermissionIssue` when group/other bits are set.
#[cfg(unix)]
fn check_path_mode(path: &Path, expected_mode: u32, issues: &mut Vec<PermissionIssue>) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        let current_mode = meta.permissions().mode() & 0o777;
        if (current_mode & 0o077) != 0 {
            issues.push(PermissionIssue {
                path: path.to_path_buf(),
                current_mode,
                expected_mode,
            });
        }
    }
}

#[cfg(not(unix))]
fn check_path_mode(_path: &Path, _expected_mode: u32, _issues: &mut Vec<PermissionIssue>) {}

/// Applies strict `expected_mode` permissions to every reported `PermissionIssue`.
///
/// Refuses to modify symlinks (checked via `symlink_metadata`) to prevent symlink-following attacks.
///
/// # Returns
///
/// The number of paths successfully remediated.
pub fn fix_secret_permissions(issues: &[PermissionIssue]) -> Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut fixed = 0usize;
        for issue in issues {
            let meta = fs::symlink_metadata(&issue.path)
                .with_context(|| format!("Failed to stat {:?}", issue.path))?;
            if meta.file_type().is_symlink() {
                anyhow::bail!("Refusing to modify permissions on symlink {:?}", issue.path);
            }
            fs::set_permissions(&issue.path, fs::Permissions::from_mode(issue.expected_mode))
                .with_context(|| {
                    format!(
                        "Failed to set mode {:04o} on {:?}",
                        issue.expected_mode, issue.path
                    )
                })?;
            fixed += 1;
        }
        Ok(fixed)
    }
    #[cfg(not(unix))]
    {
        let _ = issues;
        Ok(0)
    }
}

// -----------------------------------------------------------------------------
// Cryptographic Primitives (RFC 8439 IETF ChaCha20 & Key Derivation)
// -----------------------------------------------------------------------------

/// Quarter round function of the ChaCha20 stream cipher (RFC 8439 Section 2.1).
#[inline(always)]
fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Generates a single 64-byte ChaCha20 block (RFC 8439 Section 2.3).
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];

    // Constants "expand 32-byte k"
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    state[12] = counter;

    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    let mut working_state = state;

    for _ in 0..10 {
        // Column round
        chacha20_quarter_round(&mut working_state, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working_state, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working_state, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working_state, 3, 7, 11, 15);

        // Diagonal round
        chacha20_quarter_round(&mut working_state, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working_state, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working_state, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working_state, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let sum = working_state[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

/// Encrypts or decrypts in-place using the IETF ChaCha20 stream cipher.
fn chacha20_crypt(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut curr_counter = counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, curr_counter, nonce);
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *k;
        }
        curr_counter = curr_counter.wrapping_add(1);
    }
}

/// Generates a random 12-byte nonce from `/dev/urandom` with fallback to monotonic nanoseconds and PID.
fn generate_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut nonce).is_ok() {
            return nonce;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(42);
    let pid = std::process::id();
    let b_now = now.to_le_bytes();
    let b_pid = pid.to_le_bytes();
    nonce[..8].copy_from_slice(&b_now[..8]);
    nonce[8..12].copy_from_slice(&b_pid[..4]);
    nonce
}

/// Formats a byte slice as a lowercase hexadecimal string.
fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Parses a hexadecimal string into a byte vector.
fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        bytes.push(byte);
    }
    Some(bytes)
}

/// Encrypts a plaintext secret string using ChaCha20 and formats it as `enc:v1:<nonce>:<ciphertext>`.
fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> String {
    let nonce = generate_nonce();
    let mut buffer = plaintext.as_bytes().to_vec();
    chacha20_crypt(key, 1, &nonce, &mut buffer);
    format!("enc:v1:{}:{}", to_hex(&nonce), to_hex(&buffer))
}

/// Decrypts an `enc:v1:<nonce>:<ciphertext>` string back into plaintext.
fn decrypt_secret(key: &[u8; 32], enc_str: &str) -> Option<String> {
    if !enc_str.starts_with("enc:v1:") {
        return None;
    }
    let parts: Vec<&str> = enc_str.split(':').collect();
    if parts.len() != 4 || parts[0] != "enc" || parts[1] != "v1" {
        return None;
    }
    let nonce_bytes = from_hex(parts[2])?;
    if nonce_bytes.len() != 12 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_bytes);

    let mut cipher_bytes = from_hex(parts[3])?;
    chacha20_crypt(key, 1, &nonce, &mut cipher_bytes);

    String::from_utf8(cipher_bytes).ok()
}

/// Returns `true` if `path` exists and contains a non-empty persistent machine ID.
pub fn has_persistent_machine_id_at(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

/// Returns `true` if `/etc/machine-id` exists and is non-empty on this host.
pub fn has_persistent_machine_id() -> bool {
    has_persistent_machine_id_at(Path::new("/etc/machine-id"))
}

/// Obtains the persistent machine ID from `/etc/machine-id` or standard fallbacks.
fn get_machine_id() -> String {
    if let Ok(content) = fs::read_to_string("/etc/machine-id") {
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "bunkerdesk-local-machine".to_string())
}

/// Obtains the current operating system user ID.
fn get_uid_string() -> String {
    #[cfg(unix)]
    {
        extern "C" {
            fn getuid() -> u32;
        }
        unsafe { getuid().to_string() }
    }
    #[cfg(not(unix))]
    {
        std::env::var("USER").unwrap_or_else(|_| "1000".to_string())
    }
}

/// Derives a deterministic 256-bit storage key bound to the local machine-id and user UID.
fn derive_storage_key() -> [u8; 32] {
    let machine_id = get_machine_id();
    let uid = get_uid_string();
    let salt = b"bunkerdesk-v1-session-storage-key-salt";

    let mut input = Vec::with_capacity(salt.len() + machine_id.len() + uid.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(machine_id.as_bytes());
    input.extend_from_slice(uid.as_bytes());

    let mut key = [0u8; 32];
    let mut state = [
        0x517cc1b727220a95u64,
        0xbf58476d1ce4e5b9u64,
        0x94d049bb133111ebu64,
        0xbf2c8230b05b0d06u64,
    ];
    for chunk in input.chunks(8) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        let val = u64::from_le_bytes(b);
        state[0] = state[0].wrapping_add(val);
        state[1] ^= state[0].rotate_left(13);
        state[2] = state[2].wrapping_add(state[1]);
        state[3] ^= state[2].rotate_left(17);
        state[0] = state[0].wrapping_mul(0x9e3779b97f4a7c15);
        state[1] = state[1].wrapping_mul(0xbf58476d1ce4e5b9);
        state[2] = state[2].wrapping_mul(0x94d049bb133111eb);
        state[3] = state[3].wrapping_mul(0xbf2c8230b05b0d06);
    }
    key[0..8].copy_from_slice(&state[0].to_le_bytes());
    key[8..16].copy_from_slice(&state[1].to_le_bytes());
    key[16..24].copy_from_slice(&state[2].to_le_bytes());
    key[24..32].copy_from_slice(&state[3].to_le_bytes());
    key
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    // Mutex to serialize tests that manipulate environment variables (XDG_STATE_HOME, HOME)
    pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        _guard: std::sync::MutexGuard<'static, ()>,
        orig_xdg_state: Option<String>,
        orig_home: Option<String>,
        orig_xdg_config: Option<String>,
    }

    impl EnvGuard {
        fn new() -> Self {
            let guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            Self {
                _guard: guard,
                orig_xdg_state: std::env::var("XDG_STATE_HOME").ok(),
                orig_home: std::env::var("HOME").ok(),
                orig_xdg_config: std::env::var("XDG_CONFIG_HOME").ok(),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            if let Some(ref val) = self.orig_xdg_state {
                std::env::set_var("XDG_STATE_HOME", val);
            } else {
                std::env::remove_var("XDG_STATE_HOME");
            }
            if let Some(ref val) = self.orig_home {
                std::env::set_var("HOME", val);
            } else {
                std::env::remove_var("HOME");
            }
            if let Some(ref val) = self.orig_xdg_config {
                std::env::set_var("XDG_CONFIG_HOME", val);
            } else {
                std::env::remove_var("XDG_CONFIG_HOME");
            }
        }
    }

    #[test]
    fn test_chacha20_encryption_roundtrip() {
        let key = derive_storage_key();
        let secret = "wKj8T/9zL+SecretWireGuardKey42=";

        let encrypted = encrypt_secret(&key, secret);
        assert!(
            encrypted.starts_with("enc:v1:"),
            "Encrypted secret must start with enc:v1: prefix"
        );
        assert!(
            !encrypted.contains(secret),
            "Encrypted ciphertext must never contain plaintext secret"
        );

        let decrypted = decrypt_secret(&key, &encrypted).expect("Decryption must succeed");
        assert_eq!(decrypted, secret, "Decrypted secret must match original");
    }

    #[test]
    fn test_chacha20_decryption_with_wrong_key_fails() {
        let key1 = [0x42u8; 32];
        let key2 = [0x43u8; 32];
        let secret = "TopSecretWireGuardPrivateKey==";

        let encrypted = encrypt_secret(&key1, secret);
        let decrypted = decrypt_secret(&key2, &encrypted);

        assert!(
            decrypted.is_none() || decrypted.unwrap() != secret,
            "Decryption with incorrect key must not yield original secret"
        );
    }

    #[test]
    fn test_storage_key_derivation_deterministic() {
        let key1 = derive_storage_key();
        let key2 = derive_storage_key();
        assert_eq!(
            key1, key2,
            "Derived key must be deterministic for the same host & user"
        );
        assert_ne!(key1, [0u8; 32], "Derived key must not be all zeros");
    }

    #[test]
    fn test_session_store_save_load_permissions_and_encryption() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_state_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let test_priv_key = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v=";
        let test_psk = "p9o8i7u6y5t4r3e2w1q0z9x8c7v6b5n4m3l2k1j0h9g=";

        let session = BunkerSession {
            id: "test-sess-1".to_string(),
            bunker_name: "vpn".to_string(),
            headless: false,
            mode: BunkerMode::WireGuard(WireGuardConfig {
                address_ipv4: "10.128.0.2".to_string(),
                private_key: test_priv_key.into(),
                mtu: 1320,
                dns_ipv4: "10.128.0.1".to_string(),
                peer_public_key: "peerPubK42=".to_string(),
                preshared_key: Some(test_psk.into()),
                endpoint: "198.51.100.1:51820".to_string(),
                persistent_keepalive: 15,
            }),
            note: Some("Primary work profile".to_string()),
            app_preset: AppPreset::Firefox,
            custom_cmd: None,
            custom_env: Some(
                "TOKEN=abc123
PORT=8080"
                    .to_string(),
            ),
            last_run_unix: 1731139200,
            is_pinned: false,
            autoconnect: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        };

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            sessions: vec![session],
            ..Default::default()
        };

        // Save session store
        store.save().expect("Saving session store must succeed");

        let store_path =
            SessionStore::get_store_path().expect("Store path resolution must succeed");
        assert!(
            store_path.exists(),
            "sessions.json must exist at XDG state path"
        );

        // Verify Unix permissions: mode 0600 on file, 0700 on directory
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_meta = fs::metadata(&store_path).expect("File metadata must be readable");
            let file_mode = file_meta.permissions().mode() & 0o777;
            assert_eq!(
                file_mode, 0o600,
                "sessions.json must have strict 0600 permissions"
            );

            let parent_meta = fs::metadata(store_path.parent().unwrap())
                .expect("Parent metadata must be readable");
            let parent_mode = parent_meta.permissions().mode() & 0o777;
            assert_eq!(
                parent_mode, 0o700,
                "State directory must have strict 0700 permissions"
            );
        }

        // Read raw disk contents to verify encryption
        let raw_disk_content = fs::read_to_string(&store_path).expect("Raw file must be readable");
        assert!(
            !raw_disk_content.contains(test_priv_key),
            "Raw disk JSON must NOT contain plaintext private key"
        );
        assert!(
            !raw_disk_content.contains(test_psk),
            "Raw disk JSON must NOT contain plaintext preshared key"
        );
        assert!(
            raw_disk_content.contains("enc:v1:"),
            "Raw disk JSON must contain encrypted key tokens"
        );

        // Load back via SessionStore::load()
        let loaded_store = SessionStore::load().expect("SessionStore::load must succeed");
        assert_eq!(loaded_store.sessions.len(), 1);
        assert_eq!(
            loaded_store.security_mode,
            StorageSecurityMode::MachineBound
        );

        let loaded_session = &loaded_store.sessions[0];
        let loaded_wg = loaded_session
            .mode
            .wg_config()
            .expect("Loaded session must be WireGuard mode");
        assert_eq!(
            loaded_wg.private_key.expose_secret(),
            test_priv_key,
            "Loaded private key must match original plaintext"
        );
        assert_eq!(
            loaded_wg.preshared_key.as_ref().unwrap().expose_secret(),
            test_psk,
            "Loaded preshared key must match original plaintext"
        );
        assert_eq!(
            loaded_session.note.as_deref(),
            Some("Primary work profile"),
            "Loaded note must match original"
        );
        assert_eq!(
            loaded_session.custom_env.as_deref(),
            Some(
                "TOKEN=abc123
PORT=8080"
            ),
            "Loaded custom_env must match original"
        );

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_legacy_plaintext_session_store_migration() {
        let _env = EnvGuard::new();

        let temp_dir = std::env::temp_dir().join(format!("bunker_test_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        let state_dir = temp_dir.join("state");
        let legacy_config_dir = temp_dir.join(".config").join("bunkerdesk");
        fs::create_dir_all(&legacy_config_dir).unwrap();

        std::env::set_var("XDG_STATE_HOME", &state_dir);
        std::env::set_var("XDG_CONFIG_HOME", temp_dir.join(".config"));
        std::env::set_var("HOME", &temp_dir);

        let legacy_file = legacy_config_dir.join("sessions.json");
        let plain_priv = "legacyPlainSecretPrivateKey==";

        let legacy_json = format!(
            r#"{{
  "sessions": [
    {{
      "id": "leg-1",
      "bunker_name": "vpn",
      "headless": false,
      "wg_config": {{
        "address_ipv4": "10.128.0.2",
        "private_key": "{}",
        "mtu": 1320,
        "dns_ipv4": "10.128.0.1",
        "peer_public_key": "legacyPeerPub=",
        "preshared_key": null,
        "endpoint": "198.51.100.1:51820",
        "persistent_keepalive": 15
      }},
      "app_preset": "Firefox",
      "custom_cmd": null,
      "last_run_unix": 1730000000
    }}
  ]
}}"#,
            plain_priv
        );
        fs::write(&legacy_file, legacy_json).unwrap();

        // Load triggers migration
        let loaded =
            SessionStore::load().expect("Loading legacy store must succeed and trigger migration");
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(loaded.security_mode, StorageSecurityMode::MachineBound);
        assert!(!loaded.sessions[0].is_pinned);
        assert!(!loaded.sessions[0].autoconnect);
        assert_eq!(
            loaded.sessions[0]
                .mode
                .wg_config()
                .expect("Migrated session must be WireGuard mode")
                .private_key
                .expose_secret(),
            plain_priv,
            "Migrated session must retain original key in memory"
        );

        // Verify that the legacy file was deleted
        assert!(
            !legacy_file.exists(),
            "Legacy insecure file must be removed after migration"
        );

        // Verify that the migrated file in XDG State exists and is encrypted
        let new_state_file = SessionStore::get_store_path().unwrap();
        assert!(new_state_file.exists(), "New state file must exist");

        let disk_text = fs::read_to_string(&new_state_file).unwrap();
        assert!(
            !disk_text.contains(plain_priv),
            "Migrated file on disk must NOT contain plaintext key"
        );
        assert!(
            disk_text.contains("enc:v1:"),
            "Migrated file on disk must be encrypted with enc:v1: prefix"
        );

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_backward_compatibility_without_new_fields() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_compat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        let state_dir = temp_dir.join("bunkerdesk");
        fs::create_dir_all(&state_dir).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let key = derive_storage_key();
        let enc_priv = encrypt_secret(&key, "compatSecretKey==");

        // Legacy v0.1.0-alpha.7 JSON missing security_mode, is_pinned, autoconnect
        let legacy_json = format!(
            r#"{{
  "sessions": [
    {{
      "id": "compat-1",
      "bunker_name": "vpn",
      "headless": false,
      "wg_config": {{
        "address_ipv4": "10.128.0.2",
        "private_key": "{}",
        "mtu": 1320,
        "dns_ipv4": "10.128.0.1",
        "peer_public_key": "peerPub=",
        "preshared_key": null,
        "endpoint": "198.51.100.1:51820",
        "persistent_keepalive": 15
      }},
      "app_preset": "Firefox",
      "custom_cmd": null,
      "custom_env": null,
      "last_run_unix": 1730000000
    }}
  ]
}}"#,
            enc_priv
        );
        fs::write(state_dir.join("sessions.json"), legacy_json).unwrap();

        let loaded = SessionStore::load().expect("Must load legacy JSON seamlessly");
        assert_eq!(loaded.security_mode, StorageSecurityMode::MachineBound);
        assert_eq!(loaded.sessions.len(), 1);
        assert!(!loaded.sessions[0].is_pinned);
        assert!(!loaded.sessions[0].autoconnect);
        assert!(loaded.sessions[0].note.is_none());
        assert_eq!(
            loaded.sessions[0]
                .mode
                .wg_config()
                .expect("Compat session must be WireGuard mode")
                .private_key
                .expose_secret(),
            "compatSecretKey=="
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_portable_keyfile_roundtrip() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_portable_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let priv_key = "portablePrivateKey123456789==";
        let session = BunkerSession {
            id: "port-1".to_string(),
            bunker_name: "vpn-relay".to_string(),
            headless: true,
            mode: BunkerMode::WireGuard(WireGuardConfig {
                address_ipv4: "10.128.0.5".to_string(),
                private_key: priv_key.into(),
                mtu: 1320,
                dns_ipv4: "10.128.0.1".to_string(),
                peer_public_key: "peerPubPortable=".to_string(),
                preshared_key: None,
                endpoint: "198.51.100.2:51820".to_string(),
                persistent_keepalive: 15,
            }),
            note: None,
            app_preset: AppPreset::Terminal,
            custom_cmd: Some("htop".to_string()),
            custom_env: None,
            last_run_unix: 1731139500,
            is_pinned: true,
            autoconnect: true,
            env_profile: BunkerEnvProfile::MinimalService,
            isolate_app_profile: true,
            isolated_dbus: false,
            share_host_dbus: false,
            compat_snap: false,
        };

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::PortableKeyfile,
            sessions: vec![session],
            ..Default::default()
        };
        store.save().expect("Portable store save must succeed");

        let vault_key_path = SessionStore::get_vault_key_path().unwrap();
        assert!(vault_key_path.exists(), ".vault.key must be created");
        assert_eq!(fs::read(&vault_key_path).unwrap().len(), 32);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, ".vault.key must have 0600 permissions");
        }

        let loaded = SessionStore::load().expect("Portable store load must succeed");
        assert_eq!(loaded.security_mode, StorageSecurityMode::PortableKeyfile);
        assert!(loaded.sessions[0].is_pinned);
        assert!(loaded.sessions[0].autoconnect);
        assert_eq!(
            loaded.sessions[0]
                .mode
                .wg_config()
                .expect("Portable session must be WireGuard mode")
                .private_key
                .expose_secret(),
            priv_key
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_audit_and_fix_secret_permissions_and_reject_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_audit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);

        let state_dir = temp_dir.join("state").join("bunkerdesk");
        let env_dir = temp_dir.join("data").join("bunkerdesk").join("env");
        let config_dir = temp_dir.join("config").join("bunkerdesk");
        let bunker_sub = env_dir.join("vpn");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&env_dir).unwrap();
        fs::create_dir_all(&bunker_sub).unwrap();
        fs::create_dir_all(&config_dir).unwrap();

        let sessions_file = state_dir.join("sessions.json");
        let vault_key = state_dir.join(".vault.key");
        let lic_file = config_dir.join("pro.lic");
        fs::write(&sessions_file, "{}").unwrap();
        fs::write(&vault_key, [0u8; 32]).unwrap();
        fs::write(&lic_file, "-----BEGIN BUNKERDESK PRO LICENSE-----\n").unwrap();

        // Set overly permissive modes
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&vault_key, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&env_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bunker_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&lic_file, fs::Permissions::from_mode(0o644)).unwrap();

        let issues =
            audit_secret_permissions_in(Some(&state_dir), Some(&env_dir), Some(&config_dir));
        assert_eq!(issues.len(), 7, "All 7 paths must be flagged");

        let fixed = fix_secret_permissions(&issues).expect("Fixing permissions must succeed");
        assert_eq!(fixed, 7);

        let issues_after =
            audit_secret_permissions_in(Some(&state_dir), Some(&env_dir), Some(&config_dir));
        assert!(
            issues_after.is_empty(),
            "No permission issues should remain after fix"
        );
        assert_eq!(
            fs::metadata(&sessions_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&lic_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&bunker_sub).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Symlink rejection test
        let symlink_path = temp_dir.join("evil_link");
        symlink(&sessions_file, &symlink_path).unwrap();
        let symlink_issue = vec![PermissionIssue {
            path: symlink_path,
            current_mode: 0o777,
            expected_mode: 0o600,
        }];
        let err = fix_secret_permissions(&symlink_issue)
            .expect_err("fix_secret_permissions must refuse symlinks");
        assert!(err.to_string().contains("symlink"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_5s_sorting_and_lru5_save_load_retention() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_lru5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let make_test_session = |id: &str, name: &str, ts: u64, pinned: bool| BunkerSession {
            id: id.to_string(),
            bunker_name: name.to_string(),
            headless: false,
            mode: BunkerMode::WireGuard(WireGuardConfig {
                address_ipv4: "10.128.0.2".to_string(),
                private_key: "testPrivKey==".into(),
                mtu: 1320,
                dns_ipv4: "9.9.9.10".to_string(),
                peer_public_key: "testPeerKey==".to_string(),
                preshared_key: None,
                endpoint: "198.51.100.1:51820".to_string(),
                persistent_keepalive: 15,
            }),
            note: None,
            app_preset: AppPreset::Firefox,
            custom_cmd: None,
            custom_env: None,
            last_run_unix: ts,
            is_pinned: pinned,
            autoconnect: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        };

        let mut sessions = Vec::new();
        // 6 pinned sessions with older timestamps (10..=60)
        for i in 1..=6 {
            sessions.push(make_test_session(
                &format!("p{}", i),
                &format!("pinned-{}", i),
                i * 10,
                true,
            ));
        }
        // 7 unpinned sessions with newer timestamps (100..=700)
        for i in 1..=7 {
            sessions.push(make_test_session(
                &format!("u{}", i),
                &format!("unpinned-{}", i),
                i * 100,
                false,
            ));
        }

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            sessions,
            ..Default::default()
        };
        store.save().expect("Saving >10 sessions must succeed");

        let loaded = SessionStore::load().expect("Loading >10 sessions must succeed");
        // 6 pinned + 5 newest unpinned = 11 total
        assert_eq!(loaded.sessions.len(), 11);

        let pinned_names: Vec<&str> = loaded.sessions[..6]
            .iter()
            .map(|s| s.bunker_name.as_str())
            .collect();
        assert_eq!(
            pinned_names,
            vec!["pinned-6", "pinned-5", "pinned-4", "pinned-3", "pinned-2", "pinned-1"]
        );
        assert!(loaded.sessions[..6].iter().all(|s| s.is_pinned));

        let unpinned_names: Vec<&str> = loaded.sessions[6..]
            .iter()
            .map(|s| s.bunker_name.as_str())
            .collect();
        assert_eq!(
            unpinned_names,
            vec![
                "unpinned-7",
                "unpinned-6",
                "unpinned-5",
                "unpinned-4",
                "unpinned-3"
            ]
        );
        assert!(loaded.sessions[6..].iter().all(|s| !s.is_pinned));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_air_gapped_session_roundtrip_without_keys() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_airgap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let session = BunkerSession {
            id: "air-1".to_string(),
            bunker_name: "vault".to_string(),
            headless: false,
            mode: BunkerMode::AirGapped,
            note: Some("Offline document signing".to_string()),
            app_preset: AppPreset::Terminal,
            custom_cmd: None,
            custom_env: None,
            last_run_unix: 1731140000,
            is_pinned: true,
            autoconnect: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        };

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            sessions: vec![session],
            ..Default::default()
        };
        store.save().expect("Saving AirGapped session must succeed");

        let raw_json = fs::read_to_string(SessionStore::get_store_path().unwrap()).unwrap();
        assert!(
            !raw_json.contains("private_key"),
            "AirGapped session must not serialize empty WireGuard keys"
        );
        assert!(raw_json.contains("\"AirGapped\""));

        let loaded = SessionStore::load().expect("Loading AirGapped session must succeed");
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(loaded.sessions[0].mode, BunkerMode::AirGapped);
        assert_eq!(
            loaded.sessions[0].note.as_deref(),
            Some("Offline document signing")
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_legacy_wg_config_vpn_and_airgap_migration_to_bunker_mode() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_mode_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        let state_dir = temp_dir.join("bunkerdesk");
        fs::create_dir_all(&state_dir).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let key = derive_storage_key();
        let enc_priv = encrypt_secret(&key, "vpnMigratedKey==");

        let legacy_json = format!(
            r#"{{
  "sessions": [
    {{
      "id": "vpn-leg",
      "bunker_name": "vpn",
      "headless": false,
      "wg_config": {{
        "address_ipv4": "10.128.0.2",
        "private_key": "{}",
        "mtu": 1320,
        "dns_ipv4": "10.128.0.1",
        "peer_public_key": "peerPub=",
        "preshared_key": null,
        "endpoint": "198.51.100.1:51820",
        "persistent_keepalive": 15
      }},
      "app_preset": "Firefox",
      "custom_cmd": null,
      "last_run_unix": 1730000010
    }},
    {{
      "id": "air-leg",
      "bunker_name": "vault",
      "headless": true,
      "wg_config": {{
        "address_ipv4": "127.0.0.1",
        "private_key": "",
        "mtu": 1320,
        "dns_ipv4": "",
        "peer_public_key": "",
        "preshared_key": null,
        "endpoint": "",
        "persistent_keepalive": 0
      }},
      "app_preset": "Terminal",
      "custom_cmd": null,
      "last_run_unix": 1730000005
    }}
  ]
}}"#,
            enc_priv
        );
        fs::write(state_dir.join("sessions.json"), legacy_json).unwrap();

        let mut loaded = SessionStore::load().expect("Must migrate both VPN and Air-Gap sessions");
        assert_eq!(loaded.sessions.len(), 2);
        assert_eq!(
            loaded.sessions[0]
                .mode
                .wg_config()
                .expect("First session must migrate to WireGuard")
                .private_key
                .expose_secret(),
            "vpnMigratedKey=="
        );
        assert_eq!(loaded.sessions[1].mode, BunkerMode::AirGapped);

        // Save in new format and verify wg_config field is gone
        loaded.save().expect("Re-saving in new format must succeed");
        let saved_json = fs::read_to_string(state_dir.join("sessions.json")).unwrap();
        assert!(!saved_json.contains("\"wg_config\""));
        assert!(saved_json.contains("\"mode\""));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_env_profile_roundtrip_and_legacy_headless_migration() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_env_prof_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        let state_dir = temp_dir.join("bunkerdesk");
        fs::create_dir_all(&state_dir).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let legacy_json = r#"{
  "sessions": [
    {
      "id": "leg-headless",
      "bunker_name": "relay",
      "headless": true,
      "mode": "AirGapped",
      "app_preset": "Terminal",
      "custom_cmd": null,
      "last_run_unix": 1730000100
    },
    {
      "id": "leg-desktop",
      "bunker_name": "alice",
      "headless": false,
      "mode": "AirGapped",
      "app_preset": "Firefox",
      "custom_cmd": null,
      "last_run_unix": 1730000200
    }
  ]
}"#;
        fs::write(state_dir.join("sessions.json"), legacy_json).unwrap();

        let loaded = SessionStore::load().expect("Legacy JSON without env_profile must load");
        assert_eq!(loaded.sessions.len(), 2);

        // Sorted by last_run_unix descending: leg-desktop (200) first, leg-headless (100) second.
        let desktop = &loaded.sessions[0];
        assert_eq!(desktop.id, "leg-desktop");
        assert_eq!(desktop.env_profile, BunkerEnvProfile::DesktopInteractive);
        assert!(desktop.isolated_dbus);
        assert!(desktop.isolate_app_profile);
        assert!(!desktop.share_host_dbus);
        assert!(!desktop.compat_snap);

        let headless = &loaded.sessions[1];
        assert_eq!(headless.id, "leg-headless");
        assert_eq!(headless.env_profile, BunkerEnvProfile::MinimalService);
        assert!(!headless.isolated_dbus);
        assert!(headless.isolate_app_profile);
        assert!(!headless.share_host_dbus);
        assert!(!headless.compat_snap);

        // Roundtrip with AppPreset::Telegram and explicit flags
        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            sessions: vec![BunkerSession {
                id: "tg-work".to_string(),
                bunker_name: "work".to_string(),
                headless: false,
                env_profile: BunkerEnvProfile::DesktopInteractive,
                mode: BunkerMode::AirGapped,
                note: Some("Messenger vault".to_string()),
                app_preset: AppPreset::Telegram,
                custom_cmd: None,
                custom_env: None,
                last_run_unix: 1731141000,
                is_pinned: true,
                autoconnect: false,
                isolate_app_profile: false,
                isolated_dbus: false,
                share_host_dbus: true,
                compat_snap: true,
            }],
            ..Default::default()
        };
        store.save().expect("Saving Telegram session must succeed");

        let reloaded = SessionStore::load().expect("Reloading Telegram session must succeed");
        assert_eq!(reloaded.sessions.len(), 1);
        let tg = &reloaded.sessions[0];
        assert_eq!(tg.bunker_name, "work");
        assert_eq!(tg.app_preset, AppPreset::Telegram);
        assert_eq!(tg.env_profile, BunkerEnvProfile::DesktopInteractive);
        assert!(!tg.isolate_app_profile);
        assert!(!tg.isolated_dbus);
        assert!(tg.share_host_dbus);
        assert!(tg.compat_snap);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    fn make_test_app_entry(id: &str, name: &str, cmd: &str, ts: u64) -> BunkerAppEntry {
        BunkerAppEntry {
            id: id.to_string(),
            name: name.to_string(),
            exec_cmd: cmd.to_string(),
            exec_args: vec![],
            desktop_id: None,
            custom_env: None,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
            last_run_unix: ts,
        }
    }

    #[test]
    fn test_bunker_app_history_mru4_eviction_and_promotion_from_archive() {
        let mut store = SessionStore::default();

        for i in 1..=6u64 {
            let id = format!("cmd:app{}", i);
            let name = format!("App{}", i);
            let cmd = format!("app{}", i);
            store.record_successful_app_launch("vpn", make_test_app_entry(&id, &name, &cmd, i));
        }

        let recent_ids: Vec<&str> = store
            .recent_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(
            recent_ids,
            vec!["cmd:app6", "cmd:app5", "cmd:app4", "cmd:app3"]
        );
        assert_eq!(store.recent_apps("vpn").len(), MAX_RECENT_BUNKER_APPS);

        let archived_ids: Vec<&str> = store
            .archived_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(archived_ids, vec!["cmd:app2", "cmd:app1"]);

        // Re-launch app1 from archived -> promotes to recent[0], evicts app3 to archived[0], zero duplicates
        store.record_successful_app_launch(
            "vpn",
            make_test_app_entry("cmd:app1", "App1", "app1", 7),
        );
        let recent_after_arch: Vec<&str> = store
            .recent_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(
            recent_after_arch,
            vec!["cmd:app1", "cmd:app6", "cmd:app5", "cmd:app4"]
        );
        let archived_after_arch: Vec<&str> = store
            .archived_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(archived_after_arch, vec!["cmd:app3", "cmd:app2"]);

        // Re-launch app4 from recent -> moves to recent[0], archive unchanged
        store.record_successful_app_launch(
            "vpn",
            make_test_app_entry("cmd:app4", "App4", "app4", 8),
        );
        let recent_after_rec: Vec<&str> = store
            .recent_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(
            recent_after_rec,
            vec!["cmd:app4", "cmd:app1", "cmd:app6", "cmd:app5"]
        );
        let archived_after_rec: Vec<&str> = store
            .archived_apps("vpn")
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(archived_after_rec, vec!["cmd:app3", "cmd:app2"]);

        // Second bunker maintains independent history
        store.record_successful_app_launch(
            "vpn-relay",
            make_test_app_entry("desktop:firefox.desktop", "Firefox", "firefox", 9),
        );
        assert_eq!(store.recent_apps("vpn-relay").len(), 1);
        assert_eq!(
            store.recent_apps("vpn-relay")[0].id,
            "desktop:firefox.desktop"
        );
        assert!(store.archived_apps("vpn-relay").is_empty());
        assert_eq!(store.recent_apps("vpn").len(), 4);
    }

    #[test]
    fn test_bunker_app_history_custom_env_chacha20_encryption_and_portable_mode() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_app_env_enc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let secret_env = "API_SECRET=super_secret_token_99";
        let mut entry = make_test_app_entry("cmd:curl", "Curl", "curl", 100);
        entry.custom_env = Some(secret_env.to_string());

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            ..Default::default()
        };
        store.record_successful_app_launch("vpn", entry);
        store
            .save()
            .expect("Saving MachineBound store must succeed");

        let store_path = SessionStore::get_store_path().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let raw_json = fs::read_to_string(&store_path).unwrap();
        assert!(
            !raw_json.contains("super_secret_token_99"),
            "Raw sessions.json must NOT contain plaintext custom_env secret"
        );
        assert!(
            raw_json.contains("enc:v1:"),
            "Raw sessions.json must contain ChaCha20 enc:v1: token"
        );

        let mut loaded = SessionStore::load().expect("Loading MachineBound store must succeed");
        assert_eq!(
            loaded.recent_apps("vpn")[0].custom_env.as_deref(),
            Some(secret_env)
        );

        // Switch to PortableKeyfile and verify re-encryption + roundtrip
        loaded.security_mode = StorageSecurityMode::PortableKeyfile;
        loaded
            .save()
            .expect("Saving PortableKeyfile store must succeed");

        let raw_portable_json = fs::read_to_string(&store_path).unwrap();
        assert!(!raw_portable_json.contains("super_secret_token_99"));
        assert!(raw_portable_json.contains("enc:v1:"));
        assert!(SessionStore::get_vault_key_path().unwrap().exists());

        let reloaded_portable =
            SessionStore::load().expect("Loading PortableKeyfile store must succeed");
        assert_eq!(
            reloaded_portable.recent_apps("vpn")[0]
                .custom_env
                .as_deref(),
            Some(secret_env)
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_one_time_legacy_preset_migration_skips_bare_terminal_and_does_not_resurrect() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_app_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        let state_dir = temp_dir.join("bunkerdesk");
        fs::create_dir_all(&state_dir).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let legacy_json = r#"{
  "sessions": [
    {
      "id": "s-vpn",
      "bunker_name": "vpn",
      "headless": false,
      "mode": "AirGapped",
      "app_preset": "Transmission",
      "custom_cmd": null,
      "last_run_unix": 1730000200,
      "isolate_app_profile": false
    },
    {
      "id": "s-vault",
      "bunker_name": "vault",
      "headless": false,
      "mode": "AirGapped",
      "app_preset": "Terminal",
      "custom_cmd": null,
      "last_run_unix": 1730000100
    }
  ]
}"#;
        fs::write(state_dir.join("sessions.json"), legacy_json).unwrap();

        let mut loaded = SessionStore::load().expect("Legacy store load must succeed");
        assert_eq!(loaded.recent_apps("vpn").len(), 1);
        assert_eq!(loaded.recent_apps("vpn")[0].id, "preset:transmission");
        assert_eq!(loaded.recent_apps("vpn")[0].exec_cmd, "transmission-gtk");
        assert!(!loaded.recent_apps("vpn")[0].isolate_app_profile);
        assert!(loaded.bunker_app_history["vpn"].migrated_legacy_preset);

        // Bare Terminal must NOT occupy an MRU-4 slot
        assert!(loaded.recent_apps("vault").is_empty());
        assert!(loaded.bunker_app_history["vault"].migrated_legacy_preset);

        // Clear vpn recent history, save & reload, and verify Transmission does NOT resurrect
        loaded
            .bunker_app_history
            .get_mut("vpn")
            .unwrap()
            .recent
            .clear();
        loaded.save().expect("Saving cleared history must succeed");

        let reloaded = SessionStore::load().expect("Reloading cleared history must succeed");
        assert!(
            reloaded.recent_apps("vpn").is_empty(),
            "Legacy preset must not resurrect once migrated_legacy_preset is true"
        );
        assert!(reloaded.bunker_app_history["vpn"].migrated_legacy_preset);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_ephemeral_bunker_notes_and_in_place_shortcut_update_remove() {
        let _env = EnvGuard::new();

        let temp_dir =
            std::env::temp_dir().join(format!("bunker_test_eph_notes_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(temp_dir.join("bunkerdesk")).unwrap();
        std::env::set_var("XDG_STATE_HOME", &temp_dir);

        let mut store = SessionStore::default();
        store.sessions.push(BunkerSession {
            id: "s-saved".to_string(),
            bunker_name: "vpn".to_string(),
            headless: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            mode: BunkerMode::AirGapped,
            note: None,
            app_preset: AppPreset::Terminal,
            custom_cmd: None,
            custom_env: None,
            last_run_unix: 100,
            is_pinned: false,
            autoconnect: false,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        });

        // 1. Saved session note & ephemeral ("vpn-relay") standalone note
        store.set_bunker_note("vpn", Some("  Saved note  ".to_string()));
        store.set_bunker_note("vpn-relay", Some("  System relay note  ".to_string()));
        assert_eq!(store.effective_note("vpn"), Some("Saved note"));
        assert_eq!(store.effective_note("vpn-relay"), Some("System relay note"));
        assert!(!store.bunker_notes.contains_key("vpn"));
        assert!(store.bunker_notes.contains_key("vpn-relay"));

        // 2. Record two shortcuts in "vpn-relay" and update the second one in place
        let e1 = BunkerAppEntry {
            id: "cmd:firefox".to_string(),
            name: "Firefox".to_string(),
            exec_cmd: "firefox".to_string(),
            exec_args: vec![],
            desktop_id: None,
            custom_env: None,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
            last_run_unix: 200,
        };
        let e2 = BunkerAppEntry {
            id: "cmd:curl https://example.org".to_string(),
            name: "Probe".to_string(),
            exec_cmd: "curl".to_string(),
            exec_args: vec!["https://example.org".to_string()],
            desktop_id: None,
            custom_env: Some("API_KEY=old".to_string()),
            env_profile: BunkerEnvProfile::MinimalService,
            isolate_app_profile: false,
            isolated_dbus: false,
            share_host_dbus: false,
            compat_snap: false,
            last_run_unix: 150,
        };
        store.record_successful_app_launch("vpn-relay", e2);
        store.record_successful_app_launch("vpn-relay", e1);
        assert_eq!(store.recent_apps("vpn-relay").len(), 2);
        assert_eq!(store.recent_apps("vpn-relay")[0].id, "cmd:firefox");
        assert_eq!(
            store.recent_apps("vpn-relay")[1].id,
            "cmd:curl https://example.org"
        );

        let updated_e2 = BunkerAppEntry {
            id: "cmd:curl -s https://example.org".to_string(),
            name: "Silent Probe".to_string(),
            exec_cmd: "curl".to_string(),
            exec_args: vec!["-s".to_string(), "https://example.org".to_string()],
            desktop_id: None,
            custom_env: Some("API_KEY=secret123".to_string()),
            env_profile: BunkerEnvProfile::MinimalService,
            isolate_app_profile: false,
            isolated_dbus: false,
            share_host_dbus: false,
            compat_snap: false,
            last_run_unix: 0, // must preserve 150
        };
        assert!(store.update_app_entry_in_place(
            "vpn-relay",
            "cmd:curl https://example.org",
            updated_e2
        ));
        // Slot order preserved (index 1), last_run_unix preserved (150)
        assert_eq!(store.recent_apps("vpn-relay")[0].id, "cmd:firefox");
        assert_eq!(
            store.recent_apps("vpn-relay")[1].id,
            "cmd:curl -s https://example.org"
        );
        assert_eq!(store.recent_apps("vpn-relay")[1].name, "Silent Probe");
        assert_eq!(store.recent_apps("vpn-relay")[1].last_run_unix, 150);

        // Save to disk and verify ChaCha20 encryption + JSON roundtrip
        store.save().expect("save must succeed");
        let raw_json = fs::read_to_string(SessionStore::get_store_path().unwrap()).unwrap();
        assert!(raw_json.contains("System relay note"));
        assert!(!raw_json.contains("API_KEY=secret123"));
        assert!(raw_json.contains("enc:v1:"));

        let mut reloaded = SessionStore::load().expect("load must succeed");
        assert_eq!(
            reloaded.effective_note("vpn-relay"),
            Some("System relay note")
        );
        assert_eq!(
            reloaded.recent_apps("vpn-relay")[1].custom_env.as_deref(),
            Some("API_KEY=secret123")
        );

        // Clear note and remove shortcut
        reloaded.set_bunker_note("vpn-relay", Some("   ".to_string()));
        assert_eq!(reloaded.effective_note("vpn-relay"), None);
        assert!(reloaded.remove_app_entry("vpn-relay", "cmd:curl -s https://example.org"));
        assert_eq!(reloaded.recent_apps("vpn-relay").len(), 1);
        assert!(!reloaded.remove_app_entry("vpn-relay", "nonexistent"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_write_private_file_rejects_symlink_without_modifying_target() {
        let temp_dir = std::env::temp_dir().join(format!(
            "bunkerdesk_write_priv_symlink_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let target = temp_dir.join("target.txt");
        let link = temp_dir.join("link.txt");
        fs::write(&target, b"original-content").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_private_file(&link, b"overwritten-content")
            .expect_err("write_private_file must reject symlink target");
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read(&target).unwrap(), b"original-content");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_remove_bunker_profile_cleans_all_records() {
        let mut store = SessionStore::default();

        let make_entry = |id: &str, cmd: &str, ts: u64| BunkerAppEntry {
            id: id.to_string(),
            name: cmd.to_string(),
            exec_cmd: cmd.to_string(),
            exec_args: vec![],
            desktop_id: None,
            custom_env: None,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
            last_run_unix: ts,
        };

        store.sessions.push(BunkerSession {
            id: "sess-target".to_string(),
            bunker_name: "vpn-target".to_string(),
            headless: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            mode: BunkerMode::AirGapped,
            note: Some("Target session note".to_string()),
            app_preset: AppPreset::Firefox,
            custom_cmd: None,
            custom_env: None,
            last_run_unix: 100,
            is_pinned: false,
            autoconnect: false,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        });
        store.sessions.push(BunkerSession {
            id: "sess-keep".to_string(),
            bunker_name: "vpn-keep".to_string(),
            headless: false,
            env_profile: BunkerEnvProfile::DesktopInteractive,
            mode: BunkerMode::AirGapped,
            note: Some("Keep session note".to_string()),
            app_preset: AppPreset::Terminal,
            custom_cmd: None,
            custom_env: None,
            last_run_unix: 200,
            is_pinned: true,
            autoconnect: false,
            isolate_app_profile: true,
            isolated_dbus: true,
            share_host_dbus: false,
            compat_snap: false,
        });

        store.record_successful_app_launch("vpn-target", make_entry("cmd:firefox", "firefox", 101));
        store.record_successful_app_launch("vpn-keep", make_entry("cmd:curl", "curl", 201));

        store.bunker_notes.insert(
            "vpn-target".to_string(),
            "Standalone target note".to_string(),
        );
        store
            .bunker_notes
            .insert("vpn-keep".to_string(), "Standalone keep note".to_string());

        // Blank/whitespace input is a no-op.
        let blank_summary = store.remove_bunker_profile("   ");
        assert!(!blank_summary.any_removed());
        assert_eq!(blank_summary, RemovedProfileSummary::default());

        // Trimmed bunker name removes session, MRU-4 history, and standalone note.
        let summary = store.remove_bunker_profile("  vpn-target  ");
        assert!(summary.any_removed());
        assert_eq!(
            summary,
            RemovedProfileSummary {
                removed_sessions: 1,
                removed_app_history: true,
                removed_standalone_note: true,
            }
        );

        assert!(store.sessions.iter().all(|s| s.bunker_name != "vpn-target"));
        assert!(store.recent_apps("vpn-target").is_empty());
        assert!(!store.bunker_notes.contains_key("vpn-target"));

        // Other bunkers remain untouched.
        assert_eq!(store.sessions.len(), 1);
        assert_eq!(store.sessions[0].bunker_name, "vpn-keep");
        assert_eq!(store.recent_apps("vpn-keep").len(), 1);
        assert_eq!(
            store.bunker_notes.get("vpn-keep").map(String::as_str),
            Some("Standalone keep note")
        );

        // Removing again reports nothing removed.
        let second = store.remove_bunker_profile("vpn-target");
        assert!(!second.any_removed());
    }

    #[test]
    fn test_default_portable_mode_and_machine_id_probe() {
        assert_eq!(
            StorageSecurityMode::default(),
            StorageSecurityMode::PortableKeyfile
        );
        assert_eq!(
            SessionStore::default().security_mode,
            StorageSecurityMode::PortableKeyfile
        );

        let legacy: SessionStore =
            serde_json::from_str(r#"{"sessions":[]}"#).expect("legacy JSON must deserialize");
        assert_eq!(legacy.security_mode, StorageSecurityMode::MachineBound);

        let temp_dir = std::env::temp_dir().join(format!(
            "bunker_test_machine_id_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();

        let missing = temp_dir.join("missing");
        assert!(!has_persistent_machine_id_at(&missing));

        let empty = temp_dir.join("empty");
        fs::write(&empty, "  \n\t ").unwrap();
        assert!(!has_persistent_machine_id_at(&empty));

        let valid = temp_dir.join("machine-id");
        fs::write(&valid, "0123456789abcdef0123456789abcdef\n").unwrap();
        assert!(has_persistent_machine_id_at(&valid));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
