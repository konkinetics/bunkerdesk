# Changelog

All notable changes to **BunkerDesk** are documented in this file ([Keep a Changelog](https://keepachangelog.com/en/1.0.0/)).

## [Unreleased]

## [1.2.0] - 2026-12-24

### Security
- **Private Read-Only `/run` DNS Socket Isolation (`bunker`):** Constructed a private read-only `/run` (and `/var/run` when distinct) runtime directory tree inside `bunker exec` mount namespaces (`CLONE_NEWNS`) alongside `/dev/null` socket bind-mounts, preventing host `nscd`, `systemd-resolved`, or `avahi-daemon` restarts from re-exposing host NSS/DNS IPC sockets inside active bunkers.
- **`nscd.service` Runtime Directory Audit & Hardening (`bunker doctor`, `nix/module.nix`):** Extended Check `[6/6]` in `bunker doctor` to detect active `nscd.service` instances configured without `RuntimeDirectoryPreserve=yes` (which can detach `InaccessiblePaths=-/run/nscd` on custom `systemd` units during daemon restarts), and enabled `RuntimeDirectoryPreserve=yes` automatically in `services.bunkerdesk` on NixOS when `nscd` is active.

### Added
- **Split Native Distribution Packages (`bunkerdesk` + `bunkerdesk-ui`):** Added native packages for Ubuntu, Debian, and Devuan 6 (`.deb`), Fedora 45 and Red Hat Enterprise Linux under `SELinux Enforcing` (`.rpm`), Arch Linux (`PKGBUILD` + `bunkerdesk.install`), and Void Linux (`.xbps` + `x86_64-repodata`). Packages are split into a headless `bunkerdesk` base package (zero GUI dependencies) and a `bunkerdesk-ui` desktop add-on with a scalable vector shield icon (`/usr/share/icons/hicolor/scalable/apps/bunkerdesk.svg`, `Icon=bunkerdesk`), application menu entry, and `/etc/xdg/autostart/bunkerdesk-ui.desktop` tray launcher.
- **SysVinit Service Support (`packaging/init.d/bunkerd`, `install.sh`, `bunker doctor`, `bunker-ui`):** Added `/etc/init.d/bunkerd` with `setpriv` capability bounding (`NoNewPrivileges`) and `start-stop-daemon` lifecycle management across `.deb` packages and the universal FHS installer, supporting SysVinit systems (such as Devuan 6) alongside `systemd` and `runit`.
- **RAM-Only Tunnel Lifecycle Event Log (`bunkerd`, `bunker events`, `bunker-ipc`):** Added a 128-entry in-memory FIFO ring buffer with consecutive-event deduplication and zero disk writes, queryable via `bunker events [<netns>] [-n|--netns <name>] [-l|--limit <N>] [--json]` for `UP`, `DOWN`, `DEGRADED`, `L2_HEALED`, and `L3_RECONNECTED` state transitions.
- **CLI Profile Removal (`bunker rm`, `bunker-store`):** Added `bunker rm <name> [--purge-data] [-f|--force]` to remove saved profiles, per-bunker shortcut history, and standalone notes from `sessions.json` (`--force` tears down an active namespace first; `--purge-data` deletes `~/.local/share/bunkerdesk/env/<name>/`, preserving application profile data by default).
- **Post-Quantum PSK & External System Badges (`[PQ-PSK]`, `[System]`):** Added `[PQ-PSK]` detection for WireGuard tunnels configured with a 256-bit `PresharedKey` (via redacted `wg show` inspection without exposing key material) and replaced the legacy `[Ephemeral]` label with `[System]` for externally provisioned namespaces absent from `sessions.json`.

### Changed
- **`Portable Keyfile` Storage by Default (`bunker-store`, `bunker`, `bunker-ui`):** New `sessions.json` (`0600`) stores now default to `Portable Keyfile` mode backed by a random 256-bit key in `~/.local/state/bunkerdesk/.vault.key` (`0600`), surviving OS reinstallations with `$HOME` backups and operating natively on distributions without `/etc/machine-id` (Void Linux, Devuan 6). `Machine-Bound` mode remains selectable via `bunker storage set machine-bound` on hosts with a persistent `/etc/machine-id`.
- **Two-Stage Graceful Process Termination (`bunkerd`, `bunker kill`, `bunker-ui`):** Updated `bunker kill [<netns>] [--netns <name>] [--pid <PID>] [-f|--force]`, `bunker down`, and the `KILL` action in `bunker-ui` to send `SIGTERM` (plus `SIGCONT` for paused processes) and wait up to 3 seconds before escalating surviving processes in the target namespace inode to `SIGKILL` (`-f`/`--force` sends `SIGKILL` immediately).
- **Commercial Pro License Availability (`PRODUCT_EDITIONS.md`, `README.md`):** Concluded the `v1.1.x` field-hardening pause; offline `Ed25519` Pro `.lic` keys (valid for up to 3 personal or private devices under `EULA.md` v2.4, zero telemetry, unrestricted `[ UNREGISTERED ]` evaluation mode) are now available on request.

## [1.1.2] - 2026-12-23

### Security
- **Host NSS/DNS Socket Leak Prevention (`bunker`, `nix/module.nix`):** Masked host `nscd`/`nsncd`, `systemd-resolved` Varlink, and `avahi-daemon` Unix sockets with `/dev/null` inside `bunker exec` mount namespaces (`CLONE_NEWNS`) and added `InaccessiblePaths=` to `services.bunkerdesk.confinedServices`, preventing `glibc` / `nss-resolve` lookups inside VPN and Air-Gap namespaces from escaping onto the host network.

### Added
- **6-Point Readiness Audit (`bunker doctor`):** Added Check `[6/6]` auditing host NSS/DNS IPC socket masking both on the host and inside unprivileged bunker namespaces.

## [1.1.1] - 2026-12-20

### Fixed
- **NixOS 26.11 `edition = "pro"` Evaluation (`nix/pro-bin.nix`, `nix/module.nix`):** Renamed the optional local archive override parameter from `src` to `localTarball` to avoid colliding with the removed `pkgs.src` alias in `nixpkgs` 26.11.
- **NixOS Native File Dialogs (`nix/`, `packaging/tarball-default.nix`, `shell.nix`):** Added `dbus` (`libdbus-1.so.3`, `AFL-2.1`) to the `bunker-ui` runtime library path so `rfd` reaches `xdg-desktop-portal` natively on KDE Plasma and GNOME.
- **Minimal Desktop Docs & Pro Archive (`docs/INSTALL.md`, `DEPENDENCIES.md`):** Documented the `zenity` fallback for file pickers on minimal X11 sessions (`XFCE`, `MATE`, `i3`) and included `SECURITY.md` in Pro release archives.

## [1.1.0] - 2026-12-19

### Added
- **Network Namespace Orchestration Daemon (`bunkerd`):**
  - Least-privilege Linux `netns` daemon (`bunkerdesk` user, `NoNewPrivileges=true`, scoped capabilities, `flock`-guarded `/run/bunkerdesk/daemon.sock`).
  - IPv4-only WireGuard tunnels (IPv6 disabled, `stdin` key streaming, in-bunker `127.0.0.53:53` DNS forwarder) and offline Air-Gap (`lo`-only) namespaces.
  - 3-tier tunnel resilience (L1 topological fail-closed state, L2 `6x3s` fast stabilization & backoff self-healing, L3 live `reconnect` + volatile `0600` RAM registry) and `/proc` namespace-inode process signaling (`SIGSTOP`/`SIGCONT`/`SIGKILL`).
- **CLI & Execution Wrapper (`bunker` — Full Open Core Parity):**
  - `bunker exec` (`setns`, private `resolv.conf` mount, irreversible privilege drop, `PR_SET_NO_NEW_PRIVS`), per-bunker XDG/Firefox profiles, `--host-profile`, `--no-dbus`, `--minimal-env`, `SUDO_UID`-anchored gateway drop, pure-Rust `--compat-snap` D-Bus `OpenURI` proxy, dedicated per-bunker D-Bus session bus, and in-bunker URL opener shims (`xdg-open`, `exo-open`, `gio`).
  - CLI command suite: `status`, `ps [--json]`, `ping`, `new`, `up`, `down`, `reconnect`, `import`, `stop`, `resume`, `kill`, `storage [status [--json] | set <machine-bound|portable>]`, `doctor [--fix]`, `ui <show|quit>`, and `sudo bunker setup` (`zz-bunkerdesk` + SELinux `restorecon`).
- **Encrypted Store & Offline Licensing (`bunker-store`, `bunker-ipc`):**
  - ChaCha20-encrypted `sessions.json` (`0600`/`0700`) with `Machine-Bound` and `Portable Keyfile` (`.vault.key`) modes, `MRU-4` shortcut history, and `LC_TIME`/`TZ` local timestamp formatting.
  - Offline `Ed25519` Pro licensing (`bunker license`, `bunker top`, Sublime-style unlimited evaluation, zero telemetry) under the `MIT` license (`LICENSE`) and `EULA.md` v2.4.
- **Desktop Dashboard (`bunker-ui`, Pro) & Packaging:**
  - Headless `ksni` D-Bus `StatusNotifierItem` tray supervisor (Wayland activation, minimal idle memory) and on-demand `egui`/`eframe` dashboard with per-bunker `Start ▾` menus, RAM `.desktop` catalog, `Shortcut Properties`, manual `IP?` check, and physical-key layout-independent clipboard shortcuts.
  - Declarative NixOS module (`flake.nix`, `default.nix`, `nix/module.nix`, `nix/pro-bin.nix`, `edition`, `confinedServices`), FHS `packaging/install.sh` & `uninstall.sh [--purge]` (`systemd` & `runit`), `docs/INSTALL.md`, `docs/USER_GUIDE.md`, `docs/HOW_NOT_TO.md`, and `bunker(1)` / `bunkerd(8)` / `bunker-ui(1)` man pages.
