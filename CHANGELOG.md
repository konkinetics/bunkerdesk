# Changelog

All notable changes to **BunkerDesk** are documented here ([Keep a Changelog](https://keepachangelog.com/en/1.0.0/)).

## [Unreleased]

## [1.1.2] - 2026-12-23

### Security
- **Host NSS/DNS Socket Leak Prevention (`bunker`, `nix/module.nix`):** Masked host `nscd`/`nsncd`, `systemd-resolved` Varlink, and `avahi-daemon` Unix sockets with `/dev/null` inside `bunker exec` mount namespaces (`CLONE_NEWNS`) and added `InaccessiblePaths=` to `services.bunkerdesk.confinedServices`, preventing `glibc` / `nss-resolve` lookups inside VPN and Air-Gap bunkers from escaping onto the host network.

### Added
- **6-Point Readiness Audit (`bunker doctor`):** Added Check `[6/6]` auditing host NSS/DNS IPC socket masking both on the host and inside unprivileged bunker namespaces.

## [1.1.1] - 2026-12-20

### Fixed
- **NixOS 26.11 `edition = "pro"` Evaluation (`nix/pro-bin.nix`, `nix/module.nix`):** Renamed the optional local archive override parameter from `src` to `localTarball` to avoid colliding with the removed `pkgs.src` alias in `nixpkgs` 26.11.
- **NixOS Native File Dialogs (`nix/`, `packaging/tarball-default.nix`, `shell.nix`):** Added `dbus` (`libdbus-1.so.3`, `AFL-2.1`) to the `bunker-ui` runtime library path so `rfd` reaches `xdg-desktop-portal` natively on KDE Plasma and GNOME.
- **Minimal Desktop Docs & Pro Archive (`docs/INSTALL.md`, `DEPENDENCIES.md`):** Documented the `zenity` fallback for file pickers on minimal X11 sessions (`XFCE`, `MATE`, `i3`) and included `SECURITY.md` in Pro release archives.

## [1.1.0] - 2026-12-19

### Added
- **Topological Isolation Daemon (`bunkerd`):**
  - Least-privilege Linux `netns` daemon (`bunkerdesk` user, `NoNewPrivileges=true`, granular capabilities, `flock`-guarded `/run/bunkerdesk/daemon.sock`).
  - IPv4-only WireGuard tunnels (IPv6 disabled, `stdin` key streaming, in-bunker `127.0.0.53:53` DNS forwarder) and offline Air-Gap (`lo`-only) sandboxes.
  - 3-tier resilience (L1 fail-closed kill-switch, L2 `6x3s` fast stabilization & backoff self-healing, L3 zero-downtime `reconnect` + volatile `0600` RAM registry) and `/proc` inode process signaling (`SIGSTOP`/`SIGCONT`/`SIGKILL`).
- **Zero-Trust CLI & Gateway (`bunker` — Full Open Core Parity):**
  - `bunker exec` (`setns`, private `resolv.conf` mount, irreversible privilege drop, `PR_SET_NO_NEW_PRIVS`), per-bunker XDG/Firefox profiles, `--host-profile`, `--no-dbus`, `--minimal-env`, `SUDO_UID`-anchored gateway drop, pure-Rust `--compat-snap` D-Bus `OpenURI` proxy, sterile D-Bus, and RAM URL-opener shims (`xdg-open`, `exo-open`, `gio`).
  - Full CLI control: `status`, `ps [--json]`, `ping`, `new`, `up`, `down`, `reconnect`, `import`, `stop`, `resume`, `kill`, `storage [status [--json] | set <machine-bound|portable>]`, `doctor [--fix]`, `ui <show|quit>`, and `sudo bunker setup` (`zz-bunkerdesk` + SELinux `restorecon`).
- **Encrypted Store & Offline Licensing (`bunker-store`, `bunker-ipc`):**
  - ChaCha20-encrypted `sessions.json` (`0600`/`0700`) with `Machine-Bound` and `Portable Keyfile` (`.vault.key`) modes, `MRU-4` shortcut history, and `LC_TIME`/`TZ` local timestamp formatting.
  - 100% offline `Ed25519` Pro licensing (`bunker license`, `bunker top`, Sublime-style unlimited evaluation, zero telemetry) under the `MIT` license (`LICENSE`) and `EULA.md` v2.4.
- **Desktop Dashboard (`bunker-ui`, Pro) & Packaging:**
  - Headless `ksni` D-Bus `StatusNotifierItem` tray supervisor (Wayland activation, zero idle GL memory) and on-demand `egui`/`eframe` control plane with per-bunker `Start` menus, RAM `.desktop` catalog, `Shortcut Properties`, manual `IP?` check, and physical-key layout-independent clipboard shortcuts.
  - Declarative NixOS module (`flake.nix`, `default.nix`, `nix/module.nix`, `nix/pro-bin.nix`, `edition`, `confinedServices`), FHS `packaging/install.sh` & `uninstall.sh [--purge]` (`systemd` & `runit`), `docs/INSTALL.md`, `docs/USER_GUIDE.md`, `docs/HOW_NOT_TO.md`, and `bunker(1)` / `bunkerd(8)` / `bunker-ui(1)` man pages.
