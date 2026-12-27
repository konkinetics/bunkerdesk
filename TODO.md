# BunkerDesk Engineering Roadmap (`TODO`)

## Completed Releases (`v1.1.0` -> `v1.2.2`)

- [x] **`v1.1.0` - `v1.1.2`: Core Daemon, Execution Wrapper & Pro Desktop Baseline:**
  - **Core Daemon & IPC (`bunkerd`, `bunker-ipc`):** Least-privilege `netns` orchestration (`WireGuard` IPv4-only + offline `Air-Gap` `lo`-only), in-bunker `127.0.0.53:53` DNS forwarder, 3-tier tunnel resilience (L1 topological fail-closed state, L2 `6x3s` stabilization & backoff self-healing, L3 `reconnect` + volatile RAM registry), and `/proc` namespace-inode process control.
  - **CLI Wrapper & Encrypted Store (`bunker`, `bunker-store`):** Open Core CLI parity (`status`, `ps`, `new`, `up`, `down`, `reconnect`, `import`, `exec`, `storage`, `doctor [--fix]`, `setup`), ChaCha20-encrypted `sessions.json` (`Portable Keyfile` `.vault.key` & `Machine-Bound`), dedicated per-bunker D-Bus bus, host NSS/DNS socket masking, and in-bunker URL opener shims.
  - **Pro Desktop & NixOS/FHS Packaging (`bunker-ui`, `nix/`, `packaging/`, `docs/`):** `egui`/`eframe` dashboard & `ksni` tray monitor (per-bunker `Start ▾` menu, `MRU-4`, `.desktop` catalog, `Shortcut Properties`, `bunker top`, offline `Ed25519` licensing), NixOS module (`edition = "pro" | "open-core"`, `confinedServices`), FHS installer, documentation, and `man` pages.
- [x] **`v1.2.0`: Split Native Packages, Multi-Init Support, Portable Vault & Lifecycle Telemetry:**
  - Split native packages (`bunkerdesk` headless base with zero GUI dependencies + `bunkerdesk-ui` desktop tray/dashboard add-on with `Icon=bunkerdesk` and XDG autostart) for Ubuntu, Debian, and Devuan 6 (`.deb`), Fedora 45 and RHEL (`.rpm`, `SELinux Enforcing`), Arch Linux (`PKGBUILD`), and Void Linux (`.xbps`), alongside `systemd`, `runit`, and `SysVinit` (`/etc/init.d/bunkerd`) service support.
  - `Portable Keyfile` (`.vault.key`, `0600`) enabled by default for new `sessions.json` stores across all distributions (including hosts without `/etc/machine-id`), with `Machine-Bound` retained as an explicit option.
  - 128-entry RAM-only tunnel lifecycle ring buffer (`bunker events [<netns>] [--limit N] [--json]`), `bunker rm <name> [--purge-data] [-f|--force]` profile removal, two-stage graceful process termination (`SIGTERM` -> 3 s -> `SIGKILL`), and **`[PQ-PSK]`** / **`[System]`** status indicators.
  - Private read-only `/run` runtime tree inside `bunker exec` mount namespaces (protecting DNS isolation across host resolver restarts) and `bunker doctor` `[6/6]` `RuntimeDirectoryPreserve=yes` checks for `nscd.service`.
- [x] **`v1.2.1` - `v1.2.2`: Wayland Tray Bridge, Desktop UX Polish & Package Metadata Hygiene:**
  - Pure-Rust Wayland D-Bus `StatusNotifierItem` (`SNI`) system tray bridge in `bunker exec` (`WAYLAND_DISPLAY` auto-detection, `BUNKERDESK_SNI_BRIDGE` override, `SCM_RIGHTS` FD rejection, zero new crate dependencies).
  - `bunker-ui` UX refinements: `[PQ-PSK]` badges and `256-bit` metadata tooltip lines for both active and saved WireGuard profiles, 3-tier non-blocking WireGuard duplicate detection in `+ New Bunker`, active-bunker `DEL` confirmation (`Tear Down & Delete` vs. `Delete Profile Only`), and selectable process `PID` labels.
  - Maintainer-standard package descriptions across `.deb`, `.rpm`, `PKGBUILD`, `.xbps`, Nix expressions, and `man` pages, plus `EULA.md` `v2.5` and `https://konkinetics.com` commercial alignment (`v1.x` perpetual pricing published; commercial key sales scheduled for `v1.3.0`).

## Upcoming Milestones (`KDS-02`: `v1.3.0` -> `v2.0.0`)

- [ ] **`v1.3.0`: Guarded Sandbox for AI Agents & Local Development:**
  - Three perimeter modes: `Standard VPN`, `Guarded (Allow-list)`, and `Air-Gap`.
  - Linux kernel **Landlock LSM** single-folder filesystem jail (`bunker exec --jail <dir>`) hiding `~/.ssh`, `~/.gnupg`, browser profiles, and wallets.
  - In-bunker DNS + dynamic `nftables` domain allow-list without TLS MITM, plus direct no-VPN **`BunkerMode::Clearnet`** marked **`DIRECT / REAL IP`**.
- [ ] **`v2.0.0` (Major): Dynamic Primary Desktop Session Bunker:**
  - Primary graphical desktop session inside managed `netns: desktop` with live switching between *Clearnet Sandbox* and *Shield Active* without restarting open applications.
  - Dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking and strict anti-VPN services, plus explicit `ed25519` / `ecdsa` SSH key generation policies across VM testbeds.
