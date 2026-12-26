# BunkerDesk

> **Release Status (`v1.2.1`):** Available as split native packages (`bunkerdesk` + `bunkerdesk-ui`) for **Ubuntu, Debian & Devuan 6** (`.deb`), **Fedora 45 & RHEL** (`.rpm`, `SELinux Enforcing`), **Arch Linux** (`PKGBUILD`), and **Void Linux** (`.xbps`), alongside the declarative **NixOS (`26.05` / `26.11+`)** module and universal `.tar.gz` FHS installer supporting `systemd`, `runit`, and `SysVinit`.  
> **Contact & Support:** Website (`https://konkinetics.com`) · SimpleX Chat (`https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`, direct inquiries) · Email (`konkinetics@proton.me`) · GitHub (`https://github.com/konkinetics/bunkerdesk`)

**BunkerDesk** (`v1.2.1`) is a per-application network namespace (`CLONE_NEWNET`) and WireGuard orchestrator for Linux. It separates privileged kernel network management (`bunkerd`) from unprivileged user-space applications (`bunker exec`), confining desktop apps, CLI workloads, and background system services to dedicated IPv4 WireGuard tunnels or offline (`lo`-only) namespaces.

## Why Kernel Network Namespaces?

* **Fail-Closed by Topology:** Unlike global VPN firewall scripts that can leak packets during sleep/wake cycles or Wi-Fi roaming, a BunkerDesk namespace contains only `lo` (and its virtual `wg_*` interface in WireGuard mode). No physical host NIC exists inside the namespace routing table.
* **Per-App & Per-Service Granularity:** Run multiple country VPNs, offline Air-Gap (`lo`-only) namespaces, 24/7 background daemons, and direct host applications side by side on a single Linux workstation or headless server.
* **Native Execution Without Container Overhead:** Host binaries, GPU acceleration, X11/Wayland, PipeWire audio, and hardware tokens work directly, paired with per-bunker XDG/browser profile directories, a dedicated per-bunker D-Bus session bus (with an automatic narrow Wayland `StatusNotifierItem` system tray bridge), private read-only `/run` DNS socket masking, and in-bunker URL opener shims (`xdg-open`, `gio`, `exo-open`) that keep clicked web links inside the same namespace.

## Architecture (Privilege-Separated Daemon & Clients)

The codebase follows a strict Ports & Adapters privilege boundary across isolated Rust crates:

* **`bunkerd` (system daemon):** Least-privilege kernel and `netns` orchestrator (`/run/netns/`). Provisions IPv4-only WireGuard tunnels (with in-bunker DNS forwarders on `127.0.0.53:53` and `[PQ-PSK]` preshared-key detection) and offline Air-Gap (`lo`-only) namespaces, enforces 3-tier tunnel resilience (L1 topological fail-closed state, L2 `6x3s` fast stabilization and backoff self-healing, L3 live reconnect), maintains a 128-event RAM-only lifecycle ring buffer, and inspects or signals `/proc` namespace process trees (`SIGSTOP`, `SIGCONT`, and graceful `SIGTERM` -> 3 s -> `SIGKILL`). Runs as the unprivileged `bunkerdesk` service user with scoped Linux capabilities (`NoNewPrivileges=true`) under `systemd`, `runit`, or `SysVinit`.
* **`bunker` (CLI & execution gateway):** Command-line client and privilege-dropping execution wrapper (`setns` + private `CLONE_NEWNS` mount namespace with read-only `/run` DNS socket isolation + irreversible privilege drop + `PR_SET_NO_NEW_PRIVS` + pure-Rust Wayland `StatusNotifierItem` tray bridge). Handles status and event telemetry, process control, `.conf` <-> `.env` profile conversion, encrypted storage management, 6-point host readiness auditing (`doctor`), and application launch (`exec`).
* **`bunker-store` (library):** ChaCha20-encrypted persistent session store (`~/.local/state/bunkerdesk/sessions.json`, mode `0600`) defaulting to `Portable Keyfile` mode (`.vault.key`, mode `0600`) with optional `/etc/machine-id` `Machine-Bound` mode, per-bunker shortcut history, locale-aware timestamp formatting, and `0600`/`0700` secret permission auditing.
* **`bunker-ipc` (library):** Shared binary IPC protocol (`bincode` with a 64 KB frame guard), domain types (`BunkerMode`, `TunnelEvent`, `[System]` and `[PQ-PSK]` metadata), WireGuard config parser, and Snap binary detection helpers.
* **`bunker-ui` (Pro Edition desktop GUI):** Lightweight `egui`/`eframe` desktop dashboard and pure-Rust D-Bus `StatusNotifierItem` system tray monitor (`Icon=bunkerdesk`). Provides per-bunker **`Start ▾`** application menus (`MRU-4` history, auto-discovered `.desktop` catalog, and `Shortcut Properties`), `[System]` and `[PQ-PSK]` indicators (for both active and saved WireGuard profiles), non-blocking WireGuard duplicate detection in `+ New Bunker`, active-bunker `DEL` teardown options, selectable process `PID` labels with two-stage graceful `KILL`, on-demand `IP?` checks, and near-zero idle CPU usage.

All communication between user-space clients and `bunkerd` runs over a group-restricted **Unix Domain Socket** (`/run/bunkerdesk/daemon.sock`, mode `0660`, parent directory `0750` with an exclusive `flock` single-instance lock and symlink checks).

## Quick Install (`v1.2.1`)

Native distribution packages are split into a headless base package (`bunkerdesk`, zero GUI dependencies) and a desktop tray/dashboard add-on (`bunkerdesk-ui`):

* **Ubuntu, Debian & Devuan 6 (`systemd` & `SysVinit`):**
  ```bash
  sudo apt install ./bunkerdesk_1.2.1-1_amd64.deb ./bunkerdesk-ui_1.2.1-1_amd64.deb
  ```
* **Fedora 45 & Red Hat Enterprise Linux (`SELinux Enforcing`):**
  ```bash
  sudo dnf install ./bunkerdesk-1.2.1-1.x86_64.rpm ./bunkerdesk-ui-1.2.1-1.x86_64.rpm
  ```
* **Arch Linux:**
  ```bash
  makepkg -si
  sudo usermod -aG bunkerdesk "$USER"
  ```
* **Void Linux (`runit`):**
  ```bash
  sudo xbps-install --repository=$PWD bunkerdesk bunkerdesk-ui
  ```
* **NixOS (`26.05` / `26.11+`):** Enable `services.bunkerdesk` from the `v1.2.1` flake or module (`edition = "pro"` or `"open-core"`, plus 1-line `confinedServices`).
* **Universal FHS Archive (`.tar.gz`):** Extract `bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz` and run `sudo ./install.sh --autostart` (or `sudo ./install.sh` on headless servers).

After installing on standard Linux distributions, log out and log back in once so your session picks up the `bunkerdesk` group, then run `bunker doctor`. See [`docs/INSTALL.md`](docs/INSTALL.md) for full platform details.

## CLI Usage (`bunker`)

```bash
# Run the 6-point host readiness and DNS socket isolation audit (and auto-fix 0600/0700 secret permissions):
bunker doctor
bunker doctor --fix

# Inspect active bunkers ([System] / [PQ-PSK] badges), process trees, RAM event log, or Pro live TUI:
bunker status
bunker ps
bunker ps --json
bunker events
bunker events work --limit 20
bunker top --interval 2

# Create, manage, and remove WireGuard or offline Air-Gap (lo-only) bunkers:
bunker new work --config /path/to/mullvad-se.conf
bunker new vault --air-gap
bunker up work
bunker reconnect work
bunker down work
bunker rm work
bunker rm work --force --purge-data

# Launch isolated apps (browsers get isolated profiles by default; use --host-profile for messengers/torrents):
bunker exec --netns work firefox
bunker exec --netns work --host-profile -- transmission-gtk
bunker exec --netns vault --no-dbus --minimal-env -- python3 -m http.server 8080

# Freeze, resume, or terminate processes (two-stage SIGTERM -> 3 s -> SIGKILL, or immediate SIGKILL with --force):
bunker stop --netns work --pid 12345
bunker resume --netns work --pid 12345
bunker kill work
bunker kill --netns work --force

# Inspect or switch ChaCha20 credential storage mode (Portable Keyfile by default <-> Machine-Bound):
bunker storage status
bunker storage set machine-bound
bunker storage set portable

# Inspect or activate an offline Ed25519 Pro license & control a running desktop UI instance:
bunker license status
bunker license activate ~/Downloads/KDS-2026-0001.lic
bunker ui show
bunker ui quit

# One-time gateway setup when building Open Core manually from source on FHS Linux:
sudo bunker setup
```

## Licensing & Editions

BunkerDesk uses a **MIT Open Core + Proprietary Pro** model:

* **Open Core (`LICENSE`, MIT):** The public source repository contains four crates (`bunkerd`, `bunker-ipc`, `bunker-store`, and the `bunker` CLI) under the standard **MIT License** with **unlimited concurrent bunkers** and no closed-source build dependencies.
* **Full CLI Functional Parity in Open Core:** Users who prefer source-auditable software can build and run the Open Core suite standalone. It includes the complete kernel namespace engine, ChaCha20 credential encryption (`bunker storage`), 3-tier tunnel self-healing, RAM lifecycle event log (`bunker events`), profile lifecycle management (`bunker rm`), `/proc` process control, 6-point `bunker doctor` audit, and application confinement (`bunker exec`, including the Wayland `StatusNotifierItem` tray bridge), differing from Pro only in the desktop GUI/tray (`bunker-ui`) and live TUI (`bunker top`).
* **Pro Edition (`PRODUCT_EDITIONS.md`):** Adds the `bunker-ui` desktop dashboard and system tray monitor alongside the Pro `bunker` CLI build (`bunker top` and `bunker license`), governed by [`EULA.md`](EULA.md) (`v2.5`). Pro runs in an unrestricted `[ UNREGISTERED ]` evaluation mode with no time limits or throughput caps. Perpetual offline `Ed25519` license keys (`.lic`, covering all `v1.x` releases with zero telemetry and no subscriptions) are priced at **$40** personal (up to 3 private devices) or **$60/seat** for teams (**Monero / XMR only**). Commercial key sales open with **`v1.3.0`**; until then, use the evaluation build freely (`https://konkinetics.com`).
* **Trademarks & Brand Notice:** The MIT License applies to the Open Core source code and does not grant permission to use the **BunkerDesk** or **Konkinetics Defense Systems** names, logos, or branding to market, endorse, or distribute third-party forks or modified builds.

## Documentation

* **Installation Guide:** [`docs/INSTALL.md`](docs/INSTALL.md) (Split `.deb`, `.rpm`, `PKGBUILD`, and `.xbps` packages, declarative NixOS module, universal `.tar.gz` installer for `systemd`/`runit`/`SysVinit`, and Open Core source builds)
* **User Guide:** [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) (Architecture comparison, 60-second quickstart, `bunker-ui` `Start ▾` workflow, Wayland tray vs. taskbar launcher notes, 5 operational recipes including 7-line `systemd` daemon confinement, XDG backup rules for `restic`/`borg`, and full CLI reference)
* **Architecture Essay (DIY Deep-Dive):** [`docs/HOW_NOT_TO.md`](docs/HOW_NOT_TO.md) (*Topological VPN Bunkers from Scratch*: building raw `CLONE_NEWNET` isolation by hand and where BunkerDesk grew from)
* **Product Editions & Strategy:** [`PRODUCT_EDITIONS.md`](PRODUCT_EDITIONS.md) (Target distribution matrix, Open Core vs. Pro comparison, security execution model, and roadmap)
* **Man Pages & Built-In Help:** `man 1 bunker`, `man 8 bunkerd`, `man 1 bunker-ui`, and `bunker help <command>`
* **Contributing & Issue Policy:** [`CONTRIBUTING.md`](CONTRIBUTING.md) (*Open Source, Closed PRs* policy; bug reports and distribution feedback welcome via GitHub Issues)

## Roadmap (`v1.1.0` -> `v2.0.0`)

* **`v1.2.0` - `v1.2.1` (Current):** Split native `.deb`, `.rpm`, `PKGBUILD`, and `.xbps` packages (`bunkerdesk` + `bunkerdesk-ui`), `systemd` / `runit` / `SysVinit` service support, `Portable Keyfile` (`.vault.key`) storage by default, pure-Rust Wayland `StatusNotifierItem` system tray bridge in `bunker exec`, 128-event RAM ring buffer (`bunker events`), `bunker rm` profile management, two-stage graceful termination (`SIGTERM` -> 3 s -> `SIGKILL`), `[PQ-PSK]` (active and saved profiles) and `[System]` indicators, WireGuard duplicate detection and active-bunker `DEL` workflow in `bunker-ui`, and private read-only `/run` DNS socket isolation with `bunker doctor` `[6/6]` `nscd` checks.
* **`v1.3.0` (Planned: Guarded Sandbox for AI Agents & Development):** Linux kernel **Landlock LSM** single-folder filesystem jail (`bunker exec --jail <dir>`), in-bunker DNS + dynamic `nftables` domain allow-list without TLS MITM, and direct no-VPN **`BunkerMode::Clearnet`** marked with a high-contrast **`DIRECT / REAL IP`** indicator for local filesystem and domain-allow-list confinement without a VPN config.
* **`v2.0.0` (Planned Major: Dynamic Primary Desktop Session Bunker):** Runs the primary graphical desktop session inside a managed `netns: desktop` namespace under always-on VPN (with live *Clearnet Sandbox* <-> *Shield Active* switching without restarting open apps), paired with dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking and strict anti-VPN services.

## Development & Release Build

Compiler artifacts (`target/`) are redirected outside the repository to `~/.cache/bunkerdesk-build` via `shell.nix`, and `RUSTFLAGS` applies `--remap-path-prefix=$HOME=/build` to strip local build paths from compiled binaries.

```bash
# Format, lint, and test:
nix-shell --run "cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace"

# Release build (Open Core daemon and CLI with home-path remapping):
nix-shell --run 'RUSTFLAGS="${RUSTFLAGS} --remap-path-prefix=$HOME=/build" cargo build --release -p bunkerd -p bunker'
```
