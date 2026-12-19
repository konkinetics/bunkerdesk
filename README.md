# BunkerDesk 🛡️

> **Release Status (`v1.1.0`):** Production-tested on **NixOS (`26.05+`)** (`flake.nix` & `services.bunkerdesk`); first-class `edition = "pro"` & 1-line `confinedServices` on NixOS, plus universal `packaging/install.sh` `.tar.gz` installer for `systemd` and `runit` (Void Linux) distributions (native `.deb`, `.rpm`, and `AUR` packages planned in `v1.2.0`).  
> **Contact & Support:** SimpleX Chat (`https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`) · Email (`konkinetics@proton.me`) · GitHub (`https://github.com/konkinetics`)

**BunkerDesk** (`v1.1.0`) is a zero-compromise topological network isolation system (Zero-Trust VPN & Air-Gap Sandboxing) for Linux.
It strictly separates privileged kernel network orchestration (`netns`, WireGuard, `/proc` namespace-inode inspection) from unprivileged user-space applications, eliminating IP/DNS leaks with minimal attack surface.

## Why Kernel Network Namespaces?
* **Topological Fail-Closed Kill-Switch:** Unlike global VPN firewall scripts that can leak packets during sleep/wake or Wi-Fi roaming, a BunkerDesk namespace contains *only* `lo` and its virtual `wg_*` interface — no physical host NIC exists inside the sandbox to leak onto.
* **Per-App & Per-Service Granularity:** Run multiple country VPNs, autonomous offline Air-Gap (`lo`-only) sandboxes, 24/7 background `systemd` daemons, and direct host applications simultaneously on one workstation.
* **Zero Container or VM Overhead:** Native host binaries, GPU acceleration, X11/Wayland, PipeWire audio, and hardware tokens work immediately — paired with per-bunker XDG/browser profile compartmentalization, a sterile per-bunker D-Bus bus, and built-in RAM web-link containment (`xdg-open`/`gio`/`exo-open` shims).

## Architecture ("Waiter & Chef" / Ports & Adapters)
The workspace consists of **five** isolated crates following classic Unix naming conventions:

* **`bunkerd` (service daemon):** Least-privilege kernel & `netns` orchestrator (`/run/netns/`). Manages IPv4-only WireGuard tunnels (with in-bunker DNS forwarders on `127.0.0.53:53`) and Air-Gap `lo`-only sandboxes, enforces 3-tier tunnel resilience (L1 fail-closed kill-switch, L2 fast `6×3s` stabilization & backoff self-healing, L3 zero-downtime reconnect), inspects/signals `/proc` namespace trees, and streams real-time Netlink updates. Runs as the unprivileged `bunkerdesk` service user with granular Linux capabilities (`NoNewPrivileges=true`).
* **`bunker-ui` (Pro user GUI):** Reactive Single-Pane-of-Glass desktop control plane (`egui`/`eframe` styled with the Agorist `#808080` & `#000000` palette) and D-Bus `StatusNotifierItem` system tray monitor featuring per-bunker **`Start ▾`** application menus (`MRU-4` + auto-discovered `.desktop` catalog + `Shortcut Properties`), on-demand `IP?` verification, and near-zero idle CPU usage.
* **`bunker` (user CLI & gateway):** Command-line client and Zero-Trust execution gateway (`setns` + irreversible privilege drop + `PR_SET_NO_NEW_PRIVS`) for telemetry, process control (`SIGSTOP`/`SIGCONT`/`SIGKILL`), `.conf` $\leftrightarrow$ `.env` conversion, profile management, host diagnostics (`doctor`), and isolated application launch (`exec`).
* **`bunker-store` (library):** ChaCha20-encrypted persistent session store (`Machine-Bound` and `Portable Keyfile` modes), per-bunker app shortcut history, locale-aware local time formatter, offline `Ed25519` license verifier, and `0600`/`0700` secret permission auditor.
* **`bunker-ipc` (library):** Shared binary protocol (`bincode`, 64 KB frame guard), `BunkerMode` domain types, WireGuard parser, and Snap binary detection utilities.

Communication between user-space clients and `bunkerd` occurs exclusively over a permission-restricted **Unix Domain Socket** (`/run/bunkerdesk/daemon.sock`, mode `0660`, directory `0750` hardened with an exclusive `flock` guard and symlink protection).

## CLI Usage (`bunker`)
```bash
# Verify 5-point host readiness (and auto-fix 0600/0700 secret permissions):
bunker doctor
bunker doctor --fix

# Inspect active bunkers, process trees (text/JSON), or live Pro terminal matrix:
bunker status
bunker ps
bunker ps --json
bunker top --interval 2

# Create and manage persistent WireGuard or offline Air-Gap bunkers:
bunker new work --config /path/to/mullvad-se.conf
bunker new vault --air-gap
bunker up work
bunker reconnect work
bunker down work

# Launch isolated apps (browsers get isolated profiles; use --host-profile for messengers/torrents):
bunker exec --netns work firefox
bunker exec --netns work --host-profile -- transmission-gtk
bunker exec --netns vault --no-dbus --minimal-env -- python3 -m http.server 8080

# Freeze, resume, or terminate processes inside a bunker:
bunker stop --pid 12345
bunker resume --pid 12345
bunker kill --netns work

# Inspect or switch encrypted storage mode (Machine-Bound <-> Portable Keyfile):
bunker storage status
bunker storage set portable

# Inspect or activate an offline Ed25519 Pro license & control the desktop UI:
bunker license status
bunker license activate ~/Downloads/KDS-2026-0001.lic
bunker ui show
bunker ui quit

# One-time host gateway setup on FHS systemd Linux:
sudo bunker setup
```

## Licensing & Editions
BunkerDesk uses a hybrid **MIT Open Core + Proprietary Pro** model:
* **Open Core (`LICENSE` — MIT):** `bunkerd`, `bunker-ipc`, `bunker-store`, and the `bunker` CLI are released under the standard **MIT License** with **unlimited concurrent bunkers**.
* **Full Functional Parity in Open Core (No Closed Code Required):** Users who prefer purely source-auditable software can deploy the Open Core CLI suite alone. It provides the complete kernel isolation, ChaCha20 credential encryption (`bunker storage`), tunnel self-healing, `/proc` process control, `bunker doctor` auditing, and CLI/GUI app sandboxing (`bunker exec`) engine — differing from Pro solely in graphical dashboard/tray (`bunker-ui`) and live TUI (`bunker top`) ergonomics.
* **Pro Edition (`PRODUCT_EDITIONS.md`):** `bunker-ui`, `bunker top`, `bunker license`, and commercial orchestration modules are proprietary binaries governed by [`EULA.md`](EULA.md) (`v2.4`, Sublime-style unlimited evaluation, 100% offline `Ed25519` keys for up to 3 devices, zero telemetry).
  * *Commercial Availability Notice (`v1.1.x` Field-Hardening Phase):* Commercial payments are not accepted and Pro `.lic` license keys are not issued until **`v1.2.0`**, while cross-distribution field validation and native `.deb` / `.rpm` / `AUR` packaging are finalized. Throughout `v1.1.x`, the full Pro Edition runs freely in unlimited Unregistered Evaluation Mode.
* **Trademarks & Brand Notice:** The MIT License applies strictly to the Open Core source code and does not grant permission to use the **BunkerDesk** or **Konkinetics Defense Systems** names, logos, or branding to market, endorse, or distribute third-party forks or modified builds.

## Documentation & Installation
* **Installation Guide:** [`docs/INSTALL.md`](docs/INSTALL.md) (Declarative NixOS `flake.nix` / `services.bunkerdesk`, FHS `packaging/install.sh` & `uninstall.sh --purge`, Open Core source builds)
* **User Guide:** [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) (Architecture comparison, 60-second quickstart, `bunker-ui` `Start ▾` workflow, 5 operational recipes including 5-line `systemd` daemon isolation, XDG backup exclusions for `restic`/`borg`, full CLI reference)
* **Architecture Essay (DIY Deep-Dive):** [`docs/HOW_NOT_TO.md`](docs/HOW_NOT_TO.md) (*Topological VPN Bunkers from Scratch* — building raw `CLONE_NEWNET` isolation by hand and where BunkerDesk grew from)
* **Man Pages & Built-In Help:** `man 1 bunker`, `man 8 bunkerd`, `man 1 bunker-ui`, and `bunker help <command>`
* **Contributing & Issue Policy:** [`CONTRIBUTING.md`](CONTRIBUTING.md) (*Open Source, Closed PRs* Zero-Trust policy; bug reports and distro feedback welcome via GitHub Issues)

## Roadmap (`v1.1.0` → `v2.0.0`)
* **`v1.1.0` (Current):** Topological WireGuard & Air-Gap (`lo`-only) namespaces, sterile per-bunker D-Bus & RAM web-link containment, ChaCha20-encrypted `bunker-store`, 3-tier tunnel resilience, `/proc` process tree control, `bunker doctor`, offline `Ed25519` Pro licensing, and `bunker-ui` with per-bunker `Start ▾` menus.
* **`v1.2.0` (Planned — Desktop Ergonomics & Native Packages):** Unified Object -> Action bunker detail card, managed `.desktop` OS menu launchers (`X-BunkerDesk-Managed=true`), `[System]` badge for external namespaces, `bunker rm` CLI profile removal, graceful `SIGTERM` before `SIGKILL`, RAM-only tunnel event ring buffer (`bunker events`), and native `.deb`, `.rpm`, and Arch `AUR` packages (split into headless `bunkerdesk` and desktop `bunkerdesk-ui`).
* **`v1.3.0` (Planned — Guarded Sandbox for AI Agents & Development):** Linux kernel **Landlock LSM** single-folder filesystem jail (`bunker exec --jail <dir>`), in-bunker DNS + dynamic `nftables` domain allow-list, and direct no-VPN **`BunkerMode::Clearnet`** marked with a high-contrast **`DIRECT / REAL IP`** indicator for zero-config local isolation without requiring a VPN config.
* **`v2.0.0` (Planned Major — Dynamic Primary Desktop Session Bunker):** Runs the entire graphical desktop session inside managed `netns: desktop` under always-on VPN (with live *Clearnet Sandbox* $\leftrightarrow$ *Shield Active* switching without closing open apps), paired with dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking and strict anti-VPN services.

## Development & Release Build
Compiler artifacts (`target/`) are redirected outside the repository to `~/.cache/bunkerdesk-build` via `shell.nix`, GUI library paths are baked into the ELF `RUNPATH`, and `RUSTFLAGS` applies `--remap-path-prefix=$HOME=/build` to strip local build paths from binaries.

```bash
# Format, lint, and test:
nix-shell --run "cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace"

# Release build (with home-path remapping):
nix-shell --run 'RUSTFLAGS="${RUSTFLAGS} --remap-path-prefix=$HOME=/build" cargo build --release -p bunkerd -p bunker'
```
