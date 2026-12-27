# BunkerDesk Product Strategy & Editions

**Version:** `v1.2.2`

## 1. Cross-Distribution Target Matrix

BunkerDesk runs natively across declarative and FHS Linux distributions while preserving a strict privilege separation boundary across `systemd`, `runit`, and `SysVinit`:

| Platform | Packaging & Init Supervisor | Status (`v1.2.2`) |
| :--- | :--- | :--- |
| **NixOS (`26.05` / `26.11+`)** | Declarative `flake.nix` & `services.bunkerdesk` module (`systemd`, KDE Plasma 6 & XFCE) | **Production-tested** (`edition = "pro"` or `"open-core"`, 1-line `confinedServices`) |
| **Ubuntu, Debian & Devuan 6** | Split `.deb` packages: `bunkerdesk` + `bunkerdesk-ui` (`systemd` on Ubuntu/Debian GNOME; `SysVinit` `/etc/init.d/bunkerd` on Devuan 6 XFCE; `Recommends: zenity`) | **Production-tested** (`amd64`) |
| **Fedora 45 & Red Hat Enterprise Linux** | Split `.rpm` packages: `bunkerdesk` + `bunkerdesk-ui` (`systemd`, `SELinux Enforcing`, XFCE & GNOME; `Recommends: zenity`) | **Production-tested** (`x86_64`) |
| **Arch Linux** | Split `PKGBUILD` + `bunkerdesk.install`: `bunkerdesk` + `bunkerdesk-ui` (`systemd`, `makepkg -si`, optional `zenity` on XFCE) | **Production-tested** (`x86_64`) |
| **Void Linux (`glibc`)** | Split `.xbps` packages + local `x86_64-repodata`: `bunkerdesk` + `bunkerdesk-ui` (`runit` `/etc/sv/bunkerd`, optional `zenity` on XFCE) | **Production-tested** (`x86_64`) |
| **Universal FHS Linux Archive** | `bunkerdesk-pro-1.2.2-x86_64-linux.tar.gz` (`install.sh` & `uninstall.sh --purge` for `systemd`, `runit`, and `SysVinit`) | **Production-tested** (`x86_64`, `glibc >= 2.34`) |

### Split Package Design (`bunkerdesk` vs. `bunkerdesk-ui`)

* **`bunkerdesk` (headless base package):** Installs `bunkerd`, the `bunker` CLI, `man` pages (`bunker(1)`, `bunkerd(8)`), service definitions, and `/etc/sudoers.d/zz-bunkerdesk` (`0440`, validated with `visudo -cf`). Pulls in zero X11, Wayland, or OpenGL libraries, making it suitable for headless servers, VMs, and SSH workstations.
* **`bunkerdesk-ui` (desktop add-on):** Installs `bunker-ui`, `bunker-ui(1)`, the scalable vector shield icon (`/usr/share/icons/hicolor/scalable/apps/bunkerdesk.svg`, `Icon=bunkerdesk`), the application menu entry, and the system tray autostart file (`/etc/xdg/autostart/bunkerdesk-ui.desktop`).

### One-Time Onboarding Principle

Privileged host configuration (creating the unprivileged `bunkerdesk` service account and installing the scoped passwordless entry rule for `bunker exec`) happens **once during package installation** (or via `sudo bunker setup` for manual source builds, or declaratively on NixOS). After installing on standard FHS distributions, log out and log back in once to activate `bunkerdesk` group membership, then verify all 6 readiness checks at any time with `bunker doctor`.

---

## 2. Licensing Model & Tiered Architecture: MIT Open Core + Proprietary Pro

BunkerDesk follows a hybrid **MIT Open Core + Proprietary Pro** model (`LICENSE` and `EULA.md` v2.5) built on a clean **Ports & Adapters** workspace boundary:

* **Community / Free Tier (Open Core, `MIT License`):**
  * Covers the four crates in the public source repository: `bunkerd`, `bunker-ipc`, `bunker-store`, and the `bunker` CLI.
  * **Unlimited concurrent bunkers** with standard **MIT** rights to use, audit, compile, modify, and fork, provided the copyright and permission notice is preserved.
  * **Full CLI Functional Parity (Auditable Open Source):** Delivers the complete kernel namespace orchestrator, ChaCha20 credential encryption (`Portable Keyfile` default and `Machine-Bound` option via `bunker storage`), 3-tier tunnel self-healing, 128-event RAM ring buffer (`bunker events`), profile removal (`bunker rm`), two-stage graceful `/proc` process termination (`SIGTERM` -> 3 s -> `SIGKILL`), 6-point `bunker doctor` auditing, and CLI/GUI application confinement (`bunker exec`, including the pure-Rust Wayland `StatusNotifierItem` system tray bridge). It differs from Pro solely in desktop GUI/tray and live TUI ergonomics.
* **Commercial / Pro Tier (Proprietary Components, `EULA v2.5`):**
  * Covers the `bunker-ui` desktop dashboard and system tray monitor, plus the Pro `bunker` CLI build enabling `bunker top` and `bunker license`, governed by [`EULA.md`](EULA.md) (`v2.5`).
  * **Perpetual `v1.x` Pricing & Payment:** Perpetual offline **Ed25519** license keys (`.lic`, covering all `v1.x` releases with zero telemetry, zero online DRM checks, and no subscriptions) are priced at **$40** personal (up to **3 personal or private devices** per key) or **$60/seat** for teams (**Monero / XMR only**).
  * **Commercial Sales Schedule:** Commercial key sales open with **`v1.3.0`**. Until `v1.3.0` ships, users can run the unrestricted `[ UNREGISTERED ]` evaluation build freely. Official updates are published at `https://konkinetics.com`; direct inquiries are handled via SimpleX Chat (`https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`, direct inquiries) or email (`konkinetics@proton.me`).
* **Trademarks & Brand Notice:** The MIT License applies strictly to the Open Core source code and does not grant permission to use the **BunkerDesk** or **Konkinetics Defense Systems** names, logos, or branding to market, endorse, or distribute third-party forks or modified builds.

### Sublime-Style Unregistered Evaluation Mode

* **Unrestricted Feature Set & Throughput:** Unregistered evaluation mode (`[ UNREGISTERED ]`) does not disable isolation features, throttle WireGuard or Air-Gap throughput, or enforce trial expiration timers.
* **Non-Blocking Periodic Notices:** On every 10th launch of the unminimized GUI dashboard (`REMINDER_INTERVAL = 10`), a non-blocking dialog points regular users to `https://konkinetics.com` for Pro licensing details and availability.
* **Clear Visual Status:** The dashboard window title appends `(UNREGISTERED)` and displays an amber `[ UNREGISTERED ]` header button supporting one-click `.lic` file activation with immediate hot-reload.

### Offline Ed25519 Cryptographic Licensing

* **Offline Signature Verification & Zero Telemetry:** License keys are verified locally using `Ed25519` signatures over domain-separated `BunkerDesk-Pro-License-v1:` ASCII-armored JSON payloads. The Pro components make no background license network requests and collect no telemetry. Expiration dates (when present) are evaluated against **`UTC YYYY-MM-DD`**, while perpetual `v1.x` licenses omit `expires_at`; user-facing timestamps in `bunker-ui`, `bunker top`, and `bunker license` follow the local OS locale (`LC_ALL` / `LC_TIME` / `LANG` and `TZ`).
* **Offline Lookup Priority:**
  1. `$BUNKERDESK_LICENSE_FILE` (explicit environment override)
  2. `$XDG_CONFIG_HOME/bunkerdesk/pro.lic` (fallback `~/.config/bunkerdesk/pro.lic`, mode `0600`)
  3. `/etc/bunkerdesk/pro.lic` (system-wide deployment)

| Capability | Community Edition (Open Core) | Pro Edition: Evaluation (`[ UNREGISTERED ]`) | Pro Edition: Registered (Commercial) |
| :--- | :--- | :--- | :--- |
| **Target Audience** | Security-auditing users, CLI/server admins, custom builders | Users evaluating Pro desktop & TUI workflows | Engineers, power users, DevOps & security teams |
| **License Governance** | `MIT License` (`LICENSE`) | `EULA v2.5` (Unlimited Evaluation) | `EULA v2.5` (Perpetual `v1.x`, Offline Ed25519) |
| **Pricing & Availability** | **Free** (MIT Open Source) | **Free** (Unrestricted Evaluation) | **$40** personal (up to 3 private devices) / **$60/seat** team (**Monero / XMR only**; sales open with `v1.3.0`) |
| **Concurrent Bunkers** | **Unlimited** | **Unlimited** | **Unlimited** |
| **Engine & Throughput** | **Full isolation & CLI parity**, unthrottled | **Full Pro feature set**, unthrottled | **Full Pro feature set**, unthrottled |
| **Telemetry / Online DRM** | **None** | **None** (offline verification) | **None** (offline verification) |
| **UI Header & Title** | N/A (CLI only) | Amber `[ UNREGISTERED ]` badge & title suffix | Green `[ PRO ]` badge with licensee & key ID |
| **Evaluation Notices** | None | Non-blocking dialog on every 10th GUI open | **None** |
| **Included Components** | `bunkerd`, `bunker-ipc`, `bunker-store`, `bunker` | Full suite + `bunker-ui`, `bunker top`, `bunker license` | Full suite + `bunker-ui`, `bunker top`, `bunker license` |
| **Isolation Modes (`v1.2.2`)** | **WireGuard** (`[PQ-PSK]` aware) & **Air-Gap (`lo`-only)** | **WireGuard** (`[PQ-PSK]` aware) & **Air-Gap (`lo`-only)** | **WireGuard** (`[PQ-PSK]` aware) & **Air-Gap (`lo`-only)** |
| **IPv6 Stack Policy** | **IPv4-only** (IPv6 disabled inside bunker namespaces) | **IPv4-only** (IPv6 disabled inside bunker namespaces) | **IPv4-only** (IPv6 disabled inside bunker namespaces) |
| **Credential Storage** | ChaCha20 `sessions.json` (`Portable Keyfile` default + `Machine-Bound`) | ChaCha20 `sessions.json` + per-bunker `Start ▾` (`MRU-4` & `.desktop` catalog) | ChaCha20 `sessions.json` + per-bunker `Start ▾` (`MRU-4` & `.desktop` catalog) |
| **Source Code Visibility** | Public Open Core repository | Public Open Core repository (`bunkerd`, IPC, store, CLI) | Public Open Core repository (`bunkerd`, IPC, store, CLI) |

---

## 3. Release Roadmap (`KDS-02`: `v1.1.0` -> `v2.0.0`)

* **`v1.1.0` - `v1.1.2` (Foundation Baseline):** Privilege-separated `bunkerd` daemon and `bunker` CLI gateway, per-application WireGuard and offline Air-Gap (`lo`-only) kernel namespaces, dedicated per-bunker D-Bus bus and in-bunker URL opener shims (`xdg-open`, `gio`, `exo-open`), ChaCha20-encrypted `bunker-store`, 3-tier tunnel resilience, `/proc` namespace-inode process control, 6-point `bunker doctor` audit, `bunker-ui` with per-bunker `Start ▾` menus and `Shortcut Properties`, and offline `Ed25519` Pro licensing.
* **`v1.2.0` (Multi-Distro Native Packages, Portable Vault & Lifecycle Telemetry):**
  * Split native packages (`bunkerdesk` headless base + `bunkerdesk-ui` desktop add-on) for **Ubuntu, Debian & Devuan 6** (`.deb`), **Fedora 45 & RHEL** (`.rpm`, `SELinux Enforcing`), **Arch Linux** (`PKGBUILD`), and **Void Linux** (`.xbps`), alongside declarative **NixOS (`26.05` / `26.11+`)** and universal `.tar.gz` FHS installers across `systemd`, `runit`, and `SysVinit`.
  * **`Portable Keyfile` by default:** New `sessions.json` (`0600`) stores default to a random 256-bit key in `~/.local/state/bunkerdesk/.vault.key` (`0600`), surviving OS reinstallations with `$HOME` backups and running cleanly on distributions without `/etc/machine-id` (Void Linux, Devuan 6), while keeping `Machine-Bound` mode available via `bunker storage set machine-bound`.
  * **Operational lifecycle & telemetry upgrades:** 128-entry RAM-only tunnel event ring buffer (`bunker events [<netns>] [--limit N] [--json]`, zero disk writes), `bunker rm <name> [--purge-data] [-f|--force]` profile removal, two-stage graceful termination (`SIGTERM` -> 3 s -> `SIGKILL`) across `bunker kill`, `bunker down`, and `bunker-ui`, plus **`[PQ-PSK]`** post-quantum preshared-key and **`[System]`** external namespace badges.
  * **DNS & runtime mount hardening:** Private read-only `/run` tree inside `bunker exec` mount namespaces (preventing host `nscd`, `systemd-resolved`, or `avahi-daemon` service restarts from re-exposing host DNS sockets), `bunker doctor` `[6/6]` audit for `RuntimeDirectoryPreserve=yes` on `nscd.service`, and scalable vector branding (`Icon=bunkerdesk`).
* **`v1.2.1` - `v1.2.2` (Current Release: Wayland Tray Bridge, Desktop UX Polish & Package Metadata Hygiene):**
  * **Wayland `StatusNotifierItem` system tray bridge (`bunker`):** Pure-Rust D-Bus bridge (zero new crates) started automatically alongside the per-bunker session bus when `WAYLAND_DISPLAY` is set (`BUNKERDESK_SNI_BRIDGE` override; dormant on X11). Rejects `SCM_RIGHTS` Unix FD passing and `RegisterStatusNotifierHost`, returns empty `RegisteredStatusNotifierItems`, sets `NO_AUTO_START`, and forwards only allowlisted tray/menu interfaces.
  * **`bunker-ui` workflow & 5S refinements:** `[PQ-PSK]` badges and `Post-Quantum PSK: Active (256-bit)` row metadata for both active (including `[System]`) and saved WireGuard profiles, 3-tier non-blocking WireGuard duplicate detection in `+ New Bunker`, active-bunker `DEL` confirmation (`Tear Down & Delete` vs. `Delete Profile Only`), and selectable `PID <pid>  <comm>` process labels.
  * **Packaging & commercial alignment:** Maintainer-standard package descriptions across `.deb`, `.rpm`, `PKGBUILD`, `.xbps`, Nix, and `man` pages, plus `EULA.md` `v2.5` alignment with `https://konkinetics.com`.
* **`v1.3.0` (Planned: Guarded Sandbox for AI Agents & Local Development):**
  * Kernel **Landlock LSM** single-folder filesystem jail built into `bunker exec` (`--jail <dir>`, zero containers, zero root runtime), exposing only the selected project directory for writes while hiding `~/.ssh`, `~/.gnupg`, browser profiles, wallets, and personal documents.
  * In-bunker DNS + dynamic `nftables` **domain allow-list** blocking unauthorized domains and raw-IP bypasses without TLS MITM (with live Pro block notifications and allow controls in `bunker-ui` and `bunker policy`).
  * Direct no-VPN **`BunkerMode::Clearnet`** marked with a high-contrast **`DIRECT / REAL IP`** indicator, enabling local filesystem and domain-allow-list confinement immediately after installation without a VPN subscription *(R&D reserve `v1.3.x+`: isolated OpenVPN `.ovpn` `TCP/443` & `UDP/443`, external decoy API token gateway, and post-quantum `ML-DSA` v2 license keys)*.
* **`v2.0.0` (Planned Major: Dynamic Primary Desktop Session Bunker):**
  * Runs the primary graphical Linux desktop session inside a managed `netns: desktop` namespace under always-on VPN, supporting live switching between *Clearnet Sandbox* and *Shield Active* without closing open applications.
  * Pairs the VPN-protected desktop with dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking, payment gateways, and strict anti-VPN services, keeping real-IP applications topologically separated from the primary session.

---

## 4. Security Model for Process Execution

To prevent turning the privileged network daemon (`bunkerd`) into a local privilege-escalation or arbitrary command-execution surface:

* **`bunkerd` does not spawn user applications.** It is scoped strictly to kernel network namespace topology, WireGuard tunnel lifecycle, in-bunker DNS forwarding (`127.0.0.53:53`), RAM event logging, and `/proc` namespace-inode telemetry/signaling.
* **`bunker exec` acts as a minimal privilege-dropping execution wrapper:**
  1. Verifies target network namespace presence (and emits optional `--warn-offline` or host-daemon socket warnings when clients such as `docker`, `podman`, or `virsh` are invoked).
  2. Preserves required desktop and locale variables while redirecting XDG/browser profiles (`~/.local/share/bunkerdesk/env/<name>/`), starting a dedicated per-bunker D-Bus session bus (paired on Wayland with a narrow pure-Rust `StatusNotifierItem` tray bridge that blocks `SCM_RIGHTS` file descriptors and non-tray interfaces), and prepending ephemeral in-bunker URL opener shims to `$PATH`.
  3. Enters `/run/netns/<name>` via `libc::setns(fd, CLONE_NEWNET)`, creates a private mount namespace (`CLONE_NEWNS`), constructs a private read-only `/run` tree that masks host NSS/DNS socket directories (`nscd`, `systemd-resolved`, `avahi-daemon`) across host daemon restarts, and bind-mounts `/etc/netns/<name>/resolv.conf` read-only over `/etc/resolv.conf`.
  4. Permanently and irreversibly drops privileges back to the calling user (`initgroups`, `setresgid`, `setresuid`, `prctl(PR_SET_NO_NEW_PRIVS)`).
  5. Replaces the process image (`execvp`) with the target command.

---

## 5. Operational Advantages Over Containers

1. **No Filesystem Image Tax (Host-Native Execution):** Processes inside a BunkerDesk namespace use host binaries, GPU drivers, display servers, PipeWire audio, fonts, and hardware tokens directly, with no container rootfs images to rebuild or patch.
2. **Kernel Inode Process Tree & RAM Event Telemetry (`bunker ps`, `bunker events`, `bunker top`, `bunker-ui`):** Real-time `/proc` namespace-inode inspection lists every PID inside each bunker with `SIGSTOP` / `SIGCONT` and graceful two-stage termination (`SIGTERM` -> 3 s -> `SIGKILL`), paired with a 128-entry RAM-only tunnel lifecycle log.
3. **7-Line `systemd` Daemon Confinement (or 1-Line NixOS `confinedServices`):** Bind background daemons (`monerod`, `snowflake-proxy`, `transmission-daemon`, `libp2p-relay`) into headless bunkers using standard `NetworkNamespacePath=`, `TemporaryFileSystem=`, `BindReadOnlyPaths=`, and `InaccessiblePaths=` directives (see [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)).
4. **Broad Init & Distribution Portability (`v1.2.0+`):** Runs across `systemd`, `runit`, and `SysVinit` distributions without requiring container runtimes, cgroup v2 delegation, or rootless overlayfs mounts.
