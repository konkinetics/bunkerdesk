# BunkerDesk User Guide

**Version:** `v1.2.1`  
**Audience:** Linux desktop users, security engineers, and system administrators

BunkerDesk confines desktop applications, CLI workloads, and background system services inside dedicated Linux kernel network namespaces (`CLONE_NEWNET`) backed by IPv4-only WireGuard tunnels or offline loopback-only (`lo`) namespaces. Because network boundaries are enforced by kernel routing topology rather than host firewall scripts, a stalled or disconnected VPN tunnel leaves processes inside that namespace with **no route to physical host network interfaces**.

---

## Table of Contents

1. [How BunkerDesk Works](#1-how-bunkerdesk-works)
2. [Quick Start in 60 Seconds](#2-quick-start-in-60-seconds)
3. [Everyday Desktop Workflow in `bunker-ui` (Pro Edition)](#3-everyday-desktop-workflow-in-bunker-ui-pro-edition)
4. [Operational Recipes](#4-operational-recipes)
   - [Recipe 1: Daily Browsing, Messengers, and Torrents Without Link Leaks](#recipe-1-daily-browsing-messengers-and-torrents-without-link-leaks)
   - [Recipe 2: Running a Crypto Miner (`xmrig`) in a Dedicated Headless Bunker](#recipe-2-running-a-crypto-miner-xmrig-in-a-dedicated-headless-bunker)
   - [Recipe 3: Confining 24/7 Background System Services](#recipe-3-confining-247-background-system-services)
   - [Recipe 4: Confining Local AI Models and CLI Coding Agents](#recipe-4-confining-local-ai-models-and-cli-coding-agents)
   - [Recipe 5: Running Multiple Country Identities Side by Side](#recipe-5-running-multiple-country-identities-side-by-side)
5. [CLI Command, Isolation Flags, and Environment Reference](#5-cli-command-isolation-flags-and-environment-reference)
6. [Data Storage, Permissions, and Backups (XDG)](#6-data-storage-permissions-and-backups-xdg)
7. [Tunnel Resilience, Event Telemetry, and Troubleshooting](#7-tunnel-resilience-event-telemetry-and-troubleshooting)
8. [Pro Licensing, Documentation, and Support](#8-pro-licensing-documentation-and-support)
9. [Upcoming Roadmap Workflows (`v1.3.0` to `v2.0.0`)](#9-upcoming-roadmap-workflows-v130-to-v200)

---

## 1. How BunkerDesk Works

### Concept: Why Kernel Network Namespaces?

Linux workstation users often face a trade-off between global VPN scripts that disrupt LAN/SSH/banking workflows and full container stacks that add image maintenance and complicate desktop hardware passthrough. BunkerDesk isolates the network stack directly in the Linux kernel (`CLONE_NEWNET`):

| Capability | System-Wide VPN (`wg-quick` / NetworkManager) | Browser Proxy (`SOCKS5` / Extension) | Containers & VMs (`Docker` / `Podman` / `QEMU`) | BunkerDesk (`netns` + `bunkerd`) |
| :--- | :--- | :--- | :--- | :--- |
| **Behavior When VPN Drops** | Relies on firewall rules; race conditions during suspend/resume or Wi-Fi roaming can leak packets | Non-browser processes (or WebRTC/OS DNS calls) bypass the proxy | Depends on bridge and NAT rules per container | **Fail-Closed by Topology:** namespace contains only `lo` and `wg_*`; no physical NIC exists in its routing table |
| **Granularity** | Entire host (all-or-nothing) | Single proxy-aware app or browser | Per container image or guest VM | **Per application or per system service**; run multiple country VPNs, offline `lo`-only namespaces, and direct host apps concurrently |
| **Desktop & Hardware Overhead** | Native | Native | Separate rootfs images to patch; extra setup for Wayland/X11, PipeWire, GPU, and hardware tokens | **Host-native execution:** host binaries, GPU acceleration, audio, fonts, and USB tokens work directly |
| **DNS & IPv6 Isolation** | Shared `/etc/resolv.conf` can be overwritten by DHCP or captive portals | Frequent OS-level DNS bypasses | Custom bridge DNS | **In-bunker DNS forwarder (`127.0.0.53:53`)**, private read-only `/run` DNS socket isolation, per-mount `/etc/resolv.conf`, and disabled IPv6 |
| **Process & Lifecycle Visibility** | Cannot list which PIDs use the tunnel | None | Container-level process list | **Kernel namespace-inode `/proc` view & RAM event log:** inspect, freeze (`SIGSTOP`), resume (`SIGCONT`), or gracefully stop (`SIGTERM` -> 3 s -> `SIGKILL`) PIDs per bunker |

### Privilege-Separated Architecture

```text
Host OS (init_net)                    VPN Bunker (netns: work)             Air-Gap Bunker (netns: vault)
+------------------------------+      +-------------------------------+    +-------------------------------+
| Physical NIC (eth0 / wlan0)  |      | wg_work (IPv4 only, IPv6 off) |    | lo (127.0.0.1 only)           |
| Host routing table & DNS     |      | 127.0.0.53:53 (bunkerd DNS)   |    | No external interfaces        |
| Outer WireGuard UDP socket ->|======|-> Tunnel default route        |    | Offline (ENETUNREACH)         |
| bunkerd (scoped caps, no UI) |      | Private /run + sterile D-Bus  |    | Private /run + sterile D-Bus  |
+------------------------------+      +-------------------------------+    +-------------------------------+
```

BunkerDesk separates privileged network orchestration from unprivileged application execution:

* **`bunkerd` (system daemon):** Runs under `systemd`, `runit`, or `SysVinit` as the unprivileged `bunkerdesk` service user with scoped Linux capabilities (`NoNewPrivileges=true`). It manages `/run/netns/<name>` namespaces, IPv4 WireGuard interfaces, `[PQ-PSK]` preshared-key detection, in-bunker DNS forwarders (`127.0.0.53:53`), L2 tunnel self-healing, the 128-entry RAM-only event ring buffer, and `/proc` namespace-inode process signaling. **`bunkerd` does not execute user applications**, keeping the IPC socket free of arbitrary command-execution paths.
* **`bunker exec` (privilege-dropping execution wrapper):** Enters `/run/netns/<name>` via `setns(CLONE_NEWNET)`, creates a private mount namespace (`CLONE_NEWNS`), installs a private read-only `/run` tree masking host NSS/DNS sockets (`nscd`, `systemd-resolved`, `avahi-daemon`) alongside a read-only bind-mount of `/etc/netns/<name>/resolv.conf` over `/etc/resolv.conf`, **permanently and irreversibly drops privileges** back to your user (`initgroups`, `setresgid`, `setresuid`, `PR_SET_NO_NEW_PRIVS`), applies profile/D-Bus/Wayland-tray-bridge/URL-shim settings, and replaces itself (`execvp`) with the target command.

### Core Terminology

| Term | Meaning |
| :--- | :--- |
| **Bunker** | An isolated Linux kernel network namespace (`/run/netns/<name>`, `1..=15` ASCII characters `[a-zA-Z0-9_-]`) managed or monitored by BunkerDesk. |
| **WireGuard Mode** | IPv4-only VPN namespace with a dedicated `wg_*` interface, disabled IPv6, and a local DNS forwarder bound at `127.0.0.53:53` inside the namespace. |
| **Air-Gap Mode** | Offline loopback-only (`127.0.0.1`) network namespace with no external interfaces or routes; requires no VPN subscription or config file. |
| **`[PQ-PSK]` Badge** | Indicates a WireGuard bunker configured with a 256-bit `PresharedKey` for additional symmetric post-quantum resistance against recorded-traffic decryption. Shown for active tunnels (detected from redacted `wg show` metadata, including `[System]` bunkers) and in `bunker-ui` for stopped profiles saved with a non-empty `PresharedKey` in `sessions.json` (adding `Post-Quantum PSK: Active (256-bit)` to the row metadata tooltip; omitted for Air-Gap profiles). |
| **`[System]` Badge** | Indicates an active kernel network namespace that has no saved profile in your personal `sessions.json` (for example provisioned by NixOS `services.bunkerdesk.tunnels` or `ip netns add`). Replaces the legacy `[Ephemeral]` label. |
| **Profile Isolation** | Default per-bunker redirection of `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and Firefox-family browser profiles into `~/.local/share/bunkerdesk/env/<bunker>/` (`0700`) so isolated apps do not share cookies, caches, or single-instance locks with host apps. |
| **Dedicated Per-Bunker D-Bus & Wayland Tray Bridge** | Default private session bus spawned per bunker (`GTK_USE_PORTAL=0`), preventing GTK/Qt single-instance apps from handing off windows or URLs to an existing host-network process over your host D-Bus session bus. In Wayland sessions (`WAYLAND_DISPLAY`), `bunker exec` automatically starts a narrow pure-Rust `StatusNotifierItem` (`SNI`) bridge alongside this mini-bus so confined apps can show system tray icons and menus on the host panel without host session bus exposure (`SCM_RIGHTS` Unix FD passing is closed and rejected, `RegisteredStatusNotifierItems` returns `[]`, `RegisterStatusNotifierHost` is denied with `AccessDenied`, and `NO_AUTO_START` is set). |
| **In-Bunker URL Routing** | Ephemeral `$PATH` opener shims (`xdg-open`, `exo-open`, `gio`, `x-www-browser`, `sensible-browser`, `mimeapps.list`, `xfce4/helpers.rc`) injected by `bunker exec` so clicking `http://` or `https://` links inside a confined app launches a browser **inside the same bunker**. |

### Security Boundaries (What Is Isolated and What Is Not)

| Enforced by Kernel Topology & Default Wrapper | Depends on User Flags or Future Roadmap Layers |
| :--- | :--- |
| **L3/L4 host IP & IPv6 isolation:** Processes inside a bunker cannot access physical host NICs (`eth0`, `wlan0`) or IPv6 routes. | **Filesystem & display visibility (`v1.2.1`):** Processes run under your Linux UID and can read `$HOME` files (and X11 windows when running under X11). Kernel **Landlock LSM** single-folder filesystem jailing is planned for `v1.3.0`. |
| **Fail-closed tunnel drops:** If a WireGuard peer stalls, packets inside the bunker fail closed (`ENETUNREACH`) rather than falling back to clearnet. | **`--host-profile`:** Intentionally shares your normal `$HOME` application data (suitable for messengers, torrent clients, mail clients, and desktop wallets; avoid for compartmentalized web browsing). |
| **DNS & host resolver socket isolation:** Queries to `/etc/resolv.conf` or `127.0.0.53:53` stay inside the WireGuard tunnel, and private read-only `/run` masking blocks host `nscd`, `systemd-resolved`, and `avahi-daemon` sockets even across host service restarts. | **`--share-dbus`:** Intentionally exposes your host D-Bus session bus inside the bunker (can allow D-Bus-activated desktop apps to spawn on the host network if misused). |
| **Secrets hidden from `/proc/<pid>/cmdline`:** Variables passed via `-e` or `--env-file` are loaded from a consumed ephemeral `0600` file rather than command-line flags. | **Host daemon clients (`docker`, `podman`, `virsh`):** Connecting over a Unix socket to a host daemon causes that daemon to launch containers or VMs in the **host** network. `bunker exec` prints an automatic warning when these clients are invoked. |

---

## 2. Quick Start in 60 Seconds

### Prerequisites

* BunkerDesk `v1.2.1` is installed and your current login session belongs to the `bunkerdesk` group (see [`docs/INSTALL.md`](INSTALL.md)).

### Procedure

1. **Run the 6-point host readiness check:**
   ```bash
   bunker doctor
   ```

2. **Create an offline Air-Gap (`lo`-only) bunker or a WireGuard VPN bunker:**
   ```bash
   # Option A: Offline loopback-only bunker (no VPN config required)
   bunker new vault --air-gap

   # Option B: WireGuard VPN bunker from a standard .conf or .env file
   bunker new work --config ./mullvad-se.conf
   ```

3. **Launch commands inside each bunker:**
   ```bash
   # Verify external exit IPv4 inside the WireGuard bunker
   bunker exec --netns work curl -fsS https://ifconfig.me

   # Run a local HTTP server inside the offline Air-Gap bunker
   bunker exec --netns vault --no-dbus --minimal-env -- python3 -m http.server 8080
   ```

### Verification

* **WireGuard bunker (`work`):** Compare `curl -fsS https://ifconfig.me` on your host against `bunker exec -n work curl -fsS https://ifconfig.me`. The two IPv4 addresses differ.
* **Air-Gap bunker (`vault`):** Run `bunker exec -n vault ping -c 1 9.9.9.10`. It fails immediately with `Network is unreachable`.
* **Live status, processes, and RAM events:** Run `bunker status`, `bunker ps`, and `bunker events`: `work` reports `ONLINE` (plus `[PQ-PSK]` if your WireGuard config includes a `PresharedKey`), `vault` reports `AIR-GAP`, active PIDs appear under their respective namespaces, and recent `UP` transitions are listed in RAM.

---

## 3. Everyday Desktop Workflow in `bunker-ui` (Pro Edition)

`bunker-ui` (`bunkerdesk-ui` package) provides the desktop dashboard and pure-Rust D-Bus `StatusNotifierItem` system tray monitor (`Icon=bunkerdesk`). Starting `bunker-ui --tray` at login keeps idle CPU and memory usage minimal and triggers no Polkit prompts while minimized.

> **Note: Closing `bunker-ui` Keeps Your Bunkers Running**  
> Clicking the window close **`[X]`** button or **`Hide to Tray`** closes the GUI window process (freeing OpenGL memory) while keeping the tray monitor active. Even if you exit the UI completely (**`Quit BunkerDesk`** or `bunker ui quit`), all active VPN and Air-Gap namespaces, L2 tunnel self-healing, and running applications **continue operating under `bunkerd`**.

### Creating a Bunker (`+ New Bunker`)

1. Click **`+ New Bunker`** on the dashboard toolbar.
2. Select **`Mode:`**:
   * **`WireGuard VPN Tunnel`**: click **`Import Config (.conf/.env)`** to load a standard `wg-quick` / AirVPN `.conf` or BunkerDesk `.env` file (or paste fields manually). IPv6 addresses are stripped automatically; if `DNS IPv4:` is left blank, BunkerDesk defaults to unfiltered Quad9 (`9.9.9.10`).
   * **`Isolated Namespace (Air-Gap - no VPN)`**: provisions a loopback-only (`127.0.0.1`) namespace requiring no VPN keys or endpoints.
3. Review any **WireGuard duplicate or overlap notice** (non-blocking; checks normalized `Private Key`, client `IPv4 Address` without `/32` and excluding `127.0.0.1`, and case-insensitive `Peer Endpoint`, ignoring `Peer Public Key` and never printing secret material):
   * **Amber warning (exact config & endpoint overlap):** `Private Key` or client `IPv4` matches a saved profile **and** `Peer Endpoint` matches (re-importing the same tunnel config can cause handshake drops if both bunkers run simultaneously).
   * **Amber warning (active `[System]` IPv4 overlap):** Client `IPv4` matches an active `[System]` WireGuard bunker in the kernel.
   * **Neutral hint (shared key/IPv4 on another endpoint):** `Private Key` or client `IPv4` matches a saved profile with a different or empty `Peer Endpoint` (supported across distinct servers by several VPN providers, though concurrent use on single-session keys or colliding endpoints may drop handshakes).
4. Confirm **`Bunker Name:`** (`1..=15` ASCII letters, digits, `-`, or `_`; non-colliding names such as `vpn`, `vpn-2`, or `airgap` are suggested automatically) and optionally enter a **`Note (Opt):`** (UTF-8 supported).
5. Click **`Create & Bring Up`**. The ChaCha20-encrypted profile is saved to `sessions.json` (`0600`) and brought up immediately.

### Organizing Profiles: 5S Sorting, `Pin`, and `Autoconnect`

* **Pin to Top** (pin icon or right-click **`Pin to Top`** / **`Unpin`**): Anchors daily bunkers at the top of the table and exempts them from automatic LRU rotation.
* **LRU-5 Rotation:** Unpinned profiles retain the 5 most recently used entries automatically.
* **Autoconnect** (lightning bolt icon or right-click **`Autoconnect on Startup`**): Brings up the bunker automatically when `bunker-ui` connects to `bunkerd`.

### Launching Applications in One Click (`Start ▾` and `Shortcut Properties`)

The standard one-click launch workflow in `bunker-ui` is the **`Start ▾`** menu on each bunker row (also accessible via right-click -> **`Start`**):

1. **Top Zone (`MRU-4` Recent Apps):** Lists up to 4 applications most recently launched inside *that specific bunker*, preserving per-shortcut isolation flags and ChaCha20-encrypted environment variables.
2. **`Apps` Submenu (Auto-Discovered Desktop Catalog):** Scans installed `.desktop` entries in RAM, marks OS defaults with **`(Default)`**, archives older shortcuts beyond `MRU-4`, and applies role-based isolation defaults:
   * **Web browsers** (Firefox, LibreWolf, Floorp, Waterfox, Chromium, Brave, Chrome) default to **Isolated per-bunker profile + Dedicated per-bunker D-Bus**.
   * **Messengers, torrent clients, email clients, and crypto wallets** default to **`--host-profile` + Dedicated per-bunker D-Bus** so your existing chats, torrents, mail stores, and wallets remain accessible while network traffic stays inside the bunker.
   * **General desktop utilities** appear under **`Apps -> Other Apps`**.
3. **`Run Command...`:** Launches any custom CLI or GUI command with an optional display label, `KEY=VALUE` environment variables, and isolation toggles.
4. **`Terminal`:** Opens your desktop terminal emulator directly inside that bunker.

**Editing Saved Shortcuts (`Shortcut Properties`):** Right-click any item in the **`Start ▾`** `MRU-4` zone (or archived shortcuts under **`Apps`**) to open **`Shortcut Properties`**. You can edit the command, label, encrypted `KEY=VALUE` environment variables (`Env Vars`), environment mode (`Desktop / GUI` vs. `Minimal CLI`), profile mode (`Isolated in bunker` vs. `--host-profile`), D-Bus mode, or `--compat-snap`, then choose **`Save & Launch`**, **`Save`**, **`Remove`**, or **`Cancel`**.

### Wayland System Tray Icons vs. Taskbar / Dock Context Actions

In Wayland sessions (`WAYLAND_DISPLAY`), `bunker exec` automatically runs a narrow pure-Rust D-Bus `StatusNotifierItem` (`SNI`) bridge alongside each bunker's private session bus (on X11, confined apps use standard XEmbed without starting the bridge; override manually via `BUNKERDESK_SNI_BRIDGE`). Only allowlisted tray and menu interfaces (`org.kde.StatusNotifierItem`, `org.freedesktop.StatusNotifierItem`, `com.canonical.dbusmenu`, `Introspectable`, filtered `Properties`, and `Peer.Ping`) cross to your host panel; non-tray interfaces (`org.freedesktop.Application`, portals, `systemd1`) and `SCM_RIGHTS` file descriptors are rejected. When the app exits or you run `bunker down` / `bunker kill`, the host connection closes and the tray icon disappears cleanly.

> **Important (KDE Plasma 6 / Wayland): Quit via System Tray Icon or App Window, Not Taskbar Context Actions**  
> Right-clicking a confined app's **system tray icon** -> `Quit` routes through the `StatusNotifierItem` bridge and closes the bunkered process cleanly. By contrast, desktop **taskbar / dock** context-menu actions defined in system `.desktop` files with `DBusActivatable=true` (for example `[Desktop Action quit]` on Telegram's taskbar entry) are executed by the desktop shell directly on the **host** D-Bus session bus and can launch a new instance on your **host network**. Always close confined apps from inside the window (`Ctrl+Q`), from the **system tray icon** menu, or via `bunker-ui` / `bunker kill`.

### Custom Manual `.desktop` Launchers and Window Visual Marking

While **`Start ▾`** in `bunker-ui` (and `bunker exec` in the terminal) is the recommended way to launch isolated applications, experienced users sometimes create custom `.desktop` launchers under `~/.local/share/applications/` calling `Exec=bunker exec ...` directly.

> **Security Warning: Never Copy `DBusActivatable=true` or `[Desktop Action ...]`**  
> When writing a manual `.desktop` file, write a minimal `[Desktop Entry]` from scratch instead of copying a system launcher from `/usr/share/applications/`. **Do not include `DBusActivatable=true` or `[Desktop Action ...]` sections.** On GNOME and KDE Plasma, `DBusActivatable=true` instructs the desktop shell to ignore the `Exec=` line completely and activate the application over the host D-Bus session bus, spawning the window directly on your **unisolated host network**.

Minimal safe manual launcher example (`~/.local/share/applications/firefox-work-bunker.desktop`):

```ini
[Desktop Entry]
Type=Application
Name=Firefox (Work Bunker)
Exec=bunker exec --netns work -e GTK_THEME=Adwaita:dark -- firefox
Icon=bunkerdesk
Terminal=false
Categories=Network;WebBrowser;
```

* **Visual Window Marking (`GTK_THEME`):** Passing `-e GTK_THEME=Adwaita:dark` (either in `bunker exec`, in a manual `.desktop` file, or inside `Shortcut Properties` -> `Env Vars` as `GTK_THEME=Adwaita:dark`) gives GTK applications running inside a bunker a distinct dark window chrome compared to light-themed host windows.

### Dashboard Badges, Row Controls, and Process Tree

| UI Element | Meaning / Action |
| :--- | :--- |
| **System Tray Badge (`2/2` green / red)** | HiDPI counter showing `[healthy / total]` active bunkers (including active Air-Gap namespaces). Green when all active bunkers are healthy; red if any VPN tunnel is degraded or `bunkerd` is offline. |
| **Header Badge (`[ PRO ]` / `[ UNREGISTERED ]`)** | Displays offline license registration status next to `// MONITOR`. Click to inspect license details or activate a `.lic` key. |
| **`ONLINE` / `AIR-GAP` / `OFFLINE` / `DOWN`** | Current bunker state. If an active WireGuard tunnel loses reachability, the row highlights and the status banner turns amber (**`TUNNEL DEGRADED: <names>`**). `AIR-GAP` namespaces are offline by design and do not trigger degradation alerts. |
| **`[PQ-PSK]` Badge** | Shown on active WireGuard bunkers (via `bunkerd` telemetry, including `[System]` tunnels) and stopped profiles saved with a 256-bit post-quantum `PresharedKey` in `sessions.json`. Also adds `Post-Quantum PSK: Active (256-bit)` to the row metadata tooltip (omitted for Air-Gap profiles). |
| **`[System]` Badge** | Marks an active kernel namespace without a saved profile in `sessions.json` (for example a declarative NixOS tunnel or `ip netns` namespace). |
| **Clickable `[i]` Note Icon** | Shows your note on hover and opens **`Edit Note`** on click, supported for both saved profiles and **`[System]`** bunkers (stored in `bunker_notes` without modifying `/etc`). |
| **`IP?` / `[CC IP]` Badge** | Runs a manual, on-demand external exit IP / country / ASN query inside that WireGuard bunker (`curl`, zero background polling). Click again or right-click to copy or refresh. |
| **Double-Click Bunker Row** | Expands or collapses the live `/proc` process tree for that namespace, displaying mouse-selectable `PID <pid>  <comm>` labels in the left column alongside per-PID **`STOP`** (`SIGSTOP`), **`RESUME`** (`SIGCONT`), and two-stage **`KILL`** (`SIGTERM` -> 3 s -> `SIGKILL`) controls. |
| **`UP` / `DOWN` / `RECON` / `DEL`** | Bring up a saved profile (**`UP`**), gracefully stop processes and tear down an active namespace (**`DOWN`**), refresh WireGuard peer endpoints in place without closing apps (**`RECON`**, shown when degraded), or delete a saved profile (**`DEL`**). On an active bunker, **`DEL`** offers **`Tear Down & Delete`** (runs `DownBunker` and removes the profile, shortcut history, and note) or **`Delete Profile Only`** (removes the saved profile while keeping the kernel tunnel active as `[System]`). |

### Storage Security Mode, Clipboard, and Timestamps

* **`Storage Security` Spoiler** (collapsed by default in the toolbar / `+ New Bunker` screen and guarded by a confirmation modal):
  * **`Portable Keyfile` (default for new stores in `v1.2.0+`):** Encrypts WireGuard keys and shortcut `Env Vars` in `sessions.json` (`0600`) with IETF ChaCha20 using a random 256-bit key stored in `~/.local/state/bunkerdesk/.vault.key` (`0600`). Survives OS reinstallations when `$HOME` is backed up and works across all distributions, including hosts without `/etc/machine-id` (Void Linux, Devuan 6).
  * **`Machine-Bound` (optional):** Derives the 256-bit ChaCha20 key from `/etc/machine-id` and your numeric UID (selectable on hosts with a persistent `/etc/machine-id`; disabled automatically when `/etc/machine-id` is absent). Copying `sessions.json` to another OS installation leaves secrets unreadable unless switched back to `Portable Keyfile` first.
* **Layout-Independent Clipboard:** `Ctrl+C`, `Ctrl+X`, `Ctrl+V`, `Ctrl+A`, and `Shift+Insert` bind to physical keycodes so shortcuts work identically across Latin and non-Latin keyboard layouts. Every text input also supports right-click `Paste` / `Copy` / `Cut` / `Clear`, and status banners can be copied on click.
* **Local Time Display vs. UTC License Validation:** Session, event, and process timestamps in `bunker-ui`, `bunker events`, `bunker top`, and `bunker license` follow your OS locale (`LC_ALL` -> `LC_TIME` -> `LANG`) and timezone (`TZ`), whereas offline `Ed25519` license expiration dates (when present) are checked strictly against `UTC YYYY-MM-DD`.

---

## 4. Operational Recipes

### Recipe 1: Daily Browsing, Messengers, and Torrents Without Link Leaks

**Goal:** Compartmentalize a web browser in its own per-bunker profile while running a messenger or torrent client against your existing host data, keeping every clicked link inside **the same VPN bunker**.

#### Prerequisites

* An active or saved WireGuard bunker profile named `vpn`.
* `firefox` (or another browser) and `telegram-desktop` / `transmission-gtk` installed on the host.

#### Procedure

1. **Bring up the VPN bunker:**
   ```bash
   bunker up vpn
   ```

2. **Launch the browser with default profile and D-Bus isolation:**
   ```bash
   bunker exec --netns vpn firefox
   ```

3. **Launch your messenger or torrent client with `--host-profile`:**
   ```bash
   bunker exec --netns vpn --host-profile -- telegram-desktop
   bunker exec --netns vpn --host-profile -- transmission-gtk
   ```
   `bunker exec` prepends per-bunker opener shims (`xdg-open`, `exo-open`, `gio`, `x-www-browser`, `sensible-browser`, `mimeapps.list`, and `xfce4/helpers.rc`) so clicking an `http://` or `https://` link inside Telegram or Transmission opens inside `vpn`'s browser instead of escaping to your host session, and bridges tray icons on Wayland automatically. *(To select a specific browser binary when multiple browsers are installed, pass `-e BUNKERDESK_BROWSER=librewolf`. When closing Telegram on Wayland, use `Ctrl+Q`, its system tray icon menu, or `bunker kill` rather than desktop taskbar/dock `.desktop` actions.)*

#### Verification

Click any HTTPS link inside the confined messenger, then run `bunker ps`: both the messenger PID and the browser PID appear under `vpn`.

---

### Recipe 2: Running a Crypto Miner (`xmrig`) in a Dedicated Headless Bunker

**Goal:** Route mining traffic through a dedicated headless WireGuard bunker without exposing pool URLs or wallet addresses in `/proc/<pid>/cmdline` (`ps aux`), while retaining instant freeze/resume control during interactive desktop work.

#### Prerequisites

* A WireGuard configuration file (`./wg-miner.conf`) and `xmrig` installed on the host.

#### Procedure

1. **Create a headless bunker and a `0600` secret environment file:**
   ```bash
   bunker new miner-vpn --config ./wg-miner.conf --headless

   install -m 0600 /dev/null ~/.config/bunkerdesk/xmrig.env
   cat <<'EOF' > ~/.config/bunkerdesk/xmrig.env
   XMR_POOL=pool.example.org:443
   XMR_WALLET=4YourWalletAddressHere
   EOF
   ```

2. **Start the miner in your preferred privilege mode:**
   * **Option A (Unprivileged Mode via `bunker exec`):** Drops privileges immediately (`PR_SET_NO_NEW_PRIVS`), suitable when Huge Pages are pre-allocated on the host:
     ```bash
     bunker exec --netns miner-vpn --no-dbus --minimal-env \
       --env-file ~/.config/bunkerdesk/xmrig.env \
       -- sh -c 'exec xmrig -o "$XMR_POOL" -u "$XMR_WALLET" --tls --donate-level=1'
     ```
   * **Option B (Root Hardware-Tuning Mode for CPU MSR & dynamic Huge Pages):** Because `bunker exec` enforces `PR_SET_NO_NEW_PRIVS` by design, workloads requiring `root` MSR access can enter the **same** BunkerDesk-managed namespace via `sudo ip netns exec`:
     ```bash
     sudo ip netns exec miner-vpn sh -c \
       'set -a; . "$1"; set +a; exec xmrig -o "$XMR_POOL" -u "$XMR_WALLET" --tls --donate-level=1' \
       _ "$HOME/.config/bunkerdesk/xmrig.env"
     ```

3. **Monitor, pause, resume, or gracefully stop the workload** (works for both Option A and Option B because `bunkerd` matches `/proc` namespace inodes and holds `CAP_KILL`):
   ```bash
   bunker top                 # Live terminal monitor (Pro)
   bunker stop miner-vpn      # Freeze immediately (SIGSTOP) during a call
   bunker resume miner-vpn    # Resume (SIGCONT) without dropping the pool socket
   bunker kill miner-vpn      # Graceful SIGTERM -> 3 s -> SIGKILL shutdown
   ```

#### Verification

Run `bunker ps`: `xmrig` appears under `miner-vpn` (`Running` or `Paused`), and `ps aux | grep xmrig` shows shell variable names rather than your wallet address.

---

### Recipe 3: Confining 24/7 Background System Services

**Goal:** Bind a background `systemd` service (`monerod`, `snowflake-proxy`, `transmission-daemon`, or `libp2p-relay`) into a headless bunker (`vpn-relay`) so it starts at boot, uses isolated tunnel DNS, exposes zero listening ports on your physical NIC, and stops automatically if the tunnel unit stops.

#### Prerequisites

* A `systemd`-based Linux host (NixOS or standard FHS distribution) with a headless tunnel `vpn-relay`.

#### Procedure

##### Part A: 1-Line NixOS Confinement or 7-Line `systemd` Drop-In

On **NixOS**, bind any `systemd` service in one line via `services.bunkerdesk.confinedServices` (which configures all mount, DNS, and `nscd` `RuntimeDirectoryPreserve=yes` dependencies automatically):

```nix
services.bunkerdesk = {
  enable = true;
  tunnels.vpn-relay = { configFile = "/etc/nixos/secrets/vpn-relay.conf"; headless = true; };
  confinedServices = { monero = "vpn-relay"; snowflake-proxy = "vpn-relay"; };
};
```

On **standard FHS `systemd` distributions**, create a `Type=oneshot` (`RemainAfterExit=yes`) unit `bunkerdesk-tunnel-vpn-relay.service` running `bunker up --netns vpn-relay --headless --config /etc/bunkerdesk/vpn-relay.conf` after `bunkerd.service`, then add a 7-line drop-in at `/etc/systemd/system/<service>.service.d/bunker.conf`:

```ini
[Unit]
BindsTo=bunkerdesk-tunnel-vpn-relay.service
After=bunkerdesk-tunnel-vpn-relay.service

[Service]
NetworkNamespacePath=/run/netns/vpn-relay
TemporaryFileSystem=/run/systemd/resolve:ro,mode=0755
BindReadOnlyPaths=/etc/netns/vpn-relay/resolv.conf:/etc/resolv.conf -/etc/netns/vpn-relay/resolv.conf:/run/systemd/resolve/stub-resolv.conf -/etc/netns/vpn-relay/resolv.conf:/run/systemd/resolve/resolv.conf
InaccessiblePaths=-/run/nscd -/var/run/nscd -/run/avahi-daemon
NoNewPrivileges=true
```

> **Note on Host `nscd.service`:** If your host runs `nscd.service` with `RuntimeDirectory=nscd`, add a drop-in on `nscd.service` setting `RuntimeDirectoryPreserve=yes` so restarting `nscd` on the host does not detach `InaccessiblePaths=-/run/nscd` inside long-running confined services. `bunker doctor` Check `[6/6]` audits this automatically.

**Service-specific hardening tips:**
* **`monerod` (pruned Monero node):** Bind P2P inside the tunnel (`--p2p-bind-ip=0.0.0.0`), restrict RPC to bunker loopback (`--rpc-bind-ip=127.0.0.1 --rpc-bind-port=18081 --no-igd`), and set `TimeoutStopSec=90s` for clean LMDB shutdown.
* **`snowflake-proxy`:** Combine with `DynamicUser=true`, `PrivateTmp=true`, and `ProtectHome=true`.
* **`transmission-daemon` / `libp2p-relay`:** Listening TCP/QUIC ports exist only inside `vpn-relay` and do not bind on host `eth0`/`wlan0`.

##### Part B: Connecting a Desktop Wallet to a Bunker-Bound Node

Because `monerod` listens on `127.0.0.1:18081` **inside `vpn-relay`**, host-network processes cannot probe its RPC port. Launch your desktop wallet (such as Feather Wallet) inside the same namespace:

```bash
bunker exec --netns vpn-relay --host-profile -- feather
```

Point the wallet to `127.0.0.1:18081` to communicate over `vpn-relay`'s isolated loopback.

#### Verification

Run `ss -tulnp` on the host: port `18081` is absent. Run `bunker exec -n vpn-relay --no-dbus --minimal-env ss -tulnp`: `monerod` (`127.0.0.1:18081`) and `bunkerd` DNS (`127.0.0.53:53`) are listening inside `vpn-relay`.

---

### Recipe 4: Confining Local AI Models and CLI Coding Agents

**Goal:** Run local LLM inference with no external network route in an offline Air-Gap (`lo`-only) namespace, or run an online CLI coding agent inside a dedicated WireGuard bunker with hidden API credentials in `v1.2.1`.

#### Prerequisites

* `ollama` / `llama-server` (for Option A) or an online CLI coding tool and WireGuard bunker `ai-work` (for Option B).

#### Procedure

##### Option A: Offline Local LLM (`ollama` / `llama-server`) in Air-Gap Mode

1. **Create an offline Air-Gap (`lo`-only) bunker:**
   ```bash
   bunker new ai-offline --air-gap
   ```
2. **Start the inference server inside `ai-offline`** (bound to isolated `127.0.0.1:11434`):
   ```bash
   bunker exec --netns ai-offline --no-dbus --minimal-env -- ollama serve
   ```
3. **Query the model from a second terminal attached to `ai-offline`:**
   ```bash
   bunker exec --netns ai-offline --no-dbus --minimal-env -- ollama run llama3
   ```

##### Option B: Online CLI Coding Agent in a Dedicated WireGuard Bunker (`v1.2.1`)

1. **Store API credentials in a `0600` file** outside shell history and `ps` arguments:
   ```bash
   install -m 0600 /dev/null ~/.config/bunkerdesk/ai-agent.env
   printf 'OPENAI_API_KEY=sk-...\n' > ~/.config/bunkerdesk/ai-agent.env
   ```
2. **Launch your development shell inside `ai-work` with `--warn-offline`:**
   ```bash
   bunker exec --netns ai-work --warn-offline \
     --env-file ~/.config/bunkerdesk/ai-agent.env \
     -- bash
   ```

> **Note on Filesystem Access (`v1.2.1` vs. `v1.3.0`):** In `v1.2.1`, processes inside `ai-offline` and `ai-work` have isolated network stacks but still run with your user's normal `$HOME` filesystem visibility. Kernel **Landlock LSM** single-folder filesystem jailing (`bunker exec --jail <dir>`) and dynamic DNS/`nftables` domain allow-lists are scheduled for `v1.3.0` (see [Section 9](#9-upcoming-roadmap-workflows-v130-to-v200)).

#### Verification

In Option A, `bunker exec -n ai-offline curl -I https://example.com` fails immediately with no route, while `ollama run` responds over `ai-offline`'s local loopback.

---

### Recipe 5: Running Multiple Country Identities Side by Side

**Goal:** Operate two independent browser sessions (for example Switzerland and Sweden) simultaneously on one screen with separate cookies, separate browser processes, and separate tunnel DNS resolvers.

#### Prerequisites

* Two WireGuard configuration files (`./wg-ch.conf` and `./wg-se.conf`).

#### Procedure

1. **Create and bring up both WireGuard bunkers:**
   ```bash
   bunker new vpn-ch --config ./wg-ch.conf
   bunker new vpn-se --config ./wg-se.conf
   ```
2. **Launch a browser instance in each bunker** (optionally marking one with a dark GTK theme):
   ```bash
   bunker exec --netns vpn-ch firefox &
   bunker exec --netns vpn-se -e GTK_THEME=Adwaita:dark -- firefox &
   ```
   BunkerDesk assigns separate `0700` profile trees (`~/.local/share/bunkerdesk/env/vpn-ch/firefox-profile` and `.../vpn-se/firefox-profile`) and separate D-Bus session buses automatically.

#### Verification

Click **`IP?`** on both rows in `bunker-ui` (or run `bunker exec -n vpn-ch curl -fsS https://ifconfig.me` and `bunker exec -n vpn-se curl -fsS https://ifconfig.me`): each bunker reports its respective country exit IPv4.

---

## 5. CLI Command, Isolation Flags, and Environment Reference

### 5.1 `bunker` Subcommands Summary

Run `bunker --help` or `bunker help <command>` for built-in usage examples.

| Command | Edition | Description |
| :--- | :--- | :--- |
| `bunker [status]` | Open Core | Show live interface state, assigned tunnel IPv4, probe target, `[PQ-PSK]` / `[System]` badges, and L2/L3 health hints. |
| `bunker ps [--json]` | Open Core | List active bunkers and every process inside each namespace (`PID`, `Running`/`Paused` state, command line) in text or JSON. |
| `bunker events [<netns>] [-n\|--netns <name>] [-l\|--limit <N>] [--json]` | Open Core | Query the 128-entry RAM-only ring buffer in `bunkerd` for recent tunnel lifecycle events (`UP`, `DOWN`, `DEGRADED`, `L2_HEALED`, `L3_RECONNECTED`) in local time or JSON. |
| `bunker ping` | Open Core | Send an IPC heartbeat to `bunkerd` and verify `PONG` liveness. |
| `bunker doctor [--fix]` | Open Core | Run the 6-point host readiness, secret permission (`0600`/`0700`), and host NSS/DNS socket isolation audit (`--fix` repairs file and directory permissions). |
| `bunker new <alias> (--config <path> \| --air-gap) [--headless] [--force]` | Open Core | Save an encrypted WireGuard or Air-Gap profile to `sessions.json` (`0600`) and bring up the namespace immediately (`--force` overwrites an existing alias). |
| `bunker up [<alias>] [--netns <name>] [--config <file> \| --air-gap] [--headless]` | Open Core | Activate a saved bunker alias or provision a namespace directly from a config file or `--air-gap` (default netns: `vpn`). |
| `bunker reconnect [<alias_or_netns>]` | Open Core | Re-resolve the WireGuard peer endpoint on the host network and refresh the tunnel and DNS forwarder in place without closing open apps. |
| `bunker down [<netns_name>]` | Open Core | Gracefully stop processes inside the bunker (`SIGTERM` -> 3 s -> `SIGKILL`), stop the DNS forwarder, remove the WireGuard interface and `/etc/netns/<name>`, and delete the namespace (default: `vpn`). |
| `bunker rm <name> [--purge-data] [-f\|--force]` | Open Core | Remove a saved profile, app shortcut history, and standalone note from `sessions.json` (`--force` tears down an active namespace first; `--purge-data` also deletes `~/.local/share/bunkerdesk/env/<name>/`, which is preserved by default). |
| `bunker import <file.conf\|file.env> [-o\|--out <path>]` | Open Core | Inspect a WireGuard `.conf` or BunkerDesk `.env` profile (redacting private keys and stripping IPv6) and optionally write the converted format with `0600` permissions. |
| `bunker exec [OPTIONS] [--] <command> [args...]` | Open Core | Enter a bunker namespace, isolate `/run` DNS sockets and `/etc/resolv.conf`, drop privileges irreversibly (`PR_SET_NO_NEW_PRIVS`), and execute `<command>`. |
| `bunker stop [<netns>] [--netns <name>] [--pid <PID>]` | Open Core | Freeze (`SIGSTOP`) a specific PID or all processes inside a bunker namespace. |
| `bunker resume [<netns>] [--netns <name>] [--pid <PID>]` | Open Core | Resume (`SIGCONT`) a frozen PID or all frozen processes inside a bunker namespace. |
| `bunker kill [<netns>] [--netns <name>] [--pid <PID>] [-f\|--force]` | Open Core | Terminate a PID or all processes in a bunker gracefully (`SIGTERM` -> 3 s -> `SIGKILL`), or send `SIGKILL` immediately when `-f`/`--force` is specified. |
| `bunker ui <show\|quit>` | Open Core | Focus/restore or cleanly exit a running per-user `bunker-ui` instance over the UI control socket. |
| `bunker storage [status [--json] \| set <machine-bound\|portable>]` | Open Core | Inspect or switch the ChaCha20 encryption key mode for `sessions.json` (`Portable Keyfile` `.vault.key` default vs. `Machine-Bound` `/etc/machine-id` + UID). |
| `sudo bunker setup` | Open Core | One-time host gateway setup installing `/etc/sudoers.d/zz-bunkerdesk` (`0440`, validated via `visudo -cf`) on FHS Linux, or printing the NixOS configuration snippet. |
| `bunker top [--interval <secs>]` | **Pro** | Live auto-refreshing ANSI terminal monitor showing active bunkers, badges, tunnel health, local timestamps, and process trees (default: `2` s). |
| `bunker license [status \| activate <path.lic>]` | **Pro** | Verify offline `Ed25519` Pro registration status or install a `.lic` key into `~/.config/bunkerdesk/pro.lic` (`0600`). |

### 5.2 `bunker exec` Isolation Flags Reference

| Flag | Effect | Typical Use Case |
| :--- | :--- | :--- |
| *(default, no profile/D-Bus flags)* | Per-bunker XDG & Firefox-family profile directory + dedicated per-bunker D-Bus (with automatic Wayland `StatusNotifierItem` tray bridge) + in-bunker URL opener shims. | **Web browsers** and separated desktop identities. |
| `-n, --netns <name>` | Target bunker namespace (defaults to `vpn` if omitted). | Targeting a specific bunker on every `bunker exec` call. |
| `--host-profile` | Uses your normal `$HOME` XDG and application directories while keeping network, dedicated per-bunker D-Bus (with Wayland `StatusNotifierItem` tray bridge), and URL opener shim isolation. | **Messengers, torrent clients, email clients, and desktop crypto wallets.** |
| `--no-dbus` | Blocks D-Bus (`unix:path=/dev/null`) without spawning a per-bunker `dbus-daemon` or tray bridge. | CLI tools, scripts, and lightweight GUI apps that do not use D-Bus. |
| `--minimal-env` | Passes only minimal CLI/locale/TLS variables (`PATH`, `TERM`, `LANG`, `TZ`, `SSL_CERT_FILE`), implies `--no-dbus`, and omits display/audio variables. | **Headless CLI tools, coding agents, `curl`, miners, and local servers (`ollama`).** |
| `--share-dbus` | Forwards your host `DBUS_SESSION_BUS_ADDRESS` into the bunker. | Specialized desktop integrations where host session bus access is explicitly required. |
| `--compat-snap` | Enables Canonical Snap / AppArmor confinement adaptations (`~/snap/<pkg>/common/bunkerdesk-<netns>` and Snap D-Bus `OpenURI` proxy). Auto-detected when `<command>` resolves to a Snap binary. | Custom shell wrappers invoking Ubuntu Snap packages. |
| `-e, --env <KEY[=VAL]>` | Injects `KEY=VAL` (or imports `KEY` from caller environment) via a consumed ephemeral `0600` file hidden from `ps`. | Per-launch overrides such as `-e BUNKERDESK_BROWSER=librewolf` or `-e GTK_THEME=Adwaita:dark`. |
| `--env-file <path>` | Loads `KEY=VALUE` pairs from `<path>` without exposing secrets in `/proc/<pid>/cmdline`. | **API tokens, mining pool credentials, and service secrets.** |
| `--warn-offline` | Prints an amber warning banner to `stderr` if the target WireGuard bunker is degraded or offline. | Interactive CLI shells where immediate notice of a stalled tunnel is useful. |
| `--` | Ends `bunker exec` flag parsing and passes all remaining arguments verbatim to `<command>`. | `bunker exec -n work -- firefox --help` |

### 5.3 Environment Variables Reference

| Variable | Read By | Purpose |
| :--- | :--- | :--- |
| `BUNKERDESK_LICENSE_FILE` | `bunker`, `bunker-ui` | Explicit path override for the offline Pro `.lic` file (checked before `~/.config/bunkerdesk/pro.lic` and `/etc/bunkerdesk/pro.lic`). |
| `BUNKERDESK_BROWSER` | `bunker` (URL opener shim) | Browser executable name or path launched inside the bunker when a confined app opens an `http://` or `https://` link. |
| `BUNKERDESK_SNI_BRIDGE` | `bunker` (`bunker exec`) | Force-enable (`1`, `true`, `on`, `yes`) or disable (`0`, `false`, `off`, `no`) the narrow D-Bus `StatusNotifierItem` system tray bridge alongside the per-bunker session bus (enabled automatically when `WAYLAND_DISPLAY` is set; dormant by default on X11). |
| `BUNKER_SOCKET` | `bunkerd`, `bunker`, `bunker-ui` | Override path for the `bunkerd` Unix Domain Socket (default: `/run/bunkerdesk/daemon.sock`). |
| `BUNKER_UI_SOCKET` | `bunker`, `bunker-ui` | Override path for the per-user UI control socket (default: `$XDG_RUNTIME_DIR/bunkerdesk-ui.sock`, fallback `/tmp/bunkerdesk-<uid>/bunkerdesk-ui.sock`). |
| `LC_ALL`, `LC_TIME`, `LANG`, `TZ` | `bunker`, `bunker-ui` | Controls locale date/time formatting and local timezone offset for displayed timestamps. |

---

## 6. Data Storage, Permissions, and Backups (XDG)

BunkerDesk follows the XDG Base Directory specification and enforces `0700` directory and `0600` file permissions across persistent user paths.

### Directory and File Layout

| Path | Mode | Contents | Back Up? |
| :--- | :--- | :--- | :--- |
| `~/.config/bunkerdesk/` | `0700` | User configuration directory and optional `*.env` files | **Yes** |
| `~/.config/bunkerdesk/pro.lic` | `0600` | Activated offline `Ed25519` Pro license key (or system-wide `/etc/bunkerdesk/pro.lic`) | **Yes** |
| `~/.local/state/bunkerdesk/` | `0700` | Persistent encrypted session state directory | **Yes** |
| `~/.local/state/bunkerdesk/sessions.json` | `0600` | Saved bunker profiles, ChaCha20-encrypted WireGuard keys, `MRU-4` app shortcuts (with encrypted `custom_env`), and standalone `[System]` bunker notes (`bunker_notes`) | **Yes** |
| `~/.local/state/bunkerdesk/.vault.key` | `0600` | Random 256-bit ChaCha20 vault key (created **by default** for new stores in `Portable Keyfile` mode) | **Yes** (required alongside `sessions.json` to decrypt portable backups) |
| `~/.local/state/bunkerdesk/ui_eval.json` | `0600` | Unregistered Pro evaluation dashboard open counter | Optional |
| `~/.local/share/bunkerdesk/env/<bunker>/` | `0700` | Per-bunker isolated app profiles (`config/`, `data/`, `cache/`, `firefox-profile/`) | **Yes** (**exclude `cache/`**) |
| `~/snap/<browser>/common/bunkerdesk-<bunker>/` | `0700` | Per-bunker Firefox-family profiles on Ubuntu systems using Canonical Snap browsers | Optional (Ubuntu Snap only) |
| `/run/bunkerdesk/` | `0750` | Volatile RAM IPC socket (`daemon.sock`, `0660`), `daemon.sock.lock` `flock` guard, PID file (SysVinit), and volatile `0600` `managed_tunnels.bin` registry (holds zero cryptographic keys) | **No** (RAM-only `tmpfs`) |
| `/run/netns/<bunker>` & `/etc/netns/<bunker>/` | `0755` | Kernel network namespace mount points and per-bunker `resolv.conf` | **No** (created dynamically) |

### Backup Exclusion Rules (`restic` and `borg`)

Browser caches under `~/.local/share/bunkerdesk/env/*/cache/` can reach several gigabytes and hold no irreplaceable state. Exclude them from scheduled backups:

* **Restic** (`--exclude-file`):
  ```text
  .local/share/bunkerdesk/env/*/cache
  .local/share/bunkerdesk/env/*/cache/**
  ```

* **BorgBackup** (`--exclude-from`):
  ```text
  sh:**/.local/share/bunkerdesk/env/*/cache
  sh:**/.local/share/bunkerdesk/env/*/cache/**
  ```

### Migrating Profiles to a Reinstalled OS or New Host

1. Verify your storage encryption mode before backing up:
   ```bash
   bunker storage status
   ```
   New `v1.2.0+` installations already default to **`Portable Keyfile`** mode (`.vault.key` exists). If your store was previously switched to `Machine-Bound` (or created under `v1.1.x` defaults), run `bunker storage set portable` first so `.vault.key` (`0600`) is generated and `sessions.json` is re-encrypted for cross-host portability.
2. Back up `~/.config/bunkerdesk/`, `~/.local/state/bunkerdesk/` (including both `sessions.json` and `.vault.key`), and `~/.local/share/bunkerdesk/env/` (excluding `cache/`).
3. After restoring onto the target machine, run `bunker doctor --fix` to verify `0700`/`0600` permissions.

---

## 7. Tunnel Resilience, Event Telemetry, and Troubleshooting

### 3-Tier Tunnel Resilience (`L1` / `L2` / `L3`) and `bunker events`

Laptop suspend/resume cycles, Wi-Fi roaming, and NAT timeouts are handled across three layers, with every transition recorded in `bunkerd`'s 128-entry RAM-only ring buffer (zero disk writes):

* **L1 (Topological Fail-Closed Boundary):** If an upstream WireGuard peer drops mid-transfer, processes inside the bunker have no physical NIC or fallback clearnet route in their namespace routing table.
* **L2 (Fast Stabilization & Automatic Backoff Self-Healing):** After daemon startup, resume from sleep, `bunker up`, or detected reachability loss (`DEGRADED`), `bunkerd` runs a fast stabilization window (`6 x 3 s` probes) before returning to low-power idle intervals (`30 s` / `3600 s`), refreshing peer endpoints with exponential backoff (`5 s -> 15 s -> 30 s -> 60 s`) and logging `L2_HEALED` upon recovery.
* **L3 (Live Manual Reconnect, `RECON`):** When an upstream endpoint DNS record rotates or a captive Wi-Fi portal finishes authentication, click **`RECON`** in `bunker-ui` (or run `bunker reconnect <name>`). `bunkerd` re-resolves the hostname on the host network, updates the WireGuard peer and DNS forwarder in place without closing open sockets or tabs, and logs `L3_RECONNECTED`.

Inspect recent lifecycle transitions in RAM at any time:

```bash
bunker events
bunker events work --limit 20
bunker events --json
```

### Troubleshooting Reference

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| **Bunker row shows `OFFLINE` (`TUNNEL DEGRADED` banner) after wake or Wi-Fi switch** | NAT mapping expired during suspend or Wi-Fi roaming was still completing. | Wait 5 to 15 seconds for L2 self-healing (`bunker events` logs `L2_HEALED`), or click **`RECON`** / run `bunker reconnect <name>`. |
| **Closing a confined app (such as Telegram) from the desktop taskbar/dock context menu launches a new instance on the host network** | System `.desktop` file defines `DBusActivatable=true` and `[Desktop Action quit]`, which the desktop shell executes on the host D-Bus session bus. | Quit confined apps from inside the application window (`Ctrl+Q`), from the **system tray icon** menu (bridged safely via `StatusNotifierItem`), or via `bunker-ui` / `bunker kill`. |
| **Manually created `.desktop` launcher opens the app on the host network instead of the bunker** | The `.desktop` file was copied from `/usr/share/applications/` and still contains `DBusActivatable=true`. | Remove `DBusActivatable=true` and all `[Desktop Action ...]` sections from your custom `.desktop` file (or launch apps directly from **`Start ▾`** in `bunker-ui`). |
| **DNS resolution fails inside an Ubuntu Snap browser** | Snap confinement constructs its own AppArmor mount namespace expecting `127.0.0.53:53`. | Ensure the WireGuard bunker was brought up by `bunkerd` (which binds the in-bunker DNS forwarder on `127.0.0.53:53`). If using a custom wrapper script around a Snap binary, pass `--compat-snap`. |
| **Clicked link inside a confined app launches a different browser inside the bunker** | Multiple browsers are installed and the opener shim selected the first candidate in `$PATH` (`firefox`). | Pass `-e BUNKERDESK_BROWSER=librewolf` (or set `BUNKERDESK_BROWSER=...` in **`Shortcut Properties` -> `Env Vars`**). Do not enable `--share-dbus` to handle links. |
| **Cannot select `Machine-Bound` storage mode on Void Linux or Devuan 6** | The host does not maintain a non-empty `/etc/machine-id`. | Expected behavior: keep the default **`Portable Keyfile`** mode (`.vault.key`, `0600`), which works without `/etc/machine-id`. |
| **Yellow permission banner in `bunker-ui` or Check `[5/6]` in `bunker doctor`** | Backup restore or custom `umask` left secret files readable by group/others. | Click **`Fix Permissions (0600/0700)`** in `bunker-ui` or run `bunker doctor --fix`. |
| **Check `[6/6]` in `bunker doctor` warns about `nscd.service` (`RuntimeDirectoryPreserve=no`)** | Active host `nscd` recreates `/run/nscd` on restart without preserving the directory inode. | `bunker exec` is unaffected (uses a private read-only `/run` tree). For custom `systemd` units using `InaccessiblePaths=-/run/nscd`, set `RuntimeDirectoryPreserve=yes` via a drop-in on `nscd.service`. |
| **Warning printed when running `docker`, `podman`, or `virsh` via `bunker exec`** | Those CLI clients talk over a Unix socket to a root daemon running in `init_net` on the host. | Expected safety warning: workloads spawned by a host daemon run in the host network rather than the bunker. |
| **GUI app launched from CLI has no display, audio, or theme** | Launched with `--minimal-env`, which omits X11/Wayland/PipeWire/font variables. | Remove `--minimal-env` for graphical apps; reserve `--minimal-env --no-dbus` for CLI tools, servers, and headless jobs. |

---

## 8. Pro Licensing, Documentation, and Support

### Offline Ed25519 Licensing (`EULA.md` v2.5)

BunkerDesk Pro (`bunker-ui`, `bunker top`, and `bunker license`) uses a Sublime-style evaluation model paired with offline cryptographic activation:

* **Unrestricted `[ UNREGISTERED ]` Evaluation Mode:** All Pro dashboard, tray, and TUI features run without time limits, bunker limits, or bandwidth throttling, displaying only an `[ UNREGISTERED ]` header indicator and a non-blocking evaluation notice on every 10th dashboard window launch.
* **Perpetual `v1.x` Offline `Ed25519` License Keys:** Commercial `.lic` keys are signed with `Ed25519` (`BunkerDesk-Pro-License-v1:` domain separation), cover all **`v1.x`** releases perpetually under [`EULA.md`](../EULA.md) (`v2.5`), and verify locally with **zero telemetry**, **zero online DRM requests**, and no subscriptions. Pricing is fixed at **$40** personal (up to 3 personal or private devices) or **$60/seat** for teams (**Monero / XMR only**). Commercial key sales open with **`v1.3.0`**; until then, use the evaluation build freely (`https://konkinetics.com`).
* **License Lookup Order:**
  1. `$BUNKERDESK_LICENSE_FILE`
  2. `~/.config/bunkerdesk/pro.lic` (`$XDG_CONFIG_HOME/bunkerdesk/pro.lic`, mode `0600`)
  3. `/etc/bunkerdesk/pro.lic`
* **Inspect or Activate from CLI or GUI:**
  ```bash
  bunker license status
  bunker license activate ~/Downloads/KDS-2026-0001.lic
  bunker top --interval 2
  ```
  In `bunker-ui`, click **`[ UNREGISTERED ]`** in the header (or **`License...`** on the `About` screen) to import a `.lic` file or paste the ASCII-armored key with immediate hot-reload.

### Related Manuals and Support Channels

* **Installation, Native Packages, NixOS Module & Uninstall:** [`docs/INSTALL.md`](INSTALL.md)
* **Product Editions, Distribution Matrix & Security Model:** [`PRODUCT_EDITIONS.md`](../PRODUCT_EDITIONS.md)
* **Architecture Essay (DIY Deep-Dive):** [`docs/HOW_NOT_TO.md`](HOW_NOT_TO.md)
* **System Manual Pages:** `man 1 bunker`, `man 8 bunkerd`, `man 1 bunker-ui`
* **Contact Konkinetics Defense Systems:**
  * **Website:** `https://konkinetics.com`
  * **SimpleX Chat (Primary):** `https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA` (direct inquiries)
  * **Email:** `konkinetics@proton.me`
  * **GitHub:** `https://github.com/konkinetics/bunkerdesk`

> **OPSEC Hygiene for Support Requests:**  
> Include outputs of `bunker --version`, `bunker doctor`, and redacted `bunker status` / `bunker events`. **Do not** attach WireGuard `.conf`/`.env` files, `sessions.json`, `.vault.key`, or `pro.lic` in public issues or chat messages.

---

## 9. Upcoming Roadmap Workflows (`v1.3.0` to `v2.0.0`)

The capabilities below are planned for upcoming releases and are **not active in `v1.2.1`**:

1. **`v1.3.0` (Guarded Sandbox for AI Agents & Local Development):**
   * Linux kernel **Landlock LSM** single-folder filesystem jail built into `bunker exec` (`--jail <dir>`, zero containers, zero root runtime): exposes only the selected project directory for writes while hiding `~/.ssh`, `~/.gnupg`, browser profiles, crypto wallets, and personal documents from AI coding agents.
   * In-bunker DNS + dynamic `nftables` **domain allow-list** blocking unauthorized hosts and raw-IP bypasses without breaking `cargo`, `npm`, `pip`, or `git` TLS certificate verification.
   * Direct no-VPN confinement mode (**`BunkerMode::Clearnet`**) marked with a high-contrast **`DIRECT / REAL IP`** indicator so developers can jail local tools immediately after installing BunkerDesk without a VPN config.

2. **`v2.0.0` (Dynamic Primary Desktop Session Bunker, `netns: desktop`):**
   * Runs the primary graphical Linux desktop session inside a managed namespace with live switching between *Clearnet Sandbox* and *Shield Active* (always-on VPN) without restarting open applications.
   * Pairs the VPN-protected desktop session with dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking, payment gateways, and strict anti-VPN services, keeping real-IP applications topologically separated from the primary desktop.
