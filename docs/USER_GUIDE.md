# BunkerDesk User Guide

**Version:** `v1.1.2`  
**Audience:** Linux desktop users, privacy engineers, and system administrators

BunkerDesk isolates desktop applications, CLI tools, and background system services inside dedicated Linux kernel network namespaces (`netns`) backed by WireGuard VPN tunnels or autonomous offline Air-Gap sandboxes. Because isolation is enforced by kernel topology rather than user-space firewall rules, a dropped VPN tunnel leaves processes inside that namespace with **no route to your physical network card** — eliminating host IP, IPv6, and DNS leaks by construction.

---

## Table of Contents

1. [How BunkerDesk Works & Why Kernel Network Namespaces?](#1-how-bunkerdesk-works--why-kernel-network-namespaces)
2. [Quick Start in 60 Seconds](#2-quick-start-in-60-seconds)
3. [Everyday Desktop Workflow in `bunker-ui` (Pro Edition)](#3-everyday-desktop-workflow-in-bunker-ui-pro-edition)
4. [Real-World Operational Recipes](#4-real-world-operational-recipes)
   - [Recipe 1: Daily Browsing, Messengers & Torrents Without Link Leaks](#recipe-1-daily-browsing-messengers--torrents-without-link-leaks)
   - [Recipe 2: Running a Crypto Miner (`xmrig`) in a Dedicated VPN Bunker](#recipe-2-running-a-crypto-miner-xmrig-in-a-dedicated-vpn-bunker)
   - [Recipe 3: 24/7 Background System Services (`monerod`, `snowflake-proxy`, `transmission-daemon`, `libp2p-relay`)](#recipe-3-247-background-system-services-monerod-snowflake-proxy-transmission-daemon-libp2p-relay)
   - [Recipe 4: Isolating Local AI Models & CLI Coding Agents](#recipe-4-isolating-local-ai-models--cli-coding-agents)
   - [Recipe 5: Multi-Identity Operations (Two Countries Simultaneously)](#recipe-5-multi-identity-operations-two-countries-simultaneously)
5. [CLI Command, Isolation Flags & Environment Reference](#5-cli-command-isolation-flags--environment-reference)
6. [Data Storage, Permissions & Backups (XDG)](#6-data-storage-permissions--backups-xdg)
7. [Troubleshooting & 3-Tier Tunnel Resilience](#7-troubleshooting--3-tier-tunnel-resilience)
8. [Pro Licensing, Documentation & Support](#8-pro-licensing-documentation--support)
9. [Upcoming Workflows (`v1.2.0` – `v2.0.0`)](#9-upcoming-workflows-v120--v200)

---

## 1. How BunkerDesk Works & Why Kernel Network Namespaces?

### Why Kernel Network Namespaces?

Most Linux users end up choosing between fragile global VPN scripts that break local LAN/SSH/banking workflows and heavy container stacks that isolate the wrong layer. BunkerDesk solves network compartmentalization directly in the Linux kernel (`CLONE_NEWNET`):

| Capability | System-Wide VPN (`wg-quick` / NetworkManager) | Browser Proxy (`SOCKS5` / Extension) | Containers & Micro-VMs (`Docker` / `Podman` / `QEMU`) | BunkerDesk (`netns` + `bunkerd`) |
| :--- | :--- | :--- | :--- | :--- |
| **Behavior if VPN Drops** | Depends on firewall kill-switch rules; race conditions during sleep/Wi-Fi roam can leak packets | Applications outside the browser (or WebRTC/DNS) bypass proxy silently | Depends on bridge/NAT rules configured per container | **Topological Fail-Closed:** namespace contains *only* `lo` and `wg_*` — zero physical NIC exists to leak onto |
| **Granularity** | All-or-nothing across the entire host | Single browser or proxy-aware app only | Per container image | **Per application or per `systemd` service**; run 5 countries + offline Air-Gap + direct host apps side by side |
| **Desktop & Hardware Overhead** | Native | Native | High: separate rootfs images to patch, broken Wayland/X11/PipeWire/GPU/SmartCard passthrough | **Zero image tax:** native host binaries, GPU acceleration, audio, fonts, and hardware tokens work immediately |
| **DNS & IPv6 Leak Prevention** | Shared host `/etc/resolv.conf` often overwritten by DHCP/Wi-Fi | Frequent OS-level DNS leaks | Custom bridge DNS | **Dedicated in-bunker DNS forwarder (`127.0.0.53:53`)**, per-mount `/etc/resolv.conf`, and kernel-disabled IPv6 |
| **Live Process Control** | None (cannot tell which PID uses VPN) | None | Container-level `top` | **Kernel inode `/proc` X-Ray:** inspect, freeze (`SIGSTOP`), resume (`SIGCONT`), or terminate (`SIGKILL`) every PID per bunker |

### Architecture at a Glance ("Waiter & Chef")

```text
Host OS (init_net)                    VPN Bunker (netns: work)             Air-Gap Bunker (netns: vault)
+------------------------------+      +-------------------------------+    +-------------------------------+
| Physical NIC (eth0 / wlan0)  |      | wg_work (IPv4 only, IPv6 off) |    | lo (127.0.0.1 only)           |
| Host routing table & DNS     |      | 127.0.0.53:53 (bunkerd DNS)   |    | No external interfaces        |
| Encrypted WG UDP socket ---->|======|-> Tunnel default route        |    | Zero network reachability     |
| bunkerd (least-privilege)    |      | Isolated XDG + sterile D-Bus  |    | Isolated XDG + sterile D-Bus  |
+------------------------------+      +-------------------------------+    +-------------------------------+
```

BunkerDesk enforces a strict Zero-Trust privilege boundary between network orchestration and application execution:

- **`bunkerd` (the "Chef")** runs as the unprivileged `bunkerdesk` service user with granular Linux capabilities (`NoNewPrivileges=true`). It manages `/run/netns/<name>` namespaces, WireGuard interfaces, in-bunker DNS forwarders (`127.0.0.53:53`), L2 tunnel self-healing, and `/proc` process telemetry. **It never spawns arbitrary user applications**, preventing the daemon socket from ever becoming a Remote Code Execution surface.
- **`bunker exec` (the Zero-Trust Gateway)** enters the target namespace via `setns(CLONE_NEWNET)`, bind-mounts `/etc/netns/<name>/resolv.conf` over `/etc/resolv.conf` in a private mount namespace, **permanently and irreversibly drops all root privileges** back to your user (`initgroups`, `setresgid`, `setresuid`, `PR_SET_NO_NEW_PRIVS`), prepares per-bunker profile/D-Bus/URL-shim isolation, and `execvp`s your target command.

### Core Terminology

| Term | Meaning |
| :--- | :--- |
| **Bunker** | An isolated Linux kernel network namespace (`/run/netns/<name>`, `1..=15` characters of `[a-zA-Z0-9_-]`) managed or monitored by BunkerDesk. |
| **WireGuard Mode** | Encrypted IPv4-only VPN bunker with a dedicated `wg_*` interface, disabled IPv6, and a dedicated DNS forwarder bound at `127.0.0.53:53` inside the namespace. |
| **Air-Gap Mode** | Autonomous offline namespace containing only loopback (`127.0.0.1`). Zero external network reachability; requires no VPN subscription or config file. |
| **Ephemeral / System Bunker** | A namespace active in the Linux kernel (for example provisioned by NixOS `services.bunkerdesk.tunnels` or `ip netns`) with no saved profile in your personal `sessions.json`. Badged **`Ephemeral`** in `bunker-ui` (`v1.1.0`). |
| **Profile Isolation** | Default per-bunker redirection of `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and Firefox-family browser profiles into `~/.local/share/bunkerdesk/env/<bunker>/` (`0700`) so sandboxed apps never share cookies, caches, or single-instance locks with host apps. |
| **Sterile Per-Bunker D-Bus** | Default private session bus spawned per bunker (`GTK_USE_PORTAL=0`), preventing GTK/Qt apps from silently handing off windows or URLs to an already-running unisolated host process over your host D-Bus. |
| **Built-In Web-Link Containment** | Ephemeral RAM opener shims (`xdg-open`, `exo-open`, `gio`, `x-www-browser`, `sensible-browser`, `mimeapps.list`, `xfce4/helpers.rc`) injected automatically by `bunker exec` so clicking `http://` or `https://` links inside any sandboxed app opens a browser **inside the same bunker**. |

### Security Boundaries (What Is Protected — and What Is Not)

| Guaranteed by Kernel Topology & Default Gateway | Depends on Explicit Opt-In Flags or Host Daemons |
| :--- | :--- |
| **Host IP & IPv6 leaks:** Processes inside a bunker cannot see physical host NICs (`eth0`, `wlan0`) or IPv6 routes. | **Filesystem visibility:** In `v1.1.0`, applications run as your normal Linux user and can read your `$HOME` files (kernel Landlock single-folder filesystem jailing arrives in `v1.3.0`). |
| **VPN drop leaks (Fail-Closed):** If the WireGuard peer stalls, traffic inside the bunker drops cleanly instead of falling back to clearnet. | **`--host-profile`:** Intentionally shares your normal host XDG/app profile (ideal for messengers, torrents, and wallets; avoid for anonymous web browsing). |
| **DNS & Snap stub-resolver leaks:** Queries to `/etc/resolv.conf` or `127.0.0.53:53` inside a WireGuard bunker are relayed solely to the tunnel's configured DNS server. | **`--share-dbus`:** Intentionally exposes your host D-Bus session bus inside the bunker (allows D-Bus-activated apps to escape onto the host network if misused). |
| **Secrets hidden from `ps`:** Credentials passed via `-e` or `--env-file` are consumed through an ephemeral `0600` file and never appear in `/proc/<pid>/cmdline`. | **Host daemon clients (`docker`, `podman`, `virsh`):** Talking to a host daemon over a Unix socket causes that daemon to spawn containers/VMs in the **host** network. `bunker exec` prints an automatic safety warning when detected. |

---

## 2. Quick Start in 60 Seconds

### Prerequisites

BunkerDesk is installed and your user session belongs to the `bunkerdesk` group (see [`docs/INSTALL.md`](INSTALL.md)).

### Procedure

1. **Verify all 6 host readiness checks are green:**
   ```bash
   bunker doctor
   ```

2. **Create your first bunker:**
   ```bash
   # Option A: Offline Air-Gap sandbox (no VPN config needed)
   bunker new vault --air-gap

   # Option B: WireGuard VPN bunker from a standard .conf or .env file
   bunker new work --config ./mullvad-se.conf
   ```

3. **Run commands inside the isolated bunker:**
   ```bash
   # Check external exit IPv4 through the WireGuard bunker
   bunker exec --netns work curl -fsS https://ifconfig.me

   # Run a local offline HTTP server inside the Air-Gap bunker
   bunker exec --netns vault python3 -m http.server 8080
   ```

### Verification

- **WireGuard bunker (`work`):** Compare `curl -fsS https://ifconfig.me` on your host against `bunker exec -n work curl -fsS https://ifconfig.me`. The two IPv4 addresses must differ.
- **Air-Gap bunker (`vault`):** Run `bunker exec -n vault ping -c 1 9.9.9.10`. It must fail immediately with `Network is unreachable`, confirming zero external routing exists.
- **Live topology & process tree:** Run `bunker status` and `bunker ps` — `work` reports `ONLINE`, `vault` reports `AIR-GAP`, and any active processes appear under their respective namespaces.

---

## 3. Everyday Desktop Workflow in `bunker-ui` (Pro Edition)

`bunker-ui` is the reactive desktop control plane and D-Bus `StatusNotifierItem` system tray monitor (`bunker-ui --tray` starts minimized at login with near-zero idle CPU usage and zero Polkit prompts).

> **Important — Closing `bunker-ui` Never Drops Your Tunnels:**  
> Clicking the window close **`[X]`** button or **`Hide to Tray`** simply hides the dashboard window to the system tray. Even if you exit `bunker-ui` completely (**`Quit BunkerDesk`** or `bunker ui quit`), all active VPN/Air-Gap namespaces, L2 tunnel self-healing, and sandboxed applications **continue running uninterrupted** under `bunkerd`.

### Creating a Bunker (`+ New Bunker`)

1. Click **`+ New Bunker`** on the dashboard toolbar.
2. Choose **`Mode:`**:
   - **`WireGuard VPN Tunnel`** — click **`Import Config (.conf/.env)`** to load a standard `wg-quick` / AirVPN `.conf` or BunkerDesk `.env` file (or paste fields manually). IPv6 addresses are stripped automatically; if `DNS IPv4:` is left empty, BunkerDesk substitutes neutral unfiltered Quad9 (`9.9.9.10`).
   - **`Isolated Namespace (Air-Gap - no VPN)`** — provisions a standalone loopback-only (`127.0.0.1`) kernel namespace requiring zero VPN keys or endpoints.
3. Verify **`Bunker Name:`** (`1..=15` ASCII letters, digits, `-`, or `_`; BunkerDesk automatically suggests a non-colliding name such as `vpn`, `vpn-2`, or `airgap`) and optionally add a **`Note (Opt):`** (full UTF-8 supported, e.g., `Swiss research` or `Relay node`).
4. Click **`Create & Bring Up`**. The encrypted profile is saved to `sessions.json` (`0600`) and activated immediately.

### Organizing Profiles: 5S Sorting, `Pin` & `Autoconnect`

To keep the dashboard clean without endless clutter, BunkerDesk applies **5S sorting** automatically:

- **Pin to Top** (pin icon or right-click **`Pin to Top`** / **`Unpin`**): Locks essential daily bunkers at the top of the table and protects them permanently from automatic rotation.
- **LRU-5 Rotation:** Unpinned saved profiles automatically keep the 5 most recently used entries.
- **JIT Autoconnect** (lightning bolt icon or right-click **`Autoconnect on Startup`**): Automatically brings up that bunker as soon as `bunker-ui` connects to `bunkerd`.

### Launching Applications in One Click (`Start ▾` & `Shortcut Properties`)

Every bunker row has a **`Start ▾`** button (also available via right-click -> **`Start`**) structured like a compact per-bunker Start menu:

1. **Top Zone (`MRU-4` Verified Recent Apps):** Displays up to 4 applications most recently launched inside *this specific bunker*, preserving each shortcut's custom isolation flags and ChaCha20-encrypted environment variables.
2. **`Apps` Submenu (Auto-Discovered Desktop Catalog):** Scans installed `.desktop` entries in RAM, highlights your OS defaults with **`(Default)`**, archives older shortcuts beyond `MRU-4`, and applies **Poka-Yoke smart isolation defaults**:
   - **Web browsers** (Firefox, LibreWolf, Floorp, Waterfox, Chromium, Brave, Chrome, etc.) default to **Isolated per-bunker profile + Sterile D-Bus**.
   - **Messengers, torrent clients, email clients, and crypto wallets** default to **`--host-profile` + Sterile D-Bus** so your existing chats, downloads, mail stores, and wallet files work seamlessly while all traffic stays locked inside the bunker.
   - **Non-network desktop utilities** are grouped neatly under **`Apps → Other Apps`**.
3. **`Run Command...`:** Opens a dialog to launch any custom CLI or GUI command with an optional display label, `KEY=VALUE` environment variables, and granular isolation toggles.
4. **`Terminal`:** Always anchored at the bottom; opens your desktop terminal emulator directly inside that bunker.

> **Power Tip — Right-Click `Shortcut Properties`:**  
> **Right-click** any saved item in the **`Start ▾`** top zone (or archived items under **`Apps`**) to open **`Shortcut Properties`**. You can tune its command line, display name, encrypted `KEY=VALUE` environment variables, environment profile (`Desktop / GUI` vs `Minimal CLI`), profile mode (`Isolated in bunker` vs `--host-profile`), D-Bus mode (`Sterile D-Bus` vs `--no-dbus` vs `--share-dbus`), or `--compat-snap`, then click **`Save & Launch`**, **`Save`**, **`Remove`**, or **`Cancel`**.

### Dashboard Badges, Row Controls & Live Process Tree

| UI Element | Meaning / Action |
| :--- | :--- |
| **Tray Badge (`2/2` green / red)** | Procedural HiDPI counter showing `[healthy / total]` active bunkers (including active Air-Gap bunkers). Emerald green when all active bunkers are healthy; crimson red if any VPN tunnel is degraded or `bunkerd` is offline. |
| **Header Badge (`[ PRO ]` / `[ UNREGISTERED ]`)** | Shows active offline license status next to `// MONITOR`. Click to inspect license details or activate a `.lic` key on the fly. |
| **`ONLINE` / `AIR-GAP` / `OFFLINE` / `DOWN`** | Live bunker state. If an active WireGuard tunnel loses reachability, the row highlights and the top status banner turns amber (**`TUNNEL DEGRADED: <names>`**). `AIR-GAP` bunkers are intentionally offline and never trigger degradation alerts. |
| **`Ephemeral` Badge** | Indicates an active kernel namespace without a saved profile in `sessions.json` (e.g., a declarative NixOS `services.bunkerdesk.tunnels.<name>` service bunker). |
| **Clickable `[i]` Note Icon** | Displays your note on hover and opens **`Edit Note`** on click — works for both saved profiles and **`Ephemeral`** system bunkers (stored separately in `bunker_notes` without modifying system files). |
| **`IP?` / `[CC IP]` Badge** | Performs a manual, on-demand external exit IP / country / ASN lookup strictly inside that WireGuard bunker (`curl` with zero background polling). Click the resolved badge again (or right-click) to copy or refresh. |
| **Double-Click Bunker Row** | Expands or collapses the live `/proc` process tree inside that namespace, exposing per-process **`STOP`** (`SIGSTOP`), **`RESUME`** (`SIGCONT`), **`KILL`** (`SIGKILL`), and **`PID`** (copy PID) buttons. |
| **`UP` / `DOWN` / `RECON` / `DEL`** | Row action buttons: bring up saved profile (**`UP`**), tear down active namespace with confirmation (**`DOWN`**), L3 endpoint refresh without closing apps (**`RECON`**, shown when degraded), or remove saved profile from `sessions.json` (**`DEL`**). |

### Storage Security Mode, Clipboard & Time Policy

- **`Storage Security` Spoiler** (collapsed by default in `+ New Bunker` to prevent accidental toggling, protected by a confirmation dialog):
  - **`Machine-Bound` (default):** Encrypts WireGuard keys and custom shortcut environment variables in `sessions.json` with IETF ChaCha20 using a 256-bit key derived from `/etc/machine-id` and your UID. Copying `sessions.json` to another machine renders secrets unreadable.
  - **`Portable Keyfile`:** Encrypts secrets using a random 32-byte key in `~/.local/state/bunkerdesk/.vault.key` (`0600`). Switch to this mode before backing up `$HOME` for OS reinstallation or host migration.
- **Layout-Independent Clipboard:** `Ctrl+C`, `Ctrl+X`, `Ctrl+V`, `Ctrl+A`, and `Shift+Insert` bind to physical key positions so copy/paste works identically whether your active keyboard layout uses Latin or non-Latin scripts. Every text field also provides a right-click menu (`Paste`, `Copy`, `Cut`, `Clear`), and status/error banners are selectable and copyable.
- **Locale-Aware Local Time vs UTC Licensing:** Process and session timestamps in `bunker-ui`, `bunker top`, and `bunker license` respect your OS locale (`LC_ALL` -> `LC_TIME` -> `LANG`) and local timezone (`TZ`). Offline Ed25519 license expiration checks strictly evaluate `UTC YYYY-MM-DD` to avoid timezone edge cases.

---

## 4. Real-World Operational Recipes

### Recipe 1: Daily Browsing, Messengers & Torrents Without Link Leaks

**Goal:** Keep an anonymous web browser compartmentalized in its own per-bunker profile while running a messenger or torrent client with your existing host data — ensuring that clicking any web link inside the messenger opens inside **the same VPN bunker**, never on your host network.

1. **Activate your VPN bunker** (for example `vpn`):
   ```bash
   bunker up vpn
   ```

2. **Launch your isolated browser** (defaults to per-bunker profile under `~/.local/share/bunkerdesk/env/vpn/` + sterile per-bunker D-Bus):
   ```bash
   bunker exec --netns vpn firefox
   ```

3. **Launch your messenger or torrent client with `--host-profile`:**
   ```bash
   bunker exec --netns vpn --host-profile -- telegram-desktop
   bunker exec --netns vpn --host-profile -- transmission-gtk
   ```
   Because `bunker exec` automatically prepends per-bunker RAM opener shims (`xdg-open`, `exo-open`, `gio`, `x-www-browser`, `sensible-browser`, `mimeapps.list`, and `xfce4/helpers.rc`), clicking an `http://` or `https://` link inside Telegram or Transmission automatically opens inside `vpn`'s browser rather than escaping to your host session.

   *(Optional: if multiple browsers are installed and you want clicked links inside `vpn` to open a specific binary such as `librewolf` instead of `firefox`, pass `-e BUNKERDESK_BROWSER=librewolf`.)*

**Verification:** Click any HTTPS link inside the sandboxed messenger, then run `bunker ps` — both the messenger and the browser PID appear under `vpn`.

---

### Recipe 2: Running a Crypto Miner (`xmrig`) in a Dedicated VPN Bunker

**Goal:** Route mining traffic exclusively through a dedicated headless WireGuard bunker without exposing pool URLs or wallet addresses in `ps aux` (`/proc/<pid>/cmdline`), while keeping instant pause/resume control during heavy desktop work.

1. **Create a dedicated headless bunker and a `0600` environment file:**
   ```bash
   bunker new miner-vpn --config ./wg-miner.conf --headless

   install -m 0600 /dev/null ~/.config/bunkerdesk/xmrig.env
   cat <<'EOF' > ~/.config/bunkerdesk/xmrig.env
   XMR_POOL=pool.example.org:443
   XMR_WALLET=4YourWalletAddressHere
   EOF
   ```

2. **Select your privilege mode:**

   - **Option A — Unprivileged Zero-Trust Mode (`bunker exec`):**  
     Drops all root privileges immediately (`PR_SET_NO_NEW_PRIVS`), ideal when host Huge Pages are pre-allocated or CPU MSR writes are not required:
     ```bash
     bunker exec --netns miner-vpn --no-dbus --minimal-env \
       --env-file ~/.config/bunkerdesk/xmrig.env \
       -- sh -c 'exec xmrig -o "$XMR_POOL" -u "$XMR_WALLET" --tls --donate-level=1'
     ```

   - **Option B — Full Hashrate Root Mode (CPU MSR & dynamic Huge Pages):**  
     By design, `bunker exec` enforces `PR_SET_NO_NEW_PRIVS` so passwordless namespace entry can never escalate to `root`. When a workload genuinely requires `root` hardware tuning, enter the **same** BunkerDesk-managed namespace via `sudo ip netns exec` (which automatically binds `/etc/netns/miner-vpn/resolv.conf`):
     ```bash
     sudo ip netns exec miner-vpn sh -c \
       'set -a; . "$1"; set +a; exec xmrig -o "$XMR_POOL" -u "$XMR_WALLET" --tls --donate-level=1' \
       _ "$HOME/.config/bunkerdesk/xmrig.env"
     ```

3. **Monitor, freeze, and resume instantaneously** (works identically for both Option A and Option B because `bunkerd` inspects kernel namespace inodes directly and holds `CAP_KILL`):
   ```bash
   bunker top                 # Live terminal monitor (Pro)
   bunker stop miner-vpn      # Freeze miner immediately (SIGSTOP) during a call
   bunker resume miner-vpn    # Resume seamlessly (SIGCONT) without dropping pool socket
   ```

**Verification:** Run `bunker ps` — `xmrig` is listed under `miner-vpn` (`Running` or `Paused`), and `ps aux | grep xmrig` shows variable names rather than your raw wallet address.

---

### Recipe 3: 24/7 Background System Services (`monerod`, `snowflake-proxy`, `transmission-daemon`, `libp2p-relay`)

**Goal:** Bind a permanent `systemd` daemon into a dedicated headless bunker (for example `vpn-relay`) so it starts automatically at boot, uses the bunker's isolated DNS, exposes zero listening ports on your host NIC, and stops immediately if the bunker is torn down.

#### Part A: The 6-Line `systemd` Isolation Template

Add these six core directives to a `systemd` drop-in (`/etc/systemd/system/<service>.service.d/bunker.conf` on FHS Linux) or declarative `systemd.services.<service>` definition on NixOS:

```ini
[Unit]
BindsTo=bunkerdesk-tunnel-vpn-relay.service
After=bunkerdesk-tunnel-vpn-relay.service

[Service]
NetworkNamespacePath=/run/netns/vpn-relay
BindReadOnlyPaths=/etc/netns/vpn-relay/resolv.conf:/etc/resolv.conf
InaccessiblePaths=-/run/nscd/socket -/var/run/nscd/socket -/run/systemd/resolve/io.systemd.Resolve -/run/systemd/resolve/io.systemd.Resolve.Monitor -/run/avahi-daemon/socket
NoNewPrivileges=true
```

> **Note for Standard FHS Linux:** On NixOS, `services.bunkerdesk.tunnels.vpn-relay` generates `bunkerdesk-tunnel-vpn-relay.service` automatically. On FHS Linux, create a simple `Type=oneshot` (`RemainAfterExit=yes`) unit running `bunker up --netns vpn-relay --headless --config /etc/bunkerdesk/vpn-relay.conf` after `bunkerd.service`, and bind your daemons to that unit.

**Production daemon tips using this template:**
- **`monerod` (pruned Monero node):** Bind P2P inside the tunnel (`--p2p-bind-ip=0.0.0.0`) and restrict RPC strictly to bunker loopback (`--rpc-bind-ip=127.0.0.1 --rpc-bind-port=18081 --no-igd`). Set `TimeoutStopSec=90s` so LMDB flushes cleanly on shutdown.
- **`snowflake-proxy` (Tor anti-censorship bridge):** Combine with `DynamicUser=true`, `PrivateTmp=true`, and `ProtectHome=true`.
- **`transmission-daemon` / `libp2p-relay`:** Listening TCP/QUIC ports exist only inside `vpn-relay` and never appear on your host `wlo1`/`eth0` interface.

#### Part B: Connecting a Desktop Wallet to a Bunker-Bound Node

Because `monerod` listens on `127.0.0.1:18081` **inside `vpn-relay`**, host-network processes cannot even probe its local RPC port. Launch your desktop wallet (such as Feather Wallet) inside the same namespace:

```bash
bunker exec --netns vpn-relay --host-profile -- feather
```

Configure the wallet node address as `127.0.0.1:18081` — wallet and daemon communicate privately over `vpn-relay`'s isolated loopback.

**Verification:** Run `ss -tulnp` on your host — port `18081` does **not** exist. Run `bunker exec -n vpn-relay --no-dbus --minimal-env ss -tulnp` — `monerod` (`127.0.0.1:18081`) and `bunkerd` DNS (`127.0.0.53:53`) are active inside `vpn-relay`.

---

### Recipe 4: Isolating Local AI Models & CLI Coding Agents

**Goal:** Guarantee zero outbound telemetry for local LLM inference on confidential documents, or route an online CLI coding agent through a dedicated VPN bunker with protected API credentials in `v1.1.0`.

#### Option A: Zero-Network Local LLM (`ollama` / `llama-server`) in Air-Gap Mode

1. **Create an offline Air-Gap bunker:**
   ```bash
   bunker new ai-offline --air-gap
   ```
2. **Start the local inference server inside `ai-offline`** (bound to isolated `127.0.0.1:11434`):
   ```bash
   bunker exec --netns ai-offline --no-dbus --minimal-env -- ollama serve
   ```
3. **Query the model from a second terminal attached to `ai-offline`:**
   ```bash
   bunker exec --netns ai-offline --no-dbus --minimal-env -- ollama run llama3
   ```
   Neither the server nor any prompt plugin has a kernel route outside `127.0.0.1`.

#### Option B: Online AI CLI Agent in a Dedicated VPN Bunker (`v1.1.0`)

1. **Place API credentials in a `0600` file** outside command-line history:
   ```bash
   install -m 0600 /dev/null ~/.config/bunkerdesk/ai-agent.env
   printf 'OPENAI_API_KEY=sk-...\n' > ~/.config/bunkerdesk/ai-agent.env
   ```
2. **Launch your coding shell inside a dedicated VPN bunker** with `--warn-offline`:
   ```bash
   bunker exec --netns ai-work --warn-offline \
     --env-file ~/.config/bunkerdesk/ai-agent.env \
     -- bash
   ```

> **Planned for `v1.3.0` (Guarded Sandbox for AI Agents):** Adds a kernel **Landlock LSM** single-folder filesystem jail (physically hiding `~/.ssh`, `~/.gnupg`, browser profiles, and wallets from the agent), a live DNS + `nftables` domain allow-list, and a direct no-VPN **`BunkerMode::Clearnet`** badged **`DIRECT / REAL IP`**. See [Section 9](#9-upcoming-workflows-v120--v200).

---

### Recipe 5: Multi-Identity Operations (Two Countries Simultaneously)

**Goal:** Operate two completely independent web sessions (for example Switzerland and Sweden) side by side on one monitor with zero cookie crossover, zero shared browser processes, and separate tunnel DNS resolvers.

1. **Create and bring up two WireGuard bunkers:**
   ```bash
   bunker new vpn-ch --config ./wg-ch.conf
   bunker new vpn-se --config ./wg-se.conf
   ```
2. **Launch a browser in each bunker:**
   ```bash
   bunker exec --netns vpn-ch firefox &
   bunker exec --netns vpn-se firefox &
   ```
   BunkerDesk automatically assigns distinct `~/.local/share/bunkerdesk/env/vpn-ch/firefox-profile` and `.../vpn-se/firefox-profile` directories (`0700`), separate sterile D-Bus buses, and `browser.shell.checkDefaultBrowser = false` on first creation.

**Verification:** Click **`IP?`** on both rows in `bunker-ui` — each bunker reports its own country exit IP and ASN independently.

---

## 5. CLI Command, Isolation Flags & Environment Reference

### 5.1 `bunker` Subcommands Summary

Run `bunker --help` or `bunker help <command>` anytime for built-in examples.

| Command | Edition | Description |
| :--- | :--- | :--- |
| `bunker [status]` | Open Core | Show live interface state, tunnel IPv4, probe target, and health hints for all discovered bunkers. |
| `bunker ps [--json]` | Open Core | List active bunkers and every isolated process (`PID`, `Running`/`Paused` state, command line) in text or JSON. |
| `bunker ping` | Open Core | Send an IPC heartbeat to `bunkerd` and verify `PONG` liveness. |
| `bunker doctor [--fix]` | Open Core | Run the 6-point host readiness and `0600`/`0700` secret permission audit (`--fix` repairs file/dir permissions). |
| `bunker new <alias> (--config <path> \| --air-gap) [--headless] [--force]` | Open Core | Save an encrypted WireGuard or Air-Gap profile to `sessions.json` and immediately bring up the namespace. |
| `bunker up [<alias>] [--netns <name>] [--config <file> \| --air-gap] [--headless]` | Open Core | Activate a saved bunker alias or provision a namespace directly from a config file or `--air-gap` (default netns: `vpn`). |
| `bunker reconnect [<alias_or_netns>]` | Open Core | Re-resolve peer endpoint on the host network and refresh an active WireGuard tunnel without closing running apps. |
| `bunker down [<netns_name>]` | Open Core | Stop the in-bunker DNS forwarder, delete the WireGuard interface, clean `/etc/netns/<name>`, and remove the namespace (default: `vpn`). |
| `bunker import <file.conf\|file.env> [--out <path>]` | Open Core | Inspect a WireGuard `.conf` or BunkerDesk `.env` file with redacted private keys and optionally convert formats (`0600`). |
| `bunker exec [OPTIONS] [--] <command> [args...]` | Open Core | Enter a bunker namespace, drop privileges irreversibly (`PR_SET_NO_NEW_PRIVS`), apply isolation, and execute `<command>`. |
| `bunker stop [<netns>] [--netns <name>] [--pid <PID>]` | Open Core | Freeze (`SIGSTOP`) a single PID or every process inside a bunker namespace. |
| `bunker resume [<netns>] [--netns <name>] [--pid <PID>]` | Open Core | Resume (`SIGCONT`) a previously frozen PID or all frozen processes inside a bunker. |
| `bunker kill [<netns>] [--netns <name>] [--pid <PID>]` | Open Core | Immediately terminate (`SIGKILL`) a single PID or all processes inside a bunker. |
| `bunker ui <show\|quit>` | Open Core | Focus/restore or cleanly terminate a running per-user `bunker-ui` instance over `$XDG_RUNTIME_DIR/bunkerdesk-ui.sock` (or `/tmp/bunkerdesk-<uid>/bunkerdesk-ui.sock` fallback). |
| `bunker storage [status [--json] \| set <machine-bound\|portable>]` | Open Core | Inspect or switch `sessions.json` ChaCha20 key mode (`Machine-Bound` vs `Portable Keyfile` `.vault.key`, `0600`). |
| `sudo bunker setup` | Open Core | One-time host setup installing `/etc/sudoers.d/zz-bunkerdesk` (`0440`, `visudo -cf`) on FHS Linux (or printing the NixOS snippet). |
| `bunker top [--interval <secs>]` | **Pro** | Live auto-refreshing ANSI terminal matrix of active bunkers, tunnel health, and running process trees (default: `2` s). |
| `bunker license [status \| activate <path.lic>]` | **Pro** | Inspect active offline Ed25519 registration status or install a `.lic` key into `~/.config/bunkerdesk/pro.lic` (`0600`). |

### 5.2 `bunker exec` Isolation Flags & Decision Matrix

| Flag | Effect | Typical Use Case |
| :--- | :--- | :--- |
| *(default — no profile/D-Bus flags)* | Isolated per-bunker XDG & Firefox-family profile + sterile per-bunker D-Bus + RAM web-link opener shim. | **Web browsers** and compartmentalized desktop identities. |
| `-n, --netns <name>` | Target bunker namespace (defaults to `vpn` if omitted). | Every `bunker exec` invocation targeting a specific bunker. |
| `--host-profile` | Keeps your normal `$HOME` XDG and browser/app directories while maintaining network + sterile D-Bus + link-shim isolation. | **Messengers, torrent clients, email clients, and desktop crypto wallets.** |
| `--no-dbus` | Blocks D-Bus hermetically (`unix:path=/dev/null`) without spawning a per-bunker `dbus-daemon`. | CLI utilities, scripts, and lightweight GUI apps that need zero D-Bus IPC. |
| `--minimal-env` | Passes only minimal CLI/locale/TLS variables (`PATH`, `TERM`, `LANG`, `TZ`, `SSL_CERT_FILE`), implies blocked D-Bus, omits display/audio vars. | **Headless CLI tools, API agents, `curl`, miners, and local servers (`ollama`).** |
| `--share-dbus` | Passes your host `DBUS_SESSION_BUS_ADDRESS` into the bunker. | Rare desktop workflow integrations where host session bus access is explicitly desired. |
| `--compat-snap` | Delegates mount/XDG confinement to Canonical AppArmor (`~/snap/<pkg>/common/bunkerdesk-<netns>`). Auto-enabled when `<command>` resolves to a Snap binary. | Custom shell wrappers launching Ubuntu Snap packages. |
| `-e, --env <KEY[=VAL]>` | Injects `KEY=VAL` (or imports `KEY` from caller environment) via a consumed ephemeral `0600` file (hidden from `ps`). | Overrides such as `-e BUNKERDESK_BROWSER=librewolf` or `-e LC_ALL=en_US.UTF-8`. |
| `--env-file <path>` | Loads `KEY=VALUE` pairs from `<path>` securely without exposing secrets in `/proc/<pid>/cmdline`. | **API tokens, pool credentials, and service secrets.** |
| `--warn-offline` | Prints a yellow warning banner to `stderr` before execution if the target VPN bunker is currently degraded/offline. | Interactive CLI workflows where immediate visual notice of a stalled tunnel is helpful. |
| `--` | Ends `bunker exec` flag parsing and forwards all remaining arguments (including `--help` or `-n`) verbatim to `<command>`. | `bunker exec -n work -- firefox --help` |

### 5.3 Environment Variables

| Variable | Read By | Purpose |
| :--- | :--- | :--- |
| `BUNKERDESK_LICENSE_FILE` | `bunker`, `bunker-ui` | Explicit path override for the offline Pro `.lic` file (highest priority before `~/.config/bunkerdesk/pro.lic` and `/etc/bunkerdesk/pro.lic`). |
| `BUNKERDESK_BROWSER` | `bunker` (opener shim) | Browser executable name or absolute path launched inside the bunker when a sandboxed app opens an `http://` or `https://` link. |
| `BUNKER_SOCKET` | `bunkerd`, `bunker`, `bunker-ui` | Override path for the `bunkerd` Unix Domain Socket (default: `/run/bunkerdesk/daemon.sock`). |
| `BUNKER_UI_SOCKET` | `bunker`, `bunker-ui` | Override path for the per-user UI control socket (default: `$XDG_RUNTIME_DIR/bunkerdesk-ui.sock`, fallback `/tmp/bunkerdesk-ui.sock`). |
| `LC_ALL`, `LC_TIME`, `LANG`, `TZ` | `bunker`, `bunker-ui` | Controls locale date/time order (24h vs 12h AM/PM, separator order) and local timezone offset for displayed timestamps. |

---

## 6. Data Storage, Permissions & Backups (XDG)

BunkerDesk strictly adheres to the XDG Base Directory specification and enforces `0700` directory and `0600` file permissions across all persistent user paths.

### Directory & File Layout

| Path | Mode | Contents | Back Up? |
| :--- | :--- | :--- | :--- |
| `~/.config/bunkerdesk/` | `0700` | Static user configuration directory and optional `*.env` files | **Yes** |
| `~/.config/bunkerdesk/pro.lic` | `0600` | Activated offline Ed25519 Pro license key (or system-wide `/etc/bunkerdesk/pro.lic`) | **Yes** |
| `~/.local/state/bunkerdesk/` | `0700` | Persistent encrypted session state directory | **Yes** |
| `~/.local/state/bunkerdesk/sessions.json` | `0600` | Saved bunker profiles, ChaCha20-encrypted WireGuard keys, `MRU-4` app shortcuts (with encrypted `custom_env`), and standalone system bunker notes (`bunker_notes`) | **Yes** |
| `~/.local/state/bunkerdesk/.vault.key` | `0600` | Random 32-byte encryption key (present when `Storage Security` is set to **`Portable Keyfile`**) | **Yes** (required to decrypt portable backups) |
| `~/.local/state/bunkerdesk/ui_eval.json` | `0600` | Unregistered Pro evaluation dashboard open counter | Optional |
| `~/.local/share/bunkerdesk/env/<bunker>/` | `0700` | Per-bunker isolated app profiles (`config/`, `data/`, `cache/`, `firefox-profile/`) | **Yes** (**exclude `cache/`**) |
| `~/snap/<browser>/common/bunkerdesk-<bunker>/` | `0700` | Per-bunker Firefox-family profiles on Ubuntu systems using Canonical Snap browsers | Optional (Ubuntu Snap only) |
| `/run/bunkerdesk/` | `0750` | Volatile RAM IPC socket (`daemon.sock`, `0660`), `daemon.sock.lock` `flock` guard, and volatile `0600` managed tunnel registry | **No** (RAM-only `tmpfs`) |
| `/run/netns/<bunker>` & `/etc/netns/<bunker>/` | `0755` | Kernel network namespace mount points and per-bunker `resolv.conf` | **No** (created dynamically) |

### Ready-to-Use Backup Exclusion Rules (`restic` & `borg`)

Browser media caches inside `~/.local/share/bunkerdesk/env/*/cache/` can easily grow to several gigabytes and bloat daily snapshots while holding zero irreplaceable data. Add these exclusions to your backup configuration:

- **Restic** (`--exclude-file`):
  ```text
  .local/share/bunkerdesk/env/*/cache
  .local/share/bunkerdesk/env/*/cache/**
  ```

- **BorgBackup** (`--exclude-from`):
  ```text
  sh:**/.local/share/bunkerdesk/env/*/cache
  sh:**/.local/share/bunkerdesk/env/*/cache/**
  ```

### Migrating Profiles to a Reinstalled OS or New Machine

1. Before backing up your old machine, switch credential encryption to **`Portable Keyfile`** via `bunker storage set portable` (or **`+ New Bunker` -> `Storage Security`** in `bunker-ui`); this generates `~/.local/state/bunkerdesk/.vault.key` (`0600`) and re-encrypts `sessions.json`.
2. Back up `~/.config/bunkerdesk/`, `~/.local/state/bunkerdesk/` (including `.vault.key`), and `~/.local/share/bunkerdesk/env/` (excluding `cache/`).
3. After restoring onto the new machine, run `bunker doctor --fix` to verify strict `0700`/`0600` ownership and permissions.

---

## 7. Troubleshooting & 3-Tier Tunnel Resilience

### 3-Tier Tunnel Resilience (`L1` / `L2` / `L3`)

Laptop suspend/resume cycles, Wi-Fi failovers, and ISP NAT timeouts are handled through three coordinated layers:

- **L1 — Topological Fail-Closed Kill-Switch:** Even if an upstream VPN server vanishes mid-transfer, processes inside the bunker have no physical interface or fallback route to your host NIC.
- **L2 — Fast Stabilization & Automatic Backoff Self-Healing:** Immediately after daemon startup, wake from sleep, `UpBunker`, or tunnel degradation, `bunkerd` runs a rapid stabilization window (`6 × 3 s` probes) before settling back to battery-friendly idle intervals (`30 s` / `3600 s`), while automatically refreshing peer endpoints with exponential backoff (`5 s -> 15 s -> 30 s -> 60 s`).
- **L3 — Zero-Downtime Manual Reconnect (`RECON`):** If an upstream endpoint DNS record rotated or captive Wi-Fi just authenticated, click **`RECON`** in `bunker-ui` (or run `bunker reconnect <name>`). `bunkerd` re-resolves the hostname on the host network and updates the WireGuard peer and DNS forwarder in place — open browser tabs, SSH shells, and downloads stay alive.

### Common Symptoms & Solutions

| Symptom | Likely Cause | Action |
| :--- | :--- | :--- |
| **Bunker row highlights `OFFLINE` (`TUNNEL DEGRADED` banner) after laptop wake or Wi-Fi switch** | NAT mapping expired during suspend or Wi-Fi roaming had not finished yet. | Wait 5–15 seconds for L2 fast stabilization. If still degraded, click **`RECON`** in `bunker-ui` or run `bunker reconnect <name>`. |
| **DNS resolution fails inside an Ubuntu Snap browser** | Snap confinement uses AppArmor mount rules and expects a local resolver on `127.0.0.53:53`. | Ensure the WireGuard bunker was brought up by `bunkerd` (which binds the in-bunker DNS forwarder on `127.0.0.53:53`). If invoking a custom wrapper script around a Snap binary, add `--compat-snap`. |
| **Clicking a link in a sandboxed app opens the wrong browser inside the bunker** | Multiple browsers are installed and the automatic opener shim picked the first candidate in `PATH` (`firefox`). | Set `-e BUNKERDESK_BROWSER=librewolf` (or your preferred browser binary) in `bunker exec` or right-click **`Shortcut Properties`** in `bunker-ui`. Never enable `--share-dbus` just to handle URLs. |
| **Yellow permission warning in `bunker-ui` or Check `[5/6]` in `bunker doctor`** | File copy, backup restore, or custom `umask` left secret paths readable by group/others. | Click **`Fix Permissions (0600/0700)`** in `bunker-ui` or run `bunker doctor --fix`. |
| **Safety warning printed when running `docker`, `podman`, or `virsh` via `bunker exec`** | Those CLI clients talk over a Unix socket to a root daemon running in the host network namespace. | Expected Poka-Yoke warning: containers or VMs started by a host daemon will **not** inherit the bunker's VPN isolation. |
| **GUI app launched via CLI has no audio, display, or theme** | Invoked with `--minimal-env`, which intentionally strips X11/Wayland/PipeWire/font variables. | Omit `--minimal-env` for graphical apps; reserve `--minimal-env --no-dbus` for CLI tools, servers, and background jobs. |

---

## 8. Pro Licensing, Documentation & Support

### Offline Ed25519 Licensing (`EULA v2.4`)

> **Commercial Availability Notice (`v1.1.x` Field-Hardening Phase):** Commercial payments are not accepted and Pro `.lic` license keys are not issued until **`v1.2.0`**, while cross-distribution field validation and native `.deb` / `.rpm` / `AUR` packaging are finalized. Throughout `v1.1.x`, you are welcome to use the full Pro Edition freely in unlimited Unregistered Evaluation Mode and report field feedback via GitHub or SimpleX Chat.

BunkerDesk Pro follows the **Sublime-style evaluation philosophy**:

- **Unlimited Unregistered Evaluation:** 100% of Pro features (`bunker-ui` and `bunker top`), zero bandwidth throttling, zero artificial bunker limits, and zero trial expiration timers — only an `[ UNREGISTERED ]` header badge and a polite non-blocking reminder on every 10th dashboard open.
- **100% Offline Cryptographic Keys:** Each commercial `.lic` key is signed with 256-bit **Ed25519** (`BunkerDesk-Pro-License-v1:` domain separation), valid on **up to 3 personal/work devices** per key under `EULA v2.4`, with **zero telemetry** and **zero online DRM servers**.
- **License Lookup Priority:**
  1. `$BUNKERDESK_LICENSE_FILE`
  2. `~/.config/bunkerdesk/pro.lic` (`$XDG_CONFIG_HOME/bunkerdesk/pro.lic`, mode `0600`)
  3. `/etc/bunkerdesk/pro.lic`
- **Activate or Inspect:**
  ```bash
  bunker license status
  bunker license activate ~/Downloads/KDS-2026-0001.lic
  bunker top --interval 2
  ```
  *(In `bunker-ui`, click **`[ UNREGISTERED ]`** in the header or **`License...`** on the `About` screen to import a `.lic` file or paste the ASCII-armored key with instant hot-reload.)*

### Related Manuals & Support Channels

- **Installation, NixOS Module & `--purge` Uninstall:** [`docs/INSTALL.md`](INSTALL.md)
- **Product Editions & Architecture Strategy:** [`PRODUCT_EDITIONS.md`](../PRODUCT_EDITIONS.md)
- **Architecture Essay (DIY Deep-Dive):** [`docs/HOW_NOT_TO.md`](HOW_NOT_TO.md)
- **System Manual Pages:** `man 1 bunker`, `man 8 bunkerd`, `man 1 bunker-ui`
- **Contact Konkinetics Defense Systems:**
  - **SimpleX Chat (Primary):** `https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`
  - **Technical Email:** `konkinetics@proton.me`
  - **GitHub:** `https://github.com/konkinetics`

> **OPSEC Hygiene for Support Requests:**  
> Attach outputs of `bunker --version`, `bunker doctor`, and redacted `bunker status`. **Never** share WireGuard `.conf`/`.env` files, `sessions.json`, `.vault.key`, or `pro.lic` in public issues or chat messages.

---

## 9. Upcoming Workflows (`v1.2.0` – `v2.0.0`)

The capabilities below are on the active BunkerDesk engineering roadmap and are **not yet active in `v1.1.0`**. They are summarized here to help teams and power users plan ahead:

1. **`v1.2.0` — Desktop Ergonomics, Managed OS Launchers & Native Distro Packages:**
   - Unified **Object -> Action** bunker detail card in `bunker-ui` with collapsible process section and top menu bar.
   - One-click generation and clean removal of shielded OS application menu launchers (`X-BunkerDesk-Managed=true`, stripping `DBusActivatable=true` to prevent GNOME/KDE host-bus bypass).
   - Clearer **`[System]`** badge replacing `[Ephemeral]` for externally provisioned bunkers, `bunker rm` CLI profile removal, graceful `SIGTERM` before `SIGKILL` process termination, RAM-only tunnel event ring buffer (`bunker events`), and native **`.deb`**, **`.rpm`**, and **Arch `AUR`** packages (split into headless `bunkerdesk` and desktop `bunkerdesk-ui`).

2. **`v1.3.0` — Guarded Sandbox for AI Agents & Local Development:**
   - Linux kernel **Landlock LSM** single-folder filesystem jail built directly into `bunker exec` (zero containers, zero root runtime): exposes only your chosen project directory for writes while physically hiding `~/.ssh`, `~/.gnupg`, browser profiles, crypto wallets, and personal documents from AI coding agents.
   - In-bunker DNS + dynamic `nftables` **domain allow-list** blocking unauthorized hosts and raw-IP bypasses without breaking `cargo`, `npm`, `pip`, or `git` TLS certificate verification.
   - Direct no-VPN isolation mode (**`BunkerMode::Clearnet`**) marked with a high-contrast **`DIRECT / REAL IP`** badge — allowing developers to jail AI agents and untrusted tools immediately after installing BunkerDesk without needing a VPN config.

3. **`v2.0.0` — Dynamic Primary Desktop Session Bunker (`netns: desktop`):**
   - Runs your entire graphical Linux desktop session inside a managed namespace with live, zero-restart switching between *Clearnet Sandbox* and *Shield Active* (always-on VPN).
   - Uses dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking, payment gateways, and strict anti-VPN services — giving those specific apps direct real-IP connectivity while keeping them topologically sealed off from the rest of your VPN-protected desktop.
