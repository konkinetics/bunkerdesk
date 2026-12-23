# BunkerDesk Product Strategy & Editions

## 1. Cross-Distribution Target Matrix

BunkerDesk operates natively across major Linux ecosystems while preserving a strict Zero-Trust privilege separation boundary:

0. **NixOS (`26.05+`, declarative `flake.nix` & `services.bunkerdesk` module):** Primary production-tested platform in `v1.1.x` (`security.sudo.extraRules`, `systemd.tmpfiles`, and `systemd.services`).
1. **Standard systemd Linux (`packaging/install.sh` universal `.tar.gz` for Debian, Ubuntu, Mint, Fedora, RHEL, Arch):** Included in `v1.1.x` as an early-access / community installer backed by standard Linux kernel `netns` + `systemd` units, `/etc/sudoers.d/zz-bunkerdesk` (`visudo -cf`), and `--compat-snap` adaptations for Ubuntu Snap confinement.
2. **Native Distribution Packages (`.deb`, `.rpm`, `AUR` `PKGBUILD`):** Planned for **`v1.2.0`** with clean-VM QA across Debian/Ubuntu/Mint, Fedora/RHEL/AlmaLinux, and Arch Linux (split into a headless `bunkerdesk` base package with zero GUI dependencies and a `bunkerdesk-ui` desktop add-on).

### One-Time Onboarding Principle
Any privileged host configuration (granting passwordless namespace entry to the `bunker` gateway binary) occurs **once during installation** (`sudo ./install.sh`, `sudo bunker setup`, or declarative NixOS module) and is audited anytime via `bunker doctor`.

---

## 2. Licensing Model & Tiered Architecture: MIT Open Core + Proprietary Pro

BunkerDesk follows a hybrid **MIT Open Core + Proprietary Pro** model (`LICENSE` and `EULA v2.4`) built on a clean **Ports & Adapters** architecture:

* **Community / Free Tier (Open Core — `MIT License`):**
  * Covers `bunkerd`, `bunker-ipc`, `bunker-store`, and the core `bunker` CLI.
  * **Unlimited concurrent bunkers** with full standard **MIT** rights to use, audit, compile, modify, and fork, provided the copyright and permission notice is preserved.
  * **Full CLI Functional Parity (Auditable Open Source):** Delivers the complete kernel isolation, ChaCha20 encryption (`bunker storage`), tunnel self-healing, `/proc` process control, `bunker doctor` auditing, and CLI/GUI app sandboxing (`bunker exec`) engine — differing from Pro solely in visual GUI/tray and live TUI ergonomics.
* **Commercial / Pro Tier (Proprietary Binaries — `EULA v2.4`):**
  * Covers `bunker-ui`, `bunker top`, `bunker license`, and commercial orchestration modules as closed-source binaries governed by [`EULA.md`](EULA.md).
  * Licensed per offline **Ed25519** key for **up to 3 personal/private devices** with **zero telemetry** and **zero online DRM checks**.
  * Organizations holding **10 or more active Pro licenses** may request a controlled, read-only Pro source-code audit under mutual NDA.
* **Trademarks & Brand Notice:** The MIT License applies strictly to the Open Core source code and does not grant permission to use the **BunkerDesk** or **Konkinetics Defense Systems** names, logos, or branding to market, endorse, or distribute third-party forks or modified builds.

> **Commercial Availability Notice (`v1.1.x` Field-Hardening Phase):** Commercial payments are not accepted and Pro `.lic` license keys are not issued until **`v1.2.0`**, while cross-distribution field validation and native `.deb` / `.rpm` / `AUR` packaging are finalized. Throughout `v1.1.x`, you are welcome to use the full Pro Edition freely in unlimited Unregistered Evaluation Mode and report field feedback via GitHub or SimpleX Chat.

### Sublime-Style Unregistered Evaluation Mode
* **100% Full Feature Availability:** Unregistered evaluation mode never disables features, never throttles VPN or Air-Gap throughput, and never enforces trial expiration timers.
* **Gentle Periodic Reminders:** Only on every 10th launch of the unminimized GUI dashboard (`REMINDER_INTERVAL = 10`), a polite non-blocking dialog invites regular users to support independent development (`https://github.com/konkinetics` · SimpleX Chat `https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA` · `konkinetics@proton.me`).
* **Transparent Visual Status:** The window title appends `(UNREGISTERED)` and an amber `[ UNREGISTERED ]` header button enables one-click `.lic` activation with instant hot-reload.

### 100% Offline Ed25519 Cryptographic Licensing
* **Zero Telemetry & Zero DRM:** Verification is purely mathematical (`ed25519-dalek 2` over domain-separated `BunkerDesk-Pro-License-v1:` ASCII-armored JSON payloads). Expiration dates are validated strictly against **`UTC YYYY-MM-DD`**, while user-facing timestamps in `bunker-ui`, `bunker top`, and `bunker license` follow the user's local OS locale (`LC_TIME` / `TZ`).
* **Offline Lookup Priority:**
  1. `$BUNKERDESK_LICENSE_FILE` (explicit environment override)
  2. `$XDG_CONFIG_HOME/bunkerdesk/pro.lic` (fallback `~/.config/bunkerdesk/pro.lic`, mode `0600`)
  3. `/etc/bunkerdesk/pro.lic` (system-wide deployment)

| Capability | Community Edition (Open Core) | Pro Edition — Evaluation (Unregistered) | Pro Edition — Registered (Commercial) |
| :--- | :--- | :--- | :--- |
| **Target Audience** | Security-auditing users, CLI/server admins, organizations | Users evaluating Pro desktop & TUI workflows | Engineers, power users, DevOps teams |
| **License Governance** | `MIT License` (`LICENSE`) | `EULA v2.4` (Unlimited Evaluation) | `EULA v2.4` (Offline Ed25519, up to 3 devices/key) |
| **Active Bunkers Limit** | **Unlimited** concurrent bunkers | **Unlimited** concurrent bunkers | **Unlimited** concurrent bunkers |
| **Feature Set & Speed** | **Full isolation & CLI parity**, zero throttling | **100% Full Pro features**, zero throttling | **100% Full Pro features**, zero throttling |
| **Telemetry / Online DRM** | **Zero** | **Zero** (100% offline verification) | **Zero** (100% offline verification) |
| **UI Header & Title** | N/A (CLI only) | Amber `[ UNREGISTERED ]` badge & title suffix | Green `[ PRO ]` badge with licensee & key ID |
| **Evaluation Reminders** | None | Polite dialog on every 10th GUI open | **None** |
| **Included Components** | `bunkerd`, `bunker-ipc`, `bunker-store`, `bunker` | Full suite + `bunker-ui`, `bunker top`, `bunker license` | Full suite + `bunker-ui`, `bunker top`, `bunker license` |
| **Isolation Modes (`v1.1.x`)** | **WireGuard** & **Air-Gap (`lo`-only)** | **WireGuard** & **Air-Gap (`lo`-only)** | **WireGuard** & **Air-Gap (`lo`-only)** |
| **IPv6 Stack Policy** | **Strict IPv4-only** (leak prevention) | **Strict IPv4-only** (leak prevention) | **Strict IPv4-only** (leak prevention) |
| **Configuration Storage** | ChaCha20 `SessionStore` + `bunker storage` CLI | ChaCha20 `SessionStore` + `MRU-4` app shortcuts | ChaCha20 `SessionStore` + `MRU-4` app shortcuts |
| **Source Audit Rights** | Public Open Core repository | Public Open Core repository | Controlled B2B Pro source audit under NDA ($\ge 10$ keys) |

---

## 3. Release Roadmap (`KDS-02`: `v1.1.0` → `v2.0.0`)

* **`v1.1.2` (Current Release):** Per-application WireGuard & Air-Gap (`lo`-only) kernel namespaces, sterile per-bunker D-Bus & automatic RAM web-link containment (`xdg-open`/`gio`/`exo-open` shims), ChaCha20-encrypted `bunker-store` (`Machine-Bound` / `Portable Keyfile`, `MRU-4` app history, system bunker notes), `/proc` process tree & `SIGSTOP`/`SIGCONT`/`SIGKILL` control, 3-tier tunnel resilience (L1 fail-closed kill-switch, L2 `6×3s` fast stabilization & backoff self-healing, L3 `bunker reconnect`), `bunkerd` capability de-escalation, `bunker doctor` 6-point readiness check, English-only `bunker-ui` with per-bunker `Start ▾` menus and `Shortcut Properties`, and offline `Ed25519` Pro licensing.
* **`v1.2.0` (Planned — Desktop Ergonomics & Native Distribution Packages):**
  * Unified **Object -> Action** bunker detail card in `bunker-ui` (replacing any dual simple/expert UI split) with a collapsible process tree and classic top menu bar.
  * Managed OS application menu launchers with shield badges (`X-BunkerDesk-Managed=true`, stripping `DBusActivatable=true` to block GNOME/KDE host-bus escapes).
  * Clearer **`[System]`** badge (replacing `[Ephemeral]`) for externally managed namespaces, `bunker rm` CLI profile removal, graceful `SIGTERM` before `SIGKILL` process shutdown, RAM-only tunnel event ring buffer (`bunker events`), and native **`.deb`**, **`.rpm`**, and **Arch `AUR`** packages (headless `bunkerdesk` + desktop `bunkerdesk-ui`).
* **`v1.3.0` (Planned — Guarded Sandbox for AI Agents & Local Development):**
  * Kernel **Landlock LSM** single-folder filesystem jail built into `bunker exec` (zero containers, zero root runtime), exposing only the selected project directory for writes while hiding `~/.ssh`, `~/.gnupg`, browser profiles, wallets, and personal documents.
  * In-bunker DNS + dynamic `nftables` **domain allow-list** blocking unauthorized domains and raw-IP bypasses without TLS MITM (with live Pro block notifications and one-click allow controls in `bunker-ui` and `bunker policy`).
  * Direct no-VPN **`BunkerMode::Clearnet`** marked with a high-contrast **`DIRECT / REAL IP`** indicator — enabling local filesystem + domain-allow-list sandboxing immediately after installation without a VPN subscription *(R&D reserve `v1.3.x+`: isolated OpenVPN `.ovpn` `TCP/443` & `UDP/443`, external decoy API token gateway, and post-quantum `ML-DSA` v2 license keys)*.
* **`v2.0.0` (Planned Major — Dynamic Primary Desktop Session Bunker):**
  * Runs the primary graphical Linux desktop session inside a managed `netns: desktop` bunker under always-on VPN, supporting live zero-restart switching between *Clearnet Sandbox* and *Shield Active*.
  * Pairs the always-on VPN desktop with dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking, payment gateways, and strict anti-VPN services — isolating direct real-IP apps topologically from the VPN desktop.

---

## 4. Security Model for Process Execution (Zero-Trust Gateway)

To prevent turning the privileged daemon (`bunkerd`) into a Remote Code Execution (RCE) surface:

* **`bunkerd` never spawns arbitrary user applications.** It is strictly scoped to kernel network topology, in-bunker DNS forwarding, and `/proc` telemetry.
* **`bunker exec` acts as the minimal capability-scoped gateway:**
  1. Verifies target network namespace presence (and prints optional `--warn-offline` or host-daemon Poka-Yoke warnings).
  2. Preserves required desktop/locale variables while isolating XDG/browser profiles (`~/.local/share/bunkerdesk/env/<name>/`), spawning a sterile per-bunker D-Bus bus, and injecting RAM web-link opener shims.
  3. Enters `/run/netns/<name>` via `libc::setns(fd, CLONE_NEWNET)` and bind-mounts `/etc/netns/<name>/resolv.conf` (while masking host NSS/DNS sockets with `/dev/null`) inside a private mount namespace.
  4. Permanently and irreversibly drops root privileges back to the calling user (`initgroups`, `setresgid`, `setresuid`, `prctl(PR_SET_NO_NEW_PRIVS)`).
  5. Replaces the process image (`execvp`) with the target application.

---

## 5. Why Engineers & Sysadmins Prefer BunkerDesk Over Containers

1. **Zero Filesystem & Image Tax (Host-Native Execution — `v1.1.0`):** Processes inside a BunkerDesk namespace use host binaries, GPU drivers, audio, fonts, and hardware tokens directly — zero container images to rebuild or patch.
2. **Kernel Inode Process X-Ray (`bunker ps`, `bunker top`, `bunker-ui` — `v1.1.0`):** Real-time `/proc` namespace-inode inspection shows every PID inside each bunker with instant `SIGSTOP` / `SIGCONT` / `SIGKILL` control.
3. **6-Line `systemd` Daemon Binding (`v1.1.2`):** Lock background services (`monerod`, `snowflake-proxy`, `transmission-daemon`, `libp2p-relay`) into any headless bunker via standard `NetworkNamespacePath=`, `BindReadOnlyPaths=`, and `InaccessiblePaths=` directives — or 1-line `services.bunkerdesk.confinedServices` on NixOS (see [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)).
4. **Future Enterprise Extensions (`v1.3.0+` Roadmap):** Landlock single-folder jails & live DNS/`nftables` domain allow-lists for AI coding agents (`v1.3.0`), automated `systemd` drop-in helpers, and verifiable topology audit reports.
