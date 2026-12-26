# Dependency & License Registry (SBOM)

This document serves as the architectural registry of direct dependencies across the **BunkerDesk** Cargo workspace and host runtime environment.

---

## 1. Governance & Version Pinning Policy ("Pin Until End-of-Life")

BunkerDesk adheres to Lean IT principles: deterministic builds, small attack surfaces, and minimal dependency churn. We deliberately avoid premature or unnecessary major-version bumps.

### 1.1 Strict License Purity
- **Project License:** BunkerDesk Open Core components (`bunkerd`, `bunker-ipc`, `bunker-store`, and the `bunker` CLI) are governed by the **MIT License** (`LICENSE`, `license = "MIT"` in `Cargo.toml`), while Proprietary Pro components (`bunker-ui` and the Pro `bunker` CLI modules `bunker top` and `bunker license`) are governed by `EULA.md` (`v2.5`).
- **Permissive Dependencies Only:** **GPL, AGPL, and LGPL** crates are prohibited from being linked into BunkerDesk binaries.
- **Approved Licenses:** Direct and transitive Rust dependencies must be dual- or single-licensed under **MIT**, **Apache-2.0**, **BSD** (3-Clause/2-Clause), or **Unlicense**.
- **Compliance Enforcement:** Validated prior to every release via `cargo tree --format "{p} [{l}]"` and `cargo deny check licenses`.

### 1.2 Minimal Dependency Tree (`DEVELOPMENT_POLICY.md` Rule #4)
- Every external crate requires explicit architectural justification.
- Where standard library primitives, direct Linux kernel syscalls (`libc`), or Netlink sockets are available, third-party wrapper crates are avoided.

### 1.3 Rust Crate Pinning Policy ("Pin Until End-of-Life")
- **Stable Line Freezing:** Manifests declare stable, vetted major/minor version series (`Cargo.toml`), and exact dependency trees are frozen in `Cargo.lock` (committed to source control).
- **LTS / "Pin Until End-of-Life":** A pinned version series remains active for the production lifecycle of BunkerDesk for as long as upstream provides security patches and bug fixes.
- **Patch-Only Security Updates:** When a vulnerability is reported in the RustSec Advisory Database (`cargo audit`), resolution is performed strictly via semver-compatible patch releases (`cargo update -p <crate>`) without migrating to newer major/minor series.
- **Criteria for Upstream Bumps:** Transition to a newer major/minor version series is permitted **only** when:
  1. The pinned series is officially declared End-of-Life (EOL) by upstream maintainers and no longer receives security fixes;
  2. A critical CVE cannot be remediated within the existing series; or
  3. A platform-level requirement (such as a Linux kernel ABI shift or compiler MSRV update) necessitates an upgrade.
- **Zero Unforced Churn:** Upgrading dependencies solely to follow new upstream feature releases is avoided during stabilization and maintenance phases to prevent regressions and binary bloat.

### 1.4 External Host Utilities Policy (`iproute2`, `wireguard-tools`)
- **Isolation Boundary:** `ip` and `wg` are GPL-2.0-only system utilities invoked exclusively as external subprocesses (`std::process::Command`) across process and namespace boundaries. They are never statically or dynamically linked into BunkerDesk binaries.
- **Compatibility Baseline:**
  - `iproute2` >= `5.10` (standard `ip netns` and link attribute management).
  - `wireguard-tools` >= `1.0.20200827` (stable kernel in-tree WireGuard device configuration via `/dev/stdin`).
- **Standardized CLI Invocations:** BunkerDesk interacts with host tools using backward-compatible flags stable across distribution release cycles.
- **Host Lifecycle Pinning ("Pin Until End-of-Life"):** BunkerDesk supports the distribution-provided versions of these utilities across target distributions (NixOS, Debian Stable, Devuan, Ubuntu LTS, Fedora, RHEL/Rocky, Arch Linux, and Void Linux). Host security patching is managed by the host package manager; BunkerDesk does not vendor private copies of system utilities.

---

## 2. Workspace Shared Dependencies (`Cargo.toml`)

| Crate | Version | License | Architectural Justification | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `serde` | `1.0` (`derive`) | `MIT OR Apache-2.0` | Serialization and deserialization for IPC frames and encrypted session profiles. | Pinned (`1.0.x` LTS series). |
| `bincode` | `1.3` | `MIT` | Compact binary framing over Unix Domain Socket (`/run/bunkerdesk/daemon.sock`). | Pinned (`1.3.x` stable line). |
| `anyhow` | `1.0` | `MIT OR Apache-2.0` | Context-rich error propagation across daemon, CLI, and UI boundaries. | Pinned (`1.0.x` stable line). |
| `zeroize` | `1.8` (`derive`, `serde`) | `Apache-2.0 OR MIT` | Memory wiping (`Zeroizing<String>`) for WireGuard private and preshared keys on drop. | Pinned (`1.x` series). |

---

## 3. Per-Crate Direct Dependencies

### `bunker-ipc` (Shared IPC Protocol & WireGuard Parser Library)
*Boundary crate (`DEVELOPMENT_POLICY.md` Rule #3): pure protocol and config parsing; zero platform-specific or UI dependencies.*

| Dependency | Version | License | Purpose | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `serde` | workspace (`1.0`) | `MIT OR Apache-2.0` | Serialization of IPC messages (`IpcRequest`, `IpcResponse`) and `WireGuardConfig`. | Pinned (`1.0.x` LTS). |
| `bincode` | workspace (`1.3`) | `MIT` | Length-prefixed binary IPC encoding and decoding. | Pinned (`1.3.x` stable). |
| `anyhow` | workspace (`1.0`) | `MIT OR Apache-2.0` | Error handling for frame bounds (64 KB guard) and config parsing. | Pinned (`1.0.x` stable). |
| `zeroize` | workspace (`1.8`) | `Apache-2.0 OR MIT` | Backs `SecretString` with zero-on-drop and `[REDACTED]` debug representation. | Pinned (`1.x` series). |

### `bunker-store` (Encrypted Session Persistence & Secret Permission Auditor)

| Dependency | Version | License | Purpose | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `bunker-ipc` | path (`../bunker-ipc`) | `MIT` | `WireGuardConfig` and `SecretString` types for encrypted session persistence. | Internal crate. |
| `serde` | workspace (`1.0`, `derive`) | `MIT OR Apache-2.0` | Serialization traits for `SessionStore` and `BunkerSession`. | Pinned (`1.0.x` LTS). |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | JSON persistence format for ChaCha20-encrypted `sessions.json` in XDG State. | Pinned (`1.0.x` LTS). |
| `directories` | `6.0.0` | `MIT OR Apache-2.0` | XDG Base Directory path resolution fallback for `SessionStore` and legacy migration. | Pinned (`6.0.x` stable). |
| `anyhow` | workspace (`1.0`) | `MIT OR Apache-2.0` | Error propagation for filesystem, encryption, and permission audit operations. | Pinned (`1.0.x` stable). |
| `ed25519-dalek` | `2` (`pro-license`, Pro build only) | `Apache-2.0 OR MIT` | Pure-Rust Ed25519 signature verification for offline Pro licensing (omitted in exported Open Core repository). | Pinned (`2.x` stable line). |

### `bunkerd` (Privileged Network Namespace & Tunnel Daemon)

| Dependency | Version | License | Purpose | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `bunker-ipc` | path (`../bunker-ipc`) | `MIT` | Shared IPC protocol types, `TunnelEvent` log structures, and WireGuard config definitions. | Internal crate. |
| `libc` | `0.2` | `MIT OR Apache-2.0` | Linux syscalls: `setns(CLONE_NEWNET)`, raw ICMPv4 sockets (`SOCK_RAW`), `lchown`, NSS lookups, process signaling. | Pinned (`0.2.x` stable line). |
| `rtnetlink` | `0.14` | `MIT` | Netlink route queries to inspect link flags (`IFF_UP`) and IPv4 addresses inside namespaces. | Pinned (`0.14.x` series). |
| `netlink-packet-route` | `0.19` | `MIT` | Parsing Netlink link and address route attributes. | Pinned (`0.19.x` series). |
| `netlink-sys` | `0.8` | `MIT` | Non-blocking `NETLINK_ROUTE` socket with multicast listener (`NETLINK_LISTEN_ALL_NSID`). | Pinned (`0.8.x` series). |
| `tokio` | `1.38` | `MIT` | Async Unix socket server, `AsyncFd` Netlink listener, and debounced telemetry broadcast. | Pinned (`1.x` LTS line). |
| `futures` | `0.3` | `MIT OR Apache-2.0` | Stream combinators (`TryStreamExt`) for consuming `rtnetlink` query streams. | Pinned (`0.3.x` stable line). |
| `bincode` | workspace (`1.3`) | `MIT` | Async IPC frame serialization. | Pinned (`1.3.x` stable). |
| `serde` | workspace (`1.0`) | `MIT OR Apache-2.0` | IPC payload serialization traits. | Pinned (`1.0.x` LTS). |
| `anyhow` | workspace (`1.0`) | `MIT OR Apache-2.0` | Error propagation across kernel and socket adapters. | Pinned (`1.0.x` stable). |

### `bunker` (Unprivileged CLI & Privilege-Dropping Execution Wrapper)

| Dependency | Version | License | Purpose | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `bunker-ipc` | path (`../bunker-ipc`) | `MIT` | IPC client messages, UI control commands, and `.conf` <-> `.env` converter. | Internal crate. |
| `bunker-store` | path (`../bunker-store`) | `MIT` | ChaCha20-encrypted persistent session store and `0600`/`0700` permission auditing. | Internal crate. |
| `libc` | `0.2` | `MIT OR Apache-2.0` | Privilege-dropped execution (`setns`, `unshare`, `mount`, `initgroups`, `setresuid/gid`, `prctl`) and `flock` / `SCM_RIGHTS` socket guards in the Wayland `StatusNotifierItem` D-Bus bridge. | Pinned (`0.2.x` stable line). |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | Structured JSON output (`--json`) for `bunker ps`, `bunker events`, and `bunker storage`. | Pinned (`1.0.x` LTS). |
| `anyhow` | workspace (`1.0`) | `MIT OR Apache-2.0` | CLI argument validation and gateway error reporting. | Pinned (`1.0.x` stable). |

### `bunker-ui` (Pro Edition System Tray Indicator & Desktop Dashboard)

| Dependency | Version | License | Purpose | Pinning Status |
| :--- | :--- | :--- | :--- | :--- |
| `bunker-ipc` | path (`../bunker-ipc`) | `MIT` | Streaming status subscription (`SubscribeStatus`), `WireGuardConfig`, and UI control. | Internal crate. |
| `bunker-store` | path (`../bunker-store`) | `MIT` | ChaCha20-encrypted persistent session store and `0600`/`0700` permission auditing. | Internal crate. |
| `eframe` | `0.37` (`glow`, `x11`, `wayland`) | `MIT OR Apache-2.0` | Immediate-mode GUI dashboard with low idle CPU usage (`egui_window.rs`). | Pinned (`0.37.x` stable). |
| `egui_extras` | `0.37` | `MIT OR Apache-2.0` | `TableBuilder` for the unified bunker and process tree-table. | Pinned (`0.37.x` stable). |
| `arboard` | `3` (`wayland-data-control`) | `MIT OR Apache-2.0` | Cross-platform X11/Wayland clipboard access for copying tunnel IPv4 and PIDs. | Pinned (`3.x` stable). |
| `ksni` | `0.3.7` (`async-io`, `blocking`) | `Unlicense` | Pure-Rust D-Bus `StatusNotifierItem` tray indicator with Wayland `XDG_ACTIVATION_TOKEN` support (zero LGPL `libappindicator`). | Pinned (`0.3.x` stable). |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | Persistence format for ChaCha20-encrypted `sessions.json` in XDG State. | Pinned (`1.0.x` LTS). |
| `rfd` | `0.18.0` | `MIT` | Native desktop file dialog for importing WireGuard `.conf` / `.env` files and `.lic` keys. | Pinned (`0.18.x` stable). |
| `directories` | `6.0.0` | `MIT OR Apache-2.0` | XDG Base Directory path resolution fallback for `SessionStore`. | Pinned (`6.0.x` stable). |
| `chrono` | `0.4.45` (`serde`) | `MIT OR Apache-2.0` | Timestamp tracking and session duration formatting. | Pinned (`0.4.x` stable). |
| `serde` | workspace (`1.0`, `derive`) | `MIT OR Apache-2.0` | Session store serialization. | Pinned (`1.0.x` LTS). |
| `anyhow` | workspace (`1.0`) | `MIT OR Apache-2.0` | GUI and IPC client error handling. | Pinned (`1.0.x` stable). |

---

## 4. External Host Runtime & Build Dependencies

These components are **not linked into Rust binaries**. CLI tools are spawned as isolated child processes via `std::process::Command` (or init scripts), and graphics libraries are loaded dynamically at runtime:

| Component | Type | License | Minimum Target Baseline | Security Pinning & Maintenance Rule |
| :--- | :--- | :--- | :--- | :--- |
| `iproute2` (`ip`) | Host OS CLI | `GPL-2.0-only` | `>= 5.10` | Pinned to host OS package stream ("Pin Until End-of-Life"). Standardized `netns` / `link` flags; patched via host OS security channels. |
| `wireguard-tools` (`wg`) | Host OS CLI | `GPL-2.0-only` | `>= 1.0.20200827` | Pinned to host OS package stream ("Pin Until End-of-Life"). Kernel in-tree configuration via stdin; patched via host OS security channels. |
| `procps` / `procps-ng` (`sysctl`) & `util-linux` (`setpriv`) | Host OS CLI | `GPL-2.0+` | Standard Linux Userland | `sysctl` disables IPv6 per namespace; `setpriv` enforces capability bounding for `bunkerd` under `runit` and `SysVinit`. Managed by host OS. |
| `libGL`, `libxkbcommon` (`libxkbcommon-x11` on X11), `wayland`, `libX11`, `libXcursor`, `libXi`, `libXrandr`, `libdbus-1` | Host Shared Libraries | `MIT` / `BSD` / `X11` / `AFL-2.1` | Modern Linux Desktop | Windowing and OpenGL rendering backends required by `eframe` (`glow`) and `rfd` desktop file portals (`bunkerdesk-ui` only). Managed by host distribution / `shell.nix`. |
| `zenity` *(optional)* | Host Desktop CLI | `LGPL-2.1+` | Optional X11 Fallback | Invoked as an external subprocess by `rfd` for native file chooser dialogs on minimal X11 sessions without `xdg-desktop-portal` (`XFCE`, `MATE`, `i3`). Declared as `Recommends` / `optdepends` on `bunkerdesk-ui`. |

---

## 5. Verification Commands

Run inside `nix-shell` before any release to audit the full transitive dependency tree and license compliance:

```bash
# Verify direct dependency licenses across the workspace
cargo tree --workspace --depth 1 --format "{p} [{l}]"

# Audit against the RustSec vulnerability database
cargo audit

# Verify license compliance policy
cargo deny check licenses
```
