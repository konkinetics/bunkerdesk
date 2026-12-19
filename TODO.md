# BunkerDesk Engineering Roadmap (`TODO`)

## Completed Baseline (`v1.1.0`)
- [x] **Core Daemon & IPC (`bunkerd`, `bunker-ipc`):** Least-privilege `netns` orchestration (`WireGuard` IPv4-only + offline `Air-Gap`), in-bunker `127.0.0.53:53` DNS forwarder, 3-tier tunnel resilience (L1 fail-closed kill-switch, L2 `6x3s` stabilization & backoff self-healing, L3 `reconnect` + volatile RAM registry), and `/proc` namespace-inode process control.
- [x] **Zero-Trust CLI Gateway & Encrypted Store (`bunker`, `bunker-store`):** Full Open Core CLI parity (`status`, `ps`, `new`, `up`, `down`, `reconnect`, `import`, `exec`, `storage`, `doctor [--fix]`, `setup`), ChaCha20-encrypted `sessions.json` (`Machine-Bound` & `Portable Keyfile` `.vault.key`), sterile per-bunker D-Bus, and RAM web-link opener shims.
- [x] **Pro Desktop & Cross-Distro Packaging (`bunker-ui`, `nix/`, `packaging/`, `docs/`):** Single-Pane-of-Glass `egui` dashboard & `ksni` tray monitor (`Start` menu, `MRU-4`, `.desktop` catalog, `Shortcut Properties`, `bunker top`, offline `Ed25519` licensing), NixOS module (`edition = "pro" | "open-core"`, `confinedServices`), FHS `systemd`/`runit` installer, guides, and `man` pages.

## Upcoming Milestones (`KDS-02`: `v1.2.0` -> `v2.0.0`)
- [ ] **`v1.2.0` — Desktop Ergonomics, Managed Launchers & Split Native Packages:**
  - Unified **Object -> Action** bunker detail card in `bunker-ui` with collapsible process section and top menu bar.
  - Managed `.desktop` OS application launchers (`X-BunkerDesk-Managed=true`, stripping `DBusActivatable=true`).
  - Clearer **`[System]`** badge for external namespaces, `bunker rm` CLI profile removal, graceful `SIGTERM` before `SIGKILL`, and RAM-only tunnel event ring buffer (`bunker events`).
  - Native **`.deb`**, **`.rpm`**, and **Arch `AUR` (`PKGBUILD`)** packages split into a headless `bunkerdesk` base package (zero GUI dependencies) and a `bunkerdesk-ui` desktop add-on.
- [ ] **`v1.3.0` — Guarded Sandbox for AI Agents & Local Development:**
  - Three perimeter modes: `Standard VPN`, `Guarded (Allow-list)`, and `Air-Gap`.
  - Linux kernel **Landlock LSM** single-folder filesystem jail (`bunker exec --jail <dir>`) hiding `~/.ssh`, `~/.gnupg`, browser profiles, and wallets.
  - In-bunker DNS + dynamic `nftables` domain allow-list without TLS MITM, plus direct no-VPN **`BunkerMode::Clearnet`** marked **`DIRECT / REAL IP`**.
- [ ] **`v2.0.0` (Major) — Dynamic Primary Desktop Session Bunker:**
  - Primary graphical desktop session inside managed `netns: desktop` with live zero-restart switching between *Clearnet Sandbox* and *Shield Active*.
  - Dedicated **`BunkerMode::Clearnet`** (**`DIRECT / REAL IP`**) bypass bunkers for online banking and strict anti-VPN services, plus explicit `ed25519` / `ecdsa` SSH key generation policies across VM testbeds.
