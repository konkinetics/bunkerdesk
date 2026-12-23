# Installing BunkerDesk

**Version:** `v1.1.2`  
**Audience:** Linux desktop users and system administrators

This guide covers installing, verifying, upgrading, and uninstalling BunkerDesk on declarative **NixOS** systems as well as standard FHS Linux distributions running **systemd** (Debian, Ubuntu, Linux Mint, Fedora, RHEL/Rocky/AlmaLinux, Arch Linux) or **runit** (Void Linux on `glibc`).

---

## Table of Contents

1. [Platform Support Matrix (`v1.1.2`)](#1-platform-support-matrix-v112)
2. [System Prerequisites](#2-system-prerequisites)
3. [Method A: Pre-Built Release Archive (`install.sh`)](#3-method-a-pre-built-release-archive-installsh)
4. [Method B: Building Open Core from Source (`cargo build --release`)](#4-method-b-building-open-core-from-source-cargo-build---release)
5. [Method C: Declarative NixOS (`flake.nix` / `services.bunkerdesk`)](#5-method-c-declarative-nixos-flakenix--servicesbunkerdesk)
6. [Upgrading & Uninstalling (`--purge`)](#6-upgrading--uninstalling---purge)
7. [Post-Install Verification & Troubleshooting](#7-post-install-verification--troubleshooting)

---

## 1. Platform Support Matrix (`v1.1.2`)

| Platform | Distribution Method | Status (`v1.1.2`) |
| :--- | :--- | :--- |
| **NixOS (`26.05+`)** | Declarative `flake.nix` & `services.bunkerdesk` module | **Primary production-tested platform** |
| **Standard systemd Linux** (Debian, Ubuntu, Mint, Fedora, RHEL, Arch) | Universal `.tar.gz` release archive + `packaging/install.sh` | **Early-access / community installer** (backed by standard kernel `netns` + `systemd`) |
| **Void Linux (`glibc` + `runit`)** | Universal `.tar.gz` release archive + `packaging/install.sh` | **Early-access / community installer** (backed by standard kernel `netns` + `runit` `/etc/sv/bunkerd`) |
| **Native Distro Packages** (`.deb`, `.rpm`, `AUR` `PKGBUILD`) | Distribution package repositories | **Planned (`v1.2.0`: headless `bunkerdesk` + GUI `bunkerdesk-ui`)** |

### Choosing Your Deployment Scenario: Desktop GUI vs. Server / Console-Only

| Scenario | Recommended Method | Installed Components & Capabilities |
| :--- | :--- | :--- |
| **Desktop Workstation (GUI + System Tray)** | **Method A** (`sudo ./install.sh --autostart`) or **Method C** (`edition = "pro";`) | Full suite (`bunkerd`, `bunker`, `bunker-ui` tray & dashboard, `bunker top`). |
| **Headless Server / SSH Console (No GUI)** | **Method A** (`sudo ./install.sh`) or **Method C** (`edition = "open-core";` or `autostartUi = false;`) | Daemon + CLI without desktop tray autostart (no X11/Wayland session required). |
| **Source-Auditable Open Core (CLI-Only, Zero Closed Code)** | **Method B** (`cargo build --release`) or **Method C** (`edition = "open-core";`) | Open-source `bunkerd` + `bunker` with zero GUI dependencies and full isolation, `bunker storage`, `/proc` control, and `bunker exec` parity. |

---

## 2. System Prerequisites

BunkerDesk relies on standard Linux kernel network namespaces and WireGuard tooling:

- **Linux kernel:** Built with WireGuard (`wireguard`) and network namespaces (`CONFIG_NET_NS`) enabled.
- **Host utilities:** `ip` (`iproute2`), `wg` (`wireguard-tools`), `sysctl` (`procps` / `procps-ng`), and either `systemd` or `runit` (`util-linux` `setpriv`).
- **Desktop GUI (Pro Edition — `bunker-ui`):** X11 or Wayland session with OpenGL support, a D-Bus `StatusNotifierItem` system tray (XFCE, KDE Plasma, or GNOME with the AppIndicator extension), and `libxkbcommon-x11-0` (Debian/Ubuntu/Mint) or `libxkbcommon-x11` (Fedora/RHEL/Arch/Void) when running under X11.

Install host prerequisites on standard FHS distributions before running `install.sh`:

- **Debian / Ubuntu / Linux Mint:**
  ```bash
  sudo apt update && sudo apt install -y iproute2 wireguard-tools procps
  ```
- **Fedora / RHEL / Rocky / AlmaLinux:**
  ```bash
  sudo dnf install -y iproute wireguard-tools procps-ng
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -S --needed iproute2 wireguard-tools procps-ng
  ```
- **Void Linux (`glibc`):**
  ```bash
  sudo xbps-install -S iproute2 wireguard-tools procps-ng
  # Minimal Void desktops running bunker-ui (Pro) also need OpenGL DRI & file portals:
  sudo xbps-install -S mesa-dri xdg-desktop-portal xdg-desktop-portal-gtk
  ```

---

## 3. Method A: Pre-Built Release Archive (`install.sh`)

> **Important:** Do **not** run `install.sh` on NixOS. The script detects `/etc/NIXOS` and exits safely; use [Method C](#5-method-c-declarative-nixos-flakenix--servicesbunkerdesk) instead.

### What `install.sh` Configures

Running `sudo ./install.sh` performs an idempotent system installation on standard FHS Linux distributions (`systemd` and `runit`):

- Creates the unprivileged system user and group `bunkerdesk` (`/etc/sysusers.d/bunkerdesk.conf` on `systemd`, or `groupadd`/`useradd` directly).
- Installs binaries (`bunkerd`, `bunker`, and `bunker-ui` if present in the archive) into `<prefix>/bin` (default `/usr/local/bin`).
- Installs man pages (`bunker(1)`, `bunkerd(8)`, `bunker-ui(1)`), licenses, and Markdown documentation.
- Configures daemon supervision:
  - **On `systemd` hosts:** installs `/etc/tmpfiles.d/bunkerdesk.conf` (`0750 /run/bunkerdesk`, `0755 /run/netns` and `/etc/netns`) and enables `bunkerd.service` early in boot (`Before=display-manager.service`) with granular Linux capabilities and `NoNewPrivileges=true`.
  - **On `runit` hosts (Void Linux):** installs `/etc/sv/bunkerd/run` (initializing `/run/bunkerdesk`, `/run/netns`, and `/etc/netns` across reboots and dropping privileges to `bunkerdesk` via `setpriv` with granular capabilities and `--no-new-privs`) and enables `/var/service/bunkerd`.
- Configures `/etc/sudoers.d/zz-bunkerdesk` (`0440`, validated with `visudo -cf`, ordered after `wheel` drop-ins) and `/etc/bunkerdesk/gateway-ready` (`0644`), and adds `$SUDO_USER` to `bunkerdesk`.
- When `--autostart` is passed (and `bunker-ui` is included), installs `/etc/xdg/autostart/bunkerdesk-ui.desktop` launching `bunker-ui --tray`.

### Procedure

1. **Extract the release archive:**
   ```bash
   tar -xzf bunkerdesk-*.tar.gz
   cd bunkerdesk-*
   ```

2. **Run the installer for your target environment:**
   - **Desktop Workstation (GUI + System Tray Autostart):**
     ```bash
     sudo ./install.sh --autostart
     ```
   - **Headless Server / Console-Only (No GUI Autostart):**
     ```bash
     sudo ./install.sh
     ```
   *(Optional: pass `--prefix /usr` if you prefer `/usr/bin` over `/usr/local/bin`.)*

3. **Complete the 3 Post-Install Steps:**
   1. **Log out** of your desktop session and **log back in once** so your new `bunkerdesk` group membership takes effect.
   2. **Verify all 6 host checks pass:**
      ```bash
      bunker doctor
      ```
   3. **Launch BunkerDesk:** Open `BunkerDesk` from your application menu (Pro Edition), or verify CLI operation with an offline sandbox:
      ```bash
      bunker new vault --air-gap
      bunker status
      ```

---

## 4. Method B: Building Open Core from Source (`cargo build --release`)

> **Console-Only & Source-Auditable Open Core (Zero GUI Dependencies):** This method compiles `bunkerd` and `bunker` from public source under `LICENSE` with zero X11, Wayland, or OpenGL dependencies. Ideal for headless servers and security-conscious users who prefer not to run closed-source binaries: Open Core provides the full kernel isolation, ChaCha20 storage encryption (`bunker storage`), tunnel self-healing, `/proc` process control, and `bunker exec` sandboxing engine, differing from Pro (`bunker-ui`, `bunker top`, `bunker license`) solely in visual GUI/TUI ergonomics.

### Prerequisites

- Rust toolchain (`rustc` and `cargo` 1.78+).
- Host utilities from [Section 2](#2-system-prerequisites).

### Procedure

1. **Build Open Core (`bunkerd` + `bunker`)** from the repository root (with `--remap-path-prefix` so your local `$HOME` path is not embedded in compiled binaries):
   ```bash
   RUSTFLAGS="--remap-path-prefix=$HOME=/build" cargo build --release -p bunkerd -p bunker
   ```

2. **Install onto a standard FHS Linux host** (`packaging/install.sh` automatically locates binaries in `target/release/`):
   ```bash
   sudo ./packaging/install.sh
   ```

3. **Log out and back in once**, then verify with `bunker doctor`.

---

## 5. Method C: Declarative NixOS (`flake.nix` / `services.bunkerdesk`)

> **First-Class NixOS Integration:** Manage BunkerDesk declaratively via `services.bunkerdesk` — supporting classic `/etc/nixos/configuration.nix` (no Flakes required), `flake.nix`, one-line Pro Edition binary setup (`edition = "pro"`), and one-line `systemd` daemon confinement (`confinedServices`).

### Option 1: Classic `/etc/nixos/configuration.nix` (No Flakes Required)

```nix
{ config, pkgs, ... }:
let
  bunkerdesk = builtins.fetchTarball "https://github.com/konkinetics/bunkerdesk/archive/refs/tags/v1.1.2.tar.gz";
in
{
  imports = [ "${bunkerdesk}/nix/module.nix" ];
  services.bunkerdesk = {
    enable = true;
    edition = "pro"; # Desktop GUI+tray; use "open-core" for source-built CLI-only (0 GUI deps)
    # autostartUi = false; # Uncomment on headless Pro servers (disables tray autostart)
    authorizedUsers = [ "alice" ];
  };
}

```

### Option 2: NixOS Flakes (`flake.nix`), Tunnels & Service Confinement

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bunkerdesk.url = "github:konkinetics/bunkerdesk/v1.1.2";
  };
  outputs = { self, nixpkgs, bunkerdesk, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bunkerdesk.nixosModules.default
        {
          services.bunkerdesk = {
            enable = true;
            edition = "pro"; # or "open-core" (headless/CLI-only source build, zero GUI deps)
            # autostartUi = false; # set false on headless Pro servers
            authorizedUsers = [ "alice" ];
            # licenseFile = "/etc/nixos/secrets/pro.lic"; # kept outside /nix/store
            # tunnels.vpn-relay = { configFile = "/etc/nixos/secrets/vpn-relay.conf"; headless = true; };
            # tunnels.vault = { airGap = true; headless = true; };
            # confinedServices = { tor = "vpn-relay"; ollama = "vault"; };
          };
        }
      ];
    };
  };
}

```

Run `sudo nixos-rebuild switch` (or `--flake .#myhost`), log out and back in once (or run `newgrp bunkerdesk`), and verify with `bunker doctor`.

### Pro Edition, Offline Tarballs & License Keys on NixOS

* **One-Line Pro Bundle (`edition = "pro"`):** Fetches the official SHA-256-pinned release archive, patches NixOS ELF interpreter and X11/Wayland/OpenGL `RUNPATH`, enables silent tray autostart (`autostartUi = true` by default), and runs in unlimited **Sublime-style Evaluation Mode** (`[ UNREGISTERED ]`) until a purchased `.lic` key is activated under `EULA v2.4`.
* **Offline / Air-Gapped NixOS Hosts:** Pass a local archive path via `proTarball = /etc/nixos/dist/bunkerdesk-pro-1.1.2-x86_64-linux.tar.gz;`.
* **License Activation:** Run `bunker license activate ~/Downloads/KDS-2026-0001.lic` (`~/.config/bunkerdesk/pro.lic`, `0600`) or set `services.bunkerdesk.licenseFile = "/etc/nixos/secrets/pro.lic";` (paths inside `/nix/store` are rejected to protect secret keys).

---

## 6. Upgrading & Uninstalling (`--purge`)

### Upgrading

- **Standard FHS Linux (`systemd` / `runit`):** Extract the new release archive and re-run `sudo ./install.sh` (using the same `--prefix` and `--autostart` flags). The installer cleanly replaces binaries and updates the `bunkerd` service while **preserving** all user profiles, isolated app data, and Pro license keys.
- **NixOS:** Update your flake input (`nix flake update bunkerdesk`) and run `sudo nixos-rebuild switch`.

### Uninstalling (Standard FHS Linux — `systemd` & `runit`)

- **Keep your saved profiles, isolated app data, and Pro license (default):**
  ```bash
  sudo ./uninstall.sh
  ```
  Removes binaries, `bunkerd.service` (or `/var/service/bunkerd` and `/etc/sv/bunkerd`), `/etc/sudoers.d/zz-bunkerdesk`, `sysusers.d`/`tmpfiles.d` rules, autostart/menu entries, man pages, docs, and `/run/bunkerdesk`.  
  **Preserves** `~/.config/bunkerdesk`, `~/.local/state/bunkerdesk`, and `~/.local/share/bunkerdesk`.

- **Complete removal including all user data (`--purge`):**
  ```bash
  sudo ./uninstall.sh --purge
  ```
  Also permanently deletes all three user XDG directories for `$SUDO_USER`:
  - `~/.config/bunkerdesk` (user config and `pro.lic` license file)
  - `~/.local/state/bunkerdesk` (`sessions.json`, `.vault.key`, `ui_eval.json`)
  - `~/.local/share/bunkerdesk` (isolated per-bunker XDG and browser profiles under `env/`)

  *(Note for Ubuntu Snap users: if you launched Snap-packaged Firefox inside bunkers, AppArmor stores per-bunker browser profiles under `~/snap/<browser>/common/bunkerdesk-*`, which you can remove manually if no longer needed.)*

> **Warning:** Back up `~/.config/bunkerdesk/pro.lic` and `~/.local/state/bunkerdesk/` before running `--purge` if you intend to reinstall later.

### Uninstalling (NixOS)

Set `services.bunkerdesk.enable = false;` (or remove the module from your configuration) and run `sudo nixos-rebuild switch`. User data under `~/.config/bunkerdesk`, `~/.local/state/bunkerdesk`, and `~/.local/share/bunkerdesk` is preserved unless you delete those directories manually.

---

## 7. Post-Install Verification & Troubleshooting

### Verification Checklist

Run these two commands after installation:

```bash
bunker --version
bunker doctor
```

Expected result: `bunker doctor` reports **6/6 checks passed** (`[1/6]` host tools, `[2/6]` `bunkerdesk` group & active session membership, `[3/6]` `bunkerd` socket `PONG`, `[4/6]` passwordless gateway, `[5/6]` `0600`/`0700` secret/license permissions, and `[6/6]` host NSS/DNS socket masking).

### Common Installation Issues

| Symptom | Cause | Solution |
| :--- | :--- | :--- |
| **`bunker doctor` Check `[1/6]` fails** | Missing `ip`, `wg`, or `sysctl`. | Install prerequisites for your distribution from [Section 2](#2-system-prerequisites). |
| **Check `[2/6]` or `[3/6]` is yellow (`permission denied` / `newgrp bunkerdesk`)** | Your user was added to `bunkerdesk`, but your running login session has not reloaded its group list yet. | Log out of your desktop session and log back in once (or test immediately in a terminal via `newgrp bunkerdesk`). |
| **Check `[3/6]` is red (`bunkerd` offline)** | `bunkerd` service (`systemd` or `runit`) is stopped or failed to start. | On `systemd`, run `sudo systemctl enable --now bunkerd.service` and inspect `PAGER=cat systemctl status bunkerd.service`. On Void Linux (`runit`), inspect `sudo sv status bunkerd` and verify `/var/service/bunkerd -> /etc/sv/bunkerd`. |
| **Check `[4/6]` is yellow (passwordless `bunker exec` not configured)** | `/etc/sudoers.d/zz-bunkerdesk` is missing on FHS Linux, or NixOS module is inactive. | On FHS Linux run `sudo bunker setup` (validates via `visudo -cf`). On NixOS ensure `services.bunkerdesk.enable = true;` and your username is listed in `authorizedUsers`. |
| **Check `[5/6]` is yellow (secret permission warnings)** | `sessions.json`, `.vault.key`, `pro.lic`, or `env/` directories are readable by group/others. | Run `bunker doctor --fix` to restore strict `0700`/`0600` permissions automatically. |
| **Tray icon does not appear on GNOME** | Stock GNOME hides `StatusNotifierItem` tray icons unless an indicator extension is enabled. | Enable **AppIndicator and KStatusNotifierItem Support**, or open the dashboard anytime via `bunker ui show`. |
| **`bunker-ui` fails on X11 with `Library libxkbcommon-x11.so could not be loaded`** | Wayland-default or minimal desktop installs omit the X11 XKB extension library. | Install `libxkbcommon-x11-0` (Debian/Ubuntu/Mint) or `libxkbcommon-x11` (Fedora/RHEL/Arch/Void). |
| **`Import Config (.conf/.env)` or `.lic` file dialog does not open on minimal desktops (`XFCE`, `MATE`, `i3`)** | Recent `xdg-desktop-portal` builds require an active `graphical-session.target`, and the `zenity` fallback utility is absent on minimal installs. | Install `zenity` (`sudo dnf install -y zenity`, `sudo apt install -y zenity`, or `sudo pacman -S zenity`); works immediately without restarting services. |

### Next Steps & Support

- **Daily Usage, Recipes, CLI Reference & Backups:** [`docs/USER_GUIDE.md`](USER_GUIDE.md)
- **Editions & Licensing:** [`PRODUCT_EDITIONS.md`](../PRODUCT_EDITIONS.md)
- **Support Channels:** SimpleX Chat (`https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`) · Email (`konkinetics@proton.me`) · GitHub (`https://github.com/konkinetics`)
