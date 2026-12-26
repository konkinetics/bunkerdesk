# Installing BunkerDesk

**Version:** `v1.2.1`  
**Audience:** Linux desktop users and system administrators

This guide explains how to install, verify, upgrade, and uninstall BunkerDesk across native Linux package formats (`.deb`, `.rpm`, Arch `PKGBUILD`, and Void `.xbps`), the universal FHS release archive (`install.sh`), declarative **NixOS** (`flake.nix` and `services.bunkerdesk`), and Open Core source builds across **systemd**, **runit**, and **SysVinit** hosts.

---

## Table of Contents

1. [Platform Support and Package Architecture](#1-platform-support-and-package-architecture)
2. [System Prerequisites](#2-system-prerequisites)
3. [Method A: Native Distribution Packages](#3-method-a-native-distribution-packages)
4. [Method B: Universal FHS Release Archive](#4-method-b-universal-fhs-release-archive)
5. [Method C: Declarative NixOS](#5-method-c-declarative-nixos)
6. [Method D: Building Open Core from Source](#6-method-d-building-open-core-from-source)
7. [Upgrading and Uninstalling](#7-upgrading-and-uninstalling)
8. [Post-Install Verification and Troubleshooting](#8-post-install-verification-and-troubleshooting)

---

## 1. Platform Support and Package Architecture

### Target Platform Matrix (`v1.2.1`)

| Platform | Distribution Format | Init Supervisor & Desktop Coverage (`v1.2.1`) |
| :--- | :--- | :--- |
| **Ubuntu, Debian & Devuan 6** | Split `.deb` (`bunkerdesk` + `bunkerdesk-ui`) | `systemd` (Ubuntu/Debian GNOME) & `SysVinit` `/etc/init.d/bunkerd` (Devuan 6 XFCE); `amd64` |
| **Fedora 45 & Red Hat Enterprise Linux** | Split `.rpm` (`bunkerdesk` + `bunkerdesk-ui`) | `systemd` under `SELinux Enforcing` (XFCE & GNOME); `x86_64` |
| **Arch Linux** | Split `PKGBUILD` + `bunkerdesk.install` | `systemd` (`makepkg -si`, XFCE & standard desktops); `x86_64` |
| **Void Linux (`glibc`)** | Split `.xbps` + local `x86_64-repodata` | `runit` (`/etc/sv/bunkerd`, XFCE & standard desktops); `x86_64` |
| **NixOS (`26.05` / `26.11+`)** | Declarative `flake.nix` & `services.bunkerdesk` | `systemd` (KDE Plasma 6, XFCE, and headless servers); `x86_64` |
| **Universal FHS Linux Archive** | `bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz` | `install.sh` & `uninstall.sh` for `systemd`, `runit`, and `SysVinit` (`glibc >= 2.34`) |

### Split Package Architecture (`bunkerdesk` vs. `bunkerdesk-ui`)

Native distribution packages are divided into two non-overlapping components so headless servers do not pull in desktop graphics libraries:

* **`bunkerdesk` (base daemon and CLI package):** Installs `bunkerd`, the `bunker` CLI (including `bunker top` and `bunker license` in Pro release packages), manual pages (`bunker(1)`, `bunkerd(8)`), service units, `/etc/bunkerdesk/gateway-ready` (`0644`), and `/etc/sudoers.d/zz-bunkerdesk` (`0440`, validated with `visudo -cf`). Has zero X11, Wayland, or OpenGL dependencies.
* **`bunkerdesk-ui` (desktop GUI and tray add-on):** Requires `bunkerdesk` of the matching version and installs `bunker-ui`, `bunker-ui(1)`, the scalable vector shield icon (`/usr/share/icons/hicolor/scalable/apps/bunkerdesk.svg`, `Icon=bunkerdesk`), the desktop menu launcher (`/usr/share/applications/bunkerdesk.desktop`), and the system tray autostart entry (`/etc/xdg/autostart/bunkerdesk-ui.desktop`).

### Choosing a Deployment Scenario

| Scenario | Recommended Method | Installed Components |
| :--- | :--- | :--- |
| **Desktop Workstation (GUI + System Tray)** | **Method A** (`bunkerdesk` + `bunkerdesk-ui`), **Method B** (`sudo ./install.sh --autostart`), or **Method C** (`edition = "pro";`) | Full suite (`bunkerd`, `bunker`, `bunker-ui` tray & dashboard, `bunker top`). |
| **Headless Server / SSH Workstation (No GUI)** | **Method A** (`bunkerdesk` package only), **Method B** (`sudo ./install.sh`), or **Method C** (`edition = "open-core";` or `autostartUi = false;`) | Daemon + CLI without desktop tray autostart or GUI library dependencies. |
| **Source-Auditable Open Core (MIT CLI Only)** | **Method D** (`cargo build --release`) or **Method C** (`edition = "open-core";`) | Source-built `bunkerd` + `bunker` under the MIT License with zero closed-source code and full CLI parity. |

---

## 2. System Prerequisites

BunkerDesk uses standard Linux kernel network namespaces and in-tree WireGuard interfaces:

* **Linux kernel:** Compiled with WireGuard (`wireguard`) and network namespaces (`CONFIG_NET_NS`) enabled.
* **Host network and service utilities:** `ip` (`iproute2` >= 5.10), `wg` (`wireguard-tools`), `sysctl` (`procps` or `procps-ng`), `sudo`, and an init supervisor (`systemd`, `runit` with `util-linux` `setpriv`, or `SysVinit` with `util-linux` `setpriv`).
* **Desktop GUI (`bunkerdesk-ui` / `bunker-ui`):**
  * An X11 or Wayland session with OpenGL drivers (`mesa-dri` or vendor GL) and a D-Bus `StatusNotifierItem` system tray (built into XFCE and KDE Plasma; on GNOME, enable the AppIndicator extension).
  * `libxkbcommon-x11-0` (Debian/Ubuntu/Devuan) or `libxkbcommon-x11` (Fedora/RHEL/Arch/Void) when running under X11 (pulled in automatically by native `bunkerdesk-ui` packages).
  * `zenity` *(recommended on minimal X11 sessions such as XFCE, MATE, or i3)* so native file chooser dialogs work even when `xdg-desktop-portal` is not active.

When using **Method A (Native Distribution Packages)**, your package manager resolves required runtime dependencies automatically. Before running **Method B (`install.sh`)** or **Method D (Source Build)**, install host utilities manually:

* **Ubuntu, Debian & Devuan 6:**
  ```bash
  sudo apt update && sudo apt install -y iproute2 wireguard-tools procps
  ```
* **Fedora 45 & Red Hat Enterprise Linux:**
  ```bash
  sudo dnf install -y iproute wireguard-tools procps-ng
  ```
* **Arch Linux:**
  ```bash
  sudo pacman -S --needed iproute2 wireguard-tools procps-ng
  ```
* **Void Linux (`glibc`):**
  ```bash
  sudo xbps-install -S iproute2 wireguard-tools procps-ng util-linux
  # Minimal Void desktops running bunker-ui also need OpenGL DRI drivers:
  sudo xbps-install -S mesa-dri
  ```

---

## 3. Method A: Native Distribution Packages

### Prerequisites

* Downloaded release package artifacts for `v1.2.1` matching your distribution (`x86_64` / `amd64`), verified against `SHA256SUMS`.
* An administrative user account invoking package installation via `sudo` (if you install from a direct `root` shell without `sudo`, run `usermod -aG bunkerdesk <your-username>` afterward).

### Procedure

#### Ubuntu, Debian & Devuan 6 (`.deb`, `systemd` & `SysVinit`)

Install both packages for a desktop workstation (or install `./bunkerdesk_1.2.1-1_amd64.deb` alone on a headless server):

```bash
sudo apt install ./bunkerdesk_1.2.1-1_amd64.deb ./bunkerdesk-ui_1.2.1-1_amd64.deb
```

* `bunkerdesk-ui` declares `Recommends: zenity`, which `apt` installs by default for file dialogs on XFCE and minimal X11 sessions.
* The post-install script automatically detects `systemd` (`bunkerd.service`) or `SysVinit` (`/etc/init.d/bunkerd` on Devuan 6), starts `bunkerd`, and adds `$SUDO_USER` to the `bunkerdesk` group.

#### Fedora 45 & Red Hat Enterprise Linux (`.rpm`, `SELinux Enforcing`)

Install both packages for a desktop workstation (or `./bunkerdesk-1.2.1-1.x86_64.rpm` alone on a headless server):

```bash
sudo dnf install ./bunkerdesk-1.2.1-1.x86_64.rpm ./bunkerdesk-ui-1.2.1-1.x86_64.rpm
```

* `bunkerdesk` restores SELinux file contexts (`restorecon`) on `/etc/bunkerdesk`, `/etc/sudoers.d/zz-bunkerdesk`, `/run/bunkerdesk`, `/run/netns`, and `/etc/netns` automatically under `SELinux Enforcing`.
* `bunkerdesk-ui` declares `Recommends: zenity`. On minimal XFCE setups where DNF weak dependencies are disabled (`install_weak_deps=False`), install `zenity` explicitly:
  ```bash
  sudo dnf install -y zenity
  ```

#### Arch Linux (Split `PKGBUILD` + `bunkerdesk.install`)

From the directory containing `PKGBUILD`, `bunkerdesk.install`, and the release archive:

```bash
makepkg -si
sudo usermod -aG bunkerdesk "$USER"
```

* Following Arch packaging conventions, `bunkerdesk.install` enables `bunkerd.service` (`systemd-sysusers` and `systemd-tmpfiles`) without modifying interactive user accounts; run `sudo usermod -aG bunkerdesk "$USER"` once as shown above.
* For native file chooser dialogs on XFCE or minimal X11 window managers, install the optional `zenity` dependency:
  ```bash
  sudo pacman -S --needed zenity
  ```

#### Void Linux (`.xbps` + `x86_64-repodata`, `runit`)

From the directory containing the `.xbps` packages and `x86_64-repodata`:

```bash
sudo xbps-install --repository=$PWD bunkerdesk bunkerdesk-ui
```

* Installs and links the `runit` service (`/etc/sv/bunkerd` -> `/var/service/bunkerd`) bounded via `setpriv --no-new-privs`, and adds `$SUDO_USER` to the `bunkerdesk` group.
* On headless Void servers, omit `bunkerdesk-ui`. On XFCE or minimal X11 desktops, install `zenity` (and `mesa-dri` if OpenGL drivers are not yet present):
  ```bash
  sudo xbps-install -S zenity
  ```

### Verification

1. **Log out** of your desktop or SSH session and **log back in once** so your `bunkerdesk` group membership becomes active in your user session.
2. Run the 6-point host readiness audit:
   ```bash
   bunker doctor
   ```
3. Launch **BunkerDesk** from your desktop application menu (or wait for tray autostart on next login), or test an offline Air-Gap (`lo`-only) namespace from the terminal:
   ```bash
   bunker new vault --air-gap
   bunker status
   ```

---

## 4. Method B: Universal FHS Release Archive

> **Important:** Do **not** run `install.sh` on NixOS. The script detects `/etc/NIXOS` and exits cleanly; use [Method C: Declarative NixOS](#5-method-c-declarative-nixos) instead.

### Concept: What `install.sh` Configures

Running `sudo ./install.sh` performs an idempotent installation on standard FHS Linux distributions (`glibc >= 2.34`):

* Creates the unprivileged `bunkerdesk` system user and group (`/etc/sysusers.d/bunkerdesk.conf` on `systemd`, or `groupadd`/`useradd`), and adds `$SUDO_USER` to `bunkerdesk`.
* Installs `bunkerd`, `bunker`, and `bunker-ui` (when present) into `<prefix>/bin` (default `/usr/local/bin`), along with man pages, licenses, Markdown guides, the scalable vector icon (`<prefix>/share/icons/hicolor/scalable/apps/bunkerdesk.svg`), and `<prefix>/share/applications/bunkerdesk.desktop`.
* Configures service supervision automatically for your active init system:
  * **`systemd`:** Installs `/etc/tmpfiles.d/bunkerdesk.conf` and enables `bunkerd.service` (`Before=display-manager.service`, scoped Linux capabilities, `NoNewPrivileges=true`).
  * **`runit` (Void Linux):** Installs `/etc/sv/bunkerd/run` (using `setpriv` capability bounding and `--no-new-privs`) and links `/var/service/bunkerd` (or `/run/runit/service/bunkerd`).
  * **`SysVinit` (Devuan 6 and compatible systems):** Installs `/etc/init.d/bunkerd` (`0755`, using `setpriv` capability bounding and `start-stop-daemon`), registers default runlevels via `update-rc.d` or `chkconfig`, and starts the daemon.
* Installs `/etc/sudoers.d/zz-bunkerdesk` (`0440`, validated via `visudo -cf`) and `/etc/bunkerdesk/gateway-ready` (`0644`).
* When `--autostart` is passed (and `bunker-ui` is present), installs `/etc/xdg/autostart/bunkerdesk-ui.desktop` launching `bunker-ui --tray`.

### Prerequisites

* Host utilities installed from [Section 2](#2-system-prerequisites).
* Downloaded archive `bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz` verified against its `.sha256` checksum.

### Procedure

1. **Verify and extract the release archive:**
   ```bash
   sha256sum -c bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz.sha256
   tar -xzf bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz
   cd bunkerdesk-pro-1.2.1-x86_64-linux
   ```

2. **Run the installer for your target environment:**
   * **Desktop Workstation (GUI + System Tray Autostart):**
     ```bash
     sudo ./install.sh --autostart
     ```
   * **Headless Server / Console-Only (No Tray Autostart):**
     ```bash
     sudo ./install.sh
     ```
   *(Optional: pass `--prefix /usr` to install under `/usr/bin` instead of `/usr/local/bin`.)*

### Verification

1. **Log out and log back in once** to activate `bunkerdesk` group membership.
2. Run `bunker doctor` and verify that all 6 checks pass (`[1/6]` through `[6/6]`).

---

## 5. Method C: Declarative NixOS

Manage BunkerDesk declaratively on **NixOS (`26.05` / `26.11+`)** via `services.bunkerdesk`, tested on KDE Plasma 6, XFCE, and headless NixOS servers. Both classic `/etc/nixos/configuration.nix` and `flake.nix` are supported.

### Prerequisites

* NixOS `26.05` or `26.11+` (`x86_64-linux`).
* Your interactive username ready to add to `services.bunkerdesk.authorizedUsers`.

### Procedure

#### Option 1: Classic `/etc/nixos/configuration.nix` (Without Flakes)

```nix
{ config, pkgs, ... }:
let
  bunkerdesk = builtins.fetchTarball "https://github.com/konkinetics/bunkerdesk/archive/refs/tags/v1.2.1.tar.gz";
in
{
  imports = [ "${bunkerdesk}/nix/module.nix" ];

  services.bunkerdesk = {
    enable = true;
    edition = "pro"; # Desktop GUI + tray; use "open-core" for source-built CLI-only (zero GUI deps)
    # autostartUi = false; # Uncomment on headless Pro servers to disable tray autostart
    authorizedUsers = [ "alice" ];
  };
}
```

#### Option 2: NixOS Flakes (`flake.nix`), Declarative Tunnels & `confinedServices`

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bunkerdesk.url = "github:konkinetics/bunkerdesk/v1.2.1";
  };

  outputs = { self, nixpkgs, bunkerdesk, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bunkerdesk.nixosModules.default
        {
          services.bunkerdesk = {
            enable = true;
            edition = "pro"; # or "open-core" (headless/CLI-only MIT source build, zero GUI deps)
            # autostartUi = false; # set false on headless Pro servers
            authorizedUsers = [ "alice" ];
            # licenseFile = "/etc/nixos/secrets/pro.lic"; # must reside outside /nix/store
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

Apply the configuration:

```bash
sudo nixos-rebuild switch
# Or with Flakes:
sudo nixos-rebuild switch --flake .#myhost
```

### Pro Edition, Offline Tarballs & License Keys on NixOS

* **Pro Binary Bundle (`edition = "pro"`):** Fetches the SHA-256-pinned `v1.2.1` Pro archive, patches the NixOS ELF interpreter and X11/Wayland/OpenGL/D-Bus library paths, installs `Icon=bunkerdesk` and tray autostart (`autostartUi = true` by default), and sets `RuntimeDirectoryPreserve = "yes"` on `nscd.service` automatically when `services.nscd.enable` is active. Pro runs in unrestricted `[ UNREGISTERED ]` evaluation mode. Perpetual `v1.x` offline `Ed25519` `.lic` keys (`EULA.md` `v2.5`, zero telemetry; `$40` personal up to 3 private devices or `$60/seat` team, Monero / XMR only) open for commercial sale with `v1.3.0` (`https://konkinetics.com`).
* **Offline / Air-Gapped NixOS Rebuilds:** Point `proTarball` to a local release archive:
  ```nix
  services.bunkerdesk.proTarball = /etc/nixos/dist/bunkerdesk-pro-1.2.1-x86_64-linux.tar.gz;
  ```
* **License Activation:** Activate per user via `bunker license activate ~/Downloads/KDS-2026-0001.lic` (`~/.config/bunkerdesk/pro.lic`, mode `0600`) or system-wide via `services.bunkerdesk.licenseFile = "/etc/nixos/secrets/pro.lic";` (paths inside `/nix/store` are rejected at evaluation time so private keys are not copied into the world-readable Nix store).

### Verification

1. Log out and log back in once (or run `newgrp bunkerdesk` in your current shell).
2. Run `bunker doctor` and confirm all 6 readiness checks report green.

---

## 6. Method D: Building Open Core from Source

This method compiles `bunkerd` and `bunker` directly from the MIT-licensed Open Core source tree with zero closed-source binaries and zero X11, Wayland, or OpenGL build dependencies. Open Core includes the full kernel namespace orchestrator, ChaCha20 credential encryption (`Portable Keyfile` default and `Machine-Bound` option), 3-tier tunnel self-healing, 128-event RAM ring buffer (`bunker events`), profile management (`bunker rm`), graceful `/proc` process termination, 6-point `bunker doctor` audit, and `bunker exec` application confinement (including the pure-Rust Wayland `StatusNotifierItem` system tray bridge).

### Prerequisites

* Rust toolchain (`rustc` and `cargo` 1.78+).
* Host utilities from [Section 2](#2-system-prerequisites).

### Procedure

1. **Compile Open Core (`bunkerd` and `bunker`)** from the repository root using `--remap-path-prefix` so your local `$HOME` directory path is stripped from compiled binaries:
   ```bash
   RUSTFLAGS="--remap-path-prefix=$HOME=/build" cargo build --release -p bunkerd -p bunker
   ```

2. **Install onto an FHS Linux host** (`packaging/install.sh` automatically detects the compiled binaries in `target/release/` and configures `systemd`, `runit`, or `SysVinit` plus `/etc/sudoers.d/zz-bunkerdesk`):
   ```bash
   sudo ./packaging/install.sh
   ```

### Verification

1. Log out and log back in once so your session picks up the `bunkerdesk` group.
2. Run `bunker --version` (confirms `BunkerDesk Open Core`) and `bunker doctor` (confirms 6/6 checks passed).

---

## 7. Upgrading and Uninstalling

### Upgrading

Upgrading preserves your encrypted profiles (`~/.local/state/bunkerdesk/sessions.json` and `.vault.key`), per-bunker application profiles (`~/.local/share/bunkerdesk/env/`), and Pro license key (`~/.config/bunkerdesk/pro.lic`):

* **Ubuntu, Debian & Devuan 6 (`.deb`):** Run `sudo apt install ./bunkerdesk_<ver>-1_amd64.deb ./bunkerdesk-ui_<ver>-1_amd64.deb`.
* **Fedora & RHEL (`.rpm`):** Run `sudo dnf upgrade ./bunkerdesk-<ver>-1.x86_64.rpm ./bunkerdesk-ui-<ver>-1.x86_64.rpm`.
* **Arch Linux (`PKGBUILD`):** Place the updated `PKGBUILD`, `bunkerdesk.install`, and archive in your build directory and run `makepkg -si`.
* **Void Linux (`.xbps`):** Run `sudo xbps-install -u --repository=$PWD bunkerdesk bunkerdesk-ui`.
* **Universal FHS Archive (`install.sh`):** Extract the new archive and re-run `sudo ./install.sh` with the same `--prefix` and `--autostart` flags.
* **NixOS:** Update the flake input (`nix flake update bunkerdesk`) or `fetchTarball` tag and run `sudo nixos-rebuild switch`.

### Uninstalling Native Distribution Packages

* **Ubuntu, Debian & Devuan 6:**
  ```bash
  sudo apt remove bunkerdesk-ui bunkerdesk
  # Or remove system configuration files (/etc/sudoers.d/zz-bunkerdesk, /etc/init.d/bunkerd) as well:
  sudo apt purge bunkerdesk-ui bunkerdesk
  ```
* **Fedora & RHEL:**
  ```bash
  sudo dnf remove bunkerdesk-ui bunkerdesk
  ```
* **Arch Linux:**
  ```bash
  sudo pacman -R bunkerdesk-ui bunkerdesk
  ```
* **Void Linux:**
  ```bash
  sudo xbps-remove bunkerdesk-ui bunkerdesk
  ```

System package managers do not delete files inside user home directories. To remove your personal profiles, vault key, isolated browser/app directories, and Pro license after uninstalling packages, delete `~/.config/bunkerdesk`, `~/.local/state/bunkerdesk`, and `~/.local/share/bunkerdesk` manually.

### Uninstalling the Universal FHS Archive (`uninstall.sh`)

* **Remove system files while keeping saved profiles, app data, and Pro license (default):**
  ```bash
  sudo ./uninstall.sh
  ```
  Stops and removes `bunkerd` across `systemd` (`bunkerd.service`), `runit` (`/var/service/bunkerd` and `/etc/sv/bunkerd`), or `SysVinit` (`/etc/init.d/bunkerd`), removes binaries, `/etc/sudoers.d/zz-bunkerdesk`, `sysusers.d`/`tmpfiles.d` files, desktop/autostart entries, icons, man pages, docs, and `/run/bunkerdesk` while **preserving** `~/.config/bunkerdesk`, `~/.local/state/bunkerdesk`, and `~/.local/share/bunkerdesk`.

* **Complete removal including user data (`--purge`):**
  ```bash
  sudo ./uninstall.sh --purge
  ```
  Performs the full system removal above and permanently deletes all three user XDG directories for `$SUDO_USER`:
  * `~/.config/bunkerdesk` (user config and `pro.lic` license file)
  * `~/.local/state/bunkerdesk` (`sessions.json`, `.vault.key`, `ui_eval.json`)
  * `~/.local/share/bunkerdesk` (per-bunker XDG and browser profiles under `env/`)

  *(Note for Ubuntu Snap users: if you launched Snap-packaged browsers inside bunkers, AppArmor stores per-bunker profiles under `~/snap/<browser>/common/bunkerdesk-*`, which can be deleted manually if no longer needed.)*

> **Warning:** Back up `~/.config/bunkerdesk/pro.lic` and `~/.local/state/bunkerdesk/` (including `.vault.key`) before running `--purge` if you plan to reinstall later.

### Uninstalling on NixOS

Set `services.bunkerdesk.enable = false;` (or remove the module import) and run `sudo nixos-rebuild switch`. User directories under `~/.config/bunkerdesk`, `~/.local/state/bunkerdesk`, and `~/.local/share/bunkerdesk` remain intact unless removed manually.

---

## 8. Post-Install Verification and Troubleshooting

### Verification Checklist

Run these commands as your normal desktop or SSH user:

```bash
bunker --version
bunker doctor
```

Expected output: `bunker doctor` reports **6/6 green checks**:
1. `[1/6]` Host network utilities (`ip`, `wg`, `sysctl`).
2. `[2/6]` `bunkerdesk` group existence and active session group membership.
3. `[3/6]` Daemon socket permissions (`/run/bunkerdesk/daemon.sock`) and `bunkerd` `PONG` liveness.
4. `[4/6]` Passwordless execution gateway (`/etc/sudoers.d/zz-bunkerdesk` or NixOS rules).
5. `[5/6]` Strict `0700`/`0600` permissions on user secret, vault-key, and license paths.
6. `[6/6]` Host NSS/DNS IPC socket masking and `nscd.service` runtime directory preservation check.

### Troubleshooting Reference

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| **`bunker doctor` Check `[1/6]` fails** | Missing `ip`, `wg`, or `sysctl`. | Install host prerequisites for your distribution from [Section 2](#2-system-prerequisites). |
| **Check `[2/6]` or `[3/6]` is yellow (`permission denied` / `newgrp bunkerdesk`)** | Your account is not yet in `bunkerdesk`, or your current login session has not reloaded group memberships. | Ensure your user is in the group (`sudo usermod -aG bunkerdesk "$USER"` on Arch or root installs), then log out and log back in once (or run `newgrp bunkerdesk` in the current terminal). |
| **Check `[3/6]` is red (`bunkerd` not running)** | The `bunkerd` service is stopped under your init supervisor. | **`systemd`:** `sudo systemctl enable --now bunkerd.service` and check `PAGER=cat systemctl status bunkerd.service`.<br>**`runit` (Void):** `sudo sv status bunkerd` and verify `/var/service/bunkerd -> /etc/sv/bunkerd`.<br>**`SysVinit` (Devuan 6):** `sudo /etc/init.d/bunkerd status` and `sudo /etc/init.d/bunkerd restart`. |
| **Check `[4/6]` is yellow (passwordless gateway not configured)** | `/etc/sudoers.d/zz-bunkerdesk` is missing on FHS Linux, or NixOS `authorizedUsers` omits your user. | On FHS Linux, run `sudo bunker setup` (validates via `visudo -cf`). On NixOS, verify `services.bunkerdesk.enable = true;` and add your username to `authorizedUsers`. |
| **Check `[5/6]` is yellow (secret permission warning)** | `sessions.json`, `.vault.key`, `pro.lic`, or `env/` directories allow group/world access. | Run `bunker doctor --fix` to restore `0700`/`0600` permissions automatically. |
| **Check `[6/6]` is yellow (`nscd.service` has `RuntimeDirectoryPreserve=no`)** | Active host `nscd.service` recreates `/run/nscd` on restart without preserving its directory inode. | `bunker exec` is unaffected because it builds a private read-only `/run` tree. If you confine custom `systemd` services via `InaccessiblePaths=-/run/nscd`, add a drop-in on `nscd.service` setting `RuntimeDirectoryPreserve=yes` (configured automatically on NixOS). |
| **System tray icon is hidden on GNOME** | Stock GNOME Shell omits `StatusNotifierItem` support without an extension. | Enable **AppIndicator and KStatusNotifierItem Support**, or open the dashboard anytime with `bunker ui show` (or from the application menu). |
| **`bunker-ui` fails on X11 with missing `libxkbcommon-x11.so`** | Minimal or Wayland-only desktop install lacks the X11 XKB library when running an X11 session. | Install `libxkbcommon-x11-0` (Debian/Ubuntu/Devuan) or `libxkbcommon-x11` (Fedora/RHEL/Arch/Void). |
| **File chooser dialog (`Import Config` / `.lic`) does not open on XFCE, MATE, or i3** | Minimal X11 session lacks an active `xdg-desktop-portal` backend and `zenity` is not installed. | Install `zenity` (`sudo apt install zenity`, `sudo dnf install zenity`, `sudo pacman -S zenity`, or `sudo xbps-install -S zenity`); takes effect immediately without restarting `bunker-ui`. |

### Next Steps and Support

* **User Guide, Operational Recipes, CLI Reference & Backups:** [`docs/USER_GUIDE.md`](USER_GUIDE.md)
* **Editions, Licensing & Roadmap:** [`PRODUCT_EDITIONS.md`](../PRODUCT_EDITIONS.md)
* **Support Channels:** Website (`https://konkinetics.com`) · SimpleX Chat (`https://smp19.simplex.im/a#Hv2HC6VISDuXDXDPRLkbC_BUjXoR8RlTkrimE9lfFdA`, direct inquiries) · Email (`konkinetics@proton.me`) · GitHub (`https://github.com/konkinetics/bunkerdesk`)
