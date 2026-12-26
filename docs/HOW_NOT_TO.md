# Topological VPN Bunkers from Scratch
### Or: How Not to Use BunkerDesk

> **Platform Scope:** The manual blueprint in Sections 1 through 6 was written, verified, and run in production on **NixOS (26.05+, declarative `systemd` stage-2, in-tree `wireguard.ko`)** for declarative reproducibility. It assumes working fluency with Linux namespaces, capability bounding sets, `iproute2`, and `systemd` units. If you prefer to build this manually on an imperative FHS distribution, adapting unit paths, `/etc/resolv.conf` lifecycle, and privilege wrappers to your init and resolver stack is left to you. *(BunkerDesk `v1.2.1` itself ships native support for both NixOS and standard FHS Linux, including Ubuntu/Debian with Snap, Arch, RHEL/Fedora under `SELinux Enforcing`, Void Linux on `runit`, and Devuan on `SysVinit`.)*

Most desktop VPN clients treat traffic isolation as a routing preference rather than a hard kernel boundary. They instantiate `wg0` inside the host's root network namespace (`init_net`), layer `fwmark` policy-routing tables on top, inject `nftables` or `iptables` rules into the host firewall as a "kill-switch," and hope that `systemd-resolved`, DHCP renewals, or an IPv6 Router Advertisement never win a race condition when the machine resumes from `S3` suspend.

The Linux kernel provides a cleaner primitive: `CLONE_NEWNET`. Instead of filtering packets inside a shared network stack, you move the interface and the target processes into a separate network topology where no clearnet route exists.

This document does not cover namespace fundamentals. For readers who want to study the kernel mechanics in depth, we recommend **Michael Kerrisk's** LWN series, [**Namespaces in operation**](https://lwn.net/Articles/531114/), which we consider essential reading, especially **Part 2** (*the namespaces API: `clone()`, `unshare()`, `setns()`, `/proc/[pid]/ns`*) and **Part 7** (*Network namespaces*).

Below is the complete blueprint for building a dual-bunker workstation setup on pure NixOS (one headless daemon bunker and one interactive desktop GUI bunker) without installing **BunkerDesk**.

---

## 1. Kernel Physics: The `init_net` Socket Birth Property

Avoid bridging a VPN namespace back to `init_net` with `veth` pairs and NAT when your objective is strict leak containment. A `veth` link restores L2/L3 adjacency to the host stack and puts your isolation boundary back at the mercy of firewall state.

In-tree WireGuard interfaces have a specific architectural property: **a `wireguard` netdev retains its outer UDP transport socket in the network namespace where the interface was originally created**.

1. Create `wg_vpn` inside `init_net` (PID 1's namespace, where physical NICs live). Its encapsulating UDP socket stays permanently bound inside `init_net`.
2. Move the netdev into the isolated namespace: `ip link set wg_vpn netns vpn`.

Inside `netns: vpn`, the kernel routing table contains **only two interfaces**: `lo` (`127.0.0.1/8`) and `wg_vpn` (`10.64.0.2/32`, `default dev wg_vpn`). There is no physical NIC, no `veth` peer, no host LAN ARP table, no local router gateway, and (once privileges are dropped) no `CAP_NET_ADMIN` to mutate routes. If the tunnel goes down, outbound packets hit an immediate kernel dead-end (`ENETUNREACH`). Nothing leaks to clearnet because clearnet does not exist in that namespace's FIB.

---

## 2. Declarative Plumbing & Boot-Race Watchdog (`nixos/bunkers.nix`)

Relying on `wg-quick` or ordering tunnel units after `network-online.target` introduces a classic laptop boot race: if the system boots with Wi-Fi disabled, behind a captive portal, or out of coverage, DNS resolution fails and the unit either hangs boot or enters a failed state.

To avoid this, construct the namespace and configure cryptographic peers offline first. Feed keys to `wg set` via bash's builtin `printf` inside process substitution `<(...)`: secrets never touch disk, and using the shell builtin avoids forking an external binary whose arguments could be scraped from `/proc/[pid]/cmdline`. Signal `systemd-notify --ready` before touching the network, then run a lightweight L3 watchdog loop to re-bind the peer across link transitions.

> **Endpoint Resolution Note:** Running `ip netns exec "${ns}" wg set ... endpoint "$PEER_ENDPOINT"` resolves hostnames *inside* the isolated namespace, which has no external connectivity while the tunnel is down. In this simplified manual script, `PEER_ENDPOINT` **must be a numeric `IPv4:port` literal**. Supporting DNS-based WireGuard endpoints across Wi-Fi roaming requires resolving the hostname in `init_net` on the host side before passing the resolved IP into the namespace (which `bunkerd` handles automatically).

```nix
{ config, pkgs, lib, ... }:
let
  mkBunkerService = { ns, iface, envFile, pingTarget ? "10.64.0.1" }: {
    description = "Topological WireGuard Bunker (${ns})";
    wantedBy = [ "multi-user.target" ];
    before = [ "display-manager.service" ];
    path = with pkgs; [ iproute2 wireguard-tools procps iputils systemd coreutils ];
    serviceConfig = {
      Type = "notify";
      NotifyAccess = "all";
      WatchdogSec = "60s";
      # chmod 0600 root:root (MY_IP, MY_KEY, MY_PSK, PEER_KEY, PEER_ENDPOINT [numeric IP:port], DNS_IP)
      EnvironmentFile = envFile;
      Restart = "always";
      RestartSec = "5s";
      ExecStart = pkgs.writeShellScript "bunker-${ns}-up" ''
        set -euo pipefail
        ip netns add "${ns}" 2>/dev/null || true
        ip netns exec "${ns}" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
        ip netns exec "${ns}" sysctl -qw net.ipv6.conf.default.disable_ipv6=1 || true
        ip netns exec "${ns}" sysctl -qw net.ipv6.conf.lo.disable_ipv6=1 || true
        ip -n "${ns}" link set dev lo up
        mkdir -p "/etc/netns/${ns}"
        printf 'nameserver %s\n' "$DNS_IP" > "/etc/netns/${ns}/resolv.conf"
        ip -n "${ns}" link del "${iface}" 2>/dev/null || true
        ip link del "${iface}" 2>/dev/null || true
        # Created in init_net -> migrated into target netns
        ip link add "${iface}" type wireguard
        ip link set "${iface}" netns "${ns}"
        ip -n "${ns}" link set "${iface}" mtu "''${WG_MTU:-1320}"
        ip -n "${ns}" addr replace "''${MY_IP}/32" dev "${iface}"
        ip -n "${ns}" link set "${iface}" up
        ip -n "${ns}" route replace default dev "${iface}"
        # Offline peer configuration (no DNS lookup required at boot)
        ip netns exec "${ns}" wg set "${iface}" \
          private-key <(printf '%s\n' "$MY_KEY") \
          peer "$PEER_KEY" \
          preshared-key <(printf '%s\n' "$MY_PSK") \
          allowed-ips 0.0.0.0/0 \
          persistent-keepalive "''${KEEPALIVE:-15}"
        systemd-notify --ready
        ip netns exec "${ns}" wg set "${iface}" peer "$PEER_KEY" endpoint "$PEER_ENDPOINT" 2>/dev/null || true
        # L3 roaming & endpoint refresh loop (numeric IPv4:port)
        while true; do
          if ! ip netns exec "${ns}" ping -c 2 -W 3 "${pingTarget}" >/dev/null 2>&1; then
            ip netns exec "${ns}" wg set "${iface}" peer "$PEER_KEY" endpoint "$PEER_ENDPOINT" 2>/dev/null || true
          fi
          systemd-notify WATCHDOG=1
          sleep 20
        done
      '';
      ExecStopPost = pkgs.writeShellScript "bunker-${ns}-down" ''
        ip -n "${ns}" link del "${iface}" 2>/dev/null || true
        ip link del "${iface}" 2>/dev/null || true
        ip netns del "${ns}" 2>/dev/null || true
      '';
    };
  };
in {
  systemd.services."bunker-vpn" = mkBunkerService {
    ns = "vpn";
    iface = "wg_vpn";
    envFile = "/etc/nixos/secrets/vpn-desktop.env";
  };
  systemd.services."bunker-relay" = mkBunkerService {
    ns = "vpn-relay";
    iface = "wg_relay";
    envFile = "/etc/nixos/secrets/vpn-relay.env";
  };
}
```

---

## 3. Bunker #1: Headless Daemons in `tmpfs` with Zero Capabilities

P2P daemons, censorship-circumvention relays, and background workers running in `init_net` risk exposing the host's physical IP on `0.0.0.0` wildcard binds and leave persistent state on disk. Confine them declaratively to `vpn-relay` using `systemd`'s native namespace directives, ephemeral `DynamicUser` + `RuntimeDirectory` storage (so ownership matches the unprivileged service user automatically), and an empty capability bounding set:

```nix
systemd.services."snowflake-bunkered" = {
  bindsTo = [ "bunker-relay.service" ];
  after = [ "bunker-relay.service" ];
  wantedBy = [ "multi-user.target" ];
  serviceConfig = {
    Type = "simple";
    DynamicUser = true;
    RuntimeDirectory = "snowflake-bunkered";
    RuntimeDirectoryMode = "0750";
    NetworkNamespacePath = "/run/netns/vpn-relay";
    TemporaryFileSystem = [ "/run/systemd/resolve:ro,mode=0755" ];
    BindReadOnlyPaths = [ "/etc/netns/vpn-relay/resolv.conf:/etc/resolv.conf" "-/etc/netns/vpn-relay/resolv.conf:/run/systemd/resolve/stub-resolv.conf" "-/etc/netns/vpn-relay/resolv.conf:/run/systemd/resolve/resolv.conf" ];
    InaccessiblePaths = [ "-/run/nscd" "-/var/run/nscd" "-/run/avahi-daemon" ];
    CapabilityBoundingSet = "";
    NoNewPrivileges = true;
    ExecStart = "${pkgs.snowflake}/bin/proxy";
    Restart = "on-failure";
    RestartSec = "15s";
  };
};
```

Because `vpn-relay` owns an independent loopback instance (`127.0.0.1`), any local control or RPC port bound inside that namespace remains unreachable from unprivileged processes executing on the clearnet host (unused RPC listeners such as `:9091` should still be disabled in application configs as standard defense-in-depth). Using `bindsTo` also ensures the daemon stops immediately if `bunker-relay.service` is torn down.

---

## 4. Bunker #2: Crossing the Desktop Privilege Boundary

Entering a named network namespace (`setns(fd, CLONE_NEWNET)`) and bind-mounting `/etc/netns/<ns>/resolv.conf` over `/etc/resolv.conf` (`CLONE_NEWNS`) requires root capabilities. Chaining `sudo ip netns exec vpn sudo -u alice <app>` breaks desktop session semantics: nested `sudo` resets supplementary groups (`audio`, `video`, `render`), strips `XDG_RUNTIME_DIR`, severs PipeWire/Wayland sockets, and leaves privileged parent processes lingering in the process tree.

Use a narrow root-entry helper that compares namespace `(dev, ino)` pairs (`stat -Lc '%d:%i' /proc/self/ns/net`) to avoid redundant privilege escalation, whitelists only display/audio/locale variables, validates the namespace name strictly, derives the target UID/GID solely from `sudo`'s trusted `SUDO_UID`/`SUDO_GID` environment (rejecting `0`), and drops privileges irreversibly via `setpriv --no-new-privs`:

```nix
let
  runInBunker = pkgs.writeShellScriptBin "run-in-bunker" ''
    set -euo pipefail
    NS="vpn"
    [ -e "/run/netns/$NS" ] || { echo "ERROR: netns '$NS' is not active." >&2; exit 1; }
    SELF_NS="$(stat -Lc '%d:%i' /proc/self/ns/net)"
    TARGET_NS="$(stat -Lc '%d:%i' "/run/netns/$NS")"
    if [ "$SELF_NS" = "$TARGET_NS" ]; then
      exec "$@"
    fi
    exec /run/wrappers/bin/sudo /etc/bunker-enter-root "$NS" -- "$@"
  '';
  bunkerEnterRoot = pkgs.writeShellScript "bunker-enter-root" ''
    set -euo pipefail
    NS="''${1:-}"; shift || true
    [ "''${1:-}" = "--" ] && shift
    case "$NS" in
      ""|*[!a-zA-Z0-9_-]*)
        echo "ERROR: invalid netns name." >&2; exit 1 ;;
    esac
    TARGET_UID="''${SUDO_UID:-}"
    TARGET_GID="''${SUDO_GID:-}"
    case "$TARGET_UID:$TARGET_GID" in
      *[!0-9:]*|:*|*:) echo "ERROR: missing SUDO_UID/SUDO_GID." >&2; exit 1 ;;
    esac
    if [ "$TARGET_UID" -eq 0 ] || [ "$TARGET_GID" -eq 0 ]; then
      echo "ERROR: refusing to drop to UID/GID 0." >&2; exit 1
    fi
    exec ${pkgs.iproute2}/bin/ip netns exec "$NS" \
      ${pkgs.util-linux}/bin/setpriv \
        --reuid="$TARGET_UID" --regid="$TARGET_GID" --init-groups \
        --inh-caps=-all --no-new-privs \
      "$@"
  '';
in {
  environment.etc."bunker-enter-root" = { source = bunkerEnterRoot; mode = "0755"; };
  environment.systemPackages = [ runInBunker ];
  security.sudo.extraConfig = ''
    Defaults!/etc/bunker-enter-root env_keep += "DISPLAY WAYLAND_DISPLAY XAUTHORITY XDG_RUNTIME_DIR PULSE_SERVER PIPEWIRE_REMOTE LANG LC_ALL LC_TIME TZ LOCALE_ARCHIVE"
  '';
  security.sudo.extraRules = [{
    users = [ "alice" ];
    commands = [{
      command = "/etc/bunker-enter-root";
      options = [ "NOPASSWD" ];
    }];
  }];
}
```

Never accept target UID/GID as command-line arguments in a passwordless `sudo` wrapper; doing so turns a namespace helper into a trivial local root escalation. Notice also that `DBUS_SESSION_BUS_ADDRESS` is deliberately omitted from `env_keep`.

---

## 5. Blocking Single-Instance IPC Escapes (D-Bus, Profiles & `WM_CLASS`)

A subtle failure mode in DIY `ip netns` desktop setups comes from single-instance application IPC.

Suppose a clearnet Firefox window is already running on the host. You execute `run-in-bunker firefox https://ipleak.net` and see a new browser window appear. If `DBUS_SESSION_BUS_ADDRESS` was inherited, **that window is running in clearnet**.

Filesystem-backed Unix domain sockets (`AF_UNIX`, such as `/run/user/1000/bus`) are scoped to the mount/filesystem namespace, not `CLONE_NEWNET`. When the new browser process starts inside `netns: vpn`, it connects to the host's session D-Bus, detects the existing primary instance in `init_net`, hands the URL over IPC to the clearnet process, and exits `0`.

Preventing cross-namespace IPC escapes requires three controls:

1. **Sever or Isolate the Session Bus:** Unset `DBUS_SESSION_BUS_ADDRESS` (or point it to `unix:path=/dev/null`). For GTK/Qt applications that require an active session bus for file dialogs, spawn a dedicated per-bunker `dbus-daemon --session --nofork` bound to a separate socket in `$XDG_RUNTIME_DIR`, isolated from host services and `DBusActivatable=true` desktop entries.
2. **Separate Profile State & Backup Hygiene:** Enforce `MOZ_NO_REMOTE=1`, `--no-remote`, `--new-instance`, and a dedicated `0700` profile directory (exclude its cache subdirectory from `restic`/`borg` backup jobs to avoid archiving transient browser cache). Pass `LC_ALL=en_US.UTF-8` if you want uniform `Accept-Language` headers regardless of host locale.
3. **Separate X11/Wayland Window Class:** Wrap the binary via a distinct symlink name and `--class` so window managers do not group bunkered windows under the clearnet browser launcher:

```nix
let
  firefoxVpnBin = pkgs.runCommand "firefox-vpn-bin" {} ''
    mkdir -p "$out/bin"
    ln -s "${pkgs.firefox}/bin/firefox" "$out/bin/firefox-vpn-bin"
  '';
  startFirefoxBunker = pkgs.writeShellScriptBin "start-firefox-bunker" ''
    set -euo pipefail
    PROFILE_DIR="$HOME/.local/share/bunker-env/vpn/firefox-profile"
    mkdir -p -m 0700 "$PROFILE_DIR"
    exec run-in-bunker ${pkgs.coreutils}/bin/env \
      -u DBUS_SESSION_BUS_ADDRESS \
      MOZ_NO_REMOTE=1 \
      MOZ_DBUS_REMOTE=0 \
      LC_ALL=en_US.UTF-8 \
      ${firefoxVpnBin}/bin/firefox-vpn-bin \
        --class firefox-vpn-bin \
        --no-remote \
        --new-instance \
        --profile "$PROFILE_DIR" \
        "$@"
  '';
in {
  environment.systemPackages = [
    firefoxVpnBin
    startFirefoxBunker
    (pkgs.makeDesktopItem {
      name = "firefox-vpn";
      desktopName = "Firefox (VPN Bunker)";
      exec = "start-firefox-bunker %U";
      icon = "security-high";
      startupWMClass = "firefox-vpn-bin";
      categories = [ "Network" "WebBrowser" ];
    })
  ];
}
```

---

## 6. Cross-App URL Dispatch & the `127.0.0.53` Mount Caveat

When a mail client or messenger running inside `netns: vpn` opens an `https://` link, it invokes an external opener (`xdg-open`, `gio open`, `exo-open`, `sensible-browser`, or `x-www-browser`). Without D-Bus portals, the opener falls back to local MIME handlers and may launch an unisolated browser binary or fail outright.

To keep clicked links inside the namespace, route browser dispatch based on whether `wg_vpn` is present in the caller's current network namespace:

```bash
#!/usr/bin/env bash
# smart-open-browser
set -euo pipefail
if ip link show wg_vpn >/dev/null 2>&1; then
  exec start-firefox-bunker -new-tab "$@"
else
  exec firefox -new-tab "$@"
fi
```

This simple interface check works for a single hardcoded WireGuard bunker; scaling to multiple simultaneous VPN bunkers or offline Air-Gap namespaces requires dynamically generated per-bunker wrappers rather than a static `wg_vpn` probe.

In practice, many desktop applications also ignore `$BROWSER` and hardcode calls to `xdg-open`, `gio`, or DE-specific helpers. Full coverage requires prepending a per-bunker directory to `$PATH` that shadows all five opener entry points for `http://` and `https://` schemes, along with per-DE configuration overrides (such as `xfce4/helpers.rc` via `XDG_CONFIG_HOME`) when running apps against a shared host profile.

**Note on Snap Confinement (`127.0.0.53`):** If you port this architecture to a distribution using Canonical Snap packages, be aware that Snap constructs its own `CLONE_NEWNS` mount namespace and replaces `ip netns exec`'s `/etc/resolv.conf` bind-mount with a symlink targeting `systemd-resolved` at `127.0.0.53:53`. Because `systemd-resolved` does not run inside your isolated `CLONE_NEWNET` bunker, DNS resolution inside Snap apps will fail unless you also run a local TCP/UDP DNS forwarder bound to `127.0.0.53:53` inside the namespace that relays queries to `$DNS_IP`.

---

## 7. Where BunkerDesk Grew From

Stepping back, most of the friction in Sections 4 through 6 is a symptom of an obsolete desktop trust model. Mainstream Linux distributions still spawn interactive user space (`user@<uid>.service`) directly inside the host's root namespaces alongside `PID 1`, physical NIC drivers, and system management daemons, granting every desktop binary ambient L2/L3 network authority and a shared `AF_UNIX` session bus by default and then attempting to bolt ad-hoc sandboxes onto a handful of "high-risk" applications after the fact.

In today's adversarial reality (supply-chain-poisoned package ecosystems, telemetry-heavy Electron runtimes, autonomous CLI agents executing arbitrary toolchains, and hostile transit networks), that baseline is inverted. Distributions should ship with user space decoupled from the host's root namespaces out of the box. `init_net` and the host root context belong strictly to a minimal, headless control plane: physical link bring-up, outer encrypted transport sockets, and ingress filtering. The interactive user session itself belongs inside the exact same default-deny container envelope (`CLONE_NEWNET`, `CLONE_NEWNS`, `Landlock`, stripped capability sets) currently reserved for untrusted workloads.

Ideally, desktop environments would be engineered for this topology from first principles, with Wayland compositors, D-Bus brokers, XDG portals, and URI launchers treating namespace boundaries as first-class security domains rather than assuming a flat, globally trusted host, delivering Qubes-grade compartmentalization natively in the kernel without the memory tax of per-domain virtual machines.

Until mainstream distributions and desktop environments adopt that model natively, the gap has to be closed at the plumbing layer. Fittingly, the configuration above is not a theoretical sketch: it started from a mundane purchasing mistake. A team member bought a one-year subscription from a commercial VPN provider, only to discover afterward that its official Linux client lacked per-application split tunneling. Rather than write off the subscription or push the entire workstation through a single tunnel, we reached for raw `CLONE_NEWNET`, shell scripts, and `systemd` units.

Over months of daily operation, maintaining that workstation setup meant incrementally solving each operational corner case described in Sections 2 through 6: offline boot deadlocks, host-side endpoint DNS re-resolution and roaming recovery, ChaCha20-encrypted credential storage at rest (replacing plaintext `.env` files on disk), capability-clean privilege transitions without nested `sudo`, sterile per-bunker D-Bus mini-buses, narrow Wayland `StatusNotifierItem` tray bridging, ephemeral RAM `PATH` shims for desktop URL openers, `127.0.0.53` stub forwarding for Snap browsers, and live `rtnetlink` / `/proc/*/ns/net` monitoring with instant `SIGSTOP`/`SIGCONT` and graceful `SIGTERM`/`SIGKILL` process control so stalled WireGuard handshakes or stray processes are visible at a glance.

Eventually, those scripts, wrappers, and units outgrew NixOS-only glue and were consolidated into a small privilege-separated Rust daemon (`bunkerd`) and unprivileged user-space clients (`bunker` CLI and `bunker-ui`) running across both NixOS and standard FHS distributions (`systemd`, `runit`, `SysVinit`, `SELinux Enforcing`, and Snap). Along the way, the engine expanded beyond VPNs to include autonomous **Air-Gap (`lo`-only)** namespaces for local AI models and offline tools (requiring no VPN subscription at all) and a built-in `bunker doctor` readiness audit. The entire kernel isolation engine and CLI (`bunkerd` + `bunker`) are published as **Open Core** with full functional parity and zero bunker limits, while the optional Pro Edition adds the `bunker-ui` desktop dashboard and system tray monitor alongside the `bunker top` live TUI.

We are also continuing directly along the path outlined at the top of this section: upcoming releases add kernel **Landlock LSM** single-folder filesystem jails and live DNS/`nftables` domain allow-lists for AI coding agents (`v1.3.0`), followed by a dynamic primary desktop session bunker in `netns: desktop` (`v2.0.0`).

We tried to lay out as thoroughly and transparently as possible how BunkerDesk works in broad strokes, where its design grew from, and every technical pitfall along the path, including how to build and run the entire isolation model yourself without using our software at all.

---

### Further Reading

* **Installation (NixOS & FHS Linux):** [`docs/INSTALL.md`](INSTALL.md)
* **User Guide & Operational Recipes:** [`docs/USER_GUIDE.md`](USER_GUIDE.md)
* **Open Core vs. Pro Edition & Roadmap:** [`PRODUCT_EDITIONS.md`](../PRODUCT_EDITIONS.md)
