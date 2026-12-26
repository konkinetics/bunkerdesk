#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr/local"
AUTOSTART=0

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Install BunkerDesk binaries, service supervisor unit (systemd, runit, or SysVinit),
sysusers/tmpfiles, sudoers gateway, man pages, and documentation onto a
standard FHS Linux distribution.

Options:
  --prefix <dir>   Installation prefix (default: /usr/local)
  --autostart      Install /etc/xdg/autostart/bunkerdesk-ui.desktop (if bunker-ui is present)
  -h, --help       Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      if [[ $# -lt 2 ]]; then
        echo "Error: --prefix requires a directory argument." >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      shift
      ;;
    --autostart)
      AUTOSTART=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'. Run '$0 --help' for usage." >&2
      exit 1
      ;;
  esac
done

# Poka-Yoke 1: Declarative NixOS guard
if [[ -f /etc/NIXOS ]]; then
  echo "NixOS detected (/etc/NIXOS exists)."
  echo "Do not run install.sh on NixOS; use the declarative module instead:"
  echo "  See docs/INSTALL.md (Method C: Declarative NixOS / flake.nix / services.bunkerdesk)."
  exit 0
fi

# Poka-Yoke 2: Root privilege check
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: install.sh must be run as root. Please run: sudo $0 $*" >&2
  exit 1
fi

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# Pre-flight host tool check (service supervisor is detected automatically below)
MISSING_TOOLS=()
for tool in ip wg sysctl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    MISSING_TOOLS+=("$tool")
  fi
done

if [[ ${#MISSING_TOOLS[@]} -gt 0 ]]; then
  echo "Error: missing required host tool(s): ${MISSING_TOOLS[*]}" >&2
  echo "Please install the prerequisites for your distribution first:" >&2
  echo "  • Debian/Ubuntu/Mint: sudo apt install iproute2 wireguard-tools procps" >&2
  echo "  • Fedora/RHEL:        sudo dnf install iproute wireguard-tools procps-ng" >&2
  echo "  • Arch Linux:         sudo pacman -S iproute2 wireguard-tools procps-ng" >&2
  echo "  • Void Linux:         sudo xbps-install -S iproute2 wireguard-tools procps-ng" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

find_asset_file() {
  local name="$1"
  shift
  for candidate in "$@"; do
    if [[ -f "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

ensure_runtime_dirs() {
  mkdir -p /run/bunkerdesk /run/netns /etc/netns
  chown bunkerdesk:bunkerdesk /run/bunkerdesk
  chmod 0750 /run/bunkerdesk
  chown bunkerdesk:bunkerdesk /run/netns /etc/netns
  chmod 0755 /run/netns /etc/netns
}

setup_runit_service() {
  local sv_dir="/etc/sv/bunkerd"
  mkdir -p "$sv_dir"
  printf '#!/bin/sh\nset -eu\n\nBUNKERD_BIN="%s/bin/bunkerd"\n' "$PREFIX" > "$sv_dir/run"
  cat <<'RUNIT_BODY_EOF' >> "$sv_dir/run"

mkdir -p /run/bunkerdesk /run/netns /etc/netns
chown bunkerdesk:bunkerdesk /run/bunkerdesk
chmod 0750 /run/bunkerdesk
chown bunkerdesk:bunkerdesk /run/netns /etc/netns
chmod 0755 /run/netns /etc/netns

exec 2>&1

SETPRIV_CAPS="+net_bind_service,+net_admin,+net_raw,+sys_admin,+sys_ptrace,+kill"
if command -v setpriv >/dev/null 2>&1 && \
   setpriv --reuid=bunkerdesk --regid=bunkerdesk --init-groups --no-new-privs \
     --inh-caps="-all,$SETPRIV_CAPS" \
     --ambient-caps="$SETPRIV_CAPS" \
     -- true >/dev/null 2>&1; then
  exec setpriv --reuid=bunkerdesk --regid=bunkerdesk --init-groups --no-new-privs \
    --inh-caps="-all,$SETPRIV_CAPS" \
    --ambient-caps="$SETPRIV_CAPS" \
    -- "$BUNKERD_BIN"
fi
exec "$BUNKERD_BIN"
RUNIT_BODY_EOF
  chmod 0755 "$sv_dir/run"

  local active_link=""
  if [[ -d /var/service ]]; then
    active_link="/var/service/bunkerd"
  elif [[ -d /run/runit/service ]]; then
    active_link="/run/runit/service/bunkerd"
  fi

  if [[ -n "$active_link" ]]; then
    ln -sfn "$sv_dir" "$active_link"
    for _ in $(seq 1 70); do
      if [[ -S /run/bunkerdesk/daemon.sock ]]; then
        break
      fi
      sleep 0.1
    done
  else
    echo "Warning: runit service directory (/var/service or /run/runit/service) not found." >&2
    echo "Link $sv_dir into your active service directory to start bunkerd." >&2
  fi
}

BUNKERD_BIN="$(find_asset_file "bunkerd" \
  "$SCRIPT_DIR/bunkerd" \
  "$SCRIPT_DIR/bin/bunkerd" \
  "$SCRIPT_DIR/../bunkerd" \
  "$SCRIPT_DIR/../bin/bunkerd" \
  "$SCRIPT_DIR/../target/release/bunkerd" || true)"

BUNKER_BIN="$(find_asset_file "bunker" \
  "$SCRIPT_DIR/bunker" \
  "$SCRIPT_DIR/bin/bunker" \
  "$SCRIPT_DIR/../bunker" \
  "$SCRIPT_DIR/../bin/bunker" \
  "$SCRIPT_DIR/../target/release/bunker" || true)"

BUNKER_UI_BIN="$(find_asset_file "bunker-ui" \
  "$SCRIPT_DIR/bunker-ui" \
  "$SCRIPT_DIR/bin/bunker-ui" \
  "$SCRIPT_DIR/../bunker-ui" \
  "$SCRIPT_DIR/../bin/bunker-ui" \
  "$SCRIPT_DIR/../target/release/bunker-ui" || true)"

if [[ -z "$BUNKERD_BIN" || -z "$BUNKER_BIN" ]]; then
  echo "Error: could not locate built 'bunkerd' and 'bunker' binaries relative to $SCRIPT_DIR." >&2
  echo "Build them first (e.g. 'cargo build --release') or run install.sh from an extracted release archive." >&2
  exit 1
fi

# Locate packaging & doc files relative to either tarball root or repo packaging/ dir
SYSUSERS_SRC="$(find_asset_file "bunkerdesk-sysusers.conf" \
  "$SCRIPT_DIR/systemd/bunkerdesk-sysusers.conf" \
  "$SCRIPT_DIR/bunkerdesk-sysusers.conf" \
  "$SCRIPT_DIR/../packaging/systemd/bunkerdesk-sysusers.conf" || true)"

TMPFILES_SRC="$(find_asset_file "bunkerdesk-tmpfiles.conf" \
  "$SCRIPT_DIR/systemd/bunkerdesk-tmpfiles.conf" \
  "$SCRIPT_DIR/bunkerdesk-tmpfiles.conf" \
  "$SCRIPT_DIR/../packaging/systemd/bunkerdesk-tmpfiles.conf" || true)"

SERVICE_SRC="$(find_asset_file "bunkerd.service" \
  "$SCRIPT_DIR/systemd/bunkerd.service" \
  "$SCRIPT_DIR/bunkerd.service" \
  "$SCRIPT_DIR/../packaging/systemd/bunkerd.service" || true)"

INITD_SRC="$(find_asset_file "bunkerd.init" \
  "$SCRIPT_DIR/init.d/bunkerd" \
  "$SCRIPT_DIR/../packaging/init.d/bunkerd" || true)"

# 1. Create bunkerdesk group & system user idempotently
if [[ -d /etc/sysusers.d ]] || command -v systemd-sysusers >/dev/null 2>&1; then
  mkdir -p /etc/sysusers.d
  if [[ -n "$SYSUSERS_SRC" ]]; then
    install -m 0644 "$SYSUSERS_SRC" /etc/sysusers.d/bunkerdesk.conf
  else
    cat <<'EOF' > /etc/sysusers.d/bunkerdesk.conf
u bunkerdesk - "BunkerDesk network namespace daemon user" /var/empty /usr/sbin/nologin
EOF
    chmod 0644 /etc/sysusers.d/bunkerdesk.conf
  fi
fi

if command -v systemd-sysusers >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemd-sysusers /etc/sysusers.d/bunkerdesk.conf
fi
if ! getent group bunkerdesk >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd -r bunkerdesk
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup -S bunkerdesk
  else
    echo "Error: neither groupadd nor addgroup is available to create group 'bunkerdesk'." >&2
    exit 1
  fi
fi
if ! id -u bunkerdesk >/dev/null 2>&1; then
  NOLOGIN_BIN="$(command -v nologin || echo /usr/sbin/nologin)"
  HOME_DIR="/nonexistent"
  [[ -d /var/empty ]] && HOME_DIR="/var/empty"
  if command -v useradd >/dev/null 2>&1; then
    useradd -r -g bunkerdesk -d "$HOME_DIR" -s "$NOLOGIN_BIN" -c "BunkerDesk network namespace daemon user" bunkerdesk
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -H -G bunkerdesk -h "$HOME_DIR" -s "$NOLOGIN_BIN" bunkerdesk
  else
    echo "Error: neither useradd nor adduser is available to create user 'bunkerdesk'." >&2
    exit 1
  fi
fi

# 2. Install binaries
mkdir -p "$PREFIX/bin"
install -m 0755 "$BUNKERD_BIN" "$PREFIX/bin/bunkerd"
install -m 0755 "$BUNKER_BIN" "$PREFIX/bin/bunker"
if [[ -n "$BUNKER_UI_BIN" ]]; then
  install -m 0755 "$BUNKER_UI_BIN" "$PREFIX/bin/bunker-ui"
fi

# 3. Install licenses & documentation
mkdir -p "$PREFIX/share/licenses/bunkerdesk" "$PREFIX/share/doc/bunkerdesk"
for lic in "$SCRIPT_DIR/LICENSE" "$SCRIPT_DIR/../LICENSE" "$SCRIPT_DIR/EULA.md" "$SCRIPT_DIR/../EULA.md"; do
  if [[ -f "$lic" ]]; then
    install -m 0644 "$lic" "$PREFIX/share/licenses/bunkerdesk/$(basename "$lic")"
  fi
done

for doc in "$SCRIPT_DIR/README.md" "$SCRIPT_DIR/../README.md"; do
  if [[ -f "$doc" ]]; then
    install -m 0644 "$doc" "$PREFIX/share/doc/bunkerdesk/README.md"
    break
  fi
done

for docs_dir in "$SCRIPT_DIR/docs" "$SCRIPT_DIR/../docs"; do
  if [[ -d "$docs_dir" ]]; then
    for md in "$docs_dir"/*.md; do
      [[ -f "$md" ]] && install -m 0644 "$md" "$PREFIX/share/doc/bunkerdesk/$(basename "$md")"
    done
    break
  fi
done

# 4. Install man pages
mkdir -p "$PREFIX/share/man/man1" "$PREFIX/share/man/man8"
MAN_BUNKER="$(find_asset_file "bunker.1" \
  "$SCRIPT_DIR/man/bunker.1" \
  "$SCRIPT_DIR/../packaging/man/bunker.1" \
  "$SCRIPT_DIR/../share/man/man1/bunker.1" || true)"
MAN_BUNKERD="$(find_asset_file "bunkerd.8" \
  "$SCRIPT_DIR/man/bunkerd.8" \
  "$SCRIPT_DIR/../packaging/man/bunkerd.8" \
  "$SCRIPT_DIR/../share/man/man8/bunkerd.8" || true)"
MAN_BUNKER_UI="$(find_asset_file "bunker-ui.1" \
  "$SCRIPT_DIR/man/bunker-ui.1" \
  "$SCRIPT_DIR/../bunker-ui/man/bunker-ui.1" \
  "$SCRIPT_DIR/../share/man/man1/bunker-ui.1" || true)"

[[ -n "$MAN_BUNKER" ]] && install -m 0644 "$MAN_BUNKER" "$PREFIX/share/man/man1/bunker.1"
[[ -n "$MAN_BUNKERD" ]] && install -m 0644 "$MAN_BUNKERD" "$PREFIX/share/man/man8/bunkerd.8"
if [[ -n "$BUNKER_UI_BIN" && -n "$MAN_BUNKER_UI" ]]; then
  install -m 0644 "$MAN_BUNKER_UI" "$PREFIX/share/man/man1/bunker-ui.1"
fi

# 5 & 6. Runtime directories & service supervisor setup (systemd vs runit)
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  mkdir -p /etc/tmpfiles.d
  if [[ -n "$TMPFILES_SRC" ]]; then
    install -m 0644 "$TMPFILES_SRC" /etc/tmpfiles.d/bunkerdesk.conf
  else
    cat <<'EOF' > /etc/tmpfiles.d/bunkerdesk.conf
d /run/bunkerdesk 0750 bunkerdesk bunkerdesk -
d /run/netns 0755 bunkerdesk bunkerdesk -
z /run/netns 0755 bunkerdesk bunkerdesk -
d /etc/netns 0755 bunkerdesk bunkerdesk -
z /etc/netns 0755 bunkerdesk bunkerdesk -
EOF
    chmod 0644 /etc/tmpfiles.d/bunkerdesk.conf
  fi

  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /etc/tmpfiles.d/bunkerdesk.conf
  else
    ensure_runtime_dirs
  fi

  mkdir -p /etc/systemd/system
  if [[ -n "$SERVICE_SRC" ]]; then
    sed "s|/usr/bin/bunkerd|$PREFIX/bin/bunkerd|g" "$SERVICE_SRC" > /etc/systemd/system/bunkerd.service
  else
    cat <<EOF > /etc/systemd/system/bunkerd.service
[Unit]
Description=BunkerDesk Topological Network Isolation Daemon
After=systemd-tmpfiles-setup.service
Before=display-manager.service

[Service]
Type=simple
User=bunkerdesk
Group=bunkerdesk
ExecStart=$PREFIX/bin/bunkerd
Restart=on-failure
RestartSec=2s
RuntimeDirectory=bunkerdesk
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_KILL
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_KILL
NoNewPrivileges=true
PrivateMounts=no
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
  fi
  chmod 0644 /etc/systemd/system/bunkerd.service

  systemctl daemon-reload
  if systemctl is-active --quiet bunkerd.service; then
    systemctl enable bunkerd.service
    systemctl restart bunkerd.service
  else
    systemctl enable --now bunkerd.service
  fi
elif command -v sv >/dev/null 2>&1 && [[ -d /etc/sv ]]; then
  ensure_runtime_dirs
  setup_runit_service
elif [[ -d /etc/init.d && -n "$INITD_SRC" ]]; then
  ensure_runtime_dirs
  sed "s|/usr/bin/bunkerd|$PREFIX/bin/bunkerd|g" "$INITD_SRC" > /etc/init.d/bunkerd
  chmod 0755 /etc/init.d/bunkerd
  if command -v update-rc.d >/dev/null 2>&1; then update-rc.d bunkerd defaults >/dev/null 2>&1 || true
  elif command -v chkconfig >/dev/null 2>&1; then chkconfig --add bunkerd >/dev/null 2>&1 || true; fi
  /etc/init.d/bunkerd restart
else
  ensure_runtime_dirs
  echo "Warning: no active systemd, runit (/etc/sv + sv), or SysVinit (/etc/init.d) was detected." >&2
  echo "Start '$PREFIX/bin/bunkerd' under your system service supervisor." >&2
fi

# 7. Desktop launcher & optional autostart for bunker-ui
if [[ -n "$BUNKER_UI_BIN" ]]; then
  ICON_SRC="$(find_asset_file "bunkerdesk.svg" \
    "$SCRIPT_DIR/icons/bunkerdesk.svg" \
    "$SCRIPT_DIR/bunkerdesk.svg" \
    "$SCRIPT_DIR/../packaging/icons/bunkerdesk.svg" || true)"
  if [[ -n "$ICON_SRC" ]]; then
    install -Dm 0644 "$ICON_SRC" "$PREFIX/share/icons/hicolor/scalable/apps/bunkerdesk.svg"
  fi
  mkdir -p "$PREFIX/share/applications"
  cat <<EOF > "$PREFIX/share/applications/bunkerdesk.desktop"
[Desktop Entry]
Name=BunkerDesk
Comment=Per-application network namespace and WireGuard orchestrator
Exec=$PREFIX/bin/bunker-ui
Icon=bunkerdesk
Terminal=false
Type=Application
Categories=Network;Security;System;
StartupWMClass=bunkerdesk
EOF
  chmod 0644 "$PREFIX/share/applications/bunkerdesk.desktop"

  if [[ "$AUTOSTART" -eq 1 ]]; then
    mkdir -p /etc/xdg/autostart
    cat <<EOF > /etc/xdg/autostart/bunkerdesk-ui.desktop
[Desktop Entry]
Name=BunkerDesk
Comment=Per-application network namespace and WireGuard orchestrator
Exec=$PREFIX/bin/bunker-ui --tray
Icon=bunkerdesk
Terminal=false
Type=Application
Categories=Network;Security;System;
StartupWMClass=bunkerdesk
EOF
    chmod 0644 /etc/xdg/autostart/bunkerdesk-ui.desktop
  fi
fi

# 8. Group membership & validated passwordless sudoers gateway for SUDO_USER
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  if command -v usermod >/dev/null 2>&1; then
    usermod -aG bunkerdesk "$SUDO_USER"
  elif command -v gpasswd >/dev/null 2>&1; then
    gpasswd -a "$SUDO_USER" bunkerdesk
  fi
fi

if [[ -d /etc/sudoers.d ]]; then
  TMP_SUDOERS="$(mktemp /tmp/bunkerdesk-sudoers.XXXXXX)"
  {
    echo "# Automatically generated by BunkerDesk installer"
    echo "%bunkerdesk ALL=(root) NOPASSWD: $PREFIX/bin/bunker internal-enter *"
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
      echo "$SUDO_USER ALL=(root) NOPASSWD: $PREFIX/bin/bunker internal-enter *"
    fi
  } > "$TMP_SUDOERS"
  chmod 0440 "$TMP_SUDOERS"

  if command -v visudo >/dev/null 2>&1; then
    if ! visudo -cf "$TMP_SUDOERS" >/dev/null; then rm -f "$TMP_SUDOERS"; exit 1; fi
  fi
  install -m 0440 "$TMP_SUDOERS" /etc/sudoers.d/zz-bunkerdesk
  rm -f "$TMP_SUDOERS" /etc/sudoers.d/bunkerdesk
  install -d -m 0755 /etc/bunkerdesk
  printf '1\n' > /etc/bunkerdesk/gateway-ready
  chmod 0644 /etc/bunkerdesk/gateway-ready
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -F /etc/sudoers.d/zz-bunkerdesk /etc/bunkerdesk /etc/bunkerdesk/gateway-ready >/dev/null 2>&1 || true
  fi
fi

if [[ -n "$BUNKER_UI_BIN" ]]; then
  HAS_XKB_X11=0
  if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -qF 'libxkbcommon-x11.so.0'; then
    HAS_XKB_X11=1
  else
    for cand in /usr/lib*/libxkbcommon-x11.so.0* /usr/lib/*-linux-gnu/libxkbcommon-x11.so.0* /lib*/libxkbcommon-x11.so.0* /lib/*-linux-gnu/libxkbcommon-x11.so.0*; do
      [[ -e "$cand" ]] && { HAS_XKB_X11=1; break; }
    done
  fi
  if [[ "$HAS_XKB_X11" -eq 0 ]]; then
    echo "" >&2
    echo "Note: 'libxkbcommon-x11.so.0' was not detected on this host." >&2
    echo "  Wayland sessions work out of the box, but X11 sessions require it for bunker-ui:" >&2
    echo "  • Debian/Ubuntu/Mint: sudo apt install libxkbcommon-x11-0" >&2
    echo "  • Fedora/RHEL/Arch/Void: install package 'libxkbcommon-x11'" >&2
  fi
fi

echo ""
echo "========================================================================"
echo "  BunkerDesk installed successfully into $PREFIX"
echo "========================================================================"
echo "Next steps (Rule of 3 Steps):"
echo "  1. Log out of your desktop session and log back in ONCE"
echo "     (activates your new 'bunkerdesk' group membership)."
echo "  2. Run: bunker doctor"
echo "     (verify that all 6 checks show green)."
echo "  3. Launch 'bunker-ui' from your application menu, or run:"
echo "     bunker new vault --air-gap"
echo "========================================================================"
