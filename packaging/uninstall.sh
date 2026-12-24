#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr/local"
PURGE=0

usage() {
  cat <<'USAGE_EOF'
Usage: sudo ./uninstall.sh [OPTIONS]

Uninstall BunkerDesk binaries, service supervisor unit (systemd, runit, or SysVinit),
sudoers gateway, and system configs. By default, user VPN profiles, isolated
app data, and Pro license keys (~/.config/bunkerdesk, ~/.local/state/bunkerdesk,
~/.local/share/bunkerdesk) are PRESERVED.

Options:
  --prefix <dir>   Installation prefix used during install (default: /usr/local)
  --purge          Also remove user config, state & isolated app profiles
                   (~/.config/bunkerdesk, ~/.local/state/bunkerdesk, ~/.local/share/bunkerdesk)
  -h, --help       Show this help message and exit
USAGE_EOF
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
    --purge)
      PURGE=1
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

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: uninstall.sh must be run as root. Please run: sudo $0 $*" >&2
  exit 1
fi

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now bunkerd.service >/dev/null 2>&1 || true
fi

rm -f /etc/systemd/system/bunkerd.service
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

for svc_link in /var/service/bunkerd /run/runit/service/bunkerd; do
  if [[ -L "$svc_link" || -e "$svc_link" ]]; then
    if command -v sv >/dev/null 2>&1; then
      sv force-stop "$svc_link" >/dev/null 2>&1 || true
    fi
    rm -f "$svc_link"
  fi
done
rm -rf /etc/sv/bunkerd
if [[ -x /etc/init.d/bunkerd ]]; then /etc/init.d/bunkerd stop >/dev/null 2>&1 || true; fi
if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f bunkerd remove >/dev/null 2>&1 || true
elif command -v chkconfig >/dev/null 2>&1; then chkconfig --del bunkerd >/dev/null 2>&1 || true; fi
rm -f /etc/init.d/bunkerd

rm -f /etc/sudoers.d/zz-bunkerdesk /etc/sudoers.d/bunkerdesk
rm -f /etc/bunkerdesk/gateway-ready
rmdir /etc/bunkerdesk 2>/dev/null || true
rm -f /etc/tmpfiles.d/bunkerdesk.conf
rm -f /etc/sysusers.d/bunkerdesk.conf
rm -f /etc/xdg/autostart/bunkerdesk-ui.desktop
rm -f "$PREFIX/share/applications/bunkerdesk.desktop"
rm -f "$PREFIX/share/icons/hicolor/scalable/apps/bunkerdesk.svg"

rm -f "$PREFIX/bin/bunkerd" "$PREFIX/bin/bunker" "$PREFIX/bin/bunker-ui"
rm -f "$PREFIX/share/man/man1/bunker.1" "$PREFIX/share/man/man1/bunker-ui.1" "$PREFIX/share/man/man8/bunkerd.8"
rm -rf "$PREFIX/share/licenses/bunkerdesk" "$PREFIX/share/doc/bunkerdesk"
rm -rf /run/bunkerdesk

if [[ "$PURGE" -eq 1 && -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
  if [[ -n "$USER_HOME" && -d "$USER_HOME" && "$USER_HOME" != "/" ]]; then
    rm -rf \
      "$USER_HOME/.config/bunkerdesk" \
      "$USER_HOME/.local/state/bunkerdesk" \
      "$USER_HOME/.local/share/bunkerdesk"
    echo "Purged user configuration, state, and isolated app profiles under $USER_HOME."
  fi
else
  echo "Preserved your saved VPN profiles, isolated app data, and Pro license key (~/.config/bunkerdesk, ~/.local/state/bunkerdesk, ~/.local/share/bunkerdesk)."
  echo "Pass --purge if you ever want to remove all user data as well."
fi

echo "BunkerDesk has been uninstalled."
