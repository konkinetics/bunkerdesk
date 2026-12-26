{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.bunkerdesk;
  defaultOpenCorePkg = pkgs.callPackage ./package.nix { };
  tunnelOpts =
    { ... }:
    {
      options = {
        configFile = lib.mkOption {
          type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
          default = null;
          description = "Path to the WireGuard .conf or .env profile for this tunnel.";
        };
        headless = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Provision this bunker in headless mode.";
        };
        airGap = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Provision this bunker in autonomous Air-Gap (lo-only) mode.";
        };
      };
    };
in
{
  options.services.bunkerdesk = {
    enable = lib.mkEnableOption "BunkerDesk topological network isolation daemon and gateway";

    edition = lib.mkOption {
      type = lib.types.enum [
        "open-core"
        "pro"
      ];
      default = "open-core";
      description = "Select 'open-core' (compiled from public Rust source) or 'pro' (official pre-built Pro Edition binary bundle including bunker-ui, bunker top, and bunker license under EULA v2.5).";
    };

    proTarball = lib.mkOption {
      type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
      default = null;
      description = "Optional local path to bunkerdesk-pro-<version>-x86_64-linux.tar.gz (or extracted archive directory) for offline NixOS deployments when edition = \"pro\".";
    };

    proSha256 = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional SHA-256 override when fetching the Pro Edition archive automatically.";
    };

    package = lib.mkOption {
      type = lib.types.package;
      default =
        if cfg.edition == "pro" then
          pkgs.callPackage ./pro-bin.nix (
            lib.optionalAttrs (cfg.proTarball != null) { localTarball = cfg.proTarball; }
            // lib.optionalAttrs (cfg.proSha256 != null) { sha256 = cfg.proSha256; }
          )
        else
          defaultOpenCorePkg;
      defaultText = lib.literalExpression ''
        if config.services.bunkerdesk.edition == "pro"
        then pkgs.callPackage ./pro-bin.nix { }
        else pkgs.callPackage ./package.nix { }
      '';
      description = "The BunkerDesk package to install (automatically selected from edition unless overridden).";
    };

    licenseFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/etc/nixos/secrets/pro.lic";
      description = "Runtime filesystem path to an offline BunkerDesk Pro .lic key outside /nix/store (exports BUNKERDESK_LICENSE_FILE).";
    };

    authorizedUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "List of unprivileged users allowed to invoke passwordless 'bunker exec' via the bunkerdesk group.";
    };

    autostartUi = lib.mkOption {
      type = lib.types.bool;
      default = cfg.edition == "pro";
      defaultText = lib.literalExpression ''config.services.bunkerdesk.edition == "pro"'';
      description = "Whether to install an XDG autostart entry launching 'bunker-ui --tray' on desktop login.";
    };

    tunnels = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule tunnelOpts);
      default = { };
      description = "Declarative BunkerDesk tunnels to bring up automatically at boot.";
    };

    confinedServices = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        tor = "vpn-relay";
        ollama = "vault";
      };
      description = "Map of systemd service names to target BunkerDesk namespace names for one-line declarative daemon confinement.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      (lib.mapAttrsToList (name: tCfg: {
        assertion = tCfg.airGap || tCfg.configFile != null;
        message = "services.bunkerdesk.tunnels.${name}: either airGap = true or configFile must be set.";
      }) cfg.tunnels)
      ++ [
        {
          assertion = cfg.licenseFile == null || !(lib.hasPrefix "/nix/store/" cfg.licenseFile);
          message = "services.bunkerdesk.licenseFile must point to a secret path outside /nix/store (e.g. \"/etc/nixos/secrets/pro.lic\") so private license keys are never copied into the world-readable Nix store.";
        }
      ]
      ++ (lib.mapAttrsToList (svcName: nsName: {
        assertion = svcName != "bunkerd" && builtins.match "[A-Za-z0-9_-]{1,15}" nsName != null;
        message = "services.bunkerdesk.confinedServices.${svcName}: target bunker '${nsName}' must be 1-15 ASCII letters, digits, '-' or '_' (and service cannot be 'bunkerd').";
      }) cfg.confinedServices);

    environment.systemPackages = [
      cfg.package
      pkgs.iproute2
      pkgs.wireguard-tools
      pkgs.procps
    ];

    environment.variables = lib.mkIf (cfg.licenseFile != null) {
      BUNKERDESK_LICENSE_FILE = cfg.licenseFile;
    };

    users.groups.bunkerdesk = { };

    users.users = {
      bunkerdesk = {
        group = "bunkerdesk";
        isSystemUser = true;
        home = "/var/empty";
        description = "BunkerDesk network namespace daemon user";
      };
    }
    // lib.genAttrs cfg.authorizedUsers (_: {
      extraGroups = [ "bunkerdesk" ];
    });

    systemd.tmpfiles.rules = [
      "d /run/bunkerdesk 0750 bunkerdesk bunkerdesk -"
      "d /run/netns 0755 bunkerdesk bunkerdesk -"
      "z /run/netns 0755 bunkerdesk bunkerdesk -"
      "d /etc/netns 0755 bunkerdesk bunkerdesk -"
      "z /etc/netns 0755 bunkerdesk bunkerdesk -"
    ];

    environment.etc."bunkerdesk/gateway-ready".text = "1\n";

    environment.etc."xdg/autostart/bunkerdesk-ui.desktop" = lib.mkIf cfg.autostartUi {
      text = ''
        [Desktop Entry]
        Name=BunkerDesk
        Comment=Per-application network namespace and WireGuard orchestrator
        Exec=${cfg.package}/bin/bunker-ui --tray
        Icon=bunkerdesk
        Terminal=false
        Type=Application
        Categories=Network;Security;System;
        StartupWMClass=bunkerdesk
      '';
    };

    security.sudo.extraRules = [
      {
        groups = [ "bunkerdesk" ];
        commands = [
          {
            command = "/run/current-system/sw/bin/bunker internal-enter *";
            options = [
              "NOPASSWD"
            ];
          }
          {
            command = "${cfg.package}/bin/bunker internal-enter *";
            options = [
              "NOPASSWD"
            ];
          }
        ];
      }
    ];

    security.sudo.extraConfig = ''
      Defaults!/run/current-system/sw/bin/bunker,${cfg.package}/bin/bunker !syslog, !log_input, !log_output
    '';

    systemd.services = lib.mkMerge [
      {
        bunkerd = {
          description = "BunkerDesk Topological Network Isolation Daemon";
          after = [ "systemd-tmpfiles-setup.service" ];
          before = [ "display-manager.service" ];
          wantedBy = [ "multi-user.target" ];
          path = with pkgs; [
            iproute2
            wireguard-tools
            procps
          ];
          serviceConfig = {
            Type = "simple";
            User = "bunkerdesk";
            Group = "bunkerdesk";
            ExecStart = "${cfg.package}/bin/bunkerd";
            RuntimeDirectory = "bunkerdesk";
            RuntimeDirectoryMode = "0750";
            RuntimeDirectoryPreserve = "yes";
            AmbientCapabilities = [
              "CAP_NET_BIND_SERVICE"
              "CAP_NET_ADMIN"
              "CAP_NET_RAW"
              "CAP_SYS_ADMIN"
              "CAP_SYS_PTRACE"
              "CAP_KILL"
            ];
            CapabilityBoundingSet = [
              "CAP_NET_BIND_SERVICE"
              "CAP_NET_ADMIN"
              "CAP_NET_RAW"
              "CAP_SYS_ADMIN"
              "CAP_SYS_PTRACE"
              "CAP_KILL"
            ];
            NoNewPrivileges = true;
            PrivateMounts = false;
            RestrictSUIDSGID = true;
            LockPersonality = true;
            RestrictRealtime = true;
            SystemCallArchitectures = "native";
            Restart = "on-failure";
            RestartSec = "2s";
          };
        };
      }
      (lib.mkIf (config.services.nscd.enable or false) {
        nscd.serviceConfig.RuntimeDirectoryPreserve = lib.mkDefault "yes";
      })
      (lib.mapAttrs' (
        name: tCfg:
        let
          headlessFlag = lib.optionalString tCfg.headless " --headless";
          modeFlags =
            if tCfg.airGap then
              " --air-gap"
            else
              " --config ${lib.escapeShellArg (toString tCfg.configFile)}";
        in
        lib.nameValuePair "bunkerdesk-tunnel-${name}" {
          description = "BunkerDesk Declarative Tunnel (${name})";
          after = [
            "bunkerd.service"
            "network-online.target"
          ];
          wants = [
            "bunkerd.service"
            "network-online.target"
          ];
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            for _ in $(seq 1 50); do
              if ${cfg.package}/bin/bunker ping >/dev/null 2>&1; then
                break
              fi
              sleep 0.1
            done
            ${cfg.package}/bin/bunker up --netns ${lib.escapeShellArg name}${headlessFlag}${modeFlags}
          '';
          preStop = ''
            ${cfg.package}/bin/bunker down ${lib.escapeShellArg name} || true
          '';
        }
      ) cfg.tunnels)
      (lib.mapAttrs (
        _svcName: nsName:
        let
          hasDeclarativeTunnel = builtins.hasAttr nsName cfg.tunnels;
          nscdEnabled = config.services.nscd.enable or false;
          depUnits =
            (if hasDeclarativeTunnel then [ "bunkerdesk-tunnel-${nsName}.service" ] else [ "bunkerd.service" ])
            ++ lib.optional nscdEnabled "nscd.service";
        in
        {
          after = depUnits;
          wants = lib.mkIf nscdEnabled [ "nscd.service" ];
          bindsTo = lib.mkIf hasDeclarativeTunnel [ "bunkerdesk-tunnel-${nsName}.service" ];
          serviceConfig = {
            NetworkNamespacePath = "/run/netns/${nsName}";
            TemporaryFileSystem = [ "/run/systemd/resolve:ro,mode=0755" ];
            BindReadOnlyPaths = [ "/etc/netns/${nsName}/resolv.conf:/etc/resolv.conf" "-/etc/netns/${nsName}/resolv.conf:/run/systemd/resolve/stub-resolv.conf" "-/etc/netns/${nsName}/resolv.conf:/run/systemd/resolve/resolv.conf" ];
            InaccessiblePaths = [ "-/run/nscd" "-/var/run/nscd" "-/run/avahi-daemon" ];
            NoNewPrivileges = lib.mkDefault true;
          };
        }
      ) cfg.confinedServices)
    ];
  };
}
