{
  lib,
  rustPlatform,
  doCheck ? true,
}:

rustPlatform.buildRustPackage {
  pname = "bunkerdesk";
  version = "1.2.1";

  src = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: _type:
      let
        baseName = baseNameOf (toString path);
      in
      baseName != ".git" && baseName != "target" && !(lib.hasPrefix "result" baseName);
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
  };

  inherit doCheck;

  cargoBuildFlags = [
    "-p"
    "bunkerd"
    "-p"
    "bunker"
  ];

  cargoTestFlags = [
    "--workspace"
  ];

  postInstall = ''
    install -Dm644 LICENSE "$out/share/licenses/bunkerdesk/LICENSE"
    if [ -f EULA.md ]; then
      install -Dm644 EULA.md "$out/share/licenses/bunkerdesk/EULA.md"
    fi

    install -Dm644 README.md "$out/share/doc/bunkerdesk/README.md"
    install -Dm644 docs/INSTALL.md "$out/share/doc/bunkerdesk/INSTALL.md"
    install -Dm644 docs/USER_GUIDE.md "$out/share/doc/bunkerdesk/USER_GUIDE.md"
    install -Dm644 docs/HOW_NOT_TO.md "$out/share/doc/bunkerdesk/HOW_NOT_TO.md"

    install -Dm644 packaging/systemd/bunkerd.service "$out/lib/systemd/system/bunkerd.service"
    substituteInPlace "$out/lib/systemd/system/bunkerd.service" \
      --replace-fail "/usr/bin/bunkerd" "$out/bin/bunkerd"

    install -Dm644 packaging/systemd/bunkerdesk-sysusers.conf "$out/lib/sysusers.d/bunkerdesk.conf"
    install -Dm644 packaging/systemd/bunkerdesk-tmpfiles.conf "$out/lib/tmpfiles.d/bunkerdesk.conf"

    install -Dm644 packaging/man/bunker.1 "$out/share/man/man1/bunker.1"
    install -Dm644 packaging/man/bunkerd.8 "$out/share/man/man8/bunkerd.8"
  '';

  meta = with lib; {
    description = "Per-application network namespace and WireGuard orchestrator (Open Core)";
    license = licenses.mit;
    platforms = platforms.linux;
    mainProgram = "bunker";
  };
}
