{
  lib,
  stdenvNoCC,
  stdenv,
  fetchurl,
  patchelf,
  libGL,
  libxkbcommon,
  wayland,
  libx11,
  libxcursor,
  libxi,
  libxrandr,
  dbus,
  version ? "1.2.0",
  localTarball ? null,
  url ? "https://github.com/konkinetics/bunkerdesk/releases/download/v${version}/bunkerdesk-pro-${version}-x86_64-linux.tar.gz",
  sha256 ? "263cf73428ace87f4b9d8b929c94c7a617d90fa0bcf6aa22d2bdd97b52bcdf86",
}:

let
  dynamicLinker = stdenv.cc.bintools.dynamicLinker;
  cliLibPath = lib.makeLibraryPath [ stdenv.cc.cc.lib ];
  guiLibPath = lib.makeLibraryPath [
    stdenv.cc.cc.lib
    libGL
    libxkbcommon
    wayland
    libx11
    libxcursor
    libxi
    libxrandr
    (lib.getLib dbus)
  ];
in
stdenvNoCC.mkDerivation {
  pname = "bunkerdesk-pro-bin";
  inherit version;

  src =
    if localTarball != null then
      localTarball
    else
      fetchurl {
        inherit url sha256;
      };

  nativeBuildInputs = [ patchelf ];

  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  dontPatchELF = true;

  installPhase = ''
    runHook preInstall

    install -Dm755 bin/bunkerd "$out/bin/bunkerd"
    install -Dm755 bin/bunker "$out/bin/bunker"
    install -Dm755 bin/bunker-ui "$out/bin/bunker-ui"

    install -Dm644 LICENSE "$out/share/licenses/bunkerdesk/LICENSE"
    install -Dm644 EULA.md "$out/share/licenses/bunkerdesk/EULA.md"
    install -Dm644 README.md "$out/share/doc/bunkerdesk/README.md"
    if [ -f PRODUCT_EDITIONS.md ]; then
      install -Dm644 PRODUCT_EDITIONS.md "$out/share/doc/bunkerdesk/PRODUCT_EDITIONS.md"
    fi
    if [ -f CHANGELOG.md ]; then
      install -Dm644 CHANGELOG.md "$out/share/doc/bunkerdesk/CHANGELOG.md"
    fi
    if [ -f CONTRIBUTING.md ]; then
      install -Dm644 CONTRIBUTING.md "$out/share/doc/bunkerdesk/CONTRIBUTING.md"
    fi
    if [ -f SECURITY.md ]; then
      install -Dm644 SECURITY.md "$out/share/doc/bunkerdesk/SECURITY.md"
    fi
    install -Dm644 docs/INSTALL.md "$out/share/doc/bunkerdesk/INSTALL.md"
    install -Dm644 docs/USER_GUIDE.md "$out/share/doc/bunkerdesk/USER_GUIDE.md"
    install -Dm644 docs/HOW_NOT_TO.md "$out/share/doc/bunkerdesk/HOW_NOT_TO.md"

    install -Dm644 systemd/bunkerd.service "$out/lib/systemd/system/bunkerd.service"
    substituteInPlace "$out/lib/systemd/system/bunkerd.service" \
      --replace-fail "/usr/bin/bunkerd" "$out/bin/bunkerd"
    install -Dm644 systemd/bunkerdesk-sysusers.conf "$out/lib/sysusers.d/bunkerdesk.conf"
    install -Dm644 systemd/bunkerdesk-tmpfiles.conf "$out/lib/tmpfiles.d/bunkerdesk.conf"

    install -Dm644 man/bunker.1 "$out/share/man/man1/bunker.1"
    install -Dm644 man/bunkerd.8 "$out/share/man/man8/bunkerd.8"
    install -Dm644 man/bunker-ui.1 "$out/share/man/man1/bunker-ui.1"
    install -Dm644 icons/bunkerdesk.svg "$out/share/icons/hicolor/scalable/apps/bunkerdesk.svg"

    install -Dm644 /dev/stdin "$out/share/applications/bunkerdesk.desktop" <<'DESKTOP_ENTRY_EOF'
    [Desktop Entry]
    Name=BunkerDesk
    Comment=Zero-Trust Topological VPN & Air-Gap Isolation
    Exec=bunker-ui
    Icon=bunkerdesk
    Terminal=false
    Type=Application
    Categories=Network;Security;System;
    StartupWMClass=bunkerdesk
    DESKTOP_ENTRY_EOF

    runHook postInstall
  '';

  postFixup = ''
    patchelf --set-interpreter "${dynamicLinker}" --set-rpath "${cliLibPath}" "$out/bin/bunkerd"
    patchelf --set-interpreter "${dynamicLinker}" --set-rpath "${cliLibPath}" "$out/bin/bunker"
    patchelf --set-interpreter "${dynamicLinker}" --set-rpath "${guiLibPath}" "$out/bin/bunker-ui"
  '';

  meta = with lib; {
    description = "Zero-Trust Topological VPN & Air-Gap Isolation Suite (Pro Edition Binary Bundle)";
    license = {
      fullName = "BunkerDesk EULA v2.4";
      url = "https://github.com/konkinetics/bunkerdesk";
    };
    platforms = [ "x86_64-linux" ];
    mainProgram = "bunker-ui";
  };
}
