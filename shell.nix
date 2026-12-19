{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  buildInputs = with pkgs; [
    cargo
    rustc
    rust-analyzer
    clippy
    rustfmt
  ];

  shellHook = ''
    export CARGO_TARGET_DIR="$HOME/.cache/bunkerdesk-build"
    export RUSTFLAGS="--remap-path-prefix=$HOME=/build"

    echo "========================================================"
    echo "BunkerDesk Open Core (Rust) development shell activated!"
    echo "Build cache redirected to: $CARGO_TARGET_DIR"
    echo "========================================================"
  '';
}
