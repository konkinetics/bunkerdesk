{
  description = "BunkerDesk — Per-application network namespace (CLONE_NEWNET) and WireGuard orchestrator (Open Core)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in
    {
      packages.${system} = {
        default = pkgs.callPackage ./nix/package.nix { };
        bunkerdesk = pkgs.callPackage ./nix/package.nix { };
        bunkerdesk-pro-bin = pkgs.callPackage ./nix/pro-bin.nix { };
      };

      nixosModules.default = import ./nix/module.nix;
    };
}
