{ pkgs ? import <nixpkgs> { } }:
{
  bunkerdesk = pkgs.callPackage ./nix/package.nix { };
  bunkerdesk-pro-bin = pkgs.callPackage ./nix/pro-bin.nix { };
  nixosModules.default = import ./nix/module.nix;
  nixosModule = import ./nix/module.nix;
}
