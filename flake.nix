{
  description = "Phone-approved Bitwarden Agent Access broker (aac listener) with a self-hosted relay";

  inputs = {
    # A consumer sets `boopie.inputs.nixpkgs.follows = "nixpkgs"`; the modules
    # build with the host's own pkgs either way.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    # Source for ap-proxy (the relay) and aac (the CLI). Plain source, not a
    # flake; pinned to a release tag, the same version as the crate's
    # ap-client dependency.
    agent-access = {
      url = "github:bitwarden/agent-access/v0.11.0";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, agent-access }:
    let
      inherit (nixpkgs) lib;
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};

      # Modules that need the agent-access source get it as an argument.
      withSource = file: lib.modules.importApply file { inherit agent-access; };
    in
    {
      packages.${system} = rec {
        aac-broker = pkgs.callPackage ./pkgs/aac-broker/package.nix { };
        aac = pkgs.callPackage ./pkgs/aac/package.nix { src = agent-access; };
        ap-proxy = pkgs.callPackage ./pkgs/ap-proxy/package.nix { src = agent-access; };
        # Needs AAC_BROKER_PROXY_URL (or --proxy-url) from the caller.
        aac-broker-run = pkgs.callPackage ./pkgs/aac-broker-run/package.nix { inherit aac; };
        default = aac-broker;
      };

      nixosModules = {
        broker = ./modules/broker.nix;
        relay = withSource ./modules/relay.nix;
        requester = withSource ./modules/requester.nix;
        # All three; each does nothing until its `enable` is set.
        default.imports = [
          self.nixosModules.broker
          self.nixosModules.relay
          self.nixosModules.requester
        ];
      };
    };
}
