# services.boopie.relay: an Agent Access relay (Bitwarden's ap-proxy,
# pkgs/ap-proxy) for aac-broker and its requesters, so that route doesn't
# depend on Bitwarden's public relay.
#
# The relay only forwards messages that are already end-to-end encrypted
# between the two peers, and keeps nothing on disk. It has no TLS, so it
# listens on loopback by default and a reverse proxy serves it as wss://. No
# login gate in front: its clients aren't browsers. It has no auth or size
# limits of its own; MemoryMax caps what a client that can reach it can make
# it hold.
#
# Called with the agent-access source by the flake (lib.modules.importApply).
{ agent-access }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.boopie.relay;
  inherit (lib) mkOption mkEnableOption types literalExpression;
in
{
  options.services.boopie.relay = {
    enable = mkEnableOption "an Agent Access relay (ap-proxy) as aac-relay.service";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/ap-proxy/package.nix { src = agent-access; };
      defaultText = literalExpression "ap-proxy built from boopie's agent-access input";
      description = "The ap-proxy package.";
    };

    listenAddress = mkOption {
      type = types.str;
      default = "127.0.0.1";
      description = "Address to bind; an IPv6 address needs brackets (`[::1]`).";
    };

    port = mkOption {
      type = types.port;
      default = 878;
      description = ''
        Port to bind. The service holds CAP_NET_BIND_SERVICE, so a port under
        1024 works; it also means no non-root user can squat the port and
        impersonate the relay while it is down.
      '';
    };

    memoryMax = mkOption {
      type = types.str;
      default = "128M";
      description = "systemd MemoryMax for the relay (swap is off for it).";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.aac-relay = {
      description = "Agent Access relay for aac-broker";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];

      serviceConfig = {
        ExecStart = lib.getExe cfg.package;
        Environment = "BIND_ADDR=${cfg.listenAddress}:${toString cfg.port}";
        DynamicUser = true;
        # A port under 1024 needs root or CAP_NET_BIND_SERVICE: if the relay is
        # down, no other non-root user can bind it and impersonate it.
        # DynamicUser has no root, so the capability is granted here.
        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        Restart = "always";
        RestartSec = "5s";

        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        MemoryMax = cfg.memoryMax;
        # Without this, cgroup v2 lets the relay grow into swap instead of
        # being killed at MemoryMax.
        MemorySwapMax = "0";
      };
    };
  };
}
