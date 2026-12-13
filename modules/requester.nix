# services.boopie.requester: lets root on this host ask an aac-broker for a
# credential:
#
#   aac-broker-run --id "<item>::<reason>" --env VAR=field -- <command>
#
# Installs `aac` (Bitwarden's Agent Access CLI, pkgs/aac) and
# scripts/aac-broker-run with this host's values in front: aac's own HOME
# (`home`, apart from any `aac` a user runs), the pairing token (`tokenFile`,
# typically decrypted by sops-nix or agenix; declaring it is up to you) and the
# relay (`relayUrl`). A caller's own AAC_BROKER_HOME, AAC_BROKER_TOKEN_FILE or
# AAC_BROKER_PROXY_URL still wins.
#
# Called with the agent-access source by the flake (lib.modules.importApply).
{ agent-access }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.boopie.requester;
  inherit (lib) mkOption mkEnableOption types literalExpression;

  # A narrow character set, so the values are safe inside the double-quoted
  # defaults below.
  absPath = types.strMatching "/[A-Za-z0-9/._-]+";

  aac-broker-run = pkgs.callPackage ../pkgs/aac-broker-run/package.nix {
    aac = cfg.package;
    settingsPrelude = ''
      # This host's settings for aac-broker-run, which follows
      # (services.boopie.requester). A caller's own values still win.
      : "''${AAC_BROKER_HOME:=${cfg.home}}"
      : "''${AAC_BROKER_TOKEN_FILE:=${cfg.tokenFile}}"
      : "''${AAC_BROKER_PROXY_URL:=${cfg.relayUrl}}"
    '';
  };
in
{
  options.services.boopie.requester = {
    enable = mkEnableOption "aac and aac-broker-run, for root to request credentials from an aac-broker";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/aac/package.nix { src = agent-access; };
      defaultText = literalExpression "aac built from boopie's agent-access input";
      description = "The aac package.";
    };

    relayUrl = mkOption {
      type = types.strMatching "wss://[A-Za-z0-9.:/_-]+";
      example = "wss://aac-relay.example.com";
      description = "The relay the broker uses (`wss://` only). Default for `AAC_BROKER_PROXY_URL`.";
    };

    tokenFile = mkOption {
      type = absPath;
      example = "/run/secrets/aac-pair-token";
      description = "This host's pairing token, root 0400. Default for `AAC_BROKER_TOKEN_FILE`.";
    };

    home = mkOption {
      type = absPath;
      default = "/var/lib/aac-broker-client";
      description = "HOME for aac, created root 0700. Default for `AAC_BROKER_HOME`.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.tmpfiles.rules = [ "d ${cfg.home} 0700 root root -" ];

    environment.systemPackages = [ cfg.package aac-broker-run ];
  };
}
