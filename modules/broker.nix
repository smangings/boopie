# services.boopie.broker: runs aac-broker (pkgs/aac-broker), the Agent Access
# listener that releases one credential to a paired `aac run` after someone
# approves the request on its page.
#
# A reverse proxy reaches the page only through a unix socket: the socket file
# is <user>:<socket.group> 0660, so root, the proxy and the broker can connect
# and no other local user can get past the proxy's login gate. The broker
# opens no TCP port. The proxy must add X-Approver-Email from its login session
# and strip any copy a client sends; this module does not configure the proxy.
#
# Its four credential files, none in the Nix store:
# - itemsFile and ntfyTokenFile, by default in secretsDir (made by hand,
#   root 600; the folder is created 0700 root).
# - identityFile and psksFile, typically decrypted by sops-nix or agenix;
#   scripts/aac-pairings makes them. Declaring those secrets is up to you, and
#   so is restarting aac-broker.service when they change.
# Until all four exist the service is skipped, not failed, so a deploy before
# them still succeeds.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.boopie.broker;
  inherit (lib) mkOption mkEnableOption types literalExpression;

  absPath = types.strMatching "/[A-Za-z0-9/._-]+";
in
{
  options.services.boopie.broker = {
    enable = mkEnableOption "aac-broker, an Agent Access listener that releases one credential after approval on a web page";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/aac-broker/package.nix { };
      defaultText = literalExpression "pkgs.callPackage <boopie/pkgs/aac-broker/package.nix> { }";
      description = "The aac-broker package.";
    };

    origin = mkOption {
      type = types.strMatching "https://[a-z0-9.-]+(:[0-9]+)?";
      example = "https://aac.example.com";
      description = ''
        The page's public origin, exactly as browsers send it in `Origin`
        (lowercase, no path, no trailing slash). Every POST must carry it, and
        every link in a push starts with it. Sets `AAC_BROKER_ORIGIN`.
      '';
    };

    ntfy = {
      url = mkOption {
        type = types.strMatching "https://[a-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._-]+)*";
        example = "https://ntfy.example.com";
        description = "The ntfy server approval pushes go to, no trailing slash. Sets `AAC_BROKER_NTFY_URL`.";
      };
      topic = mkOption {
        type = types.strMatching "[A-Za-z0-9_-]{1,64}";
        example = "approvals";
        description = "The ntfy topic. Sets `AAC_BROKER_NTFY_TOPIC`.";
      };
    };

    relayUrl = mkOption {
      type = types.nullOr (types.strMatching "wss://[A-Za-z0-9.:/_-]+");
      default = null;
      example = "wss://aac-relay.example.com";
      description = ''
        The Agent Access relay (`wss://` only), e.g. one run by
        `services.boopie.relay` behind a TLS proxy. Null leaves
        `AAC_BROKER_RELAY_URL` unset, so the broker uses Bitwarden's public
        relay, the same default as `aac`. Requesters must use the same relay.
      '';
    };

    socket = {
      path = mkOption {
        type = absPath;
        default = "/run/aac-broker/web.sock";
        description = "The page's unix socket. Its folder is made root 0755; the socket's own mode is the gate.";
      };
      group = mkOption {
        type = types.str;
        example = "caddy";
        description = "Group of the page socket (0660): the reverse proxy's group.";
      };
    };

    user = mkOption {
      type = types.str;
      default = "aac-broker";
      description = "System user the broker runs as; created by this module.";
    };
    group = mkOption {
      type = types.str;
      default = "aac-broker";
      description = "Primary group of `user`; created by this module.";
    };

    secretsDir = mkOption {
      type = absPath;
      default = "/var/lib/aac-broker-secrets";
      description = "Folder for the hand-made credential files, created root 0700.";
    };
    itemsFile = mkOption {
      type = absPath;
      default = "${cfg.secretsDir}/items.json";
      defaultText = literalExpression ''"''${config.services.boopie.broker.secretsDir}/items.json"'';
      description = "The one item the broker releases (see the crate README). Loaded as credential `items.json`.";
    };
    ntfyTokenFile = mkOption {
      type = absPath;
      default = "${cfg.secretsDir}/ntfy_token";
      defaultText = literalExpression ''"''${config.services.boopie.broker.secretsDir}/ntfy_token"'';
      description = "The ntfy access token. Loaded as credential `ntfy_token`.";
    };
    identityFile = mkOption {
      type = absPath;
      example = "/run/secrets/aac-broker-identity";
      description = "The broker's identity key (from `aac-broker init-identity`). Loaded as credential `identity`.";
    };
    psksFile = mkOption {
      type = absPath;
      example = "/run/secrets/aac-broker-psks";
      description = "JSON object of requester name to PSK. Loaded as credential `psks.json`.";
    };

    stateDirectory = mkOption {
      type = types.strMatching "[A-Za-z0-9._-]+";
      default = "aac-broker";
      description = "Name under /var/lib for the audit log, replay set, deny-list and pairings (mode 0700).";
    };

    after = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "aac-relay.service" "caddy.service" ];
      description = "Extra units to start after, appended to the socket and network-online.target.";
    };
    wants = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "aac-relay.service" ];
      description = "Extra units to want, appended to network-online.target.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.${cfg.user} = {
      isSystemUser = true;
      inherit (cfg) group;
    };
    users.groups.${cfg.group} = { };

    systemd.tmpfiles.rules = [ "d ${cfg.secretsDir} 0700 root root -" ];

    # The folder is root's and 0755; the socket's own mode is the gate.
    systemd.sockets.aac-broker = {
      description = "aac-broker page socket, for Caddy";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ cfg.socket.path ];
      socketConfig = {
        SocketUser = cfg.user;
        SocketGroup = cfg.socket.group;
        SocketMode = "0660";
        DirectoryMode = "0755";
      };
    };

    # Started at boot as well as by the socket: it has to hold the relay
    # connection to receive requests, not wait for a page visit. No
    # RuntimeDirectory: stopping the service would delete the socket.
    systemd.services.aac-broker = {
      description = "aac-broker: approve Agent Access credential requests";
      wantedBy = [ "multi-user.target" ];
      requires = [ "aac-broker.socket" ];
      after = [ "aac-broker.socket" "network-online.target" ] ++ cfg.after;
      wants = [ "network-online.target" ] ++ cfg.wants;

      unitConfig.ConditionPathExists = [
        cfg.itemsFile
        cfg.ntfyTokenFile
        cfg.identityFile
        cfg.psksFile
      ];

      serviceConfig = {
        ExecStart = lib.getExe cfg.package;
        Environment = [
          "AAC_BROKER_ORIGIN=${cfg.origin}"
          "AAC_BROKER_NTFY_URL=${cfg.ntfy.url}"
          "AAC_BROKER_NTFY_TOPIC=${cfg.ntfy.topic}"
        ] ++ lib.optional (cfg.relayUrl != null) "AAC_BROKER_RELAY_URL=${cfg.relayUrl}";
        User = cfg.user;
        Group = cfg.group;
        Restart = "on-failure";
        RestartSec = "10s";

        # The broker reads these names from $CREDENTIALS_DIRECTORY.
        LoadCredential = [
          "items.json:${cfg.itemsFile}"
          "ntfy_token:${cfg.ntfyTokenFile}"
          "identity:${cfg.identityFile}"
          "psks.json:${cfg.psksFile}"
        ];

        # Audit log, replay set, deny-list and pairings. 0700: the broker
        # refuses to start if others can read it.
        StateDirectory = cfg.stateDirectory;
        StateDirectoryMode = "0700";
        UMask = "0077";

        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        # It talks to the relay and to ntfy.
        PrivateNetwork = false;
      };
    };
  };
}
