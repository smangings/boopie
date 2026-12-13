# aac-broker-run: scripts/aac-broker-run with aac on its PATH. The NixOS
# requester module puts a host's settings in front (settingsPrelude); without
# them the caller sets AAC_BROKER_PROXY_URL (and, if needed, the other
# AAC_BROKER_* variables) itself.
{
  lib,
  writeShellApplication,
  coreutils,
  findutils,
  aac,
  settingsPrelude ? "",
}:

writeShellApplication {
  name = "aac-broker-run";
  runtimeInputs = [ aac coreutils findutils ];
  # The script's token check matches a pattern held in a variable, on
  # purpose.
  excludeShellChecks = [ "SC2254" ];
  # writeShellApplication adds its own shebang.
  text = settingsPrelude + lib.removePrefix "#!/bin/sh\n" (builtins.readFile ../../scripts/aac-broker-run);
}
