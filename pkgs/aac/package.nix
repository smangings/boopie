# aac: Bitwarden's Agent Access CLI, built from the same agent-access
# workspace and lock as ap-proxy (`src`, the flake input of that name). Only
# the ap-cli crate is built and tested; its binary is `aac`.
{
  rustPlatform,
  pkg-config,
  openssl,
  src,
}:

rustPlatform.buildRustPackage {
  pname = "aac";
  version = "0.11.0";

  inherit src;
  cargoLock.lockFile = "${src}/Cargo.lock";

  cargoBuildFlags = [ "-p" "ap-cli" ];
  cargoTestFlags = [ "-p" "ap-cli" ];

  # The relay client uses native-tls, which is OpenSSL on Linux.
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];

  meta = {
    description = "Agent Access CLI: requests a credential from a paired listener";
    homepage = "https://github.com/bitwarden/agent-access";
    mainProgram = "aac";
  };
}
