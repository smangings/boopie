# ap-proxy: Bitwarden's Agent Access relay, built from the agent-access
# workspace (`src`, the flake input of that name). Only this one crate is built
# and tested.
{
  rustPlatform,
  pkg-config,
  openssl,
  src,
}:

rustPlatform.buildRustPackage {
  pname = "ap-proxy";
  version = "0.11.0";

  inherit src;
  cargoLock.lockFile = "${src}/Cargo.lock";

  cargoBuildFlags = [ "-p" "ap-proxy" ];
  cargoTestFlags = [ "-p" "ap-proxy" ];

  # The tests' WebSocket client uses native-tls, which is OpenSSL on Linux.
  # They only talk to a relay on 127.0.0.1, which the build sandbox allows.
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];

  meta = {
    description = "Agent Access relay: forwards encrypted messages between paired clients";
    homepage = "https://github.com/bitwarden/agent-access";
    mainProgram = "ap-proxy";
  };
}
