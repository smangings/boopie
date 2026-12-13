# aac-broker: an Agent Access listener that releases one credential after
# approval on a web page. See README.md.
{
  lib,
  rustPlatform,
  pkg-config,
  openssl,
}:

rustPlatform.buildRustPackage {
  pname = "aac-broker";
  version = "0.1.0";

  # Only what cargo reads, so editing the README or this file doesn't rebuild it.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
      ./tests
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;

  # The relay and ntfy clients use native-tls, which is OpenSSL on Linux.
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ openssl ];

  meta = {
    description = "Agent Access listener that releases one credential after approval on a web page";
    mainProgram = "aac-broker";
  };
}
