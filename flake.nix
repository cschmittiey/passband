{
  description = "Passband — native-first, agent-native community protocol (development shell)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };

        # Rust toolchain plus the native/build inputs the workspace needs.
        rustToolchain = [
          pkgs.rustc
          pkgs.cargo
          pkgs.clippy
          pkgs.rustfmt
        ];

        buildInputs = [
          pkgs.pkg-config
          pkgs.openssl
        ];

        # Client-side SQLite (with FTS5) and Hub-side PostgreSQL 16.
        databaseTools = [
          pkgs.sqlite
          pkgs.postgresql_16
        ];

        forgeTools = [
          pkgs.git
          pkgs.gh
        ];
      in
      {
        devShells.default = pkgs.mkShell {
          name = "passband-dev";

          packages = rustToolchain ++ buildInputs ++ databaseTools ++ forgeTools;

          # Let rust-analyzer / clippy find the workspace targets and native libs.
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";
          PGPASSFILE = "";

          shellHook = ''
            echo "passband dev shell"
            echo "  rustc: $(rustc --version)"
            echo "  cargo: $(cargo --version)"
            echo "  psql:  $(psql --version)"
            echo "  start local dev database: docker compose up -d postgres"
          '';
        };

        formatter = pkgs.nixpkgs-fmt;
      });
}
