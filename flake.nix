{
  description = "dtls-psk development environment";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
    in {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
        in {
          default = pkgs.mkShell {
            # uv provisions the interpreter (Python 3.13, see UV_PYTHON) and the
            # virtualenv from pyproject.toml; ruff, mypy and pytest come from the
            # dev dependency group so versions match CI exactly.
            #
            # OpenSSL 3 comes from nixpkgs: the `openssl` binary is the DTLS client
            # in the tests, and its libssl is the one the package loads (macOS
            # ships LibreSSL, which is not enough).
            packages = [ pkgs.uv pkgs.openssl ];

            UV_PYTHON = "3.13";

            shellHook = ''
              export LD_LIBRARY_PATH="${pkgs.openssl.out}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              export DYLD_LIBRARY_PATH="${pkgs.openssl.out}/lib''${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
              uv sync --quiet --group dev
              source .venv/bin/activate
              echo "dtls-psk dev shell: $(python --version), uv $(uv --version | cut -d' ' -f2), $(openssl version | cut -d' ' -f1-2)"
            '';
          };
        });
    };
}
