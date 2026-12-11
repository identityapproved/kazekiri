{
  description = "kazekiri - AP-agnostic WPS attack orchestrator";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        # Tools kazekiri shells out to. Baked onto the binary's PATH so it works
        # under sudo and off a bare login shell.
        runtimeTools = [
          pkgs.reaverwps-t6x
          pkgs.bully
          pkgs.iw
          pkgs.aircrack-ng
          pkgs.iproute2 # `ip link` for monitor setup
          pkgs.macchanger # MAC randomization for monitor setup
        ];
      in
      {
        packages.default = pkgs.rustPlatform.buildRustPackage {
          pname = "kazekiri";
          version = "0.0.1";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.makeWrapper ];
          postInstall = ''
            wrapProgram $out/bin/kazekiri \
              --prefix PATH : ${pkgs.lib.makeBinPath runtimeTools}
          '';
          meta = {
            description = "AP-agnostic WPS attack orchestrator (reuses reaver/bully/wash)";
            mainProgram = "kazekiri";
          };
        };

        devShells.default = pkgs.mkShell {
          packages = [ pkgs.cargo pkgs.rustc pkgs.clippy pkgs.rustfmt ] ++ runtimeTools;
        };
      });
}
