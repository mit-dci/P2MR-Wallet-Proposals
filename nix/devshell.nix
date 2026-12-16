{ ... }:
{
  perSystem =
    { pkgs, ... }:
    {
      devShells.default = pkgs.mkShell {
        packages = with pkgs; [
          mdbook
          (python3.withPackages (ps: [ ps.pytest ps.pyyaml ]))
        ];
      };
    };
}
