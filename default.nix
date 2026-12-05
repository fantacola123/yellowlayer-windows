{ pkgs ? import <nixpkgs> { } }:

pkgs.pkgsStatic.stdenv.mkDerivation {
  pname = "yellowlayer";
  version = "1.0";

runtimeInputs = with pkgs; [
  amneziawg-go
  amneziawg-tools
  iptables
  procps
];

  src = pkgs.lib.cleanSource ./.;

  makeFlags = [ "OUT=yl" ];

  installPhase = ''
    runHook preInstall
    install -Dm755 yl $out/bin/yl
    runHook postInstall
  '';

  meta = {
    description = "a program that helps in a region with censorship";
    platforms = pkgs.lib.platforms.linux;
    mainProgram = "yl";
  };
}
