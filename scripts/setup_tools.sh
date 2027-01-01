#!/usr/bin/env bash
# Optional decompilers for the offline analyst tests.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y openjdk-21-jre-headless unzip curl
mkdir -p "$HOME/tools/jadx"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
curl -fLsS --retry 2 -o "$stage/jadx.zip" https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip
curl -fLsS --retry 2 -o "$stage/apktool.jar" https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar
(
    cd "$stage"
    echo '1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3  jadx.zip' | sha256sum -c -
    echo 'dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423  apktool.jar' | sha256sum -c -
)
unzip -oq "$stage/jadx.zip" -d "$HOME/tools/jadx"
chmod +x "$HOME/tools/jadx/bin/jadx"
install -m 0644 "$stage/apktool.jar" "$HOME/tools/apktool.jar"
"$HOME/tools/jadx/bin/jadx" --version
java -jar "$HOME/tools/apktool.jar" --version
