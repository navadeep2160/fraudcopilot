#!/usr/bin/env bash
# Installs Java 17, jadx 1.5.7 and apktool 3.0.3 into ~/tools, where the pipeline looks for them.
set -e
sudo apt update
sudo apt install -y openjdk-17-jre-headless unzip curl
mkdir -p ~/tools/jadx
curl -L -o /tmp/jadx.zip https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip
unzip -o /tmp/jadx.zip -d ~/tools/jadx
curl -L -o ~/tools/apktool.jar https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar
java -version
~/tools/jadx/bin/jadx --version
java -jar ~/tools/apktool.jar --version
echo "Tools installed."
