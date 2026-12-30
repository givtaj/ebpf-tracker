#!/bin/bash
# What a new Ubuntu desktop does: no Node.js at first, Firefox, and a screen on which a browser can open by itself.
#   bash desktop.sh KIT PICTURES
kit=$1 pictures=$2
name=ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
mkdir -p ~/Downloads && cd ~/Downloads || exit 1
wget -q "https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8/$name.tar.gz" && tar -xzf "$name.tar.gz" && cd "$name" || exit 1
echo "=== without Node.js"
echo '$ ./ebpf-tracker replay --example'
timeout 30 ./ebpf-tracker replay --example; echo "(ended with $?)"
echo "=== with Ubuntu's Node.js, in Firefox"
sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs >/dev/null 2>&1; hash -r; node --version
Xvfb :99 -screen 0 1280x900x24 >/dev/null 2>&1 &
sleep 2
export DISPLAY=:99
echo "xdg-open: $(command -v xdg-open), default browser: $(xdg-settings get default-web-browser 2>&1)"
BROWSERS="firefox chrome" bash "$kit/look.sh" "$kit" "$pictures"
exit 0
