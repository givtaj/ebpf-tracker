#!/bin/bash
# Which Node.js is the oldest with which the example works?
#   bash node-versions.sh KIT PICTURES
kit=$1 pictures=$2
name=ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu
unset NVM_DIR XDG_CONFIG_HOME; rm -rf ~/.nvm ~/.config/nvm
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash >/dev/null 2>&1
export NVM_DIR="$HOME/.nvm"; . "$NVM_DIR/nvm.sh"
mkdir -p ~/try && cd ~/try && wget -q "https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8/$name.tar.gz" && tar -xzf "$name.tar.gz" && cd "$name" || exit 1
echo "the program asks for $(objdump -T ebpf-tracker | grep -o 'GLIBC_[0-9.]*' | sort -V | tail -1)"
for version in 12 14 16.8.0 16.9.0 18 20 22 24 26; do
  nvm install "$version" >/dev/null 2>&1; nvm use "$version" >/dev/null 2>&1
  timeout -k 5 150 bash "$kit/look.sh" "$kit" "$pictures/$version" >"/tmp/$version.txt" 2>&1
  echo "Node.js $(node --version): $(grep -a -E 'Error|RESULT' "/tmp/$version.txt" | cut -c1-110 | tr '\n' ' ')"
done
