#!/bin/bash
# Ubuntu 22.04, second round: what the reader would do after the SyntaxError.
#   bash linux-again.sh KIT PICTURES
kit=$1 pictures=$2
name=ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu
step() { printf '\n=== %s\n' "$*"; }
run() { echo "\$ $*"; "$@"; local code=$?; [ "$code" = 0 ] || echo "(ended with $code)"; }

step "The machine as the first round left it"
unset NVM_DIR XDG_CONFIG_HOME; rm -rf ~/.nvm ~/.config/nvm
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
sudo apt-get update -qq; sudo apt-get install -y nodejs >/dev/null 2>&1; hash -r
mkdir -p ~/Downloads && cd ~/Downloads || exit 1
wget -q "https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8/$name.tar.gz"
tar -xzf "$name.tar.gz"

begin=$(date +%s)
step "S1. The version"
run node --version
step "S3. Is there a newer one from Ubuntu?"
echo '$ sudo apt install -y nodejs'; sudo apt-get install -y nodejs 2>/dev/null | grep -i newest
step "S5, S6. nvm"
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash 2>&1 | tail -6
export NVM_DIR="$HOME/.nvm"; . "$NVM_DIR/nvm.sh"
run command -v nvm
step "S7. The LTS version"
nvm install --lts >/tmp/nvm.txt 2>&1; tail -3 /tmp/nvm.txt # not in a pipe: it has to change this shell
run node --version
run command -v node
echo "it needs: $(ldd "$(command -v node)" | grep -o 'libatomic[^ ]*' || echo 'no libatomic')"
step "S8 to S10. The example once more"
cd "$name" || exit 1
bash "$kit/look.sh" "$kit" "$pictures"
echo "from S1 to here: $(($(date +%s) - begin)) s"
