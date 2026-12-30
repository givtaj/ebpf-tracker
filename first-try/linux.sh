#!/bin/bash
# A first try of alpha.8 on a new Linux machine: the steps of a reader who had only the README.
#   bash linux.sh KIT PICTURES
kit=$1 pictures=$2
name=ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu
step() { printf '\n=== %s\n' "$*"; }
run() { echo "\$ $*"; "$@"; local code=$?; [ "$code" = 0 ] || echo "(ended with $code)"; }

step "The machine, made as empty as a new one"
. /etc/os-release
echo "$PRETTY_NAME, $(uname -m), $(ldd --version 2>/dev/null | head -1)"
echo "GitHub's own Node.js, taken away: $(node --version)"
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
sudo systemctl stop docker.socket docker 2>/dev/null
docker info >/dev/null 2>&1 && echo "Docker still runs" || echo "Docker is stopped"

begin=$(date +%s)
step "A2. Is Node.js there?"
run node --version
step "A3. Node.js from Ubuntu"
sudo apt-get update -qq
echo '$ sudo apt install -y nodejs'
sudo apt-get install -y nodejs >/dev/null 2>&1; echo "(ended with $?)"
hash -r
run node --version
apt-cache policy nodejs | sed -n '2,5p'

step "A1, A4 to A6. README, Install the host CLI, alpha.8 release, Assets"
mkdir -p ~/Downloads
python3 "$kit/browser.py" "$pictures" open=https://github.com/givtaj/ebpf-tracker "click=Install the host CLI" \
  "click=alpha.8 release" scroll=Assets "click=$name.tar.gz" "click=SHA256SUMS" wait=6
cd ~/Downloads || exit 1
run ls
if [ ! -s "$name.tar.gz" ] || [ ! -s SHA256SUMS ]; then
  echo "This test browser did not save both files, so the reader's second way:"
  run wget -q "https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8/$name.tar.gz"
  run wget -q https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8/SHA256SUMS
fi

step "A7. Compare the digest"
run sha256sum "$name.tar.gz"
run cat SHA256SUMS
step "A8, A9. Unpack"
run tar -xzf "$name.tar.gz"
run ls
cd "$name" || exit 1
run ls -l
step "A10. The version"
run ./ebpf-tracker --version
step "A11 to A15. The example"
bash "$kit/look.sh" "$kit" "$pictures"
echo "from A2 to here: $(($(date +%s) - begin)) s"

step "Once more without any network"
sudo unshare --net bash -c "ip link set lo up; sudo -u $(id -un) env HOME=$HOME CHROMEWEBDRIVER=$CHROMEWEBDRIVER bash '$kit/look.sh' '$kit' '$pictures/offline' 2>&1" | grep -E 'RESULT|seen:|NOT SEEN|clicked|NOT CLICKED|ended with|answers|rror'

step "From another folder, with the program on the PATH"
run sudo mv ebpf-tracker /usr/local/bin/
mkdir -p ~/elsewhere && cd ~/elsewhere || exit 1
run pwd
PROGRAM=ebpf-tracker bash "$kit/look.sh" "$kit" "$pictures/elsewhere" | grep -E '^\$|viewer on|RESULT|ended with'
echo "written to the home folder: $(ls -d ~/.cache/ebpf-tracker/*)"
