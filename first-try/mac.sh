#!/bin/bash
# A first try of alpha.8 on a new Mac with Apple Silicon: the steps of a reader who had only the README.
#   bash mac.sh KIT PICTURES browser|curl
kit=$1 pictures=$2/$3 way=$3
name=ebpf-tracker-v0.2.0-alpha.8-aarch64-apple-darwin
files=https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8
mkdir -p "$pictures"
step() { printf '\n=== [%s] %s\n' "$(date +%T)" "$*"; }
run() { echo "\$ $*"; "$@"; local code=$?; [ "$code" = 0 ] || echo "(ended with $code)"; }
limit() { perl -e 'alarm shift; exec @ARGV' "$@"; }
marks() { xattr "$1" 2>&1 | tr '\n' ' '; }
# A picture of the screen, and the words on it.
screen() {
  limit 20 screencapture -x "$pictures/$1.png" || { echo "(no picture of the screen)"; return; }
  echo "--- words on the screen, $1"; limit 60 /tmp/words "$pictures/$1.png" 2>/dev/null; echo "---"
}
# A click on words that a picture of the screen shows: press PICTURE WORDS SECONDS
press() { limit 60 /tmp/words "$pictures/$1.png" "$2" click 2>/dev/null; sleep "$3"; }
export -f limit screen press; export pictures
# Runs a line in the Mac's own Terminal, as a person does. What it prints goes to a file too.
in_terminal() {
  rm -f /tmp/line.out
  printf '#!/bin/zsh\ncd "%s"\n{ %s; echo "ended with $?"; } >/tmp/line.out 2>&1\n' "$PWD" "$1" >/tmp/line.command
  chmod +x /tmp/line.command
  echo "in Terminal: $1"
  open -a Terminal /tmp/line.command
  for _ in $(seq 20); do sleep 2; grep -qs '^ended with' /tmp/line.out && break; done
  echo "--- it printed"; cat /tmp/line.out 2>&1; echo "---"
}

step "The machine, made as empty as a new one"
echo "macOS $(sw_vers -productVersion), $(uname -m)"
echo "Gatekeeper: $(spctl --status 2>&1)"
echo "$(csrutil status 2>&1 | head -1)"
echo "Safari $(defaults read /Applications/Safari.app/Contents/Info CFBundleShortVersionString 2>&1)"
sudo safaridriver --enable || echo "(Safari's driver could not be switched on)"
echo "Node.js, taken away: $(node --version 2>&1)"
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
command -v docker || echo "no Docker"
rm -rf ~/.cache/ebpf-tracker ~/Downloads/ebpf-tracker* ~/Downloads/SHA256SUMS*
# A new Mac trusts no terminal more than others.
[ "$way" = curl ] || sudo tccutil reset DeveloperTool
swiftc "$kit/words.swift" -o /tmp/words || exit 1

begin=$(date +%s)
step "B2. Is Node.js there?"
run node --version
step "B3. The installer from nodejs.org, the LTS version"
version=$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c 'import json, sys; print(next(v["version"] for v in json.load(sys.stdin) if v["lts"]))')
curl -fsSL "https://nodejs.org/dist/$version/node-$version.pkg" -o /tmp/node.pkg && sudo installer -pkg /tmp/node.pkg -target / | tail -1
hash -r
run node --version

if [ "$way" = curl ]; then
  step "B5b. The files with curl"
  mkdir ~/ebpf-try && cd ~/ebpf-try || exit 1
  run curl -fsSLO "$files/$name.tar.gz"
  run curl -fsSLO "$files/SHA256SUMS"
else
  mkdir -p ~/Downloads ~/safari
  step "B1. The README in Safari"
  open -a Safari https://github.com/givtaj/ebpf-tracker; sleep 20
  screen safari-readme
  step "B4. The archive with Safari"
  open -a Safari "$files/$name.tar.gz"; sleep 10
  screen safari; press safari Allow 20
  screen safari-allowed
  run ls -l ~/Downloads
  mv ~/Downloads/ebpf-tracker* ~/safari/ 2>/dev/null
  for file in ~/safari/*; do echo "marks on $(basename "$file"): $(marks "$file")"; done
  step "B4. The clicks from the README on, in Chrome"
  window=1 python3 "$kit/browser.py" "$pictures" open=https://github.com/givtaj/ebpf-tracker "click=Install the host CLI" \
    "click=alpha.8 release" scroll=Assets "click=$name.tar.gz" "click=SHA256SUMS" wait=8
  step "B5. The folder"
  cd ~/Downloads || exit 1
  run ls -l
fi
[ -s "$name.tar.gz" ] || { echo "RESULT: the archive did not arrive"; exit 1; }
echo "marks on the archive: $(marks "$name.tar.gz")"

step "B6. Compare the digest"
run shasum -a 256 "$name.tar.gz"
run cat SHA256SUMS
step "B7. Unpack"
run tar -xzf "$name.tar.gz"
run ls
[ "$way" = curl ] || { mkdir ~/double && cp -p "$name.tar.gz" ~/double/; } # for the double click below
cd "$name" || exit 1
run ls -l
echo "marks on the program: $(marks ebpf-tracker)"
step "B8. The version"
if [ "$way" = curl ]; then
  run ./ebpf-tracker --version
else
  in_terminal "./ebpf-tracker --version"
  step "B8 again, with a double click on the program"
  limit 120 open ./ebpf-tracker & opening=$!
  sleep 15; screen double-click
  echo "--- the window, word for word"; limit 60 osascript "$kit/dialog.applescript" CoreServicesUIAgent 2>&1; echo "---"
  step "B9. Done, not Move to Trash"
  press double-click Done 5
  wait "$opening"; echo "(the double click ended with $?)"
  echo "the program is still there: $(ls ebpf-tracker)"
  step "B10. The guide's command"
  run xattr -d com.apple.quarantine ebpf-tracker
  in_terminal "./ebpf-tracker --version"
  limit 60 open ./ebpf-tracker & sleep 10; screen double-click-without-the-mark
fi
step "B11 to B15. The example"
BROWSERS="safari chrome" bash "$kit/look.sh" "$kit" "$pictures"
echo "from B2 to here: $(($(date +%s) - begin)) s"

if [ "$way" = browser ]; then
  step "The other way to unpack: a double click"
  echo "marks on the archive: $(marks ~/double/"$name.tar.gz")"
  open ~/double/"$name.tar.gz"; sleep 12
  run ls -l ~/double
  echo "marks on the program: $(marks ~/double/"$name"/ebpf-tracker)"
  step "What macOS wrote about it"
  limit 150 log show --last 20m --style compact --predicate 'process == "syspolicyd"' 2>/dev/null | grep -i 'ebpf' | cut -c1-300 | tail -12
fi
exit 0
