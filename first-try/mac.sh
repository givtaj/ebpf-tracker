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
  echo "--- words on the screen, $1"; limit 120 swift "$kit/words.swift" "$pictures/$1.png" 2>&1; echo "---"
}
window() { echo "--- the window of $1"; limit 60 osascript "$kit/dialog.applescript" "$@" 2>&1; echo "---"; }
# Runs a line in the Mac's own Terminal, as a person does. What it prints goes to a file too.
in_terminal() {
  rm -f /tmp/line.out
  printf '#!/bin/zsh\ncd "%s"\n{ %s; echo "ended with $?"; } >/tmp/line.out 2>&1\n' "$PWD" "$1" >/tmp/line.command
  chmod +x /tmp/line.command
  echo "in Terminal: $1"
  open -a Terminal /tmp/line.command
}
terminal_shows() { echo "--- it printed"; cat /tmp/line.out 2>&1; echo "---"; }
ended() { grep -qs '^ended with' /tmp/line.out; }

step "The machine, made as empty as a new one"
echo "macOS $(sw_vers -productVersion), $(uname -m)"
echo "Node.js, taken away: $(node --version 2>&1)"
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
rm -rf ~/.cache/ebpf-tracker ~/Downloads/ebpf-tracker* ~/Downloads/SHA256SUMS*
command -v docker || echo "no Docker"
echo "Gatekeeper: $(spctl --status 2>&1)"
if [ "$way" = browser ]; then
  # A new Mac checks downloaded programs and trusts no terminal more than others.
  spctl --status 2>&1 | grep -q enabled || { sudo spctl --global-enable; echo "switched on, as on a new Mac: $(spctl --status 2>&1)"; }
  sudo tccutil reset DeveloperTool || echo "(the list of developer tools could not be emptied)"
fi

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
  step "B4. The archive with Safari"
  open -a Safari "$files/$name.tar.gz"; sleep 20
  screen safari
  window Safari Allow; sleep 10
  run ls -l ~/Downloads
  mv ~/Downloads/ebpf-tracker* ~/safari/ 2>/dev/null
  for file in ~/safari/*; do echo "marks on $(basename "$file"): $(marks "$file")"; done
  [ -d ~/safari/"$name" ] || tar -xf ~/safari/"$name".tar* -C ~/safari
  echo "marks on the program from Safari: $(marks ~/safari/"$name"/ebpf-tracker)"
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
  sleep 12; window UserNotificationCenter Allow # Terminal asks once for the folder Downloads
  for _ in 1 2 3 4 5 6; do ended && break; sleep 5; done
  screen refusal
  terminal_shows
  window CoreServicesUIAgent
  step "B9. Done, not Move to Trash"
  window CoreServicesUIAgent Done; sleep 4
  terminal_shows
  if ! ended; then
    echo "(no answer yet: the window is closed another way)"; killall CoreServicesUIAgent; sleep 4; terminal_shows
  fi
  if grep -qs '^ebpf-tracker 0' /tmp/line.out; then
    step "It started. The same with a double click on the program"
    open ./ebpf-tracker; sleep 15; screen double-click; window CoreServicesUIAgent Done
  fi
  echo "the program is still there: $(ls ebpf-tracker)"
  step "B10. The guide's command"
  run xattr -d com.apple.quarantine ebpf-tracker
  in_terminal "./ebpf-tracker --version"; sleep 8
  terminal_shows
fi
step "B11 to B15. The example"
BROWSERS="safari chrome" bash "$kit/look.sh" "$kit" "$pictures"
if pgrep -x Safari >/dev/null; then # nobody here opened the example's page in Safari
  echo "Safari shows: $(limit 30 osascript -e 'tell application "Safari" to get URL of every document' 2>&1)"; screen safari-after
else
  echo "Safari is not open"
fi
echo "from B2 to here: $(($(date +%s) - begin)) s"

if [ "$way" = browser ]; then
  step "The other way to unpack: a double click"
  echo "marks on the archive: $(marks ~/double/"$name.tar.gz")"
  open ~/double/"$name.tar.gz"; sleep 12
  run ls -l ~/double
  echo "marks on the program: $(marks ~/double/"$name"/ebpf-tracker)"
  step "What macOS wrote about it"
  log show --last 25m --style compact --predicate 'process == "syspolicyd"' 2>/dev/null | grep -i 'ebpf' | cut -c1-300 | tail -12
fi
exit 0
