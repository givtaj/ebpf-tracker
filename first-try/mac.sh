#!/bin/bash
# A first try of alpha.8 on a new Mac with Apple Silicon: the steps of a reader who had only the README.
#   bash mac.sh KIT PICTURES curl|browser
kit=$1 pictures=$2 way=$3
name=ebpf-tracker-v0.2.0-alpha.8-aarch64-apple-darwin
files=https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8
mkdir -p "$pictures"
step() { printf '\n=== %s\n' "$*"; }
run() { echo "\$ $*"; "$@"; local code=$?; [ "$code" = 0 ] || echo "(ended with $code)"; }
limit() { perl -e 'alarm shift; exec @ARGV' "$@"; }
window() { echo "--- the window of $1"; limit 60 osascript "$kit/dialog.applescript" "$@" 2>&1; echo "---"; }
picture() { limit 20 screencapture -x "$pictures/$1.png" || echo "(no picture of the screen)"; }
# Types a line into the Mac's own Terminal and shows what stands there after some seconds.
in_terminal() { limit 30 osascript -e "tell application \"Terminal\" to do script \"$1\"" >/dev/null; sleep "$2"; }
terminal_shows() { echo "--- Terminal shows"; limit 30 osascript -e 'tell application "Terminal" to get contents of selected tab of front window' | grep -v '^$'; echo "---"; }

step "The machine, made as empty as a new one"
echo "macOS $(sw_vers -productVersion), $(uname -m)"
echo "GitHub's own Node.js, taken away: $(node --version)"
while command -v node >/dev/null; do sudo rm -f "$(command -v node)"; hash -r; done
echo "Gatekeeper: $(spctl --status 2>&1)"
command -v docker || echo "no Docker"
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
  open -a Safari "$files/$name.tar.gz"; sleep 15
  picture safari; window Safari Allow; sleep 10
  run ls -l ~/Downloads
  find ~/Downloads -name 'ebpf-tracker*' -maxdepth 1 -exec xattr -l {} \;
  osascript -e 'quit app "Safari"'; mv ~/Downloads/ebpf-tracker* ~/Downloads/SHA256SUMS* ~/safari/ 2>/dev/null
  tar -xzf ~/safari/"$name.tar.gz" -C ~/safari 2>/dev/null || tar -xf ~/safari/"$name.tar" -C ~/safari 2>/dev/null
  echo "marks on the program from Safari: $(xattr ~/safari/"$name"/ebpf-tracker 2>&1 | tr '\n' ' ')"
  step "B4. The same clicks in Chrome"
  window=1 python3 "$kit/browser.py" "$pictures" open=https://github.com/givtaj/ebpf-tracker "click=Install the host CLI" \
    "click=alpha.8 release" scroll=Assets "click=$name.tar.gz" "click=SHA256SUMS" wait=8
  step "B5. The folder"
  cd ~/Downloads || exit 1
  run ls -l
  run xattr -l "$name.tar.gz"
fi
[ -s "$name.tar.gz" ] || { echo "RESULT: the archive did not arrive"; exit 1; }

step "B6. Compare the digest"
run shasum -a 256 "$name.tar.gz"
run cat SHA256SUMS
step "B7. Unpack"
cp "$name.tar.gz" /tmp/ # for the double click below
run tar -xzf "$name.tar.gz"
run ls
cd "$name" || exit 1
run ls -l
echo "marks on the program: $(xattr ebpf-tracker | tr '\n' ' ')"
step "B8. The version"
if [ "$way" = curl ]; then
  run ./ebpf-tracker --version
else
  in_terminal "cd '$PWD'; clear; ./ebpf-tracker --version; echo ended with \$?" 15
  picture refusal; window UserNotificationCenter Allow; window CoreServicesUIAgent
  step "B9. Done, not Move to Trash"
  window CoreServicesUIAgent Done; sleep 4
  terminal_shows
  echo "the program is still there: $(ls ebpf-tracker)"
  step "B10. The guide's command"
  run xattr -d com.apple.quarantine ebpf-tracker
  in_terminal "cd '$PWD'; clear; ./ebpf-tracker --version; echo ended with \$?" 6
  terminal_shows
fi
step "B11 to B15. The example"
bash "$kit/look.sh" "$kit" "$pictures"
pgrep -x Safari >/dev/null && echo "a browser opened by itself, with: $(limit 30 osascript -e 'tell application "Safari" to get URL of every document' 2>&1)" || echo "no browser opened by itself"
echo "from B2 to here: $(($(date +%s) - begin)) s"

if [ "$way" = browser ]; then
  step "The other way to unpack: a double click"
  mkdir ~/double && mv "/tmp/$name.tar.gz" ~/double/ ; echo "marks on the archive: $(xattr ~/double/"$name.tar.gz" | tr '\n' ' ')"
  open ~/double/"$name.tar.gz"; sleep 10
  run ls -l ~/double
  echo "marks on the program: $(xattr ~/double/"$name"/ebpf-tracker 2>&1 | tr '\n' ' ')"
  step "What macOS wrote about it"
  log show --last 15m --style compact --predicate 'process == "syspolicyd"' 2>/dev/null | grep -i 'ebpf' | cut -c1-260 | tail -12
fi
exit 0
