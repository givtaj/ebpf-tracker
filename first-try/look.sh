#!/bin/bash
# The README's example, from the command to Ctrl-C. Run it in the unpacked folder, or with PROGRAM=ebpf-tracker elsewhere.
#   BROWSERS="chrome firefox safari" bash look.sh KIT PICTURES
kit=$1 pictures=$2 program=${PROGRAM:-./ebpf-tracker} work=$(mktemp -d)
echo "\$ $program replay --example"
python3 "$kit/terminal.py" "$work/screen" "$work/stop" "$program" replay --example >"$work/end" &
terminal=$!
address=
for _ in $(seq 1 100); do
  address=$(grep -aoE 'https?://[^[:space:]]+' "$work/screen" 2>/dev/null | head -1)
  [ -n "$address" ] && break
  kill -0 "$terminal" 2>/dev/null || break
  sleep 0.2
done
sleep 1
echo "--- the terminal shows"
cat "$work/screen"
echo "---"
if [ -z "$address" ]; then
  touch "$work/stop"; wait "$terminal"; cat "$work/end"
  echo "RESULT: no address, so no page"
  exit 1
fi
[ -z "$DISPLAY" ] || echo "opened by itself: $(sleep 5; pgrep -af "$address" | grep -v pgrep | cut -c1-120 | head -2)"
if declare -F screen >/dev/null; then # on a Mac: the page that opened by itself, with clicks on its words
  sleep 12; screen by-itself
  press by-itself "Inspect failed file opens" 3; screen by-itself-inspect
  press by-itself-inspect "Compare with control" 3; screen by-itself-compare
fi
page=0
for browser in ${BROWSERS:-chrome}; do
  echo "--- in $browser"
  if BROWSER=$browser python3 "$kit/browser.py" "$pictures/$browser" "open=$address" text "click=Inspect failed file opens" "see=axum-worker" \
    "see=/data/fixture-missing-input.txt" "see=-2" "see=ENOENT" text "click=Compare with control" \
    "see=/data/file-open-control.txt" text; then
    echo "RESULT in $browser: the page showed what the README promises"
  else
    echo "RESULT in $browser: something the README promises was not there"; page=1
  fi
done
touch "$work/stop"; wait "$terminal"
echo '$ Ctrl-C'; cat "$work/end"
curl -s -m 3 -o /dev/null "$address" && echo "the page still answers" || echo "the page no longer answers"
exit "$page"
