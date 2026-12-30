#!/usr/bin/env bash
# Checks alpha.8's six published files and starts the Apple Silicon program once, offline.
#   gh release download v0.2.0-alpha.8 --repo givtaj/ebpf-tracker --dir FILES
#   CHECKOUT=SOURCE bash files.sh FILES WORK     SOURCE: a clone with the tag. WORK: a folder that does not exist yet.
set -euo pipefail
tag=v0.2.0-alpha.8
files="$(cd "$1" && pwd)"; mkdir "$2"; work="$(cd "$2" && pwd)"; mkdir "$work"/{tag,unpacked,empty,cache,bin}
git -C "$CHECKOUT" archive "$tag" | tar -x -C "$work/tag"

echo "== 1. sizes and digests against GitHub's own"
gh release view "$tag" --repo givtaj/ebpf-tracker --json assets --jq '.assets[] | "\(.name) \(.size) \(.digest)"' | LC_ALL=C sort > "$work/github.txt"
(cd "$files" && for f in *; do echo "$f $(stat -f %z "$f") sha256:$(shasum -a 256 "$f" | cut -c1-64)"; done | LC_ALL=C sort) > "$work/here.txt"
cat "$work/here.txt"; diff "$work/github.txt" "$work/here.txt"; echo "same: $(wc -l < "$work/here.txt" | tr -d ' ') files"
echo "== 2. SHA256SUMS"
(cd "$files" && shasum -a 256 -c SHA256SUMS)
echo "== 3. the tag's own check of the archives"
bash "$work/tag/scripts/verify-release-artifacts.sh" --tag "$tag" --dist "$files"

echo "== 4. the Apple Silicon program as the guide says, from an archive with a browser's mark, in an empty folder with a new cache"
name="ebpf-tracker-$tag-aarch64-apple-darwin"; program="$work/unpacked/$name/ebpf-tracker"
cp "$files/$name.tar.gz" "$work/"; xattr -w com.apple.quarantine "0083;$(printf '%x' "$(date +%s)");Safari;" "$work/$name.tar.gz"
tar -xzf "$work/$name.tar.gz" -C "$work/unpacked"
echo "the program's mark: $(xattr -p com.apple.quarantine "$program")"
# spctl says "rejected" to every plain program, also to a notarized one such as node, so it proves nothing here.
if codesign --verify --test-requirement="=notarized" "$program" 2>/dev/null; then echo "notarized by Apple: yes"; else echo "notarized by Apple: no"; fi
(cd "$work/unpacked/$name" && xattr -d com.apple.quarantine ebpf-tracker) && echo "mark lifted with the guide's command"
file -b "$program"; "$program" --version
echo "macOS $(sw_vers -productVersion), $(uname -m), Node.js $(node --version), $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
printf '#!/bin/sh\necho "$*" >> "%s/opened.txt"\n' "$work" > "$work/bin/open"; chmod +x "$work/bin/open"
cd "$work/empty"
PATH="$work/bin:$PATH" EBPF_TRACKER_CACHE_DIR="$work/cache" "$program" replay --example > "$work/terminal.txt" 2>&1 < /dev/null &
pid=$!
trap 'kill -INT "$pid" 2>/dev/null || :' EXIT
url=""; for _ in $(seq 50); do url="$(grep -o 'http://127.0.0.1:[0-9]*' "$work/terminal.txt" | head -1 || :)"; [[ -n "$url" ]] && break; sleep 0.2; done
[[ -n "$url" ]] || { cat "$work/terminal.txt"; echo "no viewer"; exit 1; }
sleep 2
curl -fsS -m 5 "$url/snapshot" | python3 -I -c 'import json, sys
s = json.load(sys.stdin); print("opens", s["openOutcomes"], "skipped", s["skipped"])
for r in s["recentOpenFailures"]: print("failed:", r["comm"], r["file"], r["return_value"], r["open_outcome"]["label"])'
echo "another name: $(curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: example.com' "$url/snapshot")"
echo "opened: $(cat "$work/opened.txt")"

echo "== 5. the files in the cache against the tag's"
found=0; same=0
while IFS= read -r f; do
  found=$((found + 1)); name="$(basename "$f")"; theirs="$(find "$work/tag/crates/ebpf-tracker-viewer" -type f -name "$name")"
  if [[ -n "$theirs" ]] && cmp -s "$f" "$theirs"; then same=$((same + 1)); else echo "DIFFERENT: $f"; fi
done < <(find "$work/cache" -type f)
echo "$same of $found files are the tag's, byte for byte"

echo "== 6. a SIGINT to the program alone"
kill -INT "$pid"; rc=0; wait "$pid" || rc=$?
sleep 0.5; if curl -s -m 2 -o /dev/null "$url/snapshot"; then echo "the viewer still answers"; else echo "the program ended with $rc, and its viewer is gone"; fi
