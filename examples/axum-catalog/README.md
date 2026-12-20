# Compare two file opens in a disposable Axum API

Record a successful read in one session, then repeat it and request a missing
file in a second session. This example runs a small Rust catalog service with
two synthetic file paths. Run all commands from the repository root.

## Try replay offline

With Node.js installed, open the repository's bundled sample first.

```sh
node crates/ebpf-tracker-viewer/assets/live-trace-matrix.js \
  --replay crates/ebpf-tracker-viewer/demo-library/axum-missing-file.jsonl
```

Open the loopback URL printed in the terminal. Select **Inspect failed file
opens** to see `axum-worker` and `/data/fixture-missing-input.txt` returning
`-2` (`ENOENT`). In **Events**, select **Successful** to see the successful
control. This sample uses the
[bundled Axum fixture](../../README.md#try-a-missing-file-investigation).
The catalog below uses its own paths. Press Ctrl-C to close each viewer.

## Collect two sessions on native Linux x86_64

Use an isolated, trusted development host dedicated to this example. The
collector requires a **privileged container with the host PID namespace**.
It has broad access to the host. Review the [trust boundary](../../SECURITY.md)
and [kernel requirements](../../docs/in-container.md) before running it.
Keep sensitive workloads and credentials off the host.

Use Python 3.9+, a local rootful Docker Engine on `/var/run/docker.sock`,
Buildx with the default BuildKit builder and working kernel eBPF and tracefs.
The [Dockerfile](./Dockerfile) downloads the checksum-pinned
[alpha.7 amd64 runtime](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.7).
It pins the `ebpf-tracker-runtime` package at `0.2.0~alpha.7` and moves to a
newer release only after that release passes a native Linux run.
The build needs access to GitHub release assets, Docker Hub, crates.io and
the [Debian snapshot](./debian.sources). For a cold trial start with an
already clean host and record the initial cache state.

Choose a new directory outside the checkout. Its parent must exist.

```sh
OUT="$HOME/axum-catalog-$(date -u +%Y%m%dT%H%M%SZ)-$$"
python3 examples/axum-catalog/capture.py "$OUT"
```

The runner builds once with `--pull --no-cache` and starts two containers
in sequence from the same image ID. Each runs the agent as root and the app
as the unprivileged `catalog` user. The runner sends requests over a random
loopback port, stops the app, copies its JSONL and removes its own container.
Only the containers are disposable. The built image, whose ID is in
`$OUT/image-id`, stays on the host, and the pulled base images and build
layers stay in Docker's build cache. Remove them after the run. The second
command removes only dangling build cache. To also remove the cached base
images, add `--all`: that removes all unused build cache, other projects'
included.

```sh
docker image rm "$(cat "$OUT/image-id")"
docker builder prune
```
The build has a 30-minute limit. Each session allows 40 seconds for readiness,
75 seconds for the app and 20 seconds for Docker shutdown.

| Session | HTTP checks | Required opens by `catalog-worker` |
| --- | --- | --- |
| `control` | `/health` and `/control` return 200 | `/data/catalog/control.txt` returns a nonnegative descriptor with errno 0 |
| `missing` | Same two checks, then `/missing` returns 404 | Same control plus `/data/catalog/missing.txt` returning −2 with errno 2 |

Both containers must exit 0. The runner checks that the first recording
survives the second session intact. It keeps `build.log`, `image-id`,
`receipt.json` and per-session logs and recordings under `$OUT`. Preserve
failure diagnostics and choose a fresh directory for a retry.

## Inspect both recordings offline

On the viewing machine, keep `receipt.json` and each session's `events.jsonl`
under the same directory structure and set `OUT` to that directory. Use
Ctrl-C between viewers.

```sh
node crates/ebpf-tracker-viewer/assets/live-trace-matrix.js --replay "$OUT/control/events.jsonl"
node crates/ebpf-tracker-viewer/assets/live-trace-matrix.js --replay "$OUT/missing/events.jsonl"
python3 examples/axum-catalog/capture.py --verify-only "$OUT"
```

Compare the paths, worker PID and results in the viewer with `receipt.json`.
**Events** lists the whole capture, and **Failed** and **Successful** filter
every syscall by its outcome. The final command verifies the two SHA-256 digests and
the recorded outcomes offline. A cold trial passes when an independent
operator observes both expected results from a clean start and verification
succeeds. The HTTP responses come from the toy's known handlers. The trace
records file opens across the process lifetime without assigning request IDs.
