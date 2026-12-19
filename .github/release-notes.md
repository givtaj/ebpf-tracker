Alpha.7 replaces the replay viewer's matrix dashboard with a trace reader,
and adds a catalog example and a second capture check in CI.

- **A trace reader.** Replay, live input and offline HTML reports share one
  workspace: a capture overview, health details, a timeline with a time
  brush, event filters and a Linux result inspector. A searchable session map
  lists the processes, files and addresses of a capture. Calls made at the
  same time can be selected one by one, and replay keeps the recorded clock
  through pause, step and seek. The matrix animation, counter tiles, process
  bars, journey map, branding card and fast-forward controls are gone. Replay
  now keeps the recorded time between records, the viewer's `/events` stream
  uses new event names, and the HTML report needs JavaScript.
- **A replay that checks the capture.** The viewer compares the capture's
  SHA-256 before reusing a replay viewer, so a file replaced at the same path
  opens a new one. Replay keeps the readable records and reports how many
  lines it skipped. In a session `.log`, program output and application JSON
  are passed over, and only a line that starts with `{` but is not valid JSON
  counts as skipped.
- **A catalog example.** A disposable Axum service records two bounded
  sessions on native amd64 Linux, one with a successful open and one with an
  open that returns `ENOENT`. Both recordings replay offline and are checked
  against a receipt.
- **A second capture in CI.** The native amd64 job captures the
  Axum/PostgreSQL fixture twice in a row and replays both offline.

The product is spelled "eBPF Tracker"; the `ebpf-tracker` command keeps its
name. The public site is rewritten around the reader.
[Full changelog](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/CHANGELOG.md#v020-alpha7---2026-12-19)

## Try it offline

The host CLI includes a synthetic Axum trace and its viewer. With Node.js
installed, run `ebpf-tracker replay --example` from any directory, including
one without a checkout or Docker. From inside a freshly extracted archive, use
`./ebpf-tracker replay --example`. Open the local URL: `axum-worker` fails to open
`/data/fixture-missing-input.txt` with `ENOENT`, and the open of
`/data/file-open-control.txt` succeeds. Press Ctrl-C to close the viewer.
[First-run walkthrough](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/README.md#try-a-missing-file-investigation)

## Downloads

| Purpose | Host or image | Release asset |
| --- | --- | --- |
| Replay on your host | Linux x86_64 | `ebpf-tracker-v0.2.0-alpha.7-x86_64-unknown-linux-gnu.tar.gz` |
| Replay on your host | Intel macOS | `ebpf-tracker-v0.2.0-alpha.7-x86_64-apple-darwin.tar.gz` |
| Collect inside a Bookworm app image | Native Linux amd64 | `ebpf-tracker-runtime_0.2.0-alpha.7_amd64.deb` |
| Collect inside a Bookworm app image | Native Linux arm64 | `ebpf-tracker-runtime_0.2.0-alpha.7_arm64.deb` |

Verify the chosen asset against the included `SHA256SUMS` before extracting
or installing it. A native host CLI for other architectures can be built from
the tagged source. [Host CLI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/docs/cli.md#install)

## Collect a trace

For a fresh capture, install the matching runtime package in your Bookworm
image and run the agent on an isolated, trusted development or CI host with
privileged Docker and host PID access. The agent starts the API as its
existing non-root user and writes JSONL until the API exits. Replay a saved
capture with `ebpf-tracker replay traces/events.jsonl`. HTTP request
attribution and reads are outside the scope of this capture. [Docker and CI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/docs/in-container.md) · [Live Axum example](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/examples/axum-container/README.md) · [Security policy](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.7/SECURITY.md)
