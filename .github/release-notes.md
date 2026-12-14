Alpha.6 makes an in-container capture say what it missed and fixes what the
alpha.5 agent misread or changed about the application it starts.

- **Captures state their gaps.** Every capture closes with eight totals,
  among them `lost_events`, `untracked_tasks` and `truncated_paths`, and the
  agent warns on stderr when events were lost or children went untraced.
- **More of each call is recorded.** Opens made with `open`, `openat2` and
  `creat` are traced as well as `openat`. An `execve` record names the new
  program with its result. A `write` record covers every syscall that hands
  bytes to a descriptor, socket sends included, and holds what the kernel
  took. A `connect` record holds the address, such as `127.0.0.1:5432`.
- **Names can no longer stop or forge a capture.** A name that is not valid
  UTF-8 no longer stops the traced application, and a newline in a path can
  no longer split or add a record.
- **The application runs as its container would run it.** It keeps its
  supplementary groups and its own `HOME`, receives every signal other than
  a stop request, can open `/dev/stdout` and `/dev/stderr` by name, is the
  job in front of a terminal, and keeps its container's resource limits.
- **More collectors and kernels.** The agent runs with bpftrace 0.23 and 0.25
  as well as Bookworm's 0.17, and its probe compiles on kernels without BTF,
  such as Raspberry Pi OS's. `--output-dir` writes a new capture per run.

Captures from alpha.5 and earlier have the defects listed in the
[capture guide](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/docs/in-container.md#known-defects-in-the-published-alpha5-package).
[Full changelog](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/CHANGELOG.md#v020-alpha6---2026-12-14)

## Try it offline

The host CLI includes a synthetic Axum trace and its viewer. With Node.js
installed, run `ebpf-tracker replay --example` from any directory, including
one without a checkout or Docker. From inside a freshly extracted archive, use
`./ebpf-tracker replay --example`. Open the local URL and select **Inspect
failed file opens**: `axum-worker` fails to open
`/data/fixture-missing-input.txt` with `ENOENT`, and the open of
`/data/file-open-control.txt` succeeds. Press Ctrl-C to close the viewer.
[First-run walkthrough](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/README.md#try-a-missing-file-investigation)

## Downloads

| Purpose | Host or image | Release asset |
| --- | --- | --- |
| Replay on your host | Linux x86_64 | `ebpf-tracker-v0.2.0-alpha.6-x86_64-unknown-linux-gnu.tar.gz` |
| Replay on your host | Intel macOS | `ebpf-tracker-v0.2.0-alpha.6-x86_64-apple-darwin.tar.gz` |
| Collect inside a Bookworm app image | Native Linux amd64 | `ebpf-tracker-runtime_0.2.0-alpha.6_amd64.deb` |
| Collect inside a Bookworm app image | Native Linux arm64 | `ebpf-tracker-runtime_0.2.0-alpha.6_arm64.deb` |

Verify the chosen asset against the included `SHA256SUMS` before extracting
or installing it. A native host CLI for other architectures can be built from
the tagged source. [Host CLI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/docs/cli.md#install)

## Collect a trace

For a fresh capture, install the matching runtime package in your Bookworm
image and run the agent on an isolated, trusted development or CI host with
privileged Docker and host PID access. The agent starts the API as its
existing non-root user and writes JSONL until the API exits. Replay a saved
capture with `ebpf-tracker replay traces/events.jsonl`. HTTP request
attribution and reads are outside the scope of this capture. [Docker and CI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/docs/in-container.md) · [Live Axum example](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/examples/axum-container/README.md) · [Security policy](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/SECURITY.md)
