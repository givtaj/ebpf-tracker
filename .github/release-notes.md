Alpha.5 adds an offline first run for ebpf-tracker. The host CLI includes a
synthetic Axum trace and its viewer. With Node.js installed, run the following
command from any directory, including one without a checkout or Docker.

```sh
ebpf-tracker replay --example
```

From inside a freshly extracted archive, use `./ebpf-tracker replay --example`.
Open the local URL and select **Inspect failed file opens**. The example shows
`axum-worker` failing to open `/data/fixture-missing-input.txt` with kernel
return value `-2` and errno `2` (`ENOENT`). The open of
`/data/file-open-control.txt` succeeds. Press Ctrl-C to close the viewer.
[First-run walkthrough](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.5/README.md#try-a-missing-file-investigation)

## Downloads

| Purpose | Host or image | Release asset |
| --- | --- | --- |
| Replay on your host | Linux x86_64 | `ebpf-tracker-v0.2.0-alpha.5-x86_64-unknown-linux-gnu.tar.gz` |
| Replay on your host | Intel macOS | `ebpf-tracker-v0.2.0-alpha.5-x86_64-apple-darwin.tar.gz` |
| Collect inside a Bookworm app image | Native Linux amd64 | `ebpf-tracker-runtime_0.2.0-alpha.5_amd64.deb` |
| Collect inside a Bookworm app image | Native Linux arm64 | `ebpf-tracker-runtime_0.2.0-alpha.5_arm64.deb` |

Verify the chosen asset against the included `SHA256SUMS` before extracting
or installing it. A native host CLI for other architectures can be built from
the tagged source. [Host CLI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.5/docs/cli.md#install)

## Collect a trace

For a fresh capture, install the matching runtime package in your Bookworm
image and run the agent on an isolated, trusted development or CI host with
privileged Docker and host PID access. The agent starts the API as its
existing non-root user and writes JSONL until the API exits. Replay a saved
capture with `ebpf-tracker replay traces/events.jsonl`. File-open results
cover the process tree for the session. HTTP request attribution is outside
the scope of this capture. [Docker and CI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.5/docs/in-container.md) · [Live Axum example](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.5/examples/axum-container/README.md) · [Security policy](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.5/SECURITY.md)
