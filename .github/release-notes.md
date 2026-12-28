Alpha.8 adds a native download for Apple Silicon Macs. **Update if you open
traces in the viewer:** it answers only requests made to its own address.
**Check your scripts:** the tracker's own failures end with 125 in place of 1,
an unknown option before the command is an error, the output of the image build
is no longer in the session log, and the viewer returns 403 when a script asks
for it by another name.

- **125 when the tracker fails.** `ebpf-tracker` used to end with 1 for the
  errors it reports itself, and with 2 or bpftrace's own status for errors in
  the container, so a script could not tell a failed tracer from a failed
  command. It now ends with 125, as `docker run`, `env` and `timeout` do. A
  script that checks for 1 has to change. Your command's own exit status still
  passes through.
  [All exit statuses, with the exceptions](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/docs/cli.md#exit-status)
- **An unknown option before the command is an error.** The message names the
  option, and the status is 125. Before, the option was taken for the command.
  If your command's own name starts with a dash, put `--` before it.
- **The image build is no longer in the session log.** Its output goes to
  `stderr` only, and a failed build writes no session log. A script that reads
  the build's output from the log has to read `stderr`.
- **The viewer answers only at its own address.** That is `localhost`, an IP
  address or, with `cargo viewer`, the name given with `--host`. Under any
  other name it returns 403, so open a viewer on another machine by that
  machine's IP address. A proxy in front of the viewer has to send such an
  address as `Host`. In a browser, only the viewer's own page can control a
  replay.
  [Bind and browser behavior](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/crates/ebpf-tracker-viewer/README.md#bind-and-browser-behavior)
- **A download for Apple Silicon.** On such a Mac the CLI no longer needs
  Rosetta or a build from source.
- **Stopping the CLI stops its viewer.** A SIGINT or SIGTERM sent to
  `ebpf-tracker` alone used to leave the viewer of `replay` or `--dashboard`
  running. It now reaches the viewer too.
- **Session `.log` replay.** It no longer counts program output that starts
  with `{` as a skipped line, and it reads records behind a prefix such as
  `app-1  | `.

The viewer's unused `forward` and `set_step_size` controls and the `branding`
field of `/snapshot` are gone. The code of the in-container agent has not
changed since alpha.7.
[Full changelog](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/CHANGELOG.md#v020-alpha8---2026-12-28)

## Try it offline

The host CLI includes a synthetic Axum trace and its viewer. With Node.js
installed, run `ebpf-tracker replay --example` from any directory, including
one without a checkout or Docker. From inside a freshly extracted archive, use
`./ebpf-tracker replay --example`. Open the local URL: `axum-worker` fails to open
`/data/fixture-missing-input.txt` with `ENOENT`, and the open of
`/data/file-open-control.txt` succeeds. Press Ctrl-C to close the viewer.
[First-run walkthrough](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/README.md#try-a-missing-file-investigation)

## Downloads

| Purpose | Host or image | Release asset |
| --- | --- | --- |
| Replay on your host | Linux x86_64 | `ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu.tar.gz` |
| Replay on your host | Intel macOS | `ebpf-tracker-v0.2.0-alpha.8-x86_64-apple-darwin.tar.gz` |
| Replay on your host | Apple Silicon macOS | `ebpf-tracker-v0.2.0-alpha.8-aarch64-apple-darwin.tar.gz` |
| Collect inside a Bookworm app image | Native Linux amd64 | `ebpf-tracker-runtime_0.2.0-alpha.8_amd64.deb` |
| Collect inside a Bookworm app image | Native Linux arm64 | `ebpf-tracker-runtime_0.2.0-alpha.8_arm64.deb` |

Verify the chosen asset against the release's `SHA256SUMS` file before
extracting or installing it. If a browser downloaded the archive on a Mac,
macOS refuses to start the program. After the digest matches, run
`xattr -d com.apple.quarantine ebpf-tracker` in the extracted directory.
A native host CLI for other architectures can be built from the tagged source.
[Host CLI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/docs/cli.md#install)

## Collect a trace

For a fresh capture, install the matching runtime package in your Bookworm
image and run the agent on an isolated, trusted development or CI host with
privileged Docker and host PID access. The agent starts the API as its
existing non-root user and writes JSONL until the API exits. Replay a saved
capture with `ebpf-tracker replay traces/events.jsonl`. HTTP request
attribution and reads are outside the scope of this capture. [Docker and CI installation](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/docs/in-container.md) · [Live Axum example](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/examples/axum-container/README.md) · [Security policy](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.8/SECURITY.md)
