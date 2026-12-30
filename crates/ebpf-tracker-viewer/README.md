# `ebpf-tracker-viewer`

> Experimental workspace crate. It is `publish = false`, and the UI is a local
> development viewer rather than an authenticated production service.

`ebpf-tracker-viewer` provides a browser dashboard for live normalized streams
and stored replay logs. The Rust binary resolves/materializes the bundled Node
script, launches it, forwards stdio, and opens the announced URL when possible.

## Prefer Replay For Safe UI Work

Replay does not start a new privileged trace:

```bash
cargo viewer --replay crates/ebpf-tracker-viewer/demo-library/session-io-demo.jsonl
cargo viewer --port 43118 --replay datasets/synthetic-jsonl-demo/events.jsonl
```

Replay controls include restart, pause, play, one-record steps in either
direction, speed and a time scrubber. The optional CLI setting
`--interval-ms` spaces records evenly until you choose a speed. Neither
setting changes timestamps. `--focus-comm` filters syscalls to one command
before processing. Use the process menu instead to retain the whole capture.

```bash
cargo viewer --speed 2 --interval-ms 50 --focus-comm node \
  --replay logs/ebpf-tracker-YYYYMMDD-HHMMSS.log
```

The bundled fixtures use the shared JSON contract, including `open_at` for the
JSON event kind (`openat` remains the raw/aggregate spelling).

Repeating a replay command reuses a running viewer when the capture bytes and
the viewer script match. Replacing a file at the same path, or running a
different release or an edited viewer script, opens a new viewer. The original
viewer stays available for comparison.

## Read a capture

From alpha.7 the trace reader replaces the matrix dashboard: the matrix animation, counter tiles, process bars, session journey
map, sponsor and branding card, formatted dataset panel, fast-forward button
and jump-size knob are gone. The header counts
syscalls. Session headers and aggregates set the time bounds but do not add
events. The overview covers the loaded capture throughout replay. The playhead
tracks elapsed time, and stepping or scrubbing selects the latest matching
event at that position. The bounded `/snapshot` response tracks replay progress
for CLI tools. Its recent lists are separate from the full event browser.

- **Programs** counts events by command name. Select a name to focus the lanes
  and event list. A failed exec shows the attempted path under the caller’s
  name. A subsequent search attempt may have succeeded.
- **Files** shows distinct paths and highlights inferred writes. Select the
  arrow to inspect all paths and unmatched writes. **Failed opens** groups by
  process name and directory. Git checks returning ENOENT under `.git` are
  folded as possible probes. Use **Inspect failed file opens** or
  `#failed-file-opens` to see every failure, including probes.
- **Network** lists connect attempts, times and kernel-accepted bytes. Pending
  attempts include EINPROGRESS. The reader pairs writes with the latest known
  open or connect on the same PID and descriptor in capture order. It drops
  stale matches on new connects and execution boundaries. Missing closes,
  duplication and reuse make these inferences uncertain. Equal write sizes
  cannot establish a retry, an HTTP request or delivery.
- **Capture health** opens the recorded aggregates, including missed events,
  path length limits, untracked tasks and unparsed lines. The viewer reports
  skipped input lines separately, with the first one's line number in the
  original file, counting from 1 and including blank lines. Replay prints the
  same count in the terminal and keeps the readable records on either side.
  In a session `.log`, which mixes program output with trace records, the
  reader passes over program output and application JSON, and reads a record
  behind a prefix such as `app-1  | `. It counts only a line that names a
  record type, as in `"type":"syscall"`, but is not a valid record, such as
  a cut-off record. Missing health metrics remain unknown.
- **Timeline** starts with a closer view of the activity when the end of the
  session is quiet. The strip below the lanes shows the full session, with
  the visible range outlined. Switch between **Full session** and **Fit
  activity** without changing the list or replay time. Drag across the lanes
  or use **Select range** to filter events and seek to the start of a range.
  Select a dot to inspect a call. If several calls share a lane and timestamp,
  choose one from the list.
- **Session map** (or `#map`) shows the full loaded capture or the retained
  live window. Select a command, file, address or line to see the calls behind
  it. Select a file group to find a path or narrow a command to one PID.
  Connections between nodes show recorded activity, with write targets inferred
  by PID and file descriptor. The capture has no parent PIDs. Unmatched writes
  stay separate. Use **Writes**, **Failures** or search to narrow the map.
  Expand a call and choose **Inspect event** to see it in the timeline, or
  open the whole selection there. **Timeline** returns to the previous filters
  if you leave the map without opening a selection.
- **Events** supports text search, outcome and syscall filters. Select a row
  or use the up and down arrows. Hover a time for the original UTC timestamp.
  On narrow screens, switch between **Overview**, **Events** and **Inspector**
  below the timeline. Selecting a row opens the inspector.
- **Inspector** links writes to earlier opens or connects when the descriptor
  matches. For equal writes to one address on different connection attempts,
  select either time to inspect the corresponding call. Use **Original JSON**
  to distinguish recorded fields from derived data.
  **Compare with control** opens the successful Axum example beside its failure.
- **Compare** opens a second JSONL file entirely in your browser.
  Compare connect attempts and matched bytes by address alongside capture
  health. The file stays local.

### What a capture cannot show

A matched write is an inference from capture order, PID and descriptor. It
measures the bytes Linux accepted. A connect that returned EINPROGRESS has no
recorded final result, and remote delivery and HTTP causality are not in the
trace. Path length limits include names of exactly the limit length. Folding
Git ENOENT checks as possible probes is a heuristic.

Recording these fields would close the gaps: descriptor lifecycle (close,
duplication and inheritance), connection completion, parent PID, executable
arguments with redaction, exit status, per-call start and duration, read and
accept events, and optional application request IDs. They would allow explicit
process trees, process lifetimes, peer attribution and request correlation.

## Standalone HTML report

From the repository root, run

```bash
node scripts/render-trace-report.js crates/ebpf-tracker-viewer/demo-library/axum-missing-file.jsonl report.html
```

Open `report.html` in a browser with JavaScript enabled. The file embeds the
viewer, font and records, so the timeline, map, comparison and inspector work
offline without a server. An optional third argument sets the initial process
focus. The file includes **all parsed records**, even those outside the focus.
Review it for sensitive data before sharing.

## Live Mode

```bash
cargo viewer
cargo viewer -- cargo run --help
cargo run -p ebpf-tracker-viewer -- --replay logs/ebpf-tracker-YYYYMMDD-HHMMSS.log
```

Without `--replay`, the launcher traces a command through `ebpf-tracker`. With
no command, it defaults to:

```bash
ebpf-tracker demo session-io-demo
```

If `ebpf-tracker` is not on `PATH`, clone-local mode falls back to
`./target/debug/ebpf-tracker`. From alpha.9, the launcher adds
`--log-enable --emit jsonl` as the tracker's first options and keeps all options
that follow `--`. The viewer cannot read raw output, so do not add `--emit raw`.

Live mode therefore inherits the root CLI's privileged-container, host-PID, and
read-write-mount security boundary. Use it only for trusted code on an isolated
development host. Replay mode is the appropriate choice when collector behavior
is not under test.

## Bind And Browser Behavior

The server binds to `127.0.0.1` by default. `--host` selects another address:

```bash
cargo viewer --host 0.0.0.0 --replay logs/ebpf-tracker-YYYYMMDD-HHMMSS.log
```

The viewer answers only requests made to its own address: `localhost`, an IP
address or the name given with `--host`. Under any other name it returns 403,
so open a viewer on another machine by that machine's IP address. A proxy in
front of the viewer has to send such an address as `Host`. In a browser, only
the viewer's own page can control a replay. Behind a proxy that another machine
reaches without HTTPS, the controls work only when the proxy passes on the
`Host` that the browser sent.

Binding beyond loopback exposes an unauthenticated development UI and trace
data. Do so only on a controlled network with external access controls. If the
port is occupied, the viewer tries up to 16 subsequent ports. Browser opening
is attempted on macOS, Linux, and Windows after the server announces its URL.

`--speed` and `--interval-ms` apply only to replay. Replay controls are disabled
for a live stream. The reader retains up to 20,000 recent live records,
dropping 1,000 at a time and labelling the window when earlier records are
omitted. A descriptor association outside the window may be unavailable.
Open a saved capture for full history. Live diagnostics appear only when
the process produces them.

## Assets And Cache

The source asset is
[`assets/live-trace-matrix.js`](./assets/live-trace-matrix.js). Override it with
`EBPF_TRACKER_VIEWER_SCRIPT` for development. If checked-in assets are not
available, the launcher materializes embedded files in this order:

1. `EBPF_TRACKER_CACHE_DIR`
2. `XDG_CACHE_HOME/ebpf-tracker`
3. `~/.cache/ebpf-tracker`
4. the system temp directory

The embedded demo library includes the synthetic [Axum missing-file investigation](../../README.md#try-a-missing-file-investigation), `session-io-demo`,
`postcard-generator-rust`, and `postcard-generator-node`. Clone-local mode also
discovers `.log` files under root `logs/` and `examples/*/logs/`.

## Limits

- The UI is browser-first and has no native TUI.
- The default live target is the bundled demo, not a generic shell.
- Fixtures are curated examples, not compatibility or performance evidence.
- Trace records can expose process names, PIDs, file paths, and command
  metadata; inspect captures before sharing.
- Replay reads the whole file into memory and sends every record to each
  open browser tab, which then holds them all. A file over roughly half a
  gigabyte stops the viewer with an error. No test covers large files.
- The viewer consumes whatever normalized stream it receives and cannot enforce
  upstream probe scope.
