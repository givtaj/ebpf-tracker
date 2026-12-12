# `ebpf-tracker-events`

> Experimental workspace crate. It is `publish = false`, and its API/schema may
> change before a stable release.

`ebpf-tracker-events` owns the normalized event contract shared by the root CLI,
viewer, dataset, perf, attach, and OTel paths. It is a library, not a standalone
binary.

## Input Parsing

`parse_event_line` recognizes the line-oriented collector format:

```text
execve comm=<name> pid=<pid>
openat comm=<name> pid=<pid> file=<path>
openat comm=<name> pid=<pid> return_value=<signed-result> errno=<error-number> file=<path>
write comm=<name> pid=<pid> bytes=<count>
connect comm=<name> pid=<pid> fd=<fd>
```

`parse_aggregate_line` recognizes bpftrace aggregates such as:

```text
@openat: 42
@writes: 5268
```

Everything else is `ParsedLine::Text` and is ignored by JSONL stream helpers.
Parsing is deliberately small and best-effort; this is not a lossless parser
for arbitrary bpftrace or perf output.

The in-container agent emits the second `openat` form once the syscall returns.
It copies the filename at entry and pairs the result by thread ID, so concurrent
Tokio workers do not overwrite each other's pending paths. A successful open has
`return_value >= 0` (the returned file descriptor, including zero) and `errno=0`.
A failed open has a negative Linux result and its positive error number, for
example `return_value=-2 errno=2` for `ENOENT`. Partial, malformed, duplicate, or
inconsistent result fields are rejected. In this line format the other event
kinds remain entry-only.

### Agent Events

From the release after alpha.5, the in-container agent no longer prints the
lines above. It runs bpftrace with `-f json`, reads every message as bytes and
passes the text of each printf message to `parse_agent_event`:

```text
execve pid=<pid> return_value=<signed-result> errno=<error-number> comm=<15 bytes> file=<path>
openat pid=<pid> return_value=<signed-result> errno=<error-number> comm=<15 bytes> file=<path>
write pid=<pid> bytes=<count> comm=<15 bytes>
connect pid=<pid> fd=<fd> comm=<15 bytes>
```

Numbers come first. The process name is padded with spaces to the kernel's 15
bytes and read by length, so it can hold spaces and `=`. The path comes last
and runs to the end of the message, newlines included. Text chosen by the
traced program can therefore neither move, add nor overwrite a field. Each
kind accepts exactly the fields shown: a missing, repeated or foreign field
rejects the message, and the agent counts it as an unparsed line.

Both event kinds with a result are printed when the syscall returns. `openat`
covers `open`, `openat`, `openat2` and `creat`. After a successful exec,
`comm` is the new program's name and `file` is the path that was executed; a
failed exec keeps the caller's name. A name that is not valid UTF-8 is decoded
lossily, with U+FFFD for each byte that cannot be decoded, and
`AgentEvent::raw_file` keeps the original bytes of the path. The padding of a
process name is dropped, together with any trailing spaces of its own.

## JSONL Contract

`StreamRecord` is a tagged enum using the `type` field:

- `session`
- `syscall`
- `aggregate`

The critical naming distinction is:

| Layer | Open syscall spelling |
| --- | --- |
| Raw collector line | `openat` |
| Rust variant | `EventKind::OpenAt` |
| `EventKind::as_str()` | `openat` |
| Serde JSON `kind` | `open_at` |
| Aggregate metric | `openat` |

Serde applies `snake_case` to the Rust enum variant, so JSON consumers must
expect the JSON value `"kind":"open_at"` and preserve its underscore.

Example syscall record:

```json
{
  "type": "syscall",
  "timestamp_unix_ms": 123,
  "kind": "open_at",
  "comm": "session-io-demo",
  "pid": 723,
  "file": "input/message.txt"
}
```

Example session record:

```json
{
  "type": "session",
  "timestamp_unix_ms": 789,
  "demo_name": "postcard-generator-rust",
  "product_name": "ebpf-tracker"
}
```

A session can also carry optional `product_tagline`, `sponsor_name`,
`sponsor_message`, and `sponsor_url` fields.

Since alpha.4, completed agent `open_at` records also carry optional
`return_value` and `errno` fields:

```json
{"type":"syscall","timestamp_unix_ms":123,"kind":"open_at","comm":"api","pid":723,"file":"/data/missing.txt","return_value":-2,"errno":2}
```

Old captures and entry-only collectors omit both fields. Their outcome is
**unknown**, not successful. The fields survive JSON serialization and session
aggregation. This is an operating-system file-open result; it does not establish
an HTTP response, request attribution, file contents, or later read success.
Other syscall events still describe attempts, and timestamps still represent
collector parser receipt rather than kernel entry/exit times.

From the release after alpha.5, agent `execve` records describe a completed
exec and carry `file`, `return_value` and `errno` as well:

```json
{"type":"syscall","timestamp_unix_ms":123,"kind":"execve","comm":"cat","pid":724,"file":"/bin/cat","return_value":0,"errno":0}
```

Each agent capture then ends with eight `aggregate` records whose metrics are
`execve`, `openat`, `writes`, `connects`, `lost_events`, `untracked_tasks`,
`unparsed_lines` and `truncated_paths`, in that order. The first four are the
events that the probes counted in the kernel, and `lost_events` is how many of
those have no record. A capture without this block ended before the collector
could report. See
[Check that a capture is complete](../../docs/in-container.md#check-that-a-capture-is-complete).

```json
{"type":"aggregate","timestamp_unix_ms":456,"metric":"lost_events","value":0}
```

## Session Aggregation

`build_session_trace` converts a `StreamRecord` slice into a replay/dashboard
summary:

- records are grouped by `(pid, comm)`;
- process traces are sorted by start time, then PID;
- write-byte totals use saturating arithmetic;
- session bounds come from the minimum and maximum record timestamps; and
- aggregate records preserve input order.

`SessionTrace` contains top-level counts, per-process summaries, and aggregate
metrics. Each `ProcessTrace` retains its syscall event list so consumers can
rebuild a timeline.

## Public API

The primary exported types and functions are:

- `EventKind`, `ParsedEvent`, and `ParsedLine`
- `StreamRecord`, `SessionTrace`, `ProcessTrace`, and `SyscallEvent`
- `AggregateMetric`
- `parse_event_line`, `parse_aggregate_line`, and `parse_trace_line`
- `parse_agent_event`, `AgentEvent`, and `AGENT_COMM_WIDTH`
- `stream_record_for_line`, `stream_record_for_line_at`, and
  `ParsedEvent::into_record`
- `build_session_trace`

Example:

```rust
use ebpf_tracker_events::{stream_record_for_line, StreamRecord};

if let Some(record) = stream_record_for_line("write comm=demo pid=7 bytes=64") {
    assert!(matches!(record, StreamRecord::Syscall { .. }));
}
```

## Limits And Trust

- In the line format, header fields are whitespace-delimited `key=value` pairs
  and are not shell-quoted or escaped. A final `file=` field keeps its
  remaining line, including spaces, so path text cannot overwrite an outcome.
  Embedded newlines and collector string truncation still prevent lossless
  arbitrary path capture. The agent format has no newline limit, but the
  collector still cuts long paths and the agent counts those it sees.
- Unknown/malformed lines are ignored instead of producing structured errors.
- Grouping uses PID plus command name; PID reuse remains possible within a long
  session.
- The schema carries process names, PIDs, paths, file descriptors, and byte
  counts. Treat stored or exported records as potentially sensitive.
- Workload isolation is a collector/orchestration concern, not something this
  parsing crate can enforce. It will normalize any supported line it receives.
