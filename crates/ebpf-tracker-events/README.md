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
write pid=<pid> return_value=<signed-result> fd=<fd> comm=<15 bytes>
connect pid=<pid> return_value=<signed-result> fd=<fd> family=<family> len=<length> addr=<number>,<number>,... comm=<15 bytes>
```

Numbers come first. The process name is padded with spaces to the kernel's 15
bytes and read by length, so it can hold spaces and `=`. The path comes last
and runs to the end of the message, newlines included. Text chosen by the
traced program can therefore neither move, add nor overwrite a field. Each
kind accepts exactly the fields shown: a missing, repeated or foreign field
rejects the message, and the agent counts it as an unparsed line.

Every kind is printed when the syscall returns. `openat` covers `open`,
`openat`, `openat2` and `creat`. After a successful exec, `comm` is the new
program's name and `file` is the path that was executed; a failed exec keeps
the caller's name. A name that is not valid UTF-8 is decoded lossily, with
U+FFFD for each byte that cannot be decoded, and `AgentEvent::raw_file` keeps
the original bytes of the path. The padding of a process name is dropped,
together with any trailing spaces of its own.

`write` covers every call that hands bytes to a descriptor: `write`,
`pwrite64`, `writev`, `pwritev`, `pwritev2`, `sendto` and `sendmsg`. Its
`bytes` is the result when that is positive and `0` otherwise, so it is what
the kernel took and not what the program offered. For `write` and `connect`
the errno is derived from the result.

A `connect` line holds the socket address as numbers and no text of the
program's. `len` is the address length the program passed and `addr` the
bytes at the address as numbers in the machine's byte order. Most families
have four: bytes 0 to 23 in three numbers, then the IPv6 scope. A Unix socket
has seventeen, which hold the bytes that the length covers, up to the 110 of
a `sockaddr_un`: the first eight bytes, thirteen runs of eight bytes counted
back from the end of the address, and three short reads for an address of
fewer than eight bytes. A number whose bytes the address does not have is
`0`. The probe reads no byte after the address, because a read that runs into
memory that is not mapped fails as a whole and would lose the end of the
name. `socket_address` renders the numbers as `127.0.0.1:5432`,
`[2001:db8::1]:443`, `unix:/run/app.sock`, `unix:@name` for a name in the
abstract namespace, or `family:<number>` for a family it does not decode. A
Unix socket name is therefore exact up to the kernel's 108 bytes, whatever
string limit the collector has.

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

Agent `write` and `connect` records describe a completed call too. Both carry
`fd`, `return_value` and `errno`. A `write` has the `bytes` that the kernel
took, and a `connect` has the `address` it was given:

```json
{"type":"syscall","timestamp_unix_ms":123,"kind":"connect","comm":"api","pid":723,"fd":9,"return_value":-115,"errno":115,"address":"127.0.0.1:5432"}
{"type":"syscall","timestamp_unix_ms":124,"kind":"write","comm":"api","pid":723,"bytes":231,"fd":9,"return_value":231,"errno":0}
```

Run mode and older captures have neither a result nor an `address`. Their
`write` records hold the size the program asked for and no `fd`.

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
- `parse_agent_event`, `AgentEvent`, `AGENT_COMM_WIDTH`, and `socket_address`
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
