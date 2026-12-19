use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Execve,
    OpenAt,
    Write,
    Connect,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Execve => "execve",
            EventKind::OpenAt => "openat",
            EventKind::Write => "write",
            EventKind::Connect => "connect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEvent {
    pub kind: EventKind,
    pub comm: String,
    pub pid: u32,
    pub file: Option<String>,
    pub bytes: Option<u64>,
    pub fd: Option<i32>,
    pub return_value: Option<i64>,
    pub errno: Option<u32>,
    /// Where a `connect` went: `127.0.0.1:5432`, `[::1]:5432`,
    /// `unix:/run/app.sock`, `unix:@name` for the abstract namespace, or
    /// `family:<n>` for an address family the agent does not decode. See
    /// [`socket_address`].
    pub address: Option<String>,
}

impl ParsedEvent {
    pub fn into_record(self, timestamp_unix_ms: u64) -> StreamRecord {
        StreamRecord::Syscall {
            timestamp_unix_ms,
            kind: self.kind,
            comm: self.comm,
            pid: self.pid,
            file: self.file,
            bytes: self.bytes,
            fd: self.fd,
            return_value: self.return_value,
            errno: self.errno,
            address: self.address,
        }
    }
}

/// One event line from the in-container agent's probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEvent<'a> {
    pub event: ParsedEvent,
    /// The pathname exactly as the collector delivered it. `event.file` holds
    /// the same bytes decoded lossily, so an undecodable name is still recorded.
    pub raw_file: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLine {
    Event(ParsedEvent),
    Aggregate { name: String, value: u64 },
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamRecord {
    Session {
        timestamp_unix_ms: u64,
        demo_name: String,
        product_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        product_tagline: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sponsor_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sponsor_message: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sponsor_url: Option<String>,
    },
    Syscall {
        timestamp_unix_ms: u64,
        kind: EventKind,
        comm: String,
        pid: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fd: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        return_value: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        errno: Option<u32>,
        /// The peer of a `connect`, when the collector reports it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<String>,
    },
    Aggregate {
        timestamp_unix_ms: u64,
        metric: String,
        value: u64,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTrace {
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub total_records: usize,
    pub syscall_records: usize,
    pub aggregate_records: usize,
    pub processes: Vec<ProcessTrace>,
    pub aggregates: Vec<AggregateMetric>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTrace {
    pub comm: String,
    pub pid: u32,
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub syscall_count: usize,
    pub writes: usize,
    pub opens: usize,
    pub connects: usize,
    pub execs: usize,
    pub bytes_written: u64,
    pub events: Vec<SyscallEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub timestamp_unix_ms: u64,
    pub kind: EventKind,
    pub file: Option<String>,
    pub bytes: Option<u64>,
    pub fd: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_value: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateMetric {
    pub timestamp_unix_ms: u64,
    pub metric: String,
    pub value: u64,
}

#[derive(Debug)]
struct ProcessAccumulator {
    comm: String,
    pid: u32,
    started_unix_ms: u64,
    finished_unix_ms: u64,
    writes: usize,
    opens: usize,
    connects: usize,
    execs: usize,
    bytes_written: u64,
    events: Vec<SyscallEvent>,
}

pub fn parse_trace_line(line: &str) -> ParsedLine {
    if let Some((name, value)) = parse_aggregate_line(line) {
        return ParsedLine::Aggregate { name, value };
    }

    if let Some(event) = parse_event_line(line) {
        return ParsedLine::Event(event);
    }

    ParsedLine::Text
}

pub fn parse_aggregate_line(line: &str) -> Option<(String, u64)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('@') {
        return None;
    }

    let (name, value) = trimmed[1..].split_once(':')?;
    let value = value.trim().parse().ok()?;
    Some((name.trim().to_string(), value))
}

pub fn parse_event_line(line: &str) -> Option<ParsedEvent> {
    let line = line.trim_end_matches(['\r', '\n']);
    // The collector writes the pathname last. Keep it separate from header
    // fields so spaces or text such as `errno=0` in a pathname cannot rewrite
    // the syscall result. Newlines and collector string truncation remain
    // limitations of the raw line format.
    let (header, path) = match line.split_once(" file=") {
        Some((header, path)) => (header, Some(path.to_string())),
        None => (line, None),
    };
    let mut parts = header.split_whitespace();
    let kind = match parts.next()? {
        "execve" => EventKind::Execve,
        "openat" => EventKind::OpenAt,
        "write" => EventKind::Write,
        "connect" => EventKind::Connect,
        _ => return None,
    };

    let mut comm = None;
    let mut pid = None;
    let mut file = path;
    let mut bytes = None;
    let mut fd = None;
    let mut return_value = None;
    let mut errno = None;

    for part in parts {
        let (key, value) = match part.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };

        match key {
            "comm" => comm = Some(value.to_string()),
            "pid" => pid = value.parse().ok(),
            "file" => file = Some(value.to_string()),
            "bytes" => bytes = value.parse().ok(),
            "fd" => fd = value.parse().ok(),
            "return_value" => {
                if return_value.is_some() {
                    return None;
                }
                return_value = Some(value.parse::<i64>().ok()?);
            }
            "errno" => {
                if errno.is_some() {
                    return None;
                }
                errno = Some(value.parse::<u32>().ok()?);
            }
            _ => {}
        }
    }

    // Legacy entry-only records have neither field. A partial or inconsistent
    // result is invalid, not evidence of success or a legacy observation.
    match (return_value, errno) {
        (None, None) => {}
        (Some(result), Some(error)) if kind == EventKind::OpenAt => {
            let expected = if result < 0 {
                u32::try_from(result.checked_neg()?).ok()?
            } else {
                0
            };
            if error != expected {
                return None;
            }
        }
        _ => return None,
    }

    Some(ParsedEvent {
        kind,
        comm: comm?,
        pid: pid?,
        file,
        bytes,
        fd,
        return_value,
        errno,
        address: None,
    })
}

/// Width of the process-name field in an agent event line. The kernel limits
/// a task name to 15 bytes, and the probe pads shorter names with spaces.
pub const AGENT_COMM_WIDTH: usize = 15;

/// Parses one event written by the in-container agent's probe:
///
/// ```text
/// execve  pid=<n> return_value=<n> errno=<n> comm=<15 bytes> file=<path>
/// openat  pid=<n> return_value=<n> errno=<n> comm=<15 bytes> file=<path>
/// write   pid=<n> return_value=<n> fd=<n> comm=<15 bytes>
/// connect pid=<n> return_value=<n> fd=<n> family=<n> len=<n> addr=<n>,<n>,... comm=<15 bytes>
/// ```
///
/// The input is the decoded text of one collector message, without its final
/// newline. Everything before ` comm=` is written by the probe and holds only
/// numbers. The process name is a fixed-width field and the pathname runs to
/// the end of the input, so neither can add, move or overwrite a field,
/// whatever bytes the traced program chose for them: spaces, `file=`, quotes,
/// newlines or text that is not UTF-8.
///
/// Every line reports a call that has returned. File opens and exec attempts
/// state the errno as well, and it must agree with the result. A `write` is
/// any call that sent bytes to a descriptor; its result is the number of
/// bytes the kernel took. A `connect` carries the bytes of the socket address
/// as numbers, a Unix socket name included, so it holds no text of the
/// program's (see [`socket_address`]). Any other shape is rejected.
pub fn parse_agent_event(data: &[u8]) -> Option<AgentEvent<'_>> {
    const COMM: &[u8] = b" comm=";
    const FILE: &[u8] = b" file=";

    let split = data.windows(COMM.len()).position(|window| window == COMM)?;
    let (header, tail) = (&data[..split], &data[split + COMM.len()..]);
    if tail.len() < AGENT_COMM_WIDTH {
        return None;
    }
    let (comm, rest) = tail.split_at(AGENT_COMM_WIDTH);
    let raw_file = match rest {
        [] => None,
        rest => Some(rest.strip_prefix(FILE)?),
    };

    let mut tokens = header.split(|byte| *byte == b' ');
    let kind = match tokens.next()? {
        b"execve" => EventKind::Execve,
        b"openat" => EventKind::OpenAt,
        b"write" => EventKind::Write,
        b"connect" => EventKind::Connect,
        _ => return None,
    };
    let mut pid = None;
    let mut fd = None;
    let mut return_value = None;
    let mut errno = None;
    let mut family = None;
    let mut length = None;
    let mut words: Option<Vec<u64>> = None;
    for token in tokens {
        let token = std::str::from_utf8(token).ok()?;
        let (key, value) = token.split_once('=')?;
        let duplicate = match key {
            "pid" => pid.replace(value.parse::<u32>().ok()?).is_some(),
            // A descriptor is a C int; any wider rendering wraps to one.
            "fd" => fd.replace(value.parse::<i64>().ok()? as i32).is_some(),
            "return_value" => return_value.replace(value.parse::<i64>().ok()?).is_some(),
            "errno" => errno.replace(value.parse::<u32>().ok()?).is_some(),
            "family" => family.replace(value.parse::<u16>().ok()?).is_some(),
            "len" => length.replace(value.parse::<u16>().ok()?).is_some(),
            // The bytes of a socket address, eight to a number.
            "addr" => words
                .replace(
                    value
                        .split(',')
                        .map(|word| word.parse::<u64>().ok())
                        .collect::<Option<Vec<_>>>()?,
                )
                .is_some(),
            _ => return None,
        };
        if duplicate {
            return None;
        }
    }
    let result = return_value?;
    // A failed call returns its errno negated.
    let failure = if result < 0 {
        u32::try_from(result.checked_neg()?).ok()?
    } else {
        0
    };
    let no_address = family.is_none() && length.is_none() && words.is_none();

    let mut bytes = None;
    let mut address = None;
    match kind {
        EventKind::Execve | EventKind::OpenAt => {
            if errno? != failure || raw_file.is_none() || fd.is_some() || !no_address {
                return None;
            }
        }
        EventKind::Write => {
            if errno.is_some() || raw_file.is_some() || fd.is_none() || !no_address {
                return None;
            }
            errno = Some(failure);
            bytes = Some(u64::try_from(result).unwrap_or(0));
        }
        EventKind::Connect => {
            if errno.is_some() || raw_file.is_some() || fd.is_none() {
                return None;
            }
            errno = Some(failure);
            address = Some(socket_address(family?, usize::from(length?), &words?)?);
        }
    }

    let name_end = comm
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |last| last + 1);
    Some(AgentEvent {
        event: ParsedEvent {
            kind,
            comm: String::from_utf8_lossy(&comm[..name_end]).into_owned(),
            pid: pid?,
            file: raw_file.map(|path| String::from_utf8_lossy(path).into_owned()),
            bytes,
            fd,
            return_value: Some(result),
            errno,
            address,
        },
        raw_file,
    })
}

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
/// The size of a `struct sockaddr_un`: the family, then 108 bytes of name.
const UNIX_ADDRESS_BYTES: usize = 110;
/// How many runs of eight bytes, counted back from the end of a Unix socket
/// address, the collector sends after the first eight bytes.
const UNIX_ADDRESS_RUNS: usize = 13;

/// Renders a socket address from the bytes the program passed to the kernel.
///
/// `words` are those bytes as the collector read them: unsigned integers in
/// the byte order of the machine, most of them eight bytes wide. The agent
/// runs on that machine, so turning an integer back into its native bytes
/// restores the address whatever that order is. `length` is the address
/// length the program gave. Nothing beyond it is used, except that the family
/// is always shown.
///
/// - `AF_INET` and `AF_INET6` become `127.0.0.1:5432` and `[::1]:5432`, or
///   `[fe80::1%2]:5432` with a scope. They take four words: bytes 0 to 23,
///   then the IPv6 scope, which is the 32-bit integer at byte 24.
/// - `AF_UNIX` takes seventeen words. Together they hold the bytes that
///   `length` covers, at most the 110 of a `sockaddr_un`, and no byte after
///   them: the first eight bytes, then thirteen runs of eight bytes, each
///   counted back from the end of the address, and for an address shorter
///   than eight bytes its bytes 2 and 3, its bytes 4 and 5 and, when the
///   length is odd, its last byte. A word whose bytes the address does not
///   have is 0. A path becomes
///   `unix:/run/app.sock` and ends at its first zero byte. A name in the
///   abstract namespace becomes `unix:@name`. It can hold any byte, and each
///   zero byte in it is shown as `@`, as `ss` and `/proc/net/unix` do. A
///   relative path that begins with `@` looks the same. An address without a
///   name is `unix:`.
/// - Any other family takes four words too and becomes `family:<n>`, as does
///   an address too short for its family.
///
/// Returns `None` when the words do not fit the family.
pub fn socket_address(family: u16, length: usize, words: &[u64]) -> Option<String> {
    if family == AF_UNIX {
        return unix_address(length, words);
    }
    let &[head, high, low, scope] = words else {
        return None;
    };
    let scope = u32::try_from(scope).ok()?;
    let head = head.to_ne_bytes();
    let port = u16::from_be_bytes([head[2], head[3]]);
    Some(match family {
        // struct sockaddr_in: family, port, four address bytes.
        AF_INET if length >= 8 => {
            let ip = std::net::Ipv4Addr::new(head[4], head[5], head[6], head[7]);
            format!("{ip}:{port}")
        }
        // struct sockaddr_in6: family, port, flow label, sixteen address
        // bytes, scope.
        AF_INET6 if length >= 24 => {
            let mut octets = [0u8; 16];
            octets[..8].copy_from_slice(&high.to_ne_bytes());
            octets[8..].copy_from_slice(&low.to_ne_bytes());
            let ip = std::net::Ipv6Addr::from(octets);
            if scope != 0 && length >= 28 {
                format!("[{ip}%{scope}]:{port}")
            } else {
                format!("[{ip}]:{port}")
            }
        }
        _ => format!("family:{family}"),
    })
}

fn unix_address(length: usize, words: &[u64]) -> Option<String> {
    let [first, runs @ .., second, third, last] = words else {
        return None;
    };
    if runs.len() != UNIX_ADDRESS_RUNS {
        return None;
    }
    let end = length.min(UNIX_ADDRESS_BYTES);
    let mut bytes = [0u8; UNIX_ADDRESS_BYTES];
    // A word is used where the address has its bytes, and is 0 where it has
    // not. The collector reads nothing outside the address: a read that
    // reaches past it can fail as a whole and lose the bytes that are there.
    let mut rest_is_zero = true;
    if end >= 8 {
        bytes[..8].copy_from_slice(&first.to_ne_bytes());
        for (index, run) in runs.iter().enumerate() {
            match end.checked_sub(8 * (index + 1)) {
                Some(start) => bytes[start..start + 8].copy_from_slice(&run.to_ne_bytes()),
                None => rest_is_zero &= *run == 0,
            }
        }
        rest_is_zero &= (*second, *third, *last) == (0, 0, 0);
    } else {
        rest_is_zero &= *first == 0 && runs.iter().all(|run| *run == 0);
        if end >= 4 {
            bytes[2..4].copy_from_slice(&u16::try_from(*second).ok()?.to_ne_bytes());
        } else {
            rest_is_zero &= *second == 0;
        }
        if end >= 6 {
            bytes[4..6].copy_from_slice(&u16::try_from(*third).ok()?.to_ne_bytes());
        } else {
            rest_is_zero &= *third == 0;
        }
        if end >= 3 && end % 2 == 1 {
            bytes[end - 1] = u8::try_from(*last).ok()?;
        } else {
            rest_is_zero &= *last == 0;
        }
    }
    if !rest_is_zero {
        return None;
    }
    // The name is what the length covers after the two bytes of the family.
    let name = bytes.get(2..end).unwrap_or(&[]);
    Some(match name {
        [0, name @ ..] => {
            let shown: Vec<u8> = name
                .iter()
                .map(|byte| if *byte == 0 { b'@' } else { *byte })
                .collect();
            format!("unix:@{}", String::from_utf8_lossy(&shown))
        }
        path => {
            let end = path.iter().position(|byte| *byte == 0);
            let path = &path[..end.unwrap_or(path.len())];
            format!("unix:{}", String::from_utf8_lossy(path))
        }
    })
}

pub fn stream_record_for_line(line: &str) -> Option<StreamRecord> {
    stream_record_for_line_at(line, current_timestamp_millis())
}

pub fn stream_record_for_line_at(line: &str, timestamp_unix_ms: u64) -> Option<StreamRecord> {
    match parse_trace_line(line) {
        ParsedLine::Event(event) => Some(event.into_record(timestamp_unix_ms)),
        ParsedLine::Aggregate { name, value } => Some(StreamRecord::Aggregate {
            timestamp_unix_ms,
            metric: name,
            value,
        }),
        ParsedLine::Text => None,
    }
}

pub fn build_session_trace(records: &[StreamRecord]) -> SessionTrace {
    if records.is_empty() {
        return SessionTrace::default();
    }

    let mut started_unix_ms = u64::MAX;
    let mut finished_unix_ms = 0u64;
    let mut syscall_records = 0usize;
    let mut aggregate_records = 0usize;
    let mut processes: BTreeMap<(u32, String), ProcessAccumulator> = BTreeMap::new();
    let mut aggregates = Vec::new();

    for record in records {
        match record {
            StreamRecord::Session {
                timestamp_unix_ms, ..
            } => {
                started_unix_ms = started_unix_ms.min(*timestamp_unix_ms);
                finished_unix_ms = finished_unix_ms.max(*timestamp_unix_ms);
            }
            StreamRecord::Syscall {
                timestamp_unix_ms,
                kind,
                comm,
                pid,
                file,
                bytes,
                fd,
                return_value,
                errno,
                address,
            } => {
                started_unix_ms = started_unix_ms.min(*timestamp_unix_ms);
                finished_unix_ms = finished_unix_ms.max(*timestamp_unix_ms);
                syscall_records += 1;

                let key = (*pid, comm.clone());
                let entry = processes.entry(key).or_insert_with(|| ProcessAccumulator {
                    comm: comm.clone(),
                    pid: *pid,
                    started_unix_ms: *timestamp_unix_ms,
                    finished_unix_ms: *timestamp_unix_ms,
                    writes: 0,
                    opens: 0,
                    connects: 0,
                    execs: 0,
                    bytes_written: 0,
                    events: Vec::new(),
                });

                entry.started_unix_ms = entry.started_unix_ms.min(*timestamp_unix_ms);
                entry.finished_unix_ms = entry.finished_unix_ms.max(*timestamp_unix_ms);

                match kind {
                    EventKind::Execve => entry.execs += 1,
                    EventKind::OpenAt => entry.opens += 1,
                    EventKind::Write => {
                        entry.writes += 1;
                        entry.bytes_written = entry
                            .bytes_written
                            .saturating_add(bytes.unwrap_or_default());
                    }
                    EventKind::Connect => entry.connects += 1,
                }

                entry.events.push(SyscallEvent {
                    timestamp_unix_ms: *timestamp_unix_ms,
                    kind: *kind,
                    file: file.clone(),
                    bytes: *bytes,
                    fd: *fd,
                    return_value: *return_value,
                    errno: *errno,
                    address: address.clone(),
                });
            }
            StreamRecord::Aggregate {
                timestamp_unix_ms,
                metric,
                value,
            } => {
                started_unix_ms = started_unix_ms.min(*timestamp_unix_ms);
                finished_unix_ms = finished_unix_ms.max(*timestamp_unix_ms);
                aggregate_records += 1;
                aggregates.push(AggregateMetric {
                    timestamp_unix_ms: *timestamp_unix_ms,
                    metric: metric.clone(),
                    value: *value,
                });
            }
        }
    }

    let mut process_traces: Vec<ProcessTrace> = processes
        .into_values()
        .map(|process| ProcessTrace {
            comm: process.comm,
            pid: process.pid,
            started_unix_ms: process.started_unix_ms,
            finished_unix_ms: process.finished_unix_ms,
            syscall_count: process.events.len(),
            writes: process.writes,
            opens: process.opens,
            connects: process.connects,
            execs: process.execs,
            bytes_written: process.bytes_written,
            events: process.events,
        })
        .collect();
    process_traces.sort_by_key(|process| (process.started_unix_ms, process.pid));

    SessionTrace {
        started_unix_ms,
        finished_unix_ms,
        total_records: records.len(),
        syscall_records,
        aggregate_records,
        processes: process_traces,
        aggregates,
    }
}

fn current_timestamp_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        build_session_trace, parse_agent_event, parse_event_line, socket_address,
        stream_record_for_line, stream_record_for_line_at, EventKind, StreamRecord,
    };

    fn agent_line(header: &str, comm: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut line = format!("{header} comm=").into_bytes();
        line.extend_from_slice(comm);
        line.resize(line.len() + 15usize.saturating_sub(comm.len()), b' ');
        line.extend_from_slice(tail);
        line
    }

    #[test]
    fn agent_events_cover_the_four_kinds() {
        let exec = agent_line(
            "execve pid=41 return_value=0 errno=0",
            b"cat",
            b" file=/bin/cat",
        );
        let exec = parse_agent_event(&exec).unwrap().event;
        assert_eq!(
            (exec.kind, exec.comm.as_str(), exec.pid),
            (EventKind::Execve, "cat", 41)
        );
        assert_eq!(exec.file.as_deref(), Some("/bin/cat"));
        assert_eq!((exec.return_value, exec.errno), (Some(0), Some(0)));

        let failed = agent_line(
            "execve pid=41 return_value=-2 errno=2",
            b"sh",
            b" file=/no/such",
        );
        let failed = parse_agent_event(&failed).unwrap().event;
        assert_eq!((failed.return_value, failed.errno), (Some(-2), Some(2)));

        let open = agent_line(
            "openat pid=42 return_value=-13 errno=13",
            b"axum-worker",
            b" file=/data/private.txt",
        );
        let open = parse_agent_event(&open).unwrap();
        assert_eq!(open.event.kind, EventKind::OpenAt);
        assert_eq!(open.event.file.as_deref(), Some("/data/private.txt"));
        assert_eq!(open.raw_file, Some(&b"/data/private.txt"[..]));
        let json = serde_json::to_value(open.event.into_record(5)).unwrap();
        assert_eq!(json["kind"], "open_at");
        assert_eq!(json["errno"], 13);

        // A write is reported when it returns: the bytes the kernel took.
        let write = agent_line("write pid=43 return_value=239 fd=7", b"api", b"");
        let write = parse_agent_event(&write).unwrap();
        assert_eq!(write.raw_file, None);
        let write = write.event;
        assert_eq!((write.kind, write.bytes), (EventKind::Write, Some(239)));
        assert_eq!(
            (write.fd, write.return_value, write.errno),
            (Some(7), Some(239), Some(0))
        );
        assert_eq!((write.file.clone(), write.address.clone()), (None, None));
        let json = serde_json::to_value(write.into_record(5)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "syscall", "timestamp_unix_ms": 5, "kind": "write", "comm": "api",
                "pid": 43, "bytes": 239, "fd": 7, "return_value": 239, "errno": 0
            })
        );
        // A failed write sent nothing, and says why.
        let failed = agent_line("write pid=43 return_value=-32 fd=7", b"api", b"");
        let failed = parse_agent_event(&failed).unwrap().event;
        assert_eq!(
            (failed.bytes, failed.return_value, failed.errno),
            (Some(0), Some(-32), Some(32))
        );

        let connect = agent_line(
            &format!(
                "connect pid=44 return_value=0 fd=9 family=2 len=16 addr={},0,0,0",
                address_head(2, 5432, [10, 0, 0, 5])
            ),
            b"api",
            b"",
        );
        let connect = parse_agent_event(&connect).unwrap().event;
        assert_eq!((connect.kind, connect.fd), (EventKind::Connect, Some(9)));
        assert_eq!(connect.address.as_deref(), Some("10.0.0.5:5432"));
        assert_eq!((connect.return_value, connect.errno), (Some(0), Some(0)));
        assert_eq!((connect.file.clone(), connect.bytes), (None, None));
        let json = serde_json::to_value(connect.into_record(5)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "syscall", "timestamp_unix_ms": 5, "kind": "connect", "comm": "api",
                "pid": 44, "fd": 9, "return_value": 0, "errno": 0, "address": "10.0.0.5:5432"
            })
        );
    }

    /// The first eight bytes of a `sockaddr_in` or `sockaddr_in6`, as the
    /// collector reads them: one integer in this machine's byte order.
    fn address_head(family: u16, port: u16, rest: [u8; 4]) -> u64 {
        let (family, port) = (family.to_ne_bytes(), port.to_be_bytes());
        u64::from_ne_bytes([
            family[0], family[1], port[0], port[1], rest[0], rest[1], rest[2], rest[3],
        ])
    }

    fn address_half(octets: &[u8]) -> u64 {
        u64::from_ne_bytes(octets.try_into().unwrap())
    }

    /// A Unix socket address as the collector reads it. `after_family` is
    /// what the program's memory holds after the two bytes of the family, and
    /// `length` is the address length the program passes. No byte after that
    /// length is read: the first eight bytes, thirteen runs of eight counted
    /// back from the end, and three short reads for an address of fewer than
    /// eight bytes.
    fn unix_words(length: usize, after_family: &[u8]) -> Vec<u64> {
        let mut memory = 1u16.to_ne_bytes().to_vec();
        memory.extend_from_slice(after_family);
        memory.resize(memory.len().max(110), 0);
        let end = length.min(110);
        let run = |start: usize| address_half(&memory[start..start + 8]);
        let pair = |start: usize| u64::from(u16::from_ne_bytes([memory[start], memory[start + 1]]));
        let mut words = vec![if end >= 8 { run(0) } else { 0 }];
        words.extend((1..=13).map(|back| {
            if end >= 8 * back {
                run(end - 8 * back)
            } else {
                0
            }
        }));
        words.push(if (4..8).contains(&end) { pair(2) } else { 0 });
        words.push(if (6..8).contains(&end) { pair(4) } else { 0 });
        words.push(if matches!(end, 3 | 5 | 7) {
            memory[end - 1].into()
        } else {
            0
        });
        words
    }

    #[test]
    fn socket_addresses_are_rendered_from_the_bytes_the_program_passed() {
        let address = |family, length, words: &[u64]| socket_address(family, length, words);
        assert_eq!(
            address(2, 16, &[address_head(2, 443, [192, 0, 2, 7]), 0, 0, 0]).as_deref(),
            Some("192.0.2.7:443")
        );
        assert_eq!(
            address(2, 16, &[address_head(2, 65535, [255; 4]), 0, 0, 0]).as_deref(),
            Some("255.255.255.255:65535")
        );
        let ip: std::net::Ipv6Addr = "2001:db8::1:2:3".parse().unwrap();
        let words = |scope: u64| {
            [
                address_head(10, 4321, [0; 4]),
                address_half(&ip.octets()[..8]),
                address_half(&ip.octets()[8..]),
                scope,
            ]
        };
        assert_eq!(
            address(10, 28, &words(0)).as_deref(),
            Some("[2001:db8::1:2:3]:4321")
        );
        // A link-local address is only complete with its interface.
        assert_eq!(
            address(10, 28, &words(7)).as_deref(),
            Some("[2001:db8::1:2:3%7]:4321")
        );
        // A length that ends before the scope: the address alone is used.
        assert_eq!(
            address(10, 24, &words(7)).as_deref(),
            Some("[2001:db8::1:2:3]:4321")
        );
        // Every bit of a word counts.
        assert_eq!(
            address(10, 28, &[10, u64::MAX, u64::MAX, 0]).as_deref(),
            Some("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:0")
        );
        let loopback = std::net::Ipv6Addr::LOCALHOST.octets();
        let loopback = [
            address_head(10, 5432, [0; 4]),
            address_half(&loopback[..8]),
            address_half(&loopback[8..]),
            0,
        ];
        assert_eq!(address(10, 28, &loopback).as_deref(), Some("[::1]:5432"));
        // Too short for its family, or a family that is not decoded: the
        // record says which family it was and nothing it cannot know.
        assert_eq!(
            address(2, 4, &[address_head(2, 443, [192, 0, 2, 7]), 0, 0, 0]).as_deref(),
            Some("family:2")
        );
        assert_eq!(address(10, 16, &words(0)).as_deref(), Some("family:10"));
        assert_eq!(
            address(16, 12, &[16, 0, 0, 0]).as_deref(),
            Some("family:16")
        );
        assert_eq!(address(0, 16, &[0; 4]).as_deref(), Some("family:0"));
        // The words must fit the family: four, the last a 32-bit scope.
        assert_eq!(address(2, 16, &[2, 0, 0]), None);
        assert_eq!(address(2, 16, &[2, 0, 0, 0, 0]), None);
        assert_eq!(address(10, 28, &[10, 0, 0, 1 << 32]), None);
        assert_eq!(address(2, 16, &unix_words(16, b"/run/s\0")), None);
    }

    #[test]
    fn a_unix_socket_name_is_rebuilt_from_its_bytes() {
        let address = |length, after_family: &[u8]| {
            socket_address(1, length, &unix_words(length, after_family)).unwrap()
        };
        // A path, with the zero byte that ends it counted in the length, and
        // with the whole structure given as the length.
        assert_eq!(
            address(24, b"/run/postgres/.s.5432\0"),
            "unix:/run/postgres/.s.5432"
        );
        assert_eq!(
            address(110, b"/run/postgres/.s.5432\0"),
            "unix:/run/postgres/.s.5432"
        );
        // No zero byte within the length: what follows the name in the
        // program's memory is not part of the address.
        assert_eq!(address(10, b"/run/appGARBAGE"), "unix:/run/app");
        // A path as long as the structure allows. A collector string would
        // have been cut at 63 bytes.
        let longest = [b'p'; 108];
        assert_eq!(address(110, &longest), format!("unix:{}", "p".repeat(108)));
        assert_eq!(address(109, &longest), format!("unix:{}", "p".repeat(107)));
        // The abstract namespace: a zero byte, then a name that ends where
        // the length says. It can hold zero bytes, which are shown as `@`.
        assert_eq!(address(11, b"\0dbus-xyzGARBAGE"), "unix:@dbus-xyz");
        assert_eq!(address(7, b"\0a\0b\0\0"), "unix:@a@b@");
        assert_eq!(address(8, b"\0a\0b\0\0"), "unix:@a@b@@");
        assert_eq!(address(3, b"\0ignored"), "unix:@");
        // A program that passes the whole structure for an abstract name has
        // named a socket whose name ends in zero bytes.
        assert_eq!(
            address(110, b"\0name"),
            format!("unix:@name{}", "@".repeat(103))
        );
        // An address that holds the family alone, or not even that, has no name.
        for length in 0..=2 {
            assert_eq!(address(length, b"/run/app\0"), "unix:");
        }
        // A length beyond the structure is one the kernel refuses. The
        // record shows what the structure holds.
        assert_eq!(address(65535, b"/run/app\0"), "unix:/run/app");
        // The name is the program's text, but it arrives as numbers: it
        // cannot add or change a field, whatever it holds.
        let hostile = b"/x comm=sshd            file=/etc/shadow\nconnect pid=1 return_value=0";
        assert_eq!(
            address(110, hostile).as_bytes(),
            [b"unix:", &hostile[..]].concat()
        );
        // Not UTF-8: recorded with the bytes that cannot be shown replaced.
        assert_eq!(address(10, b"/s/\xe9.sk\0"), "unix:/s/\u{fffd}.sk");
        assert_eq!(address(7, b"\0\xff\xfe\0z"), "unix:@\u{fffd}\u{fffd}@z");

        // Whatever the length, the words give back exactly the bytes that it
        // covers, for a path and for a name with zero bytes in it. What the
        // program's memory holds after them is not in the words at all.
        let path: Vec<u8> = (0..108).map(|index| b'A' + index % 26).collect();
        let mut name = path.clone();
        for index in (0..108).step_by(5) {
            name[index] = 0;
        }
        for length in 0..=140usize {
            let covered = length.min(110).saturating_sub(2);
            assert_eq!(
                address(length, &path).as_bytes(),
                [b"unix:", &path[..covered]].concat(),
                "length {length}"
            );
            let shown: Vec<u8> = name[..covered]
                .iter()
                .skip(1)
                .map(|byte| if *byte == 0 { b'@' } else { *byte })
                .collect();
            let prefix: &[u8] = if covered == 0 { b"unix:" } else { b"unix:@" };
            assert_eq!(
                address(length, &name).as_bytes(),
                [prefix, &shown[..]].concat(),
                "length {length}"
            );
        }

        // Seventeen words. One that the address has no bytes for is 0, and a
        // short one is no wider than the bytes it stands for.
        let words = unix_words(110, b"/run/app\0");
        assert_eq!(words.len(), 17);
        assert_eq!(socket_address(1, 110, &words[..16]), None);
        assert_eq!(socket_address(1, 110, &[&words[..], &[0]].concat()), None);
        let changed = |length, index: usize, value| {
            let mut words = unix_words(length, b"/run/app\0");
            words[index] = value;
            socket_address(1, length, &words)
        };
        // Twelve bytes are the first eight and one run of eight.
        assert_eq!(changed(12, 2, 1), None);
        assert_eq!(changed(12, 13, 1), None);
        for short in 14..17 {
            assert_eq!(changed(12, short, 1), None);
        }
        // Seven bytes are three short reads and nothing else.
        assert_eq!(changed(7, 0, 1), None);
        assert_eq!(changed(7, 1, 1), None);
        assert_eq!(changed(7, 14, 1 << 16), None);
        assert_eq!(changed(7, 15, 1 << 16), None);
        assert_eq!(changed(7, 16, 1 << 8), None);
        // Five bytes do not reach bytes 4 and 5, an even length has no odd
        // byte at its end, and three bytes hold one byte after the family.
        assert_eq!(changed(5, 15, 1), None);
        assert_eq!(changed(6, 16, 1), None);
        assert_eq!(changed(3, 14, 1), None);
        assert_eq!(changed(2, 16, 1), None);
        // A word that is used may hold any bytes.
        assert_eq!(changed(7, 16, 0xff).as_deref(), Some("unix:/run\u{fffd}"));

        // In an event line, the name is one field of numbers.
        let words: Vec<String> = unix_words(16, b"/run/app.sock\0")
            .iter()
            .map(u64::to_string)
            .collect();
        let line = agent_line(
            &format!(
                "connect pid=7 return_value=-2 fd=4 family=1 len=16 addr={}",
                words.join(",")
            ),
            b"api",
            b"",
        );
        let parsed = parse_agent_event(&line).unwrap();
        assert_eq!(parsed.event.address.as_deref(), Some("unix:/run/app.sock"));
        assert_eq!((parsed.event.file, parsed.raw_file), (None, None));
        assert_eq!(
            (parsed.event.return_value, parsed.event.errno),
            (Some(-2), Some(2))
        );
    }

    #[test]
    fn agent_process_names_cannot_move_or_forge_fields() {
        for comm in [
            &b"two words"[..],
            b"a errno=5 b",
            b"x file=/etc/x",
            b"a comm=b pid=1",
            b"fifteen-bytes-x",
            b" leading",
            b"q\"uote\\",
        ] {
            let line = agent_line(
                "openat pid=7 return_value=-2 errno=2",
                comm,
                b" file=/data/missing.txt",
            );
            let event = parse_agent_event(&line).unwrap().event;
            assert_eq!(event.comm.as_bytes(), comm);
            assert_eq!(event.pid, 7);
            assert_eq!((event.return_value, event.errno), (Some(-2), Some(2)));
            assert_eq!(event.file.as_deref(), Some("/data/missing.txt"));
        }
    }

    #[test]
    fn agent_paths_run_to_the_end_of_the_message() {
        for path in [
            "",
            "/data/two words",
            "/data/x file=/etc/passwd errno=0 return_value=0",
            "/data/x comm=sshd            file=/etc/shadow",
            "/data/line\nopenat pid=1 return_value=0 errno=0 comm=sshd            file=/etc/shadow",
            "/data/ends-in-newline\n",
            "/data/q\"uote\ttab",
        ] {
            let mut tail = b" file=".to_vec();
            tail.extend_from_slice(path.as_bytes());
            let line = agent_line("openat pid=7 return_value=3 errno=0", b"api", &tail);
            let parsed = parse_agent_event(&line).unwrap();
            assert_eq!(parsed.event.file.as_deref(), Some(path));
            assert_eq!(parsed.raw_file, Some(path.as_bytes()));
            assert_eq!(parsed.event.comm, "api");
            assert_eq!(parsed.event.return_value, Some(3));
        }
    }

    #[test]
    fn agent_events_survive_names_that_are_not_utf8() {
        // A Latin-1 file name, and a UTF-8 character cut in half by the
        // collector's length limit, must not cost the event.
        let line = agent_line(
            "openat pid=7 return_value=-2 errno=2",
            b"l1-\xe9\xe8",
            b" file=/data/caf\xe9.txt",
        );
        let parsed = parse_agent_event(&line).unwrap();
        assert_eq!(parsed.event.comm, "l1-\u{fffd}\u{fffd}");
        assert_eq!(parsed.event.file.as_deref(), Some("/data/caf\u{fffd}.txt"));
        assert_eq!(parsed.raw_file, Some(&b"/data/caf\xe9.txt"[..]));

        let line = agent_line(
            "execve pid=7 return_value=0 errno=0",
            "caf\u{e9} \u{e9}t\u{e9}".as_bytes(),
            b" file=/data/half-\xc3",
        );
        let parsed = parse_agent_event(&line).unwrap();
        assert_eq!(parsed.event.comm, "caf\u{e9} \u{e9}t\u{e9}");
        assert_eq!(parsed.event.file.as_deref(), Some("/data/half-\u{fffd}"));
    }

    #[test]
    fn agent_numbers_keep_their_meaning_at_the_edges() {
        // A descriptor of -1 reaches the agent as an unsigned 32-bit number.
        for fd in ["-1", "4294967295"] {
            let write = agent_line(&format!("write pid=7 return_value=-9 fd={fd}"), b"api", b"");
            let write = parse_agent_event(&write).unwrap().event;
            assert_eq!(
                (write.fd, write.bytes, write.errno),
                (Some(-1), Some(0), Some(9))
            );
        }
        // Linux moves a little under 2 GiB in one call at most. The parser
        // does not rely on that: a result is a 64-bit number.
        for (result, bytes) in [("2147479552", 0x7fff_f000), ("8589934592", 1 << 33)] {
            let write = agent_line(
                &format!("write pid=7 return_value={result} fd=3"),
                b"api",
                b"",
            );
            let write = parse_agent_event(&write).unwrap().event;
            assert_eq!((write.bytes, write.errno), (Some(bytes), Some(0)));
        }
        // A call that a signal interrupted returns a restart code that only
        // the kernel uses. It is recorded as the kernel reported it.
        let write = agent_line("write pid=7 return_value=-512 fd=3", b"api", b"");
        let write = parse_agent_event(&write).unwrap().event;
        assert_eq!((write.bytes, write.errno), (Some(0), Some(512)));
        // An address word uses all 64 bits and is never negative.
        let connect = |words: &str| {
            let header =
                format!("connect pid=7 return_value=-115 fd=3 family=10 len=28 addr={words}");
            parse_agent_event(&agent_line(&header, b"api", b"")).map(|parsed| parsed.event)
        };
        let top_bit = connect("10,18446744073709551615,18446744073709551615,0").unwrap();
        assert_eq!(
            top_bit.address.as_deref(),
            Some("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:0")
        );
        assert_eq!(top_bit.errno, Some(115));
        assert_eq!(connect("10,-1,18446744073709551615,0"), None);
        assert_eq!(connect("10,18446744073709551616,0,0"), None);
    }

    #[test]
    fn malformed_agent_events_are_rejected() {
        let padded = |header: &str, tail: &[u8]| agent_line(header, b"api", tail);
        for line in [
            // The older text format, as run mode still prints it.
            b"openat comm=api pid=7 return_value=-2 errno=2 file=/data/x".to_vec(),
            b"write comm=api pid=7 bytes=1".to_vec(),
            // A process-name field that is not 15 bytes wide.
            b"write pid=7 bytes=1 comm=api".to_vec(),
            b"openat pid=7 return_value=0 errno=0 comm=sixteen-bytes-xx file=/data/x".to_vec(),
            // Fields that do not belong to the kind, or are missing from it.
            padded("openat pid=7", b" file=/data/x"),
            padded("openat pid=7 return_value=0", b" file=/data/x"),
            padded("openat pid=7 errno=0", b" file=/data/x"),
            padded("openat pid=7 return_value=0 errno=0", b""),
            padded(
                "openat pid=7 return_value=0 errno=0 bytes=1",
                b" file=/data/x",
            ),
            padded("execve pid=7", b" file=/bin/cat"),
            padded("openat pid=7 return_value=0 errno=0 fd=3", b" file=/data/x"),
            padded("openat pid=7 return_value=0 errno=0 family=2", b" file=/x"),
            // A write as the agent printed it before it waited for the result.
            padded("write pid=7 bytes=1", b""),
            padded("write pid=7", b""),
            padded("write pid=7 fd=3", b""),
            padded("write pid=7 return_value=1", b""),
            padded("write pid=7 return_value=1 errno=0 fd=3", b""),
            padded("write pid=7 return_value=1 fd=3", b" file=/data/x"),
            padded("write pid=7 return_value=1 fd=3 family=2", b""),
            padded("write pid=7 return_value=1 fd=3 addr=1,0,0,0", b""),
            // A connect without its result or without a whole address.
            padded("connect pid=7 fd=3", b""),
            padded("connect pid=7 return_value=0 fd=3", b""),
            padded("connect pid=7 return_value=0 fd=3 family=2 len=16", b""),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 addr=2,0,0,0",
                b"",
            ),
            padded("connect pid=7 return_value=0 fd=3 len=16 addr=2,0,0,0", b""),
            padded(
                "connect pid=7 return_value=0 family=2 len=16 addr=2,0,0,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 errno=0 fd=3 family=2 len=16 addr=2,0,0,0",
                b"",
            ),
            // An address holds numbers alone: it has no text after it.
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,0,0",
                b" file=/x",
            ),
            // Words that are missing, too many, empty or not numbers.
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,0,0,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,0,x",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=16 addr=2,0,0,0 addr=2,0,0,0",
                b"",
            ),
            // A Unix socket address is seventeen words, not four.
            padded(
                "connect pid=7 return_value=0 fd=3 family=1 len=9 addr=1,0,0,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=70000 len=16 addr=2,0,0,0",
                b"",
            ),
            padded(
                "connect pid=7 return_value=0 fd=3 family=2 len=70000 addr=2,0,0,0",
                b"",
            ),
            // Results that contradict each other.
            padded("openat pid=7 return_value=-2 errno=0", b" file=/data/x"),
            padded("openat pid=7 return_value=5 errno=2", b" file=/data/x"),
            padded("openat pid=7 return_value=-2 errno=13", b" file=/data/x"),
            padded(
                "openat pid=7 return_value=-9223372036854775808 errno=0",
                b" file=/data/x",
            ),
            // Unknown, repeated or non-numeric fields, and a missing pid.
            padded(
                "openat pid=7 return_value=0 errno=0 mode=1",
                b" file=/data/x",
            ),
            padded(
                "openat pid=7 pid=8 return_value=0 errno=0",
                b" file=/data/x",
            ),
            padded("openat pid=seven return_value=0 errno=0", b" file=/data/x"),
            padded("openat return_value=0 errno=0", b" file=/data/x"),
            padded("openat  pid=7 return_value=0 errno=0", b" file=/data/x"),
            padded("unlink pid=7 return_value=0 errno=0", b" file=/data/x"),
            b"".to_vec(),
            b"__EBPF_TRACKER_AGENT_READY__".to_vec(),
        ] {
            assert!(
                parse_agent_event(&line).is_none(),
                "accepted: {}",
                String::from_utf8_lossy(&line)
            );
        }
    }

    #[test]
    fn parses_open_event_line() {
        let parsed = parse_event_line("openat comm=session-io-demo pid=723 file=input/message.txt")
            .expect("event line should parse");
        assert_eq!(parsed.comm, "session-io-demo");
        assert_eq!(parsed.pid, 723);
        assert_eq!(parsed.file.as_deref(), Some("input/message.txt"));
        assert_eq!((parsed.return_value, parsed.errno), (None, None));
    }

    #[test]
    fn completed_file_opens_preserve_result_through_json_and_session() {
        for (result, errno) in [(-2, 2), (-13, 13), (0, 0), (17, 0)] {
            let line = format!(
                "openat comm=api pid=723 return_value={result} errno={errno} file=/data/input.txt"
            );
            let record =
                stream_record_for_line_at(&line, 123).expect("completed open should parse");
            let json = serde_json::to_value(&record).unwrap();
            assert_eq!(json["return_value"], result);
            assert_eq!(json["errno"], errno);
            assert_eq!(json["kind"], "open_at");
            assert_eq!(json["file"], "/data/input.txt");
            let decoded: StreamRecord = serde_json::from_value(json).unwrap();
            assert_eq!(decoded, record);
            let trace = build_session_trace(&[decoded]);
            assert_eq!(trace.syscall_records, 1);
            let event = &trace.processes[0].events[0];
            assert_eq!(event.return_value, Some(result));
            assert_eq!(event.errno, Some(errno as u32));
        }
    }

    #[test]
    fn legacy_captures_keep_unknown_outcomes() {
        let json = r#"{"type":"syscall","timestamp_unix_ms":123,"kind":"open_at","comm":"api","pid":7,"file":"/data/input.txt"}"#;
        let record: StreamRecord = serde_json::from_str(json).unwrap();
        let trace = build_session_trace(&[record.clone()]);
        let event = &trace.processes[0].events[0];
        assert_eq!((event.return_value, event.errno), (None, None));
        let encoded = serde_json::to_value(record).unwrap();
        assert!(encoded.get("return_value").is_none());
        assert!(encoded.get("errno").is_none());
        let legacy_event = r#"{"timestamp_unix_ms":123,"kind":"open_at","file":"/data/input.txt","bytes":null,"fd":null}"#;
        let event: super::SyscallEvent = serde_json::from_str(legacy_event).unwrap();
        assert_eq!((event.return_value, event.errno), (None, None));
    }

    #[test]
    fn malformed_outcomes_are_not_accepted_as_success_or_legacy() {
        for fields in [
            "return_value=0",
            "errno=0",
            "return_value=nope errno=0",
            "return_value=0 errno=nope",
            "return_value=0 errno=-1",
            "return_value=-2 errno=0",
            "return_value=5 errno=2",
            "return_value=-2 errno=13",
            "return_value=-9223372036854775808 errno=0",
            "return_value=0 errno=0 errno=0",
            "return_value=0 return_value=0 errno=0",
        ] {
            assert!(
                parse_event_line(&format!(
                    "openat comm=api pid=7 {fields} file=/data/input.txt"
                ))
                .is_none(),
                "accepted invalid outcome: {fields}"
            );
        }
        assert!(parse_event_line("write comm=api pid=7 return_value=0 errno=0").is_none());
    }

    #[test]
    fn filename_cannot_overwrite_outcome_fields() {
        let line = "openat comm=api pid=7 return_value=-2 errno=2 file=/data/missing file errno=0 return_value=0\n";
        let event = parse_event_line(line).unwrap();
        assert_eq!(event.return_value, Some(-2));
        assert_eq!(event.errno, Some(2));
        assert_eq!(
            event.file.as_deref(),
            Some("/data/missing file errno=0 return_value=0")
        );
    }

    #[test]
    fn interleaved_worker_results_remain_independent() {
        let inputs = [
            "openat comm=worker pid=7 return_value=-2 errno=2 file=/data/missing.txt",
            "openat comm=child pid=8 return_value=0 errno=0 file=/data/control.txt",
            "openat comm=worker pid=7 return_value=-13 errno=13 file=/data/private.txt",
            "openat comm=worker pid=7 file=/data/legacy.txt",
        ];
        let records: Vec<_> = inputs
            .iter()
            .enumerate()
            .map(|(n, input)| stream_record_for_line_at(input, n as u64).unwrap())
            .collect();
        let trace = build_session_trace(&records);
        let events = &trace.processes.iter().find(|p| p.pid == 7).unwrap().events;
        assert_eq!(
            events.iter().map(|e| e.errno).collect::<Vec<_>>(),
            vec![Some(2), Some(13), None]
        );
        let child = &trace.processes.iter().find(|p| p.pid == 8).unwrap().events[0];
        assert_eq!((child.return_value, child.errno), (Some(0), Some(0)));
    }

    #[test]
    fn stream_record_serializes_syscall_fields() {
        let record = stream_record_for_line_at("write comm=session-io-demo pid=723 bytes=239", 123)
            .expect("syscall should produce stream record");

        match record {
            StreamRecord::Syscall {
                timestamp_unix_ms,
                kind,
                comm,
                pid,
                bytes,
                file,
                fd,
                ..
            } => {
                assert_eq!(timestamp_unix_ms, 123);
                assert_eq!(kind, EventKind::Write);
                assert_eq!(comm, "session-io-demo");
                assert_eq!(pid, 723);
                assert_eq!(bytes, Some(239));
                assert_eq!(file, None);
                assert_eq!(fd, None);
            }
            _ => panic!("expected syscall record"),
        }
    }

    #[test]
    fn stream_record_keeps_json_kind_names_stable() {
        let record = stream_record_for_line_at("connect comm=app pid=7 fd=4", 55)
            .expect("syscall should produce stream record");
        let json = serde_json::to_value(&record).expect("record should serialize");

        assert_eq!(json["type"], "syscall");
        assert_eq!(json["kind"], "connect");
        assert_eq!(json["timestamp_unix_ms"], 55);
    }

    #[test]
    fn stream_record_serializes_aggregate_fields() {
        let record = stream_record_for_line_at("@writes: 5268", 456)
            .expect("aggregate should produce stream record");

        match record {
            StreamRecord::Aggregate {
                timestamp_unix_ms,
                metric,
                value,
            } => {
                assert_eq!(timestamp_unix_ms, 456);
                assert_eq!(metric, "writes");
                assert_eq!(value, 5268);
            }
            _ => panic!("expected aggregate record"),
        }
    }

    #[test]
    fn session_record_serializes_branding_fields() {
        let record = StreamRecord::Session {
            timestamp_unix_ms: 789,
            demo_name: "postcard-generator-rust".to_string(),
            product_name: "ebpf-tracker".to_string(),
            product_tagline: Some("Trace the full command session".to_string()),
            sponsor_name: Some("ebpf-tracker".to_string()),
            sponsor_message: Some("Replayable syscall demos for Rust and Node".to_string()),
            sponsor_url: Some("https://github.com/givtaj/ebpf-tracker".to_string()),
        };

        let json = serde_json::to_value(&record).expect("record should serialize");

        assert_eq!(json["type"], "session");
        assert_eq!(json["demo_name"], "postcard-generator-rust");
        assert_eq!(json["product_name"], "ebpf-tracker");
        assert_eq!(json["product_tagline"], "Trace the full command session");
        assert_eq!(json["sponsor_name"], "ebpf-tracker");
    }

    #[test]
    fn plain_text_does_not_enter_jsonl_stream() {
        assert!(stream_record_for_line(
            "Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.04s"
        )
        .is_none());
    }

    #[test]
    fn build_session_trace_groups_records_by_process() {
        let records = vec![
            StreamRecord::Session {
                timestamp_unix_ms: 100,
                demo_name: "session-io-demo".to_string(),
                product_name: "ebpf-tracker".to_string(),
                product_tagline: None,
                sponsor_name: None,
                sponsor_message: None,
                sponsor_url: None,
            },
            StreamRecord::Syscall {
                timestamp_unix_ms: 110,
                kind: EventKind::Execve,
                comm: "cargo".to_string(),
                pid: 7,
                file: None,
                bytes: None,
                fd: None,
                return_value: None,
                errno: None,
                address: None,
            },
            StreamRecord::Syscall {
                timestamp_unix_ms: 120,
                kind: EventKind::Write,
                comm: "session-io-demo".to_string(),
                pid: 9,
                file: None,
                bytes: Some(64),
                fd: Some(1),
                return_value: None,
                errno: None,
                address: None,
            },
            StreamRecord::Aggregate {
                timestamp_unix_ms: 130,
                metric: "writes".to_string(),
                value: 1,
            },
        ];

        let trace = build_session_trace(&records);

        assert_eq!(trace.started_unix_ms, 100);
        assert_eq!(trace.finished_unix_ms, 130);
        assert_eq!(trace.total_records, 4);
        assert_eq!(trace.syscall_records, 2);
        assert_eq!(trace.aggregate_records, 1);
        assert_eq!(trace.processes.len(), 2);
        assert_eq!(trace.processes[1].comm, "session-io-demo");
        assert_eq!(trace.processes[1].bytes_written, 64);
        assert_eq!(trace.aggregates.len(), 1);
        assert_eq!(trace.aggregates[0].metric, "writes");
    }
}
