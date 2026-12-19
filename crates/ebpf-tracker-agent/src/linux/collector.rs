//! Reads what bpftrace prints with `-f json` and turns it into capture records.
//!
//! Every line is one message that states its own type, so text chosen by the
//! traced program can neither end a record early nor pass for another message.
//! Lines are handled as bytes. A line the agent cannot use is counted and
//! skipped: the application is never stopped over a name it opened.

use super::bpftrace::CutPaths;
use super::{write_record, CollectorEvent, READY, SCOPE, STARTED};
use ebpf_tracker_events::{parse_agent_event, EventKind};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::sync::{mpsc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Unusable lines are all counted. Only the first few are also shown.
const UNPARSED_SHOWN: u64 = 5;
const UNPARSED_PREVIEW_BYTES: usize = 200;

/// The closing totals, in the order they are written. The first four use the
/// names run mode already gives its per-kind counters.
const TOTAL_NAMES: [&str; 8] = [
    "execve",
    "openat",
    "writes",
    "connects",
    "lost_events",
    "untracked_tasks",
    "unparsed_lines",
    "truncated_paths",
];

fn slot(kind: EventKind) -> usize {
    match kind {
        EventKind::Execve => 0,
        EventKind::OpenAt => 1,
        EventKind::Write => 2,
        EventKind::Connect => 3,
    }
}

/// What one collector run delivered, and what the kernel says it should have.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Summary {
    /// Records written to the capture, by kind.
    records: [u64; 4],
    /// Events the probes counted in the kernel, by kind. A counter is kept
    /// beside each printf, so it also counts an event whose output was lost.
    seen: [u64; 4],
    /// Children that did not fit in the probe's task table.
    untracked_tasks: u64,
    /// bpftrace prints its maps only when it exits cleanly. The probe's
    /// sentinel map is the last of them, and nothing may follow it.
    totals_final: bool,
    /// bpftrace's own count of dropped output, for the stderr note only.
    lost_reported: u64,
    /// Inserts into a full table that bpftrace reported itself, which it does
    /// from 0.23 on. The probe counts each task that did not fit on every
    /// release, so a report is news only when there are more of them.
    full_table_reports: u64,
    unparsed_lines: u64,
    truncated_paths: u64,
}

pub(super) struct Closing {
    /// The eight closing totals, or nothing when the collector never
    /// reported: a missing total must not be mistaken for a zero.
    pub totals: Vec<(&'static str, u64)>,
    pub notes: Vec<String>,
}

impl Summary {
    fn total(&mut self, name: &str, value: u64) {
        match name {
            "@agent_seen_execve" => self.seen[slot(EventKind::Execve)] = value,
            "@agent_seen_open" => self.seen[slot(EventKind::OpenAt)] = value,
            "@agent_seen_write" => self.seen[slot(EventKind::Write)] = value,
            "@agent_seen_connect" => self.seen[slot(EventKind::Connect)] = value,
            "@agent_tasks_untracked" => self.untracked_tasks = value,
            "@agent_totals_final" => self.totals_final = value == 1,
            _ => {}
        }
    }

    fn unparsed(&mut self, line: &[u8]) {
        self.unparsed_lines += 1;
        if self.unparsed_lines <= UNPARSED_SHOWN {
            let shown = &line[..line.len().min(UNPARSED_PREVIEW_BYTES)];
            notice!(
                "ebpf-tracker-agent collector: unusable output: {}",
                String::from_utf8_lossy(shown)
            );
        }
        if self.unparsed_lines == UNPARSED_SHOWN {
            notice!("ebpf-tracker-agent collector: further unusable output is counted, not shown");
        }
    }

    /// Events the kernel counted that did not become records, whatever the
    /// reason: a full output buffer, a flush cut short, or an unusable line.
    fn lost_events(&self) -> u64 {
        (0..self.seen.len())
            .map(|kind| self.seen[kind].saturating_sub(self.records[kind]))
            .sum()
    }

    pub(super) fn closing(&self) -> Closing {
        if !self.totals_final {
            let mut note = String::from(
                "the collector stopped before it reported its totals; this capture has no closing totals and may be missing events",
            );
            if self.lost_reported > 0 {
                note.push_str(&format!(
                    " (it had already reported {} lost)",
                    self.lost_reported
                ));
            }
            return Closing {
                totals: Vec::new(),
                notes: vec![note],
            };
        }
        let lost = self.lost_events();
        // A refused insert that is not an untracked task has no total of its
        // own. It counts as collector output the agent could not use.
        let unexplained = self.full_table_reports.saturating_sub(self.untracked_tasks);
        let values = [
            self.seen[0],
            self.seen[1],
            self.seen[2],
            self.seen[3],
            lost,
            self.untracked_tasks,
            self.unparsed_lines + unexplained,
            self.truncated_paths,
        ];
        let mut gaps = Vec::new();
        if lost > 0 {
            gaps.push(format!(
                "{lost} of {} events were not recorded",
                self.seen.iter().sum::<u64>()
            ));
        }
        if self.untracked_tasks > 0 {
            gaps.push(format!(
                "{} child tasks could not be tracked",
                self.untracked_tasks
            ));
        }
        let mut notes = if gaps.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "capture is incomplete: {}; its closing lost_events and untracked_tasks totals record this",
                gaps.join(" and ")
            )]
        };
        if unexplained > 0 {
            notes.push(format!(
                "the collector reported {unexplained} inserts into a full table beyond the untracked tasks; the closing unparsed_lines total includes them"
            ));
        }
        Closing {
            totals: TOTAL_NAMES.into_iter().zip(values).collect(),
            notes,
        }
    }
}

pub(super) fn timestamp_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Reads collector output until it ends. Records go to `output`; handshake
/// markers and fatal errors go to the supervisor through `sender`.
/// `started_program` is the path of the helper that bpftrace was told to run.
pub(super) fn read_collector(
    reader: impl io::Read,
    output: &Mutex<File>,
    sender: &mpsc::Sender<CollectorEvent>,
    cut_paths: &CutPaths,
    started_program: &[u8],
) -> Summary {
    let mut reader = BufReader::with_capacity(64 * 1024, reader);
    let mut summary = Summary::default();
    let mut line = Vec::new();
    let mut capture_failed = false;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let _ = sender.send(CollectorEvent::Error(format!(
                    "collector stream failed: {error}"
                )));
                break;
            }
        }
        let message = line.trim_ascii();
        // After a failed write, keep reading so the collector can still exit;
        // the supervisor is already stopping the run.
        if message.is_empty() || capture_failed {
            continue;
        }
        match decode(message) {
            Some(Message::Printf(text)) => {
                let text = text.strip_suffix(b"\n").unwrap_or(&text);
                if text == READY.as_bytes() {
                    let _ = sender.send(CollectorEvent::Ready);
                } else if let Some(pid) = text.strip_prefix(SCOPE.as_bytes()) {
                    match std::str::from_utf8(pid)
                        .ok()
                        .and_then(|pid| pid.parse().ok())
                    {
                        Some(pid) => {
                            let _ = sender.send(CollectorEvent::Scope(pid));
                        }
                        None => summary.unparsed(message),
                    }
                } else if let Some(path) = text.strip_prefix(STARTED.as_bytes()) {
                    // The one program path the agent knows beforehand. A
                    // collector that gets it wrong would get every other
                    // started program wrong too.
                    let _ = sender.send(if cut_paths.same_path(path, started_program) {
                        CollectorEvent::ReadsPaths
                    } else {
                        CollectorEvent::Error(format!(
                            "the collector read the path of the helper it started as `{}`, not `{}`; this bpftrace does not read the paths of started programs correctly, so the application was not released",
                            String::from_utf8_lossy(&path[..path.len().min(UNPARSED_PREVIEW_BYTES)]),
                            String::from_utf8_lossy(started_program),
                        ))
                    });
                } else if let Some(parsed) = parse_agent_event(text) {
                    // Totals are final only when they close the stream.
                    summary.totals_final = false;
                    if parsed.raw_file.is_some_and(|path| cut_paths.matches(path)) {
                        summary.truncated_paths += 1;
                    }
                    let kind = parsed.event.kind;
                    let record = parsed.event.into_record(timestamp_unix_ms());
                    match write_record(output, &record) {
                        Ok(()) => summary.records[slot(kind)] += 1,
                        Err(error) => {
                            let _ = sender.send(CollectorEvent::Error(format!(
                                "cannot write capture: {error}"
                            )));
                            capture_failed = true;
                        }
                    }
                } else {
                    summary.unparsed(message);
                }
            }
            Some(Message::LostEvents(events)) => {
                summary.lost_reported = summary.lost_reported.saturating_add(events);
            }
            Some(Message::Map(totals)) => {
                for (name, value) in totals {
                    summary.total(&name, value);
                }
            }
            Some(Message::FullTable) => summary.full_table_reports += 1,
            Some(Message::Ignored) => {}
            None => summary.unparsed(message),
        }
    }
    summary
}

/// Echoes bpftrace's own diagnostics. They can quote names from the traced
/// program, so they are read as bytes too.
pub(super) fn read_diagnostics(reader: impl io::Read, sender: &mpsc::Sender<CollectorEvent>) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {
                let text = line.trim_ascii_end();
                if !text.is_empty() {
                    notice!(
                        "ebpf-tracker-agent collector: {}",
                        String::from_utf8_lossy(text)
                    );
                }
            }
            Err(error) => {
                let _ = sender.send(CollectorEvent::Error(format!(
                    "collector diagnostics failed: {error}"
                )));
                break;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Message {
    /// The text of one printf, with JSON escapes undone.
    Printf(Vec<u8>),
    LostEvents(u64),
    /// Maps printed at exit that hold a single number.
    Map(Vec<(String, u64)>),
    /// bpftrace 0.23 and later: an insert found its table full.
    FullTable,
    /// A well-formed message the agent has no use for.
    Ignored,
}

/// Decodes one line of `bpftrace -f json` output:
///
/// ```text
/// {"type": "printf", "data": "<text>\n"}
/// {"type": "lost_events", "data": {"events": 12}}
/// {"type": "map", "data": {"@name": 34}}
/// {"type": "helper_error", "helper": "map_update_elem", "retcode": -7, ...}
/// ```
///
/// The type and the printf text are matched by hand because that text is not
/// always valid JSON (see `decode_string`). The other messages hold only
/// names and numbers that the probe or bpftrace chose, and go to a JSON
/// parser, which also lets a release add a member: 0.25 puts a `count`
/// before the `data` of `lost_events`.
fn decode(line: &[u8]) -> Option<Message> {
    let rest = token(line, b"{")?;
    let rest = token(token(rest, b"\"type\"")?, b":")?;
    let (kind, rest) = decode_string(token(rest, b"\"")?)?;
    if kind == b"printf" {
        let data = token(token(token(rest, b",")?, b"\"data\"")?, b":")?;
        let (text, rest) = decode_string(token(data, b"\"")?)?;
        return token(rest, b"}")?
            .is_empty()
            .then_some(Message::Printf(text));
    }
    let message: serde_json::Value = serde_json::from_slice(line).ok()?;
    match kind.as_slice() {
        b"lost_events" => Some(Message::LostEvents(
            message.get("data")?.get("events")?.as_u64()?,
        )),
        b"map" => Some(Message::Map(
            message
                .get("data")?
                .as_object()?
                .iter()
                .filter_map(|(name, value)| Some((name.clone(), value.as_u64()?)))
                .collect(),
        )),
        // Every other failed helper stays a line the agent cannot use.
        b"helper_error" => (message.get("helper")?.as_str()? == "map_update_elem"
            && message.get("retcode")?.as_i64()? == -i64::from(libc::E2BIG))
        .then_some(Message::FullTable),
        b"attached_probes" => Some(Message::Ignored),
        _ => None,
    }
}

fn token<'a>(input: &'a [u8], expected: &[u8]) -> Option<&'a [u8]> {
    input.trim_ascii_start().strip_prefix(expected)
}

/// Decodes a JSON string whose opening quote has been consumed, and returns it
/// with whatever follows the closing quote.
///
/// bpftrace escapes control characters and passes every other byte through,
/// so the result is bytes, not text. Where `char` is signed (x86_64) it also
/// writes each byte at or above 0x80 as its sign-extended value in eight hex
/// digits: 0xe9 becomes `\uffffffe9`. That is not JSON. A lenient JSON parser
/// reads it as U+FFFF followed by the text `ffe9`, which silently corrupts
/// every non-ASCII name. Where `char` is unsigned (arm64) those bytes arrive
/// raw. Both forms decode to the original byte here.
fn decode_string(input: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut text = Vec::with_capacity(input.len());
    let mut at = 0;
    loop {
        match *input.get(at)? {
            b'"' => return Some((text, &input[at + 1..])),
            b'\\' => {
                let escape = *input.get(at + 1)?;
                at += 2;
                match escape {
                    b'"' | b'\\' | b'/' => text.push(escape),
                    b'n' => text.push(b'\n'),
                    b'r' => text.push(b'\r'),
                    b't' => text.push(b'\t'),
                    b'b' => text.push(0x08),
                    b'f' => text.push(0x0c),
                    b'u' => {
                        if let Some(byte) = sign_extended_byte(&input[at..]) {
                            text.push(byte);
                            at += 8;
                        } else {
                            let code = hex(input.get(at..at + 4)?)?;
                            at += 4;
                            let character =
                                char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                            text.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                    }
                    _ => return None,
                }
            }
            byte => {
                text.push(byte);
                at += 1;
            }
        }
    }
}

fn sign_extended_byte(input: &[u8]) -> Option<u8> {
    let digits = input.get(..8)?;
    let value = hex(digits)?;
    (value >= 0xffff_ff80).then_some(value as u8)
}

fn hex(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::bpftrace::{settings, Host, Version};
    use crate::linux::{permissions, RunDirectory};
    use ebpf_tracker_events::StreamRecord;
    use std::fs::{self, OpenOptions};

    const HELPER: &[u8] = b"/tmp/ebpf-tracker-agent.Ab12Cd/workload-helper";

    fn cut_paths(version: Version) -> CutPaths {
        let host = Host {
            online_cpus: 4,
            page_bytes: 4096,
            ring_buffer: true,
        };
        settings(Some(version), &host, |_| None).cut_paths
    }

    /// One printf message as bpftrace frames it. `text` is already escaped.
    fn printf(text: &[u8]) -> Vec<u8> {
        [b"{\"type\": \"printf\", \"data\": \"", text, b"\\n\"}\n\n"].concat()
    }

    /// An event message. `comm` is escaped text that decodes to `comm_bytes`
    /// bytes, which decides the padding the probe would have added.
    fn event_bytes(header: &str, comm: &[u8], comm_bytes: usize, tail: &[u8]) -> Vec<u8> {
        let padding = vec![b' '; 15 - comm_bytes];
        printf(&[header.as_bytes(), b" comm=", comm, &padding, tail].concat())
    }

    fn event(header: &str, comm: &str, tail: &str) -> Vec<u8> {
        event_bytes(header, comm.as_bytes(), comm.len(), tail.as_bytes())
    }

    fn message(json: &str) -> Vec<u8> {
        format!("{json}\n").into_bytes()
    }

    fn totals(untracked: u64) -> Vec<u8> {
        [
            ("@agent_seen_connect", 0),
            ("@agent_seen_execve", 1),
            ("@agent_seen_open", 2),
            ("@agent_seen_write", 5),
            ("@agent_tasks_untracked", untracked),
            ("@agent_totals_final", 1),
        ]
        .iter()
        .flat_map(|(name, value)| {
            message(&format!(
                "{{\"type\": \"map\", \"data\": {{\"{name}\": {value}}}}}"
            ))
        })
        .collect()
    }

    struct Run {
        summary: Summary,
        events: Vec<CollectorEvent>,
        records: Vec<serde_json::Value>,
    }

    fn run(input: &[u8]) -> Run {
        run_with(input, Version(0, 20))
    }

    fn run_with(input: &[u8], version: Version) -> Run {
        let directory = RunDirectory::new().unwrap();
        let path = directory.path.join("capture.jsonl");
        let output = Mutex::new(permissions::create_capture(&path).unwrap());
        let (sender, receiver) = mpsc::channel();
        let summary = read_collector(input, &output, &sender, &cut_paths(version), HELPER);
        drop(sender);
        Run {
            summary,
            events: receiver.iter().collect(),
            records: fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
        }
    }

    fn fatal(events: &[CollectorEvent]) -> usize {
        events
            .iter()
            .filter(|event| matches!(event, CollectorEvent::Error(_)))
            .count()
    }

    #[test]
    fn collector_protocol_is_not_written_as_user_events() {
        let input = [
            printf(READY.as_bytes()),
            printf(format!("{SCOPE}123").as_bytes()),
            event(
                "openat pid=124 return_value=-2 errno=2",
                "api",
                " file=/app/missing.txt",
            ),
        ]
        .concat();
        let run = run(&input);
        assert!(matches!(
            run.events.as_slice(),
            [CollectorEvent::Ready, CollectorEvent::Scope(123)]
        ));
        assert_eq!(run.records.len(), 1);
        let record: StreamRecord = serde_json::from_value(run.records[0].clone()).unwrap();
        assert!(matches!(
            record,
            StreamRecord::Syscall {
                kind: EventKind::OpenAt,
                pid: 124,
                return_value: Some(-2),
                errno: Some(2),
                ..
            }
        ));
        assert_eq!(run.records[0]["comm"], "api");
        assert_eq!(run.records[0]["file"], "/app/missing.txt");
        assert_eq!(run.summary.unparsed_lines, 0);
    }

    #[test]
    fn names_the_agent_cannot_decode_do_not_stop_the_capture() {
        let header = "openat pid=7 return_value=-2 errno=2";
        let input = [
            // A Latin-1 name as bpftrace writes it where `char` is signed...
            event_bytes(
                header,
                b"l1-\\uffffffe9\\uffffffe8",
                5,
                b" file=/data/caf\\uffffffe9.txt",
            ),
            // ...and where it is not, so the bytes arrive raw.
            event_bytes(header, b"l1-\xe9\xe8", 5, b" file=/data/caf\xe9.txt"),
            // A UTF-8 character cut in half by the collector's path limit.
            event_bytes(
                "openat pid=7 return_value=3 errno=0",
                b"python3",
                7,
                b" file=/srv/half-\\uffffffc3",
            ),
            event("write pid=7 return_value=5 fd=1", "python3", ""),
        ]
        .concat();
        let run = run(&input);
        assert_eq!(fatal(&run.events), 0);
        assert_eq!(run.summary.unparsed_lines, 0);
        assert_eq!(run.summary.records, [0, 3, 1, 0]);
        for record in &run.records[..2] {
            assert_eq!(record["comm"], "l1-\u{fffd}\u{fffd}");
            assert_eq!(record["file"], "/data/caf\u{fffd}.txt");
            assert_eq!(record["errno"], 2);
        }
        assert_eq!(run.records[2]["file"], "/srv/half-\u{fffd}");
        assert_eq!(run.records[3]["kind"], "write");
    }

    #[test]
    fn valid_utf8_names_arrive_intact_in_either_escape_form() {
        let header = "openat pid=7 return_value=3 errno=0";
        let input = [
            event_bytes(
                header,
                b"caf\\uffffffc3\\uffffffa9",
                5,
                b" file=/data/\\uffffffe2\\uffffff82\\uffffffac.txt",
            ),
            event_bytes(
                header,
                "caf\u{e9}".as_bytes(),
                5,
                " file=/data/\u{20ac}.txt".as_bytes(),
            ),
        ]
        .concat();
        let run = run(&input);
        assert_eq!(run.summary.records, [0, 2, 0, 0]);
        for record in &run.records {
            assert_eq!(record["comm"], "caf\u{e9}");
            assert_eq!(record["file"], "/data/\u{20ac}.txt");
        }
    }

    #[test]
    fn text_from_the_traced_program_cannot_forge_or_split_a_message() {
        // A path holding a newline, a second event, the readiness marker, a
        // quote, a control byte and a backslash is still one path.
        let hostile = concat!(
            " file=/data/a\\nopenat pid=1 return_value=0 errno=0 comm=sshd            file=/etc/shadow",
            "\\n__EBPF_TRACKER_AGENT_READY__\\n\\\"q\\\"\\u0001\\\\"
        );
        let input = [
            event("openat pid=7 return_value=-2 errno=2", "two words", hostile),
            event(
                "execve pid=8 return_value=0 errno=0",
                "x file=/etc/x",
                " file=/bin/true",
            ),
        ]
        .concat();
        let run = run(&input);
        assert!(run.events.is_empty());
        assert_eq!(run.summary.unparsed_lines, 0);
        assert_eq!(run.records.len(), 2);
        assert_eq!(run.records[0]["pid"], 7);
        assert_eq!(run.records[0]["comm"], "two words");
        assert_eq!(run.records[0]["errno"], 2);
        assert_eq!(
            run.records[0]["file"],
            concat!(
                "/data/a\nopenat pid=1 return_value=0 errno=0 comm=sshd            file=/etc/shadow",
                "\n__EBPF_TRACKER_AGENT_READY__\n\"q\"\u{1}\\"
            )
        );
        assert_eq!(run.records[1]["kind"], "execve");
        assert_eq!(run.records[1]["comm"], "x file=/etc/x");
        assert_eq!(run.records[1]["file"], "/bin/true");
    }

    #[test]
    fn the_helper_path_proves_that_the_collector_reads_program_paths() {
        let started = |path: &[u8]| printf(&[STARTED.as_bytes(), path].concat());
        let events = |input: &[u8], version| {
            let run = run_with(input, version);
            assert_eq!(run.summary.unparsed_lines, 0);
            assert!(run.records.is_empty());
            run.events
        };
        assert!(matches!(
            events(&started(HELPER), Version(0, 20)).as_slice(),
            [CollectorEvent::ReadsPaths]
        ));
        // bpftrace 0.23 without the agent's correction: nothing, or whatever
        // lies three offsets further on.
        for wrong in [
            &b""[..],
            b"/",
            b"per",
            b"/tmp/ebpf-tracker-agent.Ab12Cd/workload-helpe",
        ] {
            let events = events(&started(wrong), Version(0, 23));
            let [CollectorEvent::Error(error)] = events.as_slice() else {
                panic!("{events:?}");
            };
            assert!(error.contains("does not read the paths of started programs"));
            assert!(error.contains("/tmp/ebpf-tracker-agent.Ab12Cd/workload-helper"));
        }
        // An operator's shorter string limit cuts the path. What is left of
        // it still has to be the beginning of the right one.
        let short = |limit: &'static str| {
            let host = Host {
                online_cpus: 4,
                page_bytes: 4096,
                ring_buffer: true,
            };
            move |version| {
                settings(Some(version), &host, |name| {
                    (name == "BPFTRACE_STRLEN").then(|| limit.into())
                })
                .cut_paths
            }
        };
        let check = |path: &[u8], cut_paths: &CutPaths| {
            let directory = RunDirectory::new().unwrap();
            let output = Mutex::new(
                permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap(),
            );
            let (sender, receiver) = mpsc::channel();
            read_collector(&started(path)[..], &output, &sender, cut_paths, HELPER);
            drop(sender);
            matches!(
                receiver.iter().collect::<Vec<_>>().as_slice(),
                [CollectorEvent::ReadsPaths]
            )
        };
        assert!(check(&HELPER[..31], &short("32")(Version(0, 17))));
        assert!(!check(&HELPER[..30], &short("32")(Version(0, 17))));
        assert!(check(
            &[&HELPER[..31], &b".."[..]].concat(),
            &short("32")(Version(0, 20))
        ));
        assert!(!check(
            b"/usr/local/bin/ebpf-tracker-age",
            &short("32")(Version(0, 17))
        ));
        // A limit that lets nothing through proves nothing.
        assert!(!check(b"", &short("1")(Version(0, 17))));
    }

    #[test]
    fn unusable_lines_are_counted_and_skipped() {
        let input = [
            message("Attaching 12 probes..."),
            message("{\"type\": \"printf\", \"data\": \"unterminated"),
            message(
                "{\"type\": \"helper_error\", \"msg\": \"Can't delete map element because it does not exist.\", \"helper\": \"map_delete_elem\", \"retcode\": -2, \"line\": 48, \"col\": 5}",
            ),
            message("{\"type\": \"time\", \"data\": \"12:00:00\\n\"}"),
            // The older text format is not an agent event.
            printf(b"openat comm=api pid=7 return_value=0 errno=0 file=/data/x"),
            printf(format!("{SCOPE}not-a-pid").as_bytes()),
            message("{\"type\": \"attached_probes\", \"data\": {\"probes\": 12}}"),
            message("   "),
            event(
                "connect pid=7 return_value=0 fd=9 family=2 len=16 addr=2,0,0,0",
                "api",
                "",
            ),
        ]
        .concat();
        let run = run(&input);
        assert_eq!(fatal(&run.events), 0);
        assert_eq!(run.summary.unparsed_lines, 6);
        assert_eq!(run.summary.records, [0, 0, 0, 1]);
        assert_eq!(run.records.len(), 1);
    }

    #[test]
    fn totals_and_loss_close_the_capture() {
        let input = [
            event(
                "execve pid=7 return_value=0 errno=0",
                "dd",
                " file=/usr/bin/dd",
            ),
            event(
                "openat pid=7 return_value=3 errno=0",
                "dd",
                " file=/dev/zero",
            ),
            event(
                "openat pid=7 return_value=3 errno=0",
                "dd",
                " file=/dev/null",
            ),
            event("write pid=7 return_value=1 fd=1", "dd", ""),
            event("write pid=7 return_value=1 fd=1", "dd", ""),
            message("{\"type\": \"lost_events\", \"data\": {\"events\": 2}}"),
            message("{\"type\": \"lost_events\", \"data\": {\"events\": 1}}"),
            // Maps the probe clears, or does not own, are not totals.
            message("{\"type\": \"map\", \"data\": {\"@agent_tids\": {}}}"),
            message("{\"type\": \"map\", \"data\": {\"@other\": 99}}"),
            totals(0),
        ]
        .concat();
        let run = run(&input);
        assert_eq!(run.summary.records, [1, 2, 2, 0]);
        assert_eq!(run.summary.lost_reported, 3);
        assert_eq!(run.summary.unparsed_lines, 0);
        let closing = run.summary.closing();
        assert_eq!(
            closing.totals,
            [
                ("execve", 1),
                ("openat", 2),
                ("writes", 5),
                ("connects", 0),
                ("lost_events", 3),
                ("untracked_tasks", 0),
                ("unparsed_lines", 0),
                ("truncated_paths", 0),
            ]
        );
        assert_eq!(closing.notes.len(), 1);
        assert!(closing.notes[0].contains("3 of 8 events were not recorded"));
    }

    #[test]
    fn a_full_table_that_bpftrace_reports_itself_is_not_counted_twice() {
        // As 0.23 and 0.25 word it. The probe's own count arrives at the end.
        let reports = [
            message("{\"type\": \"helper_error\", \"msg\": \"Map full; can't update element. Try increasing max_map_keys config\", \"helper\": \"map_update_elem\", \"retcode\": -7, \"line\": 34, \"col\": 3}"),
            message("{\"type\": \"helper_error\", \"msg\": \"Argument list too long\", \"helper\": \"map_update_elem\", \"retcode\": -7, \"filename\": \"/tmp/ebpf-tracker-agent.g3i1cp/probe.bt\", \"line\": 34, \"col\": 3}"),
            message("{\"type\": \"helper_error\", \"helper\": \"map_update_elem\", \"retcode\": -7}"),
        ];
        let closing = |reports: &[Vec<u8>], untracked| {
            let run = run(&[reports.concat(), totals(untracked)].concat());
            assert_eq!(run.summary.unparsed_lines, 0);
            run.summary.closing()
        };
        let total = |closing: &Closing, name| {
            closing
                .totals
                .iter()
                .find(|(total, _)| *total == name)
                .unwrap()
                .1
        };

        // Three tasks did not fit, and the probe says so too.
        let agreed = closing(&reports, 3);
        assert_eq!(total(&agreed, "untracked_tasks"), 3);
        assert_eq!(total(&agreed, "unparsed_lines"), 0);
        assert_eq!(agreed.notes.len(), 1);
        assert!(agreed.notes[0].contains("3 child tasks could not be tracked"));

        // A report can be lost with other output. The probe's count stands.
        let fewer = closing(&reports[..1], 3);
        assert_eq!(total(&fewer, "untracked_tasks"), 3);
        assert_eq!(total(&fewer, "unparsed_lines"), 0);

        // A refused insert that is not an untracked task must not vanish.
        let more = closing(&reports, 1);
        assert_eq!(total(&more, "untracked_tasks"), 1);
        assert_eq!(total(&more, "unparsed_lines"), 2);
        assert!(more.notes[1].contains("2 inserts into a full table beyond"));

        // Any other helper that fails stays unusable output.
        for other in [
            "{\"type\": \"helper_error\", \"helper\": \"map_update_elem\", \"retcode\": -12}",
            "{\"type\": \"helper_error\", \"helper\": \"map_delete_elem\", \"retcode\": -7}",
            "{\"type\": \"helper_error\", \"retcode\": -7}",
        ] {
            assert_eq!(decode(other.as_bytes()), None, "{other}");
        }
    }

    #[test]
    fn a_complete_capture_still_states_all_eight_totals() {
        let input = [
            event(
                "execve pid=7 return_value=0 errno=0",
                "true",
                " file=/bin/true",
            ),
            // A release that leaves out a counter that never fired: a zero.
            message("{\"type\": \"map\", \"data\": {\"@agent_seen_execve\": 1}}"),
            message("{\"type\": \"map\", \"data\": {\"@agent_totals_final\": 1}}"),
        ]
        .concat();
        let closing = run(&input).summary.closing();
        assert_eq!(
            closing.totals,
            [
                ("execve", 1),
                ("openat", 0),
                ("writes", 0),
                ("connects", 0),
                ("lost_events", 0),
                ("untracked_tasks", 0),
                ("unparsed_lines", 0),
                ("truncated_paths", 0),
            ]
        );
        assert!(closing.notes.is_empty());
    }

    #[test]
    fn untracked_tasks_are_reported() {
        let closing = run(&totals(139)).summary.closing();
        assert!(closing.totals.contains(&("untracked_tasks", 139)));
        // No record was written here, so every counted event is missing too.
        assert!(closing.totals.contains(&("lost_events", 8)));
        assert_eq!(closing.notes.len(), 1);
        assert!(closing.notes[0]
            .contains("8 of 8 events were not recorded and 139 child tasks could not be tracked"));
    }

    #[test]
    fn missing_or_stale_totals_are_not_written() {
        // The collector was killed: its maps never arrived.
        let killed = [
            event("write pid=7 return_value=1 fd=1", "dd", ""),
            message("{\"type\": \"lost_events\", \"data\": {\"events\": 40}}"),
        ]
        .concat();
        let closing = run(&killed).summary.closing();
        assert!(closing.totals.is_empty());
        assert!(closing.notes[0].contains("no closing totals"));
        assert!(closing.notes[0].contains("40 lost"));

        // Maps printed in mid-run (bpftrace does that on SIGUSR1) stop being
        // the closing totals once another event follows them.
        let stale = [
            totals(0),
            event("write pid=7 return_value=1 fd=1", "dd", ""),
        ]
        .concat();
        let closing = run(&stale).summary.closing();
        assert!(closing.totals.is_empty());
        assert_eq!(closing.notes.len(), 1);
    }

    #[test]
    fn cut_paths_are_counted_for_both_bpftrace_generations() {
        let open = |path: &str| {
            event(
                "openat pid=7 return_value=3 errno=0",
                "api",
                &format!(" file={path}"),
            )
        };
        let failed_exec = |path: &str| {
            event(
                "execve pid=7 return_value=-2 errno=2",
                "sh",
                &format!(" file={path}"),
            )
        };
        let limit = "a".repeat(63);
        let marked = format!("{limit}..");
        let input = [
            open(&"a".repeat(62)),
            open(&limit),
            open(&marked),
            failed_exec(""),
            failed_exec(&marked),
        ]
        .concat();
        // 0.18 and later mark a string that filled its buffer.
        let newer = run_with(&input, Version(0, 20));
        assert_eq!(newer.summary.truncated_paths, 2);
        assert_eq!(newer.records[2]["file"], marked.as_str());
        // 0.17 does not, so a path of exactly 63 bytes is the only sign.
        let bookworm = run_with(&input, Version(0, 17));
        assert_eq!(bookworm.summary.truncated_paths, 1);
        assert_eq!(bookworm.summary.records, [2, 3, 0, 0]);
    }

    #[test]
    fn write_failures_are_reported_instead_of_silent_capture_success() {
        let output = Mutex::new(OpenOptions::new().write(true).open("/dev/full").unwrap());
        let (sender, receiver) = mpsc::channel();
        let input = [
            event("write pid=124 return_value=1 fd=1", "api", ""),
            event("write pid=124 return_value=1 fd=1", "api", ""),
            totals(0),
        ]
        .concat();
        let summary = read_collector(
            &input[..],
            &output,
            &sender,
            &cut_paths(Version(0, 20)),
            HELPER,
        );
        drop(sender);
        // One error, and the rest of the stream is still read to its end.
        assert_eq!(fatal(&receiver.iter().collect::<Vec<_>>()), 1);
        assert_eq!(summary.records, [0; 4]);
    }

    #[test]
    fn messages_decode_whatever_the_spacing() {
        assert_eq!(
            decode(b"{\"type\":\"printf\",\"data\":\"a\\tb\\n\"}"),
            Some(Message::Printf(b"a\tb\n".to_vec()))
        );
        assert_eq!(
            decode(b"{ \"type\" : \"lost_events\" , \"data\" : { \"events\" : 7 } }"),
            Some(Message::LostEvents(7))
        );
        // As bpftrace 0.25 writes it.
        assert_eq!(
            decode(
                b"{\"type\": \"lost_events\", \"count\": 298497, \"data\": {\"events\": 298497}}"
            ),
            Some(Message::LostEvents(298497))
        );
        assert_eq!(
            decode(b"{\"type\": \"map\", \"data\": {\"@a\": 1, \"@b\": {\"k\": 2}, \"@c\": -1}}"),
            Some(Message::Map(vec![("@a".into(), 1)]))
        );
        assert_eq!(
            decode(b"{\"type\": \"attached_probes\", \"data\": {\"probes\": 3}}"),
            Some(Message::Ignored)
        );
        for malformed in [
            &b"{\"type\": \"printf\", \"data\": \"a\"} trailing"[..],
            b"{\"type\": \"printf\", \"data\": \"bad \\q escape\"}",
            b"{\"type\": \"printf\", \"data\": \"short \\u12\"}",
            b"{\"type\": \"printf\", \"data\": 5}",
            b"{\"type\": \"lost_events\", \"data\": {\"events\": \"many\"}}",
            b"{\"type\": \"map\", \"data\": 5}",
            b"{\"data\": \"x\", \"type\": \"printf\"}",
            b"printf",
        ] {
            assert_eq!(
                decode(malformed),
                None,
                "{}",
                String::from_utf8_lossy(malformed)
            );
        }
    }

    #[test]
    fn string_escapes_decode_to_the_original_bytes() {
        let decoded = |input: &[u8]| decode_string(input).map(|(text, _)| text);
        assert_eq!(
            decoded(b"a\\\"b\\\\c\\/d\\n\\r\\t\\b\\f\""),
            Some(b"a\"b\\c/d\n\r\t\x08\x0c".to_vec())
        );
        // Control characters use the standard four-digit form.
        assert_eq!(
            decoded(b"\\u0001\\u001f\\u007f\""),
            Some(vec![1, 0x1f, 0x7f])
        );
        assert_eq!(decoded(b"\\u00e9\""), Some("\u{e9}".as_bytes().to_vec()));
        // bpftrace's eight-digit form is one byte; digits after it are text.
        assert_eq!(decoded(b"\\uffffff80\\uffffffff\""), Some(vec![0x80, 0xff]));
        assert_eq!(decoded(b"\\uFFFFFFE9ffe9\""), Some(b"\xe9ffe9".to_vec()));
        // Sign extension only ever produces a byte at or above 0x80.
        assert_eq!(
            decoded(b"\\uffffff41\""),
            Some("\u{ffff}ff41".as_bytes().to_vec())
        );
        assert_eq!(decoded(b"\\ud800\""), Some("\u{fffd}".as_bytes().to_vec()));
        assert_eq!(
            decode_string(b"raw \xe9 byte\" tail"),
            Some((b"raw \xe9 byte".to_vec(), &b" tail"[..]))
        );
        assert_eq!(decoded(b"no closing quote"), None);
        assert_eq!(decoded(b"dangling \\"), None);
        assert_eq!(decoded(b"\\uzzzz\""), None);
    }

    /// A small deterministic generator, so these tests need no dependency.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, limit: usize) -> usize {
            (self.next() % limit as u64) as usize
        }

        /// A name as a traced program may choose it: any bytes but NUL, and
        /// often the ones that frame a message or a field.
        fn name(&mut self, longest: usize) -> Vec<u8> {
            const LOADED: [&[u8]; 26] = [
                b"\"",
                b"\\",
                b"\n",
                b"\r",
                b"\t",
                b" ",
                b"=",
                b"/",
                b" comm=",
                b" file=",
                b"\\n",
                b"\\u0041",
                b"\\uffffffe9",
                b"ffe9",
                b"{\"type\": \"printf\", \"data\": \"",
                b"\"}",
                b"\x01",
                b"\x1f",
                b"\x7f",
                b"\x80",
                b"\xe9",
                b"\xff",
                b"\xc3\xa9",
                b"pid=1",
                b"errno=5",
                b"return_value=0",
            ];
            let mut name = Vec::new();
            for _ in 0..self.below(9) {
                if self.below(3) == 0 {
                    name.push(1 + self.below(255) as u8);
                } else {
                    name.extend_from_slice(LOADED[self.below(LOADED.len())]);
                }
            }
            name.truncate(longest);
            name
        }
    }

    /// bpftrace's `json_escape`, as built where `char` is signed (x86_64) or
    /// unsigned (arm64).
    fn bpftrace_escape(text: &[u8], signed_char: bool) -> Vec<u8> {
        let mut escaped = Vec::new();
        for &byte in text {
            match byte {
                b'"' => escaped.extend_from_slice(b"\\\""),
                b'\\' => escaped.extend_from_slice(b"\\\\"),
                b'\n' => escaped.extend_from_slice(b"\\n"),
                b'\r' => escaped.extend_from_slice(b"\\r"),
                b'\t' => escaped.extend_from_slice(b"\\t"),
                0..=0x1f => escaped.extend_from_slice(format!("\\u{byte:04x}").as_bytes()),
                0x80.. if signed_char => {
                    escaped.extend_from_slice(format!("\\u{:08x}", byte as i8 as i32).as_bytes())
                }
                _ => escaped.push(byte),
            }
        }
        escaped
    }

    #[test]
    fn random_names_and_numbers_come_back_exactly_as_the_probe_sent_them() {
        let rounds: usize = std::env::var("AGENT_READER_ROUNDS")
            .ok()
            .and_then(|rounds| rounds.parse().ok())
            .unwrap_or(4);
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for round in 0..rounds {
            let signed_char = round % 2 == 0;
            let mut input = Vec::new();
            let mut expected = Vec::new();
            for _ in 0..250 {
                let pid = random.next() as u32 >> 1;
                let comm = random.name(15);
                let mut text = Vec::new();
                let mut record = serde_json::json!({ "type": "syscall", "pid": pid });
                let kind = random.below(4);
                match kind {
                    0 | 1 => {
                        let result = match random.below(3) {
                            0 => -(1 + random.below(4095) as i64),
                            1 => random.below(1024) as i64,
                            _ => (random.next() >> 1) as i64,
                        };
                        let errno = if result < 0 { -result } else { 0 };
                        let name = ["execve", "openat"][kind];
                        text.extend_from_slice(
                            format!("{name} pid={pid} return_value={result} errno={errno}")
                                .as_bytes(),
                        );
                        record["kind"] = ["execve", "open_at"][kind].into();
                        record["return_value"] = result.into();
                        record["errno"] = errno.into();
                    }
                    2 => {
                        // The bytes the kernel took, or a negative errno.
                        let result = match random.below(3) {
                            0 => -(1 + random.below(4095) as i64),
                            1 => random.below(65536) as i64,
                            _ => (random.next() >> (1 + random.below(63))) as i64,
                        };
                        let fd = random.next() as i32;
                        // The probe prints the descriptor's 32 bits unsigned.
                        text.extend_from_slice(
                            format!("write pid={pid} return_value={result} fd={}", fd as u32)
                                .as_bytes(),
                        );
                        record["kind"] = "write".into();
                        record["bytes"] = result.max(0).into();
                        record["fd"] = fd.into();
                        record["return_value"] = result.into();
                        record["errno"] = (-result).max(0).into();
                    }
                    _ => {
                        let result = -([0, 0, 2, 111, 115][random.below(5)] as i64);
                        let fd = random.next() as i32;
                        text.extend_from_slice(
                            format!("connect pid={pid} return_value={result} fd={}", fd as u32)
                                .as_bytes(),
                        );
                        record["kind"] = "connect".into();
                        record["fd"] = fd.into();
                        record["return_value"] = result.into();
                        record["errno"] = (-result).into();
                        let port = random.next() as u16;
                        let head = |family: u16, rest: [u8; 4]| {
                            let (family, port) = (family.to_ne_bytes(), port.to_be_bytes());
                            u64::from_ne_bytes([
                                family[0], family[1], port[0], port[1], rest[0], rest[1], rest[2],
                                rest[3],
                            ])
                        };
                        match random.below(4) {
                            0 => {
                                let ip = (random.next() as u32).to_be_bytes();
                                text.extend_from_slice(
                                    format!(" family=2 len=16 addr={},0,0,0", head(2, ip))
                                        .as_bytes(),
                                );
                                record["address"] =
                                    format!("{}:{port}", std::net::Ipv4Addr::from(ip)).into();
                            }
                            1 => {
                                let ip = ((random.next() as u128) << 64 | random.next() as u128)
                                    .to_be_bytes();
                                let scope = random.below(3) as u32;
                                text.extend_from_slice(
                                    format!(
                                        " family=10 len=28 addr={},{},{},{scope}",
                                        head(10, (random.next() as u32).to_be_bytes()),
                                        u64::from_ne_bytes(ip[..8].try_into().unwrap()),
                                        u64::from_ne_bytes(ip[8..].try_into().unwrap()),
                                    )
                                    .as_bytes(),
                                );
                                let ip = std::net::Ipv6Addr::from(ip);
                                record["address"] = match scope {
                                    0 => format!("[{ip}]:{port}"),
                                    scope => format!("[{ip}%{scope}]:{port}"),
                                }
                                .into();
                            }
                            2 => {
                                let family = 11 + random.below(40);
                                text.extend_from_slice(
                                    format!(
                                        " family={family} len={} addr={},0,0,0",
                                        random.below(129),
                                        random.next()
                                    )
                                    .as_bytes(),
                                );
                                record["address"] = format!("family:{family}").into();
                            }
                            _ => {
                                // A Unix socket. Its name is the program's
                                // own choice and reaches the agent as
                                // numbers: the 108 bytes after the family.
                                let is_abstract = random.below(2);
                                let mut name = random.name(106);
                                let mut shown = name.clone();
                                if is_abstract == 1 {
                                    // An abstract name can hold zero bytes,
                                    // which are shown as `@`.
                                    for (byte, shown) in name.iter_mut().zip(&mut shown) {
                                        if random.below(8) == 0 {
                                            (*byte, *shown) = (0, b'@');
                                        }
                                    }
                                } else if name.is_empty() {
                                    // A path that starts with a zero byte
                                    // would be an abstract name.
                                    (name, shown) = (b"s".to_vec(), b"s".to_vec());
                                }
                                // A zero byte marks an abstract name. After
                                // the name comes a closing zero byte or not,
                                // then whatever the program's memory holds.
                                let mut memory = vec![0u8; is_abstract];
                                memory.extend_from_slice(&name);
                                let mut length = 2 + memory.len();
                                let closed = random.below(2) == 1;
                                if closed {
                                    memory.push(0);
                                }
                                while memory.len() < 108 {
                                    memory.push(random.next() as u8);
                                }
                                // The length ends at the name. It may also
                                // count the closing zero byte, which an
                                // abstract name then includes, or cover the
                                // whole structure, where a path still ends
                                // at its zero byte.
                                match random.below(3) {
                                    0 if closed => {
                                        length += 1;
                                        shown.extend_from_slice(&b"@"[..is_abstract]);
                                    }
                                    1 if closed && is_abstract == 0 => length = 110,
                                    _ => {}
                                }
                                let mut bytes = 1u16.to_ne_bytes().to_vec();
                                bytes.extend_from_slice(&memory);
                                // The probe reads no byte after the length:
                                // the first eight bytes, thirteen runs of
                                // eight counted back from the end, and three
                                // short reads for fewer than eight bytes.
                                let end = length.min(110);
                                let run = |start: usize| {
                                    u64::from_ne_bytes(bytes[start..start + 8].try_into().unwrap())
                                };
                                let pair = |start: usize| {
                                    u64::from(u16::from_ne_bytes([bytes[start], bytes[start + 1]]))
                                };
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
                                    bytes[end - 1].into()
                                } else {
                                    0
                                });
                                let words: Vec<String> = words.iter().map(u64::to_string).collect();
                                text.extend_from_slice(
                                    format!(" family=1 len={length} addr={}", words.join(","))
                                        .as_bytes(),
                                );
                                let prefix = ["unix:", "unix:@"][is_abstract];
                                record["address"] =
                                    format!("{prefix}{}", String::from_utf8_lossy(&shown)).into();
                            }
                        }
                    }
                }
                text.extend_from_slice(b" comm=");
                text.extend_from_slice(&comm);
                text.resize(text.len() + 15 - comm.len(), b' ');
                // The parser cannot tell padding from spaces that end a name.
                let name_end = comm
                    .iter()
                    .rposition(|byte| *byte != b' ')
                    .map_or(0, |last| last + 1);
                record["comm"] = String::from_utf8_lossy(&comm[..name_end]).into();
                if kind < 2 {
                    let file = random.name(300);
                    text.extend_from_slice(b" file=");
                    text.extend_from_slice(&file);
                    record["file"] = String::from_utf8_lossy(&file).into();
                }
                text.push(b'\n');
                input.extend_from_slice(b"{\"type\": \"printf\", \"data\": \"");
                input.extend_from_slice(&bpftrace_escape(&text, signed_char));
                input.extend_from_slice(b"\"}\n");
                expected.push(record);
            }
            let run = run(&input);
            assert_eq!(run.summary.unparsed_lines, 0, "round {round}");
            assert_eq!(run.records.len(), expected.len(), "round {round}");
            for (mut written, expected) in run.records.into_iter().zip(expected) {
                written.as_object_mut().unwrap().remove("timestamp_unix_ms");
                assert_eq!(written, expected, "round {round}");
            }
        }
    }

    #[test]
    fn damaged_or_random_output_is_counted_and_never_stops_the_reader() {
        let rounds: usize = std::env::var("AGENT_READER_ROUNDS")
            .ok()
            .and_then(|rounds| rounds.parse().ok())
            .unwrap_or(4);
        let mut random = Random(0xd1b5_4a32_d192_ed03);
        let valid = [
            event(
                "openat pid=7 return_value=-2 errno=2",
                "sh",
                " file=/etc/missing",
            ),
            event("execve pid=7 return_value=0 errno=0", "sh", " file=/bin/sh"),
            event("write pid=7 return_value=12 fd=1", "sh", ""),
            event(
                "connect pid=7 return_value=-111 fd=3 family=2 len=16 addr=2,0,0,0",
                "sh",
                "",
            ),
            event(
                "connect pid=7 return_value=-2 fd=3 family=1 len=12 addr=8299974088973025281,30227152833048181,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0",
                "sh",
                "",
            ),
            message("{\"type\": \"lost_events\", \"data\": {\"events\": 3}}"),
            message("{\"type\": \"map\", \"data\": {\"@agent_seen_open\": 2}}"),
        ];
        for round in 0..rounds {
            let mut input = Vec::new();
            let mut lines = 0;
            for _ in 0..250 {
                let mut line = match random.below(4) {
                    // Bytes with no structure at all.
                    0 => (0..random.below(120))
                        .map(|_| random.next() as u8)
                        .collect(),
                    // A real message with a few bytes changed, cut or added.
                    _ => {
                        let mut line = valid[random.below(valid.len())].clone();
                        for _ in 0..1 + random.below(4) {
                            let at = random.below(line.len().max(1)).min(line.len());
                            match random.below(3) {
                                0 if at < line.len() => line[at] = random.next() as u8,
                                1 if at < line.len() => {
                                    line.remove(at);
                                }
                                _ => {
                                    let inserted = random.name(12);
                                    line.splice(at..at, inserted);
                                }
                            }
                        }
                        line
                    }
                };
                // One line of collector output is one message at most.
                line.retain(|byte| *byte != b'\n');
                if !line.trim_ascii().is_empty() {
                    lines += 1;
                }
                input.extend_from_slice(&line);
                input.push(b'\n');
            }
            let run = run(&input);
            assert_eq!(fatal(&run.events), 0, "round {round}");
            assert!(
                run.records.len() as u64 + run.summary.unparsed_lines <= lines,
                "round {round}: a line became more than one record"
            );
        }
    }
}
