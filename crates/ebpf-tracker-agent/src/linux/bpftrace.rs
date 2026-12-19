//! What the agent has to know about the bpftrace it drives: the probe script,
//! and the settings whose names and meaning changed between releases.
//!
//! Bookworm ships 0.17. Each threshold below was read in the bpftrace source
//! for that release. The probe and the agent were run against 0.17, 0.20, 0.23
//! and 0.25.

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Stdio};

pub(super) const PROGRAM: &str = "/usr/bin/bpftrace";

const PROBE: &str = include_str!("../probe.bt");
const OPEN_PROBE: &str = include_str!("../probe-open.bt");
const WRITE_PROBE: &str = include_str!("../probe-write.bt");

/// Syscalls that open a file by path, with the tracepoint field that holds it.
/// `openat` is checked at startup. The others are hooked where the kernel has
/// them: arm64, for one, has neither `open` nor `creat`.
const OPEN_SYSCALLS: &[(&str, &str)] = &[
    ("openat", "filename"),
    ("open", "filename"),
    ("openat2", "filename"),
    ("creat", "pathname"),
];

/// Syscalls that send bytes to a descriptor and return how many were taken.
/// `write` is checked at startup. A socket send from the C library is `sendto`
/// or `sendmsg`, and a vectored write is `writev`; none of them is `write`.
///
/// Not in the list: `sendmmsg`, which returns a count of messages, and
/// `sendfile`, `splice` and `copy_file_range`, which move bytes between two
/// descriptors without passing through the program.
const WRITE_SYSCALLS: &[&str] = &[
    "write", "pwrite64", "writev", "pwritev", "pwritev2", "sendto", "sendmsg",
];

/// Entries in each probe map. The task table is the one that fills: a child
/// forked while it is full is not traced. bpftrace's default is 4,096.
const MAP_KEYS: u64 = 32_768;
/// Memory for events waiting to be read by bpftrace. Events that arrive while
/// it is full are lost, so this is what absorbs a burst.
const BUFFER_BYTES: u64 = 16 << 20;
/// bpftrace's own default, in pages. Never go below it.
const DEFAULT_BUFFER_PAGES: u64 = 64;

const MAP_KEYS_NAME: &str = "BPFTRACE_MAX_MAP_KEYS";
const MAP_KEYS_OLD_NAME: &str = "BPFTRACE_MAP_KEYS_MAX";
const STRLEN_NAME: &str = "BPFTRACE_MAX_STRLEN";
const STRLEN_OLD_NAME: &str = "BPFTRACE_STRLEN";
const BUFFER_PAGES_NAME: &str = "BPFTRACE_PERF_RB_PAGES";
const TRAILER_NAME: &str = "BPFTRACE_STR_TRUNC_TRAILER";

/// How the probe reads the path of a program that has just been started.
const EXEC_PATH: &str = "str(args->filename)";
/// Set by the probe on bpftrace 0.23 once the corrected way of reading that
/// path has shown the path of the agent's own helper.
const PATH_CORRECTED: &str = "@agent_path_corrected";

/// Kernel types that syscall tracepoints name and that bpftrace cannot find
/// without BTF: see `script`.
const NO_BTF_TYPES: &str = "#define rwf_t long\n";

/// What the probe needs on bpftrace 0.23 to find out by itself where the path
/// of a started program is: see `with_path_trial`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PathTrial {
    /// Where the path starts in a `sched_process_exec` event.
    event_offset: u64,
    /// The start of the helper's path, as far as the collector keeps a string.
    expected: String,
}

/// The probe script for this kernel and this bpftrace. `has_syscall` reports
/// whether both the enter and exit tracepoints of an optional syscall exist.
/// `path_trial` is only used where the release needs it. `has_btf` says
/// whether the kernel publishes its types at `/sys/kernel/btf/vmlinux`.
pub(super) fn script(
    version: Option<Version>,
    path_trial: Option<&PathTrial>,
    has_btf: bool,
    has_syscall: impl Fn(&str) -> bool,
) -> String {
    let mut script = String::from(PROBE);
    for (syscall, path_field) in OPEN_SYSCALLS {
        if *syscall == "openat" || has_syscall(syscall) {
            script.push('\n');
            script.push_str(
                &OPEN_PROBE
                    .replace("SYSCALL", syscall)
                    .replace("PATHFIELD", path_field),
            );
        }
    }
    for syscall in WRITE_SYSCALLS {
        if *syscall == "write" || has_syscall(syscall) {
            script.push('\n');
            script.push_str(&WRITE_PROBE.replace("SYSCALL", syscall));
        }
    }
    // Without BTF, bpftrace builds each tracepoint's arguments from its
    // tracefs format, and pwritev2's `rwf_t flags` names a type that is not in
    // bpftrace's headers, so the whole probe failed to compile on kernels
    // built without BTF, Raspberry Pi OS's among them. The probe never reads
    // `flags`; the field is 8 bytes, as every syscall argument is. With BTF the
    // kernel's own typedef is used, which this name would break.
    if !has_btf && has_syscall("pwritev2") {
        script.insert_str(0, NO_BTF_TYPES);
    }
    if version.is_some_and(|version| version >= IGNORED_RESULTS_WARN) {
        script = script.replace("delete(", "_ = delete(");
    }
    if let (Some(SCALED_STRING_OFFSET), Some(trial)) = (version, path_trial) {
        script = with_path_trial(&script, trial);
    }
    script
}

/// bpftrace 0.23 looks for a tracepoint's variable-length string at the
/// event's address plus four times the string's offset, which is three
/// offsets too far. 0.24.0 fixed that, and a 0.23 build may carry the fix. So
/// the probe does not go by the release: when bpftrace starts the agent's
/// helper, it tries the corrected address, and it reads every started
/// program's path from there only if that showed the helper's path. The agent
/// still checks the path that the probe then prints for the helper.
///
/// Each of the two addresses is a fixed distance from the event, in a branch
/// of its own: the kernel refuses a distance that is only known at run time.
fn with_path_trial(script: &str, trial: &PathTrial) -> String {
    let corrected = format!("str(args->filename - {})", 3 * trial.event_offset);
    let mut tried = false;
    let mut result = String::with_capacity(script.len() + 1024);
    for line in script.split_inclusive('\n') {
        let statement = line.trim_start();
        let indent = &line[..line.len() - statement.len()];
        if statement.contains(EXEC_PATH) {
            if !tried {
                tried = true;
                result.push_str(&format!(
                    "{indent}if (strncmp({corrected}, \"{}\", {}) == 0) {{\n{indent}  {PATH_CORRECTED} = 1;\n{indent}}}\n",
                    trial.expected,
                    trial.expected.len()
                ));
            }
            let statement = statement.trim_end();
            result.push_str(&format!(
                "{indent}if ({PATH_CORRECTED}) {{\n{indent}  {}\n{indent}}} else {{\n{indent}  {statement}\n{indent}}}\n",
                statement.replace(EXEC_PATH, &corrected)
            ));
        } else {
            result.push_str(line);
            // Like the tables, the mark is not one of the closing totals.
            if statement.trim_end() == "clear(@agent_tids);" {
                result.push_str(&format!("{indent}clear({PATH_CORRECTED});\n"));
            }
        }
    }
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Version(pub u32, pub u32);

/// Environment names changed, with the old ones kept as deprecated aliases.
const RENAMED_SETTINGS: Version = Version(0, 20);
/// A string that fills its buffer is printed with a trailing `..`.
const TRUNCATION_TRAILER: Version = Version(0, 18);
/// Output moved from one perf buffer per CPU to one shared ring buffer.
const SHARED_RING_BUFFER: Version = Version(0, 19);
/// Strings moved off the BPF stack and the default limit rose from 64 bytes.
const LONG_STRINGS: Version = Version(0, 23);
/// This release looks for a tracepoint's variable-length string at four times
/// its offset in the event, so the path of a started program comes back empty
/// or wrong (bpftrace pull request 4238, fixed in 0.24.0; seen with 0.23.5).
/// Here the probe tries out which address is the right one.
const SCALED_STRING_OFFSET: Version = Version(0, 23);
/// From this release on the agent does not go by how a cut string looks.
/// 0.25 was run: with a limit of 1,024 bytes or more it keeps one byte less
/// than the limit and adds no mark. In a small script a limit below 32 bytes
/// keeps the whole limit and adds `..`, and the kernel refuses limits from 33
/// to 1,023 bytes. The agent's probe loads there with none below 1,024.
/// 0.24 was not run.
const CUT_MARK_VARIES: Version = Version(0, 24);
/// `delete` answers whether it found the entry, and from this release on a
/// script that ignores any answer gets a warning, printed among the events.
/// `_ =` says that the answer is not wanted. Older releases do not know it.
const IGNORED_RESULTS_WARN: Version = Version(0, 25);

/// `None` when bpftrace ran but printed no recognisable version. The agent
/// then uses settings that are safe on every release.
pub(super) fn detect_version() -> io::Result<Option<Version>> {
    let output = Command::new(PROGRAM)
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    Ok(parse_version(&String::from_utf8_lossy(&output.stdout)))
}

fn parse_version(output: &str) -> Option<Version> {
    output.split_whitespace().find_map(|word| {
        let (major, rest) = word.strip_prefix('v').unwrap_or(word).split_once('.')?;
        let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
        Some(Version(major.parse().ok()?, minor.parse().ok()?))
    })
}

pub(super) struct Host {
    pub online_cpus: u64,
    pub page_bytes: u64,
    /// The kernel has BPF ring buffers (Linux 5.8). bpftrace falls back to
    /// per-CPU perf buffers without them.
    pub ring_buffer: bool,
}

impl Host {
    pub(super) fn current(ring_buffer: bool) -> Self {
        let positive = |name| u64::try_from(unsafe { libc::sysconf(name) }).unwrap_or(0);
        Self {
            online_cpus: positive(libc::_SC_NPROCESSORS_ONLN).max(1),
            page_bytes: match positive(libc::_SC_PAGESIZE) {
                0 => 4096,
                bytes => bytes,
            },
            ring_buffer,
        }
    }
}

/// How a pathname looks when it reached the collector's string limit. A path
/// of exactly that length cannot be told from a longer one that was cut.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CutPaths {
    limit: usize,
    trailers: Vec<Vec<u8>>,
    /// The release does not mark a cut string in one fixed way, so every path
    /// that reaches the limit counts, marked or not.
    any_at_limit: bool,
}

impl CutPaths {
    pub(super) fn matches(&self, path: &[u8]) -> bool {
        self.kept(path).next().is_some()
    }

    /// What may be left of a path that reached the limit, without the mark.
    fn kept<'a>(&'a self, path: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        let unmarked = self.any_at_limit.then_some(path);
        self.trailers
            .iter()
            .filter_map(move |trailer| path.strip_suffix(&trailer[..]))
            .chain(unmarked)
            .filter(move |kept| match self.any_at_limit {
                true => kept.len() >= self.limit,
                false => kept.len() == self.limit,
            })
    }

    /// What the probe can hold against the path of the helper that bpftrace
    /// starts: as much of that path as the collector keeps of a string.
    /// `None` when the kernel's event has no layout the agent knows, or when
    /// the text could not stand between quotes in the script as it is.
    pub(super) fn path_trial(&self, event_offset: Option<u64>, helper: &[u8]) -> Option<PathTrial> {
        let kept = &helper[..helper.len().min(self.limit)];
        let plain = |byte: &u8| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\');
        if kept.is_empty() || !kept.iter().all(plain) {
            return None;
        }
        Some(PathTrial {
            event_offset: event_offset?,
            expected: String::from_utf8(kept.to_vec()).ok()?,
        })
    }

    /// Whether the collector read `expected`: all of it, or as much of it as
    /// its string limit lets through.
    pub(super) fn same_path(&self, read: &[u8], expected: &[u8]) -> bool {
        read == expected
            || self
                .kept(read)
                .any(|kept| !kept.is_empty() && expected.starts_with(kept))
    }
}

pub(super) struct Settings {
    /// Variables the agent adds to the collector's environment. The workload
    /// helper removes the same names again before it starts the application.
    pub env: Vec<(&'static str, String)>,
    pub cut_paths: CutPaths,
}

/// Chooses the map and buffer sizes, leaving alone whatever the operator has
/// already set, and works out how this bpftrace marks a path it had to cut.
pub(super) fn settings(
    version: Option<Version>,
    host: &Host,
    var: impl Fn(&str) -> Option<OsString>,
) -> Settings {
    let at_least = |release| version.map(|version| version >= release);
    let mut env = Vec::new();

    // An unknown release gets both spellings: new releases warn about the old
    // name and old releases ignore the new one.
    let (map_reads, map_sets): (&[&str], &[&'static str]) = match at_least(RENAMED_SETTINGS) {
        Some(true) => (&[MAP_KEYS_NAME, MAP_KEYS_OLD_NAME], &[MAP_KEYS_NAME]),
        Some(false) => (&[MAP_KEYS_OLD_NAME], &[MAP_KEYS_OLD_NAME]),
        None => (
            &[MAP_KEYS_NAME, MAP_KEYS_OLD_NAME],
            &[MAP_KEYS_NAME, MAP_KEYS_OLD_NAME],
        ),
    };
    if map_reads.iter().all(|name| var(name).is_none()) {
        env.extend(map_sets.iter().map(|name| (*name, MAP_KEYS.to_string())));
    }

    if var(BUFFER_PAGES_NAME).is_none() {
        // The same variable sizes one shared ring buffer on newer releases and
        // one perf buffer per CPU on older ones, so split the budget there.
        let budget =
            floor_power_of_two(BUFFER_BYTES / host.page_bytes.max(1)).max(DEFAULT_BUFFER_PAGES);
        let shared = at_least(SHARED_RING_BUFFER) == Some(true) && host.ring_buffer;
        let pages = if shared {
            budget
        } else {
            floor_power_of_two(budget / host.online_cpus.max(1)).clamp(DEFAULT_BUFFER_PAGES, budget)
        };
        env.push((BUFFER_PAGES_NAME, pages.to_string()));
    }

    let strlen_names: &[&str] = match at_least(RENAMED_SETTINGS) {
        Some(false) => &[STRLEN_OLD_NAME],
        _ => &[STRLEN_OLD_NAME, STRLEN_NAME],
    };
    let default_strlen = if at_least(LONG_STRINGS) == Some(true) {
        1024
    } else {
        64
    };
    let strlen = strlen_names
        .iter()
        .find_map(|name| var(name)?.to_str()?.trim().parse::<usize>().ok())
        .unwrap_or(default_strlen);
    // The trailer became a setting together with the renamed variables.
    let trailer = || {
        let custom = match at_least(RENAMED_SETTINGS) {
            Some(false) => None,
            _ => var(TRAILER_NAME),
        };
        custom.map_or_else(|| b"..".to_vec(), OsStringExt::into_vec)
    };
    let trailers = match at_least(TRUNCATION_TRAILER) {
        Some(true) => vec![trailer()],
        Some(false) => vec![Vec::new()],
        None => vec![trailer(), Vec::new()],
    };

    Settings {
        env,
        cut_paths: CutPaths {
            // The limit counts the terminating NUL.
            limit: strlen.saturating_sub(1),
            trailers,
            any_at_limit: at_least(CUT_MARK_VARIES) == Some(true),
        },
    }
}

fn floor_power_of_two(value: u64) -> u64 {
    match value {
        0 => 0,
        value => 1 << (63 - value.leading_zeros()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Host = Host {
        online_cpus: 4,
        page_bytes: 4096,
        ring_buffer: true,
    };

    fn unset(_: &str) -> Option<OsString> {
        None
    }

    fn path(length: usize, trailer: &[u8]) -> Vec<u8> {
        [&vec![b'a'; length][..], trailer].concat()
    }

    const HELPER: &[u8] = b"/tmp/ebpf-tracker-agent.Ab12cd/workload-helper";

    /// What the agent hands the script on bpftrace 0.23, for a kernel whose
    /// exec event has its path at `event_offset`.
    fn trial(event_offset: u64) -> PathTrial {
        settings(Some(Version(0, 23)), &HOST, unset)
            .cut_paths
            .path_trial(Some(event_offset), HELPER)
            .unwrap()
    }

    fn env_of(settings: &Settings) -> Vec<(&str, &str)> {
        settings
            .env
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect()
    }

    #[test]
    fn script_hooks_only_the_open_syscalls_the_kernel_offers() {
        let minimal = script(None, None, true, |_| false);
        assert!(minimal.contains("tracepoint:syscalls:sys_enter_openat\n"));
        assert!(minimal.contains("tracepoint:syscalls:sys_exit_openat\n"));
        assert!(!minimal.contains("sys_enter_open\n"));
        assert!(!minimal.contains("sys_enter_openat2\n"));
        assert!(!minimal.contains("sys_enter_creat\n"));

        // arm64: no open and no creat.
        let arm64 = script(None, None, true, |syscall| syscall == "openat2");
        assert!(arm64.contains("sys_exit_openat2\n"));
        assert!(!arm64.contains("sys_enter_creat\n"));

        let full = script(None, None, true, |_| true);
        for expected in [
            "tracepoint:syscalls:sys_enter_open\n",
            "tracepoint:syscalls:sys_exit_open\n",
            "tracepoint:syscalls:sys_enter_openat2\n",
            "tracepoint:syscalls:sys_enter_creat\n",
            "@agent_path[tid] = args->pathname;",
            "tracepoint:sched:sched_process_exec\n",
            "tracepoint:syscalls:sys_exit_execve\n",
            "tracepoint:syscalls:sys_enter_getpid\n",
        ] {
            assert!(full.contains(expected), "missing {expected}");
        }
        assert!(!full.contains("SYSCALL") && !full.contains("PATHFIELD"));
        // Every open syscall is reported as the one `open_at` record kind.
        assert_eq!(full.matches("printf(\"openat pid=").count(), 4);
        assert_eq!(full.matches("@agent_seen_open = count();").count(), 4);
    }

    #[test]
    fn an_exec_from_a_thread_gives_up_its_old_task_entry_before_it_takes_one() {
        // With a full task table the process ID fits only in the entry that
        // the thread's old ID gives up. A miss has to be counted.
        let script = script(None, None, true, |_| true);
        let exec = &script[script
            .find("tracepoint:sched:sched_process_exec\n")
            .unwrap()..];
        let exec = &exec[..exec.find("printf(\"execve ").unwrap()];
        let given_up = exec.find("delete(@agent_tids[$old]);").unwrap();
        let taken = exec.find("@agent_tids[$new] = 1;").unwrap();
        let counted = exec.find("@agent_tasks_untracked = count();").unwrap();
        assert!(given_up < taken && taken < counted);
    }

    #[test]
    fn script_names_pwritev2_flags_type_only_without_btf() {
        // Raspberry Pi OS kernels have no BTF; bpftrace 0.17 then failed with
        // "unknown type name 'rwf_t'" for sys_enter_pwritev2.
        let no_btf = script(None, None, false, |_| true);
        assert!(no_btf.starts_with(NO_BTF_TYPES));
        assert!(no_btf.contains("sys_enter_pwritev2\n"));
        assert_eq!(no_btf.matches("#define").count(), 1);
        assert!(!script(None, None, true, |_| true).contains("#define"));
        assert!(!script(None, None, false, |_| false).contains("#define"));
    }

    #[test]
    fn script_hooks_every_call_that_sends_bytes_where_the_kernel_has_it() {
        let minimal = script(None, None, true, |_| false);
        assert!(minimal.contains("tracepoint:syscalls:sys_enter_write\n"));
        assert!(minimal.contains("tracepoint:syscalls:sys_exit_write\n"));
        assert!(!minimal.contains("sys_enter_sendto\n"));
        assert_eq!(minimal.matches("printf(\"write pid=").count(), 1);

        let full = script(None, None, true, |_| true);
        for syscall in WRITE_SYSCALLS {
            for half in ["enter", "exit"] {
                let probe = format!("tracepoint:syscalls:sys_{half}_{syscall}\n");
                assert_eq!(full.matches(&probe).count(), 1, "{probe}");
            }
        }
        // A socket send and a vectored write are `write` records too, and
        // each is counted in the kernel where it is printed.
        assert_eq!(full.matches("printf(\"write pid=").count(), 7);
        assert_eq!(full.matches("@agent_seen_write = count();").count(), 7);
        // A connect is reported once, when it returns. The script has two
        // ways to print it: a Unix socket with the bytes of its address that
        // the length covers, 110 at most, any other family with the first 28.
        assert_eq!(
            full.matches("tracepoint:syscalls:sys_exit_connect\n")
                .count(),
            1
        );
        assert_eq!(full.matches("printf(\"connect pid=").count(), 2);
        // A Unix socket name has no fixed place to be read from past the
        // first eight bytes: thirteen runs of eight are counted back from
        // the end of the address, so that no read reaches past it.
        assert_eq!(
            full.matches(" ? *(uint64 *)uptr($addr + $end - ").count(),
            13
        );
        assert!(!full.contains("uptr($addr + 104)"));
        assert_eq!(full.matches("@agent_seen_connect = count();").count(), 1);
    }

    #[test]
    fn one_probe_text_serves_every_release_but_two() {
        let classic = script(None, None, true, |_| true);
        for version in [
            Version(0, 17),
            Version(0, 20),
            Version(0, 22),
            Version(0, 24),
        ] {
            assert_eq!(
                script(Some(version), Some(&trial(20)), true, |_| true),
                classic,
                "{version:?}"
            );
        }
        // Table keys are unsigned everywhere, or 0.24 refuses the script.
        assert!(!classic.contains("[args->"), "a signed key is left");
        for key in ["[tid]", "[cpid]", "[$child]", "[$old]", "[$new]"] {
            assert!(classic.contains(key), "{key}");
        }
        for cast in [
            "/@agent_tids[(uint64)args->parent_pid]/",
            "$child = (uint64)args->child_pid;",
            "/@agent_tids[(uint64)args->old_pid]/",
            "$old = (uint64)args->old_pid;",
            "$new = (uint64)args->pid;",
        ] {
            assert!(classic.contains(cast), "{cast}");
        }
        // A removal is a statement of its own, which is what the rewrite for
        // 0.25 relies on. There are 15 in the base script, two in each of
        // the four open probes and one in each of the seven write probes.
        let removals = classic.matches("delete(").count();
        assert_eq!(removals, 30);
        assert_eq!(
            classic
                .lines()
                .filter(|line| line.trim_start().starts_with("delete(@agent_"))
                .count(),
            removals
        );
        // The start-up check and the event read the same expression.
        assert_eq!(classic.matches(EXEC_PATH).count(), 2);
        assert!(classic
            .contains("printf(\"__EBPF_TRACKER_AGENT_STARTED__%s\\n\", str(args->filename));"));
    }

    #[test]
    fn bpftrace_0_25_is_told_that_no_answer_is_wanted_from_a_removal() {
        let classic = script(None, None, true, |_| true);
        for version in [Version(0, 25), Version(0, 26), Version(1, 0)] {
            let newer = script(Some(version), Some(&trial(20)), true, |_| true);
            assert_eq!(newer.matches("_ = delete(@agent_").count(), 30);
            assert_eq!(newer.replace("_ = delete(", "delete("), classic);
        }
    }

    #[test]
    fn on_bpftrace_0_23_the_probe_tries_out_where_the_exec_path_is() {
        let classic = script(None, None, true, |_| true);
        let tried = script(Some(Version(0, 23)), Some(&trial(20)), true, |_| true);
        // Three offsets back from event + 4 * 20, held against the helper's
        // path once, before anything is printed.
        let trial_lines = "    if (strncmp(str(args->filename - 60), \"/tmp/ebpf-tracker-agent.Ab12cd/workload-helper\", 46) == 0) {\n      @agent_path_corrected = 1;\n    }\n";
        // Both printed paths come from the address that the trial chose. The
        // rest of the text is the one that every other release gets.
        let mut expected = classic.clone();
        for (statement, with_trial) in [
            ("printf(\"__EBPF_TRACKER_AGENT_STARTED__%s\\n\", PATH);", true),
            ("printf(\"execve pid=%d return_value=0 errno=0 comm=%-15s file=%s\\n\", pid, comm, PATH);", false),
        ] {
            let plain = statement.replace("PATH", EXEC_PATH);
            let corrected = statement.replace("PATH", "str(args->filename - 60)");
            let line = format!("    {plain}\n");
            assert_eq!(classic.matches(&line).count(), 1, "{statement}");
            expected = expected.replace(
                &line,
                &format!(
                    "{}    if (@agent_path_corrected) {{\n      {corrected}\n    }} else {{\n      {plain}\n    }}\n",
                    if with_trial { trial_lines } else { "" }
                ),
            );
        }
        // The mark is cleared with the tables, so it is not printed as a total.
        expected = expected.replace(
            "  clear(@agent_tids);\n",
            "  clear(@agent_tids);\n  clear(@agent_path_corrected);\n",
        );
        assert_eq!(tried, expected);
        assert_eq!(tried.matches("str(args->filename - 60)").count(), 3);
        assert_eq!(tried.matches("@agent_path_corrected").count(), 4);
        // Another layout moves the corrected address with it.
        assert!(
            script(Some(Version(0, 23)), Some(&trial(32)), true, |_| true)
                .contains("str(args->filename - 96)")
        );
        // The pointer a program passes to execve is not that kind of field.
        assert!(tried.contains("@agent_path[tid] = args->filename;"));
        // Without a layout to go by, the text stays as it is, and the start-up
        // check refuses a collector that reads the path wrongly.
        assert_eq!(script(Some(Version(0, 23)), None, true, |_| true), classic);
    }

    #[test]
    fn the_trial_holds_as_much_of_the_helper_path_as_the_collector_keeps() {
        let limited = |strlen: &'static str| {
            let var =
                move |name: &str| (name == "BPFTRACE_MAX_STRLEN").then(|| OsString::from(strlen));
            settings(Some(Version(0, 23)), &HOST, var).cut_paths
        };
        let default = settings(Some(Version(0, 23)), &HOST, unset).cut_paths;
        assert_eq!(
            default.path_trial(Some(20), HELPER),
            Some(PathTrial {
                event_offset: 20,
                expected: String::from_utf8(HELPER.to_vec()).unwrap(),
            })
        );
        // A limit of 32 bytes keeps 31 of a string.
        let short = limited("32").path_trial(Some(20), HELPER).unwrap();
        assert_eq!(short.expected.as_bytes(), &HELPER[..31]);
        assert!(script(Some(Version(0, 23)), Some(&short), true, |_| true)
            .contains("\"/tmp/ebpf-tracker-agent.Ab12cd/\", 31) == 0"));
        // Nothing to go by: no layout, no bytes, or a path that the script
        // could not quote as it is.
        assert_eq!(default.path_trial(None, HELPER), None);
        assert_eq!(limited("1").path_trial(Some(20), HELPER), None);
        for odd in [
            &b"/tmp/a\"b"[..],
            b"/tmp/a\\b",
            b"/tmp/a b",
            b"/tmp/a\nb",
            b"/tmp/\xc3\xa9",
            b"",
        ] {
            assert_eq!(default.path_trial(Some(20), odd), None, "{odd:?}");
        }
    }

    #[test]
    fn version_is_read_from_the_usual_banner() {
        assert_eq!(parse_version("bpftrace v0.17.0\n"), Some(Version(0, 17)));
        assert_eq!(parse_version("bpftrace v0.20.2"), Some(Version(0, 20)));
        assert_eq!(parse_version("bpftrace 0.23.2-1"), Some(Version(0, 23)));
        assert_eq!(
            parse_version("bpftrace v1.2-dev+g1234"),
            Some(Version(1, 2))
        );
        assert_eq!(parse_version("bpftrace"), None);
        assert_eq!(parse_version(""), None);
        assert!(Version(0, 9) < Version(0, 17) && Version(0, 23) < Version(1, 0));
    }

    #[test]
    fn bookworm_bpftrace_gets_old_names_and_a_per_cpu_share() {
        let settings = settings(Some(Version(0, 17)), &HOST, unset);
        assert_eq!(
            env_of(&settings),
            [
                ("BPFTRACE_MAP_KEYS_MAX", "32768"),
                ("BPFTRACE_PERF_RB_PAGES", "1024"),
            ]
        );
        // No trailer on 0.17: a path of exactly 63 bytes is the only sign.
        assert!(settings.cut_paths.matches(&path(63, b"")));
        assert!(!settings.cut_paths.matches(&path(62, b"")));
        assert!(!settings.cut_paths.matches(&path(63, b"..")));
        // A cut path is the same as a longer one as far as it goes.
        let long = path(80, b"");
        assert!(settings.cut_paths.same_path(&long, &long));
        assert!(settings.cut_paths.same_path(&long[..63], &long));
        assert!(!settings.cut_paths.same_path(&long[..62], &long));
        assert!(!settings.cut_paths.same_path(&path(63, b""), b"/short"));
    }

    #[test]
    fn newer_bpftrace_gets_new_names_and_the_whole_budget() {
        let settings = settings(Some(Version(0, 20)), &HOST, unset);
        assert_eq!(
            env_of(&settings),
            [
                ("BPFTRACE_MAX_MAP_KEYS", "32768"),
                ("BPFTRACE_PERF_RB_PAGES", "4096"),
            ]
        );
        assert!(settings.cut_paths.matches(&path(63, b"..")));
        assert!(!settings.cut_paths.matches(&path(63, b"")));
        assert!(!settings.cut_paths.matches(&path(64, b"..")));
        assert!(!settings.cut_paths.matches(b"/data/short/.."));
    }

    #[test]
    fn buffer_budget_follows_cpus_page_size_and_buffer_kind() {
        let pages = |version, online_cpus, page_bytes, ring_buffer| {
            let host = Host {
                online_cpus,
                page_bytes,
                ring_buffer,
            };
            settings(version, &host, unset)
                .env
                .into_iter()
                .find(|(name, _)| *name == BUFFER_PAGES_NAME)
                .unwrap()
                .1
        };
        // One buffer per CPU: 16 MiB shared out, in powers of two.
        assert_eq!(pages(Some(Version(0, 17)), 1, 4096, true), "4096");
        assert_eq!(pages(Some(Version(0, 17)), 3, 4096, true), "1024");
        assert_eq!(pages(Some(Version(0, 18)), 8, 4096, true), "512");
        // Never below bpftrace's own default, however many CPUs there are.
        assert_eq!(pages(Some(Version(0, 17)), 256, 4096, true), "64");
        // A shared ring buffer needs a kernel that has one.
        assert_eq!(pages(Some(Version(0, 19)), 8, 4096, true), "4096");
        assert_eq!(pages(Some(Version(0, 19)), 8, 4096, false), "512");
        // 64 KiB pages: the same 16 MiB is 256 pages.
        assert_eq!(pages(Some(Version(0, 23)), 8, 65536, true), "256");
        assert_eq!(pages(Some(Version(0, 17)), 2, 65536, true), "128");
        // An unknown release is treated as per-CPU, which cannot overshoot.
        assert_eq!(pages(None, 4, 4096, true), "1024");
    }

    #[test]
    fn operator_settings_are_left_alone() {
        let var = |name: &str| match name {
            "BPFTRACE_MAP_KEYS_MAX" => Some(OsString::from("64")),
            "BPFTRACE_PERF_RB_PAGES" => Some(OsString::from("128")),
            _ => None,
        };
        for version in [Some(Version(0, 17)), Some(Version(0, 20)), None] {
            assert!(settings(version, &HOST, var).env.is_empty(), "{version:?}");
        }
        // 0.17 does not read the new name, so it does not count as set there.
        let new_name = |name: &str| (name == "BPFTRACE_MAX_MAP_KEYS").then(|| OsString::from("64"));
        assert_eq!(
            env_of(&settings(Some(Version(0, 17)), &HOST, new_name))[0],
            ("BPFTRACE_MAP_KEYS_MAX", "32768")
        );
        assert_eq!(
            env_of(&settings(Some(Version(0, 20)), &HOST, new_name)),
            [("BPFTRACE_PERF_RB_PAGES", "4096")]
        );
    }

    #[test]
    fn unknown_release_gets_settings_that_work_everywhere() {
        let settings = settings(None, &HOST, unset);
        assert_eq!(
            env_of(&settings),
            [
                ("BPFTRACE_MAX_MAP_KEYS", "32768"),
                ("BPFTRACE_MAP_KEYS_MAX", "32768"),
                ("BPFTRACE_PERF_RB_PAGES", "1024"),
            ]
        );
        assert!(settings.cut_paths.matches(&path(63, b"")));
        assert!(settings.cut_paths.matches(&path(63, b"..")));
    }

    #[test]
    fn cut_path_rule_follows_the_operator_string_settings() {
        let var = |name: &str| match name {
            "BPFTRACE_STRLEN" => Some(OsString::from("80")),
            "BPFTRACE_STR_TRUNC_TRAILER" => Some(OsString::from("~")),
            _ => None,
        };
        // 0.17 knows neither a trailer nor its setting.
        let old = settings(Some(Version(0, 17)), &HOST, var).cut_paths;
        assert!(old.matches(&path(79, b"")) && !old.matches(&path(63, b"")));
        // 0.18 always uses `..`; the setting arrived with 0.20.
        let fixed = settings(Some(Version(0, 18)), &HOST, var).cut_paths;
        assert!(fixed.matches(&path(79, b"..")) && !fixed.matches(&path(79, b"~")));
        let custom = settings(Some(Version(0, 20)), &HOST, var).cut_paths;
        assert!(custom.matches(&path(79, b"~")) && !custom.matches(&path(79, b"..")));
        // 0.23 raised the default limit to 1,024 bytes.
        let long = settings(Some(Version(0, 23)), &HOST, unset).cut_paths;
        assert!(long.matches(&path(1023, b"..")) && !long.matches(&path(63, b"..")));
        assert!(!long.matches(&path(1023, b"")) && !long.matches(&path(1024, b"..")));
    }

    #[test]
    fn from_0_24_on_any_path_that_reaches_the_limit_counts_as_cut() {
        for version in [Version(0, 24), Version(0, 25), Version(1, 0)] {
            // What 0.25 does with its default limit: 1,023 bytes, no mark.
            let default = settings(Some(version), &HOST, unset).cut_paths;
            assert!(default.matches(&path(1023, b"")), "{version:?}");
            assert!(default.matches(&path(1023, b"..")));
            assert!(default.matches(&path(2047, b"")));
            assert!(!default.matches(&path(1022, b"")));
            assert!(!default.matches(&path(1000, b"..")));
            // And with a limit below 32 bytes: the whole limit, then `..`.
            let var = |name: &str| (name == "BPFTRACE_MAX_STRLEN").then(|| OsString::from("16"));
            let short = settings(Some(version), &HOST, var).cut_paths;
            assert!(short.matches(&path(16, b"..")) && short.matches(&path(15, b"")));
            assert!(!short.matches(&path(14, b"")) && !short.matches(&path(12, b"..")));
            let expected = path(46, b"");
            assert!(short.same_path(&path(16, b".."), &expected));
            assert!(short.same_path(&path(15, b""), &expected));
            assert!(short.same_path(&expected, &expected));
            assert!(!short.same_path(&path(14, b""), &expected));
            assert!(!short.same_path(b"bbbbbbbbbbbbbbbb..", &expected));
        }
    }

    #[test]
    fn powers_of_two_round_down() {
        for (value, expected) in [(0, 0), (1, 1), (3, 2), (4096, 4096), (5461, 4096)] {
            assert_eq!(floor_power_of_two(value), expected);
        }
    }
}
