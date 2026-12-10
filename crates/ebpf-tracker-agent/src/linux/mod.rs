mod bpftrace;
mod collector;
mod kernel;
mod permissions;
mod tracefs;
mod workload;

use crate::options::Options;
use ebpf_tracker_events::StreamRecord;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const INTERNAL_CONFIG: &str = "EBPF_TRACKER_AGENT_INTERNAL_CONFIG";
const READY: &str = "__EBPF_TRACKER_AGENT_READY__";
const SCOPE: &str = "__EBPF_TRACKER_AGENT_SCOPE__";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// How long the collector may take to finish once the workload has ended.
///
/// It ends by itself then: it detaches its probes, delivers the events it
/// still holds and prints its totals. An interrupt cuts that delivery short
/// and whatever is left is reported as lost, so one is sent only at a
/// deadline, never to hurry a collector that is on its way out.
#[derive(Clone, Copy)]
struct FlushPolicy {
    /// After a workload that ended by itself, counted from its end.
    limit: Duration,
    /// After a stop request or a failure, counted from the end of the
    /// application's shutdown timeout. A stop has an outside deadline:
    /// Docker kills the container when its grace period runs out.
    limit_stopping: Duration,
    /// How long an interrupted collector has to exit before it is killed.
    kill: Duration,
}
/// With these values a stop request is over within the shutdown timeout plus
/// seven seconds: 17 with the default timeout, inside the 20-second grace
/// period that docs/in-container.md asks for.
const FLUSH: FlushPolicy = FlushPolicy {
    limit: Duration::from_secs(30),
    limit_stopping: Duration::from_secs(4),
    kill: Duration::from_secs(3),
};
static SIGNAL: AtomicI32 = AtomicI32::new(0);
#[cfg(test)]
static PROCESS_TESTS: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize)]
struct HelperConfig {
    agent_pid: i32,
    uid: u32,
    gid: u32,
    last_capability: u32,
    stdout_fd: i32,
    stderr_fd: i32,
    command: Vec<String>,
    /// Variables the agent set for the collector. They are not part of the
    /// application's environment and are removed before it starts.
    #[serde(default)]
    collector_env: Vec<String>,
}

struct RunDirectory {
    path: PathBuf,
}
impl RunDirectory {
    fn new() -> io::Result<Self> {
        let mut template = b"/tmp/ebpf-tracker-agent.XXXXXX\0".to_vec();
        let result = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if result.is_null() {
            return Err(io::Error::last_os_error());
        }
        let path = unsafe { std::ffi::CStr::from_ptr(result) }
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            path: PathBuf::from(path),
        })
    }
}
impl Drop for RunDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn is_internal_helper() -> bool {
    let mut args = std::env::args_os();
    let named_helper = args.next().is_some_and(|arg| {
        Path::new(&arg)
            .file_name()
            .is_some_and(|name| name == "workload-helper")
    });
    named_helper && args.next().is_none() && std::env::var_os(INTERNAL_CONFIG).is_some()
}

pub(crate) fn helper_entry() -> i32 {
    workload::entry()
}

pub(crate) fn run(options: Options) -> i32 {
    match run_inner(options) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("ebpf-tracker-agent: {error}");
            125
        }
    }
}

fn run_inner(options: Options) -> Result<i32, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("capture supervisor requires root and Linux tracing permissions; the application is launched separately as --app-user".into());
    }
    kernel::check_host()?;
    let (uid, gid) = permissions::resolve_user(&options.app_user)?;
    let last_capability = permissions::capability_limit()
        .map_err(|error| format!("cannot inspect Linux capabilities: {error}"))?;
    if last_capability > 63 {
        return Err("this kernel capability range is not supported by this alpha".into());
    }
    let tracing = tracefs::prepare()?;
    let version = bpftrace::detect_version().map_err(collector_missing)?;
    let settings = bpftrace::settings(
        version,
        &bpftrace::Host::current(kernel::has_ring_buffer()),
        |name| std::env::var_os(name),
    );
    let _signals = SignalGuard::install()
        .map_err(|error| format!("cannot install supervisor signal handlers: {error}"))?;
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
        return Err(format!(
            "cannot enable child reaping: {}",
            io::Error::last_os_error()
        ));
    }
    let output = permissions::create_capture(&options.output).map_err(|error| {
        format!(
            "cannot create new capture {} (existing files and symlinks are refused): {error}",
            options.output.display()
        )
    })?;
    let output = Arc::new(Mutex::new(output));
    let directory = RunDirectory::new()
        .map_err(|error| format!("cannot create private runtime directory: {error}"))?;
    let stdout = inherited_descriptor(libc::STDOUT_FILENO)
        .map_err(|error| format!("cannot preserve application stdout: {error}"))?;
    let stderr = inherited_descriptor(libc::STDERR_FILENO)
        .map_err(|error| format!("cannot preserve application stderr: {error}"))?;
    let config = HelperConfig {
        agent_pid: std::process::id() as i32,
        uid,
        gid,
        last_capability,
        stdout_fd: stdout.as_raw_fd(),
        stderr_fd: stderr.as_raw_fd(),
        command: options.command,
        collector_env: settings
            .env
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
    };
    let config_path = directory.path.join("config.json");
    write_private(
        &config_path,
        &serde_json::to_vec(&config).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("cannot prepare workload configuration: {error}"))?;
    let probe = directory.path.join("probe.bt");
    let script = bpftrace::script(|syscall| tracing.has_syscall(syscall));
    write_private(&probe, script.as_bytes())
        .map_err(|error| format!("cannot prepare scoped probe: {error}"))?;
    let helper = directory.path.join("workload-helper");
    symlink(
        std::env::current_exe().map_err(|error| error.to_string())?,
        &helper,
    )
    .map_err(|error| format!("cannot prepare workload helper: {error}"))?;

    let mut command = Command::new(bpftrace::PROGRAM);
    command
        .args(["-q", "-B", "line", "-f", "json"])
        .arg(&probe)
        .arg("-c")
        .arg(&helper)
        .env(INTERNAL_CONFIG, &config_path)
        .envs(settings.env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut collector = command.spawn().map_err(collector_missing)?;
    let collector_pid = collector.id() as i32;
    let collector_stdout = collector.stdout.take().expect("piped collector stdout");
    let collector_stderr = collector.stderr.take().expect("piped collector stderr");
    let (sender, receiver) = mpsc::channel();
    let event_sender = sender.clone();
    let capture = Arc::clone(&output);
    let cut_paths = settings.cut_paths;
    let out_thread = thread::spawn(move || {
        collector::read_collector(collector_stdout, &capture, &event_sender, &cut_paths)
    });
    let err_thread = thread::spawn(move || collector::read_diagnostics(collector_stderr, &sender));
    let result = supervise(
        collector_pid,
        &directory.path,
        &receiver,
        &output,
        Duration::from_secs(options.shutdown_timeout),
        STARTUP_TIMEOUT,
        FLUSH,
    );
    let out_result = out_thread.join();
    let err_result = err_thread.join();
    let (Ok(summary), Ok(())) = (out_result, err_result) else {
        return Err("collector output thread failed".into());
    };
    // The reader may report its final write error after waitpid observes the
    // collector exit. Joining closes that race before accepting the capture.
    for event in receiver.try_iter() {
        if let CollectorEvent::Error(error) = event {
            return Err(error);
        }
    }
    // The collector prints its kernel-side totals last, so they can only be
    // compared with the records once its output has been read to the end.
    // A run that never started its workload has nothing to close.
    if directory.path.join("go").is_file() {
        let closing = summary.closing();
        for (metric, value) in closing.totals {
            let record = StreamRecord::Aggregate {
                timestamp_unix_ms: collector::timestamp_unix_ms(),
                metric: metric.into(),
                value,
            };
            write_record(&output, &record)
                .map_err(|error| format!("cannot write capture totals: {error}"))?;
        }
        for note in closing.notes {
            eprintln!("ebpf-tracker-agent: {note}");
        }
    }
    output
        .lock()
        .map_err(|_| "capture writer lock failed")?
        .sync_all()
        .map_err(|error| format!("cannot flush capture: {error}"))?;
    result
}

fn collector_missing(error: io::Error) -> String {
    format!(
        "cannot start {}: {error}; install the Bookworm runtime package and grant tracing permissions",
        bpftrace::PROGRAM
    )
}

fn inherited_descriptor(fd: i32) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD, 3) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn write_number(path: &Path, value: i32) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    write_private(&temporary, value.to_string().as_bytes())?;
    fs::rename(temporary, path)
}

fn optional_number(path: &Path) -> Result<Option<i32>, String> {
    match fs::read_to_string(path) {
        Ok(value) => value
            .parse::<i32>()
            .map(Some)
            .map_err(|_| "invalid private workload status".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot read private workload status: {error}")),
    }
}

#[derive(Debug)]
enum CollectorEvent {
    Ready,
    Scope(i32),
    Error(String),
}

fn write_record(output: &Mutex<File>, record: &StreamRecord) -> io::Result<()> {
    // One write per record, so a busy trace does not spend a system call on
    // every JSON token.
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    let mut capture = output
        .lock()
        .map_err(|_| io::Error::other("capture writer lock failed"))?;
    append_whole(&mut *capture, &line)
}

/// A capture file as `append_whole` needs it: it is written at its end, and
/// what a failed write left there can be cut off again.
trait Capture: Write {
    /// Where the next write lands.
    fn position(&mut self) -> io::Result<u64>;
    /// Ends the capture at `end`, and lets the next write land there.
    fn end_at(&mut self, end: u64) -> io::Result<()>;
}

impl Capture for File {
    fn position(&mut self) -> io::Result<u64> {
        self.stream_position()
    }

    fn end_at(&mut self, end: u64) -> io::Result<()> {
        self.set_len(end)?;
        self.seek(SeekFrom::Start(end)).map(drop)
    }
}

/// Appends one record, or none of it. A volume that fills up takes the first
/// part of a write and refuses the rest. That part is cut off again, so a
/// capture that could not be finished still ends with a complete record. The
/// error returned is the one that stopped the write.
fn append_whole(capture: &mut impl Capture, line: &[u8]) -> io::Result<()> {
    let mut written = 0;
    let error = loop {
        match capture.write(&line[written..]) {
            Ok(0) => break io::Error::from(io::ErrorKind::WriteZero),
            Ok(count) => {
                written += count;
                if written >= line.len() {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break error,
        }
    };
    if written > 0 {
        // If this fails as well, the first error still says what happened.
        let _ = capture
            .position()
            .and_then(|position| capture.end_at(position.saturating_sub(written as u64)));
    }
    Err(error)
}

fn session_record() -> StreamRecord {
    StreamRecord::Session {
        timestamp_unix_ms: collector::timestamp_unix_ms(),
        demo_name: "application".into(),
        product_name: "ebpf-tracker-agent".into(),
        product_tagline: Some("Scoped application syscall capture".into()),
        sponsor_name: None,
        sponsor_message: None,
        sponsor_url: None,
    }
}

fn signal_group(pid: Option<i32>, signal: i32) {
    if let Some(pid) = pid.filter(|pid| *pid > 1) {
        unsafe {
            libc::kill(-pid, signal);
        }
    }
}

fn signal_adopted_children(
    collector: i32,
    signal: i32,
    app_group: Option<i32>,
    sent: &mut HashSet<(i32, i32)>,
) {
    let children = format!("/proc/self/task/{}/children", std::process::id());
    if let Ok(children) = fs::read_to_string(children) {
        for pid in children
            .split_whitespace()
            .filter_map(|value| value.parse::<i32>().ok())
        {
            let covered_by_app_group = app_group.is_some_and(|group| {
                sent.contains(&(group, signal)) && unsafe { libc::getpgid(pid) } == group
            });
            if pid > 1 && pid != collector && !covered_by_app_group && sent.insert((pid, signal)) {
                unsafe {
                    libc::kill(pid, signal);
                }
            }
        }
    }
}

fn reap(collector: i32, collector_status: &mut Option<i32>) -> Result<bool, String> {
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            if pid == collector {
                *collector_status = Some(if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    128 + libc::WTERMSIG(status)
                });
            }
        } else if pid == 0 {
            return Ok(true);
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ECHILD) {
                return Ok(false);
            }
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(format!("cannot reap runtime children: {error}"));
            }
        }
    }
}

fn supervise(
    collector: i32,
    directory: &Path,
    receiver: &mpsc::Receiver<CollectorEvent>,
    output: &Mutex<File>,
    timeout: Duration,
    startup_timeout: Duration,
    flush: FlushPolicy,
) -> Result<i32, String> {
    let started = Instant::now();
    let mut ready = false;
    let mut scope_pid = None;
    let mut released = false;
    let mut app_pid = None;
    let mut app_status = None;
    let mut collector_status = None;
    let mut failure = None;
    let mut stop_signal = None;
    let mut stopping = None;
    let mut collector_interrupt = None;
    let mut app_completion = None;
    let mut sent_signals = HashSet::new();
    loop {
        let now = Instant::now();
        for event in receiver.try_iter() {
            match event {
                CollectorEvent::Ready => ready = true,
                CollectorEvent::Scope(pid) => scope_pid = Some(pid),
                CollectorEvent::Error(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        let signal = SIGNAL.swap(0, Ordering::SeqCst);
        if signal != 0 && stop_signal.is_none() {
            stop_signal = Some(signal);
        }
        match optional_number(&directory.join("app-pid")) {
            Ok(pid) => app_pid = pid.or(app_pid),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        let children_remain = match reap(collector, &mut collector_status) {
            Ok(remain) => remain,
            Err(error) => {
                failure.get_or_insert(error);
                true
            }
        };
        // Read the handoff after reaping: a fast workload can finish between a
        // prior read and waitpid, and its already-written status must win.
        match optional_number(&directory.join("status")) {
            Ok(status) => {
                if status.is_some_and(|code| !(0..=255).contains(&code)) {
                    failure.get_or_insert("invalid workload exit status".into());
                } else {
                    app_status = status.or(app_status);
                }
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        if let Some(code) = collector_status {
            if code != 0 && collector_interrupt.is_none() && stop_signal.is_none() {
                failure.get_or_insert(format!("bpftrace failed with status {code}; check tracing permissions, tracefs, and host PID namespace"));
            }
            if app_status.is_none() && stop_signal.is_none() {
                failure.get_or_insert(
                    "collector exited without a workload status; the capture is incomplete".into(),
                );
            }
        }
        if !released && started.elapsed() >= startup_timeout && stop_signal.is_none() {
            failure.get_or_insert("tracing readiness/scope handshake timed out; the application was not released (requires the Linux host PID namespace)".into());
        }
        if !released
            && ready
            && failure.is_none()
            && stop_signal.is_none()
            && collector_status.is_none()
        {
            match optional_number(&directory.join("helper-pid")) {
                Ok(Some(pid)) if Some(pid) == scope_pid && pid > 1 => {
                    let result = write_record(output, &session_record())
                        .and_then(|_| write_private(&directory.join("go"), b"ready"));
                    match result {
                        Ok(()) => {
                            released = true;
                            eprintln!(
                                "ebpf-tracker-agent: tracing ready; starting non-root application"
                            );
                        }
                        Err(error) => {
                            failure
                                .get_or_insert(format!("cannot release traced workload: {error}"));
                        }
                    }
                }
                Ok(Some(_)) if scope_pid.is_some() => {
                    failure.get_or_insert(
                        "kernel/workload PID mismatch; this alpha requires host PID namespace"
                            .into(),
                    );
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
                _ => {}
            }
        }
        if (failure.is_some() || stop_signal.is_some()) && stopping.is_none() {
            stopping = Some(now);
            let signal = stop_signal.unwrap_or(libc::SIGTERM);
            let _ = write_number(&directory.join("stop"), signal);
        }
        if let Some(stop_started) = stopping {
            let signal = if now.duration_since(stop_started) >= timeout {
                libc::SIGKILL
            } else {
                stop_signal.unwrap_or(libc::SIGTERM)
            };
            if let Some(pid) = app_pid {
                if sent_signals.insert((pid, signal)) {
                    signal_group(Some(pid), signal);
                }
            }
            signal_adopted_children(collector, signal, app_pid, &mut sent_signals);
            // Keep the helper alive long enough to reap SIGKILL and record 137.
            // Interrupting bpftrace immediately could kill that handoff first.
            let handoff_expired =
                now.duration_since(stop_started) >= timeout + Duration::from_secs(2);
            // Interrupt here only when there is no workload to wait for, or it
            // never reported. With a recorded exit status the collector is
            // already finishing, and the block below gives it time to do so.
            if app_pid.is_none() || (app_status.is_none() && handoff_expired) {
                if handoff_expired && app_status.is_none() && app_pid.is_some() {
                    failure.get_or_insert(
                        "workload did not publish an exit status after forced shutdown".into(),
                    );
                }
                if collector_interrupt.is_none() {
                    signal_group(Some(collector), libc::SIGINT);
                    collector_interrupt = Some(now);
                }
            }
        }
        if app_status.is_some() {
            let completed = *app_completion.get_or_insert(now);
            let signal = if now.duration_since(completed) >= timeout {
                libc::SIGKILL
            } else {
                libc::SIGTERM
            };
            if let Some(pid) = app_pid {
                if sent_signals.insert((pid, signal)) {
                    signal_group(Some(pid), signal);
                }
            }
            signal_adopted_children(collector, signal, app_pid, &mut sent_signals);
            // The workload helper has gone, so the collector is finishing by
            // itself. It is interrupted only when that outlasts its deadline.
            let flush_deadline = match stopping {
                Some(stop_started) => {
                    (completed + flush.limit).min(stop_started + timeout + flush.limit_stopping)
                }
                None => completed + flush.limit,
            };
            if collector_status.is_none() && collector_interrupt.is_none() && now >= flush_deadline
            {
                signal_group(Some(collector), libc::SIGINT);
                collector_interrupt = Some(now);
            }
        }
        if collector_status.is_none()
            && collector_interrupt
                .is_some_and(|interrupted| now.duration_since(interrupted) >= flush.kill)
        {
            signal_group(Some(collector), libc::SIGKILL);
            failure.get_or_insert("collector did not stop and flush within its deadline".into());
        }
        if collector_status.is_some() && !children_remain {
            break;
        }
        thread::sleep(POLL);
    }
    if let Some(error) = failure {
        Err(error)
    } else {
        app_status
            .or_else(|| stop_signal.map(|signal| 128 + signal))
            .ok_or_else(|| "missing workload exit status".into())
    }
}

extern "C" fn receive_signal(signal: i32) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
}
struct SignalGuard {
    previous: Vec<(i32, libc::sigaction)>,
}
impl SignalGuard {
    fn install() -> io::Result<Self> {
        SIGNAL.store(0, Ordering::SeqCst);
        let mut guard = Self {
            previous: Vec::new(),
        };
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = receive_signal as usize;
            action.sa_flags = libc::SA_RESTART;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut old) } < 0 {
                return Err(io::Error::last_os_error());
            }
            guard.previous.push((signal, old));
        }
        Ok(guard)
    }
}
impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (signal, old) in &self.previous {
            unsafe {
                libc::sigaction(*signal, old, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_collector(script: &str, directory: &Path) -> i32 {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script, "mock-collector"])
            .arg(directory)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().unwrap().id() as i32
    }

    /// A capture on a volume that has room for `room` more bytes.
    #[derive(Default)]
    struct Volume {
        content: Vec<u8>,
        at: usize,
        room: usize,
        interruptions: usize,
        calls: usize,
    }

    impl Write for Volume {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.interruptions > 0 {
                self.interruptions -= 1;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let count = bytes.len().min(self.room);
            if count == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
            // Like a file that was not opened for appending: the bytes land
            // at the position, wherever the file ends.
            self.content.resize(self.at, 0);
            self.content.extend_from_slice(&bytes[..count]);
            self.at += count;
            self.room -= count;
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Capture for Volume {
        fn position(&mut self) -> io::Result<u64> {
            Ok(self.at as u64)
        }

        fn end_at(&mut self, end: u64) -> io::Result<()> {
            let end = end as usize;
            self.room += self.content.len().saturating_sub(end);
            self.content.truncate(end);
            self.at = end;
            Ok(())
        }
    }

    #[test]
    fn a_record_that_the_volume_has_no_room_for_leaves_nothing_behind() {
        let first = b"{\"record\":1}\n";
        let second = b"{\"record\":2,\"file\":\"/a/longer/path\"}\n";
        // Room for the first record and for part of the second.
        let mut volume = Volume {
            room: first.len() + 9,
            ..Volume::default()
        };
        append_whole(&mut volume, first).unwrap();
        let error = append_whole(&mut volume, second).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(volume.content, first);
        // The next record starts where the last complete one ended.
        volume.room = 64;
        append_whole(&mut volume, second).unwrap();
        assert_eq!(volume.content, [&first[..], second].concat());

        // Nothing written, nothing to take back.
        let mut full = Volume::default();
        let error = append_whole(&mut full, first).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert!(full.content.is_empty() && full.at == 0);

        // A write that a signal interrupted is made again, not reported.
        let mut interrupted = Volume {
            room: 64,
            interruptions: 2,
            ..Volume::default()
        };
        append_whole(&mut interrupted, first).unwrap();
        assert_eq!(interrupted.content, first);
        assert_eq!(interrupted.calls, 3);
    }

    #[test]
    fn a_capture_file_can_be_cut_back_to_its_last_complete_record() {
        let directory = RunDirectory::new().unwrap();
        let path = directory.path.join("capture.jsonl");
        let mut file = permissions::create_capture(&path).unwrap();
        append_whole(&mut file, b"{\"record\":1}\n").unwrap();
        let complete = file.position().unwrap();
        assert_eq!(complete, 13);
        // What a full volume leaves of the next record.
        file.write_all(b"{\"reco").unwrap();
        assert_eq!(file.position().unwrap(), complete + 6);
        file.end_at(complete).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{\"record\":1}\n");
        // The file is not opened for appending, so the position has to move
        // back with its end, or the next record would follow a gap.
        append_whole(&mut file, b"{\"record\":2}\n").unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            b"{\"record\":1}\n{\"record\":2}\n"
        );
        // A record goes to the file whole, as before.
        let output = Mutex::new(file);
        write_record(&output, &session_record()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(text.ends_with("}\n"));
    }

    #[test]
    fn ready_gate_precedes_workload_and_fast_exit_status_is_preserved() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        let _signals = SignalGuard::install().unwrap();
        let directory = RunDirectory::new().unwrap();
        let output =
            Mutex::new(permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap());
        let collector = mock_collector("while [ ! -f \"$1/go\" ]; do sleep 0.01; done; printf 23 > \"$1/status.tmp\"; mv \"$1/status.tmp\" \"$1/status\"", &directory.path);
        write_number(&directory.path.join("helper-pid"), collector).unwrap();
        let (sender, receiver) = mpsc::channel();
        sender.send(CollectorEvent::Ready).unwrap();
        sender.send(CollectorEvent::Scope(collector)).unwrap();
        let status = supervise(
            collector,
            &directory.path,
            &receiver,
            &output,
            Duration::from_secs(1),
            Duration::from_secs(1),
            FLUSH,
        )
        .unwrap();
        assert_eq!(status, 23);
        assert!(directory.path.join("go").exists());
        let capture = fs::read_to_string(directory.path.join("capture.jsonl")).unwrap();
        assert!(capture.contains("\"type\":\"session\""));
    }

    #[test]
    fn collector_exit_without_status_is_a_failure() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        let _signals = SignalGuard::install().unwrap();
        let directory = RunDirectory::new().unwrap();
        let output =
            Mutex::new(permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap());
        let collector = mock_collector("exit 0", &directory.path);
        let (_sender, receiver) = mpsc::channel();
        let error = supervise(
            collector,
            &directory.path,
            &receiver,
            &output,
            Duration::from_secs(1),
            Duration::from_secs(1),
            FLUSH,
        )
        .unwrap_err();
        assert!(error.contains("without a workload status"));
        assert!(!directory.path.join("go").exists());
    }

    /// Runs the supervisor over a collector that reports a finished workload
    /// and then does `afterwards`. A collector that receives SIGINT leaves a
    /// marker before it does `on_interrupt`. Returns the supervisor's result
    /// and whether the collector was interrupted.
    fn supervise_finishing(
        afterwards: &str,
        on_interrupt: &str,
        flush: FlushPolicy,
    ) -> (Result<i32, String>, bool) {
        let _lock = PROCESS_TESTS.lock().unwrap();
        let _signals = SignalGuard::install().unwrap();
        let directory = RunDirectory::new().unwrap();
        let output =
            Mutex::new(permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap());
        let script = format!(
            "trap ': > \"$1/interrupted\"; {on_interrupt}' INT; while [ ! -f \"$1/go\" ]; do sleep 0.01; done; printf 0 > \"$1/status.tmp\"; mv \"$1/status.tmp\" \"$1/status\"; {afterwards}"
        );
        let collector = mock_collector(&script, &directory.path);
        write_number(&directory.path.join("helper-pid"), collector).unwrap();
        let (sender, receiver) = mpsc::channel();
        sender.send(CollectorEvent::Ready).unwrap();
        sender.send(CollectorEvent::Scope(collector)).unwrap();
        let result = supervise(
            collector,
            &directory.path,
            &receiver,
            &output,
            Duration::from_secs(1),
            Duration::from_secs(5),
            flush,
        );
        (result, directory.path.join("interrupted").exists())
    }

    const LINGER: &str = "while :; do sleep 0.01; done";

    #[test]
    fn a_collector_that_is_finishing_is_not_interrupted() {
        // An interrupt during bpftrace's last flush discards what it holds.
        let flush = FlushPolicy {
            limit: Duration::from_secs(20),
            limit_stopping: Duration::from_secs(20),
            kill: Duration::from_secs(20),
        };
        let (result, interrupted) = supervise_finishing("sleep 0.4", "exit 0", flush);
        assert_eq!(result, Ok(0));
        assert!(!interrupted);
    }

    #[test]
    fn a_flush_that_outlasts_its_limit_is_cut_short() {
        let flush = FlushPolicy {
            limit: Duration::from_millis(300),
            limit_stopping: Duration::from_secs(20),
            kill: Duration::from_secs(20),
        };
        let started = Instant::now();
        let (result, interrupted) = supervise_finishing(LINGER, "exit 0", flush);
        assert_eq!(result, Ok(0));
        assert!(interrupted);
        assert!(started.elapsed() >= flush.limit);
    }

    #[test]
    fn a_collector_that_ignores_its_interrupt_is_killed_and_reported() {
        let flush = FlushPolicy {
            limit: Duration::from_millis(50),
            limit_stopping: Duration::from_secs(20),
            kill: Duration::from_millis(150),
        };
        let (result, interrupted) = supervise_finishing(LINGER, ":", flush);
        assert!(result.unwrap_err().contains("did not stop and flush"));
        assert!(interrupted);
    }

    #[test]
    fn missing_or_mismatched_scope_never_releases_workload() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        for wrong_scope in [false, true] {
            let _signals = SignalGuard::install().unwrap();
            let directory = RunDirectory::new().unwrap();
            let output = Mutex::new(
                permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap(),
            );
            let collector = mock_collector("exec sleep 30", &directory.path);
            write_number(&directory.path.join("helper-pid"), collector).unwrap();
            let (sender, receiver) = mpsc::channel();
            sender.send(CollectorEvent::Ready).unwrap();
            if wrong_scope {
                sender.send(CollectorEvent::Scope(collector + 1)).unwrap();
            }
            assert!(supervise(
                collector,
                &directory.path,
                &receiver,
                &output,
                Duration::from_secs(1),
                Duration::from_millis(80),
                FLUSH,
            )
            .is_err());
            assert!(!directory.path.join("go").exists());
        }
    }
}
