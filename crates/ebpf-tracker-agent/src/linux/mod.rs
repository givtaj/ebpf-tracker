mod bpftrace;
mod collector;
mod kernel;
mod permissions;
mod terminal;
mod tracefs;
mod workload;

pub(crate) use terminal::without_stop as without_terminal_stop;

use crate::options::{Options, Output};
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
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INTERNAL_CONFIG: &str = "EBPF_TRACKER_AGENT_INTERNAL_CONFIG";
const READY: &str = "__EBPF_TRACKER_AGENT_READY__";
const SCOPE: &str = "__EBPF_TRACKER_AGENT_SCOPE__";
const STARTED: &str = "__EBPF_TRACKER_AGENT_STARTED__";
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
/// The first stop request (SIGINT or SIGTERM) that has not been acted on.
static SIGNAL: AtomicI32 = AtomicI32::new(0);
/// Signals waiting to be passed on to the application: bit `n - 1` for
/// signal `n`. A pause and a continue never wait together.
static FORWARD: AtomicU64 = AtomicU64::new(0);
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
    /// The application's supplementary groups.
    #[serde(default)]
    groups: Vec<u32>,
    /// Variables that describe the application's own account, set in place
    /// of the values that describe the agent's.
    #[serde(default)]
    environment: Vec<(String, String)>,
    /// The limits on resources that the agent was started with. The
    /// collector changes its own, and the application gets these.
    #[serde(default)]
    limits: Vec<permissions::ResourceLimit>,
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
            notice!("ebpf-tracker-agent: {error}");
            125
        }
    }
}

fn run_inner(options: Options) -> Result<i32, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("capture supervisor requires root and Linux tracing permissions; the application is launched separately as --app-user".into());
    }
    kernel::check_host()?;
    let application = permissions::resolve_user(&options.app_user)?;
    let launcher = permissions::launcher_account();
    let groups = permissions::application_groups(&application, launcher.as_ref())
        .map_err(|error| format!("cannot determine the application's groups: {error}"))?;
    let environment = permissions::identity_environment(&application, launcher.as_ref(), |name| {
        std::env::var_os(name)
    });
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
    let signals = SignalGuard::install()
        .map_err(|error| format!("cannot install supervisor signal handlers: {error}"))?;
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
        return Err(format!(
            "cannot enable child reaping: {}",
            io::Error::last_os_error()
        ));
    }
    let output = match &options.output {
        Output::File(path) => permissions::create_capture(path).map_err(|error| {
            format!(
                "cannot create new capture {} (existing files and symlinks are refused): {error}",
                path.display()
            )
        })?,
        Output::Directory(directory) => {
            let started = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let (file, path) =
                permissions::create_capture_in(directory, started, std::process::id()).map_err(
                    |error| {
                        format!(
                            "cannot create a capture in {} (the directory must exist; symlinks are refused): {error}",
                            directory.display()
                        )
                    },
                )?;
            // The name is new on every run, so say where this one went.
            notice!("ebpf-tracker-agent: capture file: {}", path.display());
            file
        }
    };
    let output = Arc::new(Mutex::new(output));
    let directory = RunDirectory::new()
        .map_err(|error| format!("cannot create private runtime directory: {error}"))?;
    let stdout = inherited_descriptor(libc::STDOUT_FILENO)
        .map_err(|error| format!("cannot preserve application stdout: {error}"))?;
    let stderr = inherited_descriptor(libc::STDERR_FILENO)
        .map_err(|error| format!("cannot preserve application stderr: {error}"))?;
    let config = HelperConfig {
        agent_pid: std::process::id() as i32,
        uid: application.uid,
        gid: application.gid,
        last_capability,
        stdout_fd: stdout.as_raw_fd(),
        stderr_fd: stderr.as_raw_fd(),
        command: options.command,
        collector_env: settings
            .env
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        groups,
        environment,
        limits: permissions::resource_limits(),
    };
    let config_path = directory.path.join("config.json");
    write_private(
        &config_path,
        &serde_json::to_vec(&config).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("cannot prepare workload configuration: {error}"))?;
    let probe = directory.path.join("probe.bt");
    let helper = directory.path.join("workload-helper");
    let path_trial = settings.cut_paths.path_trial(
        tracing.exec_path_offset(),
        helper.as_os_str().as_encoded_bytes(),
    );
    let has_btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    let script = bpftrace::script(version, path_trial.as_ref(), has_btf, |syscall| {
        tracing.has_syscall(syscall)
    });
    write_private(&probe, script.as_bytes())
        .map_err(|error| format!("cannot prepare scoped probe: {error}"))?;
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
    // The agent now handles signals that were ignored when it started, as
    // SIGHUP is under nohup. A program started from here would get them with
    // their default action, which mostly ends it. So the collector ignores
    // them again, and the application inherits that through it, as it would
    // have inherited it without the agent.
    let ignored = signals.ignored;
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            ignore(ignored);
            Ok(())
        });
    }
    // The application's standard streams, as the container's runtime would
    // have handed them to its user.
    let _streams = permissions::StandardStreams::hand_to(application.uid);
    let mut collector = command.spawn().map_err(collector_missing)?;
    let collector_pid = collector.id() as i32;
    let collector_stdout = collector.stdout.take().expect("piped collector stdout");
    let collector_stderr = collector.stderr.take().expect("piped collector stderr");
    let (sender, receiver) = mpsc::channel();
    let event_sender = sender.clone();
    let capture = Arc::clone(&output);
    let cut_paths = settings.cut_paths;
    let started_program = helper.into_os_string().into_encoded_bytes();
    let out_thread = spawn_without_signals(move || {
        collector::read_collector(
            collector_stdout,
            &capture,
            &event_sender,
            &cut_paths,
            &started_program,
        )
    });
    let err_thread =
        spawn_without_signals(move || collector::read_diagnostics(collector_stderr, &sender));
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
            notice!("ebpf-tracker-agent: {note}");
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
    /// The collector showed the right path for the helper it started.
    ReadsPaths,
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
    // The terminal the agent was started on, if there is one. The application
    // takes the agent's place in front of it when it starts.
    let terminal = terminal::Terminal::controlling();
    let terminal = terminal.as_ref();
    let started = Instant::now();
    let mut ready = false;
    let mut scope_pid = None;
    let mut reads_paths = false;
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
                CollectorEvent::ReadsPaths => reads_paths = true,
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
        // A signal that is not a stop request is the application's to handle.
        // It waits until the application exists and is dropped once it ended.
        // Only the application's main process gets it, which is where the
        // sender's signal would have landed without the agent. Its children
        // would mostly die of a signal they never asked for. Signals that
        // wait together go out lowest number first, as the kernel delivers
        // them, and each once.
        //
        // A continue is the exception while the application is in front of
        // a terminal. A stop typed there, Ctrl-Z, pauses every process of
        // its group at once, and from outside a container only the agent can
        // be told to let them go on. So that continue goes to all of them.
        if app_status.is_some() {
            FORWARD.store(0, Ordering::SeqCst);
        } else if let Some(pid) = app_pid.filter(|pid| *pid > 1) {
            let mut pending = FORWARD.swap(0, Ordering::SeqCst);
            while pending != 0 {
                let signal = pending.trailing_zeros() as i32 + 1;
                let whole_group = signal == libc::SIGCONT
                    && terminal.is_some_and(|terminal| terminal.has_in_front(pid));
                unsafe {
                    libc::kill(if whole_group { -pid } else { pid }, signal);
                }
                pending &= pending - 1;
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
            failure.get_or_insert(if ready && scope_pid.is_some() && !reads_paths {
                "the collector never showed the path of the helper it started, so its reading of program paths could not be checked; the application was not released".into()
            } else {
                "tracing readiness/scope handshake timed out; the application was not released (requires the Linux host PID namespace)".into()
            });
        }
        if !released
            && ready
            && failure.is_none()
            && stop_signal.is_none()
            && collector_status.is_none()
        {
            match optional_number(&directory.join("helper-pid")) {
                // The path check arrives on its own line, before or after
                // the scope: wait for it without failing the scope check.
                Ok(Some(pid)) if Some(pid) == scope_pid && pid > 1 && !reads_paths => {}
                Ok(Some(pid)) if Some(pid) == scope_pid && pid > 1 => {
                    let result = write_record(output, &session_record())
                        .and_then(|_| write_private(&directory.join("go"), b"ready"));
                    match result {
                        Ok(()) => {
                            released = true;
                            notice!(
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
            if app_completion.is_none() {
                take_terminal_back(terminal, app_pid);
            }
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
    // Also for an application whose end was never reported.
    take_terminal_back(terminal, app_pid);
    if let Some(error) = failure {
        Err(error)
    } else {
        app_status
            .or_else(|| stop_signal.map(|signal| 128 + signal))
            .ok_or_else(|| "missing workload exit status".into())
    }
}

/// The application took the agent's place in front of the terminal when it
/// started. Once it has ended, the terminal goes back to the agent, and
/// through it to whoever started the agent there.
fn take_terminal_back(terminal: Option<&terminal::Terminal>, app_pid: Option<i32>) {
    if let (Some(terminal), Some(pid)) = (terminal, app_pid) {
        // The application's process ID is also the ID of its group.
        terminal.take_back_from(pid);
    }
}

extern "C" fn receive_signal(signal: i32) {
    let _ = SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
}

extern "C" fn forward_signal(signal: i32) {
    if !(1..=64).contains(&signal) {
        return;
    }
    // As in the kernel, a continue takes back a pause that still waits, and
    // a pause a continue. Sent in order of their numbers, a pause that was
    // followed by a continue would otherwise leave the application stopped.
    let taken_back = match signal {
        libc::SIGCONT => signal_bit(libc::SIGTSTP),
        libc::SIGTSTP => signal_bit(libc::SIGCONT),
        _ => 0,
    };
    let _ = FORWARD.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |waiting| {
        Some((waiting & !taken_back) | signal_bit(signal))
    });
}

/// The bit of signal `n`, 1 to 64, in a set of signals.
const fn signal_bit(signal: i32) -> u64 {
    1 << (signal - 1)
}

/// Ignores each signal of the set in the calling process. For a child between
/// its fork and its exec, where little else is allowed: one system call each.
fn ignore(mut signals: u64) {
    while signals != 0 {
        unsafe {
            libc::signal(signals.trailing_zeros() as i32 + 1, libc::SIG_IGN);
        }
        signals &= signals - 1;
    }
}

/// The signals the agent handles: the stop requests and those it passes on.
fn handled_signals() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
    }
    for signal in [libc::SIGINT, libc::SIGTERM]
        .into_iter()
        .chain(forwarded_signals())
    {
        unsafe {
            libc::sigaddset(&mut set, signal);
        }
    }
    set
}

/// Starts a thread that takes none of the agent's signals. The handlers then
/// run on the supervising thread alone, so two signals are noted in the order
/// in which the kernel handed them over.
fn spawn_without_signals<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> thread::JoinHandle<T> {
    let handled = handled_signals();
    let mut before: libc::sigset_t = unsafe { std::mem::zeroed() };
    // A new thread starts with the mask of the thread that creates it.
    unsafe {
        libc::pthread_sigmask(libc::SIG_BLOCK, &handled, &mut before);
    }
    let thread = thread::spawn(work);
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &before, std::ptr::null_mut());
    }
    thread
}

/// Every signal that can be caught and is not a stop request belongs to the
/// application: an operator sends one to make a service reload, reopen its
/// logs, dump its state, resize or pause. Left to their default action, most
/// of them end or stop the agent, which cuts the capture short and leaves the
/// application without an orderly shutdown: it runs on untraced, or the
/// runtime kills it together with the container. So the agent hands them to
/// the application's main process instead, which is where they would have
/// arrived without it.
///
/// The exceptions are about the agent itself and stay with it: its children
/// (SIGCHLD), and what the kernel raises against the process that caused it,
/// which is a fault, an abort, a write to a closed pipe, a resource limit or
/// terminal access from the background.
fn forwarded_signals() -> impl Iterator<Item = i32> {
    const KEPT: [i32; 17] = [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGKILL,
        libc::SIGSTOP,
        libc::SIGCHLD,
        libc::SIGILL,
        libc::SIGTRAP,
        libc::SIGABRT,
        libc::SIGBUS,
        libc::SIGFPE,
        libc::SIGSEGV,
        libc::SIGSYS,
        libc::SIGPIPE,
        libc::SIGXCPU,
        libc::SIGXFSZ,
        libc::SIGTTIN,
        libc::SIGTTOU,
    ];
    // The standard signals are 1 to 31 on every architecture. The C library
    // keeps the first real-time signals for itself, so that range is asked for.
    (1..32)
        .filter(|signal| !KEPT.contains(signal))
        .chain(libc::SIGRTMIN()..=libc::SIGRTMAX())
}

struct SignalGuard {
    previous: Vec<(i32, libc::sigaction)>,
    /// The passed-on signals that were ignored before the agent handled them.
    ignored: u64,
}
impl SignalGuard {
    fn install() -> io::Result<Self> {
        SIGNAL.store(0, Ordering::SeqCst);
        FORWARD.store(0, Ordering::SeqCst);
        let mut guard = Self {
            previous: Vec::new(),
            ignored: 0,
        };
        let stop = [libc::SIGINT, libc::SIGTERM]
            .into_iter()
            .map(|signal| (signal, receive_signal as extern "C" fn(i32), false));
        let forward =
            forwarded_signals().map(|signal| (signal, forward_signal as extern "C" fn(i32), true));
        for (signal, handler, passed_on) in stop.chain(forward) {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handler as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            // No handler interrupts another: each signal is noted before the
            // next one is looked at.
            action.sa_mask = handled_signals();
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut old) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if passed_on && old.sa_sigaction == libc::SIG_IGN {
                guard.ignored |= signal_bit(signal);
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
        sender.send(CollectorEvent::ReadsPaths).unwrap();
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
        sender.send(CollectorEvent::ReadsPaths).unwrap();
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
    fn operator_signals_reach_the_application_and_do_not_stop_the_run() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        let _signals = SignalGuard::install().unwrap();
        let directory = RunDirectory::new().unwrap();
        let output =
            Mutex::new(permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap());
        // The application, in its own process group as the helper starts it.
        // It notes the two signals and keeps running. So does a child of it,
        // which must not receive them.
        let mut application = Command::new("/bin/sh");
        application
            .args([
                "-c",
                "trap ': > \"$1/got-hup\"' HUP; trap ': > \"$1/got-usr1\"' USR1; (trap ': > \"$1/child-signalled\"' HUP USR1; while :; do sleep 0.01; done) & : > \"$1/app-ready\"; while :; do sleep 0.01; done",
                "application",
            ])
            .arg(&directory.path)
            .process_group(0);
        let application = application.spawn().unwrap().id() as i32;
        while !directory.path.join("app-ready").exists() {
            thread::sleep(POLL);
        }
        // Both arrive before the application has been announced, and wait.
        unsafe {
            libc::raise(libc::SIGHUP);
            libc::raise(libc::SIGUSR1);
        }
        // The collector publishes the application once it is released, and
        // reports a clean exit after the application has seen both signals,
        // or after five seconds if they never arrive.
        let script = format!(
            "while [ ! -f \"$1/go\" ]; do sleep 0.01; done; printf {application} > \"$1/app-pid.tmp\"; mv \"$1/app-pid.tmp\" \"$1/app-pid\"; tries=0; while {{ [ ! -f \"$1/got-hup\" ] || [ ! -f \"$1/got-usr1\" ]; }} && [ $tries -lt 500 ]; do sleep 0.01; tries=$((tries + 1)); done; printf 0 > \"$1/status.tmp\"; mv \"$1/status.tmp\" \"$1/status\""
        );
        let collector = mock_collector(&script, &directory.path);
        write_number(&directory.path.join("helper-pid"), collector).unwrap();
        let (sender, receiver) = mpsc::channel();
        sender.send(CollectorEvent::Ready).unwrap();
        sender.send(CollectorEvent::Scope(collector)).unwrap();
        sender.send(CollectorEvent::ReadsPaths).unwrap();
        let result = supervise(
            collector,
            &directory.path,
            &receiver,
            &output,
            Duration::from_secs(1),
            Duration::from_secs(5),
            FLUSH,
        );
        // Neither signal was taken as a stop request: the run ended because
        // the workload reported its own status.
        assert_eq!(result, Ok(0));
        assert!(directory.path.join("got-hup").exists());
        assert!(directory.path.join("got-usr1").exists());
        assert!(!directory.path.join("child-signalled").exists());
        assert!(!directory.path.join("stop").exists());
    }

    #[test]
    fn every_catchable_signal_is_passed_on_unless_it_is_a_stop_or_about_the_agent() {
        let forwarded: Vec<i32> = forwarded_signals().collect();
        for passed in [
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGUSR1,
            libc::SIGUSR2,
            libc::SIGWINCH,
            libc::SIGALRM,
            libc::SIGVTALRM,
            libc::SIGPROF,
            libc::SIGIO,
            libc::SIGURG,
            libc::SIGPWR,
            libc::SIGTSTP,
            libc::SIGCONT,
            libc::SIGRTMIN(),
            libc::SIGRTMAX(),
        ] {
            assert!(
                forwarded.contains(&passed),
                "signal {passed} is not passed on"
            );
        }
        for kept in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGKILL,
            libc::SIGSTOP,
            libc::SIGCHLD,
            libc::SIGSEGV,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGILL,
            libc::SIGTRAP,
            libc::SIGSYS,
            libc::SIGABRT,
            libc::SIGPIPE,
            libc::SIGXCPU,
            libc::SIGXFSZ,
            libc::SIGTTIN,
            libc::SIGTTOU,
        ] {
            assert!(
                !forwarded.contains(&kept),
                "signal {kept} must stay with the agent"
            );
        }
        // Each has its own bit in the set of signals waiting to be passed on.
        let mut bits = 0u64;
        for signal in &forwarded {
            assert!((1..=64).contains(signal), "signal {signal} has no bit");
            assert_eq!(
                bits & (1 << (signal - 1)),
                0,
                "signal {signal} is listed twice"
            );
            bits |= 1 << (signal - 1);
        }
        // The 31 standard signals less the 17 that stay, and the real-time range.
        let real_time = (libc::SIGRTMAX() - libc::SIGRTMIN() + 1) as usize;
        assert_eq!(forwarded.len(), 14 + real_time);
        // Installing a handler for every one of them works.
        let _lock = PROCESS_TESTS.lock().unwrap();
        drop(SignalGuard::install().unwrap());
    }

    #[test]
    fn a_continue_takes_back_a_waiting_pause_and_a_pause_a_continue() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        let waiting = |arrived: &[i32]| {
            FORWARD.store(0, Ordering::SeqCst);
            for signal in arrived {
                forward_signal(*signal);
            }
            FORWARD.swap(0, Ordering::SeqCst)
        };
        let set = |signals: &[i32]| {
            signals
                .iter()
                .fold(0, |set, signal| set | signal_bit(*signal))
        };
        // The one that came last decides whether the application runs. Passed
        // on by number alone, a pause followed by a continue would stop it.
        assert_eq!(
            waiting(&[libc::SIGTSTP, libc::SIGCONT]),
            set(&[libc::SIGCONT])
        );
        assert_eq!(
            waiting(&[libc::SIGCONT, libc::SIGTSTP]),
            set(&[libc::SIGTSTP])
        );
        assert_eq!(
            waiting(&[libc::SIGTSTP, libc::SIGCONT, libc::SIGTSTP]),
            set(&[libc::SIGTSTP])
        );
        // Other signals wait beside them, each once however often it came.
        assert_eq!(
            waiting(&[
                libc::SIGHUP,
                libc::SIGTSTP,
                libc::SIGUSR1,
                libc::SIGHUP,
                libc::SIGCONT
            ]),
            set(&[libc::SIGHUP, libc::SIGUSR1, libc::SIGCONT])
        );
        // A number that is no signal changes nothing.
        assert_eq!(waiting(&[0, 65, -1]), 0);
    }

    #[test]
    fn a_signal_ignored_before_the_agent_started_is_ignored_again_by_its_children() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        // One signal ignored, as nohup leaves SIGHUP, and one left alone.
        let ignored_before = unsafe { libc::signal(libc::SIGUSR2, libc::SIG_IGN) };
        let default_before = unsafe { libc::signal(libc::SIGUSR1, libc::SIG_DFL) };
        let signals = SignalGuard::install().unwrap();
        assert_ne!(signals.ignored & signal_bit(libc::SIGUSR2), 0);
        assert_eq!(signals.ignored & signal_bit(libc::SIGUSR1), 0);
        // What a program started from here ignores, by its own account.
        let ignored_by_child = |again: u64| {
            let mut child = Command::new("cat");
            child.arg("/proc/self/status");
            unsafe {
                child.pre_exec(move || {
                    ignore(again);
                    Ok(())
                });
            }
            let status = String::from_utf8(child.output().unwrap().stdout).unwrap();
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))
                .expect("SigIgn in /proc/self/status");
            u64::from_str_radix(line.trim(), 16).unwrap()
        };
        // The agent's handler alone would hand the child the default action.
        assert_eq!(ignored_by_child(0) & signal_bit(libc::SIGUSR2), 0);
        // Started as the collector is, the child ignores it again, and
        // nothing that was not ignored before.
        let child = ignored_by_child(signals.ignored);
        assert_ne!(child & signal_bit(libc::SIGUSR2), 0);
        assert_eq!(child & signal_bit(libc::SIGUSR1), 0);
        // Afterwards the agent's own process is as it was.
        drop(signals);
        let mut now: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGUSR2, std::ptr::null(), &mut now);
        }
        assert_eq!(now.sa_sigaction, libc::SIG_IGN);
        unsafe {
            libc::signal(libc::SIGUSR2, ignored_before);
            libc::signal(libc::SIGUSR1, default_before);
        }
    }

    #[test]
    fn signals_are_noted_one_at_a_time_on_the_supervising_thread() {
        fn mask() -> libc::sigset_t {
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut set);
            }
            set
        }
        let holds = |set: &libc::sigset_t, signal| unsafe { libc::sigismember(set, signal) } == 1;
        let _lock = PROCESS_TESTS.lock().unwrap();
        let _signals = SignalGuard::install().unwrap();
        // While one handler runs, the agent's other signals wait.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGTSTP, std::ptr::null(), &mut action);
        }
        assert!(holds(&action.sa_mask, libc::SIGCONT));
        assert!(holds(&action.sa_mask, libc::SIGTERM));
        assert!(!holds(&action.sa_mask, libc::SIGSEGV));
        // A thread started beside the supervisor takes none of them, and the
        // thread that started it is left as it was.
        let before = mask();
        let inside = spawn_without_signals(mask).join().unwrap();
        let after = mask();
        for signal in [libc::SIGINT, libc::SIGTERM]
            .into_iter()
            .chain(forwarded_signals())
        {
            assert!(holds(&inside, signal), "signal {signal} is not held back");
            assert_eq!(holds(&before, signal), holds(&after, signal));
        }
        assert!(!holds(&inside, libc::SIGSEGV));
    }

    #[test]
    fn an_incomplete_or_mismatched_handshake_never_releases_workload() {
        let _lock = PROCESS_TESTS.lock().unwrap();
        // Each case lacks one thing: the scope, the right scope, or the proof
        // that the collector reads a program's path.
        for (scope_offset, reads_paths, expected) in [
            (None, true, "handshake timed out"),
            (Some(1), true, "PID mismatch"),
            (Some(0), false, "never showed the path"),
        ] {
            let _signals = SignalGuard::install().unwrap();
            let directory = RunDirectory::new().unwrap();
            let output = Mutex::new(
                permissions::create_capture(&directory.path.join("capture.jsonl")).unwrap(),
            );
            let collector = mock_collector("exec sleep 30", &directory.path);
            write_number(&directory.path.join("helper-pid"), collector).unwrap();
            let (sender, receiver) = mpsc::channel();
            sender.send(CollectorEvent::Ready).unwrap();
            if let Some(offset) = scope_offset {
                sender
                    .send(CollectorEvent::Scope(collector + offset))
                    .unwrap();
            }
            if reads_paths {
                sender.send(CollectorEvent::ReadsPaths).unwrap();
            }
            let error = supervise(
                collector,
                &directory.path,
                &receiver,
                &output,
                Duration::from_secs(1),
                Duration::from_millis(80),
                FLUSH,
            )
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!directory.path.join("go").exists());
        }
    }
}
