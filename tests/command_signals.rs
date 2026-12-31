//! Ctrl-C, a script or a process supervisor stops the CLI. The traced command
//! must stop with it, and the CLI must end by the same signal.
#![cfg(unix)]

use libc::{SIGINT, SIGKILL, SIGTERM};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const RUNNING: bool = true;
const STOPPED: bool = false;

/// The CLI in a process group of its own, once it has called `docker compose run`.
struct Tracker {
    cli: Child,
    project: PathBuf,
}

impl Tracker {
    fn start(options: &[&str], env: &[(&str, &str)]) -> Self {
        static STARTED: AtomicU32 = AtomicU32::new(0);
        let project = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "command-signals-{}-{}",
            std::process::id(),
            STARTED.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(project.join("containers")).expect("folders should be created");
        let mut cli = Command::new(env!("CARGO_BIN_EXE_ebpf-tracker"))
            .args(options)
            .arg("/bin/true")
            .current_dir(&project)
            .env_remove("EBPF_TRACKER_COMPOSE_FILE")
            .env("EBPF_TRACKER_CACHE_DIR", env!("CARGO_TARGET_TMPDIR"))
            .env(
                "PATH",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stand-ins"),
            )
            .env("CONTAINERS", project.join("containers"))
            .envs(env.iter().copied())
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("tracker should run");
        // As when Ctrl-C also ends the `jq` that reads the trace.
        drop(cli.stdout.take());
        let mut stderr = BufReader::new(cli.stderr.take().unwrap()).lines();
        stderr
            .by_ref()
            .map_while(Result::ok)
            .find(|line| line.contains(" run --rm "))
            .expect("Docker should be told to run the command");
        // Read to the end, so that the CLI can go on writing.
        thread::spawn(move || stderr.for_each(drop));
        Self { cli, project }
    }

    fn cli(&self) -> i32 {
        self.cli.id() as i32
    }

    /// The process ID of the traced command, once Docker has started it.
    fn command(&self) -> i32 {
        for _ in 0..1000 {
            let container = fs::read_dir(self.project.join("containers"))
                .unwrap()
                .next();
            let pid = container.and_then(|file| fs::read_to_string(file.unwrap().path()).ok());
            if let Some(pid) = pid.and_then(|pid| pid.trim().parse().ok()) {
                return pid;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the traced command did not start");
    }

    /// The signal that ended the CLI within 10 s, and whether the command still
    /// ran at that moment.
    fn end(mut self) -> (Option<i32>, bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut status = None;
        while status.is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            status = self.cli.try_wait().unwrap();
        }
        let command = self.command();
        let running = kill(command, 0);

        // Leaves nothing running for the next test.
        kill(command, SIGKILL);
        kill(-self.cli(), SIGKILL);
        let _ = self.cli.wait();
        let _ = fs::remove_dir_all(&self.project);
        (status.and_then(|status| status.signal()), running)
    }
}

/// A negative process ID stands for the whole group.
fn kill(pid: i32, signal: i32) -> bool {
    unsafe { libc::kill(pid, signal) == 0 }
}

#[test]
fn a_signal_to_the_cli_alone_stops_the_command() {
    let modes: [&[&str]; 3] = [&["--emit", "raw"], &["--emit", "jsonl"], &["--log-enable"]];
    for mode in modes {
        for signal in [SIGINT, SIGTERM] {
            let tracker = Tracker::start(mode, &[]);
            tracker.command();
            kill(tracker.cli(), signal);
            assert_eq!(tracker.end(), (Some(signal), STOPPED), "{mode:?}");
        }
    }
}

/// Ctrl-C reaches every process of the group, Docker's client included.
/// `timeout` signals the CLI first and then its group, so the CLI twice.
#[test]
fn a_signal_to_the_whole_group_stops_the_command() {
    let trace = [("RUN_STDOUT", "openat comm=app pid=1 file=/a\n")];
    for (signal, cli_first) in [(SIGINT, false), (SIGTERM, true)] {
        let tracker = Tracker::start(&["--emit", "jsonl"], &trace);
        tracker.command();
        if cli_first {
            kill(tracker.cli(), signal);
        }
        kill(-tracker.cli(), signal);
        assert_eq!(tracker.end(), (Some(signal), STOPPED));
    }
}

#[test]
fn a_signal_stops_a_command_that_docker_is_still_starting() {
    let tracker = Tracker::start(&[], &[("CREATE_SECONDS", "0.5")]);
    kill(tracker.cli(), SIGTERM);
    assert_eq!(tracker.end(), (Some(SIGTERM), STOPPED));
}

#[test]
fn another_ctrl_c_ends_the_cli_when_docker_hangs() {
    let mut tracker = Tracker::start(&[], &[("RM_HANGS", "1")]);
    tracker.command();
    kill(tracker.cli(), SIGINT);
    thread::sleep(Duration::from_millis(500));
    assert!(tracker.cli.try_wait().unwrap().is_none(), "it should wait");
    // The first of these can still be too early on a slow machine.
    for _ in 0..20 {
        kill(tracker.cli(), SIGINT);
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(tracker.end(), (Some(SIGINT), RUNNING));
}
