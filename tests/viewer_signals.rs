//! A script or a process supervisor stops the CLI alone, not its process
//! group. The viewer must close, and the CLI must end by the same signal.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const SIGINT: i32 = 2;
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;

// Stand-ins for Node. Each one names the process that a test must clean up.

/// Ends with status 0 on a stop signal, as the viewer does. It takes a moment, so
/// that a CLI that does not wait for it ends first.
const CLOSES: &str = r#"trap 'sleep 0.3; exit 0' INT TERM
echo "stand-in viewer $$" >&2
while :; do sleep 0.05; done"#;

/// Is paused and goes on before it names itself, then closes in the same way.
/// The loop also ends a pause that starts late, on a slow machine.
const CLOSES_AFTER_A_PAUSE: &str = r#"trap 'sleep 0.3; exit 0' INT TERM
(while sleep 0.3; do kill -CONT $$ || exit; done) 2>/dev/null & kill -STOP $$
echo "stand-in viewer $$" >&2
while :; do sleep 0.05; done"#;

const IGNORES_SIGNALS: &str = r#"trap '' INT TERM
echo "stand-in viewer $$" >&2
exec sleep 30"#;

/// Ends by itself and leaves a process behind that holds its output pipes.
const LEAVES_PIPES_OPEN: &str = r#"sleep 30 &
echo "stand-in viewer $!" >&2"#;

fn kill(signal: i32, pid: &str) -> bool {
    Command::new("kill")
        .args([&format!("-{signal}"), pid])
        .stderr(Stdio::null())
        .status()
        .expect("kill runs")
        .success()
}

/// Starts the CLI from a shell that first runs `setup`, sends it `signal` and
/// requires that it ends by that signal.
fn stop_the_cli(setup: &str, viewer: &str, signal: i32) {
    let bin = std::env::temp_dir().join(format!(
        "ebpf-tracker-signals-{}-{}",
        std::process::id(),
        thread::current().name().unwrap()
    ));
    fs::create_dir_all(&bin).unwrap();
    let node = bin.join("node");
    fs::write(&node, format!("#!/bin/sh\n{viewer}\n")).unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cli = Command::new("/bin/sh")
        .args(["-c", &format!("{setup}\nexec \"$0\" \"$@\"")])
        .args([env!("CARGO_BIN_EXE_ebpf-tracker"), "replay", "--example"])
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI starts");
    // Kept open until the end, so that the CLI can still write to it.
    let mut stderr = BufReader::new(cli.stderr.take().unwrap()).lines();
    let viewer_pid = stderr
        .by_ref()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("stand-in viewer ").map(str::to_owned))
        .expect("the CLI starts the viewer");

    let cli_pid = cli.id().to_string();
    assert!(kill(signal, &cli_pid));
    // Asks every 100 ms, for 10 s.
    let status = (0..100).find_map(|_| {
        thread::sleep(Duration::from_millis(100));
        let status = cli.try_wait().unwrap();
        if status.is_none() && viewer == IGNORES_SIGNALS {
            kill(signal, &cli_pid);
        }
        status
    });
    let running = kill(0, &viewer_pid);

    // Clean up before asserting, so that a failure leaves nothing running.
    if running {
        kill(SIGKILL, &viewer_pid);
    }
    let _ = cli.kill();
    let _ = cli.wait();
    let _ = fs::remove_dir_all(&bin);

    assert_eq!(
        status.and_then(|status| status.signal()),
        Some(signal),
        "how the CLI ended within 10 s of signal {signal}: {status:?}"
    );
    let closes = [CLOSES, CLOSES_AFTER_A_PAUSE].contains(&viewer);
    assert!(
        !(closes && running),
        "the viewer was still running when signal {signal} had ended the CLI"
    );
}

#[test]
fn sigint_closes_the_viewer_and_ends_the_cli() {
    stop_the_cli("", CLOSES, SIGINT);
}

#[test]
fn sigterm_closes_the_viewer_and_ends_the_cli() {
    stop_the_cli("", CLOSES, SIGTERM);
}

#[test]
fn a_signal_closes_a_viewer_that_was_paused() {
    stop_the_cli("", CLOSES_AFTER_A_PAUSE, SIGTERM);
}

/// A script starts a background command with SIGINT ignored.
#[test]
fn sigint_ends_a_cli_that_was_started_with_sigint_ignored() {
    stop_the_cli("trap '' INT", CLOSES, SIGINT);
}

#[test]
fn a_later_signal_ends_the_cli_when_the_viewer_is_stuck() {
    stop_the_cli("", IGNORES_SIGNALS, SIGINT);
    stop_the_cli("", IGNORES_SIGNALS, SIGTERM);
}

#[test]
fn a_signal_ends_the_cli_when_only_the_output_pipes_are_left() {
    stop_the_cli("", LEAVES_PIPES_OPEN, SIGTERM);
}
