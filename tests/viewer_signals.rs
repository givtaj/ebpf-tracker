//! A script or a process supervisor stops the CLI alone, not its process
//! group. The viewer the CLI started must not keep listening after that.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Stands in for Node: it reports its process ID and waits to be stopped.
const STAND_IN_NODE: &str = "#!/bin/sh\necho \"stand-in viewer $$\" >&2\nexec sleep 30\n";

fn kill(signal: &str, pid: &str) -> bool {
    Command::new("kill")
        .args([&format!("-{signal}"), pid])
        .stderr(Stdio::null())
        .status()
        .expect("kill runs")
        .success()
}

fn stopping_the_cli_stops_the_viewer(signal: &str) {
    let bin = std::env::temp_dir().join(format!(
        "ebpf-tracker-signals-{}-{signal}",
        std::process::id()
    ));
    fs::create_dir_all(&bin).unwrap();
    let node = bin.join("node");
    fs::write(&node, STAND_IN_NODE).unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cli = Command::new(env!("CARGO_BIN_EXE_ebpf-tracker"))
        .args(["replay", "--example"])
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the CLI starts");
    // Kept open until the end, so that the CLI can still write to it.
    let mut stderr = BufReader::new(cli.stderr.take().unwrap()).lines();
    let viewer = stderr
        .by_ref()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("stand-in viewer ").map(str::to_owned))
        .expect("the CLI starts the viewer");

    assert!(kill(signal, &cli.id().to_string()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let cli_ended = loop {
        if cli.try_wait().unwrap().is_some() {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        thread::sleep(Duration::from_millis(10));
    };
    let viewer_running = kill("0", &viewer);

    // Clean up before asserting, so that a failure leaves nothing running.
    if viewer_running {
        kill("KILL", &viewer);
    }
    if !cli_ended {
        let _ = cli.kill();
        let _ = cli.wait();
    }
    let _ = fs::remove_dir_all(&bin);

    assert!(
        cli_ended,
        "the CLI was still running 10 s after SIG{signal}"
    );
    assert!(
        !viewer_running,
        "the viewer kept running after SIG{signal} stopped the CLI"
    );
}

#[test]
fn sigint_to_the_cli_stops_the_viewer() {
    stopping_the_cli_stops_the_viewer("INT");
}

#[test]
fn sigterm_to_the_cli_stops_the_viewer() {
    stopping_the_cli_stops_the_viewer("TERM");
}
