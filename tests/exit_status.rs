//! What a script learns from the CLI's exit status: its own command's status,
//! or 125 when the tracker failed.
#![cfg(unix)]

use std::fs;
use std::process::{Command, Output};

const TRACKER: &str = env!("CARGO_BIN_EXE_ebpf-tracker");
const STAND_INS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stand-ins");

fn tracker(args: &[&str], env: &[(&str, &str)]) -> Output {
    tracker_in(env!("CARGO_TARGET_TMPDIR"), args, env)
}

fn tracker_in(project: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(TRACKER);
    run_in(project, command.args(args), env)
}

fn run_in(project: &str, command: &mut Command, env: &[(&str, &str)]) -> Output {
    command
        .current_dir(project)
        .env_remove("EBPF_TRACKER_COMPOSE_FILE")
        .env("EBPF_TRACKER_CACHE_DIR", env!("CARGO_TARGET_TMPDIR"))
        .env("PATH", STAND_INS)
        .envs(env.iter().copied())
        .output()
        .expect("tracker should run")
}

#[test]
fn the_traced_command_keeps_its_exit_status() {
    let modes: [&[&str]; 3] = [&["--emit", "raw"], &["--emit", "jsonl"], &["--log-enable"]];
    for mode in modes {
        for status in [
            "0", "1", "2", "23", "125", "126", "127", "137", "143", "255",
        ] {
            let args = [mode, &["/bin/true"]].concat();
            let output = tracker(&args, &[("RUN_STATUS", status)]);
            assert_eq!(
                output.status.code().map(|code| code.to_string()).as_deref(),
                Some(status),
                "{args:?}: {output:?}"
            );
        }
    }
}

#[test]
fn wrong_usage_and_configuration_exit_125() {
    let cases: [&[&str]; 6] = [
        &[],
        &["--emitt", "jsonl", "/bin/true"],
        &["--emit", "xml", "/bin/true"],
        &["--config", "missing.toml", "/bin/true"],
        &["demo", "missing-example"],
        &["replay", "missing.jsonl"],
    ];
    for args in cases {
        let output = tracker(args, &[]);
        assert_eq!(output.status.code(), Some(125), "{args:?}: {output:?}");
    }
}

#[test]
fn missing_docker_exits_125() {
    let output = tracker(&["/bin/true"], &[("PATH", "")]);
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to run docker compose: "),
        "{stderr}"
    );
    assert!(!stderr.contains("Usage:"), "only the reason: {stderr}");
}

#[test]
fn docker_that_cannot_build_the_image_exits_125_without_starting_the_command() {
    for mode in ["raw", "jsonl"] {
        let output = tracker(&["--emit", mode, "/bin/true"], &[("BUILD_STATUS", "1")]);
        assert_eq!(output.status.code(), Some(125), "{mode}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("command started"), "{mode}: {stderr}");
        assert!(
            !stderr.contains("Usage:"),
            "Docker's reason must stay in view: {stderr}"
        );
    }
}

#[test]
fn build_output_stays_off_stdout() {
    for mode in ["raw", "jsonl"] {
        let output = tracker(&["--emit", mode, "/bin/true"], &[]);
        assert!(output.stdout.is_empty(), "{mode}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("stand-in: building"));
    }
}

#[test]
fn what_the_command_prints_is_not_read_as_a_trace_record() {
    let printed = "10%\n@total: 7\nwrite comm=app pid=1 bytes=2\n";
    let trace = "openat comm=app pid=1 file=/a\n@openat: 1\n";
    let env = [("RUN_STDOUT", trace), ("RUN_STDERR", printed)];
    let output = tracker(&["--emit", "jsonl", "/bin/true"], &env);
    let records = String::from_utf8_lossy(&output.stdout);
    let records = records.lines().collect::<Vec<_>>();
    assert_eq!(records.len(), 2, "{records:#?}");
    assert!(records[0].contains(r#""file":"/a""#), "{records:#?}");
    assert!(records[1].contains(r#""metric":"openat""#), "{records:#?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(printed));
}

/// `perf trace` prints its records there, unlike bpftrace.
#[test]
fn perf_records_are_read_from_stderr() {
    let trace = "991.447 ( 0.021 ms): app/7 write(fd: 1, buf: 0xffff8f6f, count: 85) = 85\n";
    let args = ["--transport", "perf", "--emit", "jsonl", "/bin/true"];
    let output = tracker(&args, &[("RUN_STDERR", trace)]);
    let records = String::from_utf8_lossy(&output.stdout);
    assert!(records.contains(r#""bytes":85"#), "{output:?}");
}

/// A question waits for its answer on a line that has no end yet.
#[test]
fn a_terminal_shows_text_before_its_line_ends() {
    let project = env!("CARGO_TARGET_TMPDIR");
    let screen = format!("{project}/screen");
    // `script` runs a command in a terminal and copies what it shows to a file.
    let mut script = Command::new("/usr/bin/script");
    if cfg!(target_os = "macos") {
        script.args(["-qF", &screen, TRACKER, "--emit", "jsonl", "/bin/true"]);
    } else {
        let command = format!("'{TRACKER}' --emit jsonl /bin/true");
        script.args(["-qefc", &command, &screen]);
    }
    let env = [
        ("RUN_STDERR", "Continue? "),
        ("RUN_SCREEN", screen.as_str()),
    ];
    let output = run_in(project, &mut script, &env);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

/// The folder must be the test's own: two logs started in the same second share
/// a name.
fn session_log(folder: &str, mode: &str, env: &[(&str, &str)]) -> String {
    let project = format!("{}/{folder}", env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&project).expect("project folder should be created");
    let args = ["--log-enable", "--emit", mode, "/bin/true"];
    let output = tracker_in(&project, &args, env);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let path = stderr
        .lines()
        .find_map(|line| line.strip_prefix("logging enabled: "))
        .expect("the tracker should name its session log");
    fs::read_to_string(path).expect("session log should be readable")
}

#[test]
fn build_output_stays_out_of_the_session_log() {
    for mode in ["raw", "jsonl"] {
        let log = session_log("session-log", mode, &[]);
        assert!(log.contains("stand-in: command started"), "{mode}: {log}");
        assert!(!log.contains("stand-in: building"), "{mode}: {log}");
    }
}

/// A replay can lose a record that shares its line with text.
#[test]
fn text_without_a_line_end_gets_a_log_line_of_its_own() {
    for terminal in ["0", "1"] {
        let env = [
            ("RUN_STDERR", "10%"),
            ("EBPF_TRACKER_INTERACTIVE_PTY", terminal),
        ];
        let log = session_log("unfinished-text", "jsonl", &env);
        assert!(log.contains("\n10%\n"), "terminal {terminal}: {log}");
    }
}

#[test]
fn the_image_is_built_with_the_files_and_folder_of_the_run() {
    let dir = env!("CARGO_TARGET_TMPDIR");
    let compose = format!("{dir}/compose.yml");
    let config = format!("{dir}/limits.toml");
    let limits = "[probe]\nexec = true\n[runtime]\npids_limit = 256\n";
    fs::write(&compose, "").expect("compose file should be written");
    fs::write(&config, limits).expect("config should be written");
    let output = tracker(
        &["--config", config.as_str(), "/bin/true"],
        &[("EBPF_TRACKER_COMPOSE_FILE", compose.as_str())],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let project = fs::canonicalize(dir).expect("project folder should exist");
    for step in ["build bpftrace", "run --rm"] {
        let call = format!(
            "stand-in: {}: docker compose -f {compose} -f {dir}/generated-runtime.override.yml {step}",
            project.display()
        );
        assert!(stderr.contains(&call), "{call}\nis not in:\n{stderr}");
    }
}

#[test]
fn a_viewer_that_fails_exits_125() {
    let failed = tracker(&["replay", "--example"], &[("VIEWER_STATUS", "1")]);
    assert_eq!(failed.status.code(), Some(125), "{failed:?}");
    let closed = tracker(&["replay", "--example"], &[]);
    assert_eq!(closed.status.code(), Some(0), "{closed:?}");
}
