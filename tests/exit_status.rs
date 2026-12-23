//! What a script learns from the CLI's exit status: its own command's status,
//! or 125 when the tracker failed.
#![cfg(unix)]

use std::process::{Command, Output};

const STAND_INS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/stand-ins");

fn tracker(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ebpf-tracker"))
        .args(args)
        .current_dir(env!("CARGO_TARGET_TMPDIR"))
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
fn a_viewer_that_fails_exits_125() {
    let failed = tracker(&["replay", "--example"], &[("VIEWER_STATUS", "1")]);
    assert_eq!(failed.status.code(), Some(125), "{failed:?}");
    let closed = tracker(&["replay", "--example"], &[]);
    assert_eq!(closed.status.code(), Some(0), "{closed:?}");
}
