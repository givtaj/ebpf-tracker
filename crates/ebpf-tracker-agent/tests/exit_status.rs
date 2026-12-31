//! The agent's own failures end with 125, so 2 is always the application's.

use std::process::Command;

#[test]
fn wrong_options_exit_125() {
    let status = Command::new(env!("CARGO_BIN_EXE_ebpf-tracker-agent"))
        .arg("--no-such-option")
        .status()
        .expect("the agent should run");
    assert_eq!(status.code(), Some(125));
}
