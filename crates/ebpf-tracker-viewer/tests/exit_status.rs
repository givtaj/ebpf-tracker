//! A script that starts the viewer gets 125 when Node.js or the viewer failed.
#![cfg(unix)]

use std::process::Command;

#[test]
fn a_viewer_that_fails_exits_125() {
    let stand_ins = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/stand-ins");
    // The last one finds no Node.js.
    for (path, node, viewer) in [(stand_ins, "0", 0), (stand_ins, "1", 125), ("", "0", 125)] {
        let status = Command::new(env!("CARGO_BIN_EXE_ebpf-tracker-viewer"))
            .env("PATH", path)
            .env("VIEWER_STATUS", node)
            .status()
            .expect("the viewer should run");
        assert_eq!(
            status.code(),
            Some(viewer),
            "Node ended with {node}, PATH={path}"
        );
    }
}
