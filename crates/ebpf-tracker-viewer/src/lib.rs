use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const VIEWER_SCRIPT_FILE_NAME: &str = "live-trace-matrix.js";
const DEMO_LIBRARY_DIR_NAME: &str = "demo-library";
const EXAMPLE_FILE_NAME: &str = "axum-missing-file.jsonl";
const EMBEDDED_EXAMPLE: &str = include_str!("../demo-library/axum-missing-file.jsonl");
const GENERATED_VIEWER_ROOT_PREFIX: &str = "viewer-v";
const EMBEDDED_VIEWER_SCRIPT: &str = include_str!("../assets/live-trace-matrix.js");
const EMBEDDED_SESSION_IO_DEMO_REPLAY: &str = include_str!("../demo-library/session-io-demo.jsonl");
const EMBEDDED_POSTCARD_RUST_REPLAY: &str =
    include_str!("../demo-library/postcard-generator-rust.jsonl");
const EMBEDDED_POSTCARD_NODE_REPLAY: &str =
    include_str!("../demo-library/postcard-generator-node.jsonl");

pub fn viewer_script_path() -> Result<PathBuf, String> {
    if let Ok(path) = env::var("EBPF_TRACKER_VIEWER_SCRIPT") {
        let viewer_script = PathBuf::from(path);
        if viewer_script.is_file() {
            return Ok(viewer_script);
        }
        return Err(format!(
            "viewer script from EBPF_TRACKER_VIEWER_SCRIPT not found: {}",
            viewer_script.display()
        ));
    }

    let source_asset = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join(VIEWER_SCRIPT_FILE_NAME);
    if source_asset.is_file() {
        return Ok(source_asset);
    }

    Ok(materialize_viewer_assets()?.join(VIEWER_SCRIPT_FILE_NAME))
}

pub fn example_replay_path() -> Result<PathBuf, String> {
    let relative_path = Path::new(DEMO_LIBRARY_DIR_NAME).join(EXAMPLE_FILE_NAME);
    let source_example = Path::new(env!("CARGO_MANIFEST_DIR")).join(&relative_path);
    if source_example.is_file() {
        return Ok(source_example);
    }
    Ok(materialize_viewer_assets()?.join(relative_path))
}

fn materialize_viewer_assets() -> Result<PathBuf, String> {
    let mut errors = Vec::new();

    for root in cache_root_candidates() {
        let viewer_root = root.join(format!(
            "{GENERATED_VIEWER_ROOT_PREFIX}{}",
            env!("CARGO_PKG_VERSION")
        ));
        let result = (|| -> Result<(), String> {
            let viewer_script = viewer_root.join(VIEWER_SCRIPT_FILE_NAME);
            write_if_changed(&viewer_script, EMBEDDED_VIEWER_SCRIPT)?;
            write_demo_library(&viewer_root)
        })();

        match result {
            Ok(()) => return Ok(viewer_root),
            Err(err) => errors.push(err),
        }
    }

    Err(format!(
        "failed to materialize viewer assets: {}",
        errors.join("; ")
    ))
}

fn write_demo_library(viewer_root: &Path) -> Result<(), String> {
    let demo_library_root = viewer_root.join(DEMO_LIBRARY_DIR_NAME);
    write_if_changed(&demo_library_root.join(EXAMPLE_FILE_NAME), EMBEDDED_EXAMPLE)?;
    write_if_changed(
        &demo_library_root.join("session-io-demo.jsonl"),
        EMBEDDED_SESSION_IO_DEMO_REPLAY,
    )?;
    write_if_changed(
        &demo_library_root.join("postcard-generator-rust.jsonl"),
        EMBEDDED_POSTCARD_RUST_REPLAY,
    )?;
    write_if_changed(
        &demo_library_root.join("postcard-generator-node.jsonl"),
        EMBEDDED_POSTCARD_NODE_REPLAY,
    )?;
    Ok(())
}

pub fn build_node_command(args: &[String]) -> Result<Command, String> {
    let viewer_script = viewer_script_path()?;
    let mut command = Command::new("node");
    command.arg(viewer_script).args(args);
    Ok(command)
}

fn cache_root_candidates() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    if let Ok(path) = env::var("EBPF_TRACKER_CACHE_DIR") {
        roots.push(PathBuf::from(path));
        return roots;
    }

    if let Ok(path) = env::var("XDG_CACHE_HOME") {
        roots.push(PathBuf::from(path).join("ebpf-tracker"));
    }

    if let Ok(path) = env::var("HOME") {
        roots.push(PathBuf::from(path).join(".cache").join("ebpf-tracker"));
    }

    roots.push(env::temp_dir().join("ebpf-tracker"));
    roots
}

fn write_if_changed(path: &Path, content: &str) -> Result<(), String> {
    if path.exists() {
        let current = fs::read_to_string(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        if current == content {
            return Ok(());
        }
    }

    let parent = path.parent().expect("cached asset has a parent directory");
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    // Another viewer may start while an installed CLI is populating this cache.
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|err| format!("failed to stage {}: {err}", path.display()))?;
    staged
        .write_all(content.as_bytes())
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    staged
        .persist(path)
        .map_err(|err| format!("failed to publish {}: {err}", path.display()))?;
    Ok(())
}
