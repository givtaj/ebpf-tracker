use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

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

#[cfg(unix)]
const STOP_SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// The one viewer that this process starts. The low half is its process ID, 0
/// until it is known. Above that is one bit for each stop signal that came,
/// and `ENDED`.
#[cfg(unix)]
static VIEWER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const ENDED: u64 = 1 << 32;

#[cfg(unix)]
fn bit(signal: libc::c_int) -> u64 {
    1 << (32 + signal)
}

/// Passes the first stop signal on to the viewer. A later one, or one that
/// comes after the viewer has ended, ends this process.
#[cfg(unix)]
extern "C" fn on_stop_signal(signal: libc::c_int) {
    let before = VIEWER.fetch_or(bit(signal), Ordering::SeqCst);
    if before & ENDED == 0 {
        let pid = before as libc::pid_t;
        if pid == 0 {
            return; // `spawn_viewer` passes it on.
        }
        // Also for a later signal, which can overtake the first one here.
        unsafe { libc::kill(pid, signal) };
        if before == pid as u64 {
            return;
        }
    }
    // The signal is blocked in its own handler, so it acts on return.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// Gives the stop signals their default action again. If one came before, this
/// process ends by it here, so that a shell or a script sees an interruption.
#[cfg(unix)]
fn viewer_ended() {
    let before = VIEWER.fetch_or(ENDED, Ordering::SeqCst);
    for signal in STOP_SIGNALS {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
        if before & bit(signal) != 0 {
            unsafe { libc::raise(signal) };
        }
    }
}

/// Starts the viewer and passes a SIGINT or SIGTERM sent to this process on to
/// it. A script or a process supervisor signals this process alone, and the
/// viewer would otherwise keep listening. The caller then waits with
/// `wait_for_viewer`.
pub fn spawn_viewer(command: &mut Command) -> io::Result<Child> {
    // Handled before the viewer starts, so that no signal can end this
    // process in between and leave the viewer behind.
    #[cfg(unix)]
    for signal in STOP_SIGNALS {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
        // Reads of the viewer's output go on after the signal.
        action.sa_flags = libc::SA_RESTART;
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let viewer = command.spawn();
    #[cfg(unix)]
    match &viewer {
        Ok(viewer) => {
            let before = VIEWER.fetch_or(viewer.id().into(), Ordering::SeqCst);
            // Signals that came while the viewer started are passed on now.
            for signal in STOP_SIGNALS {
                if before & bit(signal) != 0 {
                    unsafe { libc::kill(viewer.id() as libc::pid_t, signal) };
                }
            }
        }
        Err(_) => viewer_ended(),
    }
    viewer
}

/// Waits for the viewer that `spawn_viewer` started. If a SIGINT or SIGTERM was
/// passed on to it, this process then ends by that signal and this function
/// does not return.
pub fn wait_for_viewer(viewer: &mut Child) -> io::Result<ExitStatus> {
    #[cfg(unix)]
    {
        // `WNOWAIT` keeps the process ID the viewer's own until no handler can
        // signal it any more: `wait` below, which frees it, is only reached if
        // no stop signal came before `ENDED` was set.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let options = libc::WEXITED | libc::WNOWAIT;
        while unsafe { libc::waitid(libc::P_PID, viewer.id(), &mut info, options) } == -1
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
        {}
        viewer_ended();
    }
    viewer.wait()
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
