//! A SIGINT or SIGTERM to the CLI stops the traced command too. Passing the
//! signal on to `docker compose run` would end only Docker's client, so the CLI
//! removes the container instead.

use std::io;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use crate::compose::container_name;

/// The first stop signal since `start_run`, or 0.
static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn on_stop_signal(signal: libc::c_int) {
    let _ = STOP_SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
}

/// Starts `docker compose run`. A stop signal is then left to `wait_for_run`.
pub(crate) fn start_run(command: &mut Command) -> io::Result<Child> {
    // Before the start, so that no signal can end this process in between.
    #[cfg(unix)]
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
        // Reads of the command's output go on after the signal.
        action.sa_flags = libc::SA_RESTART;
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    command.spawn()
}

/// Waits for `docker compose run`, and removes its container after a stop signal.
pub(crate) fn wait_for_run(run: &mut Child) -> io::Result<ExitStatus> {
    loop {
        let ended = run.try_wait()?;
        // Also when the run has ended: Ctrl-C can end Docker's client alone.
        if STOP_SIGNAL.load(Ordering::SeqCst) != 0 {
            // Fails while Docker still creates the container, and is repeated.
            let _ = remove_container();
        }
        if let Some(status) = ended {
            return Ok(status);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Ends every process in the container. Unlike `docker stop`, this also keeps a
/// container that is not running yet from starting.
fn remove_container() -> io::Result<ExitStatus> {
    let mut command = Command::new("docker");
    command
        .args(["rm", "--force", container_name()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Out of reach of another Ctrl-C.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut removal = command.spawn()?;
    // Another Ctrl-C now ends this process at once. Another SIGTERM never does:
    // `timeout`, systemd and the viewer can each send one for the same stop.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
    }
    removal.wait()
}

/// Ends this process by the signal that stopped the run, if one did. The caller
/// has written all output of the run.
pub(crate) fn end_if_stopped() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        let signal = STOP_SIGNAL.load(Ordering::SeqCst);
        if signal != 0 {
            libc::raise(signal);
        }
    }
}
