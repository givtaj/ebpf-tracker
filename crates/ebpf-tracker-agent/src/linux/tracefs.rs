use std::ffi::CString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const REQUIRED_EVENTS: &[&str] = &[
    "sched/sched_process_fork",
    "sched/sched_process_exit",
    "sched/sched_process_exec",
    "syscalls/sys_enter_getpid",
    "syscalls/sys_enter_execve",
    "syscalls/sys_exit_execve",
    "syscalls/sys_enter_openat",
    "syscalls/sys_exit_openat",
    "syscalls/sys_enter_write",
    "syscalls/sys_exit_write",
    "syscalls/sys_enter_connect",
    "syscalls/sys_exit_connect",
];

pub(super) struct TracingMounts {
    owned: Vec<PathBuf>,
    /// The tracing directory that holds the required events.
    root: PathBuf,
}

impl TracingMounts {
    /// Whether the kernel offers both halves of an optional syscall probe.
    /// Not every architecture has every syscall: arm64 has no `open`.
    pub(super) fn has_syscall(&self, name: &str) -> bool {
        has_syscall(&self.root, name)
    }
}

impl Drop for TracingMounts {
    fn drop(&mut self) {
        for path in self.owned.iter().rev() {
            if let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) {
                // Only detach mounts created by this invocation, after all
                // collector processes have exited. Existing mounts are retained.
                unsafe {
                    libc::umount2(path.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
    }
}

fn has_event(root: &Path, event: &str) -> bool {
    fs::read_to_string(root.join("events").join(event).join("id")).is_ok()
}

fn available(root: &Path) -> bool {
    REQUIRED_EVENTS.iter().all(|event| has_event(root, event))
}

fn has_syscall(root: &Path, name: &str) -> bool {
    ["sys_enter_", "sys_exit_"]
        .iter()
        .all(|half| has_event(root, &format!("syscalls/{half}{name}")))
}

pub(super) fn prepare() -> Result<TracingMounts, String> {
    let direct = Path::new("/sys/kernel/tracing");
    let debug = Path::new("/sys/kernel/debug");
    for root in [direct.to_path_buf(), debug.join("tracing")] {
        if available(&root) {
            return Ok(TracingMounts {
                owned: Vec::new(),
                root,
            });
        }
    }
    let mut mounts = TracingMounts {
        owned: Vec::new(),
        root: PathBuf::new(),
    };
    let mut errors = Vec::new();
    for (target, filesystem, root) in [
        (direct, "tracefs", direct.to_path_buf()),
        (debug, "debugfs", debug.join("tracing")),
    ] {
        let mount_result = (|| -> io::Result<()> {
            fs::create_dir_all(target)?;
            let target_c =
                CString::new(target.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
            let fs_c = CString::new(filesystem).map_err(io::Error::other)?;
            let result = unsafe {
                libc::mount(
                    fs_c.as_ptr(),
                    target_c.as_ptr(),
                    fs_c.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        match mount_result {
            Ok(()) => {
                mounts.owned.push(target.to_path_buf());
                if available(&root) {
                    mounts.root = root;
                    return Ok(mounts);
                }
                errors.push(format!("{filesystem} mounted but required syscall/scheduler tracepoints are unavailable"));
            }
            Err(error) => errors.push(format!("{filesystem}: {error}")),
        }
    }
    Err(format!("kernel tracing is unavailable; this alpha needs a privileged Linux development container with host PID namespace and tracefs/debugfs permissions ({})", errors.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::{available, has_syscall, REQUIRED_EVENTS};
    use crate::linux::RunDirectory;
    use std::fs;

    #[test]
    fn file_open_exit_tracepoint_is_required_before_launch() {
        let directory = RunDirectory::new().unwrap();
        for event in REQUIRED_EVENTS {
            if *event == "syscalls/sys_exit_openat" {
                continue;
            }
            let path = directory.path.join("events").join(event);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("id"), "1\n").unwrap();
        }
        assert!(!available(&directory.path));
        let exit_event = directory.path.join("events/syscalls/sys_exit_openat");
        fs::create_dir_all(&exit_event).unwrap();
        fs::write(exit_event.join("id"), "2\n").unwrap();
        assert!(available(&directory.path));
    }

    #[test]
    fn exec_tracepoints_are_required_before_launch() {
        for missing in ["sched/sched_process_exec", "syscalls/sys_exit_execve"] {
            let directory = RunDirectory::new().unwrap();
            for event in REQUIRED_EVENTS.iter().filter(|event| **event != missing) {
                let path = directory.path.join("events").join(event);
                fs::create_dir_all(&path).unwrap();
                fs::write(path.join("id"), "1\n").unwrap();
            }
            assert!(!available(&directory.path), "{missing}");
        }
    }

    #[test]
    fn optional_open_syscalls_need_both_tracepoints() {
        let directory = RunDirectory::new().unwrap();
        let events = directory.path.join("events/syscalls");
        for event in ["sys_enter_openat2", "sys_exit_openat2", "sys_enter_creat"] {
            fs::create_dir_all(events.join(event)).unwrap();
            fs::write(events.join(event).join("id"), "3\n").unwrap();
        }
        assert!(has_syscall(&directory.path, "openat2"));
        // An entry probe without its exit could never report a result.
        assert!(!has_syscall(&directory.path, "creat"));
        // arm64 has no open syscall at all.
        assert!(!has_syscall(&directory.path, "open"));
    }
}
