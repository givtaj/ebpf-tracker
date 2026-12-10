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

    /// Where the path starts in a `sched_process_exec` event, if the kernel
    /// describes that event the way every release so far has.
    pub(super) fn exec_path_offset(&self) -> Option<u64> {
        let format = self.root.join("events/sched/sched_process_exec/format");
        exec_path_offset(&fs::read_to_string(format).ok()?)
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

/// The path is the event's only variable-length field, and the kernel puts
/// such data right behind the fixed fields. The field itself holds only where
/// the data is, which is what bpftrace 0.23 gets wrong.
fn exec_path_offset(format: &str) -> Option<u64> {
    let mut fixed_end = 0;
    let mut variable_fields = 0;
    for line in format.lines() {
        let Some(field) = line.trim().strip_prefix("field:") else {
            continue;
        };
        let mut parts = field.split(';').map(str::trim);
        let declaration = parts.next()?;
        let mut number =
            |name: &str| -> Option<u64> { parts.next()?.strip_prefix(name)?.trim().parse().ok() };
        let offset = number("offset:")?;
        let size = number("size:")?;
        fixed_end = fixed_end.max(offset.checked_add(size)?);
        if declaration.starts_with("__data_loc ") {
            if declaration != "__data_loc char[] filename" {
                return None;
            }
            variable_fields += 1;
        }
    }
    (variable_fields == 1).then_some(fixed_end)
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
    use super::{available, exec_path_offset, has_syscall, REQUIRED_EVENTS};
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
    fn the_exec_path_starts_right_behind_the_fixed_fields() {
        // As Linux 6.18 prints it.
        let format = "name: sched_process_exec\nID: 365\nformat:\n\
            \tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\
            \tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n\
            \tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n\
            \tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n\
            \tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;\n\
            \tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;\n\
            \tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;\n\n\
            print fmt: \"filename=%s pid=%d old_pid=%d\", __get_str(filename), REC->pid, REC->old_pid\n";
        assert_eq!(exec_path_offset(format), Some(20));
        // A field the kernel might add one day moves the path with it.
        let wider = format.replace(
            "\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;\n",
            "\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;\n\
             \tfield:u64 inode;\toffset:24;\tsize:8;\tsigned:0;\n",
        );
        assert_eq!(exec_path_offset(&wider), Some(32));
        // Anything else is not a layout the agent can vouch for.
        let second = format.replace("pid_t old_pid", "__data_loc char[] interp");
        assert_eq!(exec_path_offset(&second), None);
        assert_eq!(exec_path_offset(&format.replace("__data_loc ", "")), None);
        assert_eq!(
            exec_path_offset(&format.replace("offset:16", "offset:x")),
            None
        );
        assert_eq!(exec_path_offset(""), None);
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
