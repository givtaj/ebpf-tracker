//! The terminal the agent was started on, when there is one.
//!
//! A terminal lets one process group read from it and sends that group what is
//! typed as a signal: the foreground group. Started on a terminal, as under
//! `docker run -it`, that group is the agent's. The application runs in a
//! group of its own, so that a shutdown reaches all of it, and from any other
//! group the kernel stops a program at its first read of the terminal. So the
//! application becomes the foreground group while it runs, as it would be
//! without the agent, and the agent takes the terminal back when it has ended.
//! Docker's own init does the same for the program it starts.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub(super) struct Terminal {
    descriptor: OwnedFd,
}

impl Terminal {
    /// The terminal that controls this process. A service has none, and
    /// neither has a container that was started without one.
    pub(super) fn controlling() -> Option<Self> {
        let descriptor = unsafe {
            libc::open(
                c"/dev/tty".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        (descriptor >= 0).then(|| Self {
            descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
        })
    }

    pub(super) fn descriptor(&self) -> RawFd {
        self.descriptor.as_raw_fd()
    }

    /// Whether `group` is the process group in front of the terminal. No
    /// group is in front of a terminal that has gone.
    pub(super) fn has_in_front(&self, group: libc::pid_t) -> bool {
        group > 0 && unsafe { libc::tcgetpgrp(self.descriptor()) } == group
    }

    /// Puts the calling process's group in front of the terminal again if
    /// `group` is there now. Any other group got there without the agent,
    /// as a shell's next job does, and keeps its place.
    pub(super) fn take_back_from(&self, group: libc::pid_t) {
        if self.has_in_front(group) {
            give(self.descriptor(), unsafe { libc::getpgrp() });
        }
    }
}

/// Puts `group` in front of the terminal behind `descriptor`. The kernel
/// answers that request from any other group than the one in front with
/// SIGTTOU, which stops the caller, unless the caller blocks that signal.
///
/// Only system calls, so that a child can call this between its fork and its
/// exec.
pub(super) fn give(descriptor: RawFd, group: libc::pid_t) -> bool {
    without_stop(|| unsafe { libc::tcsetpgrp(descriptor, group) } == 0)
}

/// Runs `work` with SIGTTOU blocked on this thread. While the application has
/// the terminal the agent is a background job on it, and a terminal set to
/// `tostop` stops a background job that writes to it.
pub(crate) fn without_stop<T>(work: impl FnOnce() -> T) -> T {
    unsafe {
        let mut stop: libc::sigset_t = std::mem::zeroed();
        let mut before: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut stop);
        libc::sigaddset(&mut stop, libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, &stop, &mut before);
        let result = work();
        libc::pthread_sigmask(libc::SIG_SETMASK, &before, std::ptr::null_mut());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(signal: i32) -> bool {
        unsafe {
            let mut now: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut now);
            libc::sigismember(&now, signal) == 1
        }
    }

    #[test]
    fn the_stop_signal_is_blocked_only_while_the_work_runs() {
        assert!(!blocked(libc::SIGTTOU));
        assert!(without_stop(|| blocked(libc::SIGTTOU)));
        assert!(!blocked(libc::SIGTTOU));
    }

    #[test]
    fn a_mask_that_was_set_before_is_kept() {
        unsafe {
            let mut stop: libc::sigset_t = std::mem::zeroed();
            let mut before: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut stop);
            libc::sigaddset(&mut stop, libc::SIGTTOU);
            libc::pthread_sigmask(libc::SIG_BLOCK, &stop, &mut before);
            assert!(without_stop(|| blocked(libc::SIGTTOU)));
            assert!(blocked(libc::SIGTTOU));
            libc::pthread_sigmask(libc::SIG_SETMASK, &before, std::ptr::null_mut());
        }
    }

    #[test]
    fn a_descriptor_that_is_no_terminal_has_no_group_in_front() {
        let file = std::fs::File::open("/dev/null").expect("/dev/null");
        let terminal = Terminal {
            descriptor: file.into(),
        };
        // The lookup fails with -1, which names no group, and neither does 0.
        assert!(!terminal.has_in_front(-1));
        assert!(!terminal.has_in_front(0));
        assert!(!terminal.has_in_front(unsafe { libc::getpgrp() }));
        // Nothing to take back, and no request that could stop the caller.
        terminal.take_back_from(unsafe { libc::getpgrp() });
    }
}
