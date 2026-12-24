/// Prints one line on the agent's error output.
///
/// These lines are side information: neither the capture nor the exit status
/// depends on one. `eprintln!` panics when its write fails, which every write
/// does once the reader of a log pipe has gone, and a supervisor that panics
/// starts no application or reports a status of its own. A line that cannot
/// be written is dropped instead.
macro_rules! notice {
    ($($argument:tt)*) => {
        $crate::print_notice(::std::format_args!($($argument)*))
    };
}

#[cfg(target_os = "linux")]
mod linux;
mod options;

fn print_notice(text: std::fmt::Arguments) {
    let print = || {
        // The test harness captures what the print macros write, and only that.
        #[cfg(test)]
        eprintln!("{text}");
        #[cfg(not(test))]
        write_line(&mut std::io::stderr(), text);
    };
    // The error output can be a terminal that the application holds for now.
    #[cfg(target_os = "linux")]
    linux::without_terminal_stop(print);
    #[cfg(not(target_os = "linux"))]
    print();
}

/// Writes `text` and a line end with one call, so that a line the application
/// prints at the same moment cannot land in the middle of it. A failure is
/// not reported: there is nowhere left to report it.
fn write_line(output: &mut impl std::io::Write, text: std::fmt::Arguments) {
    let mut line = text.to_string();
    line.push('\n');
    let _ = output.write_all(line.as_bytes());
}

fn main() {
    #[cfg(target_os = "linux")]
    if linux::is_internal_helper() {
        std::process::exit(linux::helper_entry());
    }
    let code = match options::parse(std::env::args().skip(1).collect()) {
        Ok(options::Outcome::Help) => {
            println!("Usage: ebpf-tracker-agent --app-user <name-or-uid> (--output <new-file> | --output-dir <directory>) [--shutdown-timeout <seconds>] -- <command> [args...]");
            println!("Linux development/CI runtime. Requires root, bpftrace, host PID namespace and kernel tracing permissions.");
            println!("Runs the application as a non-root user with capabilities removed. App logs retain stdout/stderr; captures are JSONL.");
            println!("The output must be a new file in an existing directory; existing files and symlink paths are refused.");
            println!("With --output-dir each run writes a new events-<UTC start>-<pid>.jsonl there, so a restart needs no cleanup.");
            println!("Default shutdown timeout: 10 seconds. No Docker daemon or socket is used.");
            0
        }
        Ok(options::Outcome::Version) => {
            println!("ebpf-tracker-agent {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(options::Outcome::Run(options)) => {
            #[cfg(target_os = "linux")]
            {
                linux::run(options)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = options;
                notice!("ebpf-tracker-agent: live capture requires Linux; use ebpf-tracker replay for saved captures");
                125
            }
        }
        Err(message) => {
            notice!("ebpf-tracker-agent: {message}");
            125
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::write_line;
    use std::io::{self, Write};

    /// The error output once the reader of its pipe has gone.
    struct Gone;
    impl Write for Gone {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[derive(Default)]
    struct Calls(Vec<Vec<u8>>);
    impl Write for Calls {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_that_cannot_be_written_is_dropped() {
        write_line(&mut Gone, format_args!("tracing ready"));
    }

    #[test]
    fn a_line_is_written_with_one_call() {
        let mut output = Calls::default();
        write_line(&mut output, format_args!("{}: {} of {}", "agent", 3, 7));
        assert_eq!(output.0, [b"agent: 3 of 7\n".to_vec()]);
    }
}
