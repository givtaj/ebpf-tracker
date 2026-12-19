//! Thread behaviour that the capture-accuracy tests need and a shell cannot
//! produce. `scripts/test-agent-capture.sh` runs it under the agent. It uses
//! the standard library only, so plain `rustc` can build it as well.

use std::os::unix::process::CommandExt;
use std::process::{exit, Command};
use std::{env, fs, thread};

const THREADS: usize = 8;
const ROUNDS: usize = 100;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.split_first() {
        // Replace the process from a thread that is not its main thread, as a
        // launcher written in Go usually does. The kernel ends the old main
        // thread and gives its ID to the caller, which a tracer has to follow.
        Some((mode, command)) if mode == "exec-from-thread" && !command.is_empty() => {
            let command = command.to_vec();
            let worker =
                thread::spawn(move || Command::new(&command[0]).args(&command[1..]).exec());
            // Only a failed exec comes back.
            match worker.join() {
                Ok(error) => eprintln!("thread-cases: exec failed: {error}"),
                Err(_) => eprintln!("thread-cases: exec thread panicked"),
            }
            exit(126);
        }
        // Every thread alternates an open that succeeds with one that fails.
        // A tracer that confuses threads reports a result on the wrong file.
        Some((mode, [directory])) if mode == "open-from-threads" => {
            let workers: Vec<_> = (0..THREADS)
                .map(|worker| {
                    let present = format!("{directory}/thread-{worker}-present.txt");
                    let absent = format!("{directory}/thread-{worker}-absent.txt");
                    thread::spawn(move || {
                        fs::write(&present, "present\n").expect("create the present file");
                        for _ in 0..ROUNDS {
                            fs::File::open(&present).expect("open the present file");
                            assert!(fs::File::open(&absent).is_err(), "absent file exists");
                        }
                    })
                })
                .collect();
            for worker in workers {
                worker.join().expect("open thread finished");
            }
        }
        _ => {
            eprintln!(
                "usage: thread-cases exec-from-thread <program> [arguments...]\n       thread-cases open-from-threads <directory>"
            );
            exit(2);
        }
    }
}
