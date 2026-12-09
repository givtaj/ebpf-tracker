#!/usr/bin/env python3
"""Run a command on a new terminal and play the person at its keyboard.

Usage: run-agent-on-terminal.py <case-directory> <command> [argument ...]

For the terminal case of scripts/test-agent-capture.sh. The command gets a
terminal of its own, as a program has that a shell or `docker run
--interactive --tty` starts, and this script types what the workload of that
case waits for:

  the workload prints   this script
  terminal-ready-1      types "first line" and Enter
  terminal-ready-2      types Ctrl-Z and creates <case-directory>/stop-typed,
                        waits for the test to create <case-directory>/continued,
                        then types "second line" and Enter

Everything the terminal shows goes to standard output. The exit status is the
command's, or 124 when a step did not happen in time.
"""
import os
import pathlib
import pty
import select
import signal
import sys
import time

LIMIT = 180  # seconds for the whole run, as for the other cases
STEP = 60  # seconds for one step

case = pathlib.Path(sys.argv[1])
command = sys.argv[2:]
pid, terminal = pty.fork()
if pid == 0:
    try:
        os.execvp(command[0], command)
    finally:
        os._exit(127)
# Without a container the command is the agent itself.
(case / "agent.pid").write_text(str(pid))
started = time.monotonic()
shown = b""


def show(seconds):
    """Copies what the terminal shows within `seconds`: True if there was
    something, None if there was nothing, False once the terminal has closed."""
    global shown
    ready, _, _ = select.select([terminal], [], [], seconds)
    if not ready:
        return None
    try:
        chunk = os.read(terminal, 65536)
    except OSError:
        return False  # the last program on the terminal has gone
    if not chunk:
        return False
    shown += chunk
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
    return True


def ended(seconds):
    """The command's exit status, if it ends within `seconds`."""
    deadline = time.monotonic() + seconds
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            code = os.waitstatus_to_exitcode(status)
            return code if code >= 0 else 128 - code
        if time.monotonic() >= deadline:
            return None
        show(0.05)


def give_up(what):
    print(f"agent capture: on the terminal: {what}", file=sys.stderr)
    # A stop request first, so that the agent can end the application.
    for request, patience in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
        os.kill(pid, request)
        if ended(patience) is not None:
            break
    sys.exit(124)


def wait_for(happened, what):
    deadline = min(time.monotonic() + STEP, started + LIMIT)
    while not happened():
        if time.monotonic() >= deadline:
            give_up(f"{what} did not happen")
        if show(0.05) is False:
            # The command ended before this step. Its own status says why.
            status = ended(10)
            if status is None:
                give_up(f"{what} did not happen, and the terminal has closed")
            sys.exit(status)


def type_keys(keys):
    os.write(terminal, keys)


wait_for(lambda: b"terminal-ready-1" in shown, "the application's first read of the terminal")
type_keys(b"first line\n")
wait_for(lambda: b"terminal-ready-2" in shown, "the start of the reader that is to be paused")
type_keys(b"\x1a")
(case / "stop-typed").write_text("")
wait_for((case / "continued").exists, "the continue that the test sends to the agent")
type_keys(b"second line\n")
status = ended(min(STEP, max(1, started + LIMIT - time.monotonic())))
if status is None:
    give_up("the command did not end after its last line was typed")
# Whatever was still on its way when the command ended.
while show(0.2) is True and time.monotonic() < started + LIMIT:
    pass
sys.exit(status)
