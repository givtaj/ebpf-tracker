#!/usr/bin/env python3
"""Measure where a traced program's own output goes in live mode.

Runs the built tracer on a native Linux Docker host, first on its own with
stdout and stderr split, then behind the live viewer, and prints the counts.
"""
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRACKER = ROOT / "target/debug/ebpf-tracker"
VIEWER = ROOT / "crates/ebpf-tracker-viewer/assets/live-trace-matrix.js"
OUT = ROOT / "target/live-output"
MARKER = "PROGRAM-STDOUT-LINE"

# Plain text on both streams and one JSON line, with file reads and writes.
PLAIN = """#!/bin/sh
if [ -t 1 ]; then echo "PROGRAM-STDOUT-IS-TTY yes"; else echo "PROGRAM-STDOUT-IS-TTY no"; fi
i=1
while [ "$i" -le 20 ]; do
  echo "PROGRAM-STDOUT-LINE $i"
  echo "PROGRAM-STDERR-LINE $i" >&2
  echo "row $i" >> /tmp/rows.txt
  cat /tmp/rows.txt > /dev/null
  i=$((i + 1))
done
echo '{"app":"PROGRAM-JSON-LINE"}'
echo "PROGRAM-LAST-LINE"
"""

# Output that looks like a trace record, or shares a line with one.
SHAPED = """#!/bin/sh
echo "PROGRAM-STDOUT-LINE 1"
echo '{"type":"syscall","kind":"PROGRAM-CUT-RECORD'
echo '{"type":"syscall","comm":"PROGRAM-NO-KIND"}'
echo '@program_small: 7'
echo '@program_huge: 18446744073709551615'
printf 'PROGRAM-NO-NEWLINE'
cat /etc/hostname > /dev/null
echo
echo "PROGRAM-LAST-LINE"
"""

CONFIG = "[probe]\nexec = true\nwrite = true\nopen = true\nconnect = true\n"


def project(name, program, config=True):
    path = Path(tempfile.mkdtemp(prefix=f"live-output-{name}-"))
    path.chmod(0o755)
    (path / "program.sh").write_text(program)
    if config:
        (path / "ebpf-tracker.toml").write_text(CONFIG)
    return path


def read(path):
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def count(lines, text):
    return sum(text in line for line in lines)


def newest_log(cwd):
    logs = sorted((cwd / "logs").glob("*.log"), key=lambda path: path.stat().st_mtime)
    return read(logs[-1]) if logs else []


def direct(name, cwd, args, env=None):
    print(f"\n===== tracer: {name}\n$ ebpf-tracker {shlex.join(args)}", flush=True)
    out, err = OUT / f"{name}.stdout", OUT / f"{name}.stderr"
    with out.open("wb") as stdout, err.open("wb") as stderr:
        status = subprocess.run([TRACKER, *args], cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout,
                                stderr=stderr, env={**os.environ, **(env or {})}, timeout=1200).returncode
    out, err = read(out), read(err)
    types, not_records = {}, []
    for line in out:
        try:
            record = json.loads(line)
            types[record["type"]] = types.get(record["type"], 0) + 1
        except (ValueError, TypeError, KeyError):
            not_records.append(line)
    print(f"exit status {status}; stdout lines {len(out)}; records {types}; "
          f"stdout lines that are not records {len(not_records)}")
    print(f"program stdout marker: {count(out, MARKER)} on tracer stdout, {count(err, MARKER)} on tracer stderr")
    print(f"program stderr marker: {count(out, 'PROGRAM-STDERR-LINE')} on tracer stdout, "
          f"{count(err, 'PROGRAM-STDERR-LINE')} on tracer stderr")
    print("first stdout lines:", *out[:3], sep="\n  ")
    print("first stdout lines that are not records:", *not_records[:3], sep="\n  ")
    print("program lines on tracer stderr:", *[line for line in err if "PROGRAM-" in line][:6], sep="\n  ")
    glued = [line for line in err if re.search(r"PROGRAM-NO-NEWLINE.*comm=", line)]
    print(f"records lost behind an unfinished program line: {len(glued)}", *glued, sep="\n  ")
    if sum(types.values()) == 0:
        print("last stderr lines:", *err[-15:], sep="\n  ")
    return {"case": f"tracer {name}", "status": status, "records": types.get("syscall", 0),
            "not_records_on_stdout": len(not_records), "marker_on_stdout": count(out, MARKER),
            "marker_on_stderr": count(err, MARKER)}


def get(port, path):
    request = urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5)
    with request:
        if path == "/snapshot":
            return json.load(request)
        for line in request:  # the first event of the stream is the whole capture
            if line.startswith(b"data: "):
                return json.loads(line[6:])


def viewer(name, cwd, command, port, terminal=False, logs=None, marker=MARKER):
    command = [str(part) for part in command]
    print(f"\n===== viewer: {name}\n$ {shlex.join(command)}", flush=True)
    if terminal:
        command = ["script", "-qec", shlex.join(command), "/dev/null"]
    log = OUT / f"{name}.viewer.log"
    with log.open("wb") as output:
        # A pipe that stays open: "script" must not see the end of its input.
        child = subprocess.Popen(command, cwd=cwd, stdin=subprocess.PIPE if terminal else subprocess.DEVNULL,
                                 stdout=output, stderr=output, start_new_session=True)
        snapshot = None
        deadline = time.time() + 1200
        while time.time() < deadline:
            try:
                snapshot = get(port, "/snapshot")
                if snapshot["tracerEnded"]:
                    break
            except OSError:
                if child.poll() is not None:
                    break
            time.sleep(1)
        if not snapshot or not snapshot["tracerEnded"]:
            print("the viewer did not finish the trace", *read(log)[-20:], sep="\n  ")
        capture = get(port, "/events") if snapshot else {"records": [], "diagnostics": ""}
        (OUT / f"{name}.capture.json").write_text(json.dumps(capture, indent=1))
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(20)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
    snapshot = snapshot or {}
    types = {}
    for record in capture["records"]:
        types[record["type"]] = types.get(record["type"], 0) + 1
    session_log = newest_log(logs or cwd)
    diagnostics = capture["diagnostics"].splitlines()
    print("tracer command from /snapshot:", shlex.join(snapshot.get("command", [])))
    print(f"tracerEnded {snapshot.get('tracerEnded')}; exitCode {snapshot.get('exitCode')}; "
          f"skipped {snapshot.get('skipped')}; firstSkippedLine {snapshot.get('firstSkippedLine')}")
    print(f"counters {snapshot.get('counters')}; records held by the viewer {types}")
    print(f"program stdout marker: {count(session_log, marker)} in the session log, "
          f"{count(diagnostics, marker)} in the viewer's diagnostics (last 8,192 characters only)")
    print("last program lines in the diagnostics:", *[line for line in diagnostics if "PROGRAM-" in line][-4:], sep="\n  ")
    print("terminal:", *[line for line in session_log if "IS-TTY" in line])
    return {"case": f"viewer {name}", "status": snapshot.get("exitCode"), "records": types.get("syscall", 0),
            "skipped": snapshot.get("skipped"), "marker_in_session_log": count(session_log, marker),
            "marker_in_diagnostics": count(diagnostics, marker)}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    plain, shaped = project("plain", PLAIN), project("shaped", SHAPED)
    no_config = project("no-config", PLAIN, config=False)
    program = ["sh", "program.sh"]

    control = Path(tempfile.mkdtemp(prefix="live-output-control-")) / "ebpf-tracker"
    control.write_text(f'#!/bin/sh\necho "CONTROL plain line on the tracer stdout"\nexec {shlex.quote(str(TRACKER))} "$@"\n')
    control.chmod(0o755)

    results = [
        direct("jsonl", plain, ["--emit", "jsonl", *program]),
        direct("jsonl-terminal", plain, ["--emit", "jsonl", *program], {"EBPF_TRACKER_INTERACTIVE_PTY": "1"}),
        direct("jsonl-perf", plain, ["--transport", "perf", "--emit", "jsonl", *program]),
        direct("raw", plain, program),
        direct("jsonl-shaped", shaped, ["--emit", "jsonl", *program]),
        viewer("dashboard", plain, [TRACKER, "--dashboard", "--dashboard-port", 43201, *program], 43201),
        viewer("dashboard-terminal", plain, [TRACKER, "--dashboard", "--dashboard-port", 43221, *program], 43221, True),
        viewer("dashboard-no-config", no_config, [TRACKER, "--dashboard", "--dashboard-port", 43241, *program], 43241),
        viewer("dashboard-perf", plain,
               [TRACKER, "--transport", "perf", "--dashboard", "--dashboard-port", 43261, *program], 43261),
        viewer("script", plain, ["node", VIEWER, "--port", 43281, "--", TRACKER, *program], 43281),
        viewer("see-demo", ROOT, [TRACKER, "see", "--port", 43301], 43301,
               logs=ROOT / "examples/session-io-demo", marker="wrote logs/session-summary.txt"),
        viewer("control", plain, ["node", VIEWER, "--port", 43321, "--", control, *program], 43321),
        viewer("dashboard-shaped", shaped, [TRACKER, "--dashboard", "--dashboard-port", 43341, *program], 43341),
    ]
    print("\n===== summary")
    for result in results:
        print(json.dumps(result))

    # Without records in the default runs, and a counter that can count, the run settles nothing.
    by_case = {result["case"]: result for result in results}
    settled = (by_case["tracer jsonl"]["records"] and by_case["viewer dashboard"]["records"]
               and by_case["viewer dashboard-terminal"]["records"] and by_case["viewer control"]["skipped"])
    sys.exit(0 if settled else "no records in a default run, or the control line was not counted")


if __name__ == "__main__":
    main()
