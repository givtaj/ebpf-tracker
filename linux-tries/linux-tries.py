#!/usr/bin/env python3
"""Two tries on Linux with real Docker that no check of the project makes.

    python3 linux-tries.py PATH_TO_EBPF_TRACKER

1. A record of the traced command reaches a live dashboard.
2. With --emit jsonl, a terminal shows a question before its answer, the answer
   arrives, and the records stay whole when they go to a file.
"""
import json, os, pty, re, select, signal, subprocess, sys, tempfile, time, urllib.request

tracker = os.path.abspath(sys.argv[1])
# A run from the host records only program starts by default.
config = "[probe]\nexec = true\nwrite = true\nopen = true\n"
failed = 0


def result(passed, words):
    global failed
    failed += not passed
    print(("PASS: " if passed else "FAIL: ") + words, flush=True)


def project():
    folder = tempfile.mkdtemp()
    with open(os.path.join(folder, "ebpf-tracker.toml"), "w") as file:
        file.write(config)
    return folder


def dashboard():
    print("=== 1. a live dashboard with real Docker", flush=True)
    folder = project()
    terminal = os.path.join(folder, "terminal.txt")
    # Text without a line end between the opens, as a progress display prints it.
    work = "for i in $(seq 90); do printf '%s%% ' $i; cat /etc/hostname /no/such/file; sleep 1; done"
    with open(terminal, "w") as output:
        cli = subprocess.Popen([tracker, "--dashboard", "--dashboard-port", "43199", "/bin/sh", "-c", work],
                               cwd=folder, stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True)
    snapshot = seen = None
    deadline = time.time() + 400
    while seen is None and cli.poll() is None and time.time() < deadline:
        time.sleep(1)
        try:
            with urllib.request.urlopen("http://127.0.0.1:43199/snapshot", timeout=3) as answer:
                snapshot = json.load(answer)
        except OSError:
            continue
        if snapshot["tracerEnded"]:
            break
        seen = next((e for e in snapshot["recentEvents"] if e.get("file") == "/no/such/file"), None)
    result(seen is not None, "the dashboard shows an open of the command that is still running")
    if snapshot:
        keep = ("mode", "status", "command", "skipped", "openOutcomes", "counters")
        print(json.dumps({key: snapshot[key] for key in keep}), flush=True)
        print(json.dumps(seen), flush=True)
        result(snapshot["skipped"] == 0, "no line of the command was read as a damaged record")
    if seen is None:
        with open(terminal) as output:
            print(output.read()[-3000:], flush=True)
    if cli.poll() is None:
        os.killpg(cli.pid, signal.SIGINT)
    try:
        print("the CLI ended with", cli.wait(60), flush=True)
    except subprocess.TimeoutExpired:
        os.killpg(cli.pid, signal.SIGKILL)
        result(False, "Ctrl-C ends the CLI")


def question(to_file):
    where = "the records go to a file" if to_file else "everything goes to the terminal"
    print(f"=== 2. a question in a terminal with --emit jsonl, {where}", flush=True)
    folder = project()
    script = "printf 'Your name? '; read name; echo \"hello $name\"; cat /no/such/file"
    child, terminal = pty.fork()
    if child == 0:
        os.chdir(folder)
        if to_file:
            os.dup2(os.open("trace.jsonl", os.O_WRONLY | os.O_CREAT, 0o644), 1)
        os.execv(tracker, [tracker, "--emit", "jsonl", "/bin/sh", "-c", script])
    text, asked, deadline = b"", False, time.time() + 300
    while time.time() < deadline:
        if select.select([terminal], [], [], 1)[0]:
            try:
                chunk = os.read(terminal, 65536)
            except OSError:
                break
            if not chunk:
                break
            text += chunk
        if not asked and re.search(rb"(?:^|[\r\n])Your name\? ", text):
            asked = True
            time.sleep(2)
            result(b"hello" not in text, "the question shows while the command waits for the answer")
            os.write(terminal, b"Ada\n")
    else:
        os.kill(child, signal.SIGKILL)
    status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    if not asked:
        result(False, "the question shows while the command waits for the answer")
    result(b"hello Ada" in text, "the answer reaches the command")
    result(status == 1, f"the CLI ends with the command's own status, 1 (it was {status})")
    if to_file:
        with open(os.path.join(folder, "trace.jsonl"), encoding="utf-8") as trace:
            lines = trace.read().splitlines()
        bad = 0
        kinds = set()
        for line in lines:
            try:
                record = json.loads(line)
                kinds.add(record["type"] + ":" + str(record.get("kind")))
            except (ValueError, KeyError, TypeError):
                bad += 1
                print("not a record:", line[:200], flush=True)
        result(lines and not bad, f"all {len(lines)} lines of the file are whole records: {', '.join(sorted(kinds))}")
        result(any("/no/such/file" in line for line in lines), "the record of the last open is among them")
        result(b'{"type"' not in text, "no record went to the terminal")
    else:
        result(b"/no/such/file" in text and b'{"type"' in text, "the terminal shows the records too")
    print("--- the end of what the terminal showed")
    print(text[-1500:].decode("utf-8", "replace"), flush=True)
    print("---", flush=True)


dashboard()
question(False)
question(True)
print("RESULT:", f"{failed} failed" if failed else "all passed")
sys.exit(bool(failed))
