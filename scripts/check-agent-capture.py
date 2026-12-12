#!/usr/bin/env python3
"""Check one capture taken by scripts/test-agent-capture.sh.

Usage: check-agent-capture.py <case-directory> <agent-exit-status>

Every capture must pass the general checks: it is strict JSONL, it closes with
the agent's eight totals, and those totals account for every record. The
directory's name then selects the checks for what that workload did. Measured
numbers are printed and saved as result.json, so a run on another kernel or
bpftrace release can be compared from its log alone.
"""
import json
import pathlib
import sys

TOTALS = ("execve", "openat", "writes", "connects",
          "lost_events", "untracked_tasks", "unparsed_lines", "truncated_paths")
# Record kind -> the closing total that counted the same events in the kernel.
SEEN = {"execve": "execve", "open_at": "openat", "write": "writes", "connect": "connects"}
ENOENT = 2

root = pathlib.Path(sys.argv[1])
exit_status = int(sys.argv[2])
case = root.name


def require(condition, message):
    if not condition:
        raise SystemExit(f"agent capture: FAIL: {case}: {message}")


# The capture is read strictly: a name the application chose must never leave
# a line that is not UTF-8 or not JSON. Only "\n" ends a record.
try:
    lines = (root / "traces/events.jsonl").read_bytes().decode("utf-8").split("\n")
except UnicodeDecodeError as error:
    raise SystemExit(f"agent capture: FAIL: {case}: the capture is not UTF-8: {error}")
require(lines.pop() == "", "the capture must end with a complete line")
records = []
for number, line in enumerate(lines, 1):
    try:
        record = json.loads(line)
    except ValueError as error:
        raise SystemExit(f"agent capture: FAIL: {case}: line {number} is not JSON: {error}")
    require(isinstance(record, dict), f"line {number} is not an object")
    records.append(record)

require(len(records) > len(TOTALS), "the capture has no room for a session and closing totals")
require(records[0].get("type") == "session", "the first record must be the session")
closing = records[-len(TOTALS):]
require([record.get("type") for record in closing] == ["aggregate"] * len(TOTALS)
        and tuple(record.get("metric") for record in closing) == TOTALS,
        "the capture must close with the eight totals, in order")
totals = {record["metric"]: record.get("value") for record in closing}
require(all(type(value) is int and value >= 0 for value in totals.values()),
        "closing totals must be whole numbers")
events = records[1:-len(TOTALS)]
written = dict.fromkeys(SEEN, 0)
for record in events:
    require(record.get("type") == "syscall", f"unexpected record between session and totals: {record}")
    kind = record.get("kind")
    require(kind in SEEN, f"unknown syscall kind: {record}")
    written[kind] += 1
    require(type(record.get("pid")) is int and record["pid"] > 0, f"missing process ID: {record}")
    require(isinstance(record.get("comm"), str) and len(record["comm"]) <= 15, f"bad process name: {record}")
    if kind in ("execve", "open_at"):
        result, error = record.get("return_value"), record.get("errno")
        require(type(result) is int and type(error) is int and error == (-result if result < 0 else 0),
                f"a completed {kind} needs a result and the errno that matches it: {record}")
        require(isinstance(record.get("file"), str) and record["file"], f"a {kind} needs its path: {record}")
    else:
        # A write or a connect is recorded when it returns, with the errno
        # worked out from its result.
        result, error = record.get("return_value"), record.get("errno")
        require(type(result) is int and type(error) is int and error == (-result if result < 0 else 0),
                f"a completed {kind} needs a result and the errno that matches it: {record}")
        require(type(record.get("fd")) is int, f"a {kind} needs its descriptor: {record}")
        require("file" not in record, f"a {kind} names no file: {record}")
        if kind == "write":
            require(type(record.get("bytes")) is int and record["bytes"] == max(result, 0),
                    f"a write's size is the bytes the kernel took: {record}")
        else:
            require(isinstance(record.get("address"), str) and record["address"],
                    f"a connect needs its address: {record}")

# The kernel counts each event beside the printf that reports it, so the
# counts cover events whose output never arrived. Whatever is not in the
# capture must be declared lost, and stderr must say so exactly when it is.
for kind, total in SEEN.items():
    require(written[kind] <= totals[total],
            f"{written[kind]} {kind} records but the kernel counted {totals[total]}")
missing = sum(totals[total] - written[kind] for kind, total in SEEN.items())
require(totals["lost_events"] == missing,
        f"lost_events is {totals['lost_events']} but {missing} counted events have no record")
# Started on a terminal, the agent prints there, and stdout.log is what the
# terminal showed.
stderr = (root / ("stdout.log" if case == "terminal" else "stderr.log")).read_text(errors="replace")
incomplete = totals["lost_events"] > 0 or totals["untracked_tasks"] > 0
if case == "stderr-gone":
    # Nothing reads this agent's error output, so no line of its own can be in
    # the log. The capture is then the only place that shows a gap.
    require("ebpf-tracker-agent" not in stderr, "the agent must run without a readable error output")
else:
    require(("capture is incomplete" in stderr) == incomplete,
            "the agent must warn on stderr exactly when its totals show a gap")

app_pid = int((root / "data/app.pid").read_text())
machine = (root / "data/machine.txt").read_text().strip()
execs = [record for record in events if record["kind"] == "execve"]
opens = [record for record in events if record["kind"] == "open_at"]


def succeeded(record):
    return record["return_value"] >= 0 and record["errno"] == 0


def absent(record):
    return record["return_value"] == -ENOENT and record["errno"] == ENOENT


def only(found, what):
    require(len(found) == 1, f"expected one record for {what}, found {len(found)}")
    return found[0]


def complete():
    for name in ("lost_events", "untracked_tasks", "unparsed_lines"):
        require(totals[name] == 0, f"{name} must be 0 for this workload, got {totals[name]}")


# An exec is recorded once it has happened, so it names the program that now
# runs, not the one that asked.
own_exec = [record for record in execs if record["pid"] == app_pid and record["file"] == "/bin/sh"]
require(own_exec and all(succeeded(record) and record["comm"] == "sh" for record in own_exec),
        "the application's own exec must be recorded with its path, new name and result")

if case == "names":
    complete()
    # A child forked for a background job opens /dev/null by a path on a page
    # it has not touched yet. Read at syscall entry, that path comes back
    # empty; the general checks above reject an empty path anywhere.
    background = [record for record in opens
                  if record["file"] == "/dev/null" and record["comm"] == "sh" and record["pid"] != app_pid]
    require(background and all(succeeded(record) for record in background),
            "the background job's own open of /dev/null must be recorded")
    if machine == "x86_64":
        require(absent(only([r for r in opens if r["file"] == "via-open.txt"], "open(2)")), "open(2) result")
        require(succeeded(only([r for r in opens if r["file"] == "via-creat.txt"], "creat(2)")), "creat(2) result")
    require(absent(only([r for r in opens if r["file"] == "via-openat2.txt"], "openat2(2)")), "openat2(2) result")

    by_path = [r for r in execs if r["file"] == "/bin/cat"]
    require(by_path and all(succeeded(r) and r["comm"] == "cat" for r in by_path),
            f"a successful exec carries the path it was given and the new program's name: {by_path}")
    not_found = only([r for r in execs if r["file"] == "./no-such-program"], "exec of a missing program")
    require(absent(not_found) and not_found["comm"] == "sh", f"a failed exec keeps its caller and errno: {not_found}")
    for miss in ("/nonexistent-a/true", "/nonexistent-b/true"):
        searched = only([r for r in execs if r["file"] == miss], f"PATH search miss {miss}")
        require(absent(searched) and searched["comm"] == "env", f"PATH search miss: {searched}")
    hit = only([r for r in execs if r["file"] == "/usr/bin/true"], "PATH search hit")
    require(succeeded(hit) and hit["comm"] == "true", f"PATH search hit: {hit}")

    # Text chosen by the application can neither split a record nor forge a field.
    newline = only([r for r in opens if r["file"] == "new\nline.txt"], "a path with a newline")
    require(absent(newline) and newline["comm"] == "perl", f"path with a newline: {newline}")
    for path, name in (("by-two-words.txt", "two words"), ("by-errno-name.txt", "a errno=5 b"),
                       ("by-file-name.txt", "x file=/etc/x")):
        forged = only([r for r in opens if r["file"] == path], f"an open by a process named {name!r}")
        require(absent(forged) and forged["comm"] == name, f"process name {name!r}: {forged}")
    # Bytes that are not UTF-8 are recorded as U+FFFD, and the trace goes on.
    require(absent(only([r for r in opens if r["file"] == "caf\ufffd.txt"], "a Latin-1 path")), "Latin-1 path result")
    cut = only([r for r in opens if r["file"].startswith("a" * 62)], "a path longer than bpftrace's limit")
    require(absent(cut), f"long path result: {cut}")
    if cut["file"] != "a" * 62 + "\u00e9tail":
        # bpftrace before 0.23 keeps 63 bytes, which cuts this path inside a
        # character. From 0.18 it marks the cut with "..".
        require(cut["file"] in ("a" * 62 + "\ufffd", "a" * 62 + "\ufffd.."), f"unexpected cut: {cut}")
        require(totals["truncated_paths"] >= 1, "a cut path must be counted in truncated_paths")
    # One call does not move 5 GiB: the kernel takes a little under 2 GiB of
    # it, and the record holds that result, which is the largest there is.
    large = only([r for r in events if r["kind"] == "write" and r["bytes"] >= 1 << 30], "a write that asked for 5 GiB")
    require((1 << 31) - (1 << 16) <= large["bytes"] < 1 << 31 and large["comm"] == "perl",
            f"the largest write one call can make: {large}")
    require(succeeded(only([r for r in opens if r["file"] == "names-complete.txt"], "the workload's last open")),
            "the workload must run to its end")
elif case == "threads":
    complete()
    # Each thread's result must stay on that thread's own path.
    for thread in range(8):
        present = [r for r in opens if r["file"] == f"./thread-{thread}-present.txt"]
        missing_file = [r for r in opens if r["file"] == f"./thread-{thread}-absent.txt"]
        require(len(present) == 101 and all(succeeded(r) for r in present),
                f"thread {thread}: {len(present)} opens of its present file, all of which must succeed")
        require(len(missing_file) == 100 and all(absent(r) for r in missing_file),
                f"thread {thread}: {len(missing_file)} opens of its absent file, all of which must fail")
    # The shell, the helper it becomes, and the shell that a thread of the
    # helper execs all keep the application's process ID.
    own = [record for record in execs if record["pid"] == app_pid]
    require(len(own) == 3 and all(succeeded(record) for record in own) and len(own_exec) == 2,
            f"execs under the application's ID: {[(r['file'], r['comm']) for r in own]}")
    # What the new program does after an exec from a thread is still traced,
    # in a child of it too. The shell opens the file itself: not every cat
    # tries to open a file that is not there.
    after = [r for r in opens if r["file"] == "after-thread-exec.txt"]
    require(after and all(absent(r) and r["comm"] == "sh" and r["pid"] != app_pid for r in after),
            f"activity after an exec from a thread must stay in the capture: {after}")
elif case == "sockets":
    complete()
    connects = [record for record in events if record["kind"] == "connect"]
    writes = [record for record in events if record["kind"] == "write"]
    port = int((root / "data/tcp-port.txt").read_text())

    def connects_to(address):
        return [record for record in connects if record["address"] == address]

    # Every call that sends bytes is a write record with the bytes the kernel
    # took, on the descriptor that the connect record names.
    sizes = {11: "send", 30: "sendmsg", 42: "writev", 29: "write"}
    tcp = connects_to(f"127.0.0.1:{port}")
    require(len(tcp) == 2, f"two connects to the listener, one of them non-blocking: {tcp}")
    carrier = [record for record in tcp
               if sorted(w["bytes"] for w in writes if (w["pid"], w["fd"]) == (record["pid"], record["fd"]))
               == sorted(sizes)]
    require(len(carrier) == 1 and succeeded(carrier[0]),
            f"send, sendmsg, writev and write must each be recorded once on the connected socket: {tcp}")
    pending = [record for record in tcp if record is not carrier[0]][0]
    require(pending["errno"] in (0, 115), f"a non-blocking connect is done or in progress: {pending}")
    for size, call in ((31, "sendto with a destination"), (37, "pwrite64")):
        sent = only([w for w in writes if w["bytes"] == size], call)
        require(succeeded(sent) and sent["fd"] != carrier[0]["fd"], f"{call}: {sent}")
    failed = only([w for w in writes if w["fd"] == 987], "a write to a closed descriptor")
    require((failed["return_value"], failed["errno"], failed["bytes"]) == (-9, 9, 0), f"failed write: {failed}")

    refused = only(connects_to("127.0.0.1:1"), "a refused connect")
    require((refused["return_value"], refused["errno"]) == (-111, 111), f"refused connect: {refused}")
    six = only(connects_to("[2001:db8::1:2:3%7]:4321"), "a connect to an IPv6 address")
    require(six["return_value"] < 0, f"an IPv6 address on an IPv4 socket cannot connect: {six}")
    # The name ends where the length says, with or without a closing zero byte.
    by_path = connects_to("unix:listen.sock")
    require(len(by_path) == 2 and all(succeeded(record) for record in by_path),
            f"two connects to the Unix socket path: {[r['address'] for r in connects]}")
    # A name is recorded whole, whatever the collector's string limit is.
    require(succeeded(only(connects_to("unix:" + "l" * 100), "a connect to a path of 100 bytes")),
            "long Unix path result")
    # A name that ends where readable memory ends is recorded whole as well:
    # the probe reads no byte after an address, so it loses none of its own.
    for name in ("e", "ed", "edg", "edge", "edge-", "edge-o", "edge-of-page.sock", "E" * 108):
        at_edge = only(connects_to("unix:" + name), f"a connect to a name of {len(name)} bytes at the end of a page")
        require(succeeded(at_edge), f"result of the connect to a name of {len(name)} bytes: {at_edge}")
    # In the abstract namespace a zero byte is part of the name. It is shown
    # as "@", like the one that starts the name.
    abstract = sorted(record["address"] for record in connects if record["address"].startswith("unix:@"))
    perl = refused["pid"]
    require(abstract == [f"unix:@capture-{perl}", f"unix:@zero@byte-{perl}"]
            and all(succeeded(record) for record in connects if record["address"].startswith("unix:@")),
            f"abstract names: {abstract}")
    require(succeeded(only(connects_to("family:16"), "a netlink connect")), "netlink connect result")
    require(len(connects) == 18, f"unexpected connect records: {[r['address'] for r in connects]}")
elif case in ("burst", "burst-small-buffer"):
    require(totals["writes"] >= 300000, f"the kernel must count every write of the burst: {totals['writes']}")
    require(all(r["bytes"] == 1 for r in events if r["kind"] == "write" and r["comm"] == "dd"), "burst write sizes")
    if case == "burst-small-buffer":
        # The agent was stopped for the whole burst. What the pipe and the
        # buffers of eight pages hold is a small part of it.
        require(totals["lost_events"] > 150000,
                f"a burst that nobody reads must lose most of its events and say so: {totals['lost_events']}")
elif case == "tasks":
    require(totals["untracked_tasks"] > 0 and "child tasks could not be tracked" in stderr,
            "children beyond the task table must be counted and reported")
elif case == "stderr-gone":
    require(totals["untracked_tasks"] > 0,
            "children beyond the task table must be counted although the note on them could not be printed")
elif case == "terminal":
    complete()
    # The terminal sent what was typed to the application's group and let it
    # read. From any other group its first read would have stopped it.
    front = (root / "data/front.txt").read_text().split()
    require(len(front) == 2 and front[0] == front[1],
            f"the application's group {front[:1]} must be the one in front of the terminal {front[1:]}")
    require((root / "data/first.txt").read_text() == "first line\n", "the application must read the line that was typed")
    # Its output and the terminal are the application user's, as they would
    # be without the agent, so it can open them again by name. The lines it
    # wrote that way are on the terminal, and the opens are in the capture.
    shown = stderr.replace("\r", "").splitlines()
    for path, line in (("/dev/stdout", "by-name-output"), ("/dev/tty", "by-name-terminal")):
        reopened = [r for r in opens if r["file"] == path and r["pid"] == app_pid]
        require(reopened and all(succeeded(r) for r in reopened),
                f"the application's open of {path} must be recorded as a success: {reopened}")
        require(line in shown, f"the line written to {path} must reach the terminal")
    # Ctrl-Z stopped the shell and the reader it waited for. Only the agent
    # was told to continue, and the reader then read the second line.
    require((root / "paused.txt").read_text() == "T T\n", "Ctrl-Z must pause the application's shell and its reader")
    require((root / "data/second.txt").read_text() == "second line\n",
            "both must go on after the continue that was sent to the agent")
else:
    require(False, "no checks are defined for this case")

result = {"exit_code": exit_status, "machine": machine, "records": len(records), "written": written, **totals}
(root / "result.json").write_text(json.dumps(result) + "\n")
print(f"agent capture: PASS: {case}: {json.dumps(result)}")
