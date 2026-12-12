#!/usr/bin/env python3
"""Validate saved evidence from the real Axum/PostgreSQL container smoke."""
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])


def require(condition, message):
    if not condition:
        raise SystemExit(f"in-container smoke: FAIL: {message}")


health = json.loads((root / "health.json").read_text())
identity = json.loads((root / "identity.json").read_text())
exercise = json.loads((root / "exercise.json").read_text())
require(health == {"ok": True}, "health route response")
require(exercise == {
    "database_marker": "ebpf-alpha-fixture", "answer": 42,
    "file_written": True, "descendant_finished": True,
}, "real PostgreSQL query and fixture route response")
missing_file_path = "/data/fixture-missing-input.txt"
control_file_path = "/data/file-open-control.txt"
missing_file_requests = int((root / "missing-file-request-count.txt").read_text())
require(missing_file_requests == 4, "four missing-file requests must run")
for request in range(1, missing_file_requests + 1):
    require((root / f"missing-file-{request}.status").read_text().strip() == "500",
            f"missing-file request {request} must reproduce HTTP 500")
    require(json.loads((root / f"missing-file-{request}.json").read_text()) == {
        "error": "fixture_missing_file", "path": missing_file_path,
        "errno": 2, "control_read": True,
    }, f"missing-file request {request} must report ENOENT after reading its control")
status = identity["status"]
require([int(value) for value in status["Uid"].split()] == [10001] * 4,
        "application real/effective/saved/fs UIDs must all be 10001")
require([int(value) for value in status["Gid"].split()] == [10001] * 4,
        "application real/effective/saved/fs GIDs must all be 10001")
# Its own account's groups (10001 and 10002 in the image) and the one group
# that Compose adds from outside (4242). Root's group must not come along.
require(set(map(int, status["Groups"].split())) == {10001, 10002, 4242},
        "application must have its account's groups and the group added from outside, and no other")
require(identity["group_file"] == "fixture-group-file\n",
        "application must read the file that only its supplementary group may read")
environment = identity["environment"]
require(environment["HOME"] == "/home/roots",
        "application HOME must be its own account's, not the root launcher's")
require(environment["USER"] in (None, "roots") and environment["LOGNAME"] in (None, "roots"),
        "application USER and LOGNAME must not name the root launcher")
# Docker made the container's output as root. The agent hands it to the
# application's user, as Docker does for the user it starts a container as.
require(identity["error_output_by_name"] is True,
        f"application must be able to open /dev/stderr again by name: {identity['error_output_by_name']}")
# Compose limits locked memory for the container. bpftrace 0.17 to 0.21 lift
# their own limit before they start the application, which must still run
# with the container's.
require(identity["locked_memory_limit"] == ["4194304", "4194304"],
        f"application must run with its container's limit on locked memory: {identity['locked_memory_limit']}")
for capability in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    require(int(status[capability], 16) == 0, f"application {capability} must be zero")
require(status["NoNewPrivs"] == "1", "application must have no_new_privs")

for filename, expected in (
    ("startup-marker.txt", "fixture-startup-marker\n"),
    ("file-open-control.txt", "fixture-file-open-control\n"),
    ("route-marker.txt", "fixture-route-marker\n"),
    ("descendant-marker.txt", "fixture-descendant-marker\n"),
    ("shutdown-marker.txt", "fixture-graceful-shutdown\n"),
):
    require((root / "data" / filename).read_text() == expected, f"retained {filename}")
require(not (root / "data" / "fixture-missing-input.txt").exists(),
        "missing-file scenario must not create its absent input")
require((root / "stop-exit-code.txt").read_text().strip() == "0", "graceful stop exit status")
require((root / "noise-proof.txt").read_text() == "unrelated", "independent noise workload did not execute")

trace_text = (root / "events.jsonl").read_text()
require("fixture-stdout-marker" not in trace_text, "stdout contaminated JSONL")
require("fixture-stderr-marker" not in trace_text, "stderr contaminated JSONL")
records = []
for number, line in enumerate(trace_text.splitlines(), 1):
    try:
        record = json.loads(line)
    except ValueError as error:
        raise SystemExit(f"in-container smoke: FAIL: invalid JSONL at line {number}: {error}")
    require(isinstance(record, dict), f"JSONL line {number} must be an object")
    require(record.get("type") in {"session", "syscall", "aggregate"}, f"unknown record at line {number}")
    if record["type"] == "syscall":
        require(record.get("kind") in {"execve", "open_at", "write", "connect"}, f"unknown syscall kind at line {number}")
    records.append(record)
syscalls = [record for record in records if record["type"] == "syscall"]
require({"execve", "open_at", "write", "connect"} <= {record.get("kind") for record in syscalls},
        "trace must contain all four syscall kinds")
# The agent closes a capture with what the kernel counted, so that a gap is
# stated in the file itself. This fixture is small enough to have none.
total_names = ("execve", "openat", "writes", "connects",
               "lost_events", "untracked_tasks", "unparsed_lines", "truncated_paths")
closing = records[-len(total_names):]
require(tuple(record.get("metric") for record in closing) == total_names
        and all(record["type"] == "aggregate" and type(record.get("value")) is int for record in closing),
        "capture must close with the agent's eight totals, in order")
require(len(syscalls) + len(closing) + 1 == len(records) and records[0]["type"] == "session",
        "capture must be one session, its syscalls and the closing totals")
totals = {record["metric"]: record["value"] for record in closing}
for name in ("lost_events", "untracked_tasks", "unparsed_lines"):
    require(totals[name] == 0, f"fixture capture must be complete, but {name} is {totals[name]}")
for kind, name in (("execve", "execve"), ("open_at", "openat"), ("write", "writes"), ("connect", "connects")):
    require(sum(record["kind"] == kind for record in syscalls) == totals[name],
            f"{kind} records must match the kernel's own count")
app_pid = identity["pid"]
app_events = [record for record in syscalls if record.get("pid") == app_pid]
exec_events = [record for record in syscalls if record.get("kind") == "execve"]
for record in exec_events:
    result, error = record.get("return_value"), record.get("errno")
    require(type(result) is int and type(error) is int and error == (0 if result >= 0 else -result)
            and isinstance(record.get("file"), str) and record["file"],
            "every exec must carry its path, result and matching errno")
require(any(record["pid"] == app_pid and record["file"] == "/usr/local/bin/axum-fixture"
            and record["comm"] == "axum-fixture" and record["return_value"] == 0 for record in exec_events),
        "primary application exec must name the program that started")
require(any(record.get("kind") == "open_at" and record.get("file") == "/data/startup-marker.txt"
            and record.get("comm") == "axum-fixture" for record in app_events),
        "primary application startup file open before worker creation")
require(any(record.get("kind") == "write" and record.get("comm") == "axum-fixture"
            for record in app_events), "primary application thread write attempt")
# Writes and connects are recorded when they return: each carries its
# descriptor and its result, a write the bytes the kernel took, and a connect
# the address it went to.
for record in syscalls:
    if record["kind"] in ("write", "connect"):
        result, error = record.get("return_value"), record.get("errno")
        require(type(result) is int and type(error) is int and error == (0 if result >= 0 else -result)
                and type(record.get("fd")) is int, f"a {record['kind']} must carry its descriptor and result")
        if record["kind"] == "write":
            require(record.get("bytes") == max(result, 0), "a write's size must be the bytes the kernel took")
        else:
            require(isinstance(record.get("address"), str) and record["address"], "a connect must carry its address")
# The driver reaches PostgreSQL over TCP on port 5432, without blocking, so
# the connect may still be in progress when it returns. What the driver then
# sends goes out with a socket call, not with write(2), and must be recorded
# on the same descriptor.
database = [record for record in app_events
            if record.get("kind") == "connect" and record["address"].endswith(":5432")]
require(database and all(record["errno"] in (0, 115) for record in database),
        "the PostgreSQL connect must be recorded with its address and result")
require(any(record.get("kind") == "write" and record["bytes"] > 0 and record["fd"] == connect["fd"]
            for connect in database for record in app_events),
        "bytes sent to PostgreSQL must be recorded as writes on the connected socket")
require(any(record.get("kind") == "open_at" and record.get("file") == "/data/route-marker.txt"
            for record in app_events), "known app file open")
require(any(record.get("kind") == "open_at" and record.get("file") == "/data/descendant-marker.txt"
            and record.get("pid") != app_pid for record in syscalls), "descendant file open")
open_events = [record for record in syscalls if record.get("kind") == "open_at"]
for record in open_events:
    result, error = record.get("return_value"), record.get("errno")
    require(type(result) is int and type(error) is int,
            "installed agent must report an integer result and errno for every completed open")
    require(error == (0 if result >= 0 else -result),
            "file-open result and errno must agree")
missing_file_events = [record for record in open_events if record.get("file") == missing_file_path]
require(len(missing_file_events) == missing_file_requests,
        "one completed failed open must be captured for each missing-file request")
for record in missing_file_events:
    require(record.get("pid") == app_pid and record.get("comm") in {"axum-fixture", "axum-worker"},
            "missing-file evidence must identify the API process and its worker")
    require(record["return_value"] == -2 and record["errno"] == 2,
            "missing file must have kernel result -ENOENT, independently of the HTTP body")
control_file_events = [record for record in open_events if record.get("file") == control_file_path]
require(len(control_file_events) >= missing_file_requests + 1,
        "successful control creation and all request reads must be captured")
for record in control_file_events:
    require(record.get("pid") == app_pid and record.get("comm") in {"axum-fixture", "axum-worker"},
            "control file evidence must identify the API process and its worker")
    require(record["return_value"] >= 0 and record["errno"] == 0,
            "successful control opens must not inherit a concurrent missing-file error")
require(all(record["return_value"] >= 0 and record["errno"] == 0
            for record in open_events if record.get("file") == "/data/descendant-marker.txt"),
        "descendant opens must not inherit worker errors")
# A launcher that drops the account's groups makes this open fail with EACCES,
# and the capture then blames the application for the launcher's change.
group_file_events = [record for record in open_events if record.get("file") == "/etc/fixture-group-file.txt"]
require(group_file_events and all(record["return_value"] >= 0 and record["errno"] == 0
                                  for record in group_file_events),
        "the open that needs a supplementary group must be captured as a success")
for record in syscalls:
    require(record.get("comm") not in {"outside-noise", "host-noise"}, "unrelated process leaked into trace")
    require(not any(marker in record.get("file", "") for marker in ("unrelated-noise-marker", "host-noise-marker")),
            "unrelated file activity leaked into trace")

stdout = (root / "app.stdout.log").read_text()
stderr = (root / "app.stderr.log").read_text()
require("fixture-stdout-marker" in stdout, "original application stdout missing")
require("fixture-stderr-marker" in stderr, "original application stderr missing")
require("fixture-stderr-marker" not in stdout and "fixture-stdout-marker" not in stderr,
        "application stdout/stderr streams were mixed")
require("fixture-shutdown-complete" in stdout, "application did not complete graceful shutdown")
negative_cases = json.loads((root / "negative-cases.json").read_text())
require(negative_cases == {"exit23": 23, "missing-command": 127, "missing-permission": 125, "nonroot-agent": 125, "existing-output": 125},
        "required exit/permission cases were not verified")
lifecycle = json.loads((root / "lifecycle/summary.json").read_text())
require({name: result["exit_code"] for name, result in lifecycle.items()} == {
    "ignore-term": 137, "sigint": 0, "collector-failure": 125, "operator-signals": 0,
}, "required signal/collector-failure cases were not verified")
require(all(result["app_reaped"] for result in lifecycle.values()), "lifecycle case left its app running")
# Two runs wrote into one directory with --output-dir: each must have left a
# complete capture of its own, under the name it announced.
run_captures = sorted((root / "output-dir/traces").iterdir())
require(len(run_captures) == 2, "each run with --output-dir must leave its own capture")
announced = [(root / f"output-dir/stderr-{run}.log").read_text() for run in (1, 2)]
for capture in run_captures:
    require(re.fullmatch(r"events-\d{8}T\d{6}Z-\d+(-\d+)?\.jsonl", capture.name),
            f"unexpected capture name {capture.name}")
    require(sum("capture file: " in line and line.endswith("/" + capture.name)
                for log in announced for line in log.splitlines()) == 1,
            f"exactly one run must announce {capture.name}")
    run_records = [json.loads(line) for line in capture.read_text().splitlines()]
    require(run_records and run_records[0].get("type") == "session"
            and tuple(record.get("metric") for record in run_records[-len(total_names):]) == total_names,
            f"{capture.name} must be a complete capture")
capture_cases = json.loads((root / "capture/summary.json").read_text())
require(set(capture_cases) == {"names", "threads", "sockets", "burst", "burst-small-buffer", "tasks", "stderr-gone",
                               "terminal"},
        "required capture-accuracy cases were not verified")
# The collector's release and the CPU count decide how much of a burst a
# buffer holds, so the evidence has to say what the cases ran on.
capture_host = json.loads((root / "capture/host.json").read_text())
require(set(capture_host) == {"bpftrace", "cpus", "kernel", "machine"} and capture_host["cpus"] >= 1,
        "capture-accuracy evidence must name its collector and host")

summary = {
    "result": "passed", "fixture": "Axum 0.8 + separate PostgreSQL",
    "app_pid": app_pid, "uid": 10001, "gid": 10001,
    "app_capabilities": "all zero", "no_new_privs": True,
    "trace_records": len(records), "syscall_records": len(syscalls),
    "syscall_kinds": sorted({record["kind"] for record in syscalls}),
    "graceful_exit": 0, "noise_excluded": True,
    "missing_file": {
        "path": missing_file_path, "http_status": 500,
        "requests": missing_file_requests, "completed_opens": len(missing_file_events),
        "return_value": -2, "errno": 2,
    },
    "file_open_control": {
        "path": control_file_path, "successful_opens": len(control_file_events), "errno": 0,
    },
    "closing_totals": totals,
    "negative_cases": negative_cases,
    "lifecycle": lifecycle,
    "output_dir_captures": [capture.name for capture in run_captures],
    "capture_host": capture_host,
    "capture_cases": capture_cases,
}
(root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
