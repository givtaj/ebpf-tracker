#!/usr/bin/env python3
"""Collect two sessions of the Axum catalog on native Linux amd64, or verify saved sessions offline."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time
import uuid

EXAMPLE = Path(__file__).resolve().parent
SOCKET = "unix:///var/run/docker.sock"
CONTROL = "/data/catalog/control.txt"
MISSING = "/data/catalog/missing.txt"
OWNER_LABEL = "dev.ebpf-tracker.catalog-run"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def docker(*args, timeout=30, check=True, log=None):
    env = os.environ.copy()
    for key in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                "DOCKER_DEFAULT_PLATFORM", "BUILDX_BUILDER"):
        env.pop(key, None)
    env["DOCKER_BUILDKIT"] = "1"
    result = subprocess.run(["docker", "--host", SOCKET, *map(str, args)], cwd=EXAMPLE, env=env,
                            stdin=subprocess.DEVNULL, stdout=log or subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if check and result.returncode:
        error = (result.stdout or "see build.log").strip()
        raise RuntimeError(f"docker {args[0]} failed: {error}")
    return result


def native_host():
    require(platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"},
            "Use the operator's isolated native Linux x86_64 host. No Docker command was run.")
    fmt = ('{"os":{{json .OSType}},"arch":{{json .Architecture}},'
           '"kernel":{{json .KernelVersion}},"security":{{json .SecurityOptions}}}')
    info = json.loads(docker("info", "--format", fmt, timeout=15).stdout)
    require(info["os"] == "linux" and info["arch"].lower() in {"amd64", "x86_64"}
            and info["kernel"] == platform.release(), "Local host and Docker daemon must match native amd64 Linux.")
    require("7.0.0-1017-azure" not in info["kernel"] and
            not any("rootless" in s for s in info["security"] or []), "Unsupported kernel or rootless Docker daemon.")
    return {"architecture": info["arch"], "kernel": info["kernel"], "socket": SOCKET}


def image_build(output):
    iid = output / "image-id"
    with (output / "build.log").open("x") as log:
        docker("build", "--builder", "default", "--platform", "linux/amd64", "--pull", "--no-cache",
               "--iidfile", iid, "-f", EXAMPLE / "Dockerfile", EXAMPLE, timeout=1800, log=log)
    image = iid.read_text().strip()
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "Build did not return an immutable image ID.")
    require(docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image).stdout.strip()
            == "linux/amd64", "Built image platform mismatch.")
    return image


def request(port, path, status, body):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        require(response.status == status and response.read(128) == body,
                f"Unexpected response to {path}: {response.status}")
    finally:
        connection.close()


def exercise(container, run):
    address = docker("port", container, "8080/tcp", timeout=5).stdout.strip()
    match = re.fullmatch(r"127\.0\.0\.1:(\d+)", address)
    require(match, "Expected exactly one loopback-only published port.")
    port = int(match[1])
    deadline = time.monotonic() + 40
    while True:
        try:
            request(port, "/health", 200, b"ok")
            break
        except (OSError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise RuntimeError("Toy health check did not become ready within 40 seconds.")
            time.sleep(.25)
    request(port, "/control", 200, b"control open")
    statuses = {"/health": 200, "/control": 200}
    if run == "missing":
        request(port, "/missing", 404, b"missing sample")
        statuses["/missing"] = 404
    return statuses


def validate_capture(path, run):
    records = [json.loads(line) for line in path.read_text().splitlines()]
    require(all(isinstance(row, dict) for row in records), "Unexpected JSONL record.")
    require(records and records[0].get("type") == "session", "Missing parsed session header.")
    file_events = [r for r in records if r.get("type") == "syscall" and r.get("kind") == "open_at"
                   and r.get("file") in (CONTROL, MISSING)]
    # Events from different worker CPUs may be delivered in either order.
    expected = [CONTROL, MISSING] if run == "missing" else [CONTROL]
    require(sorted(r["file"] for r in file_events) == expected, "Unexpected catalog file opens.")
    pid = file_events[0].get("pid")
    require(type(pid) is int and pid > 0, "Invalid catalog PID.")
    for r in file_events:
        signed, errno = r.get("return_value"), r.get("errno")
        require(r.get("comm") == "catalog-worker" and type(r.get("pid")) is int and r["pid"] == pid,
                "Expected one catalog process per session.")
        require(type(signed) is int and type(errno) is int
                and ((r["file"] == CONTROL and signed >= 0 and errno == 0)
                     or (r["file"] == MISSING and signed == -2 and errno == 2)),
                "Wrong or absent kernel file-open outcome.")
    return {"records": len(records), "sha256": digest(path), "catalog_opens": file_events}


def verify_saved(output):
    receipt = json.loads((output / "receipt.json").read_text())
    require(isinstance(receipt, dict) and isinstance(receipt.get("sessions"), dict), "Invalid receipt.")
    require(receipt.get("status") == "passed" and receipt.get("first_preserved") is True,
            "The two captures did not complete successfully.")
    for run in ("control", "missing"):
        observed = validate_capture(output / run / "events.jsonl", run)
        expected = receipt["sessions"].get(run)
        require(isinstance(expected, dict) and all(expected.get(key) == value for key, value in observed.items()),
                f"The {run} capture differs from its receipt.")
        print(run, observed["sha256"])


def finish_container(name, label, directory):
    # Recover the exact ID even if the create/start client was interrupted.
    lookup = docker("inspect", "--type", "container", "--format",
                    '{{.Id}} {{index .Config.Labels "' + OWNER_LABEL + '"}}', name, check=False)
    if lookup.returncode and "no such" in lookup.stdout.lower():
        return None
    require(lookup.returncode == 0, f"Could not inspect owned container {name}: {lookup.stdout.strip()}")
    fields = lookup.stdout.strip().split()
    require(len(fields) == 2 and fields[1] == label and re.fullmatch("[a-f0-9]{64}", fields[0]),
            f"Container ownership mismatch for {name}; leaving it untouched.")
    cid = fields[0]
    try:
        docker("stop", "--time", "20", cid, timeout=35)
        state = json.loads(docker("inspect", "--format", "{{json .State}}", cid).stdout)
        write_json(directory / "stopped.json", state)
        docker("cp", cid + ":/traces/events.jsonl", directory / "events.jsonl")
        return state
    finally:
        try:
            with (directory / "app.log").open("w") as log:
                docker("logs", cid, log=log, check=False)
        finally:
            docker("rm", "--force", "--volumes", cid)


def capture(image, run, output):
    directory = output / run
    directory.mkdir()
    label = uuid.uuid4().hex
    name = "ebpf-catalog-" + run + "-" + label
    write_json(directory / "owner.json", {"name": name, "label": label})
    try:
        cid = docker("create", "--name", name, "--label", OWNER_LABEL + "=" + label,
                     "--platform", "linux/amd64", "--pull=never", "--privileged", "--pid", "host", "--restart", "no",
                     "--publish", "127.0.0.1::8080", image).stdout.strip()
        require(re.fullmatch("[a-f0-9]{64}", cid), "Docker did not return the new container ID.")
        docker("start", cid)
        statuses = exercise(cid, run)
    finally:
        state = finish_container(name, label, directory)
    require(state and state["Status"] == "exited" and state["ExitCode"] == 0 and not state["OOMKilled"],
            f"Toy did not exit cleanly; inspect {run}/stopped.json and app.log.")
    return {**validate_capture(directory / "events.jsonl", run), "http": statuses, "exit": state["ExitCode"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use only an already authorized isolated test host. "
                                     "The fixed toy collector uses privileged Docker and the host PID namespace.")
    parser.add_argument("--verify-only", action="store_true", help="check an existing receipt and both JSONL files offline")
    parser.add_argument("output", type=Path, help="new output directory for collection, or a previous run for verification")
    args = parser.parse_args()
    if args.verify_only:
        verify_saved(args.output)
        return
    require(not args.output.is_symlink(), "Output directory must be new and cannot be a symlink.")
    output = args.output.resolve()
    checkout = EXAMPLE.parents[1]
    require(checkout not in (output, *output.parents), "Choose a fresh output directory outside the checkout.")
    require(not output.exists() and not output.is_symlink(), "Output directory must be new.")
    os.umask(0o077)
    output.mkdir()
    receipt = {"status": "incomplete", "sessions": {}}
    try:
        receipt["host"] = native_host()
        image = receipt["image"] = image_build(output)
        for run in ("control", "missing"):
            receipt["sessions"][run] = capture(image, run, output)
            write_json(output / "receipt.json", receipt)
        require(digest(output / "control/events.jsonl") == receipt["sessions"]["control"]["sha256"],
                "The first capture changed during the second session.")
        receipt["first_preserved"] = True
        receipt["status"] = "passed"
    except Exception as error:
        receipt["error"] = str(error)
        raise
    finally:
        write_json(output / "receipt.json", receipt)
    print("Both captures passed. Replay the two saved JSONL files. Receipt:", output / "receipt.json")


def interrupted(signum, frame):
    raise RuntimeError(f"Operator interrupted the trial (signal {signum}).")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        main()
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
