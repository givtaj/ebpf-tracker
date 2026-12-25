#!/usr/bin/env python3
"""Measure how much longer the catalog API takes to answer while eBPF-tracker or strace records it.

Needs native Linux x86_64 with rootful Docker, sudo and ApacheBench (ab). Starts privileged containers.
"""
import json
import platform
import re
import statistics
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parent
APP = "/usr/local/bin/catalog-guide"
OPENED = b"/data/catalog/control.txt"
TRACE = "/traces/trace"
# What eBPF-tracker's agent records.
CALLS = "execve,connect,open,openat,openat2,creat,write,pwrite64,writev,pwritev,pwritev2,sendto,sendmsg"
STRACE = ["strace", "-u", "catalog", "-f", "-o", TRACE]
WAYS = {
    "not traced": ["setpriv", "--reuid=catalog", "--regid=catalog", "--init-groups", APP],
    "eBPF-tracker": ["ebpf-tracker-agent", "--app-user", "catalog", "--output", TRACE, "--", APP],
    "strace -f, the same calls": [*STRACE, "--seccomp-bpf", "-e", "trace=" + CALLS, APP],
    "strace -f": [*STRACE, APP],
}
ROUNDS = 5
WARM_UP = 2_000
REQUESTS = 50_000
AT_ONCE = (1, 8)


def run(*command, **options):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)} ended with {result.returncode}:\n{result.stdout}")
    return result.stdout.strip()


def load(url, requests, at_once):
    """Send the requests and return the seconds they took."""
    text = run("ab", "-q", "-k", "-n", str(requests), "-c", str(at_once), url, timeout=600)
    counts = dict(re.findall(r"^(.+): +(\d+)$", text, re.MULTILINE))
    if counts["Failed requests"] != "0" or counts["Keep-Alive requests"] != str(requests) or "Non-2xx responses" in counts:
        raise RuntimeError(text)
    return float(re.search(r"Time taken for tests: +([\d.]+) seconds", text)[1])


def measure(way, at_once):
    """Return the seconds that the requests took, and how many of their file opens the trace holds."""
    container = run("docker", "run", "--detach", "--privileged", "--pid", "host", "--entrypoint", "", "catalog-strace", *WAYS[way])
    try:
        address = run("docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
        url = f"http://{address}:8080"
        for _ in range(160):
            try:
                urllib.request.urlopen(url + "/health", timeout=2).close()
                break
            except OSError:
                time.sleep(0.25)
        load(url + "/control", WARM_UP, at_once)
        seconds = load(url + "/control", REQUESTS, at_once)
        run("sudo", "pkill", "-TERM", "-x", "catalog-guide")
        ended = run("docker", "wait", container, timeout=120)
        if ended != "0":
            raise RuntimeError(f"{way} ended with {ended}")
        opens = 0
        if way != "not traced":
            with tempfile.TemporaryDirectory() as folder:
                run("docker", "cp", f"{container}:{TRACE}", folder)
                with open(Path(folder) / "trace", "rb") as lines:
                    opens = sum(OPENED in line for line in lines)
        return seconds, opens
    except Exception:
        print(subprocess.run(["docker", "logs", "--tail", "40", container], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True).stdout)
        raise
    finally:
        run("docker", "rm", "--force", "--volumes", container)


def main():
    run("docker", "build", "--tag", "catalog", str(EXAMPLE))
    run("docker", "build", "--tag", "catalog-strace", "-", input="FROM catalog\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends strace\n")
    print(platform.release(), re.search(r"Model name: +(.*)", run("lscpu"))[1], run("nproc"), "CPUs")
    print(run("docker", "run", "--rm", "--entrypoint", "", "catalog-strace", "sh", "-c",
              "dpkg-query -W ebpf-tracker-runtime bpftrace strace"))

    taken = {(way, at_once): [] for way in WAYS for at_once in AT_ONCE}
    names = list(WAYS)
    for number in range(ROUNDS):
        for way in names[number % len(names):] + names[:number % len(names)]:
            for at_once in AT_ONCE:
                seconds, opens = measure(way, at_once)
                taken[way, at_once].append(seconds)
                print(json.dumps({"round": number + 1, "way": way, "at once": at_once, "seconds": seconds,
                                  "opens in the trace": opens}), flush=True)

    print(f"\nMicroseconds per request (the time for {REQUESTS} requests, divided by them): the median of {ROUNDS} rounds, "
          "the lowest and the highest, and how many times the median of the untraced API.\n")
    print("| | " + " | ".join(f"{at_once} at a time" for at_once in AT_ONCE) + " |\n" + "| --- " * (len(AT_ONCE) + 1) + "|")
    for way in WAYS:
        cells = []
        for at_once in AT_ONCE:
            each = [seconds / REQUESTS * 1e6 for seconds in taken[way, at_once]]
            times = statistics.median(taken[way, at_once]) / statistics.median(taken["not traced", at_once])
            cells.append(f"{statistics.median(each):.1f} ({min(each):.1f} to {max(each):.1f}), {times:.2f}×")
        print(f"| {way} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
