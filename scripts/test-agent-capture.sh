#!/usr/bin/env bash
set -euo pipefail

# Capture-accuracy tests for the in-container agent. Each case runs the real
# agent and the real bpftrace around a small workload that a tracer can get
# wrong, then checks the saved capture and the agent's own account of what it
# missed. Nothing here replaces bpftrace with a test backend.
#
#   --image <image>   an image built from the Axum fixture Dockerfile (CI), or
#   --agent <binary>  an agent to run directly, as root, on this Linux host.
image=""
agent=""
app_user="nobody"
thread_cases=""
output_dir=""
fail() { printf 'agent capture: FAIL: %s\n' "$1" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: bash scripts/test-agent-capture.sh --image <installed-fixture-image> --output-dir <new-directory>
       sudo bash scripts/test-agent-capture.sh --agent <ebpf-tracker-agent> --output-dir <new-directory>
                                          [--app-user <user>] [--thread-cases <binary>]

Checks what the agent records for: the open syscall family, exec results,
background jobs, names that break a line format or are not UTF-8, an exec from
a thread, concurrent threads, a burst that overflows the output buffer, a
full task table, and an agent whose error output nobody reads. With --agent
the thread cases need rustc or --thread-cases.
EOF
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image|--agent|--app-user|--thread-cases|--output-dir)
      [[ $# -ge 2 ]] || fail "$1 requires a value"
      case "$1" in
        --image) image="$2" ;;
        --agent) agent="$2" ;;
        --app-user) app_user="$2" ;;
        --thread-cases) thread_cases="$2" ;;
        --output-dir) output_dir="$2" ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[[ -n "${image}" || -n "${agent}" ]] || fail "--image or --agent is required"
[[ -z "${image}" || -z "${agent}" ]] || fail "--image and --agent cannot be combined"
[[ -n "${output_dir}" && ! -e "${output_dir}" ]] || fail "a new output directory is required"
command -v python3 >/dev/null || fail "python3 is required"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "${output_dir}"
output_dir="$(cd -- "${output_dir}" && pwd)"
prefix="ebpf-capture-$(date +%s)-$$"
active_container=""

if [[ -n "${agent}" ]]; then
  [[ "$(uname -s)" == Linux && "$(id -u)" -eq 0 ]] || fail "--agent needs root on Linux"
  [[ -x "${agent}" ]] || fail "--agent must name an executable"
  agent="$(cd -- "$(dirname -- "${agent}")" && pwd)/$(basename -- "${agent}")"
  # The unprivileged application must be able to reach its workload.
  chmod 0755 "${output_dir}"
  if [[ -z "${thread_cases}" ]] && command -v rustc >/dev/null; then
    mkdir -p "${output_dir}/bin"
    rustc --edition 2021 -O -o "${output_dir}/bin/thread-cases" \
      "${script_dir}/../examples/axum-container/src/bin/thread-cases.rs"
    thread_cases="${output_dir}/bin/thread-cases"
  fi
  if [[ -n "${thread_cases}" ]]; then
    [[ -x "${thread_cases}" ]] || fail "--thread-cases must name an executable"
    thread_cases="$(cd -- "$(dirname -- "${thread_cases}")" && pwd)/$(basename -- "${thread_cases}")"
  fi
else
  command -v docker >/dev/null || fail "docker is required with --image"
  thread_cases=/usr/local/bin/thread-cases
fi

cleanup() {
  result=$?
  trap - EXIT INT TERM
  if [[ -n "${active_container}" ]]; then docker rm -f "${active_container}" >/dev/null 2>&1 || true; fi
  exit "${result}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# What the cases run on. How much of a burst survives depends on the bpftrace
# release, which decides whether the output buffer is shared or one per CPU,
# and on the number of CPUs, so the evidence names both.
host_probe='/usr/bin/bpftrace --version && getconf _NPROCESSORS_ONLN && uname -r && uname -m'
if [[ -n "${image}" ]]; then
  host_facts="$(docker run --rm --entrypoint /bin/sh "${image}" -c "${host_probe}")" || fail "could not read the collector's version from ${image}"
else
  host_facts="$(/bin/sh -c "${host_probe}")" || fail "could not read the collector's version"
fi
python3 - "${output_dir}" "${host_facts}" <<'PY'
import json, pathlib, sys
lines = sys.argv[2].splitlines()
if len(lines) != 4 or not lines[1].isdigit():
    sys.exit(f"agent capture: FAIL: unexpected host facts: {lines!r}")
host = {"bpftrace": lines[0].removeprefix("bpftrace ").strip(), "cpus": int(lines[1]),
        "kernel": lines[2], "machine": lines[3]}
(pathlib.Path(sys.argv[1]) / "host.json").write_text(json.dumps(host, indent=2) + "\n")
print("agent capture: host: " + json.dumps(host))
PY

# signal_agent <case directory> <signal>
signal_agent() {
  if [[ -n "${image}" ]]; then
    docker kill --signal "$2" "${active_container}" >/dev/null
  else
    kill -s "$2" "$(cat "$1/agent.pid")"
  fi
}

# stall_agent <case directory>
# Stops the agent when the workload asks for it, and lets it go on once the
# workload has made its burst. A stopped agent reads nothing: bpftrace's pipe
# fills, then its buffer, and the kernel has to drop events however fast this
# machine is. Waiting for the reader to fall behind by itself is not enough,
# because on a quick host it sometimes does not.
stall_agent() {
  local case_dir="$1" data="$1/data"
  until [[ -e "${data}/stall-ready" ]]; do
    [[ ! -e "${case_dir}/finished" ]] || return 1
    sleep 0.05
  done
  signal_agent "${case_dir}" STOP || return 1
  : >"${data}/stalled"
  # A stopped agent cannot finish, so only the case's time limit ends this
  # wait early.
  until [[ -e "${data}/burst-done" || -e "${case_dir}/finished" ]]; do sleep 0.05; done
  [[ ! -e "${case_dir}/finished" ]] || return 1
  signal_agent "${case_dir}" CONT
}

# Starts the program in its arguments with an error output that nobody reads:
# the write end of a pipe whose read end is already closed. The program keeps
# the process ID, and every write to that output fails at once.
unread_stderr='pipe(my $read, my $write) or die; close($read); open(STDERR, ">&", $write) or die; exec { $ARGV[0] } @ARGV; exit 126;'

# [stall=yes] [unread=yes] run_case <name> <expected exit> [NAME=value ...]
# The workload is read from stdin. It runs as the application, from its own
# directory, so it can use relative paths that stay short on every host.
# With stall=yes the agent is stopped while the workload makes its burst.
# With unread=yes the agent starts with an error output that nobody reads.
run_case() {
  local name="$1" expected="$2" actual stalling="" stalled=0
  shift 2
  local case_dir="${output_dir}/${name}" assignment
  local -a invocation
  mkdir -p "${case_dir}/data" "${case_dir}/traces"
  chmod 0755 "${case_dir}"
  chmod 0777 "${case_dir}/data" "${case_dir}/traces"
  { printf 'cd "$(dirname "$0")" || exit 90\necho "$$" > app.pid\nuname -m > machine.txt\n'; cat; } >"${case_dir}/data/workload.sh"
  if [[ -n "${image}" ]]; then
    active_container="${prefix}-${name}"
    invocation=(docker run --rm --name "${active_container}" --privileged --pid host)
    for assignment in "$@"; do invocation+=(--env "${assignment}"); done
    invocation+=(--mount "type=bind,src=${case_dir}/data,dst=/data"
      --mount "type=bind,src=${case_dir}/traces,dst=/traces")
    if [[ -n "${unread:-}" ]]; then
      invocation+=(--entrypoint /usr/bin/perl "${image}" -e "${unread_stderr}" -- /usr/bin/ebpf-tracker-agent)
    else
      invocation+=(--entrypoint /usr/bin/ebpf-tracker-agent "${image}")
    fi
    invocation+=(--app-user roots --output /traces/events.jsonl -- /bin/sh /data/workload.sh)
  else
    invocation=(env "$@")
    if [[ -n "${unread:-}" ]]; then invocation+=(perl -e "${unread_stderr}" --); fi
    invocation+=("${agent}" --app-user "${app_user}"
      --output "${case_dir}/traces/events.jsonl" -- /bin/sh "${case_dir}/data/workload.sh")
  fi
  if [[ -n "${stall:-}" ]]; then
    stall_agent "${case_dir}" &
    stalling=$!
  fi
  # The process started here is the agent itself when there is no container,
  # so its ID is kept for signal_agent.
  if python3 -c 'import pathlib, subprocess, sys
process = subprocess.Popen(sys.argv[2:])
pathlib.Path(sys.argv[1]).write_text(str(process.pid))
try:
    sys.exit(process.wait(timeout=180))
except subprocess.TimeoutExpired:
    process.kill()
    process.wait()
    print("agent capture: case exceeded 180 seconds", file=sys.stderr)
    sys.exit(124)' "${case_dir}/agent.pid" "${invocation[@]}" </dev/null >"${case_dir}/stdout.log" 2>"${case_dir}/stderr.log"; then actual=0; else actual=$?; fi
  : >"${case_dir}/finished"
  if [[ -n "${stalling}" ]]; then wait "${stalling}" || stalled=$?; fi
  if [[ -n "${active_container}" ]]; then docker rm -f "${active_container}" >/dev/null 2>&1 || true; active_container=""; fi
  # The agent's exit status is the application's, whatever the capture missed.
  [[ "${actual}" -eq "${expected}" ]] || { cat "${case_dir}/stderr.log" >&2; fail "${name}: expected exit ${expected}, got ${actual}"; }
  [[ "${stalled}" -eq 0 ]] || fail "${name}: the agent was not stopped during the burst"
  python3 "${script_dir}/check-agent-capture.py" "${case_dir}" "${actual}" || { printf -- '--- %s agent stderr ---\n' "${name}" >&2; tail -n 40 "${case_dir}/stderr.log" >&2; exit 1; }
  # A burst capture runs to tens of megabytes. Its two ends are kept as evidence.
  if [[ "$(wc -l <"${case_dir}/traces/events.jsonl")" -gt 5000 ]]; then
    { head -n 200 "${case_dir}/traces/events.jsonl"; tail -n 200 "${case_dir}/traces/events.jsonl"; } >"${case_dir}/traces/events-sample.jsonl"
    rm -f "${case_dir}/traces/events.jsonl"
  fi
}

# File names, process names, exec results and a write size.
run_case names 7 <<'EOF'
# A background job: its child opens /dev/null before it has ever touched the
# page that holds the string, which is where a read at syscall entry fails.
/bin/sh -c 'cat /etc/hostname > /dev/null & wait'
# Every syscall that opens a file by path, called directly. arm64 has only
# openat and openat2.
case "$(uname -m)" in
  x86_64) perl -e 'my ($open, $creat) = ("via-open.txt", "via-creat.txt"); syscall(2, $open, 0); syscall(85, $creat, 0644);' ;;
esac
perl -e 'my ($path, $how) = ("via-openat2.txt", pack("QQQ", 0, 0, 0)); syscall(437, -100, $path, $how, 24);'
# An exec by path, a missing program, and a PATH search that misses twice.
/bin/cat /etc/hostname > /dev/null
./no-such-program 2>/dev/null
env PATH=/nonexistent-a:/nonexistent-b:/usr/bin true
# Names chosen to break a line-based format.
perl -e 'open(my $f, "<", "new\nline.txt");'
perl -e '$0 = "two words"; open(my $f, "<", "by-two-words.txt");'
perl -e '$0 = "a errno=5 b"; open(my $f, "<", "by-errno-name.txt");'
perl -e '$0 = "x file=/etc/x"; open(my $f, "<", "by-file-name.txt");'
# Names that are not UTF-8: Latin-1, and a character cut by the path limit.
perl -e 'open(my $f, "<", "caf\xe9.txt");'
perl -e 'open(my $f, "<", ("a" x 62) . "\xc3\xa9tail");'
# A write that asks for more than 32 bits can count. /dev/null takes what the
# kernel allows in one call and never reads the buffer.
perl -e 'my $write = `uname -m` =~ /x86_64/ ? 1 : 64; open(my $null, ">", "/dev/null"); my $byte = "x"; syscall($write, fileno($null), $byte, 5 * 2**30);'
: > names-complete.txt
exit 7
EOF

# One process, eight threads, and an exec from a thread that is not the main one.
if [[ -n "${thread_cases}" ]]; then
  run_case threads 9 <<EOF
"${thread_cases}" open-from-threads . || exit 91
exec "${thread_cases}" exec-from-thread /bin/sh -c 'cat after-thread-exec.txt 2>/dev/null; exit 9'
EOF
else
  printf 'agent capture: SKIP: threads (needs rustc or --thread-cases)\n'
fi

# More events at once than bpftrace's default output buffer holds.
run_case burst 0 <<'EOF'
exec dd if=/dev/zero of=/dev/null bs=1 count=300000 status=none
EOF
# The same burst with small buffers, made while the agent is stopped: the loss
# is certain and must be reported.
stall=yes run_case burst-small-buffer 0 BPFTRACE_PERF_RB_PAGES=8 <<'EOF'
: > stall-ready
while [ ! -e stalled ]; do sleep 0.05; done
dd if=/dev/zero of=/dev/null bs=1 count=300000 status=none
: > burst-done
EOF

# More live tasks than the task table holds. Both spellings of the limit are
# set because bpftrace renamed it; each release reads the one it knows.
run_case tasks 0 BPFTRACE_MAP_KEYS_MAX=64 BPFTRACE_MAX_MAP_KEYS=64 <<'EOF'
children=0
while [ "${children}" -lt 200 ]; do sleep 3 & children=$((children + 1)); done
wait
EOF

# Nobody reads this agent's error output, as when the program that collected
# the log has gone. Each line the agent prints fails to be written: what
# bpftrace says about the task limit on a release that renamed it, the start
# of the application, and the note on the gap that this workload leaves. None
# of that may change the run, its capture or its exit status.
unread=yes run_case stderr-gone 6 BPFTRACE_MAP_KEYS_MAX=64 BPFTRACE_MAX_MAP_KEYS=64 <<'EOF'
children=0
while [ "${children}" -lt 100 ]; do sleep 2 & children=$((children + 1)); done
wait
exit 6
EOF

python3 - "${output_dir}" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
summary = {path.parent.name: json.loads(path.read_text()) for path in sorted(root.glob("*/result.json"))}
(root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
printf 'agent capture: PASS: %s\n' "$(cd "${output_dir}" && ls -d */result.json | sed 's#/result.json##' | tr '\n' ' ')"
