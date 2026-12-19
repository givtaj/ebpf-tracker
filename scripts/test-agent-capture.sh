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
a thread, concurrent threads, socket sends and connect addresses, a burst that
overflows the output buffer, a full task table, an agent whose error output
nobody reads, and an application that uses the terminal the agent was started
on. With --agent the thread cases need rustc or --thread-cases.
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

# The state letter of a process, as in ps: T while it is stopped.
process_state() { sed 's/.*) //; s/ .*//' "/proc/$1/stat" 2>/dev/null || true; }

# resume_agent <case directory>
# For the case on a terminal. Once Ctrl-Z has been typed there, the
# application's shell and the reader it waits for must both be stopped. The
# agent is then sent a continue, which is all that can be done from outside a
# container, and that has to let both of them go on.
resume_agent() {
  local case_dir="$1" data="$1/data" tries=0 states=""
  until [[ -e "${case_dir}/stop-typed" ]]; do
    [[ ! -e "${case_dir}/finished" ]] || return 1
    sleep 0.05
  done
  while [[ "${tries}" -lt 200 ]]; do
    states="$(process_state "$(cat "${data}/app.pid")") $(process_state "$(cat "${data}/reader.pid")")"
    [[ "${states}" != "T T" ]] || break
    tries=$((tries + 1))
    sleep 0.05
  done
  printf '%s\n' "${states}" >"${case_dir}/paused.txt"
  signal_agent "${case_dir}" CONT || return 1
  : >"${case_dir}/continued"
  [[ "${states}" == "T T" ]]
}

# Starts the program in its arguments with an error output that nobody reads:
# the write end of a pipe whose read end is already closed. The program keeps
# the process ID, and every write to that output fails at once.
unread_stderr='pipe(my $read, my $write) or die; close($read); open(STDERR, ">&", $write) or die; exec { $ARGV[0] } @ARGV; exit 126;'

# show_agent_output <name> <case directory>
# What the agent printed, for a case that failed. On a terminal that is part
# of what the terminal showed.
show_agent_output() {
  printf -- '--- %s agent stderr ---\n' "$1" >&2
  tail -n 40 "$2/stderr.log" >&2
  if [[ -n "${terminal:-}" ]]; then
    printf -- '--- %s terminal ---\n' "$1" >&2
    tail -n 40 "$2/stdout.log" >&2
  fi
}

# [stall=yes] [unread=yes] [terminal=yes] run_case <name> <expected exit> [NAME=value ...]
# The workload is read from stdin. It runs as the application, from its own
# directory, so it can use relative paths that stay short on every host.
# With stall=yes the agent is stopped while the workload makes its burst.
# With unread=yes the agent starts with an error output that nobody reads.
# With terminal=yes the agent starts on a terminal, where
# run-agent-on-terminal.py types, and stdout.log is what that terminal showed.
run_case() {
  local name="$1" expected="$2" actual helper="" helped=0
  shift 2
  local case_dir="${output_dir}/${name}" assignment
  local -a invocation launcher
  mkdir -p "${case_dir}/data" "${case_dir}/traces"
  chmod 0755 "${case_dir}"
  chmod 0777 "${case_dir}/data" "${case_dir}/traces"
  { printf 'cd "$(dirname "$0")" || exit 90\necho "$$" > app.pid\nuname -m > machine.txt\n'; cat; } >"${case_dir}/data/workload.sh"
  if [[ -n "${image}" ]]; then
    active_container="${prefix}-${name}"
    invocation=(docker run --rm --name "${active_container}" --privileged --pid host)
    if [[ -n "${terminal:-}" ]]; then invocation+=(--interactive --tty); fi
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
    helper=$!
  elif [[ -n "${terminal:-}" ]]; then
    resume_agent "${case_dir}" &
    helper=$!
  fi
  # The process started here is the agent itself when there is no container,
  # so its ID is kept for signal_agent.
  if [[ -n "${terminal:-}" ]]; then
    launcher=(python3 "${script_dir}/run-agent-on-terminal.py" "${case_dir}")
  else
    launcher=(python3 -c 'import pathlib, subprocess, sys
process = subprocess.Popen(sys.argv[2:])
pathlib.Path(sys.argv[1]).write_text(str(process.pid))
try:
    sys.exit(process.wait(timeout=180))
except subprocess.TimeoutExpired:
    process.kill()
    process.wait()
    print("agent capture: case exceeded 180 seconds", file=sys.stderr)
    sys.exit(124)' "${case_dir}/agent.pid")
  fi
  if "${launcher[@]}" "${invocation[@]}" </dev/null >"${case_dir}/stdout.log" 2>"${case_dir}/stderr.log"; then actual=0; else actual=$?; fi
  : >"${case_dir}/finished"
  if [[ -n "${helper}" ]]; then wait "${helper}" || helped=$?; fi
  if [[ -n "${active_container}" ]]; then docker rm -f "${active_container}" >/dev/null 2>&1 || true; active_container=""; fi
  # The agent's exit status is the application's, whatever the capture missed.
  [[ "${actual}" -eq "${expected}" ]] || { show_agent_output "${name}" "${case_dir}"; fail "${name}: expected exit ${expected}, got ${actual}"; }
  if [[ "${helped}" -ne 0 ]]; then
    [[ -z "${stall:-}" ]] || fail "${name}: the agent was not stopped during the burst"
    fail "${name}: Ctrl-Z did not pause the application's shell and its reader"
  fi
  python3 "${script_dir}/check-agent-capture.py" "${case_dir}" "${actual}" || { show_agent_output "${name}" "${case_dir}"; exit 1; }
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
# A write that asks for 5 GiB. /dev/null takes what the kernel allows in one
# call, a little under 2 GiB, and never reads the buffer.
perl -e 'my $write = `uname -m` =~ /x86_64/ ? 1 : 64; open(my $null, ">", "/dev/null"); my $byte = "x"; syscall($write, fileno($null), $byte, 5 * 2**30);'
: > names-complete.txt
exit 7
EOF

# One process, eight threads, and an exec from a thread that is not the main one.
if [[ -n "${thread_cases}" ]]; then
  run_case threads 9 <<EOF
"${thread_cases}" open-from-threads . || exit 91
exec "${thread_cases}" exec-from-thread /bin/sh -c '(: < after-thread-exec.txt) 2>/dev/null; exit 9'
EOF
else
  printf 'agent capture: SKIP: threads (needs rustc or --thread-cases)\n'
fi

# Socket sends and connects. Each call is made directly, with a size or an
# address that identifies it, so the check can tell them apart.
run_case sockets 0 <<'EOF'
perl -e '
my ($write, $pwrite, $writev, $connect, $sendmsg) =
  `uname -m` =~ /x86_64/ ? (1, 18, 20, 42, 46) : (64, 68, 66, 203, 211);
sub ipv4 { pack("S n C4 x8", 2, $_[0], 127, 0, 0, 1) }
# A name declared with "my" exists from the next statement on, so every
# socket is made in a statement of its own.
sub stream { socket(my $socket, $_[0], 1 | ($_[1] // 0), 0) or die "socket: $!"; $socket }

# A TCP listener on a port the kernel picks. Connections wait in its backlog.
my $listener = stream(2);
bind($listener, ipv4(0)) and listen($listener, 8) or die "listen: $!";
my $port = (unpack("S n", getsockname($listener)))[1];
print $port;

# One connection, and every call that can send bytes on it.
my $tcp = stream(2);
connect($tcp, ipv4($port)) or die "connect: $!";
send($tcp, "s" x 11, 0) == 11 or die "send: $!";
my ($one, $two) = ("m" x 13, "M" x 17);
my $vector = pack("P Q P Q", $one, 13, $two, 17);
my $message = pack("Q l x4 P Q Q Q L x4", 0, 0, $vector, 2, 0, 0, 0);
syscall($sendmsg, fileno($tcp), $message, 0) == 30 or die "sendmsg: $!";
($one, $two) = ("v" x 19, "V" x 23);
$vector = pack("P Q P Q", $one, 19, $two, 23);
syscall($writev, fileno($tcp), $vector, 2) == 42 or die "writev: $!";
syswrite($tcp, "w" x 29) == 29 or die "write: $!";
# A datagram with its destination, a write at an offset, and a write that fails.
socket(my $udp, 2, 2, 0) or die "socket: $!";
send($udp, "u" x 31, 0, ipv4(9)) == 31 or die "sendto: $!";
open(my $file, ">", "pwrite.txt") or die "open: $!";
my $block = "p" x 37;
syscall($pwrite, fileno($file), $block, 37, 3) == 37 or die "pwrite: $!";
syscall($write, 987, $block, 1) == -1 or die "a write to a closed descriptor succeeded";

# Connects that do not succeed: refused, still in progress, and an IPv6
# address, passed on an IPv4 socket so that it needs no IPv6 on the host.
my $refused = stream(2);
connect($refused, ipv4(1)) and die "port 1 accepted a connection";
my $pending = stream(2, 2048);
connect($pending, ipv4($port));
my $six = stream(2);
connect($six, pack("S n N n8 L", 10, 4321, 0, 0x2001, 0xdb8, 0, 0, 0, 1, 2, 3, 7)) and die "IPv6 on an IPv4 socket";

# Unix sockets: a path, the same path passed without its closing zero byte and
# with other bytes after it, and a path of 100 bytes, which is more than a
# string of bpftrace 0.17 holds.
my $unix = stream(1);
bind($unix, pack("S a*", 1, "listen.sock\0")) and listen($unix, 8) or die "unix: $!";
my $path = stream(1);
connect($path, pack("S a*", 1, "listen.sock\0")) or die "unix connect: $!";
my $cut = stream(1);
my $unterminated = pack("S a*", 1, "listen.sockNOT-THE-NAME");
syscall($connect, fileno($cut), $unterminated, 13) == 0 or die "unterminated unix connect: $!";
my $long = stream(1);
bind($long, pack("S a*", 1, ("l" x 100) . "\0")) and listen($long, 8) or die "long unix path: $!";
my $far = stream(1);
connect($far, pack("S a*", 1, ("l" x 100) . "\0")) or die "long unix connect: $!";
# Names that end where readable memory ends, passed without a closing zero
# byte: the page after them cannot be read. A tracer that reads past such an
# address loses the end of the name, because a read that runs into that page
# fails as a whole. The names are one to six bytes, a few words, and the
# longest a path can be.
my ($read, $mmap, $mprotect) = `uname -m` =~ /x86_64/ ? (0, 9, 10) : (63, 222, 226);
my $size = `getconf PAGESIZE` + 0;
my $page = syscall($mmap, 0, 2 * $size, 3, 0x22, -1, 0);
$page > 0 && syscall($mprotect, $page + $size, $size, 0) == 0 or die "guard page: $!";
sub at_edge {
  my $where = $page + $size - length($_[0]);
  pipe(my $out, my $in) or die "pipe: $!";
  syswrite($in, $_[0]) == length($_[0]) or die "pipe: $!";
  syscall($read, fileno($out), $where, length($_[0])) == length($_[0]) or die "read: $!";
  $where
}
for my $name ("e", "ed", "edg", "edge", "edge-", "edge-o", "edge-of-page.sock", "E" x 108) {
  my $listener = stream(1);
  bind($listener, pack("S a*", 1, $name)) and listen($listener, 8) or die "bind $name: $!";
  my $client = stream(1);
  my $address = pack("S a*", 1, $name);
  syscall($connect, fileno($client), at_edge($address), length($address)) == 0 or die "connect $name: $!";
}
# Names in the abstract namespace: one of plain text, and one with a zero byte
# in it, which is part of the name there.
my $named = stream(1);
bind($named, pack("S x a*", 1, "capture-$$")) and listen($named, 8) or die "abstract: $!";
my $abstract = stream(1);
connect($abstract, pack("S x a*", 1, "capture-$$")) or die "abstract connect: $!";
my $binary = stream(1);
bind($binary, pack("S x a*", 1, "zero\0byte-$$")) and listen($binary, 8) or die "abstract with a zero byte: $!";
my $exact = stream(1);
connect($exact, pack("S x a*", 1, "zero\0byte-$$")) or die "connect to a name with a zero byte: $!";
# A family the agent does not decode: it is named, not guessed at.
socket(my $netlink, 16, 3, 0) or die "netlink: $!";
connect($netlink, pack("S S L L", 16, 0, 0, 0)) or die "netlink connect: $!";
' > tcp-port.txt || exit 92
EOF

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

# The agent was started on a terminal, as under `docker run --interactive
# --tty`, and run-agent-on-terminal.py plays the person at its keyboard. A
# terminal sends what is typed to one process group and lets only that group
# read: the one in front. Without the agent that is the application, so it
# has to be with it. Fields 5 and 8 of a stat line are a process's own group
# and the group in front of its terminal.
terminal=yes run_case terminal 8 <<'EOF'
set -- $(sed 's/.*) //' "/proc/$$/stat")
echo "$3 $6" > front.txt
[ "$3" = "$6" ] || { echo 'the application is not in front of its terminal' >&2; exit 91; }
echo terminal-ready-1
IFS= read -r first || exit 92
printf '%s\n' "${first}" > first.txt
# Its output and its terminal, opened again by name. A server that is told to
# log to /dev/stdout does that, and it is refused while they are root's.
echo by-name-output > /dev/stdout || exit 93
echo by-name-terminal > /dev/tty || exit 94
# A stop typed on the terminal, Ctrl-Z, pauses this shell and the reader it
# waits for. The test then sends the agent a continue, and both must go on.
/bin/sh -c 'echo "$$" > reader.pid; echo terminal-ready-2 >&2; exec head -n 1' > second.txt || exit 95
exit 8
EOF

python3 - "${output_dir}" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
summary = {path.parent.name: json.loads(path.read_text()) for path in sorted(root.glob("*/result.json"))}
(root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
printf 'agent capture: PASS: %s\n' "$(cd "${output_dir}" && ls -d */result.json | sed 's#/result.json##' | tr '\n' ' ')"
