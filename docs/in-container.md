# Trace an API inside its Docker container

This guide targets **alpha.8**, including completed file-open results and a
[missing-file debugging walkthrough](../examples/axum-container/README.md).
Use the matching alpha.8 runtime and replay CLI to inspect the file path,
process and error. Older captures without outcome fields remain unknown.
See [alpha validation](./alpha-validation.md) for publication status and evidence.

The `ebpf-tracker-runtime` Debian package installs `ebpf-tracker-agent` and its
Bookworm dependencies. The agent is the container entrypoint: it starts
bpftrace, launches your API as its existing non-root user, and saves normalized
JSONL separately from application logs. No Rust/Axum source changes, Docker
socket, nested Docker daemon, or viewer are needed inside the API image.

This alpha supports **trusted development and CI workloads on an isolated
Linux Docker host**, with Debian 12 Bookworm application images. The supplied
recipe uses a privileged container and the host PID namespace. These settings
give broad host access; dropping the API's privileges and filtering its events
do not make the container a security sandbox. Production, shared runners,
untrusted pull requests, rootless Docker, and ordinary private PID namespaces
are outside this alpha's contract. See [SECURITY.md](../SECURITY.md).

The host kernel `7.0.0-1017-azure` is rejected because an
[upstream regression](https://github.com/actions/runner-images/issues/15003)
silently drops syscall events outside one CPU. Changing the container image
does not fix its host kernel. Use a fixed Linux host. Native release gates use
GitHub Actions `ubuntu-22.04` for amd64 and `ubuntu-22.04-arm` for arm64, with
the same full capture assertions.

## Obtain the package

The alpha.8 release gates a runtime `.deb` for each native Linux architecture:

| Application image and Docker host | Runtime package suffix |
| --- | --- |
| Linux x86_64 / amd64 | `_amd64.deb` |
| Linux AArch64 / arm64, including a native Apple Silicon Docker VM | `_arm64.deb` |

Select the architecture of the **application image and native Docker host**,
not the machine running your editor. Emulated cross-architecture live tracing
is outside this release's validation. Each package must pass its own native
installed-package gate; a successful cross-build alone is insufficient.

To download the
[alpha.8 package](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.8),
run this from your application's Docker build context. Set `runtime_arch` to
`arm64` for a native ARM64 image/engine, or leave `amd64` for native x86_64:

```bash
(
  set -euo pipefail
  runtime_arch=amd64
  case "$runtime_arch" in
    amd64|arm64) ;;
    *) printf 'Unsupported runtime architecture: %s\n' "$runtime_arch" >&2; exit 1 ;;
  esac
  mkdir -p vendor
  cd vendor
  release=https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.8
  package="ebpf-tracker-runtime_0.2.0-alpha.8_${runtime_arch}.deb"
  curl --fail --location --output "$package" "$release/$package"
  curl --fail --location --output SHA256SUMS "$release/SHA256SUMS"
  checksum="$(awk -v name="$package" '$2 == name { print }' SHA256SUMS)"
  test -n "$checksum" || { printf 'Package missing from SHA256SUMS\n' >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s\n' "$checksum" | sha256sum --check -
  else
    printf '%s\n' "$checksum" | shasum -a 256 --check -
  fi
  cp "$package" ebpf-tracker-runtime.deb
)
```

This checks the selected package against the original release manifest without
rewriting it. The checksum tool fallback supports macOS download hosts.

To build from this checkout instead, use one of these native platforms. The
builder compiles inside Bookworm and exports a `.deb`; it installs nothing on
your host:

```bash
bash scripts/build-runtime-deb.sh --platform linux/amd64 --output-dir dist/runtime
# For a native arm64 Docker host, use --platform linux/arm64 instead.
(cd dist/runtime && shasum -a 256 -c SHA256SUMS.runtime)
```

Local builds use Debian-style names such as
`ebpf-tracker-runtime_0.2.0~alpha.8_arm64.deb`. Release downloads use
`ebpf-tracker-runtime_0.2.0-alpha.8_arm64.deb` because GitHub rewrites `~` in
asset names. The same rule applies to amd64. Both forms contain Debian package
version `0.2.0~alpha.8`; the agent prints `0.2.0-alpha.8`. Copy a verified
source build into the application context as `vendor/ebpf-tracker-runtime.deb`.

Pin and checksum the package in CI. The launcher is different from the host
`ebpf-tracker` CLI, which orchestrates Docker and provides replay.

## Add it to the application image

Keep your application's existing build stage and binary copy. Add this to its
final Bookworm stage, replacing its final `USER` / `ENTRYPOINT` / `CMD` as
appropriate:

```dockerfile
USER root
COPY vendor/ebpf-tracker-runtime.deb /tmp/tracker.deb
RUN apt-get update \
 && apt-get install -y --no-install-recommends /tmp/tracker.deb \
 && rm /tmp/tracker.deb \
 && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["ebpf-tracker-agent", "--app-user", "roots", \
            "--output", "/traces/events.jsonl", "--"]
CMD ["roots-api"]
```

Replace `roots` and `roots-api` with the existing application user and command.
Create that user as before; the agent does not create accounts. Its UID must
be nonzero. The collector runs as root, while the application has its UID/GID,
groups, capabilities, and `no_new_privs` set by the launcher. The application
keeps its working directory, arguments, ordinary environment, and stdout/stderr;
internal `EBPF_TRACKER_` control variables are removed.

The application runs with the identity it would have if the container
started as its user:

- **Groups.** It gets the groups of its account: the primary group and every
  group in `/etc/group` that lists the user. It also keeps the groups that
  were added to the container from outside, which are Docker's `group_add`
  and Kubernetes `supplementalGroups` and `fsGroup`. The agent holds those
  itself, because the container starts as root, and passes on every group
  that root's own entry in `/etc/group` does not explain. Root's own groups
  stay with the agent, so a group that root also belongs to in the image,
  group 0 included, is not passed on from outside: add the application user
  to it in the image instead.
- **`HOME`.** Docker sets `HOME` for the user it starts, which is now root.
  The agent replaces a `HOME` that is missing or is root's home directory
  with the application user's home directory from `/etc/passwd`. Any other
  value was set by you and stays.
- **`USER` and `LOGNAME`.** Docker does not set them. Where they are set and
  name root, the agent changes them to the application user's name.
- **Standard input, output and error.** Docker creates them outside the
  container, as root, and hands them to the user it starts the container as.
  That user is now root, so the agent hands them on to the application user
  where they are a pipe or a terminal that belongs to root. The application
  can then open `/dev/stdout`, `/dev/stderr` or `/proc/self/fd/2` again by
  name, which is how the nginx and PHP-FPM images are told to log, and
  `/dev/tty` on a terminal. A file that you sent the agent's output to keeps
  its owner. When the agent ends, it gives the streams back to root.
- **The terminal.** With a terminal (`docker run --tty`, or `tty: true` in
  Compose) the application is the job in front of it, as it would be without
  the agent. It can read what is typed and change the terminal's settings,
  and what is typed as a signal goes to it. The signals are described below.
- **Resource limits.** It runs with the limits its container was given,
  Docker's `ulimits` among them. bpftrace 0.17 to 0.21, Bookworm's release
  included, lift their own limit on locked memory before they start the
  application, so the agent puts back the limits it was started with.

Four things stay different from a container that starts as the application
user, and a capture shows the application under them:

- The application is not process 1 of the container. A signal that it has no
  handler for has its default action, where process 1 would ignore it.
  `docker run --init` changes the same thing.
- With `pid: host` it sees the host's processes and their IDs.
- It cannot gain privileges. `no_new_privs` is set and its capability
  bounding set is empty, so a setuid program such as `sudo` or `su`, and a
  program with file capabilities, run without them.
- Docker's default seccomp and AppArmor profiles do not apply in a
  privileged container, so a system call that they would refuse the
  application is not refused.

The image's default user is now root. Consequently Docker healthchecks and
`docker exec` commands also default to root; use `docker exec --user roots ...`
and an explicit user-switching healthcheck if those commands require the
original non-root identity. This change is visible and intentional in the
development image. Keep the normal application image for other deployments.

If the image already has an entrypoint that performs setup, include that
program after the agent's `--` and verify its user and signal behavior. Do not
silently discard required migrations or initialization.

## Add the tracing override

For a Compose service named `api`, save this as `compose.tracing.yaml`:

```yaml
services:
  api:
    privileged: true
    pid: host
    stop_grace_period: 20s
    volumes:
      - ./traces:/traces
```

A stop is over within the agent's `--shutdown-timeout` (10 seconds by default)
plus seven seconds: the application gets the timeout, and the collector then
delivers the events it still holds. Raise `stop_grace_period` together with
the timeout. When the grace period runs out first, Docker kills the agent and
the capture ends without its closing totals.

Use your actual service name (`roots-dev-api` in the inspected Roots setup).
Keep its existing network, ports, environment, healthcheck, and database
dependencies in the main Compose file. The agent's tracefs setup and host-PID
scoping require the documented privileges; a restricted container must fail
clearly rather than silently starting an untraced application.

Check the merged configuration with `docker compose -f compose.yaml -f
compose.tracing.yaml config`. An existing service-level `user:` or `entrypoint:`
overrides the Dockerfile: update it to the root supervisor and agent entrypoint
for this tracing configuration. Do not leave an override that bypasses the
agent or runs the collector as the application user.

```bash
mkdir -p traces
docker compose -f compose.yaml -f compose.tracing.yaml \
  up --build --detach --wait

# Exercise the API using HTTP tests that point to this container.

docker compose -f compose.yaml -f compose.tracing.yaml stop api
```

Recording follows the application process lifetime. Stopping this traced
container stops the application, forwards its shutdown signal, allows bounded
draining, and flushes the trace. This is not attachment to an already-running
container. Adding the agent requires rebuilding and recreating the service.

Only `SIGTERM` and `SIGINT` start a stop. Every other signal that can be
caught goes to the application's main process, as it would without the agent,
and the agent keeps running. That covers `SIGHUP`, `SIGQUIT`, `SIGUSR1`,
`SIGUSR2`, `SIGWINCH`, `SIGTSTP`, `SIGCONT`, the timer signals, `SIGIO`,
`SIGURG`, `SIGPWR` and the real-time signals. So `docker kill --signal HUP`
still reloads the application. If the image sets a `STOPSIGNAL` other than
`SIGTERM` or `SIGINT`, the application receives it and the capture is
complete when the application then exits by itself within the grace period.

The agent passes on what has arrived about every 20 ms: each signal once,
however often it came in that time, and the lowest number first, which is the
order the kernel gives signals that wait together. A pause (`SIGTSTP`) and a
continue (`SIGCONT`) take each other back while they wait, as they do in the
kernel, so the one sent last decides. The application sees the agent as the
sender, and a value sent along with a real-time signal is not carried over. A
signal that was already ignored when the agent started, as `SIGHUP` is under
`nohup`, is ignored by the application too, unless the application handles it.

The signals that the kernel raises about the process that caused them stay
with the agent, because there they are about the agent: the fault signals,
`SIGABRT`, `SIGPIPE`, `SIGXCPU`, `SIGXFSZ`, `SIGTTIN`, `SIGTTOU` and
`SIGCHLD`.

On a terminal, what is typed as a signal goes to the application's process
group and not to the agent, as it would without the agent. Ctrl-C is then
the application's to handle: an application that ends on it ends the run,
and the agent returns its status with a complete capture. Ctrl-Z pauses
every process of that group. The agent keeps running and does not pause
with them, so a shell that started it by hand does not get its prompt back.
A continue sent to the agent, `docker kill --signal CONT`, lets all of them
go on. When the application has ended, the agent takes the terminal back.

With `--output`, the agent refuses to replace an existing file, so a second
start with the same path fails before the application runs. For a service
that may restart, pass a directory instead:

```dockerfile
ENTRYPOINT ["ebpf-tracker-agent", "--app-user", "roots", \
            "--output-dir", "/traces", "--"]
```

Each run then writes a new file there, named
`events-<UTC start time>-<agent PID>.jsonl`, for example
`events-20261209T222801Z-4321.jsonl`, and prints the name to the container's
stderr. The directory must exist. Traces contain file paths and process
metadata; choose artifact access and retention accordingly.

## CI integration

Run on a disposable Linux runner whose Docker engine permits the tracing
configuration. Use synthetic application data and the project's existing
isolated test-stack setup. Apply the tracing override consistently to startup,
stop, and cleanup commands. Preserve the test command's exit status.

After the existing build/start and HTTP-test steps, add the equivalent of:

```yaml
- name: Stop API and flush its capture
  if: always()
  run: docker compose -f compose.yaml -f compose.tracing.yaml stop -t 20 api

- name: Save API trace
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: api-traces
    path: traces/
    if-no-files-found: error
    retention-days: 7
```

Use the project's own scoped cleanup afterward. Do not add global Docker
cleanup or database-volume removal as part of installing the tracker.

Tests must send requests to the traced API. A test harness that launches its
own server does not test this container. Roots' existing Compose HTTP smoke
uses `roots-cli api smoke`; its separate testkit starts another API process.
Roots supplied the reference configuration. Its separately authorized
[source-built ARM64 pilot](./roots-pilot-2026-11-25.md) exercised a read-only
health request; the release gates use only the standalone synthetic fixture.

## Try the isolated Axum example

The repository includes a separate Axum/PostgreSQL fixture with synthetic
data. Its smoke test installs the actual package, reproduces four expected
HTTP 500 responses from `/missing-file`, and checks the corresponding captured
`ENOENT` results plus successful file-open controls. To use the verified package
from the download recipe above:

```bash
bash scripts/in-container-smoke.sh --package vendor/ebpf-tracker-runtime.deb
```

For a locally built package instead:

```bash
bash scripts/in-container-smoke.sh \
  --package dist/runtime/ebpf-tracker-runtime_0.2.0~alpha.8_amd64.deb
```

Use the `_arm64.deb` package for a native arm64 Docker engine. The fixture does
not access Roots, its services, or its data. See the
[example walkthrough](../examples/axum-container/README.md) for response files,
replay instructions and the distinction between HTTP and syscall evidence.

## Inspect a capture

Install or build the separate host CLI and replay the saved JSONL:

```bash
cargo install --path . --locked
ebpf-tracker replay traces/events.jsonl
```

Replay needs Node.js on the viewing machine, but does not need Docker or the
application to be running. The runtime package itself needs neither Node nor
Cargo inside the application image.

Prebuilt host CLI archives target Linux x86_64, Intel macOS and Apple Silicon
macOS. There is none for Linux ARM64, and the ARM64 runtime package does not
supply one: use the source installation above on such a viewer host.

The four event kinds report process execution, file opens, writes, and connection
attempts for the launched process tree. Since alpha.4, in-container file-open records
include return values and errno; alpha.3 and generic command captures leave these
outcomes unknown. A successful open does not prove a successful read or write.
From alpha.6 the agent also records what each write or socket send returned
and the address each connect was given. The alpha.5 and earlier packages and
generic command captures record the size a `write` asked for and the descriptor of a
connect, nothing more.
The probes do not capture HTTP bodies,
database contents, SQL statements, reads, route names, request IDs, latency,
or request-to-syscall causality.

## Check that a capture is complete

This section and the next describe the agent from alpha.6 on. The alpha.5
package is older and has
[known capture defects](#known-defects-in-the-published-alpha5-package). Use
the alpha.8 package, or build one from this checkout, as shown under
[Obtain the package](#obtain-the-package), to get the behaviour described here.

The agent ends every capture with eight `aggregate` records, always in this
order:

| `metric` | What it counts |
| --- | --- |
| `execve`, `openat`, `writes`, `connects` | Events of each kind that the probes counted in the kernel. |
| `lost_events` | Counted events that have no record in the file. |
| `untracked_tasks` | Child processes and threads that were not traced because the task table was full. |
| `unparsed_lines` | Collector output that the agent could not use. |
| `truncated_paths` | File paths that reached the collector's length limit. |

```bash
tail -n 8 traces/events.jsonl
```

The capture holds every event that the probes saw when the block is there and
`lost_events`, `untracked_tasks` and `unparsed_lines` are all `0`. Otherwise:

- **`lost_events` above zero.** The kernel keeps its counts beside the events,
  so they include events that never reached the file. The difference is
  reported whatever caused it: a burst that filled the output buffer, a stop
  that cut the final delivery short, or a line the agent could not use.
- **`untracked_tasks` above zero.** Those children and everything they started
  ran untraced. Their activity is not in the other totals either.
- **No closing block.** The collector or the agent was killed before it could
  report, for example by `docker kill`, by an expired stop grace period or by
  the kernel's out-of-memory killer. Or the agent could not write a record and
  [stopped the run](#when-tracing-breaks-while-the-application-runs). Treat
  the capture as incomplete.

In the first two cases the agent also prints one line that starts with
`ebpf-tracker-agent: capture is incomplete` to the container's stderr. Its
exit status stays the application's. The totals cover the syscalls that the
probes hook, so they say nothing about activity outside
[what a capture records](#what-a-capture-leaves-out).

What the agent prints on stderr is for whoever reads the log. A line that
cannot be written, because the program that collected the log has gone, is
dropped: the run goes on, and the capture and the exit status stay as they
are.

To keep loss rare, the agent gives bpftrace a 16 MiB output buffer and room
for 32,768 live tasks. bpftrace's own defaults are 64 pages per CPU and 4,096
tasks. Bookworm's bpftrace 0.17 has one buffer per CPU, so the 16 MiB are
divided between the online CPUs. bpftrace 0.19 and later use one shared
buffer on Linux 5.8 and later. The buffer and the three task tables took about
24 MiB of kernel memory in testing.

A burst that outruns the buffer is still lost, and counted. The acceptance
test for this lets one process make 300,000 one-byte writes in a row. With
bpftrace 0.20 and its shared buffer, none was lost. On Bookworm's bpftrace
0.17 with four CPUs, which leaves each CPU 4 MiB, runs on amd64 and arm64
lost anywhere from none to nearly half of those writes. Each time, the
closing totals accounted for every write that was missing.

To choose the sizes yourself, set `BPFTRACE_PERF_RB_PAGES` (pages per buffer,
a power of two) or the task limit in the container's environment. The limit
is `BPFTRACE_MAP_KEYS_MAX` for bpftrace before 0.20, which includes Bookworm,
and `BPFTRACE_MAX_MAP_KEYS` from 0.20. The agent leaves a value that you set
alone, and removes the ones it chose itself from the application's
environment.

After the application exits, the collector delivers what it still holds. It
has 30 seconds for that after an ordinary exit. After a stop request it is
cut off four seconds past the shutdown timeout, and the remainder is reported
in `lost_events`.

## When tracing breaks while the application runs

The agent does not let the application run on without its trace. When the
collector ends while the application is still running, or a record cannot be
written, the agent stops the application as it does on a stop request: the
application gets `SIGTERM`, and `SIGKILL` once the shutdown timeout has
passed. The agent then prints the reason and exits with status 125, not with
the application's status.

A full trace volume is the likely cause. Nothing rotates or limits the
capture file, and a record takes about 150 bytes, more with long paths. An
application that makes 1,000 traced calls a second writes about 13 GB a day.
A capture that ends this way stops after its last complete record and has no
closing block.

That fits what this alpha is for, a bounded development or CI run whose
capture has to be trusted. It is one more reason not to put the agent in
front of a service that has to stay up.

## What a capture leaves out

- **Syscalls.** The probes hook `execve`, the calls that open a file by path
  (`open`, `openat`, `openat2` and `creat`, all recorded as `open_at`), the
  calls that hand bytes to a descriptor (`write`, `pwrite64`, `writev`,
  `pwritev`, `pwritev2`, `sendto` and `sendmsg`, all recorded as `write`) and
  `connect`. Reads are not traced. Neither are `sendmmsg`, `sendfile`,
  `splice` and `copy_file_range`, so bytes that leave through one of them
  have no `write` record. Operations submitted through `io_uring`, and 32-bit
  compatibility syscalls, never reach these probes. Neither does a call that
  a seccomp filter of the application refuses: the kernel turns it away
  before a probe sees it, so it has no record.
- **Writes.** A `write` record describes one completed call. `fd` is the
  descriptor, `return_value` is what the call returned, and `bytes` is the
  number of bytes the kernel took: `0` for a failed call, and less than the
  program offered when the kernel took only part. The size that was offered
  is not recorded, nor is which of the seven calls it was, nor the
  destination of a `sendto` or `sendmsg` on a socket that is not connected.
  Records share a connection when they share `pid` and `fd`. The capture does
  not say when a descriptor was closed, reused, duplicated or inherited.
- **Connects.** A `connect` record describes one completed call. `address` is
  the address the program passed: `127.0.0.1:5432`, `[2001:db8::1]:443`,
  `unix:/run/app.sock`, or `unix:@name` for a name in the abstract namespace,
  where each zero byte shows as `@`. An IPv6 scope is shown as its number, as
  in `[fe80::1%2]:443`. Any other family is recorded as `family:<number>`,
  and so is an IPv4 or IPv6 address that the length the program passed does
  not cover. A host name is resolved before `connect` is called, so the
  record holds the address and never the name. A connect that does not wait
  returns `-115` (`EINPROGRESS`), and the capture has no record of that
  connection being made or refused later. Connections that a server accepts
  are not recorded.
- **Paths and addresses in memory.** The path of an open or of a failed exec
  and the address of a connect are read from the program's memory when the
  call returns. A program that changes that memory from another thread while
  the call runs is recorded with the changed bytes, which need not be the
  ones the kernel used.
- **Interrupted calls.** A record holds the result the kernel reported when
  the call returned. For a call that a signal interrupted before it did
  anything, that is an internal result between `-512` and `-516`. The program
  sees `EINTR` in its place, or nothing at all when the kernel runs the call
  again. A call that is run again has a second record with its final result.
- **Exec.** An `execve` record describes one completed call. After a
  successful exec, `comm` is the new program's name, `file` is the path that
  was executed and `return_value` is `0`. A failed exec keeps the caller's
  name and carries the negative result and its errno, so a `PATH` search shows
  as failed attempts followed by one success. Arguments and environment are
  not recorded. A program started with `execveat` is recorded when it
  succeeds, with a `/dev/fd/N` path if it was named by descriptor. A failed
  `execveat` leaves no record.
- **Long paths.** Bookworm's bpftrace keeps the first 63 bytes of a path.
  Such a path is counted in `truncated_paths`. A path of exactly 63 bytes is
  counted too, because it cannot be told from one that was cut. bpftrace 0.18
  to 0.23 append `..` to a path they cut. To keep more of a path, set the
  collector's string length in the container's environment:
  `BPFTRACE_STRLEN` for bpftrace before 0.20, which includes Bookworm, and
  `BPFTRACE_MAX_STRLEN` from 0.20. Bookworm's bpftrace 0.17 and bpftrace 0.20
  accept `200` at most, which keeps paths of up to 199 bytes. Every path
  then takes that much room in the output buffer, whatever its own length,
  so the buffer holds about half as many file opens at a time. Paths are
  recorded as the application passed them: a relative path is not resolved.
- **Names that are not UTF-8.** Each byte that cannot be decoded becomes
  U+FFFD in the record. That includes a longer UTF-8 path cut inside a
  character. Process names hold 15 bytes at most, which is the kernel's
  limit, and lose trailing spaces.
- **Time and order.** `timestamp_unix_ms` is the time at which the agent read
  the event, not the time of the syscall. It runs late under load. With one
  buffer per CPU, records from different CPUs can be written out of order.

## Other bpftrace releases

The package installs Bookworm's bpftrace 0.17, and the Docker acceptance tests
run that release. The capture cases of `scripts/test-agent-capture.sh` and
the Axum and PostgreSQL fixture were also run without Docker on Linux 6.18
x86_64 with bpftrace 0.17.0, 0.20.2, 0.23.5 and 0.25.0, the last three as
Ubuntu 24.04, 25.10 and 26.04 package them. Everything passes on all four.
bpftrace 0.18, 0.19, 0.21, 0.22 and 0.24 were not run.

Before it starts the application, the agent checks that the collector reads
the path of a started program correctly. bpftrace starts the agent's own
helper, whose path the agent knows, and the application is released only when
the collector shows that same path. Otherwise the agent exits with status 125
and the application is not started.

What differs on the newer releases:

- **Program paths on bpftrace 0.23.** That release computes the address of a
  started program's path wrongly, so the path comes back empty. bpftrace
  0.24.0 fixed it. On 0.23 the probe therefore tries the corrected address on
  the agent's own helper, and reads every program's path from there only if
  that showed the helper's path. The agent works the corrected address out
  from the event layout that the kernel publishes. A 0.23 build that already
  carries the fix keeps the plain address. That case was run with bpftrace
  0.20.2 reporting itself as 0.23, not with such a build.
- **Long paths.** From bpftrace 0.23 the default limit is 1,024 bytes, so a
  path of up to 1,023 bytes is recorded whole. Every path then takes 1,024
  bytes of the output buffer. Of 200,000 file opens that one process made in
  a row, the 16 MiB buffer kept about 165,000 with bpftrace 0.20 and its
  64-byte limit, about 45,000 with 0.23 and about 32,000 with 0.25. The rest
  was counted in `lost_events`. bpftrace 0.23 with `BPFTRACE_MAX_STRLEN=200`
  kept about 95,000.
- **String limits on bpftrace 0.25.0.** The probe loads there only with a
  limit of 1,024 bytes or more. With a smaller `BPFTRACE_MAX_STRLEN` the
  collector stops at start-up and the agent exits with status 125.
- **Cut paths from bpftrace 0.24.** bpftrace 0.25 cuts a path without
  appending `..`. From 0.24 on, the agent counts every path that reaches the
  limit in `truncated_paths`, marked or not.
- **A full task table.** bpftrace 0.23 and later report each refused insert
  themselves. `untracked_tasks` already counts those tasks, so the agent does
  not count the reports in `unparsed_lines`. A report beyond that number is
  counted there.

## Known defects in the published alpha.5 package

The alpha.5 runtime package was built before the fixes above, which alpha.6
ships. A capture taken with it has these defects, and nothing in the file says
so:

- Only `openat` is traced. Opens made with `open`, `openat2` or `creat` are
  missing. A static musl binary on x86_64 opens files with `open`.
- Events lost in a burst are not reported. bpftrace prints `Lost N events` to
  the container log and the capture has no marker. The buffers and the task
  table have bpftrace's default sizes.
- A file or process name that is not valid UTF-8 stops the collector, and the
  agent then stops the application with exit status 125. A valid UTF-8 path
  that is cut inside a character at 63 bytes does the same, so one HTTP
  request for a long accented name can stop a traced server.
- A program started with `exec` from a thread other than the main thread is
  not traced. Launchers written in Go usually start their command that way.
- An `execve` record names the calling program, without a path or a result.
- A write that asks for 2 GiB or more is recorded with a wrong size or without
  one, because the probe printed only the low 32 bits of the size.
- A `write` record holds the size the program asked for, whatever the call
  returned, and no descriptor. Only `write` itself is traced: bytes sent with
  `writev`, `pwrite64`, `sendto` or `sendmsg` have no record. The database
  client of the Axum fixture sends that way. A `connect` record holds the
  descriptor, without the address or the result.
- The first open in a newly forked child can be recorded with an empty path.
  Background jobs of a shell are a common case.
- A newline in a path ends its record early. The rest of the path is read as
  a line of its own and can add a forged record. A process name is cut at its
  first space, and a process whose name contains a field such as `errno=5`
  loses its events.
- Once 4,096 tasks are alive, further children are not traced.
- When the trace volume fills up, the capture can end in half a record, and
  `ebpf-tracker-otel` refuses a file with a line that it cannot read.
- The application loses its supplementary groups, including those from
  Docker's `group_add`, and sees root's `HOME`. A file it normally reads
  through a group fails with `EACCES`, and the capture records that failure
  as the application's own.
- The application cannot open its standard output or error again by name.
  They still belong to root, so `/dev/stdout`, `/dev/stderr` and
  `/proc/self/fd/2` are refused with `EACCES`. nginx with its logs linked to
  those names, as in its images, does not start.
- On a terminal the application is not the job in front of it. The kernel
  stops it at its first read of the terminal, or when it changes the
  terminal's settings, and it stays stopped. What is typed as a signal goes
  to the agent.
- The application inherits bpftrace's limit on locked memory, which Bookworm's
  bpftrace lifts altogether. It can then lock memory that its container's
  `ulimits` would refuse.
- Only `SIGTERM` and `SIGINT` are handled. No other signal reaches the
  application. One whose default action is to terminate, such as `SIGHUP` or
  `SIGUSR1`, ends the agent at once: the capture stops without its closing
  totals, and the application gets no orderly shutdown.

The alpha.5 agent also ends with status 101, without starting the
application, when the program that read its stderr has gone.
