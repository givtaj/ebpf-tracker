# Debug a missing file in an Axum Docker API

To see how a missing file appears in replay before running Docker, open the
[two-event synthetic example](../../README.md#try-a-missing-file-investigation).
The walkthrough below collects a new trace from the running API.

The alpha.7 example deliberately returns HTTP 500 from
`GET /missing-file` after trying to read `/data/fixture-missing-input.txt`.
Its saved trace shows the API process, the file path, and the completed
`open_at` result: `return_value: -2`, `errno: 2` (`ENOENT`). A successful read
of `/data/file-open-control.txt` provides a control with `return_value >= 0`
and `errno: 0`. The route only reads these synthetic files; it never queries
or changes a database.

This standalone Axum 0.8 application also verifies an installed
`ebpf-tracker-runtime` Debian package. PostgreSQL runs as a separate Compose
service with disposable synthetic credentials/data. The application runs as
`roots` (UID/GID 10001); the agent starts as root and drops the application's
groups, capabilities and ability to gain new privileges before executing it.

The current tracing recipe uses `privileged: true` and `pid: host`. Run it only
on an isolated, trusted Linux development host or Docker VM. It is not a
least-privilege production deployment recipe.

From the repository root, build the package for the Docker host architecture,
then run the test (use `linux/arm64` and `_arm64.deb` on an ARM64 Docker host):

```bash
bash scripts/build-runtime-deb.sh --platform linux/amd64 --output-dir dist/runtime
bash scripts/in-container-smoke.sh \
  --package dist/runtime/ebpf-tracker-runtime_0.2.0~alpha.7_amd64.deb \
  --output-dir target/axum-missing-file-alpha7

# Replay the completed capture after the test has stopped its containers.
# Node.js is needed on the replay host; Docker is not needed for replay.
cargo run --locked -- replay target/axum-missing-file-alpha7/events.jsonl
```

This builds alpha.7 from the checkout. To exercise the released bytes instead,
follow the [alpha.7 download and checksum recipe](../../docs/in-container.md#obtain-the-package)
and pass `--package vendor/ebpf-tracker-runtime.deb` to the smoke command.
For native ARM64 source builds, change both the build platform and package
suffix as described above. In replay, select **Inspect failed file opens**
for `/data/fixture-missing-input.txt`; the error is observed by the collector,
independently of the HTTP response. Older captures without outcome fields
have an unknown result and must not be read as successful opens.

The smoke sends four concurrent missing-file requests alongside the existing
`/exercise` request. It deliberately accepts the four expected HTTP 500
responses; transport failures, another status, or another error fail the test.
Each response is saved as `missing-file-N.json` with its HTTP status in
`missing-file-N.status`. `summary.json` records the failed-open evidence and
the successful controls. An example response is:

```json
{"error":"fixture_missing_file","path":"/data/fixture-missing-input.txt","errno":2,"control_read":true}
```

The capture covers the complete API process lifetime, including startup and
shutdown. It does not associate individual syscalls with individual HTTP
requests. A failed file open alone does not prove it caused an HTTP failure;
this fixture's known handler and independently checked response establish
the controlled reproduction.

The output directory must be new. The test retains HTTP responses, process
credentials, JSONL, original application logs and a summary. Its cleanup removes
only the containers and disposable volumes created for its unique Compose
project; it does not prune Docker resources.

Acceptance requires the primary application's exec and a known startup file
write before Tokio creates worker threads. It covers `/health`, `/identity`,
`/missing-file` (failed and successful file opens during concurrent requests), and
`/exercise` (a real PostgreSQL connection/query, a file write, a descendant
process and stdout/stderr markers), followed by graceful SIGTERM. It also checks
exit 23 together with the primary shell's exec/open/write trace, a missing
command, denied tracing permissions, a nonroot agent invocation, and refusal to overwrite an
existing capture or start its workload. An unrelated container
generates concurrent activity; Linux hosts additionally run a host noise
process. Neither may appear in the workload trace.

The fixture also checks that the agent leaves the application its identity.
The image puts the application's account in a second group and makes one file
readable only through it, and Compose adds a third group from outside. The
API must report all three groups and its own `HOME`, and must read that file;
the capture must show that open as a success. It must also open `/dev/stderr`
again by name, which Docker created as root, and run with the limit on locked
memory that Compose sets, which bpftrace lifts for itself.

Additional real-collector checks send SIGINT to an application with a handler,
verify a TERM-ignoring application is killed after its configured deadline, and
kill only the test agent's own collector to require capture failure and workload
shutdown. Another sends SIGHUP and SIGUSR1 through the agent: the application
must receive each one and the agent must keep running until SIGTERM. Captures
and logs are retained for each case, and the test checks that the application
process no longer exists. Two runs with `--output-dir` in one directory must
each leave a complete capture under its own name.

`scripts/test-agent-capture.sh` then traces eight small workloads that a
tracer or a launcher can get wrong, with the same image. It checks every
record and the closing totals of each capture:

- `names` uses each syscall of the open family, a missing program, a `PATH`
  search and a shell background job. It opens paths and sets process names
  that contain a newline, spaces, `key=value` text and bytes that are not
  UTF-8.
- `threads` lets eight threads alternate opens that succeed and fail, then
  replaces the process from a thread that is not its main thread. The image
  carries a small `thread-cases` helper for this.
- `sockets` sends bytes with `write`, `pwrite64`, `writev`, `sendto` and
  `sendmsg` and lets one write fail. It connects to IPv4, IPv6, Unix path,
  abstract Unix and netlink addresses, among them a refused port, a connect
  that is still in progress, a 100-byte path, a name that holds a zero byte
  and eight names that end at the last byte of a memory page.
- `burst` makes 300,000 one-byte writes in a row. `burst-small-buffer` repeats
  that with output buffers of eight pages while the agent is stopped, so that
  nothing reads the events and most of them are certain to be lost. It
  requires the loss to be reported.
- `tasks` starts more children than a deliberately small task table holds and
  requires the untracked ones to be counted.
- `stderr-gone` does the same with an agent whose error output nobody reads,
  so that no line the agent prints can be written. It requires the
  application's exit status and a complete capture all the same.
- `terminal` starts the agent on a terminal, as `docker run --interactive
  --tty` does, and `scripts/run-agent-on-terminal.py` types there. The
  application must be the job in front of that terminal, read a typed line,
  and open its output and the terminal again by name. Ctrl-Z must then pause
  its shell and the reader that shell waits for, and a continue sent to the
  agent must let both go on.

`capture/summary.json` records what each case measured, and
`capture/host.json` the bpftrace release, CPU count and kernel it ran on. To
run the same cases against a locally built agent without Docker, as root on a
Linux host:

```bash
cargo build --release -p ebpf-tracker-agent
sudo bash scripts/test-agent-capture.sh \
  --agent target/release/ebpf-tracker-agent --output-dir target/agent-capture
```

The fixture uses its own Cargo workspace and committed lockfile. It does not
depend on Roots source, data, or running services.
