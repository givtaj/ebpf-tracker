# ebpf-tracker

[Website](https://ebpf-tracker.givtaj.workers.dev/) · [Case study](https://givtaj.github.io/projects/ebpf-tracker/)

Find out which file a containerized Rust API tried to open and what Linux returned.
The Axum-on-Docker alpha records selected system calls from one API process tree
during a development or CI session. Save the trace as JSON Lines and inspect it
locally after the container stops. [Download alpha.6](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.6)

## Try a missing-file investigation

With the alpha.6 host CLI on your PATH and Node.js installed, run this from
any directory. The binary includes the viewer and a synthetic trace, so you
can explore the example offline without a checkout, Docker or tracing privileges.
[Install the host CLI](https://github.com/givtaj/ebpf-tracker/blob/v0.2.0-alpha.6/docs/cli.md#install)

```sh
ebpf-tracker replay --example
```

If you just extracted the archive, use `./ebpf-tracker replay --example`
inside the extracted directory.

Open the loopback URL printed in your terminal and select **Inspect failed
file opens**. Find `axum-worker` and `/data/fixture-missing-input.txt`. Linux returned
`-2` (`ENOENT`, no such file or directory). Under **Recent Events**, compare
`/data/file-open-control.txt`, which opened successfully. Press Ctrl-C in the
terminal to close the viewer. [Inspect the two open records](./crates/ebpf-tracker-viewer/demo-library/axum-missing-file.jsonl)

![Failed File Opens shows one successful open and one failure. The axum-worker failure row gives the missing path, ENOENT and return value -2.](./docs/images/failed-file-opens.png)

### Try the redesigned viewer from source

The checkout adds a whole-session timeline, interactive session map, capture
health and an event inspector. This trace reader replaces the matrix
dashboard, whose animation, counter tiles, process bars, journey map, branding
card and fast-forward controls are gone. The published alpha.6 binary shown
above has the earlier interface.
Use Node.js to try the same example from this checkout.

```sh
node crates/ebpf-tracker-viewer/assets/live-trace-matrix.js \
  --replay crates/ebpf-tracker-viewer/demo-library/axum-missing-file.jsonl
```

Choose **Inspect failed file opens** and **Compare with control** to see
both kernel results. Choose **Session map** and select a file or connection
to inspect its calls. To compare two saved captures, replay the first file
and select **Compare** to open the second in your browser.
[Explore the controls and export a standalone HTML report](./crates/ebpf-tracker-viewer/README.md#read-a-capture).

![The source viewer shows the two Axum opens, their capture times and the missing path.](./docs/images/trace-reader.png)

## Choose a workflow

| What do you want to do? | What you need | Start here |
| --- | --- | --- |
| Inspect a saved capture | Host CLI and Node.js. Alpha.6 has CLI archives for Linux x86_64 and Intel macOS. On Apple Silicon you can use the Node.js command above or build the CLI from source. | [Replay controls](./docs/cli.md#dashboard-demo-and-replay) |
| Compare two saved sessions from a disposable API | An isolated native Linux x86_64 host with privileged Docker and host PID access for collection. Python 3 and Node.js for offline inspection. | [Record and replay the catalog example](./examples/axum-catalog/README.md) |
| Reproduce the failed open with a real collector | An isolated, trusted Docker host with Linux kernel tracing, privileged containers and host PID access. The fixture runs its own Axum API and PostgreSQL. | [Run the Axum example](./examples/axum-container/README.md) |
| Trace your own Axum API | Debian 12 Bookworm app image, existing non-root app user and the same isolated Docker setup. Choose the runtime package for native Linux amd64 or arm64. | [Install the agent and collect a trace](./docs/in-container.md) |
| Trace a trusted Rust or Node command | The host CLI wraps the command in its own privileged Docker runtime and mounts the project read-write. | [Command tracing and configuration](./docs/cli.md#run-mode) |

## What a trace can tell you

The in-container agent starts the API as its existing non-root user and records
`execve`, `openat`, `write` and `connect` activity until the API exits. Stopping
the traced container stops the API and flushes the capture. From alpha.4 onward, a
completed open includes the kernel return value and errno. Earlier captures
and command-mode open attempts have **unknown** outcomes. A successful open
establishes that a file descriptor was obtained. Request identity, file contents
and HTTP latency are outside the capture. From alpha.6, a `connect` record also
holds the address the program connected to, and every capture closes with
totals that say how many events it is missing.
[Event format](./crates/ebpf-tracker-events/README.md)

The tagged alpha.4 amd64 and arm64 release tests each recorded four missing-file
failures and five successful control opens during the synthetic Axum test.
A separate ARM64 Roots pilot exercised a health request and shutdown.
[Release test results](./docs/alpha-validation.md) · [Roots pilot](./docs/roots-pilot-2026-11-28.md)

## Read This Before Running It

The host CLI's managed runtime starts a **privileged** container, joins
the Docker host's **PID namespace**, and mounts the selected project
**read-write** at `/workspace`. Consequently:

- code in the wrapped command can modify the mounted project;
- the tracing container has broad access to the Docker host or Docker Desktop
  VM; and
- trace output can include activity outside the intended workload when the
  selected probe or transport observes it.

**Do not use `ebpf-tracker` to run untrusted repositories, dependencies,
commands, or test fixtures.** Use it only on a trusted development machine or,
preferably, a disposable Linux VM/droplet with no sensitive neighboring
workloads. Do not deploy the run-mode container on a shared or production
host. Built-in/config-generated probes are workload-filtered, but any other
custom bpftrace `--probe` fails closed unless the operator supplies
`--allow-host-wide-probe`. That flag acknowledges potential host-wide
observation; it does not add containment. See [SECURITY.md](./SECURITY.md) for
the full trust and data boundary.

## Other tools

The host CLI also offers a [read-only host snapshot](./docs/host-monitoring.md).
Experimental attach commands have different behavior by backend. For Docker,
`attach docker` prints a plan. The Axum workflow above uses an installed
agent as its container entrypoint. [Attach support by backend](./docs/cli.md#attach-mode-experimental)

## Workspace Map

- **`ebpf-tracker-agent`**: native Linux in-container supervisor, privilege
  dropping, scoped bpftrace capture, and JSONL output; packaged as a Bookworm `.deb`.
- **Root CLI (`ebpf-tracker`)**: runtime orchestration, terminal `monitor`,
  config loading, demos, dashboard launch, and experimental attach.
- **[`ebpf-tracker-events`](./crates/ebpf-tracker-events/README.md)**: shared
  parser, JSONL schema, and session aggregation.
- **[`ebpf-tracker-dataset`](./crates/ebpf-tracker-dataset/README.md)**:
  per-run dataset bundles and optional analysis.
- **[`ebpf-tracker-otel`](./crates/ebpf-tracker-otel/README.md)**: OTLP exporter
  and local Jaeger helpers.
- **[`ebpf-tracker-perf`](./crates/ebpf-tracker-perf/README.md)**: `perf trace`
  normalization for the alternate collector path.
- **[`ebpf-tracker-viewer`](./crates/ebpf-tracker-viewer/README.md)**: browser
  dashboard and replay viewer.

See [Architecture](./architecture.md) for the data flow and trust boundaries.

## Further reading

- [Scope and platform requirements](./docs/alpha-scope.md)
- [Host CLI reference](./docs/cli.md) and [runnable examples](./examples/README.md)
- [External Rust project walkthrough](./docs/trace-payment-engine.md)
- [Customer workflow checks](./docs/customer-ux-e2e.md)
- [Contributing](./CONTRIBUTING.md) · [Security](./SECURITY.md) · [Release process](./RELEASE.md)
