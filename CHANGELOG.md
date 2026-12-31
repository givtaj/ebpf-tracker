# Changelog

This file tracks notable repo changes in progress on this branch.

## Unreleased

### Changed

- The catalog example uses the runtime package of alpha.8.
- `cargo viewer` and the in-container agent now also use 125 for their own errors. `cargo viewer` used to end with 1, or as Node.js ended, and the agent with 2 for wrong options. **A script that checks for these has to change.**
- When Docker is missing, `ebpf-tracker` prints the reason alone, without its usage.

### Fixed

- A SIGINT or SIGTERM to `ebpf-tracker` now stops the traced command too, with and without `--dashboard`. It could go on in its container before, also after Ctrl-C. The CLI has Docker stop the container, waits for that and then ends by the same signal. [Stopping a run](docs/cli.md#stopping-a-run)
- `cargo viewer -- -tool` runs a command whose name begins with a dash again. Since an unknown option is an error, it ended with 125.
- With `--emit jsonl` and the default transport, what the traced program prints no longer changes the JSON lines on `stdout`. Text without a line end, such as a progress display, used to swallow the next record without a count, and a program line such as `@total: 7` was read as a trace total. Program output still goes to `stderr`, and a terminal now shows it at once, also a question that waits for its answer. The fix is in the tracing image. If you use a compose file of your own, through `EBPF_TRACKER_COMPOSE_FILE` or as `docker-compose.bpftrace.yml` in the current folder, put the new `scripts/exec-target-from-env.rs` into its folder.
- The session log now holds whole lines. Program output could land between a record and its line end, and a record could land behind text without a line end. A replay of the log could then skip that record.
- `--dashboard` and `cargo viewer -- <command>` no longer drop options of your command. They used to remove every `--emit`, so `ebpf-tracker --dashboard cargo rustc -- --emit asm` ran `cargo rustc --`. `cargo viewer` also keeps an `--emit raw` given to `ebpf-tracker` itself, which the viewer cannot read, so leave that out.

## v0.2.0-alpha.8 - 2026-12-29

### Added

- Add an Apple Silicon macOS CLI archive (`aarch64-apple-darwin`) to the
  release workflow. GitHub's arm64 macOS runner builds it, and the release
  asset check requires it.

### Changed

- `ebpf-tracker` now exits 125 for the errors it reports itself, where it used to exit 1, so a script can tell a failed tracer from a failed command. This includes Docker that is not running, an image that cannot be built, a viewer that fails, and errors in the container that used to end with 2 or with bpftrace's own status. **A script that checks for 1 has to change.** `ebpf-tracker` still ends with 1 when Docker refuses to start the container after the build, and with `--transport perf` the status is still the one that `perf trace` returns. The traced command's exit status passes through as before. [Exit status](docs/cli.md#exit-status)
- The viewer answers only requests made to its own address: `localhost`, an IP address or the name given with `--host`. Under any other name it returns 403, so open a viewer on another machine by that machine's IP address. In a browser, only the viewer's own page can control a replay. [Bind and browser behavior](crates/ebpf-tracker-viewer/README.md#bind-and-browser-behavior)
- The tracing image is built in a step of its own before the command starts. Its output goes to `stderr` and is no longer in the session log. When the build fails, no session log is written.
- An unknown option before the command is now an error that names it, with exit status 125. Before, `ebpf-tracker` took it for the command, built the image and ended with 127.

### Removed

- Removed the viewer's unused `forward` and `set_step_size` replay controls and its unused `branding` state, which `/snapshot` no longer reports.
- Removed the unused image `docs/images/failed-file-opens.png`, a picture of the old dashboard. No page has shown it since alpha.7.

### Fixed

- The "Failed to start" link in the session overview no longer shows `&amp;` and similar in its tooltip.
- Replaying a session `.log` no longer counts program output that starts with `{` as a skipped line, such as a line of pretty-printed application JSON. It now counts a line that is valid JSON and names a record type but is not a valid record, which it used to pass over, and it reads a record behind a prefix such as `app-1  | `, which it used to drop without a count.
- A SIGINT or SIGTERM sent to the CLI alone now reaches the viewer it started (`replay`, `--dashboard` and `cargo viewer`), so a script or a process supervisor that stops the CLI no longer leaves the viewer listening. The CLI waits for the viewer to close and then ends by the same signal, as before. A second signal ends it at once. With `--dashboard`, the signal does not reach the `docker compose run` behind it, so nothing tells the traced program to stop.

### Verification

- The catalog example's workflow downloaded the published amd64 package, checked its SHA-256 and recorded two sessions with it on a native amd64 runner. The published Linux and Apple Silicon CLIs replayed the bundled example. The viewer needs Node.js 16.9.0 or newer, so it does not start with the 12.22.9 that Ubuntu 22.04 installs. [Verification record](docs/alpha-validation.md#published-alpha8--2026-12-29)

## v0.2.0-alpha.7 - 2026-12-19

### Added

- Add an [Axum catalog example](examples/axum-catalog/README.md) that records
  two bounded sessions in disposable containers on native amd64 Linux, compares
  successful and missing opens and verifies both saved recordings offline. A
  CI workflow runs it on GitHub's native amd64 runner.

### Changed

- The trace reader replaces the matrix dashboard. Removed: the matrix animation, the counter tiles, the process bars and session journey map, the sponsor and branding card, the formatted dataset panel (live mode now shows the dataset status as JSON in its diagnostics), the fast-forward button and the jump-size knob.
- Replay now keeps the recorded time between records, scaled by the chosen speed, so a long pause in a capture is a long pause on screen. Before, each gap between records was shortened or stretched to 40 to 350 ms. `--interval-ms` still plays records at a fixed interval.
- The viewer's `/events` stream uses new event names. `snapshot` became `capture` (sent on connect and when the trace changes) and `position` (progress and replay state), `event` and `aggregate` became `record`, and `stderr` became `diagnostics`, which carries the last 8,192 characters of output. `status` is now sent only when the viewer stops.
- The standalone HTML report now needs JavaScript. It embeds the reader and the trace data, where before it was static HTML.
- A capture that starts with a UTF-8 byte-order mark keeps its first record.
- Choosing a library trace whose file has gone now shows an error and leaves the current replay playing, where before the viewer exited.
- A replay viewer is reused only when it runs the same viewer script, so a new release or a local change starts a new viewer. `/snapshot` reports the script's SHA-256 as `viewerSha256`.
- CI runs every viewer test in the `test` job.
- Check the capture's SHA-256 before reusing a replay viewer, so a file replaced at the same path opens a new viewer. Replay keeps the readable records and reports how many lines it skipped, and the first one, in the terminal and the capture health details. In a session `.log`, which mixes program output with records, the reader passes over program output and application JSON. It counts only a line that starts with `{` but is not valid JSON, such as a cut-off record.
- Update the synthetic walkthrough image with session map coverage across replay, live input and offline reports.
- Use the eBPF spelling on the site and in both readers while preserving the ebpf-tracker command. Link the official introduction from the capture guide.
- Add a searchable session map to the live viewer, replay and offline reports. Inspect calls by command, PID, path, address or link, then open the selection in the timeline.
- Update the walkthrough with the new inspector, session overview, phone navigation and keyboard checks.
- Make same-time calls individually selectable and compare connection counts by address, with a chart for the largest difference.
- Use a shared trace workspace for replay, live input and offline reports. Show related writes, keep live selection stable and limit comparisons to relevant records.
- Draw each site story as two selectable ribbons, use the new light theme, and keep Previous and Next inside the selected results.
- The HTML report now embeds the same full timeline, filters, comparisons and trace data as the viewer. The source walkthrough covers report export and the limits of inferred writes.
- The offline viewer and live dashboard now share a capture overview, health details, timeline, event filters and Linux result inspector. Saved traces support browser-local comparison.
- Replay keeps the original event clock through pause, step and seek. Live history is bounded separately from cumulative snapshot counts.
- The public explorer now compares two recorded network writes alongside the bundled Axum example. It also shows database pooling and coding agent cases, and its install and capture guides link to alpha.7.
- Viewer analysis groups every program, failed open and address, tracks writes by PID and descriptor and distinguishes pending connections from failed attempts.
- CI: the native amd64 `in-container-alpha` job captures the Axum/PostgreSQL fixture twice in a row with the same runtime package, replays both offline with Docker unreachable, and checks that replay leaves both captures unchanged. The job keeps both captures, their logs and the replay receipts as a CI artifact, also when it fails.

### Verification

- After a fresh download, the five published files matched GitHub's digests and the four binaries matched `SHA256SUMS`. The downloaded Intel macOS CLI replayed the bundled example from an empty directory with a fresh cache. [Verification record](docs/alpha-validation.md#published-alpha7--2026-12-19)

## v0.2.0-alpha.6 - 2026-12-14

### Added

- In-container agent: `--output-dir <directory>` writes each run's capture to a new `events-<UTC start time>-<agent PID>.jsonl` in that directory and prints its name, so a service that restarts no longer fails on the capture of its previous run.

### Fixed

- In-container agent: the probe compiles on kernels built without BTF, Raspberry Pi OS's among them. bpftrace then builds each tracepoint's arguments from its tracefs format, and `pwritev2` names its flags with `rwf_t`, a type bpftrace's headers lack, so bpftrace refused the whole probe and every capture failed with a message about tracing permissions. Without BTF the probe now defines that name itself. Run on a Raspberry Pi 5 (Linux 6.12.119+rpt-rpi-2712, aarch64, bpftrace 0.17.0): all eight capture cases fail before the change and pass with it.
- In-container agent: the application keeps the groups of its account and the groups added to the container from outside (Docker `group_add`, Kubernetes `supplementalGroups` and `fsGroup`), and gets its own `HOME`. `USER` and `LOGNAME` are corrected where they name root. Before, it ran with its primary group alone and root's `HOME`, so a file it reads through a group failed with `EACCES` and the capture recorded that as the application's failure.
- In-container agent: every signal that can be caught, other than the stop requests `SIGTERM` and `SIGINT`, is passed on to the application's main process: `SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGWINCH`, `SIGTSTP`, `SIGCONT`, the timer signals, `SIGIO`, `SIGURG`, `SIGPWR` and the real-time signals. Only the signals the kernel raises about the receiving process itself stay with the agent. A signal that was already ignored when the agent started, as `SIGHUP` is under `nohup`, stays ignored for the application. Before, none of them reached the application, and most ended the agent at once, which cut the capture short and left the application without an orderly shutdown.
- In-container agent: the application can open its standard output and error again by name. Docker creates a container's standard streams as root and hands them to the user it starts the container as, which for the agent is root. The agent now hands them on to the application user where they are a pipe or a terminal that belongs to root, and gives them back when it ends. Before, `/dev/stdout`, `/dev/stderr` and `/proc/self/fd/2` were refused with `EACCES`: nginx with its logs linked to those names, as in its images, did not start.
- In-container agent: on a terminal (`docker run --tty`, `tty: true` in Compose) the application is the job in front of it while it runs. Before, the kernel stopped the application at its first read of the terminal, or when it changed the terminal's settings, and it stayed stopped. What is typed as a signal now goes to the application's process group. A continue sent to the agent reaches every process of that group, because Ctrl-Z pauses all of them.
- In-container agent: the application runs with the resource limits its container was given. bpftrace 0.17 to 0.21, Bookworm's release included, lift their own limit on locked memory before they start the application, which inherited that and could lock memory that Docker's `ulimits` would have refused. The agent now puts back the limits it was started with.
- In-container agent: record opens made with `open`, `openat2` and `creat` as well as `openat`, read each path when the syscall returns so it is no longer empty in a newly forked child, and keep tracing a program started by `exec` from a thread other than the main thread.
- In-container agent: a file or process name that is not valid UTF-8 no longer stops the collector and the traced application. bpftrace now runs with `-f json` and its output is read as bytes, so a newline or `key=value` text in a name can no longer split or alter a record.
- In-container agent: a program started by `exec` from a thread stays traced when the task table is full. The probe took a table entry for the process before it gave up the thread's old one, so another task could take the only free entry first. A process that still finds no entry is counted in `untracked_tasks`.
- A write that asks for 2 GiB or more is no longer recorded with a wrong size or left out, in the in-container agent and in run mode. The probes printed the size with `%d`, for which bpftrace uses only the low 32 bits of a value.
- In-container agent: a capture that could not be finished because its volume filled up no longer ends in half a record. The volume took the first part of the record and refused the rest. That part is now removed again, so every line of such a capture can still be read.
- In-container agent: a line that cannot be written to the agent's stderr no longer ends the agent. Once the program that read that output had gone, the agent ended with status 101: before it started the application, or after the run in place of the application's status. Such a line is now dropped. Each line is also written with one call, so the application's own output can no longer land in the middle of it.

### Changed

- In-container agent: an `execve` record now describes the completed call, with the path, the result and errno, and the new program's name after a successful exec.
- In-container agent: a `write` record now describes a completed call and covers every syscall that hands bytes to a descriptor: `write`, `pwrite64`, `writev`, `pwritev`, `pwritev2`, `sendto` and `sendmsg`. It carries the descriptor, the result and errno, and `bytes` is what the kernel took, no longer what the program asked for. Run mode still records the size asked for by `write` alone.
- In-container agent: a `connect` record now describes a completed call, with the result, errno and a new `address` field such as `127.0.0.1:5432`, `[2001:db8::1]:443`, `unix:/run/app.sock` or `unix:@name`. The replay viewer's event line and the HTML report show the address when a record has one.
- In-container agent: every capture closes with eight `aggregate` totals (`execve`, `openat`, `writes`, `connects`, `lost_events`, `untracked_tasks`, `unparsed_lines`, `truncated_paths`), and the agent warns on stderr when events were lost or children went untraced. The exit status remains the application's.
- In-container agent: bpftrace gets a 16 MiB output buffer and room for 32,768 live tasks unless the operator sets `BPFTRACE_PERF_RB_PAGES` or the map limit. After the application exits, the collector is no longer interrupted after two seconds: it has 30 seconds to deliver its buffer, or four seconds past the shutdown timeout after a stop request.
- In-container agent: the probe and the agent run with bpftrace 0.23 and 0.25 as well as 0.17 and 0.20. The probe mixed signed and unsigned table keys, which bpftrace 0.24 and later refuse, and removed table entries that might not exist, which newer releases report on every miss. On bpftrace 0.23, which computes the address of a started program's path wrongly, the probe tries the corrected address on the agent's own helper and uses it only if it shows the helper's path, so a 0.23 build that carries the upstream fix works as well. On 0.25 it writes a removal the way that release expects. It also reads the newer `lost_events` message, the collector's own report of a full task table and a cut path that has no `..`.
- In-container agent: before the application starts, the agent checks that the collector reads the path of a started program correctly, using the path of its own helper. A collector that gets it wrong stops the run with exit status 125 instead of recording wrong or empty program paths.

### Documentation

- Add the source of the [public website](https://ebpf-tracker.givtaj.workers.dev/) in `site/`, and link the website and its case study from the README.
- List the bpftrace releases the agent was run with, and what differs on the newer ones, in the [capture guide](docs/in-container.md#other-bpftrace-releases): program paths on 0.23, the cost of 1,024-byte paths in the output buffer, and the string limits that 0.25.0 accepts.
- State in the [capture guide](docs/in-container.md#when-tracing-breaks-while-the-application-runs) what the agent does when tracing breaks while the application runs: it stops the application and exits with status 125 when the collector ends or a record cannot be written. The guide also says how fast a capture file grows, because a full trace volume is the likely cause.
- Describe the closing totals, the limits that remain and the capture defects of the published alpha.5 package in the [capture guide](docs/in-container.md#check-that-a-capture-is-complete) and the alpha scope.
- Document how to record paths of up to 199 bytes on Bookworm, where the default keeps 63: set `BPFTRACE_STRLEN=200` in the container's environment. The guide states what that costs in the output buffer.

### Verification

- Add `scripts/test-agent-capture.sh` to the in-container acceptance: eight traced workloads cover the open family, exec results, hostile and undecodable names, a 5 GiB write that the kernel takes only part of, concurrent threads, an exec from a thread, every call that sends bytes, connects to IPv4, IPv6, Unix and other addresses, an event burst, the same burst while nothing reads it, a full task table, an agent whose error output nobody reads, and an application on a terminal that reads a typed line, opens its output again by name and is paused with Ctrl-Z. The `threads` case no longer depends on how the image's `cat` treats a missing file.
- The Axum fixture's acceptance requires the connect to PostgreSQL with its address, and bytes sent on that socket.
- In-container agent: randomized reader tests build names from the bytes that frame a message or a field, pass them through bpftrace's JSON escaping for a signed and an unsigned `char`, and require every record back unchanged. Damaged collector output must be counted and skipped without stopping the reader.
- The Axum fixture now proves the application's identity: its account is in a second group, Compose adds a third, and the API must report all three, its own `HOME`, and a successful read of a file that only the second group may read. The lifecycle test sends `SIGHUP` and `SIGUSR1` through the agent, and two runs with `--output-dir` must each leave a complete capture. The API must also open `/dev/stderr` again by name, and run with the limit on locked memory that Compose sets.

## v0.2.0-alpha.5 - 2026-12-01

### Added

- Add `ebpf-tracker replay --example` to investigate a synthetic Axum missing-file trace offline. Replay shows the failure count and links to the path, worker and kernel error. The README includes a Node.js walkthrough, a viewer screenshot and a workflow guide for replay and live capture.

### Verification

- Exercise the bundled missing-file example from the assembled Linux CLI archive before publishing. Both fresh public CLI downloads also passed checkout-free replay. [Verification record](docs/alpha-validation.md#published-alpha5--2026-12-01)

- Verify the published alpha.4 ARM64 package on the existing Roots development setup: read-only health, completed-open capture, shutdown and public-CLI replay PASS; recorded files/Git edits and logical database contents preserved, initial Roots service state restored. Record the external HTTPS mirror adjustment and concurrent unrelated Docker activity in the [pilot receipt](docs/roots-pilot-2026-11-28.md).

## v0.2.0-alpha.4 - 2026-11-28

### Added

- Add missing-file debugging for the synthetic Axum Docker example: completed `openat` results and errno in the in-container capture, a deterministic missing-file HTTP scenario, and readable failure evidence in offline replay. Legacy captures retain unknown outcomes; other syscall kinds remain entry-only observations.

### Documentation

- Record alpha.4 exact-tag publication, all five public asset digests, both download recipes and fresh ARM64 missing-file capture/replay acceptance, including the local Debian HTTP timeout and fixture-only HTTPS retry.
- Retain the alpha.4 implementation reviews and local ARM64 capture/replay acceptance notes, including the corrected worker-name assertion and viewer labels.
- Update the release notes and architecture-specific download guide for alpha.4 while retaining the trusted development/CI and whole-session evidence limits.

### Verification

- Explain the pilot's default Docker bridge ID change: the read-only preparation container woke Docker Desktop from Resource Saver mode, and daemon startup recreated its default bridge; no Roots/database or network changes were made during investigation.

- Verify the published alpha.3 ARM64 runtime on the existing Roots development setup: read-only health, capture, shutdown and public-CLI replay pass; current edits and logical database contents are preserved, with initial service state restored. See the [pilot receipt](docs/roots-pilot-2026-11-25.md).

## v0.2.0-alpha.3 - 2026-11-25

### Added

- Add a Bookworm ARM64 runtime package alongside amd64, with native architecture-specific package installation, Axum/PostgreSQL capture, isolation, lifecycle and offline replay gates in CI and releases.

### Changed

- Verify each architecture's original package manifest separately, then assemble both GitHub-safe runtime filenames and the two existing host CLI archives into one complete checksum manifest before publication.
- Update Docker installation instructions to select amd64 or ARM64 explicitly while retaining the trusted development/CI, privileged-container and host-PID requirements.

### Documentation

- Record alpha.3 exact-tag publication, original public asset digests, both copy-paste download recipes and fresh ARM64 installed-package capture/replay acceptance in the release validation receipt.
- Record the [existing Roots development pilot](docs/roots-pilot-2026-11-25.md): an ARM64 build from the alpha.2 tag passed read-only health verification, scoped process capture, shutdown and offline replay. Logical database hashes matched and the initial service state was restored; the public report excludes local operational details and raw traces.

## v0.2.0-alpha.2 - 2026-10-28

### Fixed

- Use GitHub-safe public runtime filenames and matching checksum entries while retaining Debian prerelease metadata; published alpha.2 binary bytes are unchanged.

- Publish synthetic noise markers atomically so the isolation test cannot read an empty file between truncation and write; retain the full capture and noise-exclusion assertions.

- Clean up root-owned files from the installed-archive acceptance fixture without changing application captures or swallowing failures. The alpha.1 tag passed its product checks but publication was withheld when fixture cleanup failed; the tag remains unchanged.

## v0.2.0-alpha.1 - 2026-10-28

### Added

- Added a native Linux `ebpf-tracker-agent` entrypoint for an existing Bookworm API image, with non-root workload execution, separate JSONL capture, graceful shutdown, and workload exit-status preservation.
- Added a Bookworm runtime Debian package, checksum/installation verification, and an isolated Axum/PostgreSQL container acceptance fixture, verified on native amd64 CI and a local arm64 Linux VM.
- Added Dockerfile, Compose, and CI installation instructions for the same-container workflow. Roots remains a reference only; no Roots source, configuration, services, or data are changed.
- Added `ebpf-tracker replay <file>` to reopen saved JSONL or raw logs from the installed CLI using the bundled viewer, without starting Docker.
- Added `--version` and `-V` to identify the installed release candidate.
- Added release-tooling and customer-command resolution regression checks.
- Added an installed Linux archive gate covering embedded assets, Rust and Node capture, and offline replay before publication.

### Fixed

- Strengthened native Linux acceptance to require application-leader startup and fast-exit capture.
- Pinned live CI/release gates to Ubuntu 22.04 and reject the known-bad `7.0.0-1017-azure` host kernel, which silently drops syscall events on other CPUs (actions/runner-images#15003).
- Fixed customer CLI validation resolving the tracker from a temporary application's Cargo manifest after changing directories; failures now include bounded diagnostics.
- Accepted explicit alpha, beta, and release-candidate tags and marked them as GitHub prereleases.
- Pinned release customer checks to the freshly built candidate and made archive verification compatible with macOS Bash.
- Preserve the wrapped workload's exit status when bpftrace reports its own successful completion.
- Preserved downloaded release checksums during artifact sanity checks, including the runtime package.
- Wait for both viewer HTTP readiness and launcher readiness logs in customer checks, avoiding a race on fast-starting viewers.

### Changed

- Focused the alpha on launching an API inside its existing Bookworm container and recording its process lifetime. Added synthetic Axum/PostgreSQL acceptance; existing-container attachment and real Roots acceptance remain separate. Deferred cloud, monitoring, general Node.js workload, perf, AI, dataset, and OTLP feature expansion.
- Made the sample config enable all four supported probes and clarified host Node requirements and syscall-attempt limitations.
- Added strict Linux release validation on pull requests and a manual release-workflow path that builds verified archives without publishing.
- Added a persisted Rust `CARGO_HOME` cache to the managed tracing runtime and documented the build-first direct-binary workflow for app-level Rust traces.

## v0.1.1 - 2026-09-27

### Security

- Scoped the built-in and generated bpftrace probes to the wrapped process tree, including descendants, while excluding unrelated host activity.
- Made arbitrary custom probes fail closed unless the operator explicitly accepts host-wide tracing with `--allow-host-wide-probe`.
- Documented that the privileged, host-PID, read-write-mounted runtime is only for trusted workloads and that workload filtering is not a security boundary.

### Added

- Added a terminal-first `ebpf-tracker monitor` droplet overview with `/proc`, bounded Docker/eBPF health reads, sanitized host-derived text, and host-readiness docs for clean Linux development boxes.
- Added a live runtime-isolation smoke test covering parent and descendant capture plus concurrent host-noise exclusion.
- Added deterministic Linux and Intel macOS release archives, verified archive contents, executable-bit checks, and `SHA256SUMS`.

### Fixed

- Fixed the customer viewer E2E diagnostic so strict public CI no longer fails because `printf` parses the divider as an option.
- Switched the tag-driven release workflow to the current `macos-15-intel` hosted runner label.
- Fixed repo-local `cargo demo` and `cargo see` aliases to use the current `ebpf-tracker` binary name.

### Changed

- Positioned the project as an experimental alpha for trusted Rust and Node.js workloads rather than a general production observability tool.
- Added a supported-surface matrix and a golden `session-io-demo` workflow, and aligned docs on `openat` probe names versus the `open_at` JSON event kind.
- Made CI and tagged releases fail on missing scripts, skipped customer journeys, runtime isolation regressions, or incomplete platform artifacts instead of publishing a partial fallback release.
- Refreshed the root onboarding copy, CLI help, and example docs so installed-binary tracing is separated cleanly from checkout-only `demo` and `see` flows.
- Reworked the live trace viewer layout and replay controls, including clearer status grouping, replay-library placement, reduced-motion handling, and tracker-binary resolution from either `PATH` or a repo build.
- Added black-box verification for viewer replay, dataset ingest/analyze, traced demos, first-run CLI, and trace-your-app customer journeys.
- Hardened customer UX checks with explicit `SKIP` semantics, strict-prerequisite enforcement, and external analyze-endpoint support for constrained environments.

## v0.1.0 - 2026-04-04

### Added

- Added the `ebpf-tracker-viewer` workspace crate to own the dashboard and replay viewer.
- Added the `ebpf-tracker-dataset` workspace crate to turn JSONL streams and replay logs into per-run dataset bundles.
- Added dataset analysis support for local or remote OpenAI-compatible backends, including LM Studio defaults.
- Added a `cargo viewer` workspace alias for launching the viewer locally.
- Added a `cargo dataset` workspace alias for launching the dataset tool locally.
- Added a typed `session` stream record for demo branding metadata.
- Added demo manifest branding fields and propagated them into demo runtime environment variables.
- Added an `ebpf-tracker see` shortcut and matching `cargo see` alias for the default dashboard demo flow.
- Added root agent workflow guidance in `AGENT.md`.
- Added an initial `attach` CLI scaffold and backend adapter layer so customer-owned container and Kubernetes targets can sit beside the existing managed runtime path.
- Added a baseline GitHub Actions CI workflow for formatting, build, and test checks on pushes and pull requests.
- Added a tag-driven GitHub Actions release workflow that builds and attaches release archives for the main CLI.
- Added first-release repository scaffolding with `CONTRIBUTING.md`, `SECURITY.md`, `RELEASE.md`, and GitHub issue/PR templates.
- Added `scripts/release-check.sh` as a fast generic verification gate for local release prep and tagged builds.
- Added `scripts/runtime-smoke.sh` for a minimal real tracing smoke path on a maintainer machine with Docker support.

### Changed

- Moved the live trace matrix viewer asset out of `scripts/` into `crates/ebpf-tracker-viewer`.
- Wired dashboard mode to preserve replayable logs and documented replay via the viewer crate.
- Bundled small replay samples into the viewer crate and refreshed the README/docs wording around the current event schema.
- Moved session-trace construction into `ebpf-tracker-events` so multiple consumers can share the same trace summary model.
- Tightened viewer-side noise filtering for infra and toolchain file paths in the live matrix dashboard.
- Updated examples and docs to describe replay flow, manifest-driven demos, and branded demo artifacts.
- Updated docs to describe dataset capture, replay-log ingestion, local analysis, and the shorter `see` entrypoint.
- Capped dataset analysis prompt sections so LM Studio can accept runs on smaller `4096`-token local contexts.
- Added an `--intelligence-dataset` flow that supervises dataset capture and LM Studio analysis from the main tracer, with live dashboard status.
- Added optional live dataset-analysis tracing so LM Studio server logs and analyzer progress can be watched in real time and persisted per run.
- Documented AWS-first attach scoping around EKS on EC2 and captured the remaining backend/platform follow-up work in `TASKLOG.md`.
- Clarified the README vocabulary for `run` versus `attach` and made the attach direction explicitly depend on existing eBPF backends instead of a homegrown Kubernetes control plane.
- Switched the LM Studio dataset analyzer path to LM Studio's native chat API with reasoning disabled so local Qwen models return final analysis content reliably.
- Made dataset-analysis live logging truly opt-in instead of always echoing analyzer progress on `stderr`.
- Scoped the Docker cleanup helper to tracked `ebpf-tracker` Compose projects so it no longer removes generic cache volumes or prunes global Docker cache unless `--all` is requested.
- Made `cargo viewer --help` print deterministic usage instead of launching the browser, and corrected replay examples to use `cargo viewer --replay ...`.
- Marked the root CLI package and viewer crate as `publish = false` so the initial public release stays GitHub-release-first instead of implying a crates.io publish.
- Clarified the install and example docs around the GitHub-first release path, repo-local aliases, and generated demo artifacts.
- Tightened release verification around the checked-in lockfile, fixed the tagged-build target handling in the release workflow, and ignored repo-root release archives under `dist/`.
- Realigned the release/docs surface for a solo maintainer so GitHub-hosted automation stays generic while local release prep still exercises the real tracer path.
